// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// RELIC counterpart of curve_eval.cpp, for the curves mcl cannot host:
// BLS24-509 and BLS48-575, whose G2 lives over Fp4 / Fp8. RELIC fixes the
// curve at build time (FP_PRIME), so one binary is built per curve, with
// BLS12-381 built the same way as the in-library reference. Only ratios
// within RELIC are meaningful: RELIC and mcl differ too much in low-level
// arithmetic for absolute numbers to be compared across the two.
//
// Usage: relic_eval_<curve> [--quick]
// Output: the same JSON lines as curve_eval, with "lib":"relic".

#include <relic.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef CURVE_NAME
#error "CURVE_NAME must be defined by the build"
#endif

static int g_quick = 0;
static volatile uint64_t g_sink;

typedef void (*bench_fn)(void* ctx);

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int cmp_double(const void* a, const void* b)
{
    const double x = *(const double*)a, y = *(const double*)b;
    return (x > y) - (x < y);
}

//! Median over `rounds` batches of `iters` calls, in ns per call (as curve_eval).
static double measure(bench_fn fn, void* ctx, int iters)
{
    if (g_quick) iters = iters / 8 > 0 ? iters / 8 : 1;
    const int rounds = g_quick ? 3 : 9;
    double samples[9];
    fn(ctx); // warm up
    for (int r = 0; r < rounds; ++r) {
        const double t0 = now_ns();
        for (int i = 0; i < iters; ++i) fn(ctx);
        samples[r] = (now_ns() - t0) / iters;
    }
    qsort(samples, (size_t)rounds, sizeof(double), cmp_double);
    return samples[rounds / 2];
}

static void emit(const char* op, double ns, int n)
{
    if (n > 0) {
        printf("{\"lib\":\"relic\",\"curve\":\"%s\",\"op\":\"%s\",\"n\":%d,\"ns\":%.0f}\n", CURVE_NAME, op, n, ns);
    } else {
        printf("{\"lib\":\"relic\",\"curve\":\"%s\",\"op\":\"%s\",\"ns\":%.0f}\n", CURVE_NAME, op, ns);
    }
    fflush(stdout);
}

// --- benchmark bodies ----------------------------------------------------------

typedef struct {
    bn_t ord, a, b, k;
    g1_t P, H;
    g2_t Q, H2;
    gt_t e;
    uint8_t msg[32];
    uint8_t buf[1024];
    size_t buf_len;
    g1_t* ps;
    g2_t* qs;
    bn_t* xs;
    int n;
} bench_ctx;

static void b_fr_mul(void* v) { bench_ctx* c = v; bn_mul(c->a, c->a, c->b); bn_mod(c->a, c->a, c->ord); }
static void b_fr_inv(void* v) { bench_ctx* c = v; bn_mod_inv(c->a, c->a, c->ord); g_sink += bn_is_zero(c->a); }
static void b_g1_add(void* v) { bench_ctx* c = v; g1_add(c->P, c->P, c->P); g_sink += g1_is_infty(c->P); }
static void b_g1_mul(void* v) { bench_ctx* c = v; g1_mul(c->P, c->P, c->k); g_sink += g1_is_infty(c->P); }
static void b_g1_hash(void* v) { bench_ctx* c = v; c->msg[0]++; g1_map(c->H, c->msg, sizeof(c->msg)); g_sink += g1_is_infty(c->H); }
static void b_g1_read_checked(void* v) { bench_ctx* c = v; g_sink += (uint64_t)g1_read_bin(c->H, c->buf, c->buf_len); }
static void b_g1_read_unchecked(void* v) { bench_ctx* c = v; g_sink += (uint64_t)ep_read_bin(c->H, c->buf, c->buf_len); }
static void b_g1_msm(void* v) { bench_ctx* c = v; g1_mul_sim_lot(c->H, c->ps, c->xs, c->n); g_sink += g1_is_infty(c->H); }
static void b_g2_mul(void* v) { bench_ctx* c = v; g2_mul(c->Q, c->Q, c->k); g_sink += g2_is_infty(c->Q); }
static void b_g2_hash(void* v) { bench_ctx* c = v; c->msg[1]++; g2_map(c->H2, c->msg, sizeof(c->msg)); g_sink += g2_is_infty(c->H2); }
static void b_pairing(void* v) { bench_ctx* c = v; pc_map(c->e, c->P, c->Q); g_sink += gt_is_unity(c->e); }
static void b_final_exp(void* v) { bench_ctx* c = v; pc_exp(c->e, c->e); g_sink += gt_is_unity(c->e); }
static void b_agg_verify(void* v) { bench_ctx* c = v; pc_map_sim(c->e, c->ps, c->qs, c->n); g_sink += gt_is_unity(c->e); }

static void rand_g1(g1_t P)
{
    uint8_t m[32];
    rand_bytes(m, sizeof(m));
    g1_map(P, m, sizeof(m));
}

static void rand_g2(g2_t Q)
{
    uint8_t m[32];
    rand_bytes(m, sizeof(m));
    g2_map(Q, m, sizeof(m));
}

int main(int argc, char** argv)
{
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--quick") == 0) g_quick = 1;
    }
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK) {
        fprintf(stderr, "RELIC init failed for %s\n", CURVE_NAME);
        return 3;
    }

    static bench_ctx c;
    bn_new(c.ord); bn_new(c.a); bn_new(c.b); bn_new(c.k);
    g1_new(c.P); g1_new(c.H); g2_new(c.Q); g2_new(c.H2); gt_new(c.e);
    pc_get_ord(c.ord);
    bn_rand_mod(c.a, c.ord);
    bn_rand_mod(c.b, c.ord);
    bn_rand_mod(c.k, c.ord);
    rand_g1(c.P);
    rand_g2(c.Q);
    memset(c.msg, 7, sizeof(c.msg));

    // Same self-check as curve_eval: subgroup membership and bilinearity.
    {
        g1_t aP, R;
        g2_t bQ, S;
        gt_t e1, e2;
        bn_t ab;
        g1_new(aP); g1_new(R); g2_new(bQ); g2_new(S); gt_new(e1); gt_new(e2); bn_new(ab);
        g1_mul(aP, c.P, c.a);
        g2_mul(bQ, c.Q, c.b);
        pc_map(e1, aP, bQ);
        pc_map(e2, c.P, c.Q);
        const int nondegenerate = !gt_is_unity(e2);
        bn_mul(ab, c.a, c.b);
        bn_mod(ab, ab, c.ord);
        gt_exp(e2, e2, ab);
        g1_mul(R, c.P, c.ord);
        g2_mul(S, c.Q, c.ord);
        const int ok = g1_is_valid(c.P) && g2_is_valid(c.Q) && g1_is_infty(R) && g2_is_infty(S) &&
                       nondegenerate && gt_cmp(e1, e2) == RLC_EQ;
        printf("{\"lib\":\"relic\",\"curve\":\"%s\",\"self_check\":%s}\n", CURVE_NAME, ok ? "true" : "false");
        if (!ok) {
            fprintf(stderr, "%s: self-check failed\n", CURVE_NAME);
            return 4;
        }
    }

    // Compressed encodings, as BLSCT would store them.
    {
        uint8_t tmp[2048];
        const size_t g1 = (size_t)g1_size_bin(c.P, 1);
        const size_t g2 = (size_t)g2_size_bin(c.Q, 1);
        (void)tmp;
        printf("{\"lib\":\"relic\",\"curve\":\"%s\",\"sizes\":{\"p_bits\":%d,\"r_bits\":%zu,\"g1\":%zu,\"g2\":%zu,\"fr\":%zu,\"embed\":%d}}\n",
               CURVE_NAME, FP_PRIME, (size_t)bn_bits(c.ord), g1, g2, ((size_t)bn_bits(c.ord) + 7) / 8, RLC_GT_EMBED);
    }

    emit("fr_mul", measure(b_fr_mul, &c, 200000), 0);
    emit("fr_inv", measure(b_fr_inv, &c, 20000), 0);
    emit("g1_add", measure(b_g1_add, &c, 100000), 0);
    emit("g1_mul", measure(b_g1_mul, &c, 2000), 0);
    emit("g1_hash_to_curve", measure(b_g1_hash, &c, 2000), 0);

    rand_g1(c.P);
    c.buf_len = (size_t)g1_size_bin(c.P, 1);
    g1_write_bin(c.buf, c.buf_len, c.P, 1);
    emit("g1_deserialize_checked", measure(b_g1_read_checked, &c, 2000), 0);
    emit("g1_deserialize_unchecked", measure(b_g1_read_unchecked, &c, 5000), 0);

    const int msm_sizes[] = {64, 256, 1024, 4096};
    for (size_t s = 0; s < sizeof(msm_sizes) / sizeof(msm_sizes[0]); ++s) {
        const int n = msm_sizes[s];
        c.ps = calloc((size_t)n, sizeof(g1_t));
        c.xs = calloc((size_t)n, sizeof(bn_t));
        for (int i = 0; i < n; ++i) {
            g1_new(c.ps[i]);
            bn_new(c.xs[i]);
            rand_g1(c.ps[i]);
            bn_rand_mod(c.xs[i], c.ord);
        }
        c.n = n;
        emit("g1_msm", measure(b_g1_msm, &c, 20000 / n > 0 ? 20000 / n : 1), n);
        for (int i = 0; i < n; ++i) {
            g1_free(c.ps[i]);
            bn_free(c.xs[i]);
        }
        free(c.ps);
        free(c.xs);
    }

    emit("g2_mul", measure(b_g2_mul, &c, 1000), 0);
    emit("g2_hash_to_curve", measure(b_g2_hash, &c, 1000), 0);
    rand_g1(c.P);
    rand_g2(c.Q);
    const double pairing_ns = measure(b_pairing, &c, 300);
    emit("pairing", pairing_ns, 0);
    pc_map(c.e, c.P, c.Q);
    const double fexp_ns = measure(b_final_exp, &c, 300);
    // RELIC has no stand-alone Miller loop in its generic API. Pairing minus
    // final exponentiation is reported under its own name, as it subtracts
    // two independent medians and is too noisy to compare with mcl's.
    emit("miller_loop_derived", pairing_ns - fexp_ns, 0);
    emit("final_exp", fexp_ns, 0);

    // Aggregate verification of n signatures: n+1 Miller loops, one final exp.
    const int agg_sizes[] = {2, 16, 128};
    for (size_t s = 0; s < sizeof(agg_sizes) / sizeof(agg_sizes[0]); ++s) {
        const int n = agg_sizes[s] + 1;
        c.ps = calloc((size_t)n, sizeof(g1_t));
        c.qs = calloc((size_t)n, sizeof(g2_t));
        for (int i = 0; i < n; ++i) {
            g1_new(c.ps[i]);
            g2_new(c.qs[i]);
            rand_g1(c.ps[i]);
            rand_g2(c.qs[i]);
        }
        c.n = n;
        emit("aggregate_verify", measure(b_agg_verify, &c, 600 / agg_sizes[s] > 0 ? 600 / agg_sizes[s] : 1), agg_sizes[s]);
        for (int i = 0; i < n; ++i) {
            g1_free(c.ps[i]);
            g2_free(c.qs[i]);
        }
        free(c.ps);
        free(c.qs);
    }

    core_clean();
    return 0;
}
