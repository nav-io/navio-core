// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Known-answer vectors for BLS24-509 from RELIC (B24_P509), for cross-checking
// an independent implementation (src/bls24/) and the pure-Python reference
// (bls24_ref.py). Everything is deterministic: field elements and scalars
// come from a SHA-256 counter PRNG that bls24_ref.py re-derives.
//
// Usage: relic_kat_bls24_509 > src/test/data/bls24_kat_relic.json
//
// Representation (also written into the JSON "encoding" header):
//   Fp     64-byte big-endian hex, canonical (never Montgomery form).
//   Fp2    [c0, c1]          = c0 + c1*i,            i^2 = -1
//   Fp4    [a0, a1, b0, b1]  = (a0 + a1*i) + (b0 + b1*i)*s,  s^2 = 1 + i
//   Fp8    = Fp4[v]/(v^2 - s)
//   Fp24   = Fp8[t]/(t^3 - v)
//   An Fp24 element is the flat list of RELIC's a[i][j][k][l] (i: power of t,
//   j: power of v, k: power of s, l: power of the Fp2 unit i), index
//   n = 8*i + 4*j + 2*k + l, i.e. the coefficient of t^i * v^j * s^k * i^l.
//   Since v = t^3 and s = t^6, that monomial is t^(i + 3j + 6k) * i^l.

#include <relic.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAT_DOMAIN "navio-bls24-kat-v1"
#define FP_BYTES 64

// --- deterministic PRNG -------------------------------------------------------

//! out = int(SHA256(D||0||label||0||be32(idx)||blk) for blk = 0,1,2) mod m.
static void derive(bn_t out, const char* label, uint32_t idx, const bn_t m)
{
    uint8_t buf[256], wide[96];
    size_t n = 0;
    const size_t dl = strlen(KAT_DOMAIN), ll = strlen(label);
    memcpy(buf + n, KAT_DOMAIN, dl); n += dl;
    buf[n++] = 0;
    memcpy(buf + n, label, ll); n += ll;
    buf[n++] = 0;
    buf[n++] = (uint8_t)(idx >> 24); buf[n++] = (uint8_t)(idx >> 16);
    buf[n++] = (uint8_t)(idx >> 8); buf[n++] = (uint8_t)idx;
    for (int blk = 0; blk < 3; ++blk) {
        buf[n] = (uint8_t)blk;
        md_map_sh256(wide + 32 * blk, buf, n + 1);
    }
    bn_read_bin(out, wide, sizeof(wide));
    bn_mod(out, out, m);
}

static bn_t g_p, g_r;

static void derive_fp(fp_t out, const char* label, uint32_t idx)
{
    bn_t t;
    bn_new(t);
    derive(t, label, idx, g_p);
    fp_prime_conv(out, t);
    bn_free(t);
}

static void derive_fp4(fp4_t out, const char* label, uint32_t idx)
{
    char l[64];
    for (int k = 0; k < 2; ++k) {
        for (int j = 0; j < 2; ++j) {
            snprintf(l, sizeof(l), "%s.%d", label, 2 * k + j);
            derive_fp(out[k][j], l, idx);
        }
    }
}

static void derive_fp24(fp24_t out, const char* label, uint32_t idx)
{
    char l[64];
    for (int n = 0; n < 24; ++n) {
        snprintf(l, sizeof(l), "%s.%d", label, n);
        derive_fp(out[n / 8][(n / 4) % 2][(n / 2) % 2][n % 2], l, idx);
    }
}

// --- JSON output helpers --------------------------------------------------------

static void put_fp(const fp_t a)
{
    uint8_t b[FP_BYTES];
    fp_write_bin(b, sizeof(b), a);
    putchar('"');
    for (size_t i = 0; i < sizeof(b); ++i) printf("%02x", b[i]);
    putchar('"');
}

//! Minimal lower-case hex, "-" prefixed when negative, "0" for zero.
static void put_bn(const bn_t a)
{
    putchar('"');
    if (bn_is_zero(a)) {
        printf("0\"");
        return;
    }
    if (bn_sign(a) == RLC_NEG) putchar('-');
    const size_t len = bn_size_bin(a);
    uint8_t* b = malloc(len);
    bn_write_bin(b, len, a);
    size_t i = 0;
    printf("%x", b[i++]);
    for (; i < len; ++i) printf("%02x", b[i]);
    free(b);
    putchar('"');
}

static void put_fp4(const fp4_t a)
{
    printf("[");
    put_fp(a[0][0]); printf(",");
    put_fp(a[0][1]); printf(",");
    put_fp(a[1][0]); printf(",");
    put_fp(a[1][1]);
    printf("]");
}

static void put_fp24(const fp24_t a)
{
    printf("[");
    for (int n = 0; n < 24; ++n) {
        if (n) printf(",");
        put_fp(a[n / 8][(n / 4) % 2][(n / 2) % 2][n % 2]);
    }
    printf("]");
}

static void put_g1(const ep_t p)
{
    if (ep_is_infty(p)) {
        printf("\"infinity\"");
        return;
    }
    ep_t q;
    ep_new(q);
    ep_norm(q, p);
    printf("{\"x\":"); put_fp(q->x); printf(",\"y\":"); put_fp(q->y); printf("}");
    ep_free(q);
}

static void put_g2(const ep4_t p)
{
    if (ep4_is_infty(p)) {
        printf("\"infinity\"");
        return;
    }
    ep4_t q;
    ep4_new(q);
    ep4_norm(q, p);
    printf("{\"x\":"); put_fp4(q->x); printf(",\"y\":"); put_fp4(q->y); printf("}");
    ep4_free(q);
}

// --- RELIC's Miller loop, outside the library -----------------------------------
//
// pp_mil_k24() is static in RELIC, so this replays TMPL_PP_MIL of
// src/tmpl/relic_pp_tmpl.h for a single pair, with the same line functions
// (pp_dbl_k24 / pp_add_k24, the PP_EXT=LAZYR projective ones in this build)
// and the same preparation of P. Its output, raised by pp_exp_k24(), must give
// pp_map_oatep_k24(); main() checks that before printing anything.
static void relic_miller_k24(fp24_t r, const ep_t p_in, const ep4_t q_in)
{
    fp24_t l;
    ep_t p, pp;
    ep4_t q, nq, t;
    bn_t a;
    int8_t s[RLC_FP_BITS + 1];
    size_t len = RLC_FP_BITS + 1;

    fp24_new(l); ep_new(p); ep_new(pp); ep4_new(q); ep4_new(nq); ep4_new(t); bn_new(a);
    fp_prime_get_par(a);
    fp24_set_dig(r, 1);
    ep_norm(p, p_in);
    ep4_norm(q, q_in);
    if (ep_is_infty(p) || ep4_is_infty(q)) goto done;

    ep4_copy(t, q);
    ep4_neg(nq, q);
#if EP_ADD == EP_BASIC
    ep_neg(pp, p);
#else
    fp_add(pp->x, p->x, p->x);
    fp_add(pp->x, pp->x, p->x);
    fp_neg(pp->y, p->y);
    fp_set_dig(pp->z, 1);
    pp->coord = EC_AFFIN;
#endif
    fp24_zero(l);
    len = bn_bits(a) + 1;
    bn_rec_naf(s, &len, a, 2);
    pp_dbl_k24(r, t, t, pp);
    if (s[len - 2] > 0) { pp_add_k24(l, t, q, p); fp24_mul_dxs(r, r, l); }
    if (s[len - 2] < 0) { pp_add_k24(l, t, nq, p); fp24_mul_dxs(r, r, l); }
    for (int i = (int)len - 3; i >= 0; i--) {
        fp24_sqr(r, r);
        pp_dbl_k24(l, t, t, pp);
        fp24_mul_dxs(r, r, l);
        if (s[i] > 0) { pp_add_k24(l, t, q, p); fp24_mul_dxs(r, r, l); }
        if (s[i] < 0) { pp_add_k24(l, t, nq, p); fp24_mul_dxs(r, r, l); }
    }
    if (bn_sign(a) == RLC_NEG) fp24_inv_cyc(r, r);
done:
    fp24_free(l); ep_free(p); ep_free(pp); ep4_free(q); ep4_free(nq); ep4_free(t); bn_free(a);
}

// --- points off the subgroups (for cofactor clearing) -----------------------------

//! First x >= derive_fp(label, idx) (stepping by 1) on E, y = RELIC's fp_srt root.
static void g1_any_point(ep_t p, const char* label, uint32_t idx)
{
    fp_t x, y2;
    fp_new(x); fp_new(y2);
    derive_fp(x, label, idx);
    for (;;) {
        ep_rhs(y2, x);
        if (fp_srt(p->y, y2)) break;
        fp_add_dig(x, x, 1);
    }
    fp_copy(p->x, x);
    fp_set_dig(p->z, 1);
    p->coord = EC_AFFIN;
    fp_free(x); fp_free(y2);
}

//! First x = x0 + k (k = 0,1,... added to the coefficient a0) on E', y = fp4_srt.
static void g2_any_point(ep4_t p, const char* label, uint32_t idx)
{
    fp4_t x, y2;
    fp4_new(x); fp4_new(y2);
    derive_fp4(x, label, idx);
    for (;;) {
        ep4_rhs(y2, x);
        if (fp4_srt(p->y, y2)) break;
        fp_add_dig(x[0][0], x[0][0], 1);
    }
    fp4_copy(p->x, x);
    fp4_set_dig(p->z, 1);
    p->coord = EC_AFFIN;
    fp4_free(x); fp4_free(y2);
}

// --- sections ---------------------------------------------------------------------

static void sep(int* first)
{
    if (!*first) printf(",\n");
    *first = 0;
}

static void section_constants(void)
{
    bn_t x, h1, h2;
    ep_t g1;
    ep4_t g2;
    bn_new(x); bn_new(h1); bn_new(h2); ep_new(g1); ep4_new(g2);
    fp_prime_get_par(x);
    ep_curve_get_cof(h1);
    ep4_curve_get_cof(h2);
    ep_curve_get_gen(g1);
    ep4_curve_get_gen(g2);

    printf("\"constants\":{\n");
    printf("\"p\":"); put_bn(g_p); printf(",\n");
    printf("\"r\":"); put_bn(g_r); printf(",\n");
    printf("\"z\":"); put_bn(x); printf(",\n");
    printf("\"h1\":"); put_bn(h1); printf(",\n");
    printf("\"h2\":"); put_bn(h2); printf(",\n");
    printf("\"fp_qnr\":%d,\n", fp_prime_get_qnr());
    printf("\"p_mod_8\":%d,\n", (int)fp_prime_get_mod8());
    printf("\"g1_a\":"); put_fp(ep_curve_get_a()); printf(",\n");
    printf("\"g1_b\":"); put_fp(ep_curve_get_b()); printf(",\n");
    printf("\"g2_a\":"); put_fp4(ep4_curve_get_a()); printf(",\n");
    printf("\"g2_b\":"); put_fp4(ep4_curve_get_b()); printf(",\n");
    printf("\"twist_type\":\"%s\",\n", ep4_curve_is_twist() == RLC_EP_MTYPE ? "M" : "D");
    printf("\"g1_gen\":"); put_g1(g1); printf(",\n");
    printf("\"g2_gen\":"); put_g2(g2); printf(",\n");
    // Constants of RELIC's ep4_frb (psi): psi(x, y) = (frb(x)*c0, frb(y)*c1).
    printf("\"ep4_frb_c0\":"); put_fp4(core_get()->ep4_frb[0]); printf(",\n");
    printf("\"ep4_frb_c1\":"); put_fp4(core_get()->ep4_frb[1]); printf(",\n");
    printf("\"g1_map_svdw_z\":"); put_fp(core_get()->ep_map_u); printf("\n");
    printf("}");
    bn_free(x); bn_free(h1); bn_free(h2); ep_free(g1); ep4_free(g2);
}

static void section_fp(void)
{
    fp_t a, b, c;
    fp_new(a); fp_new(b); fp_new(c);
    printf("\"fp\":[\n");
    int first = 1;
    for (uint32_t i = 0; i < 6; ++i) {
        sep(&first);
        derive_fp(a, "fp.a", i);
        derive_fp(b, "fp.b", i);
        if (i == 0) fp_zero(a); // sqrt(0) = 0, a + b = b
        printf("{\"a\":"); put_fp(a); printf(",\"b\":"); put_fp(b);
        fp_add(c, a, b); printf(",\"add\":"); put_fp(c);
        fp_sub(c, a, b); printf(",\"sub\":"); put_fp(c);
        fp_mul(c, a, b); printf(",\"mul\":"); put_fp(c);
        fp_inv(c, b); printf(",\"inv_b\":"); put_fp(c);
        printf(",\"is_square_a\":%s", fp_is_sqr(a) ? "true" : "false");
        if (fp_srt(c, a)) { printf(",\"sqrt_a\":"); put_fp(c); } else printf(",\"sqrt_a\":null");
        printf("}");
    }
    printf("\n]");
    fp_free(a); fp_free(b); fp_free(c);
}

static void section_fp4(void)
{
    fp4_t a, b, c;
    fp4_new(a); fp4_new(b); fp4_new(c);
    printf("\"fp4\":[\n");
    int first = 1;
    for (uint32_t i = 0; i < 6; ++i) {
        sep(&first);
        derive_fp4(a, "fp4.a", i);
        derive_fp4(b, "fp4.b", i);
        if (i == 1) fp4_sqr(a, b); // guarantee a square
        printf("{\"a\":"); put_fp4(a); printf(",\"b\":"); put_fp4(b);
        fp4_mul(c, a, b); printf(",\"mul\":"); put_fp4(c);
        fp4_sqr(c, a); printf(",\"sqr_a\":"); put_fp4(c);
        fp4_inv(c, b); printf(",\"inv_b\":"); put_fp4(c);
        fp4_frb(c, a, 1); printf(",\"frob1_a\":"); put_fp4(c);
        printf(",\"is_square_a\":%s", fp4_is_sqr(a) ? "true" : "false");
        if (fp4_srt(c, a)) { printf(",\"sqrt_a\":"); put_fp4(c); } else printf(",\"sqrt_a\":null");
        printf("}");
    }
    printf("\n]");
    fp4_free(a); fp4_free(b); fp4_free(c);
}

static void section_fp24(void)
{
    fp24_t a, b, c;
    fp24_new(a); fp24_new(b); fp24_new(c);
    printf("\"fp24\":[\n");
    int first = 1;
    for (uint32_t i = 0; i < 3; ++i) {
        sep(&first);
        derive_fp24(a, "fp24.a", i);
        derive_fp24(b, "fp24.b", i);
        printf("{\"a\":"); put_fp24(a); printf(",\n\"b\":"); put_fp24(b);
        fp24_mul(c, a, b); printf(",\n\"mul\":"); put_fp24(c);
        fp24_sqr(c, a); printf(",\n\"sqr_a\":"); put_fp24(c);
        fp24_inv(c, a); printf(",\n\"inv_a\":"); put_fp24(c);
        fp24_frb(c, a, 1); printf(",\n\"frob1_a\":"); put_fp24(c);
        fp24_inv_cyc(c, a); printf(",\n\"conj_a\":"); put_fp24(c);
        printf("}");
    }
    printf("\n]");
    fp24_free(a); fp24_free(b); fp24_free(c);
}

//! The scalars of the scalar-multiplication vectors: edge cases, then PRNG.
static int scalar_list(bn_t* k, const char* label)
{
    int n = 0;
    bn_zero(k[n++]);
    bn_set_dig(k[n++], 1);
    bn_set_dig(k[n++], 2);
    bn_set_dig(k[n++], 3);
    bn_sub_dig(k[n], g_r, 1); n++;
    bn_sub_dig(k[n], g_r, 2); n++;
    bn_copy(k[n++], g_r);           // r * G = O
    bn_add_dig(k[n], g_r, 5); n++;  // not reduced: (r + 5) G = 5 G
    fp_prime_get_par(k[n]); bn_neg(k[n], k[n]); n++;  // |z|
    for (uint32_t i = 0; i < 5; ++i) derive(k[n++], label, i, g_r);
    return n;
}

static void section_g1(void)
{
    bn_t k[16];
    ep_t g, p, q, s;
    ep_new(g); ep_new(p); ep_new(q); ep_new(s);
    for (int i = 0; i < 16; ++i) bn_new(k[i]);
    ep_curve_get_gen(g);

    printf("\"g1_mul\":[\n");
    int first = 1;
    const int n = scalar_list(k, "g1.k");
    for (int i = 0; i < n; ++i) {
        sep(&first);
        ep_mul_basic(p, g, k[i]);
        printf("{\"k\":"); put_bn(k[i]); printf(",\"kG\":"); put_g1(p); printf("}");
    }
    printf("\n],\n\"g1_add\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 5; ++i) {
        bn_t a, b;
        bn_new(a); bn_new(b);
        derive(a, "g1.add.a", i, g_r);
        derive(b, "g1.add.b", i, g_r);
        ep_mul_basic(p, g, a);
        switch (i) {
            case 0: ep_copy(q, p); break;          // doubling through add
            case 1: ep_neg(q, p); break;           // P + (-P) = O
            case 2: ep_set_infty(q); break;        // P + O = P
            default: ep_mul_basic(q, g, b); break;
        }
        ep_add(s, p, q);
        sep(&first);
        printf("{\"P\":"); put_g1(p); printf(",\"Q\":"); put_g1(q); printf(",\"P+Q\":"); put_g1(s); printf("}");
        bn_free(a); bn_free(b);
    }
    printf("\n],\n\"g1_clear_cofactor\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 3; ++i) {
        g1_any_point(p, "g1.any", i);
        ep_mul_cof(s, p);
        sep(&first);
        printf("{\"P\":"); put_g1(p); printf(",\"relic_ep_mul_cof\":"); put_g1(s); printf("}");
    }
    printf("\n]");
    ep_free(g); ep_free(p); ep_free(q); ep_free(s);
    for (int i = 0; i < 16; ++i) bn_free(k[i]);
}

static void section_g2(void)
{
    bn_t k[16];
    ep4_t g, p, q, s;
    ep4_new(g); ep4_new(p); ep4_new(q); ep4_new(s);
    for (int i = 0; i < 16; ++i) bn_new(k[i]);
    ep4_curve_get_gen(g);

    printf("\"g2_mul\":[\n");
    int first = 1;
    const int n = scalar_list(k, "g2.k");
    for (int i = 0; i < n; ++i) {
        sep(&first);
        ep4_mul_basic(p, g, k[i]);
        printf("{\"k\":"); put_bn(k[i]); printf(",\"kG\":"); put_g2(p); printf("}");
    }
    printf("\n],\n\"g2_add\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 5; ++i) {
        bn_t a, b;
        bn_new(a); bn_new(b);
        derive(a, "g2.add.a", i, g_r);
        derive(b, "g2.add.b", i, g_r);
        ep4_mul_basic(p, g, a);
        switch (i) {
            case 0: ep4_copy(q, p); break;
            case 1: ep4_neg(q, p); break;
            case 2: ep4_set_infty(q); break;
            default: ep4_mul_basic(q, g, b); break;
        }
        ep4_add(s, p, q);
        sep(&first);
        printf("{\"P\":"); put_g2(p); printf(",\"Q\":"); put_g2(q); printf(",\"P+Q\":"); put_g2(s); printf("}");
        bn_free(a); bn_free(b);
    }
    printf("\n],\n\"g2_psi\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 2; ++i) {
        g2_any_point(p, "g2.psi", i);
        ep4_frb(s, p, 1);
        sep(&first);
        printf("{\"P\":"); put_g2(p); printf(",\"relic_ep4_frb_1\":"); put_g2(s); printf("}");
    }
    printf("\n],\n\"g2_clear_cofactor\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 3; ++i) {
        g2_any_point(p, "g2.any", i);
        ep4_mul_cof(s, p);
        sep(&first);
        printf("{\"P\":"); put_g2(p); printf(",\"relic_ep4_mul_cof\":"); put_g2(s); printf("}");
    }
    printf("\n]");
    ep4_free(g); ep4_free(p); ep4_free(q); ep4_free(s);
    for (int i = 0; i < 16; ++i) bn_free(k[i]);
}

static void section_pairing(void)
{
    ep_t g1, p;
    ep4_t g2, q;
    fp24_t e, f, fe;
    bn_t a, b;
    ep_new(g1); ep_new(p); ep4_new(g2); ep4_new(q); fp24_new(e); fp24_new(f); fp24_new(fe);
    bn_new(a); bn_new(b);
    ep_curve_get_gen(g1);
    ep4_curve_get_gen(g2);

    printf("\"pairing\":[\n");
    int first = 1;
    for (uint32_t i = 0; i < 7; ++i) {
        switch (i) {
            case 0: bn_set_dig(a, 1); bn_set_dig(b, 1); break;
            case 1: bn_set_dig(a, 2); bn_set_dig(b, 1); break;
            case 2: bn_set_dig(a, 1); bn_set_dig(b, 2); break;
            case 3: bn_sub_dig(a, g_r, 1); bn_set_dig(b, 1); break;
            default:
                derive(a, "pairing.a", i, g_r);
                derive(b, "pairing.b", i, g_r);
                break;
        }
        ep_mul_basic(p, g1, a);
        ep4_mul_basic(q, g2, b);
        pp_map_oatep_k24(e, p, q);
        relic_miller_k24(f, p, q);
        pp_exp_k24(fe, f);
        if (fp24_cmp(fe, e) != RLC_EQ) {
            fprintf(stderr, "replayed Miller loop disagrees with pp_map_oatep_k24\n");
            exit(1);
        }
        sep(&first);
        printf("{\"a\":"); put_bn(a); printf(",\"b\":"); put_bn(b);
        printf(",\"P\":"); put_g1(p); printf(",\"Q\":"); put_g2(q);
        printf(",\n\"miller_loop\":"); put_fp24(f);
        printf(",\n\"e\":"); put_fp24(e);
        printf("}");
    }
    printf("\n],\n\"final_exp\":[\n");
    first = 1;
    for (uint32_t i = 0; i < 3; ++i) {
        derive_fp24(f, "final_exp.f", i);
        pp_exp_k24(fe, f);
        sep(&first);
        printf("{\"f\":"); put_fp24(f); printf(",\n\"pp_exp_k24\":"); put_fp24(fe); printf("}");
    }
    printf("\n]");
    ep_free(g1); ep_free(p); ep4_free(g2); ep4_free(q); fp24_free(e); fp24_free(f); fp24_free(fe);
    bn_free(a); bn_free(b);
}

static const char* const MSGS[] = {"", "abc", "abcdef0123456789", NULL, NULL};

static void fill_msgs(const char** m, size_t* lens, char* q128, char* a512)
{
    memcpy(q128, "q128_", 5);
    memset(q128 + 5, 'q', 128);
    q128[133] = 0;
    memcpy(a512, "a512_", 5);
    memset(a512 + 5, 'a', 512);
    a512[517] = 0;
    for (int i = 0; i < 3; ++i) m[i] = MSGS[i];
    m[3] = q128;
    m[4] = a512;
    for (int i = 0; i < 5; ++i) lens[i] = strlen(m[i]);
}

static void section_maps(void)
{
    static const char* const DST_G1 = "QUUX-V01-CS02-with-BLS24509G1_XMD:SHA-256_SVDW_RO_";
    char q128[134], a512[518];
    const char* m[5];
    size_t lens[5];
    ep_t p;
    ep4_t q;
    ep_new(p); ep4_new(q);
    fill_msgs(m, lens, q128, a512);

    printf("\"relic_map\":{\n");
    printf("\"note\":\"Informational. g1_map is RELIC's default ep_map (EP_MAP=SWIFT: SwiftEC with RELIC's own DST); g2_map is ep4_map (RELIC's non-RFC a=0 map). Neither is the RFC 9380 suite of bls24_kat_h2c.json. ep_map_dst is RELIC's RFC 9380-style hash to G1 (expand_message_xmd SHA-256, L=88, SvdW with Z = 2, h_eff = 1 - z) and is compared against bls24_ref.py, where it equals the RFC 9380 hash_to_G1 for this DST.\",\n");
    printf("\"ep_map_dst_dst\":\"%s\",\n", DST_G1);
    const char* const names[3] = {"g1_map", "g2_map", "ep_map_dst"};
    for (int s = 0; s < 3; ++s) {
        printf("\"%s\":[\n", names[s]);
        int first = 1;
        for (int i = 0; i < 5; ++i) {
            sep(&first);
            printf("{\"msg\":\"%s\",", m[i]);
            if (s == 0) {
                g1_map(p, (const uint8_t*)m[i], lens[i]);
                printf("\"P\":"); put_g1(p);
            } else if (s == 1) {
                g2_map(q, (const uint8_t*)m[i], lens[i]);
                printf("\"P\":"); put_g2(q);
            } else {
                ep_map_dst(p, (const uint8_t*)m[i], lens[i], (const uint8_t*)DST_G1, strlen(DST_G1));
                printf("\"P\":"); put_g1(p);
            }
            printf("}");
        }
        printf("\n]%s\n", s < 2 ? "," : "");
    }
    printf("}");
    ep_free(p); ep4_free(q);
}

int main(void)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK) {
        fprintf(stderr, "RELIC init failed\n");
        return 3;
    }
    if (ep_param_get() != B24_P509) {
        fprintf(stderr, "this build is not B24_P509\n");
        return 3;
    }
    bn_new(g_p); bn_new(g_r);
    {
        const dig_t* pd = fp_prime_get();
        bn_read_raw(g_p, pd, RLC_FP_DIGS);
    }
    ep_curve_get_ord(g_r);

    printf("{\n");
    printf("\"description\":\"BLS24-509 known-answer vectors from RELIC (B24_P509). Generated by contrib/curve-eval/relic_kat.c; regenerate with contrib/curve-eval/gen_bls24_kats.sh. Cross-checked by contrib/curve-eval/bls24_ref.py.\",\n");
    printf("\"relic_commit\":\"534a9a6472c26b19a594126f988ac25d69ad30d9\",\n");
    printf("\"encoding\":{\n");
    printf("\"integers\":\"minimal lower-case big-endian hex, '-' prefix if negative\",\n");
    printf("\"fp\":\"64-byte big-endian hex, canonical residue (not Montgomery)\",\n");
    printf("\"fp2\":\"Fp2 = Fp[i]/(i^2 + 1) (p = 3 mod 8, RELIC FP_QNRES): [c0, c1] = c0 + c1*i\",\n");
    printf("\"fp4\":\"Fp4 = Fp2[s]/(s^2 - (1 + i)): [a0, a1, b0, b1] = (a0 + a1*i) + (b0 + b1*i)*s, i.e. RELIC a[0][0], a[0][1], a[1][0], a[1][1]\",\n");
    printf("\"fp8\":\"Fp8 = Fp4[v]/(v^2 - s)\",\n");
    printf("\"fp24\":\"Fp24 = Fp8[t]/(t^3 - v). 24 Fp coefficients in RELIC's memory order a[i][j][k][l] (i<3: power of t, j<2: power of v, k<2: power of s, l<2: power of i); flat index n = 8i + 4j + 2k + l is the coefficient of t^i v^j s^k i^l = t^(i + 3j + 6k) i^l. Equivalently Fp24 = Fp2[t]/(t^12 - (1 + i)) with the coefficient of t^e (e = i + 3j + 6k) at flat indices n, n+1 (c0, c1).\",\n");
    printf("\"g1\":\"affine {x, y} over Fp, or \\\"infinity\\\"; E: y^2 = x^3 + 1\",\n");
    printf("\"g2\":\"affine {x, y} over Fp4, or \\\"infinity\\\"; E': y^2 = x^3 + b', b' = 1/s (D-type sextic twist; untwist (x, y) -> (x t^2, y t^3) with t^6 = s)\",\n");
    printf("\"pairing\":\"e = pp_map_oatep_k24(P, Q) = FE(f_{z,Q}(P)), with FE = RELIC pp_exp_k24 (Hayashida-Hayasaka-Teruya, ePrint 2020/875) whose exponent is 3 * (p^24 - 1)/r: RELIC's pairing is the cube of the textbook optimal ate pairing f_{z,Q}(P)^((p^24-1)/r). miller_loop is RELIC's f_{z,Q}(P) (projective lines, P prepared as (3x, -y), conjugated for z < 0); it only agrees with another implementation's Miller loop after final exponentiation.\",\n");
    printf("\"prng\":\"derive(label, idx, m) = int.from_bytes(H(0) || H(1) || H(2), 'big') mod m, H(b) = SHA-256('%s' || 0x00 || label || 0x00 || be32(idx) || u8(b)). Fp4 coefficient c (flat order) uses label + '.' + str(c); Fp24 coefficient n uses label + '.' + str(n).\"\n", KAT_DOMAIN);
    printf("},\n");
    section_constants(); printf(",\n");
    section_fp(); printf(",\n");
    section_fp4(); printf(",\n");
    section_fp24(); printf(",\n");
    section_g1(); printf(",\n");
    section_g2(); printf(",\n");
    section_pairing(); printf(",\n");
    section_maps(); printf("\n");
    printf("}\n");

    bn_free(g_p); bn_free(g_r);
    core_clean();
    return 0;
}
