// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Constant-time checks for the bls24 library, in the style of
// libsecp256k1's ctime_tests.
//
// Secret inputs are marked as uninitialised memory. Under valgrind memcheck
// (built with valgrind/memcheck.h available) or MemorySanitizer, any branch
// or memory index that depends on them is reported as a use of
// uninitialised data. Results are declassified before they are compared.
//
//   cmake -B build -DBLS24_CTIME_TESTS=ON && cmake --build build --target bls24_ctime_tests
//   valgrind --error-exitcode=42 build/bin/bls24_ctime_tests
//
// Without valgrind (e.g. macOS arm64) the binary still runs, but only as a
// smoke test; it says so and exits 0. Valgrind runs need Linux.
//
// `bls24_ctime_tests --dudect [samples]` instead runs a dudect-style timing
// test (Welch's t between a fixed and a random secret class); it works
// anywhere but is statistical and noisy on a loaded machine.

#include <bls24/bls24.h>
#include <blsct/arith/bls24/bls24.h>
#include <blsct/building_block/lazy_points.h>
#include <util/translation.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <vector>

#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define CT_SECRET(p, n) __msan_allocated_memory((p), (n))
#define CT_PUBLIC(p, n) __msan_unpoison((p), (n))
#define CT_RUNNING() 1
#define CT_TOOL "MemorySanitizer"
#endif
#endif
#if !defined(CT_SECRET) && defined(BLS24_CTIME_VALGRIND)
#include <valgrind/memcheck.h>
#define CT_SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define CT_PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#define CT_RUNNING() RUNNING_ON_VALGRIND
#define CT_TOOL "valgrind"
#endif
#if !defined(CT_SECRET)
#define CT_SECRET(p, n) ((void)(p), (void)(n))
#define CT_PUBLIC(p, n) ((void)(p), (void)(n))
#define CT_RUNNING() 0
#define CT_TOOL "none"
#endif

// navio_util references the translation hook that executables define; this
// binary has nothing to translate (needed to link on Linux). The extern
// declaration from util/translation.h gives this const object external
// linkage; without it the definition is internal and the link fails.
const std::function<std::string(const char*)> G_TRANSLATION_FUN{nullptr};

using namespace bls24;

namespace {

template <class T>
void secret(T& v) { CT_SECRET(&v, sizeof(v)); }
template <class T>
void declassify(T& v) { CT_PUBLIC(&v, sizeof(v)); }

int g_failures = 0;
void check(bool ok, const char* what)
{
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

template <class F>
F rand_field(std::mt19937_64& rng)
{
    std::array<uint8_t, F::kBytes + 32> b;
    for (auto& x : b) x = (uint8_t)rng();
    return F::from_bytes_wide(b.data(), b.size());
}

// ---- memcheck mode ---------------------------------------------------------

template <class F>
void field_ops(std::mt19937_64& rng, const char* name)
{
    F a = rand_field<F>(rng), b = rand_field<F>(rng);
    const F a0 = a, b0 = b;
    secret(a);
    secret(b);
    F r[9] = {a + b, a - b, -a, a * b, a.sqr(), a.dbl(), a.half(), a.inv(), F::select(true, a, b)};
    F c = a;
    c.cmov(b, true);
    uint8_t enc[F::kBytes];
    a.to_bytes(enc);
    F dec;
    const bool dec_ok = dec.from_bytes(enc);
    const bool z = a.is_zero();
    const bool eq = a == b;
    for (auto& x : r) declassify(x);
    declassify(c);
    declassify(dec);
    bool flags[3] = {dec_ok, z, eq};
    declassify(flags);
    check(r[3] == a0 * b0 && r[7] * a0 == F::one() && c == b0 && flags[0] && dec == a0 && !flags[1] && !flags[2], name);
}

void tower_ops(std::mt19937_64& rng)
{
    Fp4 a{{rand_field<Fp>(rng), rand_field<Fp>(rng)}, {rand_field<Fp>(rng), rand_field<Fp>(rng)}};
    const Fp4 a0 = a;
    secret(a);
    Fp4 r[3] = {a * a0, a.sqr(), a.inv()};
    for (auto& x : r) declassify(x);
    check(r[0] == a0.sqr() && r[2] * a0 == Fp4::one(), "fp4 mul/sqr/inv");
}

void scalar_mul(std::mt19937_64& rng)
{
    Fr k = rand_field<Fr>(rng);
    const Fr k0 = k;
    secret(k);
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    std::array<uint64_t, 4> a, b;
    std::array<uint64_t, 8> d;
    g1_glv_split(k, a, b);
    g2_gls_digits(k, d);
    G1 P = g1.mul(k), Pg = g1.mul_generic(k);
    G2 Q = g2.mul(k), Qg = g2.mul_generic(k);
    declassify(P);
    declassify(Pg);
    declassify(Q);
    declassify(Qg);
    check(P == g1.mul_vartime(k0) && P == Pg, "g1 mul");
    check(Q == g2.mul_vartime(k0) && Q == Qg, "g2 mul");
}

//! The prover's multi-exponentiations: public generators, secret scalars
//! (amount bits, blinders). g1_msm_ct must not branch on or index by them.
void msm(std::mt19937_64& rng)
{
    constexpr size_t n = 9;
    std::vector<G1> ps;
    std::vector<Fr> ks, ks0;
    const G1 g1 = G1::generator();
    for (size_t i = 0; i < n; ++i) {
        ps.push_back(g1.mul_vartime(rand_field<Fr>(rng)));
        // amount bits and their complements (0, 1, -1) next to full blinders
        const Fr k = i % 3 == 0 ? Fr::zero() : i % 3 == 1 ? Fr::one() : rand_field<Fr>(rng);
        ks.push_back(k);
        ks0.push_back(k);
    }
    ks[n - 1] = -Fr::one();
    ks0[n - 1] = ks[n - 1];
    for (auto& k : ks) secret(k);
    auto R = g1_msm_ct(ps, ks);
    declassify(R);
    check(R.has_value() && *R == *g1_msm_vartime(ps, ks0), "g1 msm ct");

    // The same sum the way the prover takes it, through the arith backend.
    LazyPoints<Bls24> terms;
    for (size_t i = 0; i < n; ++i)
        terms.Add(Bls24G1Point(ps[i]), Bls24Scalar(ks[i]));
    Bls24G1Point sum = terms.Sum();
    declassify(sum);
    check(sum == Bls24G1Point(*g1_msm_vartime(ps, ks0)), "LazyPoints<Bls24>::Sum");
}

void signatures(std::mt19937_64& rng)
{
    std::array<uint8_t, 32> ikm;
    for (auto& x : ikm) x = (uint8_t)rng();
    secret(ikm);
    auto sk = sig::KeyGen(ikm);
    declassify(sk); // the optional's flag (KeyGen declassifies its own retry test)
    check(sk.has_value(), "keygen");
    if (!sk) return;
    const uint8_t msg[3] = {'a', 'b', 'c'};
    sig::PublicKey pk = sig::SkToPk(*sk);
    sig::Signature s = sig::Sign(*sk, msg);
    sig::Signature pop = sig::PopProve(*sk);
    declassify(pk);
    declassify(s);
    declassify(pop);
    check(sig::Verify(pk, msg, s), "sign/verify");
    check(sig::PopVerify(pk, pop), "pop");
}

int run_memcheck()
{
    std::mt19937_64 rng(0x5eed);
    // Which Fp multiplication this run checks: the inline assembly or the
    // portable C++ (valgrind's emulated CPUID decides on x86-64).
    std::printf("bls24_ctime_tests: Fp assembly %s\n", Fp::asm_enabled() ? "enabled" : "disabled");
    if (!CT_RUNNING()) {
        std::printf("bls24_ctime_tests: no checker active (tool: %s); smoke run only. "
                    "Run under valgrind on Linux for the constant-time check.\n",
                    CT_TOOL);
    }
    for (int i = 0; i < 4; ++i) {
        field_ops<Fp>(rng, "fp ops");
        field_ops<Fr>(rng, "fr ops");
        tower_ops(rng);
    }
    scalar_mul(rng);
    msm(rng);
    signatures(rng);
    std::printf("bls24_ctime_tests (%s): %s\n", CT_TOOL, g_failures ? "FAILED" : "ok");
    return g_failures ? 1 : 0;
}

// ---- dudect mode -------------------------------------------------------------

struct Welch {
    double n[2] = {0, 0}, mean[2] = {0, 0}, m2[2] = {0, 0};
    void add(int cls, double x)
    {
        n[cls] += 1;
        const double d = x - mean[cls];
        mean[cls] += d / n[cls];
        m2[cls] += d * (x - mean[cls]);
    }
    double t() const
    {
        const double v0 = m2[0] / (n[0] - 1), v1 = m2[1] / (n[1] - 1);
        return (mean[0] - mean[1]) / std::sqrt(v0 / n[0] + v1 / n[1]);
    }
};

//! Measures op(input) for inputs drawn from class 0 (fixed) or class 1
//! (random), interleaved randomly; drops the slowest 10% (interrupts) and
//! reports |t|. dudect's rule of thumb: |t| > 4.5 suggests a leak.
template <class In, class Op>
double dudect(size_t samples, const In& fixed, std::mt19937_64& rng, In (*gen)(std::mt19937_64&), Op op)
{
    std::vector<In> in(samples);
    std::vector<int> cls(samples);
    for (size_t i = 0; i < samples; ++i) {
        cls[i] = (int)(rng() & 1);
        in[i] = cls[i] ? gen(rng) : fixed;
    }
    std::vector<double> t(samples);
    for (size_t i = 0; i < samples; ++i) {
        const auto s = std::chrono::steady_clock::now();
        op(in[i]);
        t[i] = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - s).count();
    }
    std::vector<double> sorted = t;
    std::sort(sorted.begin(), sorted.end());
    const double cut = sorted[samples * 9 / 10];
    Welch w;
    for (size_t i = 0; i < samples; ++i)
        if (t[i] <= cut) w.add(cls[i], t[i]);
    return std::fabs(w.t());
}

volatile uint64_t g_sink;

int run_dudect(size_t samples)
{
    std::mt19937_64 rng(0xd0d0);
    const Fp fp_fixed = Fp::zero(), fp_other = rand_field<Fp>(rng);
    const Fr fr_fixed = Fr::zero();
    auto genfp = [](std::mt19937_64& r) { return rand_field<Fp>(r); };
    auto genfr = [](std::mt19937_64& r) { return rand_field<Fr>(r); };
    const G1 g1 = G1::generator();
    const G2 g2 = G2::generator();
    struct Row {
        const char* name;
        double t;
    };
    std::vector<Row> rows;
    rows.push_back({"fp mul", dudect<Fp>(samples * 20, fp_fixed, rng, +genfp, [&](const Fp& a) { g_sink = (a * fp_other).to_canonical()[0]; })});
    rows.push_back({"fp sqr", dudect<Fp>(samples * 20, fp_fixed, rng, +genfp, [&](const Fp& a) { g_sink = a.sqr().to_canonical()[0]; })});
    rows.push_back({"fp inv", dudect<Fp>(samples, fp_fixed, rng, +genfp, [&](const Fp& a) { g_sink = a.inv().to_canonical()[0]; })});
    rows.push_back({"fr mul", dudect<Fr>(samples * 20, fr_fixed, rng, +genfr, [&](const Fr& a) { g_sink = (a * a).to_canonical()[0]; })});
    rows.push_back({"fr inv", dudect<Fr>(samples, fr_fixed, rng, +genfr, [&](const Fr& a) { g_sink = a.inv().to_canonical()[0]; })});
    rows.push_back({"g1 mul", dudect<Fr>(samples / 4, fr_fixed, rng, +genfr, [&](const Fr& k) { g_sink = g1.mul(k).X.to_canonical()[0]; })});
    rows.push_back({"g2 mul", dudect<Fr>(samples / 20, fr_fixed, rng, +genfr, [&](const Fr& k) { g_sink = g2.mul(k).X.c0.c0.to_canonical()[0]; })});
    int leaks = 0;
    for (const auto& r : rows) {
        std::printf("%-8s |t| = %6.2f%s\n", r.name, r.t, r.t > 4.5 ? "  <-- possible leak" : "");
        leaks += r.t > 4.5;
    }
    return leaks ? 1 : 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc >= 2 && std::string(argv[1]) == "--dudect") {
        const size_t samples = argc >= 3 ? (size_t)std::strtoull(argv[2], nullptr, 10) : 2000;
        return run_dudect(samples);
    }
    return run_memcheck();
}
