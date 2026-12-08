// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Like-for-like micro-benchmarks of the group operations BLSCT is built on,
// across pairing-friendly curves, using one library (herumi/mcl) for all of
// them. The production node uses blst, which only implements BLS12-381; the
// point of this tool is the RATIO between curves on identical code, which
// doc/research/bls-curve-size-2026.md then applies to the blst baseline.
//
// Usage: curve_eval <bls12_381|bn462|bls12_461|bls12_575> [--quick]
// Output: one JSON object per line ({"curve":...,"op":...,"ns":...} or sizes).

#include <mcl/bn.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <vector>

using namespace mcl::bn;

namespace {

bool g_quick = false;
std::string g_curve;
std::mt19937_64 g_rng(0x6e617669u); // deterministic inputs; not used for any secret

void RandFr(Fr& x)
{
    uint8_t buf[64];
    for (auto& b : buf) b = static_cast<uint8_t>(g_rng());
    x.setHashOf(buf, sizeof(buf));
}

void RandG1(G1& P)
{
    uint8_t buf[32];
    for (auto& b : buf) b = static_cast<uint8_t>(g_rng());
    hashAndMapToG1(P, buf, sizeof(buf));
}

void RandG2(G2& Q)
{
    uint8_t buf[32];
    for (auto& b : buf) b = static_cast<uint8_t>(g_rng());
    hashAndMapToG2(Q, buf, sizeof(buf));
}

//! Median over `rounds` batches of `iters` calls, in ns per call.
double Measure(const std::function<void()>& fn, int iters)
{
    if (g_quick) iters = std::max(1, iters / 8);
    const int rounds = g_quick ? 3 : 9;
    fn(); // warm up
    std::vector<double> samples;
    for (int r = 0; r < rounds; ++r) {
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < iters; ++i) fn();
        const auto t1 = std::chrono::steady_clock::now();
        samples.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / iters);
    }
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

void Emit(const char* op, double ns, int n = 0)
{
    if (n > 0) {
        std::printf("{\"curve\":\"%s\",\"op\":\"%s\",\"n\":%d,\"ns\":%.0f}\n", g_curve.c_str(), op, n, ns);
    } else {
        std::printf("{\"curve\":\"%s\",\"op\":\"%s\",\"ns\":%.0f}\n", g_curve.c_str(), op, ns);
    }
    std::fflush(stdout);
}

// Defeat dead-code elimination of benchmark bodies.
volatile uint64_t g_sink;
template <typename T>
void Sink(const T& x) { g_sink = g_sink + x.isZero(); }

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <bls12_381|bn462|bls12_461|bls12_575> [--quick]\n", argv[0]);
        return 2;
    }
    g_curve = argv[1];
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--quick") == 0) g_quick = true;
    }

    mcl::CurveParam cp;
    if (g_curve == "bls12_381") {
        cp = mcl::BLS12_381;
    } else if (g_curve == "bn462") {
        cp = mcl::BN462;
    } else if (g_curve == "bls12_461") {
        cp = mcl::BLS12_461;
    } else if (g_curve == "bls12_575") {
        // Candidate generated for this study (doc/research/bls-curve-size-2026.md):
        // z = 2^96 + 2^70 + 2^69, p = 575 bits, r = 385 bits, so the cube root
        // of r stays at 128 bits. mcl derives everything else from z; tagging
        // it as one of mcl's BLS12 types selects the generic BLS12 code path
        // (no curve-specific tables are used for Fr wider than 256 bits).
        cp = mcl::CurveParam("0x1000000600000000000000000", 4, 1, true, MCL_BLS12_461);
    } else {
        std::fprintf(stderr, "unknown curve %s\n", g_curve.c_str());
        return 2;
    }
    try {
        initPairing(cp);
    } catch (const std::exception& e) {
        // Raised when this binary's MCL_FP_BIT is too small for the curve.
        std::fprintf(stderr, "initPairing(%s) failed: %s\n", g_curve.c_str(), e.what());
        return 3;
    }
    // A curve this tool generated itself gets no trust from mcl: check that
    // hashed points land in the order-r subgroups and that the pairing is
    // bilinear and non-degenerate before timing anything.
    {
        G1 P, R;
        G2 Q, S;
        RandG1(P);
        RandG2(Q);
        const mpz_class r = Fr::getOp().mp;
        G1::mulGeneric(R, P, r);
        G2::mulGeneric(S, Q, r);
        Fr a, b, ab;
        RandFr(a);
        RandFr(b);
        Fr::mul(ab, a, b);
        G1 aP;
        G2 bQ;
        G1::mul(aP, P, a);
        G2::mul(bQ, Q, b);
        Fp12 e1, e2, e3;
        pairing(e1, aP, bQ);
        pairing(e2, P, Q);
        Fp12::pow(e3, e2, ab);
        const bool ok = !P.isZero() && !Q.isZero() && R.isZero() && S.isZero() &&
                        P.isValid() && Q.isValid() && !e2.isOne() && e1 == e3;
        std::printf("{\"curve\":\"%s\",\"self_check\":%s}\n", g_curve.c_str(), ok ? "true" : "false");
        if (!ok) {
            std::fprintf(stderr, "%s: self-check failed\n", g_curve.c_str());
            return 4;
        }
    }
    // Sizes below are mcl's compressed encoding: one field element per G1
    // point plus flag bits, which is also BLSCT's encoding size.

    // --- element sizes -------------------------------------------------------
    {
        G1 P;
        G2 Q;
        Fr x;
        RandG1(P);
        RandG2(Q);
        RandFr(x);
        uint8_t buf[2048];
        const size_t g1 = P.serialize(buf, sizeof(buf));
        const size_t g2 = Q.serialize(buf, sizeof(buf));
        const size_t fr = x.serialize(buf, sizeof(buf));
        std::printf("{\"curve\":\"%s\",\"sizes\":{\"p_bits\":%zu,\"r_bits\":%zu,\"g1\":%zu,\"g2\":%zu,\"fr\":%zu,\"mcl_fp_bit\":%d}}\n",
                    g_curve.c_str(), Fp::getBitSize(), Fr::getBitSize(), g1, g2, fr, MCL_FP_BIT);
    }

    // --- scalar field ----------------------------------------------------------
    {
        Fr a, b;
        RandFr(a);
        RandFr(b);
        Emit("fr_mul", Measure([&] { Fr::mul(a, a, b); }, 200000));
        Emit("fr_inv", Measure([&] { Fr::inv(a, a); Sink(a); }, 20000));
    }

    // --- G1: keys, commitments, range proofs ----------------------------------
    G1 P;
    RandG1(P);
    Fr k;
    RandFr(k);
    Emit("g1_add", Measure([&] { G1::add(P, P, P); Sink(P); }, 100000));
    Emit("g1_mul", Measure([&] { G1::mul(P, P, k); Sink(P); }, 2000));
    {
        uint8_t msg[32] = {1};
        G1 H;
        Emit("g1_hash_to_curve", Measure([&] { msg[0]++; hashAndMapToG1(H, msg, sizeof(msg)); Sink(H); }, 2000));
    }
    {
        uint8_t buf[256];
        const size_t n = P.serialize(buf, sizeof(buf));
        G1 Q;
        // Deserialize with the subgroup check every consensus decode performs.
        verifyOrderG1(true);
        Emit("g1_deserialize_checked", Measure([&] { Q.deserialize(buf, n); Sink(Q); }, 2000));
        verifyOrderG1(false);
        Emit("g1_deserialize_unchecked", Measure([&] { Q.deserialize(buf, n); Sink(Q); }, 5000));
    }
    // Multi-scalar multiplication dominates Bulletproofs+ verification and
    // the PoPS set-membership proof.
    for (int n : {64, 256, 1024, 4096}) {
        std::vector<G1> ps(n);
        std::vector<Fr> xs(n);
        for (int i = 0; i < n; ++i) {
            RandG1(ps[i]);
            RandFr(xs[i]);
        }
        G1 R;
        const int iters = std::max(1, 20000 / n);
        Emit("g1_msm", Measure([&] { G1::mulVec(R, ps.data(), xs.data(), n); Sink(R); }, iters), n);
    }

    // --- G2 / pairings: BLS signatures ------------------------------------------
    G2 Q;
    RandG2(Q);
    Emit("g2_mul", Measure([&] { G2::mul(Q, Q, k); Sink(Q); }, 1000));
    {
        uint8_t msg[32] = {2};
        G2 H;
        Emit("g2_hash_to_curve", Measure([&] { msg[0]++; hashAndMapToG2(H, msg, sizeof(msg)); Sink(H); }, 1000));
    }
    {
        Fp12 e;
        Emit("pairing", Measure([&] { pairing(e, P, Q); g_sink = g_sink + e.isOne(); }, 300));
        Emit("miller_loop", Measure([&] { millerLoop(e, P, Q); g_sink = g_sink + e.isOne(); }, 300));
        Emit("final_exp", Measure([&] { finalExp(e, e); g_sink = g_sink + e.isOne(); }, 300));
    }
    // Aggregate verification of n signatures on distinct messages:
    // n+1 Miller loops sharing one final exponentiation.
    for (int n : {2, 16, 128}) {
        std::vector<G1> ps(n + 1);
        std::vector<G2> qs(n + 1);
        for (int i = 0; i <= n; ++i) {
            RandG1(ps[i]);
            RandG2(qs[i]);
        }
        Fp12 e;
        const int iters = std::max(1, 600 / n);
        Emit("aggregate_verify", Measure([&] {
            millerLoopVec(e, ps.data(), qs.data(), n + 1);
            finalExp(e, e);
            g_sink = g_sink + e.isOne();
        }, iters), n);
    }
    return 0;
}
