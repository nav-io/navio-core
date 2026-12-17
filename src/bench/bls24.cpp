// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Benchmarks of the BLS24-509 library (src/bls24). Not used by the node.

#include <bench/bench.h>
#include <bls24/bls24.h>
#include <util/check.h>

#include <cstdint>
#include <string>
#include <vector>

using namespace bls24;

namespace {
Fr bench_scalar(uint8_t seed)
{
    std::vector<uint8_t> b(96);
    for (size_t i = 0; i < b.size(); ++i) b[i] = (uint8_t)(seed * 131 + i * 17 + 1);
    return Fr::from_bytes_wide(b.data(), b.size());
}
} // namespace

static void BLS24FpMul(benchmark::Bench& bench)
{
    Fp a = Fp::from_u64(3), b = Fp::from_u64(0x123456789);
    bench.run([&] { a = a * b; });
    ankerl::nanobench::doNotOptimizeAway(a);
}

static void BLS24G1Mul(benchmark::Bench& bench)
{
    G1 P = G1::generator();
    const Fr k = bench_scalar(1);
    bench.run([&] { P = P.mul(k); });
}

static void BLS24G1MulVartime(benchmark::Bench& bench)
{
    G1 P = G1::generator();
    const Fr k = bench_scalar(2);
    bench.run([&] { P = P.mul_vartime(k); });
}

static void BLS24G2Mul(benchmark::Bench& bench)
{
    G2 Q = G2::generator();
    const Fr k = bench_scalar(3);
    bench.run([&] { Q = Q.mul(k); });
}

static void BLS24G2MulVartime(benchmark::Bench& bench)
{
    G2 Q = G2::generator();
    const Fr k = bench_scalar(4);
    bench.run([&] { Q = Q.mul_vartime(k); });
}

static void BLS24Pairing(benchmark::Bench& bench)
{
    const G1 P = G1::generator();
    const G2 Q = G2::generator();
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pairing(P, Q)); });
}

static void BLS24MillerLoop(benchmark::Bench& bench)
{
    const G1 P = G1::generator();
    const G2 Q = G2::generator();
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(miller_loop(std::span<const G1>(&P, 1), std::span<const G2>(&Q, 1))); });
}

static void BLS24FinalExp(benchmark::Bench& bench)
{
    const G1 P = G1::generator();
    const G2 Q = G2::generator();
    const Fp24 f = miller_loop(std::span<const G1>(&P, 1), std::span<const G2>(&Q, 1));
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(final_exponentiation(f)); });
}

static void BLS24HashToG2(benchmark::Bench& bench)
{
    std::string msg = "navio bench message 0";
    const std::string dst(sig::kDstSign);
    bench.run([&] {
        ++msg.back();
        ankerl::nanobench::doNotOptimizeAway(*hash_to_g2({(const uint8_t*)msg.data(), msg.size()}, {(const uint8_t*)dst.data(), dst.size()}));
    });
}

static void BLS24G1Decompress(benchmark::Bench& bench)
{
    uint8_t enc[64];
    Assert(g1_compress(enc, G1::generator().mul(bench_scalar(5))));
    bench.run([&] {
        G1 P;
        ankerl::nanobench::doNotOptimizeAway(g1_decompress(P, enc));
    });
}

static void BLS24G2Decompress(benchmark::Bench& bench)
{
    uint8_t enc[256];
    Assert(g2_compress(enc, G2::generator().mul(bench_scalar(6))));
    bench.run([&] {
        G2 Q;
        ankerl::nanobench::doNotOptimizeAway(g2_decompress(Q, enc));
    });
}

static void BLS24G1Msm64(benchmark::Bench& bench)
{
    std::vector<G1> ps;
    std::vector<Fr> ks;
    for (int i = 0; i < 64; ++i) {
        ps.push_back(G1::generator().mul(bench_scalar((uint8_t)i)));
        ks.push_back(bench_scalar((uint8_t)(i + 100)));
    }
    bench.batch(64).unit("point").run([&] { ankerl::nanobench::doNotOptimizeAway(*g1_msm_vartime(ps, ks)); });
}

static void BLS24Verify(benchmark::Bench& bench)
{
    std::vector<uint8_t> ikm(32, 9);
    const auto sk = *sig::KeyGen(ikm);
    const auto pk = sig::SkToPk(sk);
    const std::string msg = "navio";
    const auto s = sig::Sign(sk, {(const uint8_t*)msg.data(), msg.size()});
    bench.run([&] { ankerl::nanobench::doNotOptimizeAway(sig::Verify(pk, {(const uint8_t*)msg.data(), msg.size()}, s)); });
}

BENCHMARK(BLS24FpMul, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G1Mul, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G1MulVartime, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G2Mul, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G2MulVartime, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24Pairing, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24MillerLoop, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24FinalExp, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24HashToG2, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G1Decompress, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G2Decompress, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24G1Msm64, benchmark::PriorityLevel::LOW);
BENCHMARK(BLS24Verify, benchmark::PriorityLevel::LOW);
