// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// BLS12-381 (Blst) vs BLS24-509 (Bls24) on the same BLSCT code: the
// templated BP+ range proof and the curve-parametrised signature scheme.
// Names end in the curve so `-filter='BLSCTCurve.*'` lists them side by
// side. Range-proof verification runs with one thread on both backends.
//
// Blst's single-proof verify uses the fixed-base Gi/Hi tables by default
// (production setting; Bls24 has no tables). Set
// NAVIO_BENCH_NO_FIXED_BASE=1 to compare both on the generic MSM path.

#include <bench/bench.h>

#include <blsct/arith/bls24/bls24.h>
#include <blsct/arith/bls24/curve_signature.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/range_proof/bulletproofs_plus/fixed_base_cache.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/range_proof/common.h>
#include <ctokens/tokenid.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

void MaybeDisableFixedBase()
{
    static const bool once = [] {
        const char* v = std::getenv("NAVIO_BENCH_NO_FIXED_BASE");
        if (v && std::string{v} == "1") bulletproofs_plus::FixedBaseCache::SetEnabled(false);
        return true;
    }();
    (void)once;
}

template <typename T>
typename T::Point Nonce()
{
    static const std::string s{"bench-nonce"};
    return T::Point::HashAndMap(std::vector<uint8_t>{s.begin(), s.end()});
}

template <typename T>
Elements<typename T::Scalar> Values(size_t n)
{
    Elements<typename T::Scalar> vs;
    for (size_t i = 0; i < n; ++i) vs.Add(typename T::Scalar(static_cast<int64_t>(1000 + i)));
    return vs;
}

template <typename T, size_t N>
void RangeProofProve(benchmark::Bench& bench)
{
    MaybeDisableFixedBase();
    const auto nonce = Nonce<T>();
    const TokenId token_id(uint256(uint64_t{42}));
    const std::vector<uint8_t> msg{'r', 'p'};
    const auto vs = Values<T>(N);
    bulletproofs_plus::RangeProofLogic<T> rpl;
    bench.unit("prove").run([&] {
        auto p = rpl.Prove(vs, nonce, msg, token_id);
        ankerl::nanobench::doNotOptimizeAway(p);
    });
}

template <typename T, size_t N>
void RangeProofVerify(benchmark::Bench& bench)
{
    MaybeDisableFixedBase();
    const auto nonce = Nonce<T>();
    const TokenId token_id(uint256(uint64_t{42}));
    const std::vector<uint8_t> msg{'r', 'p'};
    bulletproofs_plus::RangeProofLogic<T> rpl;
    std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{
        bulletproofs_plus::RangeProofWithSeed<T>(rpl.Prove(Values<T>(N), nonce, msg, token_id), token_id)};
    bench.unit("verify").run([&] {
        bool ok = rpl.Verify(proofs, /*threads=*/1);
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

template <typename T>
void SignatureVerify(benchmark::Bench& bench)
{
    using Sig = blsct::CurveSignature<T>;
    const typename T::Scalar sk(int64_t{123456789});
    const auto pk = Sig::SkToPk(sk);
    const typename Sig::Message msg{'b', 'e', 'n', 'c', 'h'};
    const auto sig = Sig::Sign(sk, msg);
    bench.unit("verify").run([&] {
        bool ok = Sig::Verify(pk, msg, sig);
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

template <typename T>
void G1Mul(benchmark::Bench& bench)
{
    const auto p = T::Point::GetBasePoint() * T::Scalar::Rand();
    const auto k = T::Scalar::Rand();
    bench.unit("mul").run([&] {
        auto r = p * k;
        ankerl::nanobench::doNotOptimizeAway(r);
    });
}

} // namespace

static void BLSCTCurveRangeProofProve1BLS12(benchmark::Bench& b) { RangeProofProve<Blst, 1>(b); }
static void BLSCTCurveRangeProofProve1BLS24(benchmark::Bench& b) { RangeProofProve<Bls24, 1>(b); }
static void BLSCTCurveRangeProofProve8BLS12(benchmark::Bench& b) { RangeProofProve<Blst, 8>(b); }
static void BLSCTCurveRangeProofProve8BLS24(benchmark::Bench& b) { RangeProofProve<Bls24, 8>(b); }
static void BLSCTCurveRangeProofVerify1BLS12(benchmark::Bench& b) { RangeProofVerify<Blst, 1>(b); }
static void BLSCTCurveRangeProofVerify1BLS24(benchmark::Bench& b) { RangeProofVerify<Bls24, 1>(b); }
static void BLSCTCurveRangeProofVerify8BLS12(benchmark::Bench& b) { RangeProofVerify<Blst, 8>(b); }
static void BLSCTCurveRangeProofVerify8BLS24(benchmark::Bench& b) { RangeProofVerify<Bls24, 8>(b); }
static void BLSCTCurveSigVerifyBLS12(benchmark::Bench& b) { SignatureVerify<Blst>(b); }
static void BLSCTCurveSigVerifyBLS24(benchmark::Bench& b) { SignatureVerify<Bls24>(b); }
static void BLSCTCurveG1MulBLS12(benchmark::Bench& b) { G1Mul<Blst>(b); }
static void BLSCTCurveG1MulBLS24(benchmark::Bench& b) { G1Mul<Bls24>(b); }

BENCHMARK(BLSCTCurveRangeProofProve1BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofProve1BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofProve8BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofProve8BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofVerify1BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofVerify1BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofVerify8BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofVerify8BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveSigVerifyBLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveSigVerifyBLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveG1MulBLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveG1MulBLS24, benchmark::PriorityLevel::LOW);
