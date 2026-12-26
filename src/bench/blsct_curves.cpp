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
#include <blsct/set_mem_proof/set_mem_proof_prover.h>
#include <blsct/set_mem_proof/set_mem_proof_setup.h>
#include <bls24/bls24.h>
#include <blst.h>
#include <ctokens/tokenid.h>
#include <uint256.h>
#include <util/string.h>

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

//! M single-value proofs verified in one call (the block-connect shape).
template <typename T, size_t M>
void RangeProofBatchVerify(benchmark::Bench& bench)
{
    MaybeDisableFixedBase();
    const auto nonce = Nonce<T>();
    const TokenId token_id(uint256(uint64_t{42}));
    const std::vector<uint8_t> msg{'r', 'p'};
    bulletproofs_plus::RangeProofLogic<T> rpl;
    std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs;
    for (size_t i = 0; i < M; ++i) {
        proofs.emplace_back(rpl.Prove(Values<T>(1), nonce, msg, token_id), token_id);
    }
    bench.batch(M).unit("proof").run([&] {
        bool ok = rpl.Verify(proofs, /*threads=*/1);
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

//! AggregateVerify over N distinct (pk, msg) pairs.
template <typename T, size_t N>
void AggregateVerify(benchmark::Bench& bench)
{
    using Sig = blsct::CurveSignature<T>;
    std::vector<typename Sig::PublicKey> pks;
    std::vector<typename Sig::Message> msgs;
    std::vector<typename Sig::Signature> sigs;
    for (size_t i = 0; i < N; ++i) {
        const typename T::Scalar sk(static_cast<int64_t>(1000003 + 7919 * i));
        pks.push_back(Sig::SkToPk(sk));
        msgs.push_back({'a', 'g', 'g', static_cast<uint8_t>(i)});
        sigs.push_back(Sig::Sign(sk, msgs.back()));
    }
    const auto agg = *Sig::Aggregate(sigs);
    bench.unit("verify").run([&] {
        bool ok = Sig::AggregateVerify(pks, msgs, agg);
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

//! PoPS set-membership proof verification over N staked commitments.
template <typename T, size_t N>
void SetMemVerify(benchmark::Bench& bench)
{
    using Point = typename T::Point;
    using Scalar = typename T::Scalar;
    using Prover = SetMemProofProver<T>;
    const auto& setup = SetMemProofSetup<T>::Get();
    auto gen = setup.Gf().GetInstance(TokenId());
    const Scalar m(int64_t{1000});
    const Scalar f(int64_t{424242});
    const Point sigma = gen.G * m + gen.H * f;
    const Scalar eta(int64_t{99991});
    const blsct::Message eta_phi{1, 2, 3};
    Elements<Point> ys;
    ys.Add(sigma);
    for (size_t i = 1; i < N; ++i) {
        ys.Add(Point::MapToPoint("bench_curve_setmem_" + ToString(i), Endianness::Little));
    }
    const auto proof = Prover::Prove(setup, ys, sigma, m, f, eta, eta_phi);
    bench.unit("verify").run([&] {
        bool ok = Prover::Verify(setup, ys, eta, eta_phi, proof);
        assert(ok);
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

// Raw-library G2 multiplication and pairing, both curves (no BLSCT layer).
void G2MulBLS12(benchmark::Bench& bench)
{
    blst_p2 q;
    blst_p2_from_affine(&q, blst_p2_affine_generator());
    blst_scalar k;
    uint8_t kb[32];
    for (int i = 0; i < 32; ++i) kb[i] = (uint8_t)(i * 37 + 11);
    kb[0] &= 0x3f;
    blst_scalar_from_bendian(&k, kb);
    bench.unit("mul").run([&] { blst_p2_mult(&q, &q, k.b, 255); });
    ankerl::nanobench::doNotOptimizeAway(q);
}

void G2MulBLS24(benchmark::Bench& bench)
{
    std::vector<uint8_t> b(96);
    for (size_t i = 0; i < b.size(); ++i) b[i] = (uint8_t)(i * 37 + 11);
    const auto k = bls24::Fr::from_bytes_wide(b.data(), b.size());
    bls24::G2 q = bls24::G2::generator();
    bench.unit("mul").run([&] { q = q.mul(k); });
    ankerl::nanobench::doNotOptimizeAway(q);
}

void PairingBLS12(benchmark::Bench& bench)
{
    blst_fp12 f;
    bench.unit("pairing").run([&] {
        blst_miller_loop(&f, blst_p2_affine_generator(), blst_p1_affine_generator());
        blst_final_exp(&f, &f);
    });
    ankerl::nanobench::doNotOptimizeAway(f);
}

void PairingBLS24(benchmark::Bench& bench)
{
    const auto P = bls24::G1::generator();
    const auto Q = bls24::G2::generator();
    bench.unit("pairing").run([&] { ankerl::nanobench::doNotOptimizeAway(bls24::pairing(P, Q)); });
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

static void BLSCTCurveRangeProofBatchVerify8BLS12(benchmark::Bench& b) { RangeProofBatchVerify<Blst, 8>(b); }
static void BLSCTCurveRangeProofBatchVerify8BLS24(benchmark::Bench& b) { RangeProofBatchVerify<Bls24, 8>(b); }
static void BLSCTCurveAggVerify8BLS12(benchmark::Bench& b) { AggregateVerify<Blst, 8>(b); }
static void BLSCTCurveAggVerify8BLS24(benchmark::Bench& b) { AggregateVerify<Bls24, 8>(b); }
static void BLSCTCurveSetMemVerify64BLS12(benchmark::Bench& b) { SetMemVerify<Blst, 64>(b); }
static void BLSCTCurveSetMemVerify64BLS24(benchmark::Bench& b) { SetMemVerify<Bls24, 64>(b); }
static void BLSCTCurveG2MulBLS12(benchmark::Bench& b) { G2MulBLS12(b); }
static void BLSCTCurveG2MulBLS24(benchmark::Bench& b) { G2MulBLS24(b); }
static void BLSCTCurvePairingBLS12(benchmark::Bench& b) { PairingBLS12(b); }
static void BLSCTCurvePairingBLS24(benchmark::Bench& b) { PairingBLS24(b); }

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
BENCHMARK(BLSCTCurveRangeProofBatchVerify8BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveRangeProofBatchVerify8BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveAggVerify8BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveAggVerify8BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveSetMemVerify64BLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveSetMemVerify64BLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveG2MulBLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurveG2MulBLS24, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurvePairingBLS12, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTCurvePairingBLS24, benchmark::PriorityLevel::LOW);
