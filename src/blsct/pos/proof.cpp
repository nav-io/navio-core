// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/common.h>
#include <blsct/pos/proof.h>
#include <blsct/range_proof/generators.h>
#include <blsct/set_mem_proof/set_mem_proof_limits.h>
#include <util/string.h>

#include <chrono>
#include <limits>

using Arith = Blst;
using Point = Arith::Point;
using Scalar = Arith::Scalar;
using Points = Elements<Point>;
using Scalars = Elements<Scalar>;
using RangeProof = bulletproofs_plus::RangeProof<Arith>;
using RangeProver = bulletproofs_plus::RangeProofLogic<Arith>;
using SetProof = SetMemProof<Arith>;
using SetProver = SetMemProofProver<Arith>;

namespace {
bulletproofs_plus::RangeProofWithSeed<Arith> MakeKernelRangeProof(const RangeProof& range_proof, const uint64_t& min_value, const blsct::Message& eta_phi, const Point& phi)
{
    auto range_proof_with_value = range_proof;
    range_proof_with_value.Vs.Clear();
    range_proof_with_value.Vs.Add(phi);
    return bulletproofs_plus::RangeProofWithSeed<Arith>{range_proof_with_value, eta_phi, Scalar(min_value)};
}

// Refuse to prove against a set the verifier can never accept. The set
// membership proof is undefined for size 0 (`SetMemProofProver::Prove` can
// blow up deep inside `Elements::operator[]` with an opaque out-of-range
// exception, which once took the staker down via std::terminate on testnet),
// and for size 1 `Prove` builds a proof with no rounds that
// `SetMemProofProver::Verify` always rejects. Consensus likewise requires at
// least SET_MEM_PROOF_MIN_SET_SIZE commitments (ProofOfStakeLogic::Check,
// ConnectBlock), so this is a client-side precondition that surfaces a clear,
// recoverable error instead of a meaningless proof.
void RequireProvableSet(const Points& staked_commitments, const char* func)
{
    if (staked_commitments.Size() < SET_MEM_PROOF_MIN_SET_SIZE) {
        throw std::runtime_error(std::string(func) + ": staked_commitments must contain at least " + ToString(SET_MEM_PROOF_MIN_SET_SIZE) + " commitments");
    }
}
} // namespace

namespace blsct {
ProofOfStake::ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint256& kernel_hash, const unsigned int& next_target, bool transcript_v2)
{
    RequireProvableSet(staked_commitments, __func__);

    range_proof::GeneratorsFactory<Blst> gf;
    range_proof::Generators<Arith> gen = gf.GetInstance(TokenId());

    Point sigma = gen.G * m + gen.H * f;

    const auto& setup = SetMemProofSetup<Arith>::Get();

    setMemProof = SetProver::Prove(setup, staked_commitments, sigma, m, f, eta_fiat_shamir, eta_phi, transcript_v2);

    uint256 min_value = CalculateMinValue(kernel_hash, next_target);
    uint64_t min_value_u64 = SaturateToU64(min_value);

    range_proof::GammaSeed<Arith> gamma_seed(Scalars({f}));
    RangeProver rp;

    rangeProof = rp.Prove(Scalars({m}), gamma_seed, {}, eta_phi, min_value_u64, transcript_v2);

    rangeProof.Vs.Clear();
}

ProofOfStake::ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const uint32_t& time, const unsigned int& next_target, bool hardened)
    : ProofOfStake(staked_commitments, eta_fiat_shamir, eta_phi, m, f,
                   CalculateKernelHash(prev_time, stake_modifier, time, hardened),
                   next_target)
{
}

ProofOfStake::ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const arith_uint256& prev_chain_work, const uint32_t& time, const unsigned int& next_target, bool hardened)
    : ProofOfStake(staked_commitments, eta_fiat_shamir, eta_phi, m, f,
                   CalculateKernelHashWithChainWork(prev_time, stake_modifier, prev_chain_work, time, hardened),
                   next_target)
{
}

ProofOfStake::ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const arith_uint256& prev_chain_work, const uint32_t& time, const unsigned int& next_target, bool hardened, bool bind_phi, bool transcript_v2)
{
    if (!bind_phi) {
        // V1 path: kernel hash carries no phi. Reuse the chain-work kernel and
        // delegate to the same body as the precomputed-kernel base ctor.
        *this = ProofOfStake(staked_commitments, eta_fiat_shamir, eta_phi, m, f,
                             CalculateKernelHashWithChainWork(prev_time, stake_modifier, prev_chain_work, time, hardened),
                             next_target, transcript_v2);
        return;
    }

    // V2 path. The kernel hash binds setMemProof.phi, which does not exist
    // until SetProver::Prove runs. So build the set-membership proof FIRST,
    // then derive the kernel hash from its phi, THEN build the range proof
    // against the resulting min_value. This ordering is mandatory.
    RequireProvableSet(staked_commitments, __func__);

    range_proof::GeneratorsFactory<Blst> gf;
    range_proof::Generators<Arith> gen = gf.GetInstance(TokenId());

    Point sigma = gen.G * m + gen.H * f;

    const auto& setup = SetMemProofSetup<Arith>::Get();

    setMemProof = SetProver::Prove(setup, staked_commitments, sigma, m, f, eta_fiat_shamir, eta_phi, transcript_v2);

    // Bind the actual proof image point (NOT sigma: sigma uses a different
    // generator factory, so sigma != setMemProof.phi).
    const uint256 kernel_hash = CalculateKernelHashWithChainWork(
        prev_time, stake_modifier, prev_chain_work, time, setMemProof.phi, hardened);

    uint256 min_value = CalculateMinValue(kernel_hash, next_target);
    uint64_t min_value_u64 = SaturateToU64(min_value);

    range_proof::GammaSeed<Arith> gamma_seed(Scalars({f}));
    RangeProver rp;

    rangeProof = rp.Prove(Scalars({m}), gamma_seed, {}, eta_phi, min_value_u64, transcript_v2);

    rangeProof.Vs.Clear();
}

Point ProofOfStake::CalculatePhi(const Scalar& m, const Scalar& f, const blsct::Message& eta_phi)
{
    return SetProver::ComputePhi(SetMemProofSetup<Arith>::Get(), m, f, eta_phi);
}

ProofOfStake::VerificationResult ProofOfStake::Verify(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const uint32_t& prev_time, const uint64_t& stake_modifier, const uint32_t& time, const unsigned int& next_target, VerificationStats* stats) const
{
    return Verify(staked_commitments, eta_fiat_shamir, eta_phi, CalculateKernelHash(prev_time, stake_modifier, time), next_target, stats);
}

ProofOfStake::VerificationResult ProofOfStake::Verify(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const uint256& kernel_hash, const unsigned int& next_target, VerificationStats* stats, bool transcript_v2) const
{
    if (!VerifySetMembership(staked_commitments, eta_fiat_shamir, eta_phi, stats, transcript_v2)) {
        return ProofOfStake::SM_INVALID;
    }

    using Clock = std::chrono::steady_clock;
    const auto t_after_setmem = stats ? Clock::now() : Clock::time_point{};

    auto kernelhashres = ProofOfStake::VerifyKernelHash(rangeProof, kernel_hash, next_target, eta_phi, setMemProof.phi, transcript_v2);
    const auto t_end = stats ? Clock::now() : Clock::time_point{};
    if (stats) {
        stats->range = std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_after_setmem);
        stats->total += stats->range;
    }

    if (!kernelhashres) {
        return ProofOfStake::RP_INVALID;
    }

    return ProofOfStake::VALID;
}

bool ProofOfStake::VerifySetMembership(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, VerificationStats* stats, bool transcript_v2) const
{
    using Clock = std::chrono::steady_clock;
    const auto t_begin = stats ? Clock::now() : Clock::time_point{};
    const size_t sampled_set_size = staked_commitments.Size();
    const size_t padded_set_size = blsct::Common::GetFirstPowerOf2GreaterOrEqTo(sampled_set_size);
    if (stats) {
        *stats = {};
        stats->sampled_set_size = sampled_set_size;
        stats->padded_set_size = padded_set_size;
    }

    const auto& setup = SetMemProofSetup<Arith>::Get();
    const bool setmemres = SetProver::Verify(setup, staked_commitments, eta_fiat_shamir, eta_phi, setMemProof, transcript_v2);

    if (stats) {
        const auto t_end = Clock::now();
        stats->setmem = std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_begin);
        stats->total = stats->setmem;
    }

    return setmemres;
}

bulletproofs_plus::RangeProofWithSeed<Arith> ProofOfStake::GetKernelRangeProof(const uint256& kernel_hash, const unsigned int& next_target, const blsct::Message& eta_phi) const
{
    return GetKernelRangeProof(SaturateToU64(CalculateMinValue(kernel_hash, next_target)), eta_phi);
}

bulletproofs_plus::RangeProofWithSeed<Arith> ProofOfStake::GetKernelRangeProof(const uint64_t& min_value, const blsct::Message& eta_phi) const
{
    return MakeKernelRangeProof(rangeProof, min_value, eta_phi, setMemProof.phi);
}

bool ProofOfStake::VerifyKernelHash(const RangeProof& range_proof, const uint256& kernel_hash, const unsigned int& next_target, const blsct::Message& eta_phi, const Point& phi, bool transcript_v2)
{
    auto min_value = CalculateMinValue(kernel_hash, next_target);
    uint64_t min_value_u64 = SaturateToU64(min_value);

    auto ret = VerifyKernelHash(range_proof, min_value_u64, eta_phi, phi, transcript_v2);

    return ret;
}

bool ProofOfStake::VerifyKernelHash(const RangeProof& range_proof, const uint64_t& min_value, const blsct::Message& eta_phi, const Point& phi, bool transcript_v2)
{
    RangeProver rp;
    std::vector<bulletproofs_plus::RangeProofWithSeed<Arith>> proofs;
    auto kernel_proof = MakeKernelRangeProof(range_proof, min_value, eta_phi, phi);
    kernel_proof.transcript_v2 = transcript_v2;
    proofs.emplace_back(std::move(kernel_proof));

    return rp.Verify(proofs);
}

uint256 ProofOfStake::CalculateMinValue(const uint256& kernel_hash, const unsigned int& next_target)
{
    if (next_target == 0) return uint256();
    // SetCompact() can yield zero for a non-zero compact encoding (e.g. a
    // zero mantissa like 0x03000000, or the negative-flag case). Dividing by
    // it would throw uint_error("Division by zero") in base_uint::operator/=,
    // which — uncaught on the validation thread — terminates the node. Treat a
    // degenerate target the same as next_target == 0 (min_value 0).
    arith_uint256 target = arith_uint256().SetCompact(next_target);
    if (target == 0) return uint256();
    return ArithToUint256(UintToArith256(kernel_hash) / target);
}

// Saturate a uint256 into uint64: if any byte above the low 8 bytes is set,
// the value exceeds 2^64 - 1 and we clamp to UINT64_MAX instead of silently
// truncating. In the eligibility check this makes the range proof
// unconstructible (v < 2^64 can never satisfy v >= UINT64_MAX), which is the
// intended semantics: no representable CAmount can satisfy an impossibly tight
// target. Prior behaviour `min_value.GetUint64(0)` took the low 64 bits and
// allowed overflow to silently relax the threshold.
uint64_t ProofOfStake::SaturateToU64(const uint256& v)
{
    const unsigned char* data = v.begin();
    for (size_t i = 8; i < 32; ++i) {
        if (data[i] != 0) return std::numeric_limits<uint64_t>::max();
    }
    return v.GetUint64(0);
}
} // namespace blsct
