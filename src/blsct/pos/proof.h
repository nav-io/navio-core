// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_POS_PROOF_H
#define NAVIO_BLSCT_POS_PROOF_H

#include <arith_uint256.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/pos/helpers.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/set_mem_proof/set_mem_proof.h>
#include <blsct/set_mem_proof/set_mem_proof_prover.h>
#include <uint256.h>

#include <chrono>
#include <ios>
#include <span>
#include <stdexcept>

using Arith = Blst;
using Point = Arith::Point;
using Scalar = Arith::Scalar;
using Points = Elements<Point>;
using SetProof = SetMemProof<Arith>;
using RangeProof = bulletproofs_plus::RangeProof<Arith>;

namespace blsct {
//! Deserializing a ProofOfStake failed on an encoding that no release produces.
//! Net processing penalizes the sender. Element count errors are not included,
//! see ElementCountError.
class ProofOfStakeDecodeError : public std::ios_base::failure
{
public:
    explicit ProofOfStakeDecodeError(const std::ios_base::failure& cause) : std::ios_base::failure(cause) {}
};

class ProofOfStake
{
public:
    struct VerificationStats {
        size_t sampled_set_size{0};
        size_t padded_set_size{0};
        std::chrono::microseconds setmem{};
        std::chrono::microseconds range{};
        std::chrono::microseconds total{};
    };

    ProofOfStake()
    = default;

    ProofOfStake(SetProof setMemProof, RangeProof rangeProof) : setMemProof(setMemProof), rangeProof(rangeProof)
    {
    }

    // Build a proof from a pre-computed kernel hash. This is the lowest-
    // level constructor and is the only form whose semantics are stable
    // against changes to how the consensus kernel hash is derived (e.g.
    // PoPS hardening: time-bucketing + chain-work binding). All other
    // constructors delegate here. Callers that need to match the consensus
    // kernel hash (the staker, ProofOfStakeLogic::Create, ConnectBlock)
    // MUST compute the kernel hash via the same code path consensus uses
    // (`blsct::CalculateKernelHash(pindexPrev, block, params)` or
    // `CalculateKernelHashWithChainWork(...)`) and pass it in here.
    ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint256& kernel_hash, const unsigned int& next_target, bool transcript_v2 = false);

    // Legacy convenience constructor (no chain-work binding). Equivalent to
    // computing `kernel_hash = CalculateKernelHash(prev_time, stake_modifier,
    // time, hardened)` and calling the kernel-hash overload above. Retained
    // for the bench harness and callers that explicitly want the no-chain-
    // work kernel; consensus-tracking callers must NOT use this overload on
    // hardened chains.
    ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const uint32_t& time, const unsigned int& next_target, bool hardened = true);

    // Chain-work-aware convenience constructor. Equivalent to computing
    // `kernel_hash = CalculateKernelHashWithChainWork(prev_time,
    // stake_modifier, prev_chain_work, time, hardened)` and delegating to
    // the kernel-hash overload. This is what the staker (over RPC) and
    // ProofOfStakeLogic::Create use to stay aligned with consensus on
    // hardened chains.
    ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const arith_uint256& prev_chain_work, const uint32_t& time, const unsigned int& next_target, bool hardened = true);

    // V2 constructor. When `bind_phi` is true the kernel hash binds the
    // set-membership image point `phi`, giving each staked coin an independent
    // kernel draw (see CalculateKernelHashWithChainWork phi overload). This
    // requires computing the kernel hash AFTER `phi` exists, so unlike the
    // delegating ctors above it builds `setMemProof` FIRST and derives the
    // kernel hash from `setMemProof.phi`. When `bind_phi` is false it produces
    // the V1 chain-work kernel (no phi). The two trailing non-default bools
    // make this overload distinct from the chain-work ctor above. Consensus-
    // tracking callers (ProofOfStakeLogic::Create, the staker) select
    // `bind_phi = height >= nPoPSKernelV2Height`.
    ProofOfStake(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const Scalar& m, const Scalar& f, const uint32_t& prev_time, const uint64_t& stake_modifier, const arith_uint256& prev_chain_work, const uint32_t& time, const unsigned int& next_target, bool hardened, bool bind_phi, bool transcript_v2 = false);

    enum VerificationResult : uint32_t {
        NONE = 0,
        VALID = 1,
        RP_INVALID = 2,
        SM_INVALID = 3,
    };

    static std::string VerificationResultToString(const VerificationResult& res)
    {
        switch (res) {
        case VALID:
            return "Valid";
        case RP_INVALID:
            return "Invalid Range Proof";
        case SM_INVALID:
            return "Invalid Set Membership Proof";
        default:
            return "None";
        }
    }

    VerificationResult
    Verify(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const uint256& kernelHash, const unsigned int& posTarget, VerificationStats* stats = nullptr, bool transcript_v2 = false) const;
    VerificationResult Verify(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, const uint32_t& prev_time, const uint64_t& stake_modifier, const uint32_t& time, const unsigned int& next_target, VerificationStats* stats = nullptr) const;

    bool VerifySetMembership(const Points& staked_commitments, const Scalar& eta_fiat_shamir, const blsct::Message& eta_phi, VerificationStats* stats = nullptr, bool transcript_v2 = false) const;
    bulletproofs_plus::RangeProofWithSeed<Arith> GetKernelRangeProof(const uint256& kernel_hash, const unsigned int& next_target, const blsct::Message& eta_phi) const;
    bulletproofs_plus::RangeProofWithSeed<Arith> GetKernelRangeProof(const uint64_t& min_value, const blsct::Message& eta_phi) const;

    static bool VerifyKernelHash(const RangeProof& range_proof, const uint256& kernel_hash, const unsigned int& next_target, const blsct::Message& eta_phi, const Point& phi, bool transcript_v2 = false);
    static bool VerifyKernelHash(const RangeProof& range_proof, const uint64_t& min_value, const blsct::Message& eta_phi, const Point& phi, bool transcript_v2 = false);

    // The `phi` (setMemProof.phi) that a proof built from the staked
    // commitment opening (m, f) under `eta_phi` carries. Lets a staker commit
    // to phi in the coinbase before building the proof.
    static Point CalculatePhi(const Scalar& m, const Scalar& f, const blsct::Message& eta_phi);

    static uint256 CalculateMinValue(const uint256& kernel_hash, const unsigned int& next_target);
    static uint64_t SaturateToU64(const uint256& v);

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ::Serialize(s, setMemProof);
        ::Serialize(s, Using<bulletproofs_plus::RangeProofWithoutVs<Arith>>(rangeProof));
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        // Defer the per-point prime-order subgroup check for every G1 point
        // that appears in this proof; batch-check them all via a single
        // random-linear-combination multiexp after decoding. Reduces
        // ~dozens of scalar-mul-by-r calls to one.
        BlstG1Point::SubgroupCheckDeferralScope deferral;
        // Decoding errors, including running out of data, are all
        // std::ios_base::failure. Anything else (e.g. std::bad_alloc) says
        // nothing about the encoding and passes through.
        try {
            ::Unserialize(s, setMemProof);
            ::Unserialize(s, Using<bulletproofs_plus::RangeProofWithoutVs<Arith>>(rangeProof));
            auto collected = deferral.Take();
            if (!BlstG1Point::BatchCheckSubgroup(std::span<const BlstG1Point>{collected.data(), collected.size()})) {
                throw std::ios_base::failure("ProofOfStake: G1 point failed subgroup check");
            }
        } catch (const ElementCountError&) {
            throw;
        } catch (const std::ios_base::failure& e) {
            throw ProofOfStakeDecodeError{e};
        }
    }

    SetProof setMemProof;
    RangeProof rangeProof;
};
} // namespace blsct

#endif // NAVIO_BLSCT_POS_PROOF_H
