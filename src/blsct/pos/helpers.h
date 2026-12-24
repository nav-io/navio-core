// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_POS_HELPERS_H
#define NAVIO_BLSCT_POS_HELPERS_H

#include <blsct/arith/blst/blst.h>
#include <uint256.h>
#include <arith_uint256.h>
#include <primitives/transaction.h>
#include <script/script.h>

#include <array>
#include <cstddef>
#include <vector>

#define MODIFIER_INTERVAL_RATIO 3

// PoPS anti-grinding: the kernel hash coarsens block time into fixed-width
// buckets so an attacker searching over candidate block times sees a 1/N-smaller
// search space. 16 s is << the 60 s target spacing, so retarget dynamics are
// unaffected in aggregate; individual attempts cost less to evaluate but the
// economic cost of waiting until a new bucket dominates.
#define POPS_TIME_GRANULARITY_SECONDS 16u

// V2 anti-grinding: maximum a PoS block's timestamp may lead the validator's
// clock. The generic MAX_FUTURE_BLOCK_TIME (2h) lets a staker pre-grind ~450
// not-yet-valid 16 s kernel buckets at once. Block time must stay in the kernel
// for liveness (advancing real time reveals fresh buckets so the chain can
// progress when a slot has no winner), so instead the future window is capped
// to a few buckets: 96 s = 6 * POPS_TIME_GRANULARITY_SECONDS. Enforced only for
// PoS blocks at/after Consensus::Params::nPoPSKernelV2Height.
static constexpr int64_t POPS_MAX_FUTURE_BLOCK_TIME = 6 * POPS_TIME_GRANULARITY_SECONDS; // 96 s

// V2 staked-commitment ring seed depth. The ring shuffle must be seeded from a
// value no single staker can grind: the previous block's hash is grindable by
// whoever produced it (they pick the next ring). The V2 seed combines the
// stake modifier (a beacon that only changes once per nModifierInterval and
// aggregates 64 historical blocks) with the hash of an ancestor this many
// blocks back, so biasing the ring requires long-range control of both the
// modifier interval and the deep anchor. 128 blocks.
static constexpr int POPS_RING_SEED_LOOKBACK = 128;

namespace blsct {
// Bucket a block time into POPS_TIME_GRANULARITY_SECONDS intervals.
uint32_t BucketTime(const uint32_t& time);

// `hardened` controls PoPS anti-grinding: when true, `time` is bucketed into
// POPS_TIME_GRANULARITY_SECONDS before hashing. When false, raw `time` is
// hashed (legacy pre-hardening behaviour). The flag comes from
// Consensus::Params::fPoPSHardened.
uint256 CalculateKernelHash(const uint32_t& prevTime, const uint64_t& stakeModifier, const uint32_t& time, bool hardened = true);

// Variant that additionally binds accumulated chain work when `hardened` is
// true. Used at consensus level to prevent "extend multiple private forks"
// grinding: each candidate fork carries a distinct nChainWork value, so
// grinding work does not carry between forks. When `hardened` is false,
// `prevChainWork` is ignored and time is not bucketed (legacy kernel).
uint256 CalculateKernelHashWithChainWork(const uint32_t& prevTime, const uint64_t& stakeModifier, const arith_uint256& prevChainWork, const uint32_t& time, bool hardened = true);

// V2 kernel: additionally binds the set-membership proof image point `phi`
// (`block.posProof.setMemProof.phi`) into the kernel hash. Activated by block
// height (Consensus::Params::nPoPSKernelV2Height).
uint256 CalculateKernelHashWithChainWork(const uint32_t& prevTime, const uint64_t& stakeModifier, const arith_uint256& prevChainWork, const uint32_t& time, const BlstG1Point& phi, bool hardened = true);

// V2 set-membership Fiat-Shamir randomness (eta_fiat_shamir) from the
// previous block's hash and stake modifier and the block's transactions.
// CalculateSetMemProofRandomnessV2 in pos.h memoises it per block index; this
// form needs no index, so navio-staker can recompute it after changing the
// coinbase (signet signing).
std::vector<unsigned char> CalculateSetMemProofRandomnessV2(const uint256& prevBlockHash, uint64_t prevStakeModifier, const std::vector<CTransactionRef>& vtx);

// Coinbase commitment to the PoS proof's phi (Params::nPoSPhiCommitmentHeight,
// PosPhiCommitmentRequired in pos.h).
//
// The block hash does not cover posProof, but the V2 kernel hash, which is
// stored in the block index and feeds the stake modifier, is computed from
// posProof.setMemProof.phi. From the activation height the coinbase of a PoS
// block carries exactly one output whose scriptPubKey is
//
//   OP_RETURN <0x24> <POS_PHI_COMMITMENT_HEADER (4 bytes)> <PosPhiCommitmentHash(phi) (32 bytes)>
//
// so the block hash (through the merkle root) fixes phi and with it the kernel
// hash. Builders use a zero-value output with no BLSCT data, which needs no
// signature and adds nothing to the coinbase balance. As with the witness
// commitment, only the scriptPubKey identifies the output. Older nodes see an
// ordinary unspendable output, so the rule is a soft fork.
static constexpr size_t POS_PHI_COMMITMENT_SCRIPT_SIZE = 38;
static constexpr std::array<unsigned char, 4> POS_PHI_COMMITMENT_HEADER{0x70, 0x68, 0x69, 0x63}; // "phic"

// Domain-separated hash of the serialized phi.
uint256 PosPhiCommitmentHash(const BlstG1Point& phi);
CScript PosPhiCommitmentScript(const BlstG1Point& phi);
bool IsPosPhiCommitmentScript(const CScript& script);
// Append the commitment output for phi to a coinbase.
void AddPosPhiCommitment(CMutableTransaction& coinbase, const BlstG1Point& phi);

enum class PosPhiCommitmentResult {
    OK,
    // The coinbase has no commitment output.
    MISSING,
    // The coinbase has more than one commitment output.
    MULTIPLE,
    // The coinbase commits to a phi other than `phi`.
    MISMATCH,
};
// Check a coinbase's commitment against the proof's phi
// (block.posProof.setMemProof.phi). Does not check whether the rule applies.
PosPhiCommitmentResult CheckPosPhiCommitment(const CTransaction& coinbase, const BlstG1Point& phi);
} // namespace blsct

#endif // NAVIO_BLSCT_POS_HELPERS_H