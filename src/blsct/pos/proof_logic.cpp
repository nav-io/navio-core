// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/pos/pos.h>
#include <blsct/pos/proof_logic.h>
#include <blsct/set_mem_proof/set_mem_proof_limits.h>
#include <logging.h>
#include <util/strencodings.h>

#include <limits>

using Arith = Blst;
using Point = Arith::Point;
using Scalar = Arith::Scalar;
using Points = Elements<Point>;
using Prover = SetMemProofProver<Arith>;

namespace blsct {
ProofOfStake ProofOfStakeLogic::Create(const CCoinsViewCache& cache, const Scalar& m, const Scalar& f, const CBlockIndex* pindexPrev, const CBlock& block, const Consensus::Params& params)
{
    // Ring seed: V2 uses the fixed previous block hash so the staker cannot
    // grind the block header to reshape/censor the anonymity ring; legacy uses
    // the (grindable) header hash.
    const uint256 ring_seed = blsct::CalculateStakeRingSeed(pindexPrev, block.GetBlockHeader().GetHash(), block.nTime, params);
    auto staked_commitments = cache.GetStakedCommitments().GetElements(ring_seed, params.nStakedCommitmentLimit);
    auto eta_fiat_shamir = blsct::CalculateSetMemProofRandomness(pindexPrev, block, params);
    auto eta_phi = blsct::CalculateSetMemProofGeneratorSeed(pindexPrev, block, params);

    auto next_target = blsct::GetNextTargetRequired(pindexPrev, &block, params);

    LogPrint(BCLog::POPS, "Creating PoPS: eta_fiat_shamir=%s eta_phi=%s next_target=%d staked_commitments=%s\n", HexStr(eta_fiat_shamir), HexStr(eta_phi), next_target, staked_commitments.GetString());

    const int height = pindexPrev->nHeight + 1;

    // Rule A (hard cutover): produce v2 proof transcripts once the block being
    // built lands at/above the activation height. Verification keys off the
    // same block height, so a proof built here for height H is checked under
    // the version active at H.
    const bool transcript_v2 = height >= params.nBLSCTProofV2Height;

    if (height >= params.nPoPSKernelV2Height) {
        // V2: the kernel hash binds setMemProof.phi, which does not exist until
        // the set-membership proof is built. The V2 ctor computes phi first,
        // then the phi-bound kernel hash, then the range proof. We cannot
        // precompute the kernel hash here as in V1.
        return ProofOfStake(staked_commitments, eta_fiat_shamir, eta_phi, m, f,
                            pindexPrev->nTime, pindexPrev->nStakeModifier,
                            pindexPrev->nChainWork, block.nTime, next_target,
                            params.fPoPSHardened, /*bind_phi=*/true, transcript_v2);
    }

    // V1: compute the kernel hash via the EXACT same path consensus
    // (`ConnectBlock` -> `blsct::CalculateKernelHash(pindexPrev, block,
    // params)`) will use to verify this block. Otherwise the bulletproofs+
    // range proof's `Scalar(min_value)` seed disagrees and every block is
    // rejected with `bad-blsct-pos-proof`.
    const uint256 kernel_hash = blsct::CalculateKernelHash(pindexPrev, block, params);

    return ProofOfStake(staked_commitments, eta_fiat_shamir, eta_phi, m, f, kernel_hash, next_target, transcript_v2);
}

bool ProofOfStakeLogic::Verify(const CCoinsViewCache& cache, const CBlockIndex* pindexPrev, const CBlock& block, const Consensus::Params& params)
{
    return Check(cache, pindexPrev, block, params) == Outcome::VALID;
}

bool ProofOfStakeLogic::Verify(const CCoinsViewCache& cache, const CBlockIndex* pindexPrev, const CBlock& block, const Consensus::Params& params, const uint256& kernel_hash)
{
    return Check(cache, pindexPrev, block, params, kernel_hash) == Outcome::VALID;
}

ProofOfStakeLogic::Outcome ProofOfStakeLogic::Check(const CCoinsViewCache& cache, const CBlockIndex* pindexPrev, const CBlock& block, const Consensus::Params& params)
{
    return Check(cache, pindexPrev, block, params, blsct::CalculateKernelHash(pindexPrev, block, params));
}

ProofOfStakeLogic::Outcome ProofOfStakeLogic::Check(const CCoinsViewCache& cache, const CBlockIndex* pindexPrev, const CBlock& block, const Consensus::Params& params, const uint256& kernel_hash)
{
    const uint256 ring_seed = blsct::CalculateStakeRingSeed(pindexPrev, block.GetBlockHeader().GetHash(), block.nTime, params);
    auto staked_commitments = cache.GetStakedCommitments().GetElements(ring_seed, params.nStakedCommitmentLimit);

    if (staked_commitments.Size() < SET_MEM_PROOF_MIN_SET_SIZE) {
        LogPrint(BCLog::POPS, "PoPS rejected. Staked commitments size is %d\n", staked_commitments.Size());
        return Outcome::BAD_BLOCK;
    }

    auto eta_fiat_shamir = blsct::CalculateSetMemProofRandomness(pindexPrev, block, params);
    auto eta_phi = blsct::CalculateSetMemProofGeneratorSeed(pindexPrev, block, params);

    auto next_target = blsct::GetNextTargetRequired(pindexPrev, &block, params);

    // Consensus-level sanity check: reject blocks whose saturating min-value
    // exceeds the int64 CAmount range. No legitimate BLSCT stake commitment
    // can open to a value in that regime, so the PoPS proof is vacuously
    // invalid. This closes an overflow/truncation path that previously let an
    // attacker mint under pathologically tight `nBits` by silently reducing
    // the threshold mod 2^64.
    uint64_t min_value_u64 = blsct::ProofOfStake::SaturateToU64(
        blsct::ProofOfStake::CalculateMinValue(kernel_hash, next_target));
    if (min_value_u64 > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        LogPrint(BCLog::POPS, "PoPS rejected: min_value %llu exceeds CAmount range\n",
                 static_cast<unsigned long long>(min_value_u64));
        return blsct::KernelHashBindsPosProof(pindexPrev, params) ? Outcome::BAD_PROOF : Outcome::BAD_BLOCK;
    }

    LogPrint(BCLog::POPS, "Verifying PoPS: prev_block=%s eta_fiat_shamir=%s eta_phi=%s kernel_hash=%s next_target=%d staked_commitments=%s\n", pindexPrev->GetBlockHash().ToString(), HexStr(eta_fiat_shamir), HexStr(eta_phi), kernel_hash.ToString(), next_target, staked_commitments.GetString());

    // The block's VERSION_BIT_BLSCT_PROOF_V2 must agree with the activation
    // height, both ways: at and above nBLSCTProofV2Height it MUST be set, below
    // it MUST be clear. This keeps the flag consistent with the height-derived
    // transcript rather than an independent selector.
    const int height = pindexPrev->nHeight + 1;
    const bool require_v2 = height >= params.nBLSCTProofV2Height;
    if (block.IsBLSCTProofV2() != require_v2) {
        LogPrint(BCLog::POPS, "PoPS rejected: block at height %d has BLSCT proof-v2 flag=%d, expected %d\n",
                 height, block.IsBLSCTProofV2() ? 1 : 0, require_v2 ? 1 : 0);
        return Outcome::BAD_BLOCK;
    }
    const bool transcript_v2 = block.IsBLSCTProofV2();
    auto res = block.posProof.Verify(staked_commitments, eta_fiat_shamir, eta_phi, kernel_hash, next_target, /*stats=*/nullptr, transcript_v2);

    LogPrint(BCLog::POPS, "Result: %s\n", VerificationResultToString(res));

    return res == blsct::ProofOfStake::VerificationResult::VALID ? Outcome::VALID : Outcome::BAD_PROOF;
}
} // namespace blsct