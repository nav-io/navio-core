// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <blsct/curve.h>
#include <consensus/amount.h>
#include <uint256.h>

#include <chrono>
#include <cstddef>
#include <limits>
#include <map>
#include <vector>

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    DEPLOYMENT_SEGWIT,
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_SEGWIT; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_TAPROOT, // Deployment of Schnorr/Taproot (BIPs 340-342)
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    CAmount nBLSCTBlockReward;
    CAmount nBLSCTFirstBlockReward;
    /** Block height at which BIP34 becomes active */
    int BIP34Height;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;

    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    /** Proof of stake parameters */
    uint256 posLimit;
    int64_t nPosTargetSpacing;
    int64_t nPosTargetTimespan;
    bool fPosNoRetargeting;
    unsigned int nModifierInterval;
    CAmount nPePoSMinStakeAmount;
    /**
     * Per-byte fee rate (sat / serialized byte) enforced as a consensus
     * minimum on every BLSCT user transaction. Wallets MUST use this value
     * when building a transaction's fee output, and `blsct::VerifyTx`
     * rejects any non-coinbase BLSCT transaction whose `PayFeePredicate`
     * output `nValue` is below
     *
     *     blsct::GetTransactionWeight(tx) * nBLSCTDefaultFee
     *
     * with `blsct-fee-below-min`. Promoting this from a hardcoded constant
     * to a chainparam lets each network tune the minimum fee independently
     * and forces a consensus rev to change it.
     */
    CAmount nBLSCTDefaultFee;
    int nLastPOWHeight;
    /**
     * Maximum number of staked commitments sampled from the UTXO set's
     * staked-commitment view to form the PoPS set-membership ring for a
     * given block. The full set is shuffled deterministically using the
     * block hash as a seed and then truncated to this size before being
     * fed into both the prover (block creation) and the verifier
     * (block validation). Because both sides MUST agree on the resulting
     * vector, this is a consensus-critical value: changing it forks the
     * chain.
     *
     * The set size also drives prover/verifier cost (n is rounded up to
     * the next power of two before entering the inner-product argument),
     * so it is exposed per-network rather than hardcoded to allow
     * networks to tune the anonymity-set / verification-cost trade-off.
     */
    size_t nStakedCommitmentLimit;
    /** Whether BLSCT is activated */
    bool fBLSCT;
    /**
     * Activation height of BLSCT proof transcript v2. At and above this
     * height, range proofs and set-membership proofs are built and verified
     * with the v2 transcript (canonical domain separation over all
     * commitments); below it the legacy transcript is used. Existing proofs
     * are not re-verified on spend, so only new blocks at/above the height
     * are affected. Set to std::numeric_limits<int>::max() to keep it
     * dormant until an activation height is chosen.
     */
    int nBLSCTProofV2Height;
    /**
     * Activation height of BLSCT on BLS24-509 (doc/research/bls-curve-size-2026.md,
     * doc/design/blsct-curve-agility.md). PLACEHOLDER: no consensus backend exists
     * (the BLS24-509 arith backend in src/blsct/arith/bls24 is test-only), so
     * it is std::numeric_limits<int>::max() (never active) on every chain and
     * there is no way to set it -- -testactivationheight=bls24@<h> is refused.
     * It is plumbed to the places that would pick the curve (BLSCTCurveAtHeight)
     * so that arming a fork is a parameter change plus the new backend.
     * Like nBLSCTProofV2Height it is a plain height, not a BIP9 deployment:
     * a curve switch is a hard fork that must not depend on miner signalling,
     * and keeping it out of the versionbits table leaves getdeploymentinfo,
     * getblocktemplate and the version-bit warning logic untouched.
     */
    int nBLS24_509Height{std::numeric_limits<int>::max()};

    /** Curve BLSCT data must use in a block at `height`. */
    blsct::CurveId BLSCTCurveAtHeight(int height) const
    {
        return height >= nBLS24_509Height ? blsct::CurveId::BLS24_509 : blsct::CurveId::BLS12_381;
    }
    /**
     * If true, only the first block (height 1) receives a PoW block
     * reward; every subsequent block in the PoW phase
     * (heights (1, nLastPOWHeight]) has a reward of 0. PoS blocks
     * (heights > nLastPOWHeight) are unaffected. Used on mainnet to mint
     * the entire initial supply in a single premine block while keeping
     * later PoW blocks reward-less.
     */
    bool fOnlyFirstPoWBlockHasReward{false};
    /**
     * Whether PoPS anti-grinding hardening is active:
     *  - block time is bucketed into POPS_TIME_GRANULARITY_SECONDS intervals
     *    before entering the kernel hash
     *  - accumulated chain work (nChainWork) is bound into the kernel hash
     *    so grinding on one private fork does not carry over to another
     * Set true on mainnet and any network that shares its stake set; set
     * false on testnet/regtest to allow existing chain state that predates
     * the hardening to keep validating.
     */
    bool fPoPSHardened{true};
    /**
     * Block height at which the V2 PoPS kernel activates: the kernel hash
     * binds the set-membership image point `phi` so every staked coin gets an
     * independent kernel draw. 
     */
    int nPoPSKernelV2Height{0};
    /**
     * Block height from which the coinbase of a proof-of-stake block must
     * commit to the set-membership image point `phi` of the block's posProof
     * (see blsct::PosPhiCommitmentScript). The block hash does not cover
     * posProof, while the V2 kernel hash, which is stored in the block index
     * and feeds the stake modifier, is computed from `phi`; the commitment
     * makes the block hash fix `phi`, and with it the kernel hash. Only
     * enforced at heights where the V2 kernel is also active
     * (nPoPSKernelV2Height), because only there is `phi` independent of the
     * block's transactions. Set to std::numeric_limits<int>::max() to keep it
     * dormant until an activation height is chosen.
     *
     * Blocks that are already connected are not checked again on upgrade. A
     * node that connected blocks above this height before it enforced the
     * rule (an older version, or a different height) keeps them in its active
     * chain; restarting with -reindex-chainstate reconnects them under the
     * rule (ConnectBlock checks it too).
     */
    int nPoSPhiCommitmentHeight{std::numeric_limits<int>::max()};
    /**
     * Hard finality checkpoints. (height -> expected block hash).
     * Any fork whose block at a listed height has a different hash is
     * rejected, regardless of accumulated work. Populated per-release from
     * agreed-upon hashes. Primary defence against long-range "posterior
     * corruption" attacks in PoPS: even if a historical validator's secret
     * material leaks, a rewritten history cannot outrun the checkpoint.
     */
    std::map<int, uint256> finalityCheckpoints;

    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    int64_t DifficultyAdjustmentIntervalPos() const { return nPosTargetTimespan / nPosTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
