// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_WALLET_TXFACTORY_H
#define NAVIO_BLSCT_WALLET_TXFACTORY_H

#include <blsct/arith/elements.h>
#include <blsct/wallet/keyman.h>
#include <blsct/wallet/txfactory_base.h>
#include <blsct/wallet/txfactory_global.h>
#include <rpc/protocol.h>
#include <univalue.h>
#include <util/rbf.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

namespace blsct {

//! Say once per built transaction when some of its outputs could not get a
//! recoverable blinding key. The factory itself only counts them
//! (BuiltTransaction::pastSearchBoundOutputs): it is part of libblsct, which
//! has no logging.
void LogPastSearchBound(size_t pastSearchBoundOutputs);

class TxFactory : public TxFactoryBase
{
private:
    KeyMan* km;

public:
    //! The factory derives every output's blinding scalar from the wallet's
    //! HD seed, so the sender can prove afterwards that it created them (see
    //! blsct/wallet/blinding_key.h). A wallet that cannot hand out its seed
    //! (locked, or no HD chain) silently falls back to random, unrecoverable
    //! keys -- the behaviour every output had before this change.
    TxFactory(KeyMan* km) : km(km)
    {
        if (km) {
            if (auto seed = km->GetBlindingSeed()) {
                SetBlindingSeed(*seed);
                SetBlindingGenerationFn([km](const Outid& anchor) { return km->ReserveBlindingGeneration(anchor); });
            }
        }
    };

    bool AddInput(const CCoinsViewCache& cache, const COutPoint& outpoint, const bool& stakedCommitment = false, const bool& rbf = false);
    //! `nBLSCTDefaultFee` overrides the per-byte fee rate (nullopt = consensus
    //! default). `additionalFee` over-funds the fee output so an aggregation
    //! initiator can cover the combined weight of its half + fee-0 candidates.
    std::optional<BuiltTransaction> BuildTx(const std::optional<CAmount>& nBLSCTDefaultFee = std::nullopt, const CAmount& additionalFee = 0);
    //! Build a fee-0 aggregation cover candidate (no fee output/signature) from
    //! the inputs/outputs already queued. Used by the candidate producer and by
    //! `sendcandidate`; the result is only valid inside a CombineHalves
    //! aggregate, never standalone.
    std::optional<BuiltTransaction> BuildCandidate();
    //! TxFactoryBase::BuildUnbalancedHalf, logging once for a half that
    //! builds when some of its outputs could not get a recoverable blinding
    //! key. A failed attempt does not log, so BuildHalfAddingSpares retries
    //! log only for the half they return.
    std::optional<CMutableTransaction> BuildUnbalancedHalf(
        const blsct::DoublePublicKey& changeDestination,
        const SubAddress& recvDestination,
        const TokenId& pay_token,
        const CAmount& pay_amount,
        const TokenId& recv_token,
        const CAmount& recv_amount,
        const CAmount& nBLSCTDefaultFee,
        const CAmount& additionalFee = 0);
    //! Unlike the other builders this does not call LogPastSearchBound: the
    //! send paths build and discard attempts while sizing aggregation cover,
    //! so they log for the one transaction they actually send.
    static std::optional<BuiltTransaction> CreateTransaction(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, CreateTransactionData transactionData);
    // Build one transaction that merges up to `maxInputs` of the wallet's
    // smallest spendable outputs into a single output paid to `destination`
    // (fee taken from the consolidated amount). Returns std::nullopt when there
    // are fewer than two small outputs to merge, or when the merged amount
    // cannot fund the fee. Its only caller is the `consolidate` RPC
    // (navio-staker's -autoconsolidate invokes that RPC over the wallet's
    // RPC interface, not this function directly). `additionalFee` over-funds the fee output
    // (also out of the merged amount) so an aggregation initiator can cover
    // the combined weight of its half + fee-0 cover candidates.
    static std::optional<BuiltTransaction> CreateConsolidationTransaction(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const blsct::DoublePublicKey& destination, const size_t& maxInputs, const CAmount& nBLSCTDefaultFee, const CAmount& additionalFee = 0, const std::set<COutPoint>& excluded_inputs = {}) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet);
    //! Appends the coins `coins_params` lets through, largest first (staked
    //! commitments smallest first), until they exceed `nAmountLimit`.
    //! `coin_control` filters the coins further (e.g. a privacy floor), and
    //! `excluded_inputs` are left out.
    //! With `prefer_similar_privacy`, coins of similar privacy scores are
    //! preferred (see wallet::SelectFromOnePrivacyBucket()); when no group of
    //! them can fund the limit alone, the selection is as without it.
    //! Returns whether the coins came from one privacy group.
    static bool AddAvailableCoins(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const wallet::CoinFilterParams& coins_params, std::vector<InputCandidates>& inputCandidates, const CAmount& nAmountLimit, const wallet::CCoinControl* coin_control = nullptr, const std::set<COutPoint>& excluded_inputs = {}, bool prefer_similar_privacy = false) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet);
    //! `min_privacy_milli_bits` excludes every coin scoring below it, or of
    //! unknown score; `prefer_similar_privacy` applies to the ordinary coins
    //! (not staked commitments) gathered. Returns whether any of the coins
    //! were chosen from one privacy group, i.e. whether a selection without
    //! the preference could differ.
    static bool AddAvailableCoins(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const TokenId& token_id, const CreateTransactionType& type, std::vector<InputCandidates>& inputCandidates, const CAmount& nAmountLimit, const bool& consolidateStakedCommitments = true, const std::set<COutPoint>& excluded_inputs = {}, const std::optional<uint32_t>& min_privacy_milli_bits = std::nullopt, bool prefer_similar_privacy = false) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet);
};
} // namespace blsct

#endif // NAVIO_BLSCT_WALLET_TXFACTORY_H
