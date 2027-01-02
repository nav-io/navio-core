// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/tokens/predicate_parser.h>
#include <blsct/wallet/helpers.h>
#include <blsct/wallet/txfactory.h>
#include <chainparams.h>
#include <logging.h>
#include <util/result.h>
#include <wallet/privacy_score.h>

#include <limits>

using T = Blst;
using Point = T::Point;
using Points = Elements<Point>;
using Scalar = T::Scalar;
using Scalars = Elements<Scalar>;

namespace blsct {

void LogPastSearchBound(size_t pastSearchBoundOutputs)
{
    if (pastSearchBoundOutputs > 0) {
        LogPrintf("blsct: transaction has more outputs than the recovery search bound (%u); "
                  "the outputs past it will use random, unrecoverable blinding keys\n",
                  MAX_OUTPUT_SEARCH);
    }
}

namespace {
std::optional<BuiltTransaction> LogPastSearchBound(std::optional<BuiltTransaction> built)
{
    if (built) blsct::LogPastSearchBound(built->pastSearchBoundOutputs);
    return built;
}
} // namespace

bool TxFactory::AddInput(const CCoinsViewCache& cache, const COutPoint& outpoint, const bool& stakedCommitment, const bool& rbf)
{
    Coin coin;
    if (!cache.GetCoin(outpoint, coin))
        return false;

    auto recoveredInfo = km->RecoverOutputs(std::vector<CTxOut>{coin.out});

    if (!recoveredInfo.is_completed)
        return false;

    if (!vInputs.contains(coin.out.tokenId))
        vInputs[coin.out.tokenId] = std::vector<UnsignedInput>();

    try {
        blsct::PrivateKey spending_key;
        if (!km->GetSpendingKeyForOutput(coin.out, spending_key)) {
            return false;
        }
        // NOLINTNEXTLINE(modernize-use-emplace) UnsignedInput is an aggregate; parenthesized emplace_back is not portable across libstdc++/libc++.
        vInputs[coin.out.tokenId].push_back({CTxIn(outpoint, CScript(), rbf ? MAX_BIP125_RBF_SEQUENCE : CTxIn::SEQUENCE_FINAL), recoveredInfo.amounts[0].amount, recoveredInfo.amounts[0].gamma, spending_key, stakedCommitment});
    } catch (const std::exception& e) {
        LogPrintf("Error adding input: %s\n", e.what());
        return false;
    }

    if (!nAmounts.contains(coin.out.tokenId))
        nAmounts[coin.out.tokenId] = {0, 0, 0};

    nAmounts[coin.out.tokenId].nFromInputs += recoveredInfo.amounts[0].amount;

    return true;
}

std::optional<BuiltTransaction>
TxFactory::BuildTx(const std::optional<CAmount>& nBLSCTDefaultFee, const CAmount& additionalFee)
{
    // GetNewDestination fails on a locked or keypool-exhausted wallet.
    // util::Result::value() is an assert(), and navio keeps assertions on in
    // every configuration, so dereferencing it unchecked aborts the node.
    auto dest = km->GetNewDestination(-1);
    if (!dest) {
        LogPrintf("%s: %s\n", __func__, util::ErrorString(dest).original);
        return std::nullopt;
    }

    return LogPastSearchBound(TxFactoryBase::BuildTx(
        std::get<blsct::DoublePublicKey>(*dest),
        /*minStake=*/0,
        /*type=*/NORMAL,
        nBLSCTDefaultFee.value_or(Params().GetConsensus().nBLSCTDefaultFee),
        additionalFee));
}

std::optional<BuiltTransaction>
TxFactory::BuildCandidate()
{
    // Guard the destination derivation: BuildCandidate runs on the background
    // candidate-serving thread, where a raw .value() on a keypool-exhaustion
    // error would assert and abort the node. Return nullopt so the serve tick
    // fails the one candidate instead.
    auto dest = km->GetNewDestination(-1);
    if (!dest) return std::nullopt;
    return LogPastSearchBound(TxFactoryBase::BuildTx(
        std::get<blsct::DoublePublicKey>(dest.value()),
        /*minStake=*/0,
        /*type=*/NORMAL,
        /*nBLSCTDefaultFee=*/0,
        /*additionalFee=*/0,
        /*emitFeeOutput=*/false));
}

std::optional<CMutableTransaction>
TxFactory::BuildUnbalancedHalf(const blsct::DoublePublicKey& changeDestination,
                               const SubAddress& recvDestination,
                               const TokenId& pay_token,
                               const CAmount& pay_amount,
                               const TokenId& recv_token,
                               const CAmount& recv_amount,
                               const CAmount& nBLSCTDefaultFee,
                               const CAmount& additionalFee)
{
    size_t pastSearchBound = 0;
    auto half = TxFactoryBase::BuildUnbalancedHalf(changeDestination, recvDestination, pay_token, pay_amount,
                                                   recv_token, recv_amount, nBLSCTDefaultFee, additionalFee,
                                                   &pastSearchBound);
    if (half) LogPastSearchBound(pastSearchBound);
    return half;
}

std::optional<BuiltTransaction> TxFactory::CreateTransaction(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, CreateTransactionData transactionData)
{
    LOCK(wallet->cs_wallet);

    if (transactionData.nBLSCTDefaultFee == ::BLSCT_DEFAULT_FEE) {
        transactionData.nBLSCTDefaultFee = Params().GetConsensus().nBLSCTDefaultFee;
    }

    // Rule A (hard cutover): build v2 proof transcripts once the next block
    // would be at/above the activation height. The tx is verified at its
    // inclusion height, so building for tip + 1 matches the verifier for any
    // height >= tip + 1 it is actually mined at.
    const int tip_height = wallet->chain().getHeight().value_or(-1);
    transactionData.transcript_v2 = (tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height;
    // Curve selection point for building: inert placeholder (never active),
    // see Consensus::Params::nBLS24_509Height.
    if (Params().GetConsensus().BLSCTCurveAtHeight(tip_height + 1) != blsct::DEFAULT_CURVE) {
        return std::nullopt;
    }

    std::vector<InputCandidates> inputCandidates;

    // Ordinary sends prefer coins of similar privacy scores: the change
    // scores the lowest coin spent. Stake, token creation and mint
    // transactions select as before.
    const bool prefer_similar_privacy{transactionData.type == CreateTransactionType::NORMAL};
    const bool bucketed{TxFactory::AddAvailableCoins(wallet, blsct_km, transactionData.token_id, transactionData.type, inputCandidates, transactionData.nAmount, transactionData.fConsolidateStakedCommitments, transactionData.excludedInputs, transactionData.minPrivacyMilliBits, prefer_similar_privacy)};

    auto changeType = transactionData.type == CreateTransactionType::STAKED_COMMITMENT_UNSTAKE ? STAKING_ACCOUNT : CHANGE_ACCOUNT;

    auto change_dest = blsct_km->GetNewDestination(changeType);
    if (!change_dest) {
        LogPrintf("%s: %s\n", __func__, util::ErrorString(change_dest).original);
        return std::nullopt;
    }
    transactionData.changeDestination = std::get<blsct::DoublePublicKey>(*change_dest);

    if (transactionData.type == TX_CREATE_TOKEN || transactionData.type == TX_MINT_TOKEN) {
        transactionData.tokenKey = blsct_km->GetTokenKey((HashWriter{} << transactionData.tokenInfo.mapMetadata << transactionData.tokenInfo.nTotalSupply).GetHash()).GetScalar();
    }

    // Derive every output's blinding scalar from the wallet seed, so the
    // sender can prove later that it created them (see blinding_key.h).
    const auto build = [&]() {
        return TxFactoryBase::CreateTransaction(
            inputCandidates, transactionData, blsct_km->GetBlindingSeed(),
            [blsct_km](const Outid& anchor) { return blsct_km->ReserveBlindingGeneration(anchor); });
    };
    if (!bucketed) return build();
    // The privacy preference is only a preference: it must not make a send
    // fail that the plain selection could fund. The coins it picked may fall
    // short of the fee, say: any failure of the preferred build is retried
    // with the plain selection, which reports a failure of its own as before.
    // Without a bucket the first build already was the plain one, so there
    // is nothing to retry. A coin the mempool could not take another child
    // of never counts towards a bucket (see AddAvailableCoins), as a broadcast
    // failure is not retried here.
    std::optional<BuiltTransaction> built;
    try {
        built = build();
    } catch (const std::runtime_error& e) {
        LogPrintf("%s: build from one privacy bucket failed (%s), retrying without the preference\n", __func__, e.what());
    }
    if (built) return built;
    inputCandidates.clear();
    TxFactory::AddAvailableCoins(wallet, blsct_km, transactionData.token_id, transactionData.type, inputCandidates, transactionData.nAmount, transactionData.fConsolidateStakedCommitments, transactionData.excludedInputs, transactionData.minPrivacyMilliBits, /*prefer_similar_privacy=*/false);
    return build();
}

bool TxFactory::AddAvailableCoins(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const wallet::CoinFilterParams& coins_params, std::vector<InputCandidates>& inputCandidates, const CAmount& nAmountLimit, const wallet::CCoinControl* coin_control, const std::set<COutPoint>& excluded_inputs, bool prefer_similar_privacy)
{
    AssertLockHeld(wallet->cs_wallet);

    bool is_blsct_storage = wallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE);
    wallet::CoinFilterParams params{coins_params};
    // Gathering stops once it reaches min_sum_amount, which would count the
    // coins left out below and could end it with nothing else to take.
    if (!excluded_inputs.empty()) params.min_sum_amount = MAX_MONEY;
    auto availableCoins = is_blsct_storage ? AvailableBlsctCoins(*wallet, coin_control, params) : AvailableCoins(*wallet, coin_control, std::nullopt, params);

    // Recover every candidate first, then select largest-value-first below.
    // Selecting in wallet order would pile in many small outputs (e.g. the
    // numerous PoS staking rewards) to reach the target, producing oversized
    // BLSCT transactions -- range proofs are large -- that hit the standard
    // tx-size limit and, when chained, the mempool descendant-size limit.
    // Largest-first keeps the input count, and therefore the tx size, minimal.
    struct Gathered {
        InputCandidates candidate;
        std::optional<uint32_t> privacy_milli_bits;
        //! Spending it would break the mempool's chain limits (see below).
        bool chain_full;
    };
    std::vector<Gathered> gathered;
    // The privacy preference keeps change in the bucket it came from, so
    // repeated sends would chain on the same unconfirmed coin until the
    // mempool refused the next one (too-long-mempool-chain), while a coin in
    // another bucket could fund it. Such a coin does not count towards a
    // bucket; the plain selection takes it as before.
    const bool check_chains{prefer_similar_privacy && wallet->HaveChain()};
    unsigned int limit_ancestor_count{0}, limit_descendant_count{0};
    if (check_chains) wallet->chain().getPackageLimits(limit_ancestor_count, limit_descendant_count);
    for (const wallet::COutput& output : availableCoins.All()) {
        // Before the value limit below counts it, so another coin takes its
        // place.
        if (excluded_inputs.contains(COutPoint(output.outpoint.hash))) continue;

        CTxOut out;
        range_proof::RecoveredData<Blst> recoveredInfo;

        bool isStakedCommitment = false;
        if (wallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
            auto wout = wallet->GetWalletOutput(output.outpoint);

            if (wout == nullptr)
                continue;

            out = *(wout->out);
            recoveredInfo = wout->blsctRecoveryData;
            isStakedCommitment = wout->fStakedCommitment;
        } else {
            auto tx = wallet->GetWalletTxFromOutpoint(output.outpoint);

            if (tx == nullptr) {
                continue;
            }

            auto txout_iter = std::find_if(tx->tx->vout.begin(), tx->tx->vout.end(), [&](const CTxOut& out) { return out.GetHash() == output.outpoint.hash; });

            if (txout_iter == tx->tx->vout.end()) {
                continue;
            }

            out = *txout_iter;

            recoveredInfo = tx->GetBLSCTRecoveryData(output.outpoint);
            isStakedCommitment = out.IsStakedCommitment();
        }
        auto value = (out.HasBLSCTRangeProof() || wallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) ? recoveredInfo.amount : out.nValue;

        // Identify which delegation (if any) a staked commitment belongs to
        // by recovering the owner section of its delegation payload with the
        // output's nonce. Consolidation groups on this id. A payload we
        // cannot recover gets a unique id so it is never folded into another
        // stake (which would silently drop or change its delegation).
        std::string delegationId;
        if (isStakedCommitment && out.predicate.size() > 0) {
            try {
                const auto parsed = blsct::ParsePredicate(out.predicate);
                if (parsed.IsDataPredicate() && delegation::IsDelegationData(parsed.GetData())) {
                    const auto nonce = CalculateNonce(out.blsctData.blindingKey, blsct_km->GetPrivateViewKey().GetScalar());
                    const auto request = delegation::RecoverOwnerInfo(parsed.GetData(), nonce);
                    delegationId = request.has_value() ? request->GetId() : "unknown:" + output.outpoint.hash.GetHex();
                }
            } catch (const std::exception&) {
                delegationId = "unknown:" + output.outpoint.hash.GetHex();
            }
        }

        try {
            // Same lookup as GetSpendingKeyForOutput(out, key), keeping the
            // subaddress id for callers that pay the coin back to it.
            SubAddressIdentifier subaddress;
            const auto hash_id = blsct_km->GetHashId(out);
            if (!hash_id || !blsct_km->GetSubAddressId(*hash_id, subaddress)) {
                continue;
            }
            blsct::PrivateKey spending_key;
            if (!blsct_km->GetSpendingKeyForOutput(out, subaddress, spending_key)) {
                continue;
            }
            // A coin's mempool ancestors include the tx that created it, so
            // a new tx spending it has one more; past either limit the
            // mempool refuses it. A tx the mempool does not hold has none.
            bool chain_full{false};
            if (check_chains && output.depth == 0) {
                size_t ancestors{0}, descendants{0};
                // By output hash, which also finds the coin inside an aggregate.
                wallet->chain().getTransactionAncestry(output.outpoint.hash.ToUint256(), ancestors, descendants);
                chain_full = ancestors >= limit_ancestor_count || descendants >= limit_descendant_count;
            }
            gathered.push_back({InputCandidates{value, recoveredInfo.gamma, spending_key, out.tokenId, COutPoint(output.outpoint.hash), isStakedCommitment, delegationId, subaddress}, output.privacy_milli_bits, chain_full});
        } catch (const std::exception& e) {
            LogPrintf("Error adding input: %s\n", e.what());
            continue;
        }
    }

    // Staked commitments are kept ahead of ordinary coins so the staked-input
    // pass in BuildTx still sees them. Within each group the ordering differs:
    // ordinary coins are taken largest-first (so a wallet of many small outputs
    // does not pile thousands of tiny inputs into one tx), while staked
    // commitments are taken smallest-first so an unstake consumes the minimal
    // commitment(s) needed and leaves large stakes intact instead of splitting
    // a big commitment.
    std::sort(gathered.begin(), gathered.end(), [](const auto& lhs, const auto& rhs) {
        const InputCandidates& a = lhs.candidate;
        const InputCandidates& b = rhs.candidate;
        if (a.is_staked_commitment != b.is_staked_commitment) return a.is_staked_commitment;
        if (a.is_staked_commitment) return a.amount < b.amount;
        return a.amount > b.amount;
    });

    // Prefer funding the amount from coins of one privacy bucket, so a
    // well-mixed coin is not spent next to fresh ones (the change scores the
    // lowest of them); see wallet::SelectFromOnePrivacyBucket(). Staked
    // commitments, which an unstake spends smallest-first, are left alone.
    if (prefer_similar_privacy && std::none_of(gathered.begin(), gathered.end(), [](const auto& g) { return g.candidate.is_staked_commitment; })) {
        std::vector<std::pair<CAmount, std::optional<wallet::PrivacyMilliBits>>> coins;
        std::vector<size_t> index; // into gathered, for each of coins
        coins.reserve(gathered.size());
        index.reserve(gathered.size());
        for (size_t i = 0; i < gathered.size(); ++i) {
            if (gathered[i].chain_full) continue;
            coins.emplace_back(gathered[i].candidate.amount, gathered[i].privacy_milli_bits);
            index.push_back(i);
        }
        if (const auto chosen = wallet::SelectFromOnePrivacyBucket(coins, nAmountLimit, MAX_TX_INPUT_COUNT)) {
            for (const size_t i : *chosen) inputCandidates.push_back(gathered[index[i]].candidate);
            return true;
        }
    }

    CAmount nTotalAdded = 0;
    for (const auto& [candidate, score, chain_full] : gathered) {
        inputCandidates.push_back(candidate);
        nTotalAdded += candidate.amount;

        if (nTotalAdded > nAmountLimit)
            break;
    }
    return false;
}

bool TxFactory::AddAvailableCoins(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const TokenId& token_id, const CreateTransactionType& type, std::vector<InputCandidates>& inputCandidates, const CAmount& nAmountLimit, const bool& consolidateStakedCommitments, const std::set<COutPoint>& excluded_inputs, const std::optional<uint32_t>& min_privacy_milli_bits, bool prefer_similar_privacy)
{
    AssertLockHeld(wallet->cs_wallet);

    // A privacy floor applies to every coin the tx spends, as its outputs
    // score the lowest of them. Without one, no coin control is passed, as
    // before; with one, it keeps the defaults a missing coin control stands
    // for, address reuse included.
    std::optional<wallet::CCoinControl> floor;
    if (min_privacy_milli_bits) {
        floor.emplace();
        floor->m_avoid_address_reuse = wallet->IsWalletFlagSet(wallet::WALLET_FLAG_AVOID_REUSE);
        floor->m_min_privacy_milli_bits = min_privacy_milli_bits;
    }
    const wallet::CCoinControl* coin_control{floor ? &*floor : nullptr};
    bool bucketed{false};

    wallet::CoinFilterParams coins_params;
    coins_params.min_amount = 0;
    coins_params.only_blsct = true;
    coins_params.token_id = token_id;
    // Gather all spendable coins (not just enough to reach the target in wallet
    // order). AddAvailableCoins selects largest-value-first, so we must let it
    // see the large outputs; otherwise AvailableCoins stops early at min_sum and
    // only the small staking outputs are considered, producing oversized txs.
    coins_params.min_sum_amount = MAX_MONEY;

    // A mint spends native coins for its fee only (gathered below): the
    // minted amount comes from its predicate, not from inputs. Gathering the
    // coins of the minted token as well swept the issuer's existing holdings
    // of it into every mint after the first, to come back as token change.
    // Until that mint confirmed they moved with it, and if it was never mined
    // (dropped on a restart, or evicted when another mint filled the supply
    // cap) the wallet kept counting them as spent by it.
    // The limit is the amount plus 1 NAV, a margin for the fee, which a
    // privacy bucket must exceed to fund the send alone too. A token send
    // pays no fee in tokens, so for its token coins the margin is just
    // caution (the fee coins are gathered below).
    if (type != CreateTransactionType::TX_MINT_TOKEN) {
        bucketed |= AddAvailableCoins(wallet, blsct_km, coins_params, inputCandidates, nAmountLimit + COIN, coin_control, excluded_inputs, prefer_similar_privacy);
    }

    // Whether this transaction must pull in the wallet's existing staked
    // commitments. Unstaking always must (the commitments are the funds being
    // spent). Staking only does so when consolidating — with consolidation
    // disabled, `stakelock` funds a fresh, separate commitment from spendable
    // coins instead of folding the prior commitments in.
    const bool gather_staked = (type == CreateTransactionType::STAKED_COMMITMENT_UNSTAKE) ||
                               (type == CreateTransactionType::STAKED_COMMITMENT && consolidateStakedCommitments);

    if (gather_staked) {
        coins_params.include_staked_commitment = true;

        // When consolidating we merge the whole stake into one output; without
        // consolidation we only need enough commitments to cover the requested
        // amount, leaving the rest intact as separate stakes.
        CAmount stakeCoinLimit = consolidateStakedCommitments
                                     ? CAmount(999000000) * COIN // effectively all
                                     : nAmountLimit;

        // Always let AvailableCoins surface EVERY staked commitment (not just
        // enough to reach the target in wallet-iteration order). The selection
        // in the inner AddAvailableCoins then sorts them smallest-first and
        // takes the minimal set covering stakeCoinLimit. Stopping the gather
        // early (min_sum_amount = stakeCoinLimit) left the choice of which
        // commitment is seen first up to wallet order, which is platform
        // dependent -- an unstake could split a large commitment instead of
        // consuming a smaller exact one, producing a different (wrong) result.
        coins_params.min_sum_amount = MAX_MONEY;
        coins_params.skip_locked = false;

        AddAvailableCoins(wallet, blsct_km, coins_params, inputCandidates, stakeCoinLimit, coin_control, excluded_inputs);
    }

    if ((type == CreateTransactionType::NORMAL && !token_id.IsNull()) || type == CreateTransactionType::TX_MINT_TOKEN) {
        coins_params.token_id.SetNull();
        // Surface all spendable native coins, not just enough to reach COIN in
        // wallet-iteration order: the inner AddAvailableCoins filters out any
        // output it cannot derive a spending key for and then selects
        // largest-first up to the COIN limit. Stopping AvailableCoins early at
        // min_sum_amount = COIN could return only a skipped coin (leaving zero
        // inputs) or small outputs ahead of a large one.
        coins_params.min_sum_amount = MAX_MONEY;
        bucketed |= AddAvailableCoins(wallet, blsct_km, coins_params, inputCandidates, COIN, coin_control, excluded_inputs, prefer_similar_privacy);
    }
    return bucketed;
}

std::optional<BuiltTransaction> TxFactory::CreateConsolidationTransaction(wallet::CWallet* wallet, blsct::KeyMan* blsct_km, const blsct::DoublePublicKey& destination, const size_t& maxInputs, const CAmount& nBLSCTDefaultFee, const CAmount& additionalFee, const std::set<COutPoint>& excluded_inputs)
{
    AssertLockHeld(wallet->cs_wallet);

    // Gather every spendable native-token (non-staked) coin, then merge the
    // SMALLEST ones first -- that is what reduces the output count fastest.
    std::vector<InputCandidates> candidates;
    AddAvailableCoins(wallet, blsct_km, TokenId(), CreateTransactionType::NORMAL, candidates, MAX_MONEY, /*consolidateStakedCommitments=*/true, excluded_inputs);

    std::erase_if(candidates, [&](const InputCandidates& c) {
        return c.is_staked_commitment || !c.token_id.IsNull();
    });
    std::sort(candidates.begin(), candidates.end(), [](const InputCandidates& a, const InputCandidates& b) {
        return a.amount < b.amount;
    });

    const size_t n = std::min({maxInputs, candidates.size(), MAX_TX_INPUT_COUNT});
    // Nothing to do unless at least two outputs can be merged into one.
    if (n < 2) return std::nullopt;

    TxFactoryBase factory;
    if (auto seed = blsct_km->GetBlindingSeed()) {
        factory.SetBlindingSeed(*seed);
        factory.SetBlindingGenerationFn(
            [blsct_km](const Outid& anchor) { return blsct_km->ReserveBlindingGeneration(anchor); });
    }
    // Rule A (hard cutover): build v2 proof transcripts once the next block
    // would be at/above the activation height, matching the standard send path.
    // Must be set before AddOutput, which builds the range proof under this flag.
    // Without it a consolidation above the gate is rejected missing-blsct-proof-v2-flag.
    const int tip_height = wallet->chain().getHeight().value_or(-1);
    factory.SetTranscriptV2((tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height);

    CAmount nSum = 0;
    for (size_t i = 0; i < n; ++i) {
        factory.AddInput(candidates[i].amount, candidates[i].gamma, candidates[i].spendingKey, TokenId(), candidates[i].outpoint);
        nSum += candidates[i].amount;
    }

    // One output back to `destination`; the fee is taken from the merged amount.
    factory.AddOutput(SubAddress(destination), nSum, "Consolidate", TokenId(), NORMAL, 0, /*fSubtractFeeFromAmount=*/true, /*blindingKey=*/std::nullopt, nBLSCTDefaultFee);

    return LogPastSearchBound(factory.BuildTx(destination, /*minStake=*/0, NORMAL, nBLSCTDefaultFee, additionalFee));
}

} // namespace blsct
