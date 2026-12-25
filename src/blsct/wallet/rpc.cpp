// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <common/args.h>
#include <blsct/wallet/balance_proof.h>
#include <blsct/wallet/helpers.h>
#include <blsct/wallet/keyman.h>
#include <blsct/wallet/rpc.h>
#include <blsct/wallet/txfactory_global.h>
#include <blsct/wallet/unsigned_transaction.h>
#include <blsct/common.h>
#include <blsct/public_key.h>
#include <blsct/public_keys.h>
#include <blsct/tokens/predicate_parser.h>
#include <blsct/tokens/rpc.h>
#include <coins.h>
#include <core_io.h>
#include <key_io.h>
#include <logging.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <script/solver.h>
#include <univalue.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <util/transaction_identifier.h>
#include <validation.h>
#include <wallet/privacy_score.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <aggregation/combine.h>
#include <aggregation/pool.h>
#include <aggregation/pull.h>
#include <aggregation/session.h>
#include <node/context.h>
#include <node/transaction.h>
#include <p2pmsg/crypto.h>
#include <p2pmsg/transport.h>
#include <random.h>
#include <rfq/matcher.h>
#include <rfq/order_cache.h>
#include <rfq/quote.h>
#include <rfq/request.h>
#include <streams.h>
#include <util/time.h>
#include <wallet/wallet.h>
#include <cmath>
#include <limits>
#include <numeric>
#include <mutex>
#include <algorithm>
#include <optional>
#include <type_traits>

namespace blsct {

CScript BuildHTLCScript(
    const std::vector<unsigned char>& hash_bytes,
    const std::vector<unsigned char>& spendingKeyA,
    const std::vector<unsigned char>& spendingKeyB,
    int64_t locktime,
    opcodetype timelock_opcode)
{
    CScript script;
    script << OP_IF
           << OP_SIZE << 32 << OP_EQUALVERIFY
           << OP_SHA256 << hash_bytes << OP_EQUALVERIFY
           << spendingKeyA
           << OP_ELSE
           << locktime
           << timelock_opcode << OP_DROP
           << spendingKeyB
           << OP_ENDIF
           << OP_BLSCHECKSIG;
    return script;
}

//! Validate an explicitly-supplied delegation reward address and return its
//! canonical encoding. A transparent reward address is legal here, so
//! EnsureBlsctDestination cannot be dropped in wholesale -- but a BLSCT one
//! encoding the identity for either key would have the delegate pay the block
//! reward into an anyone-can-spend output. Canonicalising keeps later lookups
//! (rewards tracking, delegation-identity grouping) comparing equal.
static std::string EnsureRewardAddress(const std::string& reward_address)
{
    const CTxDestination reward_dest = DecodeDestination(reward_address);
    if (!IsValidDestination(reward_dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid reward_address");
    }
    if (const auto* keys = std::get_if<blsct::DoublePublicKey>(&reward_dest);
        keys && !keys->HasNonIdentityKeys()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "reward_address has null keys");
    }
    return EncodeDestination(reward_dest);
}

static void ParseBLSCTRecipients(const UniValue& address_amounts, const UniValue& subtract_fee_outputs, const std::string& sMemo, std::vector<wallet::CBLSCTRecipient>& recipients)
{
    std::set<CTxDestination> destinations;
    int i = 0;
    for (const std::string& address : address_amounts.getKeys()) {
        const CTxDestination dest{EnsureBlsctDestination(address)};

        if (destinations.contains(dest)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + address);
        }
        destinations.insert(dest);

        CAmount amount = AmountFromValue(address_amounts[i++]);

        bool subtract_fee = false;
        for (unsigned int idx = 0; idx < subtract_fee_outputs.size(); idx++) {
            const UniValue& addr = subtract_fee_outputs[idx];
            if (addr.get_str() == address) {
                subtract_fee = true;
            }
        }

        wallet::CBLSCTRecipient recipient = {amount, sMemo, dest, subtract_fee, false};
        recipients.push_back(recipient);
    }
}

template <typename Scalar>
static std::string FormatRecoveredGamma(const Scalar& gamma)
{
    return gamma.IsZero() ? "" : HexStr(gamma.GetVch());
}



//! Count how many of `own`'s inputs spend coinbase (block-reward) outputs.
//! Whether a prev-out was a block reward is public chain data.
static size_t CountRewardInputs(wallet::CWallet& wallet, const CMutableTransaction& own)
{
    std::map<COutPoint, Coin> coins;
    for (const CTxIn& in : own.vin) coins[in.prevout];
    wallet.chain().findCoins(coins);
    size_t reward{0};
    for (const auto& [outpoint, coin] : coins) {
        if (!coin.IsSpent() && coin.IsCoinBase()) ++reward;
    }
    return reward;
}

//! For RPCs that build a transaction with the BLSCT key manager. The flag
//! decides, so that a wallet answers alike before and after a reload; the key
//! manager is checked too, as building would dereference it.
static void EnsureBlsctWallet(const wallet::CWallet& wallet)
{
    if (!wallet.IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT) || !wallet.GetBLSCTKeyMan()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Only BLSCT wallets are supported by this command");
    }
}

//! Re-pick `candidates` so their input types mirror the wallet's own half,
//! keeping the re-pick only when it leaves the half's fee unchanged. Shared by
//! every aggregating path (SendTransaction, aggregatesend, consolidate) so the
//! policy lives in one place.
//!
//! Cover is only cover if it blends: reward-ness of a prev-out is public, so
//! covers of the wrong type partition cleanly away from the own inputs under a
//! type heuristic. The re-pick keeps the count of `candidates`; the pool falls
//! back across types when one side is short.
//!
//! `own` was built with `funded_fee` as its additionalFee: the cover weight of
//! `candidates` plus `count_fee` for the merged count varints. The re-pick
//! replaces `candidates` ONLY when it needs that same fee. A moved fee would
//! force a rebuild of the own half at a different additionalFee, which changes
//! coin selection (largest-first input accumulation appends inputs for a
//! higher target) and thereby invalidates the very input mix the refinement
//! matched -- in the worst case manufacturing the exact partition this feature
//! removes. Honest candidates are uniform 1-in/1-out self-spends, so equal
//! count implies equal fee in practice; when it does not hold, the known-good
//! pre-refinement pick (type-blind but weight-true) stays.
static void RefineCoverSelection(wallet::CWallet& wallet, const CMutableTransaction& own, aggregation::CandidatePool& pool, std::vector<CTransactionRef>& candidates, CAmount fee_rate, CAmount count_fee, CAmount funded_fee)
{
    if (candidates.empty() || own.vin.empty()) return;
    const size_t prefer_reward = aggregation::PreferRewardCount(candidates.size(), CountRewardInputs(wallet, own), own.vin.size());
    auto refined = pool.PickForAggregate(candidates.size(), prefer_reward);
    if (refined.empty()) return;
    const CAmount refined_fee = aggregation::RequiredCandidateFee(refined, fee_rate) + count_fee;
    if (refined_fee == funded_fee) {
        candidates = std::move(refined);
    } else {
        LogPrint(BCLog::NET, "p2pmsg: cover refinement skipped (refined set moves the required fee %d -> %d)\n", funded_fee, refined_fee);
    }
}

//! Run `build`, which gathers coins leaving out `excluded`, until no input of
//! the transaction it returns is spent by a mempool transaction, adding those
//! that are to `excluded`. The wallet can be behind the mempool: it cannot
//! process a new transaction while cs_wallet is held, and notifications may
//! still be queued before that. Spending such a coin gets the send rejected as
//! a replacement, or replaces the other transaction if the send pays more.
//! Each rebuild excludes a coin not excluded before, so this ends.
//!
//! The send can still conflict with a transaction the check does not see: one
//! accepted after the check and before the broadcast, or one already mined in
//! a block the wallet has not processed, which has left the mempool.
template <typename Build>
static auto BuildUnconflicted(wallet::CWallet& wallet, std::set<COutPoint>& excluded, const Build& build)
{
    for (;;) {
        auto res = build();
        if (!res) return res;
        bool rebuild{false};
        const auto& vin = [&]() -> const std::vector<CTxIn>& {
            if constexpr (std::is_same_v<std::decay_t<decltype(*res)>, CMutableTransaction>) {
                return res->vin;
            } else {
                return res->tx.vin;
            }
        }();
        for (const CTxIn& in : vin) {
            if (!wallet.chain().isSpentInMempool(in.prevout) || !excluded.insert(in.prevout).second) continue;
            rebuild = true;
            // Only reached on the conflict path, so the per-input findCoins
            // lookup never runs on a normal send. A stake operation can succeed
            // without a commitment it left out, so say so. Never log other
            // coins: that could tell which of them back a served cover
            // candidate.
            std::map<COutPoint, Coin> coins;
            coins[in.prevout];
            wallet.chain().findCoins(coins);
            if (coins[in.prevout].out.IsStakedCommitment()) {
                wallet.WalletLogPrintf("Leaving out staked commitment %s, which a mempool transaction already spends\n", in.prevout.hash.GetHex());
            }
        }
        if (!rebuild) return res;
    }
}

std::optional<uint32_t> ParseMinPrivacy(const UniValue& value)
{
    if (value.isNull()) return std::nullopt;
    const std::string error{"min_privacy must be a non-negative number of bits with at most three decimals"};
    // Above the highest score a floor is unreachable, and every such value
    // means the same; ParseFixedPoint would refuse one of 10^15 bits or more
    // on its magnitude, which the error above would misreport.
    constexpr double MAX_BITS{double(wallet::PRIVACY_MILLI_BITS_MAX) / wallet::PRIVACY_MILLI_BITS_PER_BIT};
    if (value.isNum()) {
        double bits;
        try {
            bits = value.get_real();
        } catch (const std::runtime_error&) {
            // Beyond a double's range (1e400, say): huge, or with a negative
            // exponent tiny, which ParseFixedPoint below refuses as it should.
            const std::string& str{value.getValStr()};
            if (str.starts_with('-') || str.find("e-") != std::string::npos || str.find("E-") != std::string::npos) throw JSONRPCError(RPC_INVALID_PARAMETER, error);
            bits = std::numeric_limits<double>::infinity();
        }
        if (bits > MAX_BITS) return wallet::PRIVACY_MILLI_BITS_MAX;
    }
    int64_t milli_bits;
    if (!ParseFixedPoint(value.getValStr(), 3, &milli_bits) || milli_bits < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error);
    }
    return static_cast<uint32_t>(std::min<int64_t>(milli_bits, wallet::PRIVACY_MILLI_BITS_MAX));
}

UniValue InsufficientFundsError(const blsct::CreateTransactionData& transactionData, const std::string& purpose)
{
    if (transactionData.minPrivacyMilliBits) {
        return JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strprintf("Insufficient funds with privacy_bits >= %s%s", wallet::PrivacyBitsToUniValue(transactionData.minPrivacyMilliBits).getValStr(), purpose));
    }
    return JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Not enough funds available" + purpose);
}

UniValue SendTransaction(wallet::CWallet& wallet, const blsct::CreateTransactionData& transactionData, const bool& verbose, wallet::mapValue_t mapValue)
{
    // This should always try to sign, if we don't have private keys, don't try to do anything here.
    if (wallet.IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }
    EnsureBlsctWallet(wallet);
    // Override the wallet-built fee rate with the active chainparams' value
    // so the resulting tx satisfies the consensus minimum-fee rule enforced
    // by `blsct::VerifyTx`. Callers can still pre-set
    // `transactionData.nBLSCTDefaultFee` explicitly; we only patch the
    // default sentinel here.
    blsct::CreateTransactionData txData = transactionData;
    if (txData.nBLSCTDefaultFee == ::BLSCT_DEFAULT_FEE) {
        txData.nBLSCTDefaultFee = Params().GetConsensus().nBLSCTDefaultFee;
    }
    txData.fPadOutputs = gArgs.GetBoolArg("-blsctpadoutputs", blsct::DEFAULT_BLSCT_PAD_OUTPUTS);

    // By default every wallet send is aggregated with fee-0 cover candidates
    // from the node's p2pmsg pool (same merge `aggregatesend` performs), hiding
    // which inputs/outputs are the wallet's among the cover self-spends. The
    // sender pays RequiredCandidateFee extra for the cover weight; disable with
    // -aggregatesends=0. Any aggregation failure falls back to a plain send, so
    // enabling this by default can never make a send fail that would otherwise
    // succeed.
    std::vector<CTransactionRef> candidates;
    aggregation::CandidatePool* pool = aggregation::GetActivePool();
    const bool aggregate_sends = pool && gArgs.GetBoolArg("-aggregatesends", aggregation::DEFAULT_AGGREGATE_SENDS);
    if (aggregate_sends) {
        candidates = pool->PickForAggregate(aggregation::POOL_MAX_COMBINED);
    }

    bool cover_refined = false;
    bool cover_sized = false;
    CAmount count_fee = 0;
    for (;;) {
        blsct::CreateTransactionData attempt = txData;
        if (!candidates.empty()) {
            attempt.additionalFee = aggregation::RequiredCandidateFee(candidates, attempt.nBLSCTDefaultFee) + count_fee;
        }
        auto res = BuildUnconflicted(wallet, txData.excludedInputs, [&] {
            attempt.excludedInputs = txData.excludedInputs;
            return blsct::TxFactory::CreateTransaction(&wallet, wallet.GetBLSCTKeyMan(), attempt);
        });
        if (!res) {
            // Over-funding the fee for cover can push the wallet short; a plain
            // send may still fit. (PickForAggregate does not remove from the
            // pool, so dropping the candidates here loses nothing.)
            if (!candidates.empty()) {
                LogPrint(BCLog::NET, "p2pmsg: aggregated send fell back to plain (could not fund the own half plus the fee for %u cover halves)\n", (unsigned)candidates.size());
                candidates.clear();
                continue;
            }
            throw InsufficientFundsError(txData);
        }

        // Refuse to commit a transaction whose staked commitment already exists
        // in the chain's commitment set. Consensus would reject it in a block
        // (bad-txns-duplicate-staked-commitment) and mempool acceptance would
        // reject it on broadcast -- but by then CommitTransaction has stored it
        // in the wallet, where it lingers as forever-pending and keeps being
        // rebroadcast. Fail the RPC with a clear error instead. The check runs
        // on the wallet's own half, so it applies on the aggregated path too.
        for (const auto& out : res->tx.vout) {
            if (out.IsStakedCommitment() && wallet.chain().hasStakedCommitment(out.blsctData.rangeProof.Vs[0])) {
                throw JSONRPCError(RPC_WALLET_ERROR, "The resulting staked commitment already exists on chain; unstake the existing commitment first or stake a different amount");
            }
        }

        // Input-derived cover sizing (steady-cadence pool only; no on-demand
        // pull -- pulling on the send path would make AGG_ANN a "send
        // imminent" signal, defeating the decoupling the cover model relies
        // on). Once the own half's input count is known, cap the cover at one
        // candidate per COVER_INPUT_RATIO inputs from whatever the background
        // puller has already accumulated, so a small send does not vacuum the
        // whole pool as cover. Fewer candidates always LOWER the required fee,
        // so only a coin found spent in the mempool since the first build can
        // leave the rebuild short. Re-fee and rebuild through the loop (which
        // already falls back on a failed rebuild). The target comes from this
        // first build's input count and is deliberately not recomputed from the
        // rebuilt half, so sizing runs once and cannot keep the loop
        // rebuilding.
        if (aggregate_sends && !cover_sized && !candidates.empty()) {
            cover_sized = true;
            const size_t target = aggregation::TargetCoverCount(res->tx.vin.size());
            if (target < candidates.size()) {
                auto sized = pool->PickForAggregate(target);
                if (!sized.empty()) {
                    candidates = std::move(sized);
                    continue;
                }
            }
        }

        // One-shot cover refinement: now that the own half's inputs are
        // known, re-pick covers whose prev-out types mirror them.
        if (!candidates.empty() && !cover_refined) {
            cover_refined = true;
            RefineCoverSelection(wallet, res->tx, *pool, candidates, attempt.nBLSCTDefaultFee, count_fee, attempt.additionalFee);
        }

        // Pay for the merged input/output counts once the own half's are
        // known: crossing a CompactSize boundary would otherwise leave the
        // aggregate under the fee floor and burn every picked candidate.
        // count_fee only grows, so this rebuilds at most once per boundary.
        // The rebuild runs after the one-shot cover refinement and, at a
        // higher additionalFee, may select more coins: at a count boundary
        // the own half's input mix can drift from the one the refinement
        // matched. Accepted as the rarer cost; refinement is not repeated.
        if (!candidates.empty()) {
            const CAmount needed = aggregation::CombinedCountFee(res->tx, candidates, attempt.nBLSCTDefaultFee);
            if (needed > count_fee) {
                count_fee = needed;
                continue;
            }
        }

        if (!candidates.empty()) {
            std::vector<CTransactionRef> halves;
            halves.reserve(candidates.size() + 1);
            halves.push_back(MakeTransactionRef(res->tx));
            halves.insert(halves.end(), candidates.begin(), candidates.end());

            auto combined = aggregation::CombineHalves(halves);
            CTransactionRef agg_tx;
            bool broadcast_ok = false;
            std::string err_string;
            if (combined) {
                agg_tx = MakeTransactionRef(std::move(*combined));
                broadcast_ok = wallet.chain().broadcastTransaction(agg_tx, wallet.m_default_max_tx_fee, /*relay=*/true, err_string);
            }
            // Evict the picked candidates whether or not the aggregate went
            // through: a broadcast one must not be merged into a second
            // aggregate, and a malformed/stale one must not be re-picked and
            // poison every subsequent send.
            for (const auto& c : candidates) {
                for (const CTxIn& in : c->vin) pool->EvictByInput(in.prevout);
            }
            if (!broadcast_ok) {
                // Falls here on a combine/broadcast failure. Safe (a plain
                // send follows) but log it so the skip is visible.
                LogPrint(BCLog::NET, "p2pmsg: aggregated send fell back to plain (combine/broadcast failed: %s)\n", err_string);
                candidates.clear();
                continue;
            }
            // Record the combined tx as this wallet's send now, as
            // CommitTransaction does on the plain path: waiting for the
            // mempool scan to find it leaves the spent input looking unspent
            // and the change missing to a chained send that fires first.
            // The record of the own half is also what lets its outputs be
            // trusted although the cover halves' inputs are not ours.
            if (!wallet.RecordBroadcastTransaction(agg_tx, res->tx.vout, std::move(mapValue), std::nullopt)) {
                // The aggregate is broadcast, so the send succeeded; failing
                // the RPC now would invite a resend of a tx already out.
                LogPrintf("sendtoblsctaddress: aggregate %s broadcast but not fully recorded by the wallet\n", agg_tx->GetHash().ToString());
            }
        } else {
            const CTransactionRef& tx = MakeTransactionRef(res->tx);

            // Store any wallet-local comment/comment_to on the sender's CWalletTx so
            // listtransactions surfaces them (WalletTxToJSON emits every mapValue key).
            // This is separate from the on-chain BLSCT memo, which the recipient sees.
            wallet.CommitTransaction(tx, std::move(mapValue), /*orderForm=*/{});
        }
        // Only for the build that went out: the loop above discards others.
        LogPastSearchBound(res->pastSearchBoundOutputs);

        // The factory reports which output pays the destination: vout is shuffled
        // for privacy, so the recipient is not at any fixed position.
        std::string outputHash = res->recipientOutputHash.GetHex();
        if (verbose) {
            UniValue entry(UniValue::VOBJ);
            entry.pushKV("outputHash", outputHash);
            return entry;
        }
        return outputHash;
    }
}

namespace {
//! Coins recently spent into a served candidate, with expiry. A candidate is
//! not a mempool transaction, so serving one does NOT remove its coin from the
//! wallet's spendable set — without this ledger every served candidate would
//! reuse the same first coin, and requesters' pools (deduped by input
//! outpoint) would reject all but the first. Two live candidates sharing an
//! input would also conflict if merged into two aggregates. Entries expire
//! with the requester's reply-key TTL; a merged candidate's coin drops out of
//! the wallet's coin set on its own once the aggregate confirms.
std::mutex g_candidate_inputs_mutex;
std::map<COutPoint, int64_t> g_candidate_inputs;

//! Reserve `outpoint` for one candidate. Returns false if still reserved.
bool ReserveCandidateInput(const COutPoint& outpoint, int64_t now)
{
    std::lock_guard<std::mutex> lock(g_candidate_inputs_mutex);
    std::erase_if(g_candidate_inputs, [now](const auto& e) { return e.second <= now; });
    return g_candidate_inputs.emplace(outpoint, now + aggregation::PULL_KEY_TTL_SECONDS).second;
}

//! Release a reservation taken by ReserveCandidateInput. Called on every
//! failure path after a successful reserve: leaking the entry would burn the
//! coin's serving eligibility for PULL_KEY_TTL_SECONDS per failure, and
//! repeated failures on a small wallet would lock out every coin.
void ReleaseCandidateInput(const COutPoint& outpoint)
{
    std::lock_guard<std::mutex> lock(g_candidate_inputs_mutex);
    g_candidate_inputs.erase(outpoint);
}

//! Timestamps of candidates actually SENT, for the rolling serving budget.
//! The per-input reservation above bounds concurrent exposure; this bounds
//! cumulative exposure: without it a puller minting fresh reply keys walks
//! the wallet's coin set as reservations lapse, and with it enumeration
//! saturates at SERVE_MAX_COINS_PER_WINDOW coins per window.
std::vector<int64_t> g_candidates_served;

std::optional<int64_t> TakeServeBudget(int64_t now)
{
    std::lock_guard<std::mutex> lock(g_candidate_inputs_mutex);
    std::erase_if(g_candidates_served, [now](int64_t t) { return t + aggregation::SERVE_WINDOW_SECONDS <= now; });
    if (g_candidates_served.size() >= aggregation::SERVE_MAX_COINS_PER_WINDOW) return std::nullopt;
    g_candidates_served.push_back(now);
    return now;
}

//! Release the slot TakeServeBudget granted, erasing the caller's OWN
//! timestamp rather than pop_back's newest -- with candserve and replycandidate
//! serving concurrently, pop_back would drop a still-succeeding call's entry
//! (leaving the wrong expiry), whereas erasing the exact value returned to this
//! caller is always its own.
void ReturnServeBudget(int64_t slot)
{
    std::lock_guard<std::mutex> lock(g_candidate_inputs_mutex);
    auto it = std::find(g_candidates_served.begin(), g_candidates_served.end(), slot);
    if (it != g_candidates_served.end()) g_candidates_served.erase(it);
}
} // namespace

std::optional<CTransactionRef> BuildAndSendCandidate(wallet::CWallet& wallet, const blsct::PublicKey& reply_key, bool stem, std::string& error)
{
    p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
    if (!transport) {
        error = "p2pmsg disabled";
        return std::nullopt;
    }
    if (!wallet.IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT)) {
        error = "not a BLSCT wallet";
        return std::nullopt;
    }
    if (wallet.IsLocked()) {
        error = "wallet is locked";
        return std::nullopt;
    }
    // Reject an unusable reply key before taking anything: Send would refuse
    // it anyway, after a serve-budget slot, an input reservation and a change
    // address had been spent on a candidate nobody receives.
    if (!p2pmsg::Transport::IsValidRecipient(reply_key)) {
        error = "invalid reply key";
        return std::nullopt;
    }

    const int64_t budget_now = GetTime<std::chrono::seconds>().count();
    const auto budget_slot = TakeServeBudget(budget_now);
    if (!budget_slot) {
        error = "candidate serving budget exhausted for this window";
        return std::nullopt;
    }

    CTransactionRef cand;
    COutPoint reserved_input;
    {
        LOCK(wallet.cs_wallet);
        auto km = wallet.GetBLSCTKeyMan();
        if (!km) {
            ReturnServeBudget(*budget_slot);
            error = "no BLSCT key manager";
            return std::nullopt;
        }

        // Pick a single spendable NAV coin to cover-spend to ourselves.
        std::vector<blsct::InputCandidates> coins;
        wallet::CoinFilterParams params;
        params.only_blsct = true;
        params.token_id = TokenId();
        params.min_amount = 1;
        // nAmountLimit stops gathering once the running total EXCEEDS it, so 0
        // yields exactly one (the largest) coin; MAX_MONEY yields all of them,
        // which candidate serving needs -- each outstanding candidate must
        // spend a distinct coin.
        //
        // Coins with SERVE_MIN_DEPTH confirmations only: a candidate the
        // requester drops, or whose coin a reorg undoes, wastes this serve
        // slot, the reservation and a change address, and fails the
        // requester's aggregate in the reorg case.
        wallet::CCoinControl coin_control;
        coin_control.m_min_depth = aggregation::SERVE_MIN_DEPTH;
        // A null coin control keeps the wallet's avoid-reuse filter; keep it.
        coin_control.m_avoid_address_reuse = true;
        blsct::TxFactory::AddAvailableCoins(&wallet, km, params, coins, /*nAmountLimit=*/MAX_MONEY, &coin_control);
        // Each outstanding candidate must spend a DISTINCT coin (see
        // ReserveCandidateInput), picked UNIFORMLY at random from the free
        // ones. Randomness matters twice: the reservation ledger is in-memory,
        // so after a restart a deterministic pick would rebuild the exact
        // candidate a requester already pools (rejected by its input dedupe);
        // and a predictable choice (e.g. always largest-first, which is how
        // AddAvailableCoins orders coins) would let an observer guess which of
        // a producer's coins back its cover candidates.
        const int64_t now = GetTime<std::chrono::seconds>().count();
        // Rule A (hard cutover): candidates must be range-proved and flagged
        // under the transcript active at tip + 1, or the aggregate they end up
        // in fails consensus verification above the gate.
        const int tip_height = wallet.chain().getHeight().value_or(-1);
        const bool transcript_v2 = (tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height;
        std::vector<size_t> free_idx(coins.size());
        std::iota(free_idx.begin(), free_idx.end(), size_t{0});
        while (!free_idx.empty() && !cand) {
            const size_t pick = static_cast<size_t>(GetRand(free_idx.size()));
            const auto& c = coins[free_idx[pick]];
            free_idx[pick] = free_idx.back();
            free_idx.pop_back();

            const COutPoint outpoint(c.outpoint.hash);
            if (wallet.chain().isSpentInMempool(outpoint)) continue;
            if (!ReserveCandidateInput(outpoint, now)) continue;

            // Self-spend the whole value back to the subaddress the coin was
            // paid to: input value == output value, zero fee (BuildCandidate
            // emits no fee output). Once a requester merges the candidate and it
            // is mined, the coin is still on its address, under its label and
            // account, rather than moved to the change account for having been
            // used as cover. On chain this changes nothing: every BLSCT output
            // gets fresh one-time keys, so paying the same subaddress again is
            // not visible without the view key. Deriving it from the id reserves
            // no subaddress and writes nothing to the address book.
            if (!c.subaddress) {
                ReleaseCandidateInput(outpoint);
                ReturnServeBudget(*budget_slot);
                error = strprintf("could not find the subaddress of candidate coin %s", c.outpoint.hash.GetHex());
                return std::nullopt;
            }
            auto factory = blsct::TxFactory(km);
            factory.SetTranscriptV2(transcript_v2);
            factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, outpoint, c.is_staked_commitment);
            const blsct::SubAddress self_dest = km->GetSubAddress(*c.subaddress);
            // Deliberately a RANDOM blinding key rather than the seed-derived
            // recoverable one. A cover candidate exists to be unlinkable: the
            // scalars of a derived set all share one derivation path, so anyone
            // who learned this wallet's seed could pick its cover halves out of
            // every aggregate it ever contributed to.
            factory.AddOutput(self_dest, c.amount, std::string{blsct::COVER_CANDIDATE_MEMO}, TokenId(), blsct::NORMAL, /*minStake=*/0,
                              /*fSubtractFeeFromAmount=*/false, BlstScalar::Rand(), /*nBLSCTDefaultFee=*/0);
            auto built = factory.BuildCandidate();
            if (!built) {
                // Release the reservation: leaking it burns this coin's serving
                // eligibility for the full TTL per failure.
                ReleaseCandidateInput(outpoint);
                ReturnServeBudget(*budget_slot);
                error = "failed to build candidate";
                return std::nullopt;
            }
            // A transaction spending this coin could have entered the mempool
            // since the pre-check above (the mempool is not locked by
            // cs_wallet); drop it and try another coin rather than serving a
            // dead candidate.
            if (wallet.chain().isSpentInMempool(outpoint)) {
                ReleaseCandidateInput(outpoint);
                continue;
            }
            cand = MakeTransactionRef(built->tx);
            reserved_input = outpoint;
        }
        if (!cand) {
            ReturnServeBudget(*budget_slot);
            error = strprintf("No NAV coin with %d confirmations free to build a candidate from", aggregation::SERVE_MIN_DEPTH);
            return std::nullopt;
        }
    }

    // Encrypt + PoW-grind + send OUTSIDE cs_wallet: none of it touches wallet
    // state, and Send is the expensive part.
    DataStream ss;
    ParamsStream ps{TX_WITH_WITNESS, ss};
    ps << cand;
    auto bytes = MakeUCharSpan(ss);
    std::vector<uint8_t> body(bytes.begin(), bytes.end());
    if (!transport->Send(reply_key, p2pmsg::PayloadKind::CANDIDATE_TX, std::move(body), stem)) {
        // Only shutdown gets here (the key was checked above). Give back the
        // reservation and the budget slot; the change address stays burned.
        ReleaseCandidateInput(reserved_input);
        ReturnServeBudget(*budget_slot);
        error = "p2pmsg send failed (shutting down)";
        return std::nullopt;
    }
    return cand;
}

void ServeCandidateRequests(const std::vector<std::shared_ptr<wallet::CWallet>>& wallets)
{
    aggregation::CandidateRequestQueue* queue = aggregation::GetActiveRequestQueue();
    if (!queue || wallets.empty()) return;
    const int64_t now = GetTime<std::chrono::seconds>().count();
    for (const auto& reply_key : queue->Claim(aggregation::SERVE_MAX_PER_TICK, now)) {
        // First wallet able to fund a candidate answers; a request no wallet
        // can serve is dropped (claimed already) and the requester re-pulls.
        for (const auto& w : wallets) {
            std::string error;
            if (BuildAndSendCandidate(*w, reply_key, /*stem=*/true, error)) break;
        }
    }
}
} // namespace blsct

//! For RPCs that cannot work without the private spend key.
static void EnsureSpendKeyAvailable(const wallet::CWallet& wallet)
{
    // A wallet without a key manager is left to the RPC's own checks.
    const blsct::KeyMan* blsct_km = wallet.GetBLSCTKeyMan();
    if (blsct_km && blsct_km->LacksSpendKeyByDesign()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "This wallet has no private spend key. Use the wallet that holds the spend key.");
    }
}

//! The receive and change destinations of a swap half, drawn in that order.
//! util::Result::value() is an assert() and navio keeps assertions on, so a
//! draw the key manager refuses has to fail the call instead.
static std::pair<blsct::DoublePublicKey, blsct::DoublePublicKey> GetSwapDestinations(blsct::KeyMan& km)
{
    const auto draw = [&km](const int64_t account) {
        const auto op_dest = km.GetNewDestination(account);
        if (!op_dest) {
            throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
        }
        return std::get<blsct::DoublePublicKey>(*op_dest);
    };
    // A braced list evaluates left to right, which a call's arguments need not.
    return {draw(0), draw(blsct::CHANGE_ACCOUNT)};
}

static RPCHelpMan aggregatesend()
{
    return RPCHelpMan{
        "aggregatesend",
        "\nSend `amount` to a BLSCT `address`, aggregating the spend with up to\n"
        "`max_candidates` fee-0 cover candidates from the node's pool so the\n"
        "broadcast transaction hides which outputs are yours. The wallet builds\n"
        "and signs its own half (over-funding the fee to cover the combined\n"
        "weight), combines with the pool candidates, and broadcasts.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The destination BLSCT address"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount to send"},
            {"max_candidates", RPCArg::Type::NUM, RPCArg::Default{16}, "Maximum cover candidates to merge"},
            {"min_privacy", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, blsct::MIN_PRIVACY_HELP},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "The broadcast aggregate transaction id"},
            {RPCResult::Type::NUM, "candidates_merged", "How many cover candidates were merged"},
        }},
        RPCExamples{HelpExampleCli("aggregatesend", "\"<blsctaddress>\" 1.0 16")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            aggregation::CandidatePool* pool = aggregation::GetActivePool();
            if (!pool) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            blsct::EnsureBlsctWallet(*pwallet);
            EnsureSpendKeyAvailable(*pwallet);
            // Lock first, so that a relock cannot follow the check.
            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            CTxDestination dest = DecodeDestination(request.params[0].get_str());
            if (!std::holds_alternative<blsct::DoublePublicKey>(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Not a BLSCT address");
            }
            const CAmount amount = AmountFromValue(request.params[1]);
            size_t max_k = request.params[2].isNull() ? aggregation::POOL_MAX_COMBINED
                                                      : request.params[2].getInt<int64_t>();
            if (max_k > aggregation::POOL_MAX_COMBINED) max_k = aggregation::POOL_MAX_COMBINED;
            // Parsed first, so a bad value is refused before any work.
            const auto min_privacy = blsct::ParseMinPrivacy(request.params[3]);

            // Pull cover candidates first so we know how much extra fee to fund.
            std::vector<CTransactionRef> candidates = pool->PickForAggregate(max_k);
            const CAmount rate = Params().GetConsensus().nBLSCTDefaultFee;
            CAmount extra = aggregation::RequiredCandidateFee(candidates, rate);

            // Build (do not commit) the wallet's own half, over-funding the fee.
            blsct::SubAddress sub_dest(std::get<blsct::DoublePublicKey>(dest));
            blsct::CreateTransactionData txData{sub_dest, amount, "aggregatesend"};
            txData.nBLSCTDefaultFee = rate;
            txData.additionalFee = extra;
            txData.fPadOutputs = gArgs.GetBoolArg("-blsctpadoutputs", blsct::DEFAULT_BLSCT_PAD_OUTPUTS);
            txData.minPrivacyMilliBits = min_privacy;
            const auto build_own = [&] {
                return blsct::BuildUnconflicted(*pwallet, txData.excludedInputs, [&] {
                    return blsct::TxFactory::CreateTransaction(pwallet.get(), pwallet->GetBLSCTKeyMan(), txData);
                });
            };
            auto own = build_own();
            if (!own) throw blsct::InsufficientFundsError(txData);

            // Input-derived cover sizing, steady-cadence pool only (no
            // on-demand pull/wait; see SendTransaction). Cap the cover at the
            // input-derived target AND the caller's max_candidates, drawn from
            // what the background puller already holds. Rebuild only if the
            // sized set moves the fee, and keep the earlier (own,candidates)
            // pair if that rebuild fails rather than erroring a working send,
            // unless the rebuild found a coin of `own` spent in the mempool.
            {
                const size_t target = std::min(aggregation::TargetCoverCount(own->tx.vin.size()), max_k);
                auto sized = target < candidates.size() ? pool->PickForAggregate(target) : std::vector<CTransactionRef>{};
                if (!sized.empty()) {
                    const CAmount sized_extra = aggregation::RequiredCandidateFee(sized, rate);
                    if (sized_extra == extra) {
                        candidates = std::move(sized);
                    } else {
                        txData.additionalFee = sized_extra;
                        auto resized = build_own();
                        if (resized) {
                            own = resized;
                            extra = sized_extra;
                            candidates = std::move(sized);
                        } else {
                            for (const CTxIn& in : own->tx.vin) {
                                if (txData.excludedInputs.contains(in.prevout)) {
                                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Not enough funds available");
                                }
                            }
                            txData.additionalFee = extra; // keep the earlier half + candidates
                        }
                    }
                }
            }

            // Now that the own half's inputs are known, re-pick covers whose
            // prev-out types mirror them. This runs before the count-fee loop
            // below, so the half is still funded for `extra` alone. Not moving
            // the fee matters doubly here: a failed rebuild errors this RPC
            // rather than falling back to a plain send.
            blsct::RefineCoverSelection(*pwallet, own->tx, *pool, candidates, rate, /*count_fee=*/0, extra);

            // Pay for the merged input/output counts crossing a CompactSize
            // boundary (see SendTransaction); count_fee only grows, so this
            // rebuilds at most once per boundary. As there, the rebuild comes
            // after refinement and may reselect coins, so at a boundary the
            // input mix the refinement matched can change.
            for (CAmount count_fee = 0;;) {
                const CAmount needed = aggregation::CombinedCountFee(own->tx, candidates, rate);
                if (needed <= count_fee) break;
                count_fee = needed;
                txData.additionalFee = extra + count_fee;
                own = build_own();
                if (!own) throw blsct::InsufficientFundsError(txData, " to cover the extra fee for the merged input/output count");
            }

            std::vector<CTransactionRef> halves;
            halves.push_back(MakeTransactionRef(own->tx));
            for (const auto& c : candidates) halves.push_back(c);

            // Evict the picked candidates from the pool whether or not this
            // aggregate succeeds. On failure this is what stops a malformed or
            // stale candidate from being re-picked on every subsequent call
            // (permanent DoS); on success it prevents double-spending a
            // candidate into a second aggregate.
            const auto evict_candidates = [&]() {
                for (size_t i = 1; i < halves.size(); ++i)
                    for (const CTxIn& in : halves[i]->vin) pool->EvictByInput(in.prevout);
            };

            auto combined = aggregation::CombineHalves(halves);
            if (!combined) {
                evict_candidates();
                throw JSONRPCError(RPC_VERIFY_ERROR, "combine failed (duplicate input?)");
            }

            CTransactionRef tx = MakeTransactionRef(std::move(*combined));
            std::string err_string;
            if (!pwallet->chain().broadcastTransaction(tx, pwallet->m_default_max_tx_fee, /*relay=*/true, err_string)) {
                evict_candidates();
                throw JSONRPCError(RPC_TRANSACTION_ERROR, err_string);
            }

            evict_candidates();
            // Only for the own half that went out, not a resize discarded.
            blsct::LogPastSearchBound(own->pastSearchBoundOutputs);
            // Record the aggregate as this wallet's send now, as the send
            // path does: otherwise a chained send can reselect the spent
            // inputs before the mempool sync callback marks them, and the
            // change stays untrusted until it confirms.
            if (!pwallet->RecordBroadcastTransaction(tx, own->tx.vout, {}, std::nullopt)) {
                // The aggregate is broadcast, so the send succeeded; failing
                // the RPC now would invite a resend of a tx already out.
                LogPrintf("aggregatesend: aggregate %s broadcast but not fully recorded by the wallet\n", tx->GetHash().ToString());
            }

            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", tx->GetHash().GetHex());
            o.pushKV("candidates_merged", (uint64_t)(halves.size() - 1));
            return o;
        },
    };
}

static RPCHelpMan replycandidate()
{
    return RPCHelpMan{
        "replycandidate",
        "\nAnswer one candidate pull request: build a fee-0 cover candidate from one\n"
        "of the wallet's own coins (a value-balanced self-spend with no fee output)\n"
        "and send it as a CANDIDATE_TX encrypted 1:1 to the requester's reply key.\n"
        "Only the requester learns the candidate, so the cover it provides in a\n"
        "later aggregate cannot be subtracted out by other bus observers. This is\n"
        "the candidate *producer*: run it against the reply keys queued by the\n"
        "node's AGG_ANN handler (listpendingcandidaterequests), e.g. from\n"
        "navio-p2pmsg -producecandidates.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"reply_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The requester's reply session pubkey (from listpendingcandidaterequests)"},
            {"stem", RPCArg::Type::BOOL, RPCArg::Default{true}, "Send via the Dandelion stem variant"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "candidate_txid", "The candidate half-transaction id"},
            {RPCResult::Type::ARR, "inputs", "Output hashes spent by the candidate", {{RPCResult::Type::STR_HEX, "", "outpoint hash"}}},
            {RPCResult::Type::STR_HEX, "hex", "The serialized candidate half-transaction that was sent"},
        }},
        RPCExamples{HelpExampleCli("replycandidate", "\"<replypubkeyhex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
            if (!transport) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            EnsureSpendKeyAvailable(*pwallet);
            blsct::PublicKey reply_key;
            if (!reply_key.SetVch(ParseHex(request.params[0].get_str()))) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid reply_pubkey");
            }
            const bool stem = request.params[1].isNull() ? true : request.params[1].get_bool();

            std::string error;
            auto cand = blsct::BuildAndSendCandidate(*pwallet, reply_key, stem, error);
            if (!cand) throw JSONRPCError(RPC_WALLET_ERROR, error);

            UniValue o(UniValue::VOBJ);
            o.pushKV("candidate_txid", (*cand)->GetHash().GetHex());
            // The candidate's input outpoints, so callers (and tests) can
            // verify the exact coin later reappears inside an aggregate.
            UniValue ins(UniValue::VARR);
            for (const CTxIn& in : (*cand)->vin) ins.push_back(in.prevout.hash.GetHex());
            o.pushKV("inputs", ins);
            o.pushKV("hex", EncodeHexTx(**cand));
            return o;
        },
    };
}

static RPCHelpMan acceptquotewallet()
{
    return RPCHelpMan{
        "acceptquotewallet",
        "\nAccept a collected RFQ quote using this wallet: the wallet builds and\n"
        "signs its own unbalanced taker half (paying the quoted sell amount from\n"
        "its coins, receiving the quoted fill of the buy token), combines it with\n"
        "the maker's half, and broadcasts the atomic swap. The maker's quote half\n"
        "is expected to over-fund the combined fee.\n\n"
        "A quote from replyquote or broadcastorder pays the fee for the whole swap,\n"
        "with room for a taker half of up to candidate_weight bytes (see\n"
        "getaggregationhint). Each coin spent adds to that half. A swap that would\n"
        "carry less than the minimum fee is refused before it is broadcast, and the\n"
        "error says whether to combine coins first or to choose another quote.\n\n"
        "max_pay / min_recv are slippage bounds: the accept is rejected unless the\n"
        "quote charges at most max_pay of the sell token and delivers at least\n"
        "min_recv of the buy token.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The RFQ request uuid"},
            {"quote_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The chosen quote id"},
            {"max_pay", RPCArg::Type::NUM, RPCArg::Optional::NO, "Max sell-token amount willing to pay (slippage bound)"},
            {"min_recv", RPCArg::Type::NUM, RPCArg::Optional::NO, "Min buy-token amount required to receive (slippage bound)"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The broadcast swap transaction id"},
        RPCExamples{HelpExampleCli("acceptquotewallet", "\"<uuid>\" \"<quote_id>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            rfq::MatcherRegistry* matcher = rfq::GetActiveMatcher();
            if (!matcher) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            EnsureSpendKeyAvailable(*pwallet);

            const uint256 uuid(ParseHashV(request.params[0], "uuid"));
            const uint256 quote_id(ParseHashV(request.params[1], "quote_id"));
            const CAmount max_pay = request.params[2].getInt<int64_t>();
            const CAmount min_recv = request.params[3].getInt<int64_t>();
            if (max_pay < 0 || !MoneyRange(max_pay) || min_recv < 0 || !MoneyRange(min_recv)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "max_pay/min_recv out of range");
            }

            // Atomically claim the quote (fetch + claim the request) so two
            // concurrent accepts of the same uuid cannot each build a conflicting
            // taker half. ClaimQuote also returns the quote's token pair, so we no
            // longer need a separate GetRequest lookup.
            auto claimed = matcher->ClaimQuote(uuid, quote_id);
            if (!claimed) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown quote");
            // Until the swap is broadcast, every failure below hands the claim
            // back, so the taker can retry or accept another quote instead of
            // losing the whole request.
            rfq::ClaimGuard claim{*matcher, uuid, claimed->token};
            if (!claimed->quote.half_tx) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown quote");
            const rfq::RfqQuote& quote = claimed->quote;

            // Slippage guard. The taker half must commit the SAME amounts the
            // maker's (confidential) half expects, or the combined BLSCT balance
            // proof fails to verify and no funds move — so we cannot be tricked
            // into amounts other than the ones we build. What balance alone does
            // NOT protect is an unfavourable *rate*: a perfectly balanced tx can
            // still pay 1000 to receive 1. So gate the committed amounts against
            // the caller's own max_pay/min_recv bounds. The two checks together
            // are complete: a mutated/forged quote whose half_tx disagrees with
            // its advertised numbers fails to combine (caught by balance), and an
            // honest-but-bad rate is rejected here by the bound. The quote is
            // otherwise unauthenticated, so these bounds are the taker's only
            // trust anchor — never widen them from the quote's own fields.
            if (quote.sell_cost > max_pay) throw JSONRPCError(RPC_VERIFY_ERROR, "quote sell_cost exceeds max_pay");
            if (quote.fill < min_recv) throw JSONRPCError(RPC_VERIFY_ERROR, "quote fill below min_recv");
            // Honor the quote's own expiry: an expired quote must not be
            // executed. `order_expiry == 0` means "no expiry set" (accepted).
            if (quote.order_expiry != 0) {
                const int64_t now = GetTime<std::chrono::seconds>().count();
                if (quote.order_expiry < now) throw JSONRPCError(RPC_VERIFY_ERROR, "quote has expired");
            }

            // Lock first, so that a relock cannot follow the check.
            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);
            auto km = pwallet->GetOrCreateBLSCTKeyMan();

            // Gather sell-token coins covering the quote's sell_cost.
            wallet::CoinFilterParams params;
            params.only_blsct = true;
            params.token_id = quote.sell;
            params.min_amount = 1;
            // Rule A (hard cutover): the taker half must be range-proved and
            // flagged under the transcript active at tip + 1 (see BuildTx).
            const int tip_height = pwallet->chain().getHeight().value_or(-1);
            const bool transcript_v2 = (tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height;

            std::optional<blsct::SubAddress> taker_recv;
            std::optional<blsct::DoublePublicKey> change;
            size_t pastSearchBound = 0;
            std::set<COutPoint> excluded_inputs;
            auto taker_half = blsct::BuildUnconflicted(*pwallet, excluded_inputs, [&] {
                // Recursive: acceptquotewallet already holds it, but the
                // analysis cannot see that through the lambda.
                LOCK(pwallet->cs_wallet);
                std::vector<blsct::InputCandidates> candidates;
                // Gather up to the amount we must pay: nAmountLimit=0 would stop
                // the selection after a single candidate (the loop pushes, then
                // breaks once the total exceeds the limit), so a balance split
                // across several coins could never fund the swap. The bare
                // requirement is enough here: the taker half is built with
                // rate 0 / additionalFee 0, so no fee headroom is needed.
                blsct::TxFactory::AddAvailableCoins(pwallet.get(), km, params, candidates, /*nAmountLimit=*/quote.sell_cost, /*coin_control=*/nullptr, excluded_inputs);

                auto factory = blsct::TxFactory(km);
                factory.SetTranscriptV2(transcript_v2);
                CAmount gathered = 0;
                for (const auto& c : candidates) {
                    if (gathered >= quote.sell_cost) break;
                    factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, COutPoint(c.outpoint.hash), c.is_staked_commitment);
                    gathered += c.amount;
                }
                if (gathered < quote.sell_cost) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Not enough of the sell token");
                }

                if (!taker_recv) {
                    const auto [recv_keys, change_keys] = GetSwapDestinations(*km);
                    taker_recv.emplace(recv_keys);
                    change = change_keys;
                }

                // The taker pays no fee (rate 0 -> zero-value fee output); the maker's
                // half over-funds the combined fee. Taker pays quote.sell, receives
                // quote.buy. These committed amounts must match the maker half for the
                // combined balance proof to verify (see slippage note above).
                // The base builder, which only counts outputs past the recovery
                // search bound: the swap can still fail to combine or broadcast,
                // so log them below once it has gone out.
                pastSearchBound = 0;
                return factory.blsct::TxFactoryBase::BuildUnbalancedHalf(
                    *change, *taker_recv,
                    /*pay_token=*/quote.sell, /*pay_amount=*/quote.sell_cost,
                    /*recv_token=*/quote.buy, /*recv_amount=*/quote.fill,
                    /*nBLSCTDefaultFee=*/0, /*additionalFee=*/0, &pastSearchBound);
            });
            if (!taker_half) throw JSONRPCError(RPC_WALLET_ERROR, "failed to build taker half");

            const CTransactionRef taker_tx{MakeTransactionRef(taker_half.value())};
            std::vector<CTransactionRef> halves{taker_tx, quote.half_tx};
            auto combined = aggregation::CombineHalves(halves);
            if (!combined) throw JSONRPCError(RPC_VERIFY_ERROR, "combine failed");

            CTransactionRef tx = MakeTransactionRef(std::move(*combined));

            // The consensus minimum fee, checked here because the mempool's
            // refusal does not tell the taker what to do about it. Only the
            // whole swap counts: a maker may pay more or less than the usual.
            const CAmount rate = Params().GetConsensus().nBLSCTDefaultFee;
            const CAmount fee = tx->GetBLSCTFee();
            const CAmount needed = blsct::GetTransactionWeight(*tx) * rate;
            if (fee < needed) {
                // Combining coins helps only if a half of the usual size
                // would have been paid for. Merged, our half adds less than
                // its own size, so compare what it adds.
                const int64_t added = blsct::GetTransactionWeight(*tx) - blsct::GetTransactionWeight(*quote.half_tx);
                const int64_t excess = added - aggregation::CANDIDATE_WEIGHT_ESTIMATE;
                if (fee >= needed - excess * rate) {
                    throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
                        "This wallet's half adds %d bytes to the swap, spending %u coins, more than the %d bytes a quote normally pays the fee for. "
                        "Combine your coins first, then accept again. For NAV use consolidate. For a token, send yourself at least the amount the swap pays "
                        "in one sendtokentoblsctaddress, which needs NAV for its fee",
                        added, taker_tx->vin.size(), aggregation::CANDIDATE_WEIGHT_ESTIMATE));
                }
                throw JSONRPCError(RPC_VERIFY_ERROR, strprintf(
                    "The quote does not pay enough fee for this swap (it pays %s NAV, %s NAV is needed): choose another quote",
                    FormatMoney(fee), FormatMoney(needed)));
            }

            std::string err_string;
            if (!pwallet->chain().broadcastTransaction(tx, pwallet->m_default_max_tx_fee, /*relay=*/true, err_string))
                throw JSONRPCError(RPC_TRANSACTION_ERROR, err_string);
            blsct::LogPastSearchBound(pastSearchBound);

            // The swap is out: the request is done, not retryable.
            claim.Finish();

            // Record the swap as this wallet's own now, so its inputs are
            // spent and its change is trusted without waiting for the mempool
            // sync callback. The received output is funded only by the
            // maker's inputs, so it stays out of the own-half set and
            // untrusted until the swap confirms (see CachedTxIsTrusted and
            // #511). Our own fee is
            // what our half's fee outputs carry: nothing today, since the
            // maker's half funds the whole fee.
            const CTxDestination recv_dest{taker_recv->GetKeys()};
            std::vector<CTxOut> own_outputs;
            for (const CTxOut& out : taker_half->vout) {
                if (km->GetDestination(out) != recv_dest) own_outputs.push_back(out);
            }
            if (own_outputs.size() + 1 != taker_half->vout.size()) {
                // Recording without excluding the received output would
                // trust it; leave the swap to the sync callback instead,
                // which records it untrusted as a whole.
                LogPrintf("acceptquotewallet: swap %s broadcast but not recorded: received output not identified\n", tx->GetHash().ToString());
            } else if (!pwallet->RecordBroadcastTransaction(tx, own_outputs, {}, /*own_fee=*/taker_tx->GetBLSCTFee())) {
                // The swap is broadcast; failing the RPC now would lose the
                // id of a tx already out.
                LogPrintf("acceptquotewallet: swap %s broadcast but not fully recorded by the wallet\n", tx->GetHash().ToString());
            }
            return tx->GetHash().GetHex();
        },
    };
}

static RPCHelpMan broadcastorder()
{
    return RPCHelpMan{
        "broadcastorder",
        "\nPublish a standing swap order: this wallet builds and signs an unbalanced\n"
        "half-transaction offering `offer_amount` of `offer_token` for `want_amount`\n"
        "of `want_token`, wraps it in a quote, caches it locally, and broadcasts it\n"
        "over the p2pmsg bus as an ORDER_ANN so peers cache it and can answer RFQs\n"
        "on the maker's behalf. The half over-funds the fee so a taker can accept\n"
        "with a fee-free half.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"offer_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker offers: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"offer_amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount of offer_token to deliver"},
            {"want_token", RPCArg::Type::STR, RPCArg::Optional::NO, "Token the maker wants: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
            {"want_amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount of want_token to receive"},
            {"expiry", RPCArg::Type::NUM, RPCArg::Optional::NO, "Unix time the order expires (capped to 14 days)"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "quote_id", "Identifier of the broadcast standing order"},
        RPCExamples{HelpExampleCli("broadcastorder", "\"\" 1.0 \"01...\" 1000 1893456000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
            rfq::OrderCache* orders = rfq::GetActiveOrderCache();
            if (!transport || !orders) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            EnsureSpendKeyAvailable(*pwallet);

            const TokenId offer_token = ParseTokenIdV(request.params[0], "offer_token");
            const CAmount offer_amount = AmountFromValue(request.params[1]);
            const TokenId want_token = ParseTokenIdV(request.params[2], "want_token");
            const CAmount want_amount = AmountFromValue(request.params[3]);
            const int64_t expiry = request.params[4].getInt<int64_t>();

            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);
            auto km = pwallet->GetOrCreateBLSCTKeyMan();

            // Gather offer-token coins covering offer_amount (+ NAV for the fee
            // if offer_token is not NAV — the maker funds the whole combined fee).
            wallet::CoinFilterParams params;
            params.only_blsct = true;
            params.token_id = offer_token;
            params.min_amount = 1;
            // Rule A (hard cutover): the order half must be range-proved and
            // flagged under the transcript active at tip + 1 (see BuildTx).
            const int tip_height = pwallet->chain().getHeight().value_or(-1);
            const bool transcript_v2 = (tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height;
            const CAmount rate = Params().GetConsensus().nBLSCTDefaultFee;
            // Over-fund the fee for a generous taker-half allowance so the
            // combined swap clears the consensus minimum.
            const CAmount extra = static_cast<CAmount>(aggregation::CANDIDATE_WEIGHT_ESTIMATE) * rate;

            std::optional<blsct::SubAddress> maker_recv;
            std::optional<blsct::DoublePublicKey> change;
            std::set<COutPoint> excluded_inputs;
            auto half = blsct::BuildUnconflicted(*pwallet, excluded_inputs, [&] {
                // Recursive: broadcastorder already holds it, but the
                // analysis cannot see that through the lambda.
                LOCK(pwallet->cs_wallet);
                std::vector<blsct::InputCandidates> candidates;
                // Gather with MAX_MONEY so coins beyond the bare offer remain
                // available as fee spares: when the offer token IS NAV the same
                // coins must also cover the fee, whose exact size is only known
                // once the half is built (see TxFactoryBase::BuildHalfAddingSpares).
                blsct::TxFactory::AddAvailableCoins(pwallet.get(), km, params, candidates, /*nAmountLimit=*/MAX_MONEY, /*coin_control=*/nullptr, excluded_inputs);

                auto factory = blsct::TxFactory(km);
                factory.SetTranscriptV2(transcript_v2);
                CAmount gathered = 0;
                size_t used = 0;
                for (; used < candidates.size() && gathered < offer_amount; ++used) {
                    const auto& c = candidates[used];
                    factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, COutPoint(c.outpoint.hash), c.is_staked_commitment);
                    gathered += c.amount;
                }
                if (gathered < offer_amount) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Not enough of the offer token");

                // Fee spares: unused NAV coins the retry loop can add if the half
                // cannot cover its (weight-dependent) fee. For a NAV offer these
                // are the remaining candidates; for a token offer, the wallet's
                // NAV coins, the first of which is seeded up front so the initial
                // build attempt is not guaranteed to fail for lack of any NAV.
                std::vector<blsct::InputCandidates> fee_spares;
                size_t first_spare = 0;
                if (offer_token == TokenId()) {
                    fee_spares = std::move(candidates);
                    first_spare = used;
                } else {
                    wallet::CoinFilterParams np; np.only_blsct = true; np.token_id = TokenId(); np.min_amount = 1;
                    blsct::TxFactory::AddAvailableCoins(pwallet.get(), km, np, fee_spares, /*nAmountLimit=*/MAX_MONEY, /*coin_control=*/nullptr, excluded_inputs);
                    if (fee_spares.empty()) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No NAV to fund the order fee");
                    const auto& c = fee_spares.front();
                    factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, COutPoint(c.outpoint.hash), c.is_staked_commitment);
                    first_spare = 1;
                }

                if (!maker_recv) {
                    const auto [recv_keys, change_keys] = GetSwapDestinations(*km);
                    maker_recv.emplace(recv_keys);
                    change = change_keys;
                }

                return factory.BuildHalfAddingSpares(fee_spares, first_spare, [&] {
                    return factory.BuildUnbalancedHalf(
                        *change, *maker_recv,
                        /*pay_token=*/offer_token, /*pay_amount=*/offer_amount,
                        /*recv_token=*/want_token, /*recv_amount=*/want_amount,
                        rate, /*additionalFee=*/extra);
                });
            });
            if (!half) throw JSONRPCError(RPC_WALLET_ERROR, "failed to build order half");

            rfq::RfqQuote q;
            q.uuid = uint256();                 // standing order: bound to an RFQ at match time
            q.quote_id = GetRandHash();
            q.half_tx = MakeTransactionRef(half.value());
            q.buy = offer_token;                // buy-token the taker receives
            q.sell = want_token;                // sell-token the taker pays
            q.fill = offer_amount;              // buy-token the taker receives
            q.sell_cost = want_amount;          // sell-token the taker pays
            q.order_expiry = expiry;
            // Sign under a fresh, single-use key (not the persistent inbox
            // identity) so this order is not linkable to our other RFQ traffic.
            std::tie(q.session_eph, q.maker_sig) = transport->SignEphemeral(q.SigningHash());

            const int64_t now = GetTime<std::chrono::seconds>().count();
            orders->StoreOrder(q, now); // cache locally too

            DataStream ss;
            ParamsStream ps{TX_WITH_WITNESS, ss};
            ps << q;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());
            if (!transport->Send(p2pmsg::BroadcastPubKey(),
                                 p2pmsg::PayloadKind::ORDER_ANN, std::move(body), /*stem=*/false)) {
                throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg send failed (shutting down)");
            }

            return q.quote_id.GetHex();
        },
    };
}

static RPCHelpMan replyquote()
{
    return RPCHelpMan{
        "replyquote",
        "\nAnswer a pending matched RFQ request (see listpendingquoterequests): this\n"
        "wallet builds and signs the unbalanced quote half — delivering `fill` of the\n"
        "requested buy token, receiving `sell_cost` of the sell token — wraps it in a\n"
        "quote bound to the request uuid, and sends it encrypted to the requester's\n"
        "reply key over the p2pmsg bus. The half over-funds the fee so the taker can\n"
        "accept with a fee-free half.\n"
        "A reply that fails leaves the request pending, to retry until it expires or,\n"
        "when the list is full, a newer request takes its place.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"uuid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The pending request uuid to answer"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "quote_id", "Identifier of the sent quote"},
        RPCExamples{HelpExampleCli("replyquote", "\"<uuid>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;
            rfq::MatcherRegistry* matcher = rfq::GetActiveMatcher();
            p2pmsg::Transport* transport = p2pmsg::GetActiveTransport();
            if (!matcher || !transport) throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg disabled");
            EnsureSpendKeyAvailable(*pwallet);

            // Lock first, so that a relock cannot follow the check.
            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            const uint256 uuid(ParseHashV(request.params[0], "uuid"));
            // Claim the request so that no other reply answers it, and hand it
            // back if this one fails.
            auto claimed = matcher->ClaimPendingMatch(uuid);
            if (!claimed) throw JSONRPCError(RPC_INVALID_PARAMETER, "no pending request with that uuid");
            rfq::ClaimGuard claim{*matcher, uuid, claimed->token};
            const rfq::MatcherRegistry::PendingMatch* pm = &claimed->match;

            // We deliver the taker's buy token (pm->fill) and receive their sell
            // token (pm->sell_cost). buy/sell are from the taker's perspective.
            const TokenId pay_token = pm->req.buy;   // we pay what the taker buys
            const TokenId recv_token = pm->req.sell;  // we receive what the taker sells

            auto km = pwallet->GetOrCreateBLSCTKeyMan();

            wallet::CoinFilterParams params;
            params.only_blsct = true;
            params.token_id = pay_token;
            params.min_amount = 1;
            // Rule A (hard cutover): the quote half must be range-proved and
            // flagged under the transcript active at tip + 1 (see BuildTx).
            const int tip_height = pwallet->chain().getHeight().value_or(-1);
            const bool transcript_v2 = (tip_height + 1) >= Params().GetConsensus().nBLSCTProofV2Height;
            const CAmount rate = Params().GetConsensus().nBLSCTDefaultFee;
            const CAmount extra = static_cast<CAmount>(aggregation::CANDIDATE_WEIGHT_ESTIMATE) * rate;

            std::optional<blsct::SubAddress> maker_recv;
            std::optional<blsct::DoublePublicKey> change;
            std::set<COutPoint> excluded_inputs;
            auto half = blsct::BuildUnconflicted(*pwallet, excluded_inputs, [&] {
                // Recursive: replyquote already holds it, but the analysis
                // cannot see that through the lambda.
                LOCK(pwallet->cs_wallet);
                std::vector<blsct::InputCandidates> candidates;
                // MAX_MONEY: leftovers double as fee spares when the pay token is
                // NAV (see broadcastorder).
                blsct::TxFactory::AddAvailableCoins(pwallet.get(), km, params, candidates, /*nAmountLimit=*/MAX_MONEY, /*coin_control=*/nullptr, excluded_inputs);

                auto factory = blsct::TxFactory(km);
                factory.SetTranscriptV2(transcript_v2);
                CAmount gathered = 0;
                size_t used = 0;
                for (; used < candidates.size() && gathered < pm->fill; ++used) {
                    const auto& c = candidates[used];
                    factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, COutPoint(c.outpoint.hash), c.is_staked_commitment);
                    gathered += c.amount;
                }
                if (gathered < pm->fill) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Not enough of the pay token");

                std::vector<blsct::InputCandidates> fee_spares;
                size_t first_spare = 0;
                if (pay_token == TokenId()) {
                    fee_spares = std::move(candidates);
                    first_spare = used;
                } else {
                    wallet::CoinFilterParams np; np.only_blsct = true; np.token_id = TokenId(); np.min_amount = 1;
                    blsct::TxFactory::AddAvailableCoins(pwallet.get(), km, np, fee_spares, /*nAmountLimit=*/MAX_MONEY, /*coin_control=*/nullptr, excluded_inputs);
                    if (fee_spares.empty()) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No NAV to fund the quote fee");
                    const auto& c = fee_spares.front();
                    factory.blsct::TxFactoryBase::AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, COutPoint(c.outpoint.hash), c.is_staked_commitment);
                    first_spare = 1;
                }

                if (!maker_recv) {
                    const auto [recv_keys, change_keys] = GetSwapDestinations(*km);
                    maker_recv.emplace(recv_keys);
                    change = change_keys;
                }

                return factory.BuildHalfAddingSpares(fee_spares, first_spare, [&] {
                    return factory.BuildUnbalancedHalf(
                        *change, *maker_recv,
                        /*pay_token=*/pay_token, /*pay_amount=*/pm->fill,
                        /*recv_token=*/recv_token, /*recv_amount=*/pm->sell_cost,
                        rate, /*additionalFee=*/extra);
                });
            });
            if (!half) throw JSONRPCError(RPC_WALLET_ERROR, "failed to build quote half");

            rfq::RfqQuote q;
            q.uuid = uuid;
            q.quote_id = GetRandHash();
            q.half_tx = MakeTransactionRef(half.value());
            // Self-describing token pair (taker's perspective): buy = what we pay
            // out, sell = what we receive. The taker relies on these for matching
            // and to build the balancing half.
            q.buy = pay_token;   // == pm->req.buy
            q.sell = recv_token; // == pm->req.sell
            q.fill = pm->fill;
            q.sell_cost = pm->sell_cost;
            q.order_expiry = pm->req.expiry;
            // Fresh single-use signing key: unlinkable from our other quotes.
            std::tie(q.session_eph, q.maker_sig) = transport->SignEphemeral(q.SigningHash());

            DataStream ss;
            ParamsStream ps{TX_WITH_WITNESS, ss};
            ps << q;
            auto bytes = MakeUCharSpan(ss);
            std::vector<uint8_t> body(bytes.begin(), bytes.end());
            // Encrypt the quote to the requester's reply key (confidential).
            if (!transport->Send(pm->req.reply_key, p2pmsg::PayloadKind::RFQ_QUOTE,
                                 std::move(body), /*stem=*/false)) {
                throw JSONRPCError(RPC_MISC_ERROR, "p2pmsg send failed (invalid reply key, or shutting down)");
            }
            claim.Finish(); // answered: one quote per request

            return q.quote_id.GetHex();
        },
    };
}

//! The sending, minting and staking RPCs return an output hash, not a txid:
//! gettransaction would treat it as a txid and, on an output-storage wallet,
//! answer with an entry synthesised around the output instead of the
//! transaction.
static const std::string OUTPUT_HASH_NOT_TXID{"This is not a transaction id: use gettxfromoutputhash to find the transaction."};

UniValue CreateTokenOrNft(const RPCHelpMan& self, const JSONRPCRequest& request, const blsct::TokenType& type)
{
    std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    EnsureSpendKeyAvailable(*pwallet);
    auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();
    EnsureWalletIsUnlocked(*pwallet);

    std::map<std::string, UniValue> metadata;
    if (!request.params[0].isNull() && !request.params[0].get_obj().empty())
        request.params[0].get_obj().getObjMap(metadata);

    std::map<std::string, std::string> mapMetadata;

    for (auto& it : metadata) {
        if (it.second.isNull() || !it.second.isStr() || it.second.get_str().empty())
            continue;
        mapMetadata[it.first] = it.second.get_str();
    }

    CAmount max_supply = type == blsct::TokenType::TOKEN ? AmountFromValue(request.params[1]) : request.params[1].get_uint64();

    blsct::TokenInfo tokenInfo;
    tokenInfo.nTotalSupply = max_supply;
    tokenInfo.mapMetadata = mapMetadata;
    tokenInfo.type = type;

    auto tokenId = (HashWriter{} << tokenInfo.mapMetadata << tokenInfo.nTotalSupply).GetHash();

    std::map<uint256, blsct::TokenEntry> tokens;
    tokens[tokenId];
    pwallet->chain().findTokens(tokens);

    if (tokens.contains(tokenId))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Token already exists");

    tokenInfo.publicKey = blsct_km->GetTokenKey(tokenId).GetPublicKey();

    blsct::CreateTransactionData
        transactionData(tokenInfo);

    auto hash = blsct::SendTransaction(*pwallet, transactionData, false);

    UniValue ret{UniValue::VOBJ};
    ret.pushKV("outputHash", hash);
    ret.pushKV("tokenId", tokenInfo.publicKey.GetHash().ToString());

    return ret;
}

RPCHelpMan createnft()
{
    return RPCHelpMan{
        "createnft",
        "Submits a transaction creating a NFT\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {{
             "metadata",
             RPCArg::Type::OBJ_USER_KEYS,
             RPCArg::Optional::NO,
             "The NFT metadata",
             {
                 {"key", RPCArg::Type::STR, RPCArg::Optional::NO, "value"},
             },
         },
         {"max_supply", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The NFT max supply."}},
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output creating the NFT collection. " + OUTPUT_HASH_NOT_TXID},
                                              {RPCResult::Type::STR_HEX, "tokenId", "The token id"},
                                          }},
        RPCExamples{HelpExampleRpc("createnft", "{'name':'My NFT Collection'} 1000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            return CreateTokenOrNft(self, request, blsct::NFT);
        },
    };
}

RPCHelpMan createtoken()
{
    return RPCHelpMan{
        "createtoken",
        "Submits a transaction creating a token.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {{
             "metadata",
             RPCArg::Type::OBJ_USER_KEYS,
             RPCArg::Optional::NO,
             "The token metadata",
             {
                 {"key", RPCArg::Type::STR, RPCArg::Optional::NO, "value"},
             },
         },
         {"max_supply", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The token max supply."}},
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output creating the token. " + OUTPUT_HASH_NOT_TXID},
                                              {RPCResult::Type::STR_HEX, "tokenId", "The token id"},
                                          }},
        RPCExamples{HelpExampleRpc("createtoken", "{\"name\":\"Token\"} 1000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            return CreateTokenOrNft(self, request, blsct::TOKEN);
        },
    };
}


//! tokenInfoResult with "ismine" spliced in after tokenId, matching the
//! output order of the wallet-aware token RPCs.
static std::vector<RPCResult> WalletTokenInfoResult()
{
    // RPCResult is not copy-assignable (const members), so build with
    // push_back copies only.
    std::vector<RPCResult> res;
    res.reserve(tokenInfoResult.size() + 1);
    bool first = true;
    for (const auto& r : tokenInfoResult) {
        res.push_back(r);
        if (first) {
            res.emplace_back(RPCResult::Type::BOOL, "ismine", "whether this wallet created the token (holds its minting key)");
            first = false;
        }
    }
    return res;
}

//! Read-only wallet ownership check for a token/NFT collection: the token's
//! creator key is derived from the wallet's master token key and the hash of
//! the token's immutable fields, so re-deriving and comparing the public key
//! answers "did this wallet create it" without touching the chain or
//! broadcasting anything (the same check minttoken/mintnft perform before
//! spending).
static bool TokenIsMine(const wallet::CWallet& wallet, blsct::KeyMan& blsct_km, const blsct::TokenEntry& token)
{
    // A wallet without an HD seed (e.g. imported from a view key) can never
    // hold a minting key: the token key is derived from the seed. That is a
    // definite "not mine", not an error.
    if (!blsct_km.IsHDEnabled()) return false;
    // A locked encrypted wallet CAN own the token but cannot derive the key
    // to prove it — deriving would throw an opaque -1 from GetMasterTokenKey.
    // Surface the standard unlock error instead.
    EnsureWalletIsUnlocked(wallet);
    const auto seed = (HashWriter{} << token.info.mapMetadata << token.info.nTotalSupply).GetHash();
    return blsct_km.GetTokenKey(seed).GetPublicKey() == token.info.publicKey;
}

static RPCHelpMan listwallettokens()
{
    return RPCHelpMan{
        "listwallettokens",
        "\nLike listtokens, but wallet-aware: every token/NFT collection is reported with an\n"
        "\"ismine\" flag saying whether THIS wallet created it (and can therefore mint it).\n"
        "The check is read-only key derivation; nothing is broadcast. Requires the wallet\n"
        "to be unlocked; a wallet without an HD seed (e.g. imported from a view key)\n"
        "reports ismine=false for everything.\n",
        {
            {"mine_only", RPCArg::Type::BOOL, RPCArg::Default{false}, "Only return tokens created by this wallet"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", WalletTokenInfoResult()},
        }},
        RPCExamples{HelpExampleCli("listwallettokens", "") + HelpExampleCli("listwallettokens", "true") + HelpExampleRpc("listwallettokens", "true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();
            const bool mine_only{self.Arg<bool>(0)};

            std::map<uint256, blsct::TokenEntry> tokens;
            pwallet->chain().listAllTokens(tokens);

            UniValue ret{UniValue::VARR};
            for (auto& it : tokens) {
                const bool ismine = TokenIsMine(*pwallet, *blsct_km, it.second);
                if (mine_only && !ismine) continue;
                UniValue obj{UniValue::VOBJ};
                obj.pushKV("tokenId", it.first.ToString());
                obj.pushKV("ismine", ismine);
                TokenToUniValue(obj, it.second);
                ret.push_back(obj);
            }
            return ret;
        },
    };
}

static RPCHelpMan getwallettoken()
{
    return RPCHelpMan{
        "getwallettoken",
        "\nLike gettoken, but wallet-aware: the token is reported with an \"ismine\" flag saying\n"
        "whether THIS wallet created it (and can therefore mint it). The check is read-only key\n"
        "derivation; nothing is broadcast. Requires the wallet to be unlocked; a wallet without an\n"
        "HD seed (e.g. imported from a view key) reports ismine=false.\n",
        {
            {"token_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The token id"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", WalletTokenInfoResult()},
        RPCExamples{HelpExampleCli("getwallettoken", "ba12afc43322f204fe6236b11a0f85b5d9edcb09f446176c73fe4abe99a17edd")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            uint256 token_id(ParseHashV(request.params[0], "token_id"));
            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);
            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            UniValue obj{UniValue::VOBJ};
            obj.pushKV("tokenId", token_id.ToString());
            obj.pushKV("ismine", TokenIsMine(*pwallet, *blsct_km, tokens[token_id]));
            TokenToUniValue(obj, tokens[token_id]);
            return obj;
        },
    };
}

RPCHelpMan minttoken()
{
    return RPCHelpMan{
        "minttoken",
        "Mints a certain amount of tokens to an address.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {{
             "token_id",
             RPCArg::Type::STR_HEX,
             RPCArg::Optional::NO,
             "The token id.",
         },
         {
             "address",
             RPCArg::Type::STR,
             RPCArg::Optional::NO,
             "The address where the tokens will be minted.",
         },
         {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The token amount to be minted."}},
        RPCResult{
            RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output carrying the minted tokens. " + OUTPUT_HASH_NOT_TXID},
        RPCExamples{HelpExampleRpc("minttoken", "d46a375d31843d6a303dc7a8c0e0cccaa2d89f442052226fd5337b4d77afcc80 " + BLSCT_EXAMPLE_ADDRESS[0] + " 1000")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);

            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();
            EnsureWalletIsUnlocked(*pwallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));
            const std::string address = request.params[1].get_str();
            EnsureBlsctDestination(address);
            CAmount mint_amount = AmountFromValue(request.params[2]);

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            auto tokenId = (HashWriter{} << token.info.mapMetadata << token.info.nTotalSupply).GetHash();
            auto publicKey = blsct_km->GetTokenKey(tokenId).GetPublicKey();

            if (publicKey != token.info.publicKey)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "You don't own the token");

            blsct::CreateTransactionData
                transactionData(token.info, mint_amount, address);

            auto hash = blsct::SendTransaction(*pwallet, transactionData, false);

            return hash;
        },
    };
}

static RPCHelpMan mintnft()
{
    return RPCHelpMan{
        "mintnft",
        "Mints a NFT to an address.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {{
             "token_id",
             RPCArg::Type::STR_HEX,
             RPCArg::Optional::NO,
             "The token id.",
         },
         {
             "nft_id",
             RPCArg::Type::AMOUNT,
             RPCArg::Optional::NO,
             "The nft id.",
         },
         {
             "address",
             RPCArg::Type::STR,
             RPCArg::Optional::NO,
             "The address where the tokens will be minted.",
         },
         {
             "metadata",
             RPCArg::Type::OBJ_USER_KEYS,
             RPCArg::Optional::NO,
             "The token metadata",
             {
                 {"key", RPCArg::Type::STR, RPCArg::Optional::NO, "value"},
             },
         }},
        RPCResult{
            RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output carrying the minted NFT. " + OUTPUT_HASH_NOT_TXID},
        RPCExamples{HelpExampleRpc("mintnft", "d46a375d31843d6a303dc7a8c0e0cccaa2d89f442052226fd5337b4d77afcc80 1 " + BLSCT_EXAMPLE_ADDRESS[0] + " {\"desc\":\"Your first NFT\"}")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();
            EnsureWalletIsUnlocked(*pwallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));
            uint64_t nft_id = request.params[1].get_uint64();
            const std::string address = request.params[2].get_str();
            EnsureBlsctDestination(address);
            std::map<std::string, UniValue> metadata;
            if (!request.params[3].isNull() && !request.params[3].get_obj().empty())
                request.params[3].get_obj().getObjMap(metadata);

            std::map<std::string, std::string> mapMetadata;

            for (auto& it : metadata) {
                if (it.second.isNull() || !it.second.isStr() || it.second.get_str().empty())
                    continue;
                mapMetadata[it.first] = it.second.get_str();
            }

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            auto tokenId = (HashWriter{} << token.info.mapMetadata << token.info.nTotalSupply).GetHash();
            auto publicKey = blsct_km->GetTokenKey(tokenId).GetPublicKey();

            if (publicKey != token.info.publicKey)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "You don't own the token");

            if (token.mapMintedNft.contains(nft_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The NFT is already minted");

            blsct::CreateTransactionData
                transactionData(token.info, nft_id, address, mapMetadata);

            auto hash = blsct::SendTransaction(*pwallet, transactionData, false);

            return hash;
        },
    };
}

RPCHelpMan getblsctbalance()
{
    return RPCHelpMan{
        "getblsctbalance",
        "\nReturns the total available BLSCT balance.\n"
        "Only outputs the wallet can sign for are counted by default; pass\n"
        "include_watchonly=true to also include outputs imported as watch-only\n"
        "scripts (e.g. via importblsctscript), whose amount the wallet can\n"
        "decrypt but cannot spend.\n",
        {
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "Only include transactions confirmed at least this many times."},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also include balance in watch-only addresses / scripts (see 'importblsctscript')"},
            {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{true}, "(only available if avoid_reuse wallet flag is set) Do not include balance in dirty outputs; addresses are considered dirty if they have previously been used in a transaction."},
        },
        RPCResult{
            RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " received for this wallet."},
        RPCExamples{
            "\nThe total amount in the wallet with 0 or more confirmations\n" + HelpExampleCli("getblsctbalance", "") +
            "\nThe total amount in the wallet with at least 6 confirmations\n" + HelpExampleCli("getblsctbalance", "6") +
            "\nAs a JSON-RPC call\n" + HelpExampleRpc("getblsctbalance", "6")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const wallet::CWallet> pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            int min_depth = 0;
            if (!request.params[0].isNull()) {
                min_depth = request.params[0].getInt<int>();
            }

            bool include_watchonly = ParseIncludeWatchonly(request.params[1], *pwallet);

            // BLSCT outputs live in mapWallet, in mapOutputs, or in both
            // depending on WALLET_FLAG_BLSCT_OUTPUT_STORAGE; the helper walks
            // both and deduplicates, so this RPC reports the same balance
            // whichever way the wallet stores them.
            const auto bal = wallet::GetBlsctTrustedBalance(*pwallet, min_depth);

            return ValueFromAmount(bal.m_mine + (include_watchonly ? bal.m_watchonly : 0));
        },
    };
}

namespace {
// Per-address balance buckets, mirroring the layout returned by
// getbalances().mine: confirmed (trusted) credit, untrusted mempool credit,
// immature coinbase credit, and staked-commitment credit. Watch-only versions
// are tracked separately so the RPC can expose them when requested.
struct AddressBalanceBuckets {
    CAmount mine_trusted{0};
    CAmount mine_untrusted_pending{0};
    CAmount mine_immature{0};
    CAmount mine_staked_commitment{0};
    CAmount watchonly_trusted{0};
    CAmount watchonly_untrusted_pending{0};
    CAmount watchonly_immature{0};
    CAmount watchonly_staked_commitment{0};
};

// Returns the destination paid by `txout`, choosing the BLSCT recovery path
// when the output was originally a BLSCT output. The `is_blsct` flag is
// required because BLSCT outputs stored in mapOutputs have their range proof
// stripped (see CWallet::AddToWallet) and therefore txout.HasBLSCTRangeProof()
// returns false even though the output is BLSCT-owned.
std::optional<CTxDestination> DestinationForOutput(const wallet::CWallet& wallet, const CTxOut& txout, bool is_blsct)
{
    if (is_blsct) {
        auto* blsct_km = wallet.GetBLSCTKeyMan();
        if (!blsct_km) return std::nullopt;
        CTxDestination d = blsct_km->GetDestination(txout);
        if (!IsValidDestination(d)) return std::nullopt;
        return d;
    }
    CTxDestination d;
    if (!ExtractDestination(txout.scriptPubKey, d)) return std::nullopt;
    return d;
}

// Returns the credited amount for `txout` when its IsMine flags intersect
// `filter`. The BLSCT recovered amount must be passed in explicitly since
// stripped outputs no longer carry the encrypted amount. The caller must
// hold `wallet.cs_wallet` because CWallet::IsMine is annotated
// EXCLUSIVE_LOCKS_REQUIRED(cs_wallet); without this annotation the
// thread-safety analyzer cannot see the lock across the helper boundary
// (and -Wthread-safety-analysis is fatal in CI).
[[maybe_unused]] CAmount CreditForFilter(const wallet::CWallet& wallet, const CTxOut& txout, CAmount blsct_recovered_amount, bool is_blsct, wallet::isminefilter filter) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if ((wallet.IsMine(txout) & filter) == 0) return 0;
    return is_blsct ? blsct_recovered_amount : txout.nValue;
}
} // namespace

RPCHelpMan getbalanceforaddress()
{
    return RPCHelpMan{
        "getbalanceforaddress",
        "\nReturns a breakdown of the balance held by a single address.\n"
        "Spent outputs are excluded.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The address to query (transparent or BLSCT)."},
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "Minimum confirmations for an output to count towards 'trusted'."},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Include balance from watch-only scripts (see 'importaddress' / 'importblsctscript')."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The queried address."},
                {RPCResult::Type::OBJ, "mine", "Balances from outputs the wallet can sign.",
                    {
                        {RPCResult::Type::STR_AMOUNT, "trusted", "Confirmed/trusted balance at this address."},
                        {RPCResult::Type::STR_AMOUNT, "untrusted_pending", "Unconfirmed (mempool) balance at this address."},
                        {RPCResult::Type::STR_AMOUNT, "immature", "Immature coinbase balance at this address."},
                        {RPCResult::Type::STR_AMOUNT, "staked_commitment_balance", "Balance locked in BLSCT staked commitments at this address."},
                        {RPCResult::Type::STR_AMOUNT, "total", "Sum of the four buckets above."},
                    }},
                {RPCResult::Type::OBJ, "watchonly", /*optional=*/true, "Watch-only balances at this address (only present when include_watchonly is true).",
                    {
                        {RPCResult::Type::STR_AMOUNT, "trusted", "Confirmed/trusted watch-only balance."},
                        {RPCResult::Type::STR_AMOUNT, "untrusted_pending", "Unconfirmed watch-only balance."},
                        {RPCResult::Type::STR_AMOUNT, "immature", "Immature coinbase watch-only balance."},
                        {RPCResult::Type::STR_AMOUNT, "staked_commitment_balance", "Watch-only balance locked in BLSCT staked commitments."},
                        {RPCResult::Type::STR_AMOUNT, "total", "Sum of the four buckets above."},
                    }},
            }},
        RPCExamples{
            "\nBalance of a BLSCT address with 0 or more confirmations\n" + HelpExampleCli("getbalanceforaddress", "\"nv1...\"") +
            "\nBalance of a transparent address requiring 6 confirmations\n" + HelpExampleCli("getbalanceforaddress", "\"nv1q...\" 6") +
            "\nAs a JSON-RPC call\n" + HelpExampleRpc("getbalanceforaddress", "\"nv1...\", 0, true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const wallet::CWallet> pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            const std::string address_str = request.params[0].get_str();
            const CTxDestination target = DecodeDestination(address_str);
            if (!IsValidDestination(target)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid address: ") + address_str);
            }

            const int min_depth = request.params[1].isNull() ? 0 : request.params[1].getInt<int>();
            const bool include_watchonly = ParseIncludeWatchonly(request.params[2], *pwallet);

            // Build the set of scriptPubKeys equivalent to the target address.
            // For BLSCT addresses we'll match via the recovered destination
            // since the on-chain script is masked.
            const bool target_is_blsct = std::holds_alternative<blsct::DoublePublicKey>(target);
            std::set<CScript> target_scripts;
            if (!target_is_blsct) {
                target_scripts.insert(GetScriptForDestination(target));
            }

            AddressBalanceBuckets buckets;

            // Helper to classify a single output that we've already confirmed
            // pays to the target address. `is_blsct` says whether the source
            // output originally carried a BLSCT range proof; it matters because
            // outputs stored in mapOutputs have the proof stripped (the flag
            // survives via CWalletOutput::fBLSCTOutput).
            auto add_output = [&](const CTxOut& txout, CAmount blsct_recovered_amount,
                                  bool is_blsct,
                                  bool is_trusted, int depth, bool in_mempool,
                                  bool is_immature_coinbase, bool is_in_main_chain) EXCLUSIVE_LOCKS_REQUIRED(pwallet->cs_wallet) {
                // The thread-safety analyzer can't trace LOCK() through lambda
                // captures, so we restate the invariant here. Callers run with
                // pwallet->cs_wallet held (see the outer LOCK), but the helper
                // exposes that requirement to -Wthread-safety-analysis.
                AssertLockHeld(pwallet->cs_wallet);
                const wallet::isminetype mine = pwallet->IsMine(txout);
                const bool is_staked_commitment = (mine & wallet::ISMINE_STAKED_COMMITMENT_BLSCT) != 0;
                const wallet::isminefilter signable_filter = wallet::ISMINE_SPENDABLE | wallet::ISMINE_SPENDABLE_BLSCT | wallet::ISMINE_STAKED_COMMITMENT_BLSCT;
                const CAmount output_credit = is_blsct ? blsct_recovered_amount : txout.nValue;
                const CAmount mine_credit = (mine & signable_filter) != 0 ? output_credit : 0;
                const CAmount watch_credit = (mine & wallet::ISMINE_WATCH_ONLY) != 0 ? output_credit : 0;

                // Immature coinbases never count toward trusted/pending, but
                // they DO show up in the immature bucket if they're in the
                // main chain (matches the GetBalance accounting).
                if (is_immature_coinbase) {
                    if (is_in_main_chain) {
                        buckets.mine_immature += mine_credit;
                        buckets.watchonly_immature += watch_credit;
                    }
                    return;
                }

                if (is_trusted && depth >= min_depth) {
                    if (is_staked_commitment) {
                        buckets.mine_staked_commitment += mine_credit;
                        buckets.watchonly_staked_commitment += watch_credit;
                    } else {
                        buckets.mine_trusted += mine_credit;
                        buckets.watchonly_trusted += watch_credit;
                    }
                } else if (!is_trusted && depth == 0 && in_mempool) {
                    // Mirror GetBalance: staked-commitment value, when it's
                    // floating in the mempool, is still classified as
                    // untrusted_pending rather than as confirmed staked.
                    buckets.mine_untrusted_pending += mine_credit;
                    buckets.watchonly_untrusted_pending += watch_credit;
                }
            };

            // Pass 1: classic mapWallet path. Covers transparent outputs and
            // BLSCT outputs on wallets without WALLET_FLAG_BLSCT_OUTPUT_STORAGE.
            {
                std::set<uint256> trusted_parents;
                for (const auto& entry : pwallet->mapWallet) {
                    const wallet::CWalletTx& wtx = entry.second;
                    const bool is_trusted = wallet::CachedTxIsTrusted(*pwallet, wtx, trusted_parents);
                    const int depth = pwallet->GetTxDepthInMainChain(wtx);
                    const bool in_mempool = wtx.InMempool();
                    const bool is_immature_coinbase = pwallet->IsTxImmatureCoinBase(wtx);
                    const bool is_in_main_chain = pwallet->IsTxInMainChain(wtx);

                    for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                        const CTxOut& txout = wtx.tx->vout[i];
                        // Only count native-coin outputs; token/NFT balances
                        // have dedicated RPCs.
                        if (!txout.tokenId.IsNull()) continue;
                        if (pwallet->IsSpent(COutPoint(txout.GetHash()))) continue;

                        const bool is_blsct = txout.HasBLSCTRangeProof();
                        if (target_is_blsct) {
                            if (!is_blsct) continue;
                            auto out_dest = DestinationForOutput(*pwallet, txout, /*is_blsct=*/true);
                            if (!out_dest || *out_dest != target) continue;
                        } else {
                            if (is_blsct) continue;
                            if (!target_scripts.contains(txout.scriptPubKey)) continue;
                        }

                        const CAmount blsct_amount = is_blsct ? wtx.GetBLSCTRecoveryData(i).amount : 0;
                        const bool is_output_trusted = is_trusted && wallet::TxTrustCoversOutput(*pwallet, wtx, txout.GetHash());
                        add_output(txout, blsct_amount, is_blsct, is_output_trusted, depth, in_mempool, is_immature_coinbase, is_in_main_chain);
                    }
                }
            }

            // Pass 2: mapOutputs path, only when the wallet uses BLSCT output
            // storage. Skip outputs that have already been counted via
            // mapWallet (locally-created BLSCT txs are mirrored into both).
            // Outputs in mapOutputs have their range proof stripped once the
            // recovery data is cached, so we rely on the persisted
            // CWalletOutput::fBLSCTOutput flag rather than inspecting the
            // serialized scriptPubKey.
            if (target_is_blsct && pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
                for (const auto& entry : pwallet->mapOutputs) {
                    if (pwallet->GetWalletTxFromOutpoint(entry.first) != nullptr) continue;
                    const wallet::CWalletOutput& wout = entry.second;
                    if (wout.IsSpent()) continue;
                    if (!wout.fBLSCTOutput) continue;
                    const CTxOut& txout = *wout.out;
                    if (!txout.tokenId.IsNull()) continue;
                    if (pwallet->IsSpent(COutPoint(wout.GetOutputHash()))) continue;

                    auto out_dest = DestinationForOutput(*pwallet, txout, /*is_blsct=*/true);
                    if (!out_dest || *out_dest != target) continue;

                    const bool is_trusted = wallet::IsOutputTrusted(*pwallet, wout);
                    const int depth = pwallet->GetOutputDepthInMainChain(wout);
                    const bool in_mempool = wout.InMempool();
                    const bool is_immature_coinbase = pwallet->IsOutputImmatureCoinBase(wout);
                    const bool is_in_main_chain = pwallet->IsOutputInMainChain(wout);
                    add_output(txout, wout.blsctRecoveryData.amount, /*is_blsct=*/true, is_trusted, depth, in_mempool, is_immature_coinbase, is_in_main_chain);
                }
            }

            UniValue ret{UniValue::VOBJ};
            ret.pushKV("address", EncodeDestination(target));

            UniValue mine{UniValue::VOBJ};
            mine.pushKV("trusted", ValueFromAmount(buckets.mine_trusted));
            mine.pushKV("untrusted_pending", ValueFromAmount(buckets.mine_untrusted_pending));
            mine.pushKV("immature", ValueFromAmount(buckets.mine_immature));
            mine.pushKV("staked_commitment_balance", ValueFromAmount(buckets.mine_staked_commitment));
            mine.pushKV("total", ValueFromAmount(buckets.mine_trusted + buckets.mine_untrusted_pending + buckets.mine_immature + buckets.mine_staked_commitment));
            ret.pushKV("mine", mine);

            if (include_watchonly) {
                UniValue wo{UniValue::VOBJ};
                wo.pushKV("trusted", ValueFromAmount(buckets.watchonly_trusted));
                wo.pushKV("untrusted_pending", ValueFromAmount(buckets.watchonly_untrusted_pending));
                wo.pushKV("immature", ValueFromAmount(buckets.watchonly_immature));
                wo.pushKV("staked_commitment_balance", ValueFromAmount(buckets.watchonly_staked_commitment));
                wo.pushKV("total", ValueFromAmount(buckets.watchonly_trusted + buckets.watchonly_untrusted_pending + buckets.watchonly_immature + buckets.watchonly_staked_commitment));
                ret.pushKV("watchonly", wo);
            }

            return ret;
        },
    };
}

RPCHelpMan gettokenbalance()
{
    return RPCHelpMan{
        "gettokenbalance",
        "\nReturns the total available balance of a token.\n"
        "The available balance is what the wallet considers currently spendable, and is\n"
        "thus affected by options which limit spendability such as -spendzeroconfchange.\n",
        {
            {"token_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The token id"},
            {"dummy", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Remains for backward compatibility. Must be excluded or set to \"*\"."},
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "Only include transactions confirmed at least this many times."},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also include balance in watch-only addresses (see 'importaddress')"},
            {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{true}, "(only available if avoid_reuse wallet flag is set) Do not include balance in dirty outputs; addresses are considered dirty if they have previously been used in a transaction."},
        },
        RPCResult{
            RPCResult::Type::STR_AMOUNT, "amount", "The total amount received for this wallet."},
        RPCExamples{
            "\nThe total amount in the wallet with 0 or more confirmations\n" + HelpExampleCli("gettokenbalance", "0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d") +
            "\nThe total amount in the wallet with at least 6 confirmations\n" + HelpExampleCli("gettokenbalance", "0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d \"*\" 6") +
            "\nAs a JSON-RPC call\n" + HelpExampleRpc("gettokenbalance", "\"0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d\", \"*\", 6")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const wallet::CWallet> pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            if (token.info.type != blsct::TokenType::TOKEN)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Wrong token type");

            const auto dummy_value{self.MaybeArg<std::string>(1)};
            if (dummy_value && *dummy_value != "*") {
                throw JSONRPCError(RPC_METHOD_DEPRECATED, "dummy first argument must be excluded or set to \"*\".");
            }

            int min_depth = 0;
            if (!request.params[2].isNull()) {
                min_depth = request.params[2].getInt<int>();
            }

            bool include_watchonly = ParseIncludeWatchonly(request.params[3], *pwallet);

            // Sum both halves like getbalance() does: in output-storage mode
            // GetBlsctBalance skips any output whose CWalletTx is confirmed or
            // in the mempool (self-created txs, e.g. our own mint), delegating
            // it to the CWalletTx-driven GetBalance path. Taking only one half
            // made self-minted tokens invisible in default BLSCT wallets.
            const auto bal = GetBalance(*pwallet, min_depth, false, token_id);
            const auto blsct_bal = GetBlsctBalance(*pwallet, min_depth, token_id);

            return ValueFromAmount(bal.m_mine_trusted + blsct_bal.m_mine_trusted +
                                   (include_watchonly ? bal.m_watchonly_trusted + blsct_bal.m_watchonly_trusted : 0));
        },
    };
}

RPCHelpMan getnftbalance()
{
    return RPCHelpMan{
        "getnftbalance",
        "\nReturns the NFTs owned from a collection.\n"
        "The available balance is what the wallet considers currently spendable, and is\n"
        "thus affected by options which limit spendability such as -spendzeroconfchange.\n",
        {
            {"token_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The token id from the collection"},
            {"dummy", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Remains for backward compatibility. Must be excluded or set to \"*\"."},
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "Only include transactions confirmed at least this many times."},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also include balance in watch-only addresses (see 'importaddress')"},
            {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{true}, "(only available if avoid_reuse wallet flag is set) Do not include balance in dirty outputs; addresses are considered dirty if they have previously been used in a transaction."},
        },
        RPCResult{RPCResult::Type::ANY, "mintedNft", true, "the nfts already minted"},
        RPCExamples{
            "\nThe total amount in the wallet with 0 or more confirmations\n" + HelpExampleCli("getnftbalance", "0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d") +
            "\nThe total amount in the wallet with at least 6 confirmations\n" + HelpExampleCli("getnftbalance", "0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d \"*\" 6") +
            "\nAs a JSON-RPC call\n" + HelpExampleRpc("getnftbalance", "\"0e8ba9acaef5a91e5933393baf0b1187fae81f158cd9455437378b1796fc893d\", \"*\", 6")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const wallet::CWallet> pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            if (token.info.type != blsct::TokenType::NFT)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Wrong token type");

            const auto dummy_value{self.MaybeArg<std::string>(1)};
            if (dummy_value && *dummy_value != "*") {
                throw JSONRPCError(RPC_METHOD_DEPRECATED, "dummy first argument must be excluded or set to \"*\".");
            }

            int min_depth = 0;
            if (!request.params[2].isNull()) {
                min_depth = request.params[2].getInt<int>();
            }

            bool include_watchonly = ParseIncludeWatchonly(request.params[3], *pwallet);

            UniValue ret(UniValue::VARR);

            // Sum both halves like getbalance()/gettokenbalance(): the
            // output-storage path delegates self-created confirmed txs to
            // the CWalletTx path, so either half alone under-reports.
            const auto bals = GetNftBalances(*pwallet, token_id, min_depth, /*avoid_reuse=*/false);
            const auto blsct_bals = GetBlsctNftBalances(*pwallet, token_id, min_depth);

            for (auto& it : token.mapMintedNft) {
                const auto bal_it = bals.find(it.first);
                const auto blsct_bal_it = blsct_bals.find(it.first);
                const wallet::Balance bal = bal_it != bals.end() ? bal_it->second : wallet::Balance{};
                const wallet::Balance blsct_bal = blsct_bal_it != blsct_bals.end() ? blsct_bal_it->second : wallet::Balance{};

                if ((bal.m_mine_trusted + blsct_bal.m_mine_trusted +
                     (include_watchonly ? bal.m_watchonly_trusted + blsct_bal.m_watchonly_trusted : 0)) > 0) {
                    UniValue retObj(UniValue::VOBJ);

                    UniValue metadata(UniValue::VARR);
                    for (auto& md_it : it.second) {
                        UniValue metadataObj(UniValue::VOBJ);
                        metadataObj.pushKV("key", md_it.first);
                        metadataObj.pushKV("value", md_it.second);
                        metadata.push_back(metadataObj);
                    }
                    retObj.pushKV("index", strprintf("%llu", it.first));
                    retObj.pushKV("metadata", metadata);
                    ret.push_back(retObj);
                }
            }

            return ret;
        },
    };
}

RPCHelpMan sendtoblsctaddress()
{
    return RPCHelpMan{
        "sendtoblsctaddress",
        "\nSend an amount to a given blsct address." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLSCT address to send to."},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to send. eg 0.1"},
            {"memo", RPCArg::Type::STR, RPCArg::Default{""}, "A memo used to store in the transaction.\n"
                                                             "The recipient will see its value."},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
            {"subtractfeefromamount", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, the fee is deducted from the amount being sent so the recipient receives less than the requested amount and the wallet spends exactly the requested amount."},
            {"comment_to", RPCArg::Type::STR, RPCArg::Default{""}, "A wallet-local comment naming the person or organization the payment is to.\n"
                                                                   "Stored only in this wallet (surfaced by listtransactions as \"to\"); not sent on-chain."},
            {"min_privacy", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, blsct::MIN_PRIVACY_HELP},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the address. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the address. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nSend 0.1 " + CURRENCY_UNIT + "\n" + HelpExampleCli("sendtoblsctaddress", "\"" + BLSCT_EXAMPLE_ADDRESS[0] + "\" 0.1") +
            "\nSend 0.1 " + CURRENCY_UNIT + " including \"donation\" as memo in the transaction using positional arguments\n" + HelpExampleCli("sendtoblsctaddress", "\"" + BLSCT_EXAMPLE_ADDRESS[0] + "\" 0.1 \"donation\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            // Wallet comments
            std::string sMemo;
            if (!request.params[2].isNull() && !request.params[2].get_str().empty())
                sMemo = request.params[2].get_str();

            const std::string address = request.params[0].get_str();
            EnsureBlsctDestination(address);

            const bool verbose{request.params[3].isNull() ? false : request.params[3].get_bool()};
            const bool subtract_fee{request.params[4].isNull() ? false : request.params[4].get_bool()};

            blsct::CreateTransactionData transactionData(address, AmountFromValue(request.params[1]), sMemo, TokenId(), blsct::CreateTransactionType::NORMAL, 0);
            transactionData.fSubtractFeeFromAmount = subtract_fee;
            transactionData.minPrivacyMilliBits = blsct::ParseMinPrivacy(request.params[6]);

            // Wallet-local comments, stored on the sender's CWalletTx and
            // surfaced by listtransactions (not sent on-chain). The memo above
            // is the on-chain, recipient-visible field; mirror it into "comment"
            // so the sender also sees it in their own transaction history.
            wallet::mapValue_t mapValue;
            if (!sMemo.empty())
                mapValue["comment"] = sMemo;
            if (!request.params[5].isNull() && !request.params[5].get_str().empty())
                mapValue["to"] = request.params[5].get_str();

            EnsureWalletIsUnlocked(*pwallet);

            return blsct::SendTransaction(*pwallet, transactionData, verbose, std::move(mapValue));
        },
    };
}

RPCHelpMan sendtokentoblsctaddress()
{
    return RPCHelpMan{
        "sendtokentoblsctaddress",
        "\nSend an amount to tokens to a given blsct address." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"token_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The token id."},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLSCT address to send to."},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to send. eg 0.1"},
            {"memo", RPCArg::Type::STR, RPCArg::Default{""}, "A memo used to store in the transaction.\n"
                                                             "The recipient will see its value."},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
            {"min_privacy", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, blsct::MIN_PRIVACY_HELP},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the tokens to the address. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the tokens to the address. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nSend 0.1 tokens\n" + HelpExampleCli("sendtokentoblsctaddress", "a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951 \"" + BLSCT_EXAMPLE_ADDRESS[0] + "\" 0.1") +
            "\nSend 0.1 tokens including \"donation\" as memo in the transaction using positional arguments\n" + HelpExampleCli("sendtotokensblsctaddress", "a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951 \"" + BLSCT_EXAMPLE_ADDRESS[0] + "\" 0.1 \"donation\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));
            const auto min_privacy = blsct::ParseMinPrivacy(request.params[5]);

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            if (token.info.type != blsct::TokenType::TOKEN)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Wrong token type");

            // Wallet comments
            std::string sMemo;
            if (!request.params[3].isNull() && !request.params[3].get_str().empty())
                sMemo = request.params[3].get_str();

            const std::string address = request.params[1].get_str();
            EnsureBlsctDestination(address);

            const bool verbose{request.params[4].isNull() ? false : request.params[4].get_bool()};

            blsct::CreateTransactionData transactionData(address, AmountFromValue(request.params[2]), sMemo, TokenId(token_id), blsct::CreateTransactionType::NORMAL, 0);

            transactionData.minPrivacyMilliBits = min_privacy;

            EnsureWalletIsUnlocked(*pwallet);

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}


RPCHelpMan sendnfttoblsctaddress()
{
    return RPCHelpMan{
        "sendnfttoblsctaddress",
        "\nSend an NFT to a given blsct address." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"token_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The token id."},
            {"nft_id", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The nft id."},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLSCT address to send to."},
            {"memo", RPCArg::Type::STR, RPCArg::Default{""}, "A memo used to store in the transaction.\n"
                                                             "The recipient will see its value."},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
            {"min_privacy", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, blsct::MIN_PRIVACY_HELP},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the NFT to the address. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the output paying the NFT to the address. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nSend NFT\n" + HelpExampleCli("sendnfttoblsctaddress", "a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951 0 \"" + BLSCT_EXAMPLE_ADDRESS[0] + "\"") +
            "\nSend NFT including \"donation\" as memo in the transaction using positional arguments\n" + HelpExampleCli("sendnfttoblsctaddress", "a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951 0 \"" + BLSCT_EXAMPLE_ADDRESS[0] + "\" \"donation\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            uint256 token_id(ParseHashV(request.params[0], "token_id"));
            const auto min_privacy = blsct::ParseMinPrivacy(request.params[5]);
            uint64_t nft_id(request.params[1].get_uint64());

            std::map<uint256, blsct::TokenEntry> tokens;
            tokens[token_id];
            pwallet->chain().findTokens(tokens);

            if (!tokens.contains(token_id))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown token");

            auto token = tokens[token_id];

            if (token.info.type != blsct::TokenType::NFT)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Wrong token type");

            // Wallet comments
            std::string sMemo;
            if (!request.params[3].isNull() && !request.params[3].get_str().empty())
                sMemo = request.params[3].get_str();

            const std::string address = request.params[2].get_str();
            EnsureBlsctDestination(address);

            const bool verbose{request.params[4].isNull() ? false : request.params[4].get_bool()};

            blsct::CreateTransactionData transactionData(address, 1, sMemo, TokenId(token_id, nft_id), blsct::CreateTransactionType::NORMAL, 0);

            transactionData.minPrivacyMilliBits = min_privacy;

            EnsureWalletIsUnlocked(*pwallet);

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}


RPCHelpMan stakelock()
{
    return RPCHelpMan{
        "stakelock",
        "\nLock an amount in order to stake it." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to stake. eg 0.1"},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new staked commitment (the tx_hash liststakedcommitments reports). " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new staked commitment (the tx_hash liststakedcommitments reports). " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nLock 0.1 " + CURRENCY_UNIT + "\n" + HelpExampleCli("stakelock", "0.1")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            EnsureWalletIsUnlocked(*pwallet);

            UniValue address_amounts(UniValue::VOBJ);
            auto op_dest = pwallet->GetNewDestination(OutputType::BLSCT_STAKE, "Locked Stake");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }

            const std::string address = EncodeDestination(*op_dest);
            address_amounts.pushKV(address, request.params[0]);

            std::vector<wallet::CBLSCTRecipient> recipients;
            blsct::ParseBLSCTRecipients(address_amounts, false, "", recipients);
            const bool verbose{request.params[1].isNull() ? false : request.params[1].get_bool()};

            blsct::CreateTransactionData transactionData(recipients[0].destination, recipients[0].nAmount, recipients[0].sMemo, TokenId(), blsct::CreateTransactionType::STAKED_COMMITMENT, Params().GetConsensus().nPePoSMinStakeAmount);
            transactionData.fConsolidateStakedCommitments = gArgs.GetBoolArg("-consolidatestakedcommitments", blsct::DEFAULT_CONSOLIDATE_STAKED_COMMITMENTS);

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}

RPCHelpMan delegatestake()
{
    return RPCHelpMan{
        "delegatestake",
        "\nLock an amount for staking and delegate block production to a third-party staker.\n"
        "The staked output carries an encrypted copy of its commitment opening addressed to\n"
        "the delegate, so the delegate can produce blocks with it but can never spend or\n"
        "unstake it. Block rewards are requested to be paid to reward_address; note this is\n"
        "advisory: a delegate controls its own coinbase, so choose delegates you trust to\n"
        "honor it. Existing stakes delegated with the same delegate key and reward address\n"
        "are consolidated into the new output; other stakes are left untouched. Revoke at\n"
        "any time with stakeunlock." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to stake. eg 0.1"},
            {"delegate_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The delegate's 48-byte G1 delegation public key (hex), published by the staking operator."},
            {"reward_address", RPCArg::Type::STR, RPCArg::Default{""}, "BLSCT address the delegate should pay block rewards to. Defaults to a new address of this wallet."},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new delegated staked commitment. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new delegated staked commitment. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nDelegate a 100 " + CURRENCY_UNIT + " stake\n" + HelpExampleCli("delegatestake", "100 \"<delegate_pubkey_hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            EnsureWalletIsUnlocked(*pwallet);

            BlstG1Point delegateKey;
            if (!IsHex(request.params[1].get_str()) || !delegateKey.SetVch(ParseHex(request.params[1].get_str())) || delegateKey.IsZero()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "delegate_pubkey is not a valid G1 point");
            }

            std::string rewardAddress = request.params[2].isNull() ? "" : request.params[2].get_str();
            if (rewardAddress.empty()) {
                auto op_reward = pwallet->GetNewDestination(OutputType::BLSCT, "Delegated Staking Rewards");
                if (!op_reward) {
                    throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_reward).original);
                }
                rewardAddress = EncodeDestination(*op_reward);
            } else {
                rewardAddress = blsct::EnsureRewardAddress(rewardAddress);
            }

            UniValue address_amounts(UniValue::VOBJ);
            auto op_dest = pwallet->GetNewDestination(OutputType::BLSCT_STAKE, "Delegated Stake");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }

            address_amounts.pushKV(EncodeDestination(*op_dest), request.params[0]);

            std::vector<wallet::CBLSCTRecipient> recipients;
            blsct::ParseBLSCTRecipients(address_amounts, false, "", recipients);
            const bool verbose{request.params[3].isNull() ? false : request.params[3].get_bool()};

            blsct::CreateTransactionData transactionData(recipients[0].destination, recipients[0].nAmount, recipients[0].sMemo, TokenId(), blsct::CreateTransactionType::STAKED_COMMITMENT, Params().GetConsensus().nPePoSMinStakeAmount);
            // Consolidation is delegation-aware: only commitments that share
            // this exact delegation (same delegate key and reward address)
            // are folded into the new output; plain stakes and stakes
            // delegated elsewhere stay untouched.
            transactionData.fConsolidateStakedCommitments = gArgs.GetBoolArg("-consolidatestakedcommitments", blsct::DEFAULT_CONSOLIDATE_STAKED_COMMITMENTS);
            transactionData.stakeDelegation = blsct::delegation::DelegationRequest{delegateKey, rewardAddress};

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}

RPCHelpMan stakeunlock()
{
    return RPCHelpMan{
        "stakeunlock",
        "\nUnlocks an staked amount." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to unstake. eg 0.1"},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the remaining staked commitment on a partial unlock, or of the output returning the unlocked funds on a full one. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the remaining staked commitment on a partial unlock, or of the output returning the unlocked funds on a full one. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nUnlock 0.1 " + CURRENCY_UNIT + "\n" + HelpExampleCli("stakeunlock", "0.1") +
            "\nAs a JSON-RPC call\n" + HelpExampleRpc("stakeunlock", "0.1")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            EnsureWalletIsUnlocked(*pwallet);

            UniValue address_amounts(UniValue::VOBJ);
            // BLSCT_STAKE resolves to the single staking-account destination,
            // which is the same address stakelock writes to. Pass the same
            // "Locked Stake" label so a partial unstake (the leftover stake
            // portion returns to this destination) does not clobber the
            // existing address-book label with an empty string.
            auto op_dest = pwallet->GetNewDestination(OutputType::BLSCT_STAKE, "Locked Stake");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }

            const std::string address = EncodeDestination(*op_dest);
            address_amounts.pushKV(address, request.params[0]);

            std::vector<wallet::CBLSCTRecipient> recipients;
            blsct::ParseBLSCTRecipients(address_amounts, false, "", recipients);
            const bool verbose{request.params[1].isNull() ? false : request.params[1].get_bool()};


            blsct::CreateTransactionData transactionData(recipients[0].destination, recipients[0].nAmount, recipients[0].sMemo, TokenId(), blsct::CreateTransactionType::STAKED_COMMITMENT_UNSTAKE, Params().GetConsensus().nPePoSMinStakeAmount);
            transactionData.fConsolidateStakedCommitments = gArgs.GetBoolArg("-consolidatestakedcommitments", blsct::DEFAULT_CONSOLIDATE_STAKED_COMMITMENTS);

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}

//! One delegated staked output of this wallet, with the delegation parameters
//! recovered from the on-chain payload's owner section.
struct WalletDelegation {
    uint256 outhash;
    CAmount amount{0};
    int depth{0};
    blsct::delegation::DelegationRequest request;
    //! The staked commitment, as liststakedcommitments reports it.
    BlstG1Point commitment;
};

//! Recover every delegated staked output of the wallet (unspent, any depth)
//! together with its delegation parameters. Works purely from the chain data:
//! the owner section of each delegation payload is decrypted with the same
//! per-output nonce the wallet already uses to recover amounts, so this needs
//! no wallet-side metadata and survives a restore from seed.
//!
//! Iterates the wallet's own output maps rather than going through
//! AvailableCoins: the delegation view must describe the chain, so it must not
//! inherit coin selection's spending policy (only_spendable would hide the
//! list from a view-key-only auditing wallet, skip_locked would make it
//! disagree with staked_commitment_balance, which is lock-unaware). This also
//! keeps callers like getbalances at the cost of a map walk, the same class
//! as the existing balance computations, instead of a coin-selection pass.
static std::vector<WalletDelegation> GetWalletDelegations(const wallet::CWallet& wallet, blsct::KeyMan* blsct_km) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<WalletDelegation> ret;

    // A non-BLSCT wallet still has a KeyMan object but no view key; it cannot
    // hold delegations either.
    BlstScalar viewKey;
    try {
        viewKey = blsct_km->GetPrivateViewKey().GetScalar();
    } catch (const std::exception&) {
        return ret;
    }

    const auto consider = [&](const uint256& outhash, const CTxOut& out, const CAmount amount, const int depth) {
        if (out.predicate.empty() || out.blsctData.rangeProof.Vs.Size() == 0) return;
        try {
            const auto parsed = blsct::ParsePredicate(out.predicate);
            if (!parsed.IsDataPredicate() || !blsct::delegation::IsDelegationData(parsed.GetData())) return;
            const auto nonce = blsct::CalculateNonce(out.blsctData.blindingKey, viewKey);
            auto request = blsct::delegation::RecoverOwnerInfo(parsed.GetData(), nonce);
            if (!request.has_value()) return;
            // Canonicalise the reward address: the payload stores whatever
            // string the delegator passed, and downstream lookups (rewards
            // maps, IsMine) compare encoded destinations. Any valid spelling
            // of the same address must match.
            const CTxDestination dest = DecodeDestination(request->rewardAddress);
            if (IsValidDestination(dest)) request->rewardAddress = EncodeDestination(dest);
            ret.push_back({outhash, amount, depth, *request, out.blsctData.rangeProof.Vs[0]});
        } catch (const std::exception&) {
        }
    };

    if (wallet.IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
        for (const auto& [outpoint, wout] : wallet.mapOutputs) {
            if (!wout.fStakedCommitment) continue;
            if (wallet.IsSpent(outpoint) || wout.IsSpent()) continue;
            if (!(wallet.IsMine(*wout.out) & wallet::ISMINE_STAKED_COMMITMENT_BLSCT)) continue;
            const int depth = wallet.GetOutputDepthInMainChain(wout);
            if (depth < 0) continue;
            consider(outpoint.hash, *wout.out, wout.blsctRecoveryData.amount, depth);
        }
    } else {
        for (const auto& [txid, wtx] : wallet.mapWallet) {
            const int depth = wallet.GetTxDepthInMainChain(wtx);
            if (depth < 0) continue;
            for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
                const CTxOut& out = wtx.tx->vout[i];
                if (!out.IsStakedCommitment()) continue;
                if (wallet.IsSpent(COutPoint(out.GetHash()))) continue;
                if (!(wallet.IsMine(out) & wallet::ISMINE_STAKED_COMMITMENT_BLSCT)) continue;
                consider(out.GetHash(), out, wtx.GetBLSCTRecoveryData(i).amount, depth);
            }
        }
    }

    return ret;
}

//! Per-address totals of the wallet's confirmed coinbase (staking reward)
//! receipts.
struct CoinbaseRewards {
    CAmount amount{0};
    int count{0};
    int lastHeight{0};
};

static std::map<std::string, CoinbaseRewards> GetCoinbaseRewardsByAddress(const wallet::CWallet& wallet, blsct::KeyMan* blsct_km) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::map<std::string, CoinbaseRewards> ret;

    const int tip_height = wallet.GetLastBlockHeight();
    const auto add = [&](const CTxOut& out, const CAmount amount, const int depth) {
        if (!out.HasBLSCTRangeProof()) return;
        const CTxDestination dest = blsct_km->GetDestination(out);
        if (std::holds_alternative<CNoDestination>(dest)) return;
        auto& acc = ret[EncodeDestination(dest)];
        acc.amount += amount;
        acc.count += 1;
        acc.lastHeight = std::max(acc.lastHeight, tip_height - depth + 1);
    };

    // Same ownership rule on both storage paths: every coinbase output the
    // wallet recognises as its own counts, watch-only included, so a
    // view-key-only auditing wallet sees the same totals as the full wallet.
    if (wallet.IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
        for (const auto& entry : wallet.mapOutputs) {
            const wallet::CWalletOutput& wout = entry.second;
            if (!wout.fCoinbase) continue;
            if (wallet.IsMine(*wout.out) == wallet::ISMINE_NO) continue;
            const int depth = wallet.GetOutputDepthInMainChain(wout);
            if (depth < 1) continue;
            add(*wout.out, wout.blsctRecoveryData.amount, depth);
        }
    } else {
        for (const auto& entry : wallet.mapWallet) {
            const wallet::CWalletTx& wtx = entry.second;
            if (!wtx.IsCoinBase()) continue;
            const int depth = wallet.GetTxDepthInMainChain(wtx);
            if (depth < 1) continue;
            for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
                const CTxOut& out = wtx.tx->vout[i];
                if (wallet.IsMine(out) == wallet::ISMINE_NO) continue;
                add(out, wtx.GetBLSCTRecoveryData(i).amount, depth);
            }
        }
    }

    return ret;
}

CAmount blsct::GetDelegatedStakedBalance(const wallet::CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    auto blsct_km = wallet.GetBLSCTKeyMan();
    if (blsct_km == nullptr) return 0;
    CAmount total{0};
    for (const auto& d : GetWalletDelegations(wallet, blsct_km)) {
        if (d.depth >= 1) total += d.amount;
    }
    return total;
}

RPCHelpMan listdelegations()
{
    return RPCHelpMan{
        "listdelegations",
        "\nList this wallet's active stake delegations: every unspent staked output that\n"
        "carries a delegation payload, with the delegate key and reward address recovered\n"
        "from the chain. When a delegation's reward address belongs to this wallet, the\n"
        "coinbase rewards received on it are summed so the owner can check the delegate\n"
        "is honoring the reward address.\n",
        {},
        RPCResult{
            RPCResult::Type::ARR,
            "",
            "",
            {{RPCResult::Type::OBJ, "", "", {
                 {RPCResult::Type::STR_HEX, "outhash", "The hash identifying the staked output."},
                 {RPCResult::Type::STR_HEX, "commitment", "The staked commitment, as reported by liststakedcommitments."},
                 {RPCResult::Type::STR_AMOUNT, "amount", "The delegated amount."},
                 {RPCResult::Type::NUM, "confirmations", "The number of confirmations of the staked output."},
                 {RPCResult::Type::STR_HEX, "delegate_pubkey", "The delegate's G1 delegation public key."},
                 {RPCResult::Type::STR, "reward_address", "The address the delegate is asked to pay block rewards to."},
                 {RPCResult::Type::BOOL, "reward_address_is_mine", "Whether the reward address belongs to this wallet."},
                 {RPCResult::Type::STR_AMOUNT, "rewards_received", /*optional=*/true, "Total coinbase rewards received on the reward address (only when it belongs to this wallet)."},
                 {RPCResult::Type::NUM, "rewards_count", /*optional=*/true, "Number of coinbase outputs received on the reward address (only when it belongs to this wallet)."},
             }}},
        },
        RPCExamples{HelpExampleCli("listdelegations", "") + HelpExampleRpc("listdelegations", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            auto blsct_km = pwallet->GetBLSCTKeyMan();
            if (blsct_km == nullptr) {
                throw JSONRPCError(RPC_WALLET_ERROR, "This wallet does not have BLSCT keys");
            }

            const auto delegations = GetWalletDelegations(*pwallet, blsct_km);

            // Sum the wallet's coinbase receipts per destination address once,
            // then attribute them to any delegation whose reward address is
            // ours. This is what lets an owner audit "is my operator actually
            // paying the reward address it was given".
            const auto coinbase_by_address = GetCoinbaseRewardsByAddress(*pwallet, blsct_km);

            UniValue result(UniValue::VARR);
            for (const auto& d : delegations) {
                UniValue entry(UniValue::VOBJ);
                entry.pushKV("outhash", d.outhash.GetHex());
                entry.pushKV("commitment", HexStr(d.commitment.GetVch()));
                entry.pushKV("amount", ValueFromAmount(d.amount));
                entry.pushKV("confirmations", d.depth);
                entry.pushKV("delegate_pubkey", HexStr(d.request.delegateKey.GetVch()));
                entry.pushKV("reward_address", d.request.rewardAddress);
                const auto rewards = coinbase_by_address.find(d.request.rewardAddress);
                const bool reward_is_mine = pwallet->IsMine(DecodeDestination(d.request.rewardAddress)) != wallet::ISMINE_NO;
                entry.pushKV("reward_address_is_mine", reward_is_mine);
                if (reward_is_mine) {
                    entry.pushKV("rewards_received", ValueFromAmount(rewards != coinbase_by_address.end() ? rewards->second.amount : 0));
                    entry.pushKV("rewards_count", rewards != coinbase_by_address.end() ? rewards->second.count : 0);
                }
                result.push_back(entry);
            }
            return result;
        },
    };
}

RPCHelpMan liststakingrewards()
{
    return RPCHelpMan{
        "liststakingrewards",
        "\nList the coinbase (staking) rewards this wallet has received, grouped by the\n"
        "address they were paid to. Entries whose address is the reward address of an\n"
        "active delegation are flagged from_delegation; the remaining entries are the\n"
        "wallet's own (non-delegated) staking rewards, e.g. from running navio-staker\n"
        "with this wallet.\n",
        {},
        RPCResult{
            RPCResult::Type::ARR,
            "",
            "",
            {{RPCResult::Type::OBJ, "", "", {
                 {RPCResult::Type::STR, "address", "The address the rewards were paid to."},
                 {RPCResult::Type::BOOL, "from_delegation", "Whether the address is the reward address of an active delegation."},
                 {RPCResult::Type::STR_AMOUNT, "amount", "Total rewards received on the address."},
                 {RPCResult::Type::NUM, "count", "Number of coinbase outputs received on the address."},
                 {RPCResult::Type::NUM, "last_height", "Height of the most recent reward."},
             }}},
        },
        RPCExamples{HelpExampleCli("liststakingrewards", "") + HelpExampleRpc("liststakingrewards", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            auto blsct_km = pwallet->GetBLSCTKeyMan();
            if (blsct_km == nullptr) {
                throw JSONRPCError(RPC_WALLET_ERROR, "This wallet does not have BLSCT keys");
            }

            std::set<std::string> delegation_reward_addresses;
            for (const auto& d : GetWalletDelegations(*pwallet, blsct_km)) {
                delegation_reward_addresses.insert(d.request.rewardAddress);
            }

            const auto coinbase_by_address = GetCoinbaseRewardsByAddress(*pwallet, blsct_km);

            // Largest earner first.
            std::vector<std::pair<std::string, CoinbaseRewards>> sorted{coinbase_by_address.begin(), coinbase_by_address.end()};
            std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.second.amount > b.second.amount; });

            UniValue result(UniValue::VARR);
            for (const auto& [address, rewards] : sorted) {
                UniValue entry(UniValue::VOBJ);
                entry.pushKV("address", address);
                entry.pushKV("from_delegation", delegation_reward_addresses.contains(address));
                entry.pushKV("amount", ValueFromAmount(rewards.amount));
                entry.pushKV("count", rewards.count);
                entry.pushKV("last_height", rewards.lastHeight);
                result.push_back(entry);
            }
            return result;
        },
    };
}

RPCHelpMan redelegatestake()
{
    return RPCHelpMan{
        "redelegatestake",
        "\nMove existing stake delegations to a different delegate and/or reward address in a\n"
        "single transaction. The delegated commitments stay staked the whole time: the old\n"
        "delegated outputs are spent directly into a new staked output carrying the new\n"
        "delegation payload, so there is no separate unlock/re-lock step and no gap in stake\n"
        "continuity. Only delegations to from_delegate_pubkey are moved; other stakes are\n"
        "left untouched.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"from_delegate_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The delegate key the stakes are currently delegated to."},
            {"delegate_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The new delegate's 48-byte G1 delegation public key (hex). May equal from_delegate_pubkey to only change the reward address."},
            {"reward_address", RPCArg::Type::STR, RPCArg::Default{""}, "BLSCT address the new delegate should pay block rewards to. Defaults to the reward address of the delegations being moved."},
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
        },
        {
            RPCResult{"if verbose is not set or set to false",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new delegated staked commitment. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{
                "if verbose is set to true",
                RPCResult::Type::OBJ,
                "",
                "",
                {{RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new delegated staked commitment. " + OUTPUT_HASH_NOT_TXID}},
            },
        },
        RPCExamples{
            "\nMove all stakes delegated to one operator to another\n" + HelpExampleCli("redelegatestake", "\"<old_pubkey_hex>\" \"<new_pubkey_hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            EnsureWalletIsUnlocked(*pwallet);

            auto blsct_km = pwallet->GetBLSCTKeyMan();
            if (blsct_km == nullptr) {
                throw JSONRPCError(RPC_WALLET_ERROR, "This wallet does not have BLSCT keys");
            }

            BlstG1Point fromKey;
            if (!IsHex(request.params[0].get_str()) || !fromKey.SetVch(ParseHex(request.params[0].get_str())) || fromKey.IsZero()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "from_delegate_pubkey is not a valid G1 point");
            }
            BlstG1Point delegateKey;
            if (!IsHex(request.params[1].get_str()) || !delegateKey.SetVch(ParseHex(request.params[1].get_str())) || delegateKey.IsZero()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "delegate_pubkey is not a valid G1 point");
            }

            // Collect the delegations being moved; their ids drive the input
            // selection and their reward address is the default for the new
            // delegation.
            std::set<std::string> fromIds;
            std::set<std::string> fromRewardAddresses;
            CAmount movedAmount{0};
            for (const auto& d : GetWalletDelegations(*pwallet, blsct_km)) {
                if (!(d.request.delegateKey == fromKey)) continue;
                fromIds.insert(d.request.GetId());
                fromRewardAddresses.insert(d.request.rewardAddress);
                movedAmount += d.amount;
            }
            if (fromIds.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "No stakes are delegated to from_delegate_pubkey");
            }
            // The moved commitments are the sole funding of the new staked
            // output; fail with a clear error instead of a generic factory
            // failure if they cannot satisfy the consensus minimum.
            if (movedAmount < Params().GetConsensus().nPePoSMinStakeAmount) {
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The delegated amount being moved (%s) is below the minimum stake of %s", FormatMoney(movedAmount), FormatMoney(Params().GetConsensus().nPePoSMinStakeAmount)));
            }

            std::string rewardAddress = request.params[2].isNull() ? "" : request.params[2].get_str();
            if (rewardAddress.empty()) {
                if (fromRewardAddresses.size() > 1) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "The delegations being moved use different reward addresses; pass reward_address explicitly");
                }
                rewardAddress = *fromRewardAddresses.begin();
            } else {
                rewardAddress = blsct::EnsureRewardAddress(rewardAddress);
            }

            auto op_dest = pwallet->GetNewDestination(OutputType::BLSCT_STAKE, "Delegated Stake");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }

            const bool verbose{request.params[3].isNull() ? false : request.params[3].get_bool()};

            UniValue address_amounts(UniValue::VOBJ);
            address_amounts.pushKV(EncodeDestination(*op_dest), ValueFromAmount(0));
            std::vector<wallet::CBLSCTRecipient> recipients;
            blsct::ParseBLSCTRecipients(address_amounts, false, "", recipients);

            // nAmount 0: the whole staked value comes from folding the old
            // delegated commitments in; no spendable coins are staked on top.
            blsct::CreateTransactionData transactionData(recipients[0].destination, 0, "", TokenId(), blsct::CreateTransactionType::STAKED_COMMITMENT, Params().GetConsensus().nPePoSMinStakeAmount);
            transactionData.fConsolidateStakedCommitments = true;
            transactionData.stakeDelegation = blsct::delegation::DelegationRequest{delegateKey, rewardAddress};
            transactionData.redelegateFromIds = fromIds;

            return blsct::SendTransaction(*pwallet, transactionData, verbose);
        },
    };
}

RPCHelpMan compounddelegations()
{
    return RPCHelpMan{
        "compounddelegations",
        "\nRe-delegate accumulated rewards: fold the wallet's spendable balance (minus a fee\n"
        "margin) into an existing stake delegation. Block rewards paid to this wallet do not\n"
        "auto-compound -- the spend key would need to be online for that -- so run this\n"
        "periodically (e.g. from cron) to keep delegated stake growing.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"delegate_pubkey", RPCArg::Type::STR_HEX, RPCArg::Default{""}, "The delegation to compound into. May be omitted when the wallet has exactly one delegation identity."},
            {"min_amount", RPCArg::Type::AMOUNT, RPCArg::Default{1}, "Do nothing (return null) while the spendable balance is below this amount. Independently of it, 1 NAV of the spendable balance is always held back as a fee margin."},
        },
        {
            RPCResult{"if there was something to compound",
                      RPCResult::Type::STR_HEX, "outputHash", "The output hash of the new delegated staked commitment, which folds in the commitments it consolidates and the compounded balance. " + OUTPUT_HASH_NOT_TXID},
            RPCResult{"if the spendable balance is below min_amount",
                      RPCResult::Type::NONE, "", ""},
        },
        RPCExamples{HelpExampleCli("compounddelegations", "") + HelpExampleRpc("compounddelegations", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            EnsureWalletIsUnlocked(*pwallet);

            auto blsct_km = pwallet->GetBLSCTKeyMan();
            if (blsct_km == nullptr) {
                throw JSONRPCError(RPC_WALLET_ERROR, "This wallet does not have BLSCT keys");
            }

            std::optional<BlstG1Point> filterKey;
            if (!request.params[0].isNull() && !request.params[0].get_str().empty()) {
                BlstG1Point key;
                if (!IsHex(request.params[0].get_str()) || !key.SetVch(ParseHex(request.params[0].get_str())) || key.IsZero()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "delegate_pubkey is not a valid G1 point");
                }
                filterKey = key;
            }

            // Identify the delegation to compound into.
            std::map<std::string, blsct::delegation::DelegationRequest> groups;
            for (const auto& d : GetWalletDelegations(*pwallet, blsct_km)) {
                if (filterKey.has_value() && !(d.request.delegateKey == *filterKey)) continue;
                groups.emplace(d.request.GetId(), d.request);
            }
            if (groups.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, filterKey.has_value() ? "No stakes are delegated to delegate_pubkey" : "This wallet has no stake delegations");
            }
            if (groups.size() > 1) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "This wallet has several delegation identities; pass delegate_pubkey (and use redelegatestake to unify reward addresses)");
            }
            const blsct::delegation::DelegationRequest target = groups.begin()->second;

            const CAmount min_amount = request.params[1].isNull() ? COIN : AmountFromValue(request.params[1]);

            // Held back from the compounded amount so the transaction fee can
            // be paid from spendable coins: input selection gathers up to
            // (amount + COMPOUND_FEE_MARGIN) to cover amount + fee.
            constexpr CAmount COMPOUND_FEE_MARGIN{COIN};

            // Sum both balance paths like getbalances does: in BLSCT
            // output-storage mode outputs whose CWalletTx is alive are counted
            // by GetBalance, the rest by GetBlsctBalance.
            const CAmount spendable = wallet::GetBalance(*pwallet).m_mine_trusted + wallet::GetBlsctBalance(*pwallet).m_mine_trusted;
            if (spendable < min_amount) return UniValue::VNULL;
            const CAmount amount = spendable - COMPOUND_FEE_MARGIN;
            if (amount <= 0) return UniValue::VNULL;

            auto op_dest = pwallet->GetNewDestination(OutputType::BLSCT_STAKE, "Delegated Stake");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }

            UniValue address_amounts(UniValue::VOBJ);
            address_amounts.pushKV(EncodeDestination(*op_dest), ValueFromAmount(amount));
            std::vector<wallet::CBLSCTRecipient> recipients;
            blsct::ParseBLSCTRecipients(address_amounts, false, "", recipients);

            blsct::CreateTransactionData transactionData(recipients[0].destination, recipients[0].nAmount, recipients[0].sMemo, TokenId(), blsct::CreateTransactionType::STAKED_COMMITMENT, Params().GetConsensus().nPePoSMinStakeAmount);
            // Fold into the existing delegated commitment so the wallet keeps
            // one output per delegation instead of accumulating a new one per
            // compounding run.
            transactionData.fConsolidateStakedCommitments = true;
            transactionData.stakeDelegation = target;

            return blsct::SendTransaction(*pwallet, transactionData, false);
        },
    };
}

RPCHelpMan consolidate()
{
    return RPCHelpMan{
        "consolidate",
        "\nMerge many small spendable outputs into fewer large ones, paid back to this wallet.\n"
        "Wallets that accumulate many small outputs (e.g. PoS staking rewards) cannot spend them all\n"
        "in a single transaction once they exceed the per-transaction input limit. Run this to combine\n"
        "the smallest outputs; each consolidation transaction merges up to the per-transaction input\n"
        "cap. Like plain sends, each consolidation is aggregated with fee-0 cover candidates from the\n"
        "node's p2pmsg pool when any are available (disable with -aggregatesends=0), so its inputs and\n"
        "output are merged with unrelated cover spends. Cover is at most " + ToString(aggregation::POOL_MAX_COMBINED) + " single-input spends,\n"
        "so in a consolidation of many outputs most inputs are still attributable to this wallet.\n"
        "If a transaction after the first fails, the call stops and returns the ids already\n"
        "broadcast (the failure is logged); it raises an error only when none went out.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"max_txs", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Maximum number of consolidation transactions to create this call (default 1)."},
            {"max_inputs", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Maximum outputs to merge per transaction (default and hard cap: the per-transaction input limit)."},
        },
        RPCResult{RPCResult::Type::ARR, "", "The ids of the consolidation transactions broadcast (empty if nothing to consolidate; fewer than max_txs when the outputs ran out or a later transaction failed).", {{RPCResult::Type::STR_HEX, "txid", "The consolidation transaction id (the combined transaction's id when cover candidates were aggregated in). "
                                                                                              "A staker combines a block's transactions into one, so the id that confirms can differ, and getrawtransaction then does not find this one. "
                                                                                              "The new coin each transaction pays back keeps its output id: listblsctunspent shows it once confirmed (or with minconf 0), and gettxfromoutputhash takes that outid and returns the transaction holding it."}}},
        RPCExamples{
            HelpExampleCli("consolidate", "5") + HelpExampleRpc("consolidate", "5")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            const int max_txs = request.params[0].isNull() ? 1 : request.params[0].getInt<int>();
            if (max_txs < 1) throw JSONRPCError(RPC_INVALID_PARAMETER, "max_txs must be at least 1");

            size_t max_inputs;
            if (request.params[1].isNull()) {
                max_inputs = blsct::MAX_TX_INPUT_COUNT;
            } else {
                // Check the signed value before widening to size_t, otherwise a
                // negative max_inputs becomes a huge unsigned value and is
                // silently clamped to the hard cap instead of being rejected.
                const int max_inputs_in = request.params[1].getInt<int>();
                if (max_inputs_in < 2) throw JSONRPCError(RPC_INVALID_PARAMETER, "max_inputs must be at least 2");
                max_inputs = static_cast<size_t>(max_inputs_in);
            }
            max_inputs = std::min(max_inputs, blsct::MAX_TX_INPUT_COUNT);

            EnsureWalletIsUnlocked(*pwallet);

            const CAmount fee_rate = Params().GetConsensus().nBLSCTDefaultFee;

            // Same default as SendTransaction: merge each consolidation with
            // fee-0 cover candidates from the p2pmsg pool when any are pooled.
            // A consolidation is the single most linkable transaction a wallet
            // broadcasts (every input and the one output are its own), so it
            // benefits from cover at least as much as a send does. Any
            // aggregation failure falls back to a plain consolidation.
            aggregation::CandidatePool* pool = aggregation::GetActivePool();
            const bool aggregate_sends = pool && gArgs.GetBoolArg("-aggregatesends", aggregation::DEFAULT_AGGREGATE_SENDS);

            UniValue txids(UniValue::VARR);
            // A failure after the first transaction went out must not discard
            // the ids already broadcast: the caller has no other record of
            // which consolidations went out. Return them as a short result,
            // like running out of outputs to merge, and log the failure.
            const auto stop_after = [&](const std::string& error) {
                pwallet->WalletLogPrintf("consolidate: stopped after %u of %d transactions: %s\n", txids.size(), max_txs, error);
            };
            std::set<COutPoint> excluded_inputs;
            try {
                for (int i = 0; i < max_txs; ++i) {
                    // Drawing a fresh destination per iteration drains the pool by
                    // construction, so this is the loop most likely to exhaust it.
                    // util::Result::value() is an assert() and navio keeps
                    // assertions on in every configuration, so an unchecked
                    // dereference aborts the node instead of failing the call.
                    auto op_dest = blsct_km->GetNewDestination(0);
                    if (!op_dest) {
                        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
                    }
                    auto dest = std::get<blsct::DoublePublicKey>(*op_dest);

                    std::vector<CTransactionRef> candidates;
                    if (aggregate_sends) candidates = pool->PickForAggregate(aggregation::POOL_MAX_COMBINED);

                    bool exhausted = false;
                    CAmount count_fee = 0;
                    for (;;) {
                        // The cover weight's fee comes out of the merged amount
                        // (consolidation subtracts its fee), so an over-funded
                        // attempt can fail on a sum a plain one still clears.
                        const CAmount extra = candidates.empty() ? 0 : aggregation::RequiredCandidateFee(candidates, fee_rate) + count_fee;
                        auto res = blsct::BuildUnconflicted(*pwallet, excluded_inputs, [&] {
                            // Recursive: consolidate already holds it, but the
                            // analysis cannot see that through the lambda.
                            LOCK(pwallet->cs_wallet);
                            return blsct::TxFactory::CreateConsolidationTransaction(pwallet.get(), blsct_km, dest, max_inputs, fee_rate, extra, excluded_inputs);
                        });
                        if (!res) {
                            if (!candidates.empty()) {
                                // (PickForAggregate does not remove from the pool,
                                // so dropping the candidates here loses nothing.)
                                LogPrint(BCLog::NET, "p2pmsg: aggregated consolidation fell back to plain (merged amount cannot fund the cover fee)\n");
                                candidates.clear();
                                continue;
                            }
                            exhausted = true; // fewer than two small outputs remain to merge
                            break;
                        }

                        const CTransactionRef own = MakeTransactionRef(res->tx);
                        if (!candidates.empty()) {
                            // Type-refine the cover against the built half, same
                            // policy as the send paths: consolidation is the most
                            // reward-heavy tx a wallet builds (the motivating case
                            // of the type-aware pick), and a type-blind cover
                            // partitions cleanly away from it. Unlike the send
                            // path this is not one-shot: it re-runs after a
                            // count-fee rebuild. That is harmless, since a
                            // consolidation's inputs (the n smallest coins) do not
                            // depend on its fee, so the re-pick sees the same mix
                            // unless a rebuild had to leave out a coin spent in
                            // the mempool.
                            blsct::RefineCoverSelection(*pwallet, res->tx, *pool, candidates, fee_rate, count_fee, extra);
                            // Consolidation routinely builds halves near 253
                            // inputs: pay for the merged counts crossing a
                            // CompactSize boundary (see SendTransaction).
                            // count_fee only grows, so this rebuilds at most once
                            // per boundary.
                            const CAmount needed = aggregation::CombinedCountFee(*own, candidates, fee_rate);
                            if (needed > count_fee) {
                                count_fee = needed;
                                continue;
                            }
                            std::vector<CTransactionRef> halves;
                            halves.reserve(candidates.size() + 1);
                            halves.push_back(own);
                            halves.insert(halves.end(), candidates.begin(), candidates.end());

                            auto combined = aggregation::CombineHalves(halves);
                            CTransactionRef agg_tx;
                            bool broadcast_ok = false;
                            std::string err_string;
                            if (combined) {
                                agg_tx = MakeTransactionRef(std::move(*combined));
                                broadcast_ok = pwallet->chain().broadcastTransaction(agg_tx, pwallet->m_default_max_tx_fee, /*relay=*/true, err_string);
                            }
                            // Evict the picked candidates whether or not the
                            // aggregate went through: a broadcast one must not be
                            // merged into a second aggregate, and a malformed/stale
                            // one must not be re-picked and poison every subsequent
                            // consolidation.
                            for (const auto& c : candidates) {
                                for (const CTxIn& in : c->vin) pool->EvictByInput(in.prevout);
                            }
                            if (!broadcast_ok) {
                                LogPrint(BCLog::NET, "p2pmsg: aggregated consolidation fell back to plain (combine/broadcast failed: %s)\n", err_string);
                                candidates.clear();
                                continue;
                            }
                            // The aggregate is out, so report its id even if
                            // recording it below throws.
                            txids.push_back(agg_tx->GetHash().GetHex());
                            // Record the combined tx as this wallet's own now,
                            // as the send path does: otherwise the next call
                            // can run before the mempool sync callback marks
                            // the inputs spent, reselect them and build a
                            // conflicting double-spend, and the merged output
                            // stays untrusted until it confirms.
                            if (!pwallet->RecordBroadcastTransaction(agg_tx, own->vout, {}, std::nullopt)) {
                                // The aggregate is broadcast, so the
                                // consolidation succeeded; failing the RPC now
                                // would lose the id of a tx already out.
                                LogPrintf("consolidate: aggregate %s broadcast but not fully recorded by the wallet\n", agg_tx->GetHash().ToString());
                            }
                        } else {
                            wallet::mapValue_t map_value;
                            pwallet->CommitTransaction(own, std::move(map_value), /*orderForm=*/{});
                            txids.push_back(own->GetHash().GetHex());
                        }
                        break;
                    }
                    if (exhausted) break;
                }
            } catch (const UniValue& err) {
                if (txids.empty()) throw;
                stop_after(err.find_value("message").getValStr());
            } catch (const std::exception& e) {
                if (txids.empty()) throw;
                stop_after(e.what());
            }

            return txids;
        },
    };
}

RPCHelpMan listblsctunspent()
{
    return RPCHelpMan{
        "listblsctunspent",
        "\nReturns array of unspent transaction outputs\n"
        "with between minconf and maxconf (inclusive) confirmations.\n"
        "Optionally filter to only include txouts paid to specified addresses.\n",
        {
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{1}, "The minimum confirmations to filter"},
            {"maxconf", RPCArg::Type::NUM, RPCArg::Default{9999999}, "The maximum confirmations to filter"},
            {
                "addresses",
                RPCArg::Type::ARR,
                RPCArg::Default{UniValue::VARR},
                "The navio addresses to filter",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "navio address"},
                },
            },
            {"query_options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {{"minimumAmount", RPCArg::Type::AMOUNT, RPCArg::Default{FormatMoney(0)}, "Minimum value of each UTXO in " + CURRENCY_UNIT + ""}, {"maximumAmount", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"unlimited"}, "Maximum value of each UTXO in " + CURRENCY_UNIT + ""}, {"maximumCount", RPCArg::Type::NUM, RPCArg::DefaultHint{"unlimited"}, "Maximum number of UTXOs"}, {"minimumSumAmount", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"unlimited"}, "Minimum sum value of all UTXOs in " + CURRENCY_UNIT + ""}, {"include_immature_coinbase", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include immature coinbase UTXOs"}, {"include_unsafe", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include outputs of unconfirmed transactions not created by this wallet, e.g. a payment to a watched destination still in the mempool. Unconfirmed outputs are listed only with minconf=0, except on transaction-storage wallets, which apply no depth limits"}}, RPCArgOptions{.oneline_description = "query_options"}},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "", {
                                              {RPCResult::Type::OBJ, "", "", {
                                                                                 {RPCResult::Type::STR_HEX, "outid", "the output id"},
                                                                                 {RPCResult::Type::STR, "address", /*optional=*/true, "the navio address"},
                                                                                 {RPCResult::Type::STR, "label", /*optional=*/true, "The associated label, or \"\" for the default label"},
                                                                                 {RPCResult::Type::STR_AMOUNT, "amount", "the transaction output amount in " + CURRENCY_UNIT},
                                                                                 {RPCResult::Type::NUM, "confirmations", "The number of confirmations"},
                                                                                 {RPCResult::Type::BOOL, "spendable", "Whether the output may be selected for spending right now (depends on coin control / wallet state). Always false on an audit-key wallet, which has no private spend key."},
                                                                                 {RPCResult::Type::BOOL, "signable", "Whether the wallet can derive a non-zero spending key for this output. Outputs imported via importblsctscript (e.g. HTLCs) are reported as signable=false because the wallet only holds view material for them. An audit-key wallet, which has no private spend key, reports false for every output."},
                                                                                 {RPCResult::Type::BOOL, "watchonly", "Whether this output matches an imported watch-only scriptPubKey (e.g. an HTLC added via importblsctscript) or pays a destination imported with importblsctdestination"},
                                                                                 {RPCResult::Type::STR, "scriptAddress", /*optional=*/true, "The decoded destination address for the output script, omitted when the script has no standard destination"},
                                                                                 {RPCResult::Type::STR_HEX, "scriptPubKey", "The scriptPubKey of the output"},
                                                                                 {RPCResult::Type::STR_HEX, "ephemeralKey", /*optional=*/true, "The output's ephemeral key; only for outputs paid to a destination imported with importblsctdestination"},
                                                                                 {RPCResult::Type::STR_HEX, "gamma", /*optional=*/true, "The recovered blinding factor of the output's amount commitment; only for outputs paid to a destination imported with importblsctdestination"},
                                                                                 {RPCResult::Type::NUM, "privacy_bits", "The coin's privacy score in bits: log2(foreign inputs + 1) of the transaction that created it, as relayed (a block merging it with other transactions adds nothing), plus the lowest score of the coins of this wallet that transaction spent; 0 for a coin received from someone else. It measures ambiguity towards an outside observer, not towards the other parties to an aggregate. null if unknown, as for coins synced before the wallet recorded scores, until a rescanblockchain", {}, /*skip_type_check=*/true},
                                                                             }},
                                          }},

        RPCExamples{HelpExampleCli("listblsctunspent", "") + HelpExampleCli("listblsctunspent", "6 9999999 \"[\\\"" + EXAMPLE_ADDRESS[0] + "\\\",\\\"" + EXAMPLE_ADDRESS[1] + "\\\"]\"") + HelpExampleRpc("listblsctunspent", "6, 9999999 \"[\\\"" + EXAMPLE_ADDRESS[0] + "\\\",\\\"" + EXAMPLE_ADDRESS[1] + "\\\"]\"") + HelpExampleCli("listblsctunspent", "6 9999999 '[]' '{ \"minimumAmount\": 0.005 }'") + HelpExampleRpc("listblsctunspent", "6, 9999999, [] , { \"minimumAmount\": 0.005 } ")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            int nMinDepth = 1;
            if (!request.params[0].isNull()) {
                nMinDepth = request.params[0].getInt<int>();
            }

            int nMaxDepth = 9999999;
            if (!request.params[1].isNull()) {
                nMaxDepth = request.params[1].getInt<int>();
            }

            std::set<CTxDestination> destinations;
            if (!request.params[2].isNull()) {
                UniValue inputs = request.params[2].get_array();
                for (unsigned int idx = 0; idx < inputs.size(); idx++) {
                    const UniValue& input = inputs[idx];
                    CTxDestination dest = DecodeDestination(input.get_str());
                    if (!IsValidDestination(dest)) {
                        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Navio address: ") + input.get_str());
                    }
                    if (!destinations.insert(dest).second) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + input.get_str());
                    }
                }
            }

            bool include_unsafe = false;
            wallet::CoinFilterParams filter_coins;
            filter_coins.min_amount = 0;
            // Surface watch-only outputs (e.g. HTLC scripts imported via
            // importblsctscript) so callers can see them and filter via the
            // per-entry `signable` / `watchonly` flags. Without this, the
            // default `only_spendable=true` would silently drop them.
            filter_coins.only_spendable = false;

            if (!request.params[3].isNull()) {
                const UniValue& options = request.params[3].get_obj();

                RPCTypeCheckObj(options,
                                {{"minimumAmount", UniValueType()},
                                 {"maximumAmount", UniValueType()},
                                 {"minimumSumAmount", UniValueType()},
                                 {"maximumCount", UniValueType(UniValue::VNUM)},
                                 {"include_immature_coinbase", UniValueType(UniValue::VBOOL)},
                                 {"include_unsafe", UniValueType(UniValue::VBOOL)}},
                                true, true);

                if (options.exists("minimumAmount"))
                    filter_coins.min_amount = AmountFromValue(options["minimumAmount"]);

                if (options.exists("maximumAmount"))
                    filter_coins.max_amount = AmountFromValue(options["maximumAmount"]);

                if (options.exists("minimumSumAmount"))
                    filter_coins.min_sum_amount = AmountFromValue(options["minimumSumAmount"]);

                if (options.exists("maximumCount"))
                    filter_coins.max_count = options["maximumCount"].getInt<int64_t>();

                if (options.exists("include_immature_coinbase")) {
                    filter_coins.include_immature_coinbase = options["include_immature_coinbase"].get_bool();
                }

                if (options.exists("include_unsafe")) {
                    include_unsafe = options["include_unsafe"].get_bool();
                }
            }

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            UniValue results(UniValue::VARR);
            std::vector<wallet::COutput> vecOutputs;
            {
                wallet::CCoinControl cctl;
                cctl.m_avoid_address_reuse = false;
                cctl.m_min_depth = nMinDepth;
                cctl.m_max_depth = nMaxDepth;
                cctl.m_include_unsafe_inputs = include_unsafe;
                LOCK(pwallet->cs_wallet);
                // The transaction-storage path takes no coin control (so no
                // depth limits, as before); include_unsafe still applies.
                wallet::CCoinControl unsafe_cctl;
                unsafe_cctl.m_include_unsafe_inputs = true;
                unsafe_cctl.m_avoid_address_reuse = true;
                vecOutputs = (pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE) ? AvailableBlsctCoins(*pwallet, &cctl, filter_coins) : AvailableCoins(*pwallet, include_unsafe ? &unsafe_cctl : nullptr, std::nullopt, filter_coins)).All();
            }

            LOCK(pwallet->cs_wallet);

            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            // IsMine() calls an audit-key wallet's own outputs spendable
            // too, as it has to for building unsigned transactions.
            const bool lacks_spend_key = blsct_km->LacksSpendKeyByDesign();

            for (const wallet::COutput& out : vecOutputs) {
                CTxDestination address = blsct_km->GetDestination(out.txout);
                bool fValidAddress = address.index() > 0;
                // An output paid to a destination imported with
                // importblsctdestination: report that destination, its label
                // and what a spender needs besides the one-time key.
                std::optional<blsct::WatchedDestinationMatch> watched;
                if (!fValidAddress) {
                    watched = blsct_km->MatchWatchedDestination(out.txout);
                    if (watched) {
                        address = watched->destination;
                        fValidAddress = true;
                    }
                }

                if (destinations.size() && (!fValidAddress || !destinations.contains(address)))
                    continue;

                UniValue entry(UniValue::VOBJ);
                entry.pushKV("outid", out.outpoint.hash.GetHex());

                CTxDestination script_address;

                if (ExtractDestination(out.txout.scriptPubKey, script_address)) {
                    entry.pushKV("scriptAddress", EncodeDestination(script_address));
                }

                entry.pushKV("scriptPubKey", HexStr(out.txout.scriptPubKey));

                if (fValidAddress) {
                    entry.pushKV("address", EncodeDestination(address));

                    if (watched) {
                        if (const auto label = blsct_km->GetWatchedDestinationLabel(watched->destination)) entry.pushKV("label", *label);
                    } else if (const auto* address_book_entry = pwallet->FindAddressBookEntry(address)) {
                        entry.pushKV("label", address_book_entry->GetLabel());
                    }
                }

                if (watched) {
                    entry.pushKV("ephemeralKey", HexStr(blsct::PublicKey(out.txout.blsctData.ephemeralKey).GetVch()));
                    // Output storage keeps the recovered data per output;
                    // otherwise it is on the wallet transaction.
                    if (const auto* wout = pwallet->GetWalletOutput(out.outpoint)) {
                        entry.pushKV("gamma", blsct::FormatRecoveredGamma(wout->blsctRecoveryData.gamma));
                    } else if (const auto* wtx = pwallet->GetWalletTxFromOutpoint(out.outpoint)) {
                        entry.pushKV("gamma", blsct::FormatRecoveredGamma(wtx->GetBLSCTRecoveryData(out.outpoint).gamma));
                    }
                }

                entry.pushKV("amount", ValueFromAmount(out.txout.nValue));
                entry.pushKV("confirmations", out.depth);
                // `signable` answers the question downstream wallets actually
                // care about: "can this wallet produce a signature for this
                // output?". It is true iff IsMineMode classified the output
                // as one we own via a subaddress (or staked commitment) and
                // the wallet holds a spend key to derive the output's from.
                const wallet::isminetype mine = pwallet->IsMine(out.txout);
                const bool signable = !lacks_spend_key && (mine & (wallet::ISMINE_SPENDABLE_BLSCT | wallet::ISMINE_STAKED_COMMITMENT_BLSCT)) != 0;
                entry.pushKV("spendable", !lacks_spend_key && out.spendable);
                entry.pushKV("signable", signable);
                entry.pushKV("watchonly", (mine & wallet::ISMINE_WATCH_ONLY) != 0);
                entry.pushKV("privacy_bits", wallet::PrivacyBitsToUniValue(out.privacy_milli_bits));
                results.push_back(entry);
            }

            return results;
        },
    };
};

static RPCHelpMan setblsctseed()
{
    return RPCHelpMan{
        "setblsctseed",
        "\nSet or generate a new BLSCT wallet seed. Non-BLSCT wallets will not be upgraded to being a BLSCT wallet. Wallets that are already\n"
        "BLSCT will have a new BLSCT seed set so that new keys added to the keypool will be derived from this new seed.\n"
        "\nNote that you will need to MAKE A NEW BACKUP of your wallet after setting the BLSCT wallet seed." +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"seed", RPCArg::Type::STR, RPCArg::DefaultHint{"random seed"}, "The WIF private key to use as the new HD seed.\n"},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{
            HelpExampleCli("setblsctseed", "") + HelpExampleCli("setblsctseed", "") + HelpExampleCli("setblsctseed", "\"wifkey\"") + HelpExampleRpc("setblsctseed", "\"wifkey\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            if (pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Cannot set a BLSCT seed to a wallet with private keys disabled");
            }

            LOCK2(pwallet->cs_wallet, blsct_km->cs_KeyStore);

            // Do not do anything to non-HD wallets
            if (!pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Cannot set a BLSCT seed on a non-BLSCT wallet.");
            }

            EnsureWalletIsUnlocked(*pwallet);

            blsct::PrivateKey master_priv_key;
            if (request.params[0].isNull()) {
                master_priv_key = blsct_km->GenerateNewSeed();
            } else {
                CKey key = DecodeSecret(request.params[0].get_str());
                if (!key.IsValid()) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key");
                }

                // Use the raw 32-byte key data, not the DER-encoded CPrivKey
                const auto& keydata = key.IsValid() ? std::vector<unsigned char>(UCharCast(key.begin()), UCharCast(key.end())) : std::vector<unsigned char>();
                if (keydata.size() != 32) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Failed to extract 32-byte key from WIF");
                }
                BlstScalar scalar;
                scalar.SetVch(keydata);
                // Reject if the raw bytes encode a value >= the field order: SetVch
                // uses setBigEndianMod which silently reduces, so we verify round-trip.
                if (scalar.GetVch() != std::vector<uint8_t>(keydata.begin(), keydata.end())) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Key value is out of range (>= group order)");
                }
                master_priv_key = blsct::PrivateKey(scalar);

                if (blsct_km->HaveKey(master_priv_key.GetPublicKey().GetID())) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Already have this key (either as an BLSCT seed or as a loose private key)");
                }
            }

            blsct_km->SetHDSeed(master_priv_key);

            if (!blsct_km->NewSubAddressPool() || !blsct_km->NewSubAddressPool(-1) || !blsct_km->NewSubAddressPool(-2)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate initial blsct address pool");
            }

            return UniValue::VNULL;
        },
    };
}

RPCHelpMan createblsctbalanceproof()
{
    return RPCHelpMan{
        "createblsctbalanceproof",
        "Creates a zero-knowledge proof that the wallet has at least the specified balance\n",
        {
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The minimum balance to prove"},
            {"additional_commitment", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The additional commitment to use for the proof signature"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "proof", "The serialized balance proof"},
                                          }},
        RPCExamples{HelpExampleCli("createblsctbalanceproof", "1.0 \"order id: 100\"") + HelpExampleRpc("createblsctbalanceproof", "1.0 \"order id: 100\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::vector<COutPoint> outpoints;
            CAmount target_amount = AmountFromValue(request.params[0]);

            uint256 hash = MessageHash("BLSCT_BALANCE_PROOF_" + (!request.params[1].isNull() ? request.params[1].get_str() : ""));
            blsct::Message additional_commitment(hash.begin(), hash.end());

            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            if (!pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "BLSCT must be enabled for this wallet");
            }

            LOCK(pwallet->cs_wallet);

            EnsureSpendKeyAvailable(*pwallet);

            // The proof is signed with the output's spending key, which a
            // locked wallet cannot derive. Check under cs_wallet so a relock
            // cannot slip in between here and the proof construction below.
            EnsureWalletIsUnlocked(*pwallet);

            if (target_amount <= 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Amount must be positive");
            }

            // Get available BLSCT coins
            wallet::CoinFilterParams filter_coins;
            filter_coins.only_blsct = true;
            filter_coins.skip_locked = false;
            filter_coins.include_immature_coinbase = false;
            wallet::CoinsResult available_coins = pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)
                ? AvailableBlsctCoins(*pwallet, nullptr, filter_coins)
                : AvailableCoins(*pwallet, nullptr, std::nullopt, filter_coins);

            if (available_coins.GetTotalAmount() < target_amount) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
            }

            // Collect outpoints and create balance proof
            for (const auto& [type, outputs] : available_coins.coins) {
                for (const auto& output : outputs) {
                    outpoints.push_back(output.outpoint);
                }
            }

            blsct::BalanceProof proof(outpoints, target_amount, *pwallet, additional_commitment);

            // Serialize the proof
            DataStream ss{};
            ss << proof;

            UniValue result(UniValue::VOBJ);
            result.pushKV("proof", HexStr(ss));

            return result;
        },
    };
}

RPCHelpMan createblsctrawtransaction()
{
    return RPCHelpMan{
        "createblsctrawtransaction",
        "\nCreate a unsigned transaction spending the given inputs and creating new outputs.\n"
        "Returns hex-encoded raw unsigned transaction.\n"
        "Note that the transaction's inputs are not signed, and\n"
        "it is not stored in the wallet or transmitted to the network.\n",
        {
            {
                "inputs",
                RPCArg::Type::ARR,
                RPCArg::Optional::NO,
                "A json array of json objects",
                {
                    {
                        "",
                        RPCArg::Type::OBJ,
                        RPCArg::Optional::OMITTED,
                        "",
                        {
                            {"outid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The output id"},
                            {"sequence", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The script sequence number"},
                            {"value", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The input value in navoshis"},
                            {"gamma", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The gamma value for the input (hex string)"},
                            {"spending_key", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The private key for signing this input (hex string)"},
                            {"is_staked_commitment", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Whether this input is a staked commitment"},
                            {"scriptSig", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The scriptSig in hex format to use for this input"},
                        },
                    },
                },
            },
            {
                "outputs",
                RPCArg::Type::ARR,
                RPCArg::Optional::NO,
                "A json array with outputs (key-value pairs)",
                {
                    {
                        "",
                        RPCArg::Type::OBJ,
                        RPCArg::Optional::OMITTED,
                        "",
                        {
                            {"type", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Output type. Use \"atomic_swap\" for a hash/time locked output, otherwise omit for a standard payment"},
                            {"address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The BLSCT address to send to"},
                            {"address_a", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "First BLSCT address for an atomic_swap output (hashlock branch)"},
                            {"address_b", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Second BLSCT address for an atomic_swap output (timelock branch)"},
                            {"amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "The amount in navoshis"},
                            {"memo", RPCArg::Type::STR, RPCArg::Default{""}, "A memo used to store in the transaction.\n"
                                                                             "The recipient will see its value."},
                            {"token_id", RPCArg::Type::STR, RPCArg::Default{""}, "The token to send: the 64-hex token id, followed by \"#<subid>\" for an NFT; empty for NAV"},
                            {"script", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The script in hex format to use for this output"},
                            {"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The nonce for this output (hex string)"},
                            {"hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "32-byte hash (hex) for atomic_swap outputs"},
                            {"locktime", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Locktime (block height or timestamp) for atomic_swap refund branch"},
                            {"timelock_opcode", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Timelock opcode for atomic_swap refund branch: \"cltv\" (default) or \"csv\""},
                            {"blinding_key", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Optional 32-byte blinding key to deterministically derive atomic_swap spending keys"},
                            {"watch_only", RPCArg::Type::BOOL, RPCArg::Default{true}, "For atomic_swap outputs, automatically register the HTLC script as watch-only (with address_a's recovery nonce) so this wallet tracks and can recover the output without a separate importblsctscript call. Set to false to skip auto-import."},
                        },
                    },
                },
            },
            {"type", RPCArg::Type::STR, RPCArg::Default{""}, "Transaction type: \"normal\", \"create_token\", \"mint_token\", or \"mint_nft\""},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "transaction", "hex string of the transaction"},
        RPCExamples{
            HelpExampleCli("createblsctrawtransaction", "\"[{\\\"outid\\\":\\\"myoutid\\\",\\\"value\\\":1000000,\\\"gamma\\\":\\\"1234567890abcdef\\\",\\\"spending_key\\\":\\\"abcdef1234567890\\\"}]\" \"[{\\\"address\\\":\\\"address\\\",\\\"amount\\\":1000000,\\\"memo\\\":\\\"memo\\\",\\\"token_id\\\":\\\"tokenid\\\"}]\"") +
            HelpExampleCli("createblsctrawtransaction", "\"[{\\\"outid\\\":\\\"myoutid\\\"}]\" \"[{\\\"address\\\":\\\"address\\\",\\\"amount\\\":1000000}]\"") +
            HelpExampleCli("createblsctrawtransaction", "\"[{\\\"outid\\\":\\\"myoutid\\\"}]\" \"[{\\\"address\\\":\\\"address\\\",\\\"amount\\\":1000000,\\\"script\\\":\\\"51\\\"}]\"") +
            HelpExampleCli("createblsctrawtransaction", "\"[{\\\"outid\\\":\\\"myoutid\\\"}]\" \"[{\\\"type\\\":\\\"atomic_swap\\\",\\\"address_a\\\":\\\"blsctAddr1\\\",\\\"address_b\\\":\\\"blsctAddr2\\\",\\\"amount\\\":1000000,\\\"hash\\\":\\\"00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff\\\",\\\"locktime\\\":750000}]\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            // Rule A: build v2 proof transcripts once the next block is at/above
            // the activation height. The tx is verified at its inclusion height.
            const bool transcript_v2 = (pwallet->chain().getHeight().value_or(-1) + 1) >= Params().GetConsensus().nBLSCTProofV2Height;

            // Parse inputs
            const UniValue& inputs = request.params[0].get_array();
            std::vector<blsct::UnsignedInput> unsigned_inputs;
            for (unsigned int idx = 0; idx < inputs.size(); idx++) {
                const UniValue& input = inputs[idx];
                const UniValue& o = input.get_obj();

                const Txid txid = Txid::FromUint256(ParseHashO(o, "outid"));
                blsct::UnsignedInput unsigned_input;
                unsigned_input.in.prevout = COutPoint(txid);
                CTxOut wallet_prevout;
                std::optional<range_proof::RecoveredData<Blst>> wallet_recovery_data;

                if (const wallet::CWalletOutput* wallet_output = pwallet->GetWalletOutput(unsigned_input.in.prevout)) {
                    wallet_prevout = *wallet_output->out;
                    wallet_recovery_data = wallet_output->blsctRecoveryData;
                } else if (const wallet::CWalletTx* wallet_tx = pwallet->GetWalletTxFromOutpoint(unsigned_input.in.prevout)) {
                    auto txout_iter = std::find_if(wallet_tx->tx->vout.begin(), wallet_tx->tx->vout.end(),
                        [&](const CTxOut& out) { return out.GetHash() == txid; });
                    if (txout_iter != wallet_tx->tx->vout.end()) {
                        wallet_prevout = *txout_iter;
                        wallet_recovery_data = wallet_tx->GetBLSCTRecoveryData(unsigned_input.in.prevout);
                    }
                }

                if (o.exists("sequence")) {
                    uint32_t seq = o["sequence"].getInt<uint32_t>();
                    if (seq != CTxIn::SEQUENCE_FINAL && (seq & (1U << 31))) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER,
                            "Sequence value has bit 31 set (reserved for future relative timelocks). "
                            "Valid absolute locktime range: 0 to 0x7FFFFFFF, or 0xFFFFFFFF for no lock.");
                    }
                    unsigned_input.in.nSequence = seq;
                }

                // Parse optional value field
                if (o.exists("value")) {
                    CAmount value = o["value"].getInt<CAmount>();
                    if (value < 0)
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Input value must be positive");
                    unsigned_input.value = Scalar(value);
                }

                // Parse optional gamma field
                if (o.exists("gamma")) {
                    std::string gamma_hex = o["gamma"].get_str();
                    if (!gamma_hex.empty()) {
                        try {
                            std::vector<unsigned char> gamma_bytes = ParseHex(gamma_hex);
                            if (gamma_bytes.size() != 32) {
                                throw JSONRPCError(RPC_INVALID_PARAMETER, "Gamma must be 32 bytes (64 hex characters)");
                            }
                            unsigned_input.gamma = Scalar(gamma_bytes);
                        } catch (const std::exception& e) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid gamma hex string: %s", e.what()));
                        }
                    }
                }

                // Parse optional private key field
                if (o.exists("spending_key")) {
                    std::string sk_hex = o["spending_key"].get_str();
                    if (!sk_hex.empty()) {
                        try {
                            std::vector<unsigned char> sk_bytes = ParseHex(sk_hex);
                            if (sk_bytes.size() != 32) {
                                throw JSONRPCError(RPC_INVALID_PARAMETER, "Private key must be 32 bytes (64 hex characters)");
                            }
                            unsigned_input.sk = blsct::PrivateKey(Scalar(sk_bytes));
                        } catch (const std::exception& e) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid private key hex string: %s", e.what()));
                        }
                    }
                }

                // Parse optional is_staked_commitment field
                if (o.exists("is_staked_commitment")) {
                    unsigned_input.is_staked_commitment = o["is_staked_commitment"].get_bool();
                }

                // Parse optional scriptSig field
                if (o.exists("scriptSig")) {
                    std::string scriptSig_hex = o["scriptSig"].get_str();
                    // An empty scriptSig is valid (means "no script signature
                    // data"); only reject a non-empty but malformed hex value.
                    if (!scriptSig_hex.empty() && !IsHex(scriptSig_hex)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid scriptSig hex string");
                    }
                    auto scriptSig = ParseHex(scriptSig_hex);
                    unsigned_input.in.scriptSig = CScript(scriptSig.begin(), scriptSig.end());
                }

                // If value or gamma are not provided, try to get them from the wallet
                if (!o.exists("value") || !o.exists("gamma")) {
                    if (!wallet_recovery_data) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Output %s not found in wallet", txid.GetHex()));
                    }

                    if (wallet_recovery_data->amount == 0 && wallet_recovery_data->gamma == Scalar(0) && wallet_recovery_data->id == 0 && wallet_recovery_data->message == "") {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("BLSCT recovery data not available for output %s", txid.GetHex()));
                    }

                    if (!o.exists("value")) {
                        unsigned_input.value = Scalar(wallet_recovery_data->amount);
                    }

                    if (!o.exists("gamma")) {
                        unsigned_input.gamma = wallet_recovery_data->gamma;
                    }
                }

                // Record the prevout so that an offline signer without a copy
                // of the blockchain can derive the spending key from the
                // embedded blsctData (blinding/spending public keys).
                if (!wallet_prevout.IsNull()) {
                    unsigned_input.out = wallet_prevout;
                }

                // If a private key is not provided, try to get it from the
                // wallet. On a watch-only / view-key (audit key) wallet this
                // fails because no spend key is available; in that case we leave
                // the spending key empty and defer derivation to
                // signblsctrawtransaction, relying on the prevout (blsctData)
                // captured above. We can only defer when we have that prevout.
                if (!o.exists("spending_key")) {
                    blsct::PrivateKey spending_key;
                    const bool can_derive = !pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
                    if (!wallet_prevout.IsNull() && can_derive && blsct_km->GetSpendingKeyForOutput(wallet_prevout, spending_key) && spending_key.IsValid()) {
                        unsigned_input.sk = spending_key;
                    } else if (wallet_prevout.IsNull()) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
                            "Output %s not found in wallet; either provide \"spending_key\", or run on a wallet that owns the output so the prevout can be embedded for offline signing",
                            txid.GetHex()));
                    }
                    // Otherwise: spending key deferred to the offline signer.
                }

                // Validate: spending key must produce a public key matching the UTXO's spendingKey
                if (unsigned_input.sk.IsValid() && !wallet_prevout.IsNull() && !wallet_prevout.blsctData.spendingKey.IsZero()) {
                    auto signing_pubkey = unsigned_input.sk.GetPublicKey();
                    auto expected_pubkey = blsct::PublicKey(wallet_prevout.blsctData.spendingKey);
                    if (signing_pubkey != expected_pubkey) {
                        throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
                            "Input %d (%s): spending key does not match the UTXO spendingKey. "
                            "This transaction would fail signature verification on broadcast.",
                            idx, txid.GetHex()));
                        }
                }

                unsigned_inputs.push_back(unsigned_input);
            }

            // Parse type
            blsct::CreateTransactionType type = blsct::NORMAL;
            if (!request.params[2].isNull()) {
                std::string type_str = request.params[2].get_str();
                if (type_str == "create_token") {
                    type = blsct::TX_CREATE_TOKEN;
                } else if (type_str == "mint_token") {
                    type = blsct::TX_MINT_TOKEN;
                } else if (type_str == "mint_nft") {
                    type = blsct::TX_MINT_TOKEN;
                } else if (type_str != "normal") {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid transaction type");
                }
            }

            // Parse outputs
            const UniValue& outputs = request.params[1].get_array();
            std::vector<blsct::UnsignedOutput> unsigned_outputs;

            auto derive_spending_key = [&](const blsct::DoublePublicKey& dest_keys, const Scalar& blinding_key) -> blsct::PublicKey {
                BlstG1Point vk;
                BlstG1Point sk;

                if (!dest_keys.GetViewKey(vk)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not extract view key from BLSCT address");
                }

                if (!dest_keys.GetSpendKey(sk)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not extract spend key from BLSCT address");
                }

                auto rV = vk * blinding_key;

                return blsct::PublicKey(sk + blsct::PrivateKey(Scalar(rV.GetHashWithSalt(0))).GetPoint());
            };

            for (unsigned int idx = 0; idx < outputs.size(); idx++) {
                const UniValue& output = outputs[idx];
                const UniValue& o = output.get_obj();

                if (!o.exists("amount")) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Each output must include an amount");
                }

                CAmount nAmount = o["amount"].getInt<CAmount>();
                if (nAmount < 0)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount, must be positive");

                std::string memo = o.exists("memo") ? o["memo"].get_str() : "";
                TokenId token_id;
                if (o.exists("token_id") && !o["token_id"].get_str().empty()) {
                    token_id = ParseTokenIdV(o["token_id"], "token_id");
                }

                blsct::UnsignedOutput unsigned_output;
                auto blindingKey = Scalar::Rand();

                if (o.exists("blinding_key")) {
                    auto blinding_key_bytes = ParseHex(o["blinding_key"].get_str());
                    if (blinding_key_bytes.size() != 32) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Blinding key must be 32 bytes (64 hex characters)");
                    }
                    blindingKey = Scalar(blinding_key_bytes);
                }

                if (blindingKey.IsZero()) {
                    blindingKey = Scalar::Rand();
                }

                std::string output_type = o.exists("type") ? o["type"].get_str() : "";

                if (!output_type.empty() && output_type != "atomic_swap") {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported output type: " + output_type);
                }

                if (output_type == "atomic_swap") {
                    if (!o.exists("address_a") || !o.exists("address_b")) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Atomic swap output requires address_a and address_b");
                    }

                    blsct::DoublePublicKey address_a = EnsureBlsctDestination(o["address_a"].get_str());
                    blsct::DoublePublicKey address_b = EnsureBlsctDestination(o["address_b"].get_str());

                    if (!o.exists("hash")) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Atomic swap output requires a 32-byte hash");
                    }

                    std::vector<unsigned char> hash_bytes = ParseHex(o["hash"].get_str());
                    if (hash_bytes.size() != 32) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Atomic swap hash must be 32 bytes (64 hex characters)");
                    }

                    if (!o.exists("locktime")) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Atomic swap output requires locktime");
                    }

                    int64_t locktime = o["locktime"].getInt<int64_t>();
                    if (locktime < 0 || locktime > std::numeric_limits<uint32_t>::max()) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Locktime must be between 0 and 4294967295");
                    }

                    opcodetype timelock_opcode = OP_CHECKLOCKTIMEVERIFY;
                    if (o.exists("timelock_opcode")) {
                        const std::string timelock_opcode_str = o["timelock_opcode"].get_str();
                        if (timelock_opcode_str == "cltv") {
                            timelock_opcode = OP_CHECKLOCKTIMEVERIFY;
                        } else if (timelock_opcode_str == "csv") {
                            timelock_opcode = OP_CHECKSEQUENCEVERIFY;
                        } else {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, "timelock_opcode must be \"cltv\" or \"csv\"");
                        }
                    }

                    if (o.exists("script") && !o["script"].get_str().empty()) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Custom script is not allowed when type is atomic_swap");
                    }

                    auto spendingKeyA = derive_spending_key(address_a, blindingKey);
                    auto spendingKeyB = derive_spending_key(address_b, blindingKey);

                    auto spendingKeyABytes = spendingKeyA.GetVch();
                    auto spendingKeyBBytes = spendingKeyB.GetVch();

                    if (spendingKeyABytes.size() != blsct::PublicKey::SIZE || spendingKeyBBytes.size() != blsct::PublicKey::SIZE) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Failed to derive valid spending keys for atomic_swap output");
                    }

                    CScript script = blsct::BuildHTLCScript(hash_bytes, spendingKeyABytes, spendingKeyBBytes, locktime, timelock_opcode);

                    unsigned_output = CreateOutput(std::make_pair(address_a, script), nAmount, memo, token_id, blindingKey, type, 0, transcript_v2);

                    // Nullify the spending key
                    unsigned_output.out.blsctData.spendingKey = BlstG1Point();

                    // Auto-register the HTLC as a watch-only script so the party
                    // building the swap tracks the output without a separate
                    // importblsctscript call. This matters most for the refund
                    // initiator (address_b): the output is blinded to address_a,
                    // so address_b never matches its viewTag and is otherwise
                    // blind to the output. The recovery nonce is address_a's
                    // shared secret (address_a_view_key * blindingKey), which is
                    // all that is needed to decrypt the amount regardless of
                    // which participant owns this wallet. Registering is
                    // idempotent, so re-building the same swap is harmless.
                    // Opt out with "watch_only": false (e.g. when building a swap
                    // on behalf of another wallet).
                    const bool import_watch_only = !o.exists("watch_only") || o["watch_only"].get_bool();
                    BlstG1Point address_a_view_key;
                    if (import_watch_only && address_a.GetViewKey(address_a_view_key)) {
                        blsct::PublicKey recovery_nonce(address_a_view_key * blindingKey);
                        blsct_km->AddWatchOnly(script, recovery_nonce);
                    }
                } else {
                    blsct::SubAddress subAddress;
                    if (o.exists("address")) {
                        subAddress = EnsureBlsctDestination(o["address"].get_str());
                    } else {
                        subAddress = blsct::DoublePublicKey(BlstG1Point::GetBasePoint(), BlstG1Point::GetBasePoint());
                    }

                    // Check if script is provided
                    if (o.exists("script") && !o["script"].get_str().empty()) {
                        std::string script_hex = o["script"].get_str();
                        if (!IsHex(script_hex)) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid script hex string");
                        }
                        try {
                            std::vector<unsigned char> script_bytes = ParseHex(script_hex);
                            CScript script(script_bytes.begin(), script_bytes.end());
                            unsigned_output = CreateOutput(std::make_pair(subAddress.GetKeys(), script), nAmount, memo, token_id, blindingKey, type, 0, transcript_v2);
                        } catch (const std::exception& e) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid script hex string: %s", e.what()));
                        }
                    } else {
                        unsigned_output = CreateOutput(subAddress.GetKeys(), nAmount, memo, token_id, blindingKey, type, 0, /*fAllowZeroValueRangeProof=*/false, transcript_v2);
                    }
                }

                unsigned_outputs.push_back(unsigned_output);
            }

            // Create unsigned transaction
            blsct::UnsignedTransaction unsigned_tx;

            // Add inputs and outputs
            for (const auto& input : unsigned_inputs) {
                unsigned_tx.AddInput(input);
            }
            for (const auto& output : unsigned_outputs) {
                unsigned_tx.AddOutput(output);
            }
            // Carry the transcript version so the signer stamps the v2 marker.
            unsigned_tx.SetTranscriptV2(transcript_v2);

            // Serialize the transaction
            return HexStr(unsigned_tx.Serialize());
        },
    };
}

namespace {
//! Consensus minimum absolute fee for this unsigned layout:
//! serialized weight(tx) × nBLSCTDefaultFee (matches `VerifyTx` and `TxFactoryBase::BuildTx`).
[[nodiscard]] static CAmount BlsCtConsensusMinimumFee(const blsct::UnsignedTransaction& utx, CAmount n_rate)
{
    constexpr int MAX_ITER = 32;
    CAmount fee_try = utx.GetFee();
    for (int i = 0; i < MAX_ITER; ++i) {
        blsct::UnsignedTransaction probe(utx);
        probe.SetFee(fee_try);
        const auto signed_opt = probe.Sign();
        if (!signed_opt) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Unable to derive minimum fee from transaction layout (dry-run signing failed)");
        }
        const int32_t wt = blsct::GetTransactionWeight(*signed_opt);
        if (wt < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Unexpected negative transaction weight while determining minimum fee");
        }
        const CAmount min_for = static_cast<CAmount>(wt) * n_rate;
        if (!MoneyRange(min_for)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Computed minimum fee is out of valid range");
        }
        const CAmount next = std::max(fee_try, min_for);
        if (next == fee_try) {
            return fee_try;
        }
        fee_try = next;
    }
    return fee_try;
}
} // namespace

RPCHelpMan fundblsctrawtransaction()
{
    return RPCHelpMan{
        "fundblsctrawtransaction",
        "\nAdd inputs to a BLSCT transaction until it has enough value to cover outputs and fee.\n"
        "The funded transaction fee is raised to satisfy the consensus rule:\n"
        "fee ≥ transaction weight × the network's blsct default fee rate (see chainparams).\n"
        "If estimate_fee is true, the RPC targets that minimum fee (optionally bumped by fee). When false,\n"
        "fee is explicit (default 1000000) but still bumped if below the consensus minimum.\n"
        "If lock_unspents is true, selected inputs are locked. Use unlockblsctoutpoint to unlock them.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hex string of the raw transaction"},
            {"changeaddress", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The BLSCT address to receive the change"},
            {"lock_unspents", RPCArg::Type::BOOL, RPCArg::Default{false}, "Lock selected unspent outputs"},
            {"fee", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Absolute fee navoshis. With estimate_fee true: optional minimum floor; omit for weight-only estimate. Otherwise defaults to 1000000"},
            {"estimate_fee", RPCArg::Type::BOOL, RPCArg::Default{false}, "Estimate fee from weight × consensus rate (instead of explicit default or fee argument)"},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "transaction", "hex string of the funded transaction"},
        RPCExamples{
            HelpExampleCli("fundblsctrawtransaction", "\"hexstring\"") +
            HelpExampleCli("fundblsctrawtransaction", "\"hexstring\" \"changeaddress\"") +
            HelpExampleCli("fundblsctrawtransaction", "\"hexstring\" \"changeaddress\" true") +
            HelpExampleCli("fundblsctrawtransaction", "\"hexstring\" null false 250000") +
            HelpExampleCli("fundblsctrawtransaction", "\"hexstring\" null false null true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            // Rule A: build v2 proof transcripts once the next block is at/above
            // the activation height. The tx is verified at its inclusion height.
            const bool transcript_v2 = (pwallet->chain().getHeight().value_or(-1) + 1) >= Params().GetConsensus().nBLSCTProofV2Height;

            // Parse the unsigned transaction
            std::vector<unsigned char> txData = ParseHex(request.params[0].get_str());
            auto unsigned_tx_opt = blsct::UnsignedTransaction::Deserialize(txData);
            if (!unsigned_tx_opt) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction deserialization failed");
            }
            const blsct::UnsignedTransaction seed(*unsigned_tx_opt);

            const bool lock_unspents = !request.params[2].isNull() && request.params[2].get_bool();

            bool estimate_fee = false;
            if (request.params.size() > 4 && !request.params[4].isNull()) {
                estimate_fee = request.params[4].get_bool();
            }

            std::optional<CAmount> optional_fee_nav;
            if (!request.params[3].isNull()) {
                const CAmount f = request.params[3].getInt<CAmount>();
                if (f < 0 || !MoneyRange(f)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee must be a non-negative amount in navoshis");
                }
                optional_fee_nav = f;
            }

            const CAmount n_rate = Params().GetConsensus().nBLSCTDefaultFee;

            CAmount working_fee = estimate_fee ? optional_fee_nav.value_or(0) : optional_fee_nav.value_or(COIN / 100);
            auto lock_outpoint_if_wallet = [&](const COutPoint& outpoint) EXCLUSIVE_LOCKS_REQUIRED(pwallet->cs_wallet) {
                if (pwallet->GetWalletTxFromOutpoint(outpoint)) {
                    pwallet->LockCoin(outpoint);
                }
            };

            for (unsigned fund_round = 0; fund_round < 16; ++fund_round) {
                blsct::UnsignedTransaction unsigned_tx(seed);
                unsigned_tx.SetFee(working_fee);

                // Calculate total output amount
                CAmount output_value = 0;
                for (const auto& out : unsigned_tx.GetOutputs()) {
                    output_value += out.value.GetUint64();
                    if (!MoneyRange(output_value)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output value is too large");
                    }
                }
                LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: total output value=%lld\n", output_value);

                // Calculate total input amount from existing inputs
                CAmount existing_input_value = 0;
                std::set<COutPoint> existing_inputs;

                // Find unspent outputs to use as inputs
                wallet::CoinFilterParams filter_coins;
                filter_coins.only_blsct = true;
                filter_coins.skip_locked = true;
                filter_coins.include_immature_coinbase = false;
                wallet::CoinsResult available_outputs = pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE)
                    ? AvailableBlsctCoins(*pwallet, nullptr, filter_coins)
                    : AvailableCoins(*pwallet, nullptr, std::nullopt, filter_coins);

                for (const auto& input : unsigned_tx.GetInputs()) {
                    existing_input_value += input.value.GetUint64();
                    existing_inputs.insert(input.in.prevout);
                }
                LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: existing input value=%lld, existing inputs count=%zu\n", existing_input_value, existing_inputs.size());

                const CAmount required_value = output_value + working_fee;
                CAmount additional_required = required_value - existing_input_value;
                LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: required value=%lld, additional required=%lld\n", required_value, additional_required);

                // Get change address (needed for both cases)
                CTxDestination change_dest;
                if (!request.params[1].isNull()) {
                    change_dest = EnsureBlsctDestination(request.params[1].get_str());
                } else {
                    auto op_change = blsct_km->GetNewDestination(blsct::CHANGE_ACCOUNT);
                    if (!op_change) {
                        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_change).original);
                    }
                    change_dest = std::get<blsct::DoublePublicKey>(*op_change);
                }

                enum class FundingPath { ENOUGH_ALREADY, NEED_MORE_INPUTS } path{};
                std::vector<COutPoint> added_inputs;

                if (additional_required <= 0) {
                    path = FundingPath::ENOUGH_ALREADY;

                    // Add change output if needed (locks deferred until fee converged)
                    const CAmount total_input_value_early = existing_input_value;
                    if (total_input_value_early > required_value) {
                        const CAmount change_value = total_input_value_early - required_value;
                        blsct::SubAddress change_subaddr(std::get<blsct::DoublePublicKey>(change_dest));
                        blsct::UnsignedOutput change_output = CreateOutput(change_subaddr.GetKeys(), change_value, "", TokenId(), Scalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false, transcript_v2);
                        unsigned_tx.AddOutput(change_output);
                    }
                } else {
                    path = FundingPath::NEED_MORE_INPUTS;

                    CAmount additional_input_value = 0;
                    size_t total_available = 0;
                    for (const auto& [type, outputs] : available_outputs.coins) {
                        total_available += outputs.size();
                    }
                    LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: found %zu candidate outputs, need %lld additional\n", total_available, additional_required);

                    for (const auto& [type, outputs] : available_outputs.coins) {
                        for (const auto& output : outputs) {
                            if (existing_inputs.contains(output.outpoint)) {
                                continue;
                            }

                            std::optional<range_proof::RecoveredData<Blst>> recovery_data;
                            if (const wallet::CWalletOutput* wallet_output = pwallet->GetWalletOutput(output.outpoint)) {
                                recovery_data = wallet_output->blsctRecoveryData;
                            } else if (const wallet::CWalletTx* wallet_tx = pwallet->GetWalletTxFromOutpoint(output.outpoint)) {
                                recovery_data = wallet_tx->GetBLSCTRecoveryData(output.outpoint);
                            } else {
                                auto recovery_result = blsct_km->RecoverOutputs({output.txout});
                                if (recovery_result.is_completed && !recovery_result.amounts.empty()) {
                                    recovery_data = recovery_result.amounts[0];
                                }
                            }

                            CAmount input_amount = 0;
                            Scalar input_gamma;
                            const bool has_recovery = recovery_data.has_value() &&
                                !(recovery_data->amount == 0 && recovery_data->gamma == Scalar(0) && recovery_data->id == 0 && recovery_data->message == "");

                            if (has_recovery) {
                                input_amount = recovery_data->amount;
                                input_gamma = recovery_data->gamma;
                            } else if (!output.txout.HasBLSCTRangeProof() && output.txout.nValue > 0) {
                                input_amount = output.txout.nValue;
                                input_gamma = Scalar(0);
                            } else {
                                continue;
                            }

                            blsct::UnsignedInput input;
                            input.in.prevout = output.outpoint;
                            input.value = Scalar(input_amount);
                            input.gamma = input_gamma;
                            // Embed the prevout so an offline (chainless) signer
                            // can derive the spending key from its blsctData.
                            input.out = output.txout;

                            // Try to derive the spending key now. On a watch-only
                            // / view-key wallet this is not possible, so we defer
                            // it to signblsctrawtransaction. The embedded prevout
                            // lets the offline signer derive it later.
                            blsct::PrivateKey spending_key;
                            const bool can_derive = !pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
                            if (can_derive) {
                                // A private-key wallet must be able to derive the
                                // spending key now; if it cannot, it will not be
                                // able to sign this input in signblsctrawtransaction
                                // either. Skip such outputs (e.g. addresses outside
                                // our sub-address pool, or custom scripts we do not
                                // own) instead of force-including them and failing
                                // the later sign with RPC_WALLET_ERROR.
                                if (!blsct_km->GetSpendingKeyForOutput(output.txout, spending_key) || !spending_key.IsValid()) {
                                    continue;
                                }
                                if (!output.txout.blsctData.spendingKey.IsZero()) {
                                    auto signing_pubkey = spending_key.GetPublicKey();
                                    auto expected_pubkey = blsct::PublicKey(output.txout.blsctData.spendingKey);
                                    if (signing_pubkey != expected_pubkey) {
                                        continue;
                                    }
                                }
                                input.sk = spending_key;
                            }
                            // else: watch-only / view-key wallet — derivation is
                            // intentionally deferred to the offline signer.

                            unsigned_tx.AddInput(input);
                            additional_input_value += input_amount;
                            added_inputs.push_back(output.outpoint);

                            if (additional_input_value >= additional_required) break;
                        }
                        if (additional_input_value >= additional_required) break;
                    }
                    LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: collected=%lld required=%lld\n", additional_input_value, additional_required);

                    if (additional_input_value < additional_required) {
                        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strprintf(
                            "Insufficient funds: found %zu candidate outputs but collected %s, need %s. "
                            "Check debug.log for per-output rejection reasons.",
                            total_available, FormatMoney(additional_input_value), FormatMoney(additional_required)));
                    }

                    const CAmount total_input_value = existing_input_value + additional_input_value;
                    if (total_input_value > required_value) {
                        const CAmount change_value = total_input_value - required_value;
                        blsct::SubAddress change_subaddr(std::get<blsct::DoublePublicKey>(change_dest));
                        blsct::UnsignedOutput change_output = CreateOutput(change_subaddr.GetKeys(), change_value, "", TokenId(), Scalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false, transcript_v2);
                        unsigned_tx.AddOutput(change_output);
                    }
                }

                const CAmount consensus_floor = BlsCtConsensusMinimumFee(unsigned_tx, n_rate);
                const CAmount desired_fee = estimate_fee
                    ? std::max(consensus_floor, optional_fee_nav.value_or(0))
                    : std::max(optional_fee_nav.value_or(COIN / 100), consensus_floor);

                if (working_fee >= desired_fee) {
                    // Apply locks only on the converged funding attempt so retries do not lock coins prematurely.
                    if (lock_unspents) {
                        if (path == FundingPath::ENOUGH_ALREADY) {
                            for (const auto& outpoint : existing_inputs) {
                                lock_outpoint_if_wallet(outpoint);
                            }
                        } else {
                            std::set<COutPoint> inputs_to_lock = existing_inputs;
                            inputs_to_lock.insert(added_inputs.begin(), added_inputs.end());
                            for (const auto& outpoint : inputs_to_lock) {
                                lock_outpoint_if_wallet(outpoint);
                            }
                        }
                    }

                    LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: converge round=%u working_fee=%lld desired_fee=%lld consensus_floor=%lld\n",
                        fund_round, working_fee, desired_fee, consensus_floor);

                    return HexStr(unsigned_tx.Serialize());
                }

                LogPrint(BCLog::WALLETDB, "fundblsctrawtransaction: bump fee round=%u from=%lld to=%lld (consensus_floor=%lld estimate=%d)\n",
                    fund_round, working_fee, desired_fee, consensus_floor, estimate_fee);

                working_fee = desired_fee;
            }

            throw JSONRPCError(RPC_WALLET_ERROR, "Could not converge BLSCT fund transaction fee; try simplifying the transaction inputs/outputs.");
        },
    };
}

RPCHelpMan unlockblsctoutpoint()
{
    return RPCHelpMan{
        "unlockblsctoutpoint",
        "\nUnlock a BLSCT outpoint that was previously locked for funding.\n",
        {
            {"outpoint_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The output outpoint hash"},
        },
        RPCResult{
            RPCResult::Type::BOOL, "", "Whether the outpoint was successfully unlocked"},
        RPCExamples{
            HelpExampleCli("unlockblsctoutpoint", "\"outpoint_hash\"") +
            HelpExampleRpc("unlockblsctoutpoint", "\"outpoint_hash\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            const uint256 hash = ParseHashV(request.params[0], "outpoint_hash");
            const COutPoint outpoint(hash);

            if (!pwallet->GetWalletTxFromOutpoint(outpoint)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, unknown outpoint");
            }

            if (pwallet->IsSpent(outpoint)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected unspent output");
            }

            if (!pwallet->IsLockedCoin(outpoint)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected locked output");
            }

            if (!pwallet->UnlockCoin(outpoint)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Unlocking coin failed");
            }

            return true;
        },
    };
}

RPCHelpMan signblsctrawtransaction()
{
    return RPCHelpMan{
        "signblsctrawtransaction",
        "\nSigns a BLSCT raw transaction by adding BLSCT signatures.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction hex string"},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "hex", "The signed transaction hex"},
        RPCExamples{
            HelpExampleRpc("signblsctrawtransaction", "\"hexstring\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            std::vector<unsigned char> tx_data = ParseHex(request.params[0].get_str());
            auto unsigned_tx_opt = blsct::UnsignedTransaction::Deserialize(tx_data);
            if (!unsigned_tx_opt) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction deserialization failed");
            }
            auto& unsigned_tx = unsigned_tx_opt.value();

            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();

            // Fill in any spending keys that were deferred by a watch-only
            // creator (createblsctrawtransaction / fundblsctrawtransaction on a
            // view-key wallet). The offline signer derives them from the prevout
            // blsctData embedded in each input, using its own view+spend keys and
            // deterministic sub-address pool. No blockchain access is required.
            bool needs_derivation = false;
            for (const auto& in : unsigned_tx.GetInputs()) {
                if (!in.sk.IsValid()) {
                    needs_derivation = true;
                    break;
                }
            }
            if (needs_derivation) {
                if (pwallet->IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                    throw JSONRPCError(RPC_WALLET_ERROR,
                        "Cannot derive the spending key: this is a watch-only / view-key wallet with no private spend key. Sign on the offline wallet that holds the spend keys.");
                }
                EnsureWalletIsUnlocked(*pwallet);
                for (auto& in : unsigned_tx.GetInputs()) {
                    if (in.sk.IsValid()) continue;

                    // Prefer the prevout data attached to the unsigned tx so an
                    // offline signer can derive the key without the blockchain.
                    CTxOut prevout = in.out;

                    // Fall back to the wallet's own knowledge of the output
                    // (requires a synced chain) only when no prevout was attached.
                    if (prevout.IsNull()) {
                        if (const wallet::CWalletOutput* wallet_output = pwallet->GetWalletOutput(in.in.prevout)) {
                            prevout = *wallet_output->out;
                        } else if (const wallet::CWalletTx* wallet_tx = pwallet->GetWalletTxFromOutpoint(in.in.prevout)) {
                            auto txout_iter = std::find_if(wallet_tx->tx->vout.begin(), wallet_tx->tx->vout.end(),
                                [&](const CTxOut& out) { return out.GetHash() == in.in.prevout.hash; });
                            if (txout_iter != wallet_tx->tx->vout.end()) {
                                prevout = *txout_iter;
                            }
                        }
                    }

                    if (prevout.IsNull()) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "Input has no spending key, no attached prevout data, and the output is not known to this wallet; cannot derive a spending key");
                    }

                    blsct::PrivateKey spending_key;
                    if (!blsct_km->GetSpendingKeyForOutput(prevout, spending_key) || !spending_key.IsValid()) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "Unable to derive the spending key for an input; this wallet may not own it, or its sub-address pool does not cover the address");
                    }
                    in.sk = spending_key;
                }
            }

            // Sign the transaction
            const auto& tx_opt = unsigned_tx.Sign();
            if (!tx_opt) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Failed to sign transaction");
            }
            auto tx = tx_opt.value();

            return EncodeHexTx(tx);
        },
    };
}

RPCHelpMan decodeblsctrawtransaction()
{
    return RPCHelpMan{
        "decodeblsctrawtransaction",
        "\nDecode a BLSCT raw transaction and return a JSON object describing the transaction structure.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction hex string"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::ARR, "inputs", "Array of transaction inputs", {
                                                                                                                  {RPCResult::Type::OBJ, "", "", {
                                                                                                                                                {RPCResult::Type::STR_HEX, "outid", "The previous output hash"},
                                                                                                                                                     {RPCResult::Type::NUM, "value", "The input value in navoshis"},
                                                                                                                                                     {RPCResult::Type::STR_HEX, "gamma", "The gamma value (hex string)"},
                                                                                                                                                     {RPCResult::Type::BOOL, "is_staked_commitment", "Whether this input is a staked commitment"},
                                                                                                                                                 }},
                                                                                                              }},
                                                                                                              {RPCResult::Type::ARR, "outputs", "Array of transaction outputs", {
                                                                                                                    {RPCResult::Type::OBJ, "", "", {
                                                                                                                                                       {RPCResult::Type::STR, "scriptAddress", "The decoded destination address for the output script, if any"},
                                                                                                                                                       {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT},
                                                                                                                                                       {RPCResult::Type::NUM, "amount_navoshi", "The amount in navoshis"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "blinding_key", "The blinding key (hex string)"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "outputHash", "The output hash identifier (hex string)"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "gamma", "The gamma value (hex string)"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "scriptPubKey", "The scriptPubKey of the output"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "spending_key", /*optional=*/true, "The output spending key (if available)"},
                                                                                                                                                   }},
                                                                                                                }},
                                              {RPCResult::Type::NUM, "fee", "The transaction fee in navoshis"},
                                          }},
        RPCExamples{HelpExampleCli("decodeblsctrawtransaction", "\"hexstring\"") + HelpExampleRpc("decodeblsctrawtransaction", "\"hexstring\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::vector<unsigned char> tx_data = ParseHex(request.params[0].get_str());
            auto unsigned_tx_opt = blsct::UnsignedTransaction::Deserialize(tx_data);
            if (!unsigned_tx_opt) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction deserialization failed");
            }
            auto& unsigned_tx = unsigned_tx_opt.value();

            UniValue result(UniValue::VOBJ);

            // Decode inputs
            UniValue inputs(UniValue::VARR);
            for (const auto& input : unsigned_tx.GetInputs()) {
                UniValue input_obj(UniValue::VOBJ);
                input_obj.pushKV("outid", input.in.prevout.hash.GetHex());
                input_obj.pushKV("value", (int64_t)input.value.GetUint64());
                input_obj.pushKV("gamma", HexStr(input.gamma.GetVch()));
                input_obj.pushKV("is_staked_commitment", input.is_staked_commitment);
                inputs.push_back(input_obj);
            }
            result.pushKV("inputs", inputs);

            // Decode outputs
            UniValue outputs(UniValue::VARR);
            for (const auto& output : unsigned_tx.GetOutputs()) {
                UniValue output_obj(UniValue::VOBJ);

                // Decode the address from the CTxOut
                CTxDestination destination;
                if (ExtractDestination(output.out.scriptPubKey, destination)) {
                    output_obj.pushKV("scriptAddress", EncodeDestination(destination));
                } else {
                    output_obj.pushKV("scriptAddress", "");
                }
                output_obj.pushKV("outputHash", output.out.GetHash().ToString());
                output_obj.pushKV("scriptPubKey", HexStr(output.out.scriptPubKey));

                const CAmount amount_navoshi = output.value.GetUint64();
                output_obj.pushKV("amount", ValueFromAmount(amount_navoshi));
                output_obj.pushKV("amount_navoshi", amount_navoshi);

                output_obj.pushKV("blinding_key", HexStr(output.blindingKey.GetVch()));
                output_obj.pushKV("gamma", HexStr(output.gamma.GetVch()));

                std::shared_ptr<wallet::CWallet> const wallet = wallet::GetWalletForJSONRPCRequest(request);
                if (wallet) {
                    LOCK(wallet->cs_wallet);

                    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();

                    blsct::PrivateKey spending_key;
                    bool found = blsct_km->GetSpendingKeyForOutput(output.out, spending_key) && spending_key.IsValid();

                    if (!found) {
                        // For HTLC and other complex scripts, try all BLS public keys in the script
                        std::vector<blsct::PublicKey> script_keys;
                        if (blsct_km->ExtractAllSpendingKeysFromScript(output.out.scriptPubKey, script_keys)) {
                            for (const auto& candidate_key : script_keys) {
                                auto hashId = blsct_km->GetHashId(output.out.blsctData.blindingKey, candidate_key);
                                if (hashId && !hashId->IsNull() && blsct_km->GetSpendingKeyForOutput(output.out, *hashId, spending_key) && spending_key.IsValid()) {
                                    found = true;
                                    break;
                                }
                            }
                        }
                    }

                    if (found) {
                        output_obj.pushKV("spending_key", HexStr(spending_key.GetScalar().GetVch()));
                    }
                }

                outputs.push_back(output_obj);
            }
            result.pushKV("outputs", outputs);

            // Add fee
            result.pushKV("fee", (int64_t)unsigned_tx.GetFee());

            return result;
        },
    };
}

/** The wallet's stored outputs that record the transaction `txid`, own change
 *  included, ordered by output id. Throws if there is none, or if `vout` is
 *  given. */
static std::vector<const wallet::CWalletOutput*> StoredOutputsOfTx(const wallet::CWallet& wallet, const uint256& txid, const UniValue& vout) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::vector<std::pair<COutPoint, const wallet::CWalletOutput*>> matched;
    // A null m_txid is a row that records no transaction, not one to look up.
    if (!txid.IsNull()) {
        for (const auto& [op, wout] : wallet.mapOutputs) {
            if (wout.m_txid == txid) matched.emplace_back(op, &wout);
        }
    }
    if (matched.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction or outpoint not found in wallet");
    }
    if (!vout.isNull()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout is not known for stored outputs: pass the output id instead");
    }
    // mapOutputs is unordered.
    std::sort(matched.begin(), matched.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<const wallet::CWalletOutput*> outputs;
    outputs.reserve(matched.size());
    for (const auto& [_, wout] : matched) {
        outputs.push_back(wout);
    }
    return outputs;
}

static RPCHelpMan getblsctrecoverydata()
{
    return RPCHelpMan{
        "getblsctrecoverydata",
        "\nGet BLSCT recovery data for transaction output(s)\n"
        "An output storage wallet also stores its outputs on their own, each recording the transaction\n"
        "that carries it. The txid of a transaction the wallet does not hold lists the stored outputs\n"
        "recording it, own change included, which gettransaction does not count. A stored output does\n"
        "not keep its index in the transaction, so its vout is 0, also when looked up by output id.\n",
        {
            {"txid_or_hex", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction id, raw transaction hex, or output outpoint hash"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The output index (must be non-negative). If omitted, shows data for all outputs. For an outpoint hash, ignored for a stored output and must match the outpoint's index in a full-transaction wallet. Refused for a txid answered from stored outputs."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::ARR, "outputs", "Array of outputs with recovery data", {
                                                                                                                           {RPCResult::Type::OBJ, "", "", {
                                                                                                                                                              {RPCResult::Type::NUM, "vout", "Output index (0 for a stored output)"},
                                                                                                                                                              {RPCResult::Type::STR_HEX, "out_hash", "The output hash (hex string)"},
                                                                                                                                                              {RPCResult::Type::STR_HEX, "script", "The script hex"},
                                                                                                                                                              {RPCResult::Type::STR_AMOUNT, "amount", "The recovered amount in " + CURRENCY_UNIT},
                                                                                                                                                              {RPCResult::Type::NUM, "amount_navoshi", "The recovered amount in navoshis"},
                                                                                                                                                              {RPCResult::Type::STR_HEX, "gamma", "The gamma value (hex string)"},
                                                                                                                                                              {RPCResult::Type::STR, "message", "The memo/message associated with this output"},
                                                                                                                                                          }},
                                                                                                                       }},
                                          }},
        RPCExamples{HelpExampleCli("getblsctrecoverydata", "\"mytxid\"") + HelpExampleCli("getblsctrecoverydata", "\"mytxid\" 1") + HelpExampleRpc("getblsctrecoverydata", "\"mytxid\", 1")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const wallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!wallet) return NullUniValue;

            LOCK(wallet->cs_wallet);

            CMutableTransaction mtx;
            uint256 hash;
            bool is_hex_input = false;
            bool is_outpoint_input = false;
            COutPoint outpoint;
            const wallet::CWalletTx* wallet_tx_ptr = nullptr;
            const wallet::CWalletOutput* wallet_output_ptr = nullptr;
            std::vector<const wallet::CWalletOutput*> stored_outputs;

            // Parse input as either txid, outpoint hash, or raw hex
            std::string input = request.params[0].get_str();

            if (input.length() == 64 && IsHex(input)) {
                hash = uint256S(input);
                wallet_tx_ptr = wallet->GetWalletTx(hash);

                if (!wallet_tx_ptr) {
                    // Fallback: treat input as an outpoint hash
                    outpoint = COutPoint(hash);
                    wallet_output_ptr = wallet->GetWalletOutput(outpoint);
                    if (!wallet_output_ptr) {
                        wallet_tx_ptr = wallet->GetWalletTxFromOutpoint(outpoint);
                    }
                    if (wallet_output_ptr) {
                        stored_outputs = {wallet_output_ptr};
                    } else if (!wallet_tx_ptr) {
                        stored_outputs = StoredOutputsOfTx(*wallet, hash, request.params[1]);
                    }
                    is_outpoint_input = wallet_output_ptr || wallet_tx_ptr;
                }

                if (wallet_tx_ptr) {
                    mtx = CMutableTransaction(*wallet_tx_ptr->tx);
                }
            } else {
                if (!DecodeHexTx(mtx, input)) {
                    throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction decode failed");
                }
                hash = mtx.GetHash();
                is_hex_input = true;
            }

            int specific_vout = -1;
            if (!request.params[1].isNull()) {
                specific_vout = request.params[1].getInt<int>();
                if (specific_vout < 0 || (stored_outputs.empty() && specific_vout >= (int)mtx.vout.size())) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "vout index out of range");
                }
            }

            if (is_outpoint_input && wallet_tx_ptr) {
                const auto it = std::find_if(mtx.vout.begin(), mtx.vout.end(), [&](const CTxOut& out) { return out.GetHash() == outpoint.hash; });
                if (it == mtx.vout.end()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Outpoint not found in transaction");
                }

                int outpoint_vout = static_cast<int>(std::distance(mtx.vout.begin(), it));
                if (specific_vout == -1) {
                    specific_vout = outpoint_vout;
                } else if (specific_vout != outpoint_vout) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Provided vout does not match outpoint");
                }
            }

            UniValue result(UniValue::VOBJ);
            UniValue outputs(UniValue::VARR);

            if (is_hex_input) {
                // For hex input, use BLSCT key manager to recover outputs
                auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();

                for (size_t i = 0; i < mtx.vout.size(); i++) {
                    if (specific_vout != -1 && specific_vout != (int)i) {
                        continue;
                    }

                    const CTxOut& out = mtx.vout[i];
                    UniValue output(UniValue::VOBJ);
                    output.pushKV("vout", (int)i);
                    output.pushKV("script", HexStr(out.scriptPubKey));
                    output.pushKV("out_hash", out.GetHash().GetHex());

                    // Use RecoverOutputs for hex input
                    auto recovery_result = blsct_km->RecoverOutputs({out});
                    if (recovery_result.is_completed && !recovery_result.amounts.empty()) {
                        const auto& recovery_data = recovery_result.amounts[0];
                        output.pushKV("amount", ValueFromAmount(recovery_data.amount));
                        output.pushKV("amount_navoshi", recovery_data.amount);
                        output.pushKV("gamma", blsct::FormatRecoveredGamma(recovery_data.gamma));
                        output.pushKV("message", recovery_data.message);
                    } else {
                        output.pushKV("amount", ValueFromAmount(0));
                        output.pushKV("amount_navoshi", 0);
                        output.pushKV("gamma", "");
                        output.pushKV("message", "");
                    }
                    outputs.push_back(output);
                }
            } else if (!stored_outputs.empty()) {
                for (const wallet::CWalletOutput* wout : stored_outputs) {
                    UniValue output(UniValue::VOBJ);
                    output.pushKV("vout", 0);
                    output.pushKV("script", HexStr(wout->out->scriptPubKey));
                    output.pushKV("out_hash", wout->GetOutputHash().GetHex());

                    const auto& recovery_data = wout->blsctRecoveryData;
                    output.pushKV("amount", ValueFromAmount(recovery_data.amount));
                    output.pushKV("amount_navoshi", recovery_data.amount);
                    output.pushKV("gamma", blsct::FormatRecoveredGamma(recovery_data.gamma));
                    output.pushKV("message", recovery_data.message);

                    outputs.push_back(output);
                }
            } else {
                // For txid input, use wallet transaction
                if (!wallet_tx_ptr) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction not found in wallet");
                }

                for (size_t i = 0; i < mtx.vout.size(); i++) {
                    if (specific_vout != -1 && specific_vout != (int)i) {
                        continue;
                    }

                    UniValue output(UniValue::VOBJ);
                    output.pushKV("vout", (int)i);
                    output.pushKV("script", HexStr(mtx.vout[i].scriptPubKey));
                    output.pushKV("out_hash", mtx.vout[i].GetHash().GetHex());

                    // Get recovery data from wallet transaction
                    auto recovery_data = wallet_tx_ptr->GetBLSCTRecoveryData(i);
                    output.pushKV("amount", ValueFromAmount(recovery_data.amount));
                    output.pushKV("amount_navoshi", recovery_data.amount);
                    output.pushKV("gamma", blsct::FormatRecoveredGamma(recovery_data.gamma));
                    output.pushKV("message", recovery_data.message);

                    outputs.push_back(output);
                }
            }

            result.pushKV("outputs", outputs);
            return result;
        },
    };
}

static RPCHelpMan getblsctrecoverydatawithnonce()
{
    return RPCHelpMan{
        "getblsctrecoverydatawithnonce",
        "\nGet BLSCT recovery data for outputs in a transaction using a specified shared public nonce.\n"
        "Accepts a transaction hex string, a wallet txid or an output outpoint hash.\n"
        "An output storage wallet also stores its outputs on their own, each recording the transaction\n"
        "that carries it. The txid of a transaction the wallet does not hold lists the stored outputs\n"
        "recording it, own change included, which gettransaction does not count. A stored output does\n"
        "not keep its index in the transaction, so its vout is 0, also when looked up by output id.\n"
        "For a stored output whose range proof the wallet no longer keeps, the data it recovered\n"
        "on receipt is returned and the nonce is not used.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction hex string, txid or output outpoint hash"},
            {"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The shared public nonce to use for recovery (48-byte hex public key)"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "If specified, only return data for this output index (must be non-negative). For an outpoint hash, ignored for a stored output and must match the outpoint's index in a full-transaction wallet. Refused for a txid answered from stored outputs."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "txid", "The transaction id (the output id given, for a stored output whose transaction is not known)"},
                                              {RPCResult::Type::ARR, "outputs", "Array of transaction outputs", {
                                                                                                                    {RPCResult::Type::OBJ, "", "", {
                                                                                                                                                       {RPCResult::Type::NUM, "vout", "The output index (0 for a stored output)"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "out_hash", "The output hash (hex string)"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "script", "The script hex"},
                                                                                                                                                       {RPCResult::Type::STR_AMOUNT, "amount", "The recovered amount in " + CURRENCY_UNIT},
                                                                                                                                                       {RPCResult::Type::NUM, "amount_navoshi", "The recovered amount in navoshis"},
                                                                                                                                                       {RPCResult::Type::STR_HEX, "gamma", "The gamma value (hex string)"},
                                                                                                                                                       {RPCResult::Type::STR, "message", "The memo/message associated with this output"},
                                                                                                                                                   }},
                                                                                                                }},
                                          }},
        RPCExamples{HelpExampleCli("getblsctrecoverydatawithnonce", "\"hexstring\" \"nonce\"") + HelpExampleCli("getblsctrecoverydatawithnonce", "\"hexstring\" \"nonce\" 1") + HelpExampleRpc("getblsctrecoverydatawithnonce", "\"hexstring\", \"nonce\", 1")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const wallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!wallet) return NullUniValue;

            LOCK(wallet->cs_wallet);

            CMutableTransaction mtx;
            uint256 hash;
            bool is_outpoint_input = false;
            COutPoint outpoint;
            const wallet::CWalletOutput* wallet_output_ptr = nullptr;
            std::vector<const wallet::CWalletOutput*> stored_outputs;

            // Parse hex transaction or outpoint hash
            std::string input = request.params[0].get_str();
            if (input.length() == 64 && IsHex(input)) {
                hash = uint256S(input);

                // Try to fetch via txid
                if (const wallet::CWalletTx* wallet_tx_ptr = wallet->GetWalletTx(hash)) {
                    mtx = CMutableTransaction(*wallet_tx_ptr->tx);
                } else {
                    // Fallback: treat input as an outpoint hash
                    outpoint = COutPoint(hash);
                    wallet_output_ptr = wallet->GetWalletOutput(outpoint);
                    if (wallet_output_ptr) {
                        stored_outputs = {wallet_output_ptr};
                        is_outpoint_input = true;
                        if (!wallet_output_ptr->m_txid.IsNull()) {
                            hash = wallet_output_ptr->m_txid;
                        } else if (const wallet::CWalletTx* holder = wallet->GetWalletTxFromOutpoint(outpoint)) {
                            hash = holder->GetHash();
                        }
                    } else if (const wallet::CWalletTx* wallet_tx_ptr = wallet->GetWalletTxFromOutpoint(outpoint)) {
                        mtx = CMutableTransaction(*wallet_tx_ptr->tx);
                        is_outpoint_input = true;
                        hash = wallet_tx_ptr->GetHash();
                    } else {
                        stored_outputs = StoredOutputsOfTx(*wallet, hash, request.params[2]);
                    }
                }
            }

            if (mtx.vout.empty() && stored_outputs.empty()) {
                // If not loaded from wallet, try to decode raw hex
                if (!DecodeHexTx(mtx, input)) {
                    throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction decode failed");
                }
                hash = mtx.GetHash();
            }

            // Parse shared public nonce
            std::string nonce_hex = request.params[1].get_str();
            std::vector<unsigned char> nonce_bytes = ParseHex(nonce_hex);
            if (nonce_bytes.size() != blsct::PublicKey::SIZE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Nonce must be %d bytes (%d hex characters)", blsct::PublicKey::SIZE, 2 * blsct::PublicKey::SIZE));
            }
            blsct::PublicKey nonce_pubkey(nonce_bytes);
            if (!nonce_pubkey.IsValid()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid nonce public key");
            }
            BlstG1Point nonce = nonce_pubkey.GetG1Point();

            int specific_vout = -1;
            if (!request.params[2].isNull()) {
                specific_vout = request.params[2].getInt<int>();
                if (specific_vout < 0 || (stored_outputs.empty() && specific_vout >= (int)mtx.vout.size())) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "vout index out of range");
                }
            }

            if (is_outpoint_input && !wallet_output_ptr) {
                const auto it = std::find_if(mtx.vout.begin(), mtx.vout.end(), [&](const CTxOut& out) { return out.GetHash() == outpoint.hash; });
                if (it == mtx.vout.end()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Outpoint not found in transaction");
                }

                int outpoint_vout = static_cast<int>(std::distance(mtx.vout.begin(), it));
                if (specific_vout == -1) {
                    specific_vout = outpoint_vout;
                } else if (specific_vout != outpoint_vout) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Provided vout does not match outpoint");
                }
            }

            UniValue result(UniValue::VOBJ);
            result.pushKV("txid", hash.GetHex());
            UniValue outputs(UniValue::VARR);

            // Use BLSCT key manager to recover outputs with specified nonce
            auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();

            auto append_output = [&](const CTxOut& out, int vout_index, const uint256* out_hash_override = nullptr, const range_proof::RecoveredData<Blst>* recovery_override = nullptr) {
                UniValue output(UniValue::VOBJ);
                output.pushKV("vout", vout_index);
                output.pushKV("out_hash", (out_hash_override ? *out_hash_override : out.GetHash()).GetHex());
                output.pushKV("script", HexStr(out.scriptPubKey));

                if (recovery_override) {
                    output.pushKV("amount", ValueFromAmount(recovery_override->amount));
                    output.pushKV("amount_navoshi", recovery_override->amount);
                    output.pushKV("gamma", blsct::FormatRecoveredGamma(recovery_override->gamma));
                    output.pushKV("message", recovery_override->message);
                } else {
                    // Use the specified nonce for recovery
                    auto recovery_result = blsct_km->RecoverOutputsWithNonce({out}, nonce);
                    if (recovery_result.is_completed && !recovery_result.amounts.empty()) {
                        auto recovery_data = recovery_result.amounts[0];
                        output.pushKV("amount", ValueFromAmount(recovery_data.amount));
                        output.pushKV("amount_navoshi", recovery_data.amount);
                        output.pushKV("gamma", blsct::FormatRecoveredGamma(recovery_data.gamma));
                        output.pushKV("message", recovery_data.message);
                    } else {
                        // Recovery failed with specified nonce
                        output.pushKV("amount", ValueFromAmount(0));
                        output.pushKV("amount_navoshi", 0);
                        output.pushKV("gamma", "");
                        output.pushKV("message", "");
                    }
                }
                outputs.push_back(output);
            };

            if (!stored_outputs.empty()) {
                for (const wallet::CWalletOutput* wout : stored_outputs) {
                    const uint256 output_hash = wout->GetOutputHash();
                    if (wout->fBLSCTOutput && !wout->out->HasBLSCTRangeProof()) {
                        append_output(*wout->out, 0, &output_hash, &wout->blsctRecoveryData);
                    } else {
                        append_output(*wout->out, 0, &output_hash);
                    }
                }
            } else {
                for (size_t i = 0; i < mtx.vout.size(); i++) {
                    if (specific_vout != -1 && specific_vout != (int)i) {
                        continue;
                    }

                    append_output(mtx.vout[i], static_cast<int>(i));
                }
            }

            result.pushKV("outputs", outputs);
            return result;
        },
    };
}

RPCHelpMan deriveblsctnonce()
{
    return RPCHelpMan{
        "deriveblsctnonce",
        "\nDerive the shared public nonce for a BLSCT output from a destination address and blinding key.\n"
        "This can be used together with getblsctrecoverydatawithnonce for outputs whose amount was blinded\n"
        "against the destination's public view key, including HTLC outputs constructed from address_a.\n",
        {
            {"blinding_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 32-byte blinding key (hex) used when creating the output"},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLSCT destination address used to derive the shared public nonce"},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "nonce", "The shared public nonce as a 48-byte public key (hex)"},
        RPCExamples{
            HelpExampleCli("deriveblsctnonce", "\"0102030405060708091011121314151617181920212223242526272829303132\" \"rnv1...\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            auto blinding_key_bytes = ParseHex(request.params[0].get_str());
            if (blinding_key_bytes.size() != 32) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Blinding key must be 32 bytes (64 hex characters)");
            }
            Scalar blindingKey(blinding_key_bytes);

            auto dpk = EnsureBlsctDestination(request.params[1].get_str());

            BlstG1Point vk_point;
            if (!dpk.GetViewKey(vk_point)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not extract view key from address");
            }

            return HexStr(blsct::PublicKey(vk_point * blindingKey).GetVch());
        },
    };
}

static RPCHelpMan signblsmessage()
{
    return RPCHelpMan{
        "signblsmessage",
        "\nSign a message using a BLS private key.\n",
        {
            {"private_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The BLS private key in hex format"},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to sign"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "signature", "The signature in hex format"},
                                              {RPCResult::Type::STR_HEX, "public_key", "The public key corresponding to the private key"},
                                          }},
        RPCExamples{HelpExampleCli("signblsmessage", "\"private_key_hex\" \"Hello, world!\"") + HelpExampleRpc("signblsmessage", "\"private_key_hex\", \"Hello, world!\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::string private_key_hex = request.params[0].get_str();
            std::string message = request.params[1].get_str();

            // Parse private key from hex
            std::vector<unsigned char> private_key_bytes;
            try {
                private_key_bytes = ParseHex(private_key_hex);
                if (private_key_bytes.size() != 32) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Private key must be 32 bytes (64 hex characters)");
                }
            } catch (const std::exception& e) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid private key hex string: %s", e.what()));
            }

            // Create private key object
            blsct::PrivateKey private_key = BlstScalar(private_key_bytes);
            if (!private_key.IsValid()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid private key");
            }

            // Hash the message with prefix
            uint256 message_hash = MessageHash("BLSCT_MESSAGE_SIGN_" + message);
            blsct::Message blsct_message(message_hash.begin(), message_hash.end());

            // Sign the message
            blsct::Signature signature = private_key.Sign(blsct_message);

            // Get the public key
            blsct::PublicKey public_key = private_key.GetPublicKey();

            UniValue result(UniValue::VOBJ);
            result.pushKV("signature", HexStr(signature.GetVch()));
            result.pushKV("public_key", HexStr(public_key.GetVch()));

            return result;
        },
    };
}

static RPCHelpMan verifyblsmessage()
{
    return RPCHelpMan{
        "verifyblsmessage",
        "\nVerify a BLS message signature.\n",
        {
            {"public_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The BLS public key in hex format"},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message that was signed"},
            {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The signature in hex format"},
        },
        RPCResult{
            RPCResult::Type::BOOL, "valid", "Whether the signature is valid"},
        RPCExamples{HelpExampleCli("verifyblsmessage", "\"public_key_hex\" \"Hello, world!\" \"signature_hex\"") + HelpExampleRpc("verifyblsmessage", "\"public_key_hex\", \"Hello, world!\", \"signature_hex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::string public_key_hex = request.params[0].get_str();
            std::string message = request.params[1].get_str();
            std::string signature_hex = request.params[2].get_str();

            // Parse public key from hex
            std::vector<unsigned char> public_key_bytes;
            try {
                public_key_bytes = ParseHex(public_key_hex);
                if (public_key_bytes.size() != blsct::PublicKey::SIZE) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Public key must be %d bytes (%d hex characters)", blsct::PublicKey::SIZE, 2 * blsct::PublicKey::SIZE));
                }
            } catch (const std::exception& e) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid public key hex string: %s", e.what()));
            }

            // Parse signature from hex
            std::vector<unsigned char> signature_bytes;
            try {
                signature_bytes = ParseHex(signature_hex);
                if (signature_bytes.size() != static_cast<size_t>(blsct::Signature::SERIALIZATION_SIZE)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Signature must be %d bytes (%d hex characters)", blsct::Signature::SERIALIZATION_SIZE, 2 * blsct::Signature::SERIALIZATION_SIZE));
                }
            } catch (const std::exception& e) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid signature hex string: %s", e.what()));
            }

            // Create public key and signature objects
            blsct::PublicKey public_key(public_key_bytes);
            blsct::Signature signature(signature_bytes);

            // Hash the message with prefix
            uint256 message_hash = MessageHash("BLSCT_MESSAGE_SIGN_" + message);
            blsct::Message blsct_message(message_hash.begin(), message_hash.end());

            // Verify the signature
            bool valid = public_key.Verify(blsct_message, signature);

            return valid;
        },
    };
}


RPCHelpMan deriveblsctspendingkey()
{
    return RPCHelpMan{
        "deriveblsctspendingkey",
        "\nDerive the private spending key for an HTLC/atomic-swap output.\n"
        "Given the blinding key used when creating the output and a BLSCT address owned by this wallet,\n"
        "returns the private spending key needed to spend via the corresponding script branch.\n"
        "Works for any BLSCT address (including sub-addresses) owned by this wallet.\n" +
            wallet::HELP_REQUIRING_PASSPHRASE,
        {
            {"blinding_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 32-byte blinding key (hex) used when creating the HTLC output"},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The BLSCT address to derive the spending key for (must be owned by this wallet)"},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "spending_key", "The 32-byte private spending key (hex)"},
        RPCExamples{
            HelpExampleCli("deriveblsctspendingkey", "\"0102030405060708091011121314151617181920212223242526272829303132\" \"rnv1...\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);
            EnsureSpendKeyAvailable(*pwallet);
            auto blsct_km = pwallet->GetOrCreateBLSCTKeyMan();
            // A locked wallet cannot derive the key; without this the failure
            // below blames the address.
            EnsureWalletIsUnlocked(*pwallet);

            auto blinding_key_bytes = ParseHex(request.params[0].get_str());
            if (blinding_key_bytes.size() != 32) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Blinding key must be 32 bytes (64 hex characters)");
            }
            Scalar blindingKey(blinding_key_bytes);

            auto dpk = EnsureBlsctDestination(request.params[1].get_str());

            BlstG1Point sk_point;
            if (!dpk.GetSpendKey(sk_point)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not extract spend key from address");
            }
            CKeyID hashId = blsct::PublicKey(sk_point).GetID();

            // blsctData.blindingKey in a real output is D * blindingKey_scalar
            // (where D = sub-address spend key point), NOT blindingKey * G.
            // CalculatePrivateSpendingKey computes t = blindingKey_point * viewKey,
            // so we must set it to sk_point * blindingKey to match CreateOutput's
            // GenerateKeys which stores sk * blindingKey.
            CTxOut fakeOut;
            fakeOut.blsctData.blindingKey = sk_point * blindingKey;

            blsct::PrivateKey spendingKey;
            if (!blsct_km->GetSpendingKeyForOutput(fakeOut, hashId, spendingKey) || !spendingKey.IsValid()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Failed to derive spending key — address may not belong to this wallet");
            }

            return HexStr(spendingKey.GetScalar().GetVch());
        },
    };
}

RPCHelpMan deriveblsctonetimekey()
{
    return RPCHelpMan{
        "deriveblsctonetimekey",
        "\nStateless derivation of the one-time key material for a BLSCT output sent to an\n"
        "externally constructed destination (view point V = view_key*G1, spend point S).\n"
        "An output created for such a destination carries ephemeralKey = b*G1 (b = the\n"
        "sender's blinding key) and one-time spending key S + H(b*V)*G1. Given the private\n"
        "view scalar and the output's ephemeral key this returns the shared point\n"
        "b*V (the recovery nonce for getblsctrecoverydatawithnonce), the derived scalar\n"
        "tweak H(b*V) with its public point, and the expected view tag. If the private\n"
        "spend scalar is also provided, the full one-time private spending key\n"
        "spend_key + H(b*V) is returned, suitable for the spending_key input field of\n"
        "createblsctrawtransaction.\n"
        "Wallet keys are not consulted: intended for jointly derived destinations (e.g.\n"
        "atomic-swap outputs locked to a combined key) that no wallet owns.\n",
        {
            {"view_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 32-byte private view scalar (hex) of the destination"},
            {"ephemeral_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 48-byte ephemeral key (hex) of the output (blsctData.ephemeralKey)"},
            {"spend_key", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "The 32-byte private spend scalar (hex) of the destination; when given, the full one-time private key is returned"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                                              {RPCResult::Type::STR_HEX, "nonce", "The shared point b*V as a 48-byte public key (hex); recovery nonce for getblsctrecoverydatawithnonce"},
                                              {RPCResult::Type::NUM, "view_tag", "The view tag matching this output"},
                                              {RPCResult::Type::STR_HEX, "tweak", "The derived scalar H(b*V) (32-byte hex)"},
                                              {RPCResult::Type::STR_HEX, "tweak_point", "H(b*V)*G1 (48-byte hex); the output's spending key must equal S + tweak_point"},
                                              {RPCResult::Type::STR_HEX, "one_time_key", /*optional=*/true, "spend_key + H(b*V) (32-byte hex); only when spend_key was provided"},
                                          }},
        RPCExamples{
            HelpExampleCli("deriveblsctonetimekey", "\"<view scalar hex>\" \"<ephemeral key hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            auto view_key_bytes = ParseHex(request.params[0].get_str());
            if (view_key_bytes.size() != 32) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "View key must be 32 bytes (64 hex characters)");
            }
            Scalar viewKey(view_key_bytes);
            if (viewKey.IsZero()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "View key must not be zero");
            }

            auto ephemeral_key_bytes = ParseHex(request.params[1].get_str());
            if (ephemeral_key_bytes.size() != blsct::PublicKey::SIZE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Ephemeral key must be 48 bytes (96 hex characters)");
            }
            blsct::PublicKey ephemeral_pubkey(ephemeral_key_bytes);
            if (!ephemeral_pubkey.IsValid()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ephemeral public key");
            }

            // b*V, computed from the claimant's side: view_key * (b*G1)
            BlstG1Point nonce = ephemeral_pubkey.GetG1Point() * viewKey;
            Scalar tweak(nonce.GetHashWithSalt(0));

            HashWriter hash{};
            hash << nonce;

            UniValue result(UniValue::VOBJ);
            result.pushKV("nonce", HexStr(blsct::PublicKey(nonce).GetVch()));
            result.pushKV("view_tag", hash.GetHash().GetUint64(0) & 0xFFFF);
            result.pushKV("tweak", HexStr(tweak.GetVch()));
            result.pushKV("tweak_point", HexStr(blsct::PrivateKey(tweak).GetPublicKey().GetVch()));

            if (!request.params[2].isNull() && !request.params[2].get_str().empty()) {
                auto spend_key_bytes = ParseHex(request.params[2].get_str());
                if (spend_key_bytes.size() != 32) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Spend key must be 32 bytes (64 hex characters)");
                }
                Scalar spendKey(spend_key_bytes);
                if (spendKey.IsZero()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Spend key must not be zero");
                }
                result.pushKV("one_time_key", HexStr((spendKey + tweak).GetVch()));
            }

            return result;
        },
    };
}

RPCHelpMan getblsctoutput()
{
    return RPCHelpMan{
        "getblsctoutput",
        "Look up a BLSCT output by its output hash.\n",
        {
            {"output_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The output hash to look up."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "outputHash", "The output hash"},
                {RPCResult::Type::NUM, "amount", "The recovered amount in navoshis"},
                {RPCResult::Type::STR, "memo", "The recovered memo"},
                {RPCResult::Type::STR_HEX, "tokenId", "The token id (if applicable)"},
                {RPCResult::Type::NUM, "confirmations", "The number of confirmations"},
                {RPCResult::Type::BOOL, "spendable", "Whether the output is spendable (not spent)"},
            }},
        RPCExamples{HelpExampleRpc("getblsctoutput", "\"a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            uint256 output_hash(ParseHashV(request.params[0], "output_hash"));

            // Try mapOutpointHashToWalletTx first (transaction storage mode)
            auto it = pwallet->mapOutpointHashToWalletTx.find(output_hash);
            if (it != pwallet->mapOutpointHashToWalletTx.end()) {
                const wallet::CWalletTx* wtx = it->second;
                for (size_t i = 0; i < wtx->tx->vout.size(); i++) {
                    if (wtx->tx->vout[i].GetHash() == output_hash) {
                        auto recoveryData = wtx->GetBLSCTRecoveryData(i);
                        const auto& tokenId = wtx->tx->vout[i].tokenId;

                        UniValue result(UniValue::VOBJ);
                        result.pushKV("outputHash", output_hash.GetHex());
                        result.pushKV("amount", recoveryData.amount);
                        result.pushKV("memo", recoveryData.message);
                        result.pushKV("tokenId", tokenId.IsNull() ? "" : tokenId.ToString());
                        result.pushKV("confirmations", pwallet->GetTxDepthInMainChain(*wtx));
                        result.pushKV("spendable", !pwallet->IsSpent(COutPoint(output_hash)));
                        return result;
                    }
                }
            }

            // Try mapOutputs (output storage mode). It is keyed by COutPoint,
            // which in this chain is the output hash itself — the same value
            // CWalletOutput::GetOutputHash() reports — so this is a direct
            // lookup rather than a scan.
            const auto wout_it = pwallet->mapOutputs.find(COutPoint(output_hash));
            if (wout_it != pwallet->mapOutputs.end() && wout_it->second.out) {
                const wallet::CWalletOutput& wout = wout_it->second;
                const auto& tokenId = wout.out->tokenId;

                UniValue result(UniValue::VOBJ);
                result.pushKV("outputHash", output_hash.GetHex());
                result.pushKV("amount", wout.blsctRecoveryData.amount);
                result.pushKV("memo", wout.blsctRecoveryData.message);
                result.pushKV("tokenId", tokenId.IsNull() ? "" : tokenId.ToString());
                result.pushKV("confirmations", pwallet->GetOutputDepthInMainChain(wout));
                result.pushKV("spendable", !wout.IsSpent());
                return result;
            }

            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Output not found");
        },
    };
}

RPCHelpMan signblsctoutput()
{
    return RPCHelpMan{
        "signblsctoutput",
        "\nSign an arbitrary message with the blinding key of a BLSCT output this wallet created.\n"
        "\nThe signature proves that this wallet built the output -- nothing else on chain identifies\n"
        "the sender of a confidential payment. It says nothing about who owns the funds now, which is\n"
        "exactly what a refund claim needs: the person who paid is the person entitled to the reversal.\n"
        "\nOnly outputs created by a wallet running this feature can be signed for. Outputs created\n"
        "earlier used a random blinding scalar that was discarded and is gone for good.\n"
        "\nWhat is signed is sha256(\"navio-blsct-output-auth/v1\" || message), NOT the message itself.\n"
        "The domain prefix is what keeps this from being a signing oracle for a consensus key: every\n"
        "BLSCT output carries a signature under this same key over its 32-byte output hash, so signing\n"
        "caller-chosen bytes would let a caller obtain one. Verifiers must hash the same way.\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The id of the transaction holding the output."},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The index of the output within that transaction."},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to sign."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "signature", "The 96-byte BLS signature"},
                {RPCResult::Type::STR_HEX, "blindingkey", "The 48-byte public blinding key the signature verifies against (the output's ephemeral key, i.e. k*G)"},
            }},
        RPCExamples{
            HelpExampleCli("signblsctoutput", "\"a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951\" 0 \"navio-hl-refund/v1|<txid>|<vout>|<note>\"") +
            HelpExampleRpc("signblsctoutput", "\"a685e520f85d111a6c55bd2b8226f6b916a3bcdd3b549c75e0abddc55df70951\", 0, \"navio-hl-refund/v1|<txid>|<vout>|<note>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::shared_ptr<wallet::CWallet> const pwallet = wallet::GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            EnsureSpendKeyAvailable(*pwallet);

            // The blinding scalar is a secret of the sender, so this refuses
            // on a locked wallet even when the persisted fast path would have
            // answered without touching the seed.
            EnsureWalletIsUnlocked(*pwallet);

            pwallet->BlockUntilSyncedToCurrentChain();

            const uint256 txid(ParseHashV(request.params[0], "txid"));
            const int vout_index{request.params[1].getInt<int>()};
            if (vout_index < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must not be negative");
            }
            const std::string message{request.params[2].get_str()};

            LOCK(pwallet->cs_wallet);

            // The transaction has to come from the wallet rather than the
            // chain, because recovery needs its INPUTS: the derivation is
            // keyed on an input outpoint.
            const auto wtx_it = pwallet->mapWallet.find(txid);
            if (wtx_it == pwallet->mapWallet.end()) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No such transaction in the wallet");
            }
            const CTransactionRef& tx = wtx_it->second.tx;

            if (static_cast<size_t>(vout_index) >= tx->vout.size()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("vout out of range (the transaction has %u outputs)", (unsigned)tx->vout.size()));
            }
            const CTxOut& out = tx->vout[vout_index];
            if (!out.HasBLSCTKeys()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "That output is not a BLSCT output and has no blinding key");
            }

            // The point k*G is `ephemeralKey`. `blsctData.blindingKey` is a
            // DIFFERENT point (the destination's spend key times k), bound to
            // the recipient and with no discrete log the sender can sign with.
            const BlstG1Point publicBlindingKey = out.blsctData.ephemeralKey;

            std::optional<BlstScalar> blindingKey;

            // Always re-derived from the wallet seed. An earlier revision kept
            // a persisted copy as a fast path, but the scalar is the authority
            // that signs for the output and the wallet database stores it in
            // the clear, so the record was dropped: deriving costs at most
            // MAX_OUTPUT_SEARCH scalar multiplications when the canonical
            // anchor hits. This is also the path that survives a seed-only
            // restore, and the one that tolerates the output having moved:
            // block aggregation merges every non-coinbase transaction of a
            // block into one, so neither the output's index nor the position
            // of the input it was derived from is the one the sender assigned.
            {
                blsct::KeyMan* blsct_km = pwallet->GetBLSCTKeyMan();
                if (!blsct_km) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "This wallet has no BLSCT key manager");
                }
                // Which inputs are OURS gives the canonical anchor and with
                // it the fast path. The same two lookups `getblsctoutput`
                // uses, covering both wallet storage modes; an input we
                // cannot place is simply left out, and recovery falls back to
                // scanning every input.
                std::vector<COutPoint> ownInputs;
                for (const CTxIn& in : tx->vin) {
                    const uint256& prev = in.prevout.hash.ToUint256();
                    if (pwallet->mapOutputs.contains(in.prevout) ||
                        pwallet->mapOutpointHashToWalletTx.contains(prev)) {
                        ownInputs.push_back(in.prevout);
                    }
                }

                blindingKey = blsct_km->RecoverOutputBlindingKey(tx->vin, out, ownInputs);
            }

            if (!blindingKey) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                                   strprintf("Could not recover the blinding key for that output. Either this wallet "
                                             "did not create it, or it was given a random key, which was discarded and "
                                             "cannot be recovered. Outputs get a random key when they were built before "
                                             "recoverable blinding keys, past the first %u outputs of their transaction, "
                                             "after %u builds on the same inputs, or while the wallet seed was unavailable.",
                                             blsct::MAX_OUTPUT_SEARCH, blsct::MAX_GENERATION_SEARCH));
            }

            const blsct::PrivateKey key{*blindingKey};
            // Domain-separated and hashed: see blsct::OutputAuthDigest for why
            // signing the caller's bytes directly would hand out consensus
            // signatures.
            const uint256 digest{blsct::OutputAuthDigest(message)};
            const blsct::Message msg(digest.begin(), digest.end());

            UniValue result(UniValue::VOBJ);
            result.pushKV("signature", HexStr(key.Sign(msg).GetVch()));
            result.pushKV("blindingkey", HexStr(blsct::PublicKey(publicBlindingKey).GetVch()));
            return result;
        },
    };
}

Span<const CRPCCommand> GetBLSCTWalletRPCCommands()
{
    static const CRPCCommand commands[]{
        {"blsct", &createnft},
        {"blsct", &createtoken},
        {"blsct", &minttoken},
        {"blsct", &listwallettokens},
        {"blsct", &getwallettoken},
        {"blsct", &mintnft},
        {"blsct", &getblsctbalance},
        {"blsct", &getbalanceforaddress},
        {"blsct", &getnftbalance},
        {"blsct", &gettokenbalance},
        {"blsct", &listblsctunspent},
        {"blsct", &sendtoblsctaddress},
        {"blsct", &aggregatesend},
        {"blsct", &replycandidate},
        {"blsct", &acceptquotewallet},
        {"blsct", &broadcastorder},
        {"blsct", &replyquote},
        {"blsct", &sendnfttoblsctaddress},
        {"blsct", &sendtokentoblsctaddress},
        {"blsct", &stakelock},
        {"blsct", &delegatestake},
        {"blsct", &stakeunlock},
        {"blsct", &listdelegations},
        {"blsct", &liststakingrewards},
        {"blsct", &redelegatestake},
        {"blsct", &compounddelegations},
        {"blsct", &consolidate},
        {"blsct", &setblsctseed},
        {"blsct", &createblsctbalanceproof},
        {"blsct", &createblsctrawtransaction},
        {"blsct", &fundblsctrawtransaction},
        {"blsct", &unlockblsctoutpoint},
        {"blsct", &signblsctrawtransaction},
        {"blsct", &decodeblsctrawtransaction},
        {"blsct", &getblsctrecoverydata},
        {"blsct", &getblsctrecoverydatawithnonce},
        {"blsct", &deriveblsctnonce},
        {"blsct", &signblsmessage},
        {"blsct", &verifyblsmessage},
        {"blsct", &deriveblsctspendingkey},
        {"blsct", &deriveblsctonetimekey},
        {"blsct", &getblsctoutput},
        {"blsct", &signblsctoutput},
    };
    return commands;
}
