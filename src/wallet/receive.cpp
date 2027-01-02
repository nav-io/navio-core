// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/txfactory_global.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <wallet/receive.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>

#include <algorithm>

namespace wallet {
isminetype InputIsMine(const CWallet& wallet, const CTxIn& txin)
{
    AssertLockHeld(wallet.cs_wallet);
    const CWalletTx* prev = wallet.GetWalletTxFromOutpoint(txin.prevout);
    if (prev) {
        CTxOut utxo;
        for (auto& it : prev->tx->vout) {
            if (it.GetHash() == txin.prevout.hash) {
                utxo = it;
                break;
            }
        }
        if (utxo.IsNull()) return ISMINE_NO;
        return wallet.IsMine(utxo);
    }
    return ISMINE_NO;
}

bool AllInputsMine(const CWallet& wallet, const CTransaction& tx, const isminefilter& filter)
{
    LOCK(wallet.cs_wallet);
    for (const CTxIn& txin : tx.vin) {
        if (!(InputIsMine(wallet, txin) & filter)) return false;
    }
    return true;
}

//! The recovery data AddToWallet() stored for output `i` of `wtx`, if any.
static const range_proof::RecoveredData<Blst>* StoredRecovery(const CWalletTx* wtx, uint32_t i)
{
    if (wtx == nullptr) return nullptr;
    const auto it = wtx->blsctRecoveryData.find(i);
    return it == wtx->blsctRecoveryData.end() ? nullptr : &it->second;
}

//! OutputGetCredit(), reading the amount of a BLSCT output from `stored`
//! when the wallet already recovered it. Amount recovery decrypts the range
//! proof (several scalar multiplications), and the balance caches of a
//! CWalletTx are dropped on every block and spend, so recovering again on
//! each recomputation made the balance RPCs of a large wallet take seconds.
//! Without stored data (e.g. a watch-only nonce registered after the tx was
//! added) it recovers as before.
static CAmount OutputGetCreditImpl(const CWallet& wallet, const CTxOut& txout, const isminefilter& filter, const TokenId& token_id,
                                   const range_proof::RecoveredData<Blst>* stored)
{
    if (txout.tokenId != token_id) return 0;
    if (!txout.HasBLSCTRangeProof() && !MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    LOCK(wallet.cs_wallet);
    if (txout.HasBLSCTRangeProof()) {
        if (wallet.IsMine(txout) & filter) {
            // AddToWallet() keeps only completed recoveries (non-zero gamma),
            // the same ones the recovery below would accept.
            if (stored != nullptr && !stored->gamma.IsZero()) return stored->amount;
            CAmount ret = 0;
            auto blsct_man = wallet.GetBLSCTKeyMan();
            if (blsct_man) {
                bool recovered = false;
                auto take = [&](const auto& result) {
                    if (!result.is_completed) return;
                    for (const auto& res : result.amounts) {
                        if (res.id == 0 && !res.gamma.IsZero()) {
                            ret = res.amount;
                            recovered = true;
                        }
                    }
                };
                take(blsct_man->RecoverOutputs({txout}));
                // A watch-only output (an imported script or a watched
                // destination) does not open with the wallet's view key, but
                // with the nonce registered for it, as in AddToWallet.
                if (!recovered) {
                    if (const auto nonce = blsct_man->GetWatchOnlyNonce(txout)) {
                        take(blsct_man->RecoverOutputsWithNonce({txout}, *nonce));
                    }
                }
            }
            return ret;
        } else {
            return 0;
        }
    } else
        return ((wallet.IsMine(txout) & filter) ? txout.nValue : 0);
}

CAmount OutputGetCredit(const CWallet& wallet, const CTxOut& txout, const isminefilter& filter, const TokenId& token_id)
{
    return OutputGetCreditImpl(wallet, txout, filter, token_id, /*stored=*/nullptr);
}

CAmount OutputGetCredit(const CWallet& wallet, const CWalletOutput& wout, const isminefilter& filter, const TokenId& token_id, bool fIgnoreImmature)
{
    auto txout = *wout.out;
    if (txout.tokenId != token_id) return 0;
    if (!wout.fBLSCTOutput && !MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    LOCK(wallet.cs_wallet);
    if (fIgnoreImmature && wallet.IsOutputImmatureCoinBase(wout))
        return 0;
    if (wout.fBLSCTOutput) {
        if (wallet.IsMine(txout) & filter) {
            return wout.blsctRecoveryData.amount;
        } else {
            return 0;
        }
    } else
        return ((wallet.IsMine(txout) & filter) ? txout.nValue : 0);
}

// Outpoint hashes spent by the inputs of tx. An aggregated block transaction
// (the staker merges several BLSCT txs into one, without cut-through) holds
// intermediates: outputs created by one merged tx and spent by a later one, so
// both the output and the input spending it sit inside the same transaction.
// They are internal to the aggregate and must be skipped on the output side,
// as CWallet::GetDebit skips the inputs that spend them.
static std::set<uint256> OutputsSpentInTx(const CTransaction& tx)
{
    std::set<uint256> spent_in_tx;
    for (const CTxIn& txin : tx.vin) spent_in_tx.insert(txin.prevout.hash);
    return spent_in_tx;
}

//! TxGetCredit(), using the recovery data `wtx` (when given) stored for
//! the outputs of `tx`.
static CAmount TxGetCreditImpl(const CWallet& wallet, const CTransaction& tx, const isminefilter& filter, const TokenId& token_id,
                               const CWalletTx* wtx)
{
    // Counting intermediates inflates the credit past MoneyRange and throws,
    // crashing the node on block processing.
    const std::set<uint256> spent_in_tx{OutputsSpentInTx(tx)};

    CAmount nCredit = 0;
    for (size_t i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];
        if (txout.tokenId != token_id) continue;
        if (spent_in_tx.contains(tx.GetOutputId(i).ToUint256())) continue;
        nCredit += OutputGetCreditImpl(wallet, txout, filter, token_id, StoredRecovery(wtx, i));
        if (!MoneyRange(nCredit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nCredit;
}

CAmount TxGetCredit(const CWallet& wallet, const CTransaction& tx, const isminefilter& filter, const TokenId& token_id)
{
    return TxGetCreditImpl(wallet, tx, filter, token_id, /*wtx=*/nullptr);
}

bool ScriptIsChange(const CWallet& wallet, const CScript& script)
{
    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours, but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsMine(script))
    {
        CTxDestination address;
        if (!ExtractDestination(script, address))
            return true;
        if (!wallet.FindAddressBookEntry(address)) {
            return true;
        }
    }
    return false;
}

bool OutputIsChange(const CWallet& wallet, const CTxOut& txout, const TokenId& token_id)
{
    if (txout.tokenId != token_id) return false;
    if (txout.HasBLSCTRangeProof()) {
        auto blsct_km = wallet.GetBLSCTKeyMan();
        if (blsct_km) return blsct_km->OutputIsChange(txout);
    }
    return ScriptIsChange(wallet, txout.scriptPubKey);
}

std::set<uint256> OutputSpentByTxids(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::set<uint256> txids;
    for (const auto& [outpoint, wout] : wallet.mapOutputs) {
        // A spend one of our CWalletTxs explains was made by us, and its
        // change is covered by that CWalletTx. m_spent_by may still name the
        // block tx it was merged into, which can also pay us from others.
        if (wout.IsSpent() && !wout.m_spent_by.IsNull() && !wallet.IsSpendExplainedByWalletTx(outpoint, wout.m_spent_by)) {
            txids.insert(wout.m_spent_by);
        }
    }
    return txids;
}

bool StoredOutputIsChange(const CWallet& wallet, const CWalletOutput& wout, const std::set<uint256>& spent_by_txids)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!wout.out) return false;
    const CTxOut& txout = *wout.out;
    if (!txout.tokenId.IsNull()) return false;
    if (txout.HasBLSCTKeys()) {
        if (wout.m_txid.IsNull() || !spent_by_txids.contains(wout.m_txid)) return false;
        const auto* blsct_km = wallet.GetBLSCTKeyMan();
        return blsct_km != nullptr && blsct_km->OutputIsChange(txout);
    }
    return ScriptIsChange(wallet, txout.scriptPubKey);
}

CAmount OutputGetChange(const CWallet& wallet, const CTxOut& txout, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);
    if (txout.tokenId != token_id) return 0;
    if (!txout.HasBLSCTRangeProof() && !MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return (OutputIsChange(wallet, txout) ? txout.nValue : 0);
}

CAmount TxGetChange(const CWallet& wallet, const CTransaction& tx, const TokenId& token_id)
{
    LOCK(wallet.cs_wallet);
    // Skip intermediates, as in TxGetCredit, to avoid summing past MoneyRange.
    const std::set<uint256> spent_in_tx{OutputsSpentInTx(tx)};

    CAmount nChange = 0;
    for (size_t i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];
        if (txout.tokenId != token_id) continue;
        if (spent_in_tx.contains(tx.GetOutputId(i).ToUint256())) continue;
        nChange += OutputGetChange(wallet, txout);
        if (!MoneyRange(nChange))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nChange;
}

static CAmount GetCachableAmount(const CWallet& wallet, const CWalletTx& wtx, CWalletTx::AmountType type, const isminefilter& filter, const TokenId& token_id)
{
    if (!token_id.IsNull()) {
        return type == CWalletTx::DEBIT ? wallet.GetDebit(*wtx.tx, filter, token_id) : TxGetCreditImpl(wallet, *wtx.tx, filter, token_id, &wtx);
    }
    auto& amount = wtx.m_amounts[type];
    if (!amount.m_cached[filter]) {
        amount.Set(filter, type == CWalletTx::DEBIT ? wallet.GetDebit(*wtx.tx, filter) : TxGetCreditImpl(wallet, *wtx.tx, filter, TokenId(), &wtx));
        wtx.m_is_cache_empty = false;
    }
    return amount.m_value[filter];
}

static CAmount GetAmount(const CWallet& wallet, const CWalletOutput& wout, CWalletTx::AmountType type, const isminefilter& filter, const TokenId& token_id, bool fIgnoreImmature)
{
    if (wout.IsSpent() && type == CWalletTx::DEBIT) {
        return OutputGetCredit(wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id, fIgnoreImmature);
    } else if (!wout.IsSpent() && (type == CWalletTx::CREDIT || type == CWalletTx::IMMATURE_CREDIT)) {
        return OutputGetCredit(wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id, fIgnoreImmature);
    }

    return 0;
}

CAmount CachedTxGetCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (wallet.IsTxImmatureCoinBase(wtx))
        return 0;

    CAmount credit = 0;
    const isminefilter get_amount_filter{filter & ISMINE_ALL};
    if (get_amount_filter) {
        // GetBalance can assume transactions in mapWallet won't change
        credit += GetCachableAmount(wallet, wtx, CWalletTx::CREDIT, get_amount_filter, token_id);
    }
    return credit;
}

CAmount CachedTxGetDebit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id)
{
    if (wtx.tx->vin.empty())
        return 0;

    CAmount debit = 0;
    const isminefilter get_amount_filter{filter & ISMINE_ALL};
    if (get_amount_filter) {
        debit += GetCachableAmount(wallet, wtx, CWalletTx::DEBIT, get_amount_filter, token_id);
    }
    return debit;
}

CAmount CachedTxGetChange(const CWallet& wallet, const CWalletTx& wtx, const TokenId& token_id)
{
    if (wtx.fChangeCached)
        return wtx.nChangeCached;
    wtx.nChangeCached = TxGetChange(wallet, *wtx.tx, token_id);
    wtx.fChangeCached = true;
    return wtx.nChangeCached;
}

CAmount CachedTxGetImmatureCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);

    if (wallet.IsTxImmatureCoinBase(wtx) && wallet.IsTxInMainChain(wtx)) {
        return GetCachableAmount(wallet, wtx, CWalletTx::IMMATURE_CREDIT, filter, token_id);
    }

    return 0;
}

CAmount OutputGetImmatureCredit(const CWallet& wallet, const CWalletOutput& wout, const isminefilter& filter, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsOutputImmatureCoinBase(wout) && wallet.IsOutputInMainChain(wout)) {
        return GetAmount(wallet, wout, CWalletTx::IMMATURE_CREDIT, filter, token_id, false);
    }

    return 0;
}

//! The credit `txout` adds to CachedTxGetAvailableCredit().
static CAmount OutputGetAvailableCredit(const CWallet& wallet, const CTxOut& txout, const Outid& out_id, const isminefilter& filter, const TokenId& token_id,
                                        const range_proof::RecoveredData<Blst>* stored) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (txout.tokenId != token_id) return 0;
    if (wallet.IsSpent(COutPoint(out_id))) return 0;
    const bool allow_used_addresses = (filter & ISMINE_USED) || !wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE);
    if (!allow_used_addresses && wallet.IsSpentKey(txout.scriptPubKey)) return 0;
    return OutputGetCreditImpl(wallet, txout, filter, token_id, stored);
}

CAmount CachedTxGetAvailableCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);

    // Avoid caching ismine for NO or ALL cases (could remove this check and simplify in the future).
    // The cache is keyed by filter only, so a token-scoped query must bypass it:
    // otherwise the NAV total gets served for a token query (and vice versa),
    // whichever ran first (see GetCachableAmount for the same rule).
    bool allow_cache = (filter & ISMINE_ALL) && (filter & ISMINE_ALL) != ISMINE_ALL && token_id.IsNull();

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (wallet.IsTxImmatureCoinBase(wtx))
        return 0;

    if (allow_cache && wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].m_cached[filter]) {
        return wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].m_value[filter];
    }

    CAmount nCredit = 0;
    for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
        nCredit += OutputGetAvailableCredit(wallet, wtx.tx->vout[i], wtx.tx->GetOutputId(i), filter, token_id, StoredRecovery(&wtx, i));
        if (!MoneyRange(nCredit))
            throw std::runtime_error(std::string(__func__) + " : value out of range");
    }

    if (allow_cache) {
        wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].Set(filter, nCredit);
        wtx.m_is_cache_empty = false;
    }

    return nCredit;
}

//! The part of CachedTxGetAvailableCredit() in outputs the tx's trust does
//! not cover (TxTrustCoversOutput).
static CAmount TxGetUncoveredAvailableCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    CAmount credit = 0;
    for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
        const Outid& out_id = wtx.tx->GetOutputId(i);
        if (TxTrustCoversOutput(wallet, wtx, out_id.ToUint256())) continue;
        credit += OutputGetAvailableCredit(wallet, wtx.tx->vout[i], out_id, filter, token_id, StoredRecovery(&wtx, i));
        if (!MoneyRange(credit)) throw std::runtime_error(std::string(__func__) + " : value out of range");
    }
    return credit;
}

std::vector<StakedCommitmentInfo> GetStakedCommitmentInfo(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);

    std::vector<StakedCommitmentInfo> ret;

    for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
        const CTxOut& txout = wtx.tx->vout[i];
        const uint256& out_id = wtx.tx->GetOutputId(i).ToUint256();
        if (!wallet.IsSpent(COutPoint(out_id))) {
            if (wallet.IsMine(txout) == ISMINE_STAKED_COMMITMENT_BLSCT) {
                ret.push_back({out_id, i, txout.blsctData.rangeProof.Vs[0],
                               wtx.GetBLSCTRecoveryData(i).amount,
                               wtx.GetBLSCTRecoveryData(i).gamma});
            }
        }
    }

    return ret;
}

void CachedTxGetAmounts(const CWallet& wallet, const CWalletTx& wtx,
                        std::list<COutputEntry>& listReceived,
                        std::list<COutputEntry>& listSent, CAmount& nFee, const isminefilter& filter,
                        bool include_change, const TokenId& token_id)
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();

    // Compute fee:
    CAmount nDebit = CachedTxGetDebit(wallet, wtx, filter);
    CAmount nChange = 0;   // sum of our BLSCT change outputs (recovered amount)

    if (nDebit > 0 && !wtx.tx->IsBLSCT()) {
        // Transparent tx: fee = inputs - explicit outputs.
        nFee = nDebit - wtx.GetValueOut();
    }

    LOCK(wallet.cs_wallet);

    // nDebit leaves out the inputs that spend intermediates, so the
    // intermediates themselves must not count as change or as received: a
    // reimported wallet that sees only the merged block tx would otherwise
    // net every intermediate change against the debit of the original coins.
    const std::set<uint256> spent_in_tx{OutputsSpentInTx(*wtx.tx)};
    // Our coins this tx spends, for recognising served cover candidates that
    // return one of them to its own subaddress.
    OwnSpentCoins own_spent;
    if (nDebit > 0) own_spent = GetOwnSpentCoins(wallet, *wtx.tx);

    // Sent/received.
    for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i)
    {
        const CTxOut& txout = wtx.tx->vout[i];
        if (txout.tokenId != token_id) continue;
        if (spent_in_tx.contains(wtx.tx->GetOutputId(i).ToUint256())) continue;
        isminetype fIsMine = wallet.IsMine(txout);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Accumulate BLSCT change separately so the synthetic send entry
            // below reports the true balance debit (sent-to-others + fee),
            // not the inflated inputs-minus-explicit-outputs figure.
            // Known limit: in a block tx merged by a staker, a payment from
            // others to our change address is counted here too, when the
            // block tx is what the wallet holds for its own send: always
            // without output storage, which replaces the send with it, and
            // with output storage if the send was first seen in a block.
            // Nothing reliably separates the two: fundblsctrawtransaction
            // gives our own change an empty memo and a random blinding key,
            // like a plain payment, so a guess would list change as received.
            if (OutputIsChange(wallet, txout) ||
                (txout.HasBLSCTRangeProof() && OutputIsCoverReturn(wallet, txout, wtx.GetBLSCTRecoveryData(i), own_spent))) {
                if (txout.HasBLSCTRangeProof()) {
                    nChange += wtx.GetBLSCTRecoveryData(i).amount;
                    continue;
                }
                if (!include_change) continue;
            }

        } else if (!(fIsMine & filter))
            continue;

        if (wtx.tx->IsBLSCT() && txout.IsFee())
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;

        if (txout.HasBLSCTRangeProof()) {
            if (!(fIsMine & filter)) continue;
            auto blsct_km = wallet.GetBLSCTKeyMan();
            if (!blsct_km) {
                address = CNoDestination();
            } else {
                address = (filter & ISMINE_WATCH_ONLY) ? blsct_km->GetOwnOrWatchedDestination(txout)
                                                       : blsct_km->GetDestination(txout);
            }

            auto recoveryData = wtx.GetBLSCTRecoveryData(i);

            COutputEntry output = {address, recoveryData.amount, (int)i, recoveryData.message};
            listReceived.push_back(output);
        } else {
            if (!ExtractDestination(txout.scriptPubKey, address) && !txout.scriptPubKey.IsUnspendable()) {
                wallet.WalletLogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                                       wtx.GetHash().ToString());
                address = CNoDestination();
            }

            COutputEntry output = {address, txout.nValue, (int)i, {}};

            // If we are debited by the transaction, add the output as a "sent" entry
            if (nDebit > 0 && !wtx.tx->IsBLSCT())
                listSent.push_back(output);

            // If we are receiving the output, add it as a "received" entry
            if (fIsMine & filter)
                listReceived.push_back(output);
        }
    }

    if (wtx.tx->IsBLSCT() && nDebit > 0) {
        // BLSCT block-level merging means we cannot attribute individual inputs to
        // individual outputs. Emit one synthetic send that represents the actual
        // balance debit net of our own change. Fee is reported separately so the
        // consumer-side invariant (amount + fee per txid) matches getbalance.
        //
        // Exception: when every debited amount came back to us as change, this
        // wallet's half of the transaction is a value-balanced self-spend -- an
        // aggregation cover candidate merged into another wallet's aggregate.
        // The initiator over-funds the single fee output for the candidates'
        // weight (see aggregation::RequiredCandidateFee), so this wallet paid
        // neither a recipient nor any part of the fee. Attributing the
        // aggregate's fee here made served candidates surface as spontaneous
        // "send -fee / fee" entries. Emit no send entry and no fee: the tx's
        // net effect on this wallet is zero (any genuine payment to us in the
        // same aggregate is already in listReceived).
        //
        // A block tx that replaced sends of ours merged into it pays the fees
        // of every sender it merged; only the part we paid is ours.
        //
        // CWallet::AddToWalletIfInvolvingMe repeats this debit/change rule
        // for the sends a block tx replaces, to record m_own_fee; keep the
        // two in step.
        if (nDebit != nChange) {
            const CAmount blsct_fee = wtx.m_own_fee.value_or(wtx.tx->GetBLSCTFee());
            const CAmount sent_to_others = nDebit - nChange - blsct_fee;
            nFee = blsct_fee;
            COutputEntry output = {CNoDestination(), sent_to_others, -1, {}};
            listSent.push_back(output);
        }
    }
}

bool TxFeeMayIncludeOtherSenders(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);
    // An aggregate this wallet built (m_own_half_outputs) spends other
    // wallets' inputs too, but their cover halves pay no fee.
    if (!wtx.tx->IsBLSCT() || wtx.m_own_fee || !wtx.m_own_half_outputs.empty()) return false;
    return std::any_of(wtx.tx->vin.begin(), wtx.tx->vin.end(), [&](const CTxIn& txin) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet) {
        if (InputIsMine(wallet, txin) != ISMINE_NO) return false;
        // An output-storage wallet may hold the spent output without its tx.
        const CWalletOutput* wout = wallet.GetWalletOutput(txin.prevout);
        return !wout || wallet.IsMine(*wout->out) == ISMINE_NO;
    });
}

bool CachedTxIsFromMe(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter)
{
    return (CachedTxGetDebit(wallet, wtx, filter) > 0);
}

// NOLINTNEXTLINE(misc-no-recursion)
bool CachedTxIsTrusted(const CWallet& wallet, const CWalletTx& wtx, std::set<uint256>& trusted_parents)
{
    AssertLockHeld(wallet.cs_wallet);
    int nDepth = wallet.GetTxDepthInMainChain(wtx);
    if (nDepth >= 1) return true;
    if (nDepth < 0) return false;
    // BLSCT inputs were previously dropped here unconditionally, which blocked
    // unconfirmed-change spending for output-storage wallets too. Fall through
    // to the classic from-me + mempool checks instead — a BLSCT tx we built
    // ourselves whose inputs are also trusted is as safe as a standard
    // unconfirmed change tx, and the caller still gates on `only_safe` via
    // IsOutputTrusted / CoinControl::m_include_unsafe_inputs.
    //
    // using wtx's cached debit
    if (!wallet.m_spend_zero_conf_change || !CachedTxIsFromMe(wallet, wtx, ISMINE_ALL)) return false;

    // Don't trust unconfirmed transactions from us unless they are in the mempool.
    if (!wtx.InMempool()) return false;

    // An aggregate this wallet built and broadcast also spends the cover
    // halves' inputs, which belong to other wallets: skip those, still vet
    // ours. The trust then covers only the own half's outputs (see
    // TxTrustCoversOutput), and a cover provider can still evict the
    // aggregate with a double-spend; see #511.
    const bool skip_foreign_inputs{!wtx.m_own_half_outputs.empty()};

    // Trusted if all inputs are from us and are in the mempool:
    for (const CTxIn& txin : wtx.tx->vin) {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = wallet.GetWalletTxFromOutpoint(txin.prevout);
        if (parent == nullptr) {
            // BLSCT output-storage wallets only mirror locally-created sends
            // into mapWallet; external receives (e.g. the funding tx that
            // gave us this input) live solely in mapOutputs. If the spent
            // output is one of ours and has already confirmed, there is no
            // further ancestry to vet — treat it as a trusted input so a
            // chain built on a confirmed receive can still be vouched for.
            if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
                const CWalletOutput* wout = wallet.GetWalletOutput(txin.prevout);
                if (wout && wallet.GetOutputDepthInMainChain(*wout) >= 1) {
                    if (wallet.IsMine(*wout->out) & (ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT)) {
                        continue;
                    }
                }
            }
            if (skip_foreign_inputs && wallet.GetWalletOutput(txin.prevout) == nullptr) continue;
            return false;
        }
        const auto parent_out_it{std::find_if(parent->tx->vout.begin(), parent->tx->vout.end(),
                                              [&](const CTxOut& out) { return out.GetHash() == txin.prevout.hash; })};
        if (parent_out_it == parent->tx->vout.end()) return false;
        const CTxOut& parentOut{*parent_out_it};
        // Check that this specific input being spent is trusted. A staked
        // commitment of our own counts: a consolidating stakelock/stakeunlock
        // spends the wallet's previous commitment output, which is exactly as
        // vettable as spendable change -- rejecting it here misclassified
        // every consolidating stake tx as untrusted, so its in-flight amount
        // showed up in the untrusted pending balance instead of
        // pending_staked_commitment_balance.
        if ((wallet.IsMine(parentOut) & (ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT)) == 0) {
            // A cover input can spend another wallet's output of one of our
            // earlier aggregates, which is indexed to that aggregate.
            if (skip_foreign_inputs && wallet.IsMine(parentOut) == ISMINE_NO) continue;
            return false;
        }
        if (!TxTrustCoversOutput(wallet, *parent, txin.prevout.hash)) return false;
        // If we've already trusted this parent, continue
        if (trusted_parents.contains(parent->GetHash())) continue;
        // Recurse to check that the parent is also trusted
        if (!CachedTxIsTrusted(wallet, *parent, trusted_parents)) return false;
        trusted_parents.insert(parent->GetHash());
    }
    return true;
}

bool IsOutputTrusted(const CWallet& wallet, const CWalletOutput& wout)
{
    AssertLockHeld(wallet.cs_wallet);
    int nDepth = wallet.GetOutputDepthInMainChain(wout);
    if (nDepth >= 1) return true;
    if (nDepth < 0) return false;

    // nDepth == 0: in mempool, possibly conflicted. Trust only if the
    // originating tx is one we built and we allow spending unconfirmed
    // change (classic Bitcoin rule). External mempool receives stay
    // untrusted — we cannot vouch for the sender's chain. This mirrors
    // CachedTxIsTrusted for mapWallet-backed accounting so BLSCT wallets
    // under output storage can spend their own unconfirmed change.
    if (!wout.InMempool()) return false;
    if (!wallet.m_spend_zero_conf_change) return false;

    const COutPoint outpoint{wout.GetOutputHash()};
    const CWalletTx* parent = wallet.GetWalletTxFromOutpoint(outpoint);
    if (parent == nullptr) return false;

    return CachedTxIsTrusted(wallet, *parent) && TxTrustCoversOutput(wallet, *parent, outpoint.hash);
}

bool TxTrustCoversOutput(const CWallet& wallet, const CWalletTx& wtx, const uint256& output_hash)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wtx.m_own_half_outputs.empty() || wtx.m_own_half_outputs.contains(output_hash)) return true;
    // Once confirmed, the cover halves' inputs are settled like ours.
    return wallet.GetTxDepthInMainChain(wtx) >= 1;
}

bool IsOutputCoveredByWalletTx(const CWallet& wallet, const COutPoint& outpoint)
{
    AssertLockHeld(wallet.cs_wallet);
    const CWalletTx* wtx = wallet.GetWalletTxFromOutpoint(outpoint);
    return wtx != nullptr && (wtx->isConfirmed() || wtx->InMempool());
}

std::vector<bool> CoverReturnOutputs(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);
    const auto& vout = wtx.tx->vout;
    std::vector<bool> ret(vout.size(), false);
    // Only an output carrying the cover memo can be a return. Checking for
    // one first skips looking up the inputs, which costs a scalar
    // multiplication each, for almost every transaction.
    bool has_memo{false};
    for (uint32_t i = 0; i < vout.size() && !has_memo; ++i) {
        has_memo = vout[i].HasBLSCTRangeProof() && wtx.GetBLSCTRecoveryData(i).message == blsct::COVER_CANDIDATE_MEMO;
    }
    if (!has_memo) return ret;
    // An output the tx also spends (an intermediate of a merged block tx) is
    // one of the coins matched against, never a return, as in
    // CWallet::AddToWalletIfInvolvingMe() and CachedTxGetAmounts().
    const std::set<uint256> spent_in_tx{OutputsSpentInTx(*wtx.tx)};
    OwnSpentCoins own_spent{GetOwnSpentCoins(wallet, *wtx.tx)};
    for (uint32_t i = 0; i < vout.size() && !own_spent.empty(); ++i) {
        if (spent_in_tx.contains(wtx.tx->GetOutputId(i).ToUint256())) continue;
        ret[i] = vout[i].HasBLSCTRangeProof() && OutputIsCoverReturn(wallet, vout[i], wtx.GetBLSCTRecoveryData(i), own_spent);
    }
    return ret;
}

bool CachedTxIsTrusted(const CWallet& wallet, const CWalletTx& wtx)
{
    std::set<uint256> trusted_parents;
    LOCK(wallet.cs_wallet);
    return CachedTxIsTrusted(wallet, wtx, trusted_parents);
}

//! Adds what `wtx` holds of `token_id` to `ret`: GetBalance()'s step for
//! one CWalletTx.
static void AddTxBalance(const CWallet& wallet, const CWalletTx& wtx, const int min_depth, const isminefilter reuse_filter, const TokenId& token_id,
                         std::set<uint256>& trusted_parents, Balance& ret) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const bool is_trusted{CachedTxIsTrusted(wallet, wtx, trusted_parents)};
    const int tx_depth{wallet.GetTxDepthInMainChain(wtx)};
    const CAmount tx_credit_mine{CachedTxGetAvailableCredit(wallet, wtx, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | reuse_filter, token_id)};
    const CAmount tx_credit_staked_commitment{CachedTxGetAvailableCredit(wallet, wtx, ISMINE_STAKED_COMMITMENT_BLSCT, token_id)};
    const CAmount tx_credit_watchonly{CachedTxGetAvailableCredit(wallet, wtx, ISMINE_WATCH_ONLY | reuse_filter, token_id)};
    // The outputs a trusted tx's trust does not cover count as
    // untrusted pending, the same as an untrusted tx's. Once confirmed,
    // its trust covers every output (TxTrustCoversOutput), so skip the
    // walk.
    const bool has_uncovered{is_trusted && tx_depth == 0 && !wtx.m_own_half_outputs.empty()};
    const CAmount uncovered_mine{has_uncovered ? TxGetUncoveredAvailableCredit(wallet, wtx, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | reuse_filter, token_id) : 0};
    const CAmount uncovered_staked_commitment{has_uncovered ? TxGetUncoveredAvailableCredit(wallet, wtx, ISMINE_STAKED_COMMITMENT_BLSCT, token_id) : 0};
    const CAmount uncovered_watchonly{has_uncovered ? TxGetUncoveredAvailableCredit(wallet, wtx, ISMINE_WATCH_ONLY | reuse_filter, token_id) : 0};
    if (is_trusted && tx_depth >= min_depth) {
        ret.m_mine_trusted += tx_credit_mine - uncovered_mine;
        ret.m_watchonly_trusted += tx_credit_watchonly - uncovered_watchonly;
        if (tx_depth >= 1) {
            ret.m_mine_staked_commitment += tx_credit_staked_commitment - uncovered_staked_commitment;
        } else {
            ret.m_mine_pending_staked_commitment += tx_credit_staked_commitment - uncovered_staked_commitment;
        }
    }
    if (tx_depth == 0 && wtx.InMempool()) {
        if (!is_trusted) {
            ret.m_mine_untrusted_pending += tx_credit_mine + tx_credit_staked_commitment;
            ret.m_watchonly_untrusted_pending += tx_credit_watchonly;
        } else {
            ret.m_mine_untrusted_pending += uncovered_mine + uncovered_staked_commitment;
            ret.m_watchonly_untrusted_pending += uncovered_watchonly;
        }
    }
    ret.m_mine_immature += CachedTxGetImmatureCredit(wallet, wtx, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id);
    ret.m_watchonly_immature += CachedTxGetImmatureCredit(wallet, wtx, ISMINE_WATCH_ONLY, token_id);
}

Balance GetBalance(const CWallet& wallet, const int min_depth, bool avoid_reuse, const TokenId& token_id)
{
    Balance ret;
    isminefilter reuse_filter = avoid_reuse ? ISMINE_NO : ISMINE_USED;
    {
        LOCK(wallet.cs_wallet);
        std::set<uint256> trusted_parents;
        for (const auto& entry : wallet.mapWallet) {
            AddTxBalance(wallet, entry.second, min_depth, reuse_filter, token_id, trusted_parents, ret);
        }
    }
    return ret;
}

//! Adds what `wout` holds of `token_id` to `ret`: GetBlsctBalance()'s step
//! for one mapOutputs entry.
static void AddOutputBalance(const CWallet& wallet, const COutPoint& outpoint, const CWalletOutput& wout, const int min_depth, const TokenId& token_id,
                             Balance& ret) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    // In BLSCT output-storage mode the outputs of locally-created BLSCT
    // transactions are mirrored into mapOutputs; GetBalance() counts them
    // while their CWalletTx is alive, and we would double-count. Otherwise
    // this entry is the record that counts.
    if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE) && IsOutputCoveredByWalletTx(wallet, outpoint)) {
        return;
    }
    // Both spend records, same rule as GetStakedCommitmentInfo(): the
    // spending tx may be known only as a CWalletTx (mapTxSpends) and
    // never have reached this output's own flag.
    if (wout.IsSpent() || wallet.IsSpent(outpoint)) return;
    const bool is_trusted{IsOutputTrusted(wallet, wout)};
    const int out_depth{wallet.GetOutputDepthInMainChain(wout)};
    const CAmount tx_credit_mine{OutputGetCredit(wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id)};
    const CAmount tx_credit_staked_commitment{OutputGetCredit(wallet, wout, ISMINE_STAKED_COMMITMENT_BLSCT, token_id)};
    const CAmount tx_credit_watchonly{OutputGetCredit(wallet, wout, ISMINE_WATCH_ONLY, token_id)};
    if (is_trusted && out_depth >= min_depth) {
        ret.m_mine_trusted += tx_credit_mine;
        ret.m_watchonly_trusted += tx_credit_watchonly;
        if (out_depth >= 1) {
            ret.m_mine_staked_commitment += tx_credit_staked_commitment;
        } else {
            ret.m_mine_pending_staked_commitment += tx_credit_staked_commitment;
        }
    }
    if (!is_trusted && out_depth == 0 && wout.InMempool()) {
        ret.m_mine_untrusted_pending += tx_credit_mine + tx_credit_staked_commitment;
        ret.m_watchonly_untrusted_pending += tx_credit_watchonly;
    }
    ret.m_mine_immature += OutputGetImmatureCredit(wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id);
    ret.m_watchonly_immature += OutputGetImmatureCredit(wallet, wout, ISMINE_WATCH_ONLY, token_id);
}

Balance GetBlsctBalance(const CWallet& wallet, const int min_depth, const TokenId& token_id)
{
    Balance ret;
    {
        LOCK(wallet.cs_wallet);
        for (const auto& [outpoint, wout] : wallet.mapOutputs) {
            AddOutputBalance(wallet, outpoint, wout, min_depth, token_id, ret);
        }
    }
    return ret;
}

std::map<uint64_t, Balance> GetNftBalances(const CWallet& wallet, const uint256& collection, const int min_depth, bool avoid_reuse)
{
    std::map<uint64_t, Balance> ret;
    isminefilter reuse_filter = avoid_reuse ? ISMINE_NO : ISMINE_USED;
    {
        LOCK(wallet.cs_wallet);
        std::set<uint256> trusted_parents;
        for (const auto& entry : wallet.mapWallet) {
            const CWalletTx& wtx = entry.second;
            // AddTxBalance() sums every output of the NFT it is given, so
            // take each NFT a tx holds once.
            std::set<uint64_t> subids;
            for (const CTxOut& txout : wtx.tx->vout) {
                if (txout.tokenId.token == collection) subids.insert(txout.tokenId.subid);
            }
            for (const uint64_t subid : subids) {
                AddTxBalance(wallet, wtx, min_depth, reuse_filter, TokenId(collection, subid), trusted_parents, ret[subid]);
            }
        }
    }
    return ret;
}

std::map<uint64_t, Balance> GetBlsctNftBalances(const CWallet& wallet, const uint256& collection, const int min_depth)
{
    std::map<uint64_t, Balance> ret;
    {
        LOCK(wallet.cs_wallet);
        for (const auto& [outpoint, wout] : wallet.mapOutputs) {
            const TokenId& token_id = wout.out->tokenId;
            if (token_id.token != collection) continue;
            AddOutputBalance(wallet, outpoint, wout, min_depth, token_id, ret[token_id.subid]);
        }
    }
    return ret;
}

//! Credits `amount` to the bucket `mine` selects. ISMINE_STAKED_COMMITMENT_BLSCT
//! matches neither, which is how staked commitments stay out of the available
//! balance -- the same bucketing GetBlsctBalance() applies.
static void AddBlsctTrustedCredit(BlsctTrustedBalance& balance, isminetype mine, CAmount amount)
{
    if (mine & ISMINE_SPENDABLE_BLSCT) {
        balance.m_mine += amount;
    } else if (mine & ISMINE_WATCH_ONLY) {
        balance.m_watchonly += amount;
    }
}

BlsctTrustedBalance GetBlsctTrustedBalance(const CWallet& wallet, const int min_depth)
{
    AssertLockHeld(wallet.cs_wallet);
    BlsctTrustedBalance ret;

    // Locally-created BLSCT transactions are recorded in mapWallet whatever the
    // storage mode is, and under output storage that is the only place their
    // change is fully described (the mapOutputs mirror is deduplicated below).
    std::set<uint256> trusted_parents;
    for (const auto& [_, wtx] : wallet.mapWallet) {
        if (!CachedTxIsTrusted(wallet, wtx, trusted_parents)) continue;
        if (wallet.IsTxImmatureCoinBase(wtx)) continue;
        if (wallet.GetTxDepthInMainChain(wtx) < min_depth) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& txout = wtx.tx->vout[i];
            if (!txout.HasBLSCTRangeProof()) continue;
            if (!txout.tokenId.IsNull()) continue;
            const Outid& out_id = wtx.tx->GetOutputId(i);
            if (wallet.IsSpent(COutPoint(out_id))) continue;
            if (!TxTrustCoversOutput(wallet, wtx, out_id.ToUint256())) continue;
            AddBlsctTrustedCredit(ret, wallet.IsMine(txout), wtx.GetBLSCTRecoveryData(i).amount);
        }
    }

    // mapOutputs is populated only under WALLET_FLAG_BLSCT_OUTPUT_STORAGE, where
    // externally-received outputs never get a CWalletTx at all. Skip the
    // entries the mapWallet pass above already counted; see
    // IsOutputCoveredByWalletTx(), the dedup rule GetBlsctBalance() uses too.
    for (const auto& [outpoint, wout] : wallet.mapOutputs) {
        if (IsOutputCoveredByWalletTx(wallet, outpoint)) continue;
        if (!wout.fBLSCTOutput) continue;
        if (!wout.out->tokenId.IsNull()) continue;
        if (wout.IsSpent() || wallet.IsSpent(outpoint)) continue;
        if (!IsOutputTrusted(wallet, wout)) continue;
        if (wallet.IsOutputImmatureCoinBase(wout)) continue;
        if (wallet.GetOutputDepthInMainChain(wout) < min_depth) continue;
        AddBlsctTrustedCredit(ret, wallet.IsMine(*wout.out), wout.blsctRecoveryData.amount);
    }

    return ret;
}

std::vector<StakedCommitmentInfo> GetStakedCommitmentInfo(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<StakedCommitmentInfo> ret;

    if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
        for (const auto& entry : wallet.mapOutputs) {
            const COutPoint& outpoint = entry.first;
            const CWalletOutput& wout = entry.second;
            if (!wout.fStakedCommitment) continue;
            const int out_depth{wallet.GetOutputDepthInMainChain(wout)};
            if (out_depth < 1) continue;
            if (wallet.IsSpent(outpoint) || wout.IsSpent()) continue;
            if (wallet.IsMine(*wout.out) == ISMINE_STAKED_COMMITMENT_BLSCT) {
                ret.push_back({outpoint.hash, 0, wout.out->blsctData.rangeProof.Vs[0],
                               wout.blsctRecoveryData.amount,
                               wout.blsctRecoveryData.gamma});
            }
        }
    } else {
        for (const auto& entry : wallet.mapWallet) {
            const CWalletTx& wtx = entry.second;
            const int tx_depth{wallet.GetTxDepthInMainChain(wtx)};
            if (tx_depth < 1) continue;
            auto scinfo = GetStakedCommitmentInfo(wallet, wtx);
            ret.insert(ret.end(), scinfo.begin(), scinfo.end());
        }
    }

    return ret;
}

std::map<CTxDestination, CAmount> GetAddressBalances(const CWallet& wallet, const TokenId& token_id)
{
    std::map<CTxDestination, CAmount> balances;

    {
        LOCK(wallet.cs_wallet);
        std::set<uint256> trusted_parents;
        for (const auto& walletEntry : wallet.mapWallet) {
            const CWalletTx& wtx = walletEntry.second;

            if (!CachedTxIsTrusted(wallet, wtx, trusted_parents))
                continue;

            if (wallet.IsTxImmatureCoinBase(wtx))
                continue;

            int nDepth = wallet.GetTxDepthInMainChain(wtx);
            if (nDepth < (CachedTxIsFromMe(wallet, wtx, ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
                const auto& output = wtx.tx->vout[i];
                if (output.tokenId != token_id) continue;
                if (!TxTrustCoversOutput(wallet, wtx, wtx.tx->GetOutputId(i).ToUint256())) continue;

                if (output.HasBLSCTRangeProof()) {
                    auto blsct_km = wallet.GetBLSCTKeyMan();
                    CTxDestination address;
                    if (!blsct_km) {
                        address = CNoDestination();
                    } else {
                        address = blsct_km->GetDestination(output);
                    }

                    auto recoveryData = wtx.GetBLSCTRecoveryData(i);

                    CAmount n = wallet.IsSpent(COutPoint(wtx.tx->GetOutputId(i))) ? 0 : recoveryData.amount;
                    balances[address] += n;
                } else {
                    CTxDestination addr;
                    if (!wallet.IsMine(output))
                        continue;
                    if (!ExtractDestination(output.scriptPubKey, addr))
                        continue;

                    CAmount n = wallet.IsSpent(COutPoint(wtx.tx->GetOutputId(i))) ? 0 : output.nValue;
                    balances[addr] += n;
                }
            }
        }
    }

    return balances;
}

std::set<std::set<CTxDestination>> GetAddressGroupings(const CWallet& wallet, const TokenId& token_id)
{
    AssertLockHeld(wallet.cs_wallet);
    std::set<std::set<CTxDestination>> groupings;
    std::set<CTxDestination> grouping;

    for (const auto& walletEntry : wallet.mapWallet) {
        const CWalletTx& wtx = walletEntry.second;

        if (wtx.tx->vin.size() > 0) {
            bool any_mine = false;
            // group all input addresses with each other
            for (const CTxIn& txin : wtx.tx->vin) {
                CTxDestination address;
                if (!InputIsMine(wallet, txin)) /* If this input isn't mine, ignore it */
                    continue;
                CTxOut utxo;
                const CWalletTx* prev = wallet.GetWalletTxFromOutpoint(txin.prevout);
                if (prev) {
                    for (auto& it : prev->tx->vout) {
                        if (it.GetHash() == txin.prevout.hash) {
                            utxo = it;
                            break;
                        }
                    }
                }
                if (!ExtractDestination(utxo.scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine) {
                for (const CTxOut& txout : wtx.tx->vout)
                    if (OutputIsChange(wallet, txout)) {
                        CTxDestination txoutAddr;
                        if (!ExtractDestination(txout.scriptPubKey, txoutAddr))
                            continue;
                        grouping.insert(txoutAddr);
                    }
            }
            if (grouping.size() > 0) {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (const auto& txout : wtx.tx->vout)
            if (wallet.IsMine(txout)) {
                CTxDestination address;
                if (!ExtractDestination(txout.scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    std::set<std::set<CTxDestination>*> uniqueGroupings;        // a set of pointers to groups of addresses
    std::map<CTxDestination, std::set<CTxDestination>*> setmap; // map addresses to the unique group containing it
    for (const std::set<CTxDestination>& _grouping : groupings) {
        // make a set of all the groups hit by this new group
        std::set<std::set<CTxDestination>*> hits;
        std::map<CTxDestination, std::set<CTxDestination>*>::iterator it;
        for (const CTxDestination& address : _grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        std::set<CTxDestination>* merged = new std::set<CTxDestination>(_grouping);
        for (std::set<CTxDestination>* hit : hits) {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        for (const CTxDestination& element : *merged)
                    setmap[element] = merged;
    }

    std::set<std::set<CTxDestination>> ret;
    for (const std::set<CTxDestination>* uniqueGrouping : uniqueGroupings) {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}
} // namespace wallet
