// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/keyman.h>
#include <chain.h>
#include <core_io.h>
#include <key_io.h>
#include <policy/rbf.h>
#include <rpc/util.h>
#include <util/vector.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <utility>

using interfaces::FoundBlock;

namespace wallet {
static void WalletTxToJSON(const CWallet& wallet, const CWalletTx& wtx, UniValue& entry)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    interfaces::Chain& chain = wallet.chain();
    int confirms = wallet.GetTxDepthInMainChain(wtx);
    entry.pushKV("confirmations", confirms);
    if (wtx.IsCoinBase())
        entry.pushKV("generated", true);
    if (auto* conf = wtx.state<TxStateConfirmed>())
    {
        entry.pushKV("blockhash", conf->confirmed_block_hash.GetHex());
        entry.pushKV("blockheight", conf->confirmed_block_height);
        entry.pushKV("blockindex", conf->position_in_block);
        int64_t block_time;
        CHECK_NONFATAL(chain.findBlock(conf->confirmed_block_hash, FoundBlock().time(block_time)));
        entry.pushKV("blocktime", block_time);
    } else {
        entry.pushKV("trusted", CachedTxIsTrusted(wallet, wtx));
    }
    uint256 hash = wtx.GetHash();
    entry.pushKV("txid", hash.GetHex());
    entry.pushKV("wtxid", wtx.GetWitnessHash().GetHex());
    UniValue conflicts(UniValue::VARR);
    for (const uint256& conflict : wallet.GetTxConflicts(wtx))
        conflicts.push_back(conflict.GetHex());
    entry.pushKV("walletconflicts", conflicts);
    entry.pushKV("time", wtx.GetTxTime());
    entry.pushKV("timereceived", int64_t{wtx.nTimeReceived});

    // Add opt-in RBF status
    std::string rbfStatus = "no";
    if (confirms <= 0) {
        RBFTransactionState rbfState = chain.isRBFOptIn(*wtx.tx);
        if (rbfState == RBFTransactionState::UNKNOWN)
            rbfStatus = "unknown";
        else if (rbfState == RBFTransactionState::REPLACEABLE_BIP125)
            rbfStatus = "yes";
    }
    entry.pushKV("bip125-replaceable", rbfStatus);

    for (const std::pair<const std::string, std::string>& item : wtx.mapValue)
        entry.pushKV(item.first, item.second);
}

struct tallyitem
{
    CAmount nAmount{0};
    int nConf{std::numeric_limits<int>::max()};
    std::vector<uint256> txids;
    std::vector<uint256> outputs;
    bool fIsWatchonly{false};
    bool fIsStakedCommitment{false};
    tallyitem() = default;
};

static UniValue ListReceived(const CWallet& wallet, const UniValue& params, const bool by_label, const bool include_immature_coinbase) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    auto blsct_km = wallet.GetBLSCTKeyMan();

    // Minimum confirmations
    int nMinDepth = 1;
    if (!params[0].isNull())
        nMinDepth = params[0].getInt<int>();

    // Whether to include empty labels
    bool fIncludeEmpty = false;
    if (!params[1].isNull())
        fIncludeEmpty = params[1].get_bool();

    isminefilter filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT;

    if (ParseIncludeWatchonly(params[2], wallet)) {
        filter |= ISMINE_WATCH_ONLY;
    }

    std::optional<CTxDestination> filtered_address{std::nullopt};
    if (!by_label && !params[3].isNull() && !params[3].get_str().empty()) {
        if (!IsValidDestinationString(params[3].get_str())) {
            throw JSONRPCError(RPC_WALLET_ERROR, "address_filter parameter was invalid");
        }
        filtered_address = DecodeDestination(params[3].get_str());
    }

    // Destinations imported with importblsctdestination are not in the address
    // book; they are listed by the label they were imported with. Always load
    // them so a watched destination that also has an address-book label (e.g.
    // via setlabel) does not leak as an empty row when include_watchonly=false.
    std::map<CTxDestination, std::string> watched;
    if (blsct_km) watched = blsct_km->GetWatchedDestinationLabels();
    const auto blsct_destination = [&](const CTxOut& txout) {
        return filter & ISMINE_WATCH_ONLY ? blsct_km->GetOwnOrWatchedDestination(txout) : blsct_km->GetDestination(txout);
    };

    // Tally
    std::map<CTxDestination, tallyitem> mapTally;
    for (const std::pair<const uint256, CWalletTx>& pairWtx : wallet.mapWallet) {
        const CWalletTx& wtx = pairWtx.second;

        int nDepth = wallet.GetTxDepthInMainChain(wtx);
        if (nDepth < nMinDepth)
            continue;

        // Coinbase with less than 1 confirmation is no longer in the main chain
        if ((wtx.IsCoinBase() && (nDepth < 1))
            || (wallet.IsTxImmatureCoinBase(wtx) && !include_immature_coinbase)) {
            continue;
        }

        // A served cover candidate coming back is the coin we already
        // received, not a new receipt.
        const std::vector<bool> cover_returns{CoverReturnOutputs(wallet, wtx)};
        for (size_t i = 0; i < wtx.tx->vout.size(); i++) {
            const CTxOut& txout = wtx.tx->vout[i];
            // Only NAV is reported: a token amount or an NFT is not NAV.
            if (!txout.tokenId.IsNull() || cover_returns[i]) continue;
            CTxDestination address;
            if (txout.HasBLSCTKeys()) {
                if (!blsct_km) continue;
                address = blsct_destination(txout);
                if (address.index() == 0)
                    continue;
            } else {
                if (!ExtractDestination(txout.scriptPubKey, address))
                    continue;
            }

            if (filtered_address && !(filtered_address == address)) {
                continue;
            }

            isminefilter mine;
            if (txout.HasBLSCTKeys()) {
                mine = wallet.IsMine(txout);
                if (!(mine & filter))
                    continue;
            } else {
                mine = wallet.IsMine(address);
                if (!(mine & filter))
                    continue;
            }

            tallyitem& item = mapTally[address];
            item.nAmount += txout.HasBLSCTRangeProof() ? wtx.GetBLSCTRecoveryData(i).amount : txout.nValue;
            item.nConf = std::min(item.nConf, nDepth);
            item.txids.push_back(wtx.GetHash());
            item.outputs.push_back(wtx.tx->GetOutputId(i).ToUint256());
            if (mine & ISMINE_WATCH_ONLY)
                item.fIsWatchonly = true;
            if (mine & ISMINE_STAKED_COMMITMENT_BLSCT)
                item.fIsStakedCommitment = true;
        }
    }

    // Under WALLET_FLAG_BLSCT_OUTPUT_STORAGE receive-side BLSCT outputs live
    // in mapOutputs without a matching CWalletTx (range proofs stripped,
    // recovery data attached per-output). The mapWallet walk above misses
    // them, so self-generated receive addresses show amount=0 despite the
    // coins being credited. Merge mapOutputs into the same tally here,
    // skipping outputs already represented by a CWalletTx (local sends whose
    // change returns to us are covered by the wtx path).
    if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
        const std::set<uint256> spent_by_txids{OutputSpentByTxids(wallet)};
        for (const auto& [outpoint, wout] : wallet.mapOutputs) {
            if (!wout.out->tokenId.IsNull() || wout.fCoverReturn) continue;
            if (wallet.GetWalletTxFromOutpoint(outpoint) != nullptr) continue;
            if (StoredOutputIsChange(wallet, wout, spent_by_txids)) continue;

            const int nDepth = wallet.GetOutputDepthInMainChain(wout);
            if (nDepth < nMinDepth) continue;

            if (wout.IsCoinBase() && (nDepth < 1 || (wallet.IsOutputImmatureCoinBase(wout) && !include_immature_coinbase))) {
                continue;
            }

            const CTxOut& txout = *wout.out;
            CTxDestination address;
            if (txout.HasBLSCTKeys()) {
                if (!blsct_km) continue;
                address = blsct_destination(txout);
                if (address.index() == 0) continue;
            } else if (!ExtractDestination(txout.scriptPubKey, address)) {
                continue;
            }

            if (filtered_address && !(filtered_address == address)) continue;

            const isminefilter mine = txout.HasBLSCTKeys() ? wallet.IsMine(txout) : wallet.IsMine(address);
            if (!(mine & filter)) continue;

            tallyitem& item = mapTally[address];
            item.nAmount += wout.blsctRecoveryData.amount;
            item.nConf = std::min(item.nConf, nDepth);
            // Only transaction hashes go in txids; a row that records no
            // transaction (see CWalletOutput::m_txid) is still listed under
            // outputs.
            if (!wout.m_txid.IsNull()) item.txids.push_back(wout.m_txid);
            item.outputs.push_back(outpoint.hash.ToUint256());
            if (mine & ISMINE_WATCH_ONLY) item.fIsWatchonly = true;
            if (mine & ISMINE_STAKED_COMMITMENT_BLSCT) item.fIsStakedCommitment = true;
        }
    }

    // Reply
    UniValue ret(UniValue::VARR);
    std::map<std::string, tallyitem> label_tally;

    const auto& func = [&](const CTxDestination& address, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
        if (is_change) return; // no change addresses

        auto it = mapTally.find(address);
        if (it == mapTally.end() && !fIncludeEmpty)
            return;

        CAmount nAmount = 0;
        int nConf = std::numeric_limits<int>::max();
        bool fIsWatchonly = false;
        if (it != mapTally.end()) {
            nAmount = (*it).second.nAmount;
            nConf = (*it).second.nConf;
            fIsWatchonly = (*it).second.fIsWatchonly;
        }

        if (by_label) {
            tallyitem& _item = label_tally[label];
            _item.nAmount += nAmount;
            _item.nConf = std::min(_item.nConf, nConf);
            _item.fIsWatchonly |= fIsWatchonly;
        } else {
            UniValue obj(UniValue::VOBJ);
            if (fIsWatchonly) obj.pushKV("involvesWatchonly", true);
            obj.pushKV("address",       EncodeDestination(address));
            obj.pushKV("amount",        ValueFromAmount(nAmount));
            obj.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
            obj.pushKV("label", label);
            UniValue transactions(UniValue::VARR);
            if (it != mapTally.end()) {
                for (const uint256& _item : (*it).second.txids) {
                    transactions.push_back(_item.GetHex());
                }
            }
            obj.pushKV("txids", transactions);
            UniValue outputs(UniValue::VARR);
            if (it != mapTally.end()) {
                for (const uint256& out_id : (*it).second.outputs) {
                    outputs.push_back(out_id.GetHex());
                }
            }
            obj.pushKV("outputs", outputs);
            ret.push_back(obj);
        }
    };

    const auto include_watched = [&](const CTxDestination& address) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet) {
        return (filter & ISMINE_WATCH_ONLY) || (wallet.IsMine(address) & filter);
    };

    if (filtered_address) {
        if (const auto it = watched.find(*filtered_address); it != watched.end()) {
            if (include_watched(it->first)) {
                func(it->first, it->second, /*is_change=*/false, std::nullopt);
            }
        } else if (const auto& entry = wallet.FindAddressBookEntry(*filtered_address, /*allow_change=*/false)) {
            func(*filtered_address, entry->GetLabel(), entry->IsChange(), entry->purpose);
        }
    } else {
        // No filtered addr, walk-through the addressbook entry
        wallet.ForEachAddrBookEntry([&](const CTxDestination& address, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
            if (!watched.contains(address)) func(address, label, is_change, purpose);
        });
        for (const auto& [address, label] : watched) {
            if (include_watched(address)) {
                func(address, label, /*is_change=*/false, std::nullopt);
            }
        }
    }

    if (by_label) {
        for (const auto& entry : label_tally) {
            CAmount nAmount = entry.second.nAmount;
            int nConf = entry.second.nConf;
            UniValue obj(UniValue::VOBJ);
            if (entry.second.fIsWatchonly)
                obj.pushKV("involvesWatchonly", true);
            obj.pushKV("amount",        ValueFromAmount(nAmount));
            obj.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
            obj.pushKV("label",         entry.first);
            ret.push_back(obj);
        }
    }

    return ret;
}

RPCHelpMan listreceivedbyaddress()
{
    return RPCHelpMan{"listreceivedbyaddress",
                "\nList balances by receiving address.\n"
                "Only " + CURRENCY_UNIT + " is reported: token and NFT outputs are left out of amounts, confirmations, txids and outputs.\n",
                {
                    {"minconf", RPCArg::Type::NUM, RPCArg::Default{1}, "The minimum number of confirmations before payments are included."},
                    {"include_empty", RPCArg::Type::BOOL, RPCArg::Default{false}, "Whether to include addresses that haven't received any payments."},
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Whether to include watch-only addresses (see 'importaddress' and 'importblsctdestination')"},
                    {"address_filter", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "If present and non-empty, only return information on this address."},
                    {"include_immature_coinbase", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include immature coinbase transactions."},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction"},
                            {RPCResult::Type::STR, "address", "The receiving address"},
                            {RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " received by the address"},
                            {RPCResult::Type::NUM, "confirmations", "The number of confirmations of the most recent transaction included"},
                            {RPCResult::Type::STR, "label", "The label of the receiving address. The default label is \"\""},
                            {RPCResult::Type::ARR, "txids", "",
                            {
                                {RPCResult::Type::STR_HEX, "txid", "The ids of transactions received with the address. For an unconfirmed output this is\n"
                                    "the mempool transaction carrying it, which can change on confirmation when the staker merges\n"
                                    "it into a block transaction. Entries may repeat, and are not aligned with 'outputs'; an output whose\n"
                                    "wallet row records no transaction is listed under 'outputs' only."},
                            }},
                            {RPCResult::Type::ARR, "outputs", "",
                            {
                                {RPCResult::Type::STR_HEX, "outid", "The ids (output hashes) of the outputs received with the address"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listreceivedbyaddress", "")
            + HelpExampleCli("listreceivedbyaddress", "6 true")
            + HelpExampleCli("listreceivedbyaddress", "6 true true \"\" true")
            + HelpExampleRpc("listreceivedbyaddress", "6, true, true")
            + HelpExampleRpc("listreceivedbyaddress", "6, true, true, \"" + EXAMPLE_ADDRESS[0] + "\", true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    const bool include_immature_coinbase{request.params[4].isNull() ? false : request.params[4].get_bool()};

    LOCK(pwallet->cs_wallet);

    return ListReceived(*pwallet, request.params, false, include_immature_coinbase);
},
    };
}

RPCHelpMan listreceivedbylabel()
{
    return RPCHelpMan{"listreceivedbylabel",
                "\nList received transactions by label.\n"
                "Only " + CURRENCY_UNIT + " is reported: token and NFT outputs are left out of amounts and confirmations.\n",
                {
                    {"minconf", RPCArg::Type::NUM, RPCArg::Default{1}, "The minimum number of confirmations before payments are included."},
                    {"include_empty", RPCArg::Type::BOOL, RPCArg::Default{false}, "Whether to include labels that haven't received any payments."},
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Whether to include watch-only addresses (see 'importaddress' and 'importblsctdestination')"},
                    {"include_immature_coinbase", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include immature coinbase transactions."},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction"},
                            {RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " received by addresses with this label"},
                            {RPCResult::Type::NUM, "confirmations", "The number of confirmations of the most recent transaction included"},
                            {RPCResult::Type::STR, "label", "The label of the receiving address. The default label is \"\""},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listreceivedbylabel", "")
            + HelpExampleCli("listreceivedbylabel", "6 true")
            + HelpExampleRpc("listreceivedbylabel", "6, true, true, true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    const bool include_immature_coinbase{request.params[3].isNull() ? false : request.params[3].get_bool()};

    LOCK(pwallet->cs_wallet);

    return ListReceived(*pwallet, request.params, true, include_immature_coinbase);
},
    };
}

static void MaybePushAddress(UniValue & entry, const CTxDestination &dest)
{
    if (IsValidDestination(dest)) {
        entry.pushKV("address", EncodeDestination(dest));
    }
}

//! The label of `dest`: a watched destination's import label stands, as in
//! listreceivedby* and listunspent, even if the address is also in the address
//! book (e.g. via setlabel or because it is the wallet's own address).
static std::optional<std::string> ResolveDestinationLabel(const CWallet& wallet, const CTxDestination& dest)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (!IsValidDestination(dest)) return std::nullopt;
    if (const auto* blsct_dest = std::get_if<blsct::DoublePublicKey>(&dest)) {
        if (const auto* km = wallet.GetBLSCTKeyMan()) {
            if (auto watched_label = km->GetWatchedDestinationLabel(*blsct_dest)) {
                return watched_label;
            }
        }
    }
    if (const auto* address_book_entry = wallet.FindAddressBookEntry(dest)) {
        return address_book_entry->GetLabel();
    }
    return std::nullopt;
}

/**
 * List transactions based on the given criteria.
 *
 * @param  wallet         The wallet.
 * @param  wtx            The wallet transaction.
 * @param  nMinDepth      The minimum confirmation depth.
 * @param  fLong          Whether to include the JSON version of the transaction.
 * @param  ret            The vector into which the result is stored.
 * @param  filter_ismine  The "is mine" filter flags.
 * @param  filter_label   Optional label string to filter incoming transactions.
 */
template <class Vec>
static void ListTransactions(const CWallet& wallet, const CWalletTx& wtx, int nMinDepth, int nMaxDepth, bool fLong,
                             Vec& ret, const isminefilter& filter_ismine, const std::optional<std::string>& filter_label,
                             bool include_change = false, bool include_staking = true)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    CAmount nFee;
    std::list<COutputEntry> listReceived;
    std::list<COutputEntry> listSent;

    if (wallet.GetTxDepthInMainChain(wtx) > nMaxDepth)
        return;

    CachedTxGetAmounts(wallet, wtx, listReceived, listSent, nFee, filter_ismine, include_change);

    bool involvesWatchonly = CachedTxIsFromMe(wallet, wtx, ISMINE_WATCH_ONLY);

    // Sent
    if (!filter_label.has_value())
    {
        const bool fee_may_include_other_senders{!listSent.empty() && TxFeeMayIncludeOtherSenders(wallet, wtx)};
        for (const COutputEntry& s : listSent)
        {
            UniValue entry(UniValue::VOBJ);
            if (involvesWatchonly || (wallet.IsMine(s.destination) & ISMINE_WATCH_ONLY)) {
                entry.pushKV("involvesWatchonly", true);
            }
            MaybePushAddress(entry, s.destination);
            entry.pushKV("category", "send");
            entry.pushKV("amount", ValueFromAmount(-s.amount));
            const auto* address_book_entry = wallet.FindAddressBookEntry(s.destination);
            if (address_book_entry) {
                entry.pushKV("label", address_book_entry->GetLabel());
            }
            if (s.vout != -1)
                entry.pushKV("vout", s.vout);
            entry.pushKV("fee", ValueFromAmount(-nFee));
            if (fee_may_include_other_senders) entry.pushKV("fee_may_include_other_senders", true);
            if (fLong)
                WalletTxToJSON(wallet, wtx, entry);
            if (wtx.tx->IsBLSCT() && wtx.isAbandoned())
                continue;
            entry.pushKV("abandoned", wtx.isAbandoned());
            ret.push_back(entry);
        }
    }

    // Received
    if (listReceived.size() > 0 && wallet.GetTxDepthInMainChain(wtx) >= nMinDepth) {
        for (const COutputEntry& r : listReceived)
        {
            const std::optional<std::string> resolved_label = ResolveDestinationLabel(wallet, r.destination);
            const std::string label = resolved_label.value_or("");
            if (label == "Staking" && !include_staking)
                continue;
            if (filter_label.has_value() && label != filter_label.value()) {
                continue;
            }
            const CTxOut& rcv_out = wtx.tx->vout.at(r.vout);
            UniValue entry(UniValue::VOBJ);
            if (involvesWatchonly || (wallet.IsMine(rcv_out) & ISMINE_WATCH_ONLY)) {
                entry.pushKV("involvesWatchonly", true);
            }
            MaybePushAddress(entry, r.destination);
            PushParentDescriptors(wallet, rcv_out.scriptPubKey, entry);
            if (wtx.IsCoinBase())
            {
                if (wallet.GetTxDepthInMainChain(wtx) < 1)
                    entry.pushKV("category", "orphan");
                else if (wallet.IsTxImmatureCoinBase(wtx))
                    entry.pushKV("category", "immature");
                else
                    entry.pushKV("category", "generate");
            }
            else if (rcv_out.IsStakedCommitment())
            {
                // BLSCT staked commitment: coins locked into a stake, still
                // ours but earmarked. Distinct category so clients can
                // reconcile against getbalances.mine.staked_commitment_balance
                // and pending_staked_commitment_balance for unconfirmed stakes.
                entry.pushKV("category", "stake");
            }
            else
            {
                entry.pushKV("category", "receive");
            }
            entry.pushKV("amount", ValueFromAmount(r.amount));
            if (resolved_label) {
                entry.pushKV("label", *resolved_label);
            }
            if (!r.memo.empty()) {
                entry.pushKV("memo", r.memo);
            }
            entry.pushKV("vout", r.vout);
            if (wtx.tx->IsBLSCT() && wtx.isAbandoned())
                continue;
            entry.pushKV("abandoned", wtx.isAbandoned());
            if (fLong)
                WalletTxToJSON(wallet, wtx, entry);
            ret.push_back(entry);
        }
    }
}

//! Fill confirmations/block/time fields for an entry derived from a CWalletOutput.
//! Mirrors WalletTxToJSON but sources everything from the output-only record.
static void WalletOutputToJSON(const CWallet& wallet, const COutPoint& outpoint, const CWalletOutput& wout, UniValue& entry)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    interfaces::Chain& chain = wallet.chain();
    int confirms = wallet.GetOutputDepthInMainChain(wout);
    entry.pushKV("confirmations", confirms);
    if (wout.IsCoinBase())
        entry.pushKV("generated", true);
    if (auto* conf = wout.state<TxStateConfirmed>()) {
        entry.pushKV("blockhash", conf->confirmed_block_hash.GetHex());
        entry.pushKV("blockheight", conf->confirmed_block_height);
        entry.pushKV("blockindex", conf->position_in_block);
        int64_t block_time;
        if (chain.findBlock(conf->confirmed_block_hash, FoundBlock().time(block_time))) {
            entry.pushKV("blocktime", block_time);
        }
    } else {
        entry.pushKV("trusted", IsOutputTrusted(wallet, wout));
    }
    // The transaction carrying the output, when the row records it (see
    // CWalletOutput::m_txid); a row without one is named by outid alone.
    if (!wout.m_txid.IsNull()) entry.pushKV("txid", wout.m_txid.GetHex());
    //
    // outid is the BLSCT-specific per-output identifier, preserved even after
    // range-proof stripping (see CWalletOutput::GetOutputHash / outputHash).
    entry.pushKV("outid", wout.GetOutputHash().GetHex());
    // No wallet-level tx conflict tracking for output-only records.
    entry.pushKV("walletconflicts", UniValue(UniValue::VARR));
    entry.pushKV("time", int64_t{wout.nTimeReceived});
    entry.pushKV("timereceived", int64_t{wout.nTimeReceived});
    // We have no containing CWalletTx to inspect for RBF signalling.
    entry.pushKV("bip125-replaceable", "unknown");
}

//! Resolve the on-chain destination of a CWalletOutput. BLSCT outputs use the
//! KeyMan subaddress derivation (recovers the user-facing address even after
//! the range proof has been stripped), falling back to watched destinations
//! when `include_watchonly` is set; non-BLSCT outputs fall back to the
//! standard scriptPubKey extraction.
static CTxDestination ResolveOutputDestination(const CWallet& wallet, const CWalletOutput& wout, bool include_watchonly)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (wout.fBLSCTOutput) {
        if (auto* km = wallet.GetBLSCTKeyMan()) {
            return include_watchonly ? km->GetOwnOrWatchedDestination(*wout.out) : km->GetDestination(*wout.out);
        }
        return CNoDestination();
    }
    CTxDestination dest;
    if (!ExtractDestination(wout.out->scriptPubKey, dest)) {
        return CNoDestination();
    }
    return dest;
}

//! Emit one JSON entry for a CWalletOutput that is NOT mirrored by a CWalletTx.
//! These are receive-side balance deltas (staking rewards, external BLSCT
//! payments) stored exclusively in mapOutputs under the output-storage design.
//! Categories mirror ListTransactions: orphan/immature/generate for coinbase,
//! receive otherwise.
//! Compute a sort key that is stable across DB reloads. Prefer nOrderPos when
//! it was persisted; fall back to nTimeReceived for entries loaded from older
//! wallets that did not serialize nOrderPos. Time is good enough for
//! chronological display and tie-breaking is handled by stable_sort.
static int64_t OrderingKey(int64_t order_pos, int64_t time_received)
{
    // Scale time_received into the high range so it never collides with small
    // real nOrderPos values. Multiplying by 1e9 keeps the key comparable
    // across the two domains without overflow (time_received fits in ~31 bits).
    if (order_pos < 0) {
        return time_received * 1'000'000'000LL;
    }
    return order_pos;
}

static void ListOutputTransaction(const CWallet& wallet,
                                  const COutPoint& outpoint,
                                  const CWalletOutput& wout,
                                  int nMinDepth, int nMaxDepth,
                                  std::vector<std::pair<int64_t, UniValue>>& ret,
                                  const isminefilter& filter_ismine,
                                  const std::optional<std::string>& filter_label,
                                  const std::set<uint256>& spent_by_txids,
                                  bool include_staking = true,
                                  bool fLong = true)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const int depth = wallet.GetOutputDepthInMainChain(wout);
    if (depth > nMaxDepth) return;
    if (depth < nMinDepth) return;

    const isminefilter mine = wallet.IsMine(*wout.out);
    if (!(mine & filter_ismine)) return;

    // Change outputs are accounted for on the send side (nChange subtracted
    // from the synthetic send amount in CachedTxGetAmounts). Emitting them as
    // receive entries would double-count them against the balance invariant.
    // A served cover candidate's output is our own coin coming back to its
    // address, which the spent coin's row already shows.
    if (StoredOutputIsChange(wallet, wout, spent_by_txids) || wout.fCoverReturn) return;

    // Do NOT filter immature coinbase here — the RPC contract requires
    // emitting category="immature" entries with their amount visible. The
    // maturity state is signalled via `category`, not by dropping the entry.
    const CAmount amount = OutputGetCredit(wallet, wout, filter_ismine, TokenId(), /*fIgnoreImmature=*/false);
    if (amount == 0) return;

    const CTxDestination dest = ResolveOutputDestination(wallet, wout, (filter_ismine & ISMINE_WATCH_ONLY) != 0);

    const std::optional<std::string> resolved_label = ResolveDestinationLabel(wallet, dest);
    const std::string label = resolved_label.value_or("");
    if (label == "Staking" && !include_staking) return;
    if (filter_label.has_value() && label != filter_label.value()) return;

    UniValue entry(UniValue::VOBJ);
    if (mine & ISMINE_WATCH_ONLY) {
        entry.pushKV("involvesWatchonly", true);
    }
    MaybePushAddress(entry, dest);
    PushParentDescriptors(wallet, wout.out->scriptPubKey, entry);

    // Category follows the same rules as the CWalletTx path in ListTransactions.
    if (wout.IsCoinBase()) {
        if (depth < 1) {
            entry.pushKV("category", "orphan");
        } else if (wallet.IsOutputImmatureCoinBase(wout)) {
            entry.pushKV("category", "immature");
        } else {
            entry.pushKV("category", "generate");
        }
    } else if (wout.fStakedCommitment) {
        entry.pushKV("category", "stake");
    } else {
        entry.pushKV("category", "receive");
    }
    entry.pushKV("amount", ValueFromAmount(amount));
    if (resolved_label) {
        entry.pushKV("label", *resolved_label);
    }
    if (!wout.blsctRecoveryData.message.empty()) {
        entry.pushKV("memo", wout.blsctRecoveryData.message);
    }
    // No vout index: BLSCT COutPoint is keyed by per-output hash (outid) only.
    // These entries arrive by block sync; there is no user-abandon semantic.
    entry.pushKV("abandoned", false);
    if (fLong) {
        WalletOutputToJSON(wallet, outpoint, wout, entry);
    }
    // Flag the shape so clients can detect output-storage-only entries.
    entry.pushKV("output_storage", true);

    ret.emplace_back(OrderingKey(wout.nOrderPos, wout.nTimeReceived), std::move(entry));
}

//! Call `fn` on every wallet.mapOutputs entry that is listed as an entry of
//! its own: those not already reachable via the wtxOrdered / mapWallet walk.
//! Local spends and their change outputs are deduped here via
//! GetWalletTxFromOutpoint. This is deliberately not the
//! IsOutputCoveredByWalletTx() rule of the balance: that walk lists a
//! CWalletTx in any state, so an output whose CWalletTx is neither confirmed
//! nor in the mempool would otherwise be listed twice. No-op on wallets
//! without WALLET_FLAG_BLSCT_OUTPUT_STORAGE.
template <typename Fn>
static void ForEachListedOutputRecord(const CWallet& wallet, Fn&& fn)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (!wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) return;
    for (const auto& entry : wallet.mapOutputs) {
        if (wallet.GetWalletTxFromOutpoint(entry.first) != nullptr) continue;
        fn(entry);
    }
}

//! One JSON entry per output ForEachListedOutputRecord() visits.
static void ListMapOutputTransactions(const CWallet& wallet,
                                      int nMinDepth, int nMaxDepth,
                                      std::vector<std::pair<int64_t, UniValue>>& ret,
                                      const isminefilter& filter_ismine,
                                      const std::optional<std::string>& filter_label,
                                      bool include_staking = true)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (!wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) return;
    const std::set<uint256> spent_by_txids{OutputSpentByTxids(wallet)};
    ForEachListedOutputRecord(wallet, [&](const auto& entry) {
        ListOutputTransaction(wallet, entry.first, entry.second,
                              nMinDepth, nMaxDepth, ret,
                              filter_ismine, filter_label, spent_by_txids, include_staking);
    });
}

//! Adapter that wraps ListTransactions, attaching the parent CWalletTx's
//! nOrderPos to every emitted entry so the combined stream can be sorted
//! chronologically alongside ListMapOutputTransactions output.
static void ListTransactionsOrdered(const CWallet& wallet, const CWalletTx& wtx,
                                    int nMinDepth, int nMaxDepth, bool fLong,
                                    std::vector<std::pair<int64_t, UniValue>>& ret,
                                    const isminefilter& filter_ismine,
                                    const std::optional<std::string>& filter_label,
                                    bool include_change = false,
                                    bool include_staking = true)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::vector<UniValue> tmp;
    ListTransactions(wallet, wtx, nMinDepth, nMaxDepth, fLong, tmp,
                     filter_ismine, filter_label, include_change, include_staking);
    const int64_t key = OrderingKey(wtx.nOrderPos, wtx.nTimeReceived);
    for (auto& e : tmp) {
        ret.emplace_back(key, std::move(e));
    }
}


//! Help for the flag a BLSCT send entry carries when TxFeeMayIncludeOtherSenders().
static const std::string FEE_MAY_INCLUDE_OTHER_SENDERS_DOC{
    "Only present, and then true, on a 'send' entry of a BLSCT transaction, and on the transaction itself when it\n"
    "has such an entry, whose 'fee' may include fees that other wallets paid: the transaction also spends their\n"
    "inputs, has a single fee output, and was not built by this wallet, such as a block transaction a staker\n"
    "merged several senders' transactions into, learned by rescanning. 'fee' is then the whole fee of the\n"
    "transaction and 'amount' leaves those fees out; their sum is what this wallet spent."};

//! `txid_optional`: whether the result may hold output-storage entries, which
//! carry a txid only when their row records one (see WalletOutputToJSON()).
static std::vector<RPCResult> TransactionDescriptionString(bool txid_optional = false)
{
    return{{RPCResult::Type::NUM, "confirmations", "The number of confirmations for the transaction. Negative confirmations means the\n"
               "transaction conflicted that many blocks ago."},
           {RPCResult::Type::BOOL, "generated", /*optional=*/true, "Only present if the transaction's only input is a coinbase one."},
           {RPCResult::Type::BOOL, "trusted", /*optional=*/true, "Whether we consider the transaction to be trusted and safe to spend from.\n"
                "Only present when the transaction has 0 confirmations (or negative confirmations, if conflicted)."},
           {RPCResult::Type::STR_HEX, "blockhash", /*optional=*/true, "The block hash containing the transaction."},
           {RPCResult::Type::NUM, "blockheight", /*optional=*/true, "The block height containing the transaction."},
           {RPCResult::Type::NUM, "blockindex", /*optional=*/true, "The index of the transaction in the block that includes it."},
           {RPCResult::Type::NUM_TIME, "blocktime", /*optional=*/true, "The block time expressed in " + UNIX_EPOCH_TIME + "."},
           {RPCResult::Type::BOOL, "fee_may_include_other_senders", /*optional=*/true, FEE_MAY_INCLUDE_OTHER_SENDERS_DOC},
           txid_optional ? RPCResult{RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "The transaction id. For an unconfirmed output-storage entry, the mempool transaction\n"
                                         "carrying the output, which can change on confirmation. Omitted for an output-storage entry whose\n"
                                         "wallet row records no transaction (some rows written by older versions): see outid."}
                         : RPCResult{RPCResult::Type::STR_HEX, "txid", "The transaction id."},
           {RPCResult::Type::STR_HEX, "wtxid", /*optional=*/true, "The hash of serialized transaction, including witness data. Omitted for output-storage-only entries (range proof stripped, no full tx retained)."},
           {RPCResult::Type::ARR, "walletconflicts", "Conflicting transaction ids.",
           {
               {RPCResult::Type::STR_HEX, "txid", "The transaction id."},
           }},
           {RPCResult::Type::STR_HEX, "replaced_by_txid", /*optional=*/true, "The txid if this tx was replaced."},
           {RPCResult::Type::STR_HEX, "replaces_txid", /*optional=*/true, "The txid if the tx replaces one."},
           {RPCResult::Type::STR, "to", /*optional=*/true, "If a comment to is associated with the transaction."},
           {RPCResult::Type::NUM_TIME, "time", "The transaction time expressed in " + UNIX_EPOCH_TIME + "."},
           {RPCResult::Type::NUM_TIME, "timereceived", "The time received expressed in " + UNIX_EPOCH_TIME + "."},
           {RPCResult::Type::STR, "comment", /*optional=*/true, "If a comment is associated with the transaction, only present if not empty."},
           {RPCResult::Type::STR, "bip125-replaceable", "(\"yes|no|unknown\") Whether this transaction signals BIP125 replaceability or has an unconfirmed ancestor signaling BIP125 replaceability.\n"
               "May be unknown for unconfirmed transactions not in the mempool because their unconfirmed ancestors are unknown."},
           {RPCResult::Type::ARR, "parent_descs", /*optional=*/true, "Only if 'category' is 'received'. List of parent descriptors for the scriptPubKey of this coin.", {
               {RPCResult::Type::STR, "desc", "The descriptor string."},
           }},
           };
}

RPCHelpMan listtransactions()
{
    return RPCHelpMan{
        "listtransactions",
        "\nIf a label name is provided, this will return only incoming transactions paying to addresses with the specified label.\n"
        "\nReturns up to 'count' most recent transactions skipping the first 'from' transactions.\n",
        {
            {"label|dummy", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "If set, should be a valid label name to return only incoming transactions\n"
                                                                          "with the specified label, or \"*\" to disable filtering and return all transactions."},
            {"count", RPCArg::Type::NUM, RPCArg::Default{10}, "The number of transactions to return"},
            {"skip", RPCArg::Type::NUM, RPCArg::Default{0}, "The number of transactions to skip"},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Include transactions to watch-only addresses (see 'importaddress' and 'importblsctdestination')"},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "", {
                                              {RPCResult::Type::OBJ, "", "", Cat(Cat<std::vector<RPCResult>>({
                                                                                                                 {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction."},
                                                                                                                 {RPCResult::Type::STR, "address", /*optional=*/true, "The Navio address of the transaction (not returned if the output does not have an address, e.g. OP_RETURN null data)."},
                                                                                                                 {RPCResult::Type::STR, "category", "The transaction category.\n"
                                                                                                                                                    "\"send\"                  Transactions sent.\n"
                                                                                                                                                    "\"receive\"               Non-coinbase transactions received.\n"
                                                                                                                                                    "\"generate\"              Coinbase transactions received with more than 100 confirmations.\n"
                                                                                                                                                    "\"immature\"              Coinbase transactions received with 100 or fewer confirmations.\n"
                                                                                                                                                    "\"orphan\"                Orphaned coinbase transactions received.\n"
                                                                                                                                                    "\"stake\"                 BLSCT output locked into a staked commitment (still ours, earmarked for staking)."},
                                                                                                                 {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and is positive\n"
                                                                                                                                                                                            "for all other categories"},
                                                                                                                 {RPCResult::Type::STR, "label", /*optional=*/true, "A comment for the address/transaction, if any"},
                                                                                                                 {RPCResult::Type::NUM, "vout", /*optional=*/true, "the vout value"},
                                                                                                                 {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the\n"
                                                                                                                                                                                                                       "'send' category of transactions."},
                                                                                                                 {RPCResult::Type::STR, "memo", /*optional=*/true, "BLSCT output memo recovered from the range proof, if any."},
                                                                                                                 {RPCResult::Type::STR_HEX, "outid", /*optional=*/true, "BLSCT output id: the hash naming this output, preserved across range-proof stripping. It is not a transaction id;\n"
                                "gettxfromoutputhash or getoutputinfo find the transaction holding the output. Only present for output-storage entries."},
                                                                                                                 {RPCResult::Type::BOOL, "output_storage", /*optional=*/true, "True if the entry was synthesised from mapOutputs alone (no CWalletTx), i.e. surfaced by the BLSCT output-storage path."},
                                                                                                             },
                                                                                                             TransactionDescriptionString(/*txid_optional=*/true)),
                                                                                 {
                                                                                     {RPCResult::Type::BOOL, "abandoned", "'true' if the transaction has been abandoned (inputs are respendable)."},
                                                                                 })},
                                          }},
        RPCExamples{"\nList the most recent 10 transactions in the systems\n" + HelpExampleCli("listtransactions", "") + "\nList transactions 100 to 120\n" + HelpExampleCli("listtransactions", "\"*\" 20 100") + "\nAs a JSON-RPC call\n" + HelpExampleRpc("listtransactions", "\"*\", 20, 100")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            std::optional<std::string> filter_label;
            if (!request.params[0].isNull() && request.params[0].get_str() != "*") {
                filter_label.emplace(LabelFromValue(request.params[0]));
                if (filter_label.value().empty()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Label argument must be a valid label name or \"*\".");
                }
            }
            int nCount = 10;
            if (!request.params[1].isNull())
                nCount = request.params[1].getInt<int>();
            int nFrom = 0;
            if (!request.params[2].isNull())
                nFrom = request.params[2].getInt<int>();
            isminefilter filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT;

            if (ParseIncludeWatchonly(request.params[3], *pwallet)) {
                filter |= ISMINE_WATCH_ONLY;
            }

            if (nCount < 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
            if (nFrom < 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");

            // Under WALLET_FLAG_BLSCT_OUTPUT_STORAGE the received BLSCT outputs
            // (including staking rewards) live only in mapOutputs; we merge them
            // with the CWalletTx stream and sort by shared nOrderPos counter.
            std::vector<std::pair<int64_t, UniValue>> entries;
            {
                LOCK(pwallet->cs_wallet);

                // The result is the newest-first stable order of every entry
                // of every wallet tx (in wtxOrdered order) and then every
                // output-storage record, sliced to [nFrom, nFrom+nCount).
                // Building an entry costs ownership and destination checks,
                // so sort the sources by their ordering key first and build
                // entries newest first only until the slice is full. Entries
                // of one source share its key, so the stable order of the
                // sources yields the same entry order as sorting all entries.
                struct Source {
                    int64_t key;
                    const CWalletTx* wtx;
                    const std::pair<const COutPoint, CWalletOutput>* output;
                };
                std::vector<Source> sources;
                sources.reserve(pwallet->wtxOrdered.size());
                for (const auto& [order_pos, pwtx] : pwallet->wtxOrdered) {
                    sources.push_back({OrderingKey(pwtx->nOrderPos, pwtx->nTimeReceived), pwtx, nullptr});
                }
                ForEachListedOutputRecord(*pwallet, [&](const auto& entry) {
                    sources.push_back({OrderingKey(entry.second.nOrderPos, entry.second.nTimeReceived), nullptr, &entry});
                });
                std::stable_sort(sources.begin(), sources.end(),
                                 [](const Source& a, const Source& b) { return a.key > b.key; });

                // nMinDepth=0 so mempool receives appear alongside mempool
                // sends. The send side of ListTransactions is ungated, so
                // keeping this at 1 emitted the "-amount" row immediately but
                // hid the matching "receive"/"stake" rows until confirmation,
                // giving the appearance that a just-broadcast stake-lock tx
                // had lost coins. Matches Bitcoin Core's classic behaviour
                // where listtransactions shows mempool txs in full.
                const std::set<uint256> spent_by_txids{
                    pwallet->IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE) ? OutputSpentByTxids(*pwallet) : std::set<uint256>{}
                };
                const size_t needed = size_t(nFrom) + size_t(nCount);
                for (const Source& source : sources) {
                    if (entries.size() >= needed) break;
                    if (source.wtx) {
                        ListTransactionsOrdered(*pwallet, *source.wtx, 0, 100000000, true, entries, filter, filter_label);
                    } else {
                        ListOutputTransaction(*pwallet, source.output->first, source.output->second,
                                              0, 100000000, entries, filter, filter_label, spent_by_txids);
                    }
                }
            }

            if (nFrom > (int)entries.size())
                nFrom = entries.size();
            // Clamp nCount to the entries remaining after nFrom so the slice
            // bounds below never overflow int (nFrom and nCount are
            // attacker-controlled ints).
            nCount = std::min(nCount, (int)entries.size() - nFrom);

            UniValue result{UniValue::VARR};
            // Slice [nFrom, nFrom+nCount) from the newest-first sequence, emit oldest-to-newest.
            for (int i = nFrom + nCount - 1; i >= nFrom; --i) {
                result.push_back(std::move(entries[i].second));
            }
            return result;
        },
    };
}

RPCHelpMan listpendingtransactions()
{
    return RPCHelpMan{
        "listpendingtransactions",
        "\nIf a label name is provided, this will return only incoming transactions paying to addresses with the specified label.\n"
        "\nReturns up to 'count' unconfirmed transactions skipping the first 'from' transactions.\n",
        {
            {"label|dummy", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "If set, should be a valid label name to return only incoming transactions\n"
                                                                          "with the specified label, or \"*\" to disable filtering and return all transactions."},
            {"count", RPCArg::Type::NUM, RPCArg::Default{10}, "The number of transactions to return"},
            {"skip", RPCArg::Type::NUM, RPCArg::Default{0}, "The number of transactions to skip"},
            {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Include transactions to watch-only addresses (see 'importaddress' and 'importblsctdestination')"},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "", {
                                              {RPCResult::Type::OBJ, "", "", Cat(Cat<std::vector<RPCResult>>({
                                                                                                                 {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction."},
                                                                                                                 {RPCResult::Type::STR, "address", /*optional=*/true, "The Navio address of the transaction (not returned if the output does not have an address, e.g. OP_RETURN null data)."},
                                                                                                                 {RPCResult::Type::STR, "category", "The transaction category.\n"
                                                                                                                                                    "\"send\"                  Transactions sent.\n"
                                                                                                                                                    "\"receive\"               Non-coinbase transactions received.\n"
                                                                                                                                                    "\"generate\"              Coinbase transactions received with more than 100 confirmations.\n"
                                                                                                                                                    "\"immature\"              Coinbase transactions received with 100 or fewer confirmations.\n"
                                                                                                                                                    "\"orphan\"                Orphaned coinbase transactions received.\n"
                                                                                                                                                    "\"stake\"                 BLSCT output locked into a staked commitment (still ours, earmarked for staking)."},
                                                                                                                 {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and is positive\n"
                                                                                                                                                                                            "for all other categories"},
                                                                                                                 {RPCResult::Type::STR, "label", /*optional=*/true, "A comment for the address/transaction, if any"},
                                                                                                                 {RPCResult::Type::NUM, "vout", /*optional=*/true, "the vout value"},
                                                                                                                 {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the\n"
                                                                                                                                                                                                                       "'send' category of transactions."},
                                                                                                                 {RPCResult::Type::STR, "memo", /*optional=*/true, "BLSCT output memo recovered from the range proof, if any."},
                                                                                                                 {RPCResult::Type::STR_HEX, "outid", /*optional=*/true, "BLSCT output id: the hash naming this output, preserved across range-proof stripping. It is not a transaction id;\n"
                                "gettxfromoutputhash or getoutputinfo find the transaction holding the output. Only present for output-storage entries."},
                                                                                                                 {RPCResult::Type::BOOL, "output_storage", /*optional=*/true, "True if the entry was synthesised from mapOutputs alone (no CWalletTx)."},
                                                                                                             },
                                                                                                             TransactionDescriptionString(/*txid_optional=*/true)),
                                                                                 {
                                                                                     {RPCResult::Type::BOOL, "abandoned", "'true' if the transaction has been abandoned (inputs are respendable)."},
                                                                                 })},
                                          }},
        RPCExamples{"\nList the most recent 10 transactions in the systems\n" + HelpExampleCli("listpendingtransactions", "") + "\nList transactions 100 to 120\n" + HelpExampleCli("listpendingtransactions", "\"*\" 20 100") + "\nAs a JSON-RPC call\n" + HelpExampleRpc("listpendingtransactions", "\"*\", 20, 100")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            std::optional<std::string> filter_label;
            if (!request.params[0].isNull() && request.params[0].get_str() != "*") {
                filter_label.emplace(LabelFromValue(request.params[0]));
                if (filter_label.value().empty()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Label argument must be a valid label name or \"*\".");
                }
            }
            int nCount = 10;
            if (!request.params[1].isNull())
                nCount = request.params[1].getInt<int>();
            int nFrom = 0;
            if (!request.params[2].isNull())
                nFrom = request.params[2].getInt<int>();
            isminefilter filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT;

            if (ParseIncludeWatchonly(request.params[3], *pwallet)) {
                filter |= ISMINE_WATCH_ONLY;
            }

            if (nCount < 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
            if (nFrom < 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");

            // Pending view: confirmed txs are filtered out via depth<=0. Merge the
            // wtxOrdered stream with mapOutputs (output-storage wallets) by the
            // shared nOrderPos counter.
            std::vector<std::pair<int64_t, UniValue>> entries;
            {
                LOCK(pwallet->cs_wallet);

                for (const auto& [order_pos, pwtx] : pwallet->wtxOrdered) {
                    ListTransactionsOrdered(*pwallet, *pwtx, -100000000, 0, true, entries, filter, filter_label);
                }
                ListMapOutputTransactions(*pwallet, -100000000, 0, entries, filter, filter_label);
            }

            std::stable_sort(entries.begin(), entries.end(),
                             [](const auto& a, const auto& b) { return a.first > b.first; });

            if (nFrom > (int)entries.size())
                nFrom = entries.size();
            // Clamp nCount to the entries remaining after nFrom so the slice
            // bounds below never overflow int (nFrom and nCount are
            // attacker-controlled ints).
            nCount = std::min(nCount, (int)entries.size() - nFrom);

            UniValue result{UniValue::VARR};
            for (int i = nFrom + nCount - 1; i >= nFrom; --i) {
                result.push_back(std::move(entries[i].second));
            }
            return result;
        },
    };
}

RPCHelpMan listsinceblock()
{
    return RPCHelpMan{"listsinceblock",
                "\nGet all transactions in blocks since block [blockhash], or all transactions if omitted.\n"
                "If \"blockhash\" is no longer a part of the main chain, transactions from the fork point onward are included.\n"
                "Additionally, if include_removed is set, transactions affecting the wallet which were removed are returned in the \"removed\" array.\n",
                {
                    {"blockhash", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "If set, the block hash to list transactions since, otherwise list all transactions."},
                    {"target_confirmations", RPCArg::Type::NUM, RPCArg::Default{1}, "Return the nth block hash from the main chain. e.g. 1 would mean the best block hash. Note: this is not used as a filter, but only affects [lastblock] in the return value"},
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Include transactions to watch-only addresses (see 'importaddress' and 'importblsctdestination')"},
                    {"include_removed", RPCArg::Type::BOOL, RPCArg::Default{true}, "Show transactions that were removed due to a reorg in the \"removed\" array\n"
                                                                       "(not guaranteed to work on pruned nodes)"},
                    {"include_change", RPCArg::Type::BOOL, RPCArg::Default{false}, "Also add entries for change outputs.\n"},
                    {"label", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Return only incoming transactions paying to addresses with the specified label.\n"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::ARR, "transactions", "",
                        {
                            {RPCResult::Type::OBJ, "", "", Cat(Cat<std::vector<RPCResult>>(
                            {
                                {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction."},
                                {RPCResult::Type::STR, "address",  /*optional=*/true, "The Navio address of the transaction (not returned if the output does not have an address, e.g. OP_RETURN null data)."},
                                {RPCResult::Type::STR, "category", "The transaction category.\n"
                                    "\"send\"                  Transactions sent.\n"
                                    "\"receive\"               Non-coinbase transactions received.\n"
                                    "\"generate\"              Coinbase transactions received with more than 100 confirmations.\n"
                                    "\"immature\"              Coinbase transactions received with 100 or fewer confirmations.\n"
                                    "\"orphan\"                Orphaned coinbase transactions received.\n"
                                                                                                                                                    "\"stake\"                 BLSCT output locked into a staked commitment (still ours, earmarked for staking)."},
                                {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and is positive\n"
                                    "for all other categories"},
                                {RPCResult::Type::NUM, "vout", /*optional=*/true, "the vout value (omitted for BLSCT output-storage entries)"},
                                {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the\n"
                                     "'send' category of transactions."},
                                {RPCResult::Type::STR, "memo", /*optional=*/true, "BLSCT output memo recovered from the range proof, if any."},
                                {RPCResult::Type::STR_HEX, "outid", /*optional=*/true, "BLSCT output id: the hash naming this output, preserved across range-proof stripping. It is not a transaction id;\n"
                                "gettxfromoutputhash or getoutputinfo find the transaction holding the output. Only present for output-storage entries."},
                                {RPCResult::Type::BOOL, "output_storage", /*optional=*/true, "True if surfaced from mapOutputs without an underlying CWalletTx."},
                            },
                            TransactionDescriptionString(/*txid_optional=*/true)),
                            {
                                {RPCResult::Type::BOOL, "abandoned", "'true' if the transaction has been abandoned (inputs are respendable)."},
                                {RPCResult::Type::STR, "label", /*optional=*/true, "A comment for the address/transaction, if any"},
                            })},
                        }},
                        {RPCResult::Type::ARR, "removed", /*optional=*/true, "<structure is the same as \"transactions\" above, only present if include_removed=true>\n"
                            "Note: transactions that were re-added in the active chain will appear as-is in this array, and may thus have a positive confirmation count."
                        , {{RPCResult::Type::ELISION, "", ""},}},
                        {RPCResult::Type::STR_HEX, "lastblock", "The hash of the block (target_confirmations-1) from the best block on the main chain, or the genesis hash if the referenced block does not exist yet. This is typically used to feed back into listsinceblock the next time you call it. So you would generally use a target_confirmations of say 6, so you will be continually re-notified of transactions until they've reached 6 confirmations plus any new ones"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listsinceblock", "")
            + HelpExampleCli("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\" 6")
            + HelpExampleRpc("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\", 6")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    const CWallet& wallet = *pwallet;
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    LOCK(wallet.cs_wallet);

    std::optional<int> height;    // Height of the specified block or the common ancestor, if the block provided was in a deactivated chain.
    std::optional<int> altheight; // Height of the specified block, even if it's in a deactivated chain.
    int target_confirms = 1;
    isminefilter filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT;

    uint256 blockId;
    if (!request.params[0].isNull() && !request.params[0].get_str().empty()) {
        blockId = ParseHashV(request.params[0], "blockhash");
        height = int{};
        altheight = int{};
        if (!wallet.chain().findCommonAncestor(blockId, wallet.GetLastBlockHash(), /*ancestor_out=*/FoundBlock().height(*height), /*block1_out=*/FoundBlock().height(*altheight))) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
    }

    if (!request.params[1].isNull()) {
        target_confirms = request.params[1].getInt<int>();

        if (target_confirms < 1) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");
        }
    }

    if (ParseIncludeWatchonly(request.params[2], wallet)) {
        filter |= ISMINE_WATCH_ONLY;
    }

    bool include_removed = (request.params[3].isNull() || request.params[3].get_bool());
    bool include_change = (!request.params[4].isNull() && request.params[4].get_bool());

    // Only set it if 'label' was provided.
    std::optional<std::string> filter_label;
    if (!request.params[5].isNull()) filter_label.emplace(LabelFromValue(request.params[5]));

    int depth = height ? wallet.GetLastBlockHeight() + 1 - *height : -1;

    UniValue transactions(UniValue::VARR);

    for (const std::pair<const uint256, CWalletTx>& pairWtx : wallet.mapWallet) {
        const CWalletTx& tx = pairWtx.second;

        if (depth == -1 || abs(wallet.GetTxDepthInMainChain(tx)) < depth) {
            ListTransactions(wallet, tx, 0, 100000000, true, transactions, filter, filter_label, include_change);
        }
    }

    // Output-storage wallets: receive-side entries (staking, external receives)
    // live in mapOutputs without a CWalletTx. Include them alongside mapWallet.
    const std::set<uint256> spent_by_txids{
        wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE) ? OutputSpentByTxids(wallet) : std::set<uint256>{}
    };
    if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
        std::vector<std::pair<int64_t, UniValue>> out_entries;
        for (const auto& entry : wallet.mapOutputs) {
            const COutPoint& outpoint = entry.first;
            const CWalletOutput& wout = entry.second;
            if (wallet.GetWalletTxFromOutpoint(outpoint) != nullptr) continue;
            if (depth != -1 && abs(wallet.GetOutputDepthInMainChain(wout)) >= depth) continue;
            ListOutputTransaction(wallet, outpoint, wout, -100000000, 100000000, out_entries, filter, filter_label, spent_by_txids);
        }
        for (auto& [_, e] : out_entries) transactions.push_back(std::move(e));
    }

    // when a reorg'd block is requested, we also list any relevant transactions
    // in the blocks of the chain that was detached
    UniValue removed(UniValue::VARR);
    while (include_removed && altheight && *altheight > *height) {
        CBlock block;
        if (!wallet.chain().findBlock(blockId, FoundBlock().data(block)) || block.IsNull()) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Can't read block from disk");
        }
        for (const CTransactionRef& tx : block.vtx) {
            auto it = wallet.mapWallet.find(tx->GetHash());
            if (it != wallet.mapWallet.end()) {
                // We want all transactions regardless of confirmation count to appear here,
                // even negative confirmation ones, hence the big negative.
                ListTransactions(wallet, it->second, -100000000, 100000000, true, removed, filter, filter_label, include_change);
            }
            if (wallet.IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
                // Also emit mapOutputs-only entries whose outpoint belongs to this detached tx.
                std::vector<std::pair<int64_t, UniValue>> out_entries;
                for (uint32_t n = 0; n < tx->vout.size(); ++n) {
                    COutPoint op{tx->vout[n].GetHash()};
                    auto mit = wallet.mapOutputs.find(op);
                    if (mit == wallet.mapOutputs.end()) continue;
                    if (wallet.GetWalletTxFromOutpoint(op) != nullptr) continue;
                    ListOutputTransaction(wallet, op, mit->second, -100000000, 100000000, out_entries, filter, filter_label, spent_by_txids);
                }
                // These come from a block read, so name the detached
                // transaction even when the row does not record it.
                for (auto& [_, e] : out_entries) {
                    e.pushKV("txid", tx->GetHash().GetHex());
                    removed.push_back(std::move(e));
                }
            }
        }
        blockId = block.hashPrevBlock;
        --*altheight;
    }

    uint256 lastblock;
    target_confirms = std::min(target_confirms, wallet.GetLastBlockHeight() + 1);
    CHECK_NONFATAL(wallet.chain().findAncestorByHeight(wallet.GetLastBlockHash(), wallet.GetLastBlockHeight() + 1 - target_confirms, FoundBlock().hash(lastblock)));

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("transactions", transactions);
    if (include_removed) ret.pushKV("removed", removed);
    ret.pushKV("lastblock", lastblock.GetHex());

    return ret;
},
    };
}

RPCHelpMan gettransaction()
{
    return RPCHelpMan{"gettransaction",
                "\nGet detailed information about in-wallet transaction <txid>\n",
                {
                    {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction id"},
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"},
                            "Whether to include watch-only addresses in balance calculation and details[]"},
                    {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false},
                            "Whether to include a `decoded` field containing the decoded transaction (equivalent to RPC decoderawtransaction)"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "", Cat(Cat<std::vector<RPCResult>>(
                    {
                        {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT},
                        {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the\n"
                                     "'send' category of transactions."},
                        {RPCResult::Type::BOOL, "output_storage", /*optional=*/true, "True if the tx is known only via mapOutputs (no CWalletTx). In this case hex/decoded are omitted."},
                    },
                    TransactionDescriptionString()),
                    {
                        {RPCResult::Type::ARR, "details", "",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::BOOL, "involvesWatchonly", /*optional=*/true, "Only returns true if imported addresses were involved in transaction."},
                                {RPCResult::Type::STR, "address", /*optional=*/true, "The Navio address involved in the transaction."},
                                {RPCResult::Type::STR, "category", "The transaction category.\n"
                                    "\"send\"                  Transactions sent.\n"
                                    "\"receive\"               Non-coinbase transactions received.\n"
                                    "\"generate\"              Coinbase transactions received with more than 100 confirmations.\n"
                                    "\"immature\"              Coinbase transactions received with 100 or fewer confirmations.\n"
                                    "\"orphan\"                Orphaned coinbase transactions received.\n"
                                                                                                                                                    "\"stake\"                 BLSCT output locked into a staked commitment (still ours, earmarked for staking)."},
                                {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT},
                                {RPCResult::Type::STR, "label", /*optional=*/true, "A comment for the address/transaction, if any"},
                                {RPCResult::Type::NUM, "vout", /*optional=*/true, "the vout value (omitted for BLSCT output-storage entries, which are keyed by outid)"},
                                {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
                                    "'send' category of transactions."},
                                {RPCResult::Type::BOOL, "fee_may_include_other_senders", /*optional=*/true, FEE_MAY_INCLUDE_OTHER_SENDERS_DOC},
                                {RPCResult::Type::STR, "memo", /*optional=*/true, "BLSCT output memo recovered from the range proof, if any."},
                                {RPCResult::Type::STR_HEX, "outid", /*optional=*/true, "BLSCT output id: the hash naming this output, preserved across range-proof stripping. It is not a transaction id;\n"
                                "gettxfromoutputhash or getoutputinfo find the transaction holding the output. Only present for output-storage entries."},
                                {RPCResult::Type::BOOL, "output_storage", /*optional=*/true, "True if surfaced from mapOutputs without an underlying CWalletTx."},
                                {RPCResult::Type::BOOL, "abandoned", "'true' if the transaction has been abandoned (inputs are respendable)."},
                                {RPCResult::Type::ARR, "parent_descs", /*optional=*/true, "Only if 'category' is 'received'. List of parent descriptors for the scriptPubKey of this coin.", {
                                    {RPCResult::Type::STR, "desc", "The descriptor string."},
                                }},
                            }},
                        }},
                        {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "Raw data for transaction. Omitted for output-storage entries (range proof stripped; full tx not retained)."},
                        {RPCResult::Type::OBJ, "decoded", /*optional=*/true, "The decoded transaction (only present when `verbose` is passed)",
                        {
                            {RPCResult::Type::ELISION, "", "Equivalent to the RPC decoderawtransaction method, or the RPC getrawtransaction method when `verbose` is passed."},
                        }},
                        RESULT_LAST_PROCESSED_BLOCK,
                    })
                },
                RPCExamples{
                    HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" true")
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" false true")
            + HelpExampleRpc("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    uint256 hash(ParseHashV(request.params[0], "txid"));

    isminefilter filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT | ISMINE_STAKED_COMMITMENT_BLSCT;

    if (ParseIncludeWatchonly(request.params[1], *pwallet)) {
        filter |= ISMINE_WATCH_ONLY;
    }

    bool verbose = request.params[2].isNull() ? false : request.params[2].get_bool();

    UniValue entry(UniValue::VOBJ);
    auto it = pwallet->mapWallet.find(hash);
    if (it != pwallet->mapWallet.end()) {
        const CWalletTx& wtx = it->second;

        CAmount nCredit = CachedTxGetCredit(*pwallet, wtx, filter);
        CAmount nDebit = CachedTxGetDebit(*pwallet, wtx, filter);
        CAmount nNet = nCredit - nDebit;
        CAmount nFee = 0;
        bool fee_may_include_other_senders{false};
        if (CachedTxIsFromMe(*pwallet, wtx, filter)) {
            if (wtx.tx->IsBLSCT()) {
                // Range-proofed outputs carry nValue 0, so GetValueOut() is
                // only the fee output and inputs-minus-outputs would count the
                // payment and change as fee. Take the fee the same way the
                // details entries do, including the cover-candidate rule.
                std::list<COutputEntry> received, sent;
                CAmount blsct_fee;
                CachedTxGetAmounts(*pwallet, wtx, received, sent, blsct_fee, filter, /*include_change=*/false);
                nFee = -blsct_fee;
                // The rule the send entries follow (see ListTransactions).
                fee_may_include_other_senders = !sent.empty() && TxFeeMayIncludeOtherSenders(*pwallet, wtx);
            } else {
                nFee = wtx.tx->GetValueOut() - nDebit;
            }
        }

        entry.pushKV("amount", ValueFromAmount(nNet - nFee));
        if (CachedTxIsFromMe(*pwallet, wtx, filter))
            entry.pushKV("fee", ValueFromAmount(nFee));
        if (fee_may_include_other_senders) entry.pushKV("fee_may_include_other_senders", true);

        WalletTxToJSON(*pwallet, wtx, entry);

        UniValue details(UniValue::VARR);
        ListTransactions(*pwallet, wtx, 0, 100000000, false, details, filter, /*filter_label=*/std::nullopt);
        entry.pushKV("details", details);

        entry.pushKV("hex", EncodeHexTx(*wtx.tx));

        if (verbose) {
            UniValue decoded(UniValue::VOBJ);
            TxToUniv(*wtx.tx, /*block_hash=*/uint256(), /*entry=*/decoded, /*include_hex=*/false);
            entry.pushKV("decoded", decoded);
        }
    } else {
        // Output-storage fallback: the tx may exist only as mapOutputs entries
        // (BLSCT receive / staking reward that never became a CWalletTx).
        std::vector<std::pair<COutPoint, const CWalletOutput*>> matched;
        const std::set<uint256> spent_by_txids{
            pwallet->IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE) ? OutputSpentByTxids(*pwallet) : std::set<uint256>{}
        };
        // Whether a lookup by the row's transaction returns it. An output a
        // CWalletTx holds is reported through that CWalletTx, such as the
        // change of a send the staker merged into a block transaction, which
        // is not a receive. The rest follows the listings, which leave out
        // stored change outputs and cover returns.
        const auto received_by_tx = [&](const COutPoint& op, const CWalletOutput& wout) EXCLUSIVE_LOCKS_REQUIRED(pwallet->cs_wallet) {
            return pwallet->GetWalletTxFromOutpoint(op) == nullptr &&
                   !StoredOutputIsChange(*pwallet, wout, spent_by_txids) && !wout.fCoverReturn;
        };
        if (pwallet->IsWalletFlagSet(WALLET_FLAG_BLSCT_OUTPUT_STORAGE)) {
            for (const auto& [op, wout] : pwallet->mapOutputs) {
                // The hash may name one output, as before m_txid was recorded.
                if (op.hash.ToUint256() == hash) {
                    matched.emplace_back(op, &wout);
                    continue;
                }
                // Or the transaction carrying the outputs. A null m_txid is
                // a row that records none, not a transaction to look up.
                if (wout.m_txid.IsNull() || wout.m_txid != hash) continue;
                if (received_by_tx(op, wout)) matched.emplace_back(op, &wout);
            }
        }
        if (matched.empty()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
        }

        CAmount total = 0;
        std::optional<TxStateConfirmed> any_conf;
        int64_t min_time = std::numeric_limits<int64_t>::max();
        for (const auto& [op, pw] : matched) {
            total += OutputGetCredit(*pwallet, *pw, filter, TokenId());
            if (auto* conf = pw->state<TxStateConfirmed>()) {
                if (!any_conf) any_conf = *conf;
            }
            if (pw->nTimeReceived != 0 && (int64_t)pw->nTimeReceived < min_time) {
                min_time = pw->nTimeReceived;
            }
        }
        if (min_time == std::numeric_limits<int64_t>::max()) min_time = 0;

        entry.pushKV("amount", ValueFromAmount(total));
        // No raw tx retained under output-storage; omit fee/hex/decoded.
        entry.pushKV("output_storage", true);

        // Confirmation info from any confirmed output (all matched outputs
        // share a block under normal operation).
        int confirms = matched.front().second->state<TxStateConfirmed>()
            ? pwallet->GetOutputDepthInMainChain(*matched.front().second)
            : 0;
        entry.pushKV("confirmations", confirms);
        if (any_conf) {
            entry.pushKV("blockhash", any_conf->confirmed_block_hash.GetHex());
            entry.pushKV("blockheight", any_conf->confirmed_block_height);
            entry.pushKV("blockindex", any_conf->position_in_block);
            int64_t block_time;
            if (pwallet->chain().findBlock(any_conf->confirmed_block_hash, FoundBlock().time(block_time))) {
                entry.pushKV("blocktime", block_time);
            }
        }
        // Name the transaction the matched rows share when a lookup by it
        // returns them, also for a lookup by outid; otherwise echo the hash
        // asked for (an outid: of our change in a merged send, say, or of a
        // row whose transaction is not recorded).
        uint256 shared_txid{matched.front().second->m_txid};
        const bool in_wallet{pwallet->mapWallet.contains(shared_txid)};
        for (const auto& [op, pw] : matched) {
            if (pw->m_txid != shared_txid || (!in_wallet && !received_by_tx(op, *pw))) shared_txid.SetNull();
        }
        entry.pushKV("txid", (shared_txid.IsNull() ? hash : shared_txid).GetHex());
        entry.pushKV("walletconflicts", UniValue(UniValue::VARR));
        entry.pushKV("time", min_time);
        entry.pushKV("timereceived", min_time);
        entry.pushKV("bip125-replaceable", "unknown");

        UniValue details(UniValue::VARR);
        std::vector<std::pair<int64_t, UniValue>> det_entries;
        for (const auto& [op, pw] : matched) {
            ListOutputTransaction(*pwallet, op, *pw, -100000000, 100000000,
                                  det_entries, filter, /*filter_label=*/std::nullopt,
                                  spent_by_txids,
                                  /*include_staking=*/true, /*fLong=*/false);
        }
        for (auto& [_, e] : det_entries) details.push_back(std::move(e));
        entry.pushKV("details", details);
    }

    AppendLastProcessedBlock(entry, *pwallet);
    return entry;
},
    };
}

RPCHelpMan abandontransaction()
{
    return RPCHelpMan{"abandontransaction",
                "\nMark in-wallet transaction <txid> as abandoned\n"
                "This will mark this transaction and all its in-wallet descendants as abandoned which will allow\n"
                "for their inputs to be respent.  It can be used to replace \"stuck\" or evicted transactions.\n"
                "It only works on transactions which are not included in a block and are not currently in the mempool.\n"
                "It has no effect on transactions which are already abandoned.\n",
                {
                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleRpc("abandontransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    uint256 hash(ParseHashV(request.params[0], "txid"));

    if (!pwallet->mapWallet.contains(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    if (!pwallet->AbandonTransaction(hash)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not eligible for abandonment");
    }

    return UniValue::VNULL;
},
    };
}

RPCHelpMan rescanblockchain()
{
    return RPCHelpMan{"rescanblockchain",
                "\nRescan the local blockchain for wallet related transactions.\n"
                "Note: Use \"getwalletinfo\" to query the scanning progress.\n"
                "The rescan is significantly faster when used on a descriptor wallet\n"
                "and block filters are available (using startup option \"-blockfilterindex=1\").\n"
                "A BLSCT wallet always scans every block: block filters don't index its outputs.\n",
                {
                    {"start_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"the wallet birth time when known, else 0"}, "block height where the rescan should start"},
                    {"stop_height", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "the last block height that should be scanned. If none is provided it will rescan up to the tip at return time of this call."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "start_height", "The block height where the rescan started (the requested height or 0)"},
                        {RPCResult::Type::NUM, "stop_height", "The height of the last rescanned block. May be null in rare cases if there was a reorg and the call didn't scan any blocks because they were already scanned in the background."},
                    }
                },
                RPCExamples{
                    HelpExampleCli("rescanblockchain", "100000 120000")
            + HelpExampleRpc("rescanblockchain", "100000, 120000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;
    CWallet& wallet{*pwallet};

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    WalletRescanReserver reserver(*pwallet);
    if (!reserver.reserve(/*with_passphrase=*/true)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
    }

    // A rescan's start height defaults to the wallet's birthday, so a
    // restore only scans blocks that could contain its history. Read the
    // persisted wallet-birthday record rather than m_birth_time: the record
    // is only written when the creation time is genuinely known (fresh
    // creation, birthday-mnemonic restore), while m_birth_time can carry a
    // fresh-wallet stamp that setblsctseed never lowers — which would make
    // this default skip the imported seed's whole history. When no record
    // exists (e.g. a plain 24-word restore) scan from genesis as before.
    int start_height = 0;
    if (request.params[0].isNull()) {
        std::optional<int64_t> birthday;
        if (const auto* km = pwallet->GetBLSCTKeyMan(); km != nullptr) {
            birthday = km->GetWalletBirthday();
        }
        if (birthday) {
            // grace for block-time variance, as AttachChain does
            pwallet->chain().findFirstBlockWithTimeAndHeight(*birthday - TIMESTAMP_WINDOW, 0, FoundBlock().height(start_height));
        }
    }
    std::optional<int> stop_height;
    uint256 start_block;

    LOCK(pwallet->m_relock_mutex);
    {
        LOCK(pwallet->cs_wallet);
        EnsureWalletIsUnlocked(*pwallet);
        int tip_height = pwallet->GetLastBlockHeight();

        if (!request.params[0].isNull()) {
            start_height = request.params[0].getInt<int>();
            if (start_height < 0 || start_height > tip_height) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid start_height");
            }
        }

        if (!request.params[1].isNull()) {
            stop_height = request.params[1].getInt<int>();
            if (*stop_height < 0 || *stop_height > tip_height) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid stop_height");
            } else if (*stop_height < start_height) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "stop_height must be greater than start_height");
            }
        }

        // We can't rescan beyond non-pruned blocks, stop and throw an error
        if (!pwallet->chain().hasBlocks(pwallet->GetLastBlockHash(), start_height, stop_height)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height.");
        }

        CHECK_NONFATAL(pwallet->chain().findAncestorByHeight(pwallet->GetLastBlockHash(), start_height, FoundBlock().hash(start_block)));
    }

    CWallet::ScanResult result =
        pwallet->ScanForWalletTransactions(start_block, start_height, stop_height, reserver, /*fUpdate=*/true, /*save_progress=*/false);
    switch (result.status) {
    case CWallet::ScanResult::SUCCESS:
        break;
    case CWallet::ScanResult::FAILURE:
        throw JSONRPCError(RPC_MISC_ERROR, "Rescan failed. Potentially corrupted data files.");
    case CWallet::ScanResult::USER_ABORT:
        throw JSONRPCError(RPC_MISC_ERROR, "Rescan aborted.");
        // no default case, so the compiler can warn about missing cases
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("start_height", start_height);
    response.pushKV("stop_height", result.last_scanned_height ? *result.last_scanned_height : UniValue());
    return response;
},
    };
}

RPCHelpMan abortrescan()
{
    return RPCHelpMan{"abortrescan",
                "\nStops current wallet rescan triggered by an RPC call, e.g. by an importprivkey call.\n"
                "Note: Use \"getwalletinfo\" to query the scanning progress.\n",
                {},
                RPCResult{RPCResult::Type::BOOL, "", "Whether the abort was successful"},
                RPCExamples{
            "\nImport a private key\n"
            + HelpExampleCli("importprivkey", "\"mykey\"") +
            "\nAbort the running wallet rescan\n"
            + HelpExampleCli("abortrescan", "") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("abortrescan", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    if (!pwallet->IsScanning() || pwallet->IsAbortingRescan()) return false;
    pwallet->AbortRescan();
    return true;
},
    };
}
} // namespace wallet
