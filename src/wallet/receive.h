// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_RECEIVE_H
#define BITCOIN_WALLET_RECEIVE_H

#include <consensus/amount.h>
#include <wallet/transaction.h>
#include <wallet/types.h>
#include <wallet/wallet.h>

#include <set>
#include <utility>
#include <vector>

namespace wallet {
isminetype InputIsMine(const CWallet& wallet, const CTxIn& txin) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

/** Returns whether all of the inputs match the filter */
bool AllInputsMine(const CWallet& wallet, const CTransaction& tx, const isminefilter& filter);

CAmount OutputGetCredit(const CWallet& wallet, const CTxOut& txout, const isminefilter& filter, const TokenId& token_id = TokenId());
CAmount OutputGetCredit(const CWallet& wallet, const CWalletOutput& wout, const isminefilter& filter, const TokenId& token_id, bool fIgnoreImmature = true);
CAmount TxGetCredit(const CWallet& wallet, const CTransaction& tx, const isminefilter& filter, const TokenId& token_id = TokenId());

bool ScriptIsChange(const CWallet& wallet, const CScript& script) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
bool OutputIsChange(const CWallet& wallet, const CTxOut& txout, const TokenId& token_id = TokenId()) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
/**
 * Transaction ids recorded as spending an output in wallet.mapOutputs, where
 * no CWalletTx of ours explains that spend (see
 * CWallet::IsSpendExplainedByWalletTx()).
 *
 * A send of ours is skipped even when it was merged into a block transaction:
 * its change is covered by its CWalletTx, while other outputs of the block
 * transaction may be payments from others. An id is still returned if any
 * other coin it spent is not explained.
 */
std::set<uint256> OutputSpentByTxids(const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
/**
 * Whether a stored mapOutputs row is change that should be hidden from
 * received listings.
 *
 * Output storage strips BLSCT range proofs, so OutputIsChange() (which gates
 * on HasBLSCTRangeProof()) returns false for stripped rows. Checking the
 * change subaddress unconditionally would hide genuine payments to
 * getrawchangeaddress and post-funding rescan change whose spend is unknown,
 * breaking the history-to-balance invariant. Treat a BLSCT mapOutputs row on
 * the change subaddress as change only when its transaction (m_txid) also
 * spent a coin of ours that we did not spend ourselves (present in
 * `spent_by_txids`, built by OutputSpentByTxids()).
 *
 * Known limit: when a send by another copy of this wallet and a third-party
 * payment to the shared change address are merged into the same block
 * transaction, the two cannot be told apart and both are hidden.
 */
bool StoredOutputIsChange(const CWallet& wallet, const CWalletOutput& wout, const std::set<uint256>& spent_by_txids) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
CAmount OutputGetChange(const CWallet& wallet, const CTxOut& txout, const TokenId& token_id = TokenId()) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
CAmount TxGetChange(const CWallet& wallet, const CTransaction& tx, const TokenId& token_id = TokenId());

CAmount CachedTxGetCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id = TokenId())
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
//! filter decides which addresses will count towards the debit
CAmount CachedTxGetDebit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id = TokenId());
CAmount CachedTxGetChange(const CWallet& wallet, const CWalletTx& wtx, const TokenId& token_id = TokenId());
CAmount CachedTxGetImmatureCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter, const TokenId& token_id = TokenId())
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
CAmount OutputGetImmatureCredit(const CWallet& wallet, const CWalletOutput& wout, const isminefilter& filter, const TokenId& token_id = TokenId()) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
CAmount CachedTxGetAvailableCredit(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter = ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, const TokenId& token_id = TokenId())
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
struct COutputEntry
{
    CTxDestination destination;
    CAmount amount;
    int vout;
    std::string memo;   //!< BLSCT recovery message (empty for non-BLSCT outputs)
};
void CachedTxGetAmounts(const CWallet& wallet, const CWalletTx& wtx,
                        std::list<COutputEntry>& listReceived,
                        std::list<COutputEntry>& listSent,
                        CAmount& nFee, const isminefilter& filter,
                        bool include_change, const TokenId& token_id = TokenId());
/**
 * Whether the fee CachedTxGetAmounts() reports for the BLSCT tx `wtx` may
 * include fees other wallets paid: the tx spends inputs that are not ours,
 * and the wallet neither built it nor knows its own share of the fee
 * (CWalletTx::m_own_fee). Such a tx is a block tx a staker merged several
 * senders' transactions into, or an aggregate with other wallets' halves,
 * learned by syncing or rescanning. Its single fee output cannot be split.
 */
bool TxFeeMayIncludeOtherSenders(const CWallet& wallet, const CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
bool CachedTxIsFromMe(const CWallet& wallet, const CWalletTx& wtx, const isminefilter& filter);
bool CachedTxIsTrusted(const CWallet& wallet, const CWalletTx& wtx, std::set<uint256>& trusted_parents) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
bool CachedTxIsTrusted(const CWallet& wallet, const CWalletTx& wtx);
bool IsOutputTrusted(const CWallet& wallet, const CWalletOutput& wout) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
/**
 * Whether the trust CachedTxIsTrusted() gives `wtx` extends to its output
 * `output_hash`. Always, except in an unconfirmed aggregate this wallet built:
 * there the cover halves' inputs were not vetted, so an output they fund (one
 * a cover provider paid to us) is no safer than an unconfirmed receive. Only
 * the outputs of the wallet's own half (CWalletTx::m_own_half_outputs) are
 * covered.
 */
bool TxTrustCoversOutput(const CWallet& wallet, const CWalletTx& wtx, const uint256& output_hash) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
/**
 * Whether the mapOutputs entry at `outpoint` is already accounted for by the
 * mapWallet path, so walks over mapOutputs must skip it to avoid counting or
 * listing the output twice.
 *
 * Under WALLET_FLAG_BLSCT_OUTPUT_STORAGE, locally-created BLSCT transactions
 * are still recorded in mapWallet and their outputs are mirrored into
 * mapOutputs. The CWalletTx path of the balance and coin queries covers such
 * an output only while that CWalletTx is alive, i.e. confirmed or in the
 * mempool (a send the staker merged into a block tx under another hash counts
 * as confirmed by that block). Otherwise the mapOutputs entry, whose state
 * follows the tx that carries the output on chain or in the mempool, is the
 * record that counts.
 *
 * The transaction listings use a different rule: ListTransactions() lists a
 * CWalletTx whatever its state, so they skip a mapOutputs entry whenever it
 * has a CWalletTx at all.
 */
bool IsOutputCoveredByWalletTx(const CWallet& wallet, const COutPoint& outpoint) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

/**
 * Which outputs of `wtx` return a served cover candidate of ours: the coin
 * coming back to its own subaddress, not a new receipt (see
 * OutputIsCoverReturn()). An output-storage row records the same answer as
 * CWalletOutput::fCoverReturn.
 */
std::vector<bool> CoverReturnOutputs(const CWallet& wallet, const CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

struct Balance {
    CAmount m_mine_trusted{0};           //!< Trusted, at depth=GetBalance.min_depth or more
    CAmount m_mine_staked_commitment{0}; //!< Staked commitment with >=1 confirmation
    CAmount m_mine_pending_staked_commitment{0}; //!< Trusted staked commitment in mempool only
    CAmount m_mine_untrusted_pending{0}; //!< Untrusted, but in mempool (pending)
    CAmount m_mine_immature{0};          //!< Immature coinbases in the main chain
    CAmount m_watchonly_trusted{0};
    CAmount m_watchonly_untrusted_pending{0};
    CAmount m_watchonly_immature{0};
};
Balance GetBalance(const CWallet& wallet, int min_depth = 0, bool avoid_reuse = true, const TokenId& token_id = TokenId());
Balance GetBlsctBalance(const CWallet& wallet, int min_depth = 0, const TokenId& token_id = TokenId());
//! GetBalance() and GetBlsctBalance() for every NFT of `collection` in one
//! walk, keyed by NFT subid: entry `s` is what they return for
//! TokenId(collection, s); a subid with no entry has a zero balance.
std::map<uint64_t, Balance> GetNftBalances(const CWallet& wallet, const uint256& collection, int min_depth, bool avoid_reuse);
std::map<uint64_t, Balance> GetBlsctNftBalances(const CWallet& wallet, const uint256& collection, int min_depth);

/** Trusted, spendable credit backed by BLSCT outputs of the default token.
 *
 * GetBalance() and GetBlsctBalance() are two halves of one tally: the former
 * walks mapWallet, the latter mapOutputs, and getbalance/getbalances/
 * getwalletinfo add them up. This is the same tally restricted to BLSCT
 * outputs, for getblsctbalance, whose contract is its name -- transparent
 * credit that GetBalance() folds in alongside BLSCT credit is left out.
 * Staked commitments are left out too: they cannot be spent until
 * `stakeunlock` releases them, so they are not available balance. */
struct BlsctTrustedBalance {
    CAmount m_mine{0};
    CAmount m_watchonly{0};
};
BlsctTrustedBalance GetBlsctTrustedBalance(const CWallet& wallet, int min_depth = 0) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

std::map<CTxDestination, CAmount> GetAddressBalances(const CWallet& wallet, const TokenId& token_id = TokenId());
std::set<std::set<CTxDestination>> GetAddressGroupings(const CWallet& wallet, const TokenId& token_id = TokenId()) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

struct StakedCommitmentInfo {
    Txid hashTx;
    size_t nout;
    BlstG1Point commitment;
    BlstScalar value;
    BlstScalar gamma;
};

std::vector<StakedCommitmentInfo>
GetStakedCommitmentInfo(const CWallet& wallet, const CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
std::vector<StakedCommitmentInfo> GetStakedCommitmentInfo(const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
} // namespace wallet

#endif // BITCOIN_WALLET_RECEIVE_H
