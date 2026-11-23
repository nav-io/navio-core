// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_TRANSACTION_H
#define BITCOIN_WALLET_TRANSACTION_H

#include <attributes.h>
#include <blsct/range_proof/bulletproofs/range_proof_logic.h>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <threadsafety.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/overloaded.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <wallet/privacy_score.h>
#include <wallet/types.h>

#include <bitset>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <variant>
#include <vector>

namespace interfaces {
class Chain;
} // namespace interfaces

namespace wallet {
//! State of transaction confirmed in a block.
struct TxStateConfirmed {
    uint256 confirmed_block_hash;
    int confirmed_block_height;
    int position_in_block;

    explicit TxStateConfirmed(const uint256& block_hash, int height, int index) : confirmed_block_hash(block_hash), confirmed_block_height(height), position_in_block(index) {}
    std::string toString() const { return strprintf("Confirmed (block=%s, height=%i, index=%i)", confirmed_block_hash.ToString(), confirmed_block_height, position_in_block); }
};

//! State of transaction added to mempool.
struct TxStateInMempool {
    std::string toString() const { return strprintf("InMempool"); }
};

//! State of rejected transaction that conflicts with a confirmed block.
struct TxStateConflicted {
    uint256 conflicting_block_hash;
    int conflicting_block_height;

    explicit TxStateConflicted(const uint256& block_hash, int height) : conflicting_block_hash(block_hash), conflicting_block_height(height) {}
    std::string toString() const { return strprintf("Conflicted (block=%s, height=%i)", conflicting_block_hash.ToString(), conflicting_block_height); }
};

//! State of transaction not confirmed or conflicting with a known block and
//! not in the mempool. May conflict with the mempool, or with an unknown block,
//! or be abandoned, never broadcast, or rejected from the mempool for another
//! reason.
struct TxStateInactive {
    bool abandoned;

    explicit TxStateInactive(bool abandoned = false) : abandoned(abandoned) {}
    std::string toString() const { return strprintf("Inactive (abandoned=%i)", abandoned); }
};

//! State of transaction loaded in an unrecognized state with unexpected hash or
//! index values. Treated as inactive (with serialized hash and index values
//! preserved) by default, but may enter another state if transaction is added
//! to the mempool, or confirmed, or abandoned, or found conflicting.
struct TxStateUnrecognized {
    uint256 block_hash;
    int index;

    TxStateUnrecognized(const uint256& block_hash, int index) : block_hash(block_hash), index(index) {}
    std::string toString() const { return strprintf("Unrecognized (block=%s, index=%i)", block_hash.ToString(), index); }
};

//! All possible CWalletTx states
using TxState = std::variant<TxStateConfirmed, TxStateInMempool, TxStateConflicted, TxStateInactive, TxStateUnrecognized>;

//! Subset of states transaction sync logic is implemented to handle.
using SyncTxState = std::variant<TxStateConfirmed, TxStateInMempool, TxStateInactive, TxStateUnrecognized>;

//! Try to interpret deserialized TxStateUnrecognized data as a recognized state.
static inline TxState TxStateInterpretSerialized(TxStateUnrecognized data)
{
    if (data.block_hash == uint256::ZERO) {
        if (data.index == 0) return TxStateInactive{};
    } else if (data.block_hash == uint256::ONE) {
        if (data.index == -1) return TxStateInactive{/*abandoned=*/true};
    } else if (data.index >= 0) {
        return TxStateConfirmed{data.block_hash, /*height=*/-1, data.index};
    } else if (data.index == -1) {
        return TxStateConflicted{data.block_hash, /*height=*/-1};
    }
    return data;
}

static inline SyncTxState SyncTxStateInterpretSerialized(TxStateUnrecognized data)
{
    if (data.block_hash == uint256::ZERO) {
        if (data.index == 0) return TxStateInactive{};
    } else if (data.block_hash == uint256::ONE) {
        if (data.index == -1) return TxStateInactive{/*abandoned=*/true};
    } else if (data.index >= 0) {
        return TxStateConfirmed{data.block_hash, /*height=*/-1, data.index};
    }
    return data;
}

//! Get TxState serialized block hash. Inverse of TxStateInterpretSerialized.
template <typename T>
static inline uint256 TxStateSerializedBlockHash(const T& state)
{
    return std::visit(util::Overloaded{
        [](const TxStateInactive& inactive) { return inactive.abandoned ? uint256::ONE : uint256::ZERO; },
        [](const TxStateInMempool& in_mempool) { return uint256::ZERO; },
        [](const TxStateConfirmed& confirmed) { return confirmed.confirmed_block_hash; },
        [](const TxStateConflicted& conflicted) { return conflicted.conflicting_block_hash; },
        [](const TxStateUnrecognized& unrecognized) { return unrecognized.block_hash; }
    }, state);
}

//! Get TxState serialized block index. Inverse of TxStateInterpretSerialized.
template <typename T>
static inline int TxStateSerializedIndex(const T& state)
{
    return std::visit(util::Overloaded{
        [](const TxStateInactive& inactive) { return inactive.abandoned ? -1 : 0; },
        [](const TxStateInMempool& in_mempool) { return 0; },
        [](const TxStateConfirmed& confirmed) { return confirmed.position_in_block; },
        [](const TxStateConflicted& conflicted) { return -1; },
        [](const TxStateUnrecognized& unrecognized) { return unrecognized.index; }
    }, state);
}

//! Return TxState or SyncTxState as a string for logging or debugging.
template<typename T>
std::string TxStateString(const T& state)
{
    return std::visit([](const auto& s) { return s.toString(); }, state);
}

/**
 * Cachable amount subdivided into watchonly and spendable parts.
 */
struct CachableAmount
{
    // NO and ALL are never (supposed to be) cached
    std::bitset<ISMINE_ENUM_ELEMENTS> m_cached;
    CAmount m_value[ISMINE_ENUM_ELEMENTS];
    inline void Reset()
    {
        m_cached.reset();
    }
    void Set(isminefilter filter, CAmount value)
    {
        m_cached.set(filter);
        m_value[filter] = value;
    }
};


typedef std::map<std::string, std::string> mapValue_t;


/** Legacy class used for deserializing vtxPrev for backwards compatibility.
 * vtxPrev was removed in commit 93a18a3650292afbb441a47d1fa1b94aeb0164e3,
 * but old wallet.dat files may still contain vtxPrev vectors of CMerkleTxs.
 * These need to get deserialized for field alignment when deserializing
 * a CWalletTx, but the deserialized values are discarded.**/
class CMerkleTx
{
public:
    template<typename Stream>
    void Unserialize(Stream& s)
    {
        CTransactionRef tx;
        uint256 hashBlock;
        std::vector<uint256> vMerkleBranch;
        int nIndex;

        s >> TX_WITH_WITNESS(tx) >> hashBlock >> vMerkleBranch >> nIndex;
    }
};

class CWalletOutput
{
public:
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived; //!< time received by this node
    int64_t nOrderPos;          //!< position in ordered transaction list
    bool fCoinbase;             //!< whether the output is part of a coinbase transaction
    bool fBLSCTOutput;          //!< true if the output originally had a BLSCT range proof (survives stripping)
    bool fStakedCommitment;     //!< true if the output is a staked commitment (survives stripping)
    uint256 outputHash;         //!< original output hash before range proof stripping
    //! Whether this output returns one of our coins that the same transaction
    //! spent, as a served cover candidate does (see OutputIsCoverReturn()).
    //! Decided when the output is synced, while its transaction is in hand.
    bool fCoverReturn;
    //! Privacy score of the coin (see wallet/privacy_score.h), decided when
    //! the output is synced from the transaction that holds it. Unknown for
    //! a row written before scores were recorded, until a rescan.
    std::optional<PrivacyMilliBits> m_privacy_milli_bits;

    CWalletOutput(CTxOutRef out, const TxState& state) : out(std::move(out)), m_state(state), m_state_spent(TxStateInactive{})
    {
        Init();
    }

    void Init()
    {
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nOrderPos = -1;
        fCoinbase = false;
        fBLSCTOutput = false;
        fStakedCommitment = false;
        outputHash.SetNull();
        fCoverReturn = false;
        m_privacy_milli_bits.reset();
        m_spent_by.SetNull();
        m_txid.SetNull();
        blsctRecoveryData = {};
    }

    //! Get the original output hash (before any range proof stripping)
    uint256 GetOutputHash() const
    {
        return outputHash.IsNull() ? out->GetHash() : outputHash;
    }

    CTxOutRef out;
    range_proof::RecoveredData<Blst> blsctRecoveryData;
    TxState m_state;
    SyncTxState m_state_spent;  //!< whether the output is spent or not
    uint256 m_spent_by;         //!< txid of the transaction that spent this output (null if unspent / unknown)
    //! Hash of the transaction that carries this output: the mempool
    //! transaction while unconfirmed, replaced by the confirming block
    //! transaction (which may differ, when the staker merged the send into an
    //! aggregate). Null for some rows written by older versions: unconfirmed
    //! ones until their transaction is delivered again, and confirmed ones
    //! CWallet::BackfillOutputTxids() could not resolve from their block.
    uint256 m_txid;

    void updateState(interfaces::Chain& chain);
    int64_t GetTxTime() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        uint256 serializedHash = TxStateSerializedBlockHash<TxState>(m_state);
        int serializedIndex = TxStateSerializedIndex<TxState>(m_state);
        s << out << serializedHash << serializedIndex << fTimeReceivedIsTxTime << nTimeReceived << blsctRecoveryData;

        serializedHash = TxStateSerializedBlockHash<SyncTxState>(m_state_spent);
        serializedIndex = TxStateSerializedIndex<SyncTxState>(m_state_spent);
        s << serializedHash << serializedIndex << fCoinbase << fBLSCTOutput << fStakedCommitment << outputHash;
        // nOrderPos persisted so chronological listtransactions ordering survives DB reloads.
        s << nOrderPos;
        // Spending txid, persisted so a confirmed spend survives DB reloads and
        // can only be cleared by the same transaction (reorg), not a superseded one.
        s << m_spent_by;
        s << fCoverReturn;
        s << m_txid;
        s << EncodePrivacyMilliBits(m_privacy_milli_bits);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        Init();

        uint256 serialized_block_hash;
        int serializedIndex;
        s >> out >> serialized_block_hash >> serializedIndex >> fTimeReceivedIsTxTime >> nTimeReceived >> blsctRecoveryData;

        m_state = TxStateInterpretSerialized({serialized_block_hash, serializedIndex});

        s >> serialized_block_hash >> serializedIndex >> fCoinbase >> fBLSCTOutput >> fStakedCommitment >> outputHash;

        m_state_spent = SyncTxStateInterpretSerialized({serialized_block_hash, serializedIndex});

        // Backward compatible: older DBs omit nOrderPos; leave at -1 and let
        // listtransactions fall back to nTimeReceived for ordering.
        if (!s.eof()) {
            s >> nOrderPos;
        }
        // Backward compatible: older DBs omit m_spent_by; leave null. A null
        // value means "unknown spender" and is treated permissively (any tx may
        // clear the spend) until a rescan repopulates it.
        if (!s.eof()) {
            s >> m_spent_by;
        }
        // Backward compatible: older DBs omit fCoverReturn; leave false, so
        // such a row is listed as a receive.
        if (!s.eof()) {
            s >> fCoverReturn;
        }
        // Backward compatible: older DBs omit m_txid; leave null until
        // BackfillOutputTxids() or a block scan records it.
        if (!s.eof()) {
            s >> m_txid;
        }
        // Backward compatible: older DBs omit the privacy score, which
        // stays unknown until a rescan records it.
        if (!s.eof()) {
            PrivacyMilliBits score;
            s >> score;
            m_privacy_milli_bits = DecodePrivacyMilliBits(score);
        }
    }

    template <typename T>
    const T* state() const
    {
        return std::get_if<T>(&m_state);
    }
    template <typename T>
    T* state()
    {
        return std::get_if<T>(&m_state);
    }

    template <typename T>
    const T* state_spent() const
    {
        return std::get_if<T>(&m_state_spent);
    }
    template <typename T>
    T* state_spent()
    {
        return std::get_if<T>(&m_state_spent);
    }

    bool InMempool() const;
    bool IsCoinBase() const { return fCoinbase; }

    bool IsSpent() const
    {
        return std::get_if<TxStateConfirmed>(&m_state_spent) || std::get_if<TxStateInMempool>(&m_state_spent);
    };

    // Disable copying of CWalletOutput objects to prevent bugs where instances
    // get copied in and out of the mapOutputs map, and fields are updated in the
    // wrong copy.
    CWalletOutput(const CWalletOutput&) = delete;
    CWalletOutput& operator=(const CWalletOutput&) = delete;
};

/**
 * A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx
{
public:
    /**
     * Key/value map with information about the transaction.
     *
     * The following keys can be read and written through the map and are
     * serialized in the wallet database:
     *
     *     "comment", "to"   - comment strings provided to sendtoaddress,
     *                         and sendmany wallet RPCs
     *     "replaces_txid"   - txid (as HexStr) of transaction replaced by
     *                         bumpfee on transaction created by bumpfee
     *     "replaced_by_txid" - txid (as HexStr) of transaction created by
     *                         bumpfee on transaction replaced by bumpfee
     *     "from", "message" - obsolete fields that could be set in UI prior to
     *                         2011 (removed in commit 4d9b223)
     *
     * The following keys are serialized in the wallet database, but shouldn't
     * be read or written through the map (they will be temporarily added and
     * removed from the map during serialization):
     *
     *     "fromaccount"     - serialized strFromAccount value
     *     "n"               - serialized nOrderPos value
     *     "timesmart"       - serialized nTimeSmart value
     *     "ownhalf"         - serialized m_own_half_outputs value
     *     "ownfee"          - serialized m_own_fee value
     *     "privbits"        - serialized m_privacy_milli_bits value
     *     "spent"           - serialized vfSpent value that existed prior to
     *                         2014 (removed in commit 93a18a3)
     */
    mapValue_t mapValue;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived; //!< time received by this node
    /**
     * Stable timestamp that never changes, and reflects the order a transaction
     * was added to the wallet. Timestamp is based on the block time for a
     * transaction added as part of a block, or else the time when the
     * transaction was received if it wasn't part of a block, with the timestamp
     * adjusted in both cases so timestamp order matches the order transactions
     * were added to the wallet. More details can be found in
     * CWallet::ComputeTimeSmart().
     */
    unsigned int nTimeSmart;
    /**
     * From me flag is set to 1 for transactions that were created by the wallet
     * on this bitcoin node, and set to 0 for transactions that were created
     * externally and came in through the network or sendrawtransaction RPC.
     */
    bool fFromMe;
    /**
     * Hashes of the outputs of this wallet's own half, recorded when the
     * wallet broadcast this tx as its own half combined with other wallets'
     * cover halves (CWallet::RecordBroadcastTransaction). Empty for every
     * other tx. While the tx is unconfirmed, its trust covers only these
     * outputs (see TxTrustCoversOutput).
     */
    std::set<uint256> m_own_half_outputs;
    /**
     * The part of this BLSCT tx's fee that this wallet paid, recorded when the
     * tx is a block tx a staker merged this wallet's sends into, the wallet
     * replaced those sends with it, and they account for all the tx debits
     * from this wallet. The block tx carries one fee output for every merged
     * sender. Also recorded for a swap this wallet took, whose fee the
     * maker's half funds (CWallet::RecordBroadcastTransaction). Unset for
     * every other tx, whose whole fee is reported.
     */
    std::optional<CAmount> m_own_fee;
    /**
     * Privacy scores (see wallet/privacy_score.h) of this tx's outputs that
     * are coins of ours, by output index, decided whenever the tx is synced.
     * An output missing here has an unknown score, as every output of a tx
     * stored before scores were recorded has until a rescan.
     */
    std::map<uint32_t, PrivacyMilliBits> m_privacy_milli_bits;
    int64_t nOrderPos; //!< position in ordered transaction list
    std::multimap<int64_t, CWalletTx*>::const_iterator m_it_wtxOrdered;

    // memory only
    enum AmountType { DEBIT, CREDIT, IMMATURE_CREDIT, AVAILABLE_CREDIT, AMOUNTTYPE_ENUM_ELEMENTS };
    mutable CachableAmount m_amounts[AMOUNTTYPE_ENUM_ELEMENTS];
    /**
     * This flag is true if all m_amounts caches are empty. This is particularly
     * useful in places where MarkDirty is conditionally called and the
     * condition can be expensive and thus can be skipped if the flag is true.
     * See MarkDestinationsDirty.
     */
    mutable bool m_is_cache_empty{true};
    mutable bool fChangeCached;
    mutable CAmount nChangeCached;

    CWalletTx(CTransactionRef tx, const TxState& state) : tx(std::move(tx)), m_state(state)
    {
        Init();
    }

    void Init()
    {
        mapValue.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        m_own_half_outputs.clear();
        m_own_fee.reset();
        m_privacy_milli_bits.clear();
        fChangeCached = false;
        nChangeCached = 0;
        nOrderPos = -1;
    }

    CTransactionRef tx;
    std::map<uint32_t, range_proof::RecoveredData<Blst>> blsctRecoveryData;
    TxState m_state;

    range_proof::RecoveredData<Blst> GetBLSCTRecoveryData(const COutPoint& outpoint) const
    {
        for (size_t i = 0; i < tx->vout.size(); i++) {
            if (tx->GetOutputId(i) == outpoint.hash) {
                return GetBLSCTRecoveryData(i);
            }
        }
        return range_proof::RecoveredData<Blst>{0, 0, 0, ""};
    }

    range_proof::RecoveredData<Blst> GetBLSCTRecoveryData(const uint32_t& forOutput) const
    {
        if (!blsctRecoveryData.contains(forOutput)) {
            return range_proof::RecoveredData<Blst>{0, 0, 0, ""};
        }
        return blsctRecoveryData.at(forOutput);
    };

    //! The privacy score of output `index`, if it is a coin of ours with one.
    std::optional<PrivacyMilliBits> GetPrivacyMilliBits(uint32_t index) const
    {
        const auto it = m_privacy_milli_bits.find(index);
        if (it == m_privacy_milli_bits.end()) return std::nullopt;
        return it->second;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        mapValue_t mapValueCopy = mapValue;

        mapValueCopy["fromaccount"] = "";
        if (nOrderPos != -1) {
            mapValueCopy["n"] = ToString(nOrderPos);
        }
        if (nTimeSmart) {
            mapValueCopy["timesmart"] = strprintf("%u", nTimeSmart);
        }
        if (!m_own_half_outputs.empty()) {
            mapValueCopy["ownhalf"] = Join(m_own_half_outputs, ",", [](const uint256& hash) { return hash.GetHex(); });
        }
        if (m_own_fee) {
            mapValueCopy["ownfee"] = ToString(*m_own_fee);
        }
        if (!m_privacy_milli_bits.empty()) {
            mapValueCopy["privbits"] = Join(m_privacy_milli_bits, ",", [](const auto& entry) { return strprintf("%u:%u", entry.first, entry.second); });
        }

        std::vector<uint8_t> dummy_vector1; //!< Used to be vMerkleBranch
        std::vector<uint8_t> dummy_vector2; //!< Used to be vtxPrev
        bool dummy_bool = false; //!< Used to be fSpent
        uint256 serializedHash = TxStateSerializedBlockHash<TxState>(m_state);
        int serializedIndex = TxStateSerializedIndex<TxState>(m_state);
        s << TX_WITH_WITNESS(tx) << serializedHash << dummy_vector1 << serializedIndex << dummy_vector2 << mapValueCopy << vOrderForm << fTimeReceivedIsTxTime << nTimeReceived << fFromMe << dummy_bool << blsctRecoveryData;
    }

    template<typename Stream>
    void Unserialize(Stream& s)
    {
        Init();

        std::vector<uint256> dummy_vector1; //!< Used to be vMerkleBranch
        std::vector<CMerkleTx> dummy_vector2; //!< Used to be vtxPrev
        bool dummy_bool; //! Used to be fSpent
        uint256 serialized_block_hash;
        int serializedIndex;
        s >> TX_WITH_WITNESS(tx) >> serialized_block_hash >> dummy_vector1 >> serializedIndex >> dummy_vector2 >> mapValue >> vOrderForm >> fTimeReceivedIsTxTime >> nTimeReceived >> fFromMe >> dummy_bool >> blsctRecoveryData;

        m_state = TxStateInterpretSerialized({serialized_block_hash, serializedIndex});

        const auto it_op = mapValue.find("n");
        nOrderPos = (it_op != mapValue.end()) ? LocaleIndependentAtoi<int64_t>(it_op->second) : -1;
        const auto it_ts = mapValue.find("timesmart");
        nTimeSmart = (it_ts != mapValue.end()) ? static_cast<unsigned int>(LocaleIndependentAtoi<int64_t>(it_ts->second)) : 0;
        if (const auto it_oh = mapValue.find("ownhalf"); it_oh != mapValue.end()) {
            // A malformed entry is left out, which only narrows the trust
            // TxTrustCoversOutput extends: never a reason to fail the load.
            for (const std::string& hex : SplitString(it_oh->second, ',')) {
                if (hex.size() == 2 * uint256::size() && IsHex(hex)) m_own_half_outputs.insert(uint256S(hex));
            }
        }
        if (const auto it_of = mapValue.find("ownfee"); it_of != mapValue.end()) {
            // A malformed or out-of-range entry is left out: the tx's whole
            // fee is reported.
            const auto own_fee{ToIntegral<CAmount>(it_of->second)};
            if (own_fee && MoneyRange(*own_fee)) m_own_fee = own_fee;
        }
        if (const auto it_pb = mapValue.find("privbits"); it_pb != mapValue.end()) {
            // A malformed entry is left out: that output's score is unknown.
            for (const std::string& item : SplitString(it_pb->second, ',')) {
                const auto parts{SplitString(item, ':')};
                if (parts.size() != 2) continue;
                const auto index{ToIntegral<uint32_t>(parts[0])};
                const auto score{ToIntegral<PrivacyMilliBits>(parts[1])};
                if (index && score && *score <= PRIVACY_MILLI_BITS_MAX) m_privacy_milli_bits[*index] = *score;
            }
        }

        mapValue.erase("fromaccount");
        mapValue.erase("spent");
        mapValue.erase("n");
        mapValue.erase("timesmart");
        mapValue.erase("ownhalf");
        mapValue.erase("ownfee");
        mapValue.erase("privbits");
    }

    void SetTx(CTransactionRef arg)
    {
        tx = std::move(arg);
    }

    //! make sure balances are recalculated
    void MarkDirty()
    {
        m_amounts[DEBIT].Reset();
        m_amounts[CREDIT].Reset();
        m_amounts[IMMATURE_CREDIT].Reset();
        m_amounts[AVAILABLE_CREDIT].Reset();
        fChangeCached = false;
        m_is_cache_empty = true;
    }

    /** True if only scriptSigs are different */
    bool IsEquivalentTo(const CWalletTx& tx) const;

    bool InMempool() const;

    int64_t GetTxTime() const;

    template<typename T> const T* state() const { return std::get_if<T>(&m_state); }
    template<typename T> T* state() { return std::get_if<T>(&m_state); }

    //! Update transaction state when attaching to a chain, filling in heights
    //! of conflicted and confirmed blocks
    void updateState(interfaces::Chain& chain);

    bool isAbandoned() const { return state<TxStateInactive>() && state<TxStateInactive>()->abandoned; }
    bool isConflicted() const { return state<TxStateConflicted>(); }
    bool isInactive() const { return state<TxStateInactive>(); }
    bool isUnconfirmed() const { return !isAbandoned() && !isConflicted() && !isConfirmed(); }
    bool isConfirmed() const { return state<TxStateConfirmed>(); }
    const Txid& GetHash() const LIFETIMEBOUND { return tx->GetHash(); }
    const Wtxid& GetWitnessHash() const LIFETIMEBOUND { return tx->GetWitnessHash(); }
    bool IsCoinBase() const { return tx->IsCoinBase(); }

    CAmount GetValueOut() const
    {
        CAmount ret = 0;
        size_t i = 0;
        for (auto& output : tx->vout) {
            if (tx->IsBLSCT() && output.IsFee()) {
                i++;
                continue;
            }
            ret += output.HasBLSCTRangeProof() ? GetBLSCTRecoveryData(i).amount : output.nValue;
            i++;
        }
        return ret;
    }

    int32_t GetOutputIndexFromHash(const COutPoint& outpoint) const
    {
        for (int32_t i = 0; i < static_cast<int32_t>(tx->vout.size()); i++) {
            if (tx->GetOutputId(i) == outpoint.hash) {
                return i;
            }
        }
        return -1;
    }

    // Disable copying of CWalletTx objects to prevent bugs where instances get
    // copied in and out of the mapWallet map, and fields are updated in the
    // wrong copy.
    CWalletTx(const CWalletTx&) = delete;
    CWalletTx& operator=(const CWalletTx&) = delete;
};

struct WalletTxOrderComparator {
    bool operator()(const CWalletTx* a, const CWalletTx* b) const
    {
        return a->nOrderPos < b->nOrderPos;
    }
};
} // namespace wallet

#endif // BITCOIN_WALLET_TRANSACTION_H
