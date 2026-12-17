// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <attributes.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/curve.h>
#include <blsct/private_key.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/generators.h>
#include <blsct/signature.h>
#include <blsct/tokens/predicate_parser.h>
#include <consensus/amount.h>
#include <ctokens/tokenid.h>
#include <prevector.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>
#include <util/moneystr.h>
#include <util/transaction_identifier.h> // IWYU pragma: export

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <memory>
#include <numeric>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

/** An outpoint - a combination of a transaction hash and an index n into its vout */
class COutPoint
{
public:
    Outid hash;

    COutPoint() = default;
    COutPoint(const Outid& hashIn) : hash(hashIn) {}
    COutPoint(const uint256& hashIn) : hash(Outid::FromUint256(hashIn)) {}

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.hash); }

    void SetNull()
    {
        hash.SetNull();
    }
    bool IsNull() const { return hash.IsNull(); }

    friend bool operator<(const COutPoint& a, const COutPoint& b)
    {
        return a.hash < b.hash;
    }

    friend bool operator==(const COutPoint& a, const COutPoint& b)
    {
        return (a.hash == b.hash);
    }

    friend bool operator!=(const COutPoint& a, const COutPoint& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

/** An input of a transaction.  It contains the location of the previous
 * transaction's output that it claims and a signature that matches the
 * output's public key.
 */
class CTxIn
{
public:
    COutPoint prevout;
    CScript scriptSig;
    uint32_t nSequence;
    CScriptWitness scriptWitness; //!< Only serialized through CTransaction

    /**
     * Setting nSequence to this value for every input in a transaction
     * disables nLockTime/IsFinalTx().
     * It fails OP_CHECKLOCKTIMEVERIFY/CheckLockTime() for any input that has
     * it set (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t SEQUENCE_FINAL = 0xffffffff;
    /**
     * This is the maximum sequence number that enables both nLockTime and
     * OP_CHECKLOCKTIMEVERIFY (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t MAX_SEQUENCE_NONFINAL{SEQUENCE_FINAL - 1};

    // Below flags apply in the context of BIP 68. BIP 68 requires the tx
    // version to be set to 2, or higher.
    /**
     * If this flag is set, CTxIn::nSequence is NOT interpreted as a
     * relative lock-time.
     * It skips SequenceLocks() for any input that has it set (BIP 68).
     * It fails OP_CHECKSEQUENCEVERIFY/CheckSequence() for any input that has
     * it set (BIP 112).
     */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);

    /**
     * If CTxIn::nSequence encodes a relative lock-time and this flag
     * is set, the relative lock-time has units of 512 seconds,
     * otherwise it specifies blocks with a granularity of 1. */
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG = (1 << 22);

    /**
     * If CTxIn::nSequence encodes a relative lock-time, this mask is
     * applied to extract that lock-time from the sequence field. */
    static const uint32_t SEQUENCE_LOCKTIME_MASK = 0x0000ffff;

    /**
     * In order to use the same number of bits to encode roughly the
     * same wall-clock duration, and because blocks are naturally
     * limited to occur every 600s on average, the minimum granularity
     * for time-based relative lock-time is fixed at 512 seconds.
     * Converting from CTxIn::nSequence to seconds is performed by
     * multiplying by 512 = 2^9, or equivalently shifting up by
     * 9 bits. */
    static const int SEQUENCE_LOCKTIME_GRANULARITY = 9;

    CTxIn()
    {
        nSequence = SEQUENCE_FINAL;
    }

    explicit CTxIn(COutPoint prevoutIn, CScript scriptSigIn = CScript(), uint32_t nSequenceIn = SEQUENCE_FINAL);

    SERIALIZE_METHODS(CTxIn, obj) { READWRITE(obj.prevout, obj.scriptSig, obj.nSequence); }

    friend bool operator==(const CTxIn& a, const CTxIn& b)
    {
        return (a.prevout == b.prevout &&
                a.scriptSig == b.scriptSig &&
                a.nSequence == b.nSequence);
    }

    friend bool operator!=(const CTxIn& a, const CTxIn& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
    uint256 GetHash() const;
};

class CTxOutBLSCTData
{
public:
    BlstG1Point spendingKey;
    BlstG1Point ephemeralKey;
    BlstG1Point blindingKey;
    bulletproofs_plus::RangeProof<Blst> rangeProof;
    uint16_t viewTag;

    // RAII scope. While active on the current thread, Serialize() emits
    // the stripped undo form (keys + Vs + viewTag only, no range proof body)
    // and Unserialize() consumes that form. Used for block-undo files where
    // the rangeProof body is dead weight: restored coins never have their
    // proof re-verified. Observability paths (RPC, wallet, external API)
    // that hit restored coins see an empty rangeProof body by design;
    // the original transaction's output is still on disk with full data.
    class StrippedForUndoScope
    {
    public:
        StrippedForUndoScope();
        ~StrippedForUndoScope();
        StrippedForUndoScope(const StrippedForUndoScope&) = delete;
        StrippedForUndoScope& operator=(const StrippedForUndoScope&) = delete;

    private:
        int m_prev_depth;
    };
    static bool IsStrippedForUndo();

    CTxOutBLSCTData()
    {
        viewTag = 0;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        if (IsStrippedForUndo()) {
            // Stripped form: only Vs (contains Vs[0], the Pedersen commitment
            // needed for balance-key math on future spends) and the BLSCT
            // keys. Drops ~14 G1 points + 5 scalars per output.
            ::Serialize(s, rangeProof.Vs);
            ::Serialize(s, spendingKey);
            ::Serialize(s, blindingKey);
            ::Serialize(s, ephemeralKey);
            ::Serialize(s, viewTag);
            return;
        }
        ::Serialize(s, rangeProof);
        ::Serialize(s, spendingKey);
        ::Serialize(s, blindingKey);
        ::Serialize(s, ephemeralKey);
        ::Serialize(s, viewTag);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        if (IsStrippedForUndo()) {
            // Matches the stripped Serialize() above. Range-proof body
            // fields (A, A_wip, B, Ls, Rs, scalars) remain default.
            rangeProof = bulletproofs_plus::RangeProof<Blst>{};
            ::Unserialize(s, rangeProof.Vs);
            ::Unserialize(s, spendingKey);
            ::Unserialize(s, blindingKey);
            ::Unserialize(s, ephemeralKey);
            ::Unserialize(s, viewTag);
            return;
        }
        ::Unserialize(s, rangeProof);
        ::Unserialize(s, spendingKey);
        ::Unserialize(s, blindingKey);
        ::Unserialize(s, ephemeralKey);
        ::Unserialize(s, viewTag);
    }

    void SetNull()
    {
        viewTag = 0;
        rangeProof.Vs.Clear();
    }

    void StripRangeProof()
    {
        rangeProof.Vs.Clear();
    }

    bool IsNull() const
    {
        return viewTag == 0 && rangeProof.Vs.Size() == 0;
    }

    friend bool operator==(const CTxOutBLSCTData& a, const CTxOutBLSCTData& b)
    {
        return (a.spendingKey == b.spendingKey && a.ephemeralKey == b.ephemeralKey &&
                a.blindingKey == b.blindingKey && a.viewTag == b.viewTag);
    }

    friend bool operator!=(const CTxOutBLSCTData& a, const CTxOutBLSCTData& b)
    {
        return !(a == b);
    }
};

struct CTxOutBLSCTDataCompressedForRecovery {
    FORMATTER_METHODS(CTxOutBLSCTData, obj)
    {
        READWRITE(Using<bulletproofs_plus::RangeProofCompressedForRecovery<Blst>>(obj.rangeProof), obj.spendingKey, obj.blindingKey, obj.ephemeralKey, obj.viewTag);
    }
};

/** An output of a transaction.  It contains the public key that the next input
 * must be able to sign with to claim it.
 */
class CTxOut
{
public:
    static const uint32_t BLSCT_MARKER = 0x1 << 0;
    static const uint32_t TOKEN_MARKER = 0x1 << 1;
    static const uint32_t PREDICATE_MARKER = 0x1 << 2;
    static const uint32_t TRANSPARENT_VALUE_MARKER = 0x1 << 3;

    CAmount nValue;
    CScript scriptPubKey;
    CTxOutBLSCTData blsctData;
    TokenId tokenId;
    blsct::VectorPredicate predicate;

    CTxOut()
    {
        SetNull();
    }

    CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn, TokenId tokenId = TokenId());

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        uint64_t nFlags = 0;

        if (blsctData.rangeProof.Vs.Size() > 0 || HasBLSCTKeys())
            nFlags |= BLSCT_MARKER;
        if (!tokenId.IsNull())
            nFlags |= TOKEN_MARKER;
        if ((tokenId.IsNFT() || predicate.size() > 0) && nValue != 0)
            nFlags |= TRANSPARENT_VALUE_MARKER;
        if (predicate.size() > 0)
            nFlags |= PREDICATE_MARKER;
        if (nFlags != 0) {
            ::Serialize(s, std::numeric_limits<CAmount>::max());
            ::Serialize(s, nFlags);
            if (nFlags & TRANSPARENT_VALUE_MARKER)
                ::Serialize(s, nValue);
        } else {
            ::Serialize(s, nValue);
        }
        ::Serialize(s, scriptPubKey);
        if (nFlags & BLSCT_MARKER) {
            ::Serialize(s, blsctData);
        }
        if (nFlags & TOKEN_MARKER)
            ::Serialize(s, tokenId);
        if (nFlags & PREDICATE_MARKER)
            ::Serialize(s, predicate);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        ::Unserialize(s, nValue);
        uint64_t nFlags = 0;
        if (nValue == std::numeric_limits<CAmount>::max()) {
            nValue = 0;
            ::Unserialize(s, nFlags);
            if (nFlags & TRANSPARENT_VALUE_MARKER)
                ::Unserialize(s, nValue);
        }
        ::Unserialize(s, scriptPubKey);
        if (nFlags & BLSCT_MARKER) {
            ::Unserialize(s, blsctData);
        }
        if (nFlags & TOKEN_MARKER) {
            ::Unserialize(s, tokenId);
        }
        if (nFlags & PREDICATE_MARKER) {
            ::Unserialize(s, predicate);
        }
    }

    template <typename Stream>
    CTxOut(deserialize_type, Stream& s)
    {
        Unserialize(s);
    }

    void SetNull()
    {
        nValue = -1;
        scriptPubKey.clear();
    }

    bool IsNull() const
    {
        return nValue == -1;
    }

    bool HasBLSCTRangeProof() const
    {
        return blsctData.rangeProof.Vs.Size() > 0;
    }

    bool HasBLSCTKeys() const
    {
        return !blsctData.ephemeralKey.IsZero() || !blsctData.blindingKey.IsZero() || !blsctData.spendingKey.IsZero();
    }

    bool IsStakedCommitment() const
    {
        bulletproofs_plus::RangeProofWithSeed<Blst> dummy;

        return GetStakedCommitmentRangeProof(dummy);
    }

    bool GetStakedCommitmentRangeProof(bulletproofs_plus::RangeProofWithSeed<Blst>& rangeProof) const
    {
        if (!HasBLSCTRangeProof())
            return false;

        if (scriptPubKey.size() <= 7) return false;

        if (blsctData.rangeProof.Vs.Size() == 0)
            return false;

        if (!tokenId.IsNull())
            return false;

        if (!(*(scriptPubKey.begin()) == OP_STAKED_COMMITMENT && *(scriptPubKey.begin() + 1) == OP_PUSHDATA2 && *(scriptPubKey.end() - 1) == OP_TRUE)) return false;

        try {
            auto commitment = std::vector<unsigned char>(scriptPubKey.begin() + 4, scriptPubKey.end());

            DataStream s(MakeByteSpan(commitment));
            s >> Using<bulletproofs_plus::RangeProofWithoutVs<Blst>>(rangeProof);
        } catch (...) {
            return false;
        }
        return true;
    }

    friend bool
    operator==(const CTxOut& a, const CTxOut& b)
    {
        return (a.nValue == b.nValue &&
                a.scriptPubKey == b.scriptPubKey &&
                a.predicate == b.predicate &&
                a.tokenId == b.tokenId && a.blsctData == b.blsctData);
    }

    friend bool operator!=(const CTxOut& a, const CTxOut& b)
    {
        return !(a == b);
    }

    // A BLSCT fee output: the value burned as the transaction fee. Consensus
    // (`blsct::VerifyTx`) recognises exactly ONE fee output per tx, and only
    // when it is BOTH the unspendable OP_RETURN burn script AND carries a
    // PayFee predicate. Checking the predicate alone (the previous behaviour)
    // let a *spendable* output carry a PayFee predicate: consensus fee
    // accounting (Consensus::CheckTxInputs), mempool fee/priority/RBF logic
    // and GetBLSCTFee() then counted value that was never burned, diverging
    // from the consensus min-fee/burn rule.
    bool IsFee() const
    {
        if (!scriptPubKey.IsFee()) return false;

        blsct::ParsedPredicate parsedPredicate;

        if (predicate.size() > 0) {
            try {
                parsedPredicate = blsct::ParsePredicate(predicate);
                bool isFee = parsedPredicate.IsPayFeePredicate();
                return isFee;
            } catch (const std::exception&) {
                return false;
            }
        } else {
            return false;
        }
    }

    std::string ToString() const;
    uint256 GetHash() const;
};

struct CTxOutCompressedForRecovery {
    FORMATTER_METHODS(CTxOut, obj)
    {
        READWRITE(Using<CTxOutBLSCTDataCompressedForRecovery>(obj.blsctData), obj.nValue, obj.scriptPubKey, obj.tokenId, obj.viewTag);
    }
};

struct CMutableTransaction;

struct TransactionSerParams {
    const bool allow_witness;
    SER_PARAMS_OPFUNC
};
static constexpr TransactionSerParams TX_WITH_WITNESS{.allow_witness = true};
static constexpr TransactionSerParams TX_NO_WITNESS{.allow_witness = false};

/**
 * Extended-serialization flag reserved for a BLSCT curve tag.
 *
 * When a non-default BLSCT curve is activated, a transaction whose BLSCT data
 * lives on that curve is to be serialized in the extended format with this
 * flag set, followed by a one-byte blsct::CurveId, so that every curve-
 * dependent field after it (inputs, outputs, txSig) is parsed with that
 * curve's sizes. The flags byte is read before vin/vout, which no other
 * version field of the transaction offers except nVersion -- and nVersion
 * bits are consensus-valid today, so a future selector there could collide
 * with existing chain data.
 *
 * The top bit is used rather than 0x02 so the low bits stay free for any
 * upstream (segwit-style) use and the inherited p2p_segwit expectations for
 * flag 0x03 ("Unknown transaction optional data") are unchanged.
 *
 * Today the flag is unknown and has always made deserialization fail
 * ("Unknown transaction optional data"); it still fails, now with the
 * distinct reason blsct::REJECT_BAD_CURVE_VERSION. No transaction that was
 * valid before can carry it, so reserving it is not a consensus change. See
 * doc/design/blsct-curve-agility.md.
 */
static constexpr unsigned char TX_SER_FLAG_BLSCT_CURVE{0x80};

/**
 * Basic transaction serialization format:
 * - int32_t nVersion
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - uint32_t nLockTime
 *
 * Extended transaction serialization format:
 * - int32_t nVersion
 * - unsigned char dummy = 0x00
 * - unsigned char flags (!= 0)
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - if (flags & 1):
 *   - CScriptWitness scriptWitness; (deserialized into CTxIn)
 * - uint32_t nLockTime
 * - if BLSCT (nVersion & CTransaction::BLSCT_MARKER): blsct::Signature txSig
 *
 * flags & TX_SER_FLAG_BLSCT_CURVE is reserved (rejected) for a BLSCT curve tag.
 */
template<typename Stream, typename TxType>
void UnserializeTransaction(TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness;
    s >> tx.nVersion;
    unsigned char flags = 0;
    tx.vin.clear();
    tx.vout.clear();
    /* Try to read the vin. In case the dummy is there, this will be read as an empty vector. */
    s >> tx.vin;

    if (tx.vin.size() == 0 && fAllowWitness) {
        /* We read a dummy or an empty vin. */
        s >> flags;
        if (flags & TX_SER_FLAG_BLSCT_CURVE) {
            /* Reserved BLSCT curve tag. Unknown before it was reserved, so
             * this was always a deserialization failure; only the reason is
             * new. No curve other than the default is supported. */
            throw std::ios_base::failure(std::string{blsct::REJECT_BAD_CURVE_VERSION} +
                                         ": transaction serialization flag 0x80 (BLSCT curve tag) is reserved");
        }
        if (flags != 0) {
            s >> tx.vin;
            s >> tx.vout;
        }
    } else {
        /* We read a non-empty vin. Assume a normal vout follows. */
        s >> tx.vout;
    }

    if ((flags & 1) && fAllowWitness) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s >> tx.vin[i].scriptWitness.stack;
        }
        if (!tx.HasWitness()) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            throw std::ios_base::failure("Superfluous witness record");
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        throw std::ios_base::failure("Unknown transaction optional data");
    }
    s >> tx.nLockTime;

    if (tx.IsBLSCT()) {
        s >> tx.txSig;
    }
}

template<typename Stream, typename TxType>
void SerializeTransaction(const TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness;

    s << tx.nVersion;
    unsigned char flags = 0;
    // Consistency check
    if (fAllowWitness) {
        /* Check whether witnesses need to be serialized. */
        if (tx.HasWitness()) {
            flags |= 1;
        }
    }
    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        std::vector<CTxIn> vinDummy;
        s << vinDummy;
        s << flags;
    }
    s << tx.vin;
    s << tx.vout;
    if (flags & 1) {
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s << tx.vin[i].scriptWitness.stack;
        }
    }
    s << tx.nLockTime;
    if (tx.IsBLSCT()) {
        s << tx.txSig;
    }
}

template <typename TxType>
inline CAmount CalculateOutputValue(const TxType& tx)
{
    return std::accumulate(tx.vout.cbegin(), tx.vout.cend(), CAmount{0}, [](CAmount sum, const auto& txout) { return sum + txout.nValue; });
}


/** The basic transaction that is broadcasted on the network and contained in
 * blocks.  A transaction can contain multiple inputs and outputs.
 */
class CTransaction
{
public:
    // Default transaction version.
    static const int32_t CURRENT_VERSION = 2;
    static const int32_t BLSCT_MARKER = 1 << 5;
    // Signals that this transaction's BLSCT output range proofs use the v2
    // Fiat-Shamir transcript. Verifiers select the transcript from this bit;
    // consensus enforces it set on BLSCT txs at and above nBLSCTProofV2Height.
    static const int32_t BLSCT_PROOF_V2_MARKER = 1 << 6;

    // The local variables are made const to prevent unintended modification
    // without updating the cached hash value. However, CTransaction is not
    // actually immutable; deserialization and assignment are implemented,
    // and bypass the constness. This is safe, as they update the entire
    // structure, including the hash.
    const std::vector<CTxIn> vin;
    const std::vector<CTxOut> vout;
    const int32_t nVersion;
    const uint32_t nLockTime;
    blsct::Signature txSig;

private:
    /** Memory only. */
    const bool m_has_witness;
    const Txid hash;
    const Wtxid m_witness_hash;
    /** Output ids (CTxOut::GetHash() of each vout), in vout order. */
    const std::vector<Outid> m_output_ids;

    Txid ComputeHash() const;
    Wtxid ComputeWitnessHash() const;
    std::vector<Outid> ComputeOutputIds() const;

    bool ComputeHasWitness() const;

public:
    /** Convert a CMutableTransaction into a CTransaction. */
    explicit CTransaction(const CMutableTransaction& tx);
    explicit CTransaction(CMutableTransaction&& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, s.GetParams());
    }

    /** This deserializing constructor is provided instead of an Unserialize method.
     *  Unserialize is not possible, since it would require overwriting const fields. */
    template <typename Stream>
    CTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) : CTransaction(CMutableTransaction(deserialize, params, s)) {}
    template <typename Stream>
    CTransaction(deserialize_type, ParamsStream<TransactionSerParams,Stream>& s) : CTransaction(CMutableTransaction(deserialize, s)) {}

    bool IsNull() const
    {
        return vin.empty() && vout.empty();
    }

    const Txid& GetHash() const LIFETIMEBOUND { return hash; }
    const Wtxid& GetWitnessHash() const LIFETIMEBOUND { return m_witness_hash; };

    /**
     * Output ids, i.e. CTxOut::GetHash() of every vout in order. An output is
     * referenced (COutPoint) by this id, and the transaction is immutable, so
     * the ids are computed once at construction rather than re-hashing an
     * output (including a BLSCT range proof) on every lookup.
     */
    const std::vector<Outid>& GetOutputIds() const LIFETIMEBOUND { return m_output_ids; }
    const Outid& GetOutputId(size_t i) const LIFETIMEBOUND
    {
        assert(i < m_output_ids.size());
        return m_output_ids[i];
    }

    // Return sum of txouts.
    CAmount GetValueOut() const;
    CAmount GetBLSCTFee() const;

    /**
     * Get the total transaction size in bytes, including witness data.
     * "Total Size" defined in BIP141 and BIP144.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const;

    bool IsCoinBase() const
    {
        return (vin.size() == 1 && vin[0].prevout.IsNull());
    }

    bool IsBLSCT() const
    {
        return nVersion & BLSCT_MARKER;
    }

    bool IsBLSCTProofV2() const
    {
        return nVersion & BLSCT_PROOF_V2_MARKER;
    }

    friend bool operator==(const CTransaction& a, const CTransaction& b)
    {
        return a.hash == b.hash;
    }

    friend bool operator!=(const CTransaction& a, const CTransaction& b)
    {
        return a.hash != b.hash;
    }

    std::string ToString(bool fIncludeSignatures = true) const;

    bool HasWitness() const { return m_has_witness; }
};

/** A mutable version of CTransaction. */
struct CMutableTransaction {
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    int32_t nVersion;
    uint32_t nLockTime;
    blsct::Signature txSig;

    explicit CMutableTransaction();
    explicit CMutableTransaction(const CTransaction& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, s.GetParams());
    }

    template <typename Stream>
    inline void Unserialize(Stream& s) {
        UnserializeTransaction(*this, s, s.GetParams());
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) {
        UnserializeTransaction(*this, s, params);
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, ParamsStream<TransactionSerParams,Stream>& s) {
        Unserialize(s);
    }

    /** Compute the hash of this CMutableTransaction. This is computed on the
     * fly, as opposed to GetHash() in CTransaction, which uses a cached result.
     */
    Txid GetHash() const;

    bool HasWitness() const
    {
        for (size_t i = 0; i < vin.size(); i++) {
            if (!vin[i].scriptWitness.IsNull()) {
                return true;
            }
        }
        return false;
    }

    bool IsBLSCT() const
    {
        return nVersion & CTransaction::BLSCT_MARKER;
    }

    bool IsBLSCTProofV2() const
    {
        return nVersion & CTransaction::BLSCT_PROOF_V2_MARKER;
    }
};

typedef std::shared_ptr<const CTransaction> CTransactionRef;
template <typename Tx>
static inline CTransactionRef MakeTransactionRef(Tx&& txIn)
{
    return std::make_shared<const CTransaction>(std::forward<Tx>(txIn));
}

typedef std::shared_ptr<const CTxOut> CTxOutRef;
template <typename Out>
static inline CTxOutRef MakeOutputRef(CTxOut&& txOut)
{
    return std::make_shared<const CTxOut>(std::forward<Out>(txOut));
}

/** A generic transaction reference: a txid, a wtxid, or an output hash.
 *
 * An output hash names the transaction that created that output. It is only
 * used by transaction download (TxRequestTracker and net_processing), which
 * resolves it explicitly; mempool and orphanage lookups do not interpret it
 * and simply find nothing. */
class GenTxid
{
    enum class Kind : uint8_t { TXID, WTXID, OUTID };
    Kind m_kind;
    uint256 m_hash;
    GenTxid(Kind kind, const uint256& hash) : m_kind(kind), m_hash(hash) {}

public:
    static GenTxid Txid(const uint256& hash) { return GenTxid{Kind::TXID, hash}; }
    static GenTxid Wtxid(const uint256& hash) { return GenTxid{Kind::WTXID, hash}; }
    static GenTxid Outid(const uint256& hash) { return GenTxid{Kind::OUTID, hash}; }
    bool IsWtxid() const { return m_kind == Kind::WTXID; }
    bool IsOutid() const { return m_kind == Kind::OUTID; }
    const uint256& GetHash() const LIFETIMEBOUND { return m_hash; }
    friend bool operator==(const GenTxid& a, const GenTxid& b) { return a.m_kind == b.m_kind && a.m_hash == b.m_hash; }
    friend bool operator<(const GenTxid& a, const GenTxid& b) { return std::tie(a.m_kind, a.m_hash) < std::tie(b.m_kind, b.m_hash); }
};

#endif // BITCOIN_PRIMITIVES_TRANSACTION_H
