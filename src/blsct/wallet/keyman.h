// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_WALLET_KEYMAN_H
#define NAVIO_BLSCT_WALLET_KEYMAN_H

#include <blsct/common.h>
#include <blsct/double_public_key.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <blsct/range_proof/bulletproofs_plus/amount_recovery_request.h>
#include <blsct/range_proof/bulletproofs_plus/amount_recovery_result.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/wallet/address.h>
#include <blsct/wallet/blinding_key.h>
#include <blsct/wallet/hdchain.h>
#include <blsct/wallet/helpers.h>
#include <blsct/wallet/import_wallet_type.h>
#include <blsct/wallet/keyring.h>
#include <btcsignals.h>
#include <logging.h>
#include <support/allocators/secure.h>
#include <util/bytevectorhash.h>
#include <util/strencodings.h>
#include <wallet/crypter.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/walletdb.h>

#include <map>
#include <optional>
#include <unordered_map>
#include <utility>

namespace blsct {
//! An external destination DoublePublicKey(view_key*G1, spend) imported for
//! watching (importblsctdestination). Neither key belongs to the wallet: the
//! wallet holds the private view scalar, which is enough to detect outputs
//! paid to the destination and to recover their amounts, but not to spend
//! them.
struct WatchedDestination {
    BlstScalar view_key;
    BlstG1Point spend_key;
    std::string label;
};

//! A match of an output against a watched destination.
struct WatchedDestinationMatch {
    DoublePublicKey destination;
    //! view_key * ephemeralKey: the recovery nonce of the output.
    BlstG1Point nonce;
};

const int64_t CHANGE_ACCOUNT = -1;
const int64_t STAKING_ACCOUNT = -2;

using SecureBytes = std::vector<unsigned char, secure_allocator<unsigned char>>;

//! An audit key as getblsctauditkey prints it: the private view key followed
//! by the public spend key.
struct AuditKey {
    BlstScalar view;
    BlstG1Point spend;
};

//! Decodes an audit key, or returns nullopt when it is not one: wrong length,
//! a view key that is zero or not below the group order (SetVch would
//! silently reduce it to a different key), or a spend key that is not a G1
//! subgroup point or is the identity. Wallet creation checks this before the
//! database exists, so a bad key leaves no wallet behind.
std::optional<AuditKey> DecodeAuditKey(const std::vector<unsigned char>& audit_key);

class Manager
{
protected:
    wallet::WalletStorage& m_storage;

public:
    explicit Manager(wallet::WalletStorage& storage) : m_storage(storage) {}
    virtual ~Manager()= default;

    virtual bool SetupGeneration(const std::vector<unsigned char>& seed, const SeedType& type, bool force = false, const std::string& seedphrase_extension = "", const std::optional<int64_t>& creation_time = std::nullopt) { return false; }

    /* Returns true if HD is enabled */
    virtual bool IsHDEnabled() const { return false; }
};

class KeyMan : public Manager, public KeyRing
{
private:
    blsct::HDChain m_hd_chain GUARDED_BY(cs_KeyStore);
    SecureBytes m_mnemonic_entropy GUARDED_BY(cs_KeyStore);
    std::vector<unsigned char> m_crypted_mnemonic_entropy GUARDED_BY(cs_KeyStore);
    std::unordered_map<CKeyID, blsct::HDChain, SaltedSipHasher> m_inactive_hd_chains GUARDED_BY(cs_KeyStore);
    //! Per-anchor build counter for recoverable blinding keys; see
    //! ReserveBlindingGeneration(). Not secret -- it is a counter, and it
    //! reveals nothing about any key.
    std::map<uint256, uint32_t> m_blinding_generations GUARDED_BY(cs_KeyStore);
    std::optional<int64_t> m_wallet_birthday;

    bool AddKeyPubKeyInner(const PrivateKey& key, const PublicKey& pubkey);
    bool AddCryptedKeyInner(const PublicKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret);

    bool SetupMnemonicFromEntropy(const std::vector<unsigned char>& entropy, const std::string& seedphrase_extension = "", const std::optional<int64_t>& creation_time = std::nullopt);

    //! The HD-enabled predicate, for callers already holding cs_KeyStore.
    //! IsHDEnabled() takes the lock and answers on its own; the master-key
    //! accessors need this answer and the id they return to come from the
    //! *same* acquisition, so they read both inside one WITH_LOCK instead.
    //! Defined once here so the three cannot drift apart.
    bool HasHDSeed() const EXCLUSIVE_LOCKS_REQUIRED(cs_KeyStore)
    {
        return !m_hd_chain.seed_id.IsNull();
    }


    wallet::WalletBatch* encrypted_batch GUARDED_BY(cs_KeyStore) = nullptr;

    using CryptedKeyMap = std::map<CKeyID, std::pair<PublicKey, std::vector<unsigned char>>>;
    using SubAddressMap = std::map<CKeyID, SubAddressIdentifier>;
    using SubAddressStrMap = std::map<SubAddress, CKeyID>;
    using SubAddressPoolMapSet = std::map<int64_t, std::set<uint64_t>>;
    using WatchOnlyScriptMap = std::map<CScriptID, wallet::CKeyMetadata>;
    using WatchOnlyNonceMap = std::map<CScriptID, blsct::PublicKey>;

    CryptedKeyMap mapCryptedKeys GUARDED_BY(cs_KeyStore);
    SubAddressMap mapSubAddresses GUARDED_BY(cs_KeyStore);
    SubAddressStrMap mapSubAddressesStr GUARDED_BY(cs_KeyStore);
    SubAddressPoolMapSet setSubAddressPool GUARDED_BY(cs_KeyStore);
    SubAddressPoolMapSet setSubAddressReservePool GUARDED_BY(cs_KeyStore);
    std::set<CScript> setWatchOnly GUARDED_BY(cs_KeyStore);
    WatchOnlyScriptMap m_script_metadata GUARDED_BY(cs_KeyStore);
    WatchOnlyNonceMap m_watch_only_nonces GUARDED_BY(cs_KeyStore);
    std::map<DoublePublicKey, WatchedDestination> m_watched_destinations GUARDED_BY(cs_KeyStore);
    //! Positive matches against m_watched_destinations, keyed by a hash of the
    //! output's (ephemeralKey, spendingKey). Matching costs one scalar
    //! multiplication per watched destination; the balance and listing paths
    //! ask IsMine about the same watched outputs repeatedly, so remember them.
    //! Cleared whenever a destination is removed.
    mutable std::map<uint256, WatchedDestinationMatch> m_watched_destination_matches GUARDED_BY(cs_KeyStore);

    //! Memoised elliptic-curve derivations behind the ownership and
    //! destination checks. Every balance, listing and coin-selection call asks
    //! IsMine/GetDestination about every wallet output, and each answer costs
    //! up to four G1 scalar multiplications; on a wallet with tens of
    //! thousands of transactions that made getwalletinfo, getbalances and the
    //! list* RPCs take seconds to minutes. All three maps hold pure functions
    //! of their key and the view/spend keys, so a hit is exactly the value a
    //! recomputation would give; `key_epoch` records the KeyRing key epoch the
    //! entries were derived under, and the cache is dropped when it moves.
    struct DerivationCache {
        uint64_t key_epoch{0};
        //! Compressed blinding key -> blindingKey * viewKey (affine).
        std::unordered_map<std::vector<unsigned char>, BlstG1Point, ByteVectorHash> nonces;
        //! Compressed nonce || compressed spending key -> hash id.
        std::unordered_map<std::vector<unsigned char>, CKeyID, ByteVectorHash> hash_ids;
        //! (account, address) -> derived subaddress.
        std::map<std::pair<int64_t, uint64_t>, SubAddress> sub_addresses;
    };
    //! Bound on each map. The nonce and hash id maps only take entries for
    //! outputs that may be ours (see CachedNonce()), so they grow with the
    //! wallet, not with the chain; a full map keeps what it holds and the
    //! values it cannot store are just recomputed on every call.
    static constexpr size_t MAX_DERIVATION_CACHE_ENTRIES{1 << 20};
    mutable Mutex m_derivation_mutex;
    mutable DerivationCache m_derivation_cache GUARDED_BY(m_derivation_mutex);
    //! The cache, emptied first if the keys changed since it was filled.
    DerivationCache& FreshDerivationCache() const EXCLUSIVE_LOCKS_REQUIRED(m_derivation_mutex);
    //! blindingKey * viewKey through the cache. Requires a valid view key.
    //! The value is stored only when `view_tag` is given and is the tag the
    //! nonce yields, i.e. when the output may be ours: a sync or rescan asks
    //! about every output on the chain, and storing the nonces of other
    //! people's outputs would grow the map with the chain. Without a tag the
    //! cache is only read.
    BlstG1Point CachedNonce(const BlstG1Point& blindingKey, std::optional<uint16_t> view_tag) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! CalculateHashId(nonce, spendingKey) through the cache, stored on the
    //! same terms as CachedNonce().
    CKeyID CachedHashId(const BlstG1Point& nonce, const BlstG1Point& spendingKey, std::optional<uint16_t> view_tag) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! The spending key GetHashId() derives `txout`'s hash id from: blsctData's,
    //! else the one in a standard script. Nullopt when there is none.
    std::optional<BlstG1Point> HashIdSpendingKey(const CTxOut& txout) const;
    //! How many outputs MatchWatchedDestination() checked against every
    //! destination, i.e. missed the cache (for tests).
    mutable uint64_t m_watched_destination_scans GUARDED_BY(cs_KeyStore){0};

    int64_t nTimeFirstKey GUARDED_BY(cs_KeyStore) = 0;
    //! Number of pre-generated SubAddresses
    int64_t m_keypool_size GUARDED_BY(cs_KeyStore){wallet::DEFAULT_KEYPOOL_SIZE};

    bool fDecryptionThoroughlyChecked = true;

public:
    KeyMan(wallet::WalletStorage& storage, int64_t keypool_size)
        : Manager(storage), KeyRing(), m_keypool_size(keypool_size) {}

    bool SetupGeneration(const std::vector<unsigned char>& seed, const SeedType& type = IMPORT_MASTER_KEY, bool force = false, const std::string& seedphrase_extension = "", const std::optional<int64_t>& creation_time = std::nullopt) override EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool IsHDEnabled() const override;

    void LoadMnemonicEntropy(const std::vector<unsigned char>& entropy)
    {
        LOCK(cs_KeyStore);
        m_mnemonic_entropy.assign(entropy.begin(), entropy.end());
    }

    void LoadCryptedMnemonicEntropy(const std::vector<unsigned char>& crypted_entropy)
    {
        LOCK(cs_KeyStore);
        m_crypted_mnemonic_entropy = crypted_entropy;
    }

    bool HasMnemonicEntropy() const
    {
        LOCK(cs_KeyStore);
        return !m_mnemonic_entropy.empty();
    }

    SecureBytes GetMnemonicEntropy() const
    {
        LOCK(cs_KeyStore);
        return m_mnemonic_entropy;
    }

    /* Returns true if the wallet can generate new keys */
    bool CanGenerateKeys() const;

    /* Generates a new HD seed (will not be activated) */
    PrivateKey GenerateNewSeed();

    /* Set the current HD seed (will reset the chain child index counters)
       Sets the seed's version based on the current wallet version (so the
       caller must ensure the current wallet version is correct before calling
       this function). */
    void SetHDSeed(const PrivateKey& key, const std::optional<int64_t>& creation_time = std::nullopt);

    //! The wallet's genuine creation time, when known: recorded at setup for
    //! freshly created wallets (their creation instant) and for restores from
    //! a birthday mnemonic (the decoded time), persisted in the wallet DB. It
    //! is deliberately NOT inferred for other restores (e.g. a plain 24-word
    //! mnemonic), whose on-chain history can predate this instantiation.
    std::optional<int64_t> GetWalletBirthday() const { return m_wallet_birthday; }

    //! Persist a genuine-birthday record for this wallet (see above). Only
    //! called by the wallet-creation flow when the creation time is truly
    //! known.
    bool WriteWalletBirthday(int64_t birthday);

    //! Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const PrivateKey& key, const PublicKey& pubkey) override;
    bool AddViewKey(const PrivateKey& key, const PublicKey& pubkey) override;
    bool AddSpendKey(const PublicKey& pubkey) override;

    //! Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const PrivateKey& key, const PublicKey& pubkey);
    bool LoadViewKey(const PrivateKey& key, const PublicKey& pubkey);
    bool LoadSpendKey(const PublicKey& pubkey);
    //! Adds an encrypted key to the store, and saves it to disk.
    bool AddCryptedKey(const PublicKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret);
    //! Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedKey(const PublicKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret, bool checksum_valid);
    bool AddKeyPubKeyWithDB(wallet::WalletBatch& batch, const PrivateKey& secret, const PublicKey& pubkey) EXCLUSIVE_LOCKS_REQUIRED(cs_KeyStore);
    bool AddSubAddressPoolWithDB(wallet::WalletBatch& batch, const SubAddressIdentifier& id, const SubAddress& subAddress);
    bool AddSubAddressPoolInner(const SubAddressIdentifier& id);

    /* KeyRing overrides */
    bool HaveKey(const CKeyID& address) const override;
    bool GetKey(const CKeyID& address, PrivateKey& keyOut) const override;

    bool Encrypt(const wallet::CKeyingMaterial& master_key, wallet::WalletBatch* batch);
    bool CheckDecryptionKey(const wallet::CKeyingMaterial& master_key, bool accept_no_keys);
    void ClearMnemonicEntropy();

    SubAddress GenerateNewSubAddress(const int64_t& account, SubAddressIdentifier& id) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    SubAddress GetSubAddress(const SubAddressIdentifier& id = {0, 0}) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    util::Result<CTxDestination> GetNewDestination(const int64_t& account = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);

    /* Set the HD chain model (chain child index counters) and writes it to the database */
    void AddHDChain(const blsct::HDChain& chain);
    void LoadHDChain(const blsct::HDChain& chain);
    /* Returns a snapshot of the HD chain model. Deliberately by value: a
       reference would let the caller keep reading m_hd_chain after cs_KeyStore
       is released, which the GUARDED_BY annotation cannot detect. */
    blsct::HDChain GetHDChain() const
    {
        LOCK(cs_KeyStore);
        return m_hd_chain;
    }
    void AddInactiveHDChain(const blsct::HDChain& chain);

    //! Load metadata (used by LoadWallet)
    void LoadKeyMetadata(const CKeyID& keyID, const wallet::CKeyMetadata& metadata);
    void UpdateTimeFirstKey(int64_t nCreateTime) EXCLUSIVE_LOCKS_REQUIRED(cs_KeyStore);

    bool DeleteRecords();
    bool DeleteKeys();

    /** Detect ownership of outputs **/
    bool IsMine(const CTxOut& txout) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex)
    {
        return IsMineMode(txout) != wallet::ISMINE_NO;
    };
    /**
     * Classify ownership of a BLSCT output. Returns one of:
     *   ISMINE_SPENDABLE_BLSCT          - paid to one of our subaddresses; the
     *                                     wallet can derive the spending key
     *                                     and produce a signature.
     *   ISMINE_STAKED_COMMITMENT_BLSCT  - same, for staked commitments.
     *   ISMINE_WATCH_ONLY               - the wallet only has decryption
     *                                     material via an imported scriptPubKey
     *                                     (e.g. an HTLC imported with
     *                                     importblsctscript). The amount can
     *                                     be recovered, but no signing key
     *                                     is available.
     *   ISMINE_NO                       - not ours.
     */
    wallet::isminetype IsMineMode(const CTxOut& txout) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool IsMine(const CScript& script) const;

    //! The nonce an output addressed to this wallet would share with us:
    //! blindingKey * ourViewKey — the expensive part of the ownership test
    //! (one BLS12-381 G1 scalar multiplication) and the intermediate every
    //! downstream check derives from (view tag via ViewTagFromNonce, hash id
    //! via CalculateHashId). Both MarkUnusedSubAddress and IsMineMode need it
    //! per output during a scan; compute it ONCE with this and pass it to the
    //! overloads below so the dominant per-output cost is paid a single time.
    //! Returns nullopt when the output cannot be ours (no view key / not a
    //! BLSCT output / zero blinding key) or when derivation throws (malformed
    //! blsctData), so callers outside a handler stay exception-safe.
    std::optional<BlstG1Point> GetExpectedNonce(const CTxOut& txout) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! IsMineMode / IsMine / MarkUnusedSubAddress variants that take the
    //! precomputed nonce instead of re-deriving it. A nullopt nonce (output
    //! cannot be a BLSCT output of ours) makes the BLSCT ownership checks
    //! fail without any EC work, falling through to the scriptPubKey
    //! watch-only path exactly as the original did. The hash id is computed
    //! from the nonce directly, so these need no view key access at all.
    wallet::isminetype IsMineMode(const CTxOut& txout, const std::optional<BlstG1Point>& expectedNonce) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool IsMine(const blsct::PublicKey& spendingKey, const uint16_t& viewTag, const std::optional<BlstG1Point>& expectedNonce) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! The id of the subaddress `txout` would pay, to look up among ours.
    //! Deriving it takes the view key: std::nullopt for a wallet without one
    //! (blank, or private keys disabled), which owns no subaddress. An output
    //! no subaddress could match gets a null id.
    std::optional<CKeyID> GetHashId(const CTxOut& txout) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! Same key selection as GetHashId(txout), but derives the id from a
    //! precomputed nonce (blindingKey * viewKey), so it needs no view key and
    //! pays no extra scalar multiplication.
    CKeyID GetHashId(const CTxOut& txout, const BlstG1Point& expectedNonce) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    std::optional<CKeyID> GetHashId(const blsct::PublicKey& blindingKey, const blsct::PublicKey& spendingKey) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! Entries in each derivation cache map (for tests).
    struct DerivationCacheSizes {
        size_t nonces;
        size_t hash_ids;
        size_t sub_addresses;
    };
    DerivationCacheSizes GetDerivationCacheSizes() const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! An output's keys, for WarmDerivationCache().
    struct OutputKeys {
        BlstG1Point blinding_key;
        //! Zero when the output has none (no hash id is derived then).
        BlstG1Point spending_key;
        uint16_t view_tag;
    };
    //! Fills the derivation cache for these outputs on up to `threads`
    //! threads, so the first balance and listing calls after a wallet loads
    //! do not derive them one by one. As elsewhere, only outputs whose view
    //! tag matches are cached, and only those get a hash id derived. A thread
    //! that cannot be started just leaves its share to the others (see
    //! Common::RunWorkers()). Returns how many outputs were cached, or nullopt
    //! without a view key.
    std::optional<size_t> WarmDerivationCache(const std::vector<OutputKeys>& outputs, size_t threads,
                                              const Common::ThreadSpawner& spawn = Common::SpawnThread) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    CTxDestination GetDestination(const CTxOut& txout) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    //! GetDestination(), or else the watched destination `txout` pays.
    CTxDestination GetOwnOrWatchedDestination(const CTxOut& txout) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    blsct::PrivateKey GetMasterSeedKey() const;

    //! The 32-byte seed material recoverable output blinding keys are derived
    //! from: the master seed key's scalar, big-endian and zero-padded (see
    //! blsct/wallet/blinding_key.h).
    //!
    //! Returns std::nullopt rather than throwing when the seed is not
    //! reachable -- no HD chain, or an encrypted wallet that is locked -- so
    //! the transaction factory can fall back to random blinding keys instead
    //! of failing the send.
    std::optional<std::vector<unsigned char>> GetBlindingSeed() const;

    //! Claim the next build generation for `anchor`, persisting the bump.
    //!
    //! The derivation is a pure function of (seed, anchor, ordinal), so a
    //! wallet that rebuilds over the same inputs -- abandon or evict and
    //! resend, coin selection being deterministic -- would otherwise derive
    //! the SAME blinding scalar for a DIFFERENT amount, and two such published
    //! range proofs reuse the prover's whole randomness. The generation is
    //! what makes each build distinct, so it must be claimed exactly once per
    //! build and must survive a restart: a generation that is forgotten is a
    //! generation that gets reused.
    //!
    //! Returns std::nullopt when the bump could not be persisted, or when the
    //! anchor's generations are exhausted (MAX_GENERATION_SEARCH): recovery
    //! never searches past that bound, so a key derived there could not be
    //! re-derived either. The caller must then fall back to a RANDOM scalar --
    //! never to a derived one, which would be the reuse this exists to prevent.
    std::optional<uint32_t> ReserveBlindingGeneration(const Outid& anchor);

    //! Wallet open; does not write back.
    void LoadBlindingGeneration(const uint256& anchor, uint32_t generation)
    {
        LOCK(cs_KeyStore);
        m_blinding_generations[anchor] = generation;
    }

    //! Recover the blinding scalar of `out`, given the inputs of the
    //! transaction that contains it. std::nullopt when this wallet's seed did
    //! not create the output -- including every output created before
    //! recoverable blinding keys existed, which used a discarded random
    //! scalar and is permanently unrecoverable.
    //!
    //! Self-verifying: a returned scalar k satisfies k*G ==
    //! out.blsctData.ephemeralKey, so a result is proof of authorship rather
    //! than an assumption.
    //!
    //! `ownInputs` are the outpoints of the inputs this wallet recognises as
    //! spending its own outputs. They give the canonical anchor, which is
    //! tried first and normally hits immediately. Leaving them out is safe --
    //! recovery then scans every input of `vin`, which is slower but reaches
    //! the same answer -- and is the right thing to do when ownership cannot
    //! be established, e.g. after a partial rescan.
    std::optional<BlstScalar> RecoverOutputBlindingKey(const std::vector<CTxIn>& vin, const CTxOut& out,
                                                       const std::vector<COutPoint>& ownInputs = {}) const;
    bool HaveViewKey() const { return fViewKeyDefined && viewKey.IsValid(); }
    blsct::PrivateKey GetPrivateViewKey() const;
    blsct::PublicKey GetPublicSpendingKey() const;
    blsct::PrivateKey GetMasterTokenKey() const;
    //! Private keys are disabled and no HD seed is stored: an audit-key or a
    //! keyless wallet, neither with a private spend key. The flag alone is not
    //! enough, older wallets carrying it can hold a seed. A wallet without the
    //! flag whose spend key cannot be read is broken, and GetSpendingKey()
    //! keeps throwing for it.
    bool LacksSpendKeyByDesign() const
    {
        return m_storage.IsWalletFlagSet(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS) && !IsHDEnabled();
    }
    blsct::PrivateKey GetSpendingKey() const;
    bool GetSpendingKeyForOutput(const CTxOut& out, blsct::PrivateKey& key) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool GetSpendingKeyForOutput(const CTxOut& out, const CKeyID& id, blsct::PrivateKey& key) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool GetSpendingKeyForOutput(const CTxOut& out, const SubAddressIdentifier& id, blsct::PrivateKey& key) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    // `threads` caps the view-tag and amount-recovery worker pools; 0 means
    // std::thread::hardware_concurrency().
    bulletproofs_plus::AmountRecoveryResult<Blst> RecoverOutputs(const std::vector<CTxOut>& outs, size_t threads = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bulletproofs_plus::AmountRecoveryResult<Blst> RecoverOutputsWithNonce(const std::vector<CTxOut>& outs, const Point& nonce);

    blsct::PrivateKey GetTokenKey(const uint256& tokenId) const;
    blsct::PrivateKey GetTokenKey(const blsct::PublicKey& tokenPublicKey) const { return GetTokenKey(tokenPublicKey.GetHash()); };

    /** SubAddress keypool */
    void LoadSubAddress(const CKeyID& hashId, const SubAddressIdentifier& index);
    bool AddSubAddress(const CKeyID& hashId, const SubAddressIdentifier& index);
    bool HaveSubAddress(const CKeyID& hashId) const EXCLUSIVE_LOCKS_REQUIRED(cs_KeyStore);
    bool GetSubAddress(const CKeyID& hashId, SubAddress& address) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool GetSubAddressId(const CKeyID& hashId, SubAddressIdentifier& subAddId) const;
    void LoadSubAddressStr(const SubAddress& subAddress, const CKeyID& hashId);
    bool AddSubAddressStr(const SubAddress& subAddress, const CKeyID& hashId);
    bool HaveSubAddressStr(const SubAddress& subAddress) const;
    bool NewSubAddressPool(const int64_t& account = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool TopUp(const unsigned int& size = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    bool TopUpAccount(const int64_t& account, const unsigned int& size = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    std::optional<wallet::WalletDestination> MarkUnusedSubAddress(const CTxOut& txout) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    std::optional<wallet::WalletDestination> MarkUnusedSubAddress(const CTxOut& txout, const BlstG1Point& expectedNonce) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    void ReserveSubAddressFromPool(const int64_t& account, int64_t& nIndex, SubAddressPool& keypool) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    void KeepSubAddress(const SubAddressIdentifier& id);
    void ReturnSubAddress(const SubAddressIdentifier& id);
    bool GetSubAddressFromPool(const int64_t& account, CKeyID& result, SubAddressIdentifier& id) EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);
    int64_t GetOldestSubAddressPoolTime(const int64_t& account);
    int GetSubAddressPoolSize(const int64_t& account) const;

    bool OutputIsChange(const CTxOut& out) const EXCLUSIVE_LOCKS_REQUIRED(!m_derivation_mutex);

    int64_t GetTimeFirstKey() const;

    //! Load the persisted birthday record (if any) during wallet open.
    void LoadWalletBirthday(int64_t birthday) { m_wallet_birthday = birthday; }

    /** Keypool has new keys */
    btcsignals::signal<void()>
        NotifyCanGetAddressesChanged;

    // Map from Key ID to key metadata.
    std::map<CKeyID, wallet::CKeyMetadata> mapKeyMetadata GUARDED_BY(cs_KeyStore);

    /** Prepends the wallet name in logging output to ease debugging in multi-wallet use cases */
    template <typename... Params>
    void WalletLogPrintf(std::string fmt, Params... parameters) const
    {
        LogPrintf(("%s " + fmt).c_str(), m_storage.GetDisplayName(), parameters...);
    };

    // Helper function to extract spending key from OP_BLSCHECKSIG script
    bool ExtractSpendingKeyFromScript(const CScript& script, blsct::PublicKey& spendingKey) const;

    // Extract all PublicKey::SIZE-byte BLS public keys from a script (for HTLC and other complex scripts)
    bool ExtractAllSpendingKeysFromScript(const CScript& script, std::vector<blsct::PublicKey>& spendingKeys) const;

    /** Watch-only script management */
    bool AddWatchOnly(const CScript& script, const std::optional<blsct::PublicKey>& recovery_nonce = std::nullopt);
    //! Whether any script (importblsctscript) or destination
    //! (importblsctdestination) is watched.
    bool HaveWatchOnly() const;
    void LoadWatchOnly(const CScript& script);
    void LoadWatchOnlyRecoveryNonce(const CScript& script, const blsct::PublicKey& nonce);
    std::optional<blsct::PublicKey> GetWatchOnlyRecoveryNonce(const CScript& script) const;

    /** Watched external destinations (importblsctdestination) */
    //! Persist and start watching DoublePublicKey(view_key*G1, spend_key).
    //! Returns the destination, or nullopt if it could not be written.
    std::optional<DoublePublicKey> AddWatchedDestination(const BlstScalar& view_key, const BlstG1Point& spend_key, const std::string& label);
    //! Load a stored destination. Returns false if `destination` (the
    //! record's key) is not DoublePublicKey(view_key*G1, spend_key).
    bool LoadWatchedDestination(const DoublePublicKey& destination, const BlstScalar& view_key, const std::string& label);
    //! Stop watching a destination. Returns false if it was not watched or
    //! could not be erased from the database.
    bool RemoveWatchedDestination(const DoublePublicKey& destination);
    std::map<DoublePublicKey, WatchedDestination> GetWatchedDestinations() const;
    //! Each watched destination with its label, keyed as the wallet RPCs hold addresses.
    std::map<CTxDestination, std::string> GetWatchedDestinationLabels() const;
    //! The label of a watched destination, or nullopt if it is not watched.
    std::optional<std::string> GetWatchedDestinationLabel(const DoublePublicKey& destination) const;
    //! See m_watched_destination_scans.
    uint64_t GetWatchedDestinationScans() const;
    //! The watched destination `txout` pays to, with its recovery nonce.
    std::optional<WatchedDestinationMatch> MatchWatchedDestination(const CTxOut& txout) const;
    //! The nonce that recovers the amount of a watch-only output: the
    //! imported script's recovery nonce, else the watched destination's.
    std::optional<BlstG1Point> GetWatchOnlyNonce(const CTxOut& txout) const;
};
} // namespace blsct

#endif // NAVIO_BLSCT_WALLET_KEYMAN_H
