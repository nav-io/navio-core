// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/common.h>
#include <blsct/eip_2333/bls12_381_keygen.h>
#include <blsct/wallet/keyman.h>
#include <hash.h>
#include <mnemonic/mnemonic.h>
#include <script/script.h>
#include <support/cleanse.h>
#include <wallet/walletdb.h>

#include <random.h>

#include <atomic>
#include <span>
#include <thread>

namespace blsct {
bool KeyMan::IsHDEnabled() const
{
    LOCK(cs_KeyStore);
    return HasHDSeed();
}

bool KeyMan::CanGenerateKeys() const
{
    // A wallet can generate keys if it has an HD seed (IsHDEnabled)
    return IsHDEnabled();
}

bool KeyMan::AddKeyPubKeyInner(const PrivateKey& key, const PublicKey& pubkey)
{
    // Check if encryption keys exist first (doesn't require lock)
    if (!m_storage.HasEncryptionKeys()) {
        LOCK(cs_KeyStore);
        return KeyRing::AddKeyPubKey(key, pubkey);
    }

    // If encryption keys exist, we need cs_wallet to call GetEncryptionKey()
    // Acquire cs_wallet first, then cs_KeyStore to maintain consistent lock ordering
    LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
    if (m_storage.IsLocked()) {
        return false;
    }

    std::vector<unsigned char> vchCryptedSecret;
    auto keyVch = key.GetScalar().GetVch();
    wallet::CKeyingMaterial vchSecret(keyVch.begin(), keyVch.end());
    if (!wallet::EncryptSecret(m_storage.GetEncryptionKey(), vchSecret, pubkey.GetHash(), vchCryptedSecret)) {
        return false;
    }

    if (!AddCryptedKey(pubkey, vchCryptedSecret)) {
        return false;
    }
    return true;
}

bool KeyMan::AddKeyPubKey(const PrivateKey& secret, const PublicKey& pubkey)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    return KeyMan::AddKeyPubKeyWithDB(batch, secret, pubkey);
}

bool KeyMan::AddViewKey(const PrivateKey& secret, const PublicKey& pubkey)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    AssertLockHeld(cs_KeyStore);

    if (!fViewKeyDefined) {
        KeyRing::AddViewKey(secret, pubkey);

        return batch.WriteViewKey(pubkey, secret,
                                  mapKeyMetadata[pubkey.GetID()]);
    }
    return true;
}

bool KeyMan::AddSpendKey(const PublicKey& pubkey)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    AssertLockHeld(cs_KeyStore);
    if (!fSpendKeyDefined) {
        KeyRing::AddSpendKey(pubkey);
        if (!batch.WriteSpendKey(pubkey))
            return false;
    }

    return true;
}

bool KeyMan::AddKeyPubKeyWithDB(wallet::WalletBatch& batch, const PrivateKey& secret, const PublicKey& pubkey)
{
    AssertLockHeld(cs_KeyStore);

    bool needsDB = !encrypted_batch;
    if (needsDB) {
        encrypted_batch = &batch;
    }
    if (!AddKeyPubKeyInner(secret, pubkey)) {
        if (needsDB) encrypted_batch = nullptr;
        return false;
    }
    if (needsDB) encrypted_batch = nullptr;

    if (!m_storage.HasEncryptionKeys()) {
        return batch.WriteKey(pubkey,
                              secret,
                              mapKeyMetadata[pubkey.GetID()]);
    }
    return true;
}

bool KeyMan::AddSubAddressPoolWithDB(wallet::WalletBatch& batch, const SubAddressIdentifier& id, const SubAddress& subAddress)
{
    LOCK(cs_KeyStore);

    setSubAddressPool[id.account].insert(id.address);

    return batch.WriteSubAddressPool(id, SubAddressPool(subAddress.GetKeys().GetID()));
}

bool KeyMan::AddSubAddressPoolInner(const SubAddressIdentifier& id)
{
    LOCK(cs_KeyStore);

    setSubAddressPool[id.account].insert(id.address);

    return true;
}

bool KeyMan::LoadCryptedKey(const PublicKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret, bool checksum_valid)
{
    // Set fDecryptionThoroughlyChecked to false when the checksum is invalid
    if (!checksum_valid) {
        fDecryptionThoroughlyChecked = false;
    }

    return AddCryptedKeyInner(vchPubKey, vchCryptedSecret);
}

bool KeyMan::AddCryptedKeyInner(const PublicKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    assert(mapKeys.empty());

    mapCryptedKeys[vchPubKey.GetID()] = make_pair(vchPubKey, vchCryptedSecret);
    return true;
}

bool KeyMan::AddCryptedKey(const PublicKey& vchPubKey,
                           const std::vector<unsigned char>& vchCryptedSecret)
{
    if (!AddCryptedKeyInner(vchPubKey, vchCryptedSecret))
        return false;
    {
        LOCK(cs_KeyStore);
        if (encrypted_batch)
            return encrypted_batch->WriteCryptedKey(vchPubKey,
                                                    vchCryptedSecret,
                                                    mapKeyMetadata[vchPubKey.GetID()]);
        else
            return wallet::WalletBatch(m_storage.GetDatabase()).WriteCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[vchPubKey.GetID()]);
    }
}

PrivateKey KeyMan::GenerateNewSeed()
{
    std::vector<unsigned char> seed(32);
    GetStrongRandBytes(seed);
    return BLS12_381_KeyGen::derive_master_SK(seed);
}

void KeyMan::LoadHDChain(const blsct::HDChain& chain)
{
    LOCK(cs_KeyStore);
    m_hd_chain = chain;
}

void KeyMan::AddHDChain(const blsct::HDChain& chain)
{
    LOCK(cs_KeyStore);
    // Store the new chain
    if (!wallet::WalletBatch(m_storage.GetDatabase()).WriteBLSCTHDChain(chain)) {
        throw std::runtime_error(std::string(__func__) + ": writing chain failed");
    }
    // When there's an old chain, add it as an inactive chain as we are now rotating hd chains
    if (!m_hd_chain.seed_id.IsNull()) {
        AddInactiveHDChain(m_hd_chain);
    }

    m_hd_chain = chain;
}

void KeyMan::AddInactiveHDChain(const blsct::HDChain& chain)
{
    LOCK(cs_KeyStore);
    assert(!chain.seed_id.IsNull());
    m_inactive_hd_chains[chain.seed_id] = chain;
}


void KeyMan::SetHDSeed(const PrivateKey& key, const std::optional<int64_t>& creation_time)
{
    LOCK(cs_KeyStore);
    // store the keyid (hash160) together with
    // the child index counter in the database
    // as a hdchain object
    blsct::HDChain newHdChain;

    auto seed = key.GetPublicKey();
    auto childKey = FromSeedToChildKey(key.GetScalar());
    auto transactionKey = FromChildToTransactionKey(childKey);
    auto blindingKey = PrivateKey(FromChildToBlindingKey(childKey));
    const CKeyID blinding_id = blindingKey.GetPublicKey().GetID();
    auto tokenKey = PrivateKey(FromChildToTokenKey(childKey));
    auto viewKey = PrivateKey(FromTransactionToViewKey(transactionKey));
    auto spendKey = PrivateKey(FromTransactionToSpendKey(transactionKey));

    newHdChain.nVersion = blsct::HDChain::VERSION_HD_BASE;
    newHdChain.seed_id = key.GetPublicKey().GetID();
    newHdChain.spend_id = spendKey.GetPublicKey().GetID();
    newHdChain.view_id = viewKey.GetPublicKey().GetID();
    newHdChain.token_id = tokenKey.GetPublicKey().GetID();

    int64_t nCreationTime = creation_time.value_or(GetTime());
    if (creation_time.has_value()) {
        // The wallet's birthday is genuinely known (fresh creation or a
        // birthday-mnemonic restore): record it in-session too, so the birth
        // time is right without waiting for the metadata reload at restart.
        nTimeFirstKey = *creation_time;
    }

    wallet::CKeyMetadata spendMetadata(nCreationTime);
    wallet::CKeyMetadata viewMetadata(nCreationTime);
    wallet::CKeyMetadata blindingMetadata(nCreationTime);
    wallet::CKeyMetadata tokenMetadata(nCreationTime);

    spendMetadata.hdKeypath = "spend";
    spendMetadata.has_key_origin = false;
    spendMetadata.hd_seed_id = newHdChain.spend_id;

    viewMetadata.hdKeypath = "view";
    viewMetadata.has_key_origin = false;
    viewMetadata.hd_seed_id = newHdChain.view_id;

    blindingMetadata.hdKeypath = "blinding";
    blindingMetadata.has_key_origin = false;
    blindingMetadata.hd_seed_id = blinding_id;

    tokenMetadata.hdKeypath = "token";
    tokenMetadata.has_key_origin = false;
    tokenMetadata.hd_seed_id = newHdChain.token_id;

    // mem store the metadata
    mapKeyMetadata[newHdChain.spend_id] = spendMetadata;
    mapKeyMetadata[newHdChain.view_id] = viewMetadata;
    mapKeyMetadata[blinding_id] = blindingMetadata;
    mapKeyMetadata[newHdChain.token_id] = tokenMetadata;

    // write the keys to the database
    if (!AddKeyPubKey(key, seed))
        throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");

    if (!AddKeyPubKey(spendKey, spendKey.GetPublicKey()))
        throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");

    if (!AddSpendKey(spendKey.GetPublicKey()))
        throw std::runtime_error(std::string(__func__) + ": AddSpendKey failed");

    if (!AddViewKey(viewKey, viewKey.GetPublicKey()))
        throw std::runtime_error(std::string(__func__) + ": AddViewKey failed");

    if (!AddKeyPubKey(tokenKey, tokenKey.GetPublicKey()))
        throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");

    if (!AddKeyPubKey(blindingKey, blindingKey.GetPublicKey()))
        throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");

    AddHDChain(newHdChain);
    NotifyCanGetAddressesChanged();
}

bool KeyMan::SetupMnemonicFromEntropy(const std::vector<unsigned char>& entropy, const std::string& seedphrase_extension, const std::optional<int64_t>& creation_time)
{
    auto masterKey = [&] {
        if (seedphrase_extension.empty()) {
            // Legacy derivation: master key directly from the entropy
            return PrivateKey(BLS12_381_KeyGen::derive_master_SK(entropy));
        }
        // BIP-39: stretch the mnemonic sentence + passphrase (the seedphrase
        // extension) into a 64-byte seed
        std::string words = mnemonic::EntropyToMnemonic(entropy);
        auto seed = mnemonic::MnemonicToSeed(words, seedphrase_extension);
        memory_cleanse(words.data(), words.size());
        auto key = PrivateKey(BLS12_381_KeyGen::derive_master_SK(seed));
        memory_cleanse(seed.data(), seed.size());
        return key;
    }();
    SetHDSeed(masterKey, creation_time);
    LoadMnemonicEntropy(entropy);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    if (m_storage.HasEncryptionKeys()) {
        // GetEncryptionKey() reads wallet state guarded by cs_wallet and the IV
        // comes from m_hd_chain, so both locks are needed here. Acquire
        // cs_wallet first, then cs_KeyStore, to maintain consistent lock
        // ordering.
        LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
        wallet::CKeyingMaterial plaintext(entropy.begin(), entropy.end());
        std::vector<unsigned char> crypted_entropy;
        uint256 iv = Hash(m_hd_chain.seed_id);
        if (!wallet::EncryptSecret(m_storage.GetEncryptionKey(), plaintext, iv, crypted_entropy)) {
            return false;
        }
        batch.WriteCryptedBLSCTMnemonicEntropy(crypted_entropy);
        LoadCryptedMnemonicEntropy(crypted_entropy);
    } else {
        batch.WriteBLSCTMnemonicEntropy(entropy);
    }
    return true;
}

std::optional<AuditKey> DecodeAuditKey(const std::vector<unsigned char>& audit_key)
{
    if (audit_key.size() != BlstScalar::SERIALIZATION_SIZE + BlstG1Point::SERIALIZATION_SIZE) return std::nullopt;
    const std::vector<unsigned char> viewVch(audit_key.begin(), audit_key.begin() + BlstScalar::SERIALIZATION_SIZE);
    const std::vector<unsigned char> spendingVch(audit_key.begin() + BlstScalar::SERIALIZATION_SIZE, audit_key.end());

    AuditKey ret;
    ret.view.SetVch(viewVch);
    if (ret.view.GetVch() != viewVch || ret.view.IsZero()) return std::nullopt;

    // SetVch leaves the identity behind on failure, and a spend key carrying
    // it would import "successfully" into a wallet watching sub-addresses
    // that are not the audited wallet's.
    if (!ret.spend.SetVch(spendingVch) || ret.spend.IsZero()) return std::nullopt;
    return ret;
}

bool KeyMan::SetupGeneration(const std::vector<unsigned char>& seed, const SeedType& type, bool force, const std::string& seedphrase_extension, const std::optional<int64_t>& creation_time)
{
    if ((CanGenerateKeys() && !force) || m_storage.IsLocked()) {
        return false;
    }

    if (seed.size() == 32 && type == IMPORT_MNEMONIC) {
        if (!SetupMnemonicFromEntropy(seed, seedphrase_extension, creation_time)) return false;
    } else if (seed.size() == 32 && type == IMPORT_MASTER_KEY) {
        BlstScalar scalarSeed;
        scalarSeed.SetVch(seed);
        SetHDSeed(scalarSeed, creation_time);
    } else if (seed.size() == 80 && type == IMPORT_VIEW_KEY) {
        // Checked before anything is stored.
        const auto audit_key{DecodeAuditKey(seed)};
        if (!audit_key) return false;

        if (!AddViewKey(audit_key->view, PrivateKey(audit_key->view).GetPublicKey()))
            throw std::runtime_error(std::string(__func__) + ": AddViewKey failed");

        if (!AddSpendKey(audit_key->spend))
            throw std::runtime_error(std::string(__func__) + ": AddSpendKey failed");
    } else if (seed.empty()) {
        std::vector<unsigned char> entropy(32);
        GetStrongRandBytes(entropy);
        if (!SetupMnemonicFromEntropy(entropy, seedphrase_extension, creation_time)) return false;
    } else {
        return false;
    }

    if (!NewSubAddressPool() || !NewSubAddressPool(-1) || !NewSubAddressPool(-2)) {
        return false;
    }
    return true;
}

bool KeyMan::CheckDecryptionKey(const wallet::CKeyingMaterial& master_key, bool accept_no_keys)
{
    {
        LOCK(cs_KeyStore);
        assert(mapKeys.empty());

        bool keyPass = mapCryptedKeys.empty(); // Always pass when there are no encrypted keys
        bool keyFail = false;
        CryptedKeyMap::const_iterator mi = mapCryptedKeys.begin();
        wallet::WalletBatch batch(m_storage.GetDatabase());
        for (; mi != mapCryptedKeys.end(); ++mi) {
            const PublicKey& vchPubKey = (*mi).second.first;
            const std::vector<unsigned char>& vchCryptedSecret = (*mi).second.second;
            PrivateKey key;
            if (!wallet::DecryptKey(master_key, vchCryptedSecret, vchPubKey, key)) {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
            else {
                // Rewrite these encrypted keys with checksums
                batch.WriteCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[vchPubKey.GetID()]);
            }
        }
        if (keyPass && keyFail) {
            LogPrintf("The wallet is probably corrupted: Some keys decrypt but not all.\n");
            throw std::runtime_error(std::string(__func__) + ": Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.");
        }
        if (keyFail || (!keyPass && !accept_no_keys))
            return false;
        fDecryptionThoroughlyChecked = true;

        // Decrypt mnemonic entropy if present
        if (!m_crypted_mnemonic_entropy.empty() && m_mnemonic_entropy.empty()) {
            wallet::CKeyingMaterial plaintext;
            uint256 iv = Hash(m_hd_chain.seed_id);
            if (!wallet::DecryptSecret(master_key, m_crypted_mnemonic_entropy, iv, plaintext)) {
                LogPrintf("Failed to decrypt mnemonic entropy\n");
                return false;
            }
            m_mnemonic_entropy.assign(plaintext.begin(), plaintext.end());
        }
    }
    return true;
}

void KeyMan::ClearMnemonicEntropy()
{
    LOCK(cs_KeyStore);
    m_mnemonic_entropy.clear();
}

void KeyMan::LoadKeyMetadata(const CKeyID& keyID, const wallet::CKeyMetadata& meta)
{
    LOCK(cs_KeyStore);
    UpdateTimeFirstKey(meta.nCreateTime);
    mapKeyMetadata[keyID] = meta;
}

bool KeyMan::LoadKey(const PrivateKey& key, const PublicKey& pubkey)
{
    return AddKeyPubKeyInner(key, pubkey);
}

bool KeyMan::LoadViewKey(const PrivateKey& key, const PublicKey& pubkey)
{
    return KeyRing::AddViewKey(key, pubkey);
}

bool KeyMan::LoadSpendKey(const PublicKey& pubkey)
{
    return KeyRing::AddSpendKey(pubkey);
}

/**
 * Update wallet first key creation time. This should be called whenever keys
 * are added to the wallet, with the oldest key creation time.
 */
void KeyMan::UpdateTimeFirstKey(int64_t nCreateTime)
{
    AssertLockHeld(cs_KeyStore);
    if (nCreateTime <= 1) {
        // Cannot determine birthday information, so set the wallet birthday to
        // the beginning of time.
        nTimeFirstKey = 1;
    } else if (!nTimeFirstKey || nCreateTime < nTimeFirstKey) {
        nTimeFirstKey = nCreateTime;
    }
}

SubAddress KeyMan::GetSubAddress(const SubAddressIdentifier& id) const
{
    const std::pair<int64_t, uint64_t> key{id.account, id.address};
    {
        LOCK(m_derivation_mutex);
        auto& cache = FreshDerivationCache();
        if (const auto it = cache.sub_addresses.find(key); it != cache.sub_addresses.end()) return it->second;
    }
    const uint64_t epoch = GetKeyEpoch();
    SubAddress ret = DeriveSubAddress(viewKey, spendPublicKey, id);
    LOCK(m_derivation_mutex);
    auto& cache = FreshDerivationCache();
    // Keys changed while deriving: the result may be from either set, so do
    // not keep it.
    if (cache.key_epoch != epoch) return ret;
    if (cache.sub_addresses.size() < MAX_DERIVATION_CACHE_ENTRIES) cache.sub_addresses.emplace(key, ret);
    return ret;
}

KeyMan::DerivationCache& KeyMan::FreshDerivationCache() const
{
    AssertLockHeld(m_derivation_mutex);
    const uint64_t epoch = GetKeyEpoch();
    if (m_derivation_cache.key_epoch != epoch) {
        m_derivation_cache = DerivationCache{};
        m_derivation_cache.key_epoch = epoch;
    }
    return m_derivation_cache;
}

BlstG1Point KeyMan::CachedNonce(const BlstG1Point& blindingKey, std::optional<uint16_t> view_tag) const
{
    std::vector<unsigned char> key = blindingKey.GetVch();
    {
        LOCK(m_derivation_mutex);
        auto& cache = FreshDerivationCache();
        if (const auto it = cache.nonces.find(key); it != cache.nonces.end()) return it->second;
    }
    const uint64_t epoch = GetKeyEpoch();
    BlstG1Point nonce = CalculateNonce(blindingKey, viewKey.GetScalar());
    // Affine form: later compressions (view tag, hash id key) skip the
    // field inversion.
    BlstG1Point::BatchNormalize(std::span<BlstG1Point>{&nonce, 1});
    if (!view_tag || *view_tag != static_cast<uint16_t>(ViewTagFromNonce(nonce))) return nonce;
    LOCK(m_derivation_mutex);
    auto& cache = FreshDerivationCache();
    if (cache.key_epoch != epoch) return nonce;
    if (cache.nonces.size() < MAX_DERIVATION_CACHE_ENTRIES) cache.nonces.emplace(std::move(key), nonce);
    return nonce;
}

std::optional<size_t> KeyMan::WarmDerivationCache(const std::vector<OutputKeys>& outputs, size_t threads, const Common::ThreadSpawner& spawn) const
{
    if (!fViewKeyDefined || !viewKey.IsValid()) return std::nullopt;
    if (outputs.empty()) return 0;
    const uint64_t epoch = GetKeyEpoch();
    const BlstScalar view = viewKey.GetScalar();

    struct Derived {
        std::vector<unsigned char> blinding;
        BlstG1Point nonce;
        std::vector<unsigned char> hash_id_key;
        CKeyID hash_id;
        bool ok{false};
    };
    std::vector<Derived> out(outputs.size());

    // A worker never throws (a malformed key just stays uncached), as
    // RunWorkers() requires, and any number of them covers every output.
    std::atomic<size_t> next{0};
    auto worker = [&]() noexcept {
        for (;;) {
            const size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= outputs.size()) return;
            try {
                const OutputKeys& keys = outputs[i];
                Derived& d = out[i];
                d.nonce = CalculateNonce(keys.blinding_key, view);
                BlstG1Point::BatchNormalize(std::span<BlstG1Point>{&d.nonce, 1});
                // Not ours (bar a 2^-16 chance): cache nothing, as
                // CachedNonce() would not.
                if (keys.view_tag != static_cast<uint16_t>(ViewTagFromNonce(d.nonce))) continue;
                d.blinding = keys.blinding_key.GetVch();
                if (!keys.spending_key.IsZero()) {
                    d.hash_id_key = d.nonce.GetVch();
                    const std::vector<unsigned char> sp = keys.spending_key.GetVch();
                    d.hash_id_key.insert(d.hash_id_key.end(), sp.begin(), sp.end());
                    d.hash_id = CalculateHashId(d.nonce, keys.spending_key);
                }
                d.ok = true;
            } catch (...) {
            }
        }
    };
    Common::RunWorkers(Common::PoolThreads(threads, outputs.size()), worker, spawn);

    LOCK(m_derivation_mutex);
    auto& cache = FreshDerivationCache();
    if (cache.key_epoch != epoch) return 0; // keys changed meanwhile
    size_t cached{0};
    for (auto& d : out) {
        if (!d.ok) continue;
        ++cached;
        if (cache.nonces.size() < MAX_DERIVATION_CACHE_ENTRIES) cache.nonces.emplace(std::move(d.blinding), d.nonce);
        if (!d.hash_id_key.empty() && cache.hash_ids.size() < MAX_DERIVATION_CACHE_ENTRIES) {
            cache.hash_ids.emplace(std::move(d.hash_id_key), d.hash_id);
        }
    }
    return cached;
}

CKeyID KeyMan::CachedHashId(const BlstG1Point& nonce, const BlstG1Point& spendingKey, std::optional<uint16_t> view_tag) const
{
    // The hash id depends only on the nonce and the spending key, not on the
    // wallet's keys, so an entry stays valid across a key change; it is
    // still dropped with the rest of the cache for simplicity.
    std::vector<unsigned char> key = nonce.GetVch();
    const std::vector<unsigned char> spending = spendingKey.GetVch();
    key.insert(key.end(), spending.begin(), spending.end());
    {
        LOCK(m_derivation_mutex);
        auto& cache = FreshDerivationCache();
        if (const auto it = cache.hash_ids.find(key); it != cache.hash_ids.end()) return it->second;
    }
    const CKeyID id = CalculateHashId(nonce, spendingKey);
    if (!view_tag || *view_tag != static_cast<uint16_t>(ViewTagFromNonce(nonce))) return id;
    LOCK(m_derivation_mutex);
    auto& cache = FreshDerivationCache();
    if (cache.hash_ids.size() < MAX_DERIVATION_CACHE_ENTRIES) cache.hash_ids.emplace(std::move(key), id);
    return id;
}

KeyMan::DerivationCacheSizes KeyMan::GetDerivationCacheSizes() const
{
    LOCK(m_derivation_mutex);
    const auto& cache = FreshDerivationCache();
    return {cache.nonces.size(), cache.hash_ids.size(), cache.sub_addresses.size()};
}

bool KeyMan::HaveKey(const CKeyID& id) const
{
    LOCK(cs_KeyStore);
    if (!m_storage.HasEncryptionKeys()) {
        return KeyRing::HaveKey(id);
    }
    return mapCryptedKeys.contains(id);
}

bool KeyMan::GetKey(const CKeyID& id, PrivateKey& keyOut) const
{
    // Check if encryption keys exist first (doesn't require lock)
    if (!m_storage.HasEncryptionKeys()) {
        LOCK(cs_KeyStore);
        return KeyRing::GetKey(id, keyOut);
    }

    // If encryption keys exist, we need cs_wallet to call GetEncryptionKey()
    // Acquire cs_wallet first, then cs_KeyStore to maintain consistent lock ordering
    LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
    CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(id);
    if (mi != mapCryptedKeys.end()) {
        const PublicKey& vchPubKey = (*mi).second.first;
        const std::vector<unsigned char>& vchCryptedSecret = (*mi).second.second;
        return wallet::DecryptKey(m_storage.GetEncryptionKey(), vchCryptedSecret, vchPubKey, keyOut);
    }
    return false;
}

bool KeyMan::DeleteRecords()
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    return batch.EraseRecords(wallet::DBKeys::BLSCT_TYPES);
}

bool KeyMan::DeleteKeys()
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    return batch.EraseRecords(wallet::DBKeys::BLSCTKEY_TYPES);
}

bool KeyMan::Encrypt(const wallet::CKeyingMaterial& master_key, wallet::WalletBatch* batch)
{
    LOCK(cs_KeyStore);
    encrypted_batch = batch;
    if (!mapCryptedKeys.empty()) {
        encrypted_batch = nullptr;
        return false;
    }

    KeyMap keys_to_encrypt;
    keys_to_encrypt.swap(mapKeys); // Clear mapKeys so AddCryptedKeyInner will succeed.
    for (const KeyMap::value_type& mKey : keys_to_encrypt) {
        const PrivateKey& key = mKey.second;
        PublicKey pubKey = key.GetPublicKey();
        wallet::CKeyingMaterial vchSecret(key.begin(), key.end());
        std::vector<unsigned char> vchCryptedSecret;
        if (!wallet::EncryptSecret(master_key, vchSecret, pubKey.GetHash(), vchCryptedSecret)) {
            encrypted_batch = nullptr;
            return false;
        }
        if (!AddCryptedKey(pubKey, vchCryptedSecret)) {
            encrypted_batch = nullptr;
            return false;
        }
    }

    // Encrypt mnemonic entropy if present
    if (!m_mnemonic_entropy.empty()) {
        wallet::CKeyingMaterial plaintext(m_mnemonic_entropy.begin(), m_mnemonic_entropy.end());
        std::vector<unsigned char> crypted_entropy;
        uint256 iv = Hash(m_hd_chain.seed_id);
        if (!wallet::EncryptSecret(master_key, plaintext, iv, crypted_entropy)) {
            encrypted_batch = nullptr;
            return false;
        }
        if (!encrypted_batch->WriteCryptedBLSCTMnemonicEntropy(crypted_entropy)) {
            encrypted_batch = nullptr;
            return false;
        }
        m_crypted_mnemonic_entropy = crypted_entropy;
        m_mnemonic_entropy.clear();
    }

    encrypted_batch = nullptr;
    return true;
}

CTxDestination KeyMan::GetDestination(const CTxOut& txout) const
{
    const auto hashId = GetHashId(txout);
    blsct::SubAddress subAdd;
    CTxDestination ret;
    if (!hashId || !GetSubAddress(*hashId, subAdd)) {
        ret = CNoDestination();
    } else {
        ret = CTxDestination(subAdd.GetKeys());
    }
    return ret;
}

std::optional<CKeyID> KeyMan::GetHashId(const blsct::PublicKey& blindingKey, const blsct::PublicKey& spendingKey) const
{
    if (!HaveViewKey()) return std::nullopt;

    // No output, so no view tag to tell whether it may be ours: read the
    // cache but do not fill it.
    return CachedHashId(CachedNonce(blindingKey.GetG1Point(), std::nullopt), spendingKey.GetG1Point(), std::nullopt);
}

std::optional<BlstG1Point> KeyMan::HashIdSpendingKey(const CTxOut& txout) const
{
    if (!txout.scriptPubKey.IsSpendable() && !txout.IsStakedCommitment()) return std::nullopt;
    if (!txout.blsctData.spendingKey.IsZero()) return txout.blsctData.spendingKey;
    blsct::PublicKey extracted;
    if (ExtractSpendingKeyFromScript(txout.scriptPubKey, extracted)) return extracted.GetG1Point();
    return std::nullopt;
}

std::optional<CKeyID> KeyMan::GetHashId(const CTxOut& txout) const
{
    if (!HaveViewKey()) return std::nullopt;
    const auto spending = HashIdSpendingKey(txout);
    if (!spending) return CKeyID();
    const auto nonce = CachedNonce(txout.blsctData.blindingKey, txout.blsctData.viewTag);
    return CachedHashId(nonce, *spending, txout.blsctData.viewTag);
}

CKeyID KeyMan::GetHashId(const CTxOut& txout, const BlstG1Point& expectedNonce) const
{
    const auto spending = HashIdSpendingKey(txout);
    if (!spending) return CKeyID();
    return CachedHashId(expectedNonce, *spending, txout.blsctData.viewTag);
}

blsct::PrivateKey KeyMan::GetMasterSeedKey() const
{
    // One acquisition for both the HD check and the id: HasHDSeed() reads the
    // same field, so checking it separately let a re-seed in between hand back
    // an id belonging to a different chain than the one that was checked.
    // Released before GetKey(), which takes cs_wallet -- cs_KeyStore must never
    // be held while doing so.
    const auto [hd_enabled, seedId] = WITH_LOCK(cs_KeyStore,
        return std::make_pair(HasHDSeed(), m_hd_chain.seed_id));
    if (!hd_enabled)
        throw std::runtime_error(strprintf("%s: the wallet has no HD enabled", __func__));

    PrivateKey ret;

    if (!GetKey(seedId, ret))
        throw std::runtime_error(strprintf("%s: could not access the master seed key", __func__));

    return ret;
}

std::optional<std::vector<unsigned char>> KeyMan::GetBlindingSeed() const
{
    // An encrypted-and-locked wallet cannot reach its seed. Check first:
    // GetMasterSeedKey() would throw, and this is called on the ordinary send
    // path, where a throw would turn "cannot make outputs recoverable" into
    // "cannot send".
    if (m_storage.HasEncryptionKeys() && m_storage.IsLocked()) return std::nullopt;

    try {
        // GetVch() untrimmed is exactly the 32-byte big-endian zero-padded
        // form the derivation specifies.
        auto seed = GetMasterSeedKey().GetScalar().GetVch();
        if (seed.size() != BLINDING_KEY_SEED_SIZE) {
            // Returning nullopt here makes the caller fall back to a random,
            // permanently unrecoverable blinding key, so say so rather than
            // failing silently.
            LogPrintf("blsct: blinding seed is %u bytes, expected %u; outputs built now will NOT be recoverable\n",
                      (unsigned)seed.size(), (unsigned)BLINDING_KEY_SEED_SIZE);
            return std::nullopt;
        }
        return seed;
    } catch (const std::exception& e) {
        // No HD chain, or the seed key is not in the store. Same consequence:
        // the outputs built now cannot be recovered later.
        LogPrintf("blsct: no blinding seed available (%s); outputs built now will NOT be recoverable\n", e.what());
        return std::nullopt;
    }
}

std::optional<uint32_t> KeyMan::ReserveBlindingGeneration(const Outid& anchor)
{
    const uint256& key = anchor.ToUint256();

    // One lock across the read, the persist and the update: two claims that
    // interleave between the read and the update would hand out the same
    // generation, and callers holding cs_wallet is not something KeyMan can
    // check.
    LOCK(cs_KeyStore);
    auto it = m_blinding_generations.find(key);
    const uint32_t generation = (it == m_blinding_generations.end()) ? 0 : it->second;

    // RecoverBlindingKey only tries generations below MAX_GENERATION_SEARCH,
    // so a key derived at or past it could never be re-derived, and
    // signblsctoutput could never sign for the output. A random key has the
    // same outcome, so use one (the caller does on nullopt) and say so, rather
    // than handing out a derived key that only looks recoverable.
    if (generation >= MAX_GENERATION_SEARCH) {
        LogPrintf("blsct: blinding generations for anchor %s are exhausted (%u builds); "
                  "this output will use a random, unrecoverable blinding key\n",
                  key.ToString(), MAX_GENERATION_SEARCH);
        return std::nullopt;
    }

    // Persist the NEXT generation before handing this one out. Writing first
    // means a crash between here and the broadcast burns a generation, which
    // costs nothing; writing afterwards could hand the same generation out
    // twice, which is the whole failure this guards against.
    if (!wallet::WalletBatch(m_storage.GetDatabase()).WriteBLSCTBlindingGeneration(key, generation + 1)) {
        LogPrintf("blsct: could not persist the blinding generation for anchor %s; "
                  "this output will use a random, unrecoverable blinding key\n", key.ToString());
        return std::nullopt;
    }

    m_blinding_generations[key] = generation + 1;
    return generation;
}

std::optional<BlstScalar> KeyMan::RecoverOutputBlindingKey(const std::vector<CTxIn>& vin, const CTxOut& out,
                                                           const std::vector<COutPoint>& ownInputs) const
{
    // The point that equals k*G is `ephemeralKey`, NOT `blsctData.blindingKey`
    // -- the latter is `destinationSpendKey * k`, a recipient-bound point with
    // no usable discrete log for the sender. `ephemeralKey` is also the key
    // consensus verifies an output's ownership signature against
    // (blsct/wallet/verification.cpp), so matching it is what makes a
    // recovered scalar able to produce a signature anyone can check.
    if (!out.HasBLSCTKeys()) return std::nullopt;

    const auto seed = GetBlindingSeed();
    if (!seed) return std::nullopt;

    // The canonical anchor over our own inputs is the fast path; the scan
    // over every input of `vin` is the fallback that keeps recovery working
    // when ownership could not be established.
    return RecoverBlindingKey(*seed, vin, out.blsctData.ephemeralKey, CanonicalAnchor(ownInputs));
}

blsct::PrivateKey KeyMan::GetMasterTokenKey() const
{
    // See GetMasterSeedKey(): one acquisition, and the lock is dropped before
    // GetKey().
    const auto [hd_enabled, tokenKeyId] = WITH_LOCK(cs_KeyStore,
        return std::make_pair(HasHDSeed(), m_hd_chain.token_id));
    if (!hd_enabled)
        throw std::runtime_error(strprintf("%s: the wallet has no HD enabled", __func__));

    PrivateKey ret;

    if (!GetKey(tokenKeyId, ret))
        throw std::runtime_error(strprintf("%s: could not access the master token key", __func__));

    return ret;
}

blsct::PrivateKey KeyMan::GetPrivateViewKey() const
{
    if (!fViewKeyDefined)
        throw std::runtime_error(strprintf("%s: the wallet has no view key available", __func__));

    return viewKey;
}

blsct::PublicKey KeyMan::GetPublicSpendingKey() const
{
    return spendPublicKey;
}

blsct::PrivateKey KeyMan::GetSpendingKey() const
{
    if (!fSpendKeyDefined)
        throw std::runtime_error(strprintf("%s: the wallet has no spend key available", __func__));

    // See GetMasterSeedKey(): cs_KeyStore is dropped before calling GetKey().
    const CKeyID spendingKeyId = WITH_LOCK(cs_KeyStore, return m_hd_chain.spend_id);

    PrivateKey ret;

    if (!GetKey(spendingKeyId, ret))
        throw std::runtime_error(strprintf("%s: could not access the spend key", __func__));

    return ret;
}

bool KeyMan::GetSpendingKeyForOutput(const CTxOut& out, blsct::PrivateKey& key) const
{
    const auto hashId = GetHashId(out);

    return hashId && GetSpendingKeyForOutput(out, *hashId, key);
}

bool KeyMan::GetSpendingKeyForOutput(const CTxOut& out, const CKeyID& hashId, blsct::PrivateKey& key) const
{
    SubAddressIdentifier id;

    if (!GetSubAddressId(hashId, id))
        return false;

    return GetSpendingKeyForOutput(out, id, key);
}

bool KeyMan::GetSpendingKeyForOutput(const CTxOut& out, const SubAddressIdentifier& id, blsct::PrivateKey& key) const
{
    if (!HaveViewKey())
        throw std::runtime_error(strprintf("%s: the wallet has no view key available", __func__));

    // A locked encrypted wallet cannot decrypt the spend key; report the key
    // as unavailable instead of letting GetSpendingKey() throw. Callers treat
    // false as "cannot derive", which is the correct answer while locked.
    if (m_storage.HasEncryptionKeys() && m_storage.IsLocked())
        return false;

    // Nothing to derive from, which callers handle the same way.
    if (LacksSpendKeyByDesign()) return false;

    auto sk = GetSpendingKey();

    key = CalculatePrivateSpendingKey(out.blsctData.blindingKey, viewKey.GetScalar(), sk.GetScalar(), id.account, id.address);

    return true;
}

blsct::PrivateKey KeyMan::GetTokenKey(const uint256& tokenId) const
{
    auto masterTokenKey = GetMasterTokenKey();

    return BLS12_381_KeyGen::derive_child_SK_hash(masterTokenKey.GetScalar(), tokenId);
}

using Arith = Blst;

namespace {
// Recover amounts trying the legacy (v1) Fiat-Shamir transcript first, then
// retrying only the outputs that did not recover under the v2 transcript.
//
// A range proof is built and verified under a transcript whose version depends
// on the height of the block the output was created at. Recovery has no height
// context -- a rescan batch can straddle the activation height -- and it fails
// closed: MsgAmtCipher::Decrypt rejects a proof replayed under the wrong
// transcript. So trying both versions is safe, and because every recovered
// amount is commitment-authenticated a wrong-transcript attempt cannot yield a
// false positive. Without this, a v2 output is silently dropped (its amount is
// never recovered) and disappears from the wallet balance.
bulletproofs_plus::AmountRecoveryResult<Blst> RecoverWithTranscriptFallback(
    bulletproofs_plus::RangeProofLogic<Blst>& rp,
    const std::vector<CTxOut>& outs,
    const std::vector<std::pair<size_t, BlstG1Point>>& candidates,
    size_t threads = 0)
{
    auto run = [&](const std::vector<std::pair<size_t, BlstG1Point>>& cands, bool transcript_v2) {
        std::vector<bulletproofs_plus::AmountRecoveryRequest<Blst>> reqs;
        reqs.reserve(cands.size());
        for (const auto& [i, nonce] : cands) {
            const CTxOut& out = outs[i];
            bulletproofs_plus::RangeProofWithSeed<Blst> proof = {out.blsctData.rangeProof, out.tokenId};
            proof.transcript_v2 = transcript_v2;
            reqs.push_back(bulletproofs_plus::AmountRecoveryRequest<Blst>::of(proof, nonce, i));
        }
        return rp.RecoverAmounts(reqs, threads);
    };

    auto result = run(candidates, /*transcript_v2=*/false);
    if (!result.is_completed) return result;

    std::vector<char> recovered(outs.size(), 0);
    for (const auto& x : result.amounts) {
        if (x.id < recovered.size()) recovered[x.id] = 1;
    }
    std::vector<std::pair<size_t, BlstG1Point>> misses;
    for (const auto& c : candidates) {
        if (!recovered[c.first]) misses.push_back(c);
    }
    if (!misses.empty()) {
        auto v2 = run(misses, /*transcript_v2=*/true);
        for (auto& x : v2.amounts) result.amounts.push_back(std::move(x));
    }
    return result;
}
} // namespace

bulletproofs_plus::AmountRecoveryResult<Arith> KeyMan::RecoverOutputs(const std::vector<CTxOut>& outs, size_t threads)
{
    if (!HaveViewKey())
        return bulletproofs_plus::AmountRecoveryResult<Arith>::failure();

    bulletproofs_plus::RangeProofLogic<Arith> rp;

    // Collect candidate blinding keys for parallel view-tag calculation.
    // We only do the v·R scalar mult for outputs that are structurally BLSCT;
    // per-output scalar mult is the hot cost, so batching amortises thread overhead.
    std::vector<size_t> candidateIdx;
    std::vector<BlstG1Point> candidateBlindingKeys;
    candidateIdx.reserve(outs.size());
    candidateBlindingKeys.reserve(outs.size());

    for (size_t i = 0; i < outs.size(); ++i) {
        const CTxOut& out = outs[i];
        if (!out.HasBLSCTKeys() || !out.HasBLSCTRangeProof()) continue;
        candidateIdx.push_back(i);
        candidateBlindingKeys.push_back(out.blsctData.blindingKey);
    }

    auto tags = CalculateViewTagBatch(candidateBlindingKeys, viewKey.GetScalar(), threads);

    // (output index, recovery nonce) for every view-tag match.
    std::vector<std::pair<size_t, BlstG1Point>> candidates;
    for (size_t k = 0; k < candidateIdx.size(); ++k) {
        size_t i = candidateIdx[k];
        const CTxOut& out = outs[i];
        if (out.blsctData.viewTag != tags[k])
            continue;
        candidates.emplace_back(i, CachedNonce(out.blsctData.blindingKey, out.blsctData.viewTag));
    }

    return RecoverWithTranscriptFallback(rp, outs, candidates, threads);
}

bulletproofs_plus::AmountRecoveryResult<Arith> KeyMan::RecoverOutputsWithNonce(const std::vector<CTxOut>& outs, const Point& nonce)
{
    // No viewKey guard here: this function is used for watch-only scripts where
    // a pre-computed nonce is supplied by the caller (e.g. from an imported
    // script's recovery hint).  The viewKey is not consulted and may be absent.
    bulletproofs_plus::RangeProofLogic<Arith> rp;

    std::vector<std::pair<size_t, BlstG1Point>> candidates;
    for (size_t i = 0; i < outs.size(); i++) {
        const CTxOut& out = outs[i];
        if (!out.HasBLSCTKeys() || !out.HasBLSCTRangeProof()) continue;
        // Use the provided nonce instead of calculating it
        candidates.emplace_back(i, nonce);
    }

    return RecoverWithTranscriptFallback(rp, outs, candidates);
}

bool KeyMan::IsMine(const CScript& script) const
{
    LOCK(cs_KeyStore);
    return setWatchOnly.contains(script);
}

wallet::isminetype KeyMan::IsMineMode(const CTxOut& txout)
{
    return IsMineMode(txout, GetExpectedNonce(txout));
}

wallet::isminetype KeyMan::IsMineMode(const CTxOut& txout, const std::optional<BlstG1Point>& expectedNonce)
{
    const auto spendable_kind = [&]() {
        return txout.IsStakedCommitment() ? wallet::ISMINE_STAKED_COMMITMENT_BLSCT
                                          : wallet::ISMINE_SPENDABLE_BLSCT;
    };

    if (txout.blsctData.spendingKey.IsZero()) {
        // The output's blsctData does not carry an explicit spending pubkey.
        // First try to extract one from the scriptPubKey: this covers the
        // standard `<48-byte pubkey> OP_BLSCHECKSIG` shape that some
        // codepaths produce without populating blsctData.spendingKey. If we
        // own the resulting subaddress, the output is fully spendable.
        blsct::PublicKey extractedSpendingKey;
        if (ExtractSpendingKeyFromScript(txout.scriptPubKey, extractedSpendingKey)) {
            if (IsMine(extractedSpendingKey, txout.blsctData.viewTag, expectedNonce)) {
                return spendable_kind();
            }
        }
        // Next, the output may be ours via an explicitly imported watch-only
        // script (e.g. an HTLC added through importblsctscript). We can decrypt
        // the amount but cannot derive a signing key.
        if (IsMine(txout.scriptPubKey)) {
            return wallet::ISMINE_WATCH_ONLY;
        }
        // Finally, handle non-standard scripts (size != 50) that still embed one
        // or more 48-byte BLS pubkeys — e.g. an atomic-swap HTLC carrying redeem
        // and refund branches. The single-key extractor above bails on these via
        // its size==50 guard, so probe every branch pubkey: if any resolves to
        // one of our subaddresses, the output pays us. We can decrypt the amount,
        // but the standard spend path cannot reconstruct the HTLC signing key
        // (it needs the branch offset and the externally-supplied blinding key),
        // so classify as watch-only rather than spendable. Standard 50-byte
        // scripts were already fully handled by the single-key extractor above,
        // so skip the re-parse and vector allocation for them.
        std::vector<blsct::PublicKey> branchKeys;
        if (txout.scriptPubKey.size() != 50 &&
            ExtractAllSpendingKeysFromScript(txout.scriptPubKey, branchKeys)) {
            for (const auto& branchKey : branchKeys) {
                if (IsMine(branchKey, txout.blsctData.viewTag, expectedNonce)) {
                    return wallet::ISMINE_WATCH_ONLY;
                }
            }
        }
        return wallet::ISMINE_NO;
    }

    if (IsMine(txout.blsctData.spendingKey, txout.blsctData.viewTag, expectedNonce)) {
        if (txout.scriptPubKey.IsSpendable() || txout.IsStakedCommitment()) {
            return spendable_kind();
        }
        // Custom scriptPubKey (e.g. a dual-auth HTLC or hash-locked output
        // carrying a non-zero spendingKey): the wallet owns the blinded key
        // and can decrypt the amount, but the standard spend path emits an
        // empty scriptSig (and GetHashId returns null for non-spendable
        // scripts), so it cannot spend this output automatically. Classify it
        // as watch-only so AvailableBlsctCoins/AvailableCoins and getbalance
        // do not treat it as a standard spendable coin.
        return wallet::ISMINE_WATCH_ONLY;
    }
    // Real BLSCT output that we don't own as a subaddress, but whose
    // scriptPubKey was imported as watch-only.
    if (IsMine(txout.scriptPubKey)) {
        return wallet::ISMINE_WATCH_ONLY;
    }
    // Or one paid to an external destination imported with
    // importblsctdestination: the wallet holds its view key only.
    if (MatchWatchedDestination(txout)) {
        return wallet::ISMINE_WATCH_ONLY;
    }
    return wallet::ISMINE_NO;
}

bool KeyMan::IsMine(const blsct::PublicKey& spendingKey, const uint16_t& viewTag, const std::optional<BlstG1Point>& expectedNonce)
{
    if (!expectedNonce) return false;
    if (viewTag != static_cast<uint16_t>(ViewTagFromNonce(*expectedNonce))) return false;

    // The hash id comes from the cached nonce: no view key access, no second
    // scalar multiplication, and no GetHashId throw path for callers without
    // a view key.
    const CKeyID hashId = CachedHashId(*expectedNonce, spendingKey.GetG1Point(), viewTag);

    {
        LOCK(cs_KeyStore);
        return HaveSubAddress(hashId);
    }
}

void KeyMan::LoadSubAddress(const CKeyID& hashId, const SubAddressIdentifier& index)
{
    LOCK(cs_KeyStore);
    mapSubAddresses[hashId] = index;
}

bool KeyMan::AddSubAddress(const CKeyID& hashId, const SubAddressIdentifier& index)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    AssertLockHeld(cs_KeyStore);

    mapSubAddresses[hashId] = index;

    return batch.WriteSubAddress(hashId, index);
}

bool KeyMan::HaveSubAddress(const CKeyID& hashId) const
{
    return mapSubAddresses.contains(hashId);
}

bool KeyMan::GetSubAddress(const CKeyID& hashId, SubAddress& address) const
{
    LOCK(cs_KeyStore);
    if (!HaveSubAddress(hashId)) return false;
    address = GetSubAddress(mapSubAddresses.at(hashId));
    return true;
}

bool KeyMan::GetSubAddressId(const CKeyID& hashId, SubAddressIdentifier& id) const
{
    LOCK(cs_KeyStore);
    if (!HaveSubAddress(hashId)) return false;
    id = mapSubAddresses.at(hashId);
    return true;
}

void KeyMan::LoadSubAddressStr(const SubAddress& subAddress, const CKeyID& hashId)
{
    LOCK(cs_KeyStore);
    mapSubAddressesStr[subAddress] = hashId;
}

bool KeyMan::AddSubAddressStr(const SubAddress& subAddress, const CKeyID& hashId)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    AssertLockHeld(cs_KeyStore);

    mapSubAddressesStr[subAddress] = hashId;

    return batch.WriteSubAddressStr(subAddress, hashId);
}

bool KeyMan::HaveSubAddressStr(const SubAddress& subAddress) const
{
    LOCK(cs_KeyStore);
    return mapSubAddressesStr.contains(subAddress);
}

SubAddress KeyMan::GenerateNewSubAddress(const int64_t& account, SubAddressIdentifier& id)
{
    SubAddress subAddress{DoublePublicKey{}};

    {
        LOCK(cs_KeyStore);
        if (!m_hd_chain.nSubAddressCounter.contains(account))
            m_hd_chain.nSubAddressCounter.insert(std::make_pair(account, 0));

        wallet::WalletBatch batch(m_storage.GetDatabase());
        do {
            id.account = account;
            id.address = m_hd_chain.nSubAddressCounter[account];

            subAddress = GetSubAddress(id);
            assert(id.address == m_hd_chain.nSubAddressCounter[account]);

            m_hd_chain.nSubAddressCounter[account] = m_hd_chain.nSubAddressCounter[account] + 1;

            // update the chain model in the database
            if (!batch.WriteBLSCTHDChain(m_hd_chain))
                throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");

        } while (HaveSubAddress(subAddress.GetKeys().GetID()));
    }

    if (!AddSubAddress(subAddress.GetKeys().GetID(), id))
        throw std::runtime_error(std::string(__func__) + ": AddSubAddress failed");

    if (!AddSubAddressStr(subAddress, subAddress.GetKeys().GetID()))
        throw std::runtime_error(std::string(__func__) + ": AddSubAddressStr failed");

    return subAddress;
}

// BLSCT Sub Address Key Pool

bool KeyMan::NewSubAddressPool(const int64_t& account)
{
    LOCK(cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());

    if (setSubAddressPool.contains(account)) {
        for (uint64_t nIndex : setSubAddressPool[account])
            batch.EraseSubAddressPool({account, nIndex});
        setSubAddressPool[account].clear();
    } else {
        setSubAddressPool.insert(std::make_pair(account, std::set<uint64_t>()));
    }

    if (!TopUpAccount(account)) {
        return false;
    }

    WalletLogPrintf("blsct::KeyMan::NewSubAddressPool rewrote keypool\n");

    return true;
}

bool KeyMan::TopUp(const unsigned int& size)
{
    LOCK(cs_KeyStore);

    if (!CanGenerateKeys()) {
        return false;
    }

    for (auto& it : setSubAddressPool) {
        if (!TopUpAccount(it.first, size)) {
            return false;
        }
    }
    NotifyCanGetAddressesChanged();
    return true;
}

bool KeyMan::TopUpAccount(const int64_t& account, const unsigned int& size)
{
    LOCK(cs_KeyStore);

    if (m_storage.IsLocked()) return false;

    // Top up key pool
    unsigned int nTargetSize;
    if (size > 0) {
        nTargetSize = size;
    } else {
        nTargetSize = m_keypool_size;
    }
    // The negative accounts -- change (CHANGE_ACCOUNT) and staking
    // (STAKING_ACCOUNT) -- are pinned to sub-address index 0 and never draw
    // from the pool: GetNewDestination short-circuits ahead of
    // ReserveSubAddressFromPool for them. A full-size pool there is therefore
    // one derivation and one database record per entry that nothing can ever
    // consume. One entry is all they need, and it still has to be generated:
    // the counter starts at 0, so it is this call that creates index 0 on a
    // fresh wallet.
    int64_t target = account < 0 ? int64_t{1} : std::max((int64_t)nTargetSize, int64_t{1});
    int64_t missing = std::max(target - (int64_t)setSubAddressPool[account].size(), int64_t{0});

    SubAddressIdentifier id;

    wallet::WalletBatch batch(m_storage.GetDatabase());
    for (int64_t i = missing; i--;) {
        auto sa = GenerateNewSubAddress(account, id);
        AddSubAddressPoolWithDB(batch, id, sa);
    }

    if (missing > 0)
        WalletLogPrintf("KeyMan::TopUpAccount(): added %d keys for account %d, size=%u \n", missing, account, setSubAddressPool[account].size());

    return true;
}

void KeyMan::ReserveSubAddressFromPool(const int64_t& account, int64_t& nIndex, SubAddressPool& keypool)
{
    nIndex = -1;
    keypool.hashId = CKeyID();
    {
        LOCK(cs_KeyStore);
        wallet::WalletBatch batch(m_storage.GetDatabase());

        if (!m_storage.IsLocked()) TopUpAccount(account);

        if (!setSubAddressPool.contains(account))
            setSubAddressPool.insert(std::make_pair(account, std::set<uint64_t>()));

        if (!setSubAddressReservePool.contains(account))
            setSubAddressReservePool.insert(std::make_pair(account, std::set<uint64_t>()));

        // Get the oldest key
        if (setSubAddressPool[account].empty())
            return;

        nIndex = *(setSubAddressPool[account].begin());
        setSubAddressPool[account].erase(setSubAddressPool[account].begin());
        setSubAddressReservePool[account].insert(nIndex);
        if (!batch.ReadSubAddressPool({account, (nIndex > -1 ? static_cast<uint64_t>(nIndex) : 0)}, keypool))
            throw std::runtime_error(std::string(__func__) + ": Read failed");
        if (!HaveSubAddress(keypool.hashId))
            throw std::runtime_error(std::string(__func__) + ": Unknown key in key pool");
        WalletLogPrintf("KeyMan::ReserveSubAddressFromPool(): reserve %d\n", nIndex);
    }
    NotifyCanGetAddressesChanged();
}

void KeyMan::KeepSubAddress(const SubAddressIdentifier& id)
{
    {
        LOCK(cs_KeyStore);
        wallet::WalletBatch batch(m_storage.GetDatabase());

        batch.EraseSubAddressPool(id);

        setSubAddressPool[id.account].erase(id.address);
        setSubAddressReservePool[id.account].erase(id.address);

        WalletLogPrintf("KeyMan::KeepSubAddress(): keep %d/%d\n", id.account, id.address);
    }
}

void KeyMan::ReturnSubAddress(const SubAddressIdentifier& id)
{
    // Return to key pool
    {
        LOCK(cs_KeyStore);
        if (!setSubAddressPool.contains(id.account))
            setSubAddressPool.insert(std::make_pair(id.account, std::set<uint64_t>()));
        setSubAddressPool[id.account].insert(id.address);
        setSubAddressReservePool[id.account].erase(id.address);
    }
    NotifyCanGetAddressesChanged();
    WalletLogPrintf("KeyMan::ReturnSubAddress(): return %d/%d\n", id.account, id.address);
}

bool KeyMan::GetSubAddressFromPool(const int64_t& account, CKeyID& result, SubAddressIdentifier& id)
{
    LOCK(cs_KeyStore);

    int64_t nIndex = 0;
    SubAddressPool keypool;

    // The negative accounts -- change (CHANGE_ACCOUNT) and staking
    // (STAKING_ACCOUNT) -- are single-destination by design and stay on
    // sub-address index 0. Reusing one index leaks nothing here because BLSCT
    // outputs are stealth-derived: CreateOutput draws a fresh blinding key per
    // output and derives the on-chain ephemeral/spending keys from it, so two
    // payments to the same sub-address are unlinkable on chain. Keeping the set
    // small also keeps wallet sync cheap, since every sub-address of every
    // account has to be re-derived and matched against each output.
    //
    // They never advance through the pool, so never draw from it: reserving an
    // index only to hand it straight back was pure churn, and routing them past
    // the empty-pool fallback risked GenerateNewSubAddress overwriting `id`
    // with the counter and breaking the pinned index. TopUpAccount is still
    // called for its other side effects -- it registers the account in
    // setSubAddressPool and keeps the lookahead fresh -- and it is what
    // re-creates index 0 for a wallet whose pool for this account was never
    // built (the counter starts at 0, so the first key generated is index 0).
    if (account < 0) {
        if (!m_storage.IsLocked()) TopUpAccount(account);
        id = SubAddressIdentifier{account, 0};
        result = GetSubAddress(id).GetKeys().GetID();
        // Derivation always succeeds, but if the account was never topped up
        // its index 0 is absent from mapSubAddresses, so an output paid to the
        // destination we are about to hand out would not be recognised as ours
        // until an unlock and rescan. Keep the pre-existing "keypool ran out"
        // failure rather than returning a destination the wallet cannot see.
        //
        // Unconditional rather than gated on IsLocked(): unlocked, the
        // TopUpAccount above has just registered index 0, so this is trivially
        // true and costs one map lookup. Re-reading the lock state would
        // instead take cs_wallet a second time from under cs_KeyStore, and the
        // two reads can disagree if an unlock lands between them. It also means
        // a top-up that silently failed to register the index fails the draw
        // here instead of handing out an invisible destination.
        if (!HaveSubAddress(result)) return false;
        return true;
    }

    ReserveSubAddressFromPool(account, nIndex, keypool);
    id = SubAddressIdentifier{account, (nIndex > -1 ? static_cast<uint64_t>(nIndex) : 0)};
    if (nIndex <= -1) {
        if (m_storage.IsLocked()) return false;
        SubAddress subAddress = GenerateNewSubAddress(account, id);
        result = subAddress.GetKeys().GetID();
        return true;
    }
    KeepSubAddress({account, id.address});
    result = keypool.hashId;

    return true;
}

int KeyMan::GetSubAddressPoolSize(const int64_t& account) const
{
    LOCK(cs_KeyStore);
    return setSubAddressPool.contains(account) ? setSubAddressPool.at(account).size() : 0;
}

int64_t KeyMan::GetOldestSubAddressPoolTime(const int64_t& account)
{
    LOCK(cs_KeyStore);

    if (!setSubAddressPool.contains(account))
        setSubAddressPool.insert(std::make_pair(account, std::set<uint64_t>()));

    // if the keypool is empty, return <NOW>
    if (setSubAddressPool[account].empty())
        return GetTime();

    // load oldest key from keypool, get time and return
    SubAddressPool keypool;
    wallet::WalletBatch batch(m_storage.GetDatabase());
    uint64_t nIndex = *(setSubAddressPool[account].begin());
    if (!batch.ReadSubAddressPool({account, nIndex}, keypool))
        throw std::runtime_error(std::string(__func__) + ": Read oldest key in keypool failed");
    return keypool.nTime;
}

util::Result<CTxDestination> KeyMan::GetNewDestination(const int64_t& account)
{
    // Fill-up keypool if needed
    TopUp();

    LOCK(cs_KeyStore);

    // Generate a new key that is added to wallet
    SubAddressIdentifier id;
    CKeyID keyId;
    if (!GetSubAddressFromPool(account, keyId, id)) {
        return util::Error{_("Error: Keypool ran out, please call keypoolrefill first")};
    }
    return CTxDestination(GetSubAddress(id).GetKeys());
}

std::optional<BlstG1Point> KeyMan::GetExpectedNonce(const CTxOut& txout) const
{
    try {
        if (!HaveViewKey()) return std::nullopt;
        if (!txout.HasBLSCTKeys()) return std::nullopt;
        if (txout.blsctData.blindingKey.IsZero()) return std::nullopt;
        return CachedNonce(txout.blsctData.blindingKey, txout.blsctData.viewTag);
    } catch (const std::exception& e) {
        // Callers run outside any handler (e.g. AddToWalletIfInvolvingMe);
        // treat a malformed output as not-ours instead of letting the
        // exception escape the scan.
        WalletLogPrintf("%s: failed to derive nonce for output: %s\n", __func__, e.what());
        return std::nullopt;
    }
}

std::optional<wallet::WalletDestination> KeyMan::MarkUnusedSubAddress(const CTxOut& txout)
{
    const auto nonce = GetExpectedNonce(txout);
    if (!nonce) return std::nullopt;
    return MarkUnusedSubAddress(txout, *nonce);
}

std::optional<wallet::WalletDestination> KeyMan::MarkUnusedSubAddress(const CTxOut& txout, const BlstG1Point& expectedNonce)
{
    try {
        // Cheap prefilter: viewTag must match before we do any expensive work.
        // Without this, every non-wallet BLSCT output forces the
        // 3 × keypool × full subaddress derivation scan below, which dominates
        // rescan cost (millions of BLS scalar multiplications per chain). The
        // expensive part (the nonce, one G1 scalar mult) was already paid by
        // the caller; deriving the tag from it is a hash.
        if (txout.blsctData.viewTag != static_cast<uint16_t>(ViewTagFromNonce(expectedNonce))) {
            return std::nullopt;
        }

        const CKeyID hash_id = GetHashId(txout, expectedNonce);
        if (hash_id.IsNull()) return std::nullopt;

        std::optional<SubAddressIdentifier> matched_id;
        bool was_unused_pool_key = false;
        bool learned_beyond_lookahead = false;

        // Held across the whole computation below: the lookahead scan derives
        // matched_id from m_hd_chain.nSubAddressCounter and setSubAddressPool,
        // and the catch-up / pool-pruning steps that follow act on it. Dropping
        // the lock in between would let another thread advance the counter or
        // consume the pool entry under us. cs_KeyStore is recursive, so the
        // GenerateNewSubAddress() and TopUpAccount() calls below can still take
        // it themselves.
        LOCK(cs_KeyStore);

        const auto known_it = mapSubAddresses.find(hash_id);
        if (known_it != mapSubAddresses.end()) {
            matched_id = known_it->second;
            if (const auto pool_it = setSubAddressPool.find(matched_id->account);
                pool_it != setSubAddressPool.end()) {
                was_unused_pool_key = pool_it->second.contains(matched_id->address);
            }
        } else {
            const uint64_t lookahead = std::max<int64_t>(m_keypool_size, int64_t{1});
            for (const int64_t account : {int64_t{0}, CHANGE_ACCOUNT, STAKING_ACCOUNT}) {
                const uint64_t start = m_hd_chain.nSubAddressCounter.contains(account)
                    ? m_hd_chain.nSubAddressCounter.at(account)
                    : 0;
                for (uint64_t index = start; index < start + lookahead; ++index) {
                    if (GetSubAddress({account, index}).GetKeys().GetID() != hash_id) continue;
                    matched_id = SubAddressIdentifier{account, index};
                    learned_beyond_lookahead = true;
                    break;
                }
                if (matched_id) break;
            }
        }

        if (!matched_id) return std::nullopt;

        if (learned_beyond_lookahead) {
            WalletLogPrintf("%s: learned BLSCT subaddress %d/%d beyond current lookahead\n",
                            __func__,
                            matched_id->account,
                            matched_id->address);
            for (;;) {
                SubAddressIdentifier generated_id;
                GenerateNewSubAddress(matched_id->account, generated_id);
                if (generated_id.account == matched_id->account && generated_id.address >= matched_id->address) {
                    break;
                }
            }
        }

        if (was_unused_pool_key) {
            wallet::WalletBatch batch(m_storage.GetDatabase());
            auto& pool = setSubAddressPool[matched_id->account];
            for (auto it = pool.begin(); it != pool.end() && *it <= matched_id->address;) {
                batch.EraseSubAddressPool({matched_id->account, *it});
                if (auto reserve_it = setSubAddressReservePool.find(matched_id->account);
                    reserve_it != setSubAddressReservePool.end()) {
                    reserve_it->second.erase(*it);
                }
                it = pool.erase(it);
            }
            WalletLogPrintf("%s: detected used BLSCT keypool entry %d/%d, topping up lookahead\n",
                            __func__,
                            matched_id->account,
                            matched_id->address);
        }

        if ((learned_beyond_lookahead || was_unused_pool_key) && !TopUpAccount(matched_id->account)) {
            WalletLogPrintf("%s: topping up BLSCT account %d failed (wallet likely locked)\n",
                            __func__,
                            matched_id->account);
        }

        return wallet::WalletDestination{
            CTxDestination(GetSubAddress(*matched_id).GetKeys()),
            matched_id->account != 0,
        };
    } catch (const std::exception& e) {
        WalletLogPrintf("%s: failed to mark BLSCT subaddress as used: %s\n", __func__, e.what());
        return std::nullopt;
    }
}

bool KeyMan::OutputIsChange(const CTxOut& out) const
{
    const auto id = GetHashId(out);
    blsct::SubAddressIdentifier subAddId;

    if (id && GetSubAddressId(*id, subAddId)) {
        return subAddId.account == CHANGE_ACCOUNT;
    }

    return false;
}

int64_t KeyMan::GetTimeFirstKey() const
{
    LOCK(cs_KeyStore);
    return nTimeFirstKey;
}

bool KeyMan::ExtractSpendingKeyFromScript(const CScript& script, blsct::PublicKey& spendingKey) const
{
    // Parse the script to find OP_BLSCHECKSIG and extract the public key before it
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> vch;
    std::vector<unsigned char> lastData; // Keep track of the last data pushed

    // <push PublicKey::SIZE> <pubkey> OP_BLSCHECKSIG
    if (script.size() != blsct::PublicKey::SIZE + 2) return false;

    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode, vch)) {
            return false;
        }

        if (opcode == OP_BLSCHECKSIG) {
            // We found OP_BLSCHECKSIG, the public key should be the last data pushed before this opcode
            if (lastData.size() == blsct::PublicKey::SIZE) {
                return spendingKey.SetVch(lastData);
            }
            return false;
        }

        // If this is a data push (not an opcode), store it as the last data
        if (opcode <= OP_PUSHDATA4) {
            lastData = vch;
        }
    }

    return false;
}

bool KeyMan::ExtractAllSpendingKeysFromScript(const CScript& script, std::vector<blsct::PublicKey>& spendingKeys) const
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> vch;
    std::vector<std::vector<unsigned char>> candidates;
    bool has_blschecksig = false;

    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode, vch)) {
            break;
        }

        if (opcode == OP_BLSCHECKSIG) {
            has_blschecksig = true;
        } else if (opcode <= OP_PUSHDATA4 && vch.size() == blsct::PublicKey::SIZE) {
            candidates.push_back(vch);
        }
    }

    if (!has_blschecksig) return false;

    for (const auto& data : candidates) {
        blsct::PublicKey key;
        if (key.SetVch(data)) {
            spendingKeys.push_back(key);
        }
    }

    return !spendingKeys.empty();
}

bool KeyMan::AddWatchOnly(const CScript& script, const std::optional<blsct::PublicKey>& recovery_nonce)
{
    // Acquire cs_wallet before cs_KeyStore to match the lock order used
    // elsewhere in this file and in the wallet layer.  Callers that already
    // hold cs_wallet (e.g. RPC handlers) are safe because it is a
    // RecursiveMutex.
    LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
    wallet::WalletBatch batch(m_storage.GetDatabase());
    wallet::CKeyMetadata meta;
    if (!batch.WriteBLSCTWatchOnly(script, meta)) {
        return false;
    }
    if (recovery_nonce && !batch.WriteBLSCTWatchOnlyNonce(script, *recovery_nonce)) {
        return false;
    }
    // Mutate in-memory state only after all DB writes succeed.
    setWatchOnly.insert(script);
    if (recovery_nonce) {
        m_watch_only_nonces[CScriptID(script)] = *recovery_nonce;
    }
    return true;
}

bool KeyMan::HaveWatchOnly() const
{
    LOCK(cs_KeyStore);
    return !setWatchOnly.empty() || !m_watched_destinations.empty();
}

void KeyMan::LoadWatchOnly(const CScript& script)
{
    LOCK(cs_KeyStore);
    setWatchOnly.insert(script);
}

void KeyMan::LoadWatchOnlyRecoveryNonce(const CScript& script, const blsct::PublicKey& nonce)
{
    LOCK(cs_KeyStore);
    m_watch_only_nonces[CScriptID(script)] = nonce;
}

std::optional<blsct::PublicKey> KeyMan::GetWatchOnlyRecoveryNonce(const CScript& script) const
{
    LOCK(cs_KeyStore);
    const auto it = m_watch_only_nonces.find(CScriptID(script));
    if (it == m_watch_only_nonces.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<DoublePublicKey> KeyMan::AddWatchedDestination(const BlstScalar& view_key, const BlstG1Point& spend_key, const std::string& label)
{
    const DoublePublicKey destination(BlstG1Point::GetBasePoint() * view_key, spend_key);

    // Lock order as in AddWatchOnly.
    LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
    if (!wallet::WalletBatch(m_storage.GetDatabase()).WriteBLSCTWatchedDestination(destination, view_key.GetVch(), label)) {
        return std::nullopt;
    }
    m_watched_destinations[destination] = WatchedDestination{view_key, spend_key, label};
    return destination;
}

bool KeyMan::LoadWatchedDestination(const DoublePublicKey& destination, const BlstScalar& view_key, const std::string& label)
{
    PublicKey view_pub, spend_pub;
    if (!destination.GetViewKey(view_pub) || !destination.GetSpendKey(spend_pub) || !spend_pub.IsValid()) return false;
    if (!(view_pub.GetG1Point() == BlstG1Point::GetBasePoint() * view_key)) return false;
    LOCK(cs_KeyStore);
    m_watched_destinations[destination] = WatchedDestination{view_key, spend_pub.GetG1Point(), label};
    return true;
}

bool KeyMan::RemoveWatchedDestination(const DoublePublicKey& destination)
{
    LOCK2(m_storage.GetWalletMutex(), cs_KeyStore);
    if (!m_watched_destinations.contains(destination)) return false;
    if (!wallet::WalletBatch(m_storage.GetDatabase()).EraseBLSCTWatchedDestination(destination)) return false;
    m_watched_destinations.erase(destination);
    m_watched_destination_matches.clear();
    return true;
}

std::map<DoublePublicKey, WatchedDestination> KeyMan::GetWatchedDestinations() const
{
    LOCK(cs_KeyStore);
    return m_watched_destinations;
}

std::map<CTxDestination, std::string> KeyMan::GetWatchedDestinationLabels() const
{
    LOCK(cs_KeyStore);
    std::map<CTxDestination, std::string> labels;
    for (const auto& [destination, watched] : m_watched_destinations) {
        labels.emplace(destination, watched.label);
    }
    return labels;
}

std::optional<std::string> KeyMan::GetWatchedDestinationLabel(const DoublePublicKey& destination) const
{
    LOCK(cs_KeyStore);
    const auto it = m_watched_destinations.find(destination);
    if (it == m_watched_destinations.end()) return std::nullopt;
    return it->second.label;
}

uint64_t KeyMan::GetWatchedDestinationScans() const
{
    LOCK(cs_KeyStore);
    return m_watched_destination_scans;
}

std::optional<WatchedDestinationMatch> KeyMan::MatchWatchedDestination(const CTxOut& txout) const
{
    // An output paid to DoublePublicKey(V = v*G1, S) carries
    // ephemeralKey = r*G1 and spendingKey = S + H(r*V)*G1 (see
    // UnsignedOutput::GenerateKeys). The holder of v recomputes r*V as
    // v*ephemeralKey, so the spending key identifies the destination exactly;
    // the view tag only skips the second check for most foreign outputs.
    if (!txout.HasBLSCTKeys()) return std::nullopt;
    const BlstG1Point& ephemeral_key = txout.blsctData.ephemeralKey;
    const BlstG1Point& spending_key = txout.blsctData.spendingKey;
    if (ephemeral_key.IsZero() || spending_key.IsZero()) return std::nullopt;

    // HashWriter::GetHash() invalidates the writer, so it is called once.
    const uint256 cache_hash{(HashWriter{} << ephemeral_key << spending_key).GetHash()};
    std::map<DoublePublicKey, WatchedDestination> destinations;
    {
        LOCK(cs_KeyStore);
        if (m_watched_destinations.empty()) return std::nullopt;
        const auto it = m_watched_destination_matches.find(cache_hash);
        if (it != m_watched_destination_matches.end()) return it->second;
        destinations = m_watched_destinations;
        ++m_watched_destination_scans;
    }

    for (const auto& [destination, watched] : destinations) {
        const BlstG1Point nonce = ephemeral_key * watched.view_key;
        if (txout.blsctData.viewTag != static_cast<uint16_t>(ViewTagFromNonce(nonce))) continue;
        const BlstG1Point expected = watched.spend_key + BlstG1Point::GetBasePoint() * BlstScalar(nonce.GetHashWithSalt(0));
        if (!(expected == spending_key)) continue;

        WatchedDestinationMatch match{destination, nonce};
        LOCK(cs_KeyStore);
        // Not cached if the destination was removed meanwhile.
        if (m_watched_destinations.contains(destination)) {
            m_watched_destination_matches.emplace(cache_hash, match);
        }
        return match;
    }
    return std::nullopt;
}

CTxDestination KeyMan::GetOwnOrWatchedDestination(const CTxOut& txout) const
{
    CTxDestination ret = GetDestination(txout);
    if (!IsValidDestination(ret)) {
        if (const auto match = MatchWatchedDestination(txout)) ret = match->destination;
    }
    return ret;
}

std::optional<BlstG1Point> KeyMan::GetWatchOnlyNonce(const CTxOut& txout) const
{
    if (const auto nonce = GetWatchOnlyRecoveryNonce(txout.scriptPubKey)) return nonce->GetG1Point();
    if (const auto match = MatchWatchedDestination(txout)) return match->nonce;
    return std::nullopt;
}
} // namespace blsct

namespace blsct {
bool KeyMan::WriteWalletBirthday(int64_t birthday)
{
    if (birthday <= 0) return false;
    wallet::WalletBatch batch(m_storage.GetDatabase());
    if (!batch.WriteBLSCTBirthday(birthday)) return false;
    m_wallet_birthday = birthday;
    return true;
}
} // namespace blsct
