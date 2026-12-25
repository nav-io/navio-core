// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_WALLET_KEYRING_H
#define NAVIO_BLSCT_WALLET_KEYRING_H

#include <blsct/double_public_key.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <sync.h>

#include <atomic>
#include <cstdint>

namespace blsct {
class KeyRing
{
public:
    using KeyMap = std::map<CKeyID, PrivateKey>;

    /**
     * Map of key id to unencrypted private keys known by the signing provider.
     * Map may be empty if the provider has another source of keys, like an
     * encrypted store.
     */
    KeyMap mapKeys GUARDED_BY(cs_KeyStore);
    mutable RecursiveMutex cs_KeyStore;

    PrivateKey viewKey;
    PublicKey viewPublicKey;
    PublicKey spendPublicKey;

    virtual bool AddKeyPubKey(const PrivateKey& key, const PublicKey& pubkey);
    virtual bool AddKey(const PrivateKey& key) { return AddKeyPubKey(key, key.GetPublicKey()); }
    virtual bool AddViewKey(const PrivateKey& key, const PublicKey& pubkey);
    virtual bool AddSpendKey(const PublicKey& pubkey);

    virtual bool HaveKey(const CKeyID& id) const;
    virtual bool GetKey(const CKeyID& id, PrivateKey& keyOut) const;

    virtual ~KeyRing() = default;

    bool fSpendKeyDefined{false};
    bool fViewKeyDefined{false};

    //! Bumped whenever the view or spend key changes. Caches of values derived
    //! from those keys compare it to know when they are stale.
    uint64_t GetKeyEpoch() const { return m_key_epoch.load(std::memory_order_acquire); }

protected:
    std::atomic<uint64_t> m_key_epoch{0};
};
} // namespace blsct

#endif // NAVIO_BLSCT_WALLET_KEYRING_H
