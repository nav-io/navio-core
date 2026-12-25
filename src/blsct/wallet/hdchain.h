// Copyright (c) 2023-2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_WALLET_HDCHAIN_H
#define NAVIO_BLSCT_WALLET_HDCHAIN_H

#include <blsct/curve.h>
#include <wallet/db.h>
#include <wallet/walletutil.h>

/* simple HD chain data model */
namespace blsct {
class HDChain
{
public:
    CKeyID seed_id;  //!< seed hash160
    CKeyID spend_id; //!< spend hash160
    CKeyID view_id;  //!< view hash160
    CKeyID token_id; //!< token hash160
    std::map<int64_t, uint64_t> nSubAddressCounter;

    static constexpr int VERSION_HD_BASE = 1;
    //! Reserved: from this version on a one-byte blsct::CurveId follows
    //! nVersion and says which curve every key of the chain lives on.
    //! Chains on the default curve keep writing VERSION_HD_BASE, so every
    //! existing record (and every record this build writes) stays
    //! byte-identical; a record without the tag is BLS12-381.
    static constexpr int VERSION_HD_CURVE_TAG = 2;
    static constexpr int CURRENT_VERSION = VERSION_HD_BASE;
    int nVersion;
    //! Curve of the chain's keys. Only serialized when nVersion >= VERSION_HD_CURVE_TAG.
    blsct::CurveId curve{blsct::DEFAULT_CURVE};

    HDChain() { SetNull(); }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << nVersion;
        if (nVersion >= VERSION_HD_CURVE_TAG) s << static_cast<uint8_t>(curve);
        s << seed_id << spend_id << view_id << token_id << nSubAddressCounter;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> nVersion;
        curve = blsct::DEFAULT_CURVE;
        if (nVersion >= VERSION_HD_CURVE_TAG) {
            uint8_t tag;
            s >> tag;
            const auto id = blsct::CurveIdFromByte(tag);
            if (!id) {
                throw std::ios_base::failure(std::string{blsct::REJECT_BAD_CURVE_VERSION} + ": unknown BLSCT HD chain curve tag");
            }
            curve = *id;
        }
        s >> seed_id >> spend_id >> view_id >> token_id >> nSubAddressCounter;
    }

    void SetNull()
    {
        nVersion = HDChain::CURRENT_VERSION;
        curve = blsct::DEFAULT_CURVE;
        seed_id.SetNull();
        spend_id.SetNull();
        view_id.SetNull();
        token_id.SetNull();
        nSubAddressCounter.clear();
    }

    bool operator==(const HDChain& chain) const
    {
        return curve == chain.curve && seed_id == chain.seed_id && spend_id == chain.spend_id && view_id == chain.view_id && token_id == chain.token_id && nSubAddressCounter == chain.nSubAddressCounter;
    }
};
} // namespace blsct

#endif // NAVIO_BLSCT_WALLET_HDCHAIN_H
