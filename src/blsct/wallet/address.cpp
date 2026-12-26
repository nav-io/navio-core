// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/address.h>

#include <blsct/arith/hash_to_scalar.h>

#include <array>
#include <span>

#ifdef LIBBLSCT
#include <blsct/chain.h>
#include <blsct/key_io.h>
#endif

namespace blsct {
SubAddress::SubAddress(const std::string& sAddress)
{
#ifdef LIBBLSCT
    auto chain = get_chain();
    auto maybe_dpk = DecodeDoublePublicKey(chain, sAddress);
    if (maybe_dpk) {
        auto dpk = maybe_dpk.value();
        if (dpk.IsValid()) {
            pk = dpk;
        } else {
            throw std::runtime_error(std::string(__func__) + ": invalid double public key: " + sAddress);
        }
    }
#else
    auto dest = DecodeDestination(sAddress);
    if (std::holds_alternative<blsct::DoublePublicKey>(dest)) {
        pk = std::get<blsct::DoublePublicKey>(dest);
    }
#endif
}

SubAddress::SubAddress(const PrivateKey& viewKey, const PublicKey& spendKey, const SubAddressIdentifier& subAddressId)
{
    if (!viewKey.IsValid() || !spendKey.IsValid()) {
        throw std::runtime_error(std::string(__func__) + ": no valid blsct keys");
    }

    HashWriter string{};

    string << std::vector<unsigned char>(subAddressHeader.begin(), subAddressHeader.end());
    string << viewKey;
    string << subAddressId.account;
    string << subAddressId.address;

    // m = Hs(a || i)
    // M = m*G
    // D = B + M
    // C = a*D
    BlstScalar m{blsct::HashToScalar<BlstScalar>(string)};
    BlstG1Point M = BlstG1Point::GetBasePoint() * m;
    BlstG1Point B = spendKey.GetG1Point();

    BlstG1Point D = M + B;
    BlstG1Point C = D * viewKey.GetScalar();
    // Affine form, so every later compression (comparisons in the address
    // book and subaddress maps, encoding, hashing) skips a field inversion.
    const std::array<BlstG1Point*, 2> pts{&C, &D};
    BlstG1Point::BatchNormalize(std::span<BlstG1Point* const>{pts});
    pk = DoublePublicKey(C, D);
}

std::string SubAddress::GetString() const
{
#ifdef LIBBLSCT
    auto chain = get_chain();
    auto enc_dpk = EncodeDoublePublicKey(
        chain,
        bech32_mod::Encoding::BECH32M,
        pk
    );
    return enc_dpk;
#else
    return EncodeDestination(pk);
#endif
}

CTxDestination SubAddress::GetDestination() const
{
    if (!IsValid())
        return CNoDestination();
    return pk;
}

bool SubAddress::IsValid() const
{
    return pk.IsValid();
}

bool SubAddress::operator==(const SubAddress& rhs) const
{
    return pk == rhs.pk;
}

bool SubAddress::operator<(const SubAddress& rhs) const
{
    return pk < rhs.pk;
};
} // namespace blsct
