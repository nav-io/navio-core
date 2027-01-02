// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_PUBLIC_KEY_H
#define NAVIO_BLSCT_PUBLIC_KEY_H

#include <blst.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/signature.h>
#include <key.h>

namespace blsct {
class PublicKey
{
public:
    using Point = BlstG1Point;
    using Message = std::vector<uint8_t>;

private:
    Point point;

public:
    //! Compressed G1 point.
    static constexpr size_t SIZE = Point::SERIALIZATION_SIZE;

    PublicKey() = default;
    PublicKey(const Point& pk) : point(pk) {}
    //! A failed decode leaves the identity, so the key is not valid.
    PublicKey(const std::vector<unsigned char>& pk)
    {
        point.SetVch(pk);
    }

    SERIALIZE_METHODS(PublicKey, obj)
    {
        READWRITE(obj.point);
    }

    uint256 GetHash() const;
    CKeyID GetID() const;

    std::string ToString() const;

    bool operator==(const PublicKey& rhs) const;
    bool operator!=(const PublicKey& rhs) const;

    //! True for a point on the curve other than the identity (the point at
    //! infinity), which is a group element but not a usable public key.
    bool IsValid() const;

    Point GetG1Point() const;
    std::vector<unsigned char> GetVch() const;
    bool SetVch(std::vector<unsigned char> vec);

    bool operator<(const PublicKey& b) const
    {
        return this->GetVch() < b.GetVch();
    };

    // Affine G1 form for blst's signature-verification API.
    blst_p1_affine ToAffine() const;
    std::vector<uint8_t> AugmentMessage(const Message& msg) const;

    // Core operations
    bool CoreVerify(const Message& msg, const Signature& sig) const;

    // Basic scheme
    bool VerifyBalance(const Signature& sig) const;

    // Message augmentation scheme
    bool Verify(const Message& msg, const Signature& sig) const;
};

} // namespace blsct

#endif // NAVIO_BLSCT_PUBLIC_KEY_H
