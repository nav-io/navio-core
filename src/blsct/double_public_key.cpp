// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/double_public_key.h>
#include <blsct/arith/blst/blst.h>

namespace blsct {

DoublePublicKey::DoublePublicKey(const std::vector<unsigned char>& keys)
{
    if (keys.size() != SIZE) return;

    std::vector<unsigned char> vkData(blsct::PublicKey::SIZE);
    std::vector<unsigned char> skData(blsct::PublicKey::SIZE);
    std::copy(keys.begin(), keys.begin() + blsct::PublicKey::SIZE, vkData.begin());
    std::copy(keys.begin() + blsct::PublicKey::SIZE, keys.end(), skData.begin());

    // check vkData and skData are valid serialization of points
    BlstG1Point p;
    if (!p.SetVch(vkData) || !p.SetVch(skData)) return;

    vk = vkData;
    sk = skData;
    is_fully_built = true;
}

CKeyID DoublePublicKey::GetID() const
{
    return sk.GetID();
}

bool DoublePublicKey::GetViewKey(PublicKey& ret) const
{
    ret = vk;
    return true;
}

bool DoublePublicKey::GetViewKey(Point& ret) const
{
    try {
        ret = Point(vk.GetVch());
    } catch (...) {
        return false;
    }

    return true;
}

bool DoublePublicKey::GetSpendKey(PublicKey& ret) const
{
    ret = sk;
    return true;
}

bool DoublePublicKey::GetSpendKey(Point& ret) const
{
    try {
        ret = Point(sk.GetVch());
    } catch (...) {
        return false;
    }

    return true;
}

bool DoublePublicKey::operator==(const DoublePublicKey& rhs) const
{
    return vk == rhs.vk && sk == rhs.sk;
}

bool DoublePublicKey::operator<(const DoublePublicKey& rhs) const
{
    // Each GetVch() compresses a point: compute every operand once.
    const auto vk_lhs = GetVkVch();
    const auto vk_rhs = rhs.GetVkVch();
    if (vk_lhs != vk_rhs) return vk_lhs < vk_rhs;
    return GetSkVch() < rhs.GetSkVch();
};


bool DoublePublicKey::IsValid() const
{
    return is_fully_built && vk.IsValid() && sk.IsValid();
}

bool DoublePublicKey::HasNonIdentityKeys() const
{
    if (!IsValid()) return false;

    Point view_key, spend_key;
    if (!GetViewKey(view_key) || !GetSpendKey(spend_key)) return false;

    return !view_key.IsZero() && !spend_key.IsZero();
}

std::vector<unsigned char> DoublePublicKey::GetVkVch() const
{
    return vk.GetVch();
}

std::vector<unsigned char> DoublePublicKey::GetSkVch() const
{
    return sk.GetVch();
}

std::vector<unsigned char> DoublePublicKey::GetVch() const
{
    auto ret = vk.GetVch();
    auto toAppend = sk.GetVch();

    ret.insert(ret.end(), toAppend.begin(), toAppend.end());

    return ret;
}

} // namespace blsct
