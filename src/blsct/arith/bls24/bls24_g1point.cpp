// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/bls24/bls24_g1point.h>

#include <bls24/hash_to_curve.h>
#include <blsct/arith/blst/blst_strconv.h>
#include <blsct/arith/hash_to_scalar.h>
#include <hash.h>
#include <streams.h>
#include <support/cleanse.h>
#include <util/check.h>

#include <sstream>
#include <stdexcept>
#include <utility>

namespace {
thread_local std::vector<Bls24G1Point>* g_bls24_g1_deferral_collector = nullptr;
thread_local int g_bls24_g1_skip_depth = 0;

//! Map one field element to G1: SvdW, then cofactor clearing (the shape of
//! RFC 9380 encode_to_curve, as blst_map_to_g1 does for BLS12-381).
Bls24G1Point MapFpToG1(const bls24::Fp& u)
{
    return Bls24G1Point(bls24::g1_clear_cofactor(bls24::map_to_curve_g1(u)));
}
} // namespace

Bls24G1Point::Bls24G1Point(const std::vector<uint8_t>& v)
{
    SetVch(v);
}

Bls24G1Point::Bls24G1Point(const uint256& n)
{
    *this = MapFpToG1(bls24::Fp::from_bytes_wide(n.data(), n.size()));
}

Bls24G1Point Bls24G1Point::operator+(const Bls24G1Point& rhs) const
{
    return Bls24G1Point(m_point + rhs.m_point);
}

Bls24G1Point Bls24G1Point::operator-(const Bls24G1Point& rhs) const
{
    return Bls24G1Point(m_point - rhs.m_point);
}

Bls24G1Point Bls24G1Point::operator*(const Scalar& rhs) const
{
    // Constant-time GLV. Points reach here only from SetVch (subgroup
    // checked), hashing/mapping (cofactor cleared) or arithmetic on those;
    // a deferred or skipped decode is batch-checked before any verifier
    // uses it, as with blst.
    return Bls24G1Point(m_point.mul(rhs.m_scalar));
}

std::vector<Bls24G1Point> Bls24G1Point::operator*(const std::vector<Scalar>& ss) const
{
    if (ss.size() == 0) {
        throw std::runtime_error(std::string(__func__) + ": Cannot multiply Bls24G1Point by empty scalar vector");
    }
    std::vector<Bls24G1Point> ret;
    ret.reserve(ss.size());
    for (const auto& s : ss) ret.push_back(*this * s);
    return ret;
}

bool Bls24G1Point::operator==(const Bls24G1Point& rhs) const
{
    return m_point == rhs.m_point;
}

Bls24G1Point Bls24G1Point::GetBasePoint()
{
    return Bls24G1Point(Underlying::generator());
}

Bls24G1Point Bls24G1Point::MapToPoint(const std::vector<uint8_t>& vec, const Endianness e)
{
    if (vec.size() == 0) {
        throw std::runtime_error(std::string(__func__) + ": Cannot map empty input vector to a point");
    }
    if (vec.size() > FP_SIZE * 2) {
        throw std::runtime_error(std::string(__func__) + ": Size of vector must be smaller or equal to the size of Fp * 2");
    }
    if (e == Endianness::Little) {
        std::vector<uint8_t> be(vec.rbegin(), vec.rend());
        return MapFpToG1(bls24::Fp::from_bytes_wide(be.data(), be.size()));
    }
    return MapFpToG1(bls24::Fp::from_bytes_wide(vec.data(), vec.size()));
}

Bls24G1Point Bls24G1Point::MapToPoint(const std::string& s, const Endianness e)
{
    std::vector<uint8_t> vec(s.begin(), s.end());
    return MapToPoint(vec, e);
}

Bls24G1Point Bls24G1Point::HashAndMap(const std::vector<uint8_t>& vec)
{
    const std::span<const uint8_t> dst{reinterpret_cast<const uint8_t*>(HASH_TO_G1_DST.data()), HASH_TO_G1_DST.size()};
    // HASH_TO_G1_DST is a non-empty constant, so hashing cannot fail
    return Bls24G1Point(*Assert(bls24::hash_to_g1(std::span<const uint8_t>{vec.data(), vec.size()}, dst)));
}

Bls24G1Point Bls24G1Point::Rand()
{
    return GetBasePoint() * Bls24Scalar::Rand();
}

bool Bls24G1Point::IsValid() const
{
    if (IsZero()) return true;
    return !m_point.is_degenerate() && m_point.is_on_curve();
}

std::vector<uint8_t> Bls24G1Point::GetVch() const
{
    std::vector<uint8_t> b(SERIALIZATION_SIZE);
    // A degenerate triple (arithmetic on an unchecked point with a 2-torsion
    // component) has no encoding: return all zeros, which no decoder accepts
    // (compression flag clear).
    if (!bls24::g1_compress(b.data(), m_point)) std::fill(b.begin(), b.end(), 0);
    return b;
}

bool Bls24G1Point::SetVchUnchecked(const std::vector<uint8_t>& b)
{
    Underlying p;
    if (bls24::g1_decode(p, std::span<const uint8_t>{b.data(), b.size()}, /*check_subgroup=*/false) != bls24::DecodeError::OK) {
        *this = Bls24G1Point();
        return false;
    }
    m_point = p;
    return true;
}

bool Bls24G1Point::SetVch(const std::vector<uint8_t>& b)
{
    Underlying p;
    if (bls24::g1_decode(p, std::span<const uint8_t>{b.data(), b.size()}, /*check_subgroup=*/true) != bls24::DecodeError::OK) {
        *this = Bls24G1Point();
        return false;
    }
    m_point = p;
    return true;
}

bool Bls24G1Point::BatchCheckSubgroup(std::span<const Bls24G1Point> pts)
{
    for (const auto& p : pts) {
        if (!p.IsZero() && !bls24::g1_in_subgroup_vartime(p.m_point)) return false;
    }
    return true;
}

void Bls24G1Point::BatchNormalize(std::span<Bls24G1Point> pts)
{
    // One inversion per point; the proof code only calls this on short
    // vectors, and the values do not change, only their representation.
    for (auto& p : pts) {
        bls24::Fp x, y;
        if (p.m_point.to_affine(x, y)) p.m_point = Underlying::from_affine(x, y);
    }
}

void Bls24G1Point::BatchNormalize(std::span<Bls24G1Point* const> pts)
{
    for (auto* p : pts) BatchNormalize(std::span<Bls24G1Point>(p, 1));
}

std::string Bls24G1Point::GetString(const uint8_t& radix) const
{
    bls24::Fp x, y;
    if (!m_point.to_affine(x, y)) return "0";
    uint8_t xb[FP_SIZE], yb[FP_SIZE];
    x.to_bytes(xb);
    y.to_bytes(yb);
    return "1 " + blst_arith::BytesToRadixString(xb, FP_SIZE, radix) + " " + blst_arith::BytesToRadixString(yb, FP_SIZE, radix);
}

void Bls24G1Point::SetString(const std::string& hex)
{
    std::istringstream is(hex);
    std::string flag, xs, ys;
    is >> flag;
    if (flag == "0") {
        *this = Bls24G1Point();
        return;
    }
    is >> xs >> ys;
    if (flag != "1" || xs.empty() || ys.empty()) {
        throw std::runtime_error(std::string(__func__) + ": setStr failed");
    }
    auto xb = blst_arith::RadixStringToBytes(xs, 16, FP_SIZE);
    auto yb = blst_arith::RadixStringToBytes(ys, 16, FP_SIZE);
    bls24::Fp x, y;
    if (!x.from_bytes(xb.data()) || !y.from_bytes(yb.data())) {
        throw std::runtime_error(std::string(__func__) + ": setStr failed (coordinate out of range)");
    }
    const Underlying p = Underlying::from_affine(x, y);
    if (!p.is_on_curve()) {
        throw std::runtime_error(std::string(__func__) + ": setStr failed (not on curve)");
    }
    m_point = p;
}

std::vector<Bls24G1Point>* Bls24G1Point::CurrentDeferralCollector()
{
    return g_bls24_g1_deferral_collector;
}

bool Bls24G1Point::IsSubgroupCheckSkipped()
{
    return g_bls24_g1_skip_depth > 0;
}

Bls24G1Point::SubgroupCheckSkipScope::SubgroupCheckSkipScope()
    : m_prev_depth(g_bls24_g1_skip_depth)
{
    g_bls24_g1_skip_depth = m_prev_depth + 1;
}

Bls24G1Point::SubgroupCheckSkipScope::~SubgroupCheckSkipScope()
{
    g_bls24_g1_skip_depth = m_prev_depth;
}

Bls24G1Point::SubgroupCheckDeferralScope::SubgroupCheckDeferralScope()
    : m_prev(g_bls24_g1_deferral_collector)
{
    g_bls24_g1_deferral_collector = &m_collected;
}

Bls24G1Point::SubgroupCheckDeferralScope::~SubgroupCheckDeferralScope()
{
    g_bls24_g1_deferral_collector = m_prev;
}

std::vector<Bls24G1Point> Bls24G1Point::SubgroupCheckDeferralScope::Take()
{
    return std::exchange(m_collected, {});
}

Bls24G1Point::Scalar Bls24G1Point::GetHashWithSalt(const uint64_t salt) const
{
    auto vch = GetVch();
    HashWriter hasher{};
    hasher.write(MakeByteSpan(vch));
    hasher << salt;
    uint256 hash{hasher.GetHash()};
    Bls24Scalar ret = blsct::HashToScalar<Bls24Scalar>(hash);
    memory_cleanse(&hasher, sizeof(hasher));
    memory_cleanse(hash.data(), hash.size());
    return ret;
}
