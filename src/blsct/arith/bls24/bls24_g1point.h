// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLS24_BLS24_G1POINT_H
#define NAVIO_BLSCT_ARITH_BLS24_BLS24_G1POINT_H

#include <bls24/curve.h>
#include <blsct/arith/bls24/bls24_scalar.h>
#include <blsct/arith/endianness.h>
#include <blsct/curve.h>
#include <serialize.h>
#include <uint256.h>

#include <array>
#include <ios>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/**
 * Point of the BLS24-509 G1 subgroup (64-byte compressed encoding), over
 * src/bls24. Mirrors BlstG1Point member for member, including the
 * subgroup-check deferral/skip scopes used by batched deserialization, so
 * the templated proof code compiles unchanged against either backend.
 *
 * Hash-to-curve is src/bls24's RFC 9380 suite (SHA-256, SvdW map), with
 * Traits::HASH_TO_G1_DST. Point(uint256) and MapToPoint use the same map
 * and cofactor clearing on a single field element (encode_to_curve shape),
 * like BlstG1Point does with blst_map_to_g1.
 *
 * Test-only until the BLS24-509 fork.
 */
class Bls24G1Point
{
public:
    using Underlying = bls24::G1; // homogeneous projective (X : Y : Z)
    using Scalar = Bls24Scalar;
    using Traits = blsct::CurveTraits<blsct::CurveId::BLS24_509>;

    static constexpr int SERIALIZATION_SIZE = Traits::G1_SIZE;
    static constexpr size_t FP_SIZE = Traits::FP_SIZE;
    static constexpr std::string_view HASH_TO_G1_DST = Traits::HASH_TO_G1_DST;
    static_assert(bls24::G1Traits::kCompressedBytes == static_cast<size_t>(SERIALIZATION_SIZE));
    static_assert(bls24::Fp::kBytes == FP_SIZE);

    Bls24G1Point() : m_point(Underlying::infinity()) {}
    Bls24G1Point(const std::vector<uint8_t>& v);
    Bls24G1Point(const uint256& n);
    Bls24G1Point(const Underlying& p) : m_point(p) {}

    Bls24G1Point operator+(const Bls24G1Point& rhs) const;
    Bls24G1Point operator-(const Bls24G1Point& rhs) const;
    Bls24G1Point operator*(const Scalar& rhs) const;
    std::vector<Bls24G1Point> operator*(const std::vector<Scalar>& ss) const;

    bool operator==(const Bls24G1Point& rhs) const;
    bool operator!=(const Bls24G1Point& rhs) const { return !operator==(rhs); }
    bool operator<(const Bls24G1Point& b) const { return GetVch() < b.GetVch(); }

    Bls24G1Point Double() const { return Bls24G1Point(m_point.dbl()); }
    const Underlying& GetUnderlying() const { return m_point; }

    static Bls24G1Point GetBasePoint();
    static Bls24G1Point MapToPoint(const std::vector<uint8_t>& vec, Endianness e = Endianness::Little);
    static Bls24G1Point MapToPoint(const std::string& s, Endianness e = Endianness::Little);
    static Bls24G1Point HashAndMap(const std::vector<uint8_t>& vec);
    static Bls24G1Point Rand();

    bool IsValid() const;
    bool IsZero() const { return m_point.is_infinity(); }

    std::vector<uint8_t> GetVch() const;
    //! Decodes and checks curve and subgroup membership. On failure the
    //! point is left at infinity and false is returned.
    bool SetVch(const std::vector<uint8_t>& vec);
    //! Decodes and checks the curve equation only.
    bool SetVchUnchecked(const std::vector<uint8_t>& vec);

    static bool BatchCheckSubgroup(std::span<const Bls24G1Point> pts);
    //! Rescales every point to Z = 1. Values are unchanged.
    static void BatchNormalize(std::span<Bls24G1Point> pts);
    static void BatchNormalize(std::span<Bls24G1Point* const> pts);

    class SubgroupCheckDeferralScope
    {
    public:
        SubgroupCheckDeferralScope();
        ~SubgroupCheckDeferralScope();
        SubgroupCheckDeferralScope(const SubgroupCheckDeferralScope&) = delete;
        SubgroupCheckDeferralScope& operator=(const SubgroupCheckDeferralScope&) = delete;
        std::vector<Bls24G1Point> Take();

    private:
        std::vector<Bls24G1Point>* m_prev;
        std::vector<Bls24G1Point> m_collected;
    };

    class SubgroupCheckSkipScope
    {
    public:
        SubgroupCheckSkipScope();
        ~SubgroupCheckSkipScope();
        SubgroupCheckSkipScope(const SubgroupCheckSkipScope&) = delete;
        SubgroupCheckSkipScope& operator=(const SubgroupCheckSkipScope&) = delete;

    private:
        int m_prev_depth;
    };

    static std::vector<Bls24G1Point>* CurrentDeferralCollector();
    static bool IsSubgroupCheckSkipped();

    std::string GetString(const uint8_t& radix = 16) const;
    void SetString(const std::string& hex);

    Scalar GetHashWithSalt(uint64_t salt) const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        auto vec = GetVch();
        s.write(MakeByteSpan(vec));
    }

    //! Same three modes as BlstG1Point::Unserialize (checked, deferred,
    //! skipped). There is no legacy (lenient) decode: BLS24-509 has no
    //! pre-hardening chain history.
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::vector<unsigned char> vec(SERIALIZATION_SIZE);
        s.read(MakeWritableByteSpan(vec));
        if (IsSubgroupCheckSkipped()) {
            if (!SetVchUnchecked(vec)) throw std::ios_base::failure("Bls24G1Point: invalid encoding");
        } else if (auto* collector = CurrentDeferralCollector()) {
            if (!SetVchUnchecked(vec)) throw std::ios_base::failure("Bls24G1Point: invalid encoding");
            collector->push_back(*this);
        } else {
            if (!SetVch(vec)) throw std::ios_base::failure("Bls24G1Point: invalid or off-subgroup encoding");
        }
    }

    Underlying m_point{Underlying::infinity()};
};

#endif // NAVIO_BLSCT_ARITH_BLS24_BLS24_G1POINT_H
