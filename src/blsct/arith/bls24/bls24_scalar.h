// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLS24_BLS24_SCALAR_H
#define NAVIO_BLSCT_ARITH_BLS24_BLS24_SCALAR_H

#include <bls24/fields.h>
#include <blsct/curve.h>
#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <functional>
#include <ios>
#include <stddef.h>
#include <string>
#include <vector>

/**
 * Element of the BLS24-509 scalar field Fr (409-bit r), over src/bls24's
 * constant-time Montgomery arithmetic. Same interface and the same integer
 * semantics as BlstScalar (see that class for the contract of each member);
 * only the widths differ:
 *
 * - SERIALIZATION_SIZE is 52 bytes (big-endian, canonical: < r);
 * - HASH_TO_SCALAR_BYTES is 64, so blsct::HashToScalar reduces a 512-bit
 *   expansion (within 2^-103 of uniform) instead of a single digest;
 * - Scalar(msg, index) expands its SHA-256 digest the same way.
 *
 * Test-only until the BLS24-509 fork: nothing in validation, mempool or the
 * wallet instantiates it.
 */
class Bls24Scalar
{
public:
    using Underlying = bls24::Fr;
    using Traits = blsct::CurveTraits<blsct::CurveId::BLS24_509>;

    static constexpr int SERIALIZATION_SIZE = Traits::FR_SIZE;
    static constexpr size_t HASH_TO_SCALAR_BYTES = Traits::HASH_TO_SCALAR_BYTES;
    static_assert(Underlying::kBytes == static_cast<size_t>(SERIALIZATION_SIZE));
    static_assert(Underlying::kBits == Traits::FR_BITS);

    Bls24Scalar() = default;
    Bls24Scalar(const int64_t& n);
    Bls24Scalar(const std::vector<uint8_t>& v);
    template <size_t L>
    Bls24Scalar(const std::array<uint8_t, L>& a) { SetVch(Span<const uint8_t>{a.data(), a.size()}); }
    Bls24Scalar(const Underlying& other_underlying) : m_scalar(other_underlying) {}
    //! The 256-bit big-endian integer n (no reduction needed: 2^256 < r).
    //! Not a hash-to-scalar: use blsct::HashToScalar for digests.
    Bls24Scalar(const uint256& n);
    Bls24Scalar(const std::string& s, int radix);
    //! Hash of index || msg, widened to 64 bytes and reduced mod r.
    Bls24Scalar(const std::vector<uint8_t>& msg, uint8_t index);

    Bls24Scalar(const Bls24Scalar&) = default;
    Bls24Scalar(Bls24Scalar&&) = default;
    Bls24Scalar& operator=(const Bls24Scalar&) = default;
    Bls24Scalar& operator=(Bls24Scalar&&) = default;
    ~Bls24Scalar() { memory_cleanse(&m_scalar, sizeof(m_scalar)); }

    Bls24Scalar ApplyBitwiseOp(const Bls24Scalar& a, const Bls24Scalar& b,
                               std::function<uint8_t(uint8_t, uint8_t)> op) const;

    void operator=(const int64_t& n);

    Bls24Scalar operator+(const Bls24Scalar& b) const;
    Bls24Scalar operator-(const Bls24Scalar& b) const;
    Bls24Scalar operator*(const Bls24Scalar& b) const;
    Bls24Scalar operator/(const Bls24Scalar& b) const;
    Bls24Scalar operator|(const Bls24Scalar& b) const;
    Bls24Scalar operator^(const Bls24Scalar& b) const;
    Bls24Scalar operator&(const Bls24Scalar& b) const;
    Bls24Scalar operator~() const;
    Bls24Scalar operator<<(const uint32_t& shift) const;
    Bls24Scalar operator>>(const uint32_t& shift) const;

    bool operator==(const Bls24Scalar& b) const;
    bool operator==(const int32_t& b) const;
    bool operator!=(const Bls24Scalar& b) const;
    bool operator!=(const int32_t& b) const;

    bool operator<(const Bls24Scalar& b) const;
    bool operator>(const Bls24Scalar& b) const;

    const Underlying& GetUnderlying() const { return m_scalar; }
    bool IsValid() const { return true; }
    bool IsZero() const { return m_scalar.is_zero(); }

    Bls24Scalar Invert() const;
    Bls24Scalar Negate() const;
    Bls24Scalar Square() const;
    Bls24Scalar Cube() const;
    Bls24Scalar Pow(const Bls24Scalar& n) const;

    static Bls24Scalar Rand(bool exclude_zero = true);

    //! Big-endian integer of any length, reduced mod r.
    static Bls24Scalar FromUniformBytes(Span<const uint8_t> be);

    uint64_t GetUint64() const;

    std::vector<uint8_t> GetVch(bool trim_preceeding_zeros = false) const;
    void SetVch(Span<const uint8_t> v);

    void SetPow2(const uint32_t& n);

    uint256 GetHashWithSalt(const uint64_t& salt) const;

    std::string GetString(const int8_t& radix = 16) const;

    //! Bit n (0 = least significant) of the canonical integer.
    bool GetSeriBit(const uint8_t& n) const;
    std::vector<bool> ToBinaryVec() const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        auto vec = GetVch();
        s.write(MakeByteSpan(vec));
        memory_cleanse(vec.data(), vec.size());
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::array<uint8_t, SERIALIZATION_SIZE> buf;
        s.read(MakeWritableByteSpan(buf));
        // No legacy history on this curve: the encoding is always strict.
        const bool canonical = m_scalar.from_bytes(buf.data());
        memory_cleanse(buf.data(), buf.size());
        if (!canonical) {
            m_scalar = Underlying::zero();
            throw std::ios_base::failure("Bls24Scalar: non-canonical encoding");
        }
    }

    Underlying m_scalar{};
};

#endif // NAVIO_BLSCT_ARITH_BLS24_BLS24_SCALAR_H
