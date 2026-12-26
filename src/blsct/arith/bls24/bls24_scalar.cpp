// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/bls24/bls24_scalar.h>

#include <blsct/arith/blst/blst_strconv.h>
#include <blsct/arith/hash_to_scalar.h>
#include <blsct/common.h>
#include <crypto/sha256.h>
#include <random.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <stdexcept>

namespace {
constexpr size_t FR_BYTES{Bls24Scalar::SERIALIZATION_SIZE};

int CompareEncodings(const Bls24Scalar& a, const Bls24Scalar& b)
{
    std::array<uint8_t, FR_BYTES> av, bv;
    a.m_scalar.to_bytes(av.data());
    b.m_scalar.to_bytes(bv.data());
    const int cmp{std::memcmp(av.data(), bv.data(), FR_BYTES)};
    memory_cleanse(av.data(), av.size());
    memory_cleanse(bv.data(), bv.size());
    return cmp;
}
} // namespace

Bls24Scalar::Bls24Scalar(const int64_t& n)
{
    operator=(n);
}

Bls24Scalar::Bls24Scalar(const std::vector<uint8_t>& v)
{
    SetVch(v);
}

Bls24Scalar::Bls24Scalar(const uint256& n)
{
    // Same byte order as BlstScalar(uint256): the raw bytes are a big-endian
    // integer. 2^256 < r, so this never reduces.
    *this = FromUniformBytes(Span<const uint8_t>{n.data(), n.size()});
}

Bls24Scalar Bls24Scalar::FromUniformBytes(Span<const uint8_t> be)
{
    Bls24Scalar ret;
    if (be.empty()) return ret;
    ret.m_scalar = Underlying::from_bytes_wide(be.data(), be.size());
    return ret;
}

Bls24Scalar::Bls24Scalar(const std::string& s, int radix)
{
    std::vector<uint8_t> be;
    try {
        // 2 * FR_BYTES: wide enough for any string the callers pass, and
        // reduced mod r below like BlstScalar's 64-byte buffer.
        be = blst_arith::RadixStringToBytes(s, radix, 2 * FR_BYTES);
    } catch (const std::exception& e) {
        throw std::runtime_error(std::string(__func__) + ": Failed to instantiate Scalar: " + e.what());
    }
    m_scalar = Underlying::from_bytes_wide(be.data(), be.size());
    memory_cleanse(be.data(), be.size());
}

Bls24Scalar::Bls24Scalar(const std::vector<uint8_t>& msg, uint8_t index)
{
    // BlstScalar hashes index || msg with one SHA-256 and reduces the 32-byte
    // digest (little-endian) mod the 255-bit r. A 32-byte value is not
    // uniform mod a 409-bit r, so this backend widens the digest with
    // blsct::HashToScalar instead (byte order differs from BlstScalar's;
    // there is nothing on chain to stay compatible with).
    std::vector<uint8_t> vec(msg.size() + 1);
    vec[0] = index;
    std::copy(msg.begin(), msg.end(), vec.begin() + 1);
    uint256 digest;
    CSHA256().Write(vec.data(), vec.size()).Finalize(digest.begin());
    memory_cleanse(vec.data(), vec.size());
    *this = blsct::HashToScalar<Bls24Scalar>(digest);
    memory_cleanse(digest.begin(), digest.size());
}

Bls24Scalar Bls24Scalar::operator+(const Bls24Scalar& rhs) const { return Bls24Scalar(m_scalar + rhs.m_scalar); }
Bls24Scalar Bls24Scalar::operator-(const Bls24Scalar& rhs) const { return Bls24Scalar(m_scalar - rhs.m_scalar); }
Bls24Scalar Bls24Scalar::operator*(const Bls24Scalar& rhs) const { return Bls24Scalar(m_scalar * rhs.m_scalar); }

Bls24Scalar Bls24Scalar::operator/(const Bls24Scalar& rhs) const
{
    // Division by zero gives zero, as in BlstScalar (mcl's inv(0) == 0).
    if (rhs.IsZero()) return Bls24Scalar();
    return Bls24Scalar(m_scalar * rhs.m_scalar.inv());
}

Bls24Scalar Bls24Scalar::ApplyBitwiseOp(const Bls24Scalar& a, const Bls24Scalar& b,
                                        std::function<uint8_t(uint8_t, uint8_t)> op) const
{
    // Both encodings are FR_BYTES long and big-endian, so byte i of one lines
    // up with byte i of the other. The result is reduced mod r by SetVch.
    auto a_vec = a.GetVch();
    auto b_vec = b.GetVch();
    std::vector<uint8_t> c_vec(FR_BYTES);
    for (size_t i = 0; i < FR_BYTES; ++i) c_vec[i] = op(a_vec[i], b_vec[i]);
    Bls24Scalar ret;
    ret.SetVch(c_vec);
    memory_cleanse(a_vec.data(), a_vec.size());
    memory_cleanse(b_vec.data(), b_vec.size());
    memory_cleanse(c_vec.data(), c_vec.size());
    return ret;
}

Bls24Scalar Bls24Scalar::operator|(const Bls24Scalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a | b; });
}

Bls24Scalar Bls24Scalar::operator^(const Bls24Scalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a ^ b; });
}

Bls24Scalar Bls24Scalar::operator&(const Bls24Scalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a & b; });
}

Bls24Scalar Bls24Scalar::operator~() const
{
    // Same semantics as BlstScalar: complement of the low 8 bytes only.
    const int64_t n_complement_scalar = (int64_t)~GetUint64();
    return Bls24Scalar(n_complement_scalar);
}

Bls24Scalar Bls24Scalar::operator<<(const uint32_t& shift) const
{
    Bls24Scalar ret(*this);
    for (uint32_t i = 0; i < shift; ++i) ret.m_scalar = ret.m_scalar.dbl();
    return ret;
}

Bls24Scalar Bls24Scalar::operator>>(const uint32_t& shift) const
{
    // Integer right shift of the canonical representative, as in BlstScalar:
    // clear the low bit, then halve in the field.
    Bls24Scalar temp(*this);
    for (uint32_t n = shift; n > 0; --n) {
        if (temp.m_scalar.is_odd()) temp.m_scalar = temp.m_scalar - Underlying::one();
        temp.m_scalar = temp.m_scalar.half();
    }
    return temp;
}

void Bls24Scalar::operator=(const int64_t& n)
{
    const uint64_t mag = n < 0 ? static_cast<uint64_t>(-(n + 1)) + 1 : static_cast<uint64_t>(n);
    m_scalar = Underlying::from_u64(mag);
    if (n < 0) m_scalar = -m_scalar;
}

bool Bls24Scalar::operator==(const int32_t& rhs) const
{
    return *this == Bls24Scalar(int64_t{rhs});
}

bool Bls24Scalar::operator==(const Bls24Scalar& rhs) const
{
    return m_scalar == rhs.m_scalar;
}

bool Bls24Scalar::operator!=(const int32_t& b) const { return !operator==(b); }
bool Bls24Scalar::operator!=(const Bls24Scalar& b) const { return !operator==(b); }
bool Bls24Scalar::operator<(const Bls24Scalar& b) const { return CompareEncodings(*this, b) < 0; }
bool Bls24Scalar::operator>(const Bls24Scalar& b) const { return CompareEncodings(*this, b) > 0; }

Bls24Scalar Bls24Scalar::Invert() const
{
    if (IsZero()) {
        throw std::runtime_error(std::string(__func__) + ": Inverse of zero is undefined");
    }
    return Bls24Scalar(m_scalar.inv());
}

Bls24Scalar Bls24Scalar::Negate() const { return Bls24Scalar(-m_scalar); }
Bls24Scalar Bls24Scalar::Square() const { return Bls24Scalar(m_scalar.sqr()); }
Bls24Scalar Bls24Scalar::Cube() const { return *this * Square(); }

Bls24Scalar Bls24Scalar::Pow(const Bls24Scalar& n) const
{
    Bls24Scalar temp(int64_t{1});
    Bls24Scalar bit_val(*this);
    auto bits = n.ToBinaryVec();
    for (auto it = bits.rbegin(); it != bits.rend(); ++it) {
        if (*it) temp = temp * bit_val;
        bit_val = bit_val.Square();
    }
    return temp;
}

Bls24Scalar Bls24Scalar::Rand(bool exclude_zero)
{
    // Rejection sampling over FR_BITS-bit integers: uniform over [0, r).
    // r > 2^408, so each draw is accepted with probability > 1/2.
    static_assert(Traits::FR_BITS > 8 * (FR_BYTES - 1) && Traits::FR_BITS <= 8 * FR_BYTES);
    constexpr uint8_t TOP_MASK = static_cast<uint8_t>((1u << (Traits::FR_BITS - 8 * (FR_BYTES - 1))) - 1);
    Bls24Scalar temp;
    std::array<uint8_t, FR_BYTES> buf;
    while (true) {
        // GetRandBytes hands out at most 32 bytes per call.
        for (size_t off = 0; off < buf.size(); off += 32) {
            GetRandBytes(Span<unsigned char>{buf.data() + off, std::min<size_t>(32, buf.size() - off)});
        }
        buf[0] &= TOP_MASK;
        if (!temp.m_scalar.from_bytes(buf.data())) continue;
        if (!exclude_zero || !temp.IsZero()) break;
    }
    memory_cleanse(buf.data(), buf.size());
    return temp;
}

uint64_t Bls24Scalar::GetUint64() const
{
    std::array<uint8_t, FR_BYTES> be;
    m_scalar.to_bytes(be.data());
    uint64_t ret = 0;
    for (size_t i = 0; i < 8; ++i) ret |= uint64_t{be[FR_BYTES - 1 - i]} << (8 * i);
    memory_cleanse(be.data(), be.size());
    return ret;
}

std::vector<uint8_t> Bls24Scalar::GetVch(const bool trim_preceeding_zeros) const
{
    std::vector<uint8_t> vec(FR_BYTES);
    m_scalar.to_bytes(vec.data());
    if (trim_preceeding_zeros) {
        auto trimmed = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        memory_cleanse(vec.data(), vec.size());
        return trimmed;
    }
    return vec;
}

void Bls24Scalar::SetVch(Span<const uint8_t> v)
{
    // Same acceptance rule as BlstScalar::SetVch (mcl's setBigEndianMod):
    // empty or longer than twice the field size gives zero; anything else is
    // a big-endian integer reduced mod r.
    if (v.size() == 0 || v.size() > 2 * FR_BYTES) {
        m_scalar = Underlying::zero();
        return;
    }
    m_scalar = Underlying::from_bytes_wide(v.data(), v.size());
}

void Bls24Scalar::SetPow2(const uint32_t& n)
{
    Bls24Scalar temp(int64_t{1});
    *this = temp << n;
}

uint256 Bls24Scalar::GetHashWithSalt(const uint64_t& salt) const
{
    HashWriter hasher{};
    hasher << *this;
    hasher << salt;
    const uint256 hash{hasher.GetHash()};
    memory_cleanse(&hasher, sizeof(hasher));
    return hash;
}

std::string Bls24Scalar::GetString(const int8_t& radix) const
{
    auto be = GetVch();
    auto str = blst_arith::BytesToRadixString(be.data(), be.size(), radix);
    memory_cleanse(be.data(), be.size());
    return str;
}

std::vector<bool> Bls24Scalar::ToBinaryVec() const
{
    auto bitStr = GetString(2);
    std::vector<bool> vec;
    vec.reserve(bitStr.size());
    for (auto& c : bitStr) vec.push_back(c != '0');
    memory_cleanse(bitStr.data(), bitStr.size());
    return vec;
}

bool Bls24Scalar::GetSeriBit(const uint8_t& n) const
{
    std::array<uint8_t, FR_BYTES> be;
    m_scalar.to_bytes(be.data());
    // uint8_t n reaches bit 255 at most; FR_BYTES * 8 = 416 covers it.
    const bool bit{((be[FR_BYTES - 1 - n / 8] >> (n % 8)) & 1) != 0};
    memory_cleanse(be.data(), be.size());
    return bit;
}
