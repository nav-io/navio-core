// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/arith/blst/blst_strconv.h>
#include <blsct/common.h>
#include <crypto/sha256.h>
#ifndef LIBBLSCT
#include <random.h>
#endif
#include <support/cleanse.h>
#include <util/strencodings.h>

#include <cstring>
#include <stdexcept>

#ifdef LIBBLSCT
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt")
#endif
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#if defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25)))
#include <sys/random.h>
#define BLST_SCALAR_HAVE_GETENTROPY 1
#endif
#endif
#endif // LIBBLSCT

namespace {
const blst_scalar& ZeroScalar()
{
    static const blst_scalar z{};
    return z;
}

// Compare the canonical big-endian encodings, wiping both copies.
int CompareEncodings(const BlstScalar& a, const BlstScalar& b)
{
    auto a_vch = a.GetVch();
    auto b_vch = b.GetVch();
    const int cmp{std::memcmp(a_vch.data(), b_vch.data(), BlstScalar::SERIALIZATION_SIZE)};
    memory_cleanse(a_vch.data(), a_vch.size());
    memory_cleanse(b_vch.data(), b_vch.size());
    return cmp;
}

// Fill `buf` with OS entropy. The full node uses random.cpp's GetRandBytes;
// the standalone libblsct.a does not carry random.cpp (it needs the whole
// util layer), and the mcl backend it replaced brought its own CSPRNG, so
// keep an OS-only source here for that build. Throws if the OS refuses.
void RandBytes(unsigned char* buf, size_t n)
{
#ifndef LIBBLSCT
    GetRandBytes({buf, n});
#elif defined(_WIN32)
    if (BCryptGenRandom(nullptr, buf, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        throw std::runtime_error("BlstScalar::Rand: BCryptGenRandom failed");
    }
#else
#ifdef BLST_SCALAR_HAVE_GETENTROPY
    if (getentropy(buf, n) == 0) return;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error("BlstScalar::Rand: cannot open /dev/urandom");
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { close(fd); throw std::runtime_error("BlstScalar::Rand: /dev/urandom read failed"); }
        got += static_cast<size_t>(r);
    }
    close(fd);
#endif
}
} // namespace

blst_scalar BlstScalar::ToScalar() const
{
    blst_scalar s{};
    blst_scalar_from_fr(&s, &m_scalar);
    return s;
}

void BlstScalar::FromScalar(const blst_scalar& s)
{
    blst_fr_from_scalar(&m_scalar, &s);
}

BlstScalar::BlstScalar()
{
    std::memset(&m_scalar, 0, sizeof(Underlying));
}

BlstScalar::BlstScalar(const int64_t& n)
{
    operator=(n);
}

BlstScalar::BlstScalar(const std::vector<uint8_t>& v)
{
    SetVch(v);
}

template <size_t L>
BlstScalar::BlstScalar(const std::array<uint8_t, L>& a)
{
    std::vector<uint8_t> v(a.cbegin(), a.cend());
    SetVch(v);
    memory_cleanse(v.data(), v.size());
}
template BlstScalar::BlstScalar(const std::array<uint8_t, 48ul>& v);

BlstScalar::BlstScalar(const Underlying& other_underlying)
{
    m_scalar = other_underlying;
}

BlstScalar::BlstScalar(const uint256& n)
{
    // Mirrors mclBnFr_setBigEndianMod(n.data(), 32): the raw uint256 bytes
    // are interpreted as a big-endian integer and reduced mod r.
    static_assert(uint256::size() == HASH_TO_SCALAR_BYTES);
    *this = FromUniformBytes(Span<const uint8_t>{n.data(), n.size()});
}

BlstScalar BlstScalar::FromUniformBytes(Span<const uint8_t> be)
{
    // blst_scalar_from_be_bytes reduces an input of any length mod r.
    BlstScalar ret;
    blst_scalar s{};
    blst_scalar_from_be_bytes(&s, be.data(), be.size());
    ret.FromScalar(s);
    memory_cleanse(&s, sizeof(s));
    return ret;
}

BlstScalar::BlstScalar(const std::string& s, int radix)
{
    // Horner evaluation in Fr: acc = acc * radix + digit. Inputs are < r in
    // every caller, so this equals mcl's setStr for the same string.
    std::vector<uint8_t> be;
    try {
        be = blst_arith::RadixStringToBytes(s, radix, 64);
    } catch (const std::exception& e) {
        // The input can be a secret, so report only why it was rejected.
        throw std::runtime_error(std::string(__func__) + ": Failed to instantiate Scalar: " + e.what());
    }
    blst_scalar sc{};
    blst_scalar_from_be_bytes(&sc, be.data(), be.size());
    FromScalar(sc);
    memory_cleanse(&sc, sizeof(sc));
    memory_cleanse(be.data(), be.size());
}

BlstScalar::BlstScalar(const std::vector<uint8_t>& msg, uint8_t index)
{
    std::vector<uint8_t> vec;
    vec.resize(msg.size() + 1);
    vec[0] = index;
    std::copy(msg.begin(), msg.end(), &vec[1]);

    CSHA256 hasher;
    hasher.Write(&vec[0], vec.size());
    uint8_t hash[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(hash);
    memory_cleanse(vec.data(), vec.size());

    // mclBnFr_setLittleEndianMod equivalent.
    blst_scalar s{};
    blst_scalar_from_le_bytes(&s, hash, CSHA256::OUTPUT_SIZE);
    FromScalar(s);
    memory_cleanse(&s, sizeof(s));
    memory_cleanse(hash, sizeof(hash));
}

BlstScalar BlstScalar::operator+(const BlstScalar& rhs) const
{
    BlstScalar ret;
    blst_fr_add(&ret.m_scalar, &m_scalar, &rhs.m_scalar);
    return ret;
}

BlstScalar BlstScalar::operator-(const BlstScalar& rhs) const
{
    BlstScalar ret;
    blst_fr_sub(&ret.m_scalar, &m_scalar, &rhs.m_scalar);
    return ret;
}

BlstScalar BlstScalar::operator*(const BlstScalar& rhs) const
{
    BlstScalar ret;
    blst_fr_mul(&ret.m_scalar, &m_scalar, &rhs.m_scalar);
    return ret;
}

BlstScalar BlstScalar::operator/(const BlstScalar& rhs) const
{
    // mcl's Fr::div maps division by zero to zero (inv(0) == 0); keep that.
    if (rhs.IsZero()) return BlstScalar();
    BlstScalar inv;
    blst_fr_inverse(&inv.m_scalar, &rhs.m_scalar);
    return *this * inv;
}

BlstScalar BlstScalar::ApplyBitwiseOp(const BlstScalar& a, const BlstScalar& b,
                                      std::function<uint8_t(uint8_t, uint8_t)> op) const
{
    BlstScalar ret;
    auto a_vec = a.GetVch();
    auto b_vec = b.GetVch();

    auto& longer = a_vec.size() > b_vec.size() ? a_vec : b_vec;
    auto& shorter = b_vec.size() < a_vec.size() ? b_vec : a_vec;

    std::vector<uint8_t> c_vec(longer.size());

    for (size_t i = 0; i < shorter.size(); i++) {
        c_vec[i] = op(longer[i], shorter[i]);
    }
    for (size_t i = shorter.size(); i < longer.size(); i++) {
        c_vec[i] = op(longer[i], 0);
    }
    ret.SetVch(c_vec);
    memory_cleanse(a_vec.data(), a_vec.size());
    memory_cleanse(b_vec.data(), b_vec.size());
    memory_cleanse(c_vec.data(), c_vec.size());
    return ret;
}

BlstScalar BlstScalar::operator|(const BlstScalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a | b; });
}

BlstScalar BlstScalar::operator^(const BlstScalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a ^ b; });
}

BlstScalar BlstScalar::operator&(const BlstScalar& rhs) const
{
    return ApplyBitwiseOp(*this, rhs, [](uint8_t a, uint8_t b) -> uint8_t { return a & b; });
}

BlstScalar BlstScalar::operator~() const
{
    // Same semantics as BlstScalar: complement of the low 8 bytes only.
    const int64_t n_complement_scalar = (int64_t)~GetUint64();
    return BlstScalar(n_complement_scalar);
}

BlstScalar BlstScalar::operator<<(const uint32_t& shift) const
{
    BlstScalar ret(*this);
    for (uint32_t i = 0; i < shift; ++i) {
        blst_fr_add(&ret.m_scalar, &ret.m_scalar, &ret.m_scalar);
    }
    return ret;
}

BlstScalar BlstScalar::operator>>(const uint32_t& shift) const
{
    // Integer right shift over the canonical representative, as in
    // BlstScalar: subtract 1 when odd, then divide by two (in the field).
    static const BlstScalar one(int64_t{1});
    static const BlstScalar two(int64_t{2});
    BlstScalar temp(*this);
    for (uint32_t n = shift; n > 0; --n) {
        blst_scalar s = temp.ToScalar();
        const bool odd = s.b[0] & 1;
        memory_cleanse(&s, sizeof(s));
        if (odd) {
            temp = temp - one;
        }
        temp = temp / two;
    }
    return temp;
}

void BlstScalar::operator=(const int64_t& n)
{
    const uint64_t mag = n < 0 ? static_cast<uint64_t>(-(n + 1)) + 1 : static_cast<uint64_t>(n);
    const uint64_t a[4] = {mag, 0, 0, 0};
    blst_fr_from_uint64(&m_scalar, a);
    if (n < 0) blst_fr_cneg(&m_scalar, &m_scalar, true);
}

bool BlstScalar::operator==(const int32_t& rhs) const
{
    BlstScalar temp;
    temp = rhs;
    return *this == temp;
}

bool BlstScalar::operator==(const BlstScalar& rhs) const
{
    return std::memcmp(&m_scalar, &rhs.m_scalar, sizeof(Underlying)) == 0;
}

bool BlstScalar::operator!=(const int32_t& b) const
{
    return !operator==(b);
}

bool BlstScalar::operator!=(const BlstScalar& b) const
{
    return !operator==(b);
}

bool BlstScalar::operator<(const BlstScalar& b) const
{
    return CompareEncodings(*this, b) < 0;
}

bool BlstScalar::operator>(const BlstScalar& b) const
{
    return CompareEncodings(*this, b) > 0;
}

const BlstScalar::Underlying& BlstScalar::GetUnderlying() const
{
    return m_scalar;
}

bool BlstScalar::IsValid() const
{
    // blst_fr is always a reduced field element.
    return true;
}

bool BlstScalar::IsZero() const
{
    return std::memcmp(&m_scalar, &ZeroScalar(), sizeof(Underlying)) == 0;
}

BlstScalar BlstScalar::Invert() const
{
    if (IsZero()) {
        throw std::runtime_error(std::string(__func__) + ": Inverse of zero is undefined");
    }
    BlstScalar temp;
    blst_fr_inverse(&temp.m_scalar, &m_scalar);
    return temp;
}

BlstScalar BlstScalar::Negate() const
{
    BlstScalar temp;
    blst_fr_cneg(&temp.m_scalar, &m_scalar, true);
    return temp;
}

BlstScalar BlstScalar::Square() const
{
    BlstScalar temp;
    blst_fr_sqr(&temp.m_scalar, &m_scalar);
    return temp;
}

BlstScalar BlstScalar::Cube() const
{
    return *this * Square();
}

BlstScalar BlstScalar::Pow(const BlstScalar& n) const
{
    BlstScalar temp(int64_t{1});
    BlstScalar bit_val(*this);
    auto bits = n.ToBinaryVec();
    for (auto it = bits.rbegin(); it != bits.rend(); ++it) {
        if (*it) temp = temp * bit_val;
        bit_val = bit_val.Square();
    }
    return temp;
}

BlstScalar BlstScalar::Rand(bool exclude_zero)
{
    BlstScalar temp;
    // Declared outside the loop so the accepted sample can be wiped once,
    // after the last iteration overwrote any rejected ones.
    unsigned char buf[SERIALIZATION_SIZE];
    blst_scalar s{};
    while (true) {
        RandBytes(buf, sizeof(buf));
        // Rejection sampling: copy the raw 256-bit value WITHOUT reduction and
        // reject it when it is >= r. Reducing a 256-bit sample mod r leaves a
        // ~7.5% statistical distance from uniform (2^256 ≈ 2.208·r); rejecting
        // values >= r makes the output uniform over the field.
        blst_scalar_from_lendian(&s, buf);
        // blst_scalar_fr_check() is true for 0 <= s < r. (blst_sk_check()
        // would also reject zero, which exclude_zero decides below.)
        if (!blst_scalar_fr_check(&s)) continue;
        temp.FromScalar(s);
        if (!exclude_zero || !temp.IsZero()) break;
    }
    memory_cleanse(buf, sizeof(buf));
    memory_cleanse(&s, sizeof(s));
    return temp;
}

uint64_t BlstScalar::GetUint64() const
{
    uint64_t ret = 0;
    std::vector<uint8_t> vch = GetVch();
    for (auto i = 0; i < 8; ++i) {
        ret |= (uint64_t)vch[vch.size() - 1 - i] << i * 8;
    }
    memory_cleanse(vch.data(), vch.size());
    return ret;
}

std::vector<uint8_t> BlstScalar::GetVch(const bool trim_preceeding_zeros) const
{
    std::vector<uint8_t> vec(SERIALIZATION_SIZE);
    blst_scalar s = ToScalar();
    blst_bendian_from_scalar(vec.data(), &s);
    memory_cleanse(&s, sizeof(s));
    if (trim_preceeding_zeros) {
        auto trimmed = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        memory_cleanse(vec.data(), vec.size());
        return trimmed;
    }
    return vec;
}

void BlstScalar::SetVch(Span<const uint8_t> v)
{
    // mclBnFr_setBigEndianMod rejects inputs longer than 2 * sizeof(Fr) and
    // the wrapper then falls back to zero; mirror that.
    if (v.size() == 0 || v.size() > 2 * SERIALIZATION_SIZE) {
        std::memset(&m_scalar, 0, sizeof(Underlying));
        return;
    }
    blst_scalar s{};
    blst_scalar_from_be_bytes(&s, v.data(), v.size());
    FromScalar(s);
    memory_cleanse(&s, sizeof(s));
}

void BlstScalar::SetPow2(const uint32_t& n)
{
    BlstScalar temp(int64_t{1});
    for (uint32_t i = n; i != 0; --i) {
        temp = temp * BlstScalar(int64_t{2});
    }
    m_scalar = temp.m_scalar;
}

uint256 BlstScalar::GetHashWithSalt(const uint64_t& salt) const
{
    HashWriter hasher{};
    hasher << *this;
    hasher << salt;
    const uint256 hash{hasher.GetHash()};
    // The hasher's buffer and midstate are derived from the scalar.
    memory_cleanse(&hasher, sizeof(hasher));
    return hash;
}

std::string BlstScalar::GetString(const int8_t& radix) const
{
    auto be = GetVch();
    auto str = blst_arith::BytesToRadixString(be.data(), be.size(), radix);
    memory_cleanse(be.data(), be.size());
    return str;
}

std::vector<bool> BlstScalar::ToBinaryVec() const
{
    auto bitStr = GetString(2);
    std::vector<bool> vec;
    vec.reserve(bitStr.size());
    for (auto& c : bitStr) {
        vec.push_back(c == '0' ? 0 : 1);
    }
    memory_cleanse(bitStr.data(), bitStr.size());
    return vec;
}

bool BlstScalar::GetSeriBit(const uint8_t& n) const
{
    std::vector<uint8_t> vch = GetVch();
    assert(vch.size() == SERIALIZATION_SIZE);
    const uint8_t vchIdx = 31 - n / 8;
    const uint8_t bitIdx = n % 8;
    const uint8_t mask = 1 << bitIdx;
    const bool bit{(vch[vchIdx] & mask) != 0};
    memory_cleanse(vch.data(), vch.size());
    return bit;
}
