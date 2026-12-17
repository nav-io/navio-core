// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Generic constant-time prime field in Montgomery representation.
//
// MontField<P> is instantiated for the base field Fp (509 bits, 8 limbs) and
// the scalar field Fr (409 bits, 7 limbs). Elements are always kept fully
// reduced in [0, m). Every operation that may touch secret data runs in time
// independent of the values: no data-dependent branches or memory indices;
// the final subtraction of Montgomery multiplication and of add/sub is done
// with masks.
//
// Multiplication is CIOS Montgomery with the "no-carry" shortcut (Gueron /
// gnark): valid because the top limb of both moduli is < 2^63 - 1, which is
// static_assert'ed below.

#ifndef NAVIO_BLS24_FIELD_H
#define NAVIO_BLS24_FIELD_H

#include <bls24/limbs.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

BLS24_NS_BEGIN

template <class P>
class MontField
{
public:
    static constexpr unsigned N = P::N;
    static constexpr size_t kBytes = P::kBytes; //!< canonical big-endian size
    static constexpr unsigned kBits = P::kBits;
    static_assert(P::kMod[N - 1] < 0x7fffffffffffffffULL, "no-carry Montgomery needs a spare top bit");
    static_assert(kBytes * 8 >= kBits && kBytes <= N * 8, "byte size");

    std::array<uint64_t, N> v{}; //!< Montgomery form, little-endian limbs

    constexpr MontField() = default;

    static MontField zero() { return MontField(); }
    static MontField one()
    {
        MontField r;
        r.v = P::kOne;
        return r;
    }
    //! Wraps raw Montgomery-form limbs (e.g. generated constants).
    static constexpr MontField from_mont(const std::array<uint64_t, N>& limbs)
    {
        MontField r;
        r.v = limbs;
        return r;
    }
    static MontField from_u64(uint64_t x)
    {
        MontField t;
        t.v[0] = x;
        MontField r2;
        r2.v = P::kR2;
        // x < 2^64 <= m for both instantiations, so x is canonical.
        return t * r2;
    }

    // ---- basic arithmetic (constant time) --------------------------------

    MontField operator+(const MontField& b) const
    {
        MontField r;
        uint64_t c = 0;
        for (unsigned i = 0; i < N; ++i) r.v[i] = detail::adc(v[i], b.v[i], c);
        r.reduce_once(c);
        return r;
    }
    MontField operator-(const MontField& b) const
    {
        MontField r;
        uint64_t borrow = 0;
        for (unsigned i = 0; i < N; ++i) r.v[i] = detail::sbb(v[i], b.v[i], borrow);
        // add back m if we borrowed
        const uint64_t mask = detail::value_barrier((uint64_t)0 - borrow);
        uint64_t c = 0;
        for (unsigned i = 0; i < N; ++i) r.v[i] = detail::adc(r.v[i], P::kMod[i] & mask, c);
        return r;
    }
    MontField operator-() const { return zero() - *this; }
    MontField& operator+=(const MontField& b) { return *this = *this + b; }
    MontField& operator-=(const MontField& b) { return *this = *this - b; }
    MontField& operator*=(const MontField& b) { return *this = *this * b; }
    MontField dbl() const { return *this + *this; }

    MontField operator*(const MontField& b) const
    {
        MontField r;
        mont_mul<detail::WideDefault>(r.v.data(), v.data(), b.v.data());
        return r;
    }
    MontField sqr() const { return *this * *this; }

    //! Multiplication through an explicit wide-multiply policy (tests).
    template <class W>
    MontField mul_with(const MontField& b) const
    {
        MontField r;
        mont_mul<W>(r.v.data(), v.data(), b.v.data());
        return r;
    }

    //! a^e for a public exponent given as little-endian limbs (any length).
    //! Constant time in the base; the operation sequence depends only on e.
    MontField pow(const uint64_t* e, size_t elimbs) const
    {
        // fixed 4-bit window
        MontField table[16];
        table[0] = one();
        table[1] = *this;
        for (int i = 2; i < 16; ++i) table[i] = table[i - 1] * *this;
        MontField r = one();
        bool started = false;
        for (size_t li = elimbs; li-- > 0;) {
            for (int nib = 15; nib >= 0; --nib) {
                const unsigned d = (unsigned)((e[li] >> (4 * nib)) & 0xf); // public
                if (started) {
                    r = r.sqr().sqr().sqr().sqr();
                }
                if (d != 0) {
                    r = started ? r * table[d] : table[d];
                    started = true;
                }
            }
        }
        return r;
    }
    template <size_t L>
    MontField pow(const std::array<uint64_t, L>& e) const { return pow(e.data(), L); }

    //! Multiplicative inverse by Fermat (a^(m-2)); maps 0 to 0 (inv0).
    MontField inv() const { return pow(P::kModMinus2); }

    // ---- predicates and selection (constant time) -------------------------

    bool is_zero() const
    {
        uint64_t acc = 0;
        for (unsigned i = 0; i < N; ++i) acc |= v[i];
        return detail::mask_nonzero(acc) == 0;
    }
    bool operator==(const MontField& b) const
    {
        uint64_t acc = 0;
        for (unsigned i = 0; i < N; ++i) acc |= v[i] ^ b.v[i];
        return detail::mask_nonzero(acc) == 0;
    }
    bool operator!=(const MontField& b) const { return !(*this == b); }

    //! this = flag ? b : this, without branching on flag.
    void cmov(const MontField& b, bool flag)
    {
        const uint64_t m = detail::value_barrier(detail::mask_from_bool(flag));
        for (unsigned i = 0; i < N; ++i) v[i] = (v[i] & ~m) | (b.v[i] & m);
    }
    static MontField select(bool flag, const MontField& a, const MontField& b)
    {
        MontField r = b;
        r.cmov(a, flag);
        return r;
    }

    // ---- conversions --------------------------------------------------------

    //! Canonical (non-Montgomery) limbs.
    std::array<uint64_t, N> to_canonical() const
    {
        MontField one_raw;
        one_raw.v[0] = 1;
        MontField r;
        mont_mul<detail::WideDefault>(r.v.data(), v.data(), one_raw.v.data());
        return r.v;
    }
    //! From canonical limbs; returns false (and leaves *this unspecified) if
    //! the value is not < m.
    bool from_canonical(const std::array<uint64_t, N>& c)
    {
        uint64_t borrow = 0;
        for (unsigned i = 0; i < N; ++i) (void)detail::sbb(c[i], P::kMod[i], borrow);
        MontField t;
        t.v = c;
        MontField r2;
        r2.v = P::kR2;
        *this = t * r2;
        return borrow == 1; // c < m
    }

    //! Big-endian canonical encoding, kBytes long.
    void to_bytes(uint8_t* out) const
    {
        const auto c = to_canonical();
        for (size_t i = 0; i < kBytes; ++i) {
            const size_t bit = 8 * (kBytes - 1 - i);
            out[i] = (uint8_t)(c[bit / 64] >> (bit % 64));
        }
    }
    //! Strict decoding of kBytes big-endian bytes: rejects values >= m.
    bool from_bytes(const uint8_t* in)
    {
        std::array<uint64_t, N> c{};
        for (size_t i = 0; i < kBytes; ++i) {
            const size_t bit = 8 * (kBytes - 1 - i);
            c[bit / 64] |= (uint64_t)in[i] << (bit % 64);
        }
        return from_canonical(c);
    }
    //! Reduces an arbitrary-length big-endian integer mod m (uniform for
    //! inputs much longer than m, e.g. 64 or 96 bytes). Time depends only
    //! on len.
    static MontField from_bytes_wide(const uint8_t* in, size_t len)
    {
        // Horner over 64-bit chunks: acc = acc * 2^64 + chunk.
        MontField two64;
        {
            // 2^64 mod m in Montgomery form = mont(2^64)
            std::array<uint64_t, N> c{};
            if constexpr (N > 1) c[1] = 1;
            two64.from_canonical(c);
        }
        MontField acc;
        size_t first = len % 8;
        size_t pos = 0;
        auto chunk = [&](size_t n) {
            uint64_t w = 0;
            for (size_t i = 0; i < n; ++i) w = (w << 8) | in[pos + i];
            pos += n;
            return from_u64(w);
        };
        if (first) acc = chunk(first);
        while (pos < len) acc = acc * two64 + chunk(8);
        return acc;
    }

    //! Parity of the canonical value (RFC 9380 sgn0 for prime fields).
    bool is_odd() const { return to_canonical()[0] & 1; }

    //! Canonical value as lowercase hex (no 0x, no leading zeros, "0" for 0).
    std::string to_hex() const
    {
        uint8_t b[kBytes];
        to_bytes(b);
        static const char* hx = "0123456789abcdef";
        std::string s;
        for (size_t i = 0; i < kBytes; ++i) {
            s.push_back(hx[b[i] >> 4]);
            s.push_back(hx[b[i] & 15]);
        }
        const size_t nz = s.find_first_not_of('0');
        return nz == std::string::npos ? "0" : s.substr(nz);
    }
    //! Parses hex (optional 0x); false if malformed or >= m.
    bool from_hex(const std::string& in)
    {
        std::string s = in;
        if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
        if (s.empty() || s.size() > kBytes * 2) return false;
        uint8_t b[kBytes] = {};
        const size_t off = kBytes * 2 - s.size();
        for (size_t i = 0; i < s.size(); ++i) {
            const char ch = s[i];
            int d;
            if (ch >= '0' && ch <= '9') d = ch - '0';
            else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
            else return false;
            const size_t nib = off + i;
            b[nib / 2] |= (uint8_t)(d << (nib % 2 ? 0 : 4));
        }
        return from_bytes(b);
    }

    //! Montgomery product, CIOS without the extra carry word.
    template <class W>
    static inline void mont_mul(uint64_t* out, const uint64_t* a, const uint64_t* b)
    {
        uint64_t t[N] = {};
        for (unsigned i = 0; i < N; ++i) {
            uint64_t A = 0;
            t[0] = W::mac(a[0], b[i], t[0], A);
            const uint64_t m = t[0] * P::kInv;
            uint64_t C = 0;
            (void)W::mac(m, P::kMod[0], t[0], C);
            for (unsigned j = 1; j < N; ++j) {
                t[j] = W::mac(a[j], b[i], t[j], A);
                t[j - 1] = W::mac(m, P::kMod[j], t[j], C);
            }
            t[N - 1] = C + A;
        }
        // t < 2m; conditional subtraction
        uint64_t borrow = 0;
        uint64_t s[N];
        for (unsigned i = 0; i < N; ++i) s[i] = detail::sbb(t[i], P::kMod[i], borrow);
        // borrow == 1 -> t < m -> keep t
        const uint64_t keep = detail::value_barrier((uint64_t)0 - borrow);
        for (unsigned i = 0; i < N; ++i) out[i] = (t[i] & keep) | (s[i] & ~keep);
    }

private:
    //! Given a value v + carry*2^(64N) < 2m, subtract m once if >= m.
    void reduce_once(uint64_t carry)
    {
        uint64_t borrow = 0;
        uint64_t s[N];
        for (unsigned i = 0; i < N; ++i) s[i] = detail::sbb(v[i], P::kMod[i], borrow);
        // value >= m iff carry || !borrow
        const uint64_t use_s = detail::value_barrier((uint64_t)0 - (carry | (borrow ^ 1)));
        for (unsigned i = 0; i < N; ++i) v[i] = (s[i] & use_s) | (v[i] & ~use_s);
    }
};

BLS24_NS_END

#endif // NAVIO_BLS24_FIELD_H
