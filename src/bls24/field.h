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

#include <bls24/asm_arith.h>
#include <bls24/limbs.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#if defined(__clang__)
#define BLS24_UNROLL _Pragma("clang loop unroll(full)")
#elif defined(__GNUC__)
#define BLS24_UNROLL _Pragma("GCC unroll 16")
#else
#define BLS24_UNROLL
#endif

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
    //! x / 2 (constant time): add m if odd, then shift. Linear, so it
    //! commutes with the Montgomery representation.
    MontField half() const
    {
        const uint64_t mask = detail::value_barrier((uint64_t)0 - (v[0] & 1));
        uint64_t c = 0;
        MontField r;
        for (unsigned i = 0; i < N; ++i) r.v[i] = detail::adc(v[i], P::kMod[i] & mask, c);
        for (unsigned i = 0; i + 1 < N; ++i) r.v[i] = (r.v[i] >> 1) | (r.v[i + 1] << 63);
        r.v[N - 1] = (r.v[N - 1] >> 1) | (c << 63);
        return r;
    }

    MontField operator*(const MontField& b) const
    {
        MontField r;
        mul_dispatch(r.v.data(), v.data(), b.v.data());
        return r;
    }
    MontField sqr() const
    {
        MontField r;
        if (asm_enabled()) {
            mul_dispatch(r.v.data(), v.data(), v.data());
            return r;
        }
        Wide t;
        sqr_wide<detail::WideDefault>(t, v.data());
        redc<detail::WideDefault>(r.v.data(), t);
        return r;
    }

    //! True if the inline-assembly routines serve this field on this CPU
    //! (8-limb modulus, supported architecture, BMI2 + ADX on x86-64).
    static bool asm_enabled()
    {
#if defined(BLS24_ASM_AARCH64)
        return N == 8;
#elif defined(BLS24_ASM_X86_64)
        return N == 8 && detail::g_use_adx;
#else
        return false;
#endif
    }

    // ---- lazy reduction (used by the tower) --------------------------------
    //
    // A Wide value is a 2N-limb integer T < m * R, reduced by redc() to
    // T R^-1 mod m. Products of two (possibly unreduced, < 2m) elements stay
    // below 4 m^2 < m R because 4m < R for both moduli (asserted below).

    using Wide = std::array<uint64_t, 2 * N>;
    static_assert(P::kMod[N - 1] < (1ULL << 61), "lazy reduction needs 4m < R");

    //! a + b without reduction (< 2m).
    static MontField add_nr(const MontField& a, const MontField& b)
    {
        MontField r;
        uint64_t c = 0;
        for (unsigned i = 0; i < N; ++i) r.v[i] = detail::adc(a.v[i], b.v[i], c);
        return r;
    }
    static Wide mul_wide(const MontField& a, const MontField& b)
    {
        Wide t;
#if defined(BLS24_ASM_AARCH64)
        if constexpr (N == 8) {
            asm_a64::mul_wide(t.data(), a.v.data(), b.v.data());
            return t;
        }
#elif defined(BLS24_ASM_X86_64)
        if constexpr (N == 8) {
            if (detail::g_use_adx) {
                std::memcpy(t.data() + 8, b.v.data(), 64);
                asm_x64::mul_wide(t.data(), a.v.data());
                return t;
            }
        }
#endif
        mul_wide<detail::WideDefault>(t, a.v.data(), b.v.data());
        return t;
    }
    static MontField reduce(Wide t)
    {
        MontField r;
#if defined(BLS24_ASM_AARCH64)
        if constexpr (N == 8) {
            asm_a64::redc(r.v.data(), t.data(), kModInv.data());
            return r;
        }
#elif defined(BLS24_ASM_X86_64)
        if constexpr (N == 8) {
            if (detail::g_use_adx) {
                asm_x64::redc(t.data(), kModInv.data());
                std::memcpy(r.v.data(), t.data(), 64);
                return r;
            }
        }
#endif
        redc<detail::WideDefault>(r.v.data(), t);
        return r;
    }
    //! The portable C++ versions of mul_wide / reduce (tests compare them
    //! with the assembly).
    template <class W>
    static Wide mul_wide_with(const MontField& a, const MontField& b)
    {
        Wide t;
        mul_wide<W>(t, a.v.data(), b.v.data());
        return t;
    }
    template <class W>
    static MontField reduce_with(const Wide& t)
    {
        MontField r;
        redc<W>(r.v.data(), t);
        return r;
    }
    //! a - b for wide values with a >= b.
    static Wide wide_sub(const Wide& a, const Wide& b)
    {
        Wide r;
        uint64_t br = 0;
        for (unsigned i = 0; i < 2 * N; ++i) r[i] = detail::sbb(a[i], b[i], br);
        return r;
    }
    //! a - b mod m R for wide values a, b < m R.
    static Wide wide_sub_mod(const Wide& a, const Wide& b)
    {
        Wide r;
        uint64_t br = 0;
        for (unsigned i = 0; i < 2 * N; ++i) r[i] = detail::sbb(a[i], b[i], br);
        const uint64_t mask = detail::value_barrier((uint64_t)0 - br);
        uint64_t c = 0;
        for (unsigned i = 0; i < N; ++i) r[N + i] = detail::adc(r[N + i], P::kMod[i] & mask, c);
        return r;
    }
    //! a + b for wide values; caller guarantees the sum stays < m R.
    static Wide wide_add(const Wide& a, const Wide& b)
    {
        Wide r;
        uint64_t c = 0;
        for (unsigned i = 0; i < 2 * N; ++i) r[i] = detail::adc(a[i], b[i], c);
        return r;
    }

    template <class W>
    static inline void mul_wide(Wide& t, const uint64_t* a, const uint64_t* b)
    {
        BLS24_UNROLL
        for (unsigned i = 0; i < 2 * N; ++i) t[i] = 0;
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) {
            uint64_t c = 0;
            BLS24_UNROLL
            for (unsigned j = 0; j < N; ++j) t[i + j] = W::mac(a[j], b[i], t[i + j], c);
            t[i + N] = c;
        }
    }
    template <class W>
    static inline void sqr_wide(Wide& t, const uint64_t* a)
    {
        BLS24_UNROLL
        for (unsigned i = 0; i < 2 * N; ++i) t[i] = 0;
        // off-diagonal products once
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) {
            uint64_t c = 0;
            BLS24_UNROLL
            for (unsigned j = i + 1; j < N; ++j) t[i + j] = W::mac(a[i], a[j], t[i + j], c);
            t[i + N] = c;
        }
        // double
        uint64_t top = 0;
        BLS24_UNROLL
        for (unsigned i = 0; i < 2 * N; ++i) {
            const uint64_t nt = t[i] >> 63;
            t[i] = (t[i] << 1) | top;
            top = nt;
        }
        // add the squares on the diagonal
        uint64_t c = 0;
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) {
            uint64_t lo, hi;
            W::mul(a[i], a[i], lo, hi);
            t[2 * i] = detail::adc(t[2 * i], lo, c);
            t[2 * i + 1] = detail::adc(t[2 * i + 1], hi, c);
        }
    }
    //! Montgomery reduction of T < m R: out = T R^-1 mod m (fully reduced).
    template <class W>
    static inline void redc(uint64_t* out, Wide t)
    {
        uint64_t extra = 0; // carry out of limb 2N-1
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) {
            const uint64_t m = t[i] * P::kInv;
            uint64_t c = 0;
            BLS24_UNROLL
            for (unsigned j = 0; j < N; ++j) t[i + j] = W::mac(m, P::kMod[j], t[i + j], c);
            // propagate c into t[i+N...]
            uint64_t cc = 0;
            t[i + N] = detail::adc(t[i + N], c, cc);
            BLS24_UNROLL
            for (unsigned k = i + N + 1; k < 2 * N; ++k) t[k] = detail::adc(t[k], 0, cc);
            extra += cc;
        }
        // result = t[N..2N) + extra 2^(64N) < 2m
        uint64_t borrow = 0;
        uint64_t s[N];
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) s[i] = detail::sbb(t[N + i], P::kMod[i], borrow);
        const uint64_t use_s = detail::value_barrier((uint64_t)0 - (extra | (borrow ^ 1)));
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) out[i] = (s[i] & use_s) | (t[N + i] & ~use_s);
    }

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

    //! Multiplicative inverse, variable time: public data only. Maps 0 to 0.
    //! Kaliski's almost-inverse on the Montgomery value x = a R gives
    //! x^-1 2^k with kBits <= k <= 2 kBits; two multiplications then turn
    //! that into a^-1 R.
    MontField inv_vartime() const
    {
        using L = std::array<uint64_t, N>;
        if (is_zero()) return zero();
        L u = P::kMod, w = v, r{}, s{};
        s[0] = 1;
        unsigned k = 0;
        auto nz = [](const L& a) {
            uint64_t acc = 0;
            for (unsigned i = 0; i < N; ++i) acc |= a[i];
            return acc != 0;
        };
        auto ctz = [](const L& a) {
            unsigned i = 0;
            while (a[i] == 0) ++i;
            return 64 * i + (unsigned)std::countr_zero(a[i]);
        };
        auto shr = [](L& a, unsigned t) { // any t < 64 N
            const unsigned q = t / 64, b = t % 64;
            for (unsigned i = 0; i < N; ++i) {
                const uint64_t lo = i + q < N ? a[i + q] : 0;
                const uint64_t hi = i + q + 1 < N ? a[i + q + 1] : 0;
                a[i] = b ? (lo >> b) | (hi << (64 - b)) : lo;
            }
        };
        auto shl = [](L& a, unsigned t) { // caller guarantees no overflow
            const unsigned q = t / 64, b = t % 64;
            for (unsigned i = N; i-- > 0;) {
                const uint64_t hi = i >= q ? a[i - q] : 0;
                const uint64_t lo = i >= q + 1 ? a[i - q - 1] : 0;
                a[i] = b ? (hi << b) | (lo >> (64 - b)) : hi;
            }
        };
        auto gt = [](const L& a, const L& b) {
            for (unsigned i = N; i-- > 0;) {
                if (a[i] != b[i]) return a[i] > b[i];
            }
            return false;
        };
        auto sub = [](L& a, const L& b) {
            uint64_t br = 0;
            for (unsigned i = 0; i < N; ++i) a[i] = detail::sbb(a[i], b[i], br);
        };
        auto add = [](L& a, const L& b) {
            uint64_t c = 0;
            for (unsigned i = 0; i < N; ++i) a[i] = detail::adc(a[i], b[i], c);
        };
        // invariant m = u s + w r, so r, s <= m until the last step (r < 2m)
        while (nz(w)) {
            if ((u[0] & 1) == 0) {
                const unsigned t = ctz(u);
                shr(u, t);
                shl(s, t);
                k += t;
            } else if ((w[0] & 1) == 0) {
                const unsigned t = ctz(w);
                shr(w, t);
                shl(r, t);
                k += t;
            } else if (gt(u, w)) {
                sub(u, w);
                add(r, s);
            } else {
                sub(w, u);
                add(s, r);
            }
        }
        if (!gt(P::kMod, r)) sub(r, P::kMod);
        L res = P::kMod;
        sub(res, r); // x^-1 2^k mod m
        // a^-1 R = x^-1 2^k * 2^e with e = 2 * 64N - k; multiply by the
        // Montgomery form of 2^e (built from 2^min(e, kBits - 1) < m).
        const unsigned e = 2 * 64 * N - k;
        const unsigned e1 = e < kBits ? e : kBits - 1;
        MontField pw;
        pw.v[e1 / 64] = uint64_t{1} << (e1 % 64);
        MontField r2;
        r2.v = P::kR2;
        MontField out = from_mont(res) * (pw * r2);
        for (unsigned i = e1; i < e; ++i) out = out.dbl();
        return out;
    }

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
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) {
            uint64_t A = 0;
            t[0] = W::mac(a[0], b[i], t[0], A);
            const uint64_t m = t[0] * P::kInv;
            uint64_t C = 0;
            (void)W::mac(m, P::kMod[0], t[0], C);
            BLS24_UNROLL
            for (unsigned j = 1; j < N; ++j) {
                t[j] = W::mac(a[j], b[i], t[j], A);
                t[j - 1] = W::mac(m, P::kMod[j], t[j], C);
            }
            t[N - 1] = C + A;
        }
        // t < 2m; conditional subtraction
        uint64_t borrow = 0;
        uint64_t s[N];
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) s[i] = detail::sbb(t[i], P::kMod[i], borrow);
        // borrow == 1 -> t < m -> keep t
        const uint64_t keep = detail::value_barrier((uint64_t)0 - borrow);
        BLS24_UNROLL
        for (unsigned i = 0; i < N; ++i) out[i] = (t[i] & keep) | (s[i] & ~keep);
    }

private:
    //! The modulus followed by -m^-1 mod 2^64, the layout the assembly reads.
    static constexpr std::array<uint64_t, N + 1> kModInv = [] {
        std::array<uint64_t, N + 1> r{};
        for (unsigned i = 0; i < N; ++i) r[i] = P::kMod[i];
        r[N] = P::kInv;
        return r;
    }();

    static inline void mul_dispatch(uint64_t* out, const uint64_t* a, const uint64_t* b)
    {
#if defined(BLS24_ASM_AARCH64)
        if constexpr (N == 8) {
            asm_a64::mont_mul(out, a, b, kModInv.data());
            return;
        }
#elif defined(BLS24_ASM_X86_64)
        if constexpr (N == 8) {
            if (detail::g_use_adx) {
                alignas(32) uint64_t ctx[16];
                std::memcpy(ctx, a, 64);
                std::memcpy(ctx + 8, b, 64);
                asm_x64::mont_mul(ctx, kModInv.data());
                std::memcpy(out, ctx, 64);
                return;
            }
        }
#endif
        mont_mul<detail::WideDefault>(out, a, b);
    }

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
