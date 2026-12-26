// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The BLS24-509 fields: Fp, Fr and the extension tower
//   Fp2  = Fp[i]  / (i^2 + 1)
//   Fp4  = Fp2[v] / (v^2 - xi),  xi = 1 + i
//   Fp8  = Fp4[w] / (w^2 - v)
//   Fp24 = Fp8[t] / (t^3 - w)
// which is RELIC's tower for B24_P509 (FP_QNRES, p = 3 mod 8). Coefficient
// order equals RELIC's fp24_t[3][2][2][2] layout, so Fp24::to_relic_order()
// matches fp24 coefficients read in index order.

#ifndef NAVIO_BLS24_FIELDS_H
#define NAVIO_BLS24_FIELDS_H

#include <bls24/field.h>
#include <bls24/params.h>

#include <array>
#include <cstdint>
#include <vector>

BLS24_NS_BEGIN

struct FpParams {
    static constexpr unsigned N = 8;
    static constexpr size_t kBytes = 64;
    static constexpr unsigned kBits = 509;
    static constexpr std::array<uint64_t, N> kMod = params::kP;
    static constexpr uint64_t kInv = params::kPInv;
    static constexpr std::array<uint64_t, N> kR2 = params::kPR2;
    static constexpr std::array<uint64_t, N> kOne = params::kPOne;
    static constexpr std::array<uint64_t, N> kModMinus2 = params::kPMinus2;
};
struct FrParams {
    static constexpr unsigned N = 7;
    static constexpr size_t kBytes = 52;
    static constexpr unsigned kBits = 409;
    static constexpr std::array<uint64_t, N> kMod = params::kR;
    static constexpr uint64_t kInv = params::kRInv;
    static constexpr std::array<uint64_t, N> kR2 = params::kRR2;
    static constexpr std::array<uint64_t, N> kOne = params::kROne;
    static constexpr std::array<uint64_t, N> kModMinus2 = params::kRMinus2;
};

using Fp = MontField<FpParams>;
//! Scalar field, |r| = 409 bits, 52-byte big-endian canonical encoding.
using Fr = MontField<FrParams>;

// ---- Fp extras ------------------------------------------------------------

//! Legendre-based test (constant time): true for 0 and non-zero squares.
bool fp_is_square(const Fp& a);
//! Square root (p = 3 mod 4): returns false if a is not a square. Constant
//! time; the root returned is a^((p+1)/4).
bool fp_sqrt(Fp& out, const Fp& a);

// ---- Fp2 ------------------------------------------------------------------

struct Fp2 {
    Fp c0, c1;

    static Fp2 zero() { return {}; }
    static Fp2 one() { return {Fp::one(), Fp::zero()}; }

    Fp2 operator+(const Fp2& b) const { return {c0 + b.c0, c1 + b.c1}; }
    Fp2 operator-(const Fp2& b) const { return {c0 - b.c0, c1 - b.c1}; }
    Fp2 operator-() const { return {-c0, -c1}; }
    Fp2 dbl() const { return {c0.dbl(), c1.dbl()}; }
    Fp2 operator*(const Fp2& b) const
    {
        // Karatsuba with one reduction per output coefficient.
        const Fp::Wide v0 = Fp::mul_wide(c0, b.c0), v1 = Fp::mul_wide(c1, b.c1);
        const Fp::Wide s = Fp::mul_wide(Fp::add_nr(c0, c1), Fp::add_nr(b.c0, b.c1));
        return {Fp::reduce(Fp::wide_sub_mod(v0, v1)), Fp::reduce(Fp::wide_sub(Fp::wide_sub(s, v0), v1))};
    }
    Fp2 sqr() const { return {(c0 + c1) * (c0 - c1), (c0 * c1).dbl()}; }
    Fp2 mul_fp(const Fp& b) const { return {c0 * b, c1 * b}; }
    //! times xi = 1 + i
    Fp2 mul_xi() const { return {c0 - c1, c0 + c1}; }
    Fp2 conj() const { return {c0, -c1}; }
    Fp norm() const { return c0.sqr() + c1.sqr(); }
    Fp2 inv() const
    {
        const Fp n = norm().inv();
        return {c0 * n, -(c1 * n)};
    }
    //! Variable time: public data only.
    Fp2 inv_vartime() const
    {
        const Fp n = norm().inv_vartime();
        return {c0 * n, -(c1 * n)};
    }
    bool is_zero() const { return unsigned(c0.is_zero()) & unsigned(c1.is_zero()); }
    bool operator==(const Fp2& b) const { return unsigned(c0 == b.c0) & unsigned(c1 == b.c1); }
    bool operator!=(const Fp2& b) const { return !(*this == b); }
    void cmov(const Fp2& b, bool f)
    {
        c0.cmov(b.c0, f);
        c1.cmov(b.c1, f);
    }
    Fp2& operator+=(const Fp2& b) { return *this = *this + b; }
    Fp2& operator-=(const Fp2& b) { return *this = *this - b; }
    Fp2& operator*=(const Fp2& b) { return *this = *this * b; }
};

//! An Fp2 element before Montgomery reduction (each part < 6 p^2 < p R).
struct Fp2Wide {
    Fp::Wide re, im;
};

//! x y unreduced, for reduced x, y: re = x0 y0 - x1 y1 + p^2 and
//! im = x0 y1 + x1 y0, both in [0, 2 p^2).
inline Fp2Wide fp2_mul_wide(const Fp2& x, const Fp2& y)
{
    static constexpr Fp::Wide kP2x1 = params::kP2x1;
    const Fp::Wide v0 = Fp::mul_wide(x.c0, y.c0), v1 = Fp::mul_wide(x.c1, y.c1);
    const Fp::Wide s = Fp::mul_wide(Fp::add_nr(x.c0, x.c1), Fp::add_nr(y.c0, y.c1));
    return {Fp::wide_sub(Fp::wide_add(v0, kP2x1), v1), Fp::wide_sub(Fp::wide_sub(s, v0), v1)};
}

bool fp2_is_square(const Fp2& a);
bool fp2_sqrt(Fp2& out, const Fp2& a);

// ---- Fp4 ------------------------------------------------------------------

struct Fp4 {
    Fp2 c0, c1;

    static Fp4 zero() { return {}; }
    static Fp4 one() { return {Fp2::one(), Fp2::zero()}; }
    static Fp4 from_fp(const Fp& a) { return {{a, Fp::zero()}, Fp2::zero()}; }

    Fp4 operator+(const Fp4& b) const { return {c0 + b.c0, c1 + b.c1}; }
    Fp4 operator-(const Fp4& b) const { return {c0 - b.c0, c1 - b.c1}; }
    Fp4 operator-() const { return {-c0, -c1}; }
    Fp4 dbl() const { return {c0.dbl(), c1.dbl()}; }
    Fp4 operator*(const Fp4& b) const
    {
        // Karatsuba over Fp2 with lazy reduction: 9 products, 4 reductions.
        // Every intermediate stays in [0, 6 p^2) (bounds in fp2_mul_wide);
        // subtractions are preceded by adding a multiple of p^2.
        static constexpr Fp::Wide kP2x2 = params::kP2x2, kP2x4 = params::kP2x4;
        const Fp2Wide v0 = fp2_mul_wide(c0, b.c0), v1 = fp2_mul_wide(c1, b.c1);
        const Fp2Wide s = fp2_mul_wide(c0 + c1, b.c0 + b.c1);
        using W = Fp::Wide;
        // c0 = v0 + xi v1, xi (r + i m) = (r - m) + (r + m) i
        const W r0 = Fp::wide_sub(Fp::wide_add(Fp::wide_add(v0.re, v1.re), kP2x2), v1.im);
        const W i0 = Fp::wide_add(Fp::wide_add(v0.im, v1.re), v1.im);
        // c1 = s - v0 - v1
        const W r1 = Fp::wide_sub(Fp::wide_sub(Fp::wide_add(s.re, kP2x4), v0.re), v1.re);
        const W i1 = Fp::wide_sub(Fp::wide_sub(Fp::wide_add(s.im, kP2x4), v0.im), v1.im);
        return {{Fp::reduce(r0), Fp::reduce(i0)}, {Fp::reduce(r1), Fp::reduce(i1)}};
    }
    Fp4 sqr() const
    {
        const Fp2 v0 = c0 * c1;
        // (c0 + c1)(c0 + xi c1) - v0 - xi v0
        const Fp2 t = (c0 + c1) * (c0 + c1.mul_xi()) - v0 - v0.mul_xi();
        return {t, v0.dbl()};
    }
    Fp4 mul_fp(const Fp& b) const { return {c0.mul_fp(b), c1.mul_fp(b)}; }
    Fp4 mul_fp2(const Fp2& b) const { return {c0 * b, c1 * b}; }
    //! times v
    Fp4 mul_v() const { return {c1.mul_xi(), c0}; }
    //! a^p
    Fp4 frob() const;
    Fp4 inv() const
    {
        const Fp2 n = (c0.sqr() - c1.sqr().mul_xi()).inv();
        return {c0 * n, -(c1 * n)};
    }
    //! Variable time: public data only.
    Fp4 inv_vartime() const
    {
        const Fp2 n = (c0.sqr() - c1.sqr().mul_xi()).inv_vartime();
        return {c0 * n, -(c1 * n)};
    }
    bool is_zero() const { return unsigned(c0.is_zero()) & unsigned(c1.is_zero()); }
    bool operator==(const Fp4& b) const { return unsigned(c0 == b.c0) & unsigned(c1 == b.c1); }
    bool operator!=(const Fp4& b) const { return !(*this == b); }
    void cmov(const Fp4& b, bool f)
    {
        c0.cmov(b.c0, f);
        c1.cmov(b.c1, f);
    }
    Fp4& operator+=(const Fp4& b) { return *this = *this + b; }
    Fp4& operator-=(const Fp4& b) { return *this = *this - b; }
    Fp4& operator*=(const Fp4& b) { return *this = *this * b; }
    //! Coefficients over Fp in RELIC order: c0.c0, c0.c1, c1.c0, c1.c1.
    const Fp& coeff(unsigned k) const { return k < 2 ? (k == 0 ? c0.c0 : c0.c1) : (k == 2 ? c1.c0 : c1.c1); }
    Fp& coeff(unsigned k) { return k < 2 ? (k == 0 ? c0.c0 : c0.c1) : (k == 2 ? c1.c0 : c1.c1); }
};

bool fp4_is_square(const Fp4& a);
//! Same results as fp_is_square / fp4_is_square through a binary Jacobi
//! symbol: variable time, public data only.
bool fp_is_square_vartime(const Fp& a);
bool fp4_is_square_vartime(const Fp4& a);
//! Square root in Fp4 (not constant time; used for public data only).
bool fp4_sqrt(Fp4& out, const Fp4& a);
//! RFC 9380 sgn0 with coefficients taken in RELIC order.
bool fp4_sgn0(const Fp4& a);

// ---- Fp8 ------------------------------------------------------------------

struct Fp8 {
    Fp4 c0, c1;

    static Fp8 zero() { return {}; }
    static Fp8 one() { return {Fp4::one(), Fp4::zero()}; }

    Fp8 operator+(const Fp8& b) const { return {c0 + b.c0, c1 + b.c1}; }
    Fp8 operator-(const Fp8& b) const { return {c0 - b.c0, c1 - b.c1}; }
    Fp8 operator-() const { return {-c0, -c1}; }
    Fp8 dbl() const { return {c0.dbl(), c1.dbl()}; }
    Fp8 operator*(const Fp8& b) const
    {
        const Fp4 v0 = c0 * b.c0, v1 = c1 * b.c1;
        return {v0 + v1.mul_v(), (c0 + c1) * (b.c0 + b.c1) - v0 - v1};
    }
    Fp8 sqr() const
    {
        const Fp4 v0 = c0 * c1;
        const Fp4 t = (c0 + c1) * (c0 + c1.mul_v()) - v0 - v0.mul_v();
        return {t, v0.dbl()};
    }
    //! times w
    Fp8 mul_w() const { return {c1.mul_v(), c0}; }
    //! a^(p^4): w -> -w
    Fp8 conj() const { return {c0, -c1}; }
    Fp8 inv() const
    {
        const Fp4 n = (c0.sqr() - c1.sqr().mul_v()).inv();
        return {c0 * n, -(c1 * n)};
    }
    bool is_zero() const { return unsigned(c0.is_zero()) & unsigned(c1.is_zero()); }
    bool operator==(const Fp8& b) const { return unsigned(c0 == b.c0) & unsigned(c1 == b.c1); }
    void cmov(const Fp8& b, bool f)
    {
        c0.cmov(b.c0, f);
        c1.cmov(b.c1, f);
    }
};

// ---- Fp24 -----------------------------------------------------------------

struct Fp24 {
    Fp8 c0, c1, c2;

    static Fp24 zero() { return {}; }
    static Fp24 one() { return {Fp8::one(), Fp8::zero(), Fp8::zero()}; }

    Fp24 operator+(const Fp24& b) const { return {c0 + b.c0, c1 + b.c1, c2 + b.c2}; }
    Fp24 operator-(const Fp24& b) const { return {c0 - b.c0, c1 - b.c1, c2 - b.c2}; }
    Fp24 operator*(const Fp24& b) const;
    Fp24 sqr() const;
    Fp24 inv() const;
    //! a^(p^12) = inverse on the cyclotomic subgroup.
    Fp24 conj() const;
    //! a^(p^k) for k in {1, 2, 4}.
    Fp24 frob(unsigned k) const;
    //! Squaring valid on the cyclotomic subgroup G_{Phi_24(p)} only
    //! (Granger-Scott over Fp8).
    Fp24 cyclotomic_sqr() const;
    //! Multiplication by a sparse line element with non-zero slots
    //! (c0.c0, c0.c1, c1.c1) as produced by the Miller loop.
    Fp24 mul_line(const Fp4& l00, const Fp4& l01, const Fp4& l11) const;

    bool is_one() const { return *this == one(); }
    bool is_zero() const { return *this == zero(); }
    bool operator==(const Fp24& b) const { return unsigned(c0 == b.c0) & unsigned(c1 == b.c1) & unsigned(c2 == b.c2); }
    bool operator!=(const Fp24& b) const { return !(*this == b); }
    void cmov(const Fp24& b, bool f)
    {
        c0.cmov(b.c0, f);
        c1.cmov(b.c1, f);
        c2.cmov(b.c2, f);
    }
    Fp24& operator*=(const Fp24& b) { return *this = *this * b; }

    //! Fp2 coefficient of u^e, u = t, e = a + 3b + 6c for slot t^a w^b v^c.
    Fp2& coeff_u(unsigned e);
    const Fp2& coeff_u(unsigned e) const;
    //! The 24 Fp coefficients in RELIC order (c[a][b][c][l], index order).
    std::array<Fp, 24> to_relic_order() const;
    static Fp24 from_relic_order(const std::array<Fp, 24>& c);
    //! 24 x 64 bytes, big-endian, RELIC coefficient order.
    std::vector<uint8_t> to_bytes() const;
    bool from_bytes(const uint8_t* in);
};

BLS24_NS_END

#endif // NAVIO_BLS24_FIELDS_H
