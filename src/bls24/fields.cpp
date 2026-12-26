// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/fields.h>

#include <bit>
#include <utility>

BLS24_NS_BEGIN

namespace {
Fp2 fp2c(const params::Limbs<8> (&c)[2]) { return {Fp::from_mont(c[0]), Fp::from_mont(c[1])}; }
} // namespace

// ---- Fp ---------------------------------------------------------------------

bool fp_is_square(const Fp& a)
{
    const Fp l = a.pow(params::kPMinus1Div2);
    return unsigned(l.is_zero()) | unsigned(l == Fp::one());
}

bool fp_sqrt(Fp& out, const Fp& a)
{
    out = a.pow(params::kPPlus1Div4);
    return out.sqr() == a;
}

// ---- Fp2 --------------------------------------------------------------------

bool fp2_is_square(const Fp2& a) { return fp_is_square(a.norm()); }

bool fp2_sqrt(Fp2& out, const Fp2& a)
{
    // "Complex method" (i^2 = -1, p = 3 mod 4). Branches on the input, so
    // for public data only (decompression, hashing).
    if (a.c1.is_zero()) {
        Fp s;
        if (fp_sqrt(s, a.c0)) {
            out = {s, Fp::zero()};
            return true;
        }
        // a0 is a non-square, so -a0 is a square: sqrt(a0) = sqrt(-a0) i
        if (!fp_sqrt(s, -a.c0)) return false;
        out = {Fp::zero(), s};
        return true;
    }
    Fp d;
    if (!fp_sqrt(d, a.norm())) return false; // a is a square iff its norm is
    static const Fp half = Fp::from_u64(2).inv();
    // alpha = (a0 + d) / 2 != 0 (else a1 = 0). With t = alpha^((p-3)/4) and
    // r = t alpha = alpha^((p+1)/4), r t = alpha^((p-1)/2) = +-1:
    //   alpha square:     x = r + (a1 t / 2) i            (1 / r = t)
    //   alpha non-square: x = (a1 r t^2 / 2) + r i        (r^2 = -alpha,
    //                     alpha t^2 = -1); one exponentiation either way.
    const Fp alpha = (a.c0 + d) * half;
    const Fp t = alpha.pow(params::kPMinus3Div4);
    const Fp r = t * alpha;
    if (r * t == Fp::one()) {
        out = {r, a.c1 * t * half};
    } else {
        out = {a.c1 * r * t.sqr() * half, r};
    }
    return out.sqr() == a;
}

// ---- Fp4 --------------------------------------------------------------------

Fp4 Fp4::frob() const
{
    return {c0.conj(), c1.conj() * fp2c(params::kFrobV)};
}

bool fp4_is_square(const Fp4& a)
{
    const Fp2 n = a.c0.sqr() - a.c1.sqr().mul_xi();
    return fp2_is_square(n);
}

bool fp4_sqrt(Fp4& out, const Fp4& a)
{
    // "Complex method" over Fp2 with v^2 = xi.
    if (a.c1.is_zero()) {
        Fp2 s;
        if (fp2_sqrt(s, a.c0)) {
            out = {s, Fp2::zero()};
            return true;
        }
        // a0 = xi * s^2 / xi ... sqrt(a0) = sqrt(a0/xi) * v
        static const Fp2 xi_inv = Fp2{Fp::one(), Fp::one()}.inv();
        if (!fp2_sqrt(s, a.c0 * xi_inv)) return false;
        out = {Fp2::zero(), s};
        return out.sqr() == a;
    }
    Fp2 d;
    if (!fp2_sqrt(d, a.c0.sqr() - a.c1.sqr().mul_xi())) return false;
    static const Fp half = Fp::from_u64(2).inv();
    Fp2 x0;
    if (!fp2_sqrt(x0, (a.c0 + d).mul_fp(half)) && !fp2_sqrt(x0, (a.c0 - d).mul_fp(half))) return false;
    out = {x0, a.c1 * x0.dbl().inv_vartime()};
    return out.sqr() == a;
}

namespace {
//! Jacobi symbol (a / m) for canonical a < m, m odd (binary algorithm).
//! Variable time.
int jacobi_vartime(std::array<uint64_t, 8> a, std::array<uint64_t, 8> m)
{
    auto nz = [](const std::array<uint64_t, 8>& x) {
        uint64_t acc = 0;
        for (uint64_t l : x) acc |= l;
        return acc != 0;
    };
    auto shr = [](std::array<uint64_t, 8>& x, unsigned t) { // t < 64
        if (t == 0) return;
        for (unsigned i = 0; i < 7; ++i) x[i] = (x[i] >> t) | (x[i + 1] << (64 - t));
        x[7] >>= t;
    };
    auto less = [](const std::array<uint64_t, 8>& x, const std::array<uint64_t, 8>& y) {
        for (unsigned i = 8; i-- > 0;) {
            if (x[i] != y[i]) return x[i] < y[i];
        }
        return false;
    };
    int t = 1;
    while (nz(a)) {
        unsigned tz = 0;
        while (a[0] == 0) { // whole zero limbs: an even number of halvings
            for (unsigned i = 0; i < 7; ++i) a[i] = a[i + 1];
            a[7] = 0;
            tz += 64;
        }
        const unsigned b = (unsigned)std::countr_zero(a[0]);
        shr(a, b);
        tz += b;
        const unsigned m8 = (unsigned)(m[0] & 7);
        if ((tz & 1) && (m8 == 3 || m8 == 5)) t = -t;
        if (less(a, m)) {
            std::swap(a, m);
            if ((a[0] & 3) == 3 && (m[0] & 3) == 3) t = -t;
        }
        uint64_t br = 0;
        for (unsigned i = 0; i < 8; ++i) a[i] = detail::sbb(a[i], m[i], br);
    }
    const bool one = m[0] == 1 && !nz(std::array<uint64_t, 8>{0, m[1], m[2], m[3], m[4], m[5], m[6], m[7]});
    return one ? t : 0;
}
} // namespace

bool fp_is_square_vartime(const Fp& a)
{
    return jacobi_vartime(a.to_canonical(), params::kP) >= 0;
}

bool fp4_is_square_vartime(const Fp4& a)
{
    const Fp2 n = a.c0.sqr() - a.c1.sqr().mul_xi();
    return fp_is_square_vartime(n.norm());
}

bool fp4_sgn0(const Fp4& a)
{
    bool sign = false, zero = true;
    for (unsigned k = 0; k < 4; ++k) {
        const Fp& x = a.coeff(k);
        sign = sign || (zero && x.is_odd());
        zero = zero && x.is_zero();
    }
    return sign;
}

// ---- Fp24 -------------------------------------------------------------------

Fp24 Fp24::operator*(const Fp24& b) const
{
    const Fp8 v0 = c0 * b.c0, v1 = c1 * b.c1, v2 = c2 * b.c2;
    Fp24 r;
    r.c0 = v0 + ((c1 + c2) * (b.c1 + b.c2) - v1 - v2).mul_w();
    r.c1 = (c0 + c1) * (b.c0 + b.c1) - v0 - v1 + v2.mul_w();
    r.c2 = (c0 + c2) * (b.c0 + b.c2) - v0 - v2 + v1;
    return r;
}

Fp24 Fp24::sqr() const
{
    // Chung-Hasan SQR2
    const Fp8 s0 = c0.sqr();
    const Fp8 s1 = (c0 * c1).dbl();
    const Fp8 s2 = (c0 - c1 + c2).sqr();
    const Fp8 s3 = (c1 * c2).dbl();
    const Fp8 s4 = c2.sqr();
    Fp24 r;
    r.c0 = s0 + s3.mul_w();
    r.c1 = s1 + s4.mul_w();
    r.c2 = s1 + s2 + s3 - s0 - s4;
    return r;
}

Fp24 Fp24::inv() const
{
    const Fp8 t0 = c0.sqr() - (c1 * c2).mul_w();
    const Fp8 t1 = c2.sqr().mul_w() - c0 * c1;
    const Fp8 t2 = c1.sqr() - c0 * c2;
    const Fp8 d = (c0 * t0 + (c2 * t1 + c1 * t2).mul_w()).inv();
    return {t0 * d, t1 * d, t2 * d};
}

Fp24 Fp24::conj() const
{
    // u^(p^12) = -u: negate the coefficients of odd powers of u, i.e. the
    // slots t^a w^b with a + b odd.
    Fp24 r = *this;
    r.c0.c1 = -r.c0.c1;
    r.c1.c0 = -r.c1.c0;
    r.c2.c1 = -r.c2.c1;
    return r;
}

Fp2& Fp24::coeff_u(unsigned e)
{
    const unsigned a = e % 3, b = (e / 3) % 2, c = e / 6;
    Fp8& f8 = a == 0 ? c0 : (a == 1 ? c1 : c2);
    Fp4& f4 = b == 0 ? f8.c0 : f8.c1;
    return c == 0 ? f4.c0 : f4.c1;
}
const Fp2& Fp24::coeff_u(unsigned e) const { return const_cast<Fp24*>(this)->coeff_u(e); }

Fp24 Fp24::frob(unsigned k) const
{
    const unsigned* perm = params::kFrob1Perm;
    const params::Limbs<8>(*coef)[2] = params::kFrob1Coef;
    bool odd = true;
    unsigned reps = 1;
    switch (k) {
    case 1: break;
    case 2: perm = params::kFrob2Perm; coef = params::kFrob2Coef; odd = false; break;
    case 4: perm = params::kFrob4Perm; coef = params::kFrob4Coef; odd = false; break;
    default: reps = k; break; // general k: compose p-power maps
    }
    Fp24 r = *this;
    for (unsigned i = 0; i < reps; ++i) {
        Fp24 t;
        for (unsigned e = 0; e < 12; ++e) {
            const Fp2& x = r.coeff_u(e);
            const Fp2 xc = odd ? x.conj() : x;
            t.coeff_u(perm[e]) = (e == 0) ? xc : xc * fp2c(coef[e]);
        }
        r = t;
    }
    return r;
}

Fp24 Fp24::cyclotomic_sqr() const
{
    // Granger-Scott: for a = g0 + g1 t + g2 t^2 in the cyclotomic subgroup,
    // a^2 = (3 g0^2 - 2 conj(g0)) + (3 w g2^2 + 2 conj(g1)) t
    //     + (3 g1^2 - 2 conj(g2)) t^2.
    const Fp8 A = c0.sqr(), B = c1.sqr(), C = c2.sqr();
    Fp24 r;
    r.c0 = A.dbl() + A - (c0.conj()).dbl();
    const Fp8 wC = C.mul_w();
    r.c1 = wC.dbl() + wC + (c1.conj()).dbl();
    r.c2 = B.dbl() + B - (c2.conj()).dbl();
    return r;
}

Fp24 Fp24::mul_line(const Fp4& l00, const Fp4& l01, const Fp4& l11) const
{
    // b = (b0, b1, 0) with b0 = l00 + l01 w and b1 = l11 w.
    const Fp8 b0{l00, l01};
    // x * (l11 w) = (x1 l11 v) + (x0 l11) w
    auto mul_b1 = [&](const Fp8& x) { return Fp8{(x.c1 * l11).mul_v(), x.c0 * l11}; };
    const Fp8 v0 = c0 * b0;
    const Fp8 v1 = mul_b1(c1);
    Fp24 r;
    r.c0 = v0 + mul_b1(c1 + c2).mul_w() - v1.mul_w();
    const Fp8 b01{l00, l01 + l11};
    r.c1 = (c0 + c1) * b01 - v0 - v1;
    r.c2 = (c0 + c2) * b0 - v0 + v1;
    return r;
}

std::array<Fp, 24> Fp24::to_relic_order() const
{
    std::array<Fp, 24> out;
    const Fp8* s[3] = {&c0, &c1, &c2};
    unsigned n = 0;
    for (unsigned a = 0; a < 3; ++a) {
        const Fp4* f4[2] = {&s[a]->c0, &s[a]->c1};
        for (unsigned b = 0; b < 2; ++b) {
            const Fp2* f2[2] = {&f4[b]->c0, &f4[b]->c1};
            for (unsigned c = 0; c < 2; ++c) {
                out[n++] = f2[c]->c0;
                out[n++] = f2[c]->c1;
            }
        }
    }
    return out;
}

Fp24 Fp24::from_relic_order(const std::array<Fp, 24>& in)
{
    Fp24 r;
    Fp8* s[3] = {&r.c0, &r.c1, &r.c2};
    unsigned n = 0;
    for (unsigned a = 0; a < 3; ++a) {
        Fp4* f4[2] = {&s[a]->c0, &s[a]->c1};
        for (unsigned b = 0; b < 2; ++b) {
            Fp2* f2[2] = {&f4[b]->c0, &f4[b]->c1};
            for (unsigned c = 0; c < 2; ++c) {
                f2[c]->c0 = in[n++];
                f2[c]->c1 = in[n++];
            }
        }
    }
    return r;
}

std::vector<uint8_t> Fp24::to_bytes() const
{
    std::vector<uint8_t> out(24 * Fp::kBytes);
    const auto c = to_relic_order();
    for (unsigned i = 0; i < 24; ++i) c[i].to_bytes(out.data() + i * Fp::kBytes);
    return out;
}

bool Fp24::from_bytes(const uint8_t* in)
{
    std::array<Fp, 24> c;
    bool ok = true;
    for (unsigned i = 0; i < 24; ++i) ok &= c[i].from_bytes(in + i * Fp::kBytes);
    if (ok) *this = from_relic_order(c);
    return ok;
}

BLS24_NS_END
