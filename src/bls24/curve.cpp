// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/curve.h>

#include <util/check.h>

#include <algorithm>
#include <cstring>

BLS24_NS_BEGIN

namespace {

Fp fpc(const params::Limbs<8>& c) { return Fp::from_mont(c); }
Fp2 fp2c(const params::Limbs<8> (&c)[2]) { return {fpc(c[0]), fpc(c[1])}; }
Fp4 fp4c(const params::Limbs<8> (&c)[4]) { return {{fpc(c[0]), fpc(c[1])}, {fpc(c[2]), fpc(c[3])}}; }

//! Signed width-w NAF of a little-endian integer; digits are odd or zero,
//! |d| < 2^(w-1). Output length bits + 1.
std::vector<int8_t> wnaf(const uint64_t* k, size_t nlimbs, unsigned w)
{
    // copy into a mutable buffer with one extra limb for carries
    std::vector<uint64_t> n(k, k + nlimbs);
    n.push_back(0);
    std::vector<int8_t> out;
    out.reserve(nlimbs * 64 + 1);
    const int64_t full = (int64_t)1 << w, half = full >> 1;
    auto is_zero = [&] {
        for (uint64_t x : n)
            if (x) return false;
        return true;
    };
    auto shr1 = [&] {
        for (size_t i = 0; i + 1 < n.size(); ++i) n[i] = (n[i] >> 1) | (n[i + 1] << 63);
        n.back() >>= 1;
    };
    while (!is_zero()) {
        int8_t d = 0;
        if (n[0] & 1) {
            int64_t m = (int64_t)(n[0] & (uint64_t)(full - 1));
            if (m >= half) m -= full;
            d = (int8_t)m;
            // n -= m
            if (m > 0) {
                uint64_t borrow = 0;
                n[0] = detail::sbb(n[0], (uint64_t)m, borrow);
                for (size_t i = 1; i < n.size() && borrow; ++i) n[i] = detail::sbb(n[i], 0, borrow);
            } else {
                uint64_t carry = 0;
                n[0] = detail::adc(n[0], (uint64_t)(-m), carry);
                for (size_t i = 1; i < n.size() && carry; ++i) n[i] = detail::adc(n[i], 0, carry);
            }
        }
        out.push_back(d);
        shr1();
    }
    return out;
}

//! y is the lexicographically largest of {y, -y} (y canonical > (p-1)/2).
bool fp_lex_largest(const Fp& y)
{
    const auto c = y.to_canonical();
    for (int i = 7; i >= 0; --i) {
        if (c[i] != params::kPMinus1Div2[i]) return c[i] > params::kPMinus1Div2[i];
    }
    return false;
}

bool fp4_lex_largest(const Fp4& y)
{
    // order d, c, b, a = coefficients 3, 2, 1, 0
    for (int k = 3; k >= 0; --k) {
        const Fp& c = y.coeff((unsigned)k);
        if (!c.is_zero()) return fp_lex_largest(c);
    }
    return false;
}

} // namespace

// ---- endomorphism-accelerated variable-time multiplication ---------------------

//! k = sum_{i<8} d[i] |z|^i with 0 <= d[i] < |z| (k < r < |z|^8). Variable
//! time (uses hardware division): public scalars only.
static void base_z_digits(const Fr& k, uint64_t d[8])
{
    uint8_t b[Fr::kBytes];
    k.to_bytes(b);
    std::vector<uint8_t> n(b, b + Fr::kBytes);
    for (int i = 0; i < 8; ++i) {
        uint64_t rem = 0; // rem < |z| < 2^52, so rem * 256 + byte fits
        for (auto& byte : n) {
            const uint64_t cur = rem * 256 + byte;
            byte = (uint8_t)(cur / params::kZAbs);
            rem = cur % params::kZAbs;
        }
        d[i] = rem;
    }
}

template <class T>
static Point<T> straus_vartime(const std::vector<Point<T>>& bases, const std::vector<std::vector<int8_t>>& nafs)
{
    using P = Point<T>;
    // odd multiples B, 3B, 5B, 7B (width-4 NAF digits)
    std::vector<std::array<P, 4>> tab(bases.size());
    size_t len = 0;
    for (size_t i = 0; i < bases.size(); ++i) {
        tab[i][0] = bases[i];
        const P b2 = bases[i].dbl();
        for (int j = 1; j < 4; ++j) tab[i][j] = tab[i][j - 1] + b2;
        len = std::max(len, nafs[i].size());
    }
    P R = P::infinity();
    for (size_t pos = len; pos-- > 0;) {
        R = R.dbl();
        for (size_t i = 0; i < bases.size(); ++i) {
            if (pos >= nafs[i].size()) continue;
            const int dgt = nafs[i][pos];
            if (dgt > 0) R = R + tab[i][(dgt - 1) / 2];
            if (dgt < 0) R = R - tab[i][(-dgt - 1) / 2];
        }
    }
    return R;
}

//! G1: [k]P = [k0]P + [k1]([|z|^4]P) with [|z|^4]P = -phi(P),
//! k0 = sum_{i<4} d_i |z|^i and k1 = sum_{i<4} d_{i+4} |z|^i (each < 2^208).
static G1 endo_mul_vartime(const G1& P, const Fr& k)
{
    uint64_t d[8];
    base_z_digits(k, d);
    auto horner = [&](int off) {
        std::array<uint64_t, 4> acc{};
        for (int i = 3; i >= 0; --i) {
            uint64_t carry = d[off + i];
            for (auto& limb : acc) limb = detail::WideDefault::mac(limb, params::kZAbs, 0, carry);
        }
        return acc;
    };
    const auto k0 = horner(0), k1 = horner(4);
    const std::vector<G1> bases = {P, -g1_endo(P)};
    const std::vector<std::vector<int8_t>> nafs = {wnaf(k0.data(), 4, 4), wnaf(k1.data(), 4, 4)};
    return straus_vartime<G1Traits>(bases, nafs);
}

//! G2: psi acts as [z] = [-|z|] on G2, so [k]Q = sum_i [d_i] (-psi)^i (Q):
//! an 8-dimensional Straus over 52-bit digits.
static G2 endo_mul_vartime(const G2& Q, const Fr& k)
{
    uint64_t d[8];
    base_z_digits(k, d);
    std::vector<G2> bases(8);
    std::vector<std::vector<int8_t>> nafs(8);
    bases[0] = Q;
    for (int i = 1; i < 8; ++i) bases[i] = -g2_psi(bases[i - 1]);
    for (int i = 0; i < 8; ++i) nafs[i] = wnaf(&d[i], 1, 4);
    return straus_vartime<G2Traits>(bases, nafs);
}

// ---- endomorphism-accelerated constant-time multiplication ---------------------
//
// Everything below runs in time independent of the scalar and the point: the
// split uses only multiplications, additions and masks; bit positions and
// loop bounds are public; table entries are selected by a full masked scan.

namespace {

template <size_t A, size_t B>
std::array<uint64_t, A + B> mul_limbs(const std::array<uint64_t, A>& a, const std::array<uint64_t, B>& b)
{
    std::array<uint64_t, A + B> t{};
    for (size_t i = 0; i < B; ++i) {
        uint64_t c = 0;
        for (size_t j = 0; j < A; ++j) t[i + j] = detail::WideDefault::mac(a[j], b[i], t[i + j], c);
        t[i + A] = c;
    }
    return t;
}

template <class P>
P lookup16(const P (&table)[16], unsigned idx)
{
    P sel = table[0];
    for (unsigned i = 1; i < 16; ++i) sel.cmov(table[i], detail::value_barrier((uint64_t)(idx ^ i)) == 0);
    return sel;
}

} // namespace

void g1_glv_split(const Fr& k, std::array<uint64_t, 4>& a, std::array<uint64_t, 4>& b)
{
    // b = floor(k g / 2^448), g = floor(2^448 / z^4). Since k < 2^409,
    // k/z^4 - 1 < b <= k/z^4, so a = k - b z^4 lies in [0, 2 z^4).
    const std::array<uint64_t, 7> kc = k.to_canonical();
    const auto t = mul_limbs(kc, params::kZ4Recip);
    for (size_t i = 0; i < 4; ++i) b[i] = t[7 + i];
    const auto bz = mul_limbs(b, params::kZ4); // <= k
    uint64_t br = 0;
    for (size_t i = 0; i < 4; ++i) a[i] = detail::sbb(kc[i], bz[i], br);
    // the higher limbs of k - b z^4 are zero; nothing to propagate
}

void g2_gls_digits(const Fr& k, std::array<uint64_t, 8>& d)
{
    std::array<uint64_t, 7> n = k.to_canonical();
    for (size_t i = 0; i < 7; ++i) {
        // q = floor(n g / 2^448), g = floor(2^448 / |z|): floor(n/|z|) - 1 <= q
        const auto t = mul_limbs(n, params::kZRecip);
        std::array<uint64_t, 7> q;
        for (size_t j = 0; j < 7; ++j) q[j] = t[7 + j];
        const auto qz = mul_limbs(q, std::array<uint64_t, 1>{params::kZAbs});
        // rem = n - q |z| < 2 |z| < 2^53: only the low limb survives
        uint64_t br = 0;
        uint64_t rem = detail::sbb(n[0], qz[0], br);
        // one masked correction makes the digit exact
        br = 0;
        const uint64_t r2 = detail::sbb(rem, params::kZAbs, br);
        const uint64_t ge = detail::value_barrier(br - 1); // all ones iff rem >= |z|
        rem = (r2 & ge) | (rem & ~ge);
        uint64_t c = ge & 1;
        for (size_t j = 0; j < 7; ++j) q[j] = detail::adc(q[j], 0, c);
        d[i] = rem;
        n = q;
    }
    d[7] = n[0]; // k < r < |z|^8
}

namespace {

//! G1: [k]P = [a]P + [b]([z^4]P) = [a]P + [b](-phi(P)); 103 joint 2-bit windows.
G1 endo_mul_ct(const G1& P, const Fr& k)
{
    std::array<uint64_t, 4> a, b;
    g1_glv_split(k, a, b);
    G1 m0[4], m1[4];
    m0[0] = G1::infinity();
    m0[1] = P;
    m0[2] = P.dbl();
    m0[3] = m0[2] + P;
    for (int i = 0; i < 4; ++i) m1[i] = -g1_endo(m0[i]);
    G1 table[16]; // table[i + 4j] = [i]P + [j](-phi(P))
    for (int j = 0; j < 4; ++j) {
        for (int i = 0; i < 4; ++i) {
            table[i + 4 * j] = (i == 0) ? m1[j] : (j == 0) ? m0[i] : m0[i] + m1[j];
        }
    }
    constexpr int kWindows = 103; // 206 bits
    G1 R = G1::infinity();
    for (int w = kWindows - 1; w >= 0; --w) {
        R = R.dbl().dbl();
        const unsigned bit = 2 * (unsigned)w; // even: never straddles a limb
        const unsigned idx = (unsigned)((a[bit / 64] >> (bit % 64)) & 3) |
                             ((unsigned)((b[bit / 64] >> (bit % 64)) & 3) << 2);
        R = R + lookup16(table, idx);
    }
    return R;
}

//! G2: [k]Q = sum_i [d_i] B_i with B_i = (-psi)^i Q. Two joint tables over
//! {B_0..B_3} and {B_4..B_7} = psi^4 {B_0..B_3}; 52 single-bit columns.
G2 endo_mul_ct(const G2& Q, const Fr& k)
{
    std::array<uint64_t, 8> d;
    g2_gls_digits(k, d);
    G2 base[4];
    base[0] = Q;
    for (int i = 1; i < 4; ++i) base[i] = -g2_psi(base[i - 1]);
    G2 t0[16], t1[16];
    t0[0] = G2::infinity();
    for (unsigned e = 1; e < 16; ++e) {
        const unsigned top = e >= 8 ? 3 : e >= 4 ? 2 : e >= 2 ? 1 : 0; // public
        const unsigned rest = e & ~(1u << top);
        t0[e] = rest ? t0[rest] + base[top] : base[top];
    }
    // psi^4 is Fp4-linear in each coordinate (frob^4 is the identity on
    // Fp4): psi^4(X : Y : Z) = (A X : B Y : Z), with A, B read off psi^4
    // applied to (1 : 1 : 1).
    static const G2 kPsi4 = g2_psi(g2_psi(g2_psi(g2_psi(G2{Fp4::one(), Fp4::one(), Fp4::one()}))));
    for (unsigned e = 0; e < 16; ++e) t1[e] = {t0[e].X * kPsi4.X, t0[e].Y * kPsi4.Y, t0[e].Z};
    G2 R = G2::infinity();
    for (int bit = 51; bit >= 0; --bit) {
        R = R.dbl();
        unsigned i0 = 0, i1 = 0;
        for (unsigned j = 0; j < 4; ++j) {
            i0 |= (unsigned)((d[j] >> bit) & 1) << j;
            i1 |= (unsigned)((d[4 + j] >> bit) & 1) << j;
        }
        R = R + lookup16(t0, i0);
        R = R + lookup16(t1, i1);
    }
    return R;
}

} // namespace

// ---- traits ---------------------------------------------------------------------

Fp G1Traits::b() { return Fp::one(); }

Fp4 G2Traits::b() { return fp4c(params::kB2); }

Fp4 G2Traits::mul_b3(const Fp4& a)
{
    // 3b' = (3 / (1 + i)) v, so a * 3b' = 3 a1 + (3/2)(1 - i) a0 v.
    const Fp2 t{a.c0.c0 + a.c0.c1, a.c0.c1 - a.c0.c0}; // a0 (1 - i)
    return {a.c1.dbl() + a.c1, t + Fp2{t.c0.half(), t.c1.half()}};
}

template <>
G1 G1::generator() { return from_affine(fpc(params::kG1x), fpc(params::kG1y)); }
template <>
G2 G2::generator() { return from_affine(fp4c(params::kG2x), fp4c(params::kG2y)); }

// ---- group law -------------------------------------------------------------------

template <class T>
Point<T> Point<T>::operator+(const Point& o) const
{
    // Renes-Costello-Batina 2016, algorithm 7 (a = 0).
    F t0 = X * o.X, t1 = Y * o.Y, t2 = Z * o.Z;
    F t3 = (X + Y) * (o.X + o.Y);
    F t4 = t0 + t1;
    t3 = t3 - t4;
    t4 = (Y + Z) * (o.Y + o.Z);
    F X3 = t1 + t2;
    t4 = t4 - X3;
    X3 = (X + Z) * (o.X + o.Z);
    F Y3 = t0 + t2;
    Y3 = X3 - Y3;
    X3 = t0 + t0;
    t0 = X3 + t0;
    t2 = T::mul_b3(t2);
    F Z3 = t1 + t2;
    t1 = t1 - t2;
    Y3 = T::mul_b3(Y3);
    X3 = t4 * Y3;
    t2 = t3 * t1;
    X3 = t2 - X3;
    Y3 = Y3 * t0;
    t1 = t1 * Z3;
    Y3 = t1 + Y3;
    t0 = t0 * t3;
    Z3 = Z3 * t4;
    Z3 = Z3 + t0;
    return {X3, Y3, Z3};
}

template <class T>
Point<T> Point<T>::dbl() const
{
    // Renes-Costello-Batina 2016, algorithm 9 (a = 0).
    F t0 = Y.sqr();
    F Z3 = t0 + t0;
    Z3 = Z3 + Z3;
    Z3 = Z3 + Z3;
    F t1 = Y * Z;
    F t2 = Z.sqr();
    t2 = T::mul_b3(t2);
    F X3 = t2 * Z3;
    F Y3 = t0 + t2;
    Z3 = t1 * Z3;
    t1 = t2 + t2;
    t2 = t1 + t2;
    t0 = t0 - t2;
    Y3 = t0 * Y3;
    Y3 = X3 + Y3;
    t1 = X * Y;
    X3 = t0 * t1;
    X3 = X3 + X3;
    return {X3, Y3, Z3};
}

template <class T>
bool Point<T>::to_affine(F& x, F& y) const
{
    if (Z.is_zero()) return false;
    const F zi = Z.inv();
    x = X * zi;
    y = Y * zi;
    return true;
}

template <class T>
Point<T> Point<T>::normalized() const
{
    F x, y;
    if (!to_affine(x, y)) return infinity();
    return from_affine(x, y);
}

template <class T>
bool Point<T>::is_on_curve() const
{
    // Y^2 Z = X^3 + b Z^3
    const F lhs = Y.sqr() * Z;
    const F rhs = X.sqr() * X + T::b() * Z.sqr() * Z;
    return (lhs == rhs) && !is_degenerate();
}

template <class T>
Point<T> Point<T>::mul(const Fr& k) const
{
    return endo_mul_ct(*this, k);
}

template <class T>
Point<T> Point<T>::mul_generic(const Fr& k) const
{
    Point table[16];
    table[0] = infinity();
    table[1] = *this;
    for (int i = 2; i < 16; ++i) table[i] = table[i - 1] + *this;
    const auto e = k.to_canonical();
    constexpr unsigned kWindows = (Fr::kBits + 3) / 4;
    Point R = infinity();
    for (int w = kWindows - 1; w >= 0; --w) {
        R = R.dbl().dbl().dbl().dbl();
        const unsigned bit = 4 * (unsigned)w;
        const uint64_t d = (e[bit / 64] >> (bit % 64)) & 0xf; // nibble never straddles limbs
        Point sel = infinity();
        for (unsigned i = 0; i < 16; ++i) sel.cmov(table[i], d == i);
        R = R + sel;
    }
    return R;
}

template <class T>
Point<T> Point<T>::mul_limbs_vartime(const uint64_t* k, size_t nlimbs) const
{
    const std::vector<int8_t> naf = wnaf(k, nlimbs, 5);
    // odd multiples P, 3P, ..., 15P
    Point odd[8];
    odd[0] = *this;
    const Point P2 = dbl();
    for (int i = 1; i < 8; ++i) odd[i] = odd[i - 1] + P2;
    Point R = infinity();
    for (size_t i = naf.size(); i-- > 0;) {
        R = R.dbl();
        const int d = naf[i];
        if (d > 0) R = R + odd[(d - 1) / 2];
        if (d < 0) R = R - odd[(-d - 1) / 2];
    }
    return R;
}

template <class T>
Point<T> Point<T>::mul_vartime(const Fr& k) const
{
    // Only valid on the prime-order subgroup, where the endomorphisms act as
    // the expected scalars; other points take the plain wNAF path.
    return endo_mul_vartime(*this, k);
}

template <class T>
Point<T> Point<T>::mul_by_z_vartime() const
{
    const Point R = mul_u64_vartime(params::kZAbs);
    return params::kZNegative ? -R : R;
}

template struct Point<G1Traits>;
template struct Point<G2Traits>;

// ---- endomorphisms ------------------------------------------------------------------

G1 g1_endo(const G1& P) { return {P.X * fpc(params::kBeta), P.Y, P.Z}; }

G2 g2_psi(const G2& Q)
{
    return {Q.X.frob().mul_fp2(fp2c(params::kPsiX)),
            Q.Y.frob().mul_fp2(fp2c(params::kPsiY)).mul_v(),
            Q.Z.frob()};
}

bool g1_in_subgroup_vartime(const G1& P)
{
    // phi(P) == [-z^4] P  <=>  phi(P) + [z^4] P == 0
    G1 T = P;
    for (int i = 0; i < 4; ++i) T = T.mul_u64_vartime(params::kZAbs);
    return (g1_endo(P) + T).is_infinity();
}

bool g2_in_subgroup_vartime(const G2& Q)
{
    return g2_psi(Q) == Q.mul_by_z_vartime();
}

bool g1_in_subgroup_reference_vartime(const G1& P)
{
    return P.mul_limbs_vartime(params::kR.data(), params::kR.size()).is_infinity();
}

bool g2_in_subgroup_reference_vartime(const G2& Q)
{
    return Q.mul_limbs_vartime(params::kR.data(), params::kR.size()).is_infinity();
}

G1 g1_mul_heff_half_vartime(const G1& P)
{
    static_assert(params::kG1HEff % 2 == 0);
    return P.mul_u64_vartime(params::kG1HEff / 2);
}

G1 g1_clear_cofactor(const G1& P)
{
    // [(1 - z) / 2](2P): the 2-primary part of E(Fp) is exactly E[2], so 2P
    // has odd order and the complete formulas inside the multiplication
    // never meet a pair whose difference has order 2 (which they would for
    // P with a 2-torsion component, starting from the identity).
    return g1_mul_heff_half_vartime(P.dbl());
}

G2 g2_clear_cofactor(const G2& Q)
{
    const G2 xQ = Q.mul_by_z_vartime();
    const G2 x2Q = xQ.mul_by_z_vartime();
    const G2 x3Q = x2Q.mul_by_z_vartime();
    const G2 x4Q = x3Q.mul_by_z_vartime();
    G2 R = x4Q - x3Q - Q;
    R += g2_psi(x3Q - x2Q);
    R += g2_psi(g2_psi(x2Q - xQ));
    R += g2_psi(g2_psi(g2_psi(xQ - Q)));
    R += g2_psi(g2_psi(g2_psi(g2_psi(Q.dbl()))));
    return R;
}

// ---- MSM --------------------------------------------------------------------------------

namespace {
template <class T>
std::optional<Point<T>> msm_impl(std::span<const Point<T>> pts, std::span<const Fr> sc)
{
    using P = Point<T>;
    if (pts.size() != sc.size()) return std::nullopt;
    const size_t n = pts.size();
    if (n == 0) return P::infinity();
    if (n < 8) {
        P acc = P::infinity();
        for (size_t i = 0; i < n; ++i) acc += pts[i].mul_vartime(sc[i]);
        return acc;
    }
    unsigned c = 2;
    while (((size_t)1 << (c + 2)) < n && c < 16) ++c; // c ~ log2(n) - 2
    std::vector<std::array<uint64_t, Fr::N>> ks(n);
    for (size_t i = 0; i < n; ++i) ks[i] = sc[i].to_canonical();
    const unsigned windows = (Fr::kBits + c - 1) / c;
    std::vector<P> buckets((size_t)1 << c);
    P acc = P::infinity();
    for (int w = (int)windows - 1; w >= 0; --w) {
        for (unsigned j = 0; j < c; ++j) acc = acc.dbl();
        std::fill(buckets.begin(), buckets.end(), P::infinity());
        std::vector<bool> used(buckets.size(), false);
        const unsigned bit = (unsigned)w * c;
        for (size_t i = 0; i < n; ++i) {
            uint64_t d = 0;
            for (unsigned j = 0; j < c; ++j) {
                const unsigned b = bit + j;
                if (b < Fr::N * 64) d |= ((ks[i][b / 64] >> (b % 64)) & 1) << j;
            }
            if (d) {
                buckets[d] = used[d] ? buckets[d] + pts[i] : pts[i];
                used[d] = true;
            }
        }
        P running = P::infinity(), sum = P::infinity();
        for (size_t d = buckets.size() - 1; d >= 1; --d) {
            if (used[d]) running += buckets[d];
            sum += running;
        }
        acc += sum;
    }
    return acc;
}
} // namespace

std::optional<G1> g1_msm_vartime(std::span<const G1> points, std::span<const Fr> scalars) { return msm_impl<G1Traits>(points, scalars); }
std::optional<G2> g2_msm_vartime(std::span<const G2> points, std::span<const Fr> scalars) { return msm_impl<G2Traits>(points, scalars); }

// ---- serialization ---------------------------------------------------------------------

bool g1_compress(uint8_t out[64], const G1& P)
{
    if (P.is_degenerate()) return false;
    Fp x, y;
    if (!P.to_affine(x, y)) {
        std::memset(out, 0, 64);
        out[0] = 0xc0;
        return true;
    }
    x.to_bytes(out);
    out[0] |= 0x80;
    if (fp_lex_largest(y)) out[0] |= 0x20;
    return true;
}

DecodeError g1_decode(G1& out, std::span<const uint8_t> in, bool check_subgroup)
{
    if (in.size() != 64) return DecodeError::BAD_LENGTH;
    const uint8_t flags = in[0] & 0xe0;
    if (!(flags & 0x80)) return DecodeError::NO_COMPRESSION_FLAG;
    if (flags & 0x40) {
        bool canonical = !(flags & 0x20) && !(in[0] & 0x1f);
        for (size_t i = 1; i < 64; ++i) canonical &= in[i] == 0;
        if (!canonical) return DecodeError::NON_CANONICAL_INFINITY;
        out = G1::infinity();
        return DecodeError::OK;
    }
    uint8_t buf[64];
    std::memcpy(buf, in.data(), 64);
    buf[0] &= 0x1f;
    Fp x;
    if (!x.from_bytes(buf)) return DecodeError::NON_CANONICAL_COORDINATE;
    Fp y;
    if (!fp_sqrt(y, x.sqr() * x + Fp::one())) return DecodeError::NOT_ON_CURVE;
    // y = 0 has a single encoding (S clear): -0 = 0 is not "larger"
    if (y.is_zero() && (flags & 0x20)) return DecodeError::NON_CANONICAL_SIGN;
    if (fp_lex_largest(y) != bool(flags & 0x20)) y = -y;
    const G1 P = G1::from_affine(x, y);
    if (check_subgroup && !g1_in_subgroup_vartime(P)) return DecodeError::NOT_IN_SUBGROUP;
    out = P;
    return DecodeError::OK;
}

bool g1_decompress(G1& out, const uint8_t in[64])
{
    return g1_decode(out, std::span<const uint8_t>(in, 64)) == DecodeError::OK;
}

bool g2_compress(uint8_t out[256], const G2& Q)
{
    if (Q.is_degenerate()) return false;
    Fp4 x, y;
    if (!Q.to_affine(x, y)) {
        std::memset(out, 0, 256);
        out[0] = 0xc0;
        return true;
    }
    for (int k = 0; k < 4; ++k) x.coeff((unsigned)(3 - k)).to_bytes(out + 64 * k);
    out[0] |= 0x80;
    if (fp4_lex_largest(y)) out[0] |= 0x20;
    return true;
}

DecodeError g2_decode(G2& out, std::span<const uint8_t> in, bool check_subgroup)
{
    if (in.size() != 256) return DecodeError::BAD_LENGTH;
    const uint8_t flags = in[0] & 0xe0;
    if (!(flags & 0x80)) return DecodeError::NO_COMPRESSION_FLAG;
    if (flags & 0x40) {
        bool canonical = !(flags & 0x20) && !(in[0] & 0x1f);
        for (size_t i = 1; i < 256; ++i) canonical &= in[i] == 0;
        if (!canonical) return DecodeError::NON_CANONICAL_INFINITY;
        out = G2::infinity();
        return DecodeError::OK;
    }
    uint8_t buf[256];
    std::memcpy(buf, in.data(), 256);
    buf[0] &= 0x1f;
    Fp4 x;
    for (int k = 0; k < 4; ++k) {
        if (!x.coeff((unsigned)(3 - k)).from_bytes(buf + 64 * k)) return DecodeError::NON_CANONICAL_COORDINATE;
    }
    Fp4 y;
    if (!fp4_sqrt(y, x.sqr() * x + G2Traits::b())) return DecodeError::NOT_ON_CURVE;
    // y = 0 has a single encoding (S clear): -0 = 0 is not "larger"
    if (y.is_zero() && (flags & 0x20)) return DecodeError::NON_CANONICAL_SIGN;
    if (fp4_lex_largest(y) != bool(flags & 0x20)) y = -y;
    const G2 Q = G2::from_affine(x, y);
    if (check_subgroup && !g2_in_subgroup_vartime(Q)) return DecodeError::NOT_IN_SUBGROUP;
    out = Q;
    return DecodeError::OK;
}

bool g2_decompress(G2& out, const uint8_t in[256])
{
    return g2_decode(out, std::span<const uint8_t>(in, 256)) == DecodeError::OK;
}

const char* decode_error_string(DecodeError e)
{
    switch (e) {
    case DecodeError::OK: return "ok";
    case DecodeError::BAD_LENGTH: return "bad length";
    case DecodeError::NO_COMPRESSION_FLAG: return "compression flag not set";
    case DecodeError::NON_CANONICAL_INFINITY: return "non-canonical infinity";
    case DecodeError::NON_CANONICAL_COORDINATE: return "coordinate not canonical (>= p)";
    case DecodeError::NOT_ON_CURVE: return "not on curve";
    case DecodeError::NOT_IN_SUBGROUP: return "not in subgroup";
    case DecodeError::NON_CANONICAL_SIGN: return "sign flag set for y = 0";
    }
    return "unknown";
}

BLS24_NS_END
