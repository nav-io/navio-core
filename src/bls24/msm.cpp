// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Variable-time multi-scalar multiplication and endomorphism-accelerated
// single multiplication on public data.
//
// Every input point is first brought to affine form (one shared inversion)
// and split with the curve endomorphism: on G1 each [k]P becomes
// [a]P + [b](-phi(P)) with a, b < 2^206 (GLV, phi = [-z^4]); on G2 each
// [k]Q becomes sum_i [d_i] (-psi)^i(Q) with 52-bit digits (GLS, psi = [z]).
// The short sub-scalars then go to
//   - Straus (interleaved width-w NAF over affine tables) for few terms, or
//   - Pippenger with signed windows and Jacobian buckets for many,
// whichever a simple operation count predicts to be cheaper. Accumulation
// is in Jacobian coordinates (jacobian.h) with mixed additions.

#include <bls24/curve.h>
#include <bls24/jacobian.h>

#include <algorithm>
#include <array>
#include <memory>
#include <vector>

BLS24_NS_BEGIN
namespace vt {
namespace {

using Limbs4 = std::array<uint64_t, 4>;

Fp fpc(const params::Limbs<8>& c) { return Fp::from_mont(c); }

//! Bits [pos, pos + c) of k, zero past the end (c <= 32).
inline uint64_t window_bits(const Limbs4& k, unsigned pos, unsigned c)
{
    const unsigned q = pos / 64, b = pos % 64;
    if (q >= 4) return 0;
    uint64_t w = k[q] >> b;
    if (b + c > 64 && q + 1 < 4) w |= k[q + 1] << (64 - b);
    return w & ((uint64_t{1} << c) - 1);
}

//! Width-w NAF of k: odd digits |d| < 2^(w-1), out[i] is the digit of 2^i.
void wnaf_digits(const Limbs4& k, unsigned w, std::vector<int8_t>& out)
{
    std::array<uint64_t, 5> n{k[0], k[1], k[2], k[3], 0};
    out.clear();
    const int64_t full = int64_t{1} << w, half = full >> 1;
    auto nonzero = [&] { return (n[0] | n[1] | n[2] | n[3] | n[4]) != 0; };
    while (nonzero()) {
        int8_t d = 0;
        if (n[0] & 1) {
            int64_t m = (int64_t)(n[0] & (uint64_t)(full - 1));
            if (m >= half) m -= full;
            d = (int8_t)m;
            if (m > 0) {
                uint64_t br = 0;
                n[0] = detail::sbb(n[0], (uint64_t)m, br);
                for (size_t i = 1; i < 5 && br; ++i) n[i] = detail::sbb(n[i], 0, br);
            } else {
                uint64_t c = 0;
                n[0] = detail::adc(n[0], (uint64_t)(-m), c);
                for (size_t i = 1; i < 5 && c; ++i) n[i] = detail::adc(n[i], 0, c);
            }
        }
        out.push_back(d);
        for (size_t i = 0; i + 1 < 5; ++i) n[i] = (n[i] >> 1) | (n[i + 1] << 63);
        n[4] >>= 1;
    }
}

// Rough costs in base-field-multiplication units for algorithm selection.
// Only ratios matter; the same numbers serve both curves.
constexpr double kMadd = 10, kAdd = 15, kDbl = 6, kInv = 200;

unsigned straus_width(unsigned bits) { return bits > 128 ? 5 : 4; }

double straus_cost(size_t n, unsigned bits)
{
    const unsigned w = straus_width(bits);
    const double ts = double(1u << (w - 2));
    return n * (ts * kAdd + 8 * ts + kMadd * bits / (w + 1)) + bits * kDbl + kInv;
}

double pippenger_cost(size_t n, unsigned bits, unsigned c)
{
    const double windows = (bits + c - 1) / c + 1;
    return windows * (n * kMadd + double(1u << (c - 1)) * (kMadd + kAdd) + c * kDbl);
}

unsigned pippenger_window(size_t n, unsigned bits)
{
    unsigned best = 2;
    for (unsigned c = 3; c <= 16; ++c) {
        if (pippenger_cost(n, bits, c) < pippenger_cost(n, bits, best)) best = c;
    }
    return best;
}

template <class F>
Jac<F> straus(const std::vector<Affine<F>>& B, const std::vector<Limbs4>& K, unsigned bits)
{
    const size_t n = B.size();
    const unsigned w = straus_width(bits);
    const size_t ts = size_t{1} << (w - 2); // odd multiples 1, 3, ..., 2^(w-1) - 1
    std::vector<Jac<F>> tj(n * ts);
    for (size_t i = 0; i < n; ++i) {
        const Jac<F> b = Jac<F>::from_affine(B[i]);
        const Jac<F> d = dbl(b);
        tj[i * ts] = b;
        for (size_t t = 1; t < ts; ++t) tj[i * ts + t] = add(tj[i * ts + t - 1], d);
    }
    std::vector<Affine<F>> ta(n * ts);
    std::unique_ptr<bool[]> ok(new bool[n * ts]);
    batch_to_affine(tj.data(), n * ts, ta.data(), ok.get());
    std::vector<std::vector<int8_t>> naf(n);
    size_t len = 0;
    for (size_t i = 0; i < n; ++i) {
        wnaf_digits(K[i], w, naf[i]);
        len = std::max(len, naf[i].size());
    }
    Jac<F> R = Jac<F>::infinity();
    for (size_t pos = len; pos-- > 0;) {
        R = dbl(R);
        for (size_t i = 0; i < n; ++i) {
            if (pos >= naf[i].size()) continue;
            const int d = naf[i][pos];
            if (d == 0) continue;
            const size_t idx = i * ts + (size_t)((d > 0 ? d : -d) - 1) / 2;
            if (!ok[idx]) continue; // a small multiple is the identity (not for subgroup points)
            R = d > 0 ? add_mixed(R, ta[idx]) : sub_mixed(R, ta[idx]);
        }
    }
    return R;
}

template <class F>
Jac<F> pippenger(const std::vector<Affine<F>>& B, const std::vector<Limbs4>& K, unsigned bits, unsigned c)
{
    const size_t n = B.size();
    const unsigned windows = (bits + c - 1) / c + 1; // + 1 absorbs the last carry
    const int64_t full = int64_t{1} << c, half = full >> 1;
    std::vector<int32_t> dig(n * windows);
    for (size_t i = 0; i < n; ++i) {
        int64_t carry = 0;
        for (unsigned j = 0; j < windows; ++j) {
            int64_t d = (int64_t)window_bits(K[i], j * c, c) + carry;
            carry = d > half;
            if (carry) d -= full;
            dig[i * windows + j] = (int32_t)d; // in (-2^(c-1), 2^(c-1)]
        }
    }
    const size_t nb = (size_t)half;
    std::vector<Jac<F>> bucket(nb);
    Jac<F> acc = Jac<F>::infinity();
    for (unsigned j = windows; j-- > 0;) {
        if (!acc.is_inf()) {
            for (unsigned t = 0; t < c; ++t) acc = dbl(acc);
        }
        std::fill(bucket.begin(), bucket.end(), Jac<F>::infinity());
        for (size_t i = 0; i < n; ++i) {
            const int32_t d = dig[i * windows + j];
            if (d > 0) bucket[d - 1] = add_mixed(bucket[d - 1], B[i]);
            if (d < 0) bucket[-d - 1] = sub_mixed(bucket[-d - 1], B[i]);
        }
        Jac<F> running = Jac<F>::infinity(), sum = Jac<F>::infinity();
        for (size_t b = nb; b-- > 0;) {
            running = add(running, bucket[b]);
            sum = add(sum, running);
        }
        acc = add(acc, sum);
    }
    return acc;
}

template <class F>
Jac<F> msm_terms(const std::vector<Affine<F>>& B, const std::vector<Limbs4>& K, unsigned bits)
{
    if (B.empty()) return Jac<F>::infinity();
    const unsigned c = pippenger_window(B.size(), bits);
    if (straus_cost(B.size(), bits) <= pippenger_cost(B.size(), bits, c)) return straus(B, K, bits);
    return pippenger(B, K, bits, c);
}

//! G1 terms for [k]P, P affine: (P, a) and (-phi(P), b), k = a + b z^4.
void g1_split(const Affine<Fp>& P, const Fr& k, std::vector<Affine<Fp>>& B, std::vector<Limbs4>& K)
{
    static const Fp beta = fpc(params::kBeta);
    Limbs4 a, b;
    g1_glv_split(k, a, b);
    B.push_back(P);
    K.push_back(a);
    B.push_back({P.x * beta, -P.y});
    K.push_back(b);
}

//! G2 terms for [k]Q, Q affine: ((-psi)^i(Q), d_i), k = sum d_i |z|^i.
void g2_split(const Affine<Fp4>& Q, const Fr& k, std::vector<Affine<Fp4>>& B, std::vector<Limbs4>& K)
{
    std::array<uint64_t, 8> d;
    g2_gls_digits(k, d);
    G2 cur = G2::from_affine(Q.x, Q.y);
    for (int i = 0; i < 8; ++i) {
        if (i > 0) cur = -g2_psi(cur); // psi keeps Z = 1
        B.push_back({cur.X, cur.Y});
        K.push_back({d[i], 0, 0, 0});
    }
}

//! Affine forms of the non-identity points (one inversion); false if any
//! input is the degenerate triple (0 : 0 : 0).
template <class T>
bool to_affine_all(std::span<const Point<T>> pts, std::vector<Affine<typename T::F>>& out, std::vector<size_t>& idx)
{
    using F = typename T::F;
    std::vector<F> zi;
    zi.reserve(pts.size());
    for (size_t i = 0; i < pts.size(); ++i) {
        if (pts[i].is_degenerate()) return false;
        if (pts[i].Z.is_zero()) continue;
        zi.push_back(pts[i].Z);
        idx.push_back(i);
    }
    batch_invert(zi.data(), zi.size());
    out.resize(idx.size());
    for (size_t j = 0; j < idx.size(); ++j) {
        out[j].x = pts[idx[j]].X * zi[j];
        out[j].y = pts[idx[j]].Y * zi[j];
    }
    return true;
}

template <class T>
Point<T> degenerate() { return {T::F::zero(), T::F::zero(), T::F::zero()}; }

} // namespace

G1 g1_mul_vartime(const G1& P, const Fr& k)
{
    if (P.is_degenerate()) return degenerate<G1Traits>();
    Fp x, y;
    if (k.is_zero() || !P.to_affine_vartime(x, y)) return G1::infinity();
    std::vector<Affine<Fp>> B;
    std::vector<Limbs4> K;
    g1_split({x, y}, k, B, K);
    return to_point<G1Traits>(straus(B, K, 206));
}

G2 g2_mul_vartime(const G2& Q, const Fr& k)
{
    if (Q.is_degenerate()) return degenerate<G2Traits>();
    Fp4 x, y;
    if (k.is_zero() || !Q.to_affine_vartime(x, y)) return G2::infinity();
    std::vector<Affine<Fp4>> B;
    std::vector<Limbs4> K;
    g2_split({x, y}, k, B, K);
    return to_point<G2Traits>(straus(B, K, 52));
}

std::optional<G1> g1_msm(std::span<const G1> pts, std::span<const Fr> sc)
{
    if (pts.size() != sc.size()) return std::nullopt;
    std::vector<Affine<Fp>> A;
    std::vector<size_t> idx;
    if (!to_affine_all<G1Traits>(pts, A, idx)) return degenerate<G1Traits>();
    std::vector<Affine<Fp>> B;
    std::vector<Limbs4> K;
    B.reserve(2 * A.size());
    K.reserve(2 * A.size());
    for (size_t j = 0; j < A.size(); ++j) {
        if (!sc[idx[j]].is_zero()) g1_split(A[j], sc[idx[j]], B, K);
    }
    return to_point<G1Traits>(msm_terms(B, K, 206));
}

std::optional<G2> g2_msm(std::span<const G2> pts, std::span<const Fr> sc)
{
    if (pts.size() != sc.size()) return std::nullopt;
    std::vector<Affine<Fp4>> A;
    std::vector<size_t> idx;
    if (!to_affine_all<G2Traits>(pts, A, idx)) return degenerate<G2Traits>();
    std::vector<Affine<Fp4>> B;
    std::vector<Limbs4> K;
    B.reserve(8 * A.size());
    K.reserve(8 * A.size());
    for (size_t j = 0; j < A.size(); ++j) {
        if (!sc[idx[j]].is_zero()) g2_split(A[j], sc[idx[j]], B, K);
    }
    return to_point<G2Traits>(msm_terms(B, K, 52));
}

template <class F>
Jac<F> mul_u64(const Jac<F>& P, uint64_t k)
{
    if (k == 0 || P.is_inf()) return Jac<F>::infinity();
    // width-4 NAF with Jacobian odd multiples (no inversion: few additions)
    std::vector<int8_t> naf;
    wnaf_digits({k, 0, 0, 0}, 4, naf);
    Jac<F> odd[4];
    odd[0] = P;
    const Jac<F> P2 = dbl(P);
    for (int i = 1; i < 4; ++i) odd[i] = add(odd[i - 1], P2);
    Jac<F> R = Jac<F>::infinity();
    for (size_t i = naf.size(); i-- > 0;) {
        R = dbl(R);
        const int d = naf[i];
        if (d > 0) R = add(R, odd[(d - 1) / 2]);
        if (d < 0) R = add(R, Jac<F>{odd[(-d - 1) / 2].X, -odd[(-d - 1) / 2].Y, odd[(-d - 1) / 2].Z});
    }
    return R;
}

template Jac<Fp> mul_u64(const Jac<Fp>&, uint64_t);
template Jac<Fp4> mul_u64(const Jac<Fp4>&, uint64_t);

} // namespace vt
namespace {
//! Jacobian equality A == B (both may be the identity).
template <class F>
bool jac_equal(const vt::Jac<F>& A, const vt::Jac<F>& B)
{
    if (A.is_inf() || B.is_inf()) return A.is_inf() && B.is_inf();
    const F za = A.Z.sqr(), zb = B.Z.sqr();
    return A.X * zb == B.X * za && A.Y * zb * B.Z == B.Y * za * A.Z;
}
} // namespace

bool g1_in_subgroup_vartime(const G1& P)
{
    // phi(P) == [-z^4] P, evaluated with the exact (Jacobian) group law.
    if (P.is_degenerate()) return false;
    if (P.Z.is_zero()) return P.is_infinity();
    const vt::Jac<Fp> J = vt::from_point(P);
    vt::Jac<Fp> T = J;
    for (int i = 0; i < 4; ++i) T = vt::mul_u64(T, params::kZAbs); // [z^4] P (z^4 > 0)
    const vt::Jac<Fp> phi{J.X * vt::fpc(params::kBeta), J.Y, J.Z};  // phi in Jacobian form
    return jac_equal(T, vt::neg(phi));
}

bool g2_in_subgroup_vartime(const G2& Q)
{
    // psi(Q) == [z] Q
    if (Q.is_degenerate()) return false;
    if (Q.Z.is_zero()) return Q.is_infinity();
    const vt::Jac<Fp4> J = vt::from_point(Q);
    vt::Jac<Fp4> zQ = vt::mul_u64(J, params::kZAbs);
    if (params::kZNegative) zQ = vt::neg(zQ);
    // psi acts on Jacobian coordinates as on projective ones (frob is a
    // field automorphism)
    const G2 pj = g2_psi(G2{J.X, J.Y, J.Z});
    return jac_equal(zQ, vt::Jac<Fp4>{pj.X, pj.Y, pj.Z});
}


G1 g1_mul_heff_half_vartime(const G1& P)
{
    static_assert(params::kG1HEff % 2 == 0);
    if (P.is_degenerate()) return P;
    return vt::to_point<G1Traits>(vt::mul_u64(vt::from_point(P), params::kG1HEff / 2));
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
    if (Q.is_degenerate()) return Q;
    using J = vt::Jac<Fp4>;
    auto mulz = [](const J& P) {
        const J R = vt::mul_u64(P, params::kZAbs);
        return params::kZNegative ? vt::neg(R) : R;
    };
    // psi on Jacobian coordinates (see g2_in_subgroup_vartime)
    auto psi = [](const J& P) {
        const G2 r = g2_psi(G2{P.X, P.Y, P.Z});
        return J{r.X, r.Y, r.Z};
    };
    const J q = vt::from_point(Q);
    const J xQ = mulz(q);
    const J x2Q = mulz(xQ);
    const J x3Q = mulz(x2Q);
    const J x4Q = mulz(x3Q);
    J R = vt::add(vt::add(x4Q, vt::neg(x3Q)), vt::neg(q));
    R = vt::add(R, psi(vt::add(x3Q, vt::neg(x2Q))));
    R = vt::add(R, psi(psi(vt::add(x2Q, vt::neg(xQ)))));
    R = vt::add(R, psi(psi(psi(vt::add(xQ, vt::neg(q))))));
    R = vt::add(R, psi(psi(psi(psi(vt::dbl(q))))));
    return vt::to_point<G2Traits>(R);
}

// ---- MSM --------------------------------------------------------------------------------

std::optional<G1> g1_msm_vartime(std::span<const G1> points, std::span<const Fr> scalars) { return vt::g1_msm(points, scalars); }
std::optional<G2> g2_msm_vartime(std::span<const G2> points, std::span<const Fr> scalars) { return vt::g2_msm(points, scalars); }

BLS24_NS_END
