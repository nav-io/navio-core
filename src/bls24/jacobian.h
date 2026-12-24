// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Internal: variable-time arithmetic in Jacobian coordinates for the a = 0
// curves E(Fp) and E'(Fp4), behind the _vartime functions (MSM, the
// _vartime multiplications, subgroup checks, cofactor clearing). Its
// running time and memory accesses depend on the scalars and points, so it
// must only see public data: secret-scalar multi-exponentiations (a
// prover's witness and blinders) go through g1_msm_ct in curve.cpp, which
// LazyPoints::Sum uses for the Bls24 backend.
//
// Unlike the complete projective formulas of curve.cpp these formulas have
// exceptional cases, which are tested for and handled with branches: P + P
// becomes a doubling, P + (-P) the identity, and doubling a point with
// y = 0 (order 2) gives the identity. The results are therefore the true
// group operation for every input, including points of even order.
//
// (X : Y : Z) represents (X / Z^2, Y / Z^3); Z = 0 is the identity.

#ifndef NAVIO_BLS24_JACOBIAN_H
#define NAVIO_BLS24_JACOBIAN_H

#include <bls24/curve.h>

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

BLS24_NS_BEGIN
namespace vt {

template <class F>
struct Affine {
    F x, y;
};

template <class F>
struct Jac {
    F X, Y, Z;
    static Jac infinity() { return {F::one(), F::one(), F::zero()}; }
    static Jac from_affine(const Affine<F>& a) { return {a.x, a.y, F::one()}; }
    bool is_inf() const { return Z.is_zero(); }
};

//! 2P (dbl-2009-l: 2M + 5S).
template <class F>
inline Jac<F> dbl(const Jac<F>& P)
{
    if (P.is_inf()) return P;
    const F A = P.X.sqr();
    const F B = P.Y.sqr();
    const F C = B.sqr();
    const F D = ((P.X + B).sqr() - A - C).dbl();
    const F E = A.dbl() + A;
    Jac<F> R;
    R.X = E.sqr() - D.dbl();
    R.Y = E * (D - R.X) - C.dbl().dbl().dbl();
    R.Z = (P.Y * P.Z).dbl(); // 0 when y = 0: the identity
    return R;
}

//! P + Q, Q affine (madd-2007-bl: 7M + 4S).
template <class F>
inline Jac<F> add_mixed(const Jac<F>& P, const Affine<F>& Q)
{
    if (P.is_inf()) return Jac<F>::from_affine(Q);
    const F Z1Z1 = P.Z.sqr();
    const F U2 = Q.x * Z1Z1;
    const F S2 = Q.y * P.Z * Z1Z1;
    const F H = U2 - P.X;
    const F r = (S2 - P.Y).dbl();
    if (H.is_zero()) return r.is_zero() ? dbl(P) : Jac<F>::infinity();
    const F HH = H.sqr();
    const F I = HH.dbl().dbl();
    const F J = H * I;
    const F V = P.X * I;
    Jac<F> R;
    R.X = r.sqr() - J - V.dbl();
    R.Y = r * (V - R.X) - (P.Y * J).dbl();
    R.Z = (P.Z + H).sqr() - Z1Z1 - HH;
    return R;
}

//! P - Q, Q affine.
template <class F>
inline Jac<F> sub_mixed(const Jac<F>& P, const Affine<F>& Q)
{
    return add_mixed(P, Affine<F>{Q.x, -Q.y});
}

//! P + Q (add-2007-bl: 11M + 5S).
template <class F>
inline Jac<F> add(const Jac<F>& P, const Jac<F>& Q)
{
    if (P.is_inf()) return Q;
    if (Q.is_inf()) return P;
    const F Z1Z1 = P.Z.sqr();
    const F Z2Z2 = Q.Z.sqr();
    const F U1 = P.X * Z2Z2;
    const F U2 = Q.X * Z1Z1;
    const F S1 = P.Y * Q.Z * Z2Z2;
    const F S2 = Q.Y * P.Z * Z1Z1;
    const F H = U2 - U1;
    const F r = (S2 - S1).dbl();
    if (H.is_zero()) return r.is_zero() ? dbl(P) : Jac<F>::infinity();
    const F I = H.dbl().sqr();
    const F J = H * I;
    const F V = U1 * I;
    Jac<F> R;
    R.X = r.sqr() - J - V.dbl();
    R.Y = r * (V - R.X) - (S1 * J).dbl();
    R.Z = ((P.Z + Q.Z).sqr() - Z1Z1 - Z2Z2) * H;
    return R;
}

//! Replaces every non-zero a[i] by its inverse (Montgomery's trick: one
//! inversion and 3(n - 1) multiplications); zeros stay zero.
template <class F>
void batch_invert(F* a, size_t n)
{
    if (n == 0) return;
    std::vector<F> prefix(n);
    F acc = F::one();
    for (size_t i = 0; i < n; ++i) {
        prefix[i] = acc;
        if (!a[i].is_zero()) acc = acc * a[i];
    }
    F inv = acc.inv_vartime();
    for (size_t i = n; i-- > 0;) {
        if (a[i].is_zero()) continue;
        const F ai = a[i];
        a[i] = inv * prefix[i];
        inv = inv * ai;
    }
}

//! Projective (homogeneous) point of curve.h to Jacobian: (X Z : Y Z^2 : Z).
template <class T>
inline Jac<typename T::F> from_point(const Point<T>& P)
{
    if (P.Z.is_zero()) return Jac<typename T::F>::infinity();
    const auto Z2 = P.Z.sqr();
    return {P.X * P.Z, P.Y * Z2, P.Z};
}

//! Jacobian to projective (homogeneous): (X Z : Y : Z^3).
template <class T>
inline Point<T> to_point(const Jac<typename T::F>& J)
{
    if (J.is_inf()) return Point<T>::infinity();
    return {J.X * J.Z, J.Y, J.Z.sqr() * J.Z};
}

//! Affine forms of n Jacobian points with one shared inversion. ok[i] is
//! false for the identity (its affine slot is unspecified).
template <class F>
void batch_to_affine(const Jac<F>* in, size_t n, Affine<F>* out, bool* ok)
{
    std::vector<F> zi(n);
    for (size_t i = 0; i < n; ++i) zi[i] = in[i].Z;
    batch_invert(zi.data(), n);
    for (size_t i = 0; i < n; ++i) {
        ok[i] = !in[i].is_inf();
        if (!ok[i]) continue;
        const F z2 = zi[i].sqr();
        out[i].x = in[i].X * z2;
        out[i].y = in[i].Y * z2 * zi[i];
    }
}

// ---- msm.cpp ------------------------------------------------------------------

//! sum [k_i] P_i over prime-order-subgroup points; nullopt on a length
//! mismatch, the degenerate triple if any input is degenerate.
std::optional<G1> g1_msm(std::span<const G1> pts, std::span<const Fr> sc);
std::optional<G2> g2_msm(std::span<const G2> pts, std::span<const Fr> sc);
//! [k]P for a public 64-bit k and any point (exact group law).
template <class F>
Jac<F> mul_u64(const Jac<F>& P, uint64_t k);

template <class F>
inline Jac<F> neg(const Jac<F>& P) { return {P.X, -P.Y, P.Z}; }

} // namespace vt
BLS24_NS_END

#endif // NAVIO_BLS24_JACOBIAN_H
