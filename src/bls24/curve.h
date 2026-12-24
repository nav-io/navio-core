// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// G1 = E(Fp)[r], E: y^2 = x^3 + 1, and G2 = E'(Fp4)[r], E': y^2 = x^3 + 1/v
// (the D-type sextic twist RELIC uses for B24_P509).
//
// Points are kept in homogeneous projective coordinates (X : Y : Z) and
// added with the complete formulas of Renes, Costello and Batina
// ("Complete addition formulas for prime order elliptic curves", 2016,
// algorithms 7 and 9 for a = 0). Being complete, they have no exceptional
// cases (P = Q, P = -Q, infinity), which makes the constant-time scalar
// multiplication straightforward. The identity is (0 : 1 : 0).
//
// Caveat for G1: the formulas are complete only on curves without points of
// order 2, and E(Fp) has full 2-torsion (x^3 + 1 = 0 has three roots in Fp).
// The exceptional pairs are those with P - Q of order 2; then the output is
// (0 : 0 : 0), which absorbs every later operation. That cannot happen inside
// G1 (odd prime order) and E'(Fp4) has odd order, so only points of E(Fp)
// with a 2-torsion component can reach it -- including O + T itself, i.e.
// any scalar multiplication of such a point that starts from the identity.
// g1_clear_cofactor doubles first for that reason. Such a "degenerate" triple is never equal to anything,
// is not infinity and is not on the curve, so subgroup checks and equality
// tests fail closed.
//
// Naming: functions whose running time may depend on their inputs end in
// _vartime and must only see public data.

#ifndef NAVIO_BLS24_CURVE_H
#define NAVIO_BLS24_CURVE_H

#include <bls24/fields.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

BLS24_NS_BEGIN

struct G1Traits {
    using F = Fp;
    static F mul_b3(const F& a) { return a.dbl() + a; } // b = 1
    static F b();
    static constexpr size_t kCompressedBytes = 64;
};
struct G2Traits {
    using F = Fp4;
    static F mul_b3(const F& a);
    static F b();
    static constexpr size_t kCompressedBytes = 256;
};

template <class T>
struct Point {
    using F = typename T::F;
    F X, Y, Z;

    static Point infinity() { return {F::zero(), F::one(), F::zero()}; }
    static Point from_affine(const F& x, const F& y) { return {x, y, F::one()}; }
    static Point generator();

    //! (0 : Y : 0) with Y != 0.
    bool is_infinity() const { return unsigned(Z.is_zero()) & unsigned(!Y.is_zero()); }
    //! (0 : 0 : 0), the output of the formulas on an exceptional pair.
    bool is_degenerate() const { return unsigned(X.is_zero()) & unsigned(Y.is_zero()) & unsigned(Z.is_zero()); }
    //! Projective equality (constant time); false if either is degenerate.
    bool operator==(const Point& o) const
    {
        return unsigned((X * o.Z) == (o.X * Z)) & unsigned((Y * o.Z) == (o.Y * Z)) &
               unsigned(!is_degenerate()) & unsigned(!o.is_degenerate());
    }
    bool operator!=(const Point& o) const { return !(*this == o); }

    Point operator+(const Point& o) const;
    Point dbl() const;
    Point operator-() const { return {X, -Y, Z}; }
    Point operator-(const Point& o) const { return *this + (-o); }
    Point& operator+=(const Point& o) { return *this = *this + o; }

    void cmov(const Point& o, bool f)
    {
        X.cmov(o.X, f);
        Y.cmov(o.Y, f);
        Z.cmov(o.Z, f);
    }

    //! Affine coordinates; returns false for the point at infinity (and for
    //! a degenerate triple).
    bool to_affine(F& x, F& y) const;
    //! to_affine with a variable-time inversion: public points only.
    bool to_affine_vartime(F& x, F& y) const;
    Point normalized() const;
    //! y^2 Z = X^3 + b Z^3 (true for infinity).
    bool is_on_curve() const;

    //! [k]P for a secret scalar and P in the prime-order subgroup (G1/G2):
    //! constant-time GLV on G1 (k = a + b z^4, joint 2-bit windows over
    //! {P, -phi(P)}) and GLS on G2 (8 base-|z| digits, two 4-point joint
    //! tables over (-psi)^i Q). Scalar split, table scans and the operation
    //! sequence are independent of k and P. Wrong for points outside the
    //! subgroup -- use mul_generic for those.
    Point mul(const Fr& k) const;
    //! [k]P for a secret scalar and any point of odd order (on G1 that
    //! excludes points with a 2-torsion component: the complete formulas
    //! fail on O + T for T of order 2 and return the degenerate triple).
    //! Fixed 4-bit window, constant-time table lookup, complete additions.
    //! Slower; kept for points outside the subgroup and as a cross-check.
    Point mul_generic(const Fr& k) const;
    //! [k]P for a public scalar and P in the prime-order subgroup (G1/G2):
    //! GLV (2-dim, phi) on G1, GLS (8-dim, psi) on G2. Wrong for points
    //! outside the subgroup -- use mul_limbs_vartime for those.
    Point mul_vartime(const Fr& k) const;
    //! [k]P for a public little-endian multi-limb integer; P of odd order
    //! (same caveat as mul_generic).
    Point mul_limbs_vartime(const uint64_t* k, size_t nlimbs) const;
    //! [k]P for a public 64-bit integer.
    Point mul_u64_vartime(uint64_t k) const { return mul_limbs_vartime(&k, 1); }
    //! [z]P for the curve seed z (negative).
    Point mul_by_z_vartime() const;
};

using G1 = Point<G1Traits>;
using G2 = Point<G2Traits>;
template <>
G1 G1::generator();
template <>
G2 G2::generator();

// ---- endomorphisms, subgroups, cofactors -------------------------------------

//! GLV endomorphism on E: (x, y) -> (beta x, y) = [-z^4](x, y) on G1.
G1 g1_endo(const G1& P);
//! Untwist-Frobenius-twist endomorphism on E'(Fp4); acts as [p] = [z] on G2.
G2 g2_psi(const G2& Q);

//! P in G1: phi(P) == [-z^4] P, which implies [r]P = 0 because
//! phi^2 + phi + 1 = 0 and (z^4)^2 - z^4 + 1 = r. Variable time.
bool g1_in_subgroup_vartime(const G1& P);
//! Q in G2: psi(Q) == [z] Q. Sufficient because psi^2 - t psi + p = 0 gives
//! [p - z]Q = 0, and gcd(#E'(Fp4), p - z) = r (checked in the tests).
bool g2_in_subgroup_vartime(const G2& Q);
//! Reference checks [r]P == 0 (slow; used by tests).
bool g1_in_subgroup_reference_vartime(const G1& P);
bool g2_in_subgroup_reference_vartime(const G2& Q);

//! [1 - z] P: maps E(Fp) onto G1. Computed as [(1 - z)/2](2P) so that
//! points with a 2-torsion component are handled (see curve.cpp).
G1 g1_clear_cofactor(const G1& P);
//! [(1 - z)/2] P for P of odd order (e.g. P = 2Q); used by hash_to_g1.
G1 g1_mul_heff_half_vartime(const G1& P);
//! Budroni-Pintore style cofactor clearing for BLS24 (as in MIRACL core):
//! [z^4 - z^3 - 1] Q + psi([z^3 - z^2] Q) + psi^2([z^2 - z] Q)
//!   + psi^3([z - 1] Q) + psi^4([2] Q). Maps E'(Fp4) onto G2.
G2 g2_clear_cofactor(const G2& Q);

//! Constant-time scalar splits used by mul (exposed for tests).
//! k = a + b z^4 with 0 <= a < 2 z^4 < 2^206 and 0 <= b < 2^205.
void g1_glv_split(const Fr& k, std::array<uint64_t, 4>& a, std::array<uint64_t, 4>& b);
//! k = sum_{i<8} d_i |z|^i with 0 <= d_i < |z| < 2^52.
void g2_gls_digits(const Fr& k, std::array<uint64_t, 8>& d);

// ---- multi-scalar multiplication (secret scalars) -----------------------------

//! sum [k_i] P_i in time independent of the scalars (the points and their
//! number are public). Straus over the GLV halves of each scalar with the
//! table and masked lookups of Point::mul, sharing the doublings. Points
//! must be in the prime-order subgroup (same contract as Point::mul).
//! std::nullopt if the spans differ in length. Use it whenever a scalar is
//! secret (witness values, blinders): with it the BP+ prover takes about
//! 1.4x (1 value) to 1.5x (8 values) the time it does with g1_msm_vartime.
std::optional<G1> g1_msm_ct(std::span<const G1> points, std::span<const Fr> scalars);

// ---- multi-scalar multiplication (public data) -------------------------------

namespace vt {
//! [k]P for P in G1 (GLV + Straus), defined in msm.cpp; behind mul_vartime.
//! The identity for k = 0 or P = O.
G1 g1_mul_vartime(const G1& P, const Fr& k);
//! [k]Q for Q in G2 (8-dimensional GLS + Straus).
G2 g2_mul_vartime(const G2& Q, const Fr& k);
} // namespace vt

//! sum [k_i] P_i for public scalars. Every term is split with the curve
//! endomorphism (GLV on G1, GLS on G2), terms with equal scalars are merged,
//! and the short sub-scalars go to interleaved wNAF (Straus) or signed-window
//! Pippenger (batch-affine buckets for large inputs), whichever an operation
//! count predicts to be cheaper. Branches on and indexes by the scalars:
//! never pass a secret (use g1_msm_ct). std::nullopt if the spans differ in
//! length. Points must be in the prime-order subgroup, where the
//! endomorphisms act as the expected scalars.
std::optional<G1> g1_msm_vartime(std::span<const G1> points, std::span<const Fr> scalars);
std::optional<G2> g2_msm_vartime(std::span<const G2> points, std::span<const Fr> scalars);

// ---- fixed-base multi-scalar multiplication (public data) ----------------------

//! Precomputed tables for a fixed list of G1 points in the prime-order
//! subgroup (protocol generators). For every base P the table holds
//! [2^(c j)] P for each c-bit window j of a GLV half-scalar (affine), so
//! sum [k_i] P_i over any subset of the bases needs no doublings: one pass
//! of batched affine bucket additions and a single bucket reduction.
//! Building costs about 206 doublings and 206 / c affine points per base.
class G1FixedBases
{
public:
    G1FixedBases() = default;
    //! Empty (size() == 0) if a base is the degenerate triple.
    explicit G1FixedBases(std::span<const G1> bases, unsigned window = 9);
    size_t size() const { return m_n; }
    //! sum_j [k_j] bases[idx[j]] for public scalars; nullopt if the spans
    //! differ in length or an index is out of range.
    std::optional<G1> msm_vartime(std::span<const size_t> idx, std::span<const Fr> scalars) const;

private:
    size_t m_n{0};
    unsigned m_c{0}, m_windows{0};
    std::vector<Fp> m_x, m_y;   //!< [i * m_windows + j] = [2^(c j)] bases[i]
    std::vector<uint8_t> m_inf; //!< bases[i] is the identity
};

// ---- serialization ------------------------------------------------------------
//
// Compressed encodings, ZCash/blst style. The three most significant bits of
// the first byte are flags:
//   bit 7 (0x80) C: compressed form, always set
//   bit 6 (0x40) I: point at infinity; all other bits must then be zero
//   bit 5 (0x20) S: y is the lexicographically largest of {y, -y}
// G1 (64 bytes): x as a 64-byte big-endian integer (509 bits, top 3 bits free).
// G2 (256 bytes): x = x0 + x1 v in Fp4, x0 = a + b i, x1 = c + d i, written
//   d || c || b || a (most significant coefficient first, as ZCash orders
//   Fp2); the flags live in the top bits of d's first byte.
// "Lexicographically largest" compares y with -y coefficient by coefficient
// in that same order (d, c, b, a), first non-equal coefficient deciding, each
// coefficient compared as an integer in [0, p).
//
// Decoding is strict: C must be set; I must come with all-zero remaining bits
// and S clear; every coordinate must be < p; x must be on the curve; S must
// be clear when y = 0 (one encoding per point, even without the subgroup
// check); and the point must be in the prime-order subgroup.

//! Why a decoding failed; strings match src/test/data/bls24_kat_h2c.json.
enum class DecodeError {
    OK,
    BAD_LENGTH,
    NO_COMPRESSION_FLAG,
    NON_CANONICAL_INFINITY,
    NON_CANONICAL_COORDINATE,
    NOT_ON_CURVE,
    NOT_IN_SUBGROUP,
    NON_CANONICAL_SIGN, //!< S set for y = 0 (only on E(Fp), points of order 2)
};
const char* decode_error_string(DecodeError e);

//! Compressed encoding; false (out untouched) for a degenerate triple.
[[nodiscard]] bool g1_compress(uint8_t out[64], const G1& P);
//! Strict decoding (see above); `check_subgroup` = false skips only the
//! subgroup check, for callers that batch it.
DecodeError g1_decode(G1& out, std::span<const uint8_t> in, bool check_subgroup = true);
bool g1_decompress(G1& out, const uint8_t in[64]);
[[nodiscard]] bool g2_compress(uint8_t out[256], const G2& Q);
DecodeError g2_decode(G2& out, std::span<const uint8_t> in, bool check_subgroup = true);
bool g2_decompress(G2& out, const uint8_t in[256]);

BLS24_NS_END

#endif // NAVIO_BLS24_CURVE_H
