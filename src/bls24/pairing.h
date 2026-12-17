// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Optimal ate pairing on BLS24-509, bit-for-bit equal to RELIC's
// pp_map_oatep_k24 (PP_METHD=LAZYR;OATEP) for B24_P509:
//
//   e(P, Q) = f_{z,Q}(P) ^ ((p^24 - 1) / r * 3)
//
// - Miller loop over the signed NAF of z with RELIC's projective line
//   formulas and line placement for D-type twists (lines live in the slots
//   (c0.c0, c0.c1, c1.c1) of Fp24); for z < 0 the result is conjugated.
// - Final exponentiation: easy part m^((p^12 - 1)(p^4 + 1)), hard part
//   following Hayashida-Hayasaka-Teruya (eprint 2020/875) as RELIC does,
//   which raises to 3 (p^8 - p^4 + 1) / r rather than (p^8 - p^4 + 1) / r:
//   3 (p^8 - p^4 + 1) / r = (z - 1)^2 (z + p)(z^2 + p^2)(z^4 + p^4 - 1) + 3.
//   The extra factor 3 is coprime to r, so the pairing stays non-degenerate
//   and bilinear; it is kept for compatibility with RELIC.
//
// All functions take public inputs (points of signatures and keys) and are
// not constant time.

#ifndef NAVIO_BLS24_PAIRING_H
#define NAVIO_BLS24_PAIRING_H

#include <bls24/curve.h>
#include <bls24/fields.h>

#include <span>

BLS24_NS_BEGIN

//! prod_i f_{z, Q_i}(P_i); pairs with an infinite point contribute 1.
//! Returns 0 (so that the pairing is 0 and pairing_check is false) if the
//! spans differ in length or any input is off the curve or degenerate.
//! Subgroup membership is the caller's responsibility (decode checks it).
Fp24 miller_loop(std::span<const G1> P, std::span<const G2> Q);
//! Final exponentiation, see above.
Fp24 final_exponentiation(const Fp24& f);
//! e(P, Q).
Fp24 pairing(const G1& P, const G2& Q);
//! prod_i e(P_i, Q_i) with one shared final exponentiation.
Fp24 multi_pairing(std::span<const G1> P, std::span<const G2> Q);
//! prod_i e(P_i, Q_i) == 1.
bool pairing_check(std::span<const G1> P, std::span<const G2> Q);

//! f^z for f in the cyclotomic subgroup (z < 0, so this conjugates).
Fp24 gt_pow_z(const Fp24& f);
//! f^k for f in the cyclotomic subgroup (e.g. a pairing value), public k.
//! Uses cyclotomic squaring, so other inputs give wrong results.
Fp24 gt_pow_vartime(const Fp24& f, const Fr& k);
//! True iff f is in GT = mu_r (checks f^r == 1; slow).
bool gt_in_subgroup_vartime(const Fp24& f);

BLS24_NS_END

#endif // NAVIO_BLS24_PAIRING_H
