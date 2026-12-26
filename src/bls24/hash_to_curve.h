// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Hashing to G1 and G2 following the structure of RFC 9380:
//
//   hash_to_curve(msg) = clear_cofactor(map(u0) + map(u1)),
//   (u0, u1) = hash_to_field(msg, 2)
//
// - expand_message_xmd with SHA-512 (RFC 9380 section 5.3.1), including the
//   oversize-DST rule (section 5.3.3). Section 5.3.1 needs b_in_bytes >=
//   2k / 8 bytes from the hash, i.e. 48 for k = 192, which rules out
//   SHA-256; the suites are therefore ..._XMD:SHA-512_SVDW_RO_.
// - hash_to_field with L = ceil((ceil(log2 p) + k) / 8) = 88 bytes per Fp
//   coefficient, k = 192 (the security level of BLS24-509); Fp4 elements
//   take m = 4 consecutive values as coefficients in RELIC order
//   (x0.c0, x0.c1, x1.c0, x1.c1).
// - map: Shallue-van de Woestijne (section 6.6.1, straight-line version in
//   appendix F.1), which needs no isogeny and works for A = 0. Z is chosen by
//   the reference find_z_svdw (appendix H.1): Z = 2 for G1 and for G2.
// - sgn0: section 4.1, coefficients in RELIC order for Fp4.
// - clear_cofactor: G1 multiplies by 1 - z; G2 uses the Budroni-Pintore
//   polynomial in psi (see curve.h).
//
// Every hashing entry point returns std::nullopt for an empty DST (section
// 3.1 forbids it) or an output length expand_message_xmd cannot produce
// (more than 255 hash blocks or 65535 bytes).
//
// These functions handle public data and are not constant time.

#ifndef NAVIO_BLS24_HASH_TO_CURVE_H
#define NAVIO_BLS24_HASH_TO_CURVE_H

#include <bls24/curve.h>

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

BLS24_NS_BEGIN

//! Bytes per field element in hash_to_field.
inline constexpr size_t kHashToFieldL = 88;

//! RFC 9380 expand_message_xmd with SHA-512; len_in_bytes <= 255 * 64.
std::optional<std::vector<uint8_t>> expand_message_xmd(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t len_in_bytes);

std::optional<std::vector<Fp>> hash_to_field_fp(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t count);
std::optional<std::vector<Fp4>> hash_to_field_fp4(std::span<const uint8_t> msg, std::span<const uint8_t> dst, size_t count);

//! SvdW map to E(Fp) / E'(Fp4) (result not yet in the subgroup).
G1 map_to_curve_g1(const Fp& u);
G2 map_to_curve_g2(const Fp4& u);

//! Random-oracle hash_to_curve (two field elements). G1 clears the cofactor
//! as [(1 - z) / 2](2 Q0 + 2 Q1), see g1_clear_cofactor.
std::optional<G1> hash_to_g1(std::span<const uint8_t> msg, std::span<const uint8_t> dst);
std::optional<G2> hash_to_g2(std::span<const uint8_t> msg, std::span<const uint8_t> dst);
//! Non-uniform encode_to_curve (one field element).
std::optional<G1> encode_to_g1(std::span<const uint8_t> msg, std::span<const uint8_t> dst);
std::optional<G2> encode_to_g2(std::span<const uint8_t> msg, std::span<const uint8_t> dst);

BLS24_NS_END

#endif // NAVIO_BLS24_HASH_TO_CURVE_H
