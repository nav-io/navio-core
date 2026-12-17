// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Minimal BLS signatures over BLS24-509 in the shape of
// draft-irtf-cfrg-bls-signature-05, "minimal-pubkey-size" variant (as navio
// uses on BLS12-381): public keys in G1 (64 bytes), signatures in G2
// (256 bytes), proof-of-possession ciphersuite.
//
//   signatures: BLS_SIG_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_
//   PoP proofs: BLS_POP_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_
//
// KeyGen follows the draft (HKDF-SHA256, salt "BLS-SIG-KEYGEN-SALT-",
// L = ceil(3 * ceil(log2 r) / 16) = 77 bytes reduced mod r).
//
// This is library code only: nothing in consensus or the wallet uses it.

#ifndef NAVIO_BLS24_BLS_SIG_H
#define NAVIO_BLS24_BLS_SIG_H

#include <bls24/curve.h>

#include <array>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

BLS24_NS_BEGIN
namespace sig {

inline constexpr std::string_view kDstSign = "BLS_SIG_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_";
inline constexpr std::string_view kDstPop = "BLS_POP_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_";

using SecretKey = Fr;
using PublicKey = std::array<uint8_t, 64>;
using Signature = std::array<uint8_t, 256>;

//! Draft KeyGen; ikm must be at least 32 bytes.
std::optional<SecretKey> KeyGen(std::span<const uint8_t> ikm, std::span<const uint8_t> key_info = {});
PublicKey SkToPk(const SecretKey& sk);
//! Decodes, checks subgroup membership and rejects the identity.
bool KeyValidate(const PublicKey& pk);

Signature Sign(const SecretKey& sk, std::span<const uint8_t> msg);
bool Verify(const PublicKey& pk, std::span<const uint8_t> msg, const Signature& sig);

//! Sum of signatures; nullopt if any fails to decode or the list is empty.
std::optional<Signature> Aggregate(std::span<const Signature> sigs);
//! prod e(pk_i, H(m_i)) == e(g1, sig). With the PoP scheme messages need not
//! be distinct, provided every pk had its PoP verified.
bool AggregateVerify(std::span<const PublicKey> pks, std::span<const std::vector<uint8_t>> msgs, const Signature& sig);
//! All signers signed the same message. Sums the public keys, so it is only
//! secure if every pk's proof of possession has been verified (PopVerify);
//! otherwise rogue-key attacks forge aggregates.
bool FastAggregateVerify(std::span<const PublicKey> pks, std::span<const uint8_t> msg, const Signature& sig);

Signature PopProve(const SecretKey& sk);
bool PopVerify(const PublicKey& pk, const Signature& proof);

} // namespace sig
BLS24_NS_END

#endif // NAVIO_BLS24_BLS_SIG_H
