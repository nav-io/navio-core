// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLS24_CURVE_SIGNATURE_H
#define NAVIO_BLSCT_ARITH_BLS24_CURVE_SIGNATURE_H

#include <blsct/arith/blst/blst.h>
#include <blsct/arith/bls24/bls24.h>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace blsct {

/**
 * The BLSCT signature scheme, parametrised by arith backend: min-pk BLS
 * (public keys in G1, signatures in G2), message augmentation (the signed
 * message is pk || msg) for Sign/Verify/AggregateVerify, and the bare core
 * operations BLSCT uses for the balance and fee signatures.
 *
 * CurveSignature<Blst> delegates to blsct::PrivateKey / PublicKey /
 * PublicKeys / Signature, i.e. the code consensus runs today.
 * CurveSignature<Bls24> runs the same scheme on bls24::sig.
 *
 * Test-only: the consensus signature path still calls the Blst classes
 * directly. This exists so the BLS24-509 side of the scheme is written and
 * cross-checked against the BLS12-381 one before the fork.
 */
template <typename Arith>
struct CurveSignature;

template <typename Arith>
struct CurveSignatureTypes {
    using Scalar = typename Arith::Scalar;
    static constexpr size_t PK_SIZE = Arith::Traits::G1_SIZE;
    static constexpr size_t SIG_SIZE = Arith::Traits::G2_SIZE;
    using PublicKey = std::array<uint8_t, PK_SIZE>;
    using Signature = std::array<uint8_t, SIG_SIZE>;
    using Message = std::vector<uint8_t>;
};

template <>
struct CurveSignature<Blst> : CurveSignatureTypes<Blst> {
    static PublicKey SkToPk(const Scalar& sk);
    static Signature CoreSign(const Scalar& sk, const Message& msg);
    static bool CoreVerify(const PublicKey& pk, const Message& msg, const Signature& sig);
    static Signature Sign(const Scalar& sk, const Message& msg);
    static bool Verify(const PublicKey& pk, const Message& msg, const Signature& sig);
    static std::optional<Signature> Aggregate(std::span<const Signature> sigs);
    static bool AggregateVerify(std::span<const PublicKey> pks, const std::vector<Message>& msgs, const Signature& sig);
};

template <>
struct CurveSignature<Bls24> : CurveSignatureTypes<Bls24> {
    static PublicKey SkToPk(const Scalar& sk);
    static Signature CoreSign(const Scalar& sk, const Message& msg);
    static bool CoreVerify(const PublicKey& pk, const Message& msg, const Signature& sig);
    static Signature Sign(const Scalar& sk, const Message& msg);
    static bool Verify(const PublicKey& pk, const Message& msg, const Signature& sig);
    static std::optional<Signature> Aggregate(std::span<const Signature> sigs);
    static bool AggregateVerify(std::span<const PublicKey> pks, const std::vector<Message>& msgs, const Signature& sig);
};

} // namespace blsct

#endif // NAVIO_BLSCT_ARITH_BLS24_CURVE_SIGNATURE_H
