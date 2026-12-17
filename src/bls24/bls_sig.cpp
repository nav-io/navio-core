// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls24/bls_sig.h>

#include <bls24/hash_to_curve.h>
#include <bls24/pairing.h>

#include <crypto/hmac_sha256.h>
#include <util/check.h>
#include <crypto/sha256.h>

#include <cstring>

BLS24_NS_BEGIN
namespace sig {

namespace {

std::span<const uint8_t> as_bytes(std::string_view s) { return {(const uint8_t*)s.data(), s.size()}; }

G2 hash_msg(std::span<const uint8_t> msg, std::string_view dst)
{
    // the ciphersuite DSTs are fixed and non-empty, so hashing cannot fail
    return *Assert(hash_to_g2(msg, as_bytes(dst)));
}

bool decode_pk(G1& P, const PublicKey& pk)
{
    return g1_decode(P, pk) == DecodeError::OK && !P.is_infinity();
}

bool core_verify(std::span<const G1> pks, std::span<const G2> hs, const G2& sig)
{
    std::vector<G1> Ps(pks.begin(), pks.end());
    std::vector<G2> Qs(hs.begin(), hs.end());
    Ps.push_back(-G1::generator());
    Qs.push_back(sig);
    return pairing_check(Ps, Qs);
}

} // namespace

std::optional<SecretKey> KeyGen(std::span<const uint8_t> ikm, std::span<const uint8_t> key_info)
{
    if (ikm.size() < 32) return std::nullopt;
    constexpr size_t L = 77; // ceil(3 * 409 / 16)
    static constexpr std::string_view kSalt = "BLS-SIG-KEYGEN-SALT-";
    uint8_t salt[32];
    size_t salt_len = kSalt.size();
    std::vector<uint8_t> salt_buf(kSalt.begin(), kSalt.end());
    for (int iter = 0; iter < 256; ++iter) {
        CSHA256().Write(salt_buf.data(), salt_len).Finalize(salt);
        salt_buf.assign(salt, salt + 32);
        salt_len = 32;
        // HKDF-Extract(salt, IKM || I2OSP(0, 1))
        uint8_t prk[32];
        const uint8_t zero = 0;
        CHMAC_SHA256(salt, 32).Write(ikm.data(), ikm.size()).Write(&zero, 1).Finalize(prk);
        // HKDF-Expand(PRK, key_info || I2OSP(L, 2), L)
        const uint8_t l_bytes[2] = {0, (uint8_t)L};
        uint8_t okm[96];
        uint8_t t[32];
        size_t t_len = 0;
        for (uint8_t i = 1; (size_t)(i - 1) * 32 < L; ++i) {
            CHMAC_SHA256 h(prk, 32);
            h.Write(t, t_len).Write(key_info.data(), key_info.size()).Write(l_bytes, 2).Write(&i, 1);
            h.Finalize(t);
            t_len = 32;
            std::memcpy(okm + (i - 1) * 32, t, 32);
        }
        const Fr sk = Fr::from_bytes_wide(okm, L);
        bool nonzero = !sk.is_zero(); // false with probability 1/r
        detail::declassify(&nonzero, sizeof(nonzero));
        if (nonzero) return sk;
    }
    return std::nullopt;
}

namespace {
//! Normalizes a secret-derived result to affine form in constant time and
//! declassifies it: the affine point is the public output, whereas the
//! projective (X : Y : Z) would leak information about the computation.
template <class Pt>
Pt public_affine(const Pt& P)
{
    const auto zi = P.Z.inv(); // 0 for infinity
    Pt A = Pt::from_affine(P.X * zi, P.Y * zi);
    A.cmov(Pt::infinity(), P.Z.is_zero());
    detail::declassify(&A, sizeof(A));
    return A;
}
} // namespace

PublicKey SkToPk(const SecretKey& sk)
{
    PublicKey pk;
    const G1 P = public_affine(G1::generator().mul(sk)); // the public key is public
    Assert(g1_compress(pk.data(), P)); // affine, never degenerate
    return pk;
}

bool KeyValidate(const PublicKey& pk)
{
    G1 P;
    return decode_pk(P, pk);
}

Signature Sign(const SecretKey& sk, std::span<const uint8_t> msg)
{
    Signature s;
    const G2 S = public_affine(hash_msg(msg, kDstSign).mul(sk)); // the signature is public
    Assert(g2_compress(s.data(), S)); // affine, never degenerate
    return s;
}

bool Verify(const PublicKey& pk, std::span<const uint8_t> msg, const Signature& sig)
{
    G1 P;
    G2 S;
    if (!decode_pk(P, pk) || g2_decode(S, sig) != DecodeError::OK) return false;
    const G2 H = hash_msg(msg, kDstSign);
    return core_verify(std::span<const G1>(&P, 1), std::span<const G2>(&H, 1), S);
}

std::optional<Signature> Aggregate(std::span<const Signature> sigs)
{
    if (sigs.empty()) return std::nullopt;
    G2 acc = G2::infinity();
    for (const auto& s : sigs) {
        G2 S;
        if (g2_decode(S, s) != DecodeError::OK) return std::nullopt;
        acc += S;
    }
    Signature out;
    if (!g2_compress(out.data(), acc)) return std::nullopt;
    return out;
}

bool AggregateVerify(std::span<const PublicKey> pks, std::span<const std::vector<uint8_t>> msgs, const Signature& sig)
{
    if (pks.empty() || pks.size() != msgs.size()) return false;
    G2 S;
    if (g2_decode(S, sig) != DecodeError::OK) return false;
    std::vector<G1> Ps(pks.size());
    std::vector<G2> Hs(pks.size());
    for (size_t i = 0; i < pks.size(); ++i) {
        if (!decode_pk(Ps[i], pks[i])) return false;
        Hs[i] = hash_msg(msgs[i], kDstSign);
    }
    return core_verify(Ps, Hs, S);
}

bool FastAggregateVerify(std::span<const PublicKey> pks, std::span<const uint8_t> msg, const Signature& sig)
{
    if (pks.empty()) return false;
    G2 S;
    if (g2_decode(S, sig) != DecodeError::OK) return false;
    G1 agg = G1::infinity();
    for (const auto& pk : pks) {
        G1 P;
        if (!decode_pk(P, pk)) return false;
        agg += P;
    }
    const G2 H = hash_msg(msg, kDstSign);
    return core_verify(std::span<const G1>(&agg, 1), std::span<const G2>(&H, 1), S);
}

Signature PopProve(const SecretKey& sk)
{
    const PublicKey pk = SkToPk(sk);
    Signature s;
    const G2 S = public_affine(hash_msg(pk, kDstPop).mul(sk)); // the proof is public
    Assert(g2_compress(s.data(), S)); // affine, never degenerate
    return s;
}

bool PopVerify(const PublicKey& pk, const Signature& proof)
{
    G1 P;
    G2 S;
    if (!decode_pk(P, pk) || g2_decode(S, proof) != DecodeError::OK) return false;
    const G2 H = hash_msg(pk, kDstPop);
    return core_verify(std::span<const G1>(&P, 1), std::span<const G2>(&H, 1), S);
}

} // namespace sig
BLS24_NS_END
