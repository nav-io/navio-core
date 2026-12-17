// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_CURVE_H
#define NAVIO_BLSCT_CURVE_H

// Curve identity and per-curve constants for BLSCT.
//
// Every curve-dependent size, domain-separation tag and generator seed in
// src/blsct is read from CurveTraits<CurveId::...> rather than written as a
// literal, so that a second pairing-friendly curve can be added as a new
// traits specialisation plus a new arith backend (see
// blsct/arith/README.md) instead of a code-wide search for 48/96/32.
//
// Only BLS12-381 is supported. BLS24-509 is *reserved*: its id, sizes and
// tags are defined so that encodings, version tags and tests can name it,
// but every path that would accept data for it refuses it (see
// doc/design/blsct-curve-agility.md for the encodings and why each one is
// rejected today without a consensus change).
//
// This header is deliberately dependency-free (no blst, no serialize.h) so
// consensus/params.h, the external C API glue and the address codec can all
// include it.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace blsct {

//! Identifier of the pairing-friendly curve BLSCT data lives on. The numeric
//! values are part of the reserved wire encodings (transaction curve tag,
//! wallet HD-chain curve tag) and must never be renumbered.
enum class CurveId : uint8_t {
    BLS12_381 = 0, //!< The only curve BLSCT runs on today.
    BLS24_509 = 1, //!< Reserved contingency curve (doc/research/bls-curve-size-2026.md). Not supported.
};

//! Number of CurveId values; reserved ids beyond this are unknown.
inline constexpr uint8_t CURVE_ID_COUNT{2};

//! The curve every BLSCT structure in this build is (de)serialized for.
inline constexpr CurveId DEFAULT_CURVE{CurveId::BLS12_381};

//! ceil(bits / 8)
constexpr size_t BitsToBytes(size_t bits) { return (bits + 7) / 8; }
//! Length of the 5-bit-group encoding of `bytes` bytes, padded (bech32 data part).
constexpr size_t Base32Len(size_t bytes) { return (bytes * 8 + 4) / 5; }

template <CurveId C>
struct CurveTraits;

template <>
struct CurveTraits<CurveId::BLS12_381> {
    static constexpr CurveId ID{CurveId::BLS12_381};
    static constexpr std::string_view NAME{"BLS12-381"};

    //! Base field / scalar field bit lengths.
    static constexpr size_t FP_BITS{381};
    static constexpr size_t FR_BITS{255};
    //! Big-endian Fp element (affine coordinate) encoding.
    static constexpr size_t FP_SIZE{BitsToBytes(FP_BITS)};

    //! Compressed G1 point (BLSCT public keys, commitments, proof points).
    static constexpr size_t G1_SIZE{48};
    //! Compressed G2 point (BLS signature).
    static constexpr size_t G2_SIZE{96};
    //! Canonical scalar encoding (Fr element, private key).
    static constexpr size_t FR_SIZE{32};

    //! Bytes of hash output reduced mod r to produce a scalar (Fiat-Shamir
    //! challenges, nonce-derived blinders, ...). BLS12-381 historically
    //! reduces a single 32-byte (double-)SHA-256 output; that is consensus
    //! and stays exactly as is. A curve whose r exceeds 256 bits must use
    //! at least FR_BITS + 64 bits here (wide reduction) to stay unbiased.
    static constexpr size_t HASH_TO_SCALAR_BYTES{32};

    //! RFC 9380 hash-to-curve DST for G1 (BlstG1Point::HashAndMap).
    static constexpr std::string_view HASH_TO_G1_DST{"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"};
    //! RFC 9380 hash-to-curve DST for G2: every BLSCT signature hashes its
    //! message under this tag.
    static constexpr std::string_view SIG_G2_DST{"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"};
    //! Salt of GeneratorDeriver for the range-proof and set-membership
    //! generators (G per token, Gi/Hi, set-membership h/hs).
    static constexpr std::string_view GENERATOR_SALT{"proof-of-stake"};

    //! EIP-2333 HKDF_mod_r output length L = ceil(3 * ceil(log2 r) / 16).
    static constexpr size_t KEYGEN_HKDF_L{48};

    //! Bech32-mod data part of a double public key (view key || spend key).
    static constexpr size_t DOUBLE_PUBKEY_SIZE{2 * G1_SIZE};
    static constexpr size_t DOUBLE_PUBKEY_DATA_ENC_SIZE{Base32Len(DOUBLE_PUBKEY_SIZE)};
};

/**
 * BLS24-509 (k = 24, 509-bit p, 409-bit r; the curve RELIC calls B24_P509).
 * RESERVED: sizes are those of the research doc (G1 64, G2 256, Fr 52
 * bytes). The DSTs name the hash-to-curve suites src/bls24 implements
 * (expand_message_xmd with SHA-512 -- RFC 9380 section 5.3.1 needs a
 * 2k = 384-bit hash at k = 192 -- and the Shallue-van de Woestijne map; the
 * Bls24 arith backend static_asserts SIG_G2_DST == bls24::sig::kDstSign).
 * They and the generator salt stay provisional until the fork spec is
 * frozen: nothing on chain uses them.
 */
template <>
struct CurveTraits<CurveId::BLS24_509> {
    static constexpr CurveId ID{CurveId::BLS24_509};
    static constexpr std::string_view NAME{"BLS24-509"};
    static constexpr size_t FP_BITS{509};
    static constexpr size_t FR_BITS{409};
    static constexpr size_t FP_SIZE{BitsToBytes(FP_BITS)};
    static constexpr size_t G1_SIZE{64};
    static constexpr size_t G2_SIZE{256};
    static constexpr size_t FR_SIZE{52};
    //! Two 32-byte hash outputs: 512 - 409 = 103 bits of slack, so the
    //! reduction mod r is within 2^-103 of uniform.
    static constexpr size_t HASH_TO_SCALAR_BYTES{64};
    static constexpr std::string_view HASH_TO_G1_DST{"BLS_SIG_BLS24509G1_XMD:SHA-512_SVDW_RO_POP_"};
    static constexpr std::string_view SIG_G2_DST{"BLS_SIG_BLS24509G2_XMD:SHA-512_SVDW_RO_POP_"};
    static constexpr std::string_view GENERATOR_SALT{"navio-bls24-509-generators"};
    //! ceil(3 * 409 / 16)
    static constexpr size_t KEYGEN_HKDF_L{77};
    static constexpr size_t DOUBLE_PUBKEY_SIZE{2 * G1_SIZE};
    static constexpr size_t DOUBLE_PUBKEY_DATA_ENC_SIZE{Base32Len(DOUBLE_PUBKEY_SIZE)};
};

//! Traits of the curve this build runs on.
using DefaultCurveTraits = CurveTraits<DEFAULT_CURVE>;

//! Runtime view of CurveTraits, for code that holds a CurveId value.
struct CurveInfo {
    CurveId id;
    std::string_view name;
    size_t fp_bits;
    size_t fr_bits;
    size_t g1_size;
    size_t g2_size;
    size_t scalar_size;
    size_t hash_to_scalar_bytes;
    std::string_view hash_to_g1_dst;
    std::string_view sig_g2_dst;
    std::string_view generator_salt;
    size_t keygen_hkdf_l;
    size_t double_pubkey_size;
    size_t double_pubkey_data_enc_size;
    //! True only for curves this build can (de)serialize and verify.
    bool supported;
};

template <CurveId C>
constexpr CurveInfo MakeCurveInfo(bool supported)
{
    using Tr = CurveTraits<C>;
    return CurveInfo{Tr::ID, Tr::NAME, Tr::FP_BITS, Tr::FR_BITS, Tr::G1_SIZE, Tr::G2_SIZE,
                     Tr::FR_SIZE, Tr::HASH_TO_SCALAR_BYTES, Tr::HASH_TO_G1_DST, Tr::SIG_G2_DST,
                     Tr::GENERATOR_SALT, Tr::KEYGEN_HKDF_L, Tr::DOUBLE_PUBKEY_SIZE,
                     Tr::DOUBLE_PUBKEY_DATA_ENC_SIZE, supported};
}

inline constexpr CurveInfo CURVE_INFOS[CURVE_ID_COUNT]{
    MakeCurveInfo<CurveId::BLS12_381>(/*supported=*/true),
    MakeCurveInfo<CurveId::BLS24_509>(/*supported=*/false),
};

constexpr const CurveInfo& GetCurveInfo(CurveId id) { return CURVE_INFOS[static_cast<uint8_t>(id)]; }

//! Map a wire byte to a CurveId; nullopt for an unassigned value.
constexpr std::optional<CurveId> CurveIdFromByte(uint8_t b)
{
    if (b >= CURVE_ID_COUNT) return std::nullopt;
    return static_cast<CurveId>(b);
}

constexpr bool IsCurveSupported(CurveId id) { return GetCurveInfo(id).supported; }

constexpr std::string_view CurveName(CurveId id) { return GetCurveInfo(id).name; }

//! Reject reason used everywhere a reserved / unsupported curve tag is seen.
inline constexpr const char* REJECT_BAD_CURVE_VERSION{"bad-blsct-curve-version"};

static_assert(GetCurveInfo(CurveId::BLS12_381).id == CurveId::BLS12_381);
static_assert(GetCurveInfo(CurveId::BLS24_509).id == CurveId::BLS24_509);
static_assert(CurveTraits<CurveId::BLS12_381>::DOUBLE_PUBKEY_DATA_ENC_SIZE == 154);
static_assert(CurveTraits<CurveId::BLS24_509>::DOUBLE_PUBKEY_DATA_ENC_SIZE == 205);
static_assert(BitsToBytes(CurveTraits<CurveId::BLS12_381>::FP_BITS) == CurveTraits<CurveId::BLS12_381>::G1_SIZE);
static_assert(BitsToBytes(CurveTraits<CurveId::BLS24_509>::FP_BITS) == CurveTraits<CurveId::BLS24_509>::G1_SIZE);
static_assert(BitsToBytes(CurveTraits<CurveId::BLS12_381>::FR_BITS) == CurveTraits<CurveId::BLS12_381>::FR_SIZE);
static_assert(BitsToBytes(CurveTraits<CurveId::BLS24_509>::FR_BITS) == CurveTraits<CurveId::BLS24_509>::FR_SIZE);
// Wide reduction margin: a curve whose r does not fit in the hash width must
// carry at least 64 extra bits.
static_assert(CurveTraits<CurveId::BLS24_509>::HASH_TO_SCALAR_BYTES * 8 >= CurveTraits<CurveId::BLS24_509>::FR_BITS + 64);

} // namespace blsct

#endif // NAVIO_BLSCT_CURVE_H
