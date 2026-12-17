// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_HASH_TO_SCALAR_H
#define NAVIO_BLSCT_ARITH_HASH_TO_SCALAR_H

// Width-generic hash-to-scalar for the templated BLSCT proof code.
//
// Every place the proof code turns a hash into a scalar (Fiat-Shamir
// challenges, nonce-derived blinders, generator / set-membership hashing)
// goes through HashToScalar<Scalar>() so that the number of hash bytes that
// are reduced mod r is a property of the arith backend
// (Scalar::HASH_TO_SCALAR_BYTES) rather than of the call site.
//
//  * 32 bytes (BLS12-381): exactly the historical consensus behaviour,
//    Scalar(uint256) on the one digest. The digest is produced by the same
//    single HashWriter::GetHash() call as before, so the transcript state the
//    caller continues with afterwards is unchanged too.
//  * wider (BLS24-509: 64 bytes): the digest d is expanded to
//    d || H(d || 0x01) || H(d || 0x02) || ... (H = HashWriter double-SHA256,
//    counter as one byte), truncated to HASH_TO_SCALAR_BYTES and reduced mod r
//    with Scalar::FromUniformBytes. Provisional: the expansion is fixed by
//    the fork that activates a wide curve, and is tested here only for
//    determinism and length.

#include <hash.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace blsct {

//! Expand a 256-bit digest to `len` bytes (len >= 32) as described above.
inline std::vector<uint8_t> ExpandDigest(const uint256& digest, size_t len)
{
    std::vector<uint8_t> out(digest.begin(), digest.end());
    for (uint8_t ctr = 1; out.size() < len; ++ctr) {
        HashWriter hw{};
        hw << digest << ctr;
        const uint256 block{hw.GetHash()};
        out.insert(out.end(), block.begin(), block.end());
    }
    out.resize(len);
    return out;
}

//! Reduce a 256-bit digest to a scalar at the backend's hash-to-scalar width.
template <typename Scalar>
Scalar HashToScalar(const uint256& digest)
{
    if constexpr (Scalar::HASH_TO_SCALAR_BYTES == uint256::size()) {
        return Scalar(digest);
    } else {
        static_assert(Scalar::HASH_TO_SCALAR_BYTES > uint256::size());
        auto wide = ExpandDigest(digest, Scalar::HASH_TO_SCALAR_BYTES);
        Scalar ret = Scalar::FromUniformBytes(Span<const uint8_t>{wide.data(), wide.size()});
        memory_cleanse(wide.data(), wide.size());
        return ret;
    }
}

//! Finalize `hw` with one GetHash() (as the proof transcripts always have)
//! and reduce the digest at the backend's width.
template <typename Scalar>
Scalar HashToScalar(HashWriter& hw)
{
    return HashToScalar<Scalar>(hw.GetHash());
}

} // namespace blsct

#endif // NAVIO_BLSCT_ARITH_HASH_TO_SCALAR_H
