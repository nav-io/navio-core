// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_BUILDING_BLOCK_FIAT_SHAMIR_H
#define NAVIO_BLSCT_BUILDING_BLOCK_FIAT_SHAMIR_H

#include <blsct/arith/hash_to_scalar.h>

// Draw a Fiat-Shamir challenge from the transcript `fiat_shamir` (a
// HashWriter) and absorb it back. The digest is reduced at the arith
// backend's hash-to-scalar width (Scalar::HASH_TO_SCALAR_BYTES); for
// BLS12-381 this is the historical Scalar(fiat_shamir.GetHash()).
#define GEN_FIAT_SHAMIR_VAR(var, fiat_shamir, retry) \
    Scalar var = blsct::HashToScalar<Scalar>(fiat_shamir); \
    if (var == 0) goto retry; \
    fiat_shamir << var;

#endif // NAVIO_BLSCT_BUILDING_BLOCK_FIAT_SHAMIR_H