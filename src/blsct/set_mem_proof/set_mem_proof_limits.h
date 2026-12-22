// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_SET_MEM_PROOF_SET_MEM_PROOF_LIMITS_H
#define NAVIO_BLSCT_SET_MEM_PROOF_SET_MEM_PROOF_LIMITS_H

#include <cstddef>

//! Smallest set a set membership proof can be verified against. A set of fewer
//! commitments is not a ring: it hides nothing, and a single element would run
//! the inner product argument for zero rounds, which SetMemProofProver::Verify
//! does not support, so it rejects such a set and the proof-of-stake layer
//! refuses to prove over one. Every check of this limit must use this constant
//! so they all agree.
inline constexpr size_t SET_MEM_PROOF_MIN_SET_SIZE = 2;

#endif // NAVIO_BLSCT_SET_MEM_PROOF_SET_MEM_PROOF_LIMITS_H
