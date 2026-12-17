// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Explicit instantiations of src/blsct/set_mem_proof/set_mem_proof_prover.cpp for the Bls24 backend.
// See README.md in this directory for how this works and why.
//
// 1. Every header of the source file, so their include guards are set
//    while `Blst` still means the BLS12-381 backend.
#include <blsct/arith/blst/blst.h>
#include <blsct/building_block/fiat_shamir.h>
#include <blsct/building_block/g_h_gi_hi_zero_verifier.h>
#include <blsct/building_block/imp_inner_prod_arg.h>
#include <blsct/building_block/lazy_points.h>
#include <blsct/common.h>
#include <blsct/set_mem_proof/set_mem_proof_prover.h>
#include <blsct/set_mem_proof/set_mem_proof_setup.h>
#include <crypto/common.h>
#include <hash.h>
#include <streams.h>
#include <util/strencodings.h>
#include <bit>
#include <stdexcept>
#include <blsct/arith/bls24/bls24.h>

// 2. The source file itself, with its explicit instantiations re-targeted.
#define Blst Bls24
#include <blsct/set_mem_proof/set_mem_proof_prover.cpp>
#undef Blst
