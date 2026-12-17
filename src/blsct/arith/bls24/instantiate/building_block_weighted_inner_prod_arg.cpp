// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Explicit instantiations of src/blsct/building_block/weighted_inner_prod_arg.cpp for the Bls24 backend.
// See README.md in this directory for how this works and why.
//
// 1. Every header of the source file, so their include guards are set
//    while `Blst` still means the BLS12-381 backend.
#include <blsct/arith/blst/blst.h>
#include <blsct/arith/elements.h>
#include <blsct/building_block/weighted_inner_prod_arg.h>
#include <blsct/building_block/lazy_points.h>
#include <blsct/building_block/fiat_shamir.h>
#include <blsct/range_proof/setup.h>
#include <blsct/common.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/util.h>
#include <blsct/arith/bls24/bls24.h>

// 2. The source file itself, with its explicit instantiations re-targeted.
#define Blst Bls24
#include <blsct/building_block/weighted_inner_prod_arg.cpp>
#undef Blst
