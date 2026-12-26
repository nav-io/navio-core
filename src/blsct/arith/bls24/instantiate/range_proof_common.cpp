// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Explicit instantiations of src/blsct/range_proof/common.cpp for the Bls24 backend.
// See README.md in this directory for how this works and why.
//
// 1. Every header of the source file, so their include guards are set
//    while `Blst` still means the BLS12-381 backend.
#include <blsct/arith/blst/blst.h>
#include <bit>
#include <blsct/common.h>
#include <blsct/range_proof/common.h>
#include <blsct/range_proof/setup.h>
#include <blsct/range_proof/bulletproofs/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <tinyformat.h>
#include <stdexcept>
#include <variant>
#include <blsct/arith/bls24/bls24.h>

// 2. The source file itself, with its explicit instantiations re-targeted.
#define Blst Bls24
#include <blsct/range_proof/common.cpp>
#undef Blst
