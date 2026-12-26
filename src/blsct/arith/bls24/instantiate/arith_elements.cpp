// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Explicit instantiations of src/blsct/arith/elements.cpp for the Bls24 backend.
// See README.md in this directory for how this works and why.
//
// 1. Every header of the source file, so their include guards are set
//    while `Blst` still means the BLS12-381 backend.
#include <algorithm>
#include <blsct/arith/elements.h>
#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <crypto/common.h>
#include <deque>
#include <iterator>
#include <random>
#include <sstream>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <vector>
#include <blsct/arith/bls24/bls24.h>

// 2. The source file itself, with its explicit instantiations re-targeted.
#define Blst Bls24
#define BlstG1Point Bls24G1Point
#define BlstScalar Bls24Scalar
#include <blsct/arith/elements.cpp>
#undef BlstScalar
#undef BlstG1Point
#undef Blst
