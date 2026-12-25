// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLST_BLST_H
#define NAVIO_BLSCT_ARITH_BLST_BLST_H

#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/arith/blst/blst_init.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/arith/blst/blst_util.h>
#include <blsct/curve.h>

#include <type_traits>

/**
 * BLS12-381 arithmetic backend over supranational/blst (src/blst): the type
 * parameter of the templated BLSCT proof code (RangeProofLogic<Blst>,
 * SetMemProofProver<Blst>, Elements<Blst::Scalar>, ...).
 */
struct Blst {
    using Scalar = BlstScalar;
    using Point = BlstG1Point;
    using Util = BlstUtil;
    using Init = BlstInit;

    //! The curve this backend implements, and its constants. Templated
    //! proof code reads sizes, DSTs and the hash-to-scalar width from here
    //! (or from Scalar/Point, which expose the same traits) -- never from
    //! literals.
    static constexpr blsct::CurveId CURVE = blsct::CurveId::BLS12_381;
    using Traits = blsct::CurveTraits<CURVE>;
};

static_assert(std::is_same_v<Blst::Traits, BlstScalar::Traits>);
static_assert(std::is_same_v<Blst::Traits, BlstG1Point::Traits>);
static_assert(BlstG1Point::SERIALIZATION_SIZE == Blst::Traits::G1_SIZE);
static_assert(BlstScalar::SERIALIZATION_SIZE == Blst::Traits::FR_SIZE);
static_assert(BlstScalar::HASH_TO_SCALAR_BYTES == Blst::Traits::HASH_TO_SCALAR_BYTES);

#endif // NAVIO_BLSCT_ARITH_BLST_BLST_H
