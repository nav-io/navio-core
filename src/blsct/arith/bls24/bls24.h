// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLS24_BLS24_H
#define NAVIO_BLSCT_ARITH_BLS24_BLS24_H

#include <blsct/arith/bls24/bls24_g1point.h>
#include <blsct/arith/bls24/bls24_scalar.h>
#include <blsct/arith/bls24/bls24_util.h>
#include <blsct/curve.h>

#include <type_traits>

class Bls24Init
{
public:
    Bls24Init() {}
};

/**
 * BLS24-509 arithmetic backend over src/bls24: the second type parameter
 * of the templated BLSCT proof code, next to Blst (RangeProofLogic<Bls24>,
 * SetMemProofProver<Bls24>, Elements<Bls24::Scalar>, ...).
 *
 * The explicit template instantiations for this backend live in the
 * blsct_bls24 library (src/blsct/arith/bls24/instantiate/), which only the
 * unit tests and bench_navio link. Nothing in validation, the mempool or
 * the wallet names this type: adopting it is the BLS24-509 fork.
 */
struct Bls24 {
    using Scalar = Bls24Scalar;
    using Point = Bls24G1Point;
    using Util = Bls24Util;
    using Init = Bls24Init;

    static constexpr blsct::CurveId CURVE = blsct::CurveId::BLS24_509;
    using Traits = blsct::CurveTraits<CURVE>;
};

static_assert(std::is_same_v<Bls24::Traits, Bls24Scalar::Traits>);
static_assert(std::is_same_v<Bls24::Traits, Bls24G1Point::Traits>);
static_assert(Bls24G1Point::SERIALIZATION_SIZE == Bls24::Traits::G1_SIZE);
static_assert(Bls24Scalar::SERIALIZATION_SIZE == Bls24::Traits::FR_SIZE);
static_assert(Bls24Scalar::HASH_TO_SCALAR_BYTES == Bls24::Traits::HASH_TO_SCALAR_BYTES);

#endif // NAVIO_BLSCT_ARITH_BLS24_BLS24_H
