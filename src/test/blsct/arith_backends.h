// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_BLSCT_ARITH_BACKENDS_H
#define BITCOIN_TEST_BLSCT_ARITH_BACKENDS_H

// Typed-test support for the BLSCT proof code: run the same test body on
// every arith backend with
//
//   BOOST_AUTO_TEST_CASE_TEMPLATE(test_name, T, ArithBackends)
//   {
//       BLSCT_ARITH_TYPES(T);
//       ...
//   }
//
// Blst is BLS12-381 (consensus today); Bls24 is BLS24-509 (test-only until
// the fork, see doc/design/blsct-curve-agility.md). Test names carry the
// backend, e.g. test_range_proof_prove_verify_one_value<Bls24>.

#include <blsct/arith/bls24/bls24.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/arith/elements.h>

#include <tuple>

// Boost.Test accepts a std::tuple as the type list of a template test case.
using ArithBackends = std::tuple<Blst, Bls24>;

//! Local Point/Scalar/Points/Scalars aliases for backend T_ (they shadow
//! any file-scope aliases of the same name).
#define BLSCT_ARITH_TYPES(T_)                   \
    using Point [[maybe_unused]] = typename T_::Point;   \
    using Scalar [[maybe_unused]] = typename T_::Scalar; \
    using Points [[maybe_unused]] = Elements<Point>;     \
    using Scalars [[maybe_unused]] = Elements<Scalar>

#endif // BITCOIN_TEST_BLSCT_ARITH_BACKENDS_H
