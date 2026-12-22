// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLS24_BLS24_UTIL_H
#define NAVIO_BLSCT_ARITH_BLS24_BLS24_UTIL_H

#include <blsct/arith/bls24/bls24_g1point.h>
#include <blsct/arith/bls24/bls24_scalar.h>

#include <blsct/arith/elements.h>

#include <cstddef>
#include <optional>
#include <vector>

template <typename T>
struct LazyPoint;

/**
 * Multi-scalar multiplication for the Bls24 backend: src/bls24's
 * variable-time GLV Pippenger (bls24::g1_msm_vartime). Same contract as
 * BlstUtil::MSM; the thread count is accepted for interface parity and
 * ignored (the bls24 MSM is single-threaded).
 */
struct Bls24Util {
    static Bls24G1Point MSM(const Bls24G1Point* pts, const Bls24Scalar* scalars, size_t n, size_t threads = 0);

    //! Generators covered by the fixed-base tables: Gi[0..prefix) and
    //! Hi[0..prefix), the same prefix FixedBaseCache uses for Blst.
    static constexpr size_t FIXED_BASE_PREFIX{128};

    /**
     * sum_{i < mn} gs[i] Gi[i] + hs[i] Hi[i] from process-wide precomputed
     * tables (bls24::G1FixedBases over the range-proof generators, built on
     * first use). The BP+ verifier calls this for its Gi/Hi terms in place
     * of the generic MSM (range_proof_logic.cpp); the sum is the same.
     * std::nullopt if mn exceeds the prefix, the generators are not the ones
     * the tables were built from, or building them failed: the caller then
     * takes the generic MSM.
     */
    template <typename Gens>
    static std::optional<Bls24G1Point> FixedBaseGiHi(const Gens& gens, const Elements<Bls24Scalar>& gs,
                                                     const Elements<Bls24Scalar>& hs, size_t mn)
    {
        return FixedBaseGiHiImpl(*gens.Gi, *gens.Hi, gs, hs, mn);
    }
    static std::optional<Bls24G1Point> FixedBaseGiHiImpl(const Elements<Bls24G1Point>& gi, const Elements<Bls24G1Point>& hi,
                                                         const Elements<Bls24Scalar>& gs, const Elements<Bls24Scalar>& hs,
                                                         size_t mn);

    static void SetDefaultThreads(size_t threads);
    static size_t DefaultThreads();

    template <typename T>
    static Bls24G1Point MultiplyLazyPoints(const std::vector<LazyPoint<T>>& points)
    {
        std::vector<Bls24G1Point> bases;
        std::vector<Bls24Scalar> exps;
        bases.reserve(points.size());
        exps.reserve(points.size());
        for (const auto& point : points) {
            bases.push_back(point.m_base);
            exps.push_back(point.m_exp);
        }
        return MSM(bases.data(), exps.data(), bases.size(), 0);
    }
};

#endif // NAVIO_BLSCT_ARITH_BLS24_BLS24_UTIL_H
