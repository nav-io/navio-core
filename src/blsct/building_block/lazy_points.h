// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_BUILDING_BLOCK_LAZY_POINTS_H
#define NAVIO_BLSCT_BUILDING_BLOCK_LAZY_POINTS_H

#include <blsct/arith/elements.h>
#include <blsct/building_block/lazy_point.h>

template <typename T>
struct LazyPoints {
    using Scalar = typename T::Scalar;
    using Point = typename T::Point;
    using Scalars = Elements<Scalar>;
    using Points = Elements<Point>;

    LazyPoints() = default;
    LazyPoints(const LazyPoints<T>& points) = default;
    LazyPoints(const Points& bases, const Scalars& exps);

    void Add(const LazyPoint<T>& point);
    void Add(const typename T::Point& p);  // Add Point * 1

    // Add a single point
    void Add(
        const typename T::Point& p,
        const typename T::Scalar& s
    );

    // Add each point * s,
    void Add(
        const Elements<typename T::Point>& ps,
        const typename T::Scalar& s
    );

    void Add(
        const Elements<typename T::Point>& ps,
        const Elements<typename T::Scalar>& ss
    );

    // Σ exp * base in constant time with respect to the exponents. Use this
    // whenever any exponent may be secret (proving). Blst uses
    // BlstUtil::MSMConstTime; Bls24 uses its own constant-time MSM.
    Point Sum() const;
    //! Same sum, for public scalars only (verifiers, Fiat-Shamir challenge
    //! terms): uses the backend's faster variable-time MSM (Pippenger on
    //! Blst), or Sum() on a backend without one.
    Point SumVartime() const;

    LazyPoints<T> operator+(const LazyPoints<T>& rhs) const;
    LazyPoints<T> operator+(const LazyPoint<T>& rhs) const;

private:
    std::vector<LazyPoint<T>> m_points;
};

#endif // NAVIO_BLSCT_BUILDING_BLOCK_LAZY_POINTS_H
