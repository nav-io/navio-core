// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_ARITH_BLST_BLST_UTIL_H
#define NAVIO_BLSCT_ARITH_BLST_BLST_UTIL_H

#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/common.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

// LazyPoint is forward-declared instead of included: lazy_point.cpp
// instantiates the <Blst> templates via blst.h, so including
// building_block/lazy_point.h here would close the include cycle
// blst -> blst_util -> lazy_point -> blst. MultiplyLazyPoints is a template,
// so its instantiation sites see the complete type.
template <typename T>
struct LazyPoint;

struct BlstUtil {
    // Multi-scalar multiplication Σ scalars[i] * pts[i] via blst's Pippenger.
    // Its running time and memory access pattern depend on the scalars, so it
    // is meant for public inputs (verification); see MSMConstTime for secret
    // scalars.
    //
    // blst has no built-in threading. `threads` selects the strategy:
    //   1  -> single blst_p1s_mult_pippenger call.
    //   n  -> the 255-bit scalar range is cut into Pippenger windows and the
    //         per-window "tiles" (blst_p1s_tile_pippenger) are farmed out to n
    //         std::threads, then folded with window-sized doublings — the same
    //         scheme blst's own Rust bindings use for multi-threaded MSM.
    //   0  -> DefaultThreads() (see below).
    // The result is identical for every thread count (EC addition is
    // associative/commutative), which is what consensus needs.
    static BlstG1Point MSM(const BlstG1Point* pts, const BlstScalar* scalars, size_t n, size_t threads = 0,
                           const blsct::Common::ThreadSpawner& spawn = blsct::Common::SpawnThread);

    // Constant-time multi-scalar multiplication Σ scalars[i] * pts[i], for
    // secret scalars (provers). Interleaved fixed-window (Straus) evaluation
    // over full-width signed 5-bit digits: no digit is skipped, table entries
    // are selected by scanning the whole table under a mask, and the additions
    // are complete (they handle doubling and the point at infinity without
    // branching), so the sequence of operations and memory accesses depends
    // only on n and the thread count. Points at infinity and zero scalars are
    // handled like any other input. The points are treated as public.
    //
    // `threads` (0 -> DefaultThreads()) splits the points into chunks that are
    // evaluated concurrently and summed. The result equals MSM() exactly.
    static BlstG1Point MSMConstTime(const BlstG1Point* pts, const BlstScalar* scalars, size_t n, size_t threads = 0,
                                    const blsct::Common::ThreadSpawner& spawn = blsct::Common::SpawnThread);

    // How many times MSM() and MSMConstTime() have been called in this
    // process. Both return the same value, so this is the only way for tests
    // to check which one a caller (e.g. LazyPoints::Sum) actually takes.
    struct MSMCallCounts {
        uint64_t vartime{0};
        uint64_t const_time{0};
    };
    static MSMCallCounts GetMSMCallCounts();

    // Process-wide thread count used by MultiplyLazyPoints(Vartime) when `threads`
    // is 0: 1 == single-threaded (the default), 0 == hardware_concurrency().
    static void SetDefaultThreads(size_t threads);
    static size_t DefaultThreads();

    // using template to avoid circular dependency problem with Blst class.
    // Constant-time (MSMConstTime): the default, for provers.
    template <typename T>
    static BlstG1Point MultiplyLazyPoints(const std::vector<LazyPoint<T>>& points)
    {
        std::vector<BlstG1Point> bases;
        std::vector<BlstScalar> exps; // BlstScalar wipes itself on destruction
        SplitLazyPoints(points, bases, exps);
        return MSMConstTime(bases.data(), exps.data(), bases.size(), 0);
    }

    // Variable-time (Pippenger, MSM): only for public scalars (verifiers).
    template <typename T>
    static BlstG1Point MultiplyLazyPointsVartime(const std::vector<LazyPoint<T>>& points)
    {
        std::vector<BlstG1Point> bases;
        std::vector<BlstScalar> exps;
        SplitLazyPoints(points, bases, exps);
        return MSM(bases.data(), exps.data(), bases.size(), 0);
    }

private:
    template <typename T>
    static void SplitLazyPoints(const std::vector<LazyPoint<T>>& points, std::vector<BlstG1Point>& bases, std::vector<BlstScalar>& exps)
    {
        bases.reserve(points.size());
        exps.reserve(points.size());
        for (const auto& point : points) {
            bases.push_back(point.m_base);
            exps.push_back(point.m_exp);
        }
    }
};

#endif // NAVIO_BLSCT_ARITH_BLST_BLST_UTIL_H
