// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Single-threaded multi-scalar multiplication over random points and scalars:
//   Vartime   - BlstUtil::MSM (Pippenger), used by verifiers.
//   ConstTime - BlstUtil::MSMConstTime, used by provers.
// The sizes cover the prover's MSMs: 2*mn+1 bases for the range-proof A
// commitment (mn = 64 for one output, 512 for eight) and the shrinking WIP
// round MSMs.

#include <bench/bench.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/arith/blst/blst_init.h>

#include <vector>

namespace {

struct MSMFixture {
    std::vector<BlstG1Point> pts;
    std::vector<BlstScalar> scalars;

    explicit MSMFixture(size_t n)
    {
        volatile BlstInit init;
        (void)init;
        pts.reserve(n);
        scalars.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            pts.push_back(BlstG1Point::Rand());
            scalars.push_back(BlstScalar::Rand());
        }
    }
};

void RunVartime(benchmark::Bench& bench, size_t n)
{
    MSMFixture fx(n);
    bench.unit("msm").run([&] {
        auto p = BlstUtil::MSM(fx.pts.data(), fx.scalars.data(), n, 1);
        ankerl::nanobench::doNotOptimizeAway(p);
    });
}

void RunConstTime(benchmark::Bench& bench, size_t n)
{
    MSMFixture fx(n);
    bench.unit("msm").run([&] {
        auto p = BlstUtil::MSMConstTime(fx.pts.data(), fx.scalars.data(), n, 1);
        ankerl::nanobench::doNotOptimizeAway(p);
    });
}

} // namespace

static void BLSCTMSMVartime_16(benchmark::Bench& b) { RunVartime(b, 16); }
static void BLSCTMSMVartime_129(benchmark::Bench& b) { RunVartime(b, 129); }
static void BLSCTMSMVartime_1025(benchmark::Bench& b) { RunVartime(b, 1025); }
static void BLSCTMSMConstTime_16(benchmark::Bench& b) { RunConstTime(b, 16); }
static void BLSCTMSMConstTime_129(benchmark::Bench& b) { RunConstTime(b, 129); }
static void BLSCTMSMConstTime_1025(benchmark::Bench& b) { RunConstTime(b, 1025); }

BENCHMARK(BLSCTMSMVartime_16, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTMSMVartime_129, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTMSMVartime_1025, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTMSMConstTime_16, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTMSMConstTime_129, benchmark::PriorityLevel::LOW);
BENCHMARK(BLSCTMSMConstTime_1025, benchmark::PriorityLevel::LOW);
