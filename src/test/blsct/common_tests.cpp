// Copyright (c) 2023-2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BOOST_UNIT_TEST

#include <boost/test/unit_test.hpp>
#include <test/util/setup_common.h>
#include <test/blsct/refusing_spawner.h>
#include <blsct/common.h>
#include <streams.h>

#include <algorithm>
#include <atomic>
#include <limits>
#include <stdexcept>
#include <thread>

BOOST_FIXTURE_TEST_SUITE(common_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(test_cdatastream_to_vector)
{
    DataStream st{};
    uint64_t one = 1;
    uint64_t two = 2;
    uint64_t three = 3;

    st << one << two << three;
    auto vec = blsct::Common::DataStreamToVector(st);
    size_t unit = sizeof(uint64_t);

    BOOST_CHECK_EQUAL(vec.size(), unit * 3);
    BOOST_CHECK_EQUAL(vec[unit * 0], one);
    BOOST_CHECK_EQUAL(vec[unit * 1], two);
    BOOST_CHECK_EQUAL(vec[unit * 2], three);
}

BOOST_AUTO_TEST_CASE(test_get_first_power_of_2_greater_or_eq_to)
{
    // 2^0 = 1
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(0) == 1);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(1) == 1);

    // 2^1 = 2
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(2) == 2);

    // 2^2 = 4
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(3) == 4);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(4) == 4);

    // 2^3 = 8
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(5) == 8);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(6) == 8);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(7) == 8);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(8) == 8);

    // check boundary of 8
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(9) == 16);
}

BOOST_AUTO_TEST_CASE(test_get_first_power_of_2_greater_or_eq_to_overflow)
{
    // The largest power of 2 a size_t can hold is still answerable ...
    constexpr size_t largest_power_of_2 = size_t{1} << (std::numeric_limits<size_t>::digits - 1);
    BOOST_CHECK(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(largest_power_of_2) == largest_power_of_2);

    // ... but anything above it has no representable answer, and the doubling
    // loop must report that rather than overflow to 0 and spin forever.
    BOOST_CHECK_THROW(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(largest_power_of_2 + 1), std::runtime_error);
    BOOST_CHECK_THROW(blsct::Common::GetFirstPowerOf2GreaterOrEqTo(std::numeric_limits<size_t>::max()), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(test_trim_preceeding_zeros)
{
    {
        std::vector<bool> vec {};
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp {};
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec {};
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp {};
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<bool> vec { false };
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp {};
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec { 0 };
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp {};
        BOOST_CHECK(exp == act);
    }
    // one should remain one
    {
        std::vector<bool> vec { true };
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp { true };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec { 1 };
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp { 1 };
        BOOST_CHECK(exp == act);
    }
    // preceding zero should be removed
    {
        std::vector<bool> vec { false, true };
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp { true };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec { 0, 1 };
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp { 1 };
        BOOST_CHECK(exp == act);
    }
    // multiple preceding zeroes should be removed
    {
        std::vector<bool> vec { false, false, true };
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp { true };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec { 0, 0, 1 };
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp { 1 };
        BOOST_CHECK(exp == act);
    }
    // zero after first one should be preserved
    {
        std::vector<bool> vec { false, true, false };
        auto act = blsct::Common::TrimPreceedingZeros<bool>(vec);
        std::vector<bool> exp { true, false };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> vec { 0, 1, 0 };
        auto act = blsct::Common::TrimPreceedingZeros<uint8_t>(vec);
        std::vector<uint8_t> exp { 1, 0 };
        BOOST_CHECK(exp == act);
    }
}

BOOST_AUTO_TEST_CASE(test_add_zero_if_empty)
{
    {
        std::vector<uint8_t> act { 0 };
        blsct::Common::AddZeroIfEmpty<uint8_t>(act);
        std::vector<uint8_t> exp { 0 };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> act { 1 };
        blsct::Common::AddZeroIfEmpty<uint8_t>(act);
        std::vector<uint8_t> exp { 1 };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<uint8_t> act {};
        blsct::Common::AddZeroIfEmpty<uint8_t>(act);
        std::vector<uint8_t> exp { 0 };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<bool> act { false };
        blsct::Common::AddZeroIfEmpty<bool>(act);
        std::vector<bool> exp { false };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<bool> act { true };
        blsct::Common::AddZeroIfEmpty<bool>(act);
        std::vector<bool> exp { true };
        BOOST_CHECK(exp == act);
    }
    {
        std::vector<bool> act {};
        blsct::Common::AddZeroIfEmpty<bool>(act);
        std::vector<bool> exp { false };
        BOOST_CHECK(exp == act);
    }
}

BOOST_AUTO_TEST_CASE(test_pool_threads)
{
    using blsct::Common;
    // An explicit cap is honoured, bounded by the work.
    BOOST_CHECK_EQUAL(Common::PoolThreads(1, 100), 1U);
    BOOST_CHECK_EQUAL(Common::PoolThreads(3, 100), 3U);
    BOOST_CHECK_EQUAL(Common::PoolThreads(64, 5), 5U);
    // Never zero workers, even for no work.
    BOOST_CHECK_EQUAL(Common::PoolThreads(3, 0), 1U);
    BOOST_CHECK_EQUAL(Common::PoolThreads(0, 0), 1U);
    // 0 is the standalone-library default: one per core.
    const size_t hw{std::max<size_t>(1, std::thread::hardware_concurrency())};
    BOOST_CHECK_EQUAL(Common::PoolThreads(0, 1'000'000), hw);
    BOOST_CHECK_EQUAL(Common::PoolThreads(0, 1), 1U);
}

BOOST_AUTO_TEST_CASE(test_run_workers)
{
    constexpr size_t threads{4};
    constexpr size_t items{100};
    // None refused, the first spawn refused, a later one refused.
    for (const size_t allowed : {threads, size_t{0}, size_t{2}}) {
        std::atomic<size_t> next{0};
        std::atomic<size_t> runs{0};
        std::vector<int> done(items, 0);
        size_t attempts{0};
        blsct::Common::RunWorkers(
            threads,
            [&]() {
                ++runs;
                for (size_t i = next++; i < items; i = next++)
                    ++done[i];
            },
            RefusingSpawner(allowed, attempts));
        const size_t started{std::min(allowed, threads - 1)};
        // Every started thread and the caller ran, and all have finished.
        BOOST_CHECK_EQUAL(runs.load(), started + 1);
        BOOST_CHECK(done == std::vector<int>(items, 1));
        // Nothing is tried after the first refusal.
        BOOST_CHECK_EQUAL(attempts, std::min(allowed + 1, threads - 1));
    }
}

BOOST_AUTO_TEST_SUITE_END()

