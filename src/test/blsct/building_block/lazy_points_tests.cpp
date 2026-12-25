// Copyright (c) 2023 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/elements.h>
#include <blsct/arith/blst/blst.h>
#include <blsct/building_block/lazy_points.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>

template <typename T>
struct Tester {
    using Point = typename T::Point;
    using Scalar = typename T::Scalar;

    static void TestCtor() {
        auto g = Point::GetBasePoint();
        auto g2 = g + g;

        LazyPoints<T> points1(
            std::vector<Point> { g, g2 },
            std::vector<Scalar> { 1, 2 }
        );

        LazyPoints<T> points2;
        points2.Add(LazyPoint<T>(g, 1));
        points2.Add(LazyPoint<T>(g, 2));

        BOOST_CHECK((points1.Sum()) == (points1.Sum()));
    }

    static void TestSum() {
        auto lazy_g = LazyPoint<T>(Point::GetBasePoint(), 1);
        auto lazy_g2 = LazyPoint<T>(Point::GetBasePoint(), 2);
        LazyPoints<T> lazy_points;
        lazy_points.Add(lazy_g);
        lazy_points.Add(lazy_g2);
        auto lazy_sum = lazy_points.Sum();

        auto g = Point::GetBasePoint();
        auto g2 = g + g;
        Elements<Point> points;
        points.Add(g);
        points.Add(g2);
        auto sum = points.Sum();

        BOOST_CHECK(sum == lazy_sum);
    }

    static void TestAddLazyPointsToLazyPoints() {
        auto g = LazyPoint<T>(Point::GetBasePoint(), 1);
        auto g2 = LazyPoint<T>(Point::GetBasePoint(), 2);

        LazyPoints<T> ps1, ps2, ps3;
        ps1.Add(g);
        ps2.Add(g2);

        ps3.Add(g);
        ps3.Add(g2);

        BOOST_CHECK((ps3.Sum()) == ((ps1 + ps2).Sum()));
    }

    static void TestAddLazyPointsToLazyPoint() {
        auto g = LazyPoint<T>(Point::GetBasePoint(), 1);
        auto g2 = LazyPoint<T>(Point::GetBasePoint(), 2);

        LazyPoints<T> ps1;
        ps1.Add(g);
        auto ps2 = ps1 + g2;

        LazyPoints<T> ps3;
        ps3.Add(g);
        ps3.Add(g2);

        BOOST_CHECK((ps3.Sum()) == (ps2.Sum()));
    }

    static void TestSumVartimeMatchesSum() {
        for (const size_t n : {0, 1, 7, 40}) {
            LazyPoints<T> ps;
            for (size_t i = 0; i < n; ++i) {
                ps.Add(Point::Rand(), i == 0 ? Scalar(0) : Scalar::Rand());
            }
            BOOST_CHECK(ps.Sum() == ps.SumVartime());
        }
    }

    // Sum() and SumVartime() give equal results, so only the call counters
    // show which MSM each one runs.
    static void TestSumUsesConstTimeMSM() {
        LazyPoints<T> ps;
        for (size_t i = 0; i < 40; ++i) ps.Add(Point::Rand(), Scalar::Rand());

        auto before = BlstUtil::GetMSMCallCounts();
        (void)ps.Sum();
        auto after = BlstUtil::GetMSMCallCounts();
        BOOST_CHECK_EQUAL(after.const_time - before.const_time, 1U);
        BOOST_CHECK_EQUAL(after.vartime - before.vartime, 0U);

        before = after;
        (void)ps.SumVartime();
        after = BlstUtil::GetMSMCallCounts();
        BOOST_CHECK_EQUAL(after.const_time - before.const_time, 0U);
        BOOST_CHECK_EQUAL(after.vartime - before.vartime, 1U);
    }
};

BOOST_FIXTURE_TEST_SUITE(lazy_points_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(test_lazy_points_ctor)
{
    Tester<Blst>::TestCtor();
}

BOOST_AUTO_TEST_CASE(test_lazy_points_sum)
{
    Tester<Blst>::TestSum();
}

BOOST_AUTO_TEST_CASE(test_lazy_points_add_lazy_points_to_lazy_points)
{
    Tester<Blst>::TestAddLazyPointsToLazyPoints();
}

BOOST_AUTO_TEST_CASE(test_lazy_points_add_lazy_points_to_lazy_point)
{
    Tester<Blst>::TestAddLazyPointsToLazyPoint();
}

BOOST_AUTO_TEST_CASE(test_lazy_points_sum_vartime_matches_sum)
{
    Tester<Blst>::TestSumVartimeMatchesSum();
}

BOOST_AUTO_TEST_CASE(test_lazy_points_sum_uses_const_time_msm)
{
    Tester<Blst>::TestSumUsesConstTimeMSM();
}

BOOST_AUTO_TEST_SUITE_END()