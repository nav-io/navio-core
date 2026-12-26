// Copyright (c) 2022 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <algorithm>
#include <blsct/arith/elements.h>
#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/arith/blst/blst_util.h>
#include <boost/test/unit_test.hpp>
#include <set>
#include <test/blsct/refusing_spawner.h>
#include <streams.h>

BOOST_FIXTURE_TEST_SUITE(blst_integration_tests, BasicTestingSetup)

// gg^z == gg^(ones * z)
BOOST_AUTO_TEST_CASE(test_gg_ones_times_z)
{
    auto z = BlstScalar::Rand(true);
    auto gg = Elements<BlstG1Point>(std::vector<BlstG1Point>{
        BlstG1Point::MapToPoint("g1"),
        BlstG1Point::MapToPoint("g2")});
    auto r1 = gg * z;

    BlstScalar one(1);
    auto ones = Elements<BlstScalar>::RepeatN(one, gg.Size());
    auto r2 = gg * (ones * z);

    BOOST_CHECK(r1 == r2);
}

BOOST_AUTO_TEST_CASE(test_offset_by_negation)
{
    {
        BlstScalar z(100);
        BlstScalar basis(12345);

        auto r1 = basis - z;
        auto r2 = basis + z.Negate();

        BOOST_CHECK(r1 == r2);
    }
    {
        BlstScalar z(100);
        BlstScalar basis(12345);
        auto g = BlstG1Point::MapToPoint("g");

        auto r1 = g * (basis - z);
        auto r2 = g * (basis + z.Negate());

        BOOST_CHECK(r1 == r2);
    }
}

// (66), (67) of the range proof excluding (h') part
BOOST_AUTO_TEST_CASE(test_range_proof_66_67_excl_h_prime)
{
    auto n = 2;
    BlstScalar one(1);
    auto ones = Elements<BlstScalar>::RepeatN(one, n);
    auto z = BlstScalar::Rand(true);

    auto alpha = BlstScalar::Rand(true);
    auto rho = BlstScalar::Rand(true);
    auto x = BlstScalar::Rand(true);
    auto mu = alpha + rho * x;

    auto gg = Elements<BlstG1Point>(std::vector<BlstG1Point>{
        BlstG1Point::MapToPoint("g1"),
        BlstG1Point::MapToPoint("g2")});
    auto h = BlstG1Point::MapToPoint("h");

    Elements<BlstScalar> al(std::vector<BlstScalar> {
        BlstScalar {1},
        BlstScalar {1}
    });
    auto sl = Elements<BlstScalar>::RandVec(n);
    auto ll = al - (ones * z) + (sl * x);

    auto hmu_ggl = (h * mu) + (gg * ll).Sum();

    auto A = h * alpha + (gg * al).Sum();
    auto S = h * rho + (gg * sl).Sum();
    auto P = A + (S * x) + (gg * z.Negate()).Sum();

    BOOST_CHECK(P == hmu_ggl);
}

BOOST_AUTO_TEST_CASE(test_rebasing_base_point)
{
    auto n = 2;

    BlstScalar one(1);
    auto one_n = Elements<BlstScalar>::RepeatN(one, n);
    BlstScalar two(n);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);

    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);
    auto hh = Elements<BlstG1Point>(std::vector<BlstG1Point> {
        BlstG1Point::MapToPoint("h1"),
        BlstG1Point::MapToPoint("h2")
    });
    {
        auto hhp = hh * y;
        auto lhs = hhp * two;
        auto rhs = hh * y * two;
        BOOST_CHECK(lhs == rhs);
    }
    {
        auto hhp = hh * y.Negate();
        auto lhs = hhp * two;
        auto rhs = hh * y.Negate() * two;
        BOOST_CHECK(lhs == rhs);
    }
    {
        auto hhp = Elements<BlstG1Point>(std::vector<BlstG1Point> {
            hh[0],
            hh[1] * y.Invert()
        });
        auto y_pows_inv = Elements<BlstScalar>::FirstNPow(y.Invert(), n);
        auto lhs = hhp * (y_n * z + two_n * z.Square());
        auto rhs = hh * (one_n * z + two_n * z.Square() * y_pows_inv);
        BOOST_CHECK(lhs == rhs);
    }
}

BOOST_AUTO_TEST_CASE(test_range_proof_66_67_only_h_prime)
{
    auto n = 2;

    BlstScalar two(2);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);
    BlstScalar one(1);
    auto one_n = Elements<BlstScalar>::RepeatN(one, n);

    auto x = BlstScalar::Rand(true);
    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);

    Elements<BlstScalar> ar(std::vector<BlstScalar>{
        BlstScalar{1},
        BlstScalar{1}});
    auto sr = Elements<BlstScalar>::RandVec(n);
    auto zs = one_n * z;
    auto hh = Elements<BlstG1Point>(std::vector<BlstG1Point>{
        BlstG1Point::MapToPoint("h1"),
        BlstG1Point::MapToPoint("h2")});
    auto a = hh * ar;
    auto s = hh * sr;

    auto hhp = hh * Elements<BlstScalar>::FirstNPow(y.Invert(), n);

    auto p = a + s * x + hhp * (y_n * z + two_n * z.Square());
    auto rr = y_n * (ar + zs + sr * x) + (two_n * z.Square());
    auto hhprr = hhp * rr;

    BOOST_CHECK(p == hhprr);
}

BOOST_AUTO_TEST_CASE(test_range_proof_65_h_part_only)
{
    auto gamma = BlstScalar::Rand();
    auto x = BlstScalar::Rand(true);
    auto tau1 = BlstScalar::Rand(true);
    auto tau2 = BlstScalar::Rand(true);

    // RHS
    auto h = BlstG1Point::MapToPoint("h");
    auto v = h * gamma;
    auto z = BlstScalar::Rand(true);
    auto t1 = h * tau1;
    auto t2 = h * tau2;
    auto rhs =  v * z.Square() + t1 * x + t2 * x.Square();

    // LHS
    auto tauX = tau2 * x.Square() + tau1 * x + z.Square() * gamma;
    auto lhs = h * tauX;

    BOOST_CHECK(lhs == rhs);
}

BOOST_AUTO_TEST_CASE(test_range_proof_65_g_part_only_excl_ts)
{
    auto n = 2;

    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);
    auto upsilon = 2;

    BlstScalar one(1);
    BlstScalar two(2);
    auto one_n = Elements<BlstScalar>::FirstNPow(one, n);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);

    Elements<BlstScalar> al(std::vector<BlstScalar>{
        BlstScalar{0},
        BlstScalar{1}});
    auto ar = al - one_n;
    auto sl = Elements<BlstScalar>::RandVec(n);
    auto sr = Elements<BlstScalar>::RandVec(n);

    auto l = al - one_n * z;  // (39)
    auto r = y_n * (ar + one_n * z) + two_n * z.Square(); // (39)
    auto t_hat = (l * r).Sum();

    auto l0 = al - one_n * z;
    auto r0 = y_n * (ar + one_n * z) + two_n * z.Square();
    auto lr_equiv = (l0 * r0).Sum();
    BOOST_CHECK(t_hat == lr_equiv);

    auto g = BlstG1Point::MapToPoint("g");

    auto v = g * upsilon;
    auto delta_yz =
        ((z - z.Square()) * (one_n * y_n).Sum())
        - (z.Cube() * (one_n * two_n).Sum());

    // LHS
    auto lhs = g * t_hat;

    // RHS
    auto rhs = v * z.Square() + g * delta_yz;

    BOOST_CHECK(lhs == rhs);
}

BOOST_AUTO_TEST_CASE(test_range_proof_65_g_part_ts_only)
{
    auto n = 2;

    auto x = BlstScalar::Rand(true);
    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);

    BlstScalar one(1);
    BlstScalar two(2);
    auto one_n = Elements<BlstScalar>::FirstNPow(one, n);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);

    Elements<BlstScalar> al(std::vector<BlstScalar> {
        BlstScalar {0},
        BlstScalar {1}
    });
    auto ar = al - one_n;
    auto sl = Elements<BlstScalar>::RandVec(n);
    auto sr = Elements<BlstScalar>::RandVec(n);

    const auto& l1 = sl;
    auto r0 = y_n * (ar + one_n * z) + two_n * z.Square();
    auto r1 = y_n * sr;

    auto t_hat = (l1 * r0).Sum() * x + (l1 * r1).Sum() * x.Square();

    // t(x) = <l0, r0> + <l1, r0> * x + <l1, r1> * x^2
    auto t1 = (l1 * r0).Sum();
    auto t2 = (l1 * r1).Sum();

    auto g = BlstG1Point::MapToPoint("g");

    auto cap_t1 = g * t1;
    auto cap_t2 = g * t2;

    // LHS
    auto lhs = g * t_hat;

    // RHS
    auto rhs = cap_t1 * x + cap_t2 * x.Square();

    BOOST_CHECK(lhs == rhs);
}

BOOST_AUTO_TEST_CASE(test_range_proof_65_g_part_only)
{
    auto n = 2;

    auto x = BlstScalar::Rand(true);
    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);
    auto upsilon = 2;

    BlstScalar one(1);
    BlstScalar two(2);
    auto one_n = Elements<BlstScalar>::FirstNPow(one, n);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);

    Elements<BlstScalar> al(std::vector<BlstScalar> {
        BlstScalar {0},
        BlstScalar {1}
    });
    auto ar = al - one_n;
    auto sl = Elements<BlstScalar>::RandVec(n);
    auto sr = Elements<BlstScalar>::RandVec(n);

    auto l0 = (al - one_n * z);
    const auto& l1 = sl;
    auto r0 = y_n * (ar + one_n * z) + two_n * z.Square();
    auto r1 = y_n * sr;

    // LHS

    // t_hat = <l,r> = t(x) = <l0, r0> + <l1, r0> * x + <l1, r1> * x^2
    auto t0 = (l0 * r0).Sum();
    auto t1 = (l1 * r0).Sum();
    auto t2 = (l1 * r1).Sum();
    auto t_hat = t0 + t1 * x + t2 * x.Square();

    auto g = BlstG1Point::MapToPoint("g");

    auto lhs = g * t_hat;

    // RHS
    auto cap_t1 = g * t1;
    auto cap_t2 = g * t2;

    auto v = g * upsilon;
    auto delta_yz =
        ((z - z.Square()) * (one_n * y_n).Sum())
        - (z.Cube() * (one_n * two_n).Sum());

    auto rhs = v * z.Square() + g * delta_yz + cap_t1 * x + cap_t2 * x.Square();

    BOOST_CHECK(lhs == rhs);
}

// Prover and verifier know:
// g, h, u, P
//
// For a given P, prover proves that it has vectors a, b s.t.
// P = g^a h^b u^<a,b>
// NOLINTNEXTLINE(misc-no-recursion)
bool InnerProductArgument(
    const size_t& n,
    const Elements<BlstG1Point>& gg, const Elements<BlstG1Point>& hh,
    const BlstG1Point& u, const BlstG1Point& p,
    const Elements<BlstScalar>& a, const Elements<BlstScalar>& b
)
{
    if (n == 1) {
        auto c = (a * b).Sum();
        return p == (gg * a).Sum() + (hh * b).Sum() + u * c;
    } else {
        auto np = n / 2;

        auto cl = (a.To(np) * b.From(np)).Sum();
        auto cr = (a.From(np) * b.To(np)).Sum();

        auto l = (gg.From(np) * a.To(np)).Sum() + (hh.To(np) * b.From(np)).Sum() + u * cl;
        auto r = (gg.To(np) * a.From(np)).Sum() + (hh.From(np) * b.To(np)).Sum() + u * cr;

        auto x = BlstScalar::Rand(true);

        auto ggp = (gg.To(np) * x.Invert()) + (gg.From(np) * x);
        auto hhp = (hh.To(np) * x) + (hh.From(np) * x.Invert());

        auto pp = l * x.Square() + p + (r * x.Square().Invert());

        auto ap = a.To(np) * x + a.From(np) * x.Invert();
        auto bp = b.To(np) * x.Invert() + b.From(np) * x;

        return InnerProductArgument(np, ggp, hhp, u, pp, ap, bp);
    }
}

BOOST_AUTO_TEST_CASE(test_inner_product_argument)
{
    auto n = 2;

    auto gg = Elements<BlstG1Point>(std::vector{
        BlstG1Point::MapToPoint("g1"),
        BlstG1Point::MapToPoint("g2")});
    auto hh = Elements<BlstG1Point>(std::vector{
        BlstG1Point::MapToPoint("h1"),
        BlstG1Point::MapToPoint("h2")});
    auto u = BlstG1Point::MapToPoint("u");

    // a, b are Scalar vectors
    Elements<BlstScalar> a(std::vector<BlstScalar> { BlstScalar {2}, BlstScalar {3} });
    Elements<BlstScalar> b(std::vector<BlstScalar> { BlstScalar {5}, BlstScalar {7} });

    auto p = (gg * a).Sum() + (hh * b).Sum() + u * (a * b).Sum();

    auto res = InnerProductArgument(
        n,
        gg, hh,
        u, p,
        a, b
    );
    BOOST_CHECK_EQUAL(res, true);
}

bool RangeProof(
    size_t n, BlstG1Point V, BlstScalar gamma,
    BlstG1Point g, BlstG1Point h,
    Elements<BlstG1Point> gg, Elements<BlstG1Point> hh,
    Elements<BlstScalar> al,
    bool use_inner_product_argument
)
{
    // On input upsilon and gamma, prover computes
    BlstScalar one(1);
    BlstScalar two(2);
    auto one_n = Elements<BlstScalar>::FirstNPow(one, n);
    auto two_n = Elements<BlstScalar>::FirstNPow(two, n);

    auto ar = al - one_n;
    auto alpha = BlstScalar::Rand();
    auto a = (h * alpha) + (gg * al).Sum() + (hh * ar).Sum();

    auto sl = Elements<BlstScalar>::RandVec(n);
    auto sr = Elements<BlstScalar>::RandVec(n);
    auto rho = BlstScalar::Rand();
    auto s = (h * rho) + (gg * sl).Sum() + (hh * sr).Sum();

    // Prover sends a,s to verifier

    // Verifier selects challenge points y,z and send to prover
    auto y = BlstScalar::Rand(true);
    auto z = BlstScalar::Rand(true);

    // Define vector polynomials l(x), r(x) and t(x)
    // t(x) = <l(x),r(x)> = <l0, r0> + (<l1, r0> + <l0, r1>) * x + <l1, r1> * x^2
    auto y_n = Elements<BlstScalar>::FirstNPow(y, n);
    auto l0 = al - one_n * z;
    const auto& l1 = sl;
    auto r0 = y_n * (ar + one_n * z) + two_n * z.Square();
    auto r1 = y_n * sr;

    auto t0 = (l0 * r0).Sum();
    auto t1 = (l1 * r0).Sum() + (l0 * r1).Sum();
    auto t2 = (l1 * r1).Sum();

    // Prover computes
    auto tau1 = BlstScalar::Rand(true);
    auto tau2 = BlstScalar::Rand(true);
    auto cap_t1 = g * t1 + h * tau1;
    auto cap_t2 = g * t2 + h * tau2;

    // Prover sends cap_t1,cal_t2 to verifier

    // Verifier select random challenge x and send to prover
    auto x = BlstScalar::Rand(true);

    // Prover computes

    // t_hat = <l,r> = t(x)
    auto t_hat = t0 + t1 * x + t2 * x.Square();
    auto tau_x = tau2 * x.Square() + tau1 * x + z.Square() * gamma;
    auto mu = alpha + rho * x;

    // Prover sends l,r,t_hat,tau_x,mu to verifier

    // (64)
    auto hhp = hh * Elements<BlstScalar>::FirstNPow(y.Invert(), n);

    // (65)
    auto delta_yz =
        ((z - z.Square()) * (one_n * y_n).Sum())
        - (z.Cube() * (one_n * two_n).Sum());

    auto lhs_65 = g * t_hat + h * tau_x;
    auto rhs_65 = V * z.Square() + g * delta_yz + cap_t1 * x + cap_t2 * x.Square();
    if (lhs_65 != rhs_65) return false;

    // (66), (67)
    auto l = (al - one_n * z) + sl * x;
    auto r = y_n * (ar + one_n * z + sr * x) + two_n * z.Square();

    auto p =
        a + (s * x) - (gg * (one_n * z)).Sum() + (hhp * (y_n * z + two_n * z.Square())).Sum();

    if (use_inner_product_argument) {
        auto u = BlstG1Point::Rand();
        auto pp = p + h * mu.Negate() + u * (l * r).Sum();
        return InnerProductArgument(n, gg, hhp, u, pp, l, r);
    } else {
        auto rhs_66_67 = h * mu + (gg * l).Sum() + (hhp * r).Sum();
        if (p != rhs_66_67) return false;

        // (68)
        auto rhs_68 = (l * r).Sum();

        return t_hat == rhs_68;
    }
}

BOOST_AUTO_TEST_CASE(test_range_proof)
{
    auto gamma = BlstScalar::Rand();
    Elements<BlstScalar> al(std::vector<BlstScalar> {
        BlstScalar {1},
        BlstScalar {0},
        BlstScalar {0},
        BlstScalar {1}
    });
    size_t n = al.Size();
    BlstScalar upsilon(9);

    auto g = BlstG1Point::MapToPoint("g");
    auto h = BlstG1Point::MapToPoint("h");

    auto gg = Elements<BlstG1Point>(std::vector<BlstG1Point> {
        BlstG1Point::MapToPoint("g1"),
        BlstG1Point::MapToPoint("g2"),
        BlstG1Point::MapToPoint("g3"),
        BlstG1Point::MapToPoint("g4")
    });
    auto hh = Elements<BlstG1Point>(std::vector<BlstG1Point> {
        BlstG1Point::MapToPoint("h1"),
        BlstG1Point::MapToPoint("h2"),
        BlstG1Point::MapToPoint("h3"),
        BlstG1Point::MapToPoint("h4")
    });

    auto v = h * gamma + g * upsilon;

    for (auto i = 0; i < 2; ++i) {
        auto testCaseBool = i != 0;
        auto res = RangeProof(
            n, v, gamma,
            g, h,
            gg, hh,
            al,
            testCaseBool
        );
        BOOST_CHECK(res == true);
    }
}

// BlstUtil::MSM only takes its tiled path (blst_p1s_tile_pippenger, one
// tile per window across threads) for threads > 1 and enough points; every
// other caller runs with the default of one thread. Check the tiled result
// against the single-call path and against a naive sum of scalar * point.
BOOST_AUTO_TEST_CASE(test_msm_tiled_matches_single_and_naive)
{
    // 32 is the smallest tiled size, 64 gives a window that divides the
    // scalar width (so the top tile holds only the carry), 33 and 200 do not.
    for (const size_t n : {32, 33, 64, 200}) {
        std::vector<BlstG1Point> pts;
        std::vector<BlstScalar> scalars;
        for (size_t i = 0; i < n; ++i) {
            pts.push_back(BlstG1Point::Rand());
            scalars.push_back(BlstScalar::Rand());
        }
        // Edge scalars: zero, one and the largest value (-1 mod r).
        scalars[0] = BlstScalar(0);
        scalars[1] = BlstScalar(1);
        scalars[2] = BlstScalar(1).Negate();

        BlstG1Point naive;
        for (size_t i = 0; i < n; ++i) {
            naive = naive + pts[i] * scalars[i];
        }

        const auto single = BlstUtil::MSM(pts.data(), scalars.data(), n, 1);
        BOOST_CHECK(single == naive);
        // 1000 exceeds the tile count, so MSM clamps it.
        for (const size_t threads : {2, 4, 1000}) {
            const auto tiled = BlstUtil::MSM(pts.data(), scalars.data(), n, threads);
            BOOST_CHECK_MESSAGE(tiled == naive, "n=" << n << " threads=" << threads);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_msm_tiled_survives_refused_spawns)
{
    constexpr size_t n{64};
    constexpr size_t threads{4};
    std::vector<BlstG1Point> pts;
    std::vector<BlstScalar> scalars;
    for (size_t i = 0; i < n; ++i) {
        pts.push_back(BlstG1Point::Rand());
        scalars.push_back(BlstScalar::Rand());
    }
    const auto single = BlstUtil::MSM(pts.data(), scalars.data(), n, 1);
    for (const size_t allowed : {0, 2}) {
        size_t attempts{0};
        const auto tiled = BlstUtil::MSM(pts.data(), scalars.data(), n, threads, RefusingSpawner(allowed, attempts));
        BOOST_CHECK(tiled == single);
        BOOST_CHECK_EQUAL(attempts, allowed + 1);
    }
}

// MSMConstTime must agree exactly with the Pippenger MSM and with a naive sum
// of scalar * point, including on the inputs a fixed-window evaluation treats
// specially: zero scalars, points at infinity, repeated and opposite points
// (which make the running sum hit doubling and cancellation), digit
// boundaries, and the largest scalar (-1 mod r, whose bit 254 feeds the extra
// top digit).
BOOST_AUTO_TEST_CASE(test_msm_const_time_matches_vartime)
{
    // Scalars around the 5-bit digit boundaries and at the top of the range.
    std::vector<BlstScalar> edge;
    for (const int64_t v : {0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 1023}) {
        edge.emplace_back(v);
    }
    for (const uint32_t shift : {4, 5, 9, 10, 64, 249, 250, 253, 254}) {
        edge.push_back(BlstScalar(1) << shift);
        edge.push_back((BlstScalar(1) << shift) - BlstScalar(1));
    }
    edge.push_back(BlstScalar(1).Negate());
    edge.push_back(BlstScalar(16).Negate());

    for (const size_t n : {0, 1, 2, 3, 15, 16, 17, 33, 64, 200}) {
        std::vector<BlstG1Point> pts;
        std::vector<BlstScalar> scalars;
        pts.reserve(n);
        scalars.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            pts.push_back(BlstG1Point::Rand());
            scalars.push_back(i < edge.size() && n > 3 ? edge[i] : BlstScalar::Rand());
        }
        if (n >= 3) {
            pts[1] = BlstG1Point();  // point at infinity
            pts[2] = pts[0];         // repeated point
        }
        if (n >= 5) pts[4] = BlstG1Point() - pts[3]; // opposite points
        if (n == 1) scalars[0] = BlstScalar(0);

        BlstG1Point naive;
        for (size_t i = 0; i < n; ++i) {
            naive = naive + pts[i] * scalars[i];
        }
        const auto vartime = BlstUtil::MSM(pts.data(), scalars.data(), n, 1);
        BOOST_CHECK(vartime == naive);
        for (const size_t threads : {1, 2, 4, 1000}) {
            const auto ct = BlstUtil::MSMConstTime(pts.data(), scalars.data(), n, threads);
            BOOST_CHECK_MESSAGE(ct == naive, "n=" << n << " threads=" << threads);
        }
    }

    // All scalars zero, and all points at infinity: both give the identity.
    {
        constexpr size_t n{20};
        std::vector<BlstG1Point> pts, inf(n);
        std::vector<BlstScalar> zeros(n), scalars;
        pts.reserve(n);
        scalars.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            pts.push_back(BlstG1Point::Rand());
            scalars.push_back(BlstScalar::Rand());
        }
        BOOST_CHECK(BlstUtil::MSMConstTime(pts.data(), zeros.data(), n, 1).IsZero());
        BOOST_CHECK(BlstUtil::MSMConstTime(inf.data(), scalars.data(), n, 1).IsZero());
    }

    // P * k + P * (r - k) cancels to the identity mid-sum.
    {
        const auto p = BlstG1Point::Rand();
        const auto k = BlstScalar::Rand();
        const std::vector<BlstG1Point> pts{p, p};
        const std::vector<BlstScalar> scalars{k, k.Negate()};
        BOOST_CHECK(BlstUtil::MSMConstTime(pts.data(), scalars.data(), 2, 1).IsZero());
    }
}

BOOST_AUTO_TEST_CASE(test_msm_const_time_survives_refused_spawns)
{
    constexpr size_t n{64};
    constexpr size_t threads{4};
    std::vector<BlstG1Point> pts;
    std::vector<BlstScalar> scalars;
    pts.reserve(n);
    scalars.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        pts.push_back(BlstG1Point::Rand());
        scalars.push_back(BlstScalar::Rand());
    }
    const auto single = BlstUtil::MSM(pts.data(), scalars.data(), n, 1);
    for (const size_t allowed : {0, 2}) {
        size_t attempts{0};
        const auto ct = BlstUtil::MSMConstTime(pts.data(), scalars.data(), n, threads, RefusingSpawner(allowed, attempts));
        BOOST_CHECK(ct == single);
        BOOST_CHECK_EQUAL(attempts, allowed + 1);
    }
}

BOOST_AUTO_TEST_SUITE_END()
