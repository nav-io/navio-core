// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The Bls24 backend's fixed-base tables for the range-proof generators
// (Bls24Util::FixedBaseGiHi, used by the BP+ verifier) against the generic
// MSM over the same generators.

#include <blsct/arith/bls24/bls24.h>
#include <blsct/arith/elements.h>
#include <blsct/range_proof/generators.h>
#include <ctokens/tokenid.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <optional>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(bls24_fixed_base_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(gi_hi_tables_match_msm)
{
    using Point = Bls24::Point;
    using Scalar = Bls24::Scalar;
    range_proof::GeneratorsFactory<Bls24> gf;
    const auto gens = gf.GetInstance(TokenId{});
    for (size_t mn : {size_t{1}, size_t{2}, size_t{7}, size_t{64}, Bls24Util::FIXED_BASE_PREFIX}) {
        Elements<Scalar> gs, hs;
        for (size_t i = 0; i < mn; ++i) {
            gs.Add(i % 9 == 4 ? Scalar(0) : Scalar::Rand());
            hs.Add(i == 1 ? Scalar(-1) : Scalar::Rand());
        }
        const auto fixed = Bls24Util::FixedBaseGiHi(gens, gs, hs, mn);
        BOOST_REQUIRE(fixed.has_value());
        const auto gi = gens.GetGiSubset(mn), hi = gens.GetHiSubset(mn);
        std::vector<Point> pts;
        std::vector<Scalar> ks;
        for (size_t i = 0; i < mn; ++i) {
            pts.push_back(gi[i]);
            ks.push_back(gs[i]);
            pts.push_back(hi[i]);
            ks.push_back(hs[i]);
        }
        BOOST_CHECK(*fixed == Bls24Util::MSMVartime(pts.data(), ks.data(), pts.size()));
        BOOST_CHECK(*fixed == Bls24Util::MSM(pts.data(), ks.data(), pts.size()));
    }
    // beyond the tabled prefix the caller must take the generic MSM
    {
        const size_t mn = Bls24Util::FIXED_BASE_PREFIX + 1;
        Elements<Scalar> gs, hs;
        for (size_t i = 0; i < mn; ++i) {
            gs.Add(Scalar::Rand());
            hs.Add(Scalar::Rand());
        }
        BOOST_CHECK(!Bls24Util::FixedBaseGiHi(gens, gs, hs, mn).has_value());
    }
    // a different generator set is recognised and refused
    {
        Elements<Point> gi2, hi2;
        for (size_t i = 0; i < 4; ++i) {
            gi2.Add(Point::GetBasePoint() * Scalar(static_cast<int64_t>(i + 2)));
            hi2.Add(Point::GetBasePoint() * Scalar(static_cast<int64_t>(i + 9)));
        }
        const range_proof::Generators<Bls24> other(gens.G, gens.H, &gi2, &hi2);
        Elements<Scalar> gs, hs;
        for (size_t i = 0; i < 4; ++i) {
            gs.Add(Scalar::Rand());
            hs.Add(Scalar::Rand());
        }
        BOOST_CHECK(!Bls24Util::FixedBaseGiHi(other, gs, hs, 4).has_value());
    }
    // so is one that matches the tabled generators except at a later index
    // (not just at Gi[0] / Hi[0])
    for (const bool change_hi : {false, true}) {
        Elements<Point> gi2 = gens.GetGiSubset(8), hi2 = gens.GetHiSubset(8);
        (change_hi ? hi2 : gi2)[change_hi ? 5 : 2] = Point::GetBasePoint() * Scalar(7);
        const range_proof::Generators<Bls24> other(gens.G, gens.H, &gi2, &hi2);
        Elements<Scalar> gs, hs;
        for (size_t i = 0; i < 8; ++i) {
            gs.Add(Scalar::Rand());
            hs.Add(Scalar::Rand());
        }
        BOOST_CHECK(!Bls24Util::FixedBaseGiHi(other, gs, hs, 8).has_value());
        BOOST_CHECK(Bls24Util::FixedBaseGiHi(other, gs, hs, change_hi ? 5 : 2).has_value());
    }
}

BOOST_AUTO_TEST_SUITE_END()
