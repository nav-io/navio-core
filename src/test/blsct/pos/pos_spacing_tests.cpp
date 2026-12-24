// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/pos/pos.h>
#include <chain.h>
#include <primitives/block.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pos_spacing_tests, BasicTestingSetup)

namespace {
struct Block {
    bool pos;
    uint32_t time;
};

//! Linked block indexes, oldest first.
struct Chain {
    std::vector<CBlockIndex> indexes;

    explicit Chain(const std::vector<Block>& blocks) : indexes(blocks.size())
    {
        for (size_t i = 0; i < blocks.size(); ++i) {
            indexes[i].nVersion = blocks[i].pos ? CBlockHeader::VERSION_BIT_POS : 0;
            indexes[i].nTime = blocks[i].time;
            indexes[i].pprev = i > 0 ? &indexes[i - 1] : nullptr;
        }
    }

    std::optional<blsct::PosSpacing> Spacing(int window) const
    {
        return blsct::GetAveragePosSpacing(&indexes.back(), window);
    }
};

void CheckSpacing(const std::optional<blsct::PosSpacing>& spacing, double average, int gaps)
{
    BOOST_REQUIRE(spacing.has_value());
    BOOST_CHECK_EQUAL(spacing->average, average);
    BOOST_CHECK_EQUAL(spacing->gaps, gaps);
}
} // namespace

BOOST_AUTO_TEST_CASE(null_tip)
{
    BOOST_CHECK(!blsct::GetAveragePosSpacing(nullptr, 10));
}

BOOST_AUTO_TEST_CASE(no_proof_of_stake_block)
{
    const Chain chain{{{false, 100}, {false, 200}, {false, 300}}};
    BOOST_CHECK(!chain.Spacing(10));
}

BOOST_AUTO_TEST_CASE(one_proof_of_stake_block)
{
    const Chain chain{{{false, 100}, {true, 200}, {false, 300}}};
    BOOST_CHECK(!chain.Spacing(10));
}

BOOST_AUTO_TEST_CASE(two_proof_of_stake_blocks)
{
    const Chain chain{{{true, 100}, {true, 160}}};
    CheckSpacing(chain.Spacing(10), 60, 1);
}

BOOST_AUTO_TEST_CASE(proof_of_work_blocks_are_skipped)
{
    const Chain chain{{{false, 10}, {true, 1000}, {false, 1010}, {true, 1100}, {false, 1110}, {false, 1120}, {true, 1300}, {false, 5000}}};
    CheckSpacing(chain.Spacing(10), 150, 2);
}

BOOST_AUTO_TEST_CASE(more_blocks_than_the_window)
{
    const Chain chain{{{true, 0}, {true, 1000}, {true, 1010}, {true, 1020}, {true, 1030}}};
    CheckSpacing(chain.Spacing(3), 10, 3);
}

BOOST_AUTO_TEST_CASE(as_many_blocks_as_the_window)
{
    const Chain chain{{{true, 0}, {true, 10}, {true, 40}}};
    CheckSpacing(chain.Spacing(3), 20, 2);
}

BOOST_AUTO_TEST_CASE(as_many_gaps_as_the_window)
{
    const Chain chain{{{true, 0}, {true, 10}, {true, 30}, {true, 90}}};
    CheckSpacing(chain.Spacing(3), 30, 3);
}

BOOST_AUTO_TEST_CASE(newest_block_older_than_the_oldest)
{
    const Chain chain{{{true, 500}, {true, 400}}};
    CheckSpacing(chain.Spacing(10), 0, 1);
}

BOOST_AUTO_TEST_CASE(scan_is_bounded)
{
    // Window 2 bounds the walk to 20 blocks; a PoS block buried deeper than
    // that behind PoW blocks is not reached.
    std::vector<Block> blocks;
    blocks.reserve(25);
    blocks.push_back({true, 100});
    for (int i = 0; i < 22; ++i) {
        blocks.push_back({false, static_cast<uint32_t>(200 + i * 10)});
    }
    blocks.push_back({true, 1000});
    const Chain chain{blocks};
    BOOST_CHECK(!chain.Spacing(2));
    CheckSpacing(chain.Spacing(3), 900, 1);
}

BOOST_AUTO_TEST_SUITE_END()
