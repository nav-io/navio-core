// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/validation.h>
#include <primitives/block.h>
#include <script/script.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(finality_checkpoint_tests, BasicTestingSetup)

// Pins the mainnet finality checkpoints and minimum chain work baked into this release, so an accidental edit shows up as a test
// failure instead of a node that rejects the real chain.
BOOST_AUTO_TEST_CASE(mainnet_values_are_pinned)
{
    const auto params{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const auto& consensus{params->GetConsensus()};

    const std::vector<std::pair<int, const char*>> expected{
        {10000, "9a1abe99eb65ee7e07d03bbe179ec4e1914de7684d468c40ac3de828dce3e307"},
        {20000, "0ba463eb47a8052ee03bd66dc302ea2f190bf645836d9e9efec268d5357274a9"},
        {30000, "fa8af674a2b1c80f7175c677d30c146c5c951ad097ef2311e62db4126e3cc849"},
        {40000, "f47a25dba83449f1f604857dc0f5128d074e7fe0ad484f009d58035a82a21659"},
        {50000, "3972dbde74a768ac53283d0b5ee0215df79ad5803ced9f4fdc982db07b2a9ad0"},
        {60000, "50b9d443a59429815260dcdba61153dc8426b0916f309548e5ac869038b14647"},
        {70000, "ca2cb282a74165e943df1d48091edd7375ff5703e72ac834dd4b3f79a65e0676"},
        {80000, "f9b4f812397bdd31e303f7de45f29377c60c2f672be91ffd1efd67371475305e"},
        {90000, "06ee50e62473913bf76e35530076dc03317edb778cbf08da3786876b85bd6b17"},
        {100000, "04a66c3e530eacb99767e840e31823f12d404a9f3f12c76dc537204ed5154cba"},
        {110000, "5d410dff3a934964c4a6909ddda7c77352556d449071cbc394c214a2d38e49b2"},
        {116000, "aa10edda9d226e52c1e537eb8e9ced306cb65b66e3835686996d8551d0be43b4"},
        {120214, "0b137300db2420127ff040b6bc6ce05b4be1a4d8bd40fe81a8651929529d067f"},
    };
    BOOST_CHECK_EQUAL(consensus.finalityCheckpoints.size(), expected.size());
    for (const auto& [height, hash] : expected) {
        const auto it{consensus.finalityCheckpoints.find(height)};
        BOOST_REQUIRE_MESSAGE(it != consensus.finalityCheckpoints.end(), "missing checkpoint at " << height);
        BOOST_CHECK_EQUAL(it->second.GetHex(), hash);
    }

    // No default assumed-valid block: PoS proofs are checked for every block.
    // The minimum chain work is the highest checkpoint's chainwork.
    BOOST_CHECK(consensus.defaultAssumeValid.IsNull());
    BOOST_CHECK_EQUAL(consensus.nMinimumChainWork.GetHex(), "000000000000000000000000000000000000000000000011ee9c7e639649367f");
}

BOOST_AUTO_TEST_CASE(other_networks_have_no_checkpoints)
{
    for (const auto chain : {ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST, ChainType::BLSCTREGTEST}) {
        BOOST_CHECK(CreateChainParams(*m_node.args, chain)->GetConsensus().finalityCheckpoints.empty());
    }
}

// A header at a checkpointed height is refused unless its hash is the
// checkpoint's, whatever the work behind it. Regtest has no checkpoints, so
// the test pins one at the next height for the duration of the case.
BOOST_FIXTURE_TEST_CASE(mismatching_header_is_refused, TestChain100Setup)
{
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    auto& checkpoints{const_cast<Consensus::Params&>(chainman.GetConsensus()).finalityCheckpoints};
    struct Restore {
        std::map<int, uint256>& m;
        ~Restore() { m.clear(); }
    } restore{checkpoints};

    const CBlock block{CreateBlock({}, CScript{} << OP_TRUE, chainman.ActiveChainstate())};
    const int height{WITH_LOCK(cs_main, return chainman.ActiveHeight()) + 1};

    checkpoints[height] = uint256::ONE;
    BlockValidationState state;
    BOOST_CHECK(!chainman.ProcessNewBlockHeaders({block.GetBlockHeader()}, /*min_pow_checked=*/true, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "finality-checkpoint-mismatch");

    checkpoints[height] = block.GetHash();
    BlockValidationState accepted;
    BOOST_CHECK(chainman.ProcessNewBlockHeaders({block.GetBlockHeader()}, /*min_pow_checked=*/true, accepted));
    BOOST_CHECK(accepted.IsValid());
}

BOOST_AUTO_TEST_SUITE_END()
