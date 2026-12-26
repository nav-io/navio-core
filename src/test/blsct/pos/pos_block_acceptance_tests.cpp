// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// How block acceptance treats a proof-of-stake block that fails. The block hash
// does not commit to posProof, so a failure in the proof must leave the hash
// unmarked, while a failure every body for the hash shares must mark it.
// blsct_pos_block_relay.py covers the same over RPC and P2P; the cases here need
// a block no staker produces, or a block stored without being connected.

#include <blsct/pos/pos.h>
#include <blsct/pos/proof_logic.h>
#include <blsct/set_mem_proof/set_mem_proof_limits.h>
#include <blsct/wallet/txfactory.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <node/miner.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <utility>
#include <vector>

namespace {

struct PosBlockSetup : public TestBLSCTChain100Setup {
    BlstScalar m_stake_value;
    BlstScalar m_stake_gamma;

    // These cases are about the proof itself, and some blocks here have no
    // proof at all, so keep the coinbase commitment to phi
    // (nPoSPhiCommitmentHeight) out of the way; pos_phi_commitment_tests and
    // blsct_pos_phi_commitment.py cover it.
    PosBlockSetup() : TestBLSCTChain100Setup(blsct::SubAddress(), ChainType::BLSCTREGTEST, {"-posphicommitheight=1000000"}) {}

    //! Put enough staked commitments in the UTXO set to prove membership over.
    void AddStake()
    {
        LOCK(::cs_main);
        for (size_t i = 0; i < SET_MEM_PROOF_MIN_SET_SIZE; ++i) {
            const auto out = blsct::CreateOutput(
                coinbaseDest.GetKeys(), 1000 * COIN, "stake", TokenId(), Scalar::Rand(),
                blsct::CreateTransactionType::STAKED_COMMITMENT, 999 * COIN);
            Coin coin;
            coin.nHeight = 1;
            coin.out = out.out;
            m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(
                COutPoint{Txid::FromUint256(InsecureRand256())}, std::move(coin), /*possible_overwrite=*/false);
            m_stake_value = out.value;
            m_stake_gamma = out.gamma;
        }
    }

    //! A proof-of-stake block on the tip, without its proof. A non-zero padding
    //! adds an unspendable coinbase output carrying that many bytes.
    CBlock BlockWithoutProof(size_t padding = 0)
    {
        Chainstate& chainstate = m_node.chainman->ActiveChainstate();
        const int height = WITH_LOCK(::cs_main, return chainstate.m_chain.Height()) + 1;
        const CAmount reward = GetBLSCTBlockReward(height, m_node.chainman->GetConsensus(), /*isPos=*/true);
        node::BlockAssembler::Options options;
        options.test_block_validity = false;
        CBlock block = node::BlockAssembler{chainstate, nullptr, options}
                           .CreateNewBLSCTBlock(coinbaseDest, reward, {}, /*fPos=*/true)
                           ->block;
        if (padding > 0) {
            CMutableTransaction coinbase{*block.vtx.at(0)};
            coinbase.vout.emplace_back(0, CScript() << OP_RETURN << std::vector<unsigned char>(padding));
            block.vtx.at(0) = MakeTransactionRef(coinbase);
        }
        node::RegenerateCommitments(block, *m_node.chainman);
        return block;
    }

    void Prove(CBlock& block)
    {
        LOCK(::cs_main);
        const CCoinsViewCache& view = m_node.chainman->ActiveChainstate().CoinsTip();
        const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
        const auto& params = m_node.chainman->GetConsensus();
        for (int grinds = 0;; ++grinds) {
            BOOST_REQUIRE_LT(grinds, 1000);
            block.posProof = blsct::ProofOfStakeLogic::Create(view, m_stake_value, m_stake_gamma, tip, block, params);
            if (blsct::ProofOfStakeLogic::Verify(view, tip, block, params)) break;
            ++block.nTime;
        }
        SetMockTime(block.nTime);
    }

    //! A proved block whose stripped serialization is exactly `size` bytes.
    CBlock ProvedBlockOfSize(size_t size)
    {
        // Large enough that the length prefixes keep their width while the
        // padding is adjusted to the target.
        size_t padding = size - 100'000;
        CBlock block = BlockWithoutProof(padding);
        Prove(block);
        padding += size - ::GetSerializeSize(TX_NO_WITNESS(block));
        block = BlockWithoutProof(padding);
        Prove(block);
        BOOST_REQUIRE_EQUAL(::GetSerializeSize(TX_NO_WITNESS(block)), size);
        return block;
    }

    //! Store a block the way a requested one is stored, without connecting it.
    bool Accept(const CBlock& block, BlockValidationState& state)
    {
        LOCK(::cs_main);
        return m_node.chainman->AcceptBlock(std::make_shared<const CBlock>(block), state, nullptr,
                                            /*fRequested=*/true, nullptr, nullptr, /*min_pow_checked=*/true);
    }

    uint32_t Status(const uint256& hash)
    {
        LOCK(::cs_main);
        const CBlockIndex* index = m_node.chainman->m_blockman.LookupBlockIndex(hash);
        BOOST_REQUIRE(index);
        return index->nStatus;
    }
};

//! A copy as a peer would deliver it: through the wire encoding, so that none of
//! the original's cached check results come with it.
CBlock Received(const CBlock& block)
{
    DataStream stream;
    stream << TX_WITH_WITNESS(block);
    CBlock copy;
    stream >> TX_WITH_WITNESS(copy);
    return copy;
}

//! Add rounds to the set membership proof, up to what its encoding allows.
CBlock WithInflatedProof(const CBlock& block)
{
    CBlock inflated = block;
    auto& proof = inflated.posProof.setMemProof;
    while (proof.Ls.Size() < SetProof::MAX_ROUNDS) {
        proof.Ls.Add(proof.phi);
        proof.Rs.Add(proof.phi);
    }
    return Received(inflated);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_block_acceptance_tests, PosBlockSetup)

BOOST_AUTO_TEST_CASE(proof_inflated_past_block_limits_is_a_damaged_copy)
{
    AddStake();
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());

    constexpr size_t MAX_STRIPPED_SIZE{MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR};
    CBlock probe = BlockWithoutProof();
    Prove(probe);
    const size_t added = ::GetSerializeSize(WithInflatedProof(probe).posProof) - ::GetSerializeSize(probe.posProof);
    BOOST_REQUIRE_GT(added, 0U);

    // The inflated copy lands either just past the stripped size limit, which
    // CheckBlock enforces, or exactly on it, where only the coinbase witness is
    // left to push the weight over in ContextualCheckBlock.
    const std::pair<size_t, std::string> cases[]{
        {MAX_STRIPPED_SIZE + 1, "bad-blk-length"},
        {MAX_STRIPPED_SIZE, "bad-blk-weight"},
    };
    for (const auto& [inflated_size, reason] : cases) {
        BOOST_TEST_CONTEXT(reason)
        {
            const CBlock real = ProvedBlockOfSize(inflated_size - added);
            const CBlock inflated = WithInflatedProof(real);
            BOOST_REQUIRE(inflated.GetHash() == real.GetHash());
            BOOST_REQUIRE_EQUAL(::GetSerializeSize(TX_NO_WITNESS(inflated)), inflated_size);

            BOOST_CHECK(IsBlockMutated(Received(inflated), /*check_witness_root=*/true));
            BOOST_CHECK(!IsBlockMutated(Received(real), /*check_witness_root=*/true));

            BlockValidationState state;
            BOOST_CHECK(!Accept(inflated, state));
            BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
            BOOST_CHECK_EQUAL(Status(real.GetHash()) & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA), 0U);

            BlockValidationState real_state;
            BOOST_CHECK(Accept(Received(real), real_state));
            BOOST_CHECK(Status(real.GetHash()) & BLOCK_HAVE_DATA);
        }
    }

    // A block that is too large without its proof is not excused by it.
    const CBlock too_large = ProvedBlockOfSize(MAX_STRIPPED_SIZE + ::GetSerializeSize(probe.posProof) + 1);
    BlockValidationState state;
    BOOST_CHECK(!CheckBlock(Received(too_large), state, m_node.chainman->GetConsensus()));
    BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-length");
}

BOOST_AUTO_TEST_CASE(altered_copy_of_a_stored_block_changes_nothing)
{
    AddStake();
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());

    CBlock real = BlockWithoutProof();
    Prove(real);
    CBlock altered = real;
    altered.posProof.rangeProof.delta_prime = altered.posProof.rangeProof.delta_prime + BlstScalar(1);
    altered = Received(altered);
    BOOST_REQUIRE(altered.GetHash() == real.GetHash());

    // Stored but not yet the tip, so the next ActivateBestChain connects it.
    BlockValidationState state;
    BOOST_REQUIRE(Accept(Received(real), state));
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()) == real.hashPrevBlock);

    bool new_block{true};
    BOOST_CHECK(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(altered),
                                                 /*force_processing=*/true, /*min_pow_checked=*/true, &new_block));
    BOOST_CHECK(!new_block);

    LOCK(::cs_main);
    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip->GetBlockHash() == real.GetHash());
    CBlock stored;
    BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlockFromDisk(stored, *tip));
    BOOST_CHECK(stored.posProof.rangeProof.delta_prime == real.posProof.rangeProof.delta_prime);
}

BOOST_AUTO_TEST_CASE(failure_shared_by_every_body_marks_the_hash)
{
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());

    const auto check_marked = [&](const CBlock& block) {
        BlockValidationState state;
        BOOST_CHECK(!Accept(block, state));
        BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blsct-pos-proof");
        BOOST_CHECK(Status(block.GetHash()) & BLOCK_FAILED_VALID);
        BOOST_CHECK(!(Status(block.GetHash()) & BLOCK_HAVE_DATA));
    };

    BOOST_TEST_CONTEXT("staked set too small")
    {
        check_marked(Received(BlockWithoutProof()));
    }

    BOOST_TEST_CONTEXT("proof version flag disagrees with the height")
    {
        AddStake();
        CBlock block = BlockWithoutProof();
        Prove(block);
        block.nVersion &= ~CBlockHeader::VERSION_BIT_BLSCT_PROOF_V2;
        check_marked(Received(block));
    }
}

// A min-value too large for a CAmount condemns the header only when the kernel
// hash it comes from ignores the proof. No chain run by these tests has such
// parameters together with a target that tight, so ask the check directly.
BOOST_AUTO_TEST_CASE(min_value_outcome_follows_what_the_kernel_hash_binds)
{
    AddStake();

    CBlockIndex prev;
    const uint256 prev_hash{InsecureRand256()};
    prev.phashBlock = &prev_hash;
    prev.nHeight = 1;
    prev.nBits = 0x01010000; // A target of one: min-value is the kernel hash.
    CBlock block;
    // The flag the height calls for, so that the version check passes and
    // only the min-value check can give BAD_BLOCK.
    block.nVersion = CBlockHeader::VERSION_BIT_BLSCT_PROOF_V2;
    block.nTime = 1700000000;

    LOCK(::cs_main);
    const CCoinsViewCache& view = m_node.chainman->ActiveChainstate().CoinsTip();
    const auto check = [&](const Consensus::Params& params) {
        BOOST_REQUIRE_EQUAL(blsct::GetNextTargetRequired(&prev, &block, params), prev.nBits);
        return blsct::ProofOfStakeLogic::Check(view, &prev, block, params);
    };

    Consensus::Params params = m_node.chainman->GetConsensus();
    BOOST_CHECK(check(params) == blsct::ProofOfStakeLogic::Outcome::BAD_PROOF);

    params.fPoPSHardened = false;
    BOOST_CHECK(check(params) == blsct::ProofOfStakeLogic::Outcome::BAD_BLOCK);

    params.fPoPSHardened = true;
    params.nPoPSKernelV2Height = prev.nHeight + 2;
    BOOST_CHECK(check(params) == blsct::ProofOfStakeLogic::Outcome::BAD_BLOCK);
}

BOOST_AUTO_TEST_SUITE_END()
