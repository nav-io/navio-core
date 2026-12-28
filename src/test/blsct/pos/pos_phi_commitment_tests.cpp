// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the coinbase commitment to the PoS proof's phi
// (Consensus::Params::nPoSPhiCommitmentHeight). The validation-level
// classification (BLOCK_MUTATED vs BLOCK_CONSENSUS) and the staker are covered
// by test/functional/blsct_pos_phi_commitment.py.

#include <blsct/arith/blst/blst_init.h>
#include <blsct/pos/helpers.h>
#include <blsct/pos/pos.h>
#include <blsct/pos/proof.h>
#include <blsct/pos/proof_logic.h>
#include <blsct/private_key.h>
#include <blsct/wallet/txfactory_global.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/params.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
struct PhiCommitmentSetup : public BasicTestingSetup {
    volatile BlstInit for_side_effect_only;
    PhiCommitmentSetup() : BasicTestingSetup(ChainType::BLSCTREGTEST) {}
};

blsct::DoublePublicKey RandomDestination()
{
    return blsct::DoublePublicKey(blsct::PrivateKey(Scalar::Rand()).GetPublicKey(),
                                  blsct::PrivateKey(Scalar::Rand()).GetPublicKey());
}

CMutableTransaction DummyCoinbase()
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vout.resize(1);
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

BlstG1Point RandomPoint()
{
    return BlstG1Point::Rand();
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_phi_commitment_tests, PhiCommitmentSetup)

BOOST_AUTO_TEST_CASE(commitment_script_format)
{
    const BlstG1Point phi = RandomPoint();
    const CScript script = blsct::PosPhiCommitmentScript(phi);
    BOOST_CHECK_EQUAL(script.size(), blsct::POS_PHI_COMMITMENT_SCRIPT_SIZE);
    BOOST_CHECK(script[0] == OP_RETURN);
    BOOST_CHECK_EQUAL(script[1], 0x24);
    BOOST_CHECK(std::equal(blsct::POS_PHI_COMMITMENT_HEADER.begin(), blsct::POS_PHI_COMMITMENT_HEADER.end(), script.begin() + 2));
    const uint256 hash = blsct::PosPhiCommitmentHash(phi);
    BOOST_CHECK(std::equal(hash.begin(), hash.end(), script.begin() + 6));
    BOOST_CHECK(script.IsUnspendable());
    BOOST_CHECK(blsct::IsPosPhiCommitmentScript(script));

    // A different phi gives a different commitment.
    BOOST_CHECK(blsct::PosPhiCommitmentScript(RandomPoint()) != script);

    // Wrong tag, wrong push length, wrong size, or no OP_RETURN: not a commitment.
    CScript bad_tag = script;
    bad_tag[2] ^= 0x01;
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(bad_tag));
    CScript bad_push = script;
    bad_push[1] = 0x23;
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(bad_push));
    CScript longer = script;
    longer.push_back(0x00);
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(longer));
    CScript shorter(script.begin(), script.end() - 1);
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(shorter));
    CScript no_return = script;
    no_return[0] = OP_NOP;
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(no_return));
    // The witness commitment uses another tag.
    std::vector<unsigned char> witness{0xaa, 0x21, 0xa9, 0xed};
    witness.resize(36);
    BOOST_CHECK(!blsct::IsPosPhiCommitmentScript(CScript() << OP_RETURN << witness));
}

BOOST_AUTO_TEST_CASE(check_commitment_outcomes)
{
    const BlstG1Point phi = RandomPoint();
    const BlstG1Point other = RandomPoint();

    CMutableTransaction coinbase = DummyCoinbase();
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{coinbase}, phi) == blsct::PosPhiCommitmentResult::MISSING);

    blsct::AddPosPhiCommitment(coinbase, phi);
    BOOST_CHECK_EQUAL(coinbase.vout.back().nValue, 0);
    BOOST_CHECK(coinbase.vout.back().predicate.empty());
    BOOST_CHECK(!coinbase.vout.back().HasBLSCTKeys());
    BOOST_CHECK(!coinbase.vout.back().HasBLSCTRangeProof());
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{coinbase}, phi) == blsct::PosPhiCommitmentResult::OK);
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{coinbase}, other) == blsct::PosPhiCommitmentResult::MISMATCH);

    // Position in the coinbase does not matter.
    CMutableTransaction first = DummyCoinbase();
    blsct::AddPosPhiCommitment(first, phi);
    std::swap(first.vout.front(), first.vout.back());
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{first}, phi) == blsct::PosPhiCommitmentResult::OK);

    // Two commitments, whether to the same phi or not, are rejected.
    CMutableTransaction twice = coinbase;
    blsct::AddPosPhiCommitment(twice, phi);
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{twice}, phi) == blsct::PosPhiCommitmentResult::MULTIPLE);
    CMutableTransaction both = coinbase;
    blsct::AddPosPhiCommitment(both, other);
    BOOST_CHECK(blsct::CheckPosPhiCommitment(CTransaction{both}, phi) == blsct::PosPhiCommitmentResult::MULTIPLE);
}

BOOST_AUTO_TEST_CASE(commitment_required_by_height)
{
    Consensus::Params params = Params().GetConsensus();
    CBlockIndex prev;
    const uint256 hash{InsecureRand256()};
    prev.phashBlock = &hash;

    // blsctregtest: active from genesis.
    BOOST_CHECK_EQUAL(params.nPoSPhiCommitmentHeight, 0);
    prev.nHeight = 0;
    BOOST_CHECK(blsct::PosPhiCommitmentRequired(&prev, params));

    params.nPoSPhiCommitmentHeight = 100;
    params.nPoPSKernelV2Height = 0;
    prev.nHeight = 98; // next block at 99
    BOOST_CHECK(!blsct::PosPhiCommitmentRequired(&prev, params));
    prev.nHeight = 99; // next block at 100
    BOOST_CHECK(blsct::PosPhiCommitmentRequired(&prev, params));

    // Never before the V2 kernel: before it, phi depends on the block's
    // transactions, so the coinbase cannot commit to it.
    params.nPoSPhiCommitmentHeight = 0;
    params.nPoPSKernelV2Height = 200;
    prev.nHeight = 198;
    BOOST_CHECK(!blsct::PosPhiCommitmentRequired(&prev, params));
    prev.nHeight = 199;
    BOOST_CHECK(blsct::PosPhiCommitmentRequired(&prev, params));

    // Dormant.
    params.nPoSPhiCommitmentHeight = std::numeric_limits<int>::max();
    params.nPoPSKernelV2Height = 0;
    prev.nHeight = std::numeric_limits<int>::max() - 2;
    BOOST_CHECK(!blsct::PosPhiCommitmentRequired(&prev, params));
}

BOOST_AUTO_TEST_CASE(activation_heights_per_network)
{
    // Mainnet flag day, approximately 2027-01-15.
    BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus().nPoSPhiCommitmentHeight, 132300);
    // Still dormant on testnet and signet.
    for (const auto chain : {ChainType::TESTNET, ChainType::SIGNET}) {
        BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, chain)->GetConsensus().nPoSPhiCommitmentHeight, std::numeric_limits<int>::max());
    }
    // Inert on regtest, where fBLSCT is false.
    BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().nPoSPhiCommitmentHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, ChainType::BLSCTREGTEST)->GetConsensus().nPoSPhiCommitmentHeight, 0);
}

BOOST_AUTO_TEST_CASE(posphicommitheight_is_parsed_strictly)
{
    const auto params_with = [](const char* arg) {
        ArgsManager args;
        args.AddArg("-posphicommitheight=<n>", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
        const char* argv[] = {"test", arg};
        std::string error;
        BOOST_REQUIRE(args.ParseParameters(2, argv, error));
        return CreateChainParams(args, ChainType::BLSCTREGTEST);
    };
    BOOST_CHECK_EQUAL(params_with("-posphicommitheight=0")->GetConsensus().nPoSPhiCommitmentHeight, 0);
    BOOST_CHECK_EQUAL(params_with("-posphicommitheight=150")->GetConsensus().nPoSPhiCommitmentHeight, 150);
    for (const char* bad : {"-posphicommitheight=abc", "-posphicommitheight=", "-posphicommitheight=-1",
                            "-posphicommitheight=1x", "-posphicommitheight=4294967296", "-noposphicommitheight"}) {
        BOOST_CHECK_THROW(params_with(bad), std::runtime_error);
    }
}

// The phi a staker computes before building the proof is the phi in the
// proof, so a proof built after committing to it matches the commitment; a
// proof built from another staked commitment does not.
BOOST_AUTO_TEST_CASE(commitment_binds_proof_to_block_hash)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_phi_commitment", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache view{&base, /*deterministic=*/true};

    const auto dest = RandomDestination();
    auto out_a = blsct::CreateOutput(dest, 1000 * COIN, "a", TokenId(), Scalar::Rand(),
                                     blsct::CreateTransactionType::STAKED_COMMITMENT, 999 * COIN);
    auto out_b = blsct::CreateOutput(dest, 1000 * COIN, "b", TokenId(), Scalar::Rand(),
                                     blsct::CreateTransactionType::STAKED_COMMITMENT, 999 * COIN);
    Coin coin_a;
    coin_a.nHeight = 1;
    coin_a.out = out_a.out;
    Coin coin_b;
    coin_b.nHeight = 1;
    coin_b.out = out_b.out;
    view.AddCoin(COutPoint{Txid::FromUint256(InsecureRand256())}, std::move(coin_a), true);
    view.AddCoin(COutPoint{Txid::FromUint256(InsecureRand256())}, std::move(coin_b), true);

    CBlockIndex prev;
    const uint256 prev_hash{InsecureRand256()};
    prev.phashBlock = &prev_hash;
    prev.nHeight = 1;
    prev.nBits = 0x207fffff;
    prev.nTime = 1700000000;
    prev.nStakeModifier = 0xdeadbeefULL;

    const auto& params = Params().GetConsensus();
    BOOST_REQUIRE(blsct::PosPhiCommitmentRequired(&prev, params));

    const auto eta_phi = blsct::CalculateSetMemProofGeneratorSeedV2(&prev);
    const BlstG1Point phi_a = blsct::ProofOfStake::CalculatePhi(out_a.value, out_a.gamma, eta_phi);
    const BlstG1Point phi_b = blsct::ProofOfStake::CalculatePhi(out_b.value, out_b.gamma, eta_phi);
    BOOST_CHECK(!(phi_a == phi_b));

    CBlock block;
    block.nVersion |= CBlockHeader::VERSION_BIT_POS;
    if (prev.nHeight + 1 >= params.nBLSCTProofV2Height) block.nVersion |= CBlockHeader::VERSION_BIT_BLSCT_PROOF_V2;
    block.hashPrevBlock = prev_hash;
    block.nTime = prev.nTime + 1;
    block.nBits = 0x207fffff;
    CMutableTransaction coinbase = DummyCoinbase();
    blsct::AddPosPhiCommitment(coinbase, phi_a);
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));

    // Find a block time at which both proofs verify.
    bool found = false;
    CBlock copy_a, copy_b;
    for (int i = 0; i < 1000 && !found; ++i, block.nTime += 1) {
        copy_a = block;
        copy_a.posProof = blsct::ProofOfStakeLogic::Create(view, out_a.value, out_a.gamma, &prev, copy_a, params);
        copy_b = block;
        copy_b.posProof = blsct::ProofOfStakeLogic::Create(view, out_b.value, out_b.gamma, &prev, copy_b, params);
        found = blsct::ProofOfStakeLogic::Verify(view, &prev, copy_a, params) &&
                blsct::ProofOfStakeLogic::Verify(view, &prev, copy_b, params);
    }
    BOOST_REQUIRE(found);

    // The phi computed before the proof is the phi in the proof.
    BOOST_CHECK(copy_a.posProof.setMemProof.phi == phi_a);
    BOOST_CHECK(copy_b.posProof.setMemProof.phi == phi_b);

    BOOST_CHECK_EQUAL(copy_a.GetHash(), copy_b.GetHash());
    BOOST_CHECK(blsct::CheckPosPhiCommitment(*copy_a.vtx[0], copy_a.posProof.setMemProof.phi) == blsct::PosPhiCommitmentResult::OK);
    BOOST_CHECK(blsct::CheckPosPhiCommitment(*copy_b.vtx[0], copy_b.posProof.setMemProof.phi) == blsct::PosPhiCommitmentResult::MISMATCH);
}

BOOST_AUTO_TEST_SUITE_END()
