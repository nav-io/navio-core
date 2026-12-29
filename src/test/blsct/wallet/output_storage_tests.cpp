// Copyright (c) 2024 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/private_key.h>
#include <blsct/tokens/predicate_parser.h>
#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/rpc.h>
#include <blsct/wallet/verification.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/mempool_removal_reason.h>
#include <key_io.h>
#include <logging.h>
#include <rpc/util.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txdb.h>
#include <txmempool.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <algorithm>

#include <boost/test/unit_test.hpp>

using namespace wallet;

BOOST_AUTO_TEST_SUITE(blsct_output_storage_tests)

BOOST_FIXTURE_TEST_CASE(output_storage_basic, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // Create a BLSCT output
    auto outResult = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    CTxOut txout = outResult.out;

    // Verify output has range proof before adding
    BOOST_CHECK(txout.HasBLSCTRangeProof());
    BOOST_CHECK(txout.HasBLSCTKeys());
    bool isStakedCommitmentBefore = txout.IsStakedCommitment();

    // Save original output hash
    uint256 originalHash = txout.GetHash();

    // Add output to wallet via the public AddToWallet(COutPoint...) method
    COutPoint outpoint(originalHash);
    auto outRef = std::make_shared<const CTxOut>(txout);
    auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, true);

    BOOST_CHECK(result != nullptr);

    // Find the output in mapOutputs
    BOOST_CHECK(wallet->mapOutputs.contains(outpoint));

    const CWalletOutput& wout = wallet->mapOutputs.at(outpoint);

    // Verify flags are set correctly
    BOOST_CHECK_EQUAL(wout.fBLSCTOutput, true);
    BOOST_CHECK_EQUAL(wout.fStakedCommitment, isStakedCommitmentBefore);

    // Verify range proof is stripped (non-staked output)
    BOOST_CHECK(!wout.out->HasBLSCTRangeProof());

    // Verify BLSCT keys are preserved
    BOOST_CHECK(wout.out->HasBLSCTKeys());

    // Verify the original output hash is preserved
    BOOST_CHECK(wout.outputHash == originalHash);
    BOOST_CHECK(wout.GetOutputHash() == originalHash);

    // Verify recovery data
    BOOST_CHECK(wout.blsctRecoveryData.amount == 1000 * COIN);
}

BOOST_FIXTURE_TEST_CASE(output_storage_serialization_roundtrip, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    auto outResult = blsct::CreateOutput(recvAddress, 500 * COIN, "roundtrip");
    CTxOut txout = outResult.out;
    uint256 originalHash = txout.GetHash();

    // Create a CWalletOutput, set fields, and serialize/deserialize
    auto outRef = std::make_shared<const CTxOut>(txout);
    CWalletOutput wout(outRef, TxStateConfirmed{InsecureRand256(), 1, 0});
    wout.fBLSCTOutput = true;
    wout.fStakedCommitment = false;
    wout.fCoinbase = true;
    wout.outputHash = originalHash;
    wout.blsctRecoveryData.amount = 500 * COIN;

    // Serialize
    DataStream ss{};
    ss << wout;

    // Deserialize
    CWalletOutput wout2(std::make_shared<const CTxOut>(), TxStateInactive{});
    ss >> wout2;

    // Verify all fields survived the round-trip
    BOOST_CHECK_EQUAL(wout2.fBLSCTOutput, true);
    BOOST_CHECK_EQUAL(wout2.fStakedCommitment, false);
    BOOST_CHECK_EQUAL(wout2.fCoinbase, true);
    BOOST_CHECK(wout2.outputHash == originalHash);
    BOOST_CHECK(wout2.blsctRecoveryData.amount == 500 * COIN);
}

BOOST_FIXTURE_TEST_CASE(output_storage_transparent_output, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);

    // Create a transparent (non-BLSCT) output
    CTxOut txout(100 * COIN, CScript() << OP_TRUE);

    auto outRef = std::make_shared<const CTxOut>(txout);
    COutPoint outpoint(txout.GetHash());

    // Add transparent output
    auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);

    BOOST_CHECK(result != nullptr);
    BOOST_CHECK_EQUAL(result->fBLSCTOutput, false);
    BOOST_CHECK_EQUAL(result->fStakedCommitment, false);
    BOOST_CHECK(result->blsctRecoveryData.amount == 100 * COIN);
}

BOOST_FIXTURE_TEST_CASE(output_storage_keeps_range_proof_without_recovery_data, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    auto source_wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    source_wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK2(wallet->cs_wallet, source_wallet->cs_wallet);
    auto source_blsct_km = source_wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(source_blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recv_address = std::get<blsct::DoublePublicKey>(source_blsct_km->GetNewDestination(0).value());
    auto out_result = blsct::CreateOutput(recv_address, 42 * COIN, "watch-only");
    CTxOut txout = out_result.out;
    uint256 original_hash = txout.GetHash();

    COutPoint outpoint(original_hash);
    auto out_ref = std::make_shared<const CTxOut>(txout);
    auto* result = wallet->AddToWallet(outpoint, out_ref, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);

    BOOST_CHECK(result != nullptr);
    BOOST_CHECK(result->fBLSCTOutput);
    BOOST_CHECK(result->out->HasBLSCTRangeProof());
    BOOST_CHECK(result->out->GetHash() == original_hash);
    BOOST_CHECK(result->GetOutputHash() == original_hash);
    BOOST_CHECK_EQUAL(result->blsctRecoveryData.amount, 0);

    // Same output on the wallet that owns the keys: recovery succeeds and amount is cached (range proof can be stripped).
    auto* source_result = source_wallet->AddToWallet(outpoint, out_ref, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);
    BOOST_CHECK(source_result != nullptr);
    BOOST_CHECK(source_result->fBLSCTOutput);
    BOOST_CHECK_EQUAL(source_result->blsctRecoveryData.amount, 42 * COIN);
    BOOST_CHECK(!source_result->out->HasBLSCTRangeProof());
}

BOOST_FIXTURE_TEST_CASE(output_storage_recovers_watchonly_output_with_nonce_hint, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    auto source_wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    source_wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK2(wallet->cs_wallet, source_wallet->cs_wallet);
    auto source_blsct_km = source_wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(source_blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recv_address = std::get<blsct::DoublePublicKey>(source_blsct_km->GetNewDestination(0).value());
    Scalar blinding_key{ParseHex("42c0926471b3bd01ae130d9382c5fca2e2b5000abbf826a93132696ffa5f2c65")};

    BlstG1Point view_key;
    BOOST_CHECK(recv_address.GetViewKey(view_key));
    blsct::PublicKey recovery_nonce(view_key * blinding_key);

    std::vector<unsigned char> hash_bytes(32, 0x11);
    std::vector<unsigned char> spending_key_bytes(blsct::PublicKey::SIZE, 0x22);
    CScript watch_script = blsct::BuildHTLCScript(hash_bytes, spending_key_bytes, spending_key_bytes, 100);

    auto wallet_blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(wallet_blsct_km->AddWatchOnly(watch_script, recovery_nonce));

    auto out_result = blsct::CreateOutput(std::make_pair(recv_address, watch_script), 42 * COIN, "watch-only", TokenId(), blinding_key);
    CTxOut txout = out_result.out;
    uint256 original_hash = txout.GetHash();

    COutPoint outpoint(original_hash);
    auto out_ref = std::make_shared<const CTxOut>(txout);
    auto* result = wallet->AddToWallet(outpoint, out_ref, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);

    BOOST_CHECK(result != nullptr);
    BOOST_CHECK(result->fBLSCTOutput);
    BOOST_CHECK(!result->out->HasBLSCTRangeProof());
    BOOST_CHECK(result->GetOutputHash() == original_hash);
    BOOST_CHECK_EQUAL(result->blsctRecoveryData.amount, 42 * COIN);
    BOOST_CHECK(!result->blsctRecoveryData.gamma.IsZero());
}

BOOST_FIXTURE_TEST_CASE(output_storage_multiple_outputs, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // Add many outputs, verify they are all correctly stored and stripped
    const int NUM_OUTPUTS = 100;

    for (int i = 0; i < NUM_OUTPUTS; i++) {
        CAmount amount = (i + 1) * COIN;
        auto outResult = blsct::CreateOutput(recvAddress, amount, strprintf("multi%i", i));
        CTxOut txout = outResult.out;
        uint256 originalHash = txout.GetHash();

        COutPoint outpoint(originalHash);
        auto outRef = std::make_shared<const CTxOut>(txout);
        auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), i + 1, 0}, nullptr, true, false, TxStateInactive{}, true);

        BOOST_CHECK(result != nullptr);
        BOOST_CHECK_EQUAL(result->fBLSCTOutput, true);
        BOOST_CHECK(!result->out->HasBLSCTRangeProof()); // Stripped
        BOOST_CHECK(result->out->HasBLSCTKeys());         // Keys preserved
        BOOST_CHECK(result->outputHash == originalHash);   // Hash preserved
        BOOST_CHECK(result->blsctRecoveryData.amount == amount);
    }

    BOOST_CHECK_EQUAL(wallet->mapOutputs.size(), NUM_OUTPUTS);
}

BOOST_FIXTURE_TEST_CASE(output_storage_size_savings, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // Create an output and measure serialized size before and after stripping
    auto outResult = blsct::CreateOutput(recvAddress, 1000 * COIN, "size_test");
    CTxOut txout = outResult.out;

    // Measure original output serialized size
    DataStream ss_original{};
    ss_original << txout;
    size_t originalSize = ss_original.size();

    // Strip the range proof
    CTxOut strippedTxout = txout;
    strippedTxout.blsctData.StripRangeProof();

    DataStream ss_stripped{};
    ss_stripped << strippedTxout;
    size_t strippedSize = ss_stripped.size();

    BOOST_TEST_MESSAGE("Original CTxOut size: " << originalSize << " bytes");
    BOOST_TEST_MESSAGE("Stripped CTxOut size: " << strippedSize << " bytes");
    BOOST_TEST_MESSAGE("Savings: " << (originalSize - strippedSize) << " bytes ("
                       << (100.0 * (originalSize - strippedSize) / originalSize) << "%)");

    // Stripped should be significantly smaller (range proof is ~700+ bytes)
    BOOST_CHECK(strippedSize < originalSize / 2);
    // Keys should still be present
    BOOST_CHECK(strippedTxout.HasBLSCTKeys());
    BOOST_CHECK(!strippedTxout.HasBLSCTRangeProof());
}

BOOST_FIXTURE_TEST_CASE(output_storage_spent_tracking, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // Add an output
    auto outResult = blsct::CreateOutput(recvAddress, 1000 * COIN, "spent_test");
    CTxOut txout = outResult.out;
    uint256 originalHash = txout.GetHash();
    COutPoint outpoint(originalHash);

    auto outRef = std::make_shared<const CTxOut>(txout);
    auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);

    BOOST_CHECK(result != nullptr);
    BOOST_CHECK(!result->IsSpent());

    // Mark as spent by updating state_spent
    auto* updated = wallet->AddToWallet(outpoint, nullptr, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateConfirmed{InsecureRand256(), 2, 0}, false);

    BOOST_CHECK(updated != nullptr);
    BOOST_CHECK(updated->IsSpent());
}

// Regression for the "phantom double balance" bug. The staker aggregates a send
// into a block under a different on-chain txid; the wallet's superseded
// pre-aggregation transaction is then evicted as a conflict and re-synced
// Inactive. The per-output spend flag must NOT be reset by that superseded
// transaction (which would un-spend an already-confirmed-spent input, doubling
// the balance), but MUST be reset by a genuine reorg of the actual spending tx.
BOOST_FIXTURE_TEST_CASE(output_storage_spent_sticky_against_superseded_tx, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    auto outResult = blsct::CreateOutput(recvAddress, 1000 * COIN, "phantom_test");
    COutPoint outpoint(outResult.out.GetHash());
    auto outRef = std::make_shared<const CTxOut>(outResult.out);

    auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);
    BOOST_REQUIRE(result != nullptr);
    BOOST_CHECK(!result->IsSpent());

    const uint256 aggregate_txid = InsecureRand256();   // on-chain (staker-aggregated) tx
    const uint256 superseded_txid = InsecureRand256();  // wallet's pre-aggregation tx

    // The aggregated transaction confirms: the input is spent by aggregate_txid.
    wallet->AddToWallet(outpoint, nullptr, TxStateConfirmed{InsecureRand256(), 2, 0}, nullptr, true, false, TxStateConfirmed{InsecureRand256(), 2, 0}, false, /*spent_by=*/aggregate_txid);
    BOOST_CHECK(wallet->GetWalletOutput(outpoint)->IsSpent());

    // The superseded pre-aggregation tx is evicted and re-synced Inactive. It is
    // a DIFFERENT txid, so it must not clear the confirmed spend. (Without the
    // fix this resets the flag -> phantom double balance.)
    wallet->AddToWallet(outpoint, nullptr, TxStateInactive{}, nullptr, true, false, TxStateInactive{}, false, /*spent_by=*/superseded_txid);
    BOOST_CHECK_MESSAGE(wallet->GetWalletOutput(outpoint)->IsSpent(),
                        "confirmed spend was cleared by a superseded transaction (phantom double balance)");

    // A genuine reorg of the actual spending tx DOES un-spend the output.
    wallet->AddToWallet(outpoint, nullptr, TxStateInactive{}, nullptr, true, false, TxStateInactive{}, false, /*spent_by=*/aggregate_txid);
    BOOST_CHECK_MESSAGE(!wallet->GetWalletOutput(outpoint)->IsSpent(),
                        "reorg of the actual spending tx should un-spend the output");
}

// Tests for getblsctoutput lookup logic:
// 1. Output-storage mode: stripped output must be found by its original hash.
// 2. Output-storage mode: IsSpent() is correctly reflected.
// 3. Tx-storage mode: output found via mapOutpointHashToWalletTx.

BOOST_FIXTURE_TEST_CASE(getblsctoutput_output_storage_lookup, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    auto outResult = blsct::CreateOutput(recvAddress, 500 * COIN, "output-storage-lookup");
    CTxOut txout = outResult.out;

    // Save original hash *before* stripping.
    uint256 originalHash = txout.GetHash();
    COutPoint outpoint(originalHash);

    auto outRef = std::make_shared<const CTxOut>(txout);
    auto* wout = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0},
                                     nullptr, true, false, TxStateInactive{}, false);
    BOOST_REQUIRE(wout != nullptr);

    // The wallet strips the range proof; GetOutputHash() must still return the original.
    BOOST_CHECK(wout->GetOutputHash() == originalHash);
    BOOST_CHECK(!wout->out->HasBLSCTRangeProof());

    // Lookup by original hash using the same logic as getblsctoutput: the
    // mapOutputs key is the output hash, so this is a direct find().
    const auto found = wallet->mapOutputs.find(COutPoint(originalHash));
    BOOST_REQUIRE(found != wallet->mapOutputs.end());
    BOOST_REQUIRE(found->second.out);
    BOOST_CHECK_EQUAL(found->second.blsctRecoveryData.amount, 500 * COIN);
    BOOST_CHECK(!found->second.IsSpent());
}

BOOST_FIXTURE_TEST_CASE(getblsctoutput_output_storage_spent_flag, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    auto outResult = blsct::CreateOutput(recvAddress, 200 * COIN, "spent-flag");
    CTxOut txout = outResult.out;
    uint256 originalHash = txout.GetHash();
    COutPoint outpoint(originalHash);

    auto outRef = std::make_shared<const CTxOut>(txout);
    wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0},
                        nullptr, true, false, TxStateInactive{}, false);

    // Mark spent.
    wallet->AddToWallet(outpoint, nullptr, TxStateConfirmed{InsecureRand256(), 1, 0},
                        nullptr, true, false, TxStateConfirmed{InsecureRand256(), 2, 0}, false);

    // getblsctoutput should report spendable=false for a spent output.
    const auto found = wallet->mapOutputs.find(COutPoint(originalHash));
    BOOST_REQUIRE(found != wallet->mapOutputs.end());
    BOOST_REQUIRE(found->second.out);
    BOOST_CHECK(found->second.IsSpent());
}

// Token outputs must be ingested and credited by the output-storage path just
// like NAV outputs. This is the default wallet mode (createwallet defaults
// storage_output=true for BLSCT wallets). Coverage, not a regression test:
// the token-invisibility bug lived in the gettokenbalance RPC (one-half
// tally), which this test does not reach — blsct_token_output_storage.py is
// the regression test for that.
BOOST_FIXTURE_TEST_CASE(output_storage_token_outputs, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    // GetBlsctBalance walks depth via GetLastBlockHeight; give the wallet a tip.
    wallet->SetLastBlockProcessed(1, InsecureRand256());
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto tokenKey = blsct_km->GetTokenKey(uint256(uint64_t{0x70b}));
    const blsct::PublicKey tokenPublicKey = tokenKey.GetPublicKey();
    const TokenId token_id{tokenPublicKey.GetHash()};

    // A mint output (amount carried in the MintTokenPredicate) and a plain
    // token transfer output (the swap-recv shape).
    auto mintResult = blsct::CreateOutput(recvAddress, 5 * COIN, tokenKey.GetScalar(), tokenKey.GetScalar(), tokenPublicKey, /*transcript_v2=*/true);
    auto transferResult = blsct::CreateOutput(recvAddress, 3 * COIN, "token-transfer", token_id, BlstScalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false, /*transcript_v2=*/true);

    for (const auto& [label, res, amount] : {
             std::tuple<const char*, const blsct::UnsignedOutput&, CAmount>{"mint", mintResult, 5 * COIN},
             std::tuple<const char*, const blsct::UnsignedOutput&, CAmount>{"transfer", transferResult, 3 * COIN}}) {
        const CTxOut& txout = res.out;
        BOOST_TEST_CONTEXT(label)
        {
            BOOST_CHECK(txout.HasBLSCTRangeProof());
            BOOST_CHECK(txout.HasBLSCTKeys());
            BOOST_CHECK(txout.tokenId == token_id);

            // Ingestion gate used by AddToWalletIfInvolvingMe's output loop.
            BOOST_CHECK(blsct_km->IsMineMode(txout) != ISMINE_NO);

            const uint256 originalHash = txout.GetHash();
            COutPoint outpoint(originalHash);
            auto outRef = std::make_shared<const CTxOut>(txout);
            auto* result = wallet->AddToWallet(outpoint, outRef, TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false);
            BOOST_REQUIRE(result != nullptr);
            BOOST_REQUIRE(wallet->mapOutputs.contains(outpoint));

            const CWalletOutput& wout = wallet->mapOutputs.at(outpoint);
            BOOST_CHECK_EQUAL(wout.fBLSCTOutput, true);
            BOOST_CHECK_EQUAL(wout.blsctRecoveryData.amount, amount);

            // The balance path must credit it under its token id and not
            // under NAV.
            BOOST_CHECK_EQUAL(OutputGetCredit(*wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id), amount);
            BOOST_CHECK_EQUAL(OutputGetCredit(*wallet, wout, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, TokenId()), 0);
        }
    }

    const auto bal = GetBlsctBalance(*wallet, 0, token_id);
    BOOST_CHECK_EQUAL(bal.m_mine_trusted, 8 * COIN);

    // TxGetCredit must credit each output under the token id it filters by.
    // It used to call OutputGetCredit with the default (NAV) id, so a token
    // output passed the filter and was then credited as 0.
    auto navResult = blsct::CreateOutput(recvAddress, 2 * COIN, "nav", TokenId(), BlstScalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false, /*transcript_v2=*/true);
    CMutableTransaction mixed;
    mixed.vout.push_back(transferResult.out);
    mixed.vout.push_back(navResult.out);
    const CTransaction mixed_tx{mixed};
    BOOST_CHECK_EQUAL(TxGetCredit(*wallet, mixed_tx, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, token_id), 3 * COIN);
    BOOST_CHECK_EQUAL(TxGetCredit(*wallet, mixed_tx, ISMINE_SPENDABLE | ISMINE_SPENDABLE_BLSCT, TokenId()), 2 * COIN);
}

static void CheckBalanceEqual(const Balance& got, const Balance& want)
{
    BOOST_CHECK_EQUAL(got.m_mine_trusted, want.m_mine_trusted);
    BOOST_CHECK_EQUAL(got.m_mine_staked_commitment, want.m_mine_staked_commitment);
    BOOST_CHECK_EQUAL(got.m_mine_pending_staked_commitment, want.m_mine_pending_staked_commitment);
    BOOST_CHECK_EQUAL(got.m_mine_untrusted_pending, want.m_mine_untrusted_pending);
    BOOST_CHECK_EQUAL(got.m_mine_immature, want.m_mine_immature);
    BOOST_CHECK_EQUAL(got.m_watchonly_trusted, want.m_watchonly_trusted);
    BOOST_CHECK_EQUAL(got.m_watchonly_untrusted_pending, want.m_watchonly_untrusted_pending);
    BOOST_CHECK_EQUAL(got.m_watchonly_immature, want.m_watchonly_immature);
}

// getnftbalance tallies a collection in one walk (GetNftBalances,
// GetBlsctNftBalances); each entry must equal the per-NFT GetBalance() and
// GetBlsctBalance() it replaces, and a subid with no entry must hold nothing.
BOOST_FIXTURE_TEST_CASE(nft_balances_match_per_nft_balance, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    wallet->SetLastBlockProcessed(2, InsecureRand256());
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const uint256 collection{uint256::ONE};
    const uint256 other_collection{uint256(uint64_t{2})};
    const auto output = [&](CAmount amount, const TokenId& token_id) {
        return blsct::CreateOutput(recvAddress, amount, "nft", token_id).out;
    };

    // CWalletTx path. The first tx holds two NFTs of the collection, one of
    // them in two outputs: AddTxBalance() already sums every output of the
    // NFT it is given, so GetNftBalances() must call it once per NFT, not
    // once per output. It also holds an NFT of another collection and NAV.
    // The second tx is confirmed one block later, so min_depth tells them
    // apart.
    CMutableTransaction two_nfts;
    two_nfts.vout.push_back(output(1, TokenId(collection, 1)));
    two_nfts.vout.push_back(output(1, TokenId(collection, 2)));
    two_nfts.vout.push_back(output(1, TokenId(collection, 2)));
    two_nfts.vout.push_back(output(1, TokenId(other_collection, 1)));
    two_nfts.vout.push_back(output(5 * COIN, TokenId()));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(two_nfts), TxStateConfirmed{InsecureRand256(), 1, 0}));
    CMutableTransaction one_nft;
    one_nft.vout.push_back(output(1, TokenId(collection, 3)));
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(one_nft), TxStateConfirmed{InsecureRand256(), 2, 0}));

    // mapOutputs path, with no CWalletTx behind the outputs.
    const auto add_output = [&](CAmount amount, const TokenId& token_id, int height) {
        const CTxOut txout{output(amount, token_id)};
        BOOST_REQUIRE(wallet->AddToWallet(COutPoint{txout.GetHash()}, std::make_shared<const CTxOut>(txout),
                                          TxStateConfirmed{InsecureRand256(), height, 0}, nullptr,
                                          /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                          TxStateInactive{}, /*fCoinbase=*/false) != nullptr);
    };
    add_output(1, TokenId(collection, 4), 1);
    add_output(1, TokenId(collection, 5), 2);
    add_output(1, TokenId(other_collection, 4), 1);
    add_output(7 * COIN, TokenId(), 1);

    // Each path credits what it was given, so the comparisons below are not
    // between two zeroes.
    BOOST_REQUIRE_EQUAL(GetBalance(*wallet, 0, false, TokenId(collection, 2)).m_mine_trusted, 2);
    BOOST_REQUIRE_EQUAL(GetBalance(*wallet, 2, false, TokenId(collection, 3)).m_mine_trusted, 0);
    BOOST_REQUIRE_EQUAL(GetBlsctBalance(*wallet, 0, TokenId(collection, 4)).m_mine_trusted, 1);
    BOOST_REQUIRE_EQUAL(GetBlsctBalance(*wallet, 2, TokenId(collection, 5)).m_mine_trusted, 0);

    // Every subid the collection holds, plus one it does not. Subids 1 and 4
    // are also held by the other collection, which must not be credited.
    for (const int min_depth : {0, 1, 2}) {
        for (const bool avoid_reuse : {false, true}) {
            const auto nft_balances{GetNftBalances(*wallet, collection, min_depth, avoid_reuse)};
            const auto blsct_nft_balances{GetBlsctNftBalances(*wallet, collection, min_depth)};
            for (const uint64_t subid : {1, 2, 3, 4, 5, 9}) {
                BOOST_TEST_CONTEXT("min_depth=" << min_depth << " avoid_reuse=" << avoid_reuse << " subid=" << subid)
                {
                    const TokenId token_id{collection, subid};
                    const auto it{nft_balances.find(subid)};
                    CheckBalanceEqual(it == nft_balances.end() ? Balance{} : it->second,
                                      GetBalance(*wallet, min_depth, avoid_reuse, token_id));
                    const auto blsct_it{blsct_nft_balances.find(subid)};
                    CheckBalanceEqual(blsct_it == blsct_nft_balances.end() ? Balance{} : blsct_it->second,
                                      GetBlsctBalance(*wallet, min_depth, token_id));
                }
            }
        }
    }
}

// A transaction is "from me" when it spends an output the wallet knows, even if
// that output does not add to the wallet's NAV debit (here: a token output).
BOOST_FIXTURE_TEST_CASE(is_from_me_token_input, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    CMutableTransaction prev;
    prev.vout.push_back(blsct::CreateOutput(recvAddress, 5 * COIN, "token", TokenId{uint256::ONE}).out);
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(prev), TxStateConfirmed{InsecureRand256(), 1, 0}));

    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{prev.vout[0].GetHash()});
    const CTransaction spend_tx{spend};

    // The input carries no NAV value, so the old "debit > 0" rule missed it.
    BOOST_CHECK_EQUAL(wallet->GetDebit(spend_tx, ISMINE_ALL), 0);
    BOOST_CHECK(wallet->IsFromMe(spend_tx));

    CMutableTransaction unrelated;
    unrelated.vin.emplace_back(COutPoint{InsecureRand256()});
    BOOST_CHECK(!wallet->IsFromMe(CTransaction{unrelated}));
}

// With output storage the wallet knows its outputs through mapOutputs rather
// than through the transactions that created them.
BOOST_FIXTURE_TEST_CASE(is_from_me_output_storage_input, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    CTxOut txout = blsct::CreateOutput(recvAddress, 5 * COIN, "stored").out;
    COutPoint outpoint{txout.GetHash()};
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, std::make_shared<const CTxOut>(txout), TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false));
    BOOST_REQUIRE(wallet->GetWalletTxFromOutpoint(outpoint) == nullptr);

    CMutableTransaction spend;
    spend.vin.emplace_back(outpoint);
    BOOST_CHECK(wallet->IsFromMe(CTransaction{spend}));
}

// An input whose coin lives only in mapOutputs is debited under the same
// ismine filter and token id as one backed by a CWalletTx. Without the filter
// every such input read as watch-only, so listtransactions flagged ordinary
// sends with involvesWatchonly; without the token id a token input counted
// toward the NAV debit.
BOOST_FIXTURE_TEST_CASE(get_debit_output_storage_input_honours_filter_and_token, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);
    auto source_wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    source_wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK2(wallet->cs_wallet, source_wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // A watch-only HTLC paying a subaddress of another wallet, as in
    // output_storage_recovers_watchonly_output_with_nonce_hint.
    auto source_blsct_km = source_wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(source_blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto source_address = std::get<blsct::DoublePublicKey>(source_blsct_km->GetNewDestination(0).value());
    Scalar blinding_key{ParseHex("42c0926471b3bd01ae130d9382c5fca2e2b5000abbf826a93132696ffa5f2c65")};
    BlstG1Point view_key;
    BOOST_CHECK(source_address.GetViewKey(view_key));
    std::vector<unsigned char> hash_bytes(32, 0x11);
    std::vector<unsigned char> spending_key_bytes(blsct::PublicKey::SIZE, 0x22);
    CScript watch_script = blsct::BuildHTLCScript(hash_bytes, spending_key_bytes, spending_key_bytes, 100);
    BOOST_CHECK(blsct_km->AddWatchOnly(watch_script, blsct::PublicKey(view_key * blinding_key)));

    const TokenId token_id{uint256::ONE};
    const auto store = [&](const CTxOut& txout, CAmount amount) {
        COutPoint outpoint{txout.GetHash()};
        BOOST_REQUIRE(wallet->AddToWallet(outpoint, std::make_shared<const CTxOut>(txout), TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false));
        BOOST_REQUIRE(wallet->GetWalletTxFromOutpoint(outpoint) == nullptr);
        BOOST_REQUIRE_EQUAL(wallet->mapOutputs.at(outpoint).blsctRecoveryData.amount, amount);
        return CTxIn{outpoint};
    };
    const CTxIn nav_in = store(blsct::CreateOutput(recvAddress, 5 * COIN, "nav").out, 5 * COIN);
    const CTxIn token_in = store(blsct::CreateOutput(recvAddress, 7 * COIN, "token", token_id).out, 7 * COIN);
    const CTxIn watch_in = store(blsct::CreateOutput(std::make_pair(source_address, watch_script), 42 * COIN, "watch-only", TokenId(), blinding_key).out, 42 * COIN);
    // Staked commitments keep their range proof when stored, which is what
    // classifies them as ISMINE_STAKED_COMMITMENT_BLSCT.
    const CTxIn staked_in = store(blsct::CreateOutput(recvAddress, 9 * COIN, "staked", TokenId(), BlstScalar::Rand(),
                                                      blsct::STAKED_COMMITMENT, /*minStake=*/9 * COIN)
                                      .out,
                                  9 * COIN);

    BOOST_CHECK_EQUAL(wallet->GetDebit(nav_in, ISMINE_SPENDABLE_BLSCT, TokenId()), 5 * COIN);
    BOOST_CHECK_EQUAL(wallet->GetDebit(nav_in, ISMINE_WATCH_ONLY, TokenId()), 0);

    BOOST_CHECK_EQUAL(wallet->GetDebit(token_in, ISMINE_ALL, TokenId()), 0);
    BOOST_CHECK_EQUAL(wallet->GetDebit(token_in, ISMINE_ALL, token_id), 7 * COIN);

    BOOST_CHECK_EQUAL(wallet->GetDebit(watch_in, ISMINE_WATCH_ONLY, TokenId()), 42 * COIN);
    BOOST_CHECK_EQUAL(wallet->GetDebit(watch_in, ISMINE_SPENDABLE_BLSCT, TokenId()), 0);

    BOOST_CHECK_EQUAL(wallet->GetDebit(staked_in, ISMINE_STAKED_COMMITMENT_BLSCT, TokenId()), 9 * COIN);
    BOOST_CHECK_EQUAL(wallet->GetDebit(staked_in, ISMINE_SPENDABLE_BLSCT, TokenId()), 0);
}

// Regression for issue #470: getwalletinfo reported a staked_commitment_balance
// that still contained a commitment already consumed by a newer stake, so it
// disagreed with liststakedcommitments (which listed only the live one).
//
// A spend reaches the wallet through two independent records: mapTxSpends
// (populated when the spending transaction gets a CWalletTx) and the
// per-output flag in mapOutputs (populated when the spend is observed during
// sync). Either one can be the only witness to a spend. The staked-commitment
// listing has always consulted both; the balance consulted one per path, so a
// commitment recorded as spent in only one of them was excluded from the list
// and still counted in the balance.
BOOST_FIXTURE_TEST_CASE(output_storage_staked_balance_matches_listing, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    wallet->SetLastBlockProcessed(2, InsecureRand256());
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // Two staked commitments: an old one that a later stake consumed, and the
    // live one that replaced it.
    const CAmount old_amount{31944 * COIN};
    const CAmount live_amount{32088 * COIN};
    const auto add_commitment = [&](CAmount amount, const char* memo, int height) {
        auto res = blsct::CreateOutput(recvAddress, amount, memo, TokenId(), BlstScalar::Rand(),
                                       blsct::STAKED_COMMITMENT, /*minStake=*/amount);
        BOOST_REQUIRE(res.out.IsStakedCommitment());
        COutPoint outpoint(res.out.GetHash());
        auto* wout = wallet->AddToWallet(outpoint, std::make_shared<const CTxOut>(res.out),
                                         TxStateConfirmed{InsecureRand256(), height, 0}, nullptr,
                                         /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                         TxStateInactive{}, /*fCoinbase=*/false);
        BOOST_REQUIRE(wout != nullptr);
        BOOST_REQUIRE_EQUAL(wallet->IsMine(*wout->out), ISMINE_STAKED_COMMITMENT_BLSCT);
        return outpoint;
    };

    const COutPoint old_commitment{add_commitment(old_amount, "old-stake", 1)};
    add_commitment(live_amount, "live-stake", 2);

    BOOST_CHECK_EQUAL(GetBlsctBalance(*wallet).m_mine_staked_commitment, old_amount + live_amount);
    BOOST_CHECK_EQUAL(GetStakedCommitmentInfo(*wallet).size(), 2U);

    // The newer stake consumes the old commitment. Record that spend in
    // mapTxSpends only -- the state a wallet ends up in when the spending
    // transaction is known as a CWalletTx but the per-output flag was never
    // set (or was cleared again, e.g. by a superseded sibling re-sync).
    CMutableTransaction spender;
    spender.vin.emplace_back(old_commitment);
    spender.vout.emplace_back();
    const CWalletTx* spender_wtx = wallet->AddToWallet(MakeTransactionRef(spender),
                                                       TxStateConfirmed{InsecureRand256(), 2, 1});
    BOOST_REQUIRE(spender_wtx != nullptr);
    BOOST_REQUIRE(wallet->IsSpent(old_commitment));
    BOOST_REQUIRE(!wallet->GetWalletOutput(old_commitment)->IsSpent());

    // The listing drops the consumed commitment...
    BOOST_CHECK_EQUAL(GetStakedCommitmentInfo(*wallet).size(), 1U);
    // ...and the balance must agree with it.
    BOOST_CHECK_EQUAL(GetBlsctBalance(*wallet).m_mine_staked_commitment, live_amount);
}

// The mirror image of the case above: the spend is recorded on the output
// (the wallet saw it during sync) but the spending transaction has no
// CWalletTx, so mapTxSpends knows nothing about it. The mapWallet accounting
// pass must not go on crediting the commitment its creating transaction
// produced.
BOOST_FIXTURE_TEST_CASE(output_storage_staked_balance_honours_output_spend_flag, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    wallet->SetLastBlockProcessed(2, InsecureRand256());
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    const CAmount amount{31944 * COIN};
    auto res = blsct::CreateOutput(recvAddress, amount, "old-stake", TokenId(), BlstScalar::Rand(),
                                   blsct::STAKED_COMMITMENT, /*minStake=*/amount);
    BOOST_REQUIRE(res.out.IsStakedCommitment());
    const COutPoint outpoint{res.out.GetHash()};

    // The transaction that created the commitment is in mapWallet, and the
    // commitment itself in mapOutputs, as for any locally-created stake.
    CMutableTransaction creator;
    creator.vout.push_back(res.out);
    const CWalletTx* creator_wtx = wallet->AddToWallet(MakeTransactionRef(creator),
                                                       TxStateConfirmed{InsecureRand256(), 1, 0});
    BOOST_REQUIRE(creator_wtx != nullptr);
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, std::make_shared<const CTxOut>(res.out),
                                      TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr,
                                      /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                      TxStateInactive{}, /*fCoinbase=*/false) != nullptr);
    BOOST_CHECK_EQUAL(GetBalance(*wallet).m_mine_staked_commitment, amount);

    // A newer stake consumes it; only the output flag records the spend.
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, nullptr, TxStateConfirmed{InsecureRand256(), 2, 0},
                                      nullptr, /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                      TxStateConfirmed{InsecureRand256(), 2, 0}, /*fCoinbase=*/false,
                                      /*spent_by=*/InsecureRand256()) != nullptr);
    BOOST_REQUIRE(wallet->GetWalletOutput(outpoint)->IsSpent());
    // SyncTransaction() does this for a spend that arrives over the wire; the
    // test drives AddToWallet() directly, so drop the cached credits by hand.
    wallet->MarkDirty();

    BOOST_CHECK_EQUAL(GetStakedCommitmentInfo(*wallet).size(), 0U);
    BOOST_CHECK_EQUAL(GetBalance(*wallet).m_mine_staked_commitment, 0);
    BOOST_CHECK_EQUAL(GetBlsctBalance(*wallet).m_mine_staked_commitment, 0);
}

// Regression for issue #470: re-scanning the block that CREATED an output
// must not un-spend it. The receive side re-adds the output with no spend
// information (an unspent state and a null spender), and treating that as an
// assertion that the output is unspent wiped a spend the chain had already
// confirmed -- so an upgrade rescan brought a consumed staked commitment back
// into staked_commitment_balance permanently.
BOOST_FIXTURE_TEST_CASE(output_storage_rescan_keeps_confirmed_spend, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    auto res = blsct::CreateOutput(recvAddress, 100 * COIN, "rescan-spend");
    const COutPoint outpoint{res.out.GetHash()};
    auto outRef = std::make_shared<const CTxOut>(res.out);
    const TxStateConfirmed created{InsecureRand256(), 1, 0};

    BOOST_REQUIRE(wallet->AddToWallet(outpoint, outRef, created, nullptr, /*fFlushOnClose=*/true,
                                      /*rescanning_old_block=*/false, TxStateInactive{},
                                      /*fCoinbase=*/false) != nullptr);

    // A later transaction spends it, as the vin loop records the spend.
    const uint256 spender{InsecureRand256()};
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, nullptr, TxStateConfirmed{InsecureRand256(), 2, 0}, nullptr,
                                      /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                      TxStateConfirmed{InsecureRand256(), 2, 0}, /*fCoinbase=*/false,
                                      /*spent_by=*/spender) != nullptr);
    BOOST_REQUIRE(wallet->GetWalletOutput(outpoint)->IsSpent());

    // Re-scanning the CREATING block hands the output back with no spend
    // information; the confirmed spend must survive.
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, outRef, created, nullptr, /*fFlushOnClose=*/true,
                                      /*rescanning_old_block=*/true, TxStateInactive{},
                                      /*fCoinbase=*/false) != nullptr);
    BOOST_CHECK_MESSAGE(wallet->GetWalletOutput(outpoint)->IsSpent(),
                        "re-scanning the creating block cleared a confirmed spend");

    // The spending transaction being disconnected still un-spends it.
    BOOST_REQUIRE(wallet->AddToWallet(outpoint, nullptr, TxStateInactive{}, nullptr,
                                      /*fFlushOnClose=*/true, /*rescanning_old_block=*/false,
                                      TxStateInactive{}, /*fCoinbase=*/false,
                                      /*spent_by=*/spender) != nullptr);
    BOOST_CHECK_MESSAGE(!wallet->GetWalletOutput(outpoint)->IsSpent(),
                        "a reorg of the spending tx should un-spend the output");
}

//! A wallet holding one confirmed coin, a cover wallet holding another, and
//! an aggregate in the shape sendtoblsctaddress broadcasts by default: the
//! wallet's own half (coin -> change) combined with a cover half (the cover
//! wallet's coin -> back to the cover wallet, or with `cover_pays_wallet` to
//! the wallet itself). Both wallets use output storage unless `output_storage`
//! is false, in which case they hold the coins' full transactions.
struct OwnAggregate {
    static constexpr CAmount change_amount{99 * COIN};
    static constexpr CAmount cover_amount{5 * COIN};
    std::shared_ptr<CWallet> wallet;
    std::shared_ptr<CWallet> cover_wallet;
    blsct::DoublePublicKey address;
    COutPoint coin_outpoint;
    COutPoint cover_coin_outpoint;
    COutPoint change_outpoint;
    COutPoint cover_outpoint;
    std::vector<CTxOut> own_half_outputs;
    CTransactionRef aggregate;
};

static OwnAggregate MakeOwnAggregate(interfaces::Chain* chain, bool cover_pays_wallet = false, bool output_storage = true)
{
    OwnAggregate r;
    const uint64_t flags{WALLET_FLAG_BLSCT | (output_storage ? WALLET_FLAG_BLSCT_OUTPUT_STORAGE : 0)};
    r.wallet = std::make_shared<CWallet>(chain, "", CreateMockableWalletDatabase());
    r.wallet->InitWalletFlags(flags);
    r.cover_wallet = std::make_shared<CWallet>(chain, "", CreateMockableWalletDatabase());
    r.cover_wallet->InitWalletFlags(flags);

    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    auto blsct_km = r.wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto cover_km = r.cover_wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(cover_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    r.wallet->SetLastBlockProcessed(1, InsecureRand256());
    r.cover_wallet->SetLastBlockProcessed(1, InsecureRand256());

    const auto address = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    r.address = address;
    const auto cover_address = std::get<blsct::DoublePublicKey>(cover_km->GetNewDestination(0).value());

    const auto add_coin = [&](CWallet& wallet, const CTxOut& coin) {
        const COutPoint outpoint(coin.GetHash());
        if (output_storage) {
            BOOST_REQUIRE(wallet.AddToWallet(outpoint, std::make_shared<const CTxOut>(coin), TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false));
        } else {
            CMutableTransaction funding;
            funding.nVersion |= CTransaction::BLSCT_MARKER;
            funding.vout.push_back(coin);
            BOOST_REQUIRE(wallet.AddToWallet(MakeTransactionRef(funding), TxStateConfirmed{InsecureRand256(), 1, 0}));
        }
        return outpoint;
    };
    r.coin_outpoint = add_coin(*r.wallet, blsct::CreateOutput(address, 100 * COIN, "coin").out);
    r.cover_coin_outpoint = add_coin(*r.cover_wallet, blsct::CreateOutput(cover_address, 5 * COIN, "cover coin").out);

    CMutableTransaction mtx;
    mtx.nVersion |= CTransaction::BLSCT_MARKER;
    mtx.vin.emplace_back(r.coin_outpoint);
    mtx.vin.emplace_back(r.cover_coin_outpoint);
    mtx.vout.push_back(blsct::CreateOutput(address, OwnAggregate::change_amount, "change").out);
    mtx.vout.push_back(blsct::CreateOutput(cover_pays_wallet ? address : cover_address, OwnAggregate::cover_amount, "cover").out);
    r.aggregate = MakeTransactionRef(mtx);
    r.change_outpoint = COutPoint(r.aggregate->vout[0].GetHash());
    r.cover_outpoint = COutPoint(r.aggregate->vout[1].GetHash());
    r.own_half_outputs = {r.aggregate->vout[0]};
    return r;
}

//! The change is the wallet's one coin, trusted and spendable.
static void CheckChangeIsTheSpendableCoin(const OwnAggregate& r) EXCLUSIVE_LOCKS_REQUIRED(r.wallet->cs_wallet)
{
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_REQUIRE(r.wallet->GetWalletTx(r.aggregate->GetHash()) != nullptr);
    BOOST_CHECK(CachedTxIsTrusted(*r.wallet, *r.wallet->GetWalletTx(r.aggregate->GetHash())));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, OwnAggregate::change_amount);
    const auto coins = AvailableBlsctCoins(*r.wallet).All();
    BOOST_REQUIRE_EQUAL(coins.size(), 1U);
    BOOST_CHECK(coins[0].outpoint == r.change_outpoint);
    BOOST_CHECK_EQUAL(coins[0].txout.nValue, OwnAggregate::change_amount);
}

// Regression for issue #479. sendtoblsctaddress merges the wallet's own half
// with cover halves from other wallets and broadcasts the combined tx, whose
// inputs are partly not ours. Learned only from the mempool scan, that tx is
// untrusted (a foreign input) and its change is neither in the trusted balance
// nor spendable, so a chained send fails with "Not enough funds available".
// Recorded by the sender as its own send, the change is trusted and spendable.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_change_trusted, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);

    // Seen only through the mempool scan: the coin is spent, the change is
    // ours but untrusted, and nothing is spendable.
    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_REQUIRE(r.wallet->GetWalletTx(r.aggregate->GetHash()) != nullptr);
    BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *r.wallet->GetWalletTx(r.aggregate->GetHash())));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(AvailableBlsctCoins(*r.wallet).Size(), 0U);

    // Recorded by the send that built it, the change is trusted and is the
    // one spendable coin.
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    CheckChangeIsTheSpendableCoin(r);

    // The cover wallet only saw the aggregate spend its coin; it did not
    // build it, so the sender's input still makes its output untrusted.
    r.cover_wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK(r.cover_wallet->IsSpent(r.cover_coin_outpoint));
    BOOST_REQUIRE(r.cover_wallet->GetWalletTx(r.aggregate->GetHash()) != nullptr);
    BOOST_CHECK(!CachedTxIsTrusted(*r.cover_wallet, *r.cover_wallet->GetWalletTx(r.aggregate->GetHash())));
    BOOST_CHECK_EQUAL(GetBalance(*r.cover_wallet).m_mine_trusted + GetBlsctBalance(*r.cover_wallet).m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(AvailableBlsctCoins(*r.cover_wallet).Size(), 0U);
}

// Under output storage the change of a recorded send is held twice: by its
// CWalletTx (mapWallet) and by its mapOutputs mirror. The node interface the
// GUI reads must count it once, as getbalances does: getAvailableBalance()
// adds AvailableCoins() and AvailableBlsctCoins(), which both list it.
BOOST_FIXTURE_TEST_CASE(output_storage_interface_balances_count_change_once, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    WalletContext context;
    context.chain = m_node.chain.get();
    const std::unique_ptr<interfaces::Wallet> iwallet{interfaces::MakeWallet(context, r.wallet)};
    BOOST_REQUIRE(iwallet);

    const auto check = [&] {
        LOCK(r.wallet->cs_wallet);
        const Balance bal{GetBalance(*r.wallet)};
        const Balance blsct_bal{GetBlsctBalance(*r.wallet)};
        BOOST_CHECK_EQUAL(bal.m_mine_trusted + blsct_bal.m_mine_trusted, OwnAggregate::change_amount);
        BOOST_CHECK_EQUAL(iwallet->getBalance(), OwnAggregate::change_amount);
        const interfaces::WalletBalances balances{iwallet->getBalances()};
        BOOST_CHECK_EQUAL(balances.balance, OwnAggregate::change_amount);
        BOOST_CHECK_EQUAL(balances.unconfirmed_balance, bal.m_mine_untrusted_pending + blsct_bal.m_mine_untrusted_pending);
        BOOST_CHECK_EQUAL(iwallet->getAvailableBalance(CCoinControl{}), OwnAggregate::change_amount);
    };

    {
        LOCK(r.wallet->cs_wallet);
        BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
        r.wallet->transactionAddedToMempool(r.aggregate);
        // Both records of the change exist and both coin lists hold it.
        BOOST_REQUIRE(r.wallet->GetWalletOutput(r.change_outpoint) != nullptr);
        BOOST_REQUIRE(IsOutputCoveredByWalletTx(*r.wallet, r.change_outpoint));
        const auto in_wallet_txs = AvailableCoins(*r.wallet).All();
        BOOST_CHECK(std::any_of(in_wallet_txs.begin(), in_wallet_txs.end(), [&](const COutput& c) { return c.outpoint == r.change_outpoint; }));
        const auto in_outputs = AvailableBlsctCoins(*r.wallet).All();
        BOOST_CHECK(std::any_of(in_outputs.begin(), in_outputs.end(), [&](const COutput& c) { return c.outpoint == r.change_outpoint; }));
    }
    check();
}

// The order a chained send depends on: the send records its aggregate before
// the mempool callback has run, and the change must already be spendable.
// The callback arriving afterwards must leave that state as it is.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_recorded_before_scan, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    BOOST_CHECK(r.wallet->GetWalletOutput(r.change_outpoint) != nullptr);
    CheckChangeIsTheSpendableCoin(r);

    r.wallet->transactionAddedToMempool(r.aggregate);
    CheckChangeIsTheSpendableCoin(r);
}

// A chained send records its aggregate before the mempool callback for it
// has run, spending the change of the previous aggregate. A balance query
// made earlier cached that change in the previous aggregate's available
// credit, and the record must drop that cache: a query in the window before
// the callback otherwise counted the spent change next to the new one.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_chain_recorded_before_scan, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    // Also caches the change as the aggregate's available credit.
    CheckChangeIsTheSpendableCoin(r);

    constexpr CAmount child_change{98 * COIN};
    const auto cover_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction child;
    child.nVersion |= CTransaction::BLSCT_MARKER;
    child.vin.emplace_back(r.change_outpoint);
    // The child's cover half spends a coin of another wallet.
    child.vin.emplace_back(COutPoint{InsecureRand256()});
    child.vout.push_back(blsct::CreateOutput(r.address, child_change, "child change").out);
    child.vout.push_back(blsct::CreateOutput(cover_address, OwnAggregate::cover_amount, "child cover").out);
    const CTransactionRef child_tx{MakeTransactionRef(child)};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child_tx, {child_tx->vout[0]}, {}, std::nullopt));
    BOOST_CHECK(r.wallet->IsSpent(r.change_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, child_change);

    r.wallet->transactionAddedToMempool(child_tx);
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, child_change);
}

// The plain send path has the same window: CommitTransaction spends the
// change of an earlier send before any sync callback runs, and with
// broadcasting off no callback ever comes. The earlier send's cached credit
// must not keep counting the change the new send spent.
BOOST_FIXTURE_TEST_CASE(output_storage_commit_drops_parent_credit_cache, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    // Also caches the change as the aggregate's available credit.
    CheckChangeIsTheSpendableCoin(r);

    constexpr CAmount child_change{98 * COIN};
    CMutableTransaction child;
    child.nVersion |= CTransaction::BLSCT_MARKER;
    child.vin.emplace_back(r.change_outpoint);
    child.vout.push_back(blsct::CreateOutput(r.address, child_change, "child change").out);
    BOOST_REQUIRE(!r.wallet->GetBroadcastTransactions());
    r.wallet->CommitTransaction(MakeTransactionRef(child), {}, {});

    // The unbroadcast child is not trusted, and the change it spent is gone.
    BOOST_CHECK(r.wallet->IsSpent(r.change_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
}

// The sync callbacks can confirm the aggregate before the broadcasting RPC
// gets to record it. Recording then must not demote the confirmed spend of
// the wallet's coin back to a mempool spend.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_recorded_after_confirm, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);

    const TxStateConfirmed confirmed{InsecureRand256(), 1, 1};
    BOOST_REQUIRE(r.wallet->AddToWallet(r.aggregate, confirmed));
    BOOST_REQUIRE(r.wallet->AddToWallet(r.coin_outpoint, nullptr, confirmed, nullptr, true, false, confirmed, false, r.aggregate->GetHash()));
    BOOST_REQUIRE(r.wallet->GetWalletOutput(r.coin_outpoint)->state_spent<TxStateConfirmed>());

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash())->isConfirmed());
    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash())->fFromMe);
    BOOST_CHECK(r.wallet->GetWalletOutput(r.coin_outpoint)->state_spent<TxStateConfirmed>());
}

// A cover provider can address its candidate to this wallet. That output is
// funded only by the provider's input, which the aggregate's trust skipped,
// so at depth 0 it must stay untrusted pending -- out of the trusted balance,
// the coin set, and the trust of a tx that spends it -- while the wallet's
// own change stays trusted. Once confirmed, both are trusted.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_cover_output_untrusted, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/true);
    LOCK(r.wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    const CWalletTx* wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(r.wallet->GetWalletOutput(r.cover_outpoint) != nullptr);
    BOOST_CHECK(CachedTxIsTrusted(*r.wallet, *wtx));
    BOOST_CHECK(TxTrustCoversOutput(*r.wallet, *wtx, r.change_outpoint.hash));
    BOOST_CHECK(!TxTrustCoversOutput(*r.wallet, *wtx, r.cover_outpoint.hash));
    BOOST_CHECK(IsOutputTrusted(*r.wallet, *r.wallet->GetWalletOutput(r.change_outpoint)));
    BOOST_CHECK(!IsOutputTrusted(*r.wallet, *r.wallet->GetWalletOutput(r.cover_outpoint)));

    const Balance balance{GetBalance(*r.wallet)};
    const Balance blsct_balance{GetBlsctBalance(*r.wallet)};
    BOOST_CHECK_EQUAL(balance.m_mine_trusted + blsct_balance.m_mine_trusted, OwnAggregate::change_amount);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending + blsct_balance.m_mine_untrusted_pending, OwnAggregate::cover_amount);
    BOOST_CHECK_EQUAL(GetBlsctTrustedBalance(*r.wallet, /*min_depth=*/0).m_mine, OwnAggregate::change_amount);
    const auto coins = AvailableBlsctCoins(*r.wallet).All();
    BOOST_REQUIRE_EQUAL(coins.size(), 1U);
    BOOST_CHECK(coins[0].outpoint == r.change_outpoint);
    const auto mapwallet_coins = AvailableCoins(*r.wallet).All();
    BOOST_CHECK(std::none_of(mapwallet_coins.begin(), mapwallet_coins.end(), [&](const COutput& c) { return c.outpoint == r.cover_outpoint; }));
    CAmount address_balances{0};
    for (const auto& [_, amount] : GetAddressBalances(*r.wallet)) address_balances += amount;
    BOOST_CHECK_EQUAL(address_balances, OwnAggregate::change_amount);

    // A send of this wallet that spends the cover-funded output inherits its
    // missing trust instead of the aggregate's.
    CMutableTransaction child;
    child.nVersion |= CTransaction::BLSCT_MARKER;
    child.vin.emplace_back(r.cover_outpoint);
    const auto address = std::get<blsct::DoublePublicKey>(r.wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    child.vout.push_back(blsct::CreateOutput(address, 4 * COIN, "child").out);
    const CWalletTx* child_wtx = r.wallet->AddToWallet(MakeTransactionRef(child), TxStateInMempool{}, [](CWalletTx& w, bool) {
        w.fFromMe = true;
        return true;
    });
    BOOST_REQUIRE(child_wtx != nullptr);
    BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *child_wtx));

    // Confirmed, the cover's input is settled and its output is trusted too.
    BOOST_REQUIRE(r.wallet->AddToWallet(r.aggregate, TxStateConfirmed{InsecureRand256(), 1, 1}));
    BOOST_CHECK(TxTrustCoversOutput(*r.wallet, *wtx, r.cover_outpoint.hash));
}

// getbalanceforaddress classifies each output of the address itself: the
// change of the aggregate is trusted, the output the cover paid to the same
// address is untrusted pending.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_cover_output_address_balance, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/true);
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));

    WalletContext context;
    context.args = &m_args;
    AddWallet(context, r.wallet);
    JSONRPCRequest request;
    request.context = &context;
    request.params.setArray();
    request.params.push_back(EncodeDestination(CTxDestination{r.address}));
    const UniValue result{getbalanceforaddress().HandleRequest(request)};
    BOOST_CHECK_EQUAL(AmountFromValue(result["mine"]["trusted"]), OwnAggregate::change_amount);
    BOOST_CHECK_EQUAL(AmountFromValue(result["mine"]["untrusted_pending"]), OwnAggregate::cover_amount);
    RemoveWallet(context, r.wallet, /*load_on_start=*/std::nullopt);
}

// The aggregate is already broadcast when the wallet records it, so a wallet
// database error must not fail the send. The mempool sync still adds the tx.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_record_failure, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    {
        LOCK(r.wallet->cs_wallet);
        const auto coins = AvailableBlsctCoins(*r.wallet).All();
        BOOST_REQUIRE(std::any_of(coins.begin(), coins.end(), [&](const COutput& c) { return c.outpoint == r.coin_outpoint; }));
    }

    GetMockableDatabase(*r.wallet).m_pass = false;
    bool recorded{true};
    BOOST_CHECK_NO_THROW(recorded = r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    BOOST_CHECK(!recorded);
    GetMockableDatabase(*r.wallet).m_pass = true;

    LOCK(r.wallet->cs_wallet);
    // The spend is recorded in memory ahead of the failed write, so coin
    // selection skips the input before the mempool sync catches up: a
    // consolidate call with max_txs > 1 relies on this not to reselect it.
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(AvailableBlsctCoins(*r.wallet).All().empty());

    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) != nullptr);
    BOOST_CHECK(r.wallet->GetWalletOutput(r.change_outpoint) != nullptr);
}

// The same failed write on a wallet holding full transactions, whose coin
// selection reads mapWallet (AvailableCoins) rather than mapOutputs.
BOOST_FIXTURE_TEST_CASE(full_tx_own_aggregate_record_failure, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    const auto selectable = [&]() EXCLUSIVE_LOCKS_REQUIRED(r.wallet->cs_wallet) {
        const auto coins = AvailableCoins(*r.wallet).All();
        return std::any_of(coins.begin(), coins.end(), [&](const COutput& c) { return c.outpoint == r.coin_outpoint; });
    };
    {
        LOCK(r.wallet->cs_wallet);
        BOOST_REQUIRE(selectable());
    }

    GetMockableDatabase(*r.wallet).m_pass = false;
    bool recorded{true};
    BOOST_CHECK_NO_THROW(recorded = r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    BOOST_CHECK(!recorded);
    GetMockableDatabase(*r.wallet).m_pass = true;

    LOCK(r.wallet->cs_wallet);
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(!selectable());

    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) != nullptr);
}

// A send whose transaction is written but whose input spends then fail to
// write must still mark every input spent in memory, not only those before
// the first failed write, mirror its change, and still report the failure.
BOOST_FIXTURE_TEST_CASE(output_storage_record_failure_marks_all_inputs, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);

    // A second coin of the wallet, spent by the aggregate after the first.
    const CTxOut second_coin{blsct::CreateOutput(r.address, 7 * COIN, "second coin").out};
    const COutPoint second_outpoint(second_coin.GetHash());
    BOOST_REQUIRE(r.wallet->AddToWallet(second_outpoint, std::make_shared<const CTxOut>(second_coin), TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false));
    CMutableTransaction mtx{*r.aggregate};
    mtx.vin.emplace_back(second_outpoint);
    const CTransactionRef tx{MakeTransactionRef(mtx)};

    // Every write after the transaction's own record fails, starting with
    // the spend of the first input.
    btcsignals::scoped_connection fail_later_writes{r.wallet->NotifyTransactionChanged.connect([&](const uint256&, ChangeType) {
        GetMockableDatabase(*r.wallet).m_pass = false;
    })};
    BOOST_CHECK(!r.wallet->RecordBroadcastTransaction(tx, r.own_half_outputs, {}, std::nullopt));
    fail_later_writes.disconnect();
    GetMockableDatabase(*r.wallet).m_pass = true;

    for (const COutPoint& outpoint : {r.coin_outpoint, second_outpoint}) {
        const CWalletOutput* output{r.wallet->GetWalletOutput(outpoint)};
        BOOST_REQUIRE(output != nullptr);
        BOOST_CHECK(output->state_spent<TxStateInMempool>());
        BOOST_CHECK(output->m_spent_by == tx->GetHash());
    }
    // The input failure is reported only after the outputs were mirrored,
    // so a follow-up send can already see the change.
    const CWalletOutput* change{r.wallet->GetWalletOutput(r.change_outpoint)};
    BOOST_REQUIRE(change != nullptr);
    BOOST_CHECK(change->state<TxStateInMempool>());
}

// An own output that fails to write must not keep the later ones from being
// mirrored: AddToWallet() keeps the failed one in memory, so every output is
// mirrored and the failure is reported after them.
BOOST_FIXTURE_TEST_CASE(output_storage_record_failure_mirrors_later_outputs, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/true);
    LOCK(r.wallet->cs_wallet);

    // Spends no coin of ours, so the only writes the mirror makes are of its
    // two outputs, both ours: the change, then the cover.
    CMutableTransaction mtx{*r.aggregate};
    mtx.vin = {CTxIn{COutPoint{InsecureRand256()}}};
    const CTransactionRef tx{MakeTransactionRef(mtx)};

    // Writes fail from the transaction's own record until the change has been
    // added, so the change's write fails and the cover's succeeds. AddToWallet
    // logs an output before writing it, with its batch already open.
    MockableDatabase& db{GetMockableDatabase(*r.wallet)};
    btcsignals::scoped_connection fail_later_writes{r.wallet->NotifyTransactionChanged.connect([&](const uint256&, ChangeType) {
        db.m_pass = false;
    })};
    const std::string change_added{"AddToWallet " + r.change_outpoint.ToString()};
    const auto pass_after_change{LogInstance().PushBackCallback([&](const std::string& s) {
        if (s.find(change_added) != std::string::npos) db.m_pass = true;
    })};
    BOOST_CHECK(!r.wallet->RecordBroadcastTransaction(tx, r.own_half_outputs, {}, std::nullopt));
    LogInstance().DeleteCallback(pass_after_change);
    fail_later_writes.disconnect();
    db.m_pass = true;

    for (const COutPoint& outpoint : {r.change_outpoint, r.cover_outpoint}) {
        const CWalletOutput* output{r.wallet->GetWalletOutput(outpoint)};
        BOOST_REQUIRE(output != nullptr);
        BOOST_CHECK(output->state<TxStateInMempool>());
    }
}

// The own half's outputs that the trust covers are part of the wallet record
// and survive a reload.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_own_half_persists, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/true);
    LOCK(r.wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    const CWalletTx* wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    BOOST_REQUIRE(wtx != nullptr);

    DataStream stream;
    stream << *wtx;
    CWalletTx loaded{nullptr, TxStateInactive{}};
    stream >> loaded;
    BOOST_CHECK(loaded.m_own_half_outputs == std::set<uint256>{r.change_outpoint.hash});
    BOOST_CHECK(loaded.mapValue.empty());
}

// An input whose parent wallet tx does not hold the spent output (a stale
// index entry) cannot be vetted. It must make the aggregate untrusted, not
// pass as one of the cover halves' foreign inputs.
BOOST_FIXTURE_TEST_CASE(output_storage_own_aggregate_unlocated_parent_output, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    const CWalletTx* wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(CachedTxIsTrusted(*r.wallet, *wtx));

    // Point the cover input's outpoint at a wallet tx that does not have it.
    CMutableTransaction other;
    other.nVersion |= CTransaction::BLSCT_MARKER;
    const auto address = std::get<blsct::DoublePublicKey>(r.wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    other.vout.push_back(blsct::CreateOutput(address, COIN, "other").out);
    const CWalletTx* other_wtx = r.wallet->AddToWallet(MakeTransactionRef(other), TxStateConfirmed{InsecureRand256(), 1, 2});
    BOOST_REQUIRE(other_wtx != nullptr);
    r.wallet->mapOutpointHashToWalletTx[r.cover_coin_outpoint.hash] = other_wtx;
    BOOST_REQUIRE(r.wallet->GetWalletTxFromOutpoint(r.cover_coin_outpoint) == other_wtx);

    BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *wtx));
}

// Regression for issue #511. An output-storage wallet's own send that leaves
// the mempool without being mined (expiry, size limiting, a reorg, a
// replacement) used to stay InMempool: trusted, in the balance, and refused by
// abandontransaction, so the coin it spends could never be recovered. It must
// drop out of the mempool state and keep its input spent until abandoned, and
// abandoning it must make the input spendable again.
BOOST_FIXTURE_TEST_CASE(output_storage_removed_tx_can_be_abandoned, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const MemPoolRemovalReason reason : {MemPoolRemovalReason::EXPIRY, MemPoolRemovalReason::SIZELIMIT,
                                              MemPoolRemovalReason::REORG, MemPoolRemovalReason::REPLACED}) {
        BOOST_TEST_CONTEXT("removal reason " << RemovalReasonToString(reason))
        {
            const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
            LOCK(r.wallet->cs_wallet);
            const uint256 txid{r.aggregate->GetHash()};

            BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
            r.wallet->transactionAddedToMempool(r.aggregate);
            CheckChangeIsTheSpendableCoin(r);

            r.wallet->transactionRemovedFromMempool(r.aggregate, reason);
            const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
            BOOST_REQUIRE(wtx != nullptr);
            BOOST_CHECK(!wtx->InMempool());
            BOOST_CHECK(!wtx->isAbandoned());
            BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *wtx));
            // The input stays spent until the user abandons the tx, and the
            // change of a tx outside the mempool is neither trusted nor
            // spendable.
            BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
            // Leaving the mempool already clears the spend flag the tx set
            // in mapOutputs; only mapTxSpends still holds the input.
            BOOST_CHECK(!r.wallet->GetWalletOutput(r.coin_outpoint)->IsSpent());
            BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
            BOOST_CHECK_EQUAL(AvailableBlsctCoins(*r.wallet).Size(), 0U);

            BOOST_REQUIRE(r.wallet->AbandonTransaction(txid));
            BOOST_CHECK(wtx->isAbandoned());
            BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
            BOOST_CHECK(!r.wallet->GetWalletOutput(r.coin_outpoint)->IsSpent());
            BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 100 * COIN);
            const auto coins = AvailableBlsctCoins(*r.wallet).All();
            BOOST_REQUIRE_EQUAL(coins.size(), 1U);
            BOOST_CHECK(coins[0].outpoint == r.coin_outpoint);
            BOOST_CHECK_EQUAL(coins[0].txout.nValue, 100 * COIN);
        }
    }
}

// blockConnected() syncs each block tx as confirmed and then reports it
// removed from the mempool with reason BLOCK. That removal must leave the
// confirmed send as it is.
BOOST_FIXTURE_TEST_CASE(output_storage_block_removal_keeps_confirmed, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK(r.wallet->cs_wallet);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);

    r.wallet->SetBirthTime(0);
    CBlock block;
    block.vtx.push_back(r.aggregate);
    const uint256 block_hash{InsecureRand256()};
    const uint256 prev_hash{InsecureRand256()};
    interfaces::BlockInfo info{block_hash};
    info.prev_hash = &prev_hash;
    info.height = 2;
    info.data = &block;
    r.wallet->blockConnected(ChainstateRole::NORMAL, info);

    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->isConfirmed());
    BOOST_CHECK(r.wallet->GetWalletOutput(r.change_outpoint)->state<TxStateConfirmed>());
    BOOST_CHECK(r.wallet->GetWalletOutput(r.coin_outpoint)->state_spent<TxStateConfirmed>());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(!r.wallet->AbandonTransaction(txid));
}

//! A block at height 2, on top of the height-1 tip MakeOwnAggregate sets,
//! holding the given transactions. Keeps the block and the hashes that
//! interfaces::BlockInfo points into alive for blockConnected() and
//! blockDisconnected().
struct TestBlock {
    CBlock block;
    uint256 hash{InsecureRand256()};
    uint256 prev_hash{InsecureRand256()};

    explicit TestBlock(std::vector<CTransactionRef> txs) { block.vtx = std::move(txs); }

    interfaces::BlockInfo Info() const
    {
        interfaces::BlockInfo info{hash};
        info.prev_hash = &prev_hash;
        info.height = 2;
        info.data = &block;
        return info;
    }
};

//! A send chained on the aggregate's change, in the shape of the aggregate:
//! the change -> a new change, plus a cover half spending a foreign coin.
static CTransactionRef MakeChainedSend(const OwnAggregate& r) EXCLUSIVE_LOCKS_REQUIRED(r.cover_wallet->cs_wallet)
{
    const auto cover_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction child;
    child.nVersion |= CTransaction::BLSCT_MARKER;
    child.vin.emplace_back(r.change_outpoint);
    child.vin.emplace_back(COutPoint{InsecureRand256()});
    child.vout.push_back(blsct::CreateOutput(r.address, 98 * COIN, "child change").out);
    child.vout.push_back(blsct::CreateOutput(cover_address, OwnAggregate::cover_amount, "child cover").out);
    return MakeTransactionRef(child);
}

//! The cover provider's double-spend of its candidate input.
static CTransactionRef MakeCoverDoubleSpend(const OwnAggregate& r) EXCLUSIVE_LOCKS_REQUIRED(r.cover_wallet->cs_wallet)
{
    const auto cover_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction double_spend;
    double_spend.nVersion |= CTransaction::BLSCT_MARKER;
    double_spend.vin.emplace_back(r.cover_coin_outpoint);
    double_spend.vout.push_back(blsct::CreateOutput(cover_address, 5 * COIN, "double spend").out);
    return MakeTransactionRef(double_spend);
}

// Regression for issue #511. A block that confirms another tx spending an
// input of our unconfirmed aggregate (the cover provider double-spending its
// candidate input) conflicts the aggregate and every send chained on it. The
// output-storage wallet used to keep both unconfirmed and not abandoned, so
// the aggregate kept the wallet's own coin spent and the next send failed
// with "Not enough funds available" until the user abandoned it. Disconnecting
// the block lifts the conflict again.
BOOST_FIXTURE_TEST_CASE(output_storage_block_conflict_frees_inputs, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const CTransactionRef child{MakeChainedSend(r)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child, {child->vout[0]}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(child);

    // As the node signals it: the mempool drops the aggregate and its
    // descendant as conflicts before the block is reported connected.
    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
    r.wallet->transactionRemovedFromMempool(child, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeCoverDoubleSpend(r)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    const CWalletTx* child_wtx = r.wallet->GetWalletTx(child->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(child_wtx != nullptr);
    BOOST_CHECK(wtx->isConflicted());
    BOOST_CHECK(child_wtx->isConflicted());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*child_wtx), -1);
    // The wallet's own coin, which only the aggregate spent, is spendable
    // again without abandoning anything.
    BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 100 * COIN);
    const auto coins = AvailableBlsctCoins(*r.wallet).All();
    BOOST_REQUIRE_EQUAL(coins.size(), 1U);
    BOOST_CHECK(coins[0].outpoint == r.coin_outpoint);
    BOOST_CHECK_EQUAL(coins[0].txout.nValue, 100 * COIN);

    // Disconnecting the block lifts the conflict: the aggregate is an
    // unconfirmed tx again, outside the mempool, that keeps its input spent
    // until it is abandoned, as after any other removal from the mempool.
    r.wallet->blockDisconnected(block.Info());
    BOOST_CHECK(!wtx->isConflicted());
    BOOST_CHECK(!child_wtx->isConflicted());
    BOOST_CHECK(!wtx->InMempool());
    BOOST_CHECK(!wtx->isAbandoned());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
}

//! A BLSCT fee output burning `fee`, as a send pays it.
static CTxOut MakeFeeOutput(CAmount fee)
{
    CTxOut out{fee, CScript{OP_RETURN}};
    out.predicate = blsct::PayFeePredicate(blsct::PrivateKey(BlstScalar::Rand()).GetPublicKey()).GetVch();
    BOOST_REQUIRE(out.IsFee());
    return out;
}

//! The block aggregate, as blsct::AggregateTransactions builds it from our
//! aggregate (with a fee output) and another sender's tx paying `other_value`:
//! the inputs and the non-fee outputs of both, and one fee output for the two.
static CTransactionRef MakeMergedBlockTx(const OwnAggregate& r, CAmount other_value) EXCLUSIVE_LOCKS_REQUIRED(r.cover_wallet->cs_wallet)
{
    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction merged;
    merged.nVersion = r.aggregate->nVersion;
    merged.vin = r.aggregate->vin;
    merged.vin.emplace_back(COutPoint{InsecureRand256()});
    for (const CTxOut& out : r.aggregate->vout) {
        if (!out.IsFee()) merged.vout.push_back(out);
    }
    merged.vout.push_back(blsct::CreateOutput(other_address, other_value, "other sender").out);
    merged.vout.push_back(MakeFeeOutput(2 * COIN / 100));
    const CTransactionRef merged_tx{MakeTransactionRef(merged)};
    BOOST_REQUIRE(merged_tx->GetHash() != r.aggregate->GetHash());
    const auto& merged_ids = merged_tx->GetOutputIds();
    BOOST_REQUIRE(std::find(merged_ids.begin(), merged_ids.end(), r.aggregate->GetOutputIds().back()) == merged_ids.end());
    return merged_tx;
}

//! Gives `r.aggregate` a fee output, as a send pays it.
static void AddFeeOutput(OwnAggregate& r)
{
    CMutableTransaction with_fee{*r.aggregate};
    with_fee.vout.push_back(MakeFeeOutput(COIN / 100));
    r.aggregate = MakeTransactionRef(with_fee);
}

// A staker that merges our aggregate into its block aggregate confirms it
// under another hash: the block tx spends the same inputs and carries the
// aggregate's outputs, except its fee output, which aggregation folds into a
// single new fee output. That is not a conflict; the aggregate is confirmed by
// the block and its change is the wallet's spendable coin. The mempool may or
// may not have reported the merged tx removed as a conflict first.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_aggregate_not_conflicted, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const bool removed_as_conflict : {false, true}) {
        BOOST_TEST_CONTEXT("removed as conflict first: " << removed_as_conflict)
        {
            OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
            LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
            AddFeeOutput(r);
            const uint256 txid{r.aggregate->GetHash()};

            BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
            r.wallet->transactionAddedToMempool(r.aggregate);
            if (removed_as_conflict) {
                r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
            }

            r.wallet->SetBirthTime(0);
            const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
            r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

            const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
            BOOST_REQUIRE(wtx != nullptr);
            BOOST_CHECK(wtx->isConfirmed());
            BOOST_CHECK(!wtx->isConflicted());
            BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 1);
            CheckChangeIsTheSpendableCoin(r);
        }
    }
}

// Two wallet txs can carry the same output, and the output index
// (mapOutpointHashToWalletTx) holds only the later one. Here that is a tx
// spending our coin that the block tx does not merge (in the shape of a merge
// that was broadcast but lost to another), recorded after our aggregate. The
// block tx that does merge our aggregate must still confirm it, found through
// the inputs it spends rather than through the output index, and conflict the
// other tx.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_aggregate_shared_output_holder, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    const CTransactionRef other{MakeMergedBlockTx(r, COIN)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(other, {other->vout[0]}, {}, std::nullopt));
    BOOST_REQUIRE(r.wallet->GetWalletTxFromOutpoint(r.change_outpoint) == r.wallet->GetWalletTx(other->GetHash()));

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, 2 * COIN)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    const CWalletTx* other_wtx = r.wallet->GetWalletTx(other->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(other_wtx != nullptr);
    BOOST_CHECK(wtx->isConfirmed());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 1);
    BOOST_CHECK(other_wtx->isConflicted());
}

// Disconnecting the block that confirmed our aggregate merged under another
// hash returns the aggregate to unconfirmed. The block tx is synced inactive
// under its own hash, which never reached the aggregate, so the aggregate
// stayed confirmed in a block no longer on the chain, gaining depth and trust
// with each new block, and was not confirmed again when a later block merged
// it under yet another hash.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_aggregate_disconnected, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    BOOST_REQUIRE(wtx != nullptr);
    r.wallet->SetBirthTime(0);

    // Conflicted by the cover provider's double-spend, then unconfirmed again
    // when that block is disconnected, so the merge below confirms a send
    // that has been through the conflict path.
    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
    const TestBlock conflict_block{{MakeCoverDoubleSpend(r)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, conflict_block.Info());
    BOOST_CHECK(wtx->isConflicted());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
    r.wallet->blockDisconnected(conflict_block.Info());
    BOOST_CHECK(wtx->state<TxStateInactive>());
    BOOST_CHECK(!wtx->isAbandoned());

    // Merged into the block tx of a block on the reorged chain.
    const TestBlock first_block{{MakeMergedBlockTx(r, COIN)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, first_block.Info());
    BOOST_REQUIRE(wtx->isConfirmed());
    BOOST_CHECK(wtx->state<TxStateConfirmed>()->confirmed_block_hash == first_block.hash);
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 1);
    CheckChangeIsTheSpendableCoin(r);

    // Disconnecting that block leaves an unconfirmed tx outside the mempool,
    // which keeps its input spent until it is abandoned.
    r.wallet->blockDisconnected(first_block.Info());
    BOOST_CHECK(wtx->state<TxStateInactive>());
    BOOST_CHECK(!wtx->isConfirmed());
    BOOST_CHECK(!wtx->isAbandoned());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 0);
    BOOST_CHECK(!r.wallet->GetWalletOutput(r.change_outpoint)->state<TxStateConfirmed>());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);

    // A block on the new chain that does not hold it leaves it unconfirmed,
    // rather than one confirmation deep in the disconnected block.
    const TestBlock empty_block{std::vector<CTransactionRef>{}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, empty_block.Info());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 0);
    BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *wtx));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
    r.wallet->blockDisconnected(empty_block.Info());

    // Merged under another hash into the block tx of a block on the new chain.
    const TestBlock second_block{{MakeMergedBlockTx(r, 2 * COIN)}};
    BOOST_REQUIRE(second_block.block.vtx[0]->GetHash() != first_block.block.vtx[0]->GetHash());
    r.wallet->blockConnected(ChainstateRole::NORMAL, second_block.Info());
    BOOST_REQUIRE(wtx->isConfirmed());
    BOOST_CHECK(wtx->state<TxStateConfirmed>()->confirmed_block_hash == second_block.hash);
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), 1);
    CheckChangeIsTheSpendableCoin(r);

    // Or conflicted, when the new chain mines the double-spend instead.
    r.wallet->blockDisconnected(second_block.Info());
    BOOST_CHECK(wtx->state<TxStateInactive>());
    r.wallet->blockConnected(ChainstateRole::NORMAL, conflict_block.Info());
    BOOST_CHECK(wtx->isConflicted());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
    BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
}

// A chain of our sends merged into one block tx: each send spends an input of
// the block tx, the later ones the change of the send before, so disconnecting
// the block returns every send of the chain to unconfirmed.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_chain_disconnected, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const CTransactionRef child{MakeChainedSend(r)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child, {child->vout[0]}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(child);

    CMutableTransaction merged;
    merged.nVersion = r.aggregate->nVersion;
    for (const CTransactionRef& tx : {r.aggregate, child}) {
        merged.vin.insert(merged.vin.end(), tx->vin.begin(), tx->vin.end());
        merged.vout.insert(merged.vout.end(), tx->vout.begin(), tx->vout.end());
    }
    merged.vout.push_back(MakeFeeOutput(COIN / 100));

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(merged)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    const CWalletTx* wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    const CWalletTx* child_wtx = r.wallet->GetWalletTx(child->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(child_wtx != nullptr);
    BOOST_REQUIRE(wtx->isConfirmed());
    BOOST_REQUIRE(child_wtx->isConfirmed());
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 98 * COIN);

    // Both sends keep their inputs spent until abandoned, so the coin is not
    // freed, and the chain's change is unconfirmed: nothing counts as trusted.
    r.wallet->blockDisconnected(block.Info());
    BOOST_CHECK(wtx->state<TxStateInactive>());
    BOOST_CHECK(child_wtx->state<TxStateInactive>());
    BOOST_CHECK(!wtx->isAbandoned());
    BOOST_CHECK(!child_wtx->isAbandoned());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK(r.wallet->IsSpent(r.change_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
}

// Disconnecting the block that confirmed our aggregate merged under another
// hash puts the block tx back in the mempool. The aggregate is in the mempool
// with it: trusted, its change spendable, and not abandonable. It used to stay
// unconfirmed outside the mempool, so its change was untrusted while the coin
// stayed spent, and abandoning it was accepted. When the block tx leaves the
// mempool without being mined, the aggregate leaves it too and can be
// abandoned. Abandoned, it is back in the mempool, and no longer abandoned,
// when the block tx returns there, as any tx re-entering the mempool is.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_aggregate_back_in_mempool, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const MemPoolRemovalReason reason : {MemPoolRemovalReason::EXPIRY, MemPoolRemovalReason::SIZELIMIT,
                                              MemPoolRemovalReason::REORG, MemPoolRemovalReason::REPLACED,
                                              MemPoolRemovalReason::CONFLICT}) {
        BOOST_TEST_CONTEXT("removal reason " << RemovalReasonToString(reason))
        {
            OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
            LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
            AddFeeOutput(r);
            const uint256 txid{r.aggregate->GetHash()};

            BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
            r.wallet->transactionAddedToMempool(r.aggregate);
            r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::BLOCK);
            r.wallet->SetBirthTime(0);
            const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
            const CTransactionRef& block_tx{block.block.vtx[0]};
            r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
            const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
            BOOST_REQUIRE(wtx != nullptr);
            BOOST_REQUIRE(wtx->isConfirmed());
            r.wallet->blockDisconnected(block.Info());
            BOOST_REQUIRE(wtx->state<TxStateInactive>());

            r.wallet->transactionAddedToMempool(block_tx);
            BOOST_CHECK(wtx->InMempool());
            BOOST_CHECK(r.wallet->GetWalletTx(block_tx->GetHash()) == nullptr);
            CheckChangeIsTheSpendableCoin(r);
            BOOST_CHECK(!r.wallet->AbandonTransaction(txid));

            r.wallet->transactionRemovedFromMempool(block_tx, reason);
            BOOST_CHECK(wtx->state<TxStateInactive>());
            BOOST_CHECK(!wtx->isAbandoned());
            BOOST_CHECK(!CachedTxIsTrusted(*r.wallet, *wtx));
            BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
            BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);

            BOOST_REQUIRE(r.wallet->AbandonTransaction(txid));
            BOOST_CHECK(wtx->isAbandoned());
            BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
            BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 100 * COIN);

            r.wallet->transactionAddedToMempool(block_tx);
            BOOST_CHECK(wtx->InMempool());
            BOOST_CHECK(!wtx->isAbandoned());
            BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
        }
    }
}

// removeprunedfunds of our aggregate while the block tx it was merged into is
// back in the mempool erases the aggregate's change row, and the zap restores it
// from the block tx. A send of ours that spent the change, still in the
// mempool, has to be delivered again with it: the restored row is unspent
// otherwise, although that send spends it.
BOOST_FIXTURE_TEST_CASE(output_storage_zap_restores_change_spender, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::BLOCK);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    r.wallet->blockDisconnected(block.Info());
    r.wallet->transactionAddedToMempool(block_tx);

    const CTransactionRef child{MakeChainedSend(r)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child, {child->vout[0]}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(child);
    {
        const CWalletOutput* change = r.wallet->GetWalletOutput(r.change_outpoint);
        BOOST_REQUIRE(change != nullptr);
        BOOST_REQUIRE(change->m_spent_by == child->GetHash());
    }

    CTxMemPool& pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(entry.Fee(COIN).FromTx(block_tx));
        pool.addUnchecked(entry.Fee(COIN).FromTx(child));
    }

    std::vector<uint256> hashes_in{txid}, hashes_out;
    BOOST_REQUIRE(r.wallet->ZapSelectTx(hashes_in, hashes_out) == DBErrors::LOAD_OK);
    BOOST_REQUIRE_EQUAL(hashes_out.size(), 1U);
    BOOST_CHECK(r.wallet->GetWalletTx(txid) == nullptr);
    BOOST_CHECK(r.wallet->GetWalletTx(child->GetHash()) != nullptr);

    // The block tx restored the change row; the child spends it.
    const CWalletOutput* change = r.wallet->GetWalletOutput(r.change_outpoint);
    BOOST_REQUIRE(change != nullptr);
    BOOST_CHECK(change->IsSpent());
    BOOST_CHECK(change->m_spent_by == child->GetHash());
}

// The same zap when the wallet saw the block tx back in the mempool but the
// node's mempool no longer has it: nothing restores the change row, and the
// send that spent it is left as it was, though it is delivered again.
BOOST_FIXTURE_TEST_CASE(output_storage_zap_block_tx_left_mempool, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::BLOCK);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    r.wallet->blockDisconnected(block.Info());
    r.wallet->transactionAddedToMempool(block_tx);

    const CTransactionRef child{MakeChainedSend(r)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child, {child->vout[0]}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(child);

    // Only the child is in the node's mempool.
    CTxMemPool& pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(entry.Fee(COIN).FromTx(child));
    }

    const CWalletTx* child_wtx = r.wallet->GetWalletTx(child->GetHash());
    BOOST_REQUIRE(child_wtx != nullptr);
    BOOST_REQUIRE(child_wtx->InMempool());
    const COutPoint child_outpoint{child->vout[0].GetHash()};
    const CWalletOutput* child_out = r.wallet->GetWalletOutput(child_outpoint);
    BOOST_REQUIRE(child_out != nullptr);
    const bool child_out_spent{child_out->IsSpent()};
    const auto balance = [&] { return GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted; };
    BOOST_REQUIRE_EQUAL(balance(), 98 * COIN);

    std::vector<uint256> hashes_in{txid}, hashes_out;
    BOOST_REQUIRE(r.wallet->ZapSelectTx(hashes_in, hashes_out) == DBErrors::LOAD_OK);
    BOOST_REQUIRE_EQUAL(hashes_out.size(), 1U);
    BOOST_CHECK(r.wallet->GetWalletTx(txid) == nullptr);
    BOOST_CHECK(r.wallet->GetWalletOutput(r.change_outpoint) == nullptr);

    BOOST_REQUIRE(r.wallet->GetWalletTx(child->GetHash()) == child_wtx);
    BOOST_CHECK(child_wtx->InMempool());
    BOOST_CHECK(!child_wtx->isAbandoned());
    BOOST_CHECK(!child_wtx->isConflicted());
    child_out = r.wallet->GetWalletOutput(child_outpoint);
    BOOST_REQUIRE(child_out != nullptr);
    BOOST_CHECK_EQUAL(child_out->IsSpent(), child_out_spent);
    // The block tx still holds the coin, and the child is no longer trusted:
    // with the change row erased it debits nothing of ours, so it is not from
    // us.
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(balance(), 0);
}

// The same for a chain of our sends merged into one block tx: back in the
// mempool with the block tx, each send of the chain is in the mempool and
// trusted, so the last change is the trusted balance, and out of it again,
// each can be abandoned. Such a block tx spends outputs it creates, which
// keeps the node from accepting it back into its mempool today; the wallet
// does not rely on that.
BOOST_FIXTURE_TEST_CASE(output_storage_merged_chain_back_in_mempool, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const CTransactionRef child{MakeChainedSend(r)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(child, {child->vout[0]}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(child);

    CMutableTransaction merged;
    merged.nVersion = r.aggregate->nVersion;
    for (const CTransactionRef& tx : {r.aggregate, child}) {
        merged.vin.insert(merged.vin.end(), tx->vin.begin(), tx->vin.end());
        merged.vout.insert(merged.vout.end(), tx->vout.begin(), tx->vout.end());
    }
    merged.vout.push_back(MakeFeeOutput(COIN / 100));

    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::BLOCK);
    r.wallet->transactionRemovedFromMempool(child, MemPoolRemovalReason::BLOCK);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(merged)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    r.wallet->blockDisconnected(block.Info());
    const CWalletTx* wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    const CWalletTx* child_wtx = r.wallet->GetWalletTx(child->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(child_wtx != nullptr);
    BOOST_REQUIRE(wtx->state<TxStateInactive>());
    BOOST_REQUIRE(child_wtx->state<TxStateInactive>());

    r.wallet->transactionAddedToMempool(block_tx);
    BOOST_CHECK(wtx->InMempool());
    BOOST_CHECK(child_wtx->InMempool());
    BOOST_CHECK(CachedTxIsTrusted(*r.wallet, *wtx));
    BOOST_CHECK(CachedTxIsTrusted(*r.wallet, *child_wtx));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 98 * COIN);
    BOOST_CHECK(!r.wallet->AbandonTransaction(r.aggregate->GetHash()));
    BOOST_CHECK(!r.wallet->AbandonTransaction(child->GetHash()));

    r.wallet->transactionRemovedFromMempool(block_tx, MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK(wtx->state<TxStateInactive>());
    BOOST_CHECK(child_wtx->state<TxStateInactive>());
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 0);
    BOOST_REQUIRE(r.wallet->AbandonTransaction(r.aggregate->GetHash()));
    BOOST_CHECK(wtx->isAbandoned());
    BOOST_CHECK(child_wtx->isAbandoned());
    BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
}

// CandidatePool::PickForAggregate leaves a picked cover candidate in the pool,
// so two senders can aggregate the same candidate C. When the other sender's
// aggregate (C plus its own half) is mined, the block tx shares C's output
// with ours, but its inputs are C's input and the other sender's coin: it does
// not spend our coin, which alone keeps our aggregate from counting as merged
// into it. Our aggregate is conflicted, not confirmed, and our coin, which only
// our aggregate spent, is spendable again. Sharing C's output used to be
// enough to confirm our aggregate, keeping the coin spent while its change
// never landed.
BOOST_FIXTURE_TEST_CASE(output_storage_shared_cover_aggregate_conflicted, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);

    // The other sender's aggregate: C (the cover coin -> the cover output)
    // plus the other sender's half.
    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction other;
    other.nVersion |= CTransaction::BLSCT_MARKER;
    other.vin.emplace_back(r.cover_coin_outpoint);
    other.vin.emplace_back(COutPoint{InsecureRand256()});
    other.vout.push_back(r.aggregate->vout[1]);
    other.vout.push_back(blsct::CreateOutput(other_address, COIN, "other sender").out);
    other.vout.push_back(MakeFeeOutput(COIN / 100));

    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(other)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(!wtx->isConfirmed());
    BOOST_CHECK(wtx->isConflicted());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
    BOOST_CHECK(!r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 100 * COIN);
    const auto coins = AvailableBlsctCoins(*r.wallet).All();
    BOOST_REQUIRE_EQUAL(coins.size(), 1U);
    BOOST_CHECK(coins[0].outpoint == r.coin_outpoint);
}

// A receive the mempool evicted as a conflict is held only as its outputs. The
// block that double-spends its input marks them conflicted, and disconnecting
// that block makes them unconfirmed again, without a reload in between.
BOOST_FIXTURE_TEST_CASE(output_storage_conflicted_receive_disconnected, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    const COutPoint foreign_coin{InsecureRand256()};

    CMutableTransaction payment;
    payment.nVersion |= CTransaction::BLSCT_MARKER;
    payment.vin.emplace_back(foreign_coin);
    payment.vout.push_back(blsct::CreateOutput(r.address, 3 * COIN, "payment").out);
    const CTransactionRef payment_tx{MakeTransactionRef(payment)};
    const COutPoint received(payment_tx->vout[0].GetHash());
    r.wallet->transactionAddedToMempool(payment_tx);
    BOOST_REQUIRE(r.wallet->GetWalletOutput(received) != nullptr);
    BOOST_REQUIRE(r.wallet->GetWalletTx(payment_tx->GetHash()) == nullptr);

    CMutableTransaction double_spend;
    double_spend.nVersion |= CTransaction::BLSCT_MARKER;
    double_spend.vin.emplace_back(foreign_coin);
    double_spend.vout.push_back(blsct::CreateOutput(other_address, 3 * COIN, "double spend").out);

    r.wallet->transactionRemovedFromMempool(payment_tx, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(double_spend)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    const auto* conflicted = r.wallet->GetWalletOutput(received)->state<TxStateConflicted>();
    BOOST_REQUIRE(conflicted != nullptr);
    BOOST_CHECK(conflicted->conflicting_block_hash == block.hash);

    r.wallet->blockDisconnected(block.Info());
    BOOST_CHECK(r.wallet->GetWalletOutput(received)->state<TxStateInactive>());

    // The restored output left the conflicted index, so a later disconnect
    // does not visit it. A stale entry trips the index's Assume, which aborts
    // in builds with ABORT_ON_FAILED_ASSUME (debug builds).
    const TestBlock next_block{{}};
    r.wallet->blockDisconnected(next_block.Info());
    BOOST_CHECK(r.wallet->GetWalletOutput(received)->state<TxStateInactive>());
}

// removeprunedfunds of a transaction erases the rows of the outputs no other
// wallet transaction carries, conflicted ones included. The erased row must
// leave the conflicted index too, or disconnecting the conflicting block finds
// an entry with no row, which trips the index's Assume and aborts in builds
// with ABORT_ON_FAILED_ASSUME (debug builds).
BOOST_FIXTURE_TEST_CASE(output_storage_zapped_conflicted_receive_disconnected, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    const COutPoint foreign_coin{InsecureRand256()};

    CMutableTransaction payment;
    payment.nVersion |= CTransaction::BLSCT_MARKER;
    payment.vin.emplace_back(foreign_coin);
    payment.vout.push_back(blsct::CreateOutput(r.address, 3 * COIN, "payment").out);
    const CTransactionRef payment_tx{MakeTransactionRef(payment)};
    const COutPoint received(payment_tx->vout[0].GetHash());
    r.wallet->transactionAddedToMempool(payment_tx);
    BOOST_REQUIRE(r.wallet->GetWalletOutput(received) != nullptr);

    CMutableTransaction double_spend;
    double_spend.nVersion |= CTransaction::BLSCT_MARKER;
    double_spend.vin.emplace_back(foreign_coin);
    double_spend.vout.push_back(blsct::CreateOutput(other_address, 3 * COIN, "double spend").out);

    r.wallet->transactionRemovedFromMempool(payment_tx, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(double_spend)}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    BOOST_REQUIRE(r.wallet->GetWalletOutput(received)->state<TxStateConflicted>());

    // The payment is also held as a wallet transaction, as importprunedfunds
    // records it, so removeprunedfunds can zap it. It is the only holder of
    // the output, so zapping it erases the row.
    BOOST_REQUIRE(r.wallet->AddToWallet(payment_tx, TxStateInactive{}));
    BOOST_REQUIRE(r.wallet->GetWalletOutput(received)->state<TxStateConflicted>());
    std::vector<uint256> hashes_in{payment_tx->GetHash()}, hashes_out;
    BOOST_REQUIRE(r.wallet->ZapSelectTx(hashes_in, hashes_out) == DBErrors::LOAD_OK);
    BOOST_REQUIRE_EQUAL(hashes_out.size(), 1U);
    BOOST_CHECK(r.wallet->GetWalletTx(payment_tx->GetHash()) == nullptr);
    BOOST_CHECK(r.wallet->GetWalletOutput(received) == nullptr);

    r.wallet->blockDisconnected(block.Info());
    BOOST_CHECK(r.wallet->GetWalletOutput(received) == nullptr);
}

// A block tx spending our coin under another hash with other outputs, such as
// a send from another copy of the wallet, conflicts our unconfirmed aggregate.
// The conflicted aggregate no longer accounts for the spend, so the block tx
// gets a CWalletTx of its own that reports it.
BOOST_FIXTURE_TEST_CASE(output_storage_block_spend_of_conflicted_send_tracked, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const uint256 txid{r.aggregate->GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);

    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction spend;
    spend.nVersion |= CTransaction::BLSCT_MARKER;
    spend.vin.emplace_back(r.coin_outpoint);
    spend.vout.push_back(blsct::CreateOutput(r.address, 90 * COIN, "other change").out);
    spend.vout.push_back(blsct::CreateOutput(other_address, 9 * COIN, "other payment").out);
    spend.vout.push_back(MakeFeeOutput(COIN));
    const CTransactionRef spend_tx{MakeTransactionRef(spend)};

    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{spend_tx}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->isConflicted());
    const CWalletTx* spend_wtx = r.wallet->GetWalletTx(spend_tx->GetHash());
    BOOST_REQUIRE(spend_wtx != nullptr);
    BOOST_CHECK(spend_wtx->isConfirmed());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
    BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 90 * COIN);
}

// Spending every input of our aggregate does not make a block tx our merged
// aggregate: a re-send of the same coins from another copy of the wallet does
// that too, with other outputs. The block tx must also create our aggregate's
// outputs. Without them our aggregate is conflicted, not confirmed, and the
// block tx is tracked as the spend of our coin. Sharing the cover output, as
// when the re-send picked the same cover, changes nothing.
BOOST_FIXTURE_TEST_CASE(output_storage_same_inputs_other_outputs_conflicted, TestingSetup)
{
    for (const bool share_cover_output : {false, true}) {
        BOOST_TEST_CONTEXT("shares the cover output: " << share_cover_output)
        {
            SeedInsecureRand(SeedRand::ZEROS);
            const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
            LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
            const uint256 txid{r.aggregate->GetHash()};

            BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
            r.wallet->transactionAddedToMempool(r.aggregate);

            const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
            CMutableTransaction resend;
            resend.nVersion |= CTransaction::BLSCT_MARKER;
            resend.vin = r.aggregate->vin;
            resend.vout.push_back(blsct::CreateOutput(r.address, 90 * COIN, "other change").out);
            resend.vout.push_back(blsct::CreateOutput(other_address, 9 * COIN, "other payment").out);
            if (share_cover_output) resend.vout.push_back(r.aggregate->vout[1]);
            resend.vout.push_back(MakeFeeOutput(COIN));
            const CTransactionRef resend_tx{MakeTransactionRef(resend)};
            BOOST_REQUIRE(resend_tx->GetHash() != txid);

            r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::CONFLICT);
            r.wallet->SetBirthTime(0);
            const TestBlock block{{resend_tx}};
            r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

            const CWalletTx* wtx = r.wallet->GetWalletTx(txid);
            BOOST_REQUIRE(wtx != nullptr);
            BOOST_CHECK(!wtx->isConfirmed());
            BOOST_CHECK(wtx->isConflicted());
            BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
            const CWalletTx* resend_wtx = r.wallet->GetWalletTx(resend_tx->GetHash());
            BOOST_REQUIRE(resend_wtx != nullptr);
            BOOST_CHECK(resend_wtx->isConfirmed());
            BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
            BOOST_CHECK_EQUAL(GetBalance(*r.wallet).m_mine_trusted + GetBlsctBalance(*r.wallet).m_mine_trusted, 90 * COIN);
            const auto coins = AvailableBlsctCoins(*r.wallet).All();
            BOOST_REQUIRE_EQUAL(coins.size(), 1U);
            BOOST_CHECK(coins[0].outpoint == COutPoint(resend_tx->vout[0].GetHash()));
        }
    }
}

// A wallet tx whose only outputs are fee outputs is never merged into a block
// tx: its inputs alone do not identify it, even when the block tx spends all
// of them and carries the same fee output. It is conflicted.
BOOST_FIXTURE_TEST_CASE(output_storage_fee_only_send_not_merged, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);

    const CTxOut fee{MakeFeeOutput(100 * COIN)};
    CMutableTransaction burn;
    burn.nVersion |= CTransaction::BLSCT_MARKER;
    burn.vin.emplace_back(r.coin_outpoint);
    burn.vout.push_back(fee);
    const CTransactionRef burn_tx{MakeTransactionRef(burn)};
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(burn_tx, {}, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(burn_tx);

    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction spend;
    spend.nVersion |= CTransaction::BLSCT_MARKER;
    spend.vin.emplace_back(r.coin_outpoint);
    spend.vin.emplace_back(COutPoint{InsecureRand256()});
    spend.vout.push_back(blsct::CreateOutput(other_address, 9 * COIN, "other payment").out);
    spend.vout.push_back(fee);
    const CTransactionRef spend_tx{MakeTransactionRef(spend)};

    r.wallet->transactionRemovedFromMempool(burn_tx, MemPoolRemovalReason::CONFLICT);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{spend_tx}};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    const CWalletTx* wtx = r.wallet->GetWalletTx(burn_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(!wtx->isConfirmed());
    BOOST_CHECK(wtx->isConflicted());
    BOOST_CHECK_EQUAL(r.wallet->GetTxDepthInMainChain(*wtx), -1);
    const CWalletTx* spend_wtx = r.wallet->GetWalletTx(spend_tx->GetHash());
    BOOST_REQUIRE(spend_wtx != nullptr);
    BOOST_CHECK(spend_wtx->isConfirmed());
    BOOST_CHECK(r.wallet->IsSpent(r.coin_outpoint));
}

// A wallet holding full transactions replaces its sends with the block tx a
// staker merged them into. That block tx carries one fee output for every
// sender it merged, so its fee is not this wallet's: the send it reports
// keeps the fee its replaced send paid, and sends to others what that send
// did. The block fee used to be reported whole, moving the other senders'
// fees out of the amount sent into this wallet's fee. What the wallet paid
// survives a reload, and stays out of the fields gettransaction lists.
BOOST_FIXTURE_TEST_CASE(full_tx_merged_block_reports_own_fee, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const CAmount own_fee{r.aggregate->GetBLSCTFee()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const auto amounts = [&](const CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(r.wallet->cs_wallet) {
        std::list<COutputEntry> received, sent;
        CAmount fee;
        CachedTxGetAmounts(*r.wallet, wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
        BOOST_REQUIRE_EQUAL(sent.size(), 1U);
        return std::make_pair(sent.front().amount, fee);
    };
    const auto [own_sent, fee] = amounts(*r.wallet->GetWalletTx(r.aggregate->GetHash()));
    BOOST_REQUIRE_EQUAL(fee, own_fee);

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    BOOST_REQUIRE(block_tx->GetBLSCTFee() != own_fee);
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) == nullptr);
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->m_own_fee == own_fee);
    const auto [merged_sent, merged_fee] = amounts(*wtx);
    BOOST_CHECK_EQUAL(merged_fee, own_fee);
    BOOST_CHECK_EQUAL(merged_sent, own_sent);

    DataStream stream;
    stream << *wtx;
    CWalletTx loaded{nullptr, TxStateInactive{}};
    stream >> loaded;
    BOOST_CHECK(loaded.m_own_fee == own_fee);
    BOOST_CHECK(loaded.mapValue.empty());

    // A malformed or out-of-range stored value is left out: the whole fee is
    // reported.
    for (const std::string& stored : {std::string{"x"}, std::string{"-1"}, ToString(MAX_MONEY + 1)}) {
        BOOST_TEST_CONTEXT("ownfee " << stored)
        {
            CWalletTx corrupt{wtx->tx, TxStateInactive{}};
            corrupt.mapValue["ownfee"] = stored;
            DataStream corrupt_stream;
            corrupt_stream << corrupt;
            CWalletTx corrupt_loaded{nullptr, TxStateInactive{}};
            corrupt_stream >> corrupt_loaded;
            BOOST_CHECK(!corrupt_loaded.m_own_fee);
        }
    }
}

// When the block tx also spends a coin of ours that none of the replaced
// sends spends (a send the wallet holds no record of), the replaced sends'
// fees are not all this wallet paid, and the share that send paid cannot be
// told. No own fee is recorded, so the whole block fee is reported.
BOOST_FIXTURE_TEST_CASE(full_tx_merged_block_unrecorded_own_input, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);

    CMutableTransaction funding;
    funding.nVersion |= CTransaction::BLSCT_MARKER;
    funding.vout.push_back(blsct::CreateOutput(r.address, 10 * COIN, "second coin").out);
    BOOST_REQUIRE(r.wallet->AddToWallet(MakeTransactionRef(funding), TxStateConfirmed{InsecureRand256(), 1, 0}));
    const COutPoint second_coin{funding.vout[0].GetHash()};

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);

    CMutableTransaction merged{*MakeMergedBlockTx(r, COIN)};
    merged.vin.emplace_back(second_coin);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeTransactionRef(merged)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) == nullptr);
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(!wtx->m_own_fee);
    std::list<COutputEntry> received, sent;
    CAmount fee;
    CachedTxGetAmounts(*r.wallet, *wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
    BOOST_CHECK_EQUAL(fee, block_tx->GetBLSCTFee());
}

//! Two sends of `r.wallet`, recorded and in the mempool, each paying its own
//! fee: the first spends the wallet's coin, the second the first's change.
//! Both changes go to the change account and add up to the coin, so a block tx
//! merging the two has change outputs equal to its debit unless it leaves out
//! the first change, which it spends itself.
static std::pair<CTransactionRef, CTransactionRef> RecordOwnSendChain(const OwnAggregate& r) EXCLUSIVE_LOCKS_REQUIRED(r.wallet->cs_wallet, r.cover_wallet->cs_wallet)
{
    const auto change_address = std::get<blsct::DoublePublicKey>(r.wallet->GetBLSCTKeyMan()->GetNewDestination(blsct::CHANGE_ACCOUNT).value());
    const auto payee = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction first;
    first.nVersion |= CTransaction::BLSCT_MARKER;
    first.vin.emplace_back(r.coin_outpoint);
    first.vout.push_back(blsct::CreateOutput(change_address, 60 * COIN, "first change").out);
    first.vout.push_back(blsct::CreateOutput(payee, 39 * COIN, "first payment").out);
    first.vout.push_back(MakeFeeOutput(COIN / 100));
    CMutableTransaction second;
    second.nVersion |= CTransaction::BLSCT_MARKER;
    second.vin.emplace_back(COutPoint{first.vout[0].GetHash()});
    second.vout.push_back(blsct::CreateOutput(change_address, 40 * COIN, "second change").out);
    second.vout.push_back(blsct::CreateOutput(payee, 19 * COIN, "second payment").out);
    second.vout.push_back(MakeFeeOutput(3 * COIN / 100));
    const std::pair<CTransactionRef, CTransactionRef> sends{MakeTransactionRef(first), MakeTransactionRef(second)};
    for (const CTransactionRef& send : {sends.first, sends.second}) {
        BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(send, {}, {}, std::nullopt));
        r.wallet->transactionAddedToMempool(send);
    }
    return sends;
}

//! The block tx a staker builds merging `txs` with another sender's send: the
//! inputs and non-fee outputs of them all, and one fee output of `fee`.
static CTransactionRef MergeWithOtherSender(const OwnAggregate& r, const std::vector<CTransactionRef>& txs, CAmount fee) EXCLUSIVE_LOCKS_REQUIRED(r.cover_wallet->cs_wallet)
{
    const auto other_address = std::get<blsct::DoublePublicKey>(r.cover_wallet->GetBLSCTKeyMan()->GetNewDestination(0).value());
    CMutableTransaction merged;
    merged.nVersion |= CTransaction::BLSCT_MARKER;
    for (const CTransactionRef& tx : txs) {
        merged.vin.insert(merged.vin.end(), tx->vin.begin(), tx->vin.end());
        for (const CTxOut& out : tx->vout) {
            if (!out.IsFee()) merged.vout.push_back(out);
        }
    }
    merged.vin.emplace_back(COutPoint{InsecureRand256()});
    merged.vout.push_back(blsct::CreateOutput(other_address, COIN, "other sender").out);
    merged.vout.push_back(MakeFeeOutput(fee));
    return MakeTransactionRef(merged);
}

// A chain of our sends merged with another sender's send: the block tx
// replaces both sends, and its debit leaves out the input of the second that
// spends the first's change, which the block tx creates. The sends account for
// all of it, so the wallet's fee is the fees both sends paid.
BOOST_FIXTURE_TEST_CASE(full_tx_merged_block_own_chain_fee, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const auto [first, second] = RecordOwnSendChain(r);
    const CAmount own_fee{first->GetBLSCTFee() + second->GetBLSCTFee()};

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MergeWithOtherSender(r, {first, second}, 5 * COIN / 100)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(first->GetHash()) == nullptr);
    BOOST_CHECK(r.wallet->GetWalletTx(second->GetHash()) == nullptr);
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->m_own_fee == own_fee);
    std::list<COutputEntry> received, sent;
    CAmount fee;
    CachedTxGetAmounts(*r.wallet, *wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
    BOOST_CHECK_EQUAL(fee, own_fee);
}

// A block tx that replaced our sends, unconfirmed again after a reorg, which
// the next staker merges with another sender's send: the new block tx replaces
// it, and what we paid is still the fee it recorded as ours, not its whole fee.
// The first send's change is an intermediate of the replaced block tx; counted
// as its change, it made the change match the debit, so no fee was ours. (The
// node keeps such a block tx, which spends an output it creates, out of its
// mempool, so it is not put back there here.)
BOOST_FIXTURE_TEST_CASE(full_tx_remerged_block_keeps_own_fee, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    const auto [first, second] = RecordOwnSendChain(r);
    const CAmount own_fee{first->GetBLSCTFee() + second->GetBLSCTFee()};

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MergeWithOtherSender(r, {first, second}, 5 * COIN / 100)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_REQUIRE(wtx->m_own_fee == own_fee);
    r.wallet->blockDisconnected(block.Info());
    BOOST_REQUIRE(!wtx->isConfirmed());

    const TestBlock next_block{{MergeWithOtherSender(r, {block_tx}, 7 * COIN / 100)}};
    const CTransactionRef& next_block_tx{next_block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, next_block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(block_tx->GetHash()) == nullptr);
    const CWalletTx* next_wtx = r.wallet->GetWalletTx(next_block_tx->GetHash());
    BOOST_REQUIRE(next_wtx != nullptr);
    BOOST_CHECK(next_wtx->m_own_fee == own_fee);
    std::list<COutputEntry> received, sent;
    CAmount fee;
    CachedTxGetAmounts(*r.wallet, *next_wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
    BOOST_CHECK_EQUAL(fee, own_fee);
}

// The wallet holds our send and an aggregate merging it that it saw before
// either was mined, and a block tx merges that aggregate: both are replaced,
// spending our coin once between them. The send paid its fee as part of the
// aggregate's, which holds no own fee, so the aggregate's whole fee is ours,
// and the coin both spend is debited once.
BOOST_FIXTURE_TEST_CASE(full_tx_merged_block_counts_nested_send_once, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    const CTransactionRef outer{MakeMergedBlockTx(r, COIN)};
    r.wallet->transactionAddedToMempool(outer);
    const CWalletTx* outer_wtx = r.wallet->GetWalletTx(outer->GetHash());
    BOOST_REQUIRE(outer_wtx != nullptr);
    BOOST_REQUIRE(!outer_wtx->m_own_fee);

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MergeWithOtherSender(r, {outer}, 7 * COIN / 100)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) == nullptr);
    BOOST_CHECK(r.wallet->GetWalletTx(outer->GetHash()) == nullptr);
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->m_own_fee == outer->GetBLSCTFee());
    std::list<COutputEntry> received, sent;
    CAmount fee;
    CachedTxGetAmounts(*r.wallet, *wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
    BOOST_CHECK_EQUAL(fee, outer->GetBLSCTFee());
}

// A swap taker records the swap with an own fee of zero, as the maker's half
// funds the whole fee, also once the sync callback has added the swap first.
// A block tx merging the swap then reports none of its fee as ours either,
// rather than the swap's whole fee.
BOOST_FIXTURE_TEST_CASE(full_tx_merged_block_keeps_zero_own_fee, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get(), /*cover_pays_wallet=*/false, /*output_storage=*/false);
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    BOOST_REQUIRE(r.aggregate->GetBLSCTFee() > 0);
    const auto fee_of = [&](const CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(r.wallet->cs_wallet) {
        std::list<COutputEntry> received, sent;
        CAmount fee;
        CachedTxGetAmounts(*r.wallet, wtx, received, sent, fee, ISMINE_ALL, /*include_change=*/false);
        return fee;
    };

    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, /*own_fee=*/0));
    const CWalletTx* swap_wtx = r.wallet->GetWalletTx(r.aggregate->GetHash());
    BOOST_REQUIRE(swap_wtx != nullptr);
    BOOST_CHECK(swap_wtx->m_own_fee == CAmount{0});
    BOOST_CHECK_EQUAL(fee_of(*swap_wtx), 0);

    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
    const CTransactionRef& block_tx{block.block.vtx[0]};
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());

    BOOST_CHECK(r.wallet->GetWalletTx(r.aggregate->GetHash()) == nullptr);
    const CWalletTx* wtx = r.wallet->GetWalletTx(block_tx->GetHash());
    BOOST_REQUIRE(wtx != nullptr);
    BOOST_CHECK(wtx->m_own_fee == CAmount{0});
    BOOST_CHECK_EQUAL(fee_of(*wtx), 0);
}

// An output row names the transaction that carries it: the mempool send while
// unconfirmed, then the block transaction the staker merged it into once that
// confirms. Back in the mempool after a disconnect, the latest mempool holder
// is named.
BOOST_FIXTURE_TEST_CASE(output_storage_txid_follows_holder, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    OwnAggregate r = MakeOwnAggregate(m_node.chain.get());
    LOCK2(r.wallet->cs_wallet, r.cover_wallet->cs_wallet);
    AddFeeOutput(r);
    const uint256 txid{r.aggregate->GetHash()};
    const auto change_txid = [&] {
        const CWalletOutput* change = r.wallet->GetWalletOutput(r.change_outpoint);
        BOOST_REQUIRE(change != nullptr);
        return change->m_txid;
    };

    BOOST_REQUIRE(r.wallet->RecordBroadcastTransaction(r.aggregate, r.own_half_outputs, {}, std::nullopt));
    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK_EQUAL(change_txid(), txid);

    r.wallet->transactionRemovedFromMempool(r.aggregate, MemPoolRemovalReason::BLOCK);
    r.wallet->SetBirthTime(0);
    const TestBlock block{{MakeMergedBlockTx(r, COIN)}};
    const uint256 block_txid{block.block.vtx[0]->GetHash()};
    BOOST_REQUIRE(block_txid != txid);
    r.wallet->blockConnected(ChainstateRole::NORMAL, block.Info());
    BOOST_CHECK_EQUAL(change_txid(), block_txid);

    // A mempool delivery of the merged send does not displace the confirmed
    // holder.
    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK_EQUAL(change_txid(), block_txid);

    // Disconnected, the latest mempool holder is named.
    r.wallet->blockDisconnected(block.Info());
    r.wallet->transactionAddedToMempool(r.aggregate);
    BOOST_CHECK_EQUAL(change_txid(), txid);
    r.wallet->transactionAddedToMempool(block.block.vtx[0]);
    BOOST_CHECK_EQUAL(change_txid(), block_txid);
}

// A row written before m_txid existed reads back with it null.
BOOST_AUTO_TEST_CASE(output_storage_txid_legacy_serialization)
{
    CWalletOutput wout(std::make_shared<const CTxOut>(CTxOut(COIN, CScript() << OP_TRUE)), TxStateInactive{});
    wout.m_txid = uint256::ONE;

    DataStream current;
    current << wout;
    CWalletOutput read_back(nullptr, TxStateInactive{});
    current >> read_back;
    BOOST_CHECK_EQUAL(read_back.m_txid, uint256::ONE);

    // The privacy score is serialized after m_txid, so a row written before
    // either existed lacks both trailing fields.
    DataStream legacy;
    legacy << wout;
    std::vector<std::byte> bytes{legacy.begin(), legacy.end()};
    const size_t score_size{sizeof(PrivacyMilliBits)};

    // Row with m_txid but no privacy score.
    std::vector<std::byte> with_txid{bytes.begin(), bytes.end() - score_size};
    DataStream no_score{with_txid};
    CWalletOutput txid_row(nullptr, TxStateInactive{});
    no_score >> txid_row;
    BOOST_CHECK_EQUAL(txid_row.m_txid, uint256::ONE);
    BOOST_CHECK(!txid_row.m_privacy_milli_bits.has_value());

    // Row with neither.
    std::vector<std::byte> pre_txid{bytes.begin(), bytes.end() - score_size - uint256::size()};
    DataStream truncated{pre_txid};
    CWalletOutput legacy_row(nullptr, TxStateInactive{});
    truncated >> legacy_row;
    BOOST_CHECK(legacy_row.m_txid.IsNull());
    BOOST_CHECK(!legacy_row.m_privacy_milli_bits.has_value());
}

// BackfillOutputTxids() names the transaction of a confirmed legacy row from
// its block, and leaves a row it cannot place there unresolved.
BOOST_FIXTURE_TEST_CASE(output_storage_txid_backfill, TestChain100Setup)
{
    const uint256 block_hash{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain()[1]->GetBlockHash())};
    CBlock block;
    BOOST_REQUIRE(m_node.chain->findBlock(block_hash, interfaces::FoundBlock().data(block)));
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
    const CTransactionRef& coinbase{block.vtx[0]};

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);
    LOCK(wallet->cs_wallet);

    const COutPoint in_block{coinbase->GetOutputId(0)};
    BOOST_REQUIRE(wallet->AddToWallet(in_block, std::make_shared<const CTxOut>(coinbase->vout[0]),
                                      TxStateConfirmed{block_hash, 1, 0}, nullptr, true, false, TxStateInactive{}, true) != nullptr);
    // Claims the block's second transaction, which it does not have.
    const COutPoint bad_position{InsecureRand256()};
    BOOST_REQUIRE(wallet->AddToWallet(bad_position, std::make_shared<const CTxOut>(coinbase->vout[0]),
                                      TxStateConfirmed{block_hash, 1, 1}, nullptr, true, false, TxStateInactive{}, false) != nullptr);
    // Claims the coinbase, which does not carry it.
    const COutPoint not_in_tx{InsecureRand256()};
    BOOST_REQUIRE(wallet->AddToWallet(not_in_tx, std::make_shared<const CTxOut>(coinbase->vout[0]),
                                      TxStateConfirmed{block_hash, 1, 0}, nullptr, true, false, TxStateInactive{}, false) != nullptr);
    // Unconfirmed: resolved only when its transaction is delivered again.
    const COutPoint unconfirmed{InsecureRand256()};
    BOOST_REQUIRE(wallet->AddToWallet(unconfirmed, std::make_shared<const CTxOut>(coinbase->vout[0]),
                                      TxStateInMempool{}, nullptr, true, false, TxStateInactive{}, false) != nullptr);
    for (const COutPoint& op : {in_block, bad_position, not_in_tx, unconfirmed}) {
        BOOST_REQUIRE(wallet->mapOutputs.at(op).m_txid.IsNull());
    }

    wallet->BackfillOutputTxids();
    BOOST_CHECK_EQUAL(wallet->mapOutputs.at(in_block).m_txid, coinbase->GetHash());
    BOOST_CHECK(wallet->mapOutputs.at(bad_position).m_txid.IsNull());
    BOOST_CHECK(wallet->mapOutputs.at(not_in_tx).m_txid.IsNull());
    BOOST_CHECK(wallet->mapOutputs.at(unconfirmed).m_txid.IsNull());
}

// StoredOutputIsChange() hides a stripped BLSCT mapOutputs change row only
// when its transaction also spent one of our own outputs in a spend no CWalletTx
// of ours explains; genuine receives to a change address (or post-funding
// rescan change whose spend is unknown) and receive-subaddress outputs of a
// spending tx stay visible.
BOOST_FIXTURE_TEST_CASE(output_storage_stored_output_is_change, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    auto* blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    const auto recv_addr = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    const auto change_addr = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(blsct::CHANGE_ACCOUNT).value());

    const uint256 block1{InsecureRand256()};
    const uint256 block2{InsecureRand256()};
    const uint256 funding_txid{InsecureRand256()};
    const uint256 spend_txid{InsecureRand256()};
    const uint256 external_txid{InsecureRand256()};

    auto add_stored = [&](const blsct::DoublePublicKey& dest, CAmount amount, const uint256& block_hash, int height, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        const CTxOut txout = blsct::CreateOutput(dest, amount, "").out;
        const COutPoint op{txout.GetHash()};
        BOOST_REQUIRE(wallet->AddToWallet(op, std::make_shared<const CTxOut>(txout),
                                          TxStateConfirmed{block_hash, height, 0}, nullptr, true, false,
                                          TxStateInactive{}, false, uint256{}, txid) != nullptr);
        const CWalletOutput& stored = wallet->mapOutputs.at(op);
        BOOST_REQUIRE(!stored.out->HasBLSCTRangeProof());
        BOOST_REQUIRE(stored.out->HasBLSCTKeys());
        return op;
    };

    // A funding coin of ours, spent by spend_txid.
    const COutPoint funding_op = add_stored(recv_addr, 50 * COIN, block1, 1, funding_txid);
    BOOST_REQUIRE(wallet->AddToWallet(funding_op, nullptr, TxStateInactive{}, nullptr, true, false,
                                      TxStateConfirmed{block2, 2, 0}, false, spend_txid) != nullptr);

    // Stripped change output created by spend_txid (which spent funding_op).
    const COutPoint change_from_spend = add_stored(change_addr, 30 * COIN, block2, 2, spend_txid);
    // Stripped output paying a change address from an external tx (no own spend).
    const COutPoint receive_to_change = add_stored(change_addr, 10 * COIN, block2, 2, external_txid);
    // Stripped output paying a receive address in spend_txid (not change).
    const COutPoint receive_from_spend = add_stored(recv_addr, 5 * COIN, block2, 2, spend_txid);
    // Legacy change row with no m_txid recorded.
    const COutPoint change_no_txid = add_stored(change_addr, 2 * COIN, block2, 2, uint256{});

    // OutputIsChange() itself still gates on HasBLSCTRangeProof() so it does
    // not hide real receives to getrawchangeaddress.
    for (const COutPoint& op : {change_from_spend, receive_to_change, receive_from_spend, change_no_txid}) {
        BOOST_CHECK(!OutputIsChange(*wallet, *wallet->mapOutputs.at(op).out));
    }

    const std::set<uint256> spent_by_txids{OutputSpentByTxids(*wallet)};
    BOOST_CHECK(spent_by_txids.contains(spend_txid));
    BOOST_CHECK(!spent_by_txids.contains(external_txid));

    BOOST_CHECK(StoredOutputIsChange(*wallet, wallet->mapOutputs.at(change_from_spend), spent_by_txids));
    BOOST_CHECK(!StoredOutputIsChange(*wallet, wallet->mapOutputs.at(receive_to_change), spent_by_txids));
    BOOST_CHECK(!StoredOutputIsChange(*wallet, wallet->mapOutputs.at(receive_from_spend), spent_by_txids));
    BOOST_CHECK(!StoredOutputIsChange(*wallet, wallet->mapOutputs.at(change_no_txid), spent_by_txids));

    // A send of our own merged into a block tx: the coin names the block tx as
    // its spender, but our CWalletTx spends it. The send's change is covered by
    // that CWalletTx, so another output of the block tx on the change address
    // is a payment to us.
    const uint256 merged_txid{InsecureRand256()};
    wallet->SetLastBlockProcessed(2, block2);
    auto spend_stored = [&](const COutPoint& op, const uint256& spent_by) {
        BOOST_REQUIRE(wallet->AddToWallet(op, nullptr, TxStateInactive{}, nullptr, true, false,
                                          TxStateConfirmed{block2, 2, 0}, false, spent_by) != nullptr);
    };
    const COutPoint own_coin = add_stored(recv_addr, 20 * COIN, block1, 1, funding_txid);
    spend_stored(own_coin, merged_txid);
    CMutableTransaction own_send;
    own_send.vin.emplace_back(own_coin);
    own_send.vout.emplace_back();
    BOOST_REQUIRE(wallet->AddToWallet(MakeTransactionRef(own_send), TxStateConfirmed{block2, 2, 1}) != nullptr);
    const COutPoint payment_in_merged = add_stored(change_addr, 3 * COIN, block2, 2, merged_txid);

    const std::set<uint256> explained{OutputSpentByTxids(*wallet)};
    BOOST_CHECK(!explained.contains(merged_txid));
    BOOST_CHECK(!StoredOutputIsChange(*wallet, wallet->mapOutputs.at(payment_in_merged), explained));

    // The block tx also spends a coin none of our CWalletTxs explains, as when
    // it merged the send of another copy of this wallet too.
    const COutPoint sibling_coin = add_stored(recv_addr, 15 * COIN, block1, 1, funding_txid);
    spend_stored(sibling_coin, merged_txid);

    const std::set<uint256> unexplained{OutputSpentByTxids(*wallet)};
    BOOST_CHECK(unexplained.contains(merged_txid));
    BOOST_CHECK(StoredOutputIsChange(*wallet, wallet->mapOutputs.at(payment_in_merged), unexplained));

    // Which states of an own tx spending the coin explain the recorded spend.
    // One that is not the recorded spender must be confirmed or in the mempool:
    // a send of ours that was replaced or evicted says nothing about the tx of
    // another copy of this wallet that spent the coin afterwards.
    const auto explains = [&](const TxState& state, bool own_is_spender) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        const COutPoint coin = add_stored(recv_addr, COIN, block1, 1, funding_txid);
        CMutableTransaction own;
        own.vin.emplace_back(coin);
        own.vout.emplace_back();
        const CTransactionRef tx{MakeTransactionRef(own)};
        const uint256 spent_by{own_is_spender ? tx->GetHash().ToUint256() : InsecureRand256()};
        spend_stored(coin, spent_by);
        BOOST_REQUIRE(wallet->AddToWallet(tx, state) != nullptr);
        return !OutputSpentByTxids(*wallet).contains(spent_by);
    };
    BOOST_CHECK(explains(TxStateInMempool{}, /*own_is_spender=*/false));
    BOOST_CHECK(!explains(TxStateInactive{}, /*own_is_spender=*/false));
    BOOST_CHECK(!explains(TxStateInactive{/*abandoned=*/true}, /*own_is_spender=*/false));
    BOOST_CHECK(!explains(TxStateConflicted{block2, 2}, /*own_is_spender=*/false));
    BOOST_CHECK(explains(TxStateInactive{}, /*own_is_spender=*/true));
}

BOOST_AUTO_TEST_SUITE_END()
