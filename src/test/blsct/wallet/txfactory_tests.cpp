// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/blinding_key.h>
#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/verification.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <wallet/receive.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>

BOOST_AUTO_TEST_SUITE(blsct_txfactory_tests)

static CAmount GetFeeValue(const CTransaction& tx)
{
    for (const auto& vout : tx.vout) {
        if (vout.scriptPubKey.IsFee()) return vout.nValue;
    }
    return 0;
}

static std::optional<size_t> FindOutputIndex(const CMutableTransaction& tx, const uint256& outputHash)
{
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        if (tx.vout[i].GetHash() == outputHash) return i;
    }
    return std::nullopt;
}

// The minimum fee an already-built transaction has to carry: the same
// weight x rate product `blsct::VerifyTx` enforces as a floor. Uses the rate
// the factory builds with, so the two cannot drift apart under the test.
static CAmount RequiredFee(const CTransaction& tx)
{
    return static_cast<CAmount>(blsct::GetTransactionWeight(tx)) * ::BLSCT_DEFAULT_FEE;
}

BOOST_FIXTURE_TEST_CASE(ismine_test, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    auto out = blsct::CreateOutput(recvAddress, 1000, "test");
    BOOST_CHECK(blsct_km->IsMine(out.out));

    auto hashId = blsct_km->GetHashId(out.out);
    blsct::SubAddress subAddressId;

    BOOST_REQUIRE(hashId.has_value());
    BOOST_CHECK(blsct_km->GetSubAddress(*hashId, subAddressId));

    auto result = blsct_km->RecoverOutputs({out.out});

    BOOST_CHECK(result.is_completed);
    auto xs = result.amounts;
    BOOST_CHECK(xs.size() == 1);
    BOOST_CHECK(xs[0].amount == 1000);
    BOOST_CHECK(xs[0].message == "test");
}

BOOST_FIXTURE_TEST_CASE(createtransaction_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    wallet::CWallet* wallet(new wallet::CWallet(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()));
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);
    TxValidationState tx_state;

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    tx.AddOutput(recvAddress, 900 * COIN, "test");

    auto finalTx = tx.BuildTx();

    BOOST_CHECK(finalTx.has_value());
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));
    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    const CAmount expected_change = 1000 * COIN - 900 * COIN - fee;
    BOOST_REQUIRE(fee > 0);
    // The fixpoint accepts any fee that COVERS the requirement, since the
    // consensus rule is a floor and an exact-equality exit cannot terminate.
    // An ordinary send must still settle on exactly the minimum: the relaxed
    // acceptance must not let the common path start over-paying.
    BOOST_CHECK_EQUAL(fee, RequiredFee(CTransaction(finalTx->tx)));

    bool fFoundChange = false;

    // Wallet does not have the coins available yet
    BOOST_CHECK(blsct::TxFactory::CreateTransaction(wallet, wallet->GetOrCreateBLSCTKeyMan(), blsct::CreateTransactionData{recvAddress, 900 * COIN, "test"}) == std::nullopt);

    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);

    for (auto& res : result.amounts) {
        if (res.message == "Change" && res.amount == expected_change) fFoundChange = true;
    }

    BOOST_CHECK(fFoundChange);

    wallet->transactionAddedToMempool(MakeTransactionRef(finalTx->tx));

    // Wallet does not have the coins available yet (not confirmed in block)
    BOOST_CHECK(blsct::TxFactory::CreateTransaction(wallet, wallet->GetOrCreateBLSCTKeyMan(), blsct::CreateTransactionData{recvAddress, 900 * COIN, "test"}) == std::nullopt);
}

BOOST_FIXTURE_TEST_CASE(createtransaction_subtractfee_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sffa", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    wallet::CWallet* wallet(new wallet::CWallet(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()));
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);
    TxValidationState tx_state;

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    // Send 900, subtracting the fee from the recipient's amount.
    tx.AddOutput(recvAddress, 900 * COIN, "test", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);

    auto finalTx = tx.BuildTx();

    BOOST_REQUIRE(finalTx.has_value());
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));

    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    BOOST_REQUIRE(fee > 0);

    // subtract-fee semantics: the recipient bears the fee (receives
    // amount - fee), and the change is exactly inputs - requested amount,
    // independent of the fee -- i.e. the wallet spends exactly the requested
    // amount. (Without the flag the recipient would receive the full 900 and
    // the change would be 100 - fee.)
    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    bool foundRecipient = false;
    bool foundChange = false;
    for (auto& res : result.amounts) {
        if (res.message == "test") {
            foundRecipient = true;
            BOOST_CHECK_EQUAL(res.amount, 900 * COIN - fee);
        }
        if (res.message == "Change") {
            foundChange = true;
            BOOST_CHECK_EQUAL(res.amount, 1000 * COIN - 900 * COIN);
        }
    }
    BOOST_CHECK(foundRecipient);
    BOOST_CHECK(foundChange);
}

// A subtract-fee recipient alongside an ordinary one. The deferred recipient is
// materialized once the fee is known, and that materialization must ADD to the
// token's output total rather than replace it -- the ordinary output's amount is
// already in there. Replacing it makes input selection and change work from a
// total that is short by the other output, so the committed outputs no longer
// balance against the inputs and the transaction cannot verify.
//
// Reachable through the external API, whose `build_ctx` takes a list of
// BlsctTxOut and lets any one of them set subtract_fee_from_amount.
BOOST_FIXTURE_TEST_CASE(createtransaction_subtractfee_with_other_output_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sffa_other", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    COutPoint outpoint{Txid::FromUint256(InsecureRand256())};
    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        Coin coin;
        coin.nHeight = 1;
        coin.out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test").out;
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    auto tx = blsct::TxFactory(blsct_km);
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    tx.AddOutput(recvAddress, 100 * COIN, "plain");
    tx.AddOutput(recvAddress, 800 * COIN, "sffa", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);

    auto finalTx = tx.BuildTx();
    BOOST_REQUIRE(finalTx.has_value());

    TxValidationState tx_state;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));

    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    BOOST_REQUIRE(fee > 0);

    // The plain output is paid in full, the deferred one bears the whole fee,
    // and the change is what is left of the input once both are paid.
    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    bool foundPlain = false;
    bool foundSffa = false;
    bool foundChange = false;
    CAmount recovered = 0;
    for (auto& res : result.amounts) {
        recovered += res.amount;
        if (res.message == "plain") {
            foundPlain = true;
            BOOST_CHECK_EQUAL(res.amount, 100 * COIN);
        }
        if (res.message == "sffa") {
            foundSffa = true;
            BOOST_CHECK_EQUAL(res.amount, 800 * COIN - fee);
        }
        if (res.message == "Change") {
            foundChange = true;
            BOOST_CHECK_EQUAL(res.amount, 1000 * COIN - 100 * COIN - 800 * COIN);
        }
    }
    BOOST_CHECK(foundPlain);
    BOOST_CHECK(foundSffa);
    BOOST_CHECK(foundChange);
    // Everything the input carried is accounted for by the recovered outputs
    // plus the explicit fee output.
    BOOST_CHECK_EQUAL(recovered + fee, 1000 * COIN);
}

// subtract-fee "send everything": the recipient gets the whole input minus the
// fee and there is no change output. This is the same shape the `consolidate`
// RPC builds (one output back to self, fee taken from the merged amount), so it
// guards that path too.
BOOST_FIXTURE_TEST_CASE(createtransaction_subtractfee_sendmax_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sffa_max", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    wallet::CWallet* wallet(new wallet::CWallet(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()));
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);
    TxValidationState tx_state;

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    // Send the entire input, subtracting the fee: no change output can exist.
    tx.AddOutput(recvAddress, 1000 * COIN, "test", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);

    auto finalTx = tx.BuildTx();

    BOOST_REQUIRE(finalTx.has_value());
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));

    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    BOOST_REQUIRE(fee > 0);

    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    bool foundRecipient = false;
    for (auto& res : result.amounts) {
        if (res.message == "test") {
            foundRecipient = true;
            BOOST_CHECK_EQUAL(res.amount, 1000 * COIN - fee);
        }
        // There must be no change output.
        BOOST_CHECK(res.message != "Change");
    }
    BOOST_CHECK(foundRecipient);
}

// `additionalFee` on the subtract-fee path of BuildTx: two identical
// single-output subtract-fee builds must differ in fee output by exactly the
// additionalFee, with the recipient output reduced by the same amount. This is
// the factory arithmetic the aggregated `consolidate` RPC relies on to fund
// its cover candidates out of the merged amount; the RPC itself is covered by
// the functional tests.
BOOST_FIXTURE_TEST_CASE(createtransaction_subtractfee_additionalfee_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sffa_extra", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    wallet::CWallet* wallet(new wallet::CWallet(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()));
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }
    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};

    const CAmount extra = 1234567;
    CAmount fee_plain = 0, fee_extra = 0, amount_plain = 0, amount_extra = 0;
    for (const CAmount additional : {CAmount{0}, extra}) {
        auto tx = blsct::TxFactory(blsct_km);
        BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));
        tx.AddOutput(recvAddress, 1000 * COIN, "test", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);

        auto finalTx = tx.BuildTx(/*nBLSCTDefaultFee=*/std::nullopt, additional);
        BOOST_REQUIRE(finalTx.has_value());
        TxValidationState tx_state;
        BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));

        const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
        auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
        CAmount recipient = 0;
        for (auto& res : result.amounts) {
            if (res.message == "test") recipient = res.amount;
        }
        BOOST_REQUIRE(recipient > 0);
        if (additional == 0) {
            fee_plain = fee;
            amount_plain = recipient;
        } else {
            fee_extra = fee;
            amount_extra = recipient;
        }
    }
    // Both builds have identical shape (1-in/1-out + fee output), so the whole
    // additionalFee lands in the fee output and comes out of the recipient.
    BOOST_CHECK_EQUAL(fee_extra, fee_plain + extra);
    BOOST_CHECK_EQUAL(amount_extra, amount_plain - extra);
}

// A subtract-fee output whose amount is exactly the fee would be reduced to
// zero. CreateOutput emits a zero amount as a keyless, proofless OP_RETURN, so
// such a build cannot balance: it must fail rather than return a transaction
// that does not verify.
BOOST_FIXTURE_TEST_CASE(createtransaction_subtractfee_reduced_to_zero_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sffa_zero", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto add_coin = [&](const CAmount amount) {
        COutPoint outpoint{Txid::FromUint256(InsecureRand256())};
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        Coin coin;
        coin.nHeight = 1;
        coin.out = blsct::CreateOutput(recvAddress, amount, "test").out;
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
        return outpoint;
    };

    // The fee of a 1-in/1-out subtract-fee build: the whole input sent, so no
    // change output exists, the same shape as the build below.
    CAmount fee = 0;
    {
        const COutPoint outpoint = add_coin(1000 * COIN);
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        auto tx = blsct::TxFactory(blsct_km);
        BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));
        tx.AddOutput(recvAddress, 1000 * COIN, "test", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);
        auto finalTx = tx.BuildTx();
        BOOST_REQUIRE(finalTx.has_value());
        fee = GetFeeValue(CTransaction(finalTx->tx));
        BOOST_REQUIRE(fee > 0);
    }

    // Spend an input worth exactly that fee, subtracting the fee from an output
    // of the same amount: the recipient would receive nothing.
    const COutPoint outpoint = add_coin(fee);
    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    auto tx = blsct::TxFactory(blsct_km);
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));
    tx.AddOutput(recvAddress, fee, "test", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);
    BOOST_CHECK(!tx.BuildTx().has_value());
}

// BuildTx randomises vout order, so the recipient output sits at no fixed
// position. The factory must say which output pays the destination: callers
// hand that hash out as the payment handle, and pointing it at the change --
// or at the fee output, which block aggregation merges away and which
// therefore never appears on chain -- silently tracks the wrong money.
BOOST_FIXTURE_TEST_CASE(buildtx_reports_recipient_output_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_recipient", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    tx.AddOutput(recvAddress, 900 * COIN, "memo-to-recipient");

    auto finalTx = tx.BuildTx();
    BOOST_REQUIRE(finalTx.has_value());

    // The reported hash must belong to this transaction, and never to the fee
    // output.
    const auto recipientIndex = FindOutputIndex(finalTx->tx, finalTx->recipientOutputHash);
    BOOST_REQUIRE(recipientIndex.has_value());
    BOOST_CHECK(!finalTx->tx.vout[*recipientIndex].scriptPubKey.IsFee());

    // It is the output carrying the recipient's memo and the requested amount
    // -- not the "Change" output.
    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    bool checkedRecipient = false;
    for (auto& res : result.amounts) {
        if (res.id != *recipientIndex) continue;
        checkedRecipient = true;
        BOOST_CHECK_EQUAL(res.message, "memo-to-recipient");
        BOOST_CHECK_EQUAL(res.amount, 900 * COIN);
    }
    BOOST_CHECK(checkedRecipient);
}

// Same guarantee with subtractfeefromamount, where the recipient output is
// built last and appended AFTER the change output: the recipient was not even
// at pre-shuffle vout[0], so a positional recovery reports the change output
// every time.
BOOST_FIXTURE_TEST_CASE(buildtx_reports_recipient_output_subtractfee_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_recipient_sffa", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    tx.AddOutput(recvAddress, 900 * COIN, "memo-to-recipient", TokenId(), blsct::NORMAL, 0, /*fSubtractFeeFromAmount=*/true);

    auto finalTx = tx.BuildTx();
    BOOST_REQUIRE(finalTx.has_value());

    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    BOOST_REQUIRE(fee > 0);

    const auto recipientIndex = FindOutputIndex(finalTx->tx, finalTx->recipientOutputHash);
    BOOST_REQUIRE(recipientIndex.has_value());
    BOOST_CHECK(!finalTx->tx.vout[*recipientIndex].scriptPubKey.IsFee());

    // The recipient bears the fee, so it is the output holding (amount - fee).
    // The change output holds the full 100 COIN and must not be reported.
    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    bool checkedRecipient = false;
    for (auto& res : result.amounts) {
        if (res.id != *recipientIndex) continue;
        checkedRecipient = true;
        BOOST_CHECK_EQUAL(res.message, "memo-to-recipient");
        BOOST_CHECK_EQUAL(res.amount, 900 * COIN - fee);
    }
    BOOST_CHECK(checkedRecipient);
}

BOOST_FIXTURE_TEST_CASE(addinput_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};

    Coin coin;
    auto out = blsct::CreateOutput(recvAddress, 1000 * COIN, "test");
    coin.nHeight = 1;
    coin.out = out.out;

    auto tx = blsct::TxFactory(blsct_km);

    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    BOOST_CHECK(tx.AddInput(coins_view_cache, outpoint));

    tx.AddOutput(recvAddress, 900 * COIN, "test");

    auto finalTx = tx.BuildTx();
    TxValidationState tx_state;

    BOOST_CHECK(finalTx.has_value());
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));
    const CAmount first_fee = GetFeeValue(CTransaction(finalTx->tx));
    const CAmount expected_change = 1000 * COIN - 900 * COIN - first_fee;
    BOOST_REQUIRE(first_fee > 0);

    bool fFoundChange = false;
    uint32_t nChangePosition = 0;

    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);

    for (auto& res : result.amounts) {
        if (res.message == "Change" && res.amount == expected_change) {
            fFoundChange = true;
            nChangePosition = res.id;
        }
    }

    BOOST_CHECK(fFoundChange);

    wallet->transactionAddedToMempool(MakeTransactionRef(finalTx->tx));

    auto wtx = wallet->GetWalletTx(finalTx->tx.GetHash());
    BOOST_CHECK(wtx != nullptr);

    fFoundChange = false;

    if (wtx->GetBLSCTRecoveryData(nChangePosition).message == "Change" && wtx->GetBLSCTRecoveryData(nChangePosition).amount == expected_change) {
        fFoundChange = true;
    }

    BOOST_CHECK(fFoundChange);

    auto tx2 = blsct::TxFactory(blsct_km);
    auto outpoint2 = COutPoint(finalTx->tx.vout[nChangePosition].GetHash());
    Coin coin2;
    coin2.nHeight = 1;
    coin2.out = finalTx->tx.vout[nChangePosition];
    coins_view_cache.AddCoin(outpoint2, std::move(coin2), true);

    BOOST_CHECK(tx2.AddInput(coins_view_cache, outpoint2));

    blsct::SubAddress randomAddress(blsct::DoublePublicKey(BlstG1Point::MapToPoint("test1"), BlstG1Point::MapToPoint("test2")));
    tx2.AddOutput(randomAddress, 50 * COIN, "test");

    auto finalTx2 = tx2.BuildTx();
    BOOST_REQUIRE(finalTx2.has_value());
    wallet->transactionAddedToMempool(MakeTransactionRef(finalTx2->tx));
    const CAmount second_fee = GetFeeValue(CTransaction(finalTx2->tx));
    BOOST_REQUIRE(second_fee > 0);

    BOOST_CHECK(wallet->GetDebit(CTransaction(finalTx2->tx), wallet::ISMINE_SPENDABLE_BLSCT) == expected_change);
    BOOST_CHECK(TxGetCredit(*wallet, CTransaction(finalTx2->tx), wallet::ISMINE_SPENDABLE_BLSCT) == expected_change - 50 * COIN - second_fee);
}

BOOST_FIXTURE_TEST_CASE(coin_selection_largest_first_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_sel", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    // A wallet full of small outputs (e.g. PoS staking rewards) plus one large
    // output. Selecting in insertion order would pile in the small ones; the
    // factory must instead pick the single large output that covers the send.
    std::vector<COutPoint> smallOutpoints;
    COutPoint bigOutpoint;
    {
        CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
        coins_view_cache.SetBestBlock(InsecureRand256());
        for (int i = 0; i < 20; ++i) {
            COutPoint op{Txid::FromUint256(InsecureRand256())};
            Coin c;
            c.nHeight = 1;
            c.out = blsct::CreateOutput(recvAddress, 1 * COIN, "small").out;
            coins_view_cache.AddCoin(op, std::move(c), true);
            smallOutpoints.push_back(op);
        }
        bigOutpoint = COutPoint{Txid::FromUint256(InsecureRand256())};
        Coin big;
        big.nHeight = 1;
        big.out = blsct::CreateOutput(recvAddress, 1000 * COIN, "big").out;
        coins_view_cache.AddCoin(bigOutpoint, std::move(big), true);
        BOOST_CHECK(coins_view_cache.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    auto tx = blsct::TxFactory(blsct_km);

    // Add the small inputs first and the large one last, so a naive in-order
    // selection would prefer the small ones.
    for (const auto& op : smallOutpoints)
        BOOST_CHECK(tx.AddInput(coins_view_cache, op));
    BOOST_CHECK(tx.AddInput(coins_view_cache, bigOutpoint));

    blsct::SubAddress randomAddress(blsct::DoublePublicKey(BlstG1Point::MapToPoint("dest1"), BlstG1Point::MapToPoint("dest2")));
    tx.AddOutput(randomAddress, 500 * COIN, "send");

    auto finalTx = tx.BuildTx();
    BOOST_REQUIRE(finalTx.has_value());

    // Largest-first: the single 1000-COIN input covers 500 + fee, so exactly one
    // input is selected instead of the 20 small ones.
    BOOST_CHECK_EQUAL(finalTx->tx.vin.size(), 1U);

    TxValidationState tx_state;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));
}

// The fee fixpoint must terminate even when the fee it assumes decides whether
// a change output exists at all. Change that lands on exactly zero is dropped,
// which shrinks the transaction and therefore LOWERS the fee it requires:
//
//   assume the with-change fee  -> change is 0, no change output -> a smaller
//                                  fee is required
//   assume the smaller fee      -> change is positive again, change output is
//                                  emitted -> the larger fee is required
//
// A transaction whose inputs exceed its outputs by exactly the with-change fee
// sits on that corner. With an exact-equality exit the two fees chase each
// other forever and BuildTx never returns, spinning under cs_wallet.
BOOST_FIXTURE_TEST_CASE(fee_fixpoint_zero_change_terminates_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_fee_zero_change", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    const CAmount send_amount = 900 * COIN;

    const auto fund = [&](CCoinsViewCache& view, const CAmount amount) {
        COutPoint outpoint{Txid::FromUint256(InsecureRand256())};
        Coin coin;
        coin.nHeight = 1;
        coin.out = blsct::CreateOutput(recvAddress, amount, "test").out;
        view.AddCoin(outpoint, std::move(coin), true);
        return outpoint;
    };

    // Build an ordinary send of `send_amount` first, purely to read back the
    // fee this one-input/one-recipient layout costs WITH a change output.
    COutPoint funded_outpoint;
    {
        CCoinsViewCache flushed_view{&base, /*deterministic=*/true};
        flushed_view.SetBestBlock(InsecureRand256());
        funded_outpoint = fund(flushed_view, 1000 * COIN);
        BOOST_CHECK(flushed_view.Flush());
    }

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};

    auto probe = blsct::TxFactory(blsct_km);
    BOOST_CHECK(probe.AddInput(coins_view_cache, funded_outpoint));
    probe.AddOutput(recvAddress, send_amount, "test");

    auto probeTx = probe.BuildTx();
    BOOST_REQUIRE(probeTx.has_value());
    const CAmount fee_with_change = GetFeeValue(CTransaction(probeTx->tx));
    BOOST_REQUIRE(fee_with_change > 0);

    // Now fund a second transaction of the same layout with exactly
    // `send_amount + fee_with_change`, so assuming that fee leaves zero change.
    const COutPoint exact_outpoint = fund(coins_view_cache, send_amount + fee_with_change);

    auto tx = blsct::TxFactory(blsct_km);
    BOOST_CHECK(tx.AddInput(coins_view_cache, exact_outpoint));
    tx.AddOutput(recvAddress, send_amount, "test");

    // Against the unfixed exact-equality exit this call never returns.
    auto finalTx = tx.BuildTx();
    BOOST_REQUIRE(finalTx.has_value());

    TxValidationState tx_state;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(finalTx->tx), coins_view_cache, tx_state));

    const CAmount fee = GetFeeValue(CTransaction(finalTx->tx));
    const CAmount required = RequiredFee(CTransaction(finalTx->tx));

    // The consensus floor is satisfied...
    BOOST_CHECK(fee >= required);
    // ...and this is the corner the test set out to build: the transaction
    // settles on the with-change fee while carrying no change output, so it
    // pays strictly more than the layout it actually emitted requires. A
    // failure here means the funding amount missed the oscillating shape and
    // the case above it proves nothing.
    BOOST_CHECK_EQUAL(fee, fee_with_change);
    BOOST_CHECK(fee > required);

    auto result = blsct_km->RecoverOutputs(finalTx->tx.vout);
    for (auto& res : result.amounts) {
        BOOST_CHECK(res.message != "Change");
    }
}


static size_t NonFeeOutputCount(const CMutableTransaction& tx)
{
    return std::count_if(tx.vout.begin(), tx.vout.end(), [](const CTxOut& out) { return !out.scriptPubKey.IsFee(); });
}

// Output padding (-blsctpadoutputs). A send whose inputs match amount + fee
// exactly leaves zero change; dropping that change gives it one output fewer
// than every other send, which singles it out in the mempool. With padding
// the zero change is still emitted -- a real range-proofed output that
// verifies, recovers as a zero-value "Change", and keeps a recoverable
// blinding key -- and without padding the old one-output shape is kept.
BOOST_FIXTURE_TEST_CASE(padded_change_exact_amount_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_padded_change", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    const auto seed = blsct_km->GetBlindingSeed();
    BOOST_REQUIRE(seed.has_value());

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());
    const CAmount send_amount = 900 * COIN;

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    const auto fund = [&](const CAmount amount) {
        COutPoint outpoint{Txid::FromUint256(InsecureRand256())};
        Coin coin;
        coin.nHeight = 1;
        coin.out = blsct::CreateOutput(recvAddress, amount, "test").out;
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        return outpoint;
    };

    // The fee of an ordinary one-input send with a (non-zero) change output.
    auto probe = blsct::TxFactory(blsct_km);
    BOOST_CHECK(probe.AddInput(coins_view_cache, fund(1000 * COIN)));
    probe.AddOutput(recvAddress, send_amount, "test");
    auto probeTx = probe.BuildTx();
    BOOST_REQUIRE(probeTx.has_value());
    BOOST_CHECK_EQUAL(NonFeeOutputCount(probeTx->tx), 2U);
    const CAmount fee_with_change = GetFeeValue(CTransaction(probeTx->tx));

    // Fund a coin that covers exactly amount + that fee: zero change.
    const COutPoint exact = fund(send_amount + fee_with_change);

    {
        auto tx = blsct::TxFactory(blsct_km);
        tx.SetPadOutputs(true);
        BOOST_CHECK(tx.AddInput(coins_view_cache, exact));
        tx.AddOutput(recvAddress, send_amount, "test");
        auto built = tx.BuildTx();
        BOOST_REQUIRE(built.has_value());

        TxValidationState tx_state;
        BOOST_CHECK(blsct::VerifyTx(CTransaction(built->tx), coins_view_cache, tx_state));
        BOOST_CHECK_EQUAL(NonFeeOutputCount(built->tx), 2U);
        // Same shape as the probe, so the same fee -- and, unlike the dropped
        // change case, exactly the minimum rather than an overpayment.
        BOOST_CHECK_EQUAL(GetFeeValue(CTransaction(built->tx)), fee_with_change);
        BOOST_CHECK_EQUAL(GetFeeValue(CTransaction(built->tx)), RequiredFee(CTransaction(built->tx)));

        bool found_zero_change = false;
        for (const auto& out : built->tx.vout) {
            if (out.scriptPubKey.IsFee()) continue;
            auto rec = blsct_km->RecoverOutputs({out});
            BOOST_REQUIRE(rec.is_completed && rec.amounts.size() == 1);
            if (rec.amounts[0].message != "Change") continue;
            found_zero_change = true;
            BOOST_CHECK_EQUAL(rec.amounts[0].amount, 0);
            BOOST_CHECK(out.HasBLSCTRangeProof());
            // The padding output keeps a recoverable, derived blinding key.
            const auto recovered = blsct::RecoverBlindingKey(*seed, built->tx.vin, out.blsctData.ephemeralKey);
            BOOST_REQUIRE(recovered.has_value());
            BOOST_CHECK(*recovered == built->blindingKeys.at(out.GetHash()));
        }
        BOOST_CHECK(found_zero_change);
    }

    {
        // Padding off: the zero change is dropped, one non-fee output.
        auto tx = blsct::TxFactory(blsct_km);
        tx.SetPadOutputs(false);
        BOOST_CHECK(tx.AddInput(coins_view_cache, exact));
        tx.AddOutput(recvAddress, send_amount, "test");
        auto built = tx.BuildTx();
        BOOST_REQUIRE(built.has_value());
        TxValidationState tx_state;
        BOOST_CHECK(blsct::VerifyTx(CTransaction(built->tx), coins_view_cache, tx_state));
        BOOST_CHECK_EQUAL(NonFeeOutputCount(built->tx), 1U);
    }
}

// The wallet entry point: CreateTransactionData pads by default, so a
// subtract-fee send of the whole balance (a sweep) comes out as recipient +
// zero change, and fPadOutputs=false restores the single-output shape. A
// zero-value coin in the wallet is also never pulled into an ordinary send.
BOOST_FIXTURE_TEST_CASE(createtransaction_pads_outputs_test, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CCoinsViewDB base{{.path = "test_create_padded", .cache_bytes = 1 << 23, .memory_only = true}, {}};

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);

    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    CCoinsViewCache coins_view_cache{&base, /*deterministic=*/true};
    const auto candidate = [&](const CAmount amount) {
        COutPoint outpoint{Txid::FromUint256(InsecureRand256())};
        Coin coin;
        coin.nHeight = 1;
        coin.out = blsct::CreateOutput(recvAddress, amount, "test", TokenId(), BlstScalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/true).out;
        auto rec = blsct_km->RecoverOutputs({coin.out});
        BOOST_REQUIRE(rec.is_completed && rec.amounts.size() == 1);
        blsct::PrivateKey sk;
        BOOST_REQUIRE(blsct_km->GetSpendingKeyForOutput(coin.out, sk));
        coins_view_cache.AddCoin(outpoint, std::move(coin), true);
        return blsct::InputCandidates{rec.amounts[0].amount, rec.amounts[0].gamma, sk, TokenId(), outpoint, false};
    };

    const std::vector<blsct::InputCandidates> inputs{candidate(1000 * COIN)};

    blsct::CreateTransactionData sweep{recvAddress, blsct::SubAddress(recvAddress), 1000 * COIN, "sweep", TokenId(), blsct::NORMAL, 0};
    sweep.fSubtractFeeFromAmount = true;
    BOOST_CHECK(sweep.fPadOutputs); // on by default

    const auto padded = blsct::TxFactoryBase::CreateTransaction(inputs, sweep);
    BOOST_REQUIRE(padded.has_value());
    TxValidationState state;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(padded->tx), coins_view_cache, state));
    BOOST_CHECK_EQUAL(NonFeeOutputCount(padded->tx), 2U);

    sweep.fPadOutputs = false;
    const auto plain = blsct::TxFactoryBase::CreateTransaction(inputs, sweep);
    BOOST_REQUIRE(plain.has_value());
    BOOST_CHECK(blsct::VerifyTx(CTransaction(plain->tx), coins_view_cache, state));
    BOOST_CHECK_EQUAL(NonFeeOutputCount(plain->tx), 1U);

    // The padding costs exactly the fee of one more output.
    const CAmount overhead = GetFeeValue(CTransaction(padded->tx)) - GetFeeValue(CTransaction(plain->tx));
    BOOST_CHECK_GT(overhead, 0);
    BOOST_TEST_MESSAGE("padding fee overhead: " << overhead << " sat");

    // A zero-value coin (such as an earlier send's padding) is never pulled
    // into an ordinary send. The case that matters is inputs that match
    // amount + fee exactly: selection keeps taking coins while the sum does
    // not EXCEED the target, so without the skip the zero coin would be added,
    // raise the fee past what the inputs cover, and fail the send. The padded
    // sweep above has the same 1-in/2-out shape, so its fee is this send's.
    const auto zero = candidate(0);
    const CAmount exact_amount = 1000 * COIN - GetFeeValue(CTransaction(padded->tx));
    blsct::CreateTransactionData send{recvAddress, blsct::SubAddress(recvAddress), exact_amount, "send", TokenId(), blsct::NORMAL, 0};
    const auto built = blsct::TxFactoryBase::CreateTransaction({inputs[0], zero}, send);
    BOOST_REQUIRE(built.has_value());
    BOOST_CHECK_EQUAL(built->tx.vin.size(), 1U);
    BOOST_CHECK(built->tx.vin[0].prevout == inputs[0].outpoint);
    BOOST_CHECK_EQUAL(NonFeeOutputCount(built->tx), 2U);
    BOOST_CHECK(blsct::VerifyTx(CTransaction(built->tx), coins_view_cache, state));
}

BOOST_FIXTURE_TEST_CASE(test_add_output_rejects_non_positive_amount, TestingSetup)
{
    // A non-positive (or out-of-range) amount must be rejected before it is
    // folded into the factory's per-token totals; previously it produced an
    // unspendable dust output plus wrong accounting and only failed later at
    // consensus, with no actionable error for the caller.
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    auto tx = blsct::TxFactory(blsct_km);
    BOOST_CHECK_THROW(tx.AddOutput(recvAddress, -1 * COIN, "negative"), std::runtime_error);
    BOOST_CHECK_THROW(tx.AddOutput(recvAddress, 0, "zero"), std::runtime_error);
    BOOST_CHECK_THROW(tx.AddOutput(recvAddress, MAX_MONEY + 1, "too-much"), std::runtime_error);
    BOOST_CHECK_NO_THROW(tx.AddOutput(recvAddress, 1, "one-satoshi"));
}

// Pin the AddAvailableCoins truncation semantics the swap/RFQ sites rely on:
// the loop pushes a candidate and THEN breaks once the running total exceeds
// nAmountLimit, so a limit of 0 yields exactly one candidate (the historical
// footgun) while a limit equal to the requirement yields enough coins to cover
// it. It pins only these AddAvailableCoins semantics, which the p2pmsg call
// sites rely on; it does not exercise the call sites themselves (see PR #411
// review).
BOOST_FIXTURE_TEST_CASE(build_half_adding_spares, BasicTestingSetup)
{
    const auto spare = [](uint32_t n) {
        return blsct::InputCandidates{1, BlstScalar(), blsct::PrivateKey(), TokenId(), COutPoint(uint256(uint64_t{n})), false};
    };
    std::vector<blsct::InputCandidates> spares;
    for (uint32_t n = 0; n < blsct::MAX_TX_INPUT_COUNT + 10; ++n) spares.push_back(spare(n));

    // Spares are added one per failed build, from first_spare on, until the
    // build succeeds.
    {
        blsct::TxFactoryBase factory;
        size_t builds = 0;
        const auto half = factory.BuildHalfAddingSpares(spares, /*first_spare=*/2, [&]() -> std::optional<CMutableTransaction> {
            ++builds;
            if (factory.InputCount() < 3) return std::nullopt;
            return CMutableTransaction{};
        });
        BOOST_CHECK(half.has_value());
        BOOST_CHECK_EQUAL(factory.InputCount(), 3u);
        BOOST_CHECK_EQUAL(builds, 4u);
    }

    // A half that never builds stops at MAX_TX_INPUT_COUNT inputs and throws,
    // instead of spending more inputs than a transaction may carry.
    {
        blsct::TxFactoryBase factory;
        size_t builds = 0;
        BOOST_CHECK_THROW(factory.BuildHalfAddingSpares(spares, /*first_spare=*/0, [&]() -> std::optional<CMutableTransaction> {
            ++builds;
            return std::nullopt;
        }),
                          std::runtime_error);
        BOOST_CHECK_EQUAL(factory.InputCount(), blsct::MAX_TX_INPUT_COUNT);
        BOOST_CHECK_EQUAL(builds, blsct::MAX_TX_INPUT_COUNT + 1);
    }

    // Running out of spares below the cap is a plain failure, not the cap error.
    {
        blsct::TxFactoryBase factory;
        const std::vector<blsct::InputCandidates> few(spares.begin(), spares.begin() + 3);
        BOOST_CHECK(!factory.BuildHalfAddingSpares(few, /*first_spare=*/0, [] { return std::optional<CMutableTransaction>{}; }));
        BOOST_CHECK_EQUAL(factory.InputCount(), 3u);
    }

    // A factory already past the cap is refused before building.
    {
        blsct::TxFactoryBase factory;
        for (const auto& c : spares) factory.AddInput(c.amount, c.gamma, c.spendingKey, c.token_id, c.outpoint);
        size_t builds = 0;
        BOOST_CHECK_THROW(factory.BuildHalfAddingSpares({}, /*first_spare=*/0, [&]() -> std::optional<CMutableTransaction> {
            ++builds;
            return CMutableTransaction{};
        }),
                          std::runtime_error);
        BOOST_CHECK_EQUAL(builds, 0u);
    }
}

BOOST_FIXTURE_TEST_CASE(add_available_coins_amount_limit, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);

    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT | wallet::WALLET_FLAG_BLSCT_OUTPUT_STORAGE);

    LOCK(wallet->cs_wallet);
    wallet->SetLastBlockProcessed(1, InsecureRand256());
    auto blsct_km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_CHECK(blsct_km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    auto recvAddress = std::get<blsct::DoublePublicKey>(blsct_km->GetNewDestination(0).value());

    const auto tokenKey = blsct_km->GetTokenKey(uint256(uint64_t{0x5e1}));
    const blsct::PublicKey tokenPublicKey = tokenKey.GetPublicKey();
    const TokenId token_id{tokenPublicKey.GetHash()};

    // Two token coins: 3 + 2 (a split balance).
    for (const CAmount amount : {3 * COIN, 2 * COIN}) {
        auto res = blsct::CreateOutput(recvAddress, amount, "split", token_id, BlstScalar::Rand(), blsct::NORMAL, 0, /*fAllowZeroValueRangeProof=*/false, /*transcript_v2=*/true);
        COutPoint outpoint(res.out.GetHash());
        auto outRef = std::make_shared<const CTxOut>(res.out);
        BOOST_REQUIRE(wallet->AddToWallet(outpoint, outRef, wallet::TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, wallet::TxStateInactive{}, false) != nullptr);
    }

    wallet::CoinFilterParams params;
    params.only_blsct = true;
    params.token_id = token_id;
    params.min_amount = 1;

    const auto gather = [&](CAmount limit) {
        std::vector<blsct::InputCandidates> out;
        blsct::TxFactory::AddAvailableCoins(wallet.get(), blsct_km, params, out, limit);
        return out;
    };

    // 0 limit: one candidate only — the shape that broke the swap RPCs.
    BOOST_CHECK_EQUAL(gather(0).size(), 1U);

    // A limit equal to the full requirement returns both coins.
    const auto both = gather(5 * COIN);
    BOOST_CHECK_EQUAL(both.size(), 2U);
    CAmount total = 0;
    for (const auto& c : both) total += c.amount;
    BOOST_CHECK_EQUAL(total, 5 * COIN);

    // A requirement covered by the first (largest) coin alone stays at one.
    BOOST_CHECK_EQUAL(gather(2 * COIN).size(), 1U);

    // MAX_MONEY returns everything.
    BOOST_CHECK_EQUAL(gather(MAX_MONEY).size(), 2U);

    // An excluded coin is left out even when the wallet's search would have
    // stopped at it, so the other one is found.
    params.min_sum_amount = COIN;
    const auto first = gather(MAX_MONEY);
    BOOST_REQUIRE_EQUAL(first.size(), 1U);
    std::vector<blsct::InputCandidates> rest;
    blsct::TxFactory::AddAvailableCoins(wallet.get(), blsct_km, params, rest, MAX_MONEY, /*coin_control=*/nullptr, {first[0].outpoint});
    BOOST_REQUIRE_EQUAL(rest.size(), 1U);
    BOOST_CHECK(rest[0].outpoint != first[0].outpoint);
}

BOOST_AUTO_TEST_CASE(generate_keys_rejects_base_point_destination)
{
    // A destination of the group base point (G, G) makes the derived spending
    // key (1 + H(ephemeralKey))·G publicly computable, so such outputs would be
    // spendable by anyone. GenerateKeys must reject it.
    blsct::UnsignedOutput uo;
    blsct::DoublePublicKey dest(BlstG1Point::GetBasePoint(), BlstG1Point::GetBasePoint());
    BOOST_CHECK_THROW(uo.GenerateKeys(BlstScalar::Rand(), dest), std::runtime_error);
}

BOOST_AUTO_TEST_SUITE_END()
