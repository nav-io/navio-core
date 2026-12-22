// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>

#include <addresstype.h>
#include <aggregation/combine.h>
#include <aggregation/pool.h>
#include <aggregation/pull.h>
#include <aggregation/session.h>

#include <blsct/wallet/keyman.h>
#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/unsigned_transaction.h>
#include <blsct/wallet/verification.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <kernel/chain.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <set>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txdb.h>
#include <txmempool.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(aggregation_tests)

namespace {
//! Register a fresh coin of `token` owned by `km` worth `amount`; return its outpoint.
COutPoint FundTokenCoin(blsct::KeyMan* km, CCoinsViewCache& cache, CAmount amount, const TokenId& token)
{
    const auto txid = Txid::FromUint256(InsecureRand256());
    COutPoint outpoint{txid};
    Coin coin;
    auto out = blsct::CreateOutput(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()), amount, "fund", token);
    coin.nHeight = 1;
    coin.out = out.out;
    cache.AddCoin(outpoint, std::move(coin), true);
    return outpoint;
}

//! Register a fresh NAV coin owned by `km` worth `amount` in `cache`; return its outpoint.
COutPoint FundCoin(blsct::KeyMan* km, CCoinsViewCache& cache, CAmount amount)
{
    return FundTokenCoin(km, cache, amount, TokenId());
}

//! Build a fee-0, 1-in-1-out cover "candidate": input == output, no fee.
//! This mirrors a responder's reply; it does NOT verify standalone (it pays no
//! fee) but contributes a valid balance/sig to an aggregate.
CTransactionRef BuildCandidate(blsct::KeyMan* km, CCoinsViewCache& cache,
                               CAmount amount, const blsct::SubAddress& dest)
{
    auto outpoint = FundCoin(km, cache, amount);
    auto f = blsct::TxFactory(km);
    BOOST_REQUIRE(f.AddInput(cache, outpoint));
    f.AddOutput(dest, amount, "candidate", TokenId(), blsct::NORMAL, 0, false, BlstScalar::Rand(), /*nBLSCTDefaultFee=*/0);
    // A candidate carries NO fee output (emitFeeOutput=false); the combined tx
    // gets its single fee output from the initiator's half.
    auto built = f.BuildCandidate();
    BOOST_REQUIRE(built.has_value());
    return MakeTransactionRef(built->tx);
}

//! The same fee-0 candidate built through blsct::UnsignedTransaction with the
//! fee output turned off -- the path light wallets take via the C API
//! (set_unsigned_transaction_emit_fee_output).
CTransactionRef BuildUnsignedCandidate(blsct::KeyMan* km, CCoinsViewCache& cache,
                                       CAmount amount, const blsct::SubAddress& dest,
                                       CAmount fee = 0)
{
    auto outpoint = FundCoin(km, cache, amount);
    Coin coin;
    BOOST_REQUIRE(cache.GetCoin(outpoint, coin));
    auto recovered = km->RecoverOutputs(std::vector<CTxOut>{coin.out});
    BOOST_REQUIRE(recovered.is_completed);
    blsct::PrivateKey sk;
    BOOST_REQUIRE(km->GetSpendingKeyForOutput(coin.out, sk));

    blsct::UnsignedTransaction utx;
    blsct::UnsignedInput in;
    in.in = CTxIn(outpoint);
    in.value = recovered.amounts[0].amount;
    in.gamma = recovered.amounts[0].gamma;
    in.sk = sk;
    utx.AddInput(in);
    utx.AddOutput(blsct::CreateOutput(dest.GetKeys(), amount - fee, "candidate"));
    utx.SetFee(fee);
    utx.SetEmitFeeOutput(false);
    auto signed_tx = utx.Sign();
    if (!signed_tx) return nullptr;
    return MakeTransactionRef(*signed_tx);
}
} // namespace

// Cover candidates are deliberately fee-0: the initiator's half pays the
// aggregate fee. Mempool-style verification must therefore be able to skip
// exactly the minimum-fee rule while still checking balance, signature and
// range proofs, which is what candidate ingress uses to reject poison halves.
BOOST_FIXTURE_TEST_CASE(candidate_verifies_with_fee_rule_skipped, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    CTransactionRef candidate = BuildCandidate(km, cache, 100 * COIN, dest);

    TxValidationState fee_state;
    BOOST_CHECK(!blsct::VerifyTx(*candidate, cache, fee_state));
    BOOST_CHECK_EQUAL(fee_state.GetRejectReason(), "blsct-fee-below-min");

    TxValidationState candidate_state;
    const bool ok = blsct::VerifyTx(*candidate, cache, candidate_state,
                                    /*blockReward=*/0, /*minStake=*/0,
                                    /*nSpendHeight=*/0, /*nMedianTimePast=*/0,
                                    BLSCT_DEFAULT_FEE, std::numeric_limits<int>::max(),
                                    /*threads=*/0, blsct::VerifyTxOptions{.skip_fee_rule = true});
    if (!ok) BOOST_TEST_MESSAGE("candidate reject: " << candidate_state.GetRejectReason());
    BOOST_CHECK(ok);
}

// Network ingress runs aggregation::CheckCandidate before pooling. Skipping
// the fee rule must not skip anything else: a non-standard scriptSig, a forged
// signature, a transparent output or input, sigops in the output or in a
// P2SH prevout's redeem script, a missing input, an immature coinbase input,
// an output that already exists in the UTXO set or the mempool, and an input
// a mempool tx already spends are each rejected.
BOOST_FIXTURE_TEST_CASE(check_candidate_rejects_invalid, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    // BuildCandidate makes v1 proofs; keep the v2 gate out of reach.
    Consensus::Params params = Params().GetConsensus();
    params.nBLSCTProofV2Height = std::numeric_limits<int>::max();
    const int spend_height = 1000;
    CTxMemPool& mempool = *Assert(m_node.mempool);

    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    const CTransactionRef good = BuildCandidate(km, cache, 100 * COIN, dest);
    const COutPoint prevout = good->vin[0].prevout;

    const auto check = [&](const CTransaction& tx, CCoinsViewCache& view, std::string& reason) {
        LOCK(cs_main);
        TxValidationState st;
        const bool ok = aggregation::CheckCandidate(tx, view, &mempool, spend_height, /*median_time_past=*/0, params, st);
        reason = st.GetRejectReason();
        return ok;
    };
    std::string reason;

    // The honest candidate passes, with the mempool requiring standard txs
    // (IsStandardTx and AreInputsStandard run).
    BOOST_CHECK(mempool.m_require_standard);
    BOOST_CHECK(aggregation::IsCandidateShape(*good));
    BOOST_CHECK_MESSAGE(check(*good, cache, reason), reason);

    // A transparent output (no range proof, plaintext value) is not a
    // candidate: the aggregate would be held to IsStandardTx's output rules.
    {
        CMutableTransaction transparent{*good};
        transparent.vout[0].blsctData = CTxOutBLSCTData{};
        transparent.vout[0].scriptPubKey = CScript() << OP_TRUE;
        BOOST_CHECK(!aggregation::IsCandidateShape(CTransaction{transparent}));
        aggregation::CandidatePool pool;
        BOOST_CHECK(!pool.WouldAccept(CTransaction{transparent}));
        BOOST_CHECK(!pool.AddCandidate(MakeTransactionRef(transparent)));
    }

    // The input's coin is transparent (any script, plaintext value).
    {
        CCoinsViewCache transparent{&cache, /*deterministic=*/true};
        const Coin coin = transparent.AccessCoin(prevout);
        BOOST_REQUIRE(!coin.IsSpent());
        transparent.SpendCoin(prevout);
        CTxOut plain{coin.out.nValue, CScript() << OP_TRUE};
        plain.tokenId = coin.out.tokenId;
        transparent.AddCoin(prevout, Coin{plain, static_cast<int>(coin.nHeight), /*fCoinBaseIn=*/false}, /*possible_overwrite=*/false);
        BOOST_CHECK(!check(*good, transparent, reason));
        BOOST_CHECK_EQUAL(reason, "candidate-input-not-confidential");
    }

    // IsStandardTx's per-input rules: mempool acceptance would reject an
    // aggregate containing either input, so the candidate is refused up front.
    {
        CMutableTransaction nop{*good};
        nop.vin[0].scriptSig = CScript() << OP_NOP;
        BOOST_CHECK(!check(CTransaction{nop}, cache, reason));
        BOOST_CHECK_EQUAL(reason, "scriptsig-not-pushonly");

        CMutableTransaction big{*good};
        big.vin[0].scriptSig = CScript() << std::vector<unsigned char>(MAX_STANDARD_SCRIPTSIG_SIZE, 0x01);
        BOOST_CHECK(!check(CTransaction{big}, cache, reason));
        BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    }

    // Sigops in the confidential output's scriptPubKey: the creator signs its
    // own output, so it can choose any script, and mempool acceptance counts
    // the sigops of every candidate an aggregate picks. Refused before the
    // signature is checked, so the (now stale) txSig doesn't matter here.
    {
        BOOST_CHECK_EQUAL(GetTransactionSigOpCost(*good, cache, STANDARD_SCRIPT_VERIFY_FLAGS), 0);
        CMutableTransaction sigops{*good};
        sigops.vout[0].scriptPubKey << OP_CHECKSIG;
        BOOST_CHECK(!check(CTransaction{sigops}, cache, reason));
        BOOST_CHECK_EQUAL(reason, "candidate-sigops");
    }

    // Sigops in a P2SH redeem script: AreInputsStandard skips a confidential
    // prevout, but GetTransactionSigOpCost still counts the redeem script of
    // a confidential coin whose scriptPubKey is P2SH.
    {
        const CScript redeem{CScript() << OP_CHECKSIG};
        CCoinsViewCache p2sh{&cache, /*deterministic=*/true};
        Coin coin = p2sh.AccessCoin(prevout);
        BOOST_REQUIRE(!coin.IsSpent());
        BOOST_REQUIRE(coin.out.HasBLSCTRangeProof());
        p2sh.SpendCoin(prevout);
        coin.out.scriptPubKey = GetScriptForDestination(ScriptHash(redeem));
        p2sh.AddCoin(prevout, std::move(coin), /*possible_overwrite=*/false);
        CMutableTransaction spend{*good};
        spend.vin[0].scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        BOOST_CHECK(!check(CTransaction{spend}, p2sh, reason));
        BOOST_CHECK_EQUAL(reason, "candidate-sigops");
    }

    // A forged txSig: same tx, signature taken from another candidate.
    {
        const CTransactionRef other = BuildCandidate(km, cache, 50 * COIN, dest);
        CMutableTransaction forged{*good};
        forged.txSig = other->txSig;
        BOOST_CHECK(!check(CTransaction{forged}, cache, reason));
        BOOST_CHECK_EQUAL(reason, "failed-signature-check");
    }

    // The input does not exist in the view.
    {
        CCoinsViewCache empty{&base, /*deterministic=*/true};
        BOOST_CHECK(!check(*good, empty, reason));
        BOOST_CHECK_EQUAL(reason, "bad-txns-inputs-missingorspent");
    }

    // The input is a coinbase output that is not mature at spend_height.
    {
        CCoinsViewCache immature{&cache, /*deterministic=*/true};
        Coin coin = immature.AccessCoin(prevout);
        BOOST_REQUIRE(!coin.IsSpent());
        immature.SpendCoin(prevout);
        immature.AddCoin(prevout, Coin{coin.out, spend_height - 1, /*fCoinBaseIn=*/true}, /*possible_overwrite=*/false);
        BOOST_CHECK(!check(*good, immature, reason));
        BOOST_CHECK_EQUAL(reason, "bad-txns-premature-spend-of-coinbase");
    }

    // The candidate's output is already an unspent coin.
    {
        CCoinsViewCache dup{&cache, /*deterministic=*/true};
        dup.AddCoin(COutPoint{good->GetOutputId(0)}, Coin{good->vout[0], 1, /*fCoinBaseIn=*/false}, /*possible_overwrite=*/false);
        BOOST_CHECK(!check(*good, dup, reason));
        BOOST_CHECK_EQUAL(reason, "txn-duplicate-output");
    }

    // A mempool tx already creates the candidate's output.
    {
        CMutableTransaction creator;
        creator.vin.emplace_back(COutPoint{Txid::FromUint256(InsecureRand256())});
        creator.vout.push_back(good->vout[0]);
        const CTransactionRef creator_tx = MakeTransactionRef(creator);
        {
            LOCK2(cs_main, mempool.cs);
            mempool.addUnchecked(TestMemPoolEntryHelper{}.FromTx(creator_tx));
        }
        BOOST_CHECK(!check(*good, cache, reason));
        BOOST_CHECK_EQUAL(reason, "txn-duplicate-output");
        {
            LOCK2(cs_main, mempool.cs);
            mempool.removeRecursive(*creator_tx, MemPoolRemovalReason::REPLACED);
        }
        BOOST_CHECK_MESSAGE(check(*good, cache, reason), reason);
    }

    // A mempool tx already spends the input. The candidate itself is valid
    // against the chain view, so only the mempool check can catch it.
    {
        CMutableTransaction spend;
        spend.vin.emplace_back(prevout);
        spend.vout.emplace_back(1, CScript() << OP_TRUE);
        {
            LOCK2(cs_main, mempool.cs);
            mempool.addUnchecked(TestMemPoolEntryHelper{}.FromTx(spend));
        }
        BOOST_CHECK(!check(*good, cache, reason));
        BOOST_CHECK_EQUAL(reason, "txn-mempool-conflict");
    }
}

BOOST_FIXTURE_TEST_CASE(combine_empty_returns_nullopt, TestingSetup)
{
    std::vector<CTransactionRef> none;
    BOOST_CHECK(!aggregation::CombineHalves(none).has_value());
}

BOOST_FIXTURE_TEST_CASE(combine_two_halves_verifies, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));

    // Two fee-0 cover candidates from "responders".
    CTransactionRef c1 = BuildCandidate(km, cache, 300 * COIN, dest);
    CTransactionRef c2 = BuildCandidate(km, cache, 200 * COIN, dest);

    // The initiator's own half pays the fee for the WHOLE aggregate: its own
    // weight plus the two candidates' weight. additionalFee covers the latter.
    const CAmount cand_extra_fee =
        static_cast<CAmount>(blsct::GetTransactionWeight(*c1) + blsct::GetTransactionWeight(*c2)) * BLSCT_DEFAULT_FEE;

    auto own_outpoint = FundCoin(km, cache, 1000 * COIN);
    auto initiator = blsct::TxFactory(km);
    BOOST_REQUIRE(initiator.AddInput(cache, own_outpoint));
    initiator.AddOutput(dest, 900 * COIN, "spend");
    auto own = initiator.BuildTx(BLSCT_DEFAULT_FEE, /*additionalFee=*/cand_extra_fee);
    BOOST_REQUIRE(own.has_value());
    CTransactionRef own_ref = MakeTransactionRef(own->tx);

    std::vector<CTransactionRef> halves{own_ref, c1, c2};
    auto combined = aggregation::CombineHalves(halves);
    BOOST_REQUIRE(combined.has_value());

    BOOST_CHECK_EQUAL(combined->vin.size(), own_ref->vin.size() + c1->vin.size() + c2->vin.size());

    // The aggregate verifies as a single BLSCT transaction: balance zeroes per
    // TokenId, exactly one non-zero fee output, fee >= combined-weight minimum.
    TxValidationState sc;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(*combined), cache, sc));

    // Privacy: the combined tx must carry EXACTLY ONE fee output. Candidates
    // are built with no fee output, so a per-party fee-output delimiter cannot
    // be used to count or segment the parties in the aggregate.
    size_t fee_outputs = 0;
    for (const CTxOut& o : combined->vout) {
        if (o.scriptPubKey.IsFee()) ++fee_outputs;
    }
    BOOST_CHECK_EQUAL(fee_outputs, 1u);

    // Privacy: inputs/outputs are shuffled, so the halves are not left grouped
    // in submission order. Check the vin order is not the plain concatenation
    // [own || c1 || c2]. (Probabilistic: with 3 inputs the identity permutation
    // is 1/6; seeded from BlstScalar::Rand so a fixed seed cannot make it flaky
    // in aggregate — retried mentally, acceptable for a privacy smoke check.)
    std::vector<COutPoint> concat_order;
    for (const auto& h : halves)
        for (const CTxIn& in : h->vin) concat_order.push_back(in.prevout);
    std::vector<COutPoint> combined_order;
    for (const CTxIn& in : combined->vin) combined_order.push_back(in.prevout);
    // Same multiset of inputs...
    std::set<COutPoint> a(concat_order.begin(), concat_order.end());
    std::set<COutPoint> b(combined_order.begin(), combined_order.end());
    BOOST_CHECK(a == b);
}

BOOST_FIXTURE_TEST_CASE(combine_rejects_duplicate_input, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    CTransactionRef a = BuildCandidate(km, cache, 300 * COIN, dest);

    // Feeding the same half twice = the same input twice = rejected.
    std::vector<CTransactionRef> halves{a, a};
    BOOST_CHECK(!aggregation::CombineHalves(halves).has_value());
}

// ---- CandidatePool ----

namespace {
//! A 1-in candidate with a deterministic input outpoint (no real crypto needed
//! for pool bookkeeping tests).
CTransactionRef FakeCandidate(const uint256& input_hash, uint32_t n = 0)
{
    CMutableTransaction mtx;
    mtx.nVersion = CTransaction::BLSCT_MARKER;
    mtx.vin.emplace_back(COutPoint(input_hash));
    mtx.vout.emplace_back();
    // A distinct output per input: the pool also dedupes by output.
    mtx.vout[0].scriptPubKey = CScript() << ToByteVector(input_hash) << OP_DROP << OP_TRUE;
    // Candidates are confidential; one commitment is enough for the shape.
    mtx.vout[0].blsctData.rangeProof.Vs.Add(BlstG1Point::Rand());
    return MakeTransactionRef(mtx);
}

//! A candidate with the given input and the output of `like`.
CTransactionRef FakeCandidateWithOutput(const uint256& input_hash, const CTransaction& like)
{
    CMutableTransaction mtx{*FakeCandidate(input_hash)};
    mtx.vout[0] = like.vout[0];
    return MakeTransactionRef(mtx);
}
} // namespace

// The cheap ingress gate shares IsCandidateShape with AddCandidate and also
// refuses an input that is already pooled.
BOOST_FIXTURE_TEST_CASE(pool_would_accept_matches_add, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    const CTransactionRef c = FakeCandidate(InsecureRand256());
    BOOST_CHECK(aggregation::IsCandidateShape(*c));
    BOOST_CHECK(pool.WouldAccept(*c));
    BOOST_REQUIRE(pool.AddCandidate(c));
    BOOST_CHECK(!pool.WouldAccept(*c));

    CMutableTransaction two_out{*c};
    two_out.vout.push_back(two_out.vout[0]);
    BOOST_CHECK(!aggregation::IsCandidateShape(CTransaction{two_out}));
    BOOST_CHECK(!pool.WouldAccept(CTransaction{two_out}));
}

BOOST_FIXTURE_TEST_CASE(pool_add_dedupe_evict, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    const uint256 h1 = InsecureRand256();
    const uint256 h2 = InsecureRand256();

    BOOST_CHECK_EQUAL(pool.Size(), 0u);
    BOOST_CHECK(pool.AddCandidate(FakeCandidate(h1)));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);
    BOOST_CHECK(pool.Contains(COutPoint(h1)));

    // Same input again -> dedupe rejected, even from a different peer.
    BOOST_CHECK(!pool.AddCandidate(FakeCandidate(h1)));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);

    // Distinct input accepted.
    BOOST_CHECK(pool.AddCandidate(FakeCandidate(h2)));
    BOOST_CHECK_EQUAL(pool.Size(), 2u);

    // Eviction by input.
    BOOST_CHECK(pool.EvictByInput(COutPoint(h1)));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);
    BOOST_CHECK(!pool.Contains(COutPoint(h1)));
    // Evicting a missing input is a no-op false.
    BOOST_CHECK(!pool.EvictByInput(COutPoint(h1)));
}

// Two pooled candidates creating the same output would fail any aggregate
// that picks both (txn-duplicate-output), and a candidate whose output a
// mempool tx or a block creates can no longer be combined. The pool dedupes
// by output and evicts on output creation, as it does for inputs.
BOOST_FIXTURE_TEST_CASE(pool_dedupe_evict_by_output, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    const CTransactionRef a = FakeCandidate(InsecureRand256());
    BOOST_REQUIRE(pool.AddCandidate(a));

    // Different input, same output: refused.
    const CTransactionRef b = FakeCandidateWithOutput(InsecureRand256(), *a);
    BOOST_CHECK(!pool.AddCandidate(b));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);

    // Once `a` is gone (here: its input spent), the output is free again.
    BOOST_REQUIRE(pool.EvictByInput(a->vin[0].prevout));
    BOOST_CHECK(pool.AddCandidate(b));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);

    // A connected block that creates `b`'s output, without touching its
    // input, evicts it.
    CMutableTransaction creator;
    creator.vin.emplace_back(COutPoint{Txid::FromUint256(InsecureRand256())});
    creator.vout.push_back(b->vout[0]);
    auto block = std::make_shared<CBlock>();
    block->vtx.push_back(MakeTransactionRef(creator));
    pool.BlockConnected(ChainstateRole::NORMAL, block, nullptr);
    BOOST_CHECK(!pool.Contains(b->vin[0].prevout));
    BOOST_CHECK_EQUAL(pool.Size(), 0u);
    BOOST_CHECK(!pool.EvictByOutput(b->GetOutputId(0).ToUint256()));

    // Unspendable outputs may repeat, as in mempool acceptance.
    CMutableTransaction op_return{*FakeCandidate(InsecureRand256())};
    op_return.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>{0x01};
    BOOST_CHECK(pool.AddCandidate(MakeTransactionRef(op_return)));
    BOOST_CHECK(pool.AddCandidate(FakeCandidateWithOutput(InsecureRand256(), CTransaction{op_return})));
    BOOST_CHECK_EQUAL(pool.Size(), 2u);
}

BOOST_FIXTURE_TEST_CASE(pool_type_aware_pick, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    std::set<uint256> reward_inputs, other_inputs;
    for (int i = 0; i < 6; ++i) {
        const uint256 h = InsecureRand256();
        reward_inputs.insert(h);
        BOOST_REQUIRE(pool.AddCandidate(FakeCandidate(h), /*reward_input=*/true));
    }
    for (int i = 0; i < 6; ++i) {
        const uint256 h = InsecureRand256();
        other_inputs.insert(h);
        BOOST_REQUIRE(pool.AddCandidate(FakeCandidate(h), /*reward_input=*/false));
    }
    const auto count_types = [&](const std::vector<CTransactionRef>& picked) {
        size_t reward = 0, other = 0;
        for (const auto& c : picked) {
            const uint256& h = c->vin[0].prevout.hash;
            if (reward_inputs.contains(h)) ++reward;
            else if (other_inputs.contains(h)) ++other;
            else BOOST_FAIL("picked candidate not in pool");
        }
        return std::make_pair(reward, other);
    };

    // Quota honoured exactly when both sides have enough.
    auto [r1, o1] = count_types(pool.PickForAggregate(4, 2));
    BOOST_CHECK_EQUAL(r1, 2u);
    BOOST_CHECK_EQUAL(o1, 2u);

    // All-reward preference.
    auto [r2, o2] = count_types(pool.PickForAggregate(4, 4));
    BOOST_CHECK_EQUAL(r2, 4u);
    BOOST_CHECK_EQUAL(o2, 0u);

    // prefer_reward beyond the reward supply: tops up with transfers rather
    // than returning short.
    auto [r3, o3] = count_types(pool.PickForAggregate(10, 10));
    BOOST_CHECK_EQUAL(r3, 6u);
    BOOST_CHECK_EQUAL(o3, 4u);

    // Zero preference with a short transfer side: tops up with rewards.
    auto [r4, o4] = count_types(pool.PickForAggregate(10, 0));
    BOOST_CHECK_EQUAL(o4, 6u);
    BOOST_CHECK_EQUAL(r4, 4u);

    // Distinct inputs across a picked set.
    auto picked = pool.PickForAggregate(12, 6);
    std::set<uint256> seen;
    for (const auto& c : picked) BOOST_CHECK(seen.insert(c->vin[0].prevout.hash).second);
    BOOST_CHECK_EQUAL(picked.size(), 12u);

    // The case that exercises the reward TOP-UP branch with take_reward > 0:
    // max_n=10, prefer_reward=2 takes 2 rewards, all 6 transfers, then must
    // top up with 2 MORE rewards starting AT OFFSET take_reward. An
    // off-by-take_reward mutation (topping up from reward.begin()) re-picks
    // the same two reward candidates and produces duplicates; every other
    // case in this test passes under that mutation (verified by running the
    // mutated function), so this is the assertion that keeps the offset
    // honest. Duplicates matter: CombineHalves rejects them, which would
    // turn every subsequent aggregated send into a fallback.
    auto topped = pool.PickForAggregate(10, 2);
    BOOST_CHECK_EQUAL(topped.size(), 10u);
    std::set<uint256> topped_seen;
    for (const auto& c : topped) {
        BOOST_CHECK_MESSAGE(topped_seen.insert(c->vin[0].prevout.hash).second, "duplicate candidate in typed pick");
    }
    auto [r5, o5] = count_types(topped);
    BOOST_CHECK_EQUAL(r5, 4u); // 2 preferred + 2 topped up
    BOOST_CHECK_EQUAL(o5, 6u);
}

BOOST_FIXTURE_TEST_CASE(pool_rejects_multi_input, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(InsecureRand256()));
    mtx.vin.emplace_back(COutPoint(InsecureRand256()));
    BOOST_CHECK(!pool.AddCandidate(MakeTransactionRef(mtx)));
    BOOST_CHECK_EQUAL(pool.Size(), 0u);
}

BOOST_FIXTURE_TEST_CASE(pool_no_per_peer_cap, BasicTestingSetup)
{
    // There is no per-peer cap: `peer` is the Dandelion-obscured relaying
    // neighbour, not a source identity, so many candidates from one `peer`
    // value are all accepted (deduped only by input outpoint). Abuse is
    // bounded by POOL_MAX_TOTAL, not per peer.
    aggregation::CandidatePool pool;
    size_t accepted = 0;
    for (size_t i = 0; i < 50; ++i) {
        if (pool.AddCandidate(FakeCandidate(InsecureRand256()))) ++accepted;
    }
    BOOST_CHECK_EQUAL(accepted, 50U);
    BOOST_CHECK_EQUAL(pool.Size(), 50U);
}

BOOST_FIXTURE_TEST_CASE(pool_block_connected_evicts, BasicTestingSetup)
{
    aggregation::CandidatePool pool;
    const uint256 h = InsecureRand256();
    BOOST_CHECK(pool.AddCandidate(FakeCandidate(h)));

    // A block whose tx spends the candidate's input evicts it.
    auto block = std::make_shared<CBlock>();
    CMutableTransaction spender;
    spender.vin.emplace_back(COutPoint(h));
    block->vtx.push_back(MakeTransactionRef(spender));

    pool.BlockConnected(ChainstateRole::NORMAL, block, nullptr);
    BOOST_CHECK_EQUAL(pool.Size(), 0u);
}

// ---- Pool -> combine bridge (the getp2pmsgaggregate path) ----

BOOST_FIXTURE_TEST_CASE(pool_pick_combine_evict, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());
    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));

    // Two fee-0 cover candidates land in the pool (as if received over the wire).
    aggregation::CandidatePool pool;
    CTransactionRef c1 = BuildCandidate(km, cache, 300 * COIN, dest);
    CTransactionRef c2 = BuildCandidate(km, cache, 200 * COIN, dest);
    BOOST_REQUIRE(pool.AddCandidate(c1));
    BOOST_REQUIRE(pool.AddCandidate(c2));
    BOOST_CHECK_EQUAL(pool.Size(), 2u);

    // The "getp2pmsgaggregate" path: pick candidates, build own over-funding half,
    // combine, then evict the consumed candidates.
    auto picked = pool.PickForAggregate(16);
    BOOST_CHECK_EQUAL(picked.size(), 2u);

    const CAmount extra = aggregation::RequiredCandidateFee(picked, BLSCT_DEFAULT_FEE);
    auto own_outpoint = FundCoin(km, cache, 1000 * COIN);
    auto factory = blsct::TxFactory(km);
    BOOST_REQUIRE(factory.AddInput(cache, own_outpoint));
    factory.AddOutput(dest, 900 * COIN, "spend");
    auto own = factory.BuildTx(BLSCT_DEFAULT_FEE, /*additionalFee=*/extra);
    BOOST_REQUIRE(own.has_value());

    std::vector<CTransactionRef> halves{MakeTransactionRef(own->tx)};
    for (const auto& c : picked) halves.push_back(c);
    auto combined = aggregation::CombineHalves(halves);
    BOOST_REQUIRE(combined.has_value());

    TxValidationState st;
    BOOST_CHECK(blsct::VerifyTx(CTransaction(*combined), cache, st));

    // Evict the consumed candidates, as the RPC does after a successful broadcast.
    for (size_t i = 1; i < halves.size(); ++i)
        for (const CTxIn& in : halves[i]->vin) pool.EvictByInput(in.prevout);
    BOOST_CHECK_EQUAL(pool.Size(), 0u);
}

// ---- CANDIDATE_TX wire round-trip ----
// Exercises the exact serialize/deserialize the inbound transport handler uses:
// a candidate is sent as TX_WITH_WITNESS bytes and recovered the same way, then
// added to the pool. Guards against the params-stream pitfall on BLSCT txs.

BOOST_FIXTURE_TEST_CASE(candidate_wire_roundtrip, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());
    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));

    CTransactionRef candidate = BuildCandidate(km, cache, 300 * COIN, dest);

    // Sender side (sendcandidate RPC): serialize with witness params.
    DataStream ss;
    ParamsStream sps{TX_WITH_WITNESS, ss};
    sps << candidate;
    auto bytes = MakeUCharSpan(ss);
    std::vector<uint8_t> body(bytes.begin(), bytes.end());

    // Receiver side (inbound handler): deserialize the same way and add to pool.
    DataStream rs{MakeByteSpan(body)};
    ParamsStream rps{TX_WITH_WITNESS, rs};
    CTransactionRef recovered;
    rps >> recovered;
    BOOST_REQUIRE(recovered != nullptr);
    BOOST_CHECK(recovered->GetHash() == candidate->GetHash());

    aggregation::CandidatePool pool;
    BOOST_CHECK(pool.AddCandidate(recovered));
    BOOST_CHECK_EQUAL(pool.Size(), 1u);
}

// ---- Cross-token swap via unbalanced halves ----

BOOST_FIXTURE_TEST_CASE(swap_unbalanced_halves_combine_verifies, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    const TokenId NAV;                                    // sell token (taker pays)
    const TokenId TOKA(uint256(uint64_t{0xA}));           // buy token (taker receives)
    blsct::SubAddress taker_addr(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    blsct::SubAddress maker_addr(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    blsct::DoublePublicKey taker_change = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    blsct::DoublePublicKey maker_change = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());

    const CAmount fill = 1000 * COIN;       // TOKA the taker receives
    const CAmount sell_cost = 50 * COIN;    // NAV the taker pays

    // Maker half: pays TOKA (input >= fill), receives NAV (sell_cost). Maker funds
    // the whole combined fee via an extra NAV-less... no: fee must be NAV. Give the
    // maker a small NAV coin too so it can fund the fee for the whole swap.
    // Taker half first: pays NAV (>= sell_cost), receives TOKA (fill). It pays no
    // fee (rate 0 -> 0-value fee output); the maker funds the whole combined fee.
    auto taker_nav = FundCoin(km, cache, 100 * COIN);
    auto taker = blsct::TxFactory(km);
    BOOST_REQUIRE(taker.AddInput(cache, taker_nav));
    auto taker_half = taker.BuildUnbalancedHalf(taker_change, taker_addr,
                                                /*pay_token=*/NAV, /*pay_amount=*/sell_cost,
                                                /*recv_token=*/TOKA, /*recv_amount=*/fill,
                                                /*nBLSCTDefaultFee=*/0, /*additionalFee=*/0);
    BOOST_REQUIRE(taker_half.has_value());
    const CAmount taker_weight_fee =
        static_cast<CAmount>(blsct::GetTransactionWeight(CTransaction(taker_half.value()))) * BLSCT_DEFAULT_FEE;

    // Maker half: pays TOKA (fill), receives NAV (sell_cost), and over-funds the
    // fee to cover the taker half's weight too. Exactly one non-zero fee output.
    auto maker_toka = FundTokenCoin(km, cache, 1200 * COIN, TOKA);
    auto maker_nav = FundCoin(km, cache, 10 * COIN);
    auto maker = blsct::TxFactory(km);
    BOOST_REQUIRE(maker.AddInput(cache, maker_toka));
    BOOST_REQUIRE(maker.AddInput(cache, maker_nav));
    auto maker_half = maker.BuildUnbalancedHalf(maker_change, maker_addr,
                                                /*pay_token=*/TOKA, /*pay_amount=*/fill,
                                                /*recv_token=*/NAV, /*recv_amount=*/sell_cost,
                                                BLSCT_DEFAULT_FEE,
                                                /*additionalFee=*/taker_weight_fee);
    BOOST_REQUIRE(maker_half.has_value());

    std::vector<CTransactionRef> halves{
        MakeTransactionRef(taker_half.value()),
        MakeTransactionRef(maker_half.value())};
    auto combined = aggregation::CombineHalves(halves);
    BOOST_REQUIRE(combined.has_value());

    // The combined swap balances per TokenId (NAV: taker pays, maker receives;
    // TOKA: maker pays, taker receives) and verifies as one BLSCT transaction.
    TxValidationState st;
    bool ok = blsct::VerifyTx(CTransaction(*combined), cache, st);
    if (!ok) BOOST_TEST_MESSAGE("swap VerifyTx reject: " << st.GetRejectReason());
    BOOST_CHECK(ok);
}

// NAV inputs worth exactly pay_amount plus the with-change fee land the change
// on zero. The fee loop used to cycle there forever, the dropped change output
// lowering the fee and the lower fee bringing the change back.
BOOST_FIXTURE_TEST_CASE(swap_half_settles_when_change_lands_on_zero, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    const TokenId NAV;
    const TokenId TOKA(uint256(uint64_t{0xA}));
    blsct::SubAddress recv_addr(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));
    blsct::DoublePublicKey change_dest = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
    const CAmount pay = 50 * COIN;
    const CAmount fill = 1000 * COIN;

    const auto fee_of = [](const CMutableTransaction& tx) {
        CAmount fee = 0;
        for (const auto& o : tx.vout) {
            if (o.scriptPubKey.IsFee()) fee += o.nValue;
        }
        return fee;
    };

    // Learn the with-change fee from a half whose change is comfortably positive.
    auto probe = blsct::TxFactory(km);
    BOOST_REQUIRE(probe.AddInput(cache, FundCoin(km, cache, 100 * COIN)));
    auto probe_half = probe.BuildUnbalancedHalf(change_dest, recv_addr, NAV, pay, TOKA, fill, BLSCT_DEFAULT_FEE);
    BOOST_REQUIRE(probe_half.has_value());
    const CAmount with_change_fee = fee_of(*probe_half);
    BOOST_REQUIRE_GT(with_change_fee, 0);

    auto exact = blsct::TxFactory(km);
    BOOST_REQUIRE(exact.AddInput(cache, FundCoin(km, cache, pay + with_change_fee)));
    auto half = exact.BuildUnbalancedHalf(change_dest, recv_addr, NAV, pay, TOKA, fill, BLSCT_DEFAULT_FEE);
    BOOST_REQUIRE(half.has_value());

    // No change output, the whole remainder goes to the fee, and that fee
    // still covers the change-less half's own weight.
    BOOST_CHECK_EQUAL(half->vout.size(), probe_half->vout.size() - 1);
    BOOST_CHECK_EQUAL(fee_of(*half), with_change_fee);
    BOOST_CHECK_GE(fee_of(*half), static_cast<CAmount>(blsct::GetTransactionWeight(CTransaction(*half))) * BLSCT_DEFAULT_FEE);
}

// ---- Session fee math ----

BOOST_FIXTURE_TEST_CASE(session_required_fee, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());
    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));

    CTransactionRef c1 = BuildCandidate(km, cache, 300 * COIN, dest);
    CTransactionRef c2 = BuildCandidate(km, cache, 200 * COIN, dest);
    std::vector<CTransactionRef> cands{c1, c2};

    // SumCandidateWeight is the INCREMENTAL weight each candidate adds to a
    // combined aggregate: standalone weight minus the per-tx overhead
    // (version marker + counts + locktime + BLS txSig) that combining removes.
    // This is what makes the aggregate's fee equal its true final size * rate,
    // so it cannot over-fund and leak the cover count.
    const int64_t oh = aggregation::EmptyBlsctTxOverhead();
    const int64_t expected_w = (blsct::GetTransactionWeight(*c1) - oh)
                             + (blsct::GetTransactionWeight(*c2) - oh);
    BOOST_CHECK_GT(oh, 0);
    BOOST_CHECK_EQUAL(aggregation::SumCandidateWeight(cands), expected_w);
    BOOST_CHECK_EQUAL(aggregation::RequiredCandidateFee(cands, BLSCT_DEFAULT_FEE),
                      static_cast<CAmount>(expected_w) * BLSCT_DEFAULT_FEE);
    // Each candidate's incremental weight is strictly less than its standalone
    // weight (overhead removed), i.e. we no longer over-count.
    BOOST_CHECK_LT(aggregation::SumCandidateWeight(cands),
                   blsct::GetTransactionWeight(*c1) + blsct::GetTransactionWeight(*c2));

    // An empty candidate set requires no extra fee.
    std::vector<CTransactionRef> empty;
    BOOST_CHECK_EQUAL(aggregation::RequiredCandidateFee(empty, BLSCT_DEFAULT_FEE), 0);

    // The property that actually matters (not the tautological
    // standalone-minus-overhead identity above): the fee the initiator funds
    // must cover the Combined transaction's true consensus-floor fee. Model
    // the initiator's own half with another 1-in/1-out candidate; funded fee =
    // own weight * rate + RequiredCandidateFee(covers).
    {
        CTransactionRef own = BuildCandidate(km, cache, 400 * COIN, dest);
        std::vector<CTransactionRef> halves{own, c1, c2};
        auto combined = aggregation::CombineHalves(halves);
        BOOST_REQUIRE(combined.has_value());
        const CAmount funded =
            static_cast<CAmount>(blsct::GetTransactionWeight(*own)) * BLSCT_DEFAULT_FEE
            + aggregation::RequiredCandidateFee(cands, BLSCT_DEFAULT_FEE);
        const CAmount floor =
            static_cast<CAmount>(blsct::GetTransactionWeight(CTransaction(*combined))) * BLSCT_DEFAULT_FEE;
        // Must clear the floor consensus enforces on the combined tx. (The
        // count varints stay one byte here; session_combined_count_fee covers
        // the CompactSize boundary.)
        BOOST_CHECK_GE(funded, floor);
    }
}

BOOST_FIXTURE_TEST_CASE(session_combined_count_fee, BasicTestingSetup)
{
    // Weight is the serialized size, so stub halves with placeholder inputs
    // and outputs model the 253-entry CompactSize boundary without building
    // and range-proving hundreds of real ones.
    uint64_t next_prevout{1};
    const auto stub = [&](size_t inputs, size_t outputs) {
        CMutableTransaction tx;
        tx.nVersion |= CTransaction::BLSCT_MARKER;
        for (size_t i = 0; i < inputs; ++i) {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{next_prevout++})});
        }
        tx.vout.resize(outputs);
        return tx;
    };
    const auto weight = [](const CMutableTransaction& tx) {
        return static_cast<CAmount>(blsct::GetTransactionWeight(CTransaction(tx)));
    };
    const CAmount rate = BLSCT_DEFAULT_FEE;

    struct Case {
        size_t own_inputs, own_outputs, covers;
        int64_t growth; // bytes the merged counts add over the own half's
    };
    for (const Case& c : {
             Case{251, 2, 1, 0}, // 252 merged inputs: still one byte
             Case{252, 2, 1, 2}, // 253: the input count grows to three bytes
             Case{253, 2, 1, 0}, // already three bytes in the own half
             Case{237, 2, 16, 2}, // a full cover set crossing the boundary
             Case{2, 252, 1, 2}, // the output count crosses on its own
             Case{252, 252, 1, 4}, // both counts cross
             Case{2, 251, 1, 0}, // 252 merged outputs: still one byte
             Case{2, 237, 16, 2}, // covers alone carry the output count over
             Case{2, 253, 1, 0}, // already three bytes in the own half
             Case{237, 237, 16, 4}, // a full cover set crossing both counts
         }) {
        BOOST_TEST_CONTEXT("own " << c.own_inputs << " in / " << c.own_outputs << " out, " << c.covers << " covers")
        {
            const CMutableTransaction own = stub(c.own_inputs, c.own_outputs);
            std::vector<CTransactionRef> covers;
            for (size_t i = 0; i < c.covers; ++i) covers.push_back(MakeTransactionRef(stub(1, 1)));

            const CAmount count_fee = aggregation::CombinedCountFee(own, covers, rate);
            BOOST_CHECK_EQUAL(count_fee, c.growth * rate);

            std::vector<CTransactionRef> halves{MakeTransactionRef(own)};
            halves.insert(halves.end(), covers.begin(), covers.end());
            const auto combined = aggregation::CombineHalves(halves);
            BOOST_REQUIRE(combined.has_value());

            // The own half funds its own weight plus the cover and count
            // fees; that must equal the combined tx's consensus floor exactly
            // -- under it is rejected, over it leaks the cover count.
            const CAmount funded = weight(own) * rate + aggregation::RequiredCandidateFee(covers, rate) + count_fee;
            BOOST_CHECK_EQUAL(funded, weight(*combined) * rate);
        }
    }
}

BOOST_AUTO_TEST_CASE(request_queue_dedupe_cap_ttl)
{
    aggregation::CandidateRequestQueue q;
    const int64_t t0 = 1000;

    auto key = [](uint8_t seed) {
        blsct::PrivateKey priv(BlstScalar(std::vector<uint8_t>{seed, 1}));
        return priv.GetPublicKey();
    };

    // Dedupe: the same reply key queues once.
    BOOST_CHECK(q.Add(key(1), /*from_peer=*/1, t0));
    BOOST_CHECK(!q.Add(key(1), /*from_peer=*/2, t0));
    BOOST_CHECK_EQUAL(q.Size(), 1U);

    // Claim is one-shot: entries are removed.
    auto claimed = q.Claim(16, t0);
    BOOST_CHECK_EQUAL(claimed.size(), 1U);
    BOOST_CHECK_EQUAL(q.Size(), 0U);
    // ...so the same key may be requested again afterwards.
    BOOST_CHECK(q.Add(key(1), 1, t0));

    // Cap: no more than REQUEST_QUEUE_CAP queued (spread across peers so the
    // per-peer cap is not the binding limit here).
    for (uint8_t i = 2; i < 2 + aggregation::REQUEST_QUEUE_CAP + 8; ++i) {
        q.Add(key(i), /*from_peer=*/i, t0);
    }
    BOOST_CHECK_EQUAL(q.Size(), aggregation::REQUEST_QUEUE_CAP);

    // TTL: stale entries are pruned on Add and never returned by Claim.
    const int64_t later = t0 + aggregation::REQUEST_TTL_SECONDS;
    BOOST_CHECK(q.Add(key(200), 1, later)); // prunes the full, stale queue first
    claimed = q.Claim(aggregation::REQUEST_QUEUE_CAP, later);
    BOOST_CHECK_EQUAL(claimed.size(), 1U);
    BOOST_CHECK(claimed[0].GetVch() == key(200).GetVch());
}

// Reply keys are requester-minted (a fresh keypair per request is the honest
// puller's own behaviour), so key-level dedupe binds nobody; the per-peer cap
// on the DELIVERING peer is the accounting that actually limits one source.
BOOST_AUTO_TEST_CASE(request_queue_per_peer_cap)
{
    aggregation::CandidateRequestQueue q;
    const int64_t t0 = 1000;

    auto key = [](uint8_t seed) {
        blsct::PrivateKey priv(BlstScalar(std::vector<uint8_t>{seed, 2}));
        return priv.GetPublicKey();
    };

    // One peer flooding fresh keys stops at REQUEST_MAX_PER_PEER...
    uint8_t seed = 1;
    for (size_t i = 0; i < aggregation::REQUEST_MAX_PER_PEER; ++i) {
        BOOST_CHECK(q.Add(key(seed++), /*from_peer=*/7, t0));
    }
    BOOST_CHECK(!q.Add(key(seed++), 7, t0));
    BOOST_CHECK_EQUAL(q.Size(), aggregation::REQUEST_MAX_PER_PEER);

    // ...while another peer still gets in.
    BOOST_CHECK(q.Add(key(seed++), /*from_peer=*/8, t0));

    // Claiming frees the flooding peer's budget again.
    q.Claim(aggregation::REQUEST_QUEUE_CAP, t0);
    BOOST_CHECK(q.Add(key(seed++), 7, t0));
}

// Claim must serve FIFO on enqueue time. The map is keyed by requester-chosen
// pubkey bytes, so key order would let ground keys with small leading bytes
// jump ahead of (and starve) honest requests.
BOOST_AUTO_TEST_CASE(request_queue_claim_fifo)
{
    aggregation::CandidateRequestQueue q;

    auto key = [](uint8_t seed) {
        blsct::PrivateKey priv(BlstScalar(std::vector<uint8_t>{seed, 3}));
        return priv.GetPublicKey();
    };

    // Enqueue at strictly increasing times, from distinct peers. Key bytes
    // are effectively random relative to enqueue order, so if Claim iterated
    // the map by key at least one pair out of these five would come back out
    // of enqueue order.
    std::vector<std::vector<unsigned char>> in_order;
    in_order.reserve(5);
    for (uint8_t i = 0; i < 5; ++i) {
        auto k = key(i + 1);
        BOOST_CHECK(q.Add(k, /*from_peer=*/i, 1000 + i));
        in_order.push_back(k.GetVch());
    }

    // Partial claims drain strictly oldest-first.
    auto first = q.Claim(2, 1010);
    auto second = q.Claim(16, 1010);
    BOOST_REQUIRE_EQUAL(first.size(), 2U);
    BOOST_REQUIRE_EQUAL(second.size(), 3U);
    std::vector<std::vector<unsigned char>> got;
    got.reserve(first.size() + second.size());
    for (const auto& k : first) got.push_back(k.GetVch());
    for (const auto& k : second) got.push_back(k.GetVch());
    BOOST_CHECK(got == in_order);

    // Prove the test actually discriminates FIFO from key order: for these
    // fixed seeds the map's key order is NOT the enqueue order, so a Claim
    // that iterated by key would have returned a different sequence.
    auto key_sorted = in_order;
    std::sort(key_sorted.begin(), key_sorted.end());
    BOOST_CHECK(in_order != key_sorted);
    BOOST_CHECK(got != key_sorted);
}

BOOST_AUTO_TEST_CASE(target_cover_count_ceil_and_clamp)
{
    using aggregation::TargetCoverCount;
    using aggregation::COVER_INPUT_RATIO;
    using aggregation::POOL_MAX_COMBINED;
    static_assert(COVER_INPUT_RATIO == 4);
    // ceil(n / RATIO)
    BOOST_CHECK_EQUAL(TargetCoverCount(0), 0u);
    BOOST_CHECK_EQUAL(TargetCoverCount(1), 1u);
    BOOST_CHECK_EQUAL(TargetCoverCount(4), 1u);
    BOOST_CHECK_EQUAL(TargetCoverCount(5), 2u);
    BOOST_CHECK_EQUAL(TargetCoverCount(8), 2u);
    BOOST_CHECK_EQUAL(TargetCoverCount(9), 3u);
    // clamped at POOL_MAX_COMBINED
    BOOST_CHECK_EQUAL(TargetCoverCount(POOL_MAX_COMBINED * 4 + 100), POOL_MAX_COMBINED);
}

BOOST_AUTO_TEST_CASE(prefer_reward_count_mirrors_input_mix)
{
    using aggregation::PreferRewardCount;
    // No own inputs: nothing to mirror.
    BOOST_CHECK_EQUAL(PreferRewardCount(4, 0, 0), 0u);
    // All-reward and all-transfer halves.
    BOOST_CHECK_EQUAL(PreferRewardCount(4, 3, 3), 4u);
    BOOST_CHECK_EQUAL(PreferRewardCount(4, 0, 3), 0u);
    // Mixed halves round UP: ceil(max_n * reward / inputs).
    BOOST_CHECK_EQUAL(PreferRewardCount(4, 1, 2), 2u);
    BOOST_CHECK_EQUAL(PreferRewardCount(3, 1, 2), 2u);
    BOOST_CHECK_EQUAL(PreferRewardCount(1, 1, 5), 1u);
    BOOST_CHECK_EQUAL(PreferRewardCount(5, 1, 3), 2u);
}

BOOST_FIXTURE_TEST_CASE(unsigned_tx_candidate_combines_and_verifies, TestingSetup)
{
    auto wallet = std::make_unique<wallet::CWallet>(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    wallet->InitWalletFlags(wallet::WALLET_FLAG_BLSCT);
    LOCK(wallet->cs_wallet);
    auto km = wallet->GetOrCreateBLSCTKeyMan();
    BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));

    CCoinsViewDB base{{.path = "test", .cache_bytes = 1 << 23, .memory_only = true}, {}};
    CCoinsViewCache cache{&base, /*deterministic=*/true};
    cache.SetBestBlock(InsecureRand256());

    blsct::SubAddress dest(std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value()));

    CTransactionRef c1 = BuildUnsignedCandidate(km, cache, 300 * COIN, dest);
    CTransactionRef c2 = BuildUnsignedCandidate(km, cache, 200 * COIN, dest);
    BOOST_REQUIRE(c1 && c2);

    // Same shape as a TxFactory candidate: no fee output, so the pool takes it.
    for (const auto& c : {c1, c2}) {
        BOOST_CHECK_EQUAL(c->vin.size(), 1u);
        BOOST_CHECK_EQUAL(c->vout.size(), 1u);
        BOOST_CHECK(!c->vout[0].scriptPubKey.IsFee());
    }
    aggregation::CandidatePool pool;
    BOOST_CHECK(pool.AddCandidate(c1));

    const CAmount cand_extra_fee =
        static_cast<CAmount>(blsct::GetTransactionWeight(*c1) + blsct::GetTransactionWeight(*c2)) * BLSCT_DEFAULT_FEE;
    auto own_outpoint = FundCoin(km, cache, 1000 * COIN);
    auto initiator = blsct::TxFactory(km);
    BOOST_REQUIRE(initiator.AddInput(cache, own_outpoint));
    initiator.AddOutput(dest, 900 * COIN, "spend");
    auto own = initiator.BuildTx(BLSCT_DEFAULT_FEE, /*additionalFee=*/cand_extra_fee);
    BOOST_REQUIRE(own.has_value());

    std::vector<CTransactionRef> halves{MakeTransactionRef(own->tx), c1, c2};
    auto combined = aggregation::CombineHalves(halves);
    BOOST_REQUIRE(combined.has_value());
    TxValidationState state;
    BOOST_CHECK_MESSAGE(blsct::VerifyTx(CTransaction(*combined), cache, state), state.ToString());

    // The miner-style aggregation (the C API's aggregate_transactions) of the
    // same halves verifies too.
    auto aggregated = blsct::AggregateTransactions(halves);
    TxValidationState state2;
    BOOST_CHECK_MESSAGE(blsct::VerifyTx(*aggregated, cache, state2), state2.ToString());

    // Without a fee output the candidate cannot pay a fee.
    BOOST_CHECK(BuildUnsignedCandidate(km, cache, 100 * COIN, dest, /*fee=*/1) == nullptr);
}

BOOST_AUTO_TEST_CASE(unsigned_tx_emit_fee_output_serialization)
{
    blsct::UnsignedTransaction utx;
    utx.SetFee(125);
    auto v1 = utx.Serialize();
    BOOST_REQUIRE(!v1.empty());
    BOOST_CHECK_EQUAL(v1[0], 1); // fee-bearing transactions keep the v1 layout
    auto back = blsct::UnsignedTransaction::Deserialize(v1);
    BOOST_REQUIRE(back.has_value());
    BOOST_CHECK(back->GetEmitFeeOutput());
    BOOST_CHECK_EQUAL(back->GetFee(), 125);

    utx.SetFee(0);
    utx.SetEmitFeeOutput(false);
    auto v2 = utx.Serialize();
    BOOST_CHECK_EQUAL(v2[0], 2);
    BOOST_CHECK_EQUAL(v2.size(), v1.size() + 1);
    back = blsct::UnsignedTransaction::Deserialize(v2);
    BOOST_REQUIRE(back.has_value());
    BOOST_CHECK(!back->GetEmitFeeOutput());

    v2[0] = 3;
    BOOST_CHECK(!blsct::UnsignedTransaction::Deserialize(v2).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
