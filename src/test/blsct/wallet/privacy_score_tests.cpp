// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/wallet/txfactory.h>
#include <blsct/wallet/rpc.h>
#include <blsct/wallet/txfactory_base.h>
#include <interfaces/chain.h>
#include <kernel/chain.h>
#include <blsct/wallet/txfactory_global.h>
#include <script/script.h>
#include <streams.h>
#include <wallet/coincontrol.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <wallet/privacy_score.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <bit>
#include <limits>

#include <boost/test/unit_test.hpp>

using namespace wallet;

BOOST_AUTO_TEST_SUITE(blsct_privacy_score_tests)

BOOST_AUTO_TEST_CASE(log2_milli_bits)
{
    BOOST_CHECK_EQUAL(Log2MilliBits(1), 0U);
    BOOST_CHECK_EQUAL(Log2MilliBits(2), 1000U);
    BOOST_CHECK_EQUAL(Log2MilliBits(3), 1584U);
    BOOST_CHECK_EQUAL(Log2MilliBits(4), 2000U);
    BOOST_CHECK_EQUAL(Log2MilliBits(5), 2321U);
    BOOST_CHECK_EQUAL(Log2MilliBits(7), 2807U);
    BOOST_CHECK_EQUAL(Log2MilliBits(8), 3000U);
    BOOST_CHECK_EQUAL(Log2MilliBits(1000), 9965U);
    BOOST_CHECK_EQUAL(Log2MilliBits(uint64_t{1} << 40), 40000U);
    BOOST_CHECK_EQUAL(Log2MilliBits((uint64_t{1} << 40) + 1), 40000U);
    BOOST_CHECK_EQUAL(Log2MilliBits((uint64_t{1} << 41) - 1), 40999U);
    BOOST_CHECK_EQUAL(Log2MilliBits(std::numeric_limits<uint64_t>::max()), 63999U);
    // Monotonic, and within one bit of the power of two below.
    PrivacyMilliBits prev{0};
    for (uint64_t n = 1; n < 5000; ++n) {
        const PrivacyMilliBits v{Log2MilliBits(n)};
        BOOST_CHECK(v >= prev);
        BOOST_CHECK_EQUAL(v / 1000, static_cast<PrivacyMilliBits>(std::bit_width(n) - 1));
        prev = v;
    }
}

BOOST_AUTO_TEST_CASE(compute_privacy_milli_bits)
{
    // Spending none of our coins: a receive, whatever the foreign inputs.
    BOOST_CHECK(ComputePrivacyMilliBits(0, {}) == PrivacyMilliBits{0});
    BOOST_CHECK(ComputePrivacyMilliBits(5, {}) == PrivacyMilliBits{0});
    // Our own send: the lowest of the coins spent.
    BOOST_CHECK(ComputePrivacyMilliBits(0, {3000, 1000, 2000}) == PrivacyMilliBits{1000});
    // Mixed with foreign inputs: log2(foreign + 1) on top of that.
    BOOST_CHECK(ComputePrivacyMilliBits(1, {0}) == PrivacyMilliBits{1000});
    BOOST_CHECK(ComputePrivacyMilliBits(3, {1000, 4000}) == PrivacyMilliBits{3000});
    BOOST_CHECK(ComputePrivacyMilliBits(2, {1000}) == PrivacyMilliBits{2584});
    // One unknown own input makes the result unknown.
    BOOST_CHECK(ComputePrivacyMilliBits(0, {1000, std::nullopt}) == std::nullopt);
    BOOST_CHECK(ComputePrivacyMilliBits(7, {std::nullopt}) == std::nullopt);
    // Saturates below the unknown encoding.
    BOOST_CHECK(ComputePrivacyMilliBits(1, {PRIVACY_MILLI_BITS_MAX}) == PRIVACY_MILLI_BITS_MAX);
    BOOST_CHECK(ComputePrivacyMilliBits(1, {PRIVACY_MILLI_BITS_MAX - 10}) == PRIVACY_MILLI_BITS_MAX);
    BOOST_CHECK(ComputePrivacyMilliBits(std::numeric_limits<uint64_t>::max(), {0}) == PrivacyMilliBits{63999});
}

BOOST_AUTO_TEST_CASE(privacy_bits_univalue)
{
    BOOST_CHECK(PrivacyBitsToUniValue(std::nullopt).isNull());
    BOOST_CHECK_EQUAL(PrivacyBitsToUniValue(PrivacyMilliBits{0}).write(), "0.000");
    BOOST_CHECK_EQUAL(PrivacyBitsToUniValue(PrivacyMilliBits{1584}).write(), "1.584");
    BOOST_CHECK_EQUAL(PrivacyBitsToUniValue(PrivacyMilliBits{12005}).write(), "12.005");
    BOOST_CHECK_EQUAL(PrivacyBitsToUniValue(PrivacyMilliBits{1584}).get_real(), 1.584);
}

BOOST_FIXTURE_TEST_CASE(wallet_output_score_serialization, BasicTestingSetup)
{
    CWalletOutput wout(std::make_shared<const CTxOut>(), TxStateInactive{});
    wout.fCoverReturn = true;
    for (const std::optional<PrivacyMilliBits> score : {std::optional<PrivacyMilliBits>{}, std::optional<PrivacyMilliBits>{0}, std::optional<PrivacyMilliBits>{2584}}) {
        wout.m_privacy_milli_bits = score;
        DataStream ss{};
        ss << wout;
        CWalletOutput read(std::make_shared<const CTxOut>(), TxStateInactive{});
        ss >> read;
        BOOST_CHECK(read.m_privacy_milli_bits == score);
        BOOST_CHECK(read.fCoverReturn);
    }

    // A row written before scores were recorded ends at m_txid: its score is
    // unknown, and everything else still reads.
    wout.m_privacy_milli_bits = 1000;
    wout.m_txid = uint256::ONE;
    DataStream ss{};
    ss << wout;
    {
        std::vector<std::byte> old_row{ss.begin(), ss.end() - sizeof(PrivacyMilliBits)};
        DataStream old_ss{old_row};
        CWalletOutput read(std::make_shared<const CTxOut>(), TxStateInactive{});
        old_ss >> read;
        BOOST_CHECK(read.m_privacy_milli_bits == std::nullopt);
        BOOST_CHECK(read.m_txid == uint256::ONE);
        BOOST_CHECK(read.fCoverReturn);
    }
    // An even older row, written before m_txid, ends at fCoverReturn: no
    // txid and no score.
    {
        std::vector<std::byte> old_row{ss.begin(), ss.end() - sizeof(PrivacyMilliBits) - uint256::size()};
        DataStream old_ss{old_row};
        CWalletOutput read(std::make_shared<const CTxOut>(), TxStateInactive{});
        old_ss >> read;
        BOOST_CHECK(read.m_privacy_milli_bits == std::nullopt);
        BOOST_CHECK(read.m_txid.IsNull());
        BOOST_CHECK(read.fCoverReturn);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_tx_score_serialization, BasicTestingSetup)
{
    CMutableTransaction mtx;
    mtx.nVersion |= CTransaction::BLSCT_MARKER;
    mtx.vin.emplace_back(COutPoint{uint256::ONE});
    mtx.vout.assign(3, CTxOut{1 * COIN, CScript{} << OP_TRUE});
    CWalletTx wtx(MakeTransactionRef(mtx), TxStateInactive{});
    wtx.mapValue["comment"] = "kept";

    // No scores: no entry, and every output reads back unknown.
    {
        DataStream ss{};
        ss << wtx;
        CWalletTx read(nullptr, TxStateInactive{});
        ss >> read;
        BOOST_CHECK(read.m_privacy_milli_bits.empty());
        BOOST_CHECK(read.GetPrivacyMilliBits(0) == std::nullopt);
    }

    wtx.m_privacy_milli_bits = {{0, 0}, {2, 3584}};
    DataStream ss{};
    ss << wtx;
    CWalletTx read(nullptr, TxStateInactive{});
    ss >> read;
    BOOST_CHECK(read.m_privacy_milli_bits == wtx.m_privacy_milli_bits);
    BOOST_CHECK(read.GetPrivacyMilliBits(0) == PrivacyMilliBits{0});
    BOOST_CHECK(read.GetPrivacyMilliBits(1) == std::nullopt);
    BOOST_CHECK(read.GetPrivacyMilliBits(2) == PrivacyMilliBits{3584});
    // The entry is internal: it does not show among the user's values.
    BOOST_CHECK(!read.mapValue.contains("privbits"));
    BOOST_CHECK_EQUAL(read.mapValue.at("comment"), "kept");

    // A malformed entry is skipped, not a load failure.
    CWalletTx bad(MakeTransactionRef(mtx), TxStateInactive{});
    bad.mapValue["privbits"] = "x:1,1:2:3,1:5,2:4294967295";
    DataStream bad_ss{};
    bad_ss << bad;
    CWalletTx bad_read(nullptr, TxStateInactive{});
    bad_ss >> bad_read;
    BOOST_CHECK(bad_read.m_privacy_milli_bits == (std::map<uint32_t, PrivacyMilliBits>{{1, 5}}));
}

namespace {
//! A BLSCT wallet, with output storage or full transactions, and helpers to
//! sync transactions into it as the mempool callback does.
struct ScoreWallet {
    std::shared_ptr<CWallet> wallet;
    blsct::KeyMan* km{nullptr};
    blsct::DoublePublicKey receive;
    blsct::DoublePublicKey change;
    bool storage;

    ScoreWallet(interfaces::Chain* chain, bool output_storage) : storage{output_storage}
    {
        wallet = std::make_shared<CWallet>(chain, "", CreateMockableWalletDatabase());
        wallet->InitWalletFlags(output_storage ? WALLET_FLAG_BLSCT | WALLET_FLAG_BLSCT_OUTPUT_STORAGE : WALLET_FLAG_BLSCT);
        LOCK(wallet->cs_wallet);
        km = wallet->GetOrCreateBLSCTKeyMan();
        BOOST_REQUIRE(km->SetupGeneration({}, blsct::IMPORT_MASTER_KEY, true));
        wallet->SetLastBlockProcessed(1, InsecureRand256());
        receive = std::get<blsct::DoublePublicKey>(km->GetNewDestination(0).value());
        change = std::get<blsct::DoublePublicKey>(km->GetNewDestination(blsct::CHANGE_ACCOUNT).value());
    }

    static CTransactionRef MakeTx(const std::vector<COutPoint>& ins, size_t foreign_ins, const std::vector<CTxOut>& outs)
    {
        CMutableTransaction mtx;
        mtx.nVersion |= CTransaction::BLSCT_MARKER;
        for (const COutPoint& in : ins) mtx.vin.emplace_back(in);
        for (size_t i = 0; i < foreign_ins; ++i) mtx.vin.emplace_back(COutPoint{InsecureRand256()});
        mtx.vout = outs;
        return MakeTransactionRef(mtx);
    }

};
} // namespace

static std::optional<PrivacyMilliBits> Score(const CWallet& wallet, const CTxOut& out) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    return wallet.GetCoinPrivacyMilliBits(COutPoint{out.GetHash()});
}

//! The score listed for `out` among the wallet's available coins.
static std::optional<PrivacyMilliBits> ListedScore(CWallet& wallet, bool storage, const CTxOut& out) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    // A full-tx wallet lists a mempool coin only while the node's mempool
    // has its tx, which these synthetic txs never reach: list it as
    // confirmed, then put the state back for later syncs.
    CWalletTx* wtx{nullptr};
    std::optional<TxState> state;
    if (!storage) {
        wtx = &wallet.mapWallet.at(Assert(wallet.GetWalletTxFromOutpoint(COutPoint{out.GetHash()}))->GetHash());
        state = wtx->m_state;
        wtx->m_state = TxStateConfirmed{InsecureRand256(), 1, 0};
        wtx->MarkDirty();
    }
    CCoinControl cc;
    cc.m_include_unsafe_inputs = true;
    cc.m_min_depth = 0;
    CoinFilterParams params;
    params.only_spendable = false;
    const auto coins{(storage ? AvailableBlsctCoins(wallet, &cc, params) : AvailableCoins(wallet, &cc, std::nullopt, params)).All()};
    if (wtx) {
        wtx->m_state = *state;
        wtx->MarkDirty();
    }
    for (const COutput& coin : coins) {
        if (coin.outpoint == COutPoint{out.GetHash()}) return coin.privacy_milli_bits;
    }
    BOOST_FAIL("coin not listed");
    return std::nullopt;
}

//! Sync `tx` as confirmed in a new block on top of the wallet's tip.
static void ConnectTx(CWallet& wallet, const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    CBlock block;
    block.vtx.push_back(tx);
    const uint256 block_hash{InsecureRand256()};
    const uint256 prev_hash{wallet.GetLastBlockHash()};
    interfaces::BlockInfo info{block_hash};
    info.prev_hash = &prev_hash;
    info.height = wallet.GetLastBlockHeight() + 1;
    info.data = &block;
    wallet.blockConnected(ChainstateRole::NORMAL, info);
}

static void CheckSyncedScores(interfaces::Chain* chain, bool output_storage)
{
    ScoreWallet w(chain, output_storage);
    CWallet& wallet = *w.wallet;
    LOCK(wallet.cs_wallet);
    wallet.SetBirthTime(0);

    // A coin paid to us by someone else scores 0.
    const CTxOut coin_a{blsct::CreateOutput(w.receive, 50 * COIN, "a").out};
    const CTxOut coin_b{blsct::CreateOutput(w.receive, 30 * COIN, "b").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 2, {coin_a, coin_b}));
    BOOST_CHECK(Score(wallet, coin_a) == PrivacyMilliBits{0});
    BOOST_CHECK(Score(wallet, coin_b) == PrivacyMilliBits{0});

    // Our coin mixed with three foreign inputs: our change scores
    // log2(3 + 1) = 2 bits, and so does a payment to our receive address in
    // the same tx, though a foreign input's owner may have made it.
    const CTxOut change_a{blsct::CreateOutput(w.change, 49 * COIN, "").out};
    const CTxOut paid_in_mix{blsct::CreateOutput(w.receive, 7 * COIN, "").out};
    const CTransactionRef mix{ScoreWallet::MakeTx({COutPoint{coin_a.GetHash()}}, 3, {change_a, paid_in_mix})};
    wallet.transactionAddedToMempool(mix);
    BOOST_CHECK(Score(wallet, change_a) == PrivacyMilliBits{2000});
    BOOST_CHECK(Score(wallet, paid_in_mix) == PrivacyMilliBits{2000});
    BOOST_CHECK(ListedScore(wallet, w.storage, change_a) == PrivacyMilliBits{2000});

    // A send of ours (no foreign inputs) scores the lowest of its inputs,
    // every output alike.
    const CTxOut change_ab{blsct::CreateOutput(w.change, 60 * COIN, "").out};
    const CTxOut to_self{blsct::CreateOutput(w.receive, 18 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{change_a.GetHash()}, COutPoint{coin_b.GetHash()}}, 0, {change_ab, to_self}));
    BOOST_CHECK(Score(wallet, change_ab) == PrivacyMilliBits{0});
    BOOST_CHECK(Score(wallet, to_self) == PrivacyMilliBits{0});

    // Our coin served as a cover candidate comes back, on its (receive)
    // address with its amount and the cover memo, out of someone's aggregate
    // with one foreign input: 0 + log2(1 + 1). A payment to the same address
    // in that aggregate, not a return, scores the same.
    const CTxOut cover_back{blsct::CreateOutput(w.receive, 18 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
    const CTxOut paid_in_aggregate{blsct::CreateOutput(w.receive, 3 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{to_self.GetHash()}}, 1, {paid_in_aggregate, cover_back}));
    BOOST_CHECK(Score(wallet, cover_back) == PrivacyMilliBits{1000});
    BOOST_CHECK(Score(wallet, paid_in_aggregate) == PrivacyMilliBits{1000});

    // Served again, with three foreign inputs: 1 + log2(3 + 1) bits, for the
    // returned cover and for a payment to us inside that aggregate alike.
    const CTxOut cover_back2{blsct::CreateOutput(w.receive, 18 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
    const CTxOut paid_in_aggregate2{blsct::CreateOutput(w.receive, 2 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{cover_back.GetHash()}}, 3, {paid_in_aggregate2, cover_back2}));
    BOOST_CHECK(Score(wallet, cover_back2) == PrivacyMilliBits{3000});
    BOOST_CHECK(Score(wallet, paid_in_aggregate2) == PrivacyMilliBits{3000});
    BOOST_CHECK(ListedScore(wallet, w.storage, cover_back2) == PrivacyMilliBits{3000});

    // A tx seen again in another form, with more foreign inputs (a block tx
    // the staker merged it into, or such a tx back in the mempool), keeps
    // the score its first relayed form gave: watchers saw that one alone.
    const CTxOut change_c{blsct::CreateOutput(w.change, 10 * COIN, "").out};
    const CTransactionRef own_send{ScoreWallet::MakeTx({COutPoint{change_ab.GetHash()}}, 0, {change_c})};
    wallet.transactionAddedToMempool(own_send);
    BOOST_CHECK(Score(wallet, change_c) == PrivacyMilliBits{0});
    const CTransactionRef merged{ScoreWallet::MakeTx({COutPoint{change_ab.GetHash()}}, 7, {change_c})};
    wallet.transactionAddedToMempool(merged);
    BOOST_CHECK(Score(wallet, change_c) == PrivacyMilliBits{0});
    ConnectTx(wallet, merged);
    BOOST_CHECK(Score(wallet, change_c) == PrivacyMilliBits{0});

    // A mixed tx first seen in a block (a rescan, or a tx that never reached
    // our mempool) has no relayed form: only our own inputs count, and only
    // towards our change and a cover coming back. A payment to us merged
    // into it from a send we never saw spent none of our coins: 0.
    const CTxOut change_d{blsct::CreateOutput(w.change, 9 * COIN, "").out};
    const CTxOut paid_in_block{blsct::CreateOutput(w.receive, 4 * COIN, "").out};
    const CTxOut cover_back3{blsct::CreateOutput(w.receive, 18 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
    ConnectTx(wallet, ScoreWallet::MakeTx({COutPoint{cover_back2.GetHash()}}, 7, {change_d, paid_in_block, cover_back3}));
    BOOST_CHECK(Score(wallet, change_d) == PrivacyMilliBits{3000});
    BOOST_CHECK(Score(wallet, cover_back3) == PrivacyMilliBits{3000});
    BOOST_CHECK(Score(wallet, paid_in_block) == PrivacyMilliBits{0});

    // A coin whose relayed tx counted foreign inputs keeps that score when
    // a different form of the tx, never in our mempool, is mined: the
    // output-storage row keeps it, and a full-tx wallet carries it over from
    // the send the block tx replaces. Our own inputs alone would give 0.
    const CTxOut coin_e{blsct::CreateOutput(w.receive, 20 * COIN, "e").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin_e}));
    const CTxOut change_e{blsct::CreateOutput(w.change, 19 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{coin_e.GetHash()}}, 3, {change_e}));
    BOOST_CHECK(Score(wallet, change_e) == PrivacyMilliBits{2000});
    ConnectTx(wallet, ScoreWallet::MakeTx({COutPoint{coin_e.GetHash()}}, 5, {change_e}));
    BOOST_CHECK(Score(wallet, change_e) == PrivacyMilliBits{2000});

    // A block-first tx where someone pays us P and we spend P in the same
    // tx: as relayed, P's send spent none of our coins and the send spending
    // P had only P, so its change scores 0. Without the foreign inputs to
    // count, P is an own input scoring 0, not a source already counted, so
    // the change does not take the 3 bits of the other coin we spend. P
    // carries the cover memo: a coin the tx spends is never a return, and
    // must not match itself as one.
    const CTxOut paid_then_spent{blsct::CreateOutput(w.receive, 6 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
    const CTxOut change_from_paid{blsct::CreateOutput(w.change, 5 * COIN, "").out};
    const CTxOut change_from_cover{blsct::CreateOutput(w.change, 17 * COIN, "").out};
    ConnectTx(wallet, ScoreWallet::MakeTx({COutPoint{paid_then_spent.GetHash()}, COutPoint{cover_back3.GetHash()}}, 2,
                                          {paid_then_spent, change_from_paid, change_from_cover}));
    BOOST_CHECK(Score(wallet, paid_then_spent) == PrivacyMilliBits{0});
    BOOST_CHECK(Score(wallet, change_from_paid) == PrivacyMilliBits{0});
    BOOST_CHECK(Score(wallet, change_from_cover) == PrivacyMilliBits{0});
    // Our own change spent in the same block tx is still no source of its
    // own: the coin it came from (2 bits) sets the score.
    const CTxOut coin_g{blsct::CreateOutput(w.receive, 12 * COIN, "g").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin_g}));
    const CTxOut change_g{blsct::CreateOutput(w.change, 11 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{coin_g.GetHash()}}, 3, {change_g}));
    BOOST_REQUIRE(Score(wallet, change_g) == PrivacyMilliBits{2000});
    const CTxOut block_mid{blsct::CreateOutput(w.change, 10 * COIN, "").out};
    const CTxOut block_end{blsct::CreateOutput(w.change, 9 * COIN, "").out};
    ConnectTx(wallet, ScoreWallet::MakeTx({COutPoint{change_g.GetHash()}, COutPoint{block_mid.GetHash()}}, 4, {block_mid, block_end}));
    BOOST_CHECK(Score(wallet, block_end) == PrivacyMilliBits{2000});

    // A cover that came back in a relayed tx, then mined in a block tx the
    // staker merged with a send of ours spending it, is no return in that
    // form: it is one of the tx's own coins, an input scoring 0, so the
    // change scores 0, not the 2 bits of the served coin. An output-storage
    // row clears the mark its relayed form left.
    const CTxOut coin_h{blsct::CreateOutput(w.receive, 16 * COIN, "h").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin_h}));
    const CTxOut change_h{blsct::CreateOutput(w.change, 8 * COIN, "").out};
    const CTxOut paid_h{blsct::CreateOutput(w.receive, 7 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{coin_h.GetHash()}}, 3, {change_h, paid_h}));
    BOOST_REQUIRE(Score(wallet, paid_h) == PrivacyMilliBits{2000});
    const CTxOut cover_h{blsct::CreateOutput(w.receive, 7 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{paid_h.GetHash()}}, 1, {cover_h}));
    if (output_storage) BOOST_REQUIRE(wallet.mapOutputs.at(COutPoint{cover_h.GetHash()}).fCoverReturn);
    const CTxOut change_from_returned{blsct::CreateOutput(w.change, 6 * COIN, "").out};
    ConnectTx(wallet, ScoreWallet::MakeTx({COutPoint{paid_h.GetHash()}, COutPoint{cover_h.GetHash()}}, 1,
                                          {cover_h, change_from_returned}));
    if (output_storage) BOOST_CHECK(!wallet.mapOutputs.at(COutPoint{cover_h.GetHash()}).fCoverReturn);
    BOOST_CHECK(Score(wallet, change_from_returned) == PrivacyMilliBits{0});

    // An input spending an output of the same tx (a chain of our sends the
    // staker merged into one tx) is no source of its own: neither a foreign
    // input nor an unknown own coin.
    const CTxOut coin_f{blsct::CreateOutput(w.receive, 15 * COIN, "f").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin_f}));
    const CTxOut chain_mid{blsct::CreateOutput(w.change, 14 * COIN, "").out};
    const CTxOut chain_end{blsct::CreateOutput(w.change, 13 * COIN, "").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{coin_f.GetHash()}, COutPoint{chain_mid.GetHash()}}, 0, {chain_mid, chain_end}));
    BOOST_CHECK(Score(wallet, chain_end) == PrivacyMilliBits{0});

    // A coin stored without a score (synced before scores were recorded)
    // makes every coin spending it unknown, until a rescan rescores it.
    const CTxOut legacy{blsct::CreateOutput(w.receive, 5 * COIN, "legacy").out};
    const CTransactionRef legacy_tx{ScoreWallet::MakeTx({}, 1, {legacy})};
    wallet.transactionAddedToMempool(legacy_tx);
    if (output_storage) {
        wallet.mapOutputs.at(COutPoint{legacy.GetHash()}).m_privacy_milli_bits.reset();
    } else {
        wallet.mapWallet.at(legacy_tx->GetHash()).m_privacy_milli_bits.clear();
    }
    BOOST_CHECK(Score(wallet, legacy) == std::nullopt);
    BOOST_CHECK(ListedScore(wallet, w.storage, legacy) == std::nullopt);
    const CTxOut legacy_change{blsct::CreateOutput(w.change, 4 * COIN, "").out};
    const CTransactionRef spend_legacy{ScoreWallet::MakeTx({COutPoint{legacy.GetHash()}, COutPoint{change_c.GetHash()}}, 0, {legacy_change})};
    wallet.transactionAddedToMempool(spend_legacy);
    BOOST_CHECK(Score(wallet, legacy_change) == std::nullopt);
    // Re-syncing in chain order from blocks, as a rescan does, fills both
    // in: the payment scores 0, and the change from our own inputs.
    ConnectTx(wallet, legacy_tx);
    ConnectTx(wallet, spend_legacy);
    BOOST_CHECK(Score(wallet, legacy) == PrivacyMilliBits{0});
    BOOST_CHECK(Score(wallet, legacy_change) == PrivacyMilliBits{0});
}

BOOST_FIXTURE_TEST_CASE(synced_scores_output_storage, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CheckSyncedScores(m_node.chain.get(), /*output_storage=*/true);
}

BOOST_FIXTURE_TEST_CASE(synced_scores_full_tx, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    CheckSyncedScores(m_node.chain.get(), /*output_storage=*/false);
}

//! A wallet without a view key that watches a destination scores the
//! watched coins without failing, a block-first tx included: no watched
//! output can be our change or a cover coming back, so a block-first one
//! scores 0, and a relayed one by the plain rule.
BOOST_FIXTURE_TEST_CASE(keyless_watch_wallet_scores, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    const BlstScalar v(uint256(uint64_t{0x1111}));
    const auto S = blsct::PrivateKey(BlstScalar(uint256(uint64_t{0x2222}))).GetPoint();
    for (const bool storage : {true, false}) {
        auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        wallet->InitWalletFlags(WALLET_FLAG_BLSCT | WALLET_FLAG_DISABLE_PRIVATE_KEYS | (storage ? uint64_t{WALLET_FLAG_BLSCT_OUTPUT_STORAGE} : uint64_t{0}));
        LOCK(wallet->cs_wallet);
        wallet->SetBirthTime(0);
        wallet->SetLastBlockProcessed(1, InsecureRand256());
        auto* km = wallet->GetOrCreateBLSCTKeyMan();
        BOOST_REQUIRE(!km->HaveViewKey());
        const auto watched = km->AddWatchedDestination(v, S, "watched");
        BOOST_REQUIRE(watched);

        // A payment first seen in a block.
        const CTxOut w1{blsct::CreateOutput(*watched, 8 * COIN, "").out};
        ConnectTx(*wallet, ScoreWallet::MakeTx({}, 2, {w1}));
        BOOST_REQUIRE(wallet->IsMine(w1) != ISMINE_NO);
        BOOST_CHECK(Score(*wallet, w1) == PrivacyMilliBits{0});

        // A block-first tx spending it, paying the watched destination back,
        // once with the cover memo and the same amount: neither is a return.
        const CTxOut w2{blsct::CreateOutput(*watched, 1 * COIN, "").out};
        const CTxOut w3{blsct::CreateOutput(*watched, 8 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
        ConnectTx(*wallet, ScoreWallet::MakeTx({COutPoint{w1.GetHash()}}, 3, {w2, w3}));
        BOOST_CHECK(Score(*wallet, w2) == PrivacyMilliBits{0});
        BOOST_CHECK(Score(*wallet, w3) == PrivacyMilliBits{0});

        // Relayed: a spend of a watched coin with one foreign input.
        const CTxOut w4{blsct::CreateOutput(*watched, 4 * COIN, "").out};
        wallet->transactionAddedToMempool(ScoreWallet::MakeTx({COutPoint{w2.GetHash()}}, 1, {w4}));
        BOOST_CHECK(Score(*wallet, w4) == PrivacyMilliBits{1000});

        // A block-first tx spending w4 (1 bit), paying the watched
        // destination back its amount with the cover memo: not a return, so
        // 0, not w4's score.
        const CTxOut w5{blsct::CreateOutput(*watched, 4 * COIN, std::string{blsct::COVER_CANDIDATE_MEMO}).out};
        ConnectTx(*wallet, ScoreWallet::MakeTx({COutPoint{w4.GetHash()}}, 2, {w5}));
        BOOST_CHECK(Score(*wallet, w5) == PrivacyMilliBits{0});
    }
}

//! A send the wallet commits scores its change at once, before any sync.
BOOST_FIXTURE_TEST_CASE(committed_send_scores_change, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const bool storage : {true, false}) {
        ScoreWallet w(m_node.chain.get(), storage);
        CWallet& wallet = *w.wallet;
        LOCK(wallet.cs_wallet);
        wallet.SetBroadcastTransactions(false);
        const CTxOut coin{blsct::CreateOutput(w.receive, 50 * COIN, "a").out};
        wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin}));
        const CTxOut change{blsct::CreateOutput(w.change, 40 * COIN, "").out};
        wallet.CommitTransaction(ScoreWallet::MakeTx({COutPoint{coin.GetHash()}}, 1, {change}), {}, {});
        BOOST_CHECK(Score(wallet, change) == PrivacyMilliBits{1000});
    }
}

//! The broadcast mirror scores the output-storage rows it adds, before any
//! sync callback sees the tx.
BOOST_FIXTURE_TEST_CASE(broadcast_mirror_scores_rows, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    ScoreWallet w(m_node.chain.get(), /*output_storage=*/true);
    CWallet& wallet = *w.wallet;
    LOCK(wallet.cs_wallet);
    const CTxOut coin{blsct::CreateOutput(w.receive, 50 * COIN, "a").out};
    wallet.transactionAddedToMempool(ScoreWallet::MakeTx({}, 1, {coin}));
    const CTxOut change{blsct::CreateOutput(w.change, 40 * COIN, "").out};
    wallet.MirrorBlsctBroadcast(*ScoreWallet::MakeTx({COutPoint{coin.GetHash()}}, 1, {change}));
    BOOST_REQUIRE(wallet.mapOutputs.contains(COutPoint{change.GetHash()}));
    BOOST_CHECK(Score(wallet, change) == PrivacyMilliBits{1000});
}

BOOST_AUTO_TEST_CASE(select_from_one_privacy_bucket)
{
    using Coins = std::vector<std::pair<CAmount, std::optional<PrivacyMilliBits>>>;
    using Picked = std::optional<std::vector<size_t>>;
    const auto picked{[](std::initializer_list<size_t> idx) { return Picked{std::in_place, idx}; }};
    constexpr size_t NO_CAP{std::numeric_limits<size_t>::max()};
    // In selection order (largest first): 10 @ 3.0 bits, 6 @ 0.5, 5 @ 0.9,
    // 4 unknown, 2 @ 3.7.
    const Coins coins{{10, 3000}, {6, 500}, {5, 900}, {4, std::nullopt}, {2, 3700}};
    // The unknown bucket is lowest, but 4 does not exceed 4.
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 3, NO_CAP) == picked({3}));
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 4, NO_CAP) == picked({1}));
    // Within the bucket, in the given order until the limit is exceeded.
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 6, NO_CAP) == picked({1, 2}));
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 10, NO_CAP) == picked({1, 2}));
    // Only bucket 3 (10 + 2) can fund 11.
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 11, NO_CAP) == picked({0, 4}));
    // No bucket can fund 12 alone.
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 12, NO_CAP) == std::nullopt);
    BOOST_CHECK(SelectFromOnePrivacyBucket({}, 0, NO_CAP) == std::nullopt);
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, MAX_MONEY, NO_CAP) == std::nullopt);
    // A bucket funds the send only within the input cap: with one coin
    // allowed, bucket 0 (6, then 5) reaches 6, which does not exceed 6, so
    // bucket 3 is chosen; with two, bucket 0 is.
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 6, 1) == picked({0}));
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 6, 2) == picked({1, 2}));
    BOOST_CHECK(SelectFromOnePrivacyBucket(coins, 10, 1) == std::nullopt);
}

//! Add a confirmed coin of `amount` paid to `w`'s receive address, with
//! privacy score `score`; returns its outpoint.
static COutPoint AddScoredCoin(ScoreWallet& w, CAmount amount, const std::optional<PrivacyMilliBits>& score) EXCLUSIVE_LOCKS_REQUIRED(w.wallet->cs_wallet)
{
    CWallet& wallet = *w.wallet;
    const CTxOut out{blsct::CreateOutput(w.receive, amount, "coin").out};
    const COutPoint outpoint{out.GetHash()};
    if (w.storage) {
        BOOST_REQUIRE(wallet.AddToWallet(outpoint, std::make_shared<const CTxOut>(out), TxStateConfirmed{InsecureRand256(), 1, 0}, nullptr, true, false, TxStateInactive{}, false));
        wallet.mapOutputs.at(outpoint).m_privacy_milli_bits = score;
    } else {
        CWalletTx* wtx = wallet.AddToWallet(ScoreWallet::MakeTx({}, 1, {out}), TxStateConfirmed{InsecureRand256(), 1, 0});
        BOOST_REQUIRE(wtx);
        wtx->m_privacy_milli_bits.clear();
        if (score) wtx->m_privacy_milli_bits[0] = *score;
    }
    BOOST_REQUIRE(wallet.GetCoinPrivacyMilliBits(outpoint) == score);
    return outpoint;
}

//! The amounts of the coins TxFactory::AddAvailableCoins selects for a NORMAL
//! send of `amount` (its limit is amount + 1 NAV for the fee).
//! `bucketed`, if given, receives whether the coins came from one privacy group.
static std::vector<CAmount> Selected(CWallet& wallet, CAmount amount, const std::optional<PrivacyMilliBits>& min_privacy, bool prefer, bool* bucketed = nullptr) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::vector<blsct::InputCandidates> out;
    const bool from_bucket{blsct::TxFactory::AddAvailableCoins(&wallet, wallet.GetBLSCTKeyMan(), TokenId(), blsct::CreateTransactionType::NORMAL, out, amount, /*consolidateStakedCommitments=*/true, /*excluded_inputs=*/{}, min_privacy, prefer)};
    if (bucketed) *bucketed = from_bucket;
    std::vector<CAmount> amounts;
    amounts.reserve(out.size());
    for (const auto& c : out) amounts.push_back(c.amount / COIN);
    return amounts;
}

BOOST_FIXTURE_TEST_CASE(coin_selection_privacy, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const bool storage : {true, false}) {
        ScoreWallet w(m_node.chain.get(), storage);
        CWallet& wallet = *w.wallet;
        LOCK(wallet.cs_wallet);
        // 10 NAV @ 3 bits, 6 and 5 NAV @ 0, 4 NAV unknown.
        const std::vector<std::pair<CAmount, std::optional<PrivacyMilliBits>>> coins{{10, 3000}, {6, 0}, {5, 0}, {4, std::nullopt}};
        for (const auto& [amount, score] : coins) AddScoredCoin(w, amount * COIN, score);
        using V = std::vector<CAmount>;

        // Without the preference: largest first.
        BOOST_CHECK(Selected(wallet, 3 * COIN, std::nullopt, false) == V({10}));
        // With it, the lowest bucket that funds the send alone: the unknown
        // coin (4) cannot fund 3 + 1, the 0-bit coins can, sparing the mixed 10.
        BOOST_CHECK(Selected(wallet, 3 * COIN, std::nullopt, true) == V({6}));
        BOOST_CHECK(Selected(wallet, 2 * COIN, std::nullopt, true) == V({4}));
        BOOST_CHECK(Selected(wallet, 8 * COIN, std::nullopt, true) == V({6, 5}));
        // The 0-bit coins (11) still fund 9 + 1, but not 10 + 1.
        BOOST_CHECK(Selected(wallet, 9 * COIN, std::nullopt, true) == V({6, 5}));
        BOOST_CHECK(Selected(wallet, 10 * COIN, std::nullopt, true) == V({10, 6}));
        // No bucket funds 11 + 1 alone: selection as without the preference.
        // Only a selection from one bucket is reported, so the caller
        // rebuilds without the preference only when that could differ.
        bool bucketed{true};
        BOOST_CHECK(Selected(wallet, 11 * COIN, std::nullopt, true, &bucketed) == V({10, 6}));
        BOOST_CHECK(!bucketed);
        BOOST_CHECK(Selected(wallet, 9 * COIN, std::nullopt, true, &bucketed) == V({6, 5}));
        BOOST_CHECK(bucketed);
        BOOST_CHECK(Selected(wallet, 3 * COIN, std::nullopt, false, &bucketed) == V({10}));
        BOOST_CHECK(!bucketed);

        // A floor excludes lower and unknown coins, preference or not.
        BOOST_CHECK(Selected(wallet, 3 * COIN, PrivacyMilliBits{3000}, true) == V({10}));
        BOOST_CHECK(Selected(wallet, 20 * COIN, PrivacyMilliBits{3000}, false) == V({10}));
        BOOST_CHECK(Selected(wallet, 20 * COIN, PrivacyMilliBits{0}, false) == V({10, 6, 5}));
        BOOST_CHECK(Selected(wallet, 20 * COIN, PrivacyMilliBits{3001}, false).empty());
    }
}

//! A send the bucket the preference picks cannot complete (the coins fund
//! the amount but not an additional fee) is rebuilt with the plain
//! selection, which keeps the privacy floor.
BOOST_FIXTURE_TEST_CASE(privacy_preference_retry, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    for (const bool storage : {true, false}) {
        // 10 NAV at 3 bits and 6 at 0: the preference picks the 6 for 4.5
        // (it exceeds 4.5 + 1), which cannot pay 2 NAV more. The retry spends
        // the 10.
        {
            ScoreWallet w(m_node.chain.get(), storage);
            LOCK(w.wallet->cs_wallet);
            const COutPoint ten{AddScoredCoin(w, 10 * COIN, 3000)};
            AddScoredCoin(w, 6 * COIN, 0);
            BOOST_REQUIRE(Selected(*w.wallet, 45 * COIN / 10, std::nullopt, true) == std::vector<CAmount>({6}));
            blsct::CreateTransactionData send{blsct::SubAddress(w.receive), 45 * COIN / 10, "send"};
            send.additionalFee = 2 * COIN;
            const auto built{blsct::TxFactory::CreateTransaction(w.wallet.get(), w.km, send)};
            BOOST_REQUIRE(built);
            BOOST_REQUIRE_EQUAL(built->tx.vin.size(), 1U);
            BOOST_CHECK(built->tx.vin[0].prevout == ten);
        }
        // 6 NAV at 3 bits and 10 at 0, with a floor of 3 bits: only the 6
        // passes, and it cannot fund the send. A retry that dropped the floor
        // would spend the 10.
        {
            ScoreWallet w(m_node.chain.get(), storage);
            LOCK(w.wallet->cs_wallet);
            AddScoredCoin(w, 6 * COIN, 3000);
            AddScoredCoin(w, 10 * COIN, 0);
            blsct::CreateTransactionData send{blsct::SubAddress(w.receive), 45 * COIN / 10, "send"};
            send.additionalFee = 2 * COIN;
            send.minPrivacyMilliBits = 3000;
            BOOST_CHECK(!blsct::TxFactory::CreateTransaction(w.wallet.get(), w.km, send));
            // Without the floor the same send succeeds.
            send.minPrivacyMilliBits.reset();
            BOOST_CHECK(blsct::TxFactory::CreateTransaction(w.wallet.get(), w.km, send));
        }
    }
}

//! A bucket that funds the send only with more coins than a transaction may
//! spend does not count: the selection moves on to the next bucket.
BOOST_FIXTURE_TEST_CASE(privacy_preference_input_cap, TestingSetup)
{
    SeedInsecureRand(SeedRand::ZEROS);
    ScoreWallet w(m_node.chain.get(), /*output_storage=*/true);
    LOCK(w.wallet->cs_wallet);
    // MAX_TX_INPUT_COUNT + 1 coins of 0.01 NAV at 0 bits fund 9 (+ 1 NAV)
    // only all together; one 20 NAV coin at 3 bits funds it alone.
    for (size_t i = 0; i <= blsct::MAX_TX_INPUT_COUNT; ++i) AddScoredCoin(w, COIN / 100, 0);
    AddScoredCoin(w, 20 * COIN, 3000);
    BOOST_CHECK(Selected(*w.wallet, 9 * COIN, std::nullopt, true) == std::vector<CAmount>({20}));
    // 8 NAV (+ 1) takes 901 of the small coins, within the cap.
    BOOST_CHECK_EQUAL(Selected(*w.wallet, 8 * COIN, std::nullopt, true).size(), 901U);
}

//! min_privacy values out of a double's range.
BOOST_AUTO_TEST_CASE(parse_min_privacy)
{
    const auto num = [](const std::string& str) {
        UniValue v;
        v.setNumStr(str);
        return v;
    };
    BOOST_CHECK(blsct::ParseMinPrivacy(UniValue{}) == std::nullopt);
    BOOST_CHECK(blsct::ParseMinPrivacy(num("1.5")) == PrivacyMilliBits{1500});
    BOOST_CHECK(blsct::ParseMinPrivacy(num("1e16")) == PRIVACY_MILLI_BITS_MAX);
    // Too large for a double: above every score, like 1e16.
    BOOST_CHECK(blsct::ParseMinPrivacy(num("1e400")) == PRIVACY_MILLI_BITS_MAX);
    // Negative, or too close to 0 for three decimals: refused.
    BOOST_CHECK_THROW(blsct::ParseMinPrivacy(num("-1e400")), UniValue);
    BOOST_CHECK_THROW(blsct::ParseMinPrivacy(num("1e-400")), UniValue);
    BOOST_CHECK_THROW(blsct::ParseMinPrivacy(num("-1")), UniValue);
    BOOST_CHECK_THROW(blsct::ParseMinPrivacy(num("1.2345")), UniValue);
}

BOOST_AUTO_TEST_SUITE_END()
