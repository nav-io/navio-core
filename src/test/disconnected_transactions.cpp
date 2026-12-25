// Copyright (c) 2023 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <boost/test/unit_test.hpp>
#include <core_memusage.h>
#include <kernel/block_components.h>
#include <kernel/disconnected_transactions.h>
#include <test/util/setup_common.h>

BOOST_FIXTURE_TEST_SUITE(disconnected_transactions, TestChain100Setup)

//! Tests that DisconnectedBlockTransactions limits its own memory properly
BOOST_AUTO_TEST_CASE(disconnectpool_memory_limits)
{
    // Use the coinbase transactions from TestChain100Setup. It doesn't matter whether these
    // transactions would realistically be in a block together, they just need distinct txids and
    // uniform size for this test to work.
    std::vector<CTransactionRef> block_vtx(m_coinbase_txns);
    BOOST_CHECK_EQUAL(block_vtx.size(), 100);

    // Roughly estimate sizes to sanity check that DisconnectedBlockTransactions::DynamicMemoryUsage
    // is within an expected range.

    // Overhead for the hashmap depends on number of buckets
    std::unordered_map<uint256, CTransaction*, SaltedTxidHasher> temp_map;
    temp_map.reserve(1);
    const size_t MAP_1{memusage::DynamicUsage(temp_map)};
    temp_map.reserve(100);
    const size_t MAP_100{memusage::DynamicUsage(temp_map)};

    const size_t TX_USAGE{RecursiveDynamicUsage(block_vtx.front())};
    for (const auto& tx : block_vtx)
        BOOST_CHECK_EQUAL(RecursiveDynamicUsage(tx), TX_USAGE);

    // Our overall formula is unordered map overhead + usage per entry.
    // Implementations may vary, but we're trying to guess the usage of data structures.
    const size_t ENTRY_USAGE_ESTIMATE{
        TX_USAGE
        // list entry: 2 pointers (next pointer and prev pointer) + element itself
        + memusage::MallocUsage((2 * sizeof(void*)) + sizeof(decltype(block_vtx)::value_type))
        // unordered map: 1 pointer for the hashtable + key and value
        + memusage::MallocUsage(sizeof(void*) + sizeof(decltype(temp_map)::key_type)
                                + sizeof(decltype(temp_map)::value_type))};

    // DisconnectedBlockTransactions that's just big enough for 1 transaction.
    {
        DisconnectedBlockTransactions disconnectpool{MAP_1 + ENTRY_USAGE_ESTIMATE};
        // Add just 2 (and not all 100) transactions to keep the unordered map's hashtable overhead
        // to a minimum and avoid all (instead of all but 1) transactions getting evicted.
        std::vector<CTransactionRef> two_txns({block_vtx.at(0), block_vtx.at(1)});
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(two_txns)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAP_1 + ENTRY_USAGE_ESTIMATE);

        // Only 1 transaction can be kept
        BOOST_CHECK_EQUAL(1, evicted_txns.size());
        // Transactions are added from back to front and eviction is FIFO.
        BOOST_CHECK_EQUAL(block_vtx.at(1), evicted_txns.front());

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions with a comfortable maximum memory usage so that nothing is evicted.
    // Record usage so we can check size limiting in the next test.
    size_t usage_full{0};
    {
        const size_t USAGE_100_OVERESTIMATE{MAP_100 + ENTRY_USAGE_ESTIMATE * 100};
        DisconnectedBlockTransactions disconnectpool{USAGE_100_OVERESTIMATE};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK_EQUAL(evicted_txns.size(), 0);
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= USAGE_100_OVERESTIMATE);

        usage_full = disconnectpool.DynamicMemoryUsage();

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions that's just a little too small for all of the transactions.
    {
        const size_t MAX_MEMUSAGE_99{usage_full - sizeof(void*)};
        DisconnectedBlockTransactions disconnectpool{MAX_MEMUSAGE_99};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAX_MEMUSAGE_99);

        // Only 1 transaction needed to be evicted
        BOOST_CHECK_EQUAL(1, evicted_txns.size());

        // Transactions are added from back to front and eviction is FIFO.
        // The last transaction of block_vtx should be the first to be evicted.
        BOOST_CHECK_EQUAL(block_vtx.back(), evicted_txns.front());

        disconnectpool.clear();
    }
}

static CTransactionRef BlsctTx(const std::vector<uint256>& spends, const std::vector<CAmount>& outputs)
{
    CMutableTransaction mtx;
    mtx.nVersion = CTransaction::BLSCT_MARKER;
    for (const uint256& outid : spends) mtx.vin.emplace_back(COutPoint{outid});
    for (const CAmount value : outputs) mtx.vout.emplace_back(value, CScript{} << OP_TRUE);
    return MakeTransactionRef(mtx);
}

//! A block holding the aggregate of queued transactions confirms them, although
//! their txids are not in it.
BOOST_AUTO_TEST_CASE(disconnectpool_removes_aggregated)
{
    const auto parent{BlsctTx({uint256{uint8_t{1}}}, {1})};
    const auto child{BlsctTx({parent->GetOutputId(0)}, {2})};
    // One input is spent by the block, the other is not.
    const auto partly_spent{BlsctTx({uint256{uint8_t{2}}, uint256{uint8_t{3}}}, {3})};
    // Spends what the block spends, but its output is not in the block.
    const auto conflicting{BlsctTx({uint256{uint8_t{4}}}, {4})};

    // Only a BLSCT block aggregates.
    CMutableTransaction transparent{*BlsctTx({uint256{uint8_t{5}}}, {5})};
    transparent.nVersion = 2;
    const auto not_blsct{MakeTransactionRef(transparent)};

    const auto aggregate{BlsctTx({uint256{uint8_t{1}}, parent->GetOutputId(0), uint256{uint8_t{2}}, uint256{uint8_t{4}}, uint256{uint8_t{5}}}, {1, 2, 3, 5})};

    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({parent, child, partly_spent, conflicting, not_blsct}).empty());
    const auto removed{disconnectpool.removeForBlock({aggregate})};
    // Parents before children, as they were added back.
    BOOST_CHECK(removed == std::vector<CTransactionRef>({parent, child}));

    const auto left{disconnectpool.take()};
    BOOST_CHECK(left == std::list<CTransactionRef>({not_blsct, conflicting, partly_spent}));
}

//! Component lists of two blocks can hold the same transaction.
BOOST_AUTO_TEST_CASE(disconnectpool_queues_a_txid_once)
{
    const auto repeated{BlsctTx({uint256{uint8_t{1}}}, {1})};
    const auto other{BlsctTx({uint256{uint8_t{2}}}, {2})};

    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({repeated}).empty());
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({repeated, other}).empty());
    BOOST_CHECK_EQUAL(disconnectpool.size(), 2U);
    disconnectpool.removeForBlock({repeated, other});
    BOOST_CHECK_EQUAL(disconnectpool.size(), 0U);

    // The last disconnected block is the earliest confirmed, and its position
    // wins.
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({repeated}).empty());
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({repeated, other}).empty());
    BOOST_CHECK(disconnectpool.take() == std::list<CTransactionRef>({other, repeated}));
}

//! Removing every entry inside an aggregate leaves no memory accounted, which
//! the destructor asserts.
BOOST_AUTO_TEST_CASE(disconnectpool_accounts_for_aggregated_removals)
{
    const auto a{BlsctTx({uint256{uint8_t{1}}}, {1})};
    const auto b{BlsctTx({uint256{uint8_t{2}}}, {2})};
    const auto aggregate{BlsctTx({uint256{uint8_t{1}}, uint256{uint8_t{2}}}, {1, 2})};

    DisconnectedBlockTransactions disconnectpool{MAX_DISCONNECTED_TX_POOL_BYTES};
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({a, b}).empty());
    BOOST_CHECK_EQUAL(disconnectpool.removeForBlock({aggregate}).size(), 2U);
    BOOST_CHECK_EQUAL(disconnectpool.size(), 0U);
    // Nothing is left of them: they can be queued again.
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock({a, b}).empty());
    BOOST_CHECK_EQUAL(disconnectpool.size(), 2U);
    // By txid, which leaves the accounting at zero only if the removal above did.
    disconnectpool.removeForBlock({a, b});
}

//! Components stand for an aggregate only if neither an input nor a non-fee
//! output of it is left over.
BOOST_AUTO_TEST_CASE(aggregate_accounting)
{
    // Not one of the components, whatever it holds.
    const auto coinbase{BlsctTx({uint256{uint8_t{9}}}, {9})};
    const auto a{BlsctTx({uint256{uint8_t{1}}}, {1})};
    const auto aggregate{BlsctTx({uint256{uint8_t{1}}, uint256{uint8_t{2}}}, {1, 2})};
    const auto b{BlsctTx({uint256{uint8_t{2}}}, {2})};
    const auto no_input{BlsctTx({}, {2})};
    const auto no_output{BlsctTx({uint256{uint8_t{2}}}, {})};

    BOOST_CHECK(AccountsForAggregate(*aggregate, {coinbase, a, b}));
    BOOST_CHECK(!AccountsForAggregate(*aggregate, {coinbase, a, no_input}));
    BOOST_CHECK(!AccountsForAggregate(*aggregate, {coinbase, a, no_output}));
}

BOOST_AUTO_TEST_SUITE_END()
