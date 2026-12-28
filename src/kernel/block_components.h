// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_BLOCK_COMPONENTS_H
#define BITCOIN_KERNEL_BLOCK_COMPONENTS_H

#include <primitives/transaction.h>
#include <uint256.h>
#include <util/hasher.h>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <memory>
#include <unordered_set>
#include <utility>
#include <vector>

/** Bounds on the component lists a chainstate keeps for reorgs. A block
 *  disconnected after its list was dropped returns its aggregate. The byte
 *  bound is on serialized size: in memory the transactions take about two and
 *  a half to three times that, mostly in their curve points. */
static constexpr size_t MAX_REORG_COMPONENT_LISTS{100};
static constexpr size_t MAX_REORG_COMPONENT_BYTES{20'000'000};

/** A BLSCT block carries one aggregate of the transactions its miner selected
 *  (blsct::AggregateTransactions), so their txids are not in the block. These
 *  are the outids the block spends and creates, by which such a transaction is
 *  still recognised. */
class BlockOutids
{
public:
    explicit BlockOutids(const std::vector<CTransactionRef>& vtx)
    {
        for (const auto& tx : vtx) {
            for (const CTxIn& in : tx->vin) m_spent.insert(in.prevout.hash);
            for (const Outid& outid : tx->GetOutputIds()) m_created.insert(outid);
        }
    }

    /** True if tx has inputs and the block spends every one of them. */
    bool SpendsInputsOf(const CTransaction& tx) const
    {
        return !tx.vin.empty() && std::all_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn& in) { return m_spent.contains(in.prevout.hash); });
    }

    /** True if the block spends every input of tx and creates every one of its
     *  non-fee outputs. Fee outputs are excluded because aggregation folds them
     *  into a single fee output. A tx with no input or no non-fee output is
     *  never considered contained: the rest alone does not identify it. */
    bool Contains(const CTransaction& tx) const
    {
        if (!SpendsInputsOf(tx)) return false;
        bool has_output{false};
        for (size_t i = 0; i < tx.vout.size(); ++i) {
            if (tx.vout[i].IsFee()) continue;
            if (!m_created.contains(tx.GetOutputId(i))) return false;
            has_output = true;
        }
        return has_output;
    }

private:
    std::unordered_set<uint256, SaltedTxidHasher> m_spent;
    std::unordered_set<uint256, SaltedTxidHasher> m_created;
};

/** Whether the components in component_list (a coinbase followed by
 *  components) account for every input and every non-fee output of aggregate.
 *  Caller precondition: each component in component_list[1..] satisfies
 *  BlockOutids::Contains for the block and no two components share an input. */
inline bool AccountsForAggregate(const CTransaction& aggregate, const std::vector<CTransactionRef>& component_list)
{
    const auto count_non_fee{[](const CTransaction& tx) {
        return std::count_if(tx.vout.begin(), tx.vout.end(), [](const CTxOut& out) { return !out.IsFee(); });
    }};
    size_t inputs{0};
    std::ptrdiff_t outputs{0};
    for (size_t i = 1; i < component_list.size(); ++i) {
        inputs += component_list[i]->vin.size();
        outputs += count_non_fee(*component_list[i]);
    }
    return inputs == aggregate.vin.size() && outputs == count_non_fee(aggregate);
}

/**
 * Component lists (coinbase followed by the aggregate's components) of recent
 * aggregate blocks, bounded both by their number and by the serialized size of
 * the transactions they hold. When either bound is exceeded the oldest lists
 * are dropped; a list larger than the whole size bound is not kept at all,
 * and drops nothing.
 */
class RecentBlockComponents
{
public:
    RecentBlockComponents(size_t max_lists, size_t max_bytes) : m_max_lists{max_lists}, m_max_bytes{max_bytes} {}

    /** Remember the component list of a block, unless one is already known. */
    void Add(const uint256& block_hash, std::shared_ptr<const std::vector<CTransactionRef>> component_list)
    {
        if (Get(block_hash)) return;
        size_t bytes{0};
        for (const auto& tx : *component_list) bytes += tx->GetTotalSize();
        if (bytes > m_max_bytes) return;
        m_entries.push_back({block_hash, std::move(component_list), bytes});
        m_bytes += bytes;
        while (!m_entries.empty() && (m_entries.size() > m_max_lists || m_bytes > m_max_bytes)) {
            m_bytes -= m_entries.front().bytes;
            m_entries.pop_front();
        }
    }

    /** The remembered component list of a block, or nullptr. */
    std::shared_ptr<const std::vector<CTransactionRef>> Get(const uint256& block_hash) const
    {
        for (const auto& entry : m_entries) {
            if (entry.block_hash == block_hash) return entry.component_list;
        }
        return nullptr;
    }

    /** Serialized size of the transactions in the remembered lists. */
    size_t Bytes() const { return m_bytes; }

private:
    struct Entry {
        uint256 block_hash;
        std::shared_ptr<const std::vector<CTransactionRef>> component_list;
        size_t bytes;
    };
    const size_t m_max_lists;
    const size_t m_max_bytes;
    /** Oldest first. */
    std::deque<Entry> m_entries;
    size_t m_bytes{0};
};

#endif // BITCOIN_KERNEL_BLOCK_COMPONENTS_H
