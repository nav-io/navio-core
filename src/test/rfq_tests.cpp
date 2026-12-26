// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rfq/intent_store.h>
#include <rfq/matcher.h>
#include <rfq/order_cache.h>
#include <rfq/quote.h>
#include <rfq/request.h>

#include <blsct/private_key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validationinterface.h>

#include <algorithm>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace rfq;

BOOST_FIXTURE_TEST_SUITE(rfq_tests, BasicTestingSetup)

namespace {
TokenId TokA() { return TokenId(uint256::ONE); }
TokenId TokB() { return TokenId(uint256(uint64_t{2})); }

RfqRequest MakeReq(const TokenId& buy, const TokenId& sell, CAmount size, int64_t expiry)
{
    RfqRequest r;
    r.uuid = uint256::ONE;
    r.buy = buy;
    r.sell = sell;
    r.size = size;
    r.expiry = expiry;
    return r;
}

RfqQuote MakeQuote(CAmount fill, CAmount sell_cost)
{
    RfqQuote q;
    // Match the TokA()->TokB() pair the request helpers open with: AddQuote now
    // rejects a quote whose pair differs from its request.
    q.buy = TokA();
    q.sell = TokB();
    q.fill = fill;
    q.sell_cost = sell_cost;
    return q;
}
} // namespace

// ---- IntentStore ----

BOOST_AUTO_TEST_CASE(intent_add_list_clear)
{
    IntentStore s;
    BOOST_CHECK_EQUAL(s.Size(), 0u);
    auto id = s.Add(TokA(), TokB(), 100, 1000, 100000000, /*expiry=*/2000);
    BOOST_CHECK_EQUAL(s.Size(), 1u);
    BOOST_CHECK_EQUAL(s.List().size(), 1u);
    BOOST_CHECK(s.Clear(id));
    BOOST_CHECK(!s.Clear(id));
    BOOST_CHECK_EQUAL(s.Size(), 0u);
}

BOOST_AUTO_TEST_CASE(intent_match_basic)
{
    IntentStore s;
    // Maker pays out TokA, wants TokB, price 0.1 TokB per TokA (scaled 1e8).
    s.Add(TokA(), TokB(), /*min*/100, /*max*/1000, /*price*/10000000, /*expiry*/2000);

    // Taker wants to BUY TokA, SELL TokB, size 500. Matches (intent pays TokA).
    auto m = s.TryMatch(MakeReq(TokA(), TokB(), 500, 0), /*now=*/1000);
    BOOST_REQUIRE(m.has_value());
    BOOST_CHECK_EQUAL(m->fill, 500);
    BOOST_CHECK_EQUAL(m->sell_cost, 50); // 500 * 0.1 (price_min 1e7 / scale 1e8)
}

BOOST_AUTO_TEST_CASE(intent_match_respects_bounds_and_pair_and_expiry)
{
    IntentStore s;
    s.Add(TokA(), TokB(), 100, 1000, 10000000, /*expiry=*/2000);

    // Below min_size: no match.
    BOOST_CHECK(!s.TryMatch(MakeReq(TokA(), TokB(), 50, 0), 1000).has_value());
    // Above max_size: no match.
    BOOST_CHECK(!s.TryMatch(MakeReq(TokA(), TokB(), 5000, 0), 1000).has_value());
    // Wrong pair (buy TokB): no match.
    BOOST_CHECK(!s.TryMatch(MakeReq(TokB(), TokA(), 500, 0), 1000).has_value());
    // Expired: now >= expiry, no match.
    BOOST_CHECK(!s.TryMatch(MakeReq(TokA(), TokB(), 500, 0), /*now=*/2000).has_value());
}

// ---- Matcher ranking ----

BOOST_AUTO_TEST_CASE(rank_by_price_picks_cheapest_full_fill)
{
    std::vector<RfqQuote> qs{
        MakeQuote(/*fill*/1000, /*cost*/100), // price 0.10
        MakeQuote(1000, 95),                  // price 0.095 <- best
        MakeQuote(1000, 110),                 // price 0.11
    };
    auto best = PickBest(qs, /*size=*/1000, /*min_fill_ratio=*/1.0, RankBy::Price);
    BOOST_REQUIRE(best.has_value());
    BOOST_CHECK_EQUAL(best->sell_cost, 95);
}

BOOST_AUTO_TEST_CASE(rank_by_price_tiebreak_uses_exact_ratio)
{
    // Same price (50/500 == 100/1000 == 0.1) reached via different integer
    // ratios; the price tiebreak must treat them as equal and prefer the larger
    // fill. Exact cross-multiplication catches this where float `==` may not.
    std::vector<RfqQuote> qs{
        MakeQuote(/*fill*/500, /*cost*/50),
        MakeQuote(/*fill*/1000, /*cost*/100),
    };
    auto best = PickBest(qs, /*size=*/500, /*min_fill_ratio=*/1.0, RankBy::Price);
    BOOST_REQUIRE(best.has_value());
    BOOST_CHECK_EQUAL(best->fill, 1000);
}

BOOST_AUTO_TEST_CASE(min_fill_ratio_filters_partials)
{
    std::vector<RfqQuote> qs{
        MakeQuote(/*fill*/600, /*cost*/50),  // cheapest unit price but partial
        MakeQuote(1000, 95),
    };
    // Require full fill: the 600 partial is dropped.
    auto full = PickBest(qs, 1000, /*min_fill_ratio=*/1.0, RankBy::Price);
    BOOST_REQUIRE(full.has_value());
    BOOST_CHECK_EQUAL(full->fill, 1000);

    // Allow >=50% partial: the cheaper 600 wins on price.
    auto partial = PickBest(qs, 1000, /*min_fill_ratio=*/0.5, RankBy::Price);
    BOOST_REQUIRE(partial.has_value());
    BOOST_CHECK_EQUAL(partial->fill, 600);
}

BOOST_AUTO_TEST_CASE(rank_by_fill_and_lowest_cost)
{
    std::vector<RfqQuote> qs{
        MakeQuote(800, 70),
        MakeQuote(1000, 99),
    };
    auto by_fill = PickBest(qs, 1000, 0.0, RankBy::Fill);
    BOOST_REQUIRE(by_fill.has_value());
    BOOST_CHECK_EQUAL(by_fill->fill, 1000);

    auto by_cost = PickBest(qs, 1000, 0.0, RankBy::LowestCost);
    BOOST_REQUIRE(by_cost.has_value());
    BOOST_CHECK_EQUAL(by_cost->sell_cost, 70);
}

BOOST_AUTO_TEST_CASE(no_quote_passes_filter)
{
    std::vector<RfqQuote> qs{MakeQuote(100, 10)};
    BOOST_CHECK(!PickBest(qs, 1000, 1.0, RankBy::Price).has_value());
    BOOST_CHECK(!PickBest({}, 1000, 0.0, RankBy::Price).has_value());
}

// ---- OrderCache ----

namespace {
//! A standing order whose half-tx spends `input_hash` and offers `fill`.
RfqQuote MakeOrder(const uint256& quote_id, const uint256& input_hash,
                   CAmount fill, CAmount sell_cost, int64_t order_expiry)
{
    RfqQuote q;
    q.quote_id = quote_id;
    q.buy = TokA();
    q.sell = TokB();
    q.fill = fill;
    q.sell_cost = sell_cost;
    q.order_expiry = order_expiry;
    CMutableTransaction mtx;
    mtx.nVersion = CTransaction::BLSCT_MARKER;
    mtx.vin.emplace_back(COutPoint(input_hash));
    mtx.vout.emplace_back();
    q.half_tx = MakeTransactionRef(mtx);
    return q;
}
} // namespace

BOOST_AUTO_TEST_CASE(order_store_find_expiry)
{
    OrderCache cache(/*now=*/1000);
    const uint256 qid = uint256::ONE;
    const uint256 input = InsecureRand256();

    // Store an order valid until t=5000.
    BOOST_CHECK(cache.StoreOrder(MakeOrder(qid, input, /*fill=*/1000, /*sell_cost=*/100, /*order_expiry=*/5000), /*now=*/1000));
    BOOST_CHECK_EQUAL(cache.Size(), 1u);
    BOOST_CHECK(cache.Contains(qid));

    // Duplicate quote_id rejected.
    BOOST_CHECK(!cache.StoreOrder(MakeOrder(qid, InsecureRand256(), 1000, 100, 5000), 1000));

    // An order without a half-tx is rejected; listorders relies on every
    // cached order having one.
    RfqQuote no_half = MakeOrder(InsecureRand256(), InsecureRand256(), 1000, 100, 5000);
    no_half.half_tx.reset();
    BOOST_CHECK(!cache.StoreOrder(no_half, 1000));
    BOOST_CHECK_EQUAL(cache.Size(), 1u);

    // Already-expired store rejected.
    BOOST_CHECK(!cache.StoreOrder(MakeOrder(InsecureRand256(), InsecureRand256(), 1000, 100, /*order_expiry=*/900), 1000));

    // FindMatching: request size <= fill matches; larger does not.
    RfqRequest req = MakeReq(TokA(), TokB(), 800, 0);
    BOOST_CHECK_EQUAL(cache.FindMatching(req, /*now=*/2000).size(), 1u);
    RfqRequest big = MakeReq(TokA(), TokB(), 2000, 0);
    BOOST_CHECK_EQUAL(cache.FindMatching(big, 2000).size(), 0u);

    // Wrong token pair: same amounts, swapped pair -> no match.
    RfqRequest wrong_pair = MakeReq(TokB(), TokA(), 800, 0);
    BOOST_CHECK_EQUAL(cache.FindMatching(wrong_pair, 2000).size(), 0u);

    // After expiry, find returns nothing and prunes.
    BOOST_CHECK_EQUAL(cache.FindMatching(req, /*now=*/6000).size(), 0u);
    BOOST_CHECK_EQUAL(cache.Size(), 0u);
}

BOOST_AUTO_TEST_CASE(order_max_ttl_caps_expiry)
{
    OrderCache cache(0);
    const uint256 qid = uint256::ONE;
    // Declared expiry far beyond 14 days; effective expiry is capped.
    BOOST_CHECK(cache.StoreOrder(MakeOrder(qid, InsecureRand256(), 1000, 100, /*order_expiry=*/100 * MAX_ORDER_TTL_SECONDS), /*now=*/0));
    // Just past 14 days -> pruned.
    BOOST_CHECK_EQUAL(cache.PruneExpired(MAX_ORDER_TTL_SECONDS + 1), 1u);
    BOOST_CHECK_EQUAL(cache.Size(), 0u);
}

BOOST_AUTO_TEST_CASE(order_ann_wire_roundtrip)
{
    // Exercises the exact serialize/deserialize the ORDER_ANN inbound handler
    // and broadcastorder RPC use: a standing-order quote (carrying a half-tx) is
    // sent as TX_WITH_WITNESS bytes and recovered the same way, then cached.
    RfqQuote q = MakeOrder(uint256::ONE, InsecureRand256(), /*fill=*/1000, /*sell_cost=*/100, /*order_expiry=*/5000);

    DataStream ss;
    ParamsStream sps{TX_WITH_WITNESS, ss};
    sps << q;
    auto bytes = MakeUCharSpan(ss);
    std::vector<uint8_t> body(bytes.begin(), bytes.end());

    DataStream rs{MakeByteSpan(body)};
    ParamsStream rps{TX_WITH_WITNESS, rs};
    RfqQuote recovered;
    rps >> recovered;
    BOOST_CHECK(recovered.quote_id == q.quote_id);
    BOOST_CHECK_EQUAL(recovered.fill, q.fill);
    BOOST_CHECK_EQUAL(recovered.sell_cost, q.sell_cost);
    BOOST_REQUIRE(recovered.half_tx != nullptr);

    OrderCache cache(/*now=*/1000);
    BOOST_CHECK(cache.StoreOrder(recovered, /*now=*/1000));
    BOOST_CHECK_EQUAL(cache.Size(), 1u);
}

BOOST_AUTO_TEST_CASE(order_snapshot_sorted_and_live_only)
{
    OrderCache cache(0);
    const uint256 late = uint256::ONE;
    const uint256 early = InsecureRand256();
    const uint256 soon_expired = InsecureRand256();
    BOOST_CHECK(cache.StoreOrder(MakeOrder(late, InsecureRand256(), 1000, 100, /*order_expiry=*/9000), /*now=*/100));
    BOOST_CHECK(cache.StoreOrder(MakeOrder(early, InsecureRand256(), 2000, 300, /*order_expiry=*/5000), /*now=*/200));
    BOOST_CHECK(cache.StoreOrder(MakeOrder(soon_expired, InsecureRand256(), 10, 1, /*order_expiry=*/1000), /*now=*/300));
    BOOST_CHECK_EQUAL(cache.Size(), 3u);

    // All three live, and the TTL cap binds none of them: sorted by expiry.
    auto snap = cache.Snapshot(/*now=*/500).orders;
    BOOST_REQUIRE_EQUAL(snap.size(), 3u);
    BOOST_CHECK(snap[0].quote.quote_id == soon_expired);
    BOOST_CHECK(snap[1].quote.quote_id == early);
    BOOST_CHECK(snap[2].quote.quote_id == late);
    BOOST_CHECK_EQUAL(snap[1].received, 200);
    BOOST_CHECK_EQUAL(snap[1].effective_expiry, 5000);
    BOOST_CHECK_EQUAL(snap[1].quote.fill, 2000);
    BOOST_CHECK_EQUAL(snap[1].quote.sell_cost, 300);
    BOOST_REQUIRE(snap[1].quote.half_tx != nullptr);

    // Expired-but-unpruned entries are excluded; the snapshot does not prune.
    // Its totals still count them, matching GetStats() for the same state.
    const auto full = cache.Snapshot(/*now=*/1000);
    snap = full.orders;
    BOOST_REQUIRE_EQUAL(snap.size(), 2u);
    BOOST_CHECK(snap[0].quote.quote_id == early);
    BOOST_CHECK_EQUAL(cache.Size(), 3u);
    BOOST_CHECK_EQUAL(full.stats.count, 3u);
    BOOST_CHECK_EQUAL(full.stats.bytes, cache.GetStats().bytes);
    BOOST_CHECK_GT(full.stats.bytes, 0u);

    // The 14-day cap shows up as the effective expiry.
    OrderCache capped(0);
    BOOST_CHECK(capped.StoreOrder(MakeOrder(uint256::ONE, InsecureRand256(), 1, 1, /*order_expiry=*/100 * MAX_ORDER_TTL_SECONDS), /*now=*/7));
    auto csnap = capped.Snapshot(/*now=*/8).orders;
    BOOST_REQUIRE_EQUAL(csnap.size(), 1u);
    BOOST_CHECK_EQUAL(csnap[0].effective_expiry, 7 + MAX_ORDER_TTL_SECONDS);

    // Where the cap binds, the two expiries disagree on order, and the
    // snapshot follows the maker-declared one. Sorting on effective_expiry
    // would put receive times into the array order, which is what Snapshot
    // must not leak.
    OrderCache mixed(0);
    const uint256 declared_later = InsecureRand256();
    const uint256 declared_sooner = InsecureRand256();
    BOOST_CHECK(mixed.StoreOrder(MakeOrder(declared_later, InsecureRand256(), 1, 1, /*order_expiry=*/100 * MAX_ORDER_TTL_SECONDS), /*now=*/0));
    BOOST_CHECK(mixed.StoreOrder(MakeOrder(declared_sooner, InsecureRand256(), 1, 1, /*order_expiry=*/50 * MAX_ORDER_TTL_SECONDS), /*now=*/1000));
    auto msnap = mixed.Snapshot(/*now=*/1).orders;
    BOOST_REQUIRE_EQUAL(msnap.size(), 2u);
    BOOST_CHECK(msnap[0].quote.quote_id == declared_sooner);
    BOOST_CHECK(msnap[1].quote.quote_id == declared_later);
    // The cap reversed the effective order, so the case can tell the keys apart.
    BOOST_CHECK_EQUAL(msnap[0].effective_expiry, 1000 + MAX_ORDER_TTL_SECONDS);
    BOOST_CHECK_EQUAL(msnap[1].effective_expiry, MAX_ORDER_TTL_SECONDS);
}

BOOST_AUTO_TEST_CASE(order_snapshot_quote_id_tie_break)
{
    // Orders sharing a declared expiry come out in ascending quote_id order.
    // Enough of them that an unstable sort without the tie-break would not
    // keep the cache's own key order by accident.
    OrderCache cache(0);
    std::vector<uint256> tied;
    for (int i = 0; i < 200; ++i) {
        tied.push_back(InsecureRand256());
        BOOST_REQUIRE(cache.StoreOrder(MakeOrder(tied.back(), InsecureRand256(), 1, 1, /*order_expiry=*/5000), /*now=*/0));
    }
    const uint256 sooner = InsecureRand256();
    BOOST_REQUIRE(cache.StoreOrder(MakeOrder(sooner, InsecureRand256(), 1, 1, /*order_expiry=*/4000), /*now=*/0));
    std::sort(tied.begin(), tied.end());

    const auto snap = cache.Snapshot(/*now=*/1).orders;
    BOOST_REQUIRE_EQUAL(snap.size(), tied.size() + 1);
    BOOST_CHECK(snap[0].quote.quote_id == sooner);
    for (size_t i = 0; i < tied.size(); ++i) {
        BOOST_CHECK_MESSAGE(snap[i + 1].quote.quote_id == tied[i], "tied order " << i << " out of quote_id order");
    }
}

BOOST_AUTO_TEST_CASE(order_spent_input_evicts)
{
    OrderCache cache(0);
    const uint256 qid = uint256::ONE;
    const uint256 input = InsecureRand256();
    BOOST_CHECK(cache.StoreOrder(MakeOrder(qid, input, 1000, 100, 5000), 0));

    auto block = std::make_shared<CBlock>();
    CMutableTransaction spender;
    spender.vin.emplace_back(COutPoint(input));
    block->vtx.push_back(MakeTransactionRef(spender));

    cache.BlockConnected(ChainstateRole::NORMAL, block, nullptr);
    BOOST_CHECK_EQUAL(cache.Size(), 0u);
}

// ---- MatcherRegistry ----

BOOST_AUTO_TEST_CASE(matcher_registry_lifecycle)
{
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 5000);
    r.uuid = uint256::ONE;

    BOOST_CHECK(reg.OpenRequest(r));
    BOOST_CHECK(!reg.OpenRequest(r));            // uuid collision
    BOOST_CHECK_EQUAL(reg.Size(), 1u);
    BOOST_CHECK(reg.GetRequest(uint256::ONE).has_value());

    // Quotes for an unknown uuid are rejected.
    RfqQuote q = MakeQuote(1000, 95);
    q.uuid = uint256(uint64_t{99});
    q.quote_id = uint256(uint64_t{1});
    BOOST_CHECK(!reg.AddQuote(q));

    // Quotes for the open uuid are accepted; dup quote_id is one-shot rejected.
    q.uuid = uint256::ONE;
    BOOST_CHECK(reg.AddQuote(q));
    BOOST_CHECK(!reg.AddQuote(q));
    BOOST_CHECK_EQUAL(reg.GetQuotes(uint256::ONE).size(), 1u);

    // A second distinct quote.
    RfqQuote q2 = MakeQuote(1000, 90);
    q2.uuid = uint256::ONE;
    q2.quote_id = uint256(uint64_t{2});
    BOOST_CHECK(reg.AddQuote(q2));
    BOOST_CHECK_EQUAL(reg.GetQuotes(uint256::ONE).size(), 2u);

    // A quote whose token pair does not match the request is rejected, even
    // with a valid uuid — otherwise acceptquotewallet would build the taker
    // half against an attacker-chosen asset.
    RfqQuote q_badpair = MakeQuote(1000, 90);
    q_badpair.uuid = uint256::ONE;
    q_badpair.quote_id = uint256(uint64_t{3});
    q_badpair.sell = TokA(); // request sell is TokB()
    BOOST_CHECK(!reg.AddQuote(q_badpair));
    BOOST_CHECK_EQUAL(reg.GetQuotes(uint256::ONE).size(), 2u);

    // Lookup by id, then cancel.
    BOOST_CHECK(reg.GetQuote(uint256::ONE, uint256(uint64_t{2})).has_value());
    BOOST_CHECK(!reg.GetQuote(uint256::ONE, uint256(uint64_t{7})).has_value());
    BOOST_CHECK(reg.Cancel(uint256::ONE) == MatcherRegistry::CancelResult::Cancelled);
    BOOST_CHECK(reg.Cancel(uint256::ONE) == MatcherRegistry::CancelResult::NotFound);
    BOOST_CHECK_EQUAL(reg.Size(), 0u);
}

BOOST_AUTO_TEST_CASE(matcher_registry_claim)
{
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 5000);
    BOOST_REQUIRE(reg.OpenRequest(r));
    RfqQuote q1 = MakeQuote(1000, 95);
    q1.uuid = r.uuid;
    q1.quote_id = uint256(uint64_t{1});
    RfqQuote q2 = MakeQuote(1000, 90);
    q2.uuid = r.uuid;
    q2.quote_id = uint256(uint64_t{2});
    BOOST_REQUIRE(reg.AddQuote(q1));
    BOOST_REQUIRE(reg.AddQuote(q2));

    // An unknown quote claims nothing, so it leaves the request claimable;
    // a zero token never matches an unclaimed request.
    reg.FinishClaim(r.uuid, 0);
    BOOST_CHECK_EQUAL(reg.Size(), 1u);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, uint256(uint64_t{7})).has_value());

    // While claimed, no second accept of the request gets any of its quotes.
    const auto first = reg.ClaimQuote(r.uuid, q1.quote_id);
    BOOST_REQUIRE(first.has_value());
    BOOST_CHECK(first->quote.quote_id == q1.quote_id);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q1.quote_id).has_value());
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q2.quote_id).has_value());
    BOOST_CHECK(!reg.GetQuote(r.uuid, q2.quote_id).has_value());

    // A failed accept releases the claim: the request and all its quotes are
    // still there to retry. A wrong token releases nothing.
    reg.ReleaseClaim(r.uuid, first->token + 1);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q2.quote_id).has_value());
    reg.ReleaseClaim(r.uuid, first->token);
    BOOST_CHECK_EQUAL(reg.Size(), 1u);
    BOOST_CHECK_EQUAL(reg.GetQuotes(r.uuid).size(), 2u);
    BOOST_CHECK(reg.GetQuote(r.uuid, q2.quote_id).has_value());
    const auto second = reg.ClaimQuote(r.uuid, q2.quote_id);
    BOOST_REQUIRE(second.has_value());
    BOOST_CHECK(second->token != first->token);

    // A stale token neither finishes nor releases the live claim.
    reg.FinishClaim(r.uuid, first->token);
    BOOST_CHECK_EQUAL(reg.Size(), 1u);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q1.quote_id).has_value());

    // A broadcast accept drops the request.
    reg.FinishClaim(r.uuid, second->token);
    BOOST_CHECK_EQUAL(reg.Size(), 0u);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q1.quote_id).has_value());
}

BOOST_AUTO_TEST_CASE(matcher_registry_cancel_while_claimed)
{
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 5000);
    RfqQuote q = MakeQuote(1000, 95);
    q.uuid = r.uuid;
    q.quote_id = uint256(uint64_t{1});
    BOOST_REQUIRE(reg.OpenRequest(r));
    BOOST_REQUIRE(reg.AddQuote(q));

    // An in-flight accept may still broadcast the swap, so a cancel must not
    // claim to have stopped it: refused, and the request and quote remain.
    const auto claim = reg.ClaimQuote(r.uuid, q.quote_id);
    BOOST_REQUIRE(claim.has_value());
    BOOST_CHECK(reg.Cancel(r.uuid) == MatcherRegistry::CancelResult::Claimed);
    BOOST_CHECK_EQUAL(reg.Size(), 1u);
    BOOST_CHECK(reg.GetRequest(r.uuid).has_value());
    BOOST_CHECK_EQUAL(reg.GetQuotes(r.uuid).size(), 1u);

    // Once the failed accept hands the claim back, the cancel goes through.
    {
        ClaimGuard failed{reg, r.uuid, claim->token};
    }
    BOOST_CHECK(reg.Cancel(r.uuid) == MatcherRegistry::CancelResult::Cancelled);
    BOOST_CHECK_EQUAL(reg.Size(), 0u);
}

BOOST_AUTO_TEST_CASE(matcher_registry_claim_reopened_uuid)
{
    // Accept A claims and finishes, the request is re-opened under the same
    // uuid, and accept B claims the new one. A's stale token must then not
    // release (or drop) B's claim.
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 5000);
    RfqQuote q = MakeQuote(1000, 95);
    q.uuid = r.uuid;
    q.quote_id = uint256(uint64_t{1});

    BOOST_REQUIRE(reg.OpenRequest(r));
    BOOST_REQUIRE(reg.AddQuote(q));
    const auto a = reg.ClaimQuote(r.uuid, q.quote_id);
    BOOST_REQUIRE(a.has_value());
    reg.FinishClaim(r.uuid, a->token);
    BOOST_REQUIRE_EQUAL(reg.Size(), 0u);

    BOOST_REQUIRE(reg.OpenRequest(r));
    BOOST_REQUIRE(reg.AddQuote(q));
    const auto b = reg.ClaimQuote(r.uuid, q.quote_id);
    BOOST_REQUIRE(b.has_value());

    reg.ReleaseClaim(r.uuid, a->token);
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q.quote_id).has_value());
    {
        // The RAII path a failing RPC takes.
        ClaimGuard stale{reg, r.uuid, a->token};
    }
    BOOST_CHECK(!reg.ClaimQuote(r.uuid, q.quote_id).has_value());
    reg.FinishClaim(r.uuid, a->token);
    BOOST_CHECK_EQUAL(reg.Size(), 1u);

    // B's own failure does release it.
    {
        ClaimGuard guard{reg, r.uuid, b->token};
    }
    BOOST_CHECK(reg.ClaimQuote(r.uuid, q.quote_id).has_value());
}

BOOST_AUTO_TEST_CASE(matcher_registry_claim_pending_match)
{
    SetMockTime(1000);
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 2000);
    // A request with an invalid reply key is ignored.
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());
    r.reply_key = blsct::PrivateKey(BlstScalar::Rand(true)).GetPublicKey();
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(!reg.ClaimPendingMatch(uint256(uint64_t{7})).has_value());

    // While claimed, no second reply gets the match and it is not listed.
    const auto first = reg.ClaimPendingMatch(r.uuid);
    BOOST_REQUIRE(first.has_value());
    BOOST_CHECK_EQUAL(first->match.fill, 1000);
    BOOST_CHECK(!reg.ClaimPendingMatch(r.uuid).has_value());
    BOOST_CHECK(reg.ListPendingMatches().empty());

    // A failed reply hands it back.
    {
        ClaimGuard failed{reg, r.uuid, first->token};
    }
    BOOST_CHECK_EQUAL(reg.ListPendingMatches().size(), 1u);
    const auto second = reg.ClaimPendingMatch(r.uuid);
    BOOST_REQUIRE(second.has_value());

    // Neither a stale token nor an accept's claim on the same uuid touches it.
    RfqQuote q = MakeQuote(1000, 95);
    q.uuid = r.uuid;
    q.quote_id = uint256(uint64_t{1});
    BOOST_REQUIRE(reg.OpenRequest(r));
    BOOST_REQUIRE(reg.AddQuote(q));
    const auto accept = reg.ClaimQuote(r.uuid, q.quote_id);
    BOOST_REQUIRE(accept.has_value());
    reg.ReleaseClaim(r.uuid, first->token);
    reg.ReleaseClaim(r.uuid, accept->token);
    BOOST_CHECK(!reg.ClaimPendingMatch(r.uuid).has_value());
    reg.FinishClaim(r.uuid, first->token);
    reg.ReleaseClaim(r.uuid, second->token);
    BOOST_CHECK_EQUAL(reg.ListPendingMatches().size(), 1u);

    // A sent reply drops it and remembers its uuid as answered.
    const auto third = reg.ClaimPendingMatch(r.uuid);
    BOOST_REQUIRE(third.has_value());
    ClaimGuard sent{reg, r.uuid, third->token};
    sent.Finish();
    BOOST_CHECK(!reg.ClaimPendingMatch(r.uuid).has_value());
    BOOST_CHECK(reg.ListPendingMatches().empty());

    // A re-broadcast of the answered uuid is ignored.
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());

    // An expired match is neither listed nor claimed.
    RfqRequest exp = r;
    exp.uuid = uint256(uint64_t{2});
    reg.AddPendingMatch(exp, /*fill=*/1000, /*sell_cost=*/95);
    SetMockTime(2000);
    BOOST_CHECK(reg.ListPendingMatches().empty());
    BOOST_CHECK(!reg.ClaimPendingMatch(exp.uuid).has_value());
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(matcher_registry_claim_pending_if_present)
{
    using Status = MatcherRegistry::PendingClaimStatus;
    SetMockTime(1000);
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 2000);
    r.reply_key = blsct::PrivateKey(BlstScalar::Rand(true)).GetPublicKey();

    // Unknown uuid: NotFound (sendquote may still relay an external quote).
    const auto missing = reg.ClaimPendingIfPresent(r.uuid);
    BOOST_CHECK(missing.status == Status::NotFound);
    BOOST_CHECK_EQUAL(missing.token, 0u);

    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);

    // sendquote claims the pending match; concurrent replyquote and sendquote
    // are both refused while the claim is held.
    const auto first = reg.ClaimPendingIfPresent(r.uuid);
    BOOST_REQUIRE(first.status == Status::Claimed);
    BOOST_REQUIRE(first.token != 0);
    BOOST_CHECK(reg.ListPendingMatches().empty());
    BOOST_CHECK(!reg.ClaimPendingMatch(r.uuid).has_value());
    const auto dup = reg.ClaimPendingIfPresent(r.uuid);
    BOOST_CHECK(dup.status == Status::AlreadyClaimed);
    BOOST_CHECK_EQUAL(dup.token, 0u);

    // A failed send releases the claim via ClaimGuard and keeps the request.
    {
        ClaimGuard failed{reg, r.uuid, first.token};
    }
    BOOST_CHECK_EQUAL(reg.ListPendingMatches().size(), 1u);

    // While replyquote holds the claim, sendquote is refused — even if time
    // passes expiry before replyquote finishes.
    const auto reply = reg.ClaimPendingMatch(r.uuid);
    BOOST_REQUIRE(reply.has_value());
    BOOST_CHECK(reg.ClaimPendingIfPresent(r.uuid).status == Status::AlreadyClaimed);
    SetMockTime(2000);
    BOOST_CHECK(reg.ClaimPendingIfPresent(r.uuid).status == Status::AlreadyClaimed);
    reg.ReleaseClaim(r.uuid, reply->token);

    // Once released and expired, ClaimPendingIfPresent reports NotFound.
    BOOST_CHECK(reg.ClaimPendingIfPresent(r.uuid).status == Status::NotFound);

    // A successful sendquote Finish() consumes the request and blocks
    // re-broadcasts of the same uuid.
    SetMockTime(1000);
    const auto second = reg.ClaimPendingIfPresent(r.uuid);
    BOOST_REQUIRE(second.status == Status::Claimed);
    {
        ClaimGuard sent{reg, r.uuid, second.token};
        sent.Finish();
    }
    BOOST_CHECK(reg.ListPendingMatches().empty());
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(matcher_registry_answered_bounded)
{
    SetMockTime(1000);
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 3000);
    r.reply_key = blsct::PrivateKey(BlstScalar::Rand(true)).GetPublicKey();

    // MarkPendingAnswered suppresses a later AddPendingMatch and is idempotent.
    const uint256 first_uuid(uint64_t{1});
    reg.MarkPendingAnswered(first_uuid);
    reg.MarkPendingAnswered(first_uuid);
    r.uuid = first_uuid;
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());

    // Fill the answered ring to capacity: first_uuid is still remembered.
    for (uint64_t i = 2; i <= MAX_ANSWERED_PENDING; ++i) {
        reg.MarkPendingAnswered(uint256(i));
    }
    r.uuid = first_uuid;
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());

    // One more answered uuid evicts the oldest (first_uuid) while keeping the
    // second oldest.
    reg.MarkPendingAnswered(uint256(uint64_t{MAX_ANSWERED_PENDING + 1}));
    r.uuid = uint256(uint64_t{2});
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK(reg.ListPendingMatches().empty());

    r.uuid = first_uuid;
    reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    BOOST_CHECK_EQUAL(reg.ListPendingMatches().size(), 1u);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(matcher_registry_pending_full)
{
    SetMockTime(1000);
    MatcherRegistry reg;
    RfqRequest r = MakeReq(TokA(), TokB(), 1000, 3000);
    r.reply_key = blsct::PrivateKey(BlstScalar::Rand(true)).GetPublicKey();
    const auto add = [&](uint64_t i, int64_t expiry) {
        r.uuid = uint256(i);
        r.expiry = expiry;
        reg.AddPendingMatch(r, /*fill=*/1000, /*sell_cost=*/95);
    };
    const auto listed = [&](uint64_t i) {
        const auto pending = reg.ListPendingMatches();
        return std::any_of(pending.begin(), pending.end(), [&](const auto& pm) { return pm.req.uuid == uint256(i); });
    };
    const auto fail_reply = [&](uint64_t i) {
        const auto claim = reg.ClaimPendingMatch(uint256(i));
        BOOST_REQUIRE(claim.has_value());
        reg.ReleaseClaim(uint256(i), claim->token);
    };
    for (uint64_t i = 1; i <= MAX_PENDING_MATCHES; ++i) {
        add(i, i == 2 ? 2000 : i == 3 ? 2500 : 3000);
    }
    const uint64_t first_new = MAX_PENDING_MATCHES + 1;

    // With no failed reply among them, a new request is refused.
    add(first_new, 3000);
    BOOST_CHECK(!listed(first_new));

    // Fail replies to three, and claim the soonest to expire again.
    for (const uint64_t i : {1, 2, 3}) fail_reply(i);
    const auto held = reg.ClaimPendingMatch(uint256(uint64_t{2}));
    BOOST_REQUIRE(held.has_value());

    // A request already listed makes no room.
    add(4, 3000);
    BOOST_CHECK(listed(3));

    // A new one replaces the unclaimed failed match that expires first.
    add(first_new, 3000);
    BOOST_CHECK(listed(first_new));
    BOOST_CHECK(!listed(3));
    BOOST_CHECK(listed(1));
    add(first_new + 1, 3000);
    BOOST_CHECK(listed(first_new + 1));
    BOOST_CHECK(!listed(1));

    // A claimed match is never replaced.
    add(first_new + 2, 3000);
    BOOST_CHECK(!listed(first_new + 2));
    reg.ReleaseClaim(uint256(uint64_t{2}), held->token);
    BOOST_CHECK(listed(2));
    SetMockTime(0);
}

BOOST_AUTO_TEST_SUITE_END()
