// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rfq/matcher.h>

#include <p2pmsg/transport.h>
#include <util/overflow.h>
#include <util/time.h>

#include <algorithm>
#include <atomic>
#include <cmath>

namespace rfq {

std::optional<RfqQuote> PickBest(const std::vector<RfqQuote>& quotes,
                                 CAmount size, double min_fill_ratio, RankBy by)
{
    // Minimum required fill as an exact integer. min_fill_ratio is a fractional
    // ratio in [0,1]; round the single size*ratio product up so a partial-fill
    // floor is never under-counted, and compare q.fill as the integer it is
    // (casting each CAmount fill to double would lose precision past 2^53).
    const double ratio = std::clamp(min_fill_ratio, 0.0, 1.0);
    const CAmount min_fill = (ratio <= 0.0)
        ? 0
        : static_cast<CAmount>(std::ceil(static_cast<long double>(size) * ratio));

    // Compare two quotes by price (sell_cost/fill, lower is better) WITHOUT
    // floating point: a/x < b/y  <=>  a*y < b*x for positive fills, by exact
    // integer cross-multiplication. Avoids the rounding that makes `==` on
    // doubles an unreliable tiebreak. Returns <0 if `a` is cheaper, 0 if equal,
    // >0 if dearer; a non-positive fill always sorts last. int64 products can
    // overflow at extreme amounts, so fall back to long double only then.
    // CheckedMul is portable (no __builtin/__int128: MSVC + 32-bit safe).
    auto cmp_price = [](const RfqQuote& a, const RfqQuote& b) -> int {
        if (a.fill <= 0 || b.fill <= 0) {
            if (a.fill <= 0 && b.fill <= 0) return 0;
            return a.fill <= 0 ? 1 : -1;
        }
        const auto lhs = CheckedMul<int64_t>(a.sell_cost, b.fill);
        const auto rhs = CheckedMul<int64_t>(b.sell_cost, a.fill);
        if (lhs && rhs) {
            return *lhs < *rhs ? -1 : (*lhs > *rhs ? 1 : 0);
        }
        const long double l = static_cast<long double>(a.sell_cost) * b.fill;
        const long double r = static_cast<long double>(b.sell_cost) * a.fill;
        return l < r ? -1 : (l > r ? 1 : 0);
    };

    const RfqQuote* best = nullptr;
    for (const RfqQuote& q : quotes) {
        if (q.fill < min_fill) continue; // fill filter (exact integer compare)
        if (best == nullptr) { best = &q; continue; }

        bool better = false;
        switch (by) {
        case RankBy::Price: {
            const int c = cmp_price(q, *best);
            if (c < 0) better = true;
            else if (c == 0 && q.fill > best->fill) better = true; // tiebreak
            break;
        }
        case RankBy::Fill:
            if (q.fill > best->fill) better = true;
            else if (q.fill == best->fill && cmp_price(q, *best) < 0) better = true;
            break;
        case RankBy::LowestCost:
            if (q.sell_cost < best->sell_cost) better = true;
            break;
        }
        if (better) best = &q;
    }

    if (best == nullptr) return std::nullopt;
    return *best;
}

bool MatcherRegistry::OpenRequest(const RfqRequest& req)
{
    LOCK(m_mutex);
    return m_active.emplace(req.uuid, Active{req, {}}).second;
}

bool MatcherRegistry::AddQuote(const RfqQuote& q)
{
    LOCK(m_mutex);
    auto it = m_active.find(q.uuid);
    if (it == m_active.end()) return false;
    // Enforce the token pair against the open request. Nothing else downstream
    // rechecks it: acceptquotewallet builds the taker half from the QUOTE's
    // buy/sell fields with only amount-based slippage bounds, so a quote that
    // matches the uuid but names a different (attacker-chosen) sell token would
    // make the taker pay the wrong asset. The pair is part of the offer the
    // taker asked for; a mismatched quote is not a valid answer.
    if (q.buy != it->second.req.buy || q.sell != it->second.req.sell) return false;
    // Bound per-request quotes: quotes arrive from the network, so an attacker
    // could otherwise flood one open request with unbounded distinct quote_ids.
    if (it->second.quotes.size() >= MAX_QUOTES_PER_REQUEST &&
        !it->second.quotes.contains(q.quote_id)) {
        return false;
    }
    return it->second.quotes.emplace(q.quote_id, q).second;
}

std::vector<RfqQuote> MatcherRegistry::GetQuotes(const uint256& uuid) const
{
    LOCK(m_mutex);
    std::vector<RfqQuote> out;
    auto it = m_active.find(uuid);
    if (it == m_active.end()) return out;
    out.reserve(it->second.quotes.size());
    for (const auto& [id, q] : it->second.quotes) out.push_back(q);
    return out;
}

std::optional<RfqRequest> MatcherRegistry::GetRequest(const uint256& uuid) const
{
    LOCK(m_mutex);
    auto it = m_active.find(uuid);
    if (it == m_active.end()) return std::nullopt;
    return it->second.req;
}

std::optional<RfqQuote> MatcherRegistry::GetQuote(const uint256& uuid, const uint256& quote_id) const
{
    LOCK(m_mutex);
    auto it = m_active.find(uuid);
    if (it == m_active.end() || it->second.claim != 0) return std::nullopt;
    auto qit = it->second.quotes.find(quote_id);
    if (qit == it->second.quotes.end()) return std::nullopt;
    return qit->second;
}

std::optional<MatcherRegistry::Claim> MatcherRegistry::ClaimQuote(const uint256& uuid, const uint256& quote_id)
{
    LOCK(m_mutex);
    auto it = m_active.find(uuid);
    if (it == m_active.end() || it->second.claim != 0) return std::nullopt;
    auto qit = it->second.quotes.find(quote_id);
    if (qit == it->second.quotes.end()) return std::nullopt;
    // Claim the whole request so a concurrent accept of the same uuid finds
    // nothing and cannot build a second conflicting taker half. It is not
    // erased: a failed accept releases it rather than losing it.
    it->second.claim = ++m_last_claim;
    return Claim{qit->second, it->second.claim};
}

void MatcherRegistry::ReleaseClaim(const uint256& uuid, uint64_t token)
{
    LOCK(m_mutex);
    if (token == 0) return;
    if (auto it = m_active.find(uuid); it != m_active.end() && it->second.claim == token) it->second.claim = 0;
    if (auto it = m_pending.find(uuid); it != m_pending.end() && it->second.claim == token) {
        it->second.claim = 0;
        it->second.failed = true;
    }
}

void MatcherRegistry::RecordAnswered(const uint256& uuid)
{
    if (!m_answered.insert(uuid).second) return;
    m_answered_order.push_back(uuid);
    while (m_answered_order.size() > MAX_ANSWERED_PENDING) {
        m_answered.erase(m_answered_order.front());
        m_answered_order.pop_front();
    }
}

void MatcherRegistry::FinishClaim(const uint256& uuid, uint64_t token)
{
    LOCK(m_mutex);
    if (token == 0) return;
    if (auto it = m_active.find(uuid); it != m_active.end() && it->second.claim == token) m_active.erase(it);
    if (auto it = m_pending.find(uuid); it != m_pending.end() && it->second.claim == token) {
        m_pending.erase(it);
        RecordAnswered(uuid);
    }
}

MatcherRegistry::CancelResult MatcherRegistry::Cancel(const uint256& uuid)
{
    LOCK(m_mutex);
    auto it = m_active.find(uuid);
    if (it == m_active.end()) return CancelResult::NotFound;
    // An accept holding the claim is already building (or broadcasting) the
    // swap; dropping the request now would report a cancel the swap ignores.
    if (it->second.claim != 0) return CancelResult::Claimed;
    m_active.erase(it);
    return CancelResult::Cancelled;
}

std::vector<uint256> MatcherRegistry::ListRequests() const
{
    LOCK(m_mutex);
    std::vector<uint256> out;
    out.reserve(m_active.size());
    for (const auto& [uuid, a] : m_active) out.push_back(uuid);
    return out;
}

size_t MatcherRegistry::Size() const
{
    LOCK(m_mutex);
    return m_active.size();
}

void MatcherRegistry::AddPendingMatch(const RfqRequest& req, CAmount fill, CAmount sell_cost)
{
    // No quote can be sent to an invalid reply key, so ignore the request.
    if (!p2pmsg::Transport::IsValidRecipient(req.reply_key)) return;
    LOCK(m_mutex);
    // Ignore re-broadcasts of requests we already answered.
    if (m_answered.contains(req.uuid)) return;
    // Clamp an attacker-supplied expiry to a sane window BEFORE it is used as a
    // trim key: an unbounded expiry would make this entry immune to the
    // self-trim below and let junk requests permanently fill the map.
    const int64_t now = GetTime<std::chrono::seconds>().count();
    RfqRequest bounded = req;
    if (bounded.expiry > now + MAX_RFQ_EXPIRY_WINDOW_SECONDS) {
        bounded.expiry = now + MAX_RFQ_EXPIRY_WINDOW_SECONDS;
    }
    // Drop any pending matches whose request collection window has closed, so
    // the map self-trims from network traffic rather than growing forever.
    std::erase_if(m_pending, [now](const auto& e) { return e.second.match.req.expiry <= now; });
    // Hard cap as a backstop against a flood of distinct uuids OOMing us. Once
    // full, make room for a new one by dropping the unclaimed match with a
    // failed reply that expires first; with none, refuse the new one.
    if (m_pending.size() >= MAX_PENDING_MATCHES && !m_pending.contains(req.uuid)) {
        auto drop = m_pending.end();
        for (auto it = m_pending.begin(); it != m_pending.end(); ++it) {
            if (!it->second.failed || it->second.claim != 0) continue;
            if (drop == m_pending.end() || it->second.match.req.expiry < drop->second.match.req.expiry) drop = it;
        }
        if (drop == m_pending.end()) return;
        m_pending.erase(drop);
    }
    // First-write-wins: uuid is public in the broadcast request, so once we have
    // matched a uuid we must not let a later same-uuid request (an attacker
    // re-broadcasting with their own reply_key) overwrite the entry and redirect
    // our maker reply to them. Only the first matching request for a uuid is
    // answered; a genuine duplicate is a no-op.
    m_pending.emplace(bounded.uuid, Pending{PendingMatch{bounded, fill, sell_cost}});
}

std::vector<MatcherRegistry::PendingMatch> MatcherRegistry::ListPendingMatches() const
{
    LOCK(m_mutex);
    const int64_t now = GetTime<std::chrono::seconds>().count();
    std::vector<PendingMatch> out;
    out.reserve(m_pending.size());
    for (const auto& [uuid, p] : m_pending) {
        // A failed reply leaves its match behind, and only new matches trim
        // the map, so skip the expired here: they can no longer be claimed.
        if (p.claim == 0 && p.match.req.expiry > now) out.push_back(p.match);
    }
    return out;
}

MatcherRegistry::PendingClaimOutcome MatcherRegistry::ClaimPendingIfPresent(const uint256& uuid)
{
    LOCK(m_mutex);
    auto it = m_pending.find(uuid);
    if (it == m_pending.end()) return {PendingClaimStatus::NotFound, 0};
    if (it->second.claim != 0) return {PendingClaimStatus::AlreadyClaimed, 0};
    if (it->second.match.req.expiry <= GetTime<std::chrono::seconds>().count()) {
        return {PendingClaimStatus::NotFound, 0};
    }
    it->second.claim = ++m_last_claim;
    return {PendingClaimStatus::Claimed, it->second.claim};
}

void MatcherRegistry::MarkPendingAnswered(const uint256& uuid)
{
    LOCK(m_mutex);
    RecordAnswered(uuid);
}

std::optional<MatcherRegistry::PendingClaim> MatcherRegistry::ClaimPendingMatch(const uint256& uuid)
{
    LOCK(m_mutex);
    auto it = m_pending.find(uuid);
    if (it == m_pending.end() || it->second.claim != 0) return std::nullopt;
    if (it->second.match.req.expiry <= GetTime<std::chrono::seconds>().count()) return std::nullopt;
    it->second.claim = ++m_last_claim;
    return PendingClaim{it->second.match, it->second.claim};
}

namespace {
std::atomic<MatcherRegistry*> g_active_matcher{nullptr};
}
void SetActiveMatcher(MatcherRegistry* matcher) { g_active_matcher.store(matcher, std::memory_order_release); }
MatcherRegistry* GetActiveMatcher() { return g_active_matcher.load(std::memory_order_acquire); }

} // namespace rfq
