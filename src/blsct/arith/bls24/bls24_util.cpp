// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/bls24/bls24_util.h>

#include <util/check.h>

#include <algorithm>
#include <atomic>
#include <exception>
#include <memory>
#include <mutex>
#include <span>

namespace {
std::atomic<size_t> g_bls24_default_threads{1};
} // namespace

namespace {
template <typename Msm>
Bls24G1Point RunMsm(const Bls24G1Point* pts, const Bls24Scalar* scalars, size_t n, Msm msm)
{
    if (n == 0) return Bls24G1Point();
    std::vector<bls24::G1> points;
    std::vector<bls24::Fr> exps;
    points.reserve(n);
    exps.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        points.push_back(pts[i].m_point);
        exps.push_back(scalars[i].m_scalar);
    }
    // equal lengths by construction, so the MSM cannot fail
    Bls24G1Point ret(*Assert(msm(std::span<const bls24::G1>{points.data(), points.size()},
                                 std::span<const bls24::Fr>{exps.data(), exps.size()})));
    for (auto& e : exps) memory_cleanse(&e, sizeof(e));
    return ret;
}
} // namespace

Bls24G1Point Bls24Util::MSM(const Bls24G1Point* pts, const Bls24Scalar* scalars, size_t n, size_t /*threads*/)
{
    return RunMsm(pts, scalars, n, bls24::g1_msm_ct);
}

Bls24G1Point Bls24Util::MSMVartime(const Bls24G1Point* pts, const Bls24Scalar* scalars, size_t n)
{
    return RunMsm(pts, scalars, n, bls24::g1_msm_vartime);
}

namespace {
struct GiHiTables {
    bls24::G1FixedBases tab;
    size_t prefix{0};
    std::vector<bls24::G1> bases; //!< Gi[0..prefix) then Hi[0..prefix), to recognise the set
};
} // namespace

std::optional<Bls24G1Point> Bls24Util::FixedBaseGiHiImpl(const Elements<Bls24G1Point>& gi, const Elements<Bls24G1Point>& hi,
                                                         const Elements<Bls24Scalar>& gs, const Elements<Bls24Scalar>& hs,
                                                         size_t mn)
{
    static std::once_flag once;
    static std::unique_ptr<GiHiTables> tables;
    std::call_once(once, [&] {
        // A failed build (bad_alloc) leaves the tables absent for good: the
        // generic MSM keeps working, and verification never retries the
        // allocation.
        try {
            auto t = std::make_unique<GiHiTables>();
            t->prefix = std::min({FIXED_BASE_PREFIX, gi.Size(), hi.Size()});
            if (t->prefix == 0) return;
            std::vector<bls24::G1> bases;
            bases.reserve(2 * t->prefix);
            for (size_t i = 0; i < t->prefix; ++i) bases.push_back(gi[i].GetUnderlying());
            for (size_t i = 0; i < t->prefix; ++i) bases.push_back(hi[i].GetUnderlying());
            t->tab = bls24::G1FixedBases(bases);
            if (t->tab.size() != bases.size()) return;
            t->bases = std::move(bases);
            tables = std::move(t);
        } catch (const std::exception&) {
            tables.reset();
        }
    });
    if (!tables || mn == 0 || mn > tables->prefix) return std::nullopt;
    if (gs.Size() < mn || hs.Size() < mn || gi.Size() < mn || hi.Size() < mn) return std::nullopt;
    // Every generator this sum uses must be the one its table was built
    // from (2 mn point comparisons, well under 1% of a verification).
    for (size_t i = 0; i < mn; ++i) {
        if (!(gi[i].GetUnderlying() == tables->bases[i]) ||
            !(hi[i].GetUnderlying() == tables->bases[tables->prefix + i])) return std::nullopt;
    }
    std::vector<size_t> idx;
    std::vector<bls24::Fr> ks;
    idx.reserve(2 * mn);
    ks.reserve(2 * mn);
    for (size_t i = 0; i < mn; ++i) {
        idx.push_back(i);
        ks.push_back(gs[i].GetUnderlying());
        idx.push_back(tables->prefix + i);
        ks.push_back(hs[i].GetUnderlying());
    }
    const auto r = tables->tab.msm_vartime(idx, ks);
    for (auto& k : ks) memory_cleanse(&k, sizeof(k));
    if (!r) return std::nullopt;
    return Bls24G1Point(*r);
}

void Bls24Util::SetDefaultThreads(size_t threads)
{
    g_bls24_default_threads.store(threads == 0 ? 1 : threads, std::memory_order_relaxed);
}

size_t Bls24Util::DefaultThreads()
{
    return g_bls24_default_threads.load(std::memory_order_relaxed);
}
