// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/bls24/bls24_util.h>

#include <util/check.h>

#include <atomic>
#include <span>

namespace {
std::atomic<size_t> g_bls24_default_threads{1};
} // namespace

Bls24G1Point Bls24Util::MSM(const Bls24G1Point* pts, const Bls24Scalar* scalars, size_t n, size_t /*threads*/)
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
    Bls24G1Point ret(*Assert(bls24::g1_msm_vartime(std::span<const bls24::G1>{points.data(), points.size()},
                                                   std::span<const bls24::Fr>{exps.data(), exps.size()})));
    for (auto& e : exps) memory_cleanse(&e, sizeof(e));
    return ret;
}

void Bls24Util::SetDefaultThreads(size_t threads)
{
    g_bls24_default_threads.store(threads == 0 ? 1 : threads, std::memory_order_relaxed);
}

size_t Bls24Util::DefaultThreads()
{
    return g_bls24_default_threads.load(std::memory_order_relaxed);
}
