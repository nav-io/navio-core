// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/arith/blst/blst_util.h>

#include <support/allocators/zeroafterfree.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cstdint>
#include <thread>

namespace {

std::atomic<size_t> g_blst_default_threads{1};
std::atomic<uint64_t> g_msm_vartime_calls{0};
std::atomic<uint64_t> g_msm_const_time_calls{0};

// Same heuristic as blst's internal pippenger_window_size() (multi_scalar.c).
size_t PippengerWindowSize(size_t npoints)
{
    size_t wbits = 0;
    for (; npoints >>= 1; wbits++) {}
    if (wbits > 12) return wbits - 3;
    if (wbits > 8) return wbits - 2;
    if (wbits > 4) return wbits - 1;
    return wbits ? 2 : 1;
}

constexpr size_t kScalarBits = 255;

// Constant-time MSM parameters (see BlstUtil::MSMConstTime). Signed
// (Booth-recoded) digits of kCtWindow bits each: a digit is in [-16, 16], so
// each point needs a table of 1*P .. 16*P. The top digit absorbs the carry out
// of bit 254, hence kScalarBits / kCtWindow + 1 digits.
constexpr size_t kCtWindow = 5;
constexpr size_t kCtTableSize = size_t{1} << (kCtWindow - 1);
constexpr size_t kCtDigits = kScalarBits / kCtWindow + 1;
// Below this many points per worker, extra threads cost more than they save.
constexpr size_t kCtMinPointsPerThread = 16;

// Hides a value from the optimiser so that mask arithmetic on it is not
// turned back into a branch.
inline limb_t ValueBarrier(limb_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#else
    volatile limb_t tmp = v;
    v = tmp;
#endif
    return v;
}

// All ones when bit == 1, zero when bit == 0. Negates in signed arithmetic so
// that nothing wraps (keeps -fsanitize=integer quiet).
inline limb_t MaskFromBit(limb_t bit)
{
    return ValueBarrier(static_cast<limb_t>(-static_cast<int64_t>(bit)));
}

// All ones when a == b, zero otherwise, without branching. a, b < 2^32.
inline limb_t EqMask(limb_t a, limb_t b)
{
    const limb_t nonzero = ((a ^ b) + 0xFFFFFFFF) >> 32;
    return MaskFromBit(nonzero ^ 1);
}

// Bit i of a little-endian blst_scalar; bits at or above 256 read as zero.
// The index is public (a loop counter), only the bit value is secret.
inline unsigned ScalarBit(const blst_scalar& s, size_t i)
{
    if (i >= 8 * sizeof(s.b)) return 0;
    return (s.b[i / 8] >> (i % 8)) & 1;
}

// Signed radix-2^5 recoding: s = sum_k d_k * 32^k with
//   d_k = b(5k-1) + b(5k) + 2 b(5k+1) + 4 b(5k+2) + 8 b(5k+3) - 16 b(5k+4)
// (b(-1) = 0). Stores |d_k| in mags[k] (0..16) and its sign in negs[k], using
// only shifts, adds and masks on the secret bits.
void RecodeScalar(const blst_scalar& s, uint8_t* mags, uint8_t* negs)
{
    for (size_t k = 0; k < kCtDigits; ++k) {
        const size_t bit0 = k * kCtWindow;
        unsigned w = bit0 == 0 ? 0 : ScalarBit(s, bit0 - 1);
        for (size_t j = 0; j < kCtWindow; ++j) {
            w |= ScalarBit(s, bit0 + j) << (j + 1);
        }
        const limb_t sign = w >> kCtWindow;
        const limb_t v = ((w >> 1) & (kCtTableSize - 1)) + (w & 1); // 0..16
        const limb_t mask = MaskFromBit(sign);
        mags[k] = static_cast<uint8_t>((v & ~mask) | ((kCtTableSize - v) & mask));
        negs[k] = static_cast<uint8_t>(sign);
    }
}

// out = table[mag - 1], or the point at infinity (all-zero affine) when
// mag == 0. Every entry is read and combined under a mask, so the memory
// access pattern does not depend on mag.
void SelectEntry(blst_p1_affine& out, const blst_p1_affine* table, limb_t mag)
{
    constexpr size_t limbs = sizeof(blst_fp) / sizeof(limb_t);
    blst_p1_affine acc{};
    for (size_t j = 0; j < kCtTableSize; ++j) {
        const limb_t m = EqMask(mag, j + 1);
        for (size_t l = 0; l < limbs; ++l) {
            acc.x.l[l] |= table[j].x.l[l] & m;
            acc.y.l[l] |= table[j].y.l[l] & m;
        }
    }
    out = acc;
    memory_cleanse(&acc, sizeof(acc));
}

// y = neg ? -y : y, without branching. The negation is always computed, with
// a constant flag: blst defines the flag argument of its cneg functions as an
// int while its header declares a bool, so a run-time flag is not passed on
// reliably on every ABI. The result is then chosen with a mask.
void CondNegateY(blst_p1_affine& p, blst_fp& tmp, limb_t neg)
{
    constexpr size_t limbs = sizeof(blst_fp) / sizeof(limb_t);
    blst_fp_cneg(&tmp, &p.y, true);
    const limb_t m = MaskFromBit(neg);
    for (size_t l = 0; l < limbs; ++l) {
        p.y.l[l] = (p.y.l[l] & ~m) | (tmp.l[l] & m);
    }
}

// Interleaved (Straus) evaluation over points [begin, end): one shared
// doubling chain, and per digit one table lookup and one complete addition
// per point. blst_p1_add_or_double_affine handles doubling and the point at
// infinity (on either side) with masked selects, and blst_p1_double and
// CondNegateY are branch-free, so the sequence of operations is the same for
// every scalar.
blst_p1 StrausConstTime(const blst_p1_affine* tables, const uint8_t* mags, const uint8_t* negs,
                        size_t begin, size_t end)
{
    blst_p1 acc{};
    blst_p1_affine sel;
    blst_fp neg_y;
    for (size_t k = kCtDigits; k-- > 0;) {
        if (k + 1 < kCtDigits) {
            for (size_t d = 0; d < kCtWindow; ++d) blst_p1_double(&acc, &acc);
        }
        for (size_t i = begin; i < end; ++i) {
            SelectEntry(sel, &tables[i * kCtTableSize], mags[i * kCtDigits + k]);
            CondNegateY(sel, neg_y, negs[i * kCtDigits + k]);
            blst_p1_add_or_double_affine(&acc, &acc, &sel);
        }
    }
    memory_cleanse(&sel, sizeof(sel));
    memory_cleanse(&neg_y, sizeof(neg_y));
    return acc;
}

} // namespace

void BlstUtil::SetDefaultThreads(size_t threads)
{
    g_blst_default_threads.store(threads);
}

size_t BlstUtil::DefaultThreads()
{
    return g_blst_default_threads.load();
}

BlstUtil::MSMCallCounts BlstUtil::GetMSMCallCounts()
{
    MSMCallCounts c;
    c.vartime = g_msm_vartime_calls.load(std::memory_order_relaxed);
    c.const_time = g_msm_const_time_calls.load(std::memory_order_relaxed);
    return c;
}

BlstG1Point BlstUtil::MSM(const BlstG1Point* pts, const BlstScalar* scalars, size_t n, size_t threads,
                          const blsct::Common::ThreadSpawner& spawn)
{
    g_msm_vartime_calls.fetch_add(1, std::memory_order_relaxed);
    if (n == 0) return BlstG1Point();
    if (threads == 0) threads = DefaultThreads();
    if (threads == 0) {
        threads = std::thread::hardware_concurrency();
        if (threads == 0) threads = 1;
    }

    // blst's MSM takes affine points and canonical little-endian scalars.
    // The Jacobian -> affine conversion is a batched inversion; mcl's mulVec
    // pays the equivalent internally, so it is part of the measured cost.
    static_assert(sizeof(BlstG1Point) == sizeof(blst_p1));
    std::vector<blst_p1_affine> aff(n);
    {
        const blst_p1* in[2] = {&pts[0].m_point, nullptr};
        blst_p1s_to_affine(aff.data(), in, n);
    }
    // The scalars may be secret (blinding factors, keys); the buffer is wiped
    // when freed, on every return path.
    std::vector<blst_scalar, zero_after_free_allocator<blst_scalar>> sc(n);
    for (size_t i = 0; i < n; ++i) {
        blst_scalar_from_fr(&sc[i], &scalars[i].m_scalar);
    }
    const blst_p1_affine* ap[2] = {aff.data(), nullptr};
    const byte* sp[2] = {sc[0].b, nullptr};

    if (threads <= 1 || n < 32) {
        std::vector<limb_t> scratch(blst_p1s_mult_pippenger_scratch_sizeof(n) / sizeof(limb_t) + 1);
        BlstG1Point ret;
        blst_p1s_mult_pippenger(&ret.m_point, ap, n, sp, kScalarBits, scratch.data());
        return ret;
    }

    // Window tiling across threads. Each tile k covers scalar bits
    // [k*window, min((k+1)*window, 255)); the fold walks tiles from the top,
    // doubling `window` times between rows.
    //
    // blst's tiles use signed-digit (Booth) recoding: every window also
    // consumes the carry out of the window below it, so the topmost tile must
    // be a *partial* one (bit0 + window > nbits gives it wbits+1 bucket bits
    // for that carry). Hence ny = nbits / window + 1 — when window divides
    // nbits the top tile has width 0 and holds just the carry — exactly as
    // blst's own mult_pippenger loop and its Rust bindings lay it out.
    const size_t window = PippengerWindowSize(n);
    const size_t ny = kScalarBits / window + 1;
    threads = std::min(threads, ny);
    // Each tile sums the points weighted by the scalars' digits in its window,
    // so it is derived from secret scalars too; wiped when freed, like `sc`.
    std::vector<blst_p1, zero_after_free_allocator<blst_p1>> tiles(ny);
    std::atomic<size_t> next{0};
    const size_t scratch_limbs = (blst_p1s_mult_pippenger_scratch_sizeof(0) << (window - 1)) / sizeof(limb_t) + 1;

    auto worker = [&]() {
        std::vector<limb_t> scratch(scratch_limbs);
        for (;;) {
            const size_t k = next.fetch_add(1, std::memory_order_relaxed);
            if (k >= ny) return;
            const size_t bit0 = k * window;
            blst_p1s_tile_pippenger(&tiles[k], ap, n, sp, kScalarBits, scratch.data(), bit0, window);
        }
    };
    blsct::Common::RunWorkers(threads, worker, spawn);

    BlstG1Point ret;
    for (size_t k = ny; k-- > 0;) {
        blst_p1_add_or_double(&ret.m_point, &ret.m_point, &tiles[k]);
        if (k > 0) {
            for (size_t i = 0; i < window; ++i) blst_p1_double(&ret.m_point, &ret.m_point);
        }
    }
    return ret;
}

BlstG1Point BlstUtil::MSMConstTime(const BlstG1Point* pts, const BlstScalar* scalars, size_t n, size_t threads,
                                   const blsct::Common::ThreadSpawner& spawn)
{
    g_msm_const_time_calls.fetch_add(1, std::memory_order_relaxed);
    if (n == 0) return BlstG1Point();
    if (threads == 0) threads = DefaultThreads();
    if (threads == 0) {
        threads = std::thread::hardware_concurrency();
        if (threads == 0) threads = 1;
    }

    // Per-point tables 1*P .. 16*P. They depend only on the points, and every
    // point goes through the same doubling/addition sequence; a point at
    // infinity yields a table of infinities, which the additions absorb.
    static_assert(sizeof(BlstG1Point) == sizeof(blst_p1));
    std::vector<blst_p1_affine> tables(n * kCtTableSize);
    {
        std::vector<blst_p1> jac(n * kCtTableSize);
        for (size_t i = 0; i < n; ++i) {
            blst_p1* t = &jac[i * kCtTableSize];
            t[0] = pts[i].m_point;
            blst_p1_double(&t[1], &t[0]);
            for (size_t j = 2; j < kCtTableSize; ++j) {
                blst_p1_add_or_double(&t[j], &t[j - 1], &t[0]);
            }
        }
        // One batched inversion (blst's is constant-time and maps infinity to
        // the all-zero affine encoding) so the main loop can use mixed
        // additions. jac is freed at the end of this block.
        const blst_p1* in[2] = {jac.data(), nullptr};
        blst_p1s_to_affine(tables.data(), in, jac.size());
    }

    // The recoded digits are as secret as the scalars; wiped when freed.
    std::vector<uint8_t, zero_after_free_allocator<uint8_t>> mags(n * kCtDigits), negs(n * kCtDigits);
    {
        blst_scalar sc{};
        for (size_t i = 0; i < n; ++i) {
            blst_scalar_from_fr(&sc, &scalars[i].m_scalar);
            RecodeScalar(sc, &mags[i * kCtDigits], &negs[i * kCtDigits]);
        }
        memory_cleanse(&sc, sizeof(sc));
    }

    // Threads split the points (not the digits): each worker runs the full
    // digit loop over its own chunk, and the partial sums are added at the
    // end. The chunking depends only on n and the thread count.
    threads = std::min(threads, std::max<size_t>(1, n / kCtMinPointsPerThread));
    if (threads <= 1) {
        BlstG1Point ret;
        ret.m_point = StrausConstTime(tables.data(), mags.data(), negs.data(), 0, n);
        return ret;
    }

    const size_t chunks = threads;
    const size_t chunk_size = (n + chunks - 1) / chunks;
    // Partial sums are derived from the secret scalars; wiped when freed.
    std::vector<blst_p1, zero_after_free_allocator<blst_p1>> partial(chunks);
    std::atomic<size_t> next{0};
    auto worker = [&]() {
        for (;;) {
            const size_t c = next.fetch_add(1, std::memory_order_relaxed);
            if (c >= chunks) return;
            const size_t begin = std::min(n, c * chunk_size);
            const size_t end = std::min(n, begin + chunk_size);
            partial[c] = StrausConstTime(tables.data(), mags.data(), negs.data(), begin, end);
        }
    };
    blsct::Common::RunWorkers(threads, worker, spawn);

    BlstG1Point ret;
    for (const auto& p : partial) {
        blst_p1_add_or_double(&ret.m_point, &ret.m_point, &p);
    }
    return ret;
}

// Defined here rather than in blst_g1point.cpp to keep the MSM-adjacent
// utilities together (see the include-cycle note in blst_util.h).
//
// Every point is checked individually with blst_p1_in_g1 (an endomorphism
// test, ~40 µs), NOT via a random linear combination: G1's cofactor has 3 as
// its smallest prime factor, so a single random combination misses a point
// with an order-3 component with probability 1/3 — and then whether a node
// accepts it becomes a coin toss, which is not acceptable for consensus.
// Per-point checks are deterministic and, with blst, cheap enough.
bool BlstG1Point::BatchCheckSubgroup(std::span<const BlstG1Point> pts)
{
    for (const auto& p : pts) {
        if (p.IsZero()) continue;
        if (!blst_p1_in_g1(&p.m_point)) return false;
    }
    return true;
}
