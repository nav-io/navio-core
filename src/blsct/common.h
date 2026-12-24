// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_COMMON_H
#define NAVIO_BLSCT_COMMON_H

#include <vector>
#include <cstdint>
#include <functional>
#include <streams.h>
#include <thread>

namespace blsct {

using Message = std::vector<uint8_t>;

class Common
{
public:
    inline static const std::vector<uint8_t> BLSCTBALANCE = {
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        'B', 'L', 'S', 'C', 'T', 'B', 'A', 'L', 'A', 'N', 'C', 'E',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0'};

    inline static const std::vector<uint8_t> BLSCTFEE = {
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        'B', 'L', 'S', 'C', 'T', 'F', 'E', 'E', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0', '0'};

    static std::vector<uint8_t> DataStreamToVector(const DataStream& st);

    /**
     * Returns power of 2 that is greater or equal to input_value_len
     * throws exception if such a number exceeds the maximum
     */
    static size_t GetFirstPowerOf2GreaterOrEqTo(const size_t& input_value_vec_len);

    /**
     * Workers for a pool over `work_items` items, the calling thread
     * included: `threads`, or std::thread::hardware_concurrency() when it is
     * 0, capped at `work_items` and never below 1. libblsct has no access to
     * -par, so node and wallet callers pass GetParThreads() as `threads`;
     * 0 is the default for standalone (C API) callers.
     */
    static size_t PoolThreads(size_t threads, size_t work_items);

    /** How RunWorkers starts a thread; tests pass one that refuses. */
    using ThreadSpawner = std::function<std::thread(std::function<void()>)>;
    static std::thread SpawnThread(std::function<void()> fn);

    /**
     * Run `worker` on up to `threads` threads, the calling thread included,
     * and join them. A refused spawn (std::system_error) only means fewer
     * threads, so the workers must share their work, e.g. through an atomic
     * counter, such that any number of them completes all of it. `worker` must
     * not throw, which would terminate the process.
     */
    static void RunWorkers(size_t threads, const std::function<void()>& worker, const ThreadSpawner& spawn = SpawnThread);

    template <typename T>
    static std::vector<T> TrimPreceedingZeros(const std::vector<T>& vec);

    template <typename T>
    static void AddZeroIfEmpty(std::vector<T>& vec);
};
}

#endif // NAVIO_BLSCT_COMMON_H
