// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_BLSCT_REFUSING_SPAWNER_H
#define BITCOIN_TEST_BLSCT_REFUSING_SPAWNER_H

#include <blsct/common.h>

#include <cstddef>
#include <functional>
#include <system_error>
#include <thread>
#include <utility>

/**
 * Starts `allowed` threads and refuses every later one, as an exhausted system
 * does. `attempts` counts the calls.
 */
inline blsct::Common::ThreadSpawner RefusingSpawner(size_t allowed, size_t& attempts)
{
    return [allowed, &attempts](std::function<void()> fn) {
        if (attempts++ >= allowed) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        }
        return blsct::Common::SpawnThread(std::move(fn));
    };
}

#endif // BITCOIN_TEST_BLSCT_REFUSING_SPAWNER_H
