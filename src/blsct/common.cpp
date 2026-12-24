#include <blsct/common.h>

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <tinyformat.h>
#include <utility>

std::vector<uint8_t> blsct::Common::DataStreamToVector(const DataStream& st)
{
    auto data = reinterpret_cast<const int8_t*>(st.data());
    std::vector<uint8_t> vec;
    std::copy(data, data + st.size(), std::back_inserter(vec));
    return vec;
}

size_t blsct::Common::GetFirstPowerOf2GreaterOrEqTo(const size_t& n)
{
    size_t i = 1;
    while (i < n) {
        if (i > std::numeric_limits<size_t>::max() / 2) {
            throw std::runtime_error(strprintf(
                "no power of 2 greater or equal to %d is representable", n));
        }
        i *= 2;
    }
    return i;
}

size_t blsct::Common::PoolThreads(size_t threads, size_t work_items)
{
    if (threads == 0) threads = std::thread::hardware_concurrency();
    return std::max<size_t>(1, std::min(threads, work_items));
}

std::thread blsct::Common::SpawnThread(std::function<void()> fn)
{
    return std::thread(std::move(fn));
}

void blsct::Common::RunWorkers(size_t threads, const std::function<void()>& worker, const ThreadSpawner& spawn)
{
    std::vector<std::thread> pool;
    if (threads > 1) pool.reserve(threads - 1);
    for (size_t t = 1; t < threads; ++t) {
        // Letting this escape would destroy `pool` with joinable threads and
        // std::terminate.
        try {
            pool.emplace_back(spawn(worker));
        } catch (const std::system_error&) {
            break;
        }
    }
    worker();
    for (auto& th : pool)
        th.join();
}

template <typename T>
std::vector<T> blsct::Common::TrimPreceedingZeros(
    const std::vector<T>& vec
) {
    // One allocation of the final size: growing the result element by element
    // would free partial copies of a possibly secret value along the way.
    const auto first = std::find_if(vec.begin(), vec.end(), [](const T& x) { return static_cast<bool>(x); });
    return std::vector<T>(first, vec.end());
}
template
std::vector<bool> blsct::Common::TrimPreceedingZeros(const std::vector<bool>&);
template
std::vector<uint8_t> blsct::Common::TrimPreceedingZeros(const std::vector<uint8_t>&);

template <typename T>
void blsct::Common::AddZeroIfEmpty(std::vector<T>& vec)
{
    if (vec.size() == 0) {
        vec.push_back(0);
    }
}
template
void blsct::Common::AddZeroIfEmpty(std::vector<bool>& vec);
template
void blsct::Common::AddZeroIfEmpty(std::vector<uint8_t>& vec);
