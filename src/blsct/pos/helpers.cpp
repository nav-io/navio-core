// Copyright (c) 2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blsct/pos/helpers.h>
#include <hash.h>

#include <util/strencodings.h>

namespace blsct {
// Bucket the staker-chosen time into POPS_TIME_GRANULARITY_SECONDS intervals.
// Restricts the effective grinding surface per slot to
// (slot_length / granularity) attempts.
uint32_t BucketTime(const uint32_t& time)
{
    return time - (time % POPS_TIME_GRANULARITY_SECONDS);
}

uint256
CalculateKernelHash(const uint32_t& prevTime, const uint64_t& stakeModifier, const uint32_t& time, bool hardened)
{
    HashWriter ss{};

    ss << prevTime << stakeModifier << (hardened ? BucketTime(time) : time);

    return ss.GetHash();
}

uint256
CalculateKernelHashWithChainWork(const uint32_t& prevTime, const uint64_t& stakeModifier, const arith_uint256& prevChainWork, const uint32_t& time, bool hardened)
{
    if (!hardened) {
        // Legacy pre-hardening kernel: no chain-work binding, raw time.
        return CalculateKernelHash(prevTime, stakeModifier, time, /*hardened=*/false);
    }

    HashWriter ss{};

    ss << prevTime
       << stakeModifier
       << ArithToUint256(prevChainWork)
       << BucketTime(time);

    return ss.GetHash();
}

uint256
CalculateKernelHashWithChainWork(const uint32_t& prevTime, const uint64_t& stakeModifier, const arith_uint256& prevChainWork, const uint32_t& time, const BlstG1Point& phi, bool hardened)
{
    if (!hardened) {
        // Legacy pre-hardening kernel: no chain-work binding, no phi binding,
        // raw time. Identical to the non-phi overload.
        return CalculateKernelHash(prevTime, stakeModifier, time, /*hardened=*/false);
    }

    HashWriter ss{};

    ss << prevTime
       << stakeModifier
       << ArithToUint256(prevChainWork)
       << BucketTime(time)
       << phi; // BlstG1Point::Serialize writes the SERIALIZATION_SIZE-byte compressed point

    return ss.GetHash();
}

std::vector<unsigned char> CalculateSetMemProofRandomnessV2(const uint256& prevBlockHash, uint64_t prevStakeModifier, const std::vector<CTransactionRef>& vtx)
{
    HashWriter ss{};
    ss << prevBlockHash << prevStakeModifier << TX_NO_WITNESS(vtx);
    const uint256 hash{ss.GetHash()};
    return std::vector<unsigned char>(hash.begin(), hash.end());
}
} // namespace blsct