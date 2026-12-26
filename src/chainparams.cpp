// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <logging.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

// Parse the optional -blsctproofv2height value. Its EFFECT is network-dependent
// and applied by the per-network params: testnet/blsctregtest take it directly;
// mainnet honors it defer-only (only a value greater than the buried height, to
// stand a flag day down) and otherwise ignores it. This helper only parses and
// range-checks; it does not know the buried height, so it does not claim the
// value took effect -- the params log whether it was applied or ignored.
// Returns nullopt when unset; throws on an out-of-range value.
static std::optional<int> ReadBLSCTProofV2Height(const ArgsManager& args)
{
    if (!args.IsArgSet("-blsctproofv2height")) return std::nullopt;
    const int64_t height = args.GetIntArg("-blsctproofv2height", std::numeric_limits<int>::max());
    if (height < 0 || height > std::numeric_limits<int>::max()) {
        throw std::runtime_error(strprintf("Invalid height (%d) for -blsctproofv2height.", height));
    }
    LogPrintf("-blsctproofv2height=%d requested. This is a consensus-forking parameter where it takes "
              "effect: every node on the network MUST use the same effective activation height or nodes "
              "will fork. Its effect is network-dependent (see the chain params).\n", static_cast<int>(height));
    return static_cast<int>(height);
}

// Parse the optional -posphicommitheight value (blsctregtest only), as strictly
// as -blsctlastpowheight. Returns nullopt when unset; throws on a negated,
// non-numeric or out-of-range value.
static std::optional<int> ReadPoSPhiCommitmentHeight(const ArgsManager& args)
{
    if (!args.IsArgSet("-posphicommitheight")) return std::nullopt;
    if (args.IsArgNegated("-posphicommitheight")) {
        throw std::runtime_error("-posphicommitheight needs a height and cannot be negated.");
    }
    const std::string value{args.GetArg("-posphicommitheight", "")};
    int32_t height;
    if (!ParseInt32(value, &height) || height < 0) {
        throw std::runtime_error(strprintf("Invalid height value (%s) for -posphicommitheight=<n>.", value));
    }
    return height;
}

void ReadSigNetArgs(const ArgsManager& args, CChainParams::SigNetOptions& options)
{
    if (args.IsArgSet("-signetseednode")) {
        options.seeds.emplace(args.GetArgs("-signetseednode"));
    }
    if (args.IsArgSet("-signetchallenge")) {
        const auto signet_challenge = args.GetArgs("-signetchallenge");
        if (signet_challenge.size() != 1) {
            throw std::runtime_error("-signetchallenge cannot be multiple values.");
        }
        const auto val{TryParseHex<uint8_t>(signet_challenge[0])};
        if (!val) {
            throw std::runtime_error(strprintf("-signetchallenge must be hex, not '%s'.", signet_challenge[0]));
        }
        options.challenge.emplace(*val);
    }
}

void ReadRegTestArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (auto value = args.GetBoolArg("-fastprune")) options.fastprune = *value;

    for (const std::string& arg : args.GetArgs("-testactivationheight")) {
        const auto found{arg.find('@')};
        if (found == std::string::npos) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testactivationheight=name@height.", arg));
        }

        const auto value{arg.substr(found + 1)};
        int32_t height;
        if (!ParseInt32(value, &height) || height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -testactivationheight=name@height.", arg));
        }

        const auto deployment_name{arg.substr(0, found)};
        if (deployment_name == "bls24") {
            // Consensus::Params::nBLS24_509Height is a placeholder: no
            // consensus code runs on BLS24-509 (its backend is test-only), so
            // it cannot be activated, even on regtest.
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height: the BLS24-509 curve switch is reserved and cannot be activated in this version.", arg));
        }
        if (const auto buried_deployment = GetBuriedDeployment(deployment_name)) {
            options.activation_heights[*buried_deployment] = height;
        } else {
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height.", arg));
        }
    }

    if (!args.IsArgSet("-vbparams")) return;

    for (const std::string& strDeployment : args.GetArgs("-vbparams")) {
        std::vector<std::string> vDeploymentParams = SplitString(strDeployment, ':');
        if (vDeploymentParams.size() < 3 || 4 < vDeploymentParams.size()) {
            throw std::runtime_error("Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]");
        }
        CChainParams::VersionBitsParameters vbparams{};
        if (!ParseInt64(vDeploymentParams[1], &vbparams.start_time)) {
            throw std::runtime_error(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
        }
        if (!ParseInt64(vDeploymentParams[2], &vbparams.timeout)) {
            throw std::runtime_error(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
        }
        if (vDeploymentParams.size() >= 4) {
            if (!ParseInt32(vDeploymentParams[3], &vbparams.min_activation_height)) {
                throw std::runtime_error(strprintf("Invalid min_activation_height (%s)", vDeploymentParams[3]));
            }
        } else {
            vbparams.min_activation_height = 0;
        }
        bool found = false;
        for (int j = 0; j < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j) {
            if (vDeploymentParams[0] == VersionBitsDeploymentInfo[j].name) {
                options.version_bits_parameters[Consensus::DeploymentPos(j)] = vbparams;
                found = true;
                LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld, min_activation_height=%d\n", vDeploymentParams[0], vbparams.start_time, vbparams.timeout, vbparams.min_activation_height);
                break;
            }
        }
        if (!found) {
            throw std::runtime_error(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
        }
    }
}

void ReadBLSCTRegTestArgs(const ArgsManager& args, CChainParams::BLSCTRegTestOptions& options)
{
    if (auto value = args.GetBoolArg("-fastprune")) options.fastprune = *value;

    options.blsct_proof_v2_height = ReadBLSCTProofV2Height(args);
    options.pos_phi_commitment_height = ReadPoSPhiCommitmentHeight(args);

    if (args.IsArgSet("-blsctlastpowheight")) {
        if (args.IsArgNegated("-blsctlastpowheight")) {
            throw std::runtime_error("-blsctlastpowheight needs a height and cannot be negated.");
        }
        const std::string value{args.GetArg("-blsctlastpowheight", "")};
        int32_t height;
        if (!ParseInt32(value, &height) || height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -blsctlastpowheight=<n>.", value));
        }
        options.last_pow_height = height;
    }

    for (const std::string& arg : args.GetArgs("-testactivationheight")) {
        const auto found{arg.find('@')};
        if (found == std::string::npos) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testactivationheight=name@height.", arg));
        }

        const auto value{arg.substr(found + 1)};
        int32_t height;
        if (!ParseInt32(value, &height) || height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -testactivationheight=name@height.", arg));
        }

        const auto deployment_name{arg.substr(0, found)};
        if (deployment_name == "bls24") {
            // Consensus::Params::nBLS24_509Height is a placeholder: no
            // consensus code runs on BLS24-509 (its backend is test-only), so
            // it cannot be activated, even on regtest.
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height: the BLS24-509 curve switch is reserved and cannot be activated in this version.", arg));
        }
        if (const auto buried_deployment = GetBuriedDeployment(deployment_name)) {
            options.activation_heights[*buried_deployment] = height;
        } else {
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height.", arg));
        }
    }

    if (!args.IsArgSet("-vbparams")) return;

    for (const std::string& strDeployment : args.GetArgs("-vbparams")) {
        std::vector<std::string> vDeploymentParams = SplitString(strDeployment, ':');
        if (vDeploymentParams.size() < 3 || 4 < vDeploymentParams.size()) {
            throw std::runtime_error("Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]");
        }
        CChainParams::VersionBitsParameters vbparams{};
        if (!ParseInt64(vDeploymentParams[1], &vbparams.start_time)) {
            throw std::runtime_error(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
        }
        if (!ParseInt64(vDeploymentParams[2], &vbparams.timeout)) {
            throw std::runtime_error(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
        }
        if (vDeploymentParams.size() >= 4) {
            if (!ParseInt32(vDeploymentParams[3], &vbparams.min_activation_height)) {
                throw std::runtime_error(strprintf("Invalid min_activation_height (%s)", vDeploymentParams[3]));
            }
        } else {
            vbparams.min_activation_height = 0;
        }
        bool found = false;
        for (int j = 0; j < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j) {
            if (vDeploymentParams[0] == VersionBitsDeploymentInfo[j].name) {
                options.version_bits_parameters[Consensus::DeploymentPos(j)] = vbparams;
                found = true;
                LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld, min_activation_height=%d\n", vDeploymentParams[0], vbparams.start_time, vbparams.timeout, vbparams.min_activation_height);
                break;
            }
        }
        if (!found) {
            throw std::runtime_error(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
        }
    }
}

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain)
{
    switch (chain) {
    case ChainType::MAIN: {
        // Honored defer-only on mainnet (see CMainParams): a value strictly
        // greater than the buried activation height defers it; anything else is
        // ignored. Warn only when the override was actually ignored -- compare
        // the requested value against the effective one -- so the message stays
        // correct after mainnet is armed at a real height (a legitimate deferring
        // value then takes effect and is not warned about).
        auto override_height = ReadBLSCTProofV2Height(args);
        auto params = CChainParams::Main(override_height);
        if (override_height && params->GetConsensus().nBLSCTProofV2Height != *override_height) {
            LogPrintf("WARNING: -blsctproofv2height=%d IGNORED on mainnet: the override is defer-only (only a "
                      "value greater than the buried activation height takes effect). It cannot arm a dormant "
                      "chain or pull activation earlier.\n", *override_height);
        }
        return params;
    }
    case ChainType::TESTNET:
        return CChainParams::TestNet(ReadBLSCTProofV2Height(args));
    case ChainType::SIGNET: {
        auto opts = CChainParams::SigNetOptions{};
        ReadSigNetArgs(args, opts);
        return CChainParams::SigNet(opts);
    }
    case ChainType::REGTEST: {
        auto opts = CChainParams::RegTestOptions{};
        ReadRegTestArgs(args, opts);
        return CChainParams::RegTest(opts);
    }
    case ChainType::BLSCTREGTEST: {
        auto opts = CChainParams::BLSCTRegTestOptions{};
        ReadBLSCTRegTestArgs(args, opts);
        return CChainParams::BLSCTRegTest(opts);
    }
    }
    assert(false);
}

void SelectParams(const ChainType chain)
{
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
}
