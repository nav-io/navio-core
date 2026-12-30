// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>

#include <arith_uint256.h>
#include <limits>
#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/wallet/txfactory_global.h>
#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <hash.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <type_traits>

static CBlock CreateBLSCTGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const blsct::UnsignedOutput& out)
{
    CMutableTransaction txNew;
    txNew.nVersion = CTransaction::BLSCT_MARKER;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799;
    txNew.vout[0] = out.out;
    txNew.txSig = out.GetSignature();

    CBlock genesis;
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);

    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(genesis.nBits, &fNegative, &fOverflow);

    if (fNegative || bnTarget == 0 || fOverflow)
        assert(0);


    while (UintToArith256(genesis.GetHash()) > bnTarget) {
        ++genesis.nNonce;
    }

    return genesis;
}

/*static CBlock CreateBLSCTGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const blsct::DoublePublicKey& dest, const CAmount& genesisReward)
{
    auto out = blsct::CreateOutput(dest, genesisReward, "Reward", TokenId(), 1);

    DataStream ss{};
    ss << out;

    return CreateBLSCTGenesisBlock(nTime, nNonce, nBits, nVersion, out);
}*/

static CBlock CreateBLSCTGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const std::string& outHex)
{
    blsct::UnsignedOutput out;
    DataStream ss{ParseHex(outHex)};
    // The baked genesis output predates the canonical (BLS_ETH) point
    // serializer: some of its 48-byte fields are not valid compressed
    // BLS12-381 points under it. This output is a consensus parameter — its
    // commitment is part of the genesis tx, which is never proof-verified —
    // so decode it with the historical lenient semantics (undecodable point
    // fields map to the identity point). Strict decoding remains in force
    // for all network/chain/wallet data.
    {
        BlstG1Point::LegacyPointDecodeScope legacy_scope;
        ss >> out;
    }

    return CreateBLSCTGenesisBlock(nTime, nNonce, nBits, nVersion, out);
}

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 * CBlock(hash=000000000019d6, ver=1, hashPrevBlock=00000000000000, hashMerkleRoot=4a5e1e, nTime=1231006505, nBits=1d00ffff, nNonce=2083236893, vtx=1)
 *   CTransaction(hash=4a5e1e, ver=1, vin.size=1, vout.size=1, nLockTime=0)
 *     CTxIn(COutPoint(000000, -1), coinbase 04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73)
 *     CTxOut(nValue=50.00000000, scriptPubKey=0x5F1DF16B2B704C8A578D0B)
 *   vMerkleTree: 4a5e1e
 */
static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

    /**
     * Main network on which people trade goods and services.
     */
    class CMainParams : public CChainParams
    {
    public:
        explicit CMainParams(std::optional<int> blsct_proof_v2_height = std::nullopt)
        {
        m_chain_type = ChainType::MAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        // BIP34 (height-in-coinbase), BIP65 (CLTV), BIP66 (DERSIG), BIP68/112/113
        // (CSV) and BIP141/143/147 (segwit) are all active from genesis on
        // this network; there is no legacy chain history that predates them.
        consensus.BIP34Height = 1;
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.fBLSCT = true;
        consensus.fPoPSHardened = true;
        consensus.nPoPSKernelV2Height = 0; // active from genesis
        // Flag day: PoS blocks must commit to their proof's phi in the coinbase
        // from height 132300 (see Params::nPoSPhiCommitmentHeight), chosen to
        // land on approximately 2027-01-15. Derivation: anchored on the live
        // mainnet tip height 120265 at time 1798461971 (2026-12-28 12:46 UTC),
        // extrapolated over the ~18 day gap at the observed 128-130s/block PoS
        // spacing (~12000 blocks) -> 132300, which lands within 2027-01-15 UTC
        // anywhere in that range. Block spacing drifts, so treat the date as
        // approximate.
        consensus.nPoSPhiCommitmentHeight = 132300;
        consensus.nPePoSMinStakeAmount = 10000 * COIN;
        consensus.nBLSCTDefaultFee = BLSCT_DEFAULT_FEE;
        consensus.nStakedCommitmentLimit = 16;
        // Dormant until an activation height is buried here in a release. Do NOT
        // arm mainnet until wallet v2-output recovery is fixed and verified
        // (KeyMan::RecoverOutputs and the C API recovery surface honor the gate);
        // otherwise change/rewards above the gate become unrecoverable.
        //
        // -blsctproofv2height is honored on mainnet as a DEFER-ONLY escape hatch:
        // it can push activation LATER than the buried height (to stand down a
        // flag day without shipping a new binary) but can never pull it earlier
        // or arm a dormant chain, so an operator cannot unilaterally fork mainnet.
        // A value not strictly greater than the buried height is ignored;
        // CreateChainParams logs the ignored-on-mainnet warning (this kernel
        // params object does not log).
        {
            // Flag day: BLSCT range-proof v2 activates at height 42500, chosen
            // to land at approximately 2026-09-02 21:00 Berlin (19:00 UTC).
            // Derivation: anchored on the live mainnet tip height 39536 at time
            // 1787991072 (2026-08-27 15:31 UTC), extrapolated over the ~4.45 day
            // gap at the observed ~130s/block PoS spacing (~2964 blocks) ->
            // ~42500. Block spacing drifts, so treat the date as approximate
            // (~+/-25min). -blsctproofv2height may DEFER past this (stand down a
            // flag day without a new binary) but never pull it earlier.
            const int buried = 42500;
            consensus.nBLSCTProofV2Height =
                (blsct_proof_v2_height && *blsct_proof_v2_height > buried)
                    ? *blsct_proof_v2_height
                    : buried;
            consensus.nBLS24_509Height = std::numeric_limits<int>::max(); // placeholder: never active (BLS24-509 backend is test-only)
        }
        // PoW->PoS boundary. Block 1 mints the whole supply but its coinbase only
        // matures at tip height 101 (COINBASE_MATURITY). Each wallet's stakelocks
        // accumulate into a single staked commitment, so the PoS set-membership
        // proof (ring >= 2) requires commitments from at least two wallets. Leave
        // PoW headroom after maturity for the founder to fund a second wallet and
        // lock stakes from both before PoS begins at height 111.
        consensus.nLastPOWHeight = 110;
        // Mint the entire initial supply in the first block; subsequent
        // PoW blocks (heights 2..nLastPOWHeight) carry a 0 reward. PoS
        // blocks after nLastPOWHeight reward normally.
        consensus.fOnlyFirstPoWBlockHasReward = true;
        consensus.MinBIP9WarningHeight = 483840; // segwit activation height + miner confirmation window
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.nPosTargetTimespan = 60 * 60;
        consensus.nPosTargetSpacing = 2 * 60;
        consensus.nBLSCTBlockReward = 2 * COIN * (consensus.nPosTargetSpacing / 30);
        consensus.nBLSCTFirstBlockReward = 81743678 * COIN;
        consensus.nModifierInterval = 20 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.fPosNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
        consensus.nMinerConfirmationWindow = 2016;       // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Taproot (BIPs 340-342) is active from genesis on this network.
        // The deployment entry is still set (rather than left at the
        // BIP9Deployment defaults) so that:
        //  * the bit (2) does not collide with DEPLOYMENT_TESTDUMMY (28),
        //  * versionbits invariants such as nTimeout == NO_TIMEOUT and
        //    no-bit-reuse hold for this chain.
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        // Chainwork at mainnet height 120214 (see doc/release-process.md), from
        // getblockheader on two independent mainnet nodes that agreed.
        consensus.nMinimumChainWork = uint256S("0x000000000000000000000000000000000000000000000011ee9c7e639649367f");
        // Left unset so every block's PoS proof is checked during sync;
        // skipping it would save little, since range proofs and BLSCT
        // signatures are verified regardless.
        consensus.defaultAssumeValid = uint256{};

        // Finality checkpoints: populated per release. Any fork disagreeing
        // with these (height, hash) pairs is rejected regardless of
        // accumulated chain work. Closes the long-range-attack window.
        // Hashes from getblockhash on two independent mainnet nodes that agreed
        // at every height (release 0.3.0).
        consensus.finalityCheckpoints = {
            { 10000, uint256S("0x9a1abe99eb65ee7e07d03bbe179ec4e1914de7684d468c40ac3de828dce3e307")},
            { 20000, uint256S("0x0ba463eb47a8052ee03bd66dc302ea2f190bf645836d9e9efec268d5357274a9")},
            { 30000, uint256S("0xfa8af674a2b1c80f7175c677d30c146c5c951ad097ef2311e62db4126e3cc849")},
            { 40000, uint256S("0xf47a25dba83449f1f604857dc0f5128d074e7fe0ad484f009d58035a82a21659")},
            { 50000, uint256S("0x3972dbde74a768ac53283d0b5ee0215df79ad5803ced9f4fdc982db07b2a9ad0")},
            { 60000, uint256S("0x50b9d443a59429815260dcdba61153dc8426b0916f309548e5ac869038b14647")},
            { 70000, uint256S("0xca2cb282a74165e943df1d48091edd7375ff5703e72ac834dd4b3f79a65e0676")},
            { 80000, uint256S("0xf9b4f812397bdd31e303f7de45f29377c60c2f672be91ffd1efd67371475305e")},
            { 90000, uint256S("0x06ee50e62473913bf76e35530076dc03317edb778cbf08da3786876b85bd6b17")},
            {100000, uint256S("0x04a66c3e530eacb99767e840e31823f12d404a9f3f12c76dc537204ed5154cba")},
            {110000, uint256S("0x5d410dff3a934964c4a6909ddda7c77352556d449071cbc394c214a2d38e49b2")},
            {116000, uint256S("0xaa10edda9d226e52c1e537eb8e9ced306cb65b66e3835686996d8551d0be43b4")},
            // Pins the block carrying burn transaction
            // bc1a483cb121c78224b57244ebd876248135528e744cd175b000e65762edf8c8.
            {120214, uint256S("0x0b137300db2420127ff040b6bc6ce05b4be1a4d8bd40fe81a8651929529d067f")},
        };

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        pchMessageStart[0] = 0xbd;
        pchMessageStart[1] = 0x5f;
        pchMessageStart[2] = 0xc3;
        pchMessageStart[3] = 0x00;
        nDefaultPort = 48470;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 9;

        // Plain unspendable coinbase. The genesis coinbase is never connected
        // (validation.cpp ConnectBlock special-cases the genesis hash and skips
        // it), so no BLSCT output is needed. The scriptSig carries a hidden
        // message, kept here only in encoded form so it stays a puzzle to be
        // discovered by inspecting the genesis block. Block nVersion keeps the
        // BLSCT version bit.
        const std::vector<unsigned char> genesisMsg = ParseHex("507269766163792069732074686520706f77657220746f2073656c6563746976656c792072657665616c206f6e6573656c6620746f2074686520776f726c642e");
        const std::string pszTimestamp(genesisMsg.begin(), genesisMsg.end());
        const CScript genesisOutputScript = CScript() << OP_RETURN;
        genesis = CreateGenesisBlock(pszTimestamp.c_str(), genesisOutputScript, 1782910800, 0, 0x207fffff, 0x40000000UL, 0);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256S("0x0af3c23ae1ac4910693b7187ac61641d16d1cf49cba7acf8649d48e831d86b13"));
        assert(genesis.hashMerkleRoot == uint256S("0x96f8dfcc3c433012bc9d4b42e85fe543936609f87fce2cc9d5484383ee2f9aaf"));

        // Note that of those which support the service bits prefix, most only support a subset of
        // possible options.
        // This is fine at runtime as we'll fall back to using them as an addrfetch if they don't support the
        // service bits we want, but we should get them updated to support all service bits wanted by any
        // release ASAP to avoid it where possible.
        vSeeds.emplace_back("seed.nav.io.");

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 0);
        base58Prefixes[BLSCT_ADDRESS] = {73, 33};
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 5);
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 128);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};

        bech32_hrp = "bc";
        bech32_mod_hrp = "nav";
        bech32_mod_hrp_bls24 = "n24"; // reserved, see blsct/curve.h

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_main), std::end(chainparams_seed_main));

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        m_assumeutxo_data = {
            // TODO to be specified in a future patch.
        };

        chainTxData = ChainTxData{
            // Data from mainnet height 120314
            // (RPC: getchaintxstats 4096 7aee6e7f83fc8022a15efabf35f6c86cf4d02809bc7edbbb7d59f8cfabfe4b97).
            .nTime = 1798467728,
            .nTxCount = 122223,
            .dTxRate = 0.007840993695162522,
        };
        }
    };

    /**
     * Testnet (v3): public test network which is reset from time to time.
     */
    class CTestNetParams : public CChainParams
    {
    public:
        explicit CTestNetParams(std::optional<int> blsct_proof_v2_height = std::nullopt)
        {
        m_chain_type = ChainType::TESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        // BIP34 (height-in-coinbase), BIP65 (CLTV), BIP66 (DERSIG), BIP68/112/113
        // (CSV) and BIP141/143/147 (segwit) are all active from genesis on
        // this network; there is no legacy chain history that predates them.
        consensus.BIP34Height = 1;
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.fBLSCT = true;
        consensus.fPoPSHardened = true;
        consensus.nPoPSKernelV2Height = 22000; // migrate existing testnet chain to V2 kernel
        // Dormant: the activation height is scheduled separately, once stakers
        // have upgraded (see Params::nPoSPhiCommitmentHeight).
        consensus.nPoSPhiCommitmentHeight = std::numeric_limits<int>::max();
        consensus.nPePoSMinStakeAmount = 10000 * COIN;
        consensus.nBLSCTDefaultFee = BLSCT_DEFAULT_FEE;
        consensus.nStakedCommitmentLimit = 16;
        // BLSCT proof transcript v2 flag-day, locked in at the height testnet
        // actually crossed (block 70600, 2026-08-27). Buried/permanent so a
        // fresh testnet sync reproduces v1-below / v2-at-and-above by height.
        // Still overridable via -blsctproofv2height=N for regtest/local testing.
        consensus.nBLSCTProofV2Height = blsct_proof_v2_height.value_or(70600);
        consensus.nBLS24_509Height = std::numeric_limits<int>::max(); // placeholder: never active (BLS24-509 backend is test-only)
        consensus.nLastPOWHeight = 1000;
        consensus.MinBIP9WarningHeight = 836640; // segwit activation height + miner confirmation window
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 10 * 60;
        consensus.nPosTargetTimespan = 30 * 60;
        consensus.nPosTargetSpacing = 2 * 60;
        consensus.nBLSCTBlockReward = 2 * COIN * (consensus.nPosTargetSpacing / 30);
        consensus.nBLSCTFirstBlockReward = 75000000 * COIN;
        consensus.nModifierInterval = 10 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.fPosNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016;       // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = 1619222400;   // April 24th, 2021
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{};
        // Fresh testnet7: no historical chain to assume-valid yet. Bump to a
        // newer hash as testnet history accumulates.
        consensus.defaultAssumeValid = uint256{};

        pchMessageStart[0] = 0x24;
        pchMessageStart[1] = 0x67;
        pchMessageStart[2] = 0xd2;
        pchMessageStart[3] = 0xc1;
        nDefaultPort = 33670;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 3;

        genesis = CreateBLSCTGenesisBlock(1777481682, 0, 0x207fffff, 0x40000000UL, "ffffffffffffff7f0100000000000000015101a99ce23eabde4685106dfe66c9d5116c591a995d83f7c0ad0e551c1bae7b479b0475883553724c3cff9d8108f1f4c7ee06b3581950c813cdbb310dc80aa57f779c263b58f47760e7fc70ddc8cd923998519455d3ea983ec0309330fb7168180f9aa96f90180d17664842332b96ad3ee9944890f8d7bade481c073f47f95db8b987bac393a06ee380aafdbe18890e09c0c7ac255ac0699a19e1b5b0925eca8aad640e6d86274d624c186b8c4ff1d9b0fb80c9c4a0ce9363be86fb5667bc6eda74ab8cdd8a1b39269fda563b08f0e227b31f0eaf39cab020692a40225ce21694fc85f39305b0b77827b3cd24e8e5cf89782c8708998a9a211d76bc8e69489220c9548cb95a3d5f673fb0f647867ecb3f9e0528b2d9f3bcb04cfb7e0cd78278f20e5b8f82aef4c89cdd688944200ba4fa5481560d28f4e6fd6a7ec6721dc2878d9ba5e502701407edc9c70f3689b5c2ec8e1a06ab46037c03ae42a9c7b2027569e32d2aee2850a76214a98b74d0bfce59697c102984fa6f1adb3df5bd1e68c98b2afab586711aa5906f2f66dd8546fc12618fc034cb6370c96527dff837cd9c7cfc80a452b85ef0f9f432185c4f56b20439e085b9d51e8997290becaee8a7cfab02f6e04e593be4b38d7e911f46e73cce7abdfb10de60e1b49aa89856e8f377d2e80e428817651099e60da5e05ef10adfb6b31bdd60ade0204323f30713b61025ab5d980f93a9bae138036d33227116d7faa4b7919e134012c01b4ed46d934374a7641c129c9e3b13cfcd1da59947dcecf7bf7c6126ae743232d412918ce3d59290c097836517881d09fdbc2801eaf881c975a43609fcb71961c9ba0bc1446f65e230c9b9a67c2d780049afb7f32b124e9da5b70000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffae5bc62112e887afb5ece64a7853daee1d6e591ce1c3a57fa7374b63d6bcde6720b549447b76b80e230acb9d81548235ae6c6c44b740178a6263bd10a7912ebf1207409205690ef02ee46b7ca84446bbc884f593125402cadb2b623ba736f1218313907051f5af0c8fa648277afc39e3a34fd7285fb819157cd396746ccce3cce284601e77242ca95b9cb4f30acdd735b5c1a3d0269d1b7c05578ac345b804295cfb4428e29008667c5e3574d69968c7277cf65c3ae8d8283ff4cc6b10c1589935d2329e7159da6e0145d5c7ed277a97568c3b3f6b52de3ac9da14ac28bbe2ac44b99ce77ed713aa7534e1f82dfaf1a7f7bb20b70c1eb049e7268f21c5a3d550480e6cfe80f3f3a47d9865dbfac2be704d018d6b5453b7c39a14e4302b87e2ce711e438bd5d2acef5cb7f823e34378034d03e830f0b67f46ef350f2e420b00bb19df4075cf639fa4201c94f62312852261b4879078b711ab1961adec2f587964987232c232f64c69aabdcc972fa53ee6348070dd95485d87e83381c51bf3390342473c27308293d2abe5f43660e38e5dc0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb79550000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000012a05f2005820674b986160bb75605931023c4a8777136bec4ff116113184c7ed5802c796");
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256S("0x7a04d0211de9194390c69ea0ab0d67e3c18a00c5a0b4aae65a4b5cd919e5c3e6"));
        assert(genesis.hashMerkleRoot == uint256S("0x86054bea52edd87ef7366fd103a66f263557736fd006f1a1942dc50ca40c507f"));

        // No known testnet seed nodes: connect with -addnode, -seednode or -connect.
        vFixedSeeds.clear();
        vSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
        base58Prefixes[BLSCT_ADDRESS] = {73, 33};
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";
        bech32_mod_hrp = "tnv";
        bech32_mod_hrp_bls24 = "t24"; // reserved, see blsct/curve.h

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{
            // Data from blocks.nav.io at testnet7 height 16773
            // (block 4b6a9ec4a2eab464904a40bb6dfa426e67754f740871a2540c75a68e1dfd52d6).
            .nTime = 1780220481,
            .nTxCount = 17056,
            .dTxRate = 0.006227182060457886,
        };
        }
    };

    /**
     * Signet: a BLSCT test network whose blocks must also carry a signature
     * satisfying the network's challenge script (BIP325), so only the holders
     * of the challenge keys can produce blocks, proof-of-work or proof-of-stake.
     *
     * There is no public navio signet yet, so there is no default challenge:
     * without -signetchallenge the challenge is empty, which no block can
     * satisfy, and init refuses to start (see AppInitParameterInteraction).
     */
    class SigNetParams : public CChainParams
    {
    public:
        explicit SigNetParams(const SigNetOptions& options)
        {
            std::vector<uint8_t> bin;
            vSeeds.clear();

            if (options.challenge) {
                bin = *options.challenge;
                LogPrintf("Signet with challenge %s\n", HexStr(bin));
            }
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };

            if (options.seeds) {
                vSeeds = *options.seeds;
            }

            m_chain_type = ChainType::SIGNET;
            consensus.signet_blocks = true;
            consensus.signet_challenge.assign(bin.begin(), bin.end());
            consensus.BIP34Height = 1;
            consensus.BIP65Height = 1;
            consensus.BIP66Height = 1;
            consensus.CSVHeight = 1;
            consensus.SegwitHeight = 0;
            consensus.fBLSCT = true;
            consensus.fPoPSHardened = true;
            consensus.nPoPSKernelV2Height = 0; // active from genesis
            // Dormant: the activation height is scheduled separately, once
            // stakers have upgraded (see Params::nPoSPhiCommitmentHeight).
            consensus.nPoSPhiCommitmentHeight = std::numeric_limits<int>::max();
            consensus.nPePoSMinStakeAmount = 10000 * COIN;
            consensus.nBLSCTDefaultFee = BLSCT_DEFAULT_FEE;
            consensus.nStakedCommitmentLimit = 16;
            consensus.nBLSCTProofV2Height = 0; // active from genesis
            consensus.nBLS24_509Height = std::numeric_limits<int>::max(); // placeholder: never active (BLS24-509 backend is test-only)
            consensus.nLastPOWHeight = 1000;
            consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
            consensus.nPowTargetSpacing = 10 * 60;
            consensus.nPosTargetTimespan = 30 * 60;
            consensus.nPosTargetSpacing = 1 * 60;
            consensus.nBLSCTBlockReward = 2 * COIN * (consensus.nPosTargetSpacing / 30);
            consensus.nBLSCTFirstBlockReward = 75000000 * COIN;
            consensus.nModifierInterval = 10 * 60;
            // The challenge signature, not the hash rate, decides who can
            // extend the chain, so the proof-of-work phase runs at minimum
            // difficulty, as on testnet.
            consensus.fPowAllowMinDifficultyBlocks = true;
            consensus.fPowNoRetargeting = true;
            consensus.fPosNoRetargeting = false;
            consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
            consensus.nMinerConfirmationWindow = 2016;       // nPowTargetTimespan / nPowTargetSpacing
            consensus.MinBIP9WarningHeight = 0;
            consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

            // Activation of Taproot (BIPs 340-342)
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

            // message start is defined as the first 4 bytes of the sha256d of the block script
            HashWriter h{};
            h << consensus.signet_challenge;
            uint256 hash = h.GetHash();
            std::copy_n(hash.begin(), 4, pchMessageStart.begin());

            nDefaultPort = 48488;
            nPruneAfterHeight = 1000;

            // Plain unspendable coinbase, as on mainnet: ConnectBlock skips the
            // genesis block, so it needs no BLSCT output. Every signet shares
            // this genesis; the challenge tells them apart.
            genesis = CreateGenesisBlock("Navio signet", CScript() << OP_RETURN, 1794182400, 0, 0x207fffff, 0x40000000UL, 0);
            consensus.hashGenesisBlock = genesis.GetHash();
            assert(consensus.hashGenesisBlock == uint256S("0x15feb2bf6b105720fe5f4727ba5dd8d89ec2a7604cc310e0d7bc658c50bb09ea"));
            assert(genesis.hashMerkleRoot == uint256S("0x6be273f8c5669a11e1e24e99b02a8fb33b56113bc8d80ec0634941619b8d887e"));

            vFixedSeeds.clear();

            base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
            base58Prefixes[BLSCT_ADDRESS] = {73, 33};
            base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
            base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
            base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
            base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

            bech32_hrp = "tb";
            bech32_mod_hrp = "snv";
            bech32_mod_hrp_bls24 = "s24"; // reserved, see blsct/curve.h

            fDefaultConsistencyChecks = false;
            m_is_mockable_chain = false;
        }
    };

    /**
     * Regression test: intended for private networks only. Has minimal difficulty to ensure that
     * blocks can be found instantly.
     */
    class CRegTestParams : public CChainParams
    {
    public:
        explicit CRegTestParams(const RegTestOptions& opts)
        {
            m_chain_type = ChainType::REGTEST;
            consensus.signet_blocks = false;
            consensus.signet_challenge.clear();            consensus.BIP34Height = 1; // Always active unless overridden
            consensus.BIP65Height = 1;  // Always active unless overridden
            consensus.BIP66Height = 1;  // Always active unless overridden
            consensus.CSVHeight = 1;    // Always active unless overridden
            consensus.SegwitHeight = 0; // Always active unless overridden
            consensus.fBLSCT = false;
            consensus.fPoPSHardened = true;
            consensus.nPoPSKernelV2Height = 0; // active from genesis
            // Inert here: the rule only applies with fBLSCT, which is false on
            // regtest. blsctregtest is where it is exercised.
            consensus.nPoSPhiCommitmentHeight = std::numeric_limits<int>::max();
            consensus.nPePoSMinStakeAmount = 10000 * COIN;
            consensus.nBLSCTDefaultFee = BLSCT_DEFAULT_FEE;
            consensus.nStakedCommitmentLimit = 16;
            // Dormant until an activation height is chosen; see Params::nBLSCTProofV2Height.
            consensus.nBLSCTProofV2Height = std::numeric_limits<int>::max();
            consensus.nBLS24_509Height = std::numeric_limits<int>::max(); // placeholder: never active (BLS24-509 backend is test-only)
            consensus.nLastPOWHeight = 1000;
            consensus.MinBIP9WarningHeight = 0;
            consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
            consensus.nPowTargetSpacing = 10 * 60;
            consensus.nPosTargetTimespan = 30 * 60;
            consensus.nPosTargetSpacing = 1 * 60;
            consensus.nBLSCTBlockReward = 2 * COIN * (consensus.nPosTargetSpacing / 30);
            consensus.nBLSCTFirstBlockReward = 75000000 * COIN;
            consensus.nModifierInterval = 10 * 60;
            consensus.fPowAllowMinDifficultyBlocks = true;
            consensus.fPowNoRetargeting = true;
            consensus.fPosNoRetargeting = true;
            consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
            consensus.nMinerConfirmationWindow = 144;       // Faster than normal for regtest (144 instead of 2016)

            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};

            pchMessageStart[0] = 0xfd;
            pchMessageStart[1] = 0xbf;
            pchMessageStart[2] = 0x9f;
            pchMessageStart[3] = 0xfb;
            nDefaultPort = 18444;
            nPruneAfterHeight = opts.fastprune ? 100 : 1000;
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;

            for (const auto& [dep, height] : opts.activation_heights) {
                switch (dep) {
                case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
                    consensus.SegwitHeight = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                    consensus.BIP34Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                    consensus.BIP66Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                    consensus.BIP65Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                    consensus.CSVHeight = int{height};
                    break;
                }
            }

            for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
                consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
                consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
                consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
            }

            genesis = CreateGenesisBlock(1296688602, 2, 0x207fffff, 1, 50 * COIN);
            consensus.hashGenesisBlock = genesis.GetHash();
            assert(consensus.hashGenesisBlock == uint256S("0x7e58358d65d178e9d32e16e5f2d63baeda88b4864cac0130ab69ca03890659ef"));
            assert(genesis.hashMerkleRoot == uint256S("0x923b312af9f8bafa4c0e3269ee492bf09b66ced16c19bfbc9e536fc11455a1b3"));

            vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
            vSeeds.clear();
            vSeeds.emplace_back("dummySeed.invalid.");

            fDefaultConsistencyChecks = true;
            m_is_mockable_chain = true;

            m_assumeutxo_data = {
                {// For use by test/validation_tests.cpp and test/validation_chainstatemanager_tests.cpp
                 // NOTE: hash_serialized needs to be updated after changing ComputeUTXOStats to process
                 // outputs individually (instead of grouped by transaction). Run validation tests to see
                 // the calculated hash in the log output, then update this value.
                 .height = 110,
                 .hash_serialized = AssumeutxoHash{uint256S("0xaacfd0c445daf8d9a63b6b454ada659b1bdba795ecbdde50fb92980777368eb4")},
                 .nChainTx = 111,
                 .blockhash = uint256S("0x456ba39cbc124e3fa6102eb140c1a2fcf602a973cc95f37bb1720e9be19b1d1e")},
                {// For use by test/functional/feature_assumeutxo.py and wallet_assumeutxo.py
                 // NOTE: hash_serialized needs to be updated after changing ComputeUTXOStats to process
                 // outputs individually (instead of grouped by transaction). Run validation tests to see
                 // the calculated hash in the log output, then update this value.
                 .height = 299,
                 .hash_serialized = AssumeutxoHash{uint256S("0x20b7eed57e7ba73098bf3519c1b69325e4c8d2ed41799d5bd82ce967053e2ffc")},
                 .nChainTx = 300,
                 .blockhash = uint256S("0x4f4f5d994e217881b22d34ff39d53ac7329ef7d6a9ca05b3c27cbfb3e08f5761")},
            };

            chainTxData = ChainTxData{
                0,
                0,
                0};

            base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
            base58Prefixes[BLSCT_ADDRESS] = {73, 33};
            base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
            base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
            base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
            base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

            bech32_hrp = "bcrt";
            bech32_mod_hrp = "rnv";
            bech32_mod_hrp_bls24 = "r24"; // reserved, see blsct/curve.h
        }
    };

    /**
     * Regression test: intended for private networks only. Has minimal difficulty to ensure that
     * blocks can be found instantly.
     */
    class CBLSCTRegTestParams : public CChainParams
    {
    public:
        explicit CBLSCTRegTestParams(const BLSCTRegTestOptions& opts)
        {
            m_chain_type = ChainType::BLSCTREGTEST;
            consensus.signet_blocks = false;
            consensus.signet_challenge.clear();            consensus.BIP34Height = 1; // Always active unless overridden
            consensus.BIP65Height = 1;  // Always active unless overridden
            consensus.BIP66Height = 1;  // Always active unless overridden
            consensus.CSVHeight = 1;    // Always active unless overridden
            consensus.SegwitHeight = 0; // Always active unless overridden
            consensus.fBLSCT = true;
            consensus.fPoPSHardened = true;
            consensus.nPoPSKernelV2Height = 0; // active from genesis
            // Active from genesis so every staked block in the functional
            // suite carries the commitment; -posphicommitheight=N moves it so
            // a test can cross the activation mid-chain.
            consensus.nPoSPhiCommitmentHeight = opts.pos_phi_commitment_height.value_or(0);
            consensus.nPePoSMinStakeAmount = 100 * COIN;
            consensus.nBLSCTDefaultFee = BLSCT_DEFAULT_FEE;
            consensus.nStakedCommitmentLimit = 16;
            // Active from genesis on blsctregtest so the whole functional suite
            // exercises the v2 transcript by default (any wallet/tx path that is
            // not gate-aware fails its test immediately). Overridable via
            // -blsctproofv2height=N so the dedicated boundary test can still put
            // the activation mid-chain and exercise the v1->v2 cutover.
            consensus.nBLSCTProofV2Height = opts.blsct_proof_v2_height.value_or(0);
            consensus.nBLS24_509Height = std::numeric_limits<int>::max(); // placeholder: never active (BLS24-509 backend is test-only)
            consensus.nLastPOWHeight = opts.last_pow_height.value_or(25000);
            consensus.MinBIP9WarningHeight = 0;
            consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
            consensus.nPowTargetSpacing = 10 * 60;
            consensus.nPosTargetTimespan = 30 * 60;
            consensus.nPosTargetSpacing = 1 * 60;
            consensus.nBLSCTBlockReward = 2 * COIN * (consensus.nPosTargetSpacing / 30);
            consensus.nBLSCTFirstBlockReward = 75000000 * COIN;
            consensus.nModifierInterval = 10 * 60;
            consensus.fPowAllowMinDifficultyBlocks = true;
            consensus.fPowNoRetargeting = true;
            consensus.fPosNoRetargeting = false;
            consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
            consensus.nMinerConfirmationWindow = 144;       // Faster than normal for regtest (144 instead of 2016)

            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
            consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};

            pchMessageStart[0] = 0xfd;
            pchMessageStart[1] = 0xbf;
            pchMessageStart[2] = 0x9f;
            pchMessageStart[3] = 0xfb;
            nDefaultPort = 18444;
            nPruneAfterHeight = opts.fastprune ? 100 : 1000;
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;

            for (const auto& [dep, height] : opts.activation_heights) {
                switch (dep) {
                case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
                    consensus.SegwitHeight = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                    consensus.BIP34Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                    consensus.BIP66Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                    consensus.BIP65Height = int{height};
                    break;
                case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                    consensus.CSVHeight = int{height};
                    break;
                }
            }

            for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
                consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
                consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
                consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
            }

            genesis = CreateBLSCTGenesisBlock(1296688602, 2, 0x207fffff, 0x40000000UL, "ffffffffffffff7f0100000000000000015101a99ce23eabde4685106dfe66c9d5116c591a995d83f7c0ad0e551c1bae7b479b0475883553724c3cff9d8108f1f4c7ee06b3581950c813cdbb310dc80aa57f779c263b58f47760e7fc70ddc8cd923998519455d3ea983ec0309330fb7168180f9aa96f90180d17664842332b96ad3ee9944890f8d7bade481c073f47f95db8b987bac393a06ee380aafdbe18890e09c0c7ac255ac0699a19e1b5b0925eca8aad640e6d86274d624c186b8c4ff1d9b0fb80c9c4a0ce9363be86fb5667bc6eda74ab8cdd8a1b39269fda563b08f0e227b31f0eaf39cab020692a40225ce21694fc85f39305b0b77827b3cd24e8e5cf89782c8708998a9a211d76bc8e69489220c9548cb95a3d5f673fb0f647867ecb3f9e0528b2d9f3bcb04cfb7e0cd78278f20e5b8f82aef4c89cdd688944200ba4fa5481560d28f4e6fd6a7ec6721dc2878d9ba5e502701407edc9c70f3689b5c2ec8e1a06ab46037c03ae42a9c7b2027569e32d2aee2850a76214a98b74d0bfce59697c102984fa6f1adb3df5bd1e68c98b2afab586711aa5906f2f66dd8546fc12618fc034cb6370c96527dff837cd9c7cfc80a452b85ef0f9f432185c4f56b20439e085b9d51e8997290becaee8a7cfab02f6e04e593be4b38d7e911f46e73cce7abdfb10de60e1b49aa89856e8f377d2e80e428817651099e60da5e05ef10adfb6b31bdd60ade0204323f30713b61025ab5d980f93a9bae138036d33227116d7faa4b7919e134012c01b4ed46d934374a7641c129c9e3b13cfcd1da59947dcecf7bf7c6126ae743232d412918ce3d59290c097836517881d09fdbc2801eaf881c975a43609fcb71961c9ba0bc1446f65e230c9b9a67c2d780049afb7f32b124e9da5b70000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffae5bc62112e887afb5ece64a7853daee1d6e591ce1c3a57fa7374b63d6bcde6720b549447b76b80e230acb9d81548235ae6c6c44b740178a6263bd10a7912ebf1207409205690ef02ee46b7ca84446bbc884f593125402cadb2b623ba736f1218313907051f5af0c8fa648277afc39e3a34fd7285fb819157cd396746ccce3cce284601e77242ca95b9cb4f30acdd735b5c1a3d0269d1b7c05578ac345b804295cfb4428e29008667c5e3574d69968c7277cf65c3ae8d8283ff4cc6b10c1589935d2329e7159da6e0145d5c7ed277a97568c3b3f6b52de3ac9da14ac28bbe2ac44b99ce77ed713aa7534e1f82dfaf1a7f7bb20b70c1eb049e7268f21c5a3d550480e6cfe80f3f3a47d9865dbfac2be704d018d6b5453b7c39a14e4302b87e2ce711e438bd5d2acef5cb7f823e34378034d03e830f0b67f46ef350f2e420b00bb19df4075cf639fa4201c94f62312852261b4879078b711ab1961adec2f587964987232c232f64c69aabdcc972fa53ee6348070dd95485d87e83381c51bf3390342473c27308293d2abe5f43660e38e5dc0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb79550000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000012a05f2005820674b986160bb75605931023c4a8777136bec4ff116113184c7ed5802c796");
            consensus.hashGenesisBlock = genesis.GetHash();

            vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
            vSeeds.clear();
            vSeeds.emplace_back("dummySeed.invalid.");

            fDefaultConsistencyChecks = true;
            m_is_mockable_chain = true;

            chainTxData = ChainTxData{
                0,
                0,
                0};

            base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
            base58Prefixes[BLSCT_ADDRESS] = {73, 33};
            base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
            base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
            base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
            base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

            bech32_hrp = "bcrt";
            bech32_mod_hrp = "rnv";
            bech32_mod_hrp_bls24 = "r24"; // reserved, see blsct/curve.h
        }
    };

    std::unique_ptr<const CChainParams> CChainParams::SigNet(const SigNetOptions& options)
    {
        return std::make_unique<const SigNetParams>(options);
    }

    std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
    {
        return std::make_unique<const CRegTestParams>(options);
    }

    std::unique_ptr<const CChainParams> CChainParams::BLSCTRegTest(const BLSCTRegTestOptions& options)
    {
        return std::make_unique<const CBLSCTRegTestParams>(options);
    }

    std::unique_ptr<const CChainParams> CChainParams::Main(std::optional<int> blsct_proof_v2_height)
    {
        return std::make_unique<const CMainParams>(blsct_proof_v2_height);
    }

    std::unique_ptr<const CChainParams> CChainParams::TestNet(std::optional<int> blsct_proof_v2_height)
    {
        return std::make_unique<const CTestNetParams>(blsct_proof_v2_height);
    }
