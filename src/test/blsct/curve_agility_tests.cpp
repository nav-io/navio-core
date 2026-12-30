// Copyright (c) 2026 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Curve agility: traits, width-generic hash-to-scalar and the reserved
// (rejected-today) curve tags. Byte identity of the BLS12-381 paths is pinned
// separately by curve_fixture_tests.cpp.

#define BOOST_UNIT_TEST

#include <blsct/arith/blst/blst.h>
#include <blsct/arith/hash_to_scalar.h>
#include <blsct/bech32_mod.h>
#include <blsct/curve.h>
#include <blsct/double_public_key.h>
#include <blsct/key_io.h>
#include <blsct/pos/proof.h>
#include <blsct/private_key.h>
#include <blsct/public_key.h>
#include <blsct/signature.h>
#include <blsct/wallet/hdchain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <string>

using blsct::CurveId;

BOOST_FIXTURE_TEST_SUITE(curve_agility_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(curve_traits_sizes)
{
    using B12 = blsct::CurveTraits<CurveId::BLS12_381>;
    using B24 = blsct::CurveTraits<CurveId::BLS24_509>;

    BOOST_CHECK_EQUAL(B12::G1_SIZE, 48U);
    BOOST_CHECK_EQUAL(B12::G2_SIZE, 96U);
    BOOST_CHECK_EQUAL(B12::FR_SIZE, 32U);
    BOOST_CHECK_EQUAL(B12::FP_SIZE, 48U);
    BOOST_CHECK_EQUAL(B12::HASH_TO_SCALAR_BYTES, 32U);
    BOOST_CHECK_EQUAL(B12::DOUBLE_PUBKEY_DATA_ENC_SIZE, 154U);
    BOOST_CHECK_EQUAL(B12::KEYGEN_HKDF_L, 48U);

    BOOST_CHECK_EQUAL(B24::G1_SIZE, 64U);
    BOOST_CHECK_EQUAL(B24::G2_SIZE, 256U);
    BOOST_CHECK_EQUAL(B24::FR_SIZE, 52U);
    BOOST_CHECK_EQUAL(B24::FP_SIZE, 64U);
    BOOST_CHECK_EQUAL(B24::HASH_TO_SCALAR_BYTES, 64U);
    BOOST_CHECK_EQUAL(B24::DOUBLE_PUBKEY_DATA_ENC_SIZE, 205U);
    BOOST_CHECK_EQUAL(B24::KEYGEN_HKDF_L, 77U);

    // No tag or salt may be shared between curves.
    BOOST_CHECK(B12::HASH_TO_G1_DST != B24::HASH_TO_G1_DST);
    BOOST_CHECK(B12::SIG_G2_DST != B24::SIG_G2_DST);
    BOOST_CHECK(B12::GENERATOR_SALT != B24::GENERATOR_SALT);

    // The live types read the BLS12-381 traits.
    BOOST_CHECK_EQUAL(BlstG1Point::SERIALIZATION_SIZE, int(B12::G1_SIZE));
    BOOST_CHECK_EQUAL(BlstScalar::SERIALIZATION_SIZE, int(B12::FR_SIZE));
    BOOST_CHECK_EQUAL(blsct::Signature::SERIALIZATION_SIZE, int(B12::G2_SIZE));
    BOOST_CHECK_EQUAL(blsct::PublicKey::SIZE, B12::G1_SIZE);
    BOOST_CHECK_EQUAL(blsct::PrivateKey::SIZE, B12::FR_SIZE);
    BOOST_CHECK_EQUAL(blsct::DoublePublicKey::SIZE, B12::DOUBLE_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(bech32_mod::DOUBLE_PUBKEY_DATA_ENC_SIZE, B12::DOUBLE_PUBKEY_DATA_ENC_SIZE);
    BOOST_CHECK_EQUAL((std::string{blsct::BLS_SIG_G2_DST, blsct::BLS_SIG_G2_DST_LEN}), std::string{B12::SIG_G2_DST});
    BOOST_CHECK_EQUAL(std::string{BlstG1Point::HASH_TO_G1_DST}, std::string{B12::HASH_TO_G1_DST});
    BOOST_CHECK(Blst::CURVE == CurveId::BLS12_381);

    // Serialized sizes really are the traits sizes.
    const blsct::PrivateKey sk{BlstScalar{int64_t{7}}};
    BOOST_CHECK_EQUAL(sk.GetPublicKey().GetVch().size(), B12::G1_SIZE);
    BOOST_CHECK_EQUAL(sk.Sign(uint256::ONE).GetVch().size(), B12::G2_SIZE);
    BOOST_CHECK_EQUAL(BlstScalar{int64_t{7}}.GetVch().size(), B12::FR_SIZE);
}

BOOST_AUTO_TEST_CASE(curve_id_registry)
{
    BOOST_CHECK(blsct::IsCurveSupported(CurveId::BLS12_381));
    BOOST_CHECK(!blsct::IsCurveSupported(CurveId::BLS24_509));
    BOOST_CHECK(blsct::DEFAULT_CURVE == CurveId::BLS12_381);
    BOOST_CHECK(blsct::CurveIdFromByte(0) == CurveId::BLS12_381);
    BOOST_CHECK(blsct::CurveIdFromByte(1) == CurveId::BLS24_509);
    BOOST_CHECK(!blsct::CurveIdFromByte(2));
    BOOST_CHECK(!blsct::CurveIdFromByte(0xff));
    BOOST_CHECK_EQUAL(std::string{blsct::CurveName(CurveId::BLS24_509)}, "BLS24-509");
    BOOST_CHECK_EQUAL(blsct::GetCurveInfo(CurveId::BLS24_509).g2_size, 256U);
}

// For the 32-byte width HashToScalar is the historical Scalar(uint256);
// FromUniformBytes on 32 bytes equals it too, and wide inputs reduce mod r.
BOOST_AUTO_TEST_CASE(hash_to_scalar_width)
{
    for (uint64_t i = 0; i < 16; ++i) {
        HashWriter a{}, b{};
        a << i;
        b << i;
        const uint256 d{b.GetHash()};
        BOOST_CHECK(blsct::HashToScalar<BlstScalar>(a) == BlstScalar(d));
        BOOST_CHECK(BlstScalar::FromUniformBytes(Span<const uint8_t>{d.data(), d.size()}) == BlstScalar(d));
    }
    // 2^256 - 1 is >= r; both paths reduce it the same way.
    uint256 ff;
    for (auto& c : ff) c = 0xff;
    BOOST_CHECK(blsct::HashToScalar<BlstScalar>(ff) == BlstScalar(ff));

    // Wide reduction: x * 2^256 + y == x * (2^256 mod r) + y (mod r).
    const uint256 x{uint64_t{12345}}, y{uint64_t{678}};
    std::vector<uint8_t> wide(x.begin(), x.end());
    wide.insert(wide.end(), y.begin(), y.end());
    BlstScalar two256{int64_t{1}};
    two256 = two256 << 256;
    const BlstScalar expect = BlstScalar(x) * two256 + BlstScalar(y);
    BOOST_CHECK(BlstScalar::FromUniformBytes(Span<const uint8_t>{wide.data(), wide.size()}) == expect);

    // The expansion used by a wide backend is deterministic, keeps the digest
    // as its first block and has the requested length.
    const auto e64 = blsct::ExpandDigest(x, 64);
    const auto e68 = blsct::ExpandDigest(x, 68);
    BOOST_CHECK_EQUAL(e64.size(), 64U);
    BOOST_CHECK_EQUAL(e68.size(), 68U);
    BOOST_CHECK(std::equal(x.begin(), x.end(), e64.begin()));
    BOOST_CHECK(std::equal(e64.begin(), e64.end(), e68.begin()));
    BOOST_CHECK(blsct::ExpandDigest(x, 64) == e64);
}

namespace {
// A width-64 stand-in Scalar to exercise the wide branch of HashToScalar
// without a second curve backend.
struct WideScalar {
    static constexpr size_t HASH_TO_SCALAR_BYTES = 64;
    explicit WideScalar(const uint256&) { BOOST_FAIL("narrow path taken"); }
    static WideScalar FromUniformBytes(Span<const uint8_t> be)
    {
        WideScalar s{0};
        s.bytes.assign(be.begin(), be.end());
        return s;
    }
    explicit WideScalar(int) {}
    std::vector<uint8_t> bytes;
};
} // namespace

BOOST_AUTO_TEST_CASE(hash_to_scalar_wide_branch)
{
    HashWriter hw{};
    hw << std::string{"wide"};
    HashWriter copy{hw};
    const uint256 d{copy.GetHash()};
    const WideScalar s = blsct::HashToScalar<WideScalar>(hw);
    BOOST_CHECK(s.bytes == blsct::ExpandDigest(d, 64));
}

// Reserved transaction curve tag: extended-serialization flag 0x80. It was
// already a deserialization failure ("Unknown transaction optional data");
// it now fails with the distinct reason. A tx without it is unaffected.
BOOST_AUTO_TEST_CASE(tx_curve_flag_rejected)
{
    BOOST_CHECK_EQUAL(TX_SER_FLAG_BLSCT_CURVE, 0x80);
    CMutableTransaction mtx;
    mtx.nVersion = CTransaction::CURRENT_VERSION | CTransaction::BLSCT_MARKER;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE)});
    mtx.vout.emplace_back(0, CScript{} << OP_TRUE);

    DataStream plain;
    plain << TX_WITH_WITNESS(mtx);

    for (const uint8_t flags : {uint8_t{0x80}, uint8_t{0x81}, uint8_t{0x82}, uint8_t{0xff}}) {
        // nVersion || 0x00 (dummy vin) || flags || curve id || vin || vout ...
        DataStream tagged;
        tagged << mtx.nVersion << uint8_t{0x00} << flags << uint8_t(CurveId::BLS24_509);
        tagged.write(Span{plain}.subspan(4));
        CMutableTransaction out;
        try {
            tagged >> TX_WITH_WITNESS(out);
            BOOST_ERROR("tagged transaction deserialized");
        } catch (const std::ios_base::failure& e) {
            BOOST_CHECK_MESSAGE(std::string{e.what()}.find(blsct::REJECT_BAD_CURVE_VERSION) != std::string::npos, e.what());
        }
    }

    // Other unknown flags keep the historical reason.
    for (const uint8_t flags : {uint8_t{0x02}, uint8_t{0x04}, uint8_t{0x7e}}) {
        DataStream other;
        other << mtx.nVersion << uint8_t{0x00} << flags;
        other.write(Span{plain}.subspan(4));
        CMutableTransaction out;
        try {
            other >> TX_WITH_WITNESS(out);
            BOOST_ERROR("unknown flag deserialized");
        } catch (const std::ios_base::failure& e) {
            BOOST_CHECK_MESSAGE(std::string{e.what()}.find("Unknown transaction optional data") != std::string::npos, e.what());
        }
    }

    // The untagged form round-trips.
    CMutableTransaction back;
    plain >> TX_WITH_WITNESS(back);
    BOOST_CHECK(CTransaction{back}.GetHash() == CTransaction{mtx}.GetHash());
}

// The PoS proof is parsed before the block's transactions, so its curve
// cannot come from a transaction tag. Its first field is the set-membership
// phi (a compressed G1 point); a first byte with the compression bit clear
// is not a compressed point and has always failed to deserialize. That byte
// is the reserved escape for a curve-tagged PoS proof at fork time; pin that
// a proof carrying it stays rejected.
BOOST_AUTO_TEST_CASE(pos_proof_curve_escape_rejected)
{
    DataStream plain{};
    plain << blsct::ProofOfStake{};
    {
        // Sanity: the untagged proof deserializes.
        DataStream ss{plain};
        blsct::ProofOfStake proof;
        BOOST_REQUIRE_NO_THROW(ss >> proof);
    }
    for (const uint8_t first : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x7f}}) {
        DataStream ss{};
        ss << first << uint8_t(CurveId::BLS24_509);
        ss.write(MakeByteSpan(plain));
        blsct::ProofOfStake proof;
        BOOST_CHECK_THROW(ss >> proof, std::ios_base::failure);
    }
}

// Addresses: the reserved BLS24-509 HRP decodes to its curve and is refused
// as a destination with a distinct error; BLS12-381 addresses are unchanged.
BOOST_AUTO_TEST_CASE(address_curve_hrp)
{
    const auto& params = Params();
    BOOST_CHECK_EQUAL(params.Bech32ModHRP(CurveId::BLS12_381), params.Bech32ModHRP());
    BOOST_CHECK(params.Bech32ModHRP(CurveId::BLS24_509) != params.Bech32ModHRP());
    BOOST_CHECK_EQUAL(params.Bech32ModHRP(CurveId::BLS24_509).size(), params.Bech32ModHRP().size());

    const blsct::PrivateKey vk{BlstScalar{int64_t{3}}}, sk{BlstScalar{int64_t{4}}};
    const blsct::DoublePublicKey dpk{vk.GetPublicKey(), sk.GetPublicKey()};
    const std::string addr = EncodeDoublePublicKey(params, bech32_mod::Encoding::BECH32M, dpk);
    BOOST_CHECK(blsct::DecodeAddressCurve(params.Bech32ModHRP(), params.Bech32ModHRP(CurveId::BLS24_509), addr) == CurveId::BLS12_381);
    std::string err;
    BOOST_CHECK(IsValidDestination(DecodeDestination(addr, err)));

    // A well-formed BLS24-509 address: 2 x 64 bytes under the reserved HRP.
    std::vector<uint8_t> payload(blsct::CurveTraits<CurveId::BLS24_509>::DOUBLE_PUBKEY_SIZE, 0x5a);
    const std::string addr24 = blsct::EncodeDoublePublicKeyBytes(params.Bech32ModHRP(CurveId::BLS24_509), bech32_mod::Encoding::BECH32M, payload);
    BOOST_CHECK_EQUAL(addr24.size(), 3U + 1 + 205 + 8);
    BOOST_CHECK(blsct::DecodeAddressCurve(params.Bech32ModHRP(), params.Bech32ModHRP(CurveId::BLS24_509), addr24) == CurveId::BLS24_509);
    BOOST_CHECK(!blsct::DecodeDoublePublicKey(params.Bech32ModHRP(), addr24));
    err.clear();
    BOOST_CHECK(!IsValidDestination(DecodeDestination(addr24, err)));
    BOOST_CHECK_MESSAGE(err.find(blsct::REJECT_BAD_CURVE_VERSION) != std::string::npos, err);
    BOOST_CHECK(!IsValidDestinationString(addr24, params));

    // A BLS12-381-sized payload under the BLS24 HRP, or a BLS24-sized payload
    // under the BLS12-381 HRP, is not an address on either curve.
    const std::string wrong_len = blsct::EncodeDoublePublicKeyBytes(params.Bech32ModHRP(CurveId::BLS24_509), bech32_mod::Encoding::BECH32M, dpk.GetVch());
    BOOST_CHECK(!blsct::DecodeAddressCurve(params.Bech32ModHRP(), params.Bech32ModHRP(CurveId::BLS24_509), wrong_len));
    const std::string wrong_len2 = blsct::EncodeDoublePublicKeyBytes(params.Bech32ModHRP(), bech32_mod::Encoding::BECH32M, payload);
    BOOST_CHECK(!blsct::DecodeAddressCurve(params.Bech32ModHRP(), params.Bech32ModHRP(CurveId::BLS24_509), wrong_len2));
    BOOST_CHECK(!blsct::DecodeDoublePublicKey(params.Bech32ModHRP(), wrong_len2));
}

// Wallet HD chain: records without a curve tag (every wallet so far) load as
// BLS12-381 and re-serialize to the same bytes; a tagged record round-trips;
// an unknown tag fails to deserialize.
BOOST_AUTO_TEST_CASE(wallet_hdchain_curve_tag)
{
    blsct::HDChain chain;
    chain.seed_id = CKeyID{uint160{ParseHex("0101010101010101010101010101010101010101")}};
    chain.nSubAddressCounter[0] = 2;
    BOOST_CHECK(chain.curve == CurveId::BLS12_381);
    BOOST_CHECK_EQUAL(chain.nVersion, blsct::HDChain::VERSION_HD_BASE);

    DataStream v1;
    v1 << chain;
    blsct::HDChain loaded;
    DataStream v1copy{v1};
    v1copy >> loaded;
    BOOST_CHECK(loaded.curve == CurveId::BLS12_381);
    BOOST_CHECK(loaded == chain);
    DataStream again;
    again << loaded;
    BOOST_CHECK_EQUAL(HexStr(again), HexStr(v1));

    blsct::HDChain tagged = chain;
    tagged.nVersion = blsct::HDChain::VERSION_HD_CURVE_TAG;
    tagged.curve = CurveId::BLS24_509;
    DataStream v2;
    v2 << tagged;
    BOOST_CHECK_EQUAL(v2.size(), v1.size() + 1);
    blsct::HDChain loaded2;
    v2 >> loaded2;
    BOOST_CHECK(loaded2.curve == CurveId::BLS24_509);
    BOOST_CHECK(!blsct::IsCurveSupported(loaded2.curve));

    DataStream bad;
    bad << int{blsct::HDChain::VERSION_HD_CURVE_TAG} << uint8_t{0x7f};
    blsct::HDChain loaded3;
    BOOST_CHECK_THROW(bad >> loaded3, std::ios_base::failure);
}

// The BLS24-509 activation placeholder is inert on every chain.
BOOST_AUTO_TEST_CASE(bls24_deployment_inert)
{
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST, ChainType::BLSCTREGTEST}) {
        const auto params = CreateChainParams(*m_node.args, chain);
        const auto& consensus = params->GetConsensus();
        BOOST_CHECK_EQUAL(consensus.nBLS24_509Height, std::numeric_limits<int>::max());
        for (const int h : {0, 1, 1000000, std::numeric_limits<int>::max() - 1}) {
            BOOST_CHECK(consensus.BLSCTCurveAtHeight(h) == CurveId::BLS12_381);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
