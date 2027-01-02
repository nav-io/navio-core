// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A posProof that does not decode throws blsct::ProofOfStakeDecodeError,
// except for its element counts, which throw ElementCountError. No failure
// outside the proof throws the former. Net processing penalizes on that type,
// see test/functional/blsct_pos_block_relay.py.

#include <blockencodings.h>
#include <blsct/arith/blst/blst_init.h>
#include <blsct/pos/proof.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <span>
#include <string>
#include <vector>

namespace {
struct PosProofDecodeSetup : public BasicTestingSetup {
    volatile BlstInit for_side_effect_only;
    PosProofDecodeSetup() : BasicTestingSetup(ChainType::BLSCTREGTEST) {}
};

Points RandomPoints(size_t n)
{
    Points ret;
    for (size_t i = 0; i < n; ++i) ret.Add(Point::Rand());
    return ret;
}

//! Well-formed, but not a proof of anything: decoding does not verify.
blsct::ProofOfStake RandomProof()
{
    blsct::ProofOfStake proof;
    auto& sm = proof.setMemProof;
    for (Point* point : {&sm.phi, &sm.A1, &sm.A2, &sm.S1, &sm.S2, &sm.S3, &sm.T1, &sm.T2}) {
        *point = Point::Rand();
    }
    for (Scalar* scalar : {&sm.tau_x, &sm.mu, &sm.z_alpha, &sm.z_tau, &sm.z_beta, &sm.t, &sm.a, &sm.b, &sm.omega}) {
        *scalar = Scalar::Rand();
    }
    sm.Ls = RandomPoints(3);
    sm.Rs = RandomPoints(3);

    auto& rp = proof.rangeProof;
    for (Point* point : {&rp.A, &rp.A_wip, &rp.B}) {
        *point = Point::Rand();
    }
    for (Scalar* scalar : {&rp.r_prime, &rp.s_prime, &rp.delta_prime, &rp.alpha_hat, &rp.tau_x}) {
        *scalar = Scalar::Rand();
    }
    rp.Ls = RandomPoints(6);
    rp.Rs = RandomPoints(6);
    return proof;
}

std::vector<std::byte> Encode(const blsct::ProofOfStake& proof)
{
    DataStream stream{};
    stream << proof;
    return {stream.begin(), stream.end()};
}

//! Decoding `bytes` fails as a proof of stake, for the reason `reason`.
void CheckProofError(const std::vector<std::byte>& bytes, const std::string& reason)
{
    DataStream stream{bytes};
    blsct::ProofOfStake proof;
    BOOST_CHECK_EXCEPTION(stream >> proof, blsct::ProofOfStakeDecodeError, [&](const blsct::ProofOfStakeDecodeError& e) {
        return std::string{e.what()}.find(reason) != std::string::npos;
    });
}

//! Decoding `proof` back fails on an element count, for the reason `reason`.
void CheckCountError(const blsct::ProofOfStake& proof, const std::string& reason)
{
    DataStream stream{Encode(proof)};
    blsct::ProofOfStake decoded;
    BOOST_CHECK_EXCEPTION(stream >> decoded, ElementCountError, [&](const ElementCountError& e) {
        return std::string{e.what()}.find(reason) != std::string::npos;
    });
}

void Overwrite(std::vector<std::byte>& bytes, size_t offset, const std::vector<uint8_t>& with)
{
    BOOST_REQUIRE(offset + with.size() <= bytes.size());
    std::transform(with.begin(), with.end(), bytes.begin() + offset, [](uint8_t c) { return std::byte{c}; });
}

//! A compressed point on the curve but outside the prime-order subgroup.
std::vector<uint8_t> OffSubgroupEncoding()
{
    for (uint8_t x = 1; x < 0xff; ++x) {
        std::vector<uint8_t> vch(Point::SERIALIZATION_SIZE, 0);
        vch.front() = 0x80;
        vch.back() = x;
        Point point;
        if (point.SetVchUnchecked(vch) && !Point::BatchCheckSubgroup(std::span<const Point>{&point, 1})) {
            return vch;
        }
    }
    return {};
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_proof_decode_tests, PosProofDecodeSetup)

BOOST_AUTO_TEST_CASE(valid_proof_round_trips)
{
    const auto bytes = Encode(RandomProof());
    DataStream stream{bytes};
    blsct::ProofOfStake decoded;
    stream >> decoded;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(Encode(decoded) == bytes);
}

BOOST_AUTO_TEST_CASE(malformed_points_and_scalars)
{
    const auto bytes = Encode(RandomProof());

    // x not below the field modulus.
    std::vector<uint8_t> bad_point(Point::SERIALIZATION_SIZE, 0xff);
    bad_point.front() = 0x9f;
    auto bad = bytes;
    Overwrite(bad, 0, bad_point);
    CheckProofError(bad, "BlstG1Point: invalid encoding");

    const auto off_subgroup = OffSubgroupEncoding();
    BOOST_REQUIRE(!off_subgroup.empty());
    bad = bytes;
    Overwrite(bad, 0, off_subgroup);
    CheckProofError(bad, "subgroup check");

    // tau_x follows the eight points of the set membership proof.
    bad = bytes;
    Overwrite(bad, 8 * Point::SERIALIZATION_SIZE, std::vector<uint8_t>(Scalar::SERIALIZATION_SIZE, 0xff));
    CheckProofError(bad, "BlstScalar: non-canonical encoding");
}

BOOST_AUTO_TEST_CASE(round_counts_out_of_bounds)
{
    auto proof = RandomProof();
    proof.setMemProof.Ls = RandomPoints(SetProof::MAX_ROUNDS + 1);
    CheckCountError(proof, "element count exceeds protocol maximum");

    proof = RandomProof();
    proof.setMemProof.Rs = RandomPoints(2);
    CheckCountError(proof, "SetMemProof: Ls/Rs size mismatch");

    proof = RandomProof();
    proof.rangeProof.Ls = RandomPoints(range_proof::ProofBase<Arith>::MAX_ROUNDS + 1);
    CheckCountError(proof, "element count exceeds protocol maximum");

    proof = RandomProof();
    proof.rangeProof.Rs = RandomPoints(5);
    CheckCountError(proof, "ProofBase: Ls/Rs size mismatch");
}

BOOST_AUTO_TEST_CASE(data_ending_inside_the_proof)
{
    const auto bytes = Encode(RandomProof());
    for (const size_t size : {size_t{0}, size_t{1}, bytes.size() / 2, bytes.size() - 1}) {
        CheckProofError({bytes.begin(), bytes.begin() + size}, "end of data");
    }
}

BOOST_AUTO_TEST_CASE(block_and_compact_block)
{
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 0;

    CBlock block;
    block.nVersion = CBlockHeader::VERSION_BIT_POS;
    block.posProof = RandomProof();
    block.vtx.push_back(MakeTransactionRef(coinbase));

    // The header comes first, then the proof.
    const size_t proof_offset = ::GetSerializeSize(block.GetBlockHeader());
    std::vector<uint8_t> bad_point(Point::SERIALIZATION_SIZE, 0xff);

    DataStream block_stream{};
    block_stream << TX_WITH_WITNESS(block);
    const std::vector<std::byte> block_bytes{block_stream.begin(), block_stream.end()};

    DataStream compact_stream{};
    compact_stream << CBlockHeaderAndShortTxIDs{block};
    const std::vector<std::byte> compact_bytes{compact_stream.begin(), compact_stream.end()};

    {
        auto bad = block_bytes;
        Overwrite(bad, proof_offset, bad_point);
        DataStream stream{bad};
        CBlock decoded;
        BOOST_CHECK_THROW(stream >> TX_WITH_WITNESS(decoded), blsct::ProofOfStakeDecodeError);
    }
    {
        auto bad = compact_bytes;
        Overwrite(bad, proof_offset, bad_point);
        DataStream stream{bad};
        CBlockHeaderAndShortTxIDs decoded;
        BOOST_CHECK_THROW(stream >> decoded, blsct::ProofOfStakeDecodeError);
    }
    {
        // A good proof and a truncated transaction.
        DataStream stream{std::vector<std::byte>{block_bytes.begin(), block_bytes.end() - 1}};
        CBlock decoded;
        BOOST_CHECK_EXCEPTION(stream >> TX_WITH_WITNESS(decoded), std::ios_base::failure, [](const std::ios_base::failure& e) {
            return dynamic_cast<const blsct::ProofOfStakeDecodeError*>(&e) == nullptr;
        });
    }
}

BOOST_AUTO_TEST_SUITE_END()
