// Copyright (c) 2023-2024 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BOOST_UNIT_TEST

#include <blsct/arith/elements.h>
#include <blsct/arith/blst/blst.h>
#include <test/blsct/arith_backends.h>
#include <blsct/building_block/pedersen_commitment.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/set_mem_proof/set_mem_proof.h>
#include <blsct/set_mem_proof/set_mem_proof_prover.h>
#include <blsct/set_mem_proof/set_mem_proof_setup.h>
#include <boost/test/unit_test.hpp>
#include <functional>
#include <cstdio>
#include <sstream>
#include <streams.h>
#include <test/util/setup_common.h>

using Scalar = Blst::Scalar;
using Scalars = Elements<Scalar>;
using MsgPair = std::pair<std::string, std::vector<unsigned char>>;

BOOST_FIXTURE_TEST_SUITE(set_mem_proof_prover_tests, BasicTestingSetup)

using Arith = Blst;
using Point = Arith::Point;
using Scalar = Arith::Scalar;
using Points = Elements<Point>;
using Prover = SetMemProofProver<Arith>;

BOOST_AUTO_TEST_CASE_TEMPLATE(test_extend_ys, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    const auto& setup = SetMemProofSetup<Arith>::Get();
    {
        Points ys;
        auto ys2 = Prover::ExtendYs(setup, ys, 1);
        BOOST_CHECK_EQUAL(ys2.Size(), 1);
    }
    {
        Points ys;
        auto ys2 = Prover::ExtendYs(setup, ys, 2);
        BOOST_CHECK_EQUAL(ys2.Size(), 2);
    }
    {
        Points ys;
        ys.Add(Point::GetBasePoint());
        auto ys2 = Prover::ExtendYs(setup, ys, 1);
        BOOST_CHECK_EQUAL(ys2.Size(), 1);

        BOOST_CHECK(ys2[0] == ys[0]);
    }
    {
        Points ys;
        ys.Add(Point::GetBasePoint());
        auto ys2 = Prover::ExtendYs(setup, ys, 2);
        BOOST_CHECK_EQUAL(ys2.Size(), 2);

        BOOST_CHECK(ys2[0] == ys[0]);
        BOOST_CHECK(ys2[0] != ys2[1]);
    }
    {
        Points ys;
        ys.Add(Point::GetBasePoint());
        size_t new_size = 64;
        auto ys2 = Prover::ExtendYs(setup, ys, new_size);
        BOOST_CHECK_EQUAL(ys2.Size(), new_size);

        BOOST_CHECK(ys2[0] == ys[0]);

        for (size_t i=0; i<ys2.Size()-1; ++i) {
            for (size_t j=i+1; j<ys2.Size(); ++j) {
                if (i == j) continue;
                BOOST_CHECK(ys2[i] != ys2[j]);
            }
        }
    }
    {
        Points ys;
        ys.Add(Point::GetBasePoint());
        BOOST_CHECK_THROW(Prover::ExtendYs(setup, ys, 0), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_good_inputs_of_power_of_2, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(y2);
    Ys.Add(sigma);
    Ys.Add(y4);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };
    auto proof = Prover::Prove(
        setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, true);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_verify_rejects_padded_ls_rs, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(y2);
    Ys.Add(sigma);
    Ys.Add(y4);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };
    auto proof = Prover::Prove(
        setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    BOOST_REQUIRE_EQUAL(proof.Ls.Size(), 2);  // log2(4) rounds
    BOOST_REQUIRE(Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, proof));

    // Appending (L, R) pairs beyond the round count must not verify: the extra
    // pairs enter no verification equation, so accepting them would make the
    // proof malleable.
    auto padded = proof;
    padded.Ls.Add(Point::GetBasePoint());
    padded.Rs.Add(Point::GetBasePoint());
    BOOST_CHECK(!Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, padded));

    // Truncated proofs were already rejected; keep that pinned too.
    auto truncated = proof;
    truncated.Ls = Points(std::vector<Point>{proof.Ls[0]});
    truncated.Rs = Points(std::vector<Point>{proof.Rs[0]});
    BOOST_CHECK(!Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, truncated));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_verify_rejects_fewer_than_two_commitments, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(sigma);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };
    auto proof = Prover::Prove(
        setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    BOOST_REQUIRE_EQUAL(proof.Ls.Size(), 1);  // log2(2) rounds

    // The next two checks are regression pins: the set size check rejects
    // them first, and without it other checks would still reject them. The
    // 2-set proof over one commitment has the wrong number of rounds; the same
    // proof with its (L, R) pairs removed has the right number for one
    // commitment but its transcript came from the 2-set, so the omega check
    // rejects it.
    auto no_rounds = proof;
    no_rounds.Ls.Clear();
    no_rounds.Rs.Clear();

    Points one;
    one.Add(sigma);
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!Prover::Verify(setup, one, eta_fiat_shamir, eta_phi, no_rounds)));
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!Prover::Verify(setup, one, eta_fiat_shamir, eta_phi, proof)));

    // The case that depends on the set size check: Prove accepts a single
    // commitment and yields a self-consistent proof with no rounds, which
    // Verify must refuse all the same.
    auto one_proof = Prover::Prove(setup, one, sigma, m, f, eta_fiat_shamir, eta_phi);
    BOOST_REQUIRE_EQUAL(one_proof.Ls.Size(), 0);
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!Prover::Verify(setup, one, eta_fiat_shamir, eta_phi, one_proof)));

    // Empty set: regression pins, rejected by the omega and phi.IsZero()
    // checks regardless of the size check.
    Points none;
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!Prover::Verify(setup, none, eta_fiat_shamir, eta_phi, no_rounds)));
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!Prover::Verify(setup, none, eta_fiat_shamir, eta_phi, SetMemProof<Arith>())));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_good_inputs_of_non_power_of_2, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(y2);
    Ys.Add(sigma);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };
    auto proof = Prover::Prove(
        setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, true);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_sigma_not_included, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points prove_Ys;
    prove_Ys.Add(y1);
    prove_Ys.Add(y2);
    prove_Ys.Add(sigma);
    prove_Ys.Add(y4);

    auto y3 = Point::MapToPoint("y3", Endianness::Little);
    Points verify_Ys;
    verify_Ys.Add(y1);
    verify_Ys.Add(y2);
    verify_Ys.Add(y3);
    verify_Ys.Add(y4);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };
    auto proof = Prover::Prove(
        setup, prove_Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, verify_Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, false);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_sigma_generated_from_other_inputs, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    // Commitment set includes A=g*f_a+h*m_a, B=g*f_b+h*m_b, and C=g*f_c+h*m_c
    Scalar m_a = Scalar::Rand();
    Scalar m_b = Scalar::Rand();
    Scalar m_c = Scalar::Rand();
    Scalar m_e = Scalar::Rand();
    Scalar f_a = Scalar::Rand();
    Scalar f_b = Scalar::Rand();
    Scalar f_c = Scalar::Rand();
    Scalar f_e = Scalar::Rand();

    auto A = setup.pedersen.Commit(m_a, f_a);
    auto B = setup.pedersen.Commit(m_b, f_b);
    auto C = setup.pedersen.Commit(m_c, f_c);
    auto E = setup.pedersen.Commit(m_e, f_e);

    Points ys;
    ys.Add(A);
    ys.Add(B);
    ys.Add(C);
    ys.Add(E);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    // A proof over the membership of D=A+B=g*(f_a+f_b)+h*(m_a+m_b) should be deemed as invalid
    auto m_d = m_a + m_b;
    auto f_d = f_a + f_b;
    auto D = gen.G * m_d + gen.H * f_d;

    auto proof = Prover::Prove(
        setup, ys, D, m_d, f_d, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, false);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_sigma_in_different_pos, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y3 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points prove_Ys;
    prove_Ys.Add(y1);
    prove_Ys.Add(y2);
    prove_Ys.Add(sigma);
    prove_Ys.Add(y3);

    Points verify_Ys;
    verify_Ys.Add(y1);
    verify_Ys.Add(y2);
    verify_Ys.Add(y3);
    verify_Ys.Add(sigma);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    auto proof = Prover::Prove(
        setup, prove_Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, verify_Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, false);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_different_eta, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points ys;
    ys.Add(y1);
    ys.Add(y2);
    ys.Add(sigma);
    ys.Add(y4);

    Scalar eta_fiat_shamir_123(123);
    Scalar eta_fiat_shamir_456(456);
    blsct::Message eta_phi { 1, 2, 3 };

    auto proof = Prover::Prove(
        setup, ys, sigma, m, f, eta_fiat_shamir_123, eta_phi
    );
    auto res = Prover::Verify(
        setup, ys, eta_fiat_shamir_456, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, false);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_small_size_same_sigma_different_ys, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1_1 = Point::MapToPoint("y1_1", Endianness::Little);
    auto y2_1 = Point::MapToPoint("y2_1", Endianness::Little);
    auto y4_1 = Point::MapToPoint("y4_1", Endianness::Little);

    auto y1_2 = Point::MapToPoint("y1_2", Endianness::Little);
    auto y2_2 = Point::MapToPoint("y2_2", Endianness::Little);
    auto y4_2 = Point::MapToPoint("y4_2", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points prove_Ys;
    prove_Ys.Add(y1_1);
    prove_Ys.Add(y2_1);
    prove_Ys.Add(sigma);
    prove_Ys.Add(y4_1);

    Points verify_Ys;
    verify_Ys.Add(y1_2);
    verify_Ys.Add(y2_2);
    verify_Ys.Add(sigma);
    verify_Ys.Add(y4_2);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    auto proof = Prover::Prove(
        setup, prove_Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, verify_Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, false);
}


BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_large_size_input, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());
    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    const size_t NUM_INPUTS = setup.N;
    Points Ys;

    for (size_t i=0; i<NUM_INPUTS; ++i) {
        if (i == NUM_INPUTS / 2) {
            Ys.Add(sigma);
        } else {
            std::ostringstream ss;
            ss << "y" << i;
            auto y = Point::MapToPoint(ss.str(), Endianness::Little);
            Ys.Add(y);
        }
    }

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    auto proof = Prover::Prove(
        setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi
    );
    auto res = Prover::Verify(
        setup, Ys, eta_fiat_shamir, eta_phi, proof
    );

    BOOST_CHECK_EQUAL(res, true);
}

static MsgPair GenMsgPair(std::string s)
{
    std::vector<unsigned char> message { s.begin(), s.end() };
    return std::pair(s, message);
}

template <typename Arith>
static bulletproofs_plus::RangeProof<Arith> CreateTokenIdRangeProof(
    typename Arith::Point nonce,
    typename Arith::Scalar value)
{
    BLSCT_ARITH_TYPES(Arith);
    auto msg = GenMsgPair("test");

    Scalars vs;
    vs.Add(value);

    bulletproofs_plus::RangeProofLogic<Arith> rp;
    auto proof = rp.Prove(vs, nonce, msg.second, TokenId());

    return proof;
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_pos_scenario, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    const auto& setup = SetMemProofSetup<Arith>::Get();

    auto value = Scalar(12345);
    auto nonce = Point::Rand();
    auto gamma = nonce.GetHashWithSalt(100);

    auto range_proof = CreateTokenIdRangeProof<Arith>(nonce, value);
    auto stake_c = range_proof.Vs[0];

    std::vector<Point> staked_commitments {
        Point::MapToPoint("stake_a", Endianness::Little),
        Point::MapToPoint("stake_b", Endianness::Little),
        stake_c,
        Point::MapToPoint("stake_d", Endianness::Little),
    };

    range_proof::Generators<Arith> gen =
        setup.Gf().GetInstance(TokenId());
    auto sigma = gen.G * value + gen.H * gamma;

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    auto proof = Prover::Prove(
        setup,
        staked_commitments,
        sigma,
        value,
        gamma,
        eta_fiat_shamir,
        eta_phi
    );

    auto res = Prover::Verify(
        setup,
        staked_commitments,
        eta_fiat_shamir,
        eta_phi,
        proof
    );

    BOOST_CHECK_EQUAL(res, true);

    bulletproofs_plus::RangeProofLogic<Arith> rp;
    Scalars vs;
    vs.Add(value);

    Scalars gammas;
    gammas.Add(gamma);

    auto rproof = rp.Prove(vs, gammas, {}, eta_phi, value - Scalar(1));

    BOOST_CHECK(rproof.Vs[0] == proof.phi);

    std::vector<bulletproofs_plus::RangeProofWithSeed<Arith>> rproofs;
    bulletproofs_plus::RangeProofWithSeed<Arith> p{rproof, eta_phi, value - Scalar(1)};
    rproofs.emplace_back(p);

    res = rp.Verify(rproofs);

    BOOST_CHECK_EQUAL(res, true);
}

// The PoS proof (blsct::ProofOfStake, src/blsct/pos/proof.cpp) step for step,
// on every backend: set-membership proof of sigma = G*m + H*f, a BP+ range
// proof of m >= min_value with gamma f and the eta_phi seed, Vs stripped for
// the wire (RangeProofWithoutVs), and the kernel check re-attaching phi as
// the value commitment. ProofOfStake itself is pinned to Blst (it is
// consensus); this keeps its construction covered on BLS24-509 too.
BOOST_AUTO_TEST_CASE_TEMPLATE(test_pos_proof_composition, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover = SetMemProofProver<Arith>;
    using RangeProver = bulletproofs_plus::RangeProofLogic<Arith>;

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::GeneratorsFactory<Arith> gf;
    range_proof::Generators<Arith> gen = gf.GetInstance(TokenId());

    const Scalar m(int64_t{1000000});
    const Scalar f = Scalar::Rand();
    const Point sigma = gen.G * m + gen.H * f;

    Points staked;
    for (const char* name : {"stake_a", "stake_b", "stake_c"}) {
        staked.Add(Point::MapToPoint(name, Endianness::Little));
    }
    staked.Add(sigma);
    staked.Add(Point::MapToPoint("stake_e", Endianness::Little));

    const Scalar eta_fiat_shamir = Scalar::Rand();
    const blsct::Message eta_phi{4, 5, 6};
    const uint64_t min_value = 999999;

    for (bool transcript_v2 : {false, true}) {
        BOOST_TEST_CONTEXT("transcript_v2=" << transcript_v2)
        {
            auto set_proof = Prover::Prove(setup, staked, sigma, m, f, eta_fiat_shamir, eta_phi, transcript_v2);
            range_proof::GammaSeed<Arith> gamma_seed(Scalars(std::vector<Scalar>{f}));
            RangeProver rp;
            auto range_proof = rp.Prove(Scalars(std::vector<Scalar>{m}), gamma_seed, {}, eta_phi, min_value, transcript_v2);
            BOOST_CHECK(range_proof.Vs[0] == set_proof.phi);
            range_proof.Vs.Clear();

            // Wire round trip of both parts, as ProofOfStake serializes them.
            DataStream ss;
            ss << set_proof;
            ss << Using<bulletproofs_plus::RangeProofWithoutVs<Arith>>(range_proof);
            SetMemProof<Arith> set_proof2;
            bulletproofs_plus::RangeProof<Arith> range_proof2;
            ss >> set_proof2;
            ss >> Using<bulletproofs_plus::RangeProofWithoutVs<Arith>>(range_proof2);
            BOOST_CHECK(ss.empty());

            BOOST_CHECK(Prover::Verify(setup, staked, eta_fiat_shamir, eta_phi, set_proof2, transcript_v2));

            auto kernel_check = [&](uint64_t mv) {
                auto with_phi = range_proof2;
                with_phi.Vs.Clear();
                with_phi.Vs.Add(set_proof2.phi);
                bulletproofs_plus::RangeProofWithSeed<Arith> k{with_phi, eta_phi, Scalar(static_cast<int64_t>(mv))};
                k.transcript_v2 = transcript_v2;
                return rp.Verify(std::vector<bulletproofs_plus::RangeProofWithSeed<Arith>>{k});
            };
            BOOST_CHECK(kernel_check(min_value));
            BOOST_CHECK(!kernel_check(min_value + 1));
            BOOST_CHECK(!Prover::Verify(setup, staked, eta_fiat_shamir, eta_phi, set_proof2, !transcript_v2));
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_prove_verify_transcript_v2_roundtrip, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen = setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(y2);
    Ys.Add(sigma);
    Ys.Add(y4);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi { 1, 2, 3 };

    // v1 (legacy) prove + verify still round-trips: default path unchanged.
    auto p_v1 = Prover::Prove(setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi, /*transcript_v2=*/false);
    BOOST_CHECK(Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, p_v1, /*transcript_v2=*/false));

    // v2 prove + v2 verify round-trips.
    auto p_v2 = Prover::Prove(setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi, /*transcript_v2=*/true);
    BOOST_CHECK(Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, p_v2, /*transcript_v2=*/true));

    // The transcripts genuinely differ: cross-verifying either proof under the
    // other rule fails, so the height gate is a real rule change.
    BOOST_CHECK(!Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, p_v1, /*transcript_v2=*/true));
    BOOST_CHECK(!Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, p_v2, /*transcript_v2=*/false));
}
// Pins the canonical padding-point encoding of ExtendYs: the index is a fixed
// 8-byte little-endian integer, so the padding points (and every hash over the
// extended set) are identical on all architectures. The vectors are what LP64
// little-endian nodes have always produced.
BOOST_AUTO_TEST_CASE(test_extend_ys_canonical_vectors)
{
    const auto& setup = SetMemProofSetup<Arith>::Get();
    Points ys;
    auto ys2 = Prover::ExtendYs(setup, ys, 3);
    BOOST_REQUIRE_EQUAL(ys2.Size(), 3);
    const std::vector<std::string> expected{
        "8e20c31680b3740fdc225c61560c865a30542db87c9af57beafb7f868cdcabcd1bda3a1b9adf1ed966c0bcf8aec4455f",
        "9854df3e31b760a28e124722c61150aa0ba9a7d0654f60fc98a3e7617882335b110331d0df226e0de199b90548eee53a",
        "97b075ecbb4e18976dbec7d728b5636e6b59c3dd55fb8f9d5c6b97443c6e8986f62f5f5c1e05461dd42e070c8c4b1a50",
    };
    for (size_t i = 0; i < 3; ++i) {
        BOOST_CHECK_EQUAL(HexStr(ys2[i].GetVch()), expected[i]);
    }
}


BOOST_AUTO_TEST_CASE_TEMPLATE(test_verify_rejects_identity_commitments, Arith, ArithBackends)
{
    BLSCT_ARITH_TYPES(Arith);
    using Prover [[maybe_unused]] = SetMemProofProver<Arith>;
    // Every prover commitment (phi, A1, A2, S1, S2, S3, T1, T2) carries a
    // fresh random term, so none of them is ever the identity in an honest
    // proof, and the verifier rejects an encoding that puts the identity in
    // any of those slots.
    //
    // NOTE ON WHAT THIS COVERS: the verifying equations reject these inputs on
    // their own -- including a fully degenerate proof with every commitment
    // the identity and every scalar zero -- so this case still passes with the
    // IsZero() guard in Verify removed. It documents the rejection; it is not
    // regression coverage for the guard, which is defence in depth (skipping
    // the transcript and MSM work) with no separately observable effect.
    auto y1 = Point::MapToPoint("y1", Endianness::Little);
    auto y2 = Point::MapToPoint("y2", Endianness::Little);
    auto y4 = Point::MapToPoint("y4", Endianness::Little);

    const auto& setup = SetMemProofSetup<Arith>::Get();
    range_proof::Generators<Arith> gen = setup.Gf().GetInstance(TokenId());

    Scalar m = Scalar::Rand();
    Scalar f = Scalar::Rand();
    auto sigma = gen.G * m + gen.H * f;

    Points Ys;
    Ys.Add(y1);
    Ys.Add(y2);
    Ys.Add(sigma);
    Ys.Add(y4);

    Scalar eta_fiat_shamir = Scalar::Rand();
    blsct::Message eta_phi{1, 2, 3};
    auto proof = Prover::Prove(setup, Ys, sigma, m, f, eta_fiat_shamir, eta_phi);
    BOOST_REQUIRE(Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, proof));

    using Mutator = std::function<void(SetMemProof<Arith>&)>;
    const std::vector<std::pair<std::string, Mutator>> slots = {
        {"phi", [](auto& p) { p.phi = Point(); }},
        {"A1", [](auto& p) { p.A1 = Point(); }},
        {"A2", [](auto& p) { p.A2 = Point(); }},
        {"S1", [](auto& p) { p.S1 = Point(); }},
        {"S2", [](auto& p) { p.S2 = Point(); }},
        {"S3", [](auto& p) { p.S3 = Point(); }},
        {"T1", [](auto& p) { p.T1 = Point(); }},
        {"T2", [](auto& p) { p.T2 = Point(); }},
    };
    for (const auto& [name, mutate] : slots) {
        auto bad = proof;
        mutate(bad);
        BOOST_REQUIRE(bad.phi.IsZero() || bad.A1.IsZero() || bad.A2.IsZero() || bad.S1.IsZero() ||
                      bad.S2.IsZero() || bad.S3.IsZero() || bad.T1.IsZero() || bad.T2.IsZero());
        bool res = true;
        BOOST_CHECK_NO_THROW(res = Prover::Verify(setup, Ys, eta_fiat_shamir, eta_phi, bad));
        BOOST_CHECK_MESSAGE(!res, "identity " + name + " was accepted");
    }
}

BOOST_AUTO_TEST_SUITE_END()
