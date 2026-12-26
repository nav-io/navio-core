// Copyright (c) 2022 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BOOST_UNIT_TEST

#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_with_transcript.h>
#include <blsct/range_proof/common.h>
#include <blsct/arith/blst/blst.h>
#include <test/blsct/arith_backends.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <test/util/threads.h>

#include <tinyformat.h>
#include <boost/test/unit_test.hpp>
#include <functional>
#include <util/strencodings.h>
#include <limits>
#include <type_traits>

BOOST_FIXTURE_TEST_SUITE(bulletproofs_plus_range_proof_logic_tests, BasicTestingSetup)

using T = Blst;
using Point = T::Point;
using Points = Elements<Point>;
using Scalar = T::Scalar;
using Scalars = Elements<Scalar>;
using MsgPair = std::pair<std::string, std::vector<unsigned char>>;
using RangeProofLogic = bulletproofs_plus::RangeProofLogic<T>;

template <typename T>
struct TestCase
{
    using Scalar = typename T::Scalar;
    using Scalars = Elements<Scalar>;
    std::string name;
    Scalars values;
    bool is_batched;  // prove function is called once for with all values
    bool should_complete_recovery;
    size_t num_amounts;
    bool verify_result;
    MsgPair msg;
    Scalar min_value;
};

template <typename T = Blst>
static typename T::Point GenNonce()
{
    std::string nonce_str("nonce");
    return T::Point::HashAndMap(std::vector<unsigned char> { nonce_str.begin(), nonce_str.end() });
}

static TokenId GenTokenId()
{
    TokenId token_id(uint256(uint64_t{123}));
    return token_id;
}

static MsgPair GenMsgPair(std::string s = "spaghetti meatballs")
{
    std::vector<unsigned char> message { s.begin(), s.end() };
    return std::pair(s, message);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_prove_verify_one_value, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    Scalars vs;

    // value = 2, gamma = 3
    Scalar v1(2);
    vs.Add(v1);

    // value = 5, gamma = 7
    Scalar v2(5);
    vs.Add(v2);

    RangeProofLogic rpl;
    auto p = rpl.Prove(vs, nonce, msg.second, token_id);

    auto is_valid = rpl.Verify(
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>>{bulletproofs_plus::RangeProofWithSeed<T>(p, token_id)});
    BOOST_CHECK(is_valid);
}

// The prover's inputs include secret values and blinding factors, so every
// multi-scalar multiplication it does must take the constant-time path. Both
// paths give the same result, so check the call counters instead.
BOOST_AUTO_TEST_CASE(test_range_proof_prove_uses_only_const_time_msm)
{
    auto nonce = GenNonce();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();
    RangeProofLogic rpl;

    for (const bool transcript_v2 : {false, true}) {
        Scalars vs;
        vs.Add(Scalar(2));
        vs.Add(Scalar(5));

        const auto before = BlstUtil::GetMSMCallCounts();
        (void)rpl.Prove(vs, nonce, msg.second, token_id, 0, transcript_v2);
        const auto after = BlstUtil::GetMSMCallCounts();
        BOOST_CHECK_EQUAL(after.vartime - before.vartime, 0U);
        BOOST_CHECK_GT(after.const_time - before.const_time, 0U);
    }
}

// Pins the curve-dependent size of a serialized proof to the closed form
// that doc/research/bls-curve-size-2026.md (contrib/curve-eval/summarize.py)
// uses to project proof sizes on other curves:
//   m*G1 + 2*log2(64*m)*G1 + 3*G1 + 5*Fr   (+ three CompactSize prefixes)
// with G1 = 48 and Fr = 32 bytes on BLS12-381 and G1 = 64, Fr = 52 on
// BLS24-509. If this changes, the size model in the research doc is stale.
BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_serialized_size_matches_model, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    constexpr size_t G1 = T::Traits::G1_SIZE;
    constexpr size_t FR = T::Traits::FR_SIZE;
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();
    RangeProofLogic rpl;
    for (size_t m : {1, 2, 4}) {
        Scalars vs;
        for (size_t i = 0; i < m; ++i) vs.Add(Scalar(static_cast<int64_t>(i + 1)));
        auto p = rpl.Prove(vs, nonce, msg.second, token_id);
        DataStream ss;
        ss << p;
        size_t rounds = 0;
        while ((size_t{1} << rounds) < 64 * m) ++rounds;
        const size_t model = m * G1 + 2 * rounds * G1 + 3 * G1 + 5 * FR;
        BOOST_CHECK_EQUAL(ss.size(), model + 3);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_recovery_one_value, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    Scalar one(1);
    std::vector<Scalar> vs_vec;
    vs_vec.push_back(one);

    Scalars vs;
    vs.Add(one);

    RangeProofLogic rpl;
    auto p = rpl.Prove(vs, nonce, msg.second, token_id);
    bulletproofs_plus::RangeProofWithSeed<T> proofWithSeed = {p, token_id};

    auto req = bulletproofs_plus::AmountRecoveryRequest<T>::of(proofWithSeed, nonce);
    auto reqs = std::vector<bulletproofs_plus::AmountRecoveryRequest<T>> { req };
    auto result = rpl.RecoverAmounts(reqs);

    BOOST_CHECK(result.is_completed);
    auto xs = result.amounts;
    BOOST_CHECK(xs.size() == 1);
    BOOST_CHECK(xs[0].gamma == nonce.GetHashWithSalt(100));
    BOOST_CHECK(xs[0].amount == 1);
    BOOST_CHECK(xs[0].message == msg.first);
}

template <typename T>
static std::vector<TestCase<T>> BuildTestCases()
{
    BLSCT_ARITH_TYPES(T);
    std::vector<TestCase<T>> test_cases;

    for (auto& lower_bound : {Scalar(0), Scalar(100)}) {
        Scalar one(1);
        Scalar two(2);
        Scalar upper_bound = (one << 64) - one; // int64_t max
        // [LB, LB+1, UB-1, UB]
        Scalars valid_inputs;
        valid_inputs.Add(lower_bound);
        valid_inputs.Add(lower_bound + one);
        valid_inputs.Add(upper_bound - one);
        valid_inputs.Add(upper_bound);

        // [-1, UB+1, UB+2, UB*2]
        Scalars invalid_inputs;
        invalid_inputs.Add(one.Negate());
        invalid_inputs.Add(upper_bound + one);
        invalid_inputs.Add(upper_bound + one + one);
        invalid_inputs.Add(upper_bound << 1);

        // test single valid value
        for (const auto& value : valid_inputs.m_vec) {
            Scalars values;
            values.Add(value);

            TestCase<T> x;
            x.name = strprintf("valid input value %s min_value=%s", value.GetString(), lower_bound.GetString()).c_str();
            x.values = values;
            x.is_batched = false;
            x.should_complete_recovery = true;
            x.num_amounts = 1;
            x.msg = GenMsgPair();
            x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
            x.min_value = lower_bound;
            test_cases.push_back(x);
        }

        // test single invalid value
        for (const auto& value : invalid_inputs.m_vec) {
            Scalars values;
            values.Add(value);

            TestCase<T> x;
            x.name = strprintf("invalid input value %s min_value=%s", value.GetString(), lower_bound.GetString()).c_str();
            x.values = values;
            x.is_batched = false;
            x.should_complete_recovery = true;
            x.num_amounts = 0;
            x.msg = GenMsgPair();
            x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
            x.min_value = lower_bound;
            test_cases.push_back(x);
        }

        // test batched valid values
        {
            TestCase<T> x;
            x.name = "batched valid values";
            x.values = valid_inputs;
            x.is_batched = true;
            x.should_complete_recovery = true;
            x.num_amounts = 0;
            x.msg = GenMsgPair();
            x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
            x.min_value = lower_bound;
            test_cases.push_back(x);
        }

        // test batched invalid values
        {
            TestCase<T> x;
            x.name = "batched invalid values";
            x.values = invalid_inputs;
            x.is_batched = true;
            x.should_complete_recovery = true;
            x.num_amounts = 0;
            x.msg = GenMsgPair();
            x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
            x.min_value = lower_bound;
            test_cases.push_back(x);
        }

        // test with messages of various length
        {
            Scalars values;
            values.Add(Scalar(1));

            std::vector<size_t> msg_sizes{1ul, 23ul, 24ul, range_proof::Setup::max_message_size};
            for (auto msg_size : msg_sizes) {
                TestCase<T> x;
                x.name = strprintf("with message of length %d min_value=%s", msg_size, lower_bound.GetString()).c_str();
                x.values = values;
                x.is_batched = true;
                x.should_complete_recovery = true;
                x.num_amounts = 1;
                x.msg = GenMsgPair(std::string(msg_size, 'x'));
                x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
                x.min_value = lower_bound;
                test_cases.push_back(x);
            }
        }

        // test # of input values from 1 to max
        {
            for (size_t n = 1; n <= range_proof::Setup::max_input_values; ++n) {
                Scalars values;
                for (size_t i = 0; i < n; ++i) {
                    values.Add(Scalar(i + 1));
                }
                TestCase<T> x;
                x.name = strprintf("%d valid input values min_value=%s", n, lower_bound.GetString()).c_str();
                x.values = values;
                x.is_batched = true;
                x.should_complete_recovery = true;
                x.num_amounts = n == 1 ? 1 : 0; // recovery should be performed only when n=1
                x.msg = GenMsgPair();
                x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
                x.min_value = lower_bound;
                test_cases.push_back(x);
            }
        }

        // test valid and invalid values mixed
        {
            Scalars values;
            for (auto& s : valid_inputs.m_vec)
                values.Add(s);
            for (auto& s : invalid_inputs.m_vec)
                values.Add(s);

            TestCase<T> x;
            x.name = "mix of valid and invalid values";
            x.values = values;
            x.is_batched = true;
            x.should_complete_recovery = true;
            x.num_amounts = 0;
            x.msg = GenMsgPair();
            x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);
            x.min_value = lower_bound;
            test_cases.push_back(x);
        }

        {
            // string of maximum message size 54
            const std::string s("Pneumonoultramicroscopicsilicovolcanoconiosis123456789");
            assert(s.size() == range_proof::Setup::max_message_size);
            Scalars values;
            values.Add(one);

            // Every size from 0 to 54 on BLS12-381. BLS24-509 proofs cost
            // ~4x as much, so that backend takes the boundaries only (empty,
            // msg1 full/overflowing at 23/24, msg2 full at 54) to keep the
            // suite well inside its CI time cap.
            std::vector<size_t> sizes;
            for (size_t i = 0; i <= s.size(); ++i) {
                if (std::is_same_v<T, Blst> || i <= 1 || i == 22 || i == 23 || i == 24 || i == 31 || i == s.size()) sizes.push_back(i);
            }
            for (size_t i : sizes) {
                auto msg = s.substr(0, i);

                TestCase<T> x;
                x.name = strprintf("message size %ld min_value=%s", i, lower_bound.GetString()).c_str();
                x.values = values;
                x.is_batched = false;
                x.should_complete_recovery = true;
                x.num_amounts = 1;
                x.msg = GenMsgPair(msg);
                x.verify_result = x.values >= lower_bound && x.values <= (upper_bound + lower_bound);

                x.min_value = lower_bound;
                test_cases.push_back(x);
            }
        }
    }

    return test_cases;
}

template <typename T>
static void RunTestCase(
    bulletproofs_plus::RangeProofLogic<T>& rp,
    TestCase<T>& test_case)
{
    BLSCT_ARITH_TYPES(T);
    auto token_id = GenTokenId();
    auto nonce = GenNonce<T>();

    std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs;

    // calculate proofs
    if (test_case.is_batched) {
        auto proof = rp.Prove(test_case.values, nonce, test_case.msg.second, token_id, test_case.min_value);
        bulletproofs_plus::RangeProofWithSeed<T> p{proof, token_id, test_case.min_value};
        proofs.emplace_back(p);
    } else {
        for (const auto& value : test_case.values.m_vec) {
            Scalars single_value_vec;
            single_value_vec.Add(value);

            auto proof = rp.Prove(single_value_vec, nonce, test_case.msg.second, token_id, test_case.min_value);
            bulletproofs_plus::RangeProofWithSeed<T> p{proof, token_id, test_case.min_value};
            proofs.emplace_back(p);
        }
    }

    // verify proofs
    auto verify_result = rp.Verify(proofs);
    BOOST_CHECK(verify_result == test_case.verify_result);

    // recover value, gamma and message
    std::vector<bulletproofs_plus::AmountRecoveryRequest<T>> reqs;

    reqs.reserve(proofs.size());
for (size_t i = 0; i < proofs.size(); ++i) {
        reqs.push_back(bulletproofs_plus::AmountRecoveryRequest<T>::of(proofs[i], nonce));
    }
    auto recovery_result = rp.RecoverAmounts(reqs);
    BOOST_CHECK(recovery_result.is_completed == test_case.should_complete_recovery);

    if (recovery_result.is_completed) {
        auto amounts = recovery_result.amounts;

        BOOST_CHECK(amounts.size() == test_case.num_amounts);

        for (size_t i = 0; i < amounts.size(); ++i) {
            auto x = amounts[i];
            auto gamma = nonce.GetHashWithSalt(100 + i);
            BOOST_CHECK(((uint64_t)x.amount) == test_case.values[i].GetUint64());
            BOOST_CHECK(x.gamma == gamma);

            std::vector<unsigned char> x_msg(x.message.begin(), x.message.end());
            BOOST_CHECK(x_msg == test_case.msg.second);
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_prove_verify_recovery, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    auto test_cases = BuildTestCases<T>();
    bulletproofs_plus::RangeProofLogic<T> rp;
    for (auto test_case: test_cases) {
        RunTestCase(rp, test_case);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_message_size, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    Scalars values;
    values.Add(Scalar(1));
    Point nonce = Point::GetBasePoint();
    TokenId token_id;
    RangeProofLogic rpl;

    {
        // empty msg
        std::vector<unsigned char> msg;
        BOOST_CHECK_NO_THROW(rpl.Prove(values, nonce, msg, token_id));
    }
    {
        // msg of valid size
        std::string s(range_proof::Setup::max_message_size, 'x');
        std::vector<unsigned char> msg(s.begin(), s.end());
        BOOST_CHECK_NO_THROW(rpl.Prove(values, nonce, msg, token_id));
    }
    {
        // msg of exceeded size
        std::string s(range_proof::Setup::max_message_size + 1, 'x');
        std::vector<unsigned char> msg(s.begin(), s.end());
        BOOST_CHECK_THROW(rpl.Prove(values, nonce, msg, token_id), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_number_of_input_values, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    Point nonce = Point::GetBasePoint();
    std::vector<unsigned char> msg;
    TokenId token_id;
    RangeProofLogic rpl;

    {
        // should throw if there is no input value
        Scalars values;
        BOOST_CHECK_THROW(rpl.Prove(values, nonce, msg, token_id), std::runtime_error);
    }
    {
        // should not throw if number of input values is within the valid range
        Scalars values;
        values.Add(Scalar(1));
        BOOST_CHECK_NO_THROW(rpl.Prove(values, nonce, msg, token_id));
    }
    {
        // should throw if number of input values is outsize the valid range
        Scalars values;
        for (size_t i=0; i<range_proof::Setup::max_input_values + 1; ++i) {
            values.Add(Scalar(1));
        }
        BOOST_CHECK_THROW(rpl.Prove(values, nonce, msg, token_id), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(test_range_proof_validate_proofs_by_sizes)
{
    auto gen_valid_proof_wo_value_commitments = [](size_t num_inputs) {
        bulletproofs_plus::RangeProofWithSeed<T> p;
        auto n = blsct::Common::GetFirstPowerOf2GreaterOrEqTo(num_inputs);
        for (size_t i=0; i<n; ++i) {
            p.Vs.Add(BlstG1Point::GetBasePoint());
        }
        auto num_rounds = range_proof::Common<T>::GetNumRoundsExclLast(n);
        for (size_t i=0; i<num_rounds; ++i) {
            p.Ls.Add(BlstG1Point::GetBasePoint());
            p.Rs.Add(BlstG1Point::GetBasePoint());
        }
        return p;
    };

    {
        // no proof should validate fine
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs;
        BOOST_CHECK_NO_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs));
    }
    {
        // no value commitment
        bulletproofs_plus::RangeProofWithSeed<T> p;
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{p};
        BOOST_CHECK_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs), std::runtime_error);
    }
    {
        // minimum number of value commitments
        auto p = gen_valid_proof_wo_value_commitments(1);
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{p};
        BOOST_CHECK_NO_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs));
    }
    {
        // maximum number of value commitments
        auto p = gen_valid_proof_wo_value_commitments(range_proof::Setup::max_input_values);
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{p};
        BOOST_CHECK_NO_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs));
    }
    {
        // number of value commitments exceeding maximum
        auto p = gen_valid_proof_wo_value_commitments(range_proof::Setup::max_input_values + 1);
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{p};
        BOOST_CHECK_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs), std::runtime_error);
    }
    {
        // non-power-of-two number of value commitments, with Ls/Rs sized for
        // the padded round count so only the power-of-two check can reject it
        auto p = gen_valid_proof_wo_value_commitments(3);
        bulletproofs_plus::RangeProofWithSeed<T> q;
        for (size_t i=0; i<3; ++i) q.Vs.Add(p.Vs[i]);
        q.Ls = p.Ls;
        q.Rs = p.Rs;
        std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs{q};
        BOOST_CHECK_THROW(range_proof::Common<T>::ValidateProofsBySizes(proofs), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(test_range_proof_compute_d)
{
    size_t m = 3;
    size_t n = 4;
    Scalar two(2);
    Scalar z(3);

    Scalars two_pows = Scalars::FirstNPow(two, n);
    Scalars z_asc_by_2_pows = RangeProofLogic::ComputeZAscBy2Pows(z, m);

    Scalars d = RangeProofLogic::Compute_D(z_asc_by_2_pows, two_pows, m);

    BOOST_CHECK_EQUAL(d.Size(), 12);
    BOOST_CHECK_EQUAL(d[0].GetUint64(), 1 * 3*3);
    BOOST_CHECK_EQUAL(d[1].GetUint64(), 2 * 3*3);
    BOOST_CHECK_EQUAL(d[2].GetUint64(), 4 * 3*3);
    BOOST_CHECK_EQUAL(d[3].GetUint64(), 8 * 3*3);
    BOOST_CHECK_EQUAL(d[4].GetUint64(), 1 * 3*3*3*3);
    BOOST_CHECK_EQUAL(d[5].GetUint64(), 2 * 3*3*3*3);
    BOOST_CHECK_EQUAL(d[6].GetUint64(), 4 * 3*3*3*3);
    BOOST_CHECK_EQUAL(d[7].GetUint64(), 8 * 3*3*3*3);
    BOOST_CHECK_EQUAL(d[8].GetUint64(), 1 * 3*3*3*3*3*3);
    BOOST_CHECK_EQUAL(d[9].GetUint64(), 2 * 3*3*3*3*3*3);
    BOOST_CHECK_EQUAL(d[10].GetUint64(), 4 * 3*3*3*3*3*3);
    BOOST_CHECK_EQUAL(d[11].GetUint64(), 8 * 3*3*3*3*3*3);
}

BOOST_AUTO_TEST_CASE(test_range_proof_get_num_leading_zeros)
{
    uint32_t n = std::numeric_limits<uint32_t>::max();

    for (size_t i=0; i<=32; ++i) {
        size_t num_zeros = RangeProofLogic::GetNumLeadingZeros(n);
        if (i == 32) {  // when n == 0
            BOOST_CHECK_EQUAL(num_zeros, 0);
        } else {  // when n > 0
            BOOST_CHECK_EQUAL(num_zeros, i);
            n >>= 1;
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_verify_rejects_identity_commitments, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    // A, A_wip and B each carry a fresh random blinding term, so an honest
    // proof never has the identity in those slots, and the verifier rejects
    // such encodings up front.
    //
    // NOTE ON WHAT THIS COVERS: substituting the identity also breaks the
    // verification equation, so this case still passes with the IsZero()
    // guard in VerifyProofs removed -- it documents the rejection, it does
    // not guard the early-out. The guard is defence in depth (it avoids the
    // transcript and MSM work); nothing observable distinguishes it from the
    // equation failing, so do not read this as regression coverage for it.
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    Scalars vs;
    vs.Add(Scalar(2));
    RangeProofLogic rpl;
    auto p = rpl.Prove(vs, nonce, msg.second, token_id);
    BOOST_REQUIRE(rpl.Verify({bulletproofs_plus::RangeProofWithSeed<T>(p, token_id)}));

    using Mutator = std::function<void(bulletproofs_plus::RangeProof<T>&)>;
    const std::vector<std::pair<std::string, Mutator>> slots = {
        {"A", [](auto& q) { q.A = Point(); }},
        {"A_wip", [](auto& q) { q.A_wip = Point(); }},
        {"B", [](auto& q) { q.B = Point(); }},
    };
    for (const auto& [name, mutate] : slots) {
        auto bad = p;
        mutate(bad);
        bool res = true;
        BOOST_CHECK_NO_THROW(res = rpl.Verify({bulletproofs_plus::RangeProofWithSeed<T>(bad, token_id)}));
        BOOST_CHECK_MESSAGE(!res, "identity " + name + " was accepted");
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_verify_batch_verdict_independent_of_thread_cap, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    // The batch verdict must not depend on how the worker pool is sized: one
    // bad proof at any position fails the batch under every thread cap, and
    // an all-valid batch passes under every cap. Guards the index hand-off
    // between workers (a skipped or double-claimed slot flips a verdict);
    // it does not observe how many threads actually ran.
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    RangeProofLogic rpl;
    std::vector<bulletproofs_plus::RangeProofWithSeed<T>> batch;
    for (int i = 0; i < 5; ++i) {
        Scalars vs;
        vs.Add(Scalar(i + 1));
        batch.emplace_back(rpl.Prove(vs, nonce, msg.second, token_id), token_id);
    }

    for (size_t cap : {size_t{0}, size_t{1}, size_t{2}, size_t{3}, size_t{64}}) {
        BOOST_CHECK_MESSAGE(rpl.Verify(batch, cap), "valid batch rejected with cap " << cap);
        for (size_t bad = 0; bad < batch.size(); ++bad) {
            auto tampered = batch;
            // A proof checked under the other transcript fails verification.
            tampered[bad].transcript_v2 = !tampered[bad].transcript_v2;
            BOOST_CHECK_MESSAGE(!rpl.Verify(tampered, cap),
                                "bad proof at " << bad << " accepted with cap " << cap);
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_recovery_outcome_follows_request_order, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    // RecoverAmounts must behave like the serial loop it replaced: the first
    // request in index order that stops the batch decides the outcome, under
    // every thread cap. A Fail before a throwing request is failure() with
    // no throw; the throwing request first propagates its exception.
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    RangeProofLogic rpl;
    Scalars vs;
    vs.Add(Scalar(1));
    const bulletproofs_plus::RangeProofWithSeed<T> proof{rpl.Prove(vs, nonce, msg.second, token_id), token_id};
    const auto valid{bulletproofs_plus::AmountRecoveryRequest<T>::of(proof, nonce)};

    // No value commitments: Fail.
    auto fail{valid};
    fail.Vs.Clear();
    // One value commitment but m = 2: the z powers (size m) are multiplied
    // with the single gamma, so ConfirmSizesMatch throws.
    auto throws{valid};
    throws.m = 2;
    BOOST_REQUIRE_THROW(rpl.RecoverAmounts({throws}, 1), std::runtime_error);

    for (size_t cap : {size_t{1}, size_t{2}}) {
        BOOST_TEST_CONTEXT("cap " << cap)
        {
            bulletproofs_plus::AmountRecoveryResult<T> res{true, {}};
            BOOST_CHECK_NO_THROW(res = rpl.RecoverAmounts({valid, fail, throws}, cap));
            BOOST_CHECK(!res.is_completed);
            BOOST_CHECK(res.amounts.empty());

            BOOST_CHECK_THROW(rpl.RecoverAmounts({valid, throws, fail}, cap), std::runtime_error);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_pools_spawn_at_most_thread_cap, *boost::unit_test::precondition(CanCountThreads))
{
    // A pool given N threads runs the calling thread plus at most N - 1
    // workers, so with the caller's -par budget it never takes the host.
    // Observed from outside: the peak thread count while the pool runs.
    auto nonce = GenNonce();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    RangeProofLogic rpl;
    Scalars vs;
    vs.Add(Scalar(7));
    const bulletproofs_plus::RangeProofWithSeed<T> proof{rpl.Prove(vs, nonce, msg.second, token_id), token_id};

    // Enough copies that every worker is alive for a good while.
    const std::vector<bulletproofs_plus::RangeProofWithSeed<T>> proofs(64, proof);
    const std::vector<bulletproofs_plus::AmountRecoveryRequest<T>> reqs(
        2000, bulletproofs_plus::AmountRecoveryRequest<T>::of(proof, nonce));

    for (size_t cap : {size_t{1}, size_t{2}, size_t{3}}) {
        // Every measurement must stay within the cap; a cap above 1 is
        // remeasured until the sampler has seen each pool spawn a worker.
        bool verify_seen{false};
        bool recover_seen{false};
        for (int attempt = 0; attempt < MAX_POOL_ATTEMPTS; ++attempt) {
            const size_t verify_extra{PeakExtraThreads([&] { BOOST_CHECK(rpl.Verify(proofs, cap)); })};
            BOOST_CHECK_MESSAGE(verify_extra <= cap - 1, "Verify with cap " << cap << " ran " << verify_extra << " extra threads");
            verify_seen |= verify_extra > 0;

            const size_t recover_extra{PeakExtraThreads([&] {
                const auto res{rpl.RecoverAmounts(reqs, cap)};
                BOOST_CHECK(res.is_completed);
                BOOST_CHECK_EQUAL(res.amounts.size(), reqs.size());
            })};
            BOOST_CHECK_MESSAGE(recover_extra <= cap - 1, "RecoverAmounts with cap " << cap << " ran " << recover_extra << " extra threads");
            recover_seen |= recover_extra > 0;

            if (cap == 1 || (verify_seen && recover_seen)) break;
        }

        // The sampler did see the pool: a cap above 1 is actually used.
        if (cap > 1) {
            BOOST_CHECK_MESSAGE(verify_seen, "Verify with cap " << cap << " ran no extra threads in " << MAX_POOL_ATTEMPTS << " attempts");
            BOOST_CHECK_MESSAGE(recover_seen, "RecoverAmounts with cap " << cap << " ran no extra threads in " << MAX_POOL_ATTEMPTS << " attempts");
        }
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_transcript_v2_roundtrip, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();

    Scalars vs;
    vs.Add(Scalar(2));
    vs.Add(Scalar(5));

    RangeProofLogic rpl;

    // v1 (legacy) prove + verify still round-trips: the default path is
    // unchanged, so no existing proof is invalidated.
    auto p_v1 = rpl.Prove(vs, nonce, msg.second, token_id, Scalar(0), /*transcript_v2=*/false);
    {
        bulletproofs_plus::RangeProofWithSeed<T> s(p_v1, token_id);
        s.transcript_v2 = false;
        BOOST_CHECK(rpl.Verify(std::vector<bulletproofs_plus::RangeProofWithSeed<T>>{s}));
    }

    // v2 prove + v2 verify round-trips.
    auto p_v2 = rpl.Prove(vs, nonce, msg.second, token_id, Scalar(0), /*transcript_v2=*/true);
    {
        bulletproofs_plus::RangeProofWithSeed<T> s(p_v2, token_id);
        s.transcript_v2 = true;
        BOOST_CHECK(rpl.Verify(std::vector<bulletproofs_plus::RangeProofWithSeed<T>>{s}));
    }

    // The two transcripts are genuinely different: a v1 proof verified under
    // the v2 rule and a v2 proof verified under the v1 rule both fail. This is
    // what makes the height gate a real rule change rather than a no-op.
    {
        bulletproofs_plus::RangeProofWithSeed<T> s(p_v1, token_id);
        s.transcript_v2 = true;
        BOOST_CHECK(!rpl.Verify(std::vector<bulletproofs_plus::RangeProofWithSeed<T>>{s}));
    }
    {
        bulletproofs_plus::RangeProofWithSeed<T> s(p_v2, token_id);
        s.transcript_v2 = false;
        BOOST_CHECK(!rpl.Verify(std::vector<bulletproofs_plus::RangeProofWithSeed<T>>{s}));
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(test_range_proof_transcript_v2_binds_A, T, ArithBackends)
{
    BLSCT_ARITH_TYPES(T);
    using RangeProofLogic [[maybe_unused]] = bulletproofs_plus::RangeProofLogic<T>;
    // Regression test for the transcript ordering difference between v1 and v2.
    //
    // Under the legacy (v1) transcript, the y and z challenges are derived from
    // the value commitments alone and A is absorbed only afterwards, so (y, z)
    // do not depend on A. Under v2, A is absorbed into the transcript before y
    // and z are drawn, so (y, z) do depend on A.
    //
    // This test pins that property directly: modifying A leaves (y, z) unchanged
    // under v1 but changes them under v2.
    auto nonce = GenNonce<T>();
    auto msg = GenMsgPair();
    auto token_id = GenTokenId();
    Scalars vs;
    vs.Add(Scalar(2));

    RangeProofLogic rpl;
    const Point tamper = Point::GetBasePoint();

    // --- v1: A is NOT bound into y/z ---
    auto p1 = rpl.Prove(vs, nonce, msg.second, token_id, Scalar(0), /*transcript_v2=*/false);
    bulletproofs_plus::RangeProofWithSeed<T> s1(p1, token_id);
    s1.transcript_v2 = false;
    auto t1 = bulletproofs_plus::RangeProofWithTranscript<T>::Build(s1);

    bulletproofs_plus::RangeProofWithSeed<T> s1_tampered(p1, token_id);
    s1_tampered.transcript_v2 = false;
    s1_tampered.A = s1_tampered.A + tamper; // modify A after y,z are derived
    auto t1_tampered = bulletproofs_plus::RangeProofWithTranscript<T>::Build(s1_tampered);

    // y and z are unchanged despite A changing -> A is not bound into them.
    BOOST_CHECK(t1.y == t1_tampered.y);
    BOOST_CHECK(t1.z == t1_tampered.z);

    // --- v2: A IS bound into y/z ---
    auto p2 = rpl.Prove(vs, nonce, msg.second, token_id, Scalar(0), /*transcript_v2=*/true);
    bulletproofs_plus::RangeProofWithSeed<T> s2(p2, token_id);
    s2.transcript_v2 = true;
    auto t2 = bulletproofs_plus::RangeProofWithTranscript<T>::Build(s2);

    bulletproofs_plus::RangeProofWithSeed<T> s2_tampered(p2, token_id);
    s2_tampered.transcript_v2 = true;
    s2_tampered.A = s2_tampered.A + tamper;
    auto t2_tampered = bulletproofs_plus::RangeProofWithTranscript<T>::Build(s2_tampered);

    // y (and hence z) change with A -> A is absorbed before the challenges are
    // drawn, so the challenges are bound to A.
    BOOST_CHECK(t2.y != t2_tampered.y);
}

BOOST_AUTO_TEST_SUITE_END()
