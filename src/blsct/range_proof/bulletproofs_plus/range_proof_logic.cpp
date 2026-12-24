// Copyright (c) 2023 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <blsct/arith/blst/blst.h>
#include <blsct/arith/blst/blst_g1point.h>
#include <blsct/arith/blst/blst_scalar.h>
#include <blsct/building_block/fiat_shamir.h>
#include <blsct/building_block/g_h_gi_hi_zero_verifier.h>
#include <blsct/building_block/lazy_points.h>
#include <blsct/building_block/weighted_inner_prod_arg.h>
#include <blsct/common.h>
#include <blsct/range_proof/bulletproofs_plus/fixed_base_cache.h>
#include <blsct/range_proof/bulletproofs_plus/range_proof_logic.h>
#include <blsct/range_proof/common.h>
#include <blsct/range_proof/msg_amt_cipher.h>
#include <atomic>
#include <bit>
#include <exception>
#include <future>
#include <system_error>
#include <thread>
#include <type_traits>
#include <tinyformat.h>

// Bulletproofs+ implementation based on
// - https://eprint.iacr.org/2020/735.pdf
// - https://github.com/KyoohyungHan/BulletProofsPlus/tree/master


namespace bulletproofs_plus {

template <typename T>
Elements<typename T::Scalar> RangeProofLogic<T>::Compute_D(
    const Scalars& z_asc_by_2_pows,
    const Scalars& two_pows,
    const size_t& m
) {
    Scalars d;
    for (size_t i=0; i<m; ++i) {
        for (size_t j=0; j<two_pows.Size(); ++j) {
            Scalar x = z_asc_by_2_pows[i] * two_pows[j];
            d.Add(x);
        }
    }
    return d;
}
template
Elements<Blst::Scalar> RangeProofLogic<Blst>::Compute_D(
    const Elements<Blst::Scalar>& z_asc_by_2_pows,
    const Elements<Blst::Scalar>& two_pows,
    const size_t& m
);

template <typename T>
typename T::Point RangeProofLogic<T>::Compute_A_hat(
    const size_t& m,
    const size_t& mn,
    const Points& gs,
    const Points& hs,
    const Point& g,
    const Points& Vs,
    const Point& A,
    const Scalars& d,
    const Scalar& y,
    const Scalar& z,
    const Scalar& z_sq,
    const Scalar& y_to_mn_plus_1,
    const Scalars& y_asc_pows_mn,
    const Scalars& y_desc_pows_mn,
    const Scalars& z_asc_by_2_pows
) {
    Scalars ones = Scalars::RepeatN(m_common.One(), mn);
    Scalars neg_zs = Scalars::RepeatN(z.Negate(), mn);
    Scalars zs = Scalars::RepeatN(z, mn);

    Scalars v_exp;
    for (size_t i=0; i<m; ++i) {
        v_exp.Add(z_asc_by_2_pows[i] * y_to_mn_plus_1);
    }

    Scalar g_exp =
        y_asc_pows_mn.Sum() * z
        + (d.Sum() * y_to_mn_plus_1 * z).Negate()
        + (y_asc_pows_mn.Sum() * z_sq).Negate()
        ;

    LazyPoints<T> lp;
    lp.Add(A);
    lp.Add(gs, neg_zs);
    lp.Add(hs, d * y_desc_pows_mn + zs);
    lp.Add(g, g_exp);
    lp.Add(Vs, v_exp);

    // Every exponent is a Fiat-Shamir challenge or derived from one.
    return lp.SumVartime();
}

template <typename T>
Elements<typename T::Scalar> RangeProofLogic<T>::ComputeZAscBy2Pows(
    const Scalar& z,
    const size_t& m
) {
    Scalar z_sq = z.Square();
    Scalars z_asc_by_2_pows;
    {
        Scalar z_pow = z_sq;
        for (size_t i=0; i<m; ++i) {
            z_asc_by_2_pows.Add(z_pow);
            z_pow = z_pow * z_sq;
        }
    }
    return z_asc_by_2_pows;
}
template
Elements<Blst::Scalar> RangeProofLogic<Blst>::ComputeZAscBy2Pows(
    const Scalar& z,
    const size_t& m
);

template <typename T>
std::tuple<
    Elements<typename T::Scalar>,
    Elements<typename T::Scalar>,
    Elements<typename T::Scalar>,
    Elements<typename T::Scalar>,
    typename T::Scalar
> RangeProofLogic<T>::ComputePowers(
    const Scalar& y,
    const Scalar& z,
    const size_t& m,
    const size_t& n
) {
    Scalars two_pows;
    {
        Scalar two(2);
        two_pows = Scalars::FirstNPow(two, n);
    }
    size_t mn = m * n;

    // y->^mn
    Scalars y_asc_pows_mn = Scalars::FirstNPow(y, mn, 1);

    // y<-^mn
    Scalars y_desc_pows_mn = y_asc_pows_mn.Reverse();

    Scalar y_to_mn_plus_1 = y.Pow(mn + 1);

    return {
        two_pows,
        y_asc_pows_mn,
        y_desc_pows_mn,
        ComputeZAscBy2Pows(z, m),
        y_to_mn_plus_1
    };
}

template <typename T>
size_t RangeProofLogic<T>::GetNumLeadingZeros(const uint32_t& n) {
    // 0 maps to 0, not 32: kept from the hand-written loop this replaced and
    // pinned by test_range_proof_get_num_leading_zeros. Callers pass n >= 1.
    return n == 0 ? 0 : static_cast<size_t>(std::countl_zero(n));
}
template
size_t RangeProofLogic<Blst>::GetNumLeadingZeros(const uint32_t& n);

template <typename T>
std::tuple<
    Elements<typename T::Scalar>,
    Elements<typename T::Scalar>,
    Elements<typename T::Scalar>
> RangeProofLogic<T>::ComputeVeriScalars(
    const Elements<typename T::Scalar>& es,
    const size_t& mn
) {
    // inv_es_prod: 1/e_1 * 1/e_2, ..., 1/e_k
    Scalar inv_es_prod = es.Invert().Product();

    // e_i^2
    Scalars e_squares = es.Square();

    // e_i^-2
    Scalars inv_e_squares = es.Invert().Square();

    // s_vec
    // mn is m * n with both factors powers of two, so log2 is bit_width - 1.
    // Integer arithmetic, as in range_proof::Common::GetNumRoundsExclLast: a
    // floating-point step has no place in a consensus-path index.
    const uint32_t log_mn = static_cast<uint32_t>(std::bit_width(mn) - 1);

    Scalars s_vec;
    s_vec.Add(inv_es_prod);
    for (size_t i=1; i<mn; ++i) {
        uint32_t log_i = 31 - RangeProofLogic<T>::GetNumLeadingZeros(i);
        uint32_t k = 1 << log_i;
        size_t e_idx = log_mn - 1 - log_i;
        Scalar u_log_i_sq = e_squares[e_idx];
        s_vec.Add(s_vec[i - k] * u_log_i_sq);
    }

    return {
        e_squares,
        inv_e_squares,
        s_vec
    };
}

template <typename T>
RangeProof<T> RangeProofLogic<T>::Prove(
    Elements<typename T::Scalar> vs,
    const range_proof::GammaSeed<T>& nonce,
    const std::vector<uint8_t>& message,
    const Seed& seed,
    const typename T::Scalar& minValue,
    const bool transcript_v2)
{
    using Scalar = typename T::Scalar;
    using Scalars = Elements<Scalar>;

    range_proof::Common<T>::ValidateParameters(vs, message);

    const size_t num_input_values_power_of_2 =
        blsct::Common::GetFirstPowerOf2GreaterOrEqTo(vs.Size());

    RangeProof<T> proof;

    const size_t m = num_input_values_power_of_2;
    const size_t n = range_proof::Setup::num_input_value_bits;
    const size_t mn = m * n;

    auto vsOriginal = vs;

    // apply minValue
    if (!minValue.IsZero()) {
        for (size_t i = 0; i < vs.Size(); ++i) {
            vs[i] = vs[i] - minValue;
        }
    }

    // generate gammas
    Scalars gammas;
    if (std::holds_alternative<Point>(nonce.seed)) {
        for (size_t i = 0; i < num_input_values_power_of_2; ++i) {
            auto hash = nonce.GetHashWithSalt(100 + i);
            gammas.Add(hash);
        }
    } else if (std::holds_alternative<Scalars>(nonce.seed)) {
        auto vec = std::get<Scalars>(nonce.seed);
        if (vs.Size() != vec.Size()) {
            throw std::runtime_error(strprintf("%s: size of vs does not match size of gammas", __func__));
        }
        for (size_t i = 0; i < vec.Size(); ++i) {
            gammas.Add(vec[i]);
        }
    }

    // make the number of input values a power of 2 w/ 0s if needed
    while (vs.Size() < num_input_values_power_of_2) {
        vs.Add(Scalar(0));
        vsOriginal.Add(Scalar(0));
    }

    // get generators for the token_id
    range_proof::Generators<T> gens = m_common.Gf().GetInstance(seed);
    auto gs = gens.GetGiSubset(mn);
    auto hs = gens.GetHiSubset(mn);
    auto h = gens.H;
    auto g = gens.G;

    // This hash is updated for Fiat-Shamir throughout the proof
    HashWriter fiat_shamir{};

    // v2 domain separation: a context tag as the first absorbed item, so this
    // transcript cannot collide with any other proof system or version. Also
    // bind the generator seed (token id) and min_value, which under v1 were
    // pinned only through the verification equation, not the challenges. Mirror
    // exactly in RangeProofWithTranscript::Build.
    if (transcript_v2) {
        fiat_shamir << std::string("NAVIO_BULLETPROOFS_PLUS_V2");
        fiat_shamir << static_cast<uint8_t>(seed.index());
        std::visit([&](const auto& s) { fiat_shamir << s; }, seed);
        fiat_shamir << minValue;
    }

retry: // hasher is not cleared so that different hash will be obtained upon retry

    // Calculate value commitments directly form the input values
    for (size_t i = 0; i < vs.Size(); ++i) {
        auto V = (g * vsOriginal[i]) + (h * gammas[i]);
        proof.Vs.Add(V);
        fiat_shamir << V;
    }

    // Commitment to aL and aR (obfuscated with alpha). A depends only on the
    // input values and the nonce, never on y/z, so it is computed here and, in
    // v2, bound into the transcript before the y/z challenges are drawn.
    Scalar nonce_alpha = nonce.GetHashWithSalt(1);
    Scalar alpha = range_proof::MsgAmtCipher<T>::ComputeAlpha(message, vsOriginal[0], nonce_alpha);

    // Values to be obfuscated are encoded in binary and flattened to a single vector aL
    // only the first 64 bits of each Scalar<S> is picked up
    Scalars aL;                  // ** size of aL can be shorter than concat_input_values_in_bits
    for (Scalar& v : vs.m_vec) { // for each input value
        for (size_t i = 0; i < range_proof::Setup::num_input_value_bits; ++i) {
            aL.Add(v.GetSeriBit(i) ? 1 : 0);
        }
    }
    // pad 0 bits at the end if aL.size < concat_input_values_in_bits
    while (aL.Size() < mn) {
        aL.Add(0);
    }

    auto one_value_concat_bits = Scalars::RepeatN(m_common.One(), mn);

    // aR is aL - 1
    Scalars aR = aL - one_value_concat_bits;
    proof.A = (LazyPoints<T>(gs, aL) + LazyPoints<T>(hs, aR) + LazyPoint<T>(h, alpha)).Sum();

    // v2 binds A into the transcript before drawing y/z; the legacy ordering
    // absorbs it afterwards. Must mirror RangeProofWithTranscript::Build.
    if (transcript_v2) {
        fiat_shamir << proof.A;
    }

    GEN_FIAT_SHAMIR_VAR(y, fiat_shamir, retry);
    GEN_FIAT_SHAMIR_VAR(z, fiat_shamir, retry);

    Scalar tau1 = nonce.GetHashWithSalt(2);
    Scalar tau2 = nonce.GetHashWithSalt(3);
    Scalars z_pows_from_2 = Scalars::FirstNPow(z, gammas.Size(), 2);

    //proof.tau_x = (tau2 * y.Square()) + ((tau1 + msg2) * y) + (z_pows_from_2 * gammas).Sum();
    proof.tau_x = range_proof::MsgAmtCipher<T>::ComputeTauX(
        message,
        y,
        z,
        tau1,
        tau2,
        z_pows_from_2,
        gammas
    );

    if (!transcript_v2) {
        fiat_shamir << proof.A;
    }

    auto [
        two_pows,
        y_asc_pows_mn,
        y_desc_pows_mn,
        z_asc_by_2_pows,
        y_to_mn_plus_1
    ] = RangeProofLogic<T>::ComputePowers(y, z, m, n);

    Scalar z_sq = z.Square();

    Scalars d = Compute_D(
        z_asc_by_2_pows,
        two_pows,
        m
    );

    // A_hat
    Point A_hat = Compute_A_hat(
        m,
        mn,
        gs,
        hs,
        g,
        proof.Vs,
        proof.A,
        d,
        y,
        z,
        z_sq,
        y_to_mn_plus_1,
        y_asc_pows_mn,
        y_desc_pows_mn,
        z_asc_by_2_pows
    );

    Scalars ones = Scalars::RepeatN(m_common.One(), mn);

    // a_hat_L
    Scalars a_hat_L = aL - ones * z;

    // a_hat_R
    Scalars a_hat_R = aR + d * y_desc_pows_mn + ones * z;

    // alpha_hat
    proof.alpha_hat = alpha + (z_asc_by_2_pows * gammas).Sum() * y_to_mn_plus_1;

    {
        auto res = WeightedInnerProdArg::Run<T>(
            mn,
            y,
            gs,
            hs,
            g,
            h,
            A_hat, // P
            a_hat_L,
            a_hat_R,
            proof.alpha_hat,
            fiat_shamir
        );
        if (res == std::nullopt) goto retry;

        proof.Ls = res.value().Ls;
        proof.Rs = res.value().Rs;
        proof.A_wip = res.value().A;
        proof.B = res.value().B;
        proof.r_prime = res.value().r_prime;
        proof.s_prime = res.value().s_prime;
        proof.delta_prime = res.value().delta_prime;
    }
    return proof;
}
template RangeProof<Blst> RangeProofLogic<Blst>::Prove(
    Elements<Blst::Scalar>,
    const range_proof::GammaSeed<Blst>&,
    const std::vector<uint8_t>&,
    const Seed&,
    const Blst::Scalar&,
    const bool);

template <typename T>
bool RangeProofLogic<T>::VerifyProofs(
    const std::vector<RangeProofWithTranscript<T>>& proof_transcripts,
    size_t threads)
{
    using Scalar = typename T::Scalar;
    using Scalars = Elements<Scalar>;

    std::atomic<bool> abort_flag(false);
    auto verify_one = [this, &proof_transcripts, &abort_flag](size_t idx) -> bool {
        if (abort_flag.load()) return false; // Early exit if another task has already failed

        const RangeProofWithTranscript<T>& pt = proof_transcripts[idx];
        if (pt.proof.Ls.Size() != pt.proof.Rs.Size()) return false;

        // The prover's commitments A, A_wip and B are never the identity for
        // an honestly generated proof (each carries a fresh random blinding
        // term); an identity point contributes nothing to the final
        // multi-scalar check, so reject such encodings outright instead of
        // running the verification equation on them.
        if (pt.proof.A.IsZero() || pt.proof.A_wip.IsZero() || pt.proof.B.IsZero()) return false;

        range_proof::Generators<T> gens = m_common.Gf().GetInstance(pt.proof.seed);

        auto h = gens.H;
        auto g = gens.G;

        auto [two_pows,
              y_asc_pows_mn,
              y_desc_pows_mn,
              z_asc_by_2_pows,
              y_to_mn_plus_1] = RangeProofLogic<T>::ComputePowers(pt.y, pt.z, pt.m, pt.n);

        // Compute: z^2 * 1, ..., z^2 * 2^n-1, z^4 * 1, ..., z^4 * 2^n-1, z^6 * 1, ...
        Scalars z_times_two_pows;
        {
            for (const auto& z_pow : z_asc_by_2_pows.m_vec) {
                for (const auto& two_pow : two_pows.m_vec) {
                    z_times_two_pows.Add(z_pow * two_pow);
                }
            }
        }

        // Compute scalars for verification
        auto [e_squares,
              e_inv_squares,
              s_vec] = RangeProofLogic<T>::ComputeVeriScalars(pt.es, pt.mn);

        Scalars s_prime_vec = s_vec.Reverse();
        Scalar inv_final_e = pt.e_last_round.Invert();
        Scalar final_e_sq = pt.e_last_round.Square();
        Scalar inv_final_e_sq = final_e_sq.Invert();
        Scalar r_prime_inv_final_e_y = pt.proof.r_prime * inv_final_e * pt.y;
        Scalar s_prime_inv_final_e = pt.proof.s_prime * inv_final_e;
        Scalars inv_y_asc_pows_mn = Scalars::FirstNPow(pt.y.Invert(), pt.mn, 1); // skip first 1

        // Compute generator exponents
        Scalars gs_exp;
        {
            Scalar minus_z = pt.z.Negate();
            for (size_t i = 0; i < pt.mn; ++i) {
                Scalar s = s_vec[i];
                Scalar inv_y_pow = inv_y_asc_pows_mn[i];
                gs_exp.Add(minus_z + s.Negate() * inv_y_pow * r_prime_inv_final_e_y);
            }
        }

        Scalars hs_exp;
        {
            Scalar neg_s_prime_inv_final_e = s_prime_inv_final_e.Negate();
            for (size_t i = 0; i < pt.mn; ++i) {
                Scalar rev_s = s_vec[pt.mn - 1 - i];
                Scalar z_times_two_pow = z_times_two_pows[i];
                Scalar y_pow_desc = y_desc_pows_mn[i];
                hs_exp.Add(
                    neg_s_prime_inv_final_e * rev_s + z_times_two_pow * y_pow_desc + pt.z);
            }
        }

        Scalar g_exp =
            pt.proof.r_prime.Negate() * pt.proof.s_prime * pt.y * inv_final_e_sq + (y_asc_pows_mn.Sum() * (pt.z + pt.z.Square().Negate()) + y_to_mn_plus_1.Negate() * pt.z * two_pows.Sum() * z_asc_by_2_pows.Sum());
        Scalar h_exp = pt.proof.delta_prime.Negate() * inv_final_e_sq;

        Scalars vs_exp;
        {
            for (const auto& x : z_asc_by_2_pows.m_vec) {
                vs_exp.Add(x * y_to_mn_plus_1);
            }
        }

        LazyPoints<T> lp;
        lp.Add(pt.proof.A);
        lp.Add(pt.proof.A_wip, pt.e_last_round.Invert());
        lp.Add(pt.proof.B, pt.e_last_round.Square().Invert());
        lp.Add(g, g_exp);
        lp.Add(h, h_exp);
        lp.Add(pt.proof.Ls, static_cast<const Scalars&>(e_squares));
        lp.Add(pt.proof.Rs, e_inv_squares);

        // Fixed-base fast path: the Gi/Hi multi-scalar terms multiply against the
        // process-wide immutable range-proof generators, so an optional
        // precomputed window table can serve them faster than the generic MSM,
        // which rebuilds its NAF tables on every proof. The windowed result is
        // bit-identical to mulVecMT (EC addition is associative/commutative), so
        // the consensus verdict is unchanged. Used unless -blsctfixedbase=0, and
        // only when the proof's aggregated length fits the tabled generator prefix.
        bool used_fixed_base = false;
        Point fixed_base_sum; // identity
        // FixedBaseCache holds blst wbits tables for the BLS12-381 backend;
        // another backend may provide T::Util::FixedBaseGiHi (Bls24 does).
        // Keyed on the point type rather than on T: the Bls24 instantiation
        // TU redefines the token Blst as Bls24.
        if constexpr (std::is_same_v<typename T::Point, BlstG1Point>) {
            auto& fbc = FixedBaseCache::Get();
            fbc.MaybeInit(gens);
            if (fbc.Enabled() && pt.mn <= fbc.Prefix()) {
                fixed_base_sum = fbc.Gi().MSM(gs_exp, pt.mn) + fbc.Hi().MSM(hs_exp, pt.mn);
                used_fixed_base = true;
            }
        } else if constexpr (requires { T::Util::FixedBaseGiHi(gens, gs_exp, hs_exp, pt.mn); }) {
            // A backend's own fixed-base tables (Bls24); same sum, nullopt
            // when they cannot serve this proof.
            if (const auto s = T::Util::FixedBaseGiHi(gens, gs_exp, hs_exp, pt.mn)) {
                fixed_base_sum = *s;
                used_fixed_base = true;
            }
        }
        if (!used_fixed_base) {
            // Materialized only on this path: the fast path never touches the
            // subset copies.
            lp.Add(gens.GetGiSubset(pt.mn), gs_exp);
            lp.Add(gens.GetHiSubset(pt.mn), hs_exp);
        }

        for (size_t i = 0; i < pt.proof.Vs.Size(); ++i) {
            lp.Add(LazyPoint<T>(pt.proof.Vs[i] - (gens.G * pt.proof.min_value), vs_exp[i]));
        }

        Point total = lp.SumVartime(); // verifier: public scalars only
        if (used_fixed_base) total = total + fixed_base_sum;
        if (!total.IsZero()) {
            abort_flag.store(true); // Signal abort if verification fails
            return false;
        }

        return true;
    };

    // Bounded worker pool: one thread per proof would spawn thousands of OS
    // threads on an aggregated block and oversubscribe the host. Cap the pool
    // at `threads` (the caller's parallelism budget, e.g. -par on the connect
    // path; 0 means hardware_concurrency()) and pull work indices off an
    // atomic counter, mirroring RecoverAmounts below. Exceptions are captured
    // per slot and rethrown after the join so a bad_alloc / inversion error
    // propagates to the caller instead of reaching std::terminate.
    const size_t n = proof_transcripts.size();
    // uint8_t, not bool: workers write distinct slots concurrently, and
    // std::vector<bool> packs several slots into one byte, so those writes
    // would be racing read-modify-writes on shared storage.
    std::vector<uint8_t> results(n, 0);
    std::vector<std::exception_ptr> errors(n);
    auto do_one = [&](size_t idx) {
        try {
            results[idx] = verify_one(idx);
        } catch (...) {
            errors[idx] = std::current_exception();
        }
    };

    const size_t nthreads = blsct::Common::PoolThreads(threads, n);
    if (nthreads <= 1) {
        for (size_t idx = 0; idx < n; ++idx) do_one(idx);
    } else {
        std::atomic<size_t> next{0};
        auto worker = [&]() {
            for (;;) {
                const size_t idx = next.fetch_add(1, std::memory_order_relaxed);
                if (idx >= n) return;
                do_one(idx);
            }
        };
        std::vector<std::thread> pool;
        pool.reserve(nthreads - 1);
        for (size_t t = 1; t < nthreads; ++t) {
            // Spawning can fail under resource pressure (std::system_error).
            // Letting it escape would destroy `pool` with joinable threads and
            // std::terminate; instead run with the workers we did get -- the
            // shared counter means this thread and those drain every index.
            try {
                pool.emplace_back(worker);
            } catch (const std::system_error&) {
                break;
            }
        }
        worker();
        for (auto& th : pool) th.join();
    }

    for (auto& e : errors) {
        if (e) std::rethrow_exception(e);
    }
    for (uint8_t ok : results) {
        if (!ok) return false;
    }

    return true;
}
template bool RangeProofLogic<Blst>::VerifyProofs(
    const std::vector<RangeProofWithTranscript<Blst>>&,
    size_t
);

template <typename T>
bool RangeProofLogic<T>::Verify(
    const std::vector<RangeProofWithSeed<T>>& proofs,
    size_t threads)
{
    range_proof::Common<T>::ValidateProofsBySizes(proofs);

    std::vector<RangeProofWithTranscript<T>> proof_transcripts;
    size_t max_num_rounds = 0;

    for (const RangeProofWithSeed<T>& proof : proofs) {
        // update max # of rounds and sum of all V bits
        max_num_rounds = std::max(max_num_rounds, proof.Ls.Size());

        // derive transcript from the proof
        auto proof_transcript = RangeProofWithTranscript<T>::Build(proof);
        proof_transcripts.push_back(proof_transcript);
    }


    return VerifyProofs(
        proof_transcripts, threads);
}
template bool RangeProofLogic<Blst>::Verify(
    const std::vector<RangeProofWithSeed<Blst>>&, size_t);

template <typename T>
AmountRecoveryResult<T> RangeProofLogic<T>::RecoverAmounts(
    const std::vector<AmountRecoveryRequest<T>>& reqs,
    size_t threads
) {
    using Scalar = typename T::Scalar;
    using Point = typename T::Point;

    // Each request is recovered independently, so fan the loop out across a
    // bounded worker pool (a wallet rescan can pass thousands of outputs, so we
    // must NOT spawn one thread per request) of at most `threads` workers (the
    // wallet passes -par). Each request resolves to Fail
    // (malformed sizes -> the whole batch fails, preserving the original
    // early-return semantics), Skip (not a recoverable single-value proof), or
    // Ok with the recovered data. Results are written to a per-index slot so
    // the successful set is assembled in request order, deterministically.
    enum class St { Ok, Skip, Fail };
    struct One { St st{St::Skip}; range_proof::RecoveredData<T> data; };
    const size_t n = reqs.size();
    std::vector<One> results(n);

    auto recover_one = [&](size_t req_idx) -> One {
        const AmountRecoveryRequest<T>& req = reqs[req_idx];
        range_proof::Generators<T> gens = m_common.Gf().GetInstance(req.seed);
        Point g = gens.G;
        Point h = gens.H;

        // failure if sizes of Ls and Rs differ or Vs is empty
        auto Ls_Rs_valid = req.Ls.Size() > 0 && req.Ls.Size() == req.Rs.Size();
        if (req.Vs.Size() == 0 || !Ls_Rs_valid) {
            return One{St::Fail, {}};
        }
        // recovery can only be done when the number of value commitment is 1
        if (req.Vs.Size() != 1) {
            return One{St::Skip, {}};
        }

        Scalar gamma_vs0 = req.nonce.GetHashWithSalt(100); // gamma for vs[0]

        auto [
            _two_pows, // unused
            _y_asc_pows_mn, // unused
            _y_desc_pows_mn,  // unused
            z_asc_by_2_pows,
            y_to_mn_plus_1
        ] = RangeProofLogic<T>::ComputePowers(req.y, req.z, req.m, req.n);

        // msg1 and vs[0] are embedded to alpha_hat as follows:
        // - msg1_vs0 = (msg1 << 64 | 64-bit vs[0])
        // - alpha = nonce_1 + msg1_vs0
        // - alpha_hat = alpha + alpha_hat_sum
        // so,
        // alpha_hat = nonce_1 + msg1_vs0 + alpha_hat_sum
        // msg1_vs0 = alpha_hat - nonce_1 - alpha_hat_sum
        Scalar msg1_vs0;
        {
            Scalar alpha_hat_sum;
            {
                Scalars gammas;
                gammas.Add(gamma_vs0);
                alpha_hat_sum = (z_asc_by_2_pows * gammas).Sum() * y_to_mn_plus_1;
            }
            Scalar nonce_1 = req.nonce.GetHashWithSalt(1);
            msg1_vs0 = req.alpha_hat - nonce_1 - alpha_hat_sum;
        }
        Scalar tau1 = req.nonce.GetHashWithSalt(2);
        Scalar tau2 = req.nonce.GetHashWithSalt(3);

        auto maybe_msg_amt = range_proof::MsgAmtCipher<T>::Decrypt(
            msg1_vs0,
            gamma_vs0,
            tau1,
            tau2,
            req.tau_x,
            req.y,
            req.z,
            m_common.Uint64Max(),
            h,
            g,
            req.Vs[0]
        );
        if (maybe_msg_amt == std::nullopt) {
            return One{St::Skip, {}};
        }
        const auto& msg_amt = maybe_msg_amt.value();

        auto x = range_proof::RecoveredData<T>(
            req.id,
            msg_amt.amount,
            req.nonce.GetHashWithSalt(100), // gamma for vs[0]
            msg_amt.msg
        );
        return One{St::Ok, x};
    };

    // recover_one runs on worker threads; wallet-scan input is chain data, so
    // an exception inside it (field inverse of zero, malformed decode,
    // bad_alloc) must NOT reach std::terminate. Capture it per slot and rethrow
    // the first after join, matching the serial loop's propagate-to-the-caller.
    std::vector<std::exception_ptr> errors(n);
    auto do_one = [&](size_t i) {
        try {
            results[i] = recover_one(i);
        } catch (...) {
            errors[i] = std::current_exception();
        }
    };

    const size_t nthreads = blsct::Common::PoolThreads(threads, n);
    if (nthreads <= 1) {
        for (size_t i = 0; i < n; ++i) do_one(i);
    } else {
        std::atomic<size_t> next{0};
        auto worker = [&]() {
            for (;;) {
                const size_t i = next.fetch_add(1, std::memory_order_relaxed);
                if (i >= n) return;
                do_one(i);
            }
        };
        std::vector<std::thread> pool;
        pool.reserve(nthreads - 1);
        for (size_t t = 1; t < nthreads; ++t) {
            // Same spawn-failure fallback as VerifyProofs: a std::system_error
            // escaping here would destroy `pool` with joinable threads and
            // std::terminate, while the shared counter lets the workers we did
            // get drain every index.
            try {
                pool.emplace_back(worker);
            } catch (const std::system_error&) {
                break;
            }
        }
        worker();
        for (auto& th : pool) th.join();
    }

    // Assemble in request order, reproducing the serial loop's short-circuit:
    // it processed requests in order and stopped at the FIRST that terminated
    // it -- a thrown exception (propagated) or a Fail (returns failure()) --
    // never consulting later requests. A single index-ordered pass keeps that
    // contract; scanning all errors first (as an earlier version did) would let
    // a later request's exception win over an earlier Fail, changing which
    // outcome the caller sees.
    std::vector<range_proof::RecoveredData<T>> xs;
    for (size_t i = 0; i < n; ++i) {
        if (errors[i]) std::rethrow_exception(errors[i]);
        if (results[i].st == St::Fail) return AmountRecoveryResult<T>::failure();
        if (results[i].st == St::Ok) xs.push_back(std::move(results[i].data));
    }
    return {
        true,
        xs
    };
}
template AmountRecoveryResult<Blst> RangeProofLogic<Blst>::RecoverAmounts(
    const std::vector<AmountRecoveryRequest<Blst>>&,
    size_t
);

} // namespace bulletproofs_plus

