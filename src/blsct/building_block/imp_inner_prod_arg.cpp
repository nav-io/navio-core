#include <blsct/arith/blst/blst.h>
#include <blsct/building_block/fiat_shamir.h>
#include <blsct/building_block/imp_inner_prod_arg.h>
#include <blsct/building_block/lazy_points.h>
#include <blsct/common.h>
#include <blsct/range_proof/setup.h>

#include <limits>
#include <stdexcept>
#include <string>

template <typename T>
std::optional<ImpInnerProdArgResult<T>> ImpInnerProdArg::Run(
    const size_t& N,
    Elements<typename T::Point>& Gi,
    Elements<typename T::Point>& Hi,
    const typename T::Point& u,
    Elements<typename T::Scalar>& a,
    Elements<typename T::Scalar>& b,
    const typename T::Scalar& c_factor,
    const typename T::Scalar& y,
    HashWriter& fiat_shamir
) {
    using Scalar = typename T::Scalar;
    using Point = typename T::Point;
    using Scalars = Elements<Scalar>;

    const Scalars y_inv_pows = Scalars::FirstNPow(y.Invert(), N);
    size_t n = N;
    size_t rounds = 0;
    ImpInnerProdArgResult<T> res;

    while (n > 1) {
        n /= 2;

        Point L = (
            LazyPoints<T>(Gi.From(n), a.To(n)) +
            LazyPoints<T>(Hi.To(n), rounds == 0 ? b.From(n) * y_inv_pows.To(n) : b.From(n)) +
            LazyPoint<T>(u, (a.To(n) * b.From(n)).Sum() * c_factor)
        ).Sum();
        Point R = (
            LazyPoints<T>(Gi.To(n), a.From(n)) +
            LazyPoints<T>(Hi.From(n), rounds == 0 ? b.To(n) * y_inv_pows.From(n) : b.To(n)) +
            LazyPoint<T>(u, (a.From(n) * b.To(n)).Sum() * c_factor)
        ).Sum();

        fiat_shamir << L;
        fiat_shamir << R;
        res.Ls.Add(L);
        res.Rs.Add(R);

        // verifier chooses random x and sends to prover
        GEN_FIAT_SHAMIR_VAR(x, fiat_shamir, retry);

        Scalar x_inv = x.Invert();

        // update Gi, Hi for the next iteration
        if (n > 1) { // if the last loop, there is no need to update Gi and Hi
            Gi = (Gi.To(n) * x_inv) + (Gi.From(n) * x);
            if (rounds == 0) {
                Hi = (Hi.To(n) * y_inv_pows.To(n) * x) + (Hi.From(n) * y_inv_pows.From(n) * x_inv);
            } else {
                Hi = (Hi.To(n) * x) + (Hi.From(n) * x_inv);
            }
        }

        // update a, b for the next iteration
        a = (a.To(n) * x) + (a.From(n) * x_inv);
        b = (b.To(n) * x_inv) + (b.From(n) * x);

        ++rounds;
    }

    res.a = a[0];
    res.b = b[0];

    return res;

retry:
    return std::nullopt;
}
template
std::optional<ImpInnerProdArgResult<Blst>> ImpInnerProdArg::Run(
    const size_t& N,
    Elements<typename Blst::Point>& Gi,
    Elements<typename Blst::Point>& Hi,
    const typename Blst::Point& u,
    Elements<typename Blst::Scalar>& a,
    Elements<typename Blst::Scalar>& b,
    const typename Blst::Scalar& c_factor,
    const typename Blst::Scalar& y,
    HashWriter& fiat_shamir
);

template <typename T>
std::vector<typename T::Scalar> ImpInnerProdArg::GenGeneratorExponents(
    const size_t& num_rounds,
    const Elements<typename T::Scalar>& xs
) {
    using Scalar = typename T::Scalar;
    using Scalars = Elements<Scalar>;

    // acc_xs[1] and xs[i]/x_invs[i] for every round below need at least one
    // round and one challenge per round, and 2^num_rounds must fit in size_t,
    // the type of the accumulator and loop sizes: at or past its bit width the
    // shift is undefined (64-bit) or the size truncates to zero (32-bit), and
    // acc_xs writes out of bounds.
    if (num_rounds == 0 || num_rounds >= std::numeric_limits<size_t>::digits || xs.Size() < num_rounds) {
        throw std::runtime_error(std::string(__func__) + ": num_rounds must be positive, below the bit width of size_t and at most the number of xs");
    }

    Scalars x_invs = xs.Invert();
    std::vector<Scalar> acc_xs(1ull << num_rounds, 1);
    acc_xs[0] = x_invs[0];
    acc_xs[1] = xs[0];

    for (size_t i = 1; i < num_rounds; ++i) {
        const size_t sl = 1ull << (i + 1);
        // Downwards, so that each parent is read before a child overwrites it.
        for (size_t parent = sl / 2; parent-- > 0;) {
            acc_xs[2 * parent + 1] = acc_xs[parent] * xs[i];
            acc_xs[2 * parent] = acc_xs[parent] * x_invs[i];
        }
    }
    return acc_xs;
};
template
std::vector<Blst::Scalar> ImpInnerProdArg::GenGeneratorExponents<Blst>(
    const size_t& num_rounds,
    const Elements<Blst::Scalar>& xs
);

template <typename T>
void ImpInnerProdArg::LoopWithYPows(
    const size_t& num_loops,
    const typename T::Scalar& y,
    std::function<void(const size_t&, const typename T::Scalar&, const typename T::Scalar&)> f
) {
    typename T::Scalar y_inv_pow(1);
    typename T::Scalar y_pow(1);
    typename T::Scalar y_inv = y.Invert();

    for (size_t i = 0; i < num_loops; ++i) {
        f(i, y_pow, y_inv_pow);
        y_inv_pow = y_inv_pow * y_inv;
        y_pow = y_pow * y;
    };
}
template
void ImpInnerProdArg::LoopWithYPows<Blst>(
    const size_t& num_loops,
    const Blst::Scalar& y,
    std::function<void(const size_t&, const Blst::Scalar&, const Blst::Scalar&)>
);

template <typename T>
std::optional<Elements<typename T::Scalar>> ImpInnerProdArg::GenAllRoundXs(
    const Elements<typename T::Point>& Ls,
    const Elements<typename T::Point>& Rs,
    HashWriter& fiat_shamir)
{
    using Scalar = typename T::Scalar;
    using Scalars = Elements<Scalar>;

    Scalars xs;

    for (size_t i = 0; i < Ls.Size(); ++i) {
        fiat_shamir << Ls[i];
        fiat_shamir << Rs[i];
        GEN_FIAT_SHAMIR_VAR(x, fiat_shamir, retry);
        xs.Add(x);
    }

    return xs;

retry:
    return std::nullopt;
}
template std::optional<Elements<Blst::Scalar>> ImpInnerProdArg::GenAllRoundXs<Blst>(
    const Elements<Blst::Point>& Ls,
    const Elements<Blst::Point>& Rs,
    HashWriter& fiat_shamir);
