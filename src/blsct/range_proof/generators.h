// Copyright (c) 2022 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NAVIO_BLSCT_RANGE_PROOF_GENERATORS_H
#define NAVIO_BLSCT_RANGE_PROOF_GENERATORS_H

#include <blsct/arith/elements.h>
#include <blsct/building_block/generator_deriver.h>
#include <blsct/range_proof/setup.h>
#include <ctokens/tokenid.h>

#include <mutex>

namespace range_proof {

template <typename T>
struct Generators {
    using Point = typename T::Point;
    using Points = Elements<Point>;

public:
    // Gi/Hi are taken and stored as pointers so the caller states explicitly
    // that the pointees must outlive this object -- passing a temporary no
    // longer compiles into a silent dangle.
    Generators(
        const Point& G,
        const Point& H,
        const Points* Gi,
        const Points* Hi
    ) : G{G}, H{H}, Gi{Gi}, Hi{Hi} {}

    Points GetGiSubset(const size_t& size) const;
    Points GetHiSubset(const size_t& size) const;

    const Point G;
    const Point H;
    // Gi/Hi are the shared 1024-point generator tables. They are held by
    // pointer, NOT by value: they are the same immutable, process-lifetime
    // GeneratorsFactory statics (m_Gi/m_Hi) for every instance, so copying them
    // (~144 KiB each, ~288 KiB per pair) into every Generators returned by
    // GetInstance was pure overhead -- and GetInstance runs once per range
    // proof on the block-verify hot path. The factory is the only constructor
    // of Generators and always passes those statics, so these never dangle.
    // The pointers themselves are const so `gens.Gi = ...` stays ill-formed,
    // as it was when these were `const Points` values.
    const Points* const Gi;
    const Points* const Hi;
};

/**
 * - G generator is derived from token_id
 * - H generator points to the base point
 * - Gi and Hi generators are derived from the base point
 *   and the default token_id at initialization time
 *
 * G is used for amounts and H is used for randomness
 * following the Bulletproofs paper
 *
 * When a tx is valid, the sum of the input and output
 * becomes zero, and that clears the G term and only
 * the H term remains.
 *
 * Since H is the base point to H, the remaining term
 * becomes the publickey and is later used later for
 * signature verification.
 */
template <typename T>
class GeneratorsFactory
{
    using Point = typename T::Point;
    using Points = Elements<Point>;
    using Seed = typename GeneratorDeriver<T>::Seed;

public:
    GeneratorsFactory();

    // derives G from the seed. other generators
    // are shared amongst all instances
    Generators<T> GetInstance(const Seed& seed) const;

private:
    inline const static GeneratorDeriver m_deriver =
        GeneratorDeriver<typename T::Point>(std::string{T::Point::Traits::GENERATOR_SALT});

    // G generators are cached
    inline static std::map<const Seed, const Point> m_G_cache;

    inline static Point m_H;
    inline static Points m_Gi;
    inline static Points m_Hi;

    inline static std::mutex m_init_mutex;
    inline static bool m_is_initialized = false;
};

}

#endif // NAVIO_BLSCT_RANGE_PROOF_GENERATORS_H
