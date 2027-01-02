// Copyright (c) 2022 The Navio developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Diverse arithmetic operations in the bls curve
// inspired by https://github.com/b-g-goodell/research-lab/blob/master/source-code/StringCT-java/src/how/monero/hodl/bulletproof/Bulletproof.java
// and https://github.com/monero-project/monero/blob/master/src/ringct/bulletproofs.cc

#ifndef NAVIO_BLSCT_ARITH_ELEMENTS_H
#define NAVIO_BLSCT_ARITH_ELEMENTS_H

#include <serialize.h>

#include <algorithm>
#include <cstddef>
#include <functional>
#include <ios>
#include <stdexcept>
#include <uint256.h>
#include <vector>

//! Deserialization failed on an element count that is out of bounds or
//! inconsistent.
class ElementCountError : public std::ios_base::failure
{
public:
    explicit ElementCountError(const char* what) : std::ios_base::failure(what) {}
};

template <typename T>
class Elements
{
public:
    using value_type = T;

    Elements() = default;
    Elements(const std::vector<T>& vec);
    Elements(const size_t& size, const T& default_value);
    Elements(const Elements& other) = default;

    T Sum() const;
    T& operator[](const size_t& index);
    T operator[](const size_t& index) const;
    size_t Size() const;
    void Add(const T& x);
    void Clear();
    bool Empty() const;
    bool Find(const T& x) const;
    std::vector<uint8_t> GetVch() const;

    void ConfirmIndexInsideRange(const size_t& index) const;
    void ConfirmSizesMatch(const size_t& other_size) const;

    /**
     * returns a geometric series of k with n terms i.e.
     * k^0, k^1, ..., k^{n-1}
     * if from_index is specified, it returns a geometrix series
     * k^{from_index}, ..., k^{from_index + n - 1}
     */
    static Elements<T> FirstNPow(const T& k, const size_t& n, const size_t& from_index = 0);

    static Elements<T> RepeatN(const T& k, const size_t& n);
    static Elements<T> RandVec(const size_t& n, bool exclude_zero = false);

    /**
     * Scalars x Scalars
     * [a1, a2] * [b1, b2] = [a1*b1, a2*b2]
     *
     * G1Points x Scalars
     * [p1, p2] * [a1, ba] = [p1*a1, p2*a2]
     */
    template <typename Scalar>
    Elements<T> operator*(const Elements<Scalar>& rhs) const;

    /**
     * Scalars x Scalar
     * [s1, s2] * s = [s1*s, s2*s]
     *
     * G1Points x Scalar
     * [p1, p2] ^ s = [p1*s, p2*s]
     */
    template <typename Scalar>
    Elements<T> operator*(const Scalar& rhs) const;

    /**
     * [p1, p2] + [q1, q2] = [p1+q1, p2+q2]
     */
    Elements<T> operator+(const Elements<T>& rhs) const;

    /**
     * [p1, p2] - [q1, q2] = [p1-q1, p2-q2]
     */
    Elements<T> operator-(const Elements<T>& rhs) const;

    /**
     * [p1, p2] - q1 = [p1-q1, p2-q1]
     */
    Elements<T> operator-(const T& rhs) const;

    Elements& operator=(const Elements& rhs) = default;

    bool operator==(const Elements<T>& rhs) const;

    bool operator!=(const Elements<T>& rhs) const;

    bool operator<=(const T& rhs) const;
    bool operator>=(const T& rhs) const;

    /**
     * Returns elements slice [fromIndex, vec.size())
     */
    Elements<T> From(size_t from_index) const;

    /**
     * Returns elements slice [0, toIndex)
     */
    Elements<T> To(size_t to_index) const;

    Elements<T> Negate() const;

    // Element-wise inverses; an empty input yields an empty result.
    Elements<T> Invert() const;

    Elements<T> Reverse() const;

    T Product() const;

    Elements<T> Square() const;

    std::string GetString(const uint8_t& radix = 16) const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ::WriteCompactSize(s, m_vec.size());
        for (auto& it : m_vec) {
            ::Serialize(s, it);
        }
    }

    // Deserialize with an explicit upper bound on the element count. Every
    // network-facing container of points/scalars has a small protocol maximum
    // (proof round counts, value counts); enforcing it at the length prefix
    // rejects oversized encodings before a single element is decoded or
    // allocated, instead of relying on the stream running dry.
    template <typename Stream>
    void UnserializeBounded(Stream& s, uint64_t max_elements)
    {
        const uint64_t v_size = ::ReadCompactSize(s);
        if (v_size > max_elements) {
            throw ElementCountError("Elements: element count exceeds protocol maximum");
        }
        Clear();
        m_vec.reserve(static_cast<size_t>(v_size));
        for (uint64_t i = 0; i < v_size; i++) {
            T n;
            ::Unserialize(s, n);
            Add(n);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t v_size = ::ReadCompactSize(s);
        Clear();
        // Do NOT pre-size the vector to `v_size`: it is attacker-controlled
        // and only range-checked against MAX_SIZE by ReadCompactSize, so a
        // 9-byte length prefix could otherwise force a multi-gigabyte
        // allocation (resize(v_size) * sizeof(T)) and OOM the node on a single
        // malformed tx/block. Instead grow incrementally, capping the
        // up-front reserve. If the stream is truncated, the per-element
        // ::Unserialize below throws before the claimed count is ever reached,
        // so memory stays bounded by what was actually delivered.
        m_vec.reserve(std::min<uint64_t>(v_size, MAX_RESERVE_ELEMENTS));
        for (uint64_t i = 0; i < v_size; i++) {
            T n;
            ::Unserialize(s, n);
            Add(n);
        }
    }

    std::vector<T> m_vec;

private:
    // Cap the speculative reserve from an untrusted length prefix.
    static constexpr uint64_t MAX_RESERVE_ELEMENTS = 1024;
};

template <typename T>
class OrderedElements
{
public:
    using value_type = T;

    OrderedElements() = default;
    OrderedElements(const std::set<T>& vec);
    // OrderedElements(const OrderedElements& other) : m_set(other.m_set) {};

    /**
     * Returns the underlying set as a sorted vector. No shuffling and no
     * size cap is applied. Callers in consensus code MUST use the
     * (seed, max_size) overload below so that the resulting vector is
     * deterministic and bounded by a chain parameter.
     */
    Elements<T> GetElements() const;

    /**
     * Deterministically shuffles the set using `seed` (typically the block
     * hash) and truncates the result to at most `max_size` elements. Both
     * `seed` and `max_size` are part of the consensus rules for any caller
     * that feeds the output into a proof, so `max_size` must come from
     * `Consensus::Params::nStakedCommitmentLimit` (or an equivalent
     * chain-bound constant). Passing zero produces an empty vector.
     */
    Elements<T> GetElements(const uint256& seed, const size_t& max_size) const;

    size_t Size() const;
    void Add(const T& x);
    void Add(const OrderedElements<T>& x);
    bool Remove(const T& x);
    void Clear();
    bool Empty() const;
    bool Exists(const T& x) const;
    std::vector<uint8_t> GetVch() const;

    std::string GetString(const uint8_t& radix = 16) const;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ::WriteCompactSize(s, m_set.size());
        for (auto& it : m_set) {
            ::Serialize(s, it);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t v_size = ::ReadCompactSize(s);
        // See Elements<T>::Unserialize. A std::set has no pre-sized buffer to
        // over-allocate, but still bound the loop by what the stream can
        // deliver: a truncated stream makes the per-element ::Unserialize
        // throw, so we never spin up to a bogus `v_size`.
        Clear();
        for (uint64_t i = 0; i < v_size; i++) {
            T n;
            ::Unserialize(s, n);
            Add(n);
        }
    }

    std::set<T> m_set;
};


#endif // NAVIO_BLSCT_ARITH_ELEMENTS_H
