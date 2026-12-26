# Generic Arith Classes

## What is it?
`Generic Arith Classes` is a loosely defined interface that consists of `Scalar`, `Point` and `Initializer` class aliases where `Scalar` class represents a scalar value and the arithmetic, `Point` class represents a curve point and the associated operations, and `Initializer` class represents initializers of the underlying libraries used by `Scalar` and `Point` classes.

## Implementation class structure
An implementation of `Generic Arith Classes` should have one top-level structure. The top-level structure should expose `Scalar`, `Point` and `Initializer` class aliases, and let each alias point to the actual implementation. Nothing else is enforced by `Generic Arith Classes` interface.

For example, [struct Blst](../arith/blst/blst.h) below is a top-level structure of the `Blst` classes. Underneath it, there exist [BlstScalar](../arith/blst/blst_scalar.h) and [BlstG1Point](../arith/blst/blst_g1point.h) which are aliases of `Scalar` and `Point`.

```c++
struct Blst
{
  using Point = BlstG1Point;
  using Scalar = BlstScalar;
};
```

`Generic Arith Classes` doesn't define how the `Blst` classes should actually be implemented.

## An implementation as an interface
[Blst](../arith/blst/blst.h) classes are designed to be generic so that it can be used to implement other cryptographic logic. So, other `Generic Arith Classes` implementations sharing the same API as [Blst](../arith/blst/blst.h) can replace [Blst](../arith/blst/blst.h) in the user classes of [Blst]().

For instance, [RangeProofLogic](../range_proof/range_proof_logic.h) that currently uses an implementation based on `blst` library can later switch to a new implementation based on `libsecp256k1` library without changing the user code aside from the type parameter as long as the new implementation has the same set of API as [Blst](../arith/blst/blst.h).

This effectively makes the [Blst](../arith/blst/blst.h) implementation an interface.

## Adding a new implementation
### Based on existing implementation
1. Copy existing top-level structure and the headers of aliased classes to a different directory.
2. Rename them.
3. Add implementation of all the functions defined in the headers.

### From scratch
Below is one way of developing a new implementation of `Generic Arith Classes`:

1. Define the top-level structure that exposes aliases to its associated `Scalar` and `Point` classes. Let each alias point to an empty class.

2. Define a user class that takes the top-level class as a type parameter.

3. Obtain `Scalar` and `Point` classes from the type parameter in the user class. If `Scalars` and/or `Points` class(es) are needed, use `Elements` class which is a helper class to generate a vector class of `Scalar` or `Point` with commonly used functions.

Below is an example taken from [range_proof_logic.h](../range_proof/range_proof_logic.h):

```c++
    template <typename T>
    RangeProofLogic<T>::RangeProofLogic()
    {
        ...
        using Scalar = typename T::Scalar;
        using Point = typename T::Point;
        using Scalars = Elements<Scalar>;
        ...
```

4. Implement logic in the user class using the `Generic Arith Classes` implementation classes adding functions to them as needed.

## Example implementation and user class
### Implementation
- [Blst](../arith/blst/blst.h) -- the top-level class of `Generic Arith Classes` implementation
- [BlstScalar](../arith/blst/blst_scalar.h) -- `Scalar` implementation of `Blst`
- [BlstG1Point](../arith/blst/blst_g1point.h) -- `Point` implementation of `Blst`

### User Class
- [RangeProofLogic](../range_proof/range_proof.h) -- User class of `Blst` classes

## Design candidates in the development process
1. Interface based on abstract classes: it requires usage of pointers that makes the code harder to write and requires memory management. It also involves a cost of vtable look-up. *Not adopted*.

2. CRTP (Curiously Recurring Template Pattern) pattern: it was hard to use for this use case involving nested classes that implemented arithmetic functions that returned an instance of a nested class. *Not adopted*.

3. Template class with associated classes: there is no interface to enforce an API and the usage will be based on duck-typing. But it allows local stack-allocated instances to be used and bears no additional run-time cost. *Adopted*.

## Curve agility: what a backend must provide

The templated proof code (range proofs, BP+, set membership, PoS, `Elements`,
the generator factories and fixed-base caches) takes every curve-dependent
constant from the backend type, so a backend for another curve (e.g. the
reserved BLS24-509, see `blsct/curve.h` and
`doc/design/blsct-curve-agility.md`) can be dropped in as a new top-level
struct. Beyond the arithmetic API of [Blst](../arith/blst/blst.h), a backend
must expose:

| Member | Meaning | BLS12-381 (`Blst`) | BLS24-509 (`Bls24`) |
|---|---|---|---|
| `T::CURVE`, `T::Traits` | `blsct::CurveId` and its `blsct::CurveTraits` | `BLS12_381` | `BLS24_509` |
| `Point::Traits`, `Scalar::Traits` | same traits as `T::Traits` (generic code that only has `Point`/`Scalar` reads them there) | | |
| `Point::SERIALIZATION_SIZE` | compressed G1 encoding | 48 | 64 |
| `Point::FP_SIZE` | big-endian Fp coordinate | 48 | 64 |
| `Point::HASH_TO_G1_DST` | RFC 9380 DST of `HashAndMap` | `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_` | `BLS_SIG_BLS24509G1_XMD:SHA-512_SVDW_RO_POP_` (provisional) |
| `Scalar::SERIALIZATION_SIZE` | canonical scalar encoding | 32 | 52 |
| `Scalar::HASH_TO_SCALAR_BYTES` | hash bytes reduced into one scalar | 32 | 64 |
| `Scalar::FromUniformBytes(Span<const uint8_t>)` | reduce a big-endian byte string of any length mod r (wide reduction) | `blst_scalar_from_be_bytes` | `bls24::Fr::from_bytes_wide` |
| `Scalar(const uint256&)` | 32-byte big-endian reduction (used by `HashToScalar` when the width is 32) | | no reduction (2^256 < r) |
| `Point::GetHashWithSalt(salt)` | must return `blsct::HashToScalar<Scalar>(digest)` | | |
| `Scalar(msg, index)` | set-membership H1..H4; a wide-r backend must reduce at least `HASH_TO_SCALAR_BYTES` of hash output | SHA-256, 32 bytes, little-endian | SHA-256 then `HashToScalar` (64 bytes, big-endian) |

Hash-to-scalar in generic code goes through `blsct::HashToScalar<Scalar>()`
([hash_to_scalar.h](hash_to_scalar.h)), including the `GEN_FIAT_SHAMIR_VAR`
transcript macro. With `HASH_TO_SCALAR_BYTES == 32` it is exactly the
historical `Scalar(hw.GetHash())`; a wider backend gets the digest expanded to
`HASH_TO_SCALAR_BYTES` and reduced with `FromUniformBytes`. The generator
salt (`Traits::GENERATOR_SALT`) seeds `GeneratorDeriver` for the range-proof
and set-membership generators, so a second curve never shares derivation
inputs with BLS12-381.

The second backend, `Bls24` ([bls24/bls24.h](bls24/bls24.h)), wraps the
in-tree BLS24-509 library (`src/bls24/`). Its explicit template
instantiations are compiled into the test-only `blsct_bls24` library (see
[bls24/instantiate/README.md](bls24/instantiate/README.md)); test_navio
and bench_navio link it, consensus targets do not. The typed tests in
`src/test/blsct` (`BOOST_AUTO_TEST_CASE_TEMPLATE(..., ArithBackends)`, see
`src/test/blsct/arith_backends.h`) run the BP+, set-membership, PoS-proof,
`Elements` and generator tests on both backends.

`FixedBaseWindow` / `FixedBaseCache` hold blst wbits tables and serve only
the `Blst` backend; another backend may provide a fixed-base `Gi`/`Hi`
hook via `T::Util::FixedBaseGiHi` (`Bls24` does, via
`Bls24Util::FixedBaseGiHi`), falling back to the generic `T::Util::MSM`
path when no fixed-base hook applies.

Not yet backend-generic (BLS12-381-only code that a second curve has to
reimplement rather than re-instantiate): the consensus BLS signature layer
(`blsct::Signature`, `PublicKey::Verify`, `PublicKeys` aggregation, which call
blst's G2 / pairing API directly; `blsct::CurveSignature<T>` in
[bls24/curve_signature.h](bls24/curve_signature.h) is the test-only
curve-parametrised version), EIP-2333 key derivation
(`eip_2333/bls12_381_keygen`), and the non-templated wallet / PoS code that
names `BlstG1Point` / `BlstScalar` directly.
