# Bls24 explicit instantiations

The BLSCT proof templates (`Elements<T>`, `RangeProofLogic<T>`,
`SetMemProofProver<T>`, ...) are defined in `.cpp` files and explicitly
instantiated there for `Blst` only. Consensus code links those objects
through `navio_blsct_core`.

Each file here compiles one of those sources a second time, into the
test-only `blsct_bls24` library, with the token `Blst` redefined to
`Bls24` (and, for `elements.cpp`, `BlstG1Point`/`BlstScalar` to the Bls24
types). Every explicit instantiation in the source then names the Bls24
backend instead. The source's headers are included first, before the
macro, so their include guards keep `struct Blst` and every header-level
use of it intact; only the source file's own text is re-targeted.

Why this and not an `#ifdef` list in every source file:

- the consensus sources stay byte-for-byte what they are, apart from two
  small changes that are no-ops for Blst: `elements.cpp` gives its seed
  helpers internal linkage, and the BP+ verifier keys its fixed-base fast
  path on `T::Point == BlstG1Point` instead of `T == Blst`;
- nothing in `navio_blsct_core` (and so nothing in validation, the mempool
  or the wallet) references a BLS24-509 symbol;
- at fork time, when consensus needs `Bls24`, these wrappers can move
  into `navio_blsct_core` as they are; no instantiation site has to be
  edited.

Rules for the wrapped sources: non-template definitions must have internal
linkage (or they collide with the `navio_blsct_core` copy), and code
outside explicit instantiations must not name `Blst` (it would silently
become `Bls24` here). Each wrapper's include list must match its source's.

Only the Bulletproofs+ stack is wrapped. The legacy Bulletproofs
(`range_proof/bulletproofs/`) and the PoS/consensus layers
(`pos/proof.cpp`, signatures, keys) are not.
