# curve-eval

Like-for-like benchmarks of BLSCT's group operations on BLS12-381, BLS12-461,
BN462, BLS12-575 (a candidate generated here), BLS24-509 and BLS48-575, used by [doc/research/bls-curve-size-2026.md](../../doc/research/bls-curve-size-2026.md).

This is a standalone CMake project, **not** part of the node build. It
fetches herumi/mcl (pinned to v4.43, commit `50e4c6f`) and relic-toolkit
(pinned to commit `534a9a6`) at configure time.
The node build never touches the network.

```
cmake -S contrib/curve-eval -B build-curve-eval -DCMAKE_BUILD_TYPE=Release
cmake --build build-curve-eval -j
contrib/curve-eval/run.sh build-curve-eval out.jsonl
contrib/curve-eval/summarize.py out.jsonl [more runs...] [--blst bench.json]
```

Requirements: CMake ≥ 3.22, a C++17 compiler, python3, LLVM's `opt` and
`llc` (`brew install llvm` or `apt install llvm`), and GMP (`brew install
gmp` or `apt install libgmp-dev`). LLVM is needed for the 512- and 576-bit
mcl builds: `regen_mcl_wide.sh` regenerates mcl's low-level code above its
shipped 384-bit limit. GMP is needed for RELIC; pass
`-DCURVE_EVAL_RELIC=OFF` to skip the RELIC curves.

To project onto the production backend, run the node's benchmarks with JSON
output and pass the file with `--blst`:

```
build/bin/bench_navio -filter='BLSCT(Verify|AggregateSignVerify4|RangeProofVerify|RPVerify_32|PoPSSetMemVerify_1024|HashAndMapG1|PointDeserialize)$' -output-json=bench.json
```

Files:

- `curve_eval.cpp`: the mcl benchmark. It prints one JSON object per line,
  starting with a self-check (subgroup orders, bilinearity) that refuses to
  benchmark a broken curve.
- `relic_eval.c`: the same benchmark on RELIC, built once per curve
  (BLS12-381, BLS24-509, BLS48-575).
- `gen_bls12.py`: searches for sparse BLS12 parameters with r ≥ 384 bits;
  it is how the BLS12-575 candidate was found (needs gmpy2).
- `run.sh`: runs every curve on each build that can host it, then the RELIC
  binaries. BLS12-381 runs on every build to isolate the cost of the wider
  build.
- `summarize.py`: security table, BLSCT size model, measured ratios, and the
  blst projection. When given several runs it keeps the best median.
- `relic_kat.c`, `bls24_ref.py`, `gen_bls24_kats.sh`: known-answer vectors
  for the BLS24-509 library in `src/bls24/`. `relic_kat.c` (target
  `relic_kat_bls24_509`) prints RELIC's values to
  `src/test/data/bls24_kat_relic.json`; `bls24_ref.py` is an independent
  pure-Python reference (stdlib only) that cross-checks every RELIC vector and
  writes the RFC 9380 hash-to-curve (SvdW) and compressed-encoding vectors to
  `src/test/data/bls24_kat_h2c.json`. `gen_bls24_kats.sh [build dir]` does
  both and fails on any disagreement (about a minute in Python). Conventions
  (tower, coefficient order, encodings) are written into the JSON headers.
  Note RELIC's pairing is the cube of the textbook optimal ate pairing (its
  final exponentiation raises to 3(p^24-1)/r), and G2 cofactor clearing is a
  psi-polynomial that is not a scalar multiplication on E'(Fp4).
- `regen_mcl_wide.sh BITS`: widens mcl to 512- or 576-bit fields (applied
  automatically as an ExternalProject patch step), including a one-line fix
  that mcl needs above 512 bits.
