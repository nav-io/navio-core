# curve-eval

Like-for-like benchmarks of BLSCT's group operations on BLS12-381, BLS12-461
and BN462, used by [doc/research/bls-curve-size-2026.md](../../doc/research/bls-curve-size-2026.md).

This is a standalone CMake project, **not** part of the node build. It
fetches herumi/mcl (pinned to v4.43, commit `50e4c6f`) at configure time.
The node build never touches the network.

```
cmake -S contrib/curve-eval -B build-curve-eval -DCMAKE_BUILD_TYPE=Release
cmake --build build-curve-eval -j
contrib/curve-eval/run.sh build-curve-eval out.jsonl
contrib/curve-eval/summarize.py out.jsonl [more runs...] [--blst bench.json]
```

Requirements: CMake ≥ 3.22, a C++17 compiler, python3, and LLVM's `opt` and
`llc` (`brew install llvm` or `apt install llvm`). LLVM is needed for the
512-bit mcl build: `regen_mcl_wide.sh` regenerates mcl's low-level code
above its shipped 384-bit limit.

To project onto the production backend, run the node's benchmarks with JSON
output and pass the file with `--blst`:

```
build/bin/bench_navio -filter='BLSCT(Verify|AggregateSignVerify4|RangeProofVerify|RPVerify_32|PoPSSetMemVerify_1024|HashAndMapG1|PointDeserialize)$' -output-json=bench.json
```

Files:

- `curve_eval.cpp`: the benchmark. It prints one JSON object per line.
- `run.sh`: runs every curve on each build that can host it. BLS12-381 runs
  on both builds to isolate the cost of the wider build.
- `summarize.py`: security table, BLSCT size model, measured ratios, and the
  blst projection. When given several runs it keeps the best median.
- `regen_mcl_wide.sh`: widens mcl to 512-bit fields (applied automatically
  as an ExternalProject patch step).
