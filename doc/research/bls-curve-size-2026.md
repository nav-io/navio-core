# BLSCT curve size after the December 2026 ECC disclosures

Status: research and proposal. **No consensus change in this document or the PR
that adds it.** Measurements were taken on 2026-12-07 (round 1), 2026-12-08
(round 2: the curves with at least 128 bits under ∛n), 2026-12-17 (round 3:
quiet-host rerun) and 2026-12-22 (round 4: the in-tree BLS24-509 backend against
blst).

## Summary

- **What is confirmed.** On 2 December 2026 the NSA told National Security
  Systems owners to "immediately accelerate the transition to post-quantum
  cryptography" (PP-26-4956). Its inventory checklist lists "elliptic curves
  other than P-384 or P-521" and "pairing-based cryptography" as not approved.
  On 5 December Anthropic and OpenAI jointly reported "weaknesses in some of the
  cryptography that protects the internet" without naming an algorithm.
- **What is not confirmed.** That anyone can solve the elliptic-curve discrete
  log problem (ECDLP) faster than generic √n. The "n/2 → n/3" claim, an O(∛n)
  attack, is speculation by Justin Drake, Alfred Menezes and others. The only
  published cube-root method (Bernstein–Lange 2013) needs a precomputation of
  about n^(2/3) and is impractical. Papers that build on AI-found algorithms
  claim no advantage at real key sizes.
- **Why it matters to Navio anyway.** Every BLSCT primitive is a discrete log in
  BLS12-381's 255-bit groups: spend keys, view keys, Pedersen binding (supply
  integrity), Bulletproofs+ soundness, PoPS staking proofs and BLS signatures.
  Generic attacks give about 127 bits; a cube-root attack would give **about 85
  bits**, within reach of a nation state. The pairing target group is already
  estimated at 117–126 bits, below the 128 it was designed for.
- **Which curve fixes that.** Under a cube-root attack, 128 bits needs a group
  order of at least 384 bits. BLS12-461 does not reach it (r = 308 bits, about
  102 under ∛n). Four candidates do: BN462, a BLS12 curve with a 575-bit field
  generated for this study (BLS12-575), BLS24-509 and BLS48-575.
- **Preferred contingency: BLS24-509.** r = 409 bits (136 under ∛n), a target
  group designed for the 192-bit level, and the lowest G1 cost of the four:
  **about 2.25x** on G1 multi-scalar multiplications (quiet-host rerun, the same
  on arm64 and x86-64). The in-tree backend (round 4) measures **1.9–2.25x** on
  range-proof verification, which dominates block validation, and 3.4–3.7x on
  PoPS set-membership verification, which has no fixed-base tables yet. Its
  costs are in G2 and the pairing: signature verification was projected at about
  4.1–4.4x and measures **4.7–5.9x** on the in-tree backend, the pairing alone
  5.4–6.9x and G2 scalar multiplication (signing) 6.2–8.8x; and in G2 size (256
  bytes). A block carries two aggregate signatures (the coinbase's and the
  merged user transaction's), so that is about +320 bytes and two signature
  checks per block. BLSCT transactions get **about 43% larger**.
- **Why not the others.** BN462 is about 2.5x on G1, has the thinnest margin in
  the target group (134), and mcl, its only maintained implementation, marks it
  deprecated. BLS12-575 keeps today's tower shape but is 3–4.7x on everything
  and is a curve nobody else uses. BLS48-575 costs about 3.4x on G1 and 15–19x
  on signatures. (An earlier, noisy run had put its G1 cost level with
  BLS24-509's; the quiet-host rerun does not.)
- **No production library implements any of them.** blst, Navio's backend, is
  BLS12-381 only. A curve change means a new blst-style backend for the chosen
  curve.
- **It does not help against quantum computers.** Shor's cost grows roughly
  linearly with the group size, so 462 bits costs an attacker about twice as
  much as 255. The NSA advisory rejects pairing-based cryptography at any size.
- **Recommendation.** Don't fork to a bigger curve on a rumor. Make the curve
  swappable and keep a BLS24-509 backend ready as a contingency with an explicit
  trigger. Put the main effort into the hash-anchored output and post-quantum
  spend path, the same route Chia's drafts take. That path covers both the
  cube-root scenario and quantum computers, which no curve choice does.

## 1. What changed in late 2026

| Date           | Event                                                                                                                                                           | Status                         |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 2026-03-30     | Google Quantum AI: 256-bit ECDLP with ~1,200–1,450 logical qubits, < 500k physical                                                                              | resource estimate              |
| 2026-10        | Anthropic and OpenAI release counting engines that refute the exponential-time hypothesis (ETH); follow-up ECDLP papers from Bochum/MPI, Kaarelson and Zhejiang | no advantage at real key sizes |
| 2026-11-30     | Anthropic: four papers on a theoretical quantum attack on structured lattices (ML-KEM, ML-DSA)                                                                  | "galactic" scale, per CIRG     |
| 2026-12-02     | NSA PP-26-4956, "Immediate Actions to Push Toward Post-Quantum"                                                                                                 | official                       |
| 2026-12-03..06 | Drake, Menezes, Guillemet: signs "consistent with an O(∛n) attack"; Vitalik: BLS12-381 "maybe within nation-state reach", BN254 at about 78 bits                | speculation                    |
| 2026-12-05     | Anthropic/OpenAI joint statement on weaknesses "in the underlying mathematics"                                                                                  | no algorithm named             |

The NSA advisory sets no new deadline. The existing CNSA 2.0 dates still apply:
new acquisitions comply from 2027, and legacy equipment goes by 2030.

### The cube-root scenario

The generic lower bound (Shoup 1997) is about √r group operations, so a
cube-root attack would have to either:

1. **Exploit curve structure.** That is unknown and would be a major result.
2. **Use a precomputation** that amortizes across keys, like Bernstein–Lange
   (Asiacrypt 2013). For a 256-bit group that is about 2^170 precomputation and
   a 2^85-point table, then about 2^86 per key. Koblitz–Menezes (2015) called a
   variant with "far less precomputation" conceivable.

In case 2, the precomputation is per group. Every Navio key and commitment lives
in the same two groups, so a single precomputation would serve every user. That
is the worst case for a chain with one fixed curve.

## 2. What each threat breaks in BLSCT

| Asset                                   | Hardness assumption                       | 255-bit r, generic | 255-bit r, ∛n    | Effect if broken             |
| --------------------------------------- | ----------------------------------------- | ------------------ | ---------------- | ---------------------------- |
| Spend keys (one-time stealth keys, BLS) | ECDLP in G1                               | 127                | 85               | theft                        |
| View keys / stealth scanning            | CDH in G1                                 | 127                | 85               | deanonymization, retroactive |
| Pedersen commitments, Bulletproofs+     | DL relation between generators            | 127                | 85               | **undetectable inflation**   |
| BLS signature unforgeability            | co-CDH; pairing-target-group DLP (exTNFS) | min(127, 117–126)  | min(85, 117–126) | forged spends and blocks     |
| PoPS staking proofs                     | DL in G1                                  | 127                | 85               | forged staking eligibility   |

Hiding amounts doesn't depend on any of this: Pedersen commitments are perfectly
hiding, so amounts stay private. Their binding, and with it supply integrity,
breaks.

## 3. Candidate curves

| Curve                      | p (bits) | r (bits) | k   | √r  | ∛r      | target group (exTNFS) | libraries                |
| -------------------------- | -------- | -------- | --- | --- | ------- | --------------------- | ------------------------ |
| BLS12-381 (current)        | 381      | 255      | 12  | 127 | **85**  | 117–126               | blst, mcl, many          |
| BLS12-461                  | 461      | 308      | 12  | 154 | **102** | ~128                  | mcl (deprecated), MIRACL |
| BN462                      | 462      | 462      | 12  | 231 | **154** | 134                   | mcl (deprecated), MIRACL |
| BLS12-575 (generated here) | 575      | 385      | 12  | 192 | **128** | ~140 (extrapolated)   | mcl (generic BLS12 path) |
| BLS24-509                  | 509      | 409      | 24  | 204 | **136** | 192 level             | RELIC                    |
| BLS48-575                  | 575      | 512      | 48  | 256 | 170     | 256 level             | RELIC                    |
| BLS48-581                  | 581      | 518      | 48  | 259 | 172     | 256 level             | RELIC, MIRACL            |

Sources: draft-irtf-cfrg-pairing-friendly-curves-16 (Nov 2026) recommends
**BLS12-381 and BN462 at 128 bits** (BN462: "134-bit security level [GMT19], so
may be more resistant to future small improvements to the exTNFS attack") and
BLS48-581 at 256 bits, with no 192-bit recommendation. The April 2026 CFRG
thread proposes BN446, BLS48-575 and BLS24-509 as alternatives; none is adopted.
Round 2 benchmarks BLS24-509 and BLS48-575 (RELIC's 256-bit-level curve;
BLS48-581 is not in RELIC, and the two differ little in cost).

**BLS12 curves scale badly against ∛n.** Their group order is only 2/3 of the
field size, so reaching r ≥ 384 bits needs p ≈ 576 bits. BN curves have r = p,
so BN462 gives the most discrete-log margin per field bit. BN462 is also the
only 128-bit alternative the CFRG draft recommends, but mcl, the one maintained
library that implements it, now marks it deprecated.

**BLS12-575** was generated for this study with
`contrib/curve-eval/gen_bls12.py`, to test whether staying in the BLS12 family
(same tower, same formulas as today) is viable at r ≥ 384 bits:

- z = 2^96 + 2^70 + 2^69 (Hamming weight 3), b = 4, M-type twist with ξ = 1 + i,
  as BLS12-381;
- p = 575 bits, r = 385 bits, cofactor 191 bits;
- checked: p, r prime, G1 order p + 1 − t, and (by curve_eval's self-check) G2
  subgroup order and a bilinear, non-degenerate pairing;
- **not** checked: twist and subgroup security, and an exTNFS estimate for this
  p. The ~140 figure is extrapolated from published BLS12 estimates and must not
  be relied on.

**BLS24-509** and **BLS48-575** move G2 to a degree-4 or degree-8 extension
field. That makes G2 points 4x or 8x a field element (256 and 576 bytes) and G2
and pairing arithmetic correspondingly dearer, while G1, where all of BLSCT's
per-output work lives, stays a curve over the base field.

## 4. Measurements

### Method

- **Library and builds.** Every curve runs on the same library, herumi/mcl v4.43
  (pinned by commit; tagged 2026-11-11), so the ratios between curves are
  like-for-like.
  - mcl fixes the maximum field size at build time: BLS12-381 runs on a 384-bit
    build (the reference) and on a 512-bit build.
  - The 512-bit build needs mcl's generated low-level code regenerated with LLVM
    (`contrib/curve-eval/regen_mcl_wide.sh`).
  - Comparing BLS12-381 across the two builds shows the wider build itself costs
    little.
- **Host and noise handling.** Apple M2 Max, a shared desktop with other load.
  Each operation's time is the median of 9 batches; in round 1 the suite was run
  four times (round 2, below, three times) and the best median kept, since
  background load only adds time.
- **Caveat.** mcl on arm64 uses its portable LLVM path; on x86-64 it JITs with
  Xbyak and is much faster in absolute terms. Absolute times here are
  pessimistic and are **not** Navio's production numbers. Use the ratios.
- **Reproduce:**
  ```
  cmake -S contrib/curve-eval -B build-curve-eval -DCMAKE_BUILD_TYPE=Release
  cmake --build build-curve-eval -j
  contrib/curve-eval/run.sh build-curve-eval out.jsonl
  contrib/curve-eval/summarize.py out.jsonl [--blst bench.json]
  ```

### Results

| op                       | BLS12-381 (384 build) | BLS12-381 | BLS12-461 | BN462     | BLS12-461 / BLS12-381 | BN462 / BLS12-381 |
| ------------------------ | --------------------- | --------- | --------- | --------- | --------------------- | ----------------- |
| aggregate_verify n=2     | 892.9 µs              | 859.5 µs  | 2.70 ms   | 2.46 ms   | 3.14x                 | 2.87x             |
| aggregate_verify n=16    | 3.35 ms               | 3.68 ms   | 9.13 ms   | 10.11 ms  | 2.48x                 | 2.75x             |
| aggregate_verify n=128   | 23.23 ms              | 24.06 ms  | 57.76 ms  | 72.83 ms  | 2.40x                 | 3.03x             |
| final_exp                | 293.5 µs              | 286.5 µs  | 1.01 ms   | 482.1 µs  | 3.51x                 | 1.68x             |
| fr_inv                   | 1.6 µs                | 1.5 µs    | 1.9 µs    | 3.1 µs    | 1.27x                 | 2.11x             |
| fr_mul                   | 26 ns                 | 24 ns     | 53 ns     | 69 ns     | 2.21x                 | 2.88x             |
| g1_add                   | 612 ns                | 576 ns    | 952 ns    | 1.0 µs    | 1.65x                 | 1.76x             |
| g1_deserialize_checked   | 80.4 µs               | 82.0 µs   | 141.4 µs  | 313.7 µs  | 1.72x                 | 3.82x             |
| g1_deserialize_unchecked | 21.8 µs               | 21.4 µs   | 34.0 µs   | 36.2 µs   | 1.59x                 | 1.70x             |
| g1_hash_to_curve         | 121.9 µs              | 123.5 µs  | 195.7 µs  | 92.8 µs   | 1.59x                 | 0.75x             |
| g1_msm n=64              | 1.62 ms               | 1.43 ms   | 2.86 ms   | 4.26 ms   | 2.00x                 | 2.97x             |
| g1_msm n=256             | 3.99 ms               | 4.23 ms   | 7.66 ms   | 10.17 ms  | 1.81x                 | 2.40x             |
| g1_msm n=1024            | 11.65 ms              | 12.57 ms  | 21.56 ms  | 31.31 ms  | 1.72x                 | 2.49x             |
| g1_msm n=4096            | 36.49 ms              | 38.25 ms  | 68.24 ms  | 100.04 ms | 1.78x                 | 2.62x             |
| g1_mul                   | 71.1 µs               | 65.1 µs   | 133.1 µs  | 175.5 µs  | 2.04x                 | 2.69x             |
| g2_hash_to_curve         | 227.8 µs              | 217.0 µs  | 370.8 µs  | 313.2 µs  | 1.71x                 | 1.44x             |
| g2_mul                   | 132.9 µs              | 138.3 µs  | 236.8 µs  | 361.7 µs  | 1.71x                 | 2.61x             |
| miller_loop              | 250.7 µs              | 240.3 µs  | 620.4 µs  | 847.9 µs  | 2.58x                 | 3.53x             |
| pairing                  | 545.9 µs              | 525.2 µs  | 1.63 ms   | 1.33 ms   | 3.10x                 | 2.54x             |

How to read it:

- **Ratio columns.** They compare against BLS12-381 on the same 512-bit build,
  so only the curve differs.
- **Build overhead.** The 384-bit and 512-bit columns for BLS12-381 are within
  noise of each other, so the wider build adds little cost on its own.
- **Pairings.** BN462 has a longer Miller loop than BLS12-461, since the loop
  length follows the curve parameter (|6u+2| ≈ 116 bits versus |u| ≈ 77 bits).
  Its final exponentiation is cheaper. A whole pairing comes out at 2.5x.
- **BLS12-461 is not cheaper overall.** Its pairing costs 3.1x. It is only
  cheaper on G1 multi-scalar multiplication (MSM), because its scalars are 308
  bits instead of 462.
- **BN462's G1 has cofactor 1.** A correct implementation needs no subgroup
  check when decoding G1 points and no cofactor clearing when hashing to G1.
  mcl's checked decode (3.8x) still does a full scalar-multiplication check,
  which overstates the real cost. The same property is why BN462's hash-to-G1 is
  cheaper than BLS12-381's (0.75x). Its G2 still needs both.

### Projection onto the production backend

blst only implements BLS12-381. The table multiplies blst's measured production
benchmark (`bench_navio`, same machine) by mcl's curve ratio for the operation
that dominates it. That assumes a BN462 implementation as well optimized as
blst; mcl-level performance would be worse.

| operation                                | blst BLS12-381 | BLS12-461 (projected) | BN462 (projected) |
| ---------------------------------------- | -------------- | --------------------- | ----------------- |
| BLS signature verify                     | 1.51 ms        | 4.70 ms (3.10x)       | 3.84 ms (2.54x)   |
| aggregate sign+verify (4), per signature | 259.7 µs       | 814.9 µs (3.14x)      | 744.3 µs (2.87x)  |
| range proof verify (1 output)            | 4.34 ms        | 7.86 ms (1.81x)       | 10.42 ms (2.40x)  |
| range proof batch verify (32), per proof | 604.5 µs       | 1.08 ms (1.78x)       | 1.58 ms (2.62x)   |
| PoPS set membership verify (1024)        | 36.12 ms       | 64.43 ms (1.78x)      | 94.45 ms (2.62x)  |
| hash to G1                               | 57.1 µs        | 90.5 µs (1.59x)       | 42.9 µs (0.75x)   |
| G1 decode (subgroup-checked)             | 64.7 µs        | 111.6 µs (1.72x)      | 247.5 µs (3.82x)  |

Reading it for a block: Bulletproofs+ verification and PoPS staking proofs, the
bulk of BLSCT block validation, become about **2.4–2.6x** slower on BN462.
Signature work becomes about **2.5–2.9x** slower. The baseline is blst on a
loaded desktop, the best of two runs. The ratios matter more than the absolute
times.

### Round 2: curves with ∛r ≥ 128 (2026-12-08)

Method changes from round 1:

- **BLS12-575 on mcl.** A third mcl build with 576-bit fields
  (`regen_mcl_wide.sh 576`). mcl leaves its double-width add/sub unset above 512
  bits (upstream commit d452d825, from before its big-integer code reached 576
  bits), so the first Fp2 multiplication called a null pointer. The regen script
  lifts that guard to `MCL_BINT_MAX_BIT`; the self-check below validates the
  result.
- **BLS24-509 and BLS48-575 on RELIC** (pinned commit, 2026-11-20). mcl cannot
  host them. RELIC fixes the curve at build time, so it is built three times,
  BLS12-381 included as the in-library reference. All three use RELIC's portable
  GMP backend (its assembly is x86-64 only) and the methods of RELIC's own
  pairing presets. `relic_eval.c` runs the same operations as `curve_eval.cpp`.
  RELIC has no stand-alone Miller loop in its generic API; the tool reports
  pairing minus final exponentiation as `miller_loop_derived`, which is too
  noisy to use and is left out of the tables below.
- **Self-check.** Before timing anything, both tools hash to G1 and G2, check
  [r]P = O on each, and check e(aP, bQ) = e(P, Q)^(ab) ≠ 1. Every curve passed.
- **Ratios stay within one library and build.** RELIC and mcl absolute times are
  not comparable with each other.
- **Noise.** The host was heavily loaded on 2026-12-08 (load average 11–29).
  Results are the best of three runs, merged with round 1's four runs for the
  curves both rounds measured. The spread between runs is large: RELIC's
  BLS24-509 pairing measured 5.6, 22.2 and 10.0 ms in the three runs, and
  BLS12-381 on the 576-bit mcl build is up to 1.85x slower than on the 384-bit
  build (`fr_mul`), which is noise, not build cost. The individual ratios are
  only indicative and need a rerun on a quiet host before a decision rests on
  them.

mcl, 576-bit build:

| op                     | BLS12-381 | BLS12-575 | ratio |
| ---------------------- | --------- | --------- | ----- |
| fr_mul                 | 48 ns     | 107 ns    | 2.23x |
| g1_add                 | 1.0 µs    | 2.8 µs    | 2.76x |
| g1_mul                 | 105.2 µs  | 403.0 µs  | 3.83x |
| g1_hash_to_curve       | 208.4 µs  | 928.4 µs  | 4.45x |
| g1_deserialize_checked | 119.2 µs  | 464.2 µs  | 3.90x |
| g1_msm n=256           | 6.74 ms   | 21.76 ms  | 3.23x |
| g1_msm n=4096          | 43.10 ms  | 200.55 ms | 4.65x |
| g2_mul                 | 164.3 µs  | 695.0 µs  | 4.23x |
| miller_loop            | 334.7 µs  | 1.66 ms   | 4.95x |
| final_exp              | 394.9 µs  | 1.32 ms   | 3.33x |
| pairing                | 801.0 µs  | 2.76 ms   | 3.44x |
| aggregate_verify n=128 | 31.62 ms  | 149.88 ms | 4.74x |

RELIC, GMP backend:

| op                     | BLS12-381 | BLS24-509 | BLS48-575 | BLS24-509 ratio | BLS48-575 ratio |
| ---------------------- | --------- | --------- | --------- | --------------- | --------------- |
| fr_mul                 | 139 ns    | 214 ns    | 212 ns    | 1.54x           | 1.53x           |
| g1_add                 | 1.4 µs    | 1.7 µs    | 2.1 µs    | 1.24x           | 1.49x           |
| g1_mul                 | 178.2 µs  | 314.8 µs  | 464.6 µs  | 1.77x           | 2.61x           |
| g1_hash_to_curve       | 114.5 µs  | 152.6 µs  | 169.0 µs  | 1.33x           | 1.48x           |
| g1_deserialize_checked | 156.8 µs  | 326.2 µs  | 493.4 µs  | 2.08x           | 3.15x           |
| g1_msm n=256           | 15.09 ms  | 34.30 ms  | 30.35 ms  | 2.27x           | 2.01x           |
| g1_msm n=4096          | 140.58 ms | 295.08 ms | 297.30 ms | 2.10x           | 2.11x           |
| g2_mul                 | 246.9 µs  | 1.34 ms   | 3.76 ms   | 5.44x           | 15.21x          |
| g2_hash_to_curve       | 364.4 µs  | 1.87 ms   | 5.93 ms   | 5.12x           | 16.28x          |
| final_exp              | 698.8 µs  | 3.34 ms   | 11.52 ms  | 4.78x           | 16.48x          |
| pairing                | 1.31 ms   | 5.60 ms   | 14.27 ms  | 4.26x           | 10.86x          |
| aggregate_verify n=2   | 2.20 ms   | 8.16 ms   | 25.83 ms  | 3.71x           | 11.76x          |
| aggregate_verify n=128 | 45.78 ms  | 165.60 ms | 714.55 ms | 3.62x           | 15.61x          |

Projected onto blst (blst BLS12-381 × the same-library ratio; each curve's ratio
comes from the build or library that hosts it):

| operation                                | blst BLS12-381 | BN462            | BLS12-575         | BLS24-509        | BLS48-575         |
| ---------------------------------------- | -------------- | ---------------- | ----------------- | ---------------- | ----------------- |
| BLS signature verify                     | 1.51 ms        | 3.84 ms (2.54x)  | 5.22 ms (3.44x)   | 6.46 ms (4.26x)  | 16.45 ms (10.86x) |
| aggregate sign+verify (4), per signature | 259.7 µs       | 744.3 µs (2.87x) | 983.6 µs (3.79x)  | 964.7 µs (3.71x) | 3.05 ms (11.76x)  |
| range proof verify (1 output)            | 4.34 ms        | 10.42 ms (2.40x) | 14.00 ms (3.23x)  | 9.86 ms (2.27x)  | 8.73 ms (2.01x)   |
| range proof batch verify (32), per proof | 604.5 µs       | 1.58 ms (2.62x)  | 2.81 ms (4.65x)   | 1.27 ms (2.10x)  | 1.28 ms (2.11x)   |
| PoPS set membership verify (1024)        | 36.12 ms       | 94.45 ms (2.62x) | 168.05 ms (4.65x) | 75.81 ms (2.10x) | 76.38 ms (2.11x)  |
| hash to G1                               | 57.1 µs        | 42.9 µs (0.75x)  | 254.4 µs (4.45x)  | 76.1 µs (1.33x)  | 84.3 µs (1.48x)   |
| G1 decode (subgroup-checked)             | 64.7 µs        | 247.5 µs (3.82x) | 252.1 µs (3.90x)  | 134.7 µs (2.08x) | 203.7 µs (3.15x)  |

How to read round 2:

- **G1 decides block validation cost.** Range proofs and PoPS proofs are G1
  multi-scalar multiplications. On G1, BLS24-509 costs about 2.25x, BN462 about
  2.5x, BLS48-575 about 3.4x and BLS12-575 about 3.9x (quiet hosts, below; this
  loaded-laptop run had BLS48-575 at 2.1x).
- **BLS12-575 is the worst of the four.** Its 575-bit field needs nine 64-bit
  limbs where BLS24-509 needs eight, and with p this close to 2^576 mcl also
  loses its Fp2 fast path. A hand-tuned implementation would narrow the gap but
  not close it: G1 arithmetic is over a field 13% wider than BLS24-509's, with a
  scalar of similar size.
- **BLS48-575 loses on signatures.** Its G2 and final exponentiation work in
  degree-8 and degree-48 extensions: 15–19x for pairings and aggregate
  verification on quiet hosts (11–16x in this run). Its target-group margin
  (256-bit level) is far beyond what the threat calls for.
- **BLS24-509's G2 cost is affordable.** Signature verification is projected at
  4.1–4.4x here (round 4 measures 4.7–5.9x on the in-tree backend). A block
  verifies two aggregate signatures (coinbase and merged user transaction), with
  one Miller loop per signed message; for a 128-message aggregate that is about
  166 ms on RELIC against 46 ms for BLS12-381.

### Round 3: quiet-host rerun (2026-12-17)

The round 2 runs were rerun unchanged on two quiet hosts, seven runs each,
pinned to one core with the performance governor: an aarch64 Cortex-X925 (load
about 1, 3.9 GHz) and an x86-64 AMD EPYC 9354 (an idle SMT pair, 3.8 GHz). Every
self-check passed. The median spread of a ratio across runs was 1.03x on aarch64
and 1.08x on x86-64, against 2.2x on the laptop. Raw data, per-op spreads and
host state are in `contrib/curve-eval/results/aarch64-gx10-quiet/` and
`contrib/curve-eval/results/x86_64-epyc9354-quiet/`.

| Curve         | G1 / range-proof cost, aarch64 | G1, x86-64           | Signature cost, aarch64 | Signature, x86-64 |
| ------------- | ------------------------------ | -------------------- | ----------------------- | ----------------- |
| BLS12-461     | 1.79–1.83x                     | (mcl JIT, see below) | 2.80–2.90x              | (mcl JIT)         |
| BN462         | 2.53–2.59x                     | (mcl JIT)            | 2.26–2.59x              | (mcl JIT)         |
| BLS12-575     | 3.75–3.99x                     | (mcl JIT)            | 3.67–3.81x              | (mcl JIT)         |
| **BLS24-509** | **2.24–2.26x**                 | **2.25–2.29x**       | **4.12–4.44x**          | **4.15–4.39x**    |
| BLS48-575     | 3.34–3.45x                     | 3.38–3.46x           | 14.67–18.67x            | 14.54–18.21x      |

G1 cost is the ratio to BLS12-381 of the G1 multi-scalar multiplication at 256
and 4096 points; signature cost is that of the pairing and of a two-message
aggregate verification. On x86-64, mcl JIT-compiles fields of up to six limbs,
so its BLS12-381 reference is JIT-accelerated and its wider curves are not,
which roughly doubles those ratios; only the aarch64 mcl numbers are comparable.
RELIC (BLS24-509, BLS48-575) has no such asymmetry, and its ratios agree between
the two architectures within about 0.05x.

What changed against round 2: BLS48-575's G1 cost is 3.4x, not 2.1x (that was
noise), which leaves BLS24-509 clearly the cheapest on G1 of the curves with ∛r
≥ 128, on both architectures. The recommendation stands.

### Round 4: the in-tree BLS24-509 backend against blst (2026-12-22)

Rounds 2 and 3 projected BLS24-509 from RELIC. This round measures the in-tree
backend (`src/bls24`) against blst in the same `bench_navio` run, on the
operations BLSCT performs (`BLSCTCurve*` benches). The backend now has:

- inline-assembly Fp multiplication (aarch64; x86-64 with BMI2/ADX);
- Jacobian variable-time arithmetic with Kaliski inversion;
- GLV/GLS Straus and batch-affine Pippenger MSMs;
- fixed-base tables for the range-proof generators;
- compressed cyclotomic squaring in the final exponentiation;
- a cheaper G2 square root and residue test.

Measured on the round 3 quiet hosts: Cortex-X925 pinned to one core, and EPYC
9354 on an idle core at nice 19. Each figure is the best of five runs. The
x86-64 host is shared, and its run-to-run spread is about ±5%.

| operation (Bls24 time / blst time)        | aarch64 before | aarch64 now | x86-64 before | x86-64 now |
| ----------------------------------------- | -------------- | ----------- | ------------- | ---------- |
| range proof verify (1 value)              | 6.35x          | **2.04x**   | 6.64x         | **2.25x**  |
| range proof verify (8 values, aggregated) | 5.12x          | **1.94x**   | 5.65x         | **2.07x**  |
| range proof batch verify (8 proofs)       | 6.23x          | **2.05x**   | 6.99x         | **2.25x**  |
| PoPS set membership verify (64)           | 6.62x          | **3.43x**   | 6.73x         | **3.69x**  |
| BLS signature verify                      | 7.79x          | **4.68x**   | 9.13x         | **5.87x**  |
| aggregate verify (8 messages)             | 8.53x          | **4.67x**   | 10.58x        | **5.64x**  |
| pairing                                   | 7.82x          | **5.36x**   | 9.79x         | **6.89x**  |
| G1 scalar multiplication (constant time)  | 3.57x          | **2.64x**   | 3.81x         | **2.82x**  |
| G2 scalar multiplication (constant time)  | 8.46x          | **6.18x**   | 11.13x        | **8.76x**  |

"Before" is the backend as first merged (portable C++). blst's absolute times on
aarch64 were range proof 2.03 ms, signature 0.86 ms, pairing 0.40 ms.

How to read round 4:

- **Range-proof verification reaches the projected cost.** At 1.9–2.25x it
  matches or beats the 2.25x that round 3 projected. It dominates block
  validation.
- **Signatures cost more than the RELIC projection.** Signature verification is
  4.7x on aarch64 and 5.9x on x86-64, against a projection of 4.1–4.4x. The
  pairing and G2 work run over Fp4 and Fp24, with 8-limb Fp against blst's
  hand-scheduled 6-limb assembly. The gap is widest on x86-64. A block still
  verifies only two aggregate signatures.
- **G2 scalar multiplication** (signing, not validation) is 6–9x. That is close
  to the cost of one Fp4 multiplication against one blst Fp2 multiplication, so
  further gains need faster base-field code.
- **PoPS set membership** (3.4–3.7x) has no fixed-base tables yet. Its
  generators would take them the way the range-proof generators do.

### Sizes

The curve-dependent bytes of BLSCT data, from the serialization in
`range_proof.h` / `proof_base.h`. A Bulletproofs+ proof for m 64-bit values is
m·G1 + 2·log2(64m)·G1 + 3·G1 + 5·Fr, plus three one-byte CompactSize length
prefixes (for Vs, Ls and Rs). The new unit test
`test_range_proof_serialized_size_matches_model` pins this formula to the real
serializer.

| Curve     | G1  | G2  | Fr  | range proof (1 value) | output | 2-output tx | vs BLS12-381 |
| --------- | --- | --- | --- | --------------------- | ------ | ----------- | ------------ |
| BLS12-381 | 48  | 96  | 32  | 931                   | 1075   | 2246        | +0%          |
| BLS12-461 | 58  | 116 | 39  | 1126                  | 1300   | 2716        | +21%         |
| BN462     | 58  | 116 | 58  | 1221                  | 1395   | 2906        | +29%         |
| BLS12-575 | 72  | 144 | 49  | 1400                  | 1616   | 3376        | +50%         |
| BLS24-509 | 64  | 256 | 52  | 1287                  | 1479   | 3214        | +43%         |
| BLS48-575 | 72  | 576 | 64  | 1475                  | 1691   | 3958        | +76%         |

The model counts one G2 signature per transaction, which is also what a block
holds: at most two transactions (`multiple-tx`), the coinbase and the merged
user transaction, each with its own aggregate signature. BLS24-509's larger G2
therefore costs about 160 bytes per transaction, up to 320 per block.

Bytes that don't depend on the curve (prevouts, token ids, scripts, view tags)
are unchanged. As a share of a whole transaction the growth is therefore a
little smaller than the table shows.

## 5. What a curve change would touch

This isn't a parameter change. It is a new BLSCT version.

- **Backend.** blst can't be reused: it is BLS12-381 throughout, with a fixed
  384-bit field type and hard-coded tower, isogeny and pairing constants.
  Options are RELIC (implements BLS24-509, but is a research library), mcl
  (BN462 marked deprecated upstream, no BLS24), MIRACL Core (no constant-time
  audit we know of), or a new blst-style implementation, which is the large but
  right option for a consensus backend. For BLS24-509 that means 8-limb field
  arithmetic, a new Fp2→Fp4→Fp8→Fp24 tower, G2 over Fp4, new hash-to-curve
  isogenies and a new final exponentiation. `src/blsct/arith` is already a
  backend seam: the range-proof, set-membership and signature code is templated
  on it.
- **Scalars no longer fit in 256 bits.** r = 409 bits for BLS24-509, 462 for
  BN462. Every place that turns a hash into a scalar (`BlstScalar(uint256)`,
  transcript challenges, `GetHashWithSalt`, view-tag and nonce derivation) needs
  wide reduction from at least 64 bytes of hash output to stay unbiased.
- **Key derivation.** EIP-2333 is defined over BLS12-381's r. Wallets need a new
  derivation, which means new addresses and a seed-to-key migration path.
- **Generators and hash-to-curve.** New domain separation tags, new fixed
  generators, new fixed-base tables.
- **Encodings and limits.** For BLS24-509: G1 48→64, G2 96→256, scalars 32→52
  bytes. This touches serialization bounds and the address codec, whose payload
  size is hard-coded for two 48-byte keys
  (`bech32_mod::DOUBLE_PUBKEY_DATA_ENC_SIZE` = 154), so its checksum was
  designed around that length. It also touches the `MAX_*` sizes in proofs, the
  block weight budget, the external C API and the SDKs.
- **Moving value between curves.** Commitments on BLS12-381 and on the new curve
  live in groups of different order and cannot be summed. A migration
  transaction must either reveal the amount (a turnstile, which leaks the
  amount) or prove that two commitments in different groups hide the same
  bounded value. Such cross-group equality proofs exist (for example the
  bit-decomposition approach of MRL-0010) but are new consensus code.
- **Staking.** The PoPS staked-commitment set is per curve. Stakers re-commit on
  the new curve.

## 6. What Chia is doing

Chia has not proposed a curve change. Its work is hash-based signatures:

- Bram Cohen's `chialisp-shrincs` (Oct 2026) and Earle Lowe's
  `chialisp-sphincs-minus` (Dec 2026) are verifiers in Chialisp; both are marked
  unaudited and experimental.
- The draft "Post-quantum custody" CHIP (Allred and Lowe, 2026-12-02, unnumbered
  and outside the official CHIPs repo) adds a `p2_pq` puzzle and a `p2_hybrid`
  puzzle that needs both a BLS signature and a hash-based one ("safe if either
  holds"). It needs no fork, because a Chia address is a puzzle hash.
- A companion consensus CHIP moves farmer signatures to SHRINCS in a hard fork.
  It notes that the VDF is also broken by Shor and "No post-quantum VDF is
  ready."
- Their cost figures:

  | Spend type         | Spend cost vs BLS | Signature size |
  | ------------------ | ----------------- | -------------- |
  | SHRINCS, stateful  | ~9x               | 548–4,619 B    |
  | SPHINCS-           | ~15x              | 3,688 B        |
  | SHRINCS, stateless | ~20x              | 5,777 B        |

  Blocks hold about 74–174 such spends instead of about 1,541.

- Their own exposure note applies to Navio too: puzzle hashes hide keys only
  until an address is reused, and "addresses are widely reused".

Chia's choice matches our reading. A bigger curve only buys time against a
classical discrete-log improvement. Hash-based keys behind a hash commitment
protect against the classical scenario and quantum computers alike.

## 7. Recommendation

1. **No curve fork now.** The trigger for one is a public, reviewed algorithm
   with sub-√n cost on prime-order curves, or a credible precomputation estimate
   below about 2^100 for a 255-bit group. Neither exists today.
2. **Curve agility first** (no consensus change), each a separate PR:
   - a version field on BLSCT outputs, keys and addresses;
   - an arith backend that is selected at compile time and sized for
     variable-size elements;
   - remove the 256-bit assumption for scalars (wide reduction everywhere).
3. **Keep BLS24-509 as a staged contingency.** Build a blst-style BLS24-509
   backend behind the same templates, cross-checked against RELIC on random
   vectors, and run the full BLSCT test suite on it. This PR's tool and numbers
   are the first step. Budget for range-proof verification about 1.9–2.25x
   higher, PoPS set-membership verification about 3.4–3.7x until its generators
   get fixed-base tables, signature verification about 4.7–5.9x (round 4,
   measured on the in-tree backend), and transactions about 43% larger. BN462 is
   the fallback if a BLS24 backend proves too costly to build; BLS12-575 and
   BLS48-575 are not recommended.
4. **Prioritize the hash-anchored output and post-quantum spend path** (see the
   earlier "PQ commitment" proposal). Add an address anchor A = H(s_pq) and a
   per-output commitment C = H(A ‖ salt), plus a hash-based (STARK) spend path
   that is reserved now and activated in an emergency. This is the only option
   that holds under both the cube-root scenario and quantum computers, and it
   matches what Chia, BIP-360 (Bitcoin) and EIP-8141 (Ethereum) are converging
   on.
5. **Watch the target group.** Even without the rumor, BLS12-381's pairing
   security (117–126) is below 128. Any future fork should use a curve that
   clears 128 there as well.

## 8. Activation criteria and fork runbook

The BLS24-509 backend and the curve-agility plumbing ship inert: no chain
activates them and no validation path calls them. This section fixes in advance
what would turn them on, so the decision is not made under pressure.

### Triggers

Any one of the following starts the fork process (a "trigger"):

1. **A public sub-√n ECDLP algorithm** for prime-order elliptic curves: a paper
   or preprint with a cost analysis that has survived review by independent
   cryptanalysts (for example a CFRG or IACR discussion with no open
   refutation), or a working implementation.
2. **A credible precomputation estimate below about 2^100** for a 255-bit group,
   which would make a non-uniform (Bernstein–Lange style) attack practical for a
   well-funded attacker.
3. **A broken production canary.** [ecdlp.live](https://ecdlp.live/pairings)
   derives fresh public keys every day from drand randomness and tracks solves
   per curve. BLS12-381 is one of its "production pairing canaries" (estimated
   at about 2^124 by NFS, versus about 2^185 for BLS24-509). As of 2026-12-17 it
   reports no breached canaries and zero solves for either curve. A verified
   BLS12-381 or BN254 canary solve, listed under `breachedCanaries` in
   `https://ecdlp.live/api/overview`, is direct evidence of an attack well below
   the generic bound. The site only gives upper bounds: an attacker with a
   private break has no reason to spend it on a canary, so a quiet canary is not
   evidence of safety. It is a tripwire, not a proof.
4. **A target-group (pairing) result** that puts BLS12-381's GT below about 110
   bits.

Rumors, advisories without an algorithm (such as NSA PP-26-4956), and attacks on
curves outside the BLS/BN families do not trigger a fork on their own. They
raise the readiness level (below).

### Readiness levels

| Level | State                      | Action                                                                                                                                                                                                    |
| ----- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0     | Today                      | Backend and agility merged, inert. KATs and the BLSCT suite run against BLS24-509 in CI.                                                                                                                  |
| 1     | Credible rumor or advisory | External audit of `src/bls24` commissioned; quiet-host benchmarks refreshed; activation PR drafted with the deployment parameters left blank.                                                             |
| 2     | Trigger hit                | Activation PR merged and released, with the deployment scheduled for roughly 4–8 weeks out. Exchanges and wallet authors notified.                                                                        |
| 3     | Activation                 | New outputs, keys and addresses use BLS24-509. Old BLS12-381 outputs stay spendable during a migration window, and their spends are then restricted to the hash-anchored / post-quantum path (§7 item 4). |

### What must already be true before level 2

- `src/bls24` has had an external audit. Internal review and agreement with
  RELIC and an independent Python reference are necessary but not sufficient.
- The BLS24-509 prover is constant time in its secrets. Its multi-scalar
  multiplications over witness values and blinders (`LazyPoints::Sum`) use
  `bls24::g1_msm_ct`, and the variable-time MSM serves only verifiers
  (`LazyPoints::SumVartime`); the constant-time harness (`bls24_ctime_tests`
  under valgrind, run in CI) covers `g1_msm_ct`. The rest of the prover (amount
  bit decomposition, Fiat-Shamir retries, the set-membership prover's index
  handling) has not had a constant-time review and needs one.
- The full BLSCT unit and functional suite passes with the BLS24-509 backend
  selected.
- Wallets can derive BLS24-509 keys from the existing seed, so users do not need
  a new backup.
- Benchmarks on a quiet x86-64 host confirm the block-validation budget (range
  proofs about 1.9–2.25x, PoPS about 3.4–3.7x, signatures about 4.7–5.9x, per
  round 4's measurements of the in-tree backend) at the current block weight
  limit.

## Sources

- NSA, "Immediate Actions to Push Toward Post-Quantum", PP-26-4956, 2026-12-02
  (summaries: https://postquantum.com/security-pqc/nsa-post-quantum-advisory/,
  https://dev.to/axrisi/nsa-post-quantum-advisory-what-it-requires-and-what-to-change-jid)
- N. Madden, "Is elliptic curve crypto broken?", 2026-12-04,
  https://neilmadden.blog/2026/12/04/is-elliptic-curve-crypto-broken/
- "AI elliptic curve attack guess: the cube-root idea, explained",
  https://vibemathlab.com/news/cube-root-elliptic-curve-attack-guess-drake-menezes-guillemet-2026-12
- "Subexponential ECDLP claims: no P-256 break shown",
  https://postquantum.com/security-pqc/subexponential-ecdlp-attacks/
- Joint statement on recent advances in cryptography (Anthropic, OpenAI),
  2026-12-05,
  https://openai.com/index/joint-statement-recent-advances-cryptography/
- CSA, "AI Cryptanalysis and the Cryptographic Assumption Horizon", 2026-10-20,
  https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-cryptanalysis-assumption-horizon-202610/
- A. Mahalanobis, "A Guess and Determine Attack on the ECDLP", arXiv:2607.09814
  ("poses no security risk … at this time")
- draft-irtf-cfrg-pairing-friendly-curves-16, 2026-11-16,
  https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-pairing-friendly-curves
- CFRG thread "Pairing-Friendly Curves: Open Questions Before Draft Update",
  2026-04,
  https://mailarchive.ietf.org/arch/msg/cfrg/ByzfyEPyO7WD-HIOtfrbHrQHFGY/
- D. J. Bernstein, T. Lange, "Non-uniform cracks in the concrete", Asiacrypt
  2013, ePrint 2012/318
- N. Koblitz, A. Menezes, "A riddle wrapped in an enigma", ePrint 2015/1018
- V. Shoup, "Lower bounds for discrete logarithms and related problems",
  Eurocrypt 1997
- Google Quantum AI, cryptocurrency ECDLP resource estimate, 2026-03-30,
  https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf
- Chia: https://github.com/bramcohen/chialisp-shrincs,
  https://github.com/emlowe/chialisp-sphincs-minus,
  https://github.com/judeallred/chia-post-quantum-chip
- herumi/mcl v4.43, commit 50e4c6f2826de6b041f857caf9f253cc736ea926; wide fpDbl
  guard from commit d452d825
- ecdlp.live pairing track and API, https://ecdlp.live/pairings,
  https://ecdlp.live/api/overview (read 2026-12-17)
- relic-toolkit, commit 534a9a6472c26b19a594126f988ac25d69ad30d9 (2026-11-20)
