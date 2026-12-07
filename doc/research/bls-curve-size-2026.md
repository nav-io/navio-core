# BLSCT curve size after the December 2026 ECC disclosures

Status: research and proposal. **No consensus change in this document or the
PR that adds it.** Measurements were taken on 2026-12-07.

## Summary

- **What is confirmed.** On 2 December 2026 the NSA told National Security
  Systems owners to "immediately accelerate the transition to post-quantum
  cryptography" (PP-26-4956). Its inventory checklist lists "elliptic curves
  other than P-384 or P-521" and "pairing-based cryptography" as not
  approved. On 5 December Anthropic and OpenAI jointly reported "weaknesses in
  some of the cryptography that protects the internet" without naming an
  algorithm.
- **What is not confirmed.** That anyone can solve the elliptic-curve
  discrete log problem (ECDLP) faster than generic √n. The "n/2 → n/3"
  claim, an O(∛n) attack, is speculation by Justin Drake, Alfred Menezes and
  others. The only published cube-root method (Bernstein–Lange 2013) needs a
  precomputation of about n^(2/3) and is impractical. Papers that build on
  AI-found algorithms claim no advantage at real key sizes.
- **Why it matters to Navio anyway.** Every BLSCT primitive is a discrete
  log in BLS12-381's 255-bit groups: spend keys, view keys, Pedersen binding
  (supply integrity), Bulletproofs+ soundness, PoPS staking proofs and BLS
  signatures. Generic attacks give about 127 bits; a cube-root attack would
  give **about 85 bits**, within reach of a nation state. The pairing target
  group is already estimated at 117–126 bits, below the 128 it was designed
  for.
- **Which curve fixes that.** Under a cube-root attack, 128 bits needs a
  group order of at least 384 bits. Of the curves benchmarked here, only
  **BN462** reaches it (r = 462: 154 bits under ∛n, 134 bits in the target
  group). BLS12-461 does not: its group order is only 308 bits, about 102
  under ∛n. BLS48-581 has the most margin, but it has no mature library and
  its G2 elements are 584 bytes.
- **What it costs.** On identical code, BN462 is **about 2.4–3x slower** on
  every BLSCT hot path. BLSCT data gets **about 29% larger**: scalars grow
  from 32 to 58 bytes and points from 48 to 58. blst, Navio's backend, does
  not implement it.
- **It does not help against quantum computers.** Shor's cost grows roughly
  linearly with the group size, so 462 bits costs an attacker about twice
  as much as 255. The NSA advisory rejects pairing-based cryptography at any
  size.
- **Recommendation.** Don't fork to a bigger curve on a rumor. Make the
  curve swappable and keep BN462 ready as a contingency with an explicit
  trigger. Put the main effort into the hash-anchored output and
  post-quantum spend path, the same route Chia's drafts take. That path
  covers both the cube-root scenario and quantum computers, which no curve
  choice does.

## 1. What changed in late 2026

| Date | Event | Status |
|---|---|---|
| 2026-03-30 | Google Quantum AI: 256-bit ECDLP with ~1,200–1,450 logical qubits, < 500k physical | resource estimate |
| 2026-10 | Anthropic and OpenAI release counting engines that refute the exponential-time hypothesis (ETH); follow-up ECDLP papers from Bochum/MPI, Kaarelson and Zhejiang | no advantage at real key sizes |
| 2026-11-30 | Anthropic: four papers on a theoretical quantum attack on structured lattices (ML-KEM, ML-DSA) | "galactic" scale, per CIRG |
| 2026-12-02 | NSA PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" | official |
| 2026-12-03..06 | Drake, Menezes, Guillemet: signs "consistent with an O(∛n) attack"; Vitalik: BLS12-381 "maybe within nation-state reach", BN254 at about 78 bits | speculation |
| 2026-12-05 | Anthropic/OpenAI joint statement on weaknesses "in the underlying mathematics" | no algorithm named |

The NSA advisory sets no new deadline. The existing CNSA 2.0 dates still
apply: new acquisitions comply from 2027, and legacy equipment goes by 2030.

### The cube-root scenario

The generic lower bound (Shoup 1997) is about √r group operations, so a
cube-root attack would have to either:

1. **Exploit curve structure.** That is unknown and would be a major result.
2. **Use a precomputation** that amortizes across keys, like Bernstein–Lange
   (Asiacrypt 2013). For a 256-bit group that is about 2^170 precomputation
   and a 2^85-point table, then about 2^86 per key. Koblitz–Menezes (2015)
   called a variant with "far less precomputation" conceivable.

In case 2, the precomputation is per group. Every Navio key and commitment
lives in the same two groups, so a single precomputation would serve every
user. That is the worst case for a chain with one fixed curve.

## 2. What each threat breaks in BLSCT

| Asset | Hardness assumption | 255-bit r, generic | 255-bit r, ∛n | Effect if broken |
|---|---|---|---|---|
| Spend keys (one-time stealth keys, BLS) | ECDLP in G1 | 127 | 85 | theft |
| View keys / stealth scanning | CDH in G1 | 127 | 85 | deanonymization, retroactive |
| Pedersen commitments, Bulletproofs+ | DL relation between generators | 127 | 85 | **undetectable inflation** |
| BLS signature unforgeability | co-CDH; pairing-target-group DLP (exTNFS) | min(127, 117–126) | min(85, 117–126) | forged spends and blocks |
| PoPS staking proofs | DL in G1 | 127 | 85 | forged staking eligibility |

Hiding amounts doesn't depend on any of this: Pedersen commitments are
perfectly hiding, so amounts stay private. Their binding, and with it
supply integrity, breaks.

## 3. Candidate curves

| Curve | p (bits) | r (bits) | k | √r | ∛r | target group (exTNFS) | libraries |
|---|---|---|---|---|---|---|---|
| BLS12-381 (current) | 381 | 255 | 12 | 127 | **85** | 117–126 | blst, mcl, many |
| BLS12-461 | 461 | 308 | 12 | 154 | **102** | ~128 | mcl (deprecated), MIRACL |
| BN462 | 462 | 462 | 12 | 231 | **154** | 134 | mcl (deprecated), MIRACL |
| BLS24-509 | 509 | ~408 | 24 | ~204 | ~136 | ~192 | RELIC |
| BLS48-581 | 581 | 518 | 48 | 259 | 172 | 256 level | RELIC, MIRACL |

Sources: draft-irtf-cfrg-pairing-friendly-curves-16 (Nov 2026) recommends
**BLS12-381 and BN462 at 128 bits** (BN462: "134-bit security level
[GMT19], so may be more resistant to future small improvements to the exTNFS
attack") and BLS48-581 at 256 bits, with no 192-bit recommendation. The
April 2026 CFRG thread proposes BN446, BLS48-575 and BLS24-509 as
alternatives; none is adopted. BLS24-509 is listed for completeness and was
not benchmarked.

**BLS12 curves scale badly against ∛n.** Their group order is only 2/3 of
the field size, so reaching r ≥ 384 bits needs p ≈ 576 bits. BN curves have
r = p, so BN462 gives the most discrete-log margin per field bit. BN462 is
also the only 128-bit alternative the CFRG draft recommends.

## 4. Measurements

### Method

- **Library and builds.** Every curve runs on the same library, herumi/mcl
  v4.43 (pinned by commit; tagged 2026-11-11), so the ratios between curves
  are like-for-like.
  - mcl fixes the maximum field size at build time: BLS12-381 runs on a
    384-bit build (the reference) and on a 512-bit build.
  - The 512-bit build needs mcl's generated low-level code regenerated with
    LLVM (`contrib/curve-eval/regen_mcl_wide.sh`).
  - Comparing BLS12-381 across the two builds shows the wider build itself
    costs little.
- **Host and noise handling.** Apple M2 Max, a shared desktop with other
  load. Each operation's time is the median of 9 batches; the suite was run
  four times and the best median kept, since background load only adds
  time.
- **Caveat.** mcl on arm64 uses its portable LLVM path; on x86-64 it JITs
  with Xbyak and is much faster in absolute terms. Absolute times here are
  pessimistic and are **not** Navio's production numbers. Use the ratios.
- **Reproduce:**
  ```
  cmake -S contrib/curve-eval -B build-curve-eval -DCMAKE_BUILD_TYPE=Release
  cmake --build build-curve-eval -j
  contrib/curve-eval/run.sh build-curve-eval out.jsonl
  contrib/curve-eval/summarize.py out.jsonl [--blst bench.json]
  ```

### Results

| op | BLS12-381 (384 build) | BLS12-381 | BLS12-461 | BN462 | BLS12-461 / BLS12-381 | BN462 / BLS12-381 |
|---|---|---|---|---|---|---|
| aggregate_verify n=2 | 892.9 µs | 859.5 µs | 2.70 ms | 2.46 ms | 3.14x | 2.87x |
| aggregate_verify n=16 | 3.35 ms | 3.68 ms | 9.13 ms | 10.11 ms | 2.48x | 2.75x |
| aggregate_verify n=128 | 23.23 ms | 24.06 ms | 57.76 ms | 72.83 ms | 2.40x | 3.03x |
| final_exp | 293.5 µs | 286.5 µs | 1.01 ms | 482.1 µs | 3.51x | 1.68x |
| fr_inv | 1.6 µs | 1.5 µs | 1.9 µs | 3.1 µs | 1.27x | 2.11x |
| fr_mul | 26 ns | 24 ns | 53 ns | 69 ns | 2.21x | 2.88x |
| g1_add | 612 ns | 576 ns | 952 ns | 1.0 µs | 1.65x | 1.76x |
| g1_deserialize_checked | 80.4 µs | 82.0 µs | 141.4 µs | 313.7 µs | 1.72x | 3.82x |
| g1_deserialize_unchecked | 21.8 µs | 21.4 µs | 34.0 µs | 36.2 µs | 1.59x | 1.70x |
| g1_hash_to_curve | 121.9 µs | 123.5 µs | 195.7 µs | 92.8 µs | 1.59x | 0.75x |
| g1_msm n=64 | 1.62 ms | 1.43 ms | 2.86 ms | 4.26 ms | 2.00x | 2.97x |
| g1_msm n=256 | 3.99 ms | 4.23 ms | 7.66 ms | 10.17 ms | 1.81x | 2.40x |
| g1_msm n=1024 | 11.65 ms | 12.57 ms | 21.56 ms | 31.31 ms | 1.72x | 2.49x |
| g1_msm n=4096 | 36.49 ms | 38.25 ms | 68.24 ms | 100.04 ms | 1.78x | 2.62x |
| g1_mul | 71.1 µs | 65.1 µs | 133.1 µs | 175.5 µs | 2.04x | 2.69x |
| g2_hash_to_curve | 227.8 µs | 217.0 µs | 370.8 µs | 313.2 µs | 1.71x | 1.44x |
| g2_mul | 132.9 µs | 138.3 µs | 236.8 µs | 361.7 µs | 1.71x | 2.61x |
| miller_loop | 250.7 µs | 240.3 µs | 620.4 µs | 847.9 µs | 2.58x | 3.53x |
| pairing | 545.9 µs | 525.2 µs | 1.63 ms | 1.33 ms | 3.10x | 2.54x |

How to read it:

- **Ratio columns.** They compare against BLS12-381 on the same 512-bit
  build, so only the curve differs.
- **Build overhead.** The 384-bit and 512-bit columns for BLS12-381 are
  within noise of each other, so the wider build adds little cost on its
  own.
- **Pairings.** BN462 has a longer Miller loop than BLS12-461, since the
  loop length follows the curve parameter (|6u+2| ≈ 116 bits versus
  |u| ≈ 77 bits). Its final exponentiation is cheaper. A whole pairing comes
  out at 2.5x.
- **BLS12-461 is not cheaper overall.** Its pairing costs 3.1x. It is only
  cheaper on G1 multi-scalar multiplication (MSM), because its scalars are
  308 bits instead of 462.
- **BN462's G1 has cofactor 1.** A correct implementation needs no subgroup
  check when decoding G1 points and no cofactor clearing when hashing to G1.
  mcl's checked decode (3.8x) still does a full scalar-multiplication check,
  which overstates the real cost. The same property is why BN462's
  hash-to-G1 is cheaper than BLS12-381's (0.75x). Its G2 still needs both.

### Projection onto the production backend

blst only implements BLS12-381. The table multiplies blst's measured
production benchmark (`bench_navio`, same machine) by mcl's curve ratio for
the operation that dominates it. That assumes a BN462 implementation as well
optimized as blst; mcl-level performance would be worse.

| operation | blst BLS12-381 | BLS12-461 (projected) | BN462 (projected) |
|---|---|---|---|
| BLS signature verify | 1.51 ms | 4.70 ms (3.10x) | 3.84 ms (2.54x) |
| aggregate sign+verify (4), per signature | 259.7 µs | 814.9 µs (3.14x) | 744.3 µs (2.87x) |
| range proof verify (1 output) | 4.34 ms | 7.86 ms (1.81x) | 10.42 ms (2.40x) |
| range proof batch verify (32), per proof | 604.5 µs | 1.08 ms (1.78x) | 1.58 ms (2.62x) |
| PoPS set membership verify (1024) | 36.12 ms | 64.43 ms (1.78x) | 94.45 ms (2.62x) |
| hash to G1 | 57.1 µs | 90.5 µs (1.59x) | 42.9 µs (0.75x) |
| G1 decode (subgroup-checked) | 64.7 µs | 111.6 µs (1.72x) | 247.5 µs (3.82x) |

Reading it for a block: Bulletproofs+ verification and PoPS staking proofs,
the bulk of BLSCT block validation, become about **2.4–2.6x** slower on
BN462. Signature work becomes about **2.5–2.9x** slower. The baseline is
blst on a loaded desktop, the best of two runs. The ratios matter more than
the absolute times.

### Sizes

The curve-dependent bytes of BLSCT data, from the serialization in
`range_proof.h` / `proof_base.h`. A Bulletproofs+ proof for m 64-bit values
is m·G1 + 2·log2(64m)·G1 + 3·G1 + 5·Fr. The new unit test
`test_range_proof_serialized_size_matches_model` pins this formula to the
real serializer.

| Curve | G1 | G2 | Fr | range proof (1 value) | output | 2-output tx | vs BLS12-381 |
|---|---|---|---|---|---|---|---|
| BLS12-381 | 48 | 96 | 32 | 928 | 1072 | 2240 | +0% |
| BLS12-461 | 58 | 116 | 39 | 1123 | 1297 | 2710 | +21% |
| BN462 | 58 | 116 | 58 | 1218 | 1392 | 2900 | +29% |
| BLS48-581 | 73 | 584 | 65 | 1493 | 1712 | 4008 | +79% |

Bytes that don't depend on the curve (prevouts, token ids, scripts, view
tags) are unchanged. As a share of a whole transaction the growth is
therefore a little smaller than the table shows.

## 5. What a curve change would touch

This isn't a parameter change. It is a new BLSCT version.

- **Backend.** blst can't be reused. Options are mcl (BN462 support is
  marked deprecated upstream), MIRACL Core (no constant-time audit we know
  of), or a new blst-style implementation, which is the large but right
  option for a consensus backend. `src/blsct/arith` is already a backend
  seam: the range-proof, set-membership and signature code is templated on
  it.
- **Scalars no longer fit in 256 bits.** r = 462 bits. Every place that
  turns a hash into a scalar (`BlstScalar(uint256)`, transcript challenges,
  `GetHashWithSalt`, view-tag and nonce derivation) needs wide reduction
  from at least 64 bytes of hash output to stay unbiased.
- **Key derivation.** EIP-2333 is defined over BLS12-381's r. Wallets need a
  new derivation, which means new addresses and a seed-to-key migration path.
- **Generators and hash-to-curve.** New domain separation tags, new fixed
  generators, new fixed-base tables.
- **Encodings and limits.** G1 48→58, G2 96→116, scalars 32→58 bytes. This
  touches serialization bounds and the address codec, whose payload size is
  hard-coded for two 48-byte keys (`bech32_mod::DOUBLE_PUBKEY_DATA_ENC_SIZE`
  = 154), so its checksum was designed around that length. It also touches
  the `MAX_*` sizes in proofs, the block weight budget, the external C API
  and the SDKs.
- **Moving value between curves.** Commitments on BLS12-381 and on BN462
  live in groups of different order and cannot be summed. A migration
  transaction must either reveal the amount (a turnstile, which leaks the
  amount) or prove that two commitments in different groups hide the same
  bounded value. Such cross-group equality proofs exist (for example the
  bit-decomposition approach of MRL-0010) but are new consensus code.
- **Staking.** The PoPS staked-commitment set is per curve. Stakers
  re-commit on the new curve.

## 6. What Chia is doing

Chia has not proposed a curve change. Its work is hash-based signatures:

- Bram Cohen's `chialisp-shrincs` (Oct 2026) and Earle Lowe's
  `chialisp-sphincs-minus` (Dec 2026) are verifiers in Chialisp; both are
  marked unaudited and experimental.
- The draft "Post-quantum custody" CHIP (Allred and Lowe, 2026-12-02,
  unnumbered and outside the official CHIPs repo) adds a `p2_pq` puzzle and
  a `p2_hybrid` puzzle that needs both a BLS signature and a hash-based one
  ("safe if either holds"). It needs no fork, because a Chia address is a
  puzzle hash.
- A companion consensus CHIP moves farmer signatures to SHRINCS in a hard
  fork. It notes that the VDF is also broken by Shor and "No post-quantum
  VDF is ready."
- Their cost figures:

  | Spend type | Spend cost vs BLS | Signature size |
  |---|---|---|
  | SHRINCS, stateful | ~9x | 548–4,619 B |
  | SPHINCS- | ~15x | 3,688 B |
  | SHRINCS, stateless | ~20x | 5,777 B |

  Blocks hold about 74–174 such spends instead of about 1,541.
- Their own exposure note applies to Navio too: puzzle hashes hide keys only
  until an address is reused, and "addresses are widely reused".

Chia's choice matches our reading. A bigger curve only buys time against a
classical discrete-log improvement. Hash-based keys behind a hash
commitment protect against the classical scenario and quantum computers
alike.

## 7. Recommendation

1. **No curve fork now.** The trigger for one is a public, reviewed
   algorithm with sub-√n cost on prime-order curves, or a credible
   precomputation estimate below about 2^100 for a 255-bit group. Neither
   exists today.
2. **Curve agility first** (no consensus change), each a separate PR:
   - a version field on BLSCT outputs, keys and addresses;
   - an arith backend that is selected at compile time and sized for
     variable-size elements;
   - remove the 256-bit assumption for scalars (wide reduction everywhere).
3. **Keep BN462 as a staged contingency.** Prototype a BN462 arith backend
   behind the same templates and run the full BLSCT test suite on it. This
   PR's tool and numbers are the first step. Budget for verification costs
   about 2.5–3x higher and transactions about 30% larger.
4. **Prioritize the hash-anchored output and post-quantum spend path** (see
   the earlier "PQ commitment" proposal). Add an address anchor
   A = H(s_pq) and a per-output commitment C = H(A ‖ salt), plus a hash-based
   (STARK) spend path that is reserved now and activated in an emergency.
   This is the only option that holds under both the cube-root scenario and
   quantum computers, and it matches what Chia, BIP-360 (Bitcoin) and
   EIP-8141 (Ethereum) are converging on.
5. **Watch the target group.** Even without the rumor, BLS12-381's pairing
   security (117–126) is below 128. Any future fork should use a curve that
   clears 128 there as well.

## Sources

- NSA, "Immediate Actions to Push Toward Post-Quantum", PP-26-4956, 2026-12-02
  (summaries: https://postquantum.com/security-pqc/nsa-post-quantum-advisory/,
  https://dev.to/axrisi/nsa-post-quantum-advisory-what-it-requires-and-what-to-change-jid)
- N. Madden, "Is elliptic curve crypto broken?", 2026-12-04, https://neilmadden.blog/2026/12/04/is-elliptic-curve-crypto-broken/
- "AI elliptic curve attack guess: the cube-root idea, explained", https://vibemathlab.com/news/cube-root-elliptic-curve-attack-guess-drake-menezes-guillemet-2026-12
- "Subexponential ECDLP claims: no P-256 break shown", https://postquantum.com/security-pqc/subexponential-ecdlp-attacks/
- Joint statement on recent advances in cryptography (Anthropic, OpenAI), 2026-12-05, https://openai.com/index/joint-statement-recent-advances-cryptography/
- CSA, "AI Cryptanalysis and the Cryptographic Assumption Horizon", 2026-10-20, https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-cryptanalysis-assumption-horizon-202610/
- A. Mahalanobis, "A Guess and Determine Attack on the ECDLP", arXiv:2607.09814 ("poses no security risk … at this time")
- draft-irtf-cfrg-pairing-friendly-curves-16, 2026-11-16, https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-pairing-friendly-curves
- CFRG thread "Pairing-Friendly Curves: Open Questions Before Draft Update", 2026-04, https://mailarchive.ietf.org/arch/msg/cfrg/ByzfyEPyO7WD-HIOtfrbHrQHFGY/
- D. J. Bernstein, T. Lange, "Non-uniform cracks in the concrete", Asiacrypt 2013, ePrint 2012/318
- N. Koblitz, A. Menezes, "A riddle wrapped in an enigma", ePrint 2015/1018
- V. Shoup, "Lower bounds for discrete logarithms and related problems", Eurocrypt 1997
- Google Quantum AI, cryptocurrency ECDLP resource estimate, 2026-03-30, https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf
- Chia: https://github.com/bramcohen/chialisp-shrincs, https://github.com/emlowe/chialisp-sphincs-minus, https://github.com/judeallred/chia-post-quantum-chip
- herumi/mcl v4.43, commit 50e4c6f2826de6b041f857caf9f253cc736ea926
