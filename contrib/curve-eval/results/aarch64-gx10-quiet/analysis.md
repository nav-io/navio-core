best of 7 runs

| Curve | G1 / range-proof cost (msm n=256,4096) | all g1_msm n | signature cost (pairing, aggverify n=2) | all aggverify n + pairing |
|---|---|---|---|---|
| BLS12-461 | 1.79–1.83x | 1.76–1.83x | 2.80–2.90x | 2.61–2.90x |
| BN462 | 2.53–2.59x | 2.53–2.62x | 2.26–2.59x | 2.26–3.07x |
| BLS12-575 (candidate) | 3.75–3.99x | 3.71–3.99x | 3.67–3.81x | 3.67–4.18x |
| BLS24-509 | 2.24–2.26x | 2.24–2.27x | 4.12–4.44x | 3.54–4.44x |
| BLS48-575 | 3.34–3.45x | 3.34–3.49x | 14.67–18.67x | 8.07–18.67x |

Per-run within-run ratio spread (min/median/max across runs):

| Curve | op | min | median | max |
|---|---|---|---|---|
| BLS12-461 | g1_msm n=256 | 1.74 | 1.79 | 1.83 |
| BLS12-461 | g1_msm n=4096 | 1.78 | 1.81 | 1.87 |
| BLS12-461 | pairing | 2.84 | 2.91 | 2.97 |
| BLS12-461 | aggregate_verify n=2 | 2.73 | 2.79 | 2.84 |
| BLS12-461 | g1_mul | 1.75 | 1.79 | 1.83 |
| BLS12-461 | g2_mul | 1.77 | 1.82 | 1.88 |
| BLS12-461 | g1_deserialize_checked | 1.80 | 1.82 | 1.89 |
| BLS12-461 | g1_hash_to_curve | 1.69 | 1.73 | 1.77 |
| BN462 | g1_msm n=256 | 2.50 | 2.58 | 2.64 |
| BN462 | g1_msm n=4096 | 2.45 | 2.53 | 2.59 |
| BN462 | pairing | 2.22 | 2.26 | 2.31 |
| BN462 | aggregate_verify n=2 | 2.53 | 2.57 | 2.63 |
| BN462 | g1_mul | 2.52 | 2.58 | 2.65 |
| BN462 | g2_mul | 2.52 | 2.60 | 2.65 |
| BN462 | g1_deserialize_checked | 3.76 | 3.85 | 3.88 |
| BN462 | g1_hash_to_curve | 0.75 | 0.76 | 0.77 |
| BLS12-575 (candidate) | g1_msm n=256 | 3.90 | 3.98 | 4.05 |
| BLS12-575 (candidate) | g1_msm n=4096 | 3.66 | 3.74 | 3.84 |
| BLS12-575 (candidate) | pairing | 3.58 | 3.66 | 3.72 |
| BLS12-575 (candidate) | aggregate_verify n=2 | 3.74 | 3.81 | 3.86 |
| BLS12-575 (candidate) | g1_mul | 3.96 | 4.00 | 4.05 |
| BLS12-575 (candidate) | g2_mul | 3.66 | 3.72 | 3.84 |
| BLS12-575 (candidate) | g1_deserialize_checked | 3.95 | 4.06 | 4.21 |
| BLS12-575 (candidate) | g1_hash_to_curve | 3.58 | 3.68 | 3.69 |
| BLS24-509 | g1_msm n=256 | 2.21 | 2.24 | 2.28 |
| BLS24-509 | g1_msm n=4096 | 2.19 | 2.21 | 2.28 |
| BLS24-509 | pairing | 4.38 | 4.43 | 4.53 |
| BLS24-509 | aggregate_verify n=2 | 4.09 | 4.12 | 4.19 |
| BLS24-509 | g1_mul | 2.09 | 2.16 | 2.31 |
| BLS24-509 | g2_mul | 5.06 | 5.24 | 5.50 |
| BLS24-509 | g1_deserialize_checked | 2.31 | 2.36 | 2.49 |
| BLS24-509 | g1_hash_to_curve | 1.39 | 1.42 | 1.45 |
| BLS48-575 | g1_msm n=256 | 3.37 | 3.43 | 3.77 |
| BLS48-575 | g1_msm n=4096 | 3.26 | 3.27 | 3.66 |
| BLS48-575 | pairing | 18.37 | 18.77 | 18.97 |
| BLS48-575 | aggregate_verify n=2 | 14.35 | 14.65 | 14.76 |
| BLS48-575 | g1_mul | 3.08 | 3.20 | 3.44 |
| BLS48-575 | g2_mul | 21.57 | 22.57 | 22.86 |
| BLS48-575 | g1_deserialize_checked | 3.53 | 3.62 | 3.72 |
| BLS48-575 | g1_hash_to_curve | 1.60 | 1.64 | 1.67 |

Per-op absolute-time spread (max/min across runs), worst 10:

- relic/bls12_381 fr_inv: 1.24x (min 1.7 µs, med 1.8 µs, max 2.1 µs)
- relic/bls24_509 fr_inv: 1.13x (min 2.3 µs, med 2.4 µs, max 2.6 µs)
- 512/bls12_461 g1_msm n=64: 1.12x (min 2.00 ms, med 2.03 ms, max 2.23 ms)
- relic/bls48_575 fr_inv: 1.11x (min 2.8 µs, med 3.0 µs, max 3.1 µs)
- relic/bls48_575 g1_msm n=4096: 1.10x (min 261.72 ms, med 262.82 ms, max 286.65 ms)
- relic/bls48_575 g1_msm n=256: 1.09x (min 27.77 ms, med 28.18 ms, max 30.36 ms)
- relic/bls48_575 g1_msm n=1024: 1.09x (min 82.16 ms, med 83.03 ms, max 89.76 ms)
- relic/bls12_381 g1_mul: 1.09x (min 82.9 µs, med 87.6 µs, max 90.5 µs)
- relic/bls24_509 g1_deserialize_unchecked: 1.09x (min 39.4 µs, med 40.3 µs, max 42.8 µs)
- relic/bls48_575 g2_mul: 1.07x (min 3.21 ms, med 3.34 ms, max 3.45 ms)

All 168 ops: median spread 1.026x, p90 1.045x, max 1.237x
