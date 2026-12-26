best of 7 runs

| Curve | G1 / range-proof cost (msm n=256,4096) | all g1_msm n | signature cost (pairing, aggverify n=2) | all aggverify n + pairing |
|---|---|---|---|---|
| BLS12-461 | 3.47–3.62x | 3.42–3.76x | 5.81–5.91x | 5.47–5.91x |
| BN462 | 5.03–5.07x | 4.95–5.22x | 4.57–5.31x | 4.57–6.48x |
| BLS12-575 (candidate) | 4.58–4.92x | 4.55–4.92x | 5.34–5.69x | 5.34–6.04x |
| BLS24-509 | 2.25–2.29x | 2.25–2.29x | 4.15–4.39x | 3.60–4.39x |
| BLS48-575 | 3.38–3.46x | 3.38–3.46x | 14.54–18.21x | 8.46–18.21x |

Per-run within-run ratio spread (min/median/max across runs):

| Curve | op | min | median | max |
|---|---|---|---|---|
| BLS12-461 | g1_msm n=256 | 3.18 | 3.49 | 3.55 |
| BLS12-461 | g1_msm n=4096 | 3.36 | 3.58 | 3.66 |
| BLS12-461 | pairing | 5.07 | 5.80 | 6.00 |
| BLS12-461 | aggregate_verify n=2 | 4.95 | 5.81 | 5.86 |
| BLS12-461 | g1_mul | 3.68 | 3.85 | 4.01 |
| BLS12-461 | g2_mul | 3.82 | 4.06 | 4.19 |
| BLS12-461 | g1_deserialize_checked | 3.94 | 4.15 | 4.30 |
| BLS12-461 | g1_hash_to_curve | 3.54 | 3.61 | 3.74 |
| BN462 | g1_msm n=256 | 4.66 | 5.11 | 5.22 |
| BN462 | g1_msm n=4096 | 4.54 | 4.97 | 5.30 |
| BN462 | pairing | 3.94 | 4.56 | 4.73 |
| BN462 | aggregate_verify n=2 | 4.61 | 5.38 | 5.55 |
| BN462 | g1_mul | 5.35 | 5.59 | 6.20 |
| BN462 | g2_mul | 5.43 | 5.73 | 6.03 |
| BN462 | g1_deserialize_checked | 8.35 | 8.51 | 9.05 |
| BN462 | g1_hash_to_curve | 1.35 | 1.43 | 1.64 |
| BLS12-575 (candidate) | g1_msm n=256 | 4.90 | 4.91 | 5.15 |
| BLS12-575 (candidate) | g1_msm n=4096 | 4.52 | 4.67 | 4.76 |
| BLS12-575 (candidate) | pairing | 5.03 | 5.43 | 6.12 |
| BLS12-575 (candidate) | aggregate_verify n=2 | 5.62 | 5.72 | 5.83 |
| BLS12-575 (candidate) | g1_mul | 5.06 | 5.20 | 5.48 |
| BLS12-575 (candidate) | g2_mul | 5.19 | 5.75 | 6.77 |
| BLS12-575 (candidate) | g1_deserialize_checked | 5.42 | 5.55 | 5.81 |
| BLS12-575 (candidate) | g1_hash_to_curve | 4.79 | 4.99 | 5.15 |
| BLS24-509 | g1_msm n=256 | 2.23 | 2.27 | 2.30 |
| BLS24-509 | g1_msm n=4096 | 2.16 | 2.26 | 2.30 |
| BLS24-509 | pairing | 4.15 | 4.29 | 4.63 |
| BLS24-509 | aggregate_verify n=2 | 3.91 | 4.06 | 4.19 |
| BLS24-509 | g1_mul | 1.92 | 2.15 | 2.28 |
| BLS24-509 | g2_mul | 5.14 | 5.24 | 5.74 |
| BLS24-509 | g1_deserialize_checked | 1.97 | 2.34 | 2.40 |
| BLS24-509 | g1_hash_to_curve | 1.22 | 1.41 | 1.45 |
| BLS48-575 | g1_msm n=256 | 3.34 | 3.44 | 3.52 |
| BLS48-575 | g1_msm n=4096 | 3.26 | 3.36 | 3.45 |
| BLS48-575 | pairing | 17.40 | 17.76 | 18.22 |
| BLS48-575 | aggregate_verify n=2 | 13.64 | 14.14 | 14.81 |
| BLS48-575 | g1_mul | 2.92 | 3.22 | 3.32 |
| BLS48-575 | g2_mul | 21.48 | 22.47 | 23.53 |
| BLS48-575 | g1_deserialize_checked | 3.18 | 3.54 | 3.61 |
| BLS48-575 | g1_hash_to_curve | 1.44 | 1.63 | 1.73 |

Per-op absolute-time spread (max/min across runs), worst 10:

- relic/bls48_575 fr_inv: 1.47x (min 4.7 µs, med 5.3 µs, max 6.9 µs)
- relic/bls12_381 aggregate_verify n=16: 1.27x (min 5.96 ms, med 6.19 ms, max 7.54 ms)
- relic/bls24_509 fr_inv: 1.26x (min 4.4 µs, med 4.7 µs, max 5.5 µs)
- relic/bls12_381 fr_inv: 1.24x (min 3.0 µs, med 3.3 µs, max 3.8 µs)
- 576/bls12_575 g2_hash_to_curve: 1.23x (min 1.01 ms, med 1.02 ms, max 1.24 ms)
- 512/bls12_381 final_exp: 1.22x (min 305.5 µs, med 312.1 µs, max 373.0 µs)
- relic/bls12_381 g1_deserialize_checked: 1.22x (min 122.2 µs, med 124.9 µs, max 148.7 µs)
- 576/bls12_575 g2_mul: 1.22x (min 679.7 µs, med 695.7 µs, max 826.3 µs)
- 512/bls12_381 aggregate_verify n=16: 1.21x (min 3.53 ms, med 3.58 ms, max 4.29 ms)
- 512/bls12_381 pairing: 1.20x (min 575.8 µs, med 593.3 µs, max 692.4 µs)

All 168 ops: median spread 1.079x, p90 1.181x, max 1.467x
