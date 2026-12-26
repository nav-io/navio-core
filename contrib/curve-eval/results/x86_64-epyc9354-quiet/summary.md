### Security margins

| Curve | r (bits) | generic ECDLP √r | hypothetical ∛r | GT (exTNFS) |
|---|---|---|---|---|
| BLS12-381 | 255 | 127 | 85 | 117-126 |
| BLS12-461 | 308 | 154 | 102 | ~128 |
| BN462 | 462 | 231 | 154 | 134 |
| BLS12-575 (candidate) | 385 | 192 | 128 | ~140 (extrapolated) |
| BLS24-509 | 409 | 204 | 136 | ~192 (design target) |
| BLS48-575 | 512 | 256 | 170 | ~256 (design target) |

### Curve-dependent bytes in BLSCT

| Curve | G1 | G2 | Fr | range proof (1 value) | output | 2-output tx | vs BLS12-381 |
|---|---|---|---|---|---|---|---|
| BLS12-381 | 48 | 96 | 32 | 931 | 1075 | 2246 | +0% |
| BLS12-461 | 58 | 116 | 39 | 1126 | 1300 | 2716 | +21% |
| BN462 | 58 | 116 | 58 | 1221 | 1395 | 2906 | +29% |
| BLS12-575 (candidate) | 72 | 144 | 49 | 1400 | 1616 | 3376 | +50% |
| BLS24-509 | 64 | 256 | 52 | 1287 | 1479 | 3214 | +43% |
| BLS48-575 | 72 | 576 | 64 | 1475 | 1691 | 3958 | +76% |

Best of 7 run(s). Ratios are always taken within one build.

### Measured: mcl v4.43, 512-bit build

| op | BLS12-381 (512 build) | BLS12-461 | BN462 | BLS12-461 / BLS12-381 | BN462 / BLS12-381 |
|---|---|---|---|---|---|
| aggregate_verify n=2 | 932.5 µs | 5.42 ms | 4.95 ms | 5.81x | 5.31x |
| aggregate_verify n=16 | 3.53 ms | 19.82 ms | 22.04 ms | 5.61x | 6.24x |
| aggregate_verify n=128 | 24.31 ms | 132.91 ms | 157.55 ms | 5.47x | 6.48x |
| final_exp | 305.5 µs | 2.06 ms | 894.6 µs | 6.74x | 2.93x |
| fr_inv | 1.1 µs | 1.4 µs | 2.5 µs | 1.31x | 2.31x |
| fr_mul | 20 ns | 47 ns | 128 ns | 2.35x | 6.40x |
| g1_add | 639 ns | 2.1 µs | 2.1 µs | 3.32x | 3.29x |
| g1_deserialize_checked | 75.1 µs | 309.4 µs | 642.3 µs | 4.12x | 8.56x |
| g1_deserialize_unchecked | 17.9 µs | 73.2 µs | 71.8 µs | 4.10x | 4.02x |
| g1_hash_to_curve | 106.9 µs | 383.6 µs | 151.5 µs | 3.59x | 1.42x |
| g1_msm n=64 | 1.59 ms | 5.96 ms | 8.28 ms | 3.76x | 5.22x |
| g1_msm n=256 | 4.13 ms | 14.33 ms | 20.97 ms | 3.47x | 5.07x |
| g1_msm n=1024 | 12.31 ms | 42.07 ms | 60.96 ms | 3.42x | 4.95x |
| g1_msm n=4096 | 38.41 ms | 139.03 ms | 193.38 ms | 3.62x | 5.03x |
| g1_mul | 68.0 µs | 265.3 µs | 379.9 µs | 3.90x | 5.59x |
| g2_hash_to_curve | 199.5 µs | 730.3 µs | 615.2 µs | 3.66x | 3.08x |
| g2_mul | 119.7 µs | 499.3 µs | 704.7 µs | 4.17x | 5.89x |
| miller_loop | 266.8 µs | 1.34 ms | 1.73 ms | 5.03x | 6.48x |
| pairing | 575.8 µs | 3.40 ms | 2.63 ms | 5.91x | 4.57x |

### Measured: mcl v4.43, 576-bit build

| op | BLS12-381 (576 build) | BLS12-575 (candidate) | BLS12-575 (candidate) / BLS12-381 |
|---|---|---|---|
| aggregate_verify n=2 | 941.8 µs | 5.36 ms | 5.69x |
| aggregate_verify n=16 | 3.52 ms | 21.27 ms | 6.04x |
| aggregate_verify n=128 | 24.54 ms | 146.79 ms | 5.98x |
| final_exp | 297.8 µs | 1.52 ms | 5.10x |
| fr_inv | 1.1 µs | 2.0 µs | 1.82x |
| fr_mul | 20 ns | 72 ns | 3.60x |
| g1_add | 638 ns | 2.2 µs | 3.53x |
| g1_deserialize_checked | 74.8 µs | 410.9 µs | 5.50x |
| g1_deserialize_unchecked | 17.8 µs | 96.3 µs | 5.42x |
| g1_hash_to_curve | 105.0 µs | 511.6 µs | 4.87x |
| g1_msm n=64 | 1.59 ms | 7.42 ms | 4.66x |
| g1_msm n=256 | 4.11 ms | 20.23 ms | 4.92x |
| g1_msm n=1024 | 12.06 ms | 54.82 ms | 4.55x |
| g1_msm n=4096 | 38.41 ms | 176.08 ms | 4.58x |
| g1_mul | 68.2 µs | 353.4 µs | 5.18x |
| g2_hash_to_curve | 195.6 µs | 1.01 ms | 5.16x |
| g2_mul | 118.7 µs | 679.7 µs | 5.72x |
| miller_loop | 266.3 µs | 1.62 ms | 6.07x |
| pairing | 576.2 µs | 3.08 ms | 5.34x |

### Measured: RELIC (GMP backend)

| op | BLS12-381 (RELIC) | BLS24-509 | BLS48-575 | BLS24-509 / BLS12-381 | BLS48-575 / BLS12-381 |
|---|---|---|---|---|---|
| aggregate_verify n=2 | 1.67 ms | 6.94 ms | 24.30 ms | 4.15x | 14.54x |
| aggregate_verify n=16 | 5.96 ms | 22.49 ms | 59.51 ms | 3.77x | 9.99x |
| aggregate_verify n=128 | 40.64 ms | 146.45 ms | 343.90 ms | 3.60x | 8.46x |
| final_exp | 615.9 µs | 3.02 ms | 15.47 ms | 4.90x | 25.11x |
| fr_inv | 3.0 µs | 4.4 µs | 4.7 µs | 1.44x | 1.55x |
| fr_mul | 88 ns | 155 ns | 166 ns | 1.76x | 1.89x |
| g1_add | 1.2 µs | 1.7 µs | 2.1 µs | 1.43x | 1.72x |
| g1_deserialize_checked | 122.2 µs | 284.3 µs | 436.9 µs | 2.33x | 3.58x |
| g1_deserialize_unchecked | 33.5 µs | 62.9 µs | 85.2 µs | 1.88x | 2.55x |
| g1_hash_to_curve | 93.5 µs | 134.0 µs | 153.9 µs | 1.43x | 1.65x |
| g1_msm n=64 | 3.88 ms | 8.87 ms | 13.41 ms | 2.29x | 3.46x |
| g1_msm n=256 | 12.98 ms | 29.78 ms | 44.86 ms | 2.29x | 3.46x |
| g1_msm n=1024 | 38.86 ms | 88.10 ms | 132.37 ms | 2.27x | 3.41x |
| g1_msm n=4096 | 124.59 ms | 280.82 ms | 420.62 ms | 2.25x | 3.38x |
| g1_mul | 135.3 µs | 296.6 µs | 435.8 µs | 2.19x | 3.22x |
| g2_hash_to_curve | 312.0 µs | 1.68 ms | 8.09 ms | 5.40x | 25.92x |
| g2_mul | 226.7 µs | 1.19 ms | 5.00 ms | 5.24x | 22.07x |
| pairing | 1.06 ms | 4.65 ms | 19.26 ms | 4.39x | 18.21x |

Cost of the wider mcl build alone (BLS12-381, 576-bit vs 384-bit build): g1_mul 0.99x, g1_msm n=4096 2.30x, pairing 1.03x.

### Projected on the production backend (blst BLS12-381 × same-library curve ratio)

| operation | blst BLS12-381 | BLS12-461 | BN462 | BLS12-575 (candidate) | BLS24-509 | BLS48-575 |
|---|---|---|---|---|---|---|
| BLS signature verify | 1.10 ms | 6.52 ms (5.91x) | 5.04 ms (4.57x) | 5.89 ms (5.34x) | 4.85 ms (4.39x) | 20.08 ms (18.21x) |
| aggregate sign+verify (4), per signature | 609.6 µs | 3.54 ms (5.81x) | 3.24 ms (5.31x) | 3.47 ms (5.69x) | 2.53 ms (4.15x) | 8.86 ms (14.54x) |
| range proof verify (1 output) | 2.77 ms | 9.61 ms (3.47x) | 14.06 ms (5.07x) | 13.64 ms (4.92x) | 6.36 ms (2.29x) | 9.58 ms (3.46x) |
| range proof batch verify (32), per proof | 3.11 ms | 11.25 ms (3.62x) | 15.65 ms (5.03x) | 14.25 ms (4.58x) | 7.01 ms (2.25x) | 10.50 ms (3.38x) |
| PoPS set membership verify (1024) | 34.37 ms | 124.40 ms (3.62x) | 173.04 ms (5.03x) | 157.54 ms (4.58x) | 77.47 ms (2.25x) | 116.04 ms (3.38x) |
| hash to G1 | 57.7 µs | 207.0 µs (3.59x) | 81.8 µs (1.42x) | 280.9 µs (4.87x) | 82.7 µs (1.43x) | 94.9 µs (1.65x) |
| G1 decode (subgroup-checked) | 58.2 µs | 239.7 µs (4.12x) | 497.6 µs (8.56x) | 319.6 µs (5.50x) | 135.4 µs (2.33x) | 208.0 µs (3.58x) |
