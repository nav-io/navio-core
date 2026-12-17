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
| aggregate_verify n=2 | 615.2 µs | 1.72 ms | 1.59 ms | 2.80x | 2.59x |
| aggregate_verify n=16 | 2.35 ms | 6.23 ms | 6.94 ms | 2.65x | 2.95x |
| aggregate_verify n=128 | 16.17 ms | 42.20 ms | 49.70 ms | 2.61x | 3.07x |
| final_exp | 201.2 µs | 665.8 µs | 302.3 µs | 3.31x | 1.50x |
| fr_inv | 884 ns | 1.2 µs | 1.9 µs | 1.33x | 2.18x |
| fr_mul | 16 ns | 34 ns | 44 ns | 2.12x | 2.75x |
| g1_add | 447 ns | 680 ns | 679 ns | 1.52x | 1.52x |
| g1_deserialize_checked | 54.4 µs | 100.4 µs | 209.4 µs | 1.85x | 3.85x |
| g1_deserialize_unchecked | 14.1 µs | 24.4 µs | 23.9 µs | 1.72x | 1.69x |
| g1_hash_to_curve | 76.4 µs | 133.0 µs | 58.1 µs | 1.74x | 0.76x |
| g1_msm n=64 | 1.09 ms | 2.00 ms | 2.87 ms | 1.83x | 2.62x |
| g1_msm n=256 | 2.76 ms | 4.93 ms | 7.15 ms | 1.79x | 2.59x |
| g1_msm n=1024 | 8.08 ms | 14.26 ms | 20.44 ms | 1.76x | 2.53x |
| g1_msm n=4096 | 25.77 ms | 47.08 ms | 65.16 ms | 1.83x | 2.53x |
| g1_mul | 48.0 µs | 86.3 µs | 124.0 µs | 1.80x | 2.58x |
| g2_hash_to_curve | 144.2 µs | 244.3 µs | 208.0 µs | 1.69x | 1.44x |
| g2_mul | 85.7 µs | 156.4 µs | 222.4 µs | 1.83x | 2.60x |
| miller_loop | 172.4 µs | 420.6 µs | 544.9 µs | 2.44x | 3.16x |
| pairing | 375.1 µs | 1.09 ms | 847.4 µs | 2.90x | 2.26x |

### Measured: mcl v4.43, 576-bit build

| op | BLS12-381 (576 build) | BLS12-575 (candidate) | BLS12-575 (candidate) / BLS12-381 |
|---|---|---|---|
| aggregate_verify n=2 | 621.5 µs | 2.37 ms | 3.81x |
| aggregate_verify n=16 | 2.37 ms | 9.65 ms | 4.08x |
| aggregate_verify n=128 | 16.19 ms | 67.74 ms | 4.18x |
| final_exp | 205.8 µs | 679.0 µs | 3.30x |
| fr_inv | 884 ns | 1.6 µs | 1.76x |
| fr_mul | 16 ns | 54 ns | 3.38x |
| g1_add | 449 ns | 1.2 µs | 2.72x |
| g1_deserialize_checked | 54.4 µs | 221.5 µs | 4.07x |
| g1_deserialize_unchecked | 14.2 µs | 53.6 µs | 3.79x |
| g1_hash_to_curve | 76.7 µs | 281.7 µs | 3.67x |
| g1_msm n=64 | 1.08 ms | 4.13 ms | 3.82x |
| g1_msm n=256 | 2.78 ms | 11.09 ms | 3.99x |
| g1_msm n=1024 | 8.13 ms | 30.20 ms | 3.71x |
| g1_msm n=4096 | 25.90 ms | 97.19 ms | 3.75x |
| g1_mul | 48.1 µs | 192.5 µs | 4.00x |
| g2_hash_to_curve | 144.6 µs | 514.3 µs | 3.56x |
| g2_mul | 85.8 µs | 321.4 µs | 3.75x |
| miller_loop | 174.0 µs | 715.1 µs | 4.11x |
| pairing | 374.3 µs | 1.37 ms | 3.67x |

### Measured: RELIC (GMP backend)

| op | BLS12-381 (RELIC) | BLS24-509 | BLS48-575 | BLS24-509 / BLS12-381 | BLS48-575 / BLS12-381 |
|---|---|---|---|---|---|
| aggregate_verify n=2 | 1.05 ms | 4.34 ms | 15.43 ms | 4.12x | 14.67x |
| aggregate_verify n=16 | 3.88 ms | 14.40 ms | 37.82 ms | 3.71x | 9.75x |
| aggregate_verify n=128 | 26.87 ms | 95.04 ms | 216.88 ms | 3.54x | 8.07x |
| final_exp | 392.7 µs | 1.92 ms | 9.89 ms | 4.89x | 25.18x |
| fr_inv | 1.7 µs | 2.3 µs | 2.8 µs | 1.38x | 1.70x |
| fr_mul | 58 ns | 109 ns | 117 ns | 1.88x | 2.02x |
| g1_add | 747 ns | 1.1 µs | 1.3 µs | 1.42x | 1.73x |
| g1_deserialize_checked | 78.1 µs | 184.4 µs | 283.9 µs | 2.36x | 3.63x |
| g1_deserialize_unchecked | 20.7 µs | 39.4 µs | 54.7 µs | 1.90x | 2.64x |
| g1_hash_to_curve | 59.0 µs | 83.8 µs | 96.6 µs | 1.42x | 1.64x |
| g1_msm n=64 | 2.38 ms | 5.42 ms | 8.31 ms | 2.27x | 3.49x |
| g1_msm n=256 | 8.05 ms | 18.19 ms | 27.77 ms | 2.26x | 3.45x |
| g1_msm n=1024 | 24.09 ms | 53.87 ms | 82.16 ms | 2.24x | 3.41x |
| g1_msm n=4096 | 78.33 ms | 175.70 ms | 261.72 ms | 2.24x | 3.34x |
| g1_mul | 82.9 µs | 184.6 µs | 275.4 µs | 2.23x | 3.32x |
| g2_hash_to_curve | 199.5 µs | 1.07 ms | 5.15 ms | 5.35x | 25.82x |
| g2_mul | 143.9 µs | 762.6 µs | 3.21 ms | 5.30x | 22.33x |
| pairing | 649.8 µs | 2.88 ms | 12.13 ms | 4.44x | 18.67x |

Cost of the wider mcl build alone (BLS12-381, 576-bit vs 384-bit build): g1_mul 1.00x, g1_msm n=4096 1.02x, pairing 0.97x.

### Projected on the production backend (blst BLS12-381 × same-library curve ratio)

| operation | blst BLS12-381 | BLS12-461 | BN462 | BLS12-575 (candidate) | BLS24-509 | BLS48-575 |
|---|---|---|---|---|---|---|
| BLS signature verify | 762.2 µs | 2.21 ms (2.90x) | 1.72 ms (2.26x) | 2.80 ms (3.67x) | 3.38 ms (4.44x) | 14.23 ms (18.67x) |
| aggregate sign+verify (4), per signature | 406.9 µs | 1.14 ms (2.80x) | 1.05 ms (2.59x) | 1.55 ms (3.81x) | 1.68 ms (4.12x) | 5.97 ms (14.67x) |
| range proof verify (1 output) | 2.03 ms | 3.63 ms (1.79x) | 5.26 ms (2.59x) | 8.11 ms (3.99x) | 4.59 ms (2.26x) | 7.01 ms (3.45x) |
| range proof batch verify (32), per proof | 2.06 ms | 3.77 ms (1.83x) | 5.21 ms (2.53x) | 7.74 ms (3.75x) | 4.62 ms (2.24x) | 6.89 ms (3.34x) |
| PoPS set membership verify (1024) | 24.16 ms | 44.13 ms (1.83x) | 61.08 ms (2.53x) | 90.65 ms (3.75x) | 54.19 ms (2.24x) | 80.71 ms (3.34x) |
| hash to G1 | 41.9 µs | 73.0 µs (1.74x) | 31.9 µs (0.76x) | 154.1 µs (3.67x) | 59.6 µs (1.42x) | 68.6 µs (1.64x) |
| G1 decode (subgroup-checked) | 41.0 µs | 75.7 µs (1.85x) | 157.8 µs (3.85x) | 166.9 µs (4.07x) | 96.8 µs (2.36x) | 149.0 µs (3.63x) |
