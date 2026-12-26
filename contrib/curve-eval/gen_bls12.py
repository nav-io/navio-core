#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Search for BLS12 curves whose group order r is at least R_BITS bits.

    gen_bls12.py [--r-bits 384] [--max-weight 3]

BLS12 curves are parameterised by one integer z:

    r = z^4 - z^2 + 1
    p = (z - 1)^2 * r / 3 + z
    t = z + 1                        (trace; #E(Fp) = p + 1 - t)

r has ~4*log2|z| bits and p ~6*log2|z| bits, so r >= 2^384 (cube root of r
>= 2^128, the margin this study asks for) needs |z| >= 2^96 and a ~575-bit
field. The search walks z = +-(2^96 +- 2^a +- 2^b ...) by increasing Hamming
weight, because a sparse z makes the Miller loop and the final
exponentiation cheaper, and keeps candidates where

  * z = 1 (mod 3), so p is an integer;
  * p and r are prime;
  * p = 3 (mod 4), so Fp2 = Fp[i]/(i^2 + 1), as for BLS12-381.

For each candidate it then finds the smallest b for which y^2 = x^3 + b has
p + 1 - t points, checking [p + 1 - t]P = O for random points. The twist
and the pairing are checked separately by curve_eval's self-check (G2
subgroup order, bilinearity, non-degeneracy), which refuses to benchmark a
curve that fails.

Not checked here, and required before any production use: subgroup security
of the cofactors, twist security, and an independent exTNFS estimate for
the target group of this specific p.

Needs gmpy2 (pip install gmpy2).
"""

import argparse
import itertools
import random

from gmpy2 import invert, is_prime, mpz, powmod


def bls12(z):
    r = z**4 - z**2 + 1
    p = (z - 1) ** 2 * r // 3 + z
    return p, r


def ec_add(P, Q, p):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = 3 * x1 * x1 * invert(2 * y1, p) % p
    else:
        lam = (y2 - y1) * invert(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def ec_mul(P, k, p):
    R = None
    while k:
        if k & 1:
            R = ec_add(R, P, p)
        P = ec_add(P, P, p)
        k >>= 1
    return R


def rand_point(b, p, rng):
    while True:
        x = mpz(rng.getrandbits(p.bit_length())) % p
        rhs = (x**3 + b) % p
        if powmod(rhs, (p - 1) // 2, p) == 1:
            return (x, powmod(rhs, (p + 1) // 4, p))  # p = 3 (mod 4)


def find_b(p, n, rng, max_b=32):
    for b in range(1, max_b):
        if all(ec_mul(rand_point(b, p, rng), n, p) is None for _ in range(4)):
            return b
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--r-bits", type=int, default=384)
    ap.add_argument("--max-weight", type=int, default=3)
    ap.add_argument("--limit", type=int, default=10)
    a = ap.parse_args()

    top = (a.r_bits + 3) // 4  # |z| >= 2^top gives r >= 2^(4*top) roughly
    rng = random.Random(0x6E617669)
    seen = set()
    found = 0
    for w in range(2, a.max_weight + 1):
        for bits in itertools.combinations(range(1, top), w - 1):
            for signs in itertools.product((1, -1), repeat=w - 1):
                mag = mpz(2) ** top + sum(s * mpz(2) ** e for s, e in zip(signs, bits))
                for z in (mag, -mag):
                    if z in seen or z % 3 != 1:
                        continue
                    seen.add(z)
                    p, r = bls12(z)
                    if r.bit_length() < a.r_bits or p % 4 != 3:
                        continue
                    if not (is_prime(r, 40) and is_prime(p, 40)):
                        continue
                    t = z + 1
                    n = p + 1 - t
                    assert n % r == 0
                    b = find_b(p, n, rng)
                    if b is None:
                        continue  # no small b gives the right order
                    sign = "-" if z < 0 else ""
                    print(f"z={sign}{hex(abs(z))} weight={w} p_bits={p.bit_length()} "
                          f"r_bits={r.bit_length()} cbrt_r={r.bit_length() // 3} b={b} "
                          f"cofactor_bits={(n // r).bit_length()}")
                    found += 1
                    if found >= a.limit:
                        return


if __name__ == "__main__":
    main()
