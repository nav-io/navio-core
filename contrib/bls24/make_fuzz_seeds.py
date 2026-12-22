#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes seed corpora for the bls24 decode fuzz targets from the KAT files.

    contrib/bls24/make_fuzz_seeds.py <corpus root>

creates <corpus root>/bls24_g1_decode and <corpus root>/bls24_g2_decode with
every valid and invalid encoding of src/test/data/bls24_kat_h2c.json (points
and hash outputs), plus the sign-bit variants of each valid encoding (which
covers the y = 0 / S = 1 case for the order-2 point x = -1). File names are
the SHA-1 of the contents, as libFuzzer names corpus entries. The repository
keeps no corpora (they live in qa-assets), hence a script.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
H2C = os.path.join(ROOT, "src", "test", "data", "bls24_kat_h2c.json")


def write(d, data):
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, hashlib.sha1(data).hexdigest())
    with open(path, "wb") as f:
        f.write(data)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    kat = json.load(open(H2C, encoding="utf8"))
    n = 0
    for grp, size in (("G1", 64), ("G2", 256)):
        d = os.path.join(out, "bls24_%s_decode" % grp.lower())
        encs = []
        for v in kat["points"][grp]["valid"] + kat["points"][grp]["invalid"]:
            encs.append(bytes.fromhex(v["encoding"]))
        for v_grp in kat["hash_to_curve"][grp]:
            for v in v_grp["vectors"]:
                encs.append(bytes.fromhex(v["P_compressed"]))
        variants = []
        for e in encs:
            variants.append(e)
            if len(e) == size and e[0] & 0x80:
                variants.append(bytes([e[0] ^ 0x20]) + e[1:])  # flipped sign bit
        for e in variants:
            write(d, e)
            n += 1
    print("wrote %d seeds under %s" % (n, out))


if __name__ == "__main__":
    main()
