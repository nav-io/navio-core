#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Turn curve_eval JSON lines into the tables used in
doc/research/bls-curve-size-2026.md.

    summarize.py results.jsonl [more.jsonl ...] [--blst bench_navio.json]

Several result files (repeated runs) are merged by taking, per operation,
the minimum of the per-run medians: on a shared machine, background load
only ever adds time, so the minimum is the least-disturbed run.

Three parts:
  1. security margins per curve (static, from the literature; see the doc);
  2. measured mcl timings, as absolute numbers and as ratios to BLS12-381 on
     the same (512-bit) build, so only the curve differs;
  3. a BLSCT size model (bytes that depend on the curve) and, given a
     bench_navio JSON from the production blst build, projected timings:
     blst_time(op) * mcl_ratio(curve, op).
"""

import argparse
import json
import math
import sys

# Static security data. "exTNFS" is the best published estimate for the
# pairing target group; see the doc for sources. r_bits for BLS48-581 is from
# draft-irtf-cfrg-pairing-friendly-curves; it is size-modelled only (mcl does
# not implement it), so it has no timings.
CURVES = {
    "bls12_381": {"name": "BLS12-381", "r_bits": 255, "extnfs": "117-126", "g1": 48, "g2": 96, "fr": 32},
    "bls12_461": {"name": "BLS12-461", "r_bits": 308, "extnfs": "~128", "g1": 58, "g2": 116, "fr": 39},
    "bn462": {"name": "BN462", "r_bits": 462, "extnfs": "134", "g1": 58, "g2": 116, "fr": 58},
    "bls48_581": {"name": "BLS48-581", "r_bits": 518, "extnfs": "~256", "g1": 73, "g2": 584, "fr": 65},
}
ORDER = ["bls12_381", "bls12_461", "bn462", "bls48_581"]

# Which measured op stands in for each production benchmark when projecting.
# Bulletproofs+ verification and PoPS set membership are MSM-bound.
PROJECTION = [
    ("BLSCTVerify", "BLS signature verify", ("pairing", None), 2),
    ("BLSCTAggregateSignVerify4", "aggregate sign+verify (4), per signature", ("aggregate_verify", 2), 1),
    ("BLSCTRangeProofVerify", "range proof verify (1 output)", ("g1_msm", 256), 1),
    ("BLSCTRPVerify_32", "range proof batch verify (32), per proof", ("g1_msm", 4096), 1),
    ("BLSCTPoPSSetMemVerify_1024", "PoPS set membership verify (1024)", ("g1_msm", 4096), 1),
    ("BLSCTHashAndMapG1", "hash to G1", ("g1_hash_to_curve", None), 1),
    ("BLSCTPointDeserialize", "G1 decode (subgroup-checked)", ("g1_deserialize_checked", None), 1),
]


def rp_bytes(g1, fr, m=1, bits=64):
    """Bulletproofs+ proof as BLSCT serializes it (range_proof.h,
    proof_base.h): Vs (m), Ls/Rs (one each per inner-product round),
    A, A_wip, B, and five scalars. CompactSize prefixes ignored."""
    rounds = int(math.log2(bits * (1 << math.ceil(math.log2(m)))))
    return m * g1 + 2 * rounds * g1 + 3 * g1 + 5 * fr


def output_bytes(c):
    # range proof + spendingKey + blindingKey + ephemeralKey
    return rp_bytes(c["g1"], c["fr"]) + 3 * c["g1"]


def tx_bytes(c, n_out=2):
    # each output carries its own proof; one aggregate G2 signature per tx
    return n_out * output_bytes(c) + c["g2"]


def load(paths):
    sizes = {}
    times = {}
    for path in paths:
        for line in open(path):
            if not line.strip():
                continue
            r = json.loads(line)
            key = (r["build"], r["curve"])
            if "sizes" in r:
                sizes[key] = r["sizes"]
            else:
                k = (key, r["op"], r.get("n"))
                times[k] = min(times.get(k, float("inf")), r["ns"])
    return sizes, times


def fmt_ns(ns):
    if ns >= 1e6:
        return f"{ns / 1e6:.2f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.1f} µs"
    return f"{ns:.0f} ns"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", nargs="+")
    ap.add_argument("--blst", action="append", default=[],
                    help="bench_navio -output-json file from the production build (repeatable; best run kept)")
    a = ap.parse_args()
    sizes, times = load(a.results)
    out_runs = len(a.results)

    out = sys.stdout
    out.write("### Security margins\n\n")
    out.write("| Curve | r (bits) | generic ECDLP √r | hypothetical ∛r | GT (exTNFS) |\n|---|---|---|---|---|\n")
    for k in ORDER:
        c = CURVES[k]
        out.write(f"| {c['name']} | {c['r_bits']} | {c['r_bits'] // 2} | {c['r_bits'] // 3} | {c['extnfs']} |\n")

    # Cross-check the static sizes against what mcl actually serialized.
    for (build, curve), s in sizes.items():
        c = CURVES[curve]
        assert (s["g1"], s["g2"], s["fr"], s["r_bits"]) == (c["g1"], c["g2"], c["fr"], c["r_bits"]), (curve, s)

    out.write("\n### Curve-dependent bytes in BLSCT\n\n")
    out.write("| Curve | G1 | G2 | Fr | range proof (1 value) | output | 2-output tx | vs BLS12-381 |\n|---|---|---|---|---|---|---|---|\n")
    base = tx_bytes(CURVES["bls12_381"])
    for k in ORDER:
        c = CURVES[k]
        t = tx_bytes(c)
        out.write(f"| {c['name']} | {c['g1']} | {c['g2']} | {c['fr']} | {rp_bytes(c['g1'], c['fr'])} | {output_bytes(c)} | {t} | {t / base - 1:+.0%} |\n")

    ops = sorted({(op, n) for (_, op, n) in times}, key=lambda x: (x[0], x[1] or 0))
    curves_512 = [k for k in ORDER if (512, k) in sizes]
    out.write(f"\n### Measured (mcl v4.43, 512-bit build unless noted; best of {out_runs} run(s))\n\n")
    hdr = ["op", "BLS12-381 (384 build)"] + [CURVES[k]["name"] for k in curves_512] + [f"{CURVES[k]['name']} / BLS12-381" for k in curves_512 if k != "bls12_381"]
    out.write("| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr) + "\n")

    def t(build, curve, op, n):
        return times.get(((build, curve), op, n))

    for op, n in ops:
        label = f"{op} n={n}" if n else op
        row = [label, fmt_ns(t(384, "bls12_381", op, n)) if t(384, "bls12_381", op, n) else "-"]
        for k in curves_512:
            v = t(512, k, op, n)
            row.append(fmt_ns(v) if v else "-")
        ref = t(512, "bls12_381", op, n)
        for k in curves_512:
            if k == "bls12_381":
                continue
            v = t(512, k, op, n)
            row.append(f"{v / ref:.2f}x" if v and ref else "-")
        out.write("| " + " | ".join(row) + " |\n")

    if a.blst:
        blst = {}
        for path in a.blst:
            for r in json.load(open(path)).get("results", []):
                # nanobench: median(elapsed) is seconds per epoch iteration,
                # covering `batch` units; report per unit.
                per = r["median(elapsed)"] / r.get("batch", 1) * 1e9
                blst[r["name"]] = min(blst.get(r["name"], float("inf")), per)
        out.write("\n### Projected on the production backend (blst BLS12-381 × mcl curve ratio)\n\n")
        targets = [k for k in curves_512 if k != "bls12_381"]
        hdr = ["operation", "blst BLS12-381"] + [f"{CURVES[k]['name']} (projected)" for k in targets]
        out.write("| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr) + "\n")
        for bench_name, label, (op, n), _ in PROJECTION:
            if bench_name not in blst:
                continue
            row = [label, fmt_ns(blst[bench_name])]
            ref = t(512, "bls12_381", op, n)
            for k in targets:
                v = t(512, k, op, n)
                row.append(fmt_ns(blst[bench_name] * v / ref) + f" ({v / ref:.2f}x)" if v and ref else "-")
            out.write("| " + " | ".join(row) + " |\n")


if __name__ == "__main__":
    main()
