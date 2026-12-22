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
  2. measured timings (mcl builds and RELIC), as absolute numbers and as
     ratios to BLS12-381 on the same build/library, so only the curve differs;
  3. a BLSCT size model (bytes that depend on the curve) and, given a
     bench_navio JSON from the production blst build, projected timings:
     blst_time(op) * ratio(curve, op).
"""

import argparse
import json
import math
import sys

# Static security data. "exTNFS" is the best published estimate for the
# pairing target group; see the doc for sources and for which entries are our
# own estimates. Sizes are the minimal compressed encodings (one field
# element per G1 coordinate, flags in spare top bits); RELIC prints one more
# byte per point because it prefixes a format byte, which BLSCT would not.
# "lib" says which measurement each curve's ratios come from: the mcl build
# width, or "relic".
CURVES = {
    "bls12_381": {"name": "BLS12-381", "r_bits": 255, "extnfs": "117-126", "g1": 48, "g2": 96, "fr": 32, "lib": 384},
    "bls12_461": {"name": "BLS12-461", "r_bits": 308, "extnfs": "~128", "g1": 58, "g2": 116, "fr": 39, "lib": 512},
    "bn462": {"name": "BN462", "r_bits": 462, "extnfs": "134", "g1": 58, "g2": 116, "fr": 58, "lib": 512},
    "bls12_575": {"name": "BLS12-575 (candidate)", "r_bits": 385, "extnfs": "~140 (extrapolated)", "g1": 72, "g2": 144, "fr": 49, "lib": 576},
    "bls24_509": {"name": "BLS24-509", "r_bits": 409, "extnfs": "~192 (design target)", "g1": 64, "g2": 256, "fr": 52, "lib": "relic"},
    "bls48_575": {"name": "BLS48-575", "r_bits": 512, "extnfs": "~256 (design target)", "g1": 72, "g2": 576, "fr": 64, "lib": "relic"},
}
ORDER = ["bls12_381", "bls12_461", "bn462", "bls12_575", "bls24_509", "bls48_575"]
MCL_BUILDS = [512, 576]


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
    A, A_wip, B, five scalars, and the one-byte CompactSize length prefixes
    of Vs, Ls and Rs (pinned by test_range_proof_serialized_size_matches_model)."""
    rounds = int(math.log2(bits * (1 << math.ceil(math.log2(m)))))
    return m * g1 + 2 * rounds * g1 + 3 * g1 + 5 * fr + 3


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
        for line in open(path, encoding="utf8"):
            if not line.strip():
                continue
            r = json.loads(line)
            key = (r["build"], r["curve"])
            if "self_check" in r:
                assert r["self_check"], (path, key)
                continue
            if r.get("build") == "relic" and r.get("op") == "miller_loop":
                # Older RELIC results named the derived value plainly.
                r["op"] = "miller_loop_derived"
            if r.get("op") == "miller_loop_derived":
                continue  # pairing minus final_exp of independent minima: noise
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
        prefix = 1 if build == "relic" else 0  # RELIC's format byte
        assert (s["g1"], s["g2"], s["r_bits"]) == (c["g1"] + prefix, c["g2"] + prefix, c["r_bits"]), (build, curve, s)
        if build != "relic":
            assert s["fr"] == c["fr"], (build, curve, s)

    out.write("\n### Curve-dependent bytes in BLSCT\n\n")
    out.write("| Curve | G1 | G2 | Fr | range proof (1 value) | output | 2-output tx | vs BLS12-381 |\n|---|---|---|---|---|---|---|---|\n")
    base = tx_bytes(CURVES["bls12_381"])
    for k in ORDER:
        c = CURVES[k]
        t = tx_bytes(c)
        out.write(f"| {c['name']} | {c['g1']} | {c['g2']} | {c['fr']} | {rp_bytes(c['g1'], c['fr'])} | {output_bytes(c)} | {t} | {t / base - 1:+.0%} |\n")

    ops = sorted({(op, n) for (_, op, n) in times}, key=lambda x: (x[0], x[1] or 0))

    def t(build, curve, op, n):
        return times.get(((build, curve), op, n))

    def ratio(curve, op, n):
        """Cost of `curve` relative to BLS12-381 measured on the same build
        (same library, same field width), so only the curve differs."""
        build = CURVES[curve]["lib"]
        v, ref = t(build, curve, op, n), t(build, "bls12_381", op, n)
        return v / ref if v and ref else None

    def table(title, build, ref_label):
        curves = [k for k in ORDER if (build, k) in sizes]
        if not curves:
            return
        out.write(f"\n### {title}\n\n")
        others = [k for k in curves if k != "bls12_381"]
        hdr = ["op", ref_label] + [CURVES[k]["name"] for k in others] + [f"{CURVES[k]['name']} / BLS12-381" for k in others]
        out.write("| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr) + "\n")
        for op, n in ops:
            ref = t(build, "bls12_381", op, n)
            if ref is None:
                continue
            row = [f"{op} n={n}" if n else op, fmt_ns(ref)]
            for k in others:
                v = t(build, k, op, n)
                row.append(fmt_ns(v) if v else "-")
            for k in others:
                v = t(build, k, op, n)
                row.append(f"{v / ref:.2f}x" if v else "-")
            out.write("| " + " | ".join(row) + " |\n")

    out.write(f"\nBest of {out_runs} run(s). Ratios are always taken within one build.\n")
    for b in MCL_BUILDS:
        table(f"Measured: mcl v4.43, {b}-bit build", b, f"BLS12-381 ({b} build)")
    table("Measured: RELIC (GMP backend)", "relic", "BLS12-381 (RELIC)")
    if (384, "bls12_381") in sizes and (576, "bls12_381") in sizes:
        out.write("\nCost of the wider mcl build alone (BLS12-381, 576-bit vs 384-bit build): ")
        parts = []
        for op, n in (("g1_mul", None), ("g1_msm", 4096), ("pairing", None)):
            a_, b_ = t(384, "bls12_381", op, n), t(576, "bls12_381", op, n)
            if a_ and b_:
                parts.append(f"{op}{' n=' + str(n) if n else ''} {b_ / a_:.2f}x")
        out.write(", ".join(parts) + ".\n")

    if a.blst:
        blst = {}
        for path in a.blst:
            for r in json.load(open(path, encoding="utf8")).get("results", []):
                # nanobench: median(elapsed) is seconds per epoch iteration,
                # covering `batch` units; report per unit.
                per = r["median(elapsed)"] / r.get("batch", 1) * 1e9
                blst[r["name"]] = min(blst.get(r["name"], float("inf")), per)
        out.write("\n### Projected on the production backend (blst BLS12-381 × same-library curve ratio)\n\n")
        targets = [k for k in ORDER if k != "bls12_381" and (CURVES[k]["lib"], k) in sizes]
        hdr = ["operation", "blst BLS12-381"] + [f"{CURVES[k]['name']}" for k in targets]
        out.write("| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr) + "\n")
        for bench_name, label, (op, n), _ in PROJECTION:
            if bench_name not in blst:
                continue
            row = [label, fmt_ns(blst[bench_name])]
            for k in targets:
                q = ratio(k, op, n)
                row.append(f"{fmt_ns(blst[bench_name] * q)} ({q:.2f}x)" if q else "-")
            out.write("| " + " | ".join(row) + " |\n")


if __name__ == "__main__":
    main()
