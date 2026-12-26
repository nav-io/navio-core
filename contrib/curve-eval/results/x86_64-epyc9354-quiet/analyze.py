#!/usr/bin/env python3
"""analyze.py <summarize.py dir> run*.jsonl
PR-style cost ratios (best-of-N, as summarize.py) plus per-run spread."""
import json
import statistics as st
import sys

sys.path.insert(0, sys.argv[1])
import summarize as S  # noqa: E402

runs = sys.argv[2:]
def load1(p):
    t = {}
    for line in open(p, encoding="utf8"):
        r = json.loads(line)
        if "self_check" in r:
            assert r["self_check"], p
            continue
        if "ns" not in r or r.get("op","").startswith("miller_loop_derived") or (r["build"]=="relic" and r["op"]=="miller_loop"):
            continue
        t[((r["build"], r["curve"]), r["op"], r.get("n"))] = r["ns"]
    return t
per = [load1(p) for p in runs]
best = {}
for t in per:
    for k, v in t.items():
        best[k] = min(best.get(k, 9e99), v)
def ratio(t, c, op, n):
    b = S.CURVES[c]["lib"]
    v = t.get(((b, c), op, n))
    r = t.get(((b, "bls12_381"), op, n))
    return v / r if v and r else None
G1 = [("g1_msm", 256), ("g1_msm", 4096)]
SIG = [("pairing", None), ("aggregate_verify", 2)]
def rng(t, c, ops):
    xs = [ratio(t, c, *o) for o in ops]
    xs = [x for x in xs if x]
    return (min(xs), max(xs)) if xs else None
print(f"best of {len(runs)} runs\n")
print("| Curve | G1 / range-proof cost (msm n=256,4096) | all g1_msm n | signature cost (pairing, aggverify n=2) | all aggverify n + pairing |")
print("|---|---|---|---|---|")
for c in S.ORDER[1:]:
    g = rng(best, c, G1)
    s = rng(best, c, SIG)
    ga = rng(best, c, [("g1_msm", n) for n in (64,256,1024,4096)])
    sa = rng(best, c, [("pairing", None)] + [("aggregate_verify", n) for n in (2,16,128)])
    f = lambda x: f"{x[0]:.2f}–{x[1]:.2f}x" if x else "-"
    print(f"| {S.CURVES[c]['name']} | {f(g)} | {f(ga)} | {f(s)} | {f(sa)} |")
print("\nPer-run within-run ratio spread (min/median/max across runs):\n")
print("| Curve | op | min | median | max |\n|---|---|---|---|---|")
for c in S.ORDER[1:]:
    for op, n in G1 + SIG + [("g1_mul", None), ("g2_mul", None), ("g1_deserialize_checked", None), ("g1_hash_to_curve", None)]:
        xs = [x for x in (ratio(t, c, op, n) for t in per) if x]
        if xs:
            print(f"| {S.CURVES[c]['name']} | {op}{' n='+str(n) if n else ''} | {min(xs):.2f} | {st.median(xs):.2f} | {max(xs):.2f} |")
print("\nPer-op absolute-time spread (max/min across runs), worst 10:\n")
sp = []
for k in best:
    xs = [t[k] for t in per if k in t]
    if len(xs) > 1:
        sp.append((max(xs)/min(xs), k, min(xs), st.median(xs), max(xs)))
sp.sort(reverse=True)
for s, k, a, m, b in sp[:10]:
    print(f"- {k[0][0]}/{k[0][1]} {k[1]}{' n='+str(k[2]) if k[2] else ''}: {s:.2f}x (min {S.fmt_ns(a)}, med {S.fmt_ns(m)}, max {S.fmt_ns(b)})")
allsp = sorted(x[0] for x in sp)
print(f"\nAll {len(allsp)} ops: median spread {st.median(allsp):.3f}x, p90 {allsp[int(.9*len(allsp))]:.3f}x, max {allsp[-1]:.3f}x")
