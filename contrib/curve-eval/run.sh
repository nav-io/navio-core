#!/usr/bin/env bash
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Run every curve on the build(s) that can host it and collect JSON lines.
#   run.sh <build dir> [out.jsonl] [--quick]
# BLS12-381 runs on every build: the 384-bit one is the reference, the wider
# ones isolate the cost of the wider build from the larger curve.
export LC_ALL=C
set -euo pipefail
B=${1:?build dir}
OUT=${2:-curve-eval-results.jsonl}
QUICK=${3:-}
: > "$OUT"
run() { # build curve
    echo "== curve_eval_$1 $2" >&2
    "$B/curve_eval_$1" "$2" ${QUICK:+"$QUICK"} | sed "s/^{/{\"build\":$1,/" >> "$OUT"
}
run 384 bls12_381
run 512 bls12_381
run 512 bn462
run 512 bls12_461
run 576 bls12_381
run 576 bls12_575
# RELIC: one binary per curve; absent when built with -DCURVE_EVAL_RELIC=OFF.
for c in bls12_381 bls24_509 bls48_575; do
    if [ -x "$B/relic_eval_$c" ]; then
        echo "== relic_eval_$c" >&2
        "$B/relic_eval_$c" ${QUICK:+"$QUICK"} | sed 's/^{/{"build":"relic",/' >> "$OUT"
    else
        echo "warning: $B/relic_eval_$c not built; skipping RELIC $c" >&2
    fi
done
echo "wrote $OUT" >&2
