#!/usr/bin/env bash
# quietrun.sh <repo> <cpu> <N> <outdir> [nice]
# Runs contrib/curve-eval/run.sh N times pinned to one CPU, logging host state.
export LC_ALL=C
set -uo pipefail
R=$1; CPU=$2; N=$3; OUT=$4; NICE=${5:-0}
mkdir -p "$OUT"
state() {
  echo "time=$(date -u +%FT%TZ) loadavg=$(cut -d' ' -f1-3 /proc/loadavg)" \
       "governor=$(cat "/sys/devices/system/cpu/cpu${CPU}/cpufreq/scaling_governor" 2>/dev/null)" \
       "cur_khz=$(cat "/sys/devices/system/cpu/cpu${CPU}/cpufreq/scaling_cur_freq" 2>/dev/null)" \
       "boost=$(cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null)"
}
for i in $(seq 1 "$N"); do
  echo "run$i before $(state)" >> "$OUT/host-state.log"
  s=$(date +%s)
  nice -n "$NICE" taskset -c "$CPU" "$R/contrib/curve-eval/run.sh" "$R/build-curve-eval" "$OUT/run$i.jsonl" 2>> "$OUT/run-stderr.log"
  rc=$?
  echo "run$i after  $(state) rc=$rc secs=$(( $(date +%s) - s ))" >> "$OUT/host-state.log"
done
echo ALLDONE >> "$OUT/host-state.log"
