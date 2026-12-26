#!/usr/bin/env bash
# x86 chain: curve-eval x7 on cpu32, then niced -j4 bench_navio build, then bench x3 on cpu32.
export LC_ALL=C
R=~/navio-curveeval; O=$R/results-quiet; CPU=32
cd "$R" || exit 1
mpstat -P ALL 1 3 > "$O"/mpstat-before.txt 2>&1
./quietrun.sh "$R" "$CPU" 7 "$O" 19
mpstat -P ALL 1 3 > "$O"/mpstat-after.txt 2>&1
echo "bench build start $(date -u +%FT%TZ)" >> "$O"/host-state.log
CC=clang CXX=clang++ taskset -c 2-9 nice -n 19 cmake -B build-bench -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCH=ON -DBUILD_TESTS=OFF -DBUILD_DAEMON=OFF -DBUILD_CLI=OFF -DBUILD_STAKER=OFF -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DBUILD_WALLET_TOOL=OFF -DWITH_CCACHE=OFF > build-bench.log 2>&1 \
  && taskset -c 2-9 nice -n 19 cmake --build build-bench -j4 --target bench_navio >> build-bench.log 2>&1
echo "bench build end rc=$? $(date -u +%FT%TZ)" >> "$O"/host-state.log
for i in 1 2 3; do
  echo "bench$i before $(cut -d' ' -f1-3 /proc/loadavg) $(cat "/sys/devices/system/cpu/cpu${CPU}/cpufreq/scaling_cur_freq")" >> "$O"/host-state.log
  nice -n 19 taskset -c "$CPU" build-bench/bin/bench_navio -filter='BLSCT(Verify|AggregateSignVerify4|RangeProofVerify|RPVerify_32|PoPSSetMemVerify_1024|HashAndMapG1|PointDeserialize)$' -output-json="$O"/blst-bench$i.json > "$O"/blst-bench$i.txt 2>&1
  echo "bench$i after $(cut -d' ' -f1-3 /proc/loadavg)" >> "$O"/host-state.log
done
echo CHAINDONE >> "$O"/host-state.log
