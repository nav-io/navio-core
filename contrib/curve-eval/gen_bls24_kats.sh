#!/usr/bin/env bash
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Regenerate the BLS24-509 known-answer vectors used to test src/bls24/:
#   src/test/data/bls24_kat_relic.json  from RELIC (relic_kat.c, pinned RELIC)
#   src/test/data/bls24_kat_h2c.json    from the pure-Python reference
# bls24_ref.py cross-checks itself against the RELIC file first and the script
# fails if anything disagrees.
#
#   contrib/curve-eval/gen_bls24_kats.sh [build dir, default build-curve-eval]
#
# Needs what the RELIC half of contrib/curve-eval needs (CMake, a C compiler,
# GMP, network access for the pinned RELIC checkout) plus python3. Only the
# BLS24-509 RELIC build is compiled; mcl is not.
export LC_ALL=C
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BUILD=${1:-$ROOT/build-curve-eval}
DATA=$ROOT/src/test/data

if [ ! -f "$BUILD/CMakeCache.txt" ]; then
    cmake -S "$ROOT/contrib/curve-eval" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release
fi
cmake --build "$BUILD" --target relic_kat_bls24_509 -j

"$BUILD/relic_kat_bls24_509" > "$DATA/bls24_kat_relic.json.tmp"
mv "$DATA/bls24_kat_relic.json.tmp" "$DATA/bls24_kat_relic.json"

python3 "$ROOT/contrib/curve-eval/bls24_ref.py" \
    --relic "$DATA/bls24_kat_relic.json" \
    --out "$DATA/bls24_kat_h2c.json"
