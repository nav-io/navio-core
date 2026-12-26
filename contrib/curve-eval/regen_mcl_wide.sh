#!/usr/bin/env bash
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Widen a herumi/mcl checkout (run from its root) to BITS-bit fields (first
# argument, default 512; a multiple of 64), as its
# include/mcl/config.hpp documents: raise MCL_BINT_MAX_BIT, regenerate the
# LLVM-generated low-level functions and the headers derived from them.
# Needs python3 and LLVM's opt/llc (Homebrew: brew install llvm).
export LC_ALL=C
set -euo pipefail

BITS=${1:-512}
UNITS=$((BITS / 64))

if ! command -v llc >/dev/null 2>&1; then
    for d in /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin /usr/lib/llvm-*/bin; do
        if [ -x "$d/llc" ]; then export PATH="$d:$PATH"; break; fi
    done
fi
command -v llc >/dev/null 2>&1 || { echo "regen_mcl_wide.sh: LLVM llc/opt not found" >&2; exit 1; }

sed -i.bak "s/^#define MCL_BINT_MAX_BIT 384/#define MCL_BINT_MAX_BIT ${BITS}/" include/mcl/config.hpp
grep -q "^#define MCL_BINT_MAX_BIT ${BITS}" include/mcl/config.hpp
make update_all_asm BINT_MUL_N="${UNITS}" MCL_FP_BIT="${BITS}"
# The generated headers are make targets that look up to date by mtime.
rm -f src/llvm_proto.hpp src/bint_switch.hpp
make header BINT_MUL_N="${UNITS}" MCL_FP_BIT="${BITS}"
grep -q "^#define MCL_FP_BIT_LLVM ${BITS}" src/llvm_proto.hpp
# mcl leaves the double-width add/sub (fpDbl_add/fpDbl_sub) unset above 512-bit
# fields (upstream d452d825, from when bint stopped at 512 bits), which is a
# null call on the first Fp2 multiplication of a 9-limb field. bint now covers
# 2*MCL_BINT_MAX_BIT, so let the generic templates cover the widened range.
sed -i.bak 's/SetOpt2<N, (N \* sizeof(Unit) \* 8 <= 512)>::set(op);/SetOpt2<N, (N * sizeof(Unit) * 8 <= MCL_BINT_MAX_BIT)>::set(op);/' src/fp.cpp
grep -q "<= MCL_BINT_MAX_BIT)>::set(op);" src/fp.cpp
# On x86-64 (non-Apple) mcl's CMake compiles the AVX-512 MSM kernel
# (src/msm_avx.cpp) whatever the field width, but the kernel only has
# parameters for 256- and 384-bit builds (msm_avx_para.h), and msm.hpp already
# turns MSM off above that. Skip the object to match, or the wide build fails.
sed -i.bak 's/^elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" AND NOT APPLE)$/elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" AND NOT APPLE AND (MCL_FP_BIT EQUAL 256 OR MCL_FP_BIT EQUAL 384))/' CMakeLists.txt
grep -q 'AND NOT APPLE AND (MCL_FP_BIT EQUAL 256 OR MCL_FP_BIT EQUAL 384))' CMakeLists.txt
