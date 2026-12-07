#!/usr/bin/env bash
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Widen a herumi/mcl checkout (run from its root) to 512-bit fields, as its
# include/mcl/config.hpp documents: raise MCL_BINT_MAX_BIT, regenerate the
# LLVM-generated low-level functions and the headers derived from them.
# Needs python3 and LLVM's opt/llc (Homebrew: brew install llvm).
set -euo pipefail

BITS=512
UNITS=$((BITS / 64))

if ! command -v llc >/dev/null 2>&1; then
    for d in /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin /usr/lib/llvm-*/bin; do
        if [ -x "$d/llc" ]; then export PATH="$d:$PATH"; break; fi
    done
fi
command -v llc >/dev/null 2>&1 || { echo "regen_mcl_wide.sh: LLVM llc/opt not found" >&2; exit 1; }

sed -i.bak "s/^#define MCL_BINT_MAX_BIT 384/#define MCL_BINT_MAX_BIT ${BITS}/" include/mcl/config.hpp
grep -q "^#define MCL_BINT_MAX_BIT ${BITS}" include/mcl/config.hpp
make update_all_asm BINT_MUL_N=${UNITS} MCL_FP_BIT=${BITS}
# The generated headers are make targets that look up to date by mtime.
rm -f src/llvm_proto.hpp src/bint_switch.hpp
make header BINT_MUL_N=${UNITS} MCL_FP_BIT=${BITS}
grep -q "^#define MCL_FP_BIT_LLVM ${BITS}" src/llvm_proto.hpp
