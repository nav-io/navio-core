#!/usr/bin/env python3
#
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Check that src/bls24/asm_arith.h is exactly what contrib/bls24/gen_asm.py
generates, so the generated assembly cannot be edited by hand or drift from
its generator.
"""

import subprocess
import sys
from pathlib import Path

GENERATOR = "contrib/bls24/gen_asm.py"
HEADER = "src/bls24/asm_arith.h"


def main():
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], encoding="utf8").strip())
    generated = subprocess.check_output([sys.executable, str(root / GENERATOR)], encoding="utf8")
    committed = (root / HEADER).read_text(encoding="utf8")
    if generated != committed:
        print(f"{HEADER} does not match the output of {GENERATOR}.")
        print(f"Regenerate it with: python3 {GENERATOR} > {HEADER}")
        sys.exit(1)


if __name__ == "__main__":
    main()
