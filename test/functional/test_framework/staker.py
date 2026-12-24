#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stake proof-of-stake blocks with navio-staker."""

import os
import queue
import subprocess
import threading
import time

from .messages import CBlock, from_hex

STAKER_TIMEOUT = 120


def stake_one_block(test, node, wallet_name, coinbase_dest):
    """Run navio-staker until it reports an accepted block, then stop it.

    It can stake more blocks before it stops. Return the hash and the hex of
    the node's new tip.
    """
    parent = node.getbestblockhash()
    staker_path = os.path.join(test.config["environment"]["BUILDDIR"], "bin",
                               "navio-staker" + test.config["environment"]["EXEEXT"])
    args = [staker_path, f"-datadir={node.datadir_path}", "-rpcwait",
            "-printtoconsole=1", "-nodebuglogfile", f"-wallet={wallet_name}",
            f"-coinbasedest={coinbase_dest}"]
    staker = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = queue.Queue()

    def pump():
        for line in staker.stdout:
            lines.put(line)
        lines.put(None)
    threading.Thread(target=pump, daemon=True).start()

    timeout = STAKER_TIMEOUT * test.options.timeout_factor
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"navio-staker staked no block in {timeout:g}s")
            try:
                line = lines.get(timeout=remaining)
            except queue.Empty:
                continue
            assert line is not None, "navio-staker exited without staking a block"
            test.log.debug(f"staker: {line.rstrip()}")
            if "(ACCEPTED)" in line:
                break
    finally:
        staker.kill()
        staker.wait()
    test.wait_until(lambda: node.getbestblockhash() != parent)
    block_hash = node.getbestblockhash()
    block_hex = node.getblock(block_hash, 0)
    assert from_hex(CBlock(), block_hex).IsProofOfStake()
    return block_hash, block_hex
