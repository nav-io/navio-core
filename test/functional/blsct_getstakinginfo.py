#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test the getstakinginfo RPC before and after the switch to proof of stake."""

import time

from test_framework.staker import stake_one_block
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MIN_STAKE = 100
TARGET_SPACING = 60
# The last proof-of-work block is also the last one of a difficulty adjustment
# interval, so the first block that must be proof of stake gets a new target.
LAST_POW_HEIGHT = 149


class BlsctGetStakingInfoTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.extra_args = [[f"-blsctlastpowheight={LAST_POW_HEIGHT}",
                            "-consolidatestakedcommitments=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def staking_info(self, expected_commitments):
        """Return getstakinginfo, checked against the rest of the node."""
        node = self.nodes[0]
        # Asked first: liststakedcommitmentsdata flushes the UTXO cache, and
        # the count has to be right without that.
        info = node.getstakinginfo()
        assert_equal(info["stakedcommitments"], expected_commitments)
        assert_equal(len(node.liststakedcommitmentsdata()), expected_commitments)
        assert_equal(info["blocks"], node.getblockcount())
        assert_equal(info["stakingactive"], info["blocks"] >= LAST_POW_HEIGHT)
        assert_equal(info["minstake"], MIN_STAKE)
        assert_equal(info["targetspacing"], TARGET_SPACING)
        return info

    def pos_times(self):
        node = self.nodes[0]
        times = []
        for height in range(1, node.getblockcount() + 1):
            block = node.getblock(node.getblockhash(height))
            if block["versionHex"] in self.pos_versions:
                times.append(block["time"])
        return times

    def assert_spacing(self, info):
        """Check the average, over fewer blocks than the RPC's window."""
        times = self.pos_times()
        gaps = len(times) - 1
        if gaps < 1:
            assert "averagespacing" not in info
            assert "averagespacingblocks" not in info
            return
        assert_equal(info["averagespacingblocks"], gaps)
        expected = (times[-1] - times[0]) / gaps
        assert abs(float(info["averagespacing"]) - expected) < 1e-6, (info, expected)

    def stake(self):
        """Stake and check the first new block has the target announced for it."""
        node = self.nodes[0]
        before = node.getstakinginfo()
        stake_one_block(self, node, "w", self.address)
        # Not the tip: the staker can stake more before it is stopped.
        header = node.getblockheader(node.getblockhash(before["blocks"] + 1))
        assert_equal(before["bits"], header["bits"])
        assert_equal(before["difficulty"], header["difficulty"])
        self.pos_versions.add(header["versionHex"])

    def mine(self, blocks):
        self.generatetoblsctaddress(self.nodes[0], blocks, self.address)

    def run_test(self):
        node = self.nodes[0]
        self.pos_versions = set()

        self.log.info("Genesis only")
        info = self.staking_info(0)
        assert_equal(info["blocks"], 0)
        assert_equal(info["bits"], node.getblockheader(node.getbestblockhash())["bits"])
        self.assert_spacing(info)

        node.createwallet(wallet_name="w", blsct=True)
        wallet = node.get_wallet_rpc("w")
        node.createwallet(wallet_name="other", blsct=True)
        other = node.get_wallet_rpc("other")
        self.address = wallet.getnewaddress(label="", address_type="blsct")
        now = int(time.time())
        node.setmocktime(now)

        self.log.info("Staked commitments are counted per output, not per wallet")
        self.mine(101)
        wallet.sendtoblsctaddress(other.getnewaddress(label="", address_type="blsct"), 2 * MIN_STAKE)
        self.mine(1)
        other.stakelock(MIN_STAKE)
        wallet.stakelock(1000 * MIN_STAKE)
        self.mine(1)
        wallet.stakelock(1000 * MIN_STAKE)
        self.mine(1)
        self.staking_info(3)

        self.log.info("Before the switch, proof-of-stake blocks are already accepted")
        self.stake()
        self.assert_spacing(self.staking_info(3))
        node.setmocktime(now + 600)
        self.mine(3)
        self.assert_spacing(self.staking_info(3))
        node.setmocktime(now + 1000)
        self.stake()
        self.assert_spacing(self.staking_info(3))

        self.log.info("An unstake lowers the count")
        other.stakeunlock(MIN_STAKE)
        self.mine(1)
        self.staking_info(2)

        self.log.info("The switch to proof of stake")
        self.mine(LAST_POW_HEIGHT - 1 - node.getblockcount())
        assert_equal(self.staking_info(2)["stakingactive"], False)
        self.mine(1)
        info = self.staking_info(2)
        assert_equal(info["stakingactive"], True)
        # A new target, not the one of the tip.
        assert info["bits"] != node.getblockheader(node.getbestblockhash())["bits"]
        assert_raises_rpc_error(None, "late proof of work", self.mine, 1)
        self.stake()
        self.stake()
        info = self.staking_info(2)
        self.assert_spacing(info)

        self.log.info("No wallet is needed")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-disablewallet", f"-mocktime={now + 1000}"])
        assert_equal(self.staking_info(2), info)

        self.log.info("A malformed last proof-of-work height is refused")
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            extra_args=["-blsctlastpowheight=1x"],
            expected_msg="Error: Invalid height value (1x) for -blsctlastpowheight=<n>.")


if __name__ == "__main__":
    BlsctGetStakingInfoTest(__file__).main()
