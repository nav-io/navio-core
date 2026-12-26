#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""navio-p2pmsg answering the quote requests its node has queued.

The daemon tries each request once. A wallet that is not named, not loaded or
locked refuses before trying any, so those requests wait for a later poll. The
maker's replyquote and listpendingquoterequests calls are counted in its debug
log.
"""

from contextlib import contextmanager
import os
import subprocess

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

TOKEN = "01" * 32
ONE = 100000000
EXPIRY = 1893456000


class P2PMsgDaemonTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        args = ["-p2pmsg=1", "-p2pmsgpowbits=1"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if not os.path.isfile(self.options.naviop2pmsg):
            raise SkipTest("navio-p2pmsg has not been compiled")

    def calls(self, method):
        with open(self.nodes[1].debug_log_path, encoding="utf-8", errors="replace") as log:
            return sum(f"ThreadRPCServer method={method} " in line for line in log)

    def tries(self):
        return self.calls("replyquote")

    def wait_for_polls(self):
        """Let the daemon poll a few times. Call nothing that lists the requests meanwhile."""
        polls = self.calls("listpendingquoterequests")
        self.wait_until(lambda: self.calls("listpendingquoterequests") >= polls + 3, timeout=30)

    def daemon_output(self):
        return os.path.join(self.options.tmpdir, "navio-p2pmsg.out")

    def failed_for_funds(self, uuid):
        """Whether the daemon logged that its reply to `uuid` failed for want of funds."""
        line = f'replyquote {uuid[:12]}: {{"code":-6,"message":"Not enough of the pay token"}}'
        with open(self.daemon_output(), encoding="utf-8", errors="replace") as out:
            return line in out.read()

    @contextmanager
    def daemon(self, *args):
        maker_n = self.nodes[1]
        with open(self.daemon_output(), "a", encoding="utf-8") as out:
            process = subprocess.Popen(
                [self.options.naviop2pmsg, f"-datadir={maker_n.datadir_path}", "-pollinterval=1", *args],
                stdin=subprocess.DEVNULL, stdout=out, stderr=out)
            try:
                yield
                assert process.poll() is None, "navio-p2pmsg exited"
            finally:
                process.terminate()
                try:
                    process.wait(timeout=30 * self.options.timeout_factor)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def request(self, size):
        """Ask to buy `size` NAV with TOKEN, and wait until the maker has queued the request."""
        uuid = self.nodes[0].get_wallet_rpc("taker").requestquote("", TOKEN, size, EXPIRY)["uuid"]
        self.wait_until(lambda: uuid in self.pending(), timeout=30)
        return uuid

    def pending(self):
        return [p["uuid"] for p in self.nodes[1].listpendingquoterequests()]

    def run_test(self):
        taker_n, maker_n = self.nodes
        self.connect_nodes(0, 1)
        taker_n.createwallet(wallet_name="taker", blsct=True)
        maker_n.createwallet(wallet_name="other", blsct=True)
        maker_n.createwallet(wallet_name="maker", blsct=True, passphrase="pass")
        maker = maker_n.get_wallet_rpc("maker")
        maker.walletpassphrase("pass", 999999)
        maker_addr = maker.getnewaddress(label="", address_type="blsct")
        # Fund the maker before any request, so that no deadline runs while
        # blocks are mined. In batches, to stay within the RPC timeout.
        for _ in range(28):
            self.generatetoblsctaddress(maker_n, 4, maker_addr)
        # More than the maker holds: a reply to it fails for want of funds.
        too_much = int(maker.getbalance() * ONE) + ONE
        maker.walletlock()
        # The lowest price: at a higher one, the cost of so large a request
        # overflows and the intent does not match it.
        maker_n.setswapintent("", TOKEN, 1, too_much, 1, EXPIRY)
        first = self.request(too_much)

        self.log.info("With several wallets and none named, the request waits")
        tries = self.tries()
        with self.daemon():
            self.wait_until(lambda: self.tries() >= tries + 3, timeout=30)

        self.log.info("It waits while the wallet is not loaded, or locked")
        maker.unloadwallet()
        with self.daemon("-wallet=maker"):
            tries = self.tries()
            self.wait_until(lambda: self.tries() >= tries + 3, timeout=30)
            maker_n.loadwallet("maker")
            tries = self.tries()
            self.wait_until(lambda: self.tries() >= tries + 3, timeout=30)

            self.log.info("Unlocked and short of funds, each request is tried once")
            maker.walletpassphrase("pass", 999999)
            self.wait_for_polls()
            tries = self.tries()
            self.wait_for_polls()
            assert_equal(self.tries(), tries)
            second = self.request(too_much)
            self.wait_until(lambda: self.tries() > tries, timeout=30)
            self.wait_for_polls()
            assert_equal(self.tries(), tries + 1)
            for uuid in (first, second):
                self.wait_until(lambda: self.failed_for_funds(uuid), timeout=30)

            self.log.info("A later request is still answered")
            self.request_and_wait_for_quote()
            self.wait_for_polls()
            assert_equal(self.tries(), tries + 2)
            assert_equal(sorted(self.pending()), sorted([first, second]))

    def request_and_wait_for_quote(self):
        taker = self.nodes[0].get_wallet_rpc("taker")
        uuid = taker.requestquote("", TOKEN, ONE, EXPIRY)["uuid"]
        self.wait_until(lambda: len(taker.listquotes(uuid)) == 1, timeout=30)
        return uuid


if __name__ == "__main__":
    P2PMsgDaemonTest(__file__).main()
