#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Locking and unlocking coins on a BLSCT output-storage wallet.

An output-storage wallet keeps a coin it received from someone else in
mapOutputs only: it holds no transaction for it. The lock RPCs looked the coin
up among the wallet's transactions alone, so lockunspent answered "unknown
transaction" for a coin listunspent lists, unlockblsctoutpoint answered
"unknown outpoint", and fundblsctrawtransaction with lock_unspents silently
left such inputs unlocked. This test checks, for coins held only as stored
outputs, that:

* lockunspent locks one and listlockunspent lists it;
* coin selection does not spend a locked coin, and listunspent leaves it out;
* lockunspent and unlockblsctoutpoint unlock it again;
* lockunspent refuses a spent coin with "expected unspent output";
* fundblsctrawtransaction with lock_unspents locks the inputs it selected.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

BIG_AMOUNT = Decimal("50")
SMALL_AMOUNT = Decimal("30")
# More than the small coin holds, less than both coins together.
TOO_MUCH = Decimal("40")
SPEND_AMOUNT = Decimal("10")


class BlsctOutputStorageLockUnspentTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        # Plain sends, one per block: nothing here depends on aggregation.
        self.extra_args = [["-aggregatesends=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, num_blocks=1):
        self.generatetoblsctaddress(self.nodes[0], num_blocks, self.miner_addr)

    def locked(self, wallet):
        return sorted(o["outid"] for o in wallet.listlockunspent())

    def unspent_outids(self, wallet):
        return {u["outid"] for u in wallet.listunspent(0)}

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner", blsct=True, storage_output=True)
        node.createwallet(wallet_name="holder", blsct=True, storage_output=True)
        miner = node.get_wallet_rpc("miner")
        holder = node.get_wallet_rpc("holder")

        self.miner_addr = miner.getnewaddress(label="", address_type="blsct")
        self.mine(110)

        self.log.info("Fund the holder with two coins it holds as stored outputs only")
        holder_addr = holder.getnewaddress(label="", address_type="blsct")
        for amount in (BIG_AMOUNT, SMALL_AMOUNT):
            miner.sendtoblsctaddress(holder_addr, amount)
            self.mine()

        coins = {Decimal(str(u["amount"])): u["outid"] for u in holder.listunspent()}
        assert_equal(sorted(coins), [SMALL_AMOUNT, BIG_AMOUNT])
        big = coins[BIG_AMOUNT]
        small = coins[SMALL_AMOUNT]
        for outid in (big, small):
            # The holder made neither transaction: gettransaction can only
            # synthesise an entry from the stored output.
            assert_equal(holder.gettransaction(outid)["output_storage"], True)

        self.test_lock_and_select(holder, big, small)
        self.test_unlockblsctoutpoint(holder, big)
        self.test_spent_refused(holder, small)
        self.test_fund_lock_unspents(holder, big)

    def test_lock_and_select(self, holder, big, small):
        self.log.info("lockunspent locks a stored output and listlockunspent lists it")
        assert_equal(self.locked(holder), [])
        assert_equal(holder.lockunspent(False, [{"outid": big}]), True)
        assert_equal(self.locked(holder), [big])
        assert_raises_rpc_error(-8, "Invalid parameter, output already locked",
                                holder.lockunspent, False, [{"outid": big}])

        self.log.info("Coin selection does not spend the locked stored output")
        dest = holder.getnewaddress(label="", address_type="blsct")
        assert_raises_rpc_error(-6, "Not enough funds available", holder.sendtoblsctaddress, dest, TOO_MUCH)
        holder.sendtoblsctaddress(dest, SPEND_AMOUNT)
        # listunspent leaves out a locked coin, as it does on any wallet.
        unspent = self.unspent_outids(holder)
        assert big not in unspent
        assert small not in unspent
        self.mine()
        assert_equal(self.locked(holder), [big])

        self.log.info("lockunspent unlocks the stored output, which is still unspent")
        assert_equal(holder.lockunspent(True, [{"outid": big}]), True)
        assert_equal(self.locked(holder), [])
        unspent = self.unspent_outids(holder)
        assert big in unspent
        assert small not in unspent
        assert_raises_rpc_error(-8, "Invalid parameter, expected locked output",
                                holder.lockunspent, True, [{"outid": big}])

    def test_unlockblsctoutpoint(self, holder, big):
        self.log.info("unlockblsctoutpoint unlocks a stored output")
        holder.lockunspent(False, [{"outid": big}])
        assert_equal(self.locked(holder), [big])
        assert_equal(holder.unlockblsctoutpoint(big), True)
        assert_equal(self.locked(holder), [])
        assert_raises_rpc_error(-8, "Invalid parameter, expected locked output",
                                holder.unlockblsctoutpoint, big)

    def test_spent_refused(self, holder, small):
        self.log.info("A spent stored output is refused as spent, not as unknown")
        assert_raises_rpc_error(-8, "Invalid parameter, expected unspent output",
                                holder.lockunspent, False, [{"outid": small}])
        assert_raises_rpc_error(-8, "Invalid parameter, expected unspent output",
                                holder.unlockblsctoutpoint, small)
        assert_equal(self.locked(holder), [])

    def test_fund_lock_unspents(self, holder, big):
        self.log.info("fundblsctrawtransaction with lock_unspents locks a stored input")
        dest = self.nodes[0].get_wallet_rpc("miner").getnewaddress(label="", address_type="blsct")
        # More than any other coin the holder has, so only the big coin can fund it.
        amount = int((BIG_AMOUNT - Decimal("5")) * 100_000_000)
        raw_tx = holder.createblsctrawtransaction([], [{"address": dest, "amount": amount}])
        funded = holder.fundblsctrawtransaction(raw_tx, None, True)
        inputs = [i["outid"] for i in holder.decodeblsctrawtransaction(funded)["inputs"]]
        assert big in inputs
        assert_equal(self.locked(holder), sorted(inputs))
        for outid in inputs:
            assert_equal(holder.unlockblsctoutpoint(outid), True)
        assert_equal(self.locked(holder), [])


if __name__ == "__main__":
    BlsctOutputStorageLockUnspentTest(__file__).main()
