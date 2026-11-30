#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test importblsctdestination / removeblsctdestination.

An external destination DoublePublicKey(V = v*G1, S) is one that no wallet
owns: in an adaptor-signature swap both parties know the view scalar v and
each knows only its share of the spend point S. The counterparty imports
(v, S) and its wallet then detects outputs paid to the destination, in the
mempool and in blocks, as watch-only, with their amount and gamma. The
one-time key from deriveblsctonetimekey spends them.
"""

from decimal import Decimal
import secrets

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

# Compressed BLS12-381 G1 generator. deriveblsctonetimekey(x, G1)["nonce"] is
# x*G1, which is how this test turns scalars into points.
G1_HEX = (
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
    "6c55e83ff97a1aeffb3af00adb22c6bb"
)
ONE_HEX = "00" * 31 + "01"


def random_scalar_hex():
    # Below the group order (which is just above 2^254).
    return "00" + secrets.token_hex(31)


class BLSCTWatchDestinationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def point(self, scalar_hex):
        return self.nodes[0].deriveblsctonetimekey(scalar_hex, G1_HEX)["nonce"]

    def watched(self, wallet, address, minconf=0):
        utxos = wallet.listblsctunspent(minconf, 9999999, [], {"include_unsafe": True})
        return [u for u in utxos if u.get("address") == address]

    def mine(self, n=1):
        self.generatetoblsctaddress(self.nodes[0], n, self.miner_addr)
        self.sync_blocks()

    def run_test(self):
        self.nodes[0].createwallet(wallet_name="funder", blsct=True)
        self.funder = self.nodes[0].get_wallet_rpc("funder")
        self.miner_addr = self.funder.getnewaddress(label="", address_type="blsct")
        self.mine(101)

        self.nodes[1].createwallet(wallet_name="watcher", blsct=True)
        self.watcher = self.nodes[1].get_wallet_rpc("watcher")

        assert_equal(self.point(ONE_HEX), G1_HEX)

        self.test_invalid_params()
        self.test_detect_and_spend()
        self.test_rescan()
        self.test_persist_and_remove()

    def test_invalid_params(self):
        self.log.info("Invalid parameters are rejected")
        s = self.point(random_scalar_hex())
        assert_raises_rpc_error(-8, "view_key must be 32 bytes", self.watcher.importblsctdestination, "00", s)
        assert_raises_rpc_error(-8, "view_key must not be zero", self.watcher.importblsctdestination, "00" * 32, s)
        assert_raises_rpc_error(-8, "spend_pubkey must be 48 bytes", self.watcher.importblsctdestination, random_scalar_hex(), "00" * 32)
        assert_raises_rpc_error(-8, "spend_pubkey is not a valid point", self.watcher.importblsctdestination, random_scalar_hex(), "ff" * 48)
        assert_raises_rpc_error(-8, "must not be the group base point", self.watcher.importblsctdestination, random_scalar_hex(), G1_HEX)
        assert_raises_rpc_error(-8, "must not be the group base point", self.watcher.importblsctdestination, ONE_HEX, s)
        assert_raises_rpc_error(-8, "start_height requires rescan=true", self.watcher.importblsctdestination, random_scalar_hex(), s, "", False, 0)
        assert_raises_rpc_error(-5, "not a watched destination", self.watcher.removeblsctdestination,
                                self.watcher.getnewaddress(label="", address_type="blsct"))

    def test_detect_and_spend(self):
        self.log.info("An imported destination is detected in the mempool and in blocks")
        v = random_scalar_hex()
        # S stands for S_a + S_b; the wallet does not care how it was formed.
        s = random_scalar_hex()
        S = self.point(s)

        res = self.watcher.importblsctdestination(v, S, "swap-1", False)
        address = res["address"]
        assert_equal(res["label"], "swap-1")
        # Importing the same destination again is harmless.
        assert_equal(self.watcher.importblsctdestination(v, S, "swap-1", False)["address"], address)

        balance_before = self.watcher.getbalance()
        self.funder.sendtoblsctaddress(address, 3)
        self.sync_mempools()

        # Unconfirmed outputs of someone else's transaction are unsafe and
        # need include_unsafe.
        assert not [u for u in self.watcher.listblsctunspent(0) if u.get("address") == address]
        utxos = self.watched(self.watcher, address)
        assert_equal(len(utxos), 1)
        utxo = utxos[0]
        assert_equal(utxo["amount"], Decimal("3"))
        assert_equal(utxo["confirmations"], 0)
        assert_equal(utxo["label"], "swap-1")
        assert_equal(utxo["watchonly"], True)
        assert_equal(utxo["signable"], False)
        assert_equal(utxo["spendable"], False)
        assert_equal(len(utxo["gamma"]), 64)
        assert_equal(len(utxo["ephemeralKey"]), 96)

        # The funder's wallet does not report the output as its own.
        assert not self.watched(self.funder, address)

        self.mine()
        utxo = self.watched(self.watcher, address, 1)[0]
        assert_equal(utxo["confirmations"], 1)
        # Watch-only: not in the spendable balance, but in the watch-only one.
        assert_equal(self.watcher.getbalance(), balance_before)
        assert_equal(self.watcher.getbalances()["watchonly"]["trusted"], Decimal("3"))
        # The address filter of listblsctunspent works for the destination.
        assert_equal(len(self.watcher.listblsctunspent(1, 9999999, [address])), 1)

        self.log.info("The reported gamma and ephemeral key spend the output with the one-time key")
        one_time = self.watcher.deriveblsctonetimekey(v, utxo["ephemeralKey"], s)
        dest = self.watcher.getnewaddress(label="", address_type="blsct")
        raw = self.watcher.createblsctrawtransaction(
            [{"outid": utxo["outid"], "value": 300000000, "gamma": utxo["gamma"], "spending_key": one_time["one_time_key"]}],
            [{"address": dest, "amount": 290000000}],
        )
        funded = self.funder.fundblsctrawtransaction(raw)
        signed = self.funder.signblsctrawtransaction(funded)
        self.nodes[0].sendrawtransaction(signed)
        self.sync_mempools()
        self.mine()
        assert not self.watched(self.watcher, address, 0)
        assert_equal(self.watcher.getbalance(), balance_before + Decimal("2.9"))
        self.destination = (v, s, S, address)

    def test_rescan(self):
        self.log.info("Payments made before the import are found by the rescan")
        v = random_scalar_hex()
        S = self.point(random_scalar_hex())
        # Import into a throwaway wallet first only to learn the address.
        self.nodes[0].createwallet(wallet_name="probe", blsct=True, blank=True)
        probe = self.nodes[0].get_wallet_rpc("probe")
        address = probe.importblsctdestination(v, S, "", False)["address"]

        height = self.nodes[0].getblockcount()
        self.funder.sendtoblsctaddress(address, 1)
        self.mine()
        self.funder.sendtoblsctaddress(address, 2)
        self.mine()

        assert_equal(self.watcher.importblsctdestination(v, S, "late", True, height)["address"], address)
        amounts = sorted(u["amount"] for u in self.watched(self.watcher, address, 1))
        assert_equal(amounts, [Decimal("1"), Decimal("2")])

        # rescan=true without start_height scans from the wallet's birth. This
        # wallet stores outputs rather than transactions.
        self.nodes[1].createwallet(wallet_name="watcher2", blsct=True, storage_output=True)
        watcher2 = self.nodes[1].get_wallet_rpc("watcher2")
        watcher2.importblsctdestination(v, S)
        utxos = self.watched(watcher2, address, 1)
        assert_equal(sorted(u["amount"] for u in utxos), [Decimal("1"), Decimal("2")])
        assert all(len(u["gamma"]) == 64 and u["watchonly"] and not u["spendable"] for u in utxos)
        assert_equal(watcher2.getbalances()["watchonly"]["trusted"], Decimal("3"))
        assert_equal(watcher2.getbalance(), Decimal("0"))
        self.late_address = address

    def test_persist_and_remove(self):
        self.log.info("Watched destinations survive a restart")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("watcher")
        watcher = self.nodes[1].get_wallet_rpc("watcher")
        assert_equal(len(self.watched(watcher, self.late_address, 1)), 2)

        # And a new payment is detected after the restart.
        _, _, _, address = self.destination
        self.funder.sendtoblsctaddress(address, 4)
        self.mine()
        utxos = self.watched(watcher, address, 1)
        assert_equal([u["amount"] for u in utxos], [Decimal("4")])
        assert_equal(utxos[0]["label"], "swap-1")

        self.log.info("removeblsctdestination stops watching")
        assert_equal(watcher.removeblsctdestination(self.late_address), True)
        assert not self.watched(watcher, self.late_address, 0)
        assert_equal(len(self.watched(watcher, address, 1)), 1)
        assert_raises_rpc_error(-5, "not a watched destination", watcher.removeblsctdestination, self.late_address)

        self.restart_node(1)
        self.nodes[1].loadwallet("watcher")
        watcher = self.nodes[1].get_wallet_rpc("watcher")
        assert not self.watched(watcher, self.late_address, 0)
        assert_equal(len(self.watched(watcher, address, 1)), 1)


if __name__ == "__main__":
    BLSCTWatchDestinationTest(__file__).main()
