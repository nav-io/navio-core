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
# The order of the BLS12-381 G1 group, which scalars are taken modulo.
GROUP_ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
# A point on the BLS12-381 G1 curve (x = 4) outside the prime-order subgroup.
OFF_SUBGROUP_HEX = "80" + "00" * 46 + "04"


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

    def import_own_address(self, wallet, address, label):
        """Import one of the wallet's own addresses as a watched destination."""
        # A sub-address is (a*D, D), with a the view key and D its spend
        # point, so as a destination its view scalar is a*d, where D = d*G1.
        # An output created with blinding scalar 1 shows D as its blinding
        # key, and its spending key is d + H(a*D).
        a = wallet.getblsctauditkey()[:64]
        raw = self.funder.createblsctrawtransaction(
            [], [{"address": address, "amount": 100000000, "blinding_key": ONE_HEX}])
        signed = self.funder.signblsctrawtransaction(self.funder.fundblsctrawtransaction(raw))
        # Its ephemeral key, 1*G1, tells it apart from the change.
        D, = [o["blindingKey"] for o in self.nodes[0].decoderawtransaction(signed)["vout"]
              if o.get("ephemeralKey") == G1_HEX]
        key = wallet.deriveblsctspendingkey(ONE_HEX, address)
        tweak = self.nodes[0].deriveblsctonetimekey(a, D)["tweak"]
        d = (int(key, 16) - int(tweak, 16)) % GROUP_ORDER
        v = f"{int(a, 16) * d % GROUP_ORDER:064x}"
        assert_equal(wallet.importblsctdestination(v, D, label, False)["address"], address)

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
        self.test_listings()
        self.test_unconfirmed_own_coins()
        self.test_detect_and_spend()
        self.test_rescan()
        self.test_persist_and_remove()
        self.test_encrypted_wallet()
        self.test_keyless_wallets()
        self.test_non_blsct_wallet()

    def test_invalid_params(self):
        self.log.info("Invalid parameters are rejected")
        s = self.point(random_scalar_hex())
        assert_raises_rpc_error(-8, "view_key must be 32 bytes", self.watcher.importblsctdestination, "00", s)
        assert_raises_rpc_error(-8, "view_key must not be zero", self.watcher.importblsctdestination, "00" * 32, s)
        assert_raises_rpc_error(-8, "spend_pubkey must be 48 bytes", self.watcher.importblsctdestination, random_scalar_hex(), "00" * 32)
        assert_raises_rpc_error(-8, "spend_pubkey is not a valid point", self.watcher.importblsctdestination, random_scalar_hex(), "ff" * 48)
        assert_raises_rpc_error(-8, "spend_pubkey is not a valid point", self.watcher.importblsctdestination, random_scalar_hex(), OFF_SUBGROUP_HEX)
        assert_raises_rpc_error(-8, "must not be the group base point", self.watcher.importblsctdestination, random_scalar_hex(), G1_HEX)
        assert_raises_rpc_error(-8, "must not be the group base point", self.watcher.importblsctdestination, ONE_HEX, s)
        assert_raises_rpc_error(-8, "start_height requires rescan=true", self.watcher.importblsctdestination, random_scalar_hex(), s, "", False, 0)
        tip = self.nodes[1].getblockcount()
        assert_raises_rpc_error(-8, "Invalid start_height", self.watcher.importblsctdestination, random_scalar_hex(), s, "", True, tip + 1)
        assert_raises_rpc_error(-8, "Invalid start_height", self.watcher.importblsctdestination, random_scalar_hex(), s, "", True, -1)
        # Nothing was imported by the failed calls.
        assert "watchonly" not in self.watcher.getbalances()
        assert_raises_rpc_error(-5, "not a watched destination", self.watcher.removeblsctdestination,
                                self.watcher.getnewaddress(label="", address_type="blsct"))

    def test_listings(self):
        self.log.info("listunspent and the listreceived RPCs report watched coins in both storage modes")
        v = random_scalar_hex()
        s = random_scalar_hex()
        S = self.point(s)
        v2 = random_scalar_hex()
        v3 = random_scalar_hex()
        v4 = random_scalar_hex()
        other = self.funder.getnewaddress(label="", address_type="blsct")
        htlc = {
            "type": "atomic_swap",
            "address_a": other,
            "address_b": self.funder.getnewaddress(label="", address_type="blsct"),
            "hash": "5e" * 32,
            "locktime": self.nodes[0].getblockcount() + 1000,
            "blinding_key": "5e" * 32,
        }

        def watch(wallet):
            address = wallet.importblsctdestination(v, S, "listed", False)["address"]
            empty = wallet.importblsctdestination(v2, S, "empty", False)["address"]
            shared = [wallet.importblsctdestination(key, S, "shared", False)["address"] for key in (v3, v4)]
            script = wallet.importblsctscript(htlc, False)["script"]
            return address, empty, shared, script

        wallets = []
        own = []
        for storage_output in [False, True]:
            name = f"listing_{'outputs' if storage_output else 'txs'}"
            self.nodes[1].createwallet(wallet_name=name, blsct=True, storage_output=storage_output)
            wallet = self.nodes[1].get_wallet_rpc(name)
            address, empty, shared, script = watch(wallet)
            own.append(wallet.getnewaddress(label="shared", address_type="blsct"))
            wallets.append(wallet)

        # include_watchonly defaults to true without private keys.
        self.nodes[1].createwallet(wallet_name="listing_audit", blsct=True, disable_private_keys=True,
                                   seed=wallets[0].getblsctauditkey())
        audit = self.nodes[1].get_wallet_rpc("listing_audit")
        watch(audit)

        # Of the two "shared" destinations pay the one listed first, so that the
        # unpaid one is tallied into the label after it.
        order = [row["address"] for row in wallets[0].listreceivedbyaddress(1, True, True)]
        shared, unpaid_later = sorted(shared, key=order.index)

        def watched_unspent():
            rows = [sorted((u for u in w.listunspent(0) if not u["spendable"]), key=lambda u: u["outid"])
                    for w in wallets]
            assert_equal(rows[0], rows[1])
            return sorted(u["amount"] for u in rows[0])

        def received(wallet, *args):
            rows = wallet.listreceivedbyaddress(*args)
            by_address = {row["address"]: row for row in rows}
            assert_equal(len(by_address), len(rows))
            return by_address

        def check_received(total, confirmations):
            rows = [received(w, 0, False, True)[address] for w in wallets]
            for row in rows:
                assert_equal(row["involvesWatchonly"], True)
                assert_equal(row["label"], "listed")
                assert_equal(row["amount"], Decimal(total))
                assert_equal(row["confirmations"], confirmations)
                assert row["txids"]
            assert_equal(sorted(rows[0]["txids"]), sorted(rows[1]["txids"]))
            assert_equal(sorted(rows[0]["outputs"]), sorted(rows[1]["outputs"]))
            assert_equal(received(audit, 0)[address]["amount"], Decimal(total))
            for wallet in wallets:
                assert address not in received(wallet, 0)

        for own_address in own:
            self.funder.sendtoblsctaddress(own_address, 1)
        self.funder.sendtoblsctaddress(address, 3)
        self.sync_mempools()
        assert_equal(watched_unspent(), [Decimal("3")])
        check_received("3", 0)

        self.funder.sendtoblsctaddress(shared, 4)
        raw = self.funder.createblsctrawtransaction(
            [], [{"address": other, "script": script, "amount": 600000000, "blinding_key": "5e" * 32}])
        self.nodes[0].sendrawtransaction(self.funder.signblsctrawtransaction(self.funder.fundblsctrawtransaction(raw)))
        self.mine()
        self.funder.sendtoblsctaddress(address, 2)
        self.mine()

        self.log.info("Unspent: watched destinations and scripts, none of it spendable")
        assert_equal(watched_unspent(), [Decimal("2"), Decimal("3"), Decimal("4"), Decimal("6")])
        for wallet in wallets:
            assert_equal(wallet.getbalance(), Decimal("1"))
            assert_equal([u["amount"] for u in wallet.listunspent() if u["spendable"]], [Decimal("1")])

        self.log.info("Unspent: destinations are named and filtered by, only own coins are solvable")
        for wallet, own_address in zip(wallets, own):
            rows = wallet.listunspent()
            own_coin, = [u for u in rows if u["spendable"]]
            assert_equal((own_coin["address"], own_coin["label"], own_coin["solvable"]), (own_address, "shared", True))
            watched_rows = [u for u in rows if not u["spendable"]]
            assert not any(u["solvable"] for u in watched_rows)
            # The script's coin pays no destination.
            assert_equal(sorted((u["amount"], u.get("address", ""), u.get("label", "")) for u in watched_rows),
                         [(Decimal("2"), address, "listed"), (Decimal("3"), address, "listed"),
                          (Decimal("4"), shared, "shared"), (Decimal("6"), "", "")])
            assert_equal(sorted(u["amount"] for u in wallet.listunspent(1, 9999999, [address])),
                         [Decimal("2"), Decimal("3")])
            assert_equal([u["outid"] for u in wallet.listunspent(1, 9999999, [own_address])], [own_coin["outid"]])
        audit_rows = audit.listunspent()
        assert not any(u["spendable"] for u in audit_rows)
        audit_own, = [u for u in audit_rows if u["solvable"]]
        assert_equal(audit_own["address"], own[0])

        self.log.info("Unspent: minconf and maxconf bound the listing in both storage modes")
        for wallet, own_address in zip(wallets, own):
            # The own coin confirmed two blocks ago, the watched ones one and two.
            assert_equal(sorted((u["amount"], u["confirmations"]) for u in wallet.listblsctunspent(1, 9999999, [own_address])),
                         [(Decimal("1"), 2)])
            assert_equal(wallet.listblsctunspent(1, 1, [own_address]), [])
            assert_equal(wallet.listblsctunspent(3, 9999999, [own_address]), [])
            assert_equal(sorted((u["amount"], u["confirmations"]) for u in wallet.listblsctunspent(2, 2, [address])),
                         [(Decimal("3"), 2)])
            assert_equal(sorted((u["amount"], u["confirmations"]) for u in wallet.listblsctunspent(1, 1, [address])),
                         [(Decimal("2"), 1)])

        self.log.info("An own address also imported as a destination has the import label")
        for wallet, own_address in zip(wallets, own):
            self.import_own_address(wallet, own_address, "imported")
            own_coin, = [u for u in wallet.listunspent() if u["spendable"]]
            assert_equal((own_coin["address"], own_coin["label"], own_coin["solvable"]), (own_address, "imported", True))
            blsct_own_coin, = [u for u in wallet.listblsctunspent() if u["spendable"]]
            assert_equal((blsct_own_coin["address"], blsct_own_coin["label"]), (own_address, "imported"))
            assert_equal(received(wallet, 1, False, True, own_address)[own_address]["label"], "imported")
            assert_equal(received(wallet, 1, False, False, own_address)[own_address]["label"], "imported")
            assert_equal(received(wallet, 1, True, False)[own_address]["label"], "imported")
            assert_equal(wallet.getreceivedbylabel("imported"), Decimal("1"))
            own_tx, = wallet.listtransactions("imported", 100, 0, True)
            assert_equal((own_tx["address"], own_tx["label"], own_tx["amount"]), (own_address, "imported", Decimal("1")))
            assert "involvesWatchonly" not in own_tx
            since_tx, = wallet.listsinceblock("", 1, True, True, False, "imported")["transactions"]
            assert_equal((since_tx["address"], since_tx["label"], since_tx["amount"]), (own_address, "imported", Decimal("1")))
            detail, = [d for d in wallet.gettransaction(own_tx["txid"], True)["details"] if d.get("address") == own_address]
            assert_equal((detail["address"], detail["label"], detail["amount"]), (own_address, "imported", Decimal("1")))
            assert "involvesWatchonly" not in detail
            assert_equal(wallet.removeblsctdestination(own_address), True)
            assert_equal([u["label"] for u in wallet.listunspent() if u["spendable"]], ["shared"])
            assert_equal([u["label"] for u in wallet.listblsctunspent() if u["spendable"]], ["shared"])
            own_tx, = wallet.listtransactions("shared", 100, 0, False)
            assert_equal((own_tx["address"], own_tx["label"]), (own_address, "shared"))

        self.log.info("Received by address and by label")
        check_received("5", 1)
        for wallet, own_address in zip(wallets, own):
            # Own addresses read the same with and without watch-only.
            assert_equal(received(wallet)[own_address], received(wallet, 1, False, True)[own_address])
            assert_equal(received(wallet)[own_address]["amount"], Decimal("1"))
            assert "involvesWatchonly" not in received(wallet)[own_address]
            assert_equal(list(received(wallet, 1, False, True, address)), [address])
            assert_equal(list(received(wallet, 1, False, True, own_address)), [own_address])
            assert_equal(received(wallet, 1, False, False, address), {})
            # A script alone has no address to be listed by.
            assert_equal(sorted(received(wallet, 1, False, True)), sorted([own_address, address, shared]))

            unpaid = received(wallet, 1, True, True)[empty]
            assert_equal((unpaid["amount"], unpaid["label"], unpaid["txids"], unpaid["outputs"]),
                         (Decimal("0"), "empty", [], []))
            assert empty not in received(wallet, 1, True, False)

            labels = {row["label"]: row for row in wallet.listreceivedbylabel(1, False, True)}
            assert_equal((labels["listed"]["amount"], labels["listed"]["involvesWatchonly"]), (Decimal("5"), True))
            assert_equal((labels["shared"]["amount"], labels["shared"]["involvesWatchonly"]), (Decimal("5"), True))
            # An unpaid destination listed after the paid one does not take
            # the label's watch-only flag away.
            order = list(received(wallet, 1, True, True))
            assert order.index(shared) < order.index(unpaid_later)
            labels = {row["label"]: row for row in wallet.listreceivedbylabel(1, True, True)}
            assert_equal((labels["shared"]["amount"], labels["shared"]["involvesWatchonly"]), (Decimal("5"), True))

            labels = {row["label"]: row for row in wallet.listreceivedbylabel()}
            assert "listed" not in labels
            assert_equal(labels["shared"]["amount"], Decimal("1"))
            assert "involvesWatchonly" not in labels["shared"]

            assert_equal(wallet.getreceivedbyaddress(address), Decimal("5"))
            assert_equal(wallet.getreceivedbyaddress(own_address), Decimal("1"))
            assert_equal(wallet.getreceivedbylabel("listed"), Decimal("5"))
            assert_equal(wallet.getreceivedbylabel("shared"), Decimal("5"))

            # As in listblsctunspent, the import label is the destination's.
            wallet.setlabel(address, "renamed")
            assert_equal(received(wallet, 1, False, True)[address]["label"], "listed")
            assert_equal(received(wallet, 1, False, True, address)[address]["label"], "listed")
            assert_equal({u["label"] for u in wallet.listunspent(1, 9999999, [address])}, {"listed"})
            assert "renamed" not in [row["label"] for row in wallet.listreceivedbylabel(1, False, True)]
            assert_raises_rpc_error(-4, "Label not found", wallet.getreceivedbylabel, "renamed")
            # With include_watchonly=False and include_empty=True, a watched
            # destination given an address-book label via setlabel must not leak
            # as an empty row.
            assert address not in received(wallet, 1, True, False)
            assert_equal(received(wallet, 1, True, False, address), {})
            empty_no_wo_labels = [row["label"] for row in wallet.listreceivedbylabel(1, True, False)]
            assert "renamed" not in empty_no_wo_labels
            assert "listed" not in empty_no_wo_labels

        self.log.info("listtransactions, listsinceblock and gettransaction name watched destinations")
        for wallet, own_address in zip(wallets, own):
            expected_txs = sorted([
                (Decimal("1"), own_address, "shared", False),
                (Decimal("2"), address, "listed", True),
                (Decimal("3"), address, "listed", True),
                (Decimal("4"), shared, "shared", True),
                (Decimal("6"), "", "", True),
            ])
            txs = wallet.listtransactions("*", 100, 0, True)
            assert_equal(sorted((e["amount"], e.get("address", ""), e.get("label", ""), e.get("involvesWatchonly", False)) for e in txs),
                         expected_txs)
            since = wallet.listsinceblock("", 1, True)["transactions"]
            assert_equal(sorted((e["amount"], e.get("address", ""), e.get("label", ""), e.get("involvesWatchonly", False)) for e in since),
                         expected_txs)
            # Label filtering uses the import label (even after setlabel above).
            listed_txs = wallet.listtransactions("listed", 100, 0, True)
            assert_equal(sorted((e["amount"], e["address"], e["label"], e["involvesWatchonly"]) for e in listed_txs),
                         [(Decimal("2"), address, "listed", True), (Decimal("3"), address, "listed", True)])
            assert_equal(wallet.listtransactions("listed", 100, 0, False), [])
            assert_equal(wallet.listtransactions("renamed", 100, 0, True), [])
            listed_since = wallet.listsinceblock("", 1, True, True, False, "listed")["transactions"]
            assert_equal(sorted((e["amount"], e["address"], e["label"], e["involvesWatchonly"]) for e in listed_since),
                         [(Decimal("2"), address, "listed", True), (Decimal("3"), address, "listed", True)])
            assert_equal(wallet.listsinceblock("", 1, True, True, False, "renamed")["transactions"], [])
            # gettransaction details match the watched address and import label.
            for tx_entry in listed_txs:
                tx_details = wallet.gettransaction(tx_entry["txid"], True)["details"]
                watched_details = [d for d in tx_details if d.get("address") == address]
                assert_equal(len(watched_details), 1)
                assert_equal((watched_details[0]["amount"], watched_details[0]["label"], watched_details[0]["involvesWatchonly"]),
                             (tx_entry["amount"], "listed", True))
        audit_listed = audit.listtransactions("listed", 100, 0)
        assert_equal(sorted((e["amount"], e["address"], e["label"], e["involvesWatchonly"]) for e in audit_listed),
                     [(Decimal("2"), address, "listed", True), (Decimal("3"), address, "listed", True)])

        self.log.info("A spent watched coin leaves listunspent and stays received")
        coin = [u for u in self.watched(wallets[0], address) if u["amount"] == Decimal("3")][0]
        one_time = self.funder.deriveblsctonetimekey(v, coin["ephemeralKey"], s)
        raw = self.funder.createblsctrawtransaction(
            [{"outid": coin["outid"], "value": 300000000, "gamma": coin["gamma"], "spending_key": one_time["one_time_key"]}],
            [{"address": other, "amount": 290000000}])
        self.nodes[0].sendrawtransaction(self.funder.signblsctrawtransaction(self.funder.fundblsctrawtransaction(raw)))
        self.mine()
        assert_equal(watched_unspent(), [Decimal("2"), Decimal("4"), Decimal("6")])
        check_received("5", 2)

        for wallet in wallets:
            wallet.removeblsctdestination(address)
            assert address not in received(wallet, 0, False, True)
            assert_raises_rpc_error(-4, "Address not found", wallet.getreceivedbyaddress, address)

        self.log.info("The change of an output-storage wallet's own send is solvable")
        wallets[1].sendtoblsctaddress(other, Decimal("0.5"))
        self.sync_mempools()
        self.mine()
        change, = [u for u in wallets[1].listunspent() if u["spendable"]]
        assert change["amount"] < Decimal("0.5")
        assert_equal(change["solvable"], True)
        for name in ["listing_txs", "listing_outputs", "listing_audit"]:
            self.nodes[1].unloadwallet(name)

    def test_unconfirmed_own_coins(self):
        self.log.info("listblsctunspent leaves unconfirmed change out unless minconf is 0")
        for storage_output in [False, True]:
            name = f"unconfirmed_{'outputs' if storage_output else 'txs'}"
            self.nodes[1].createwallet(wallet_name=name, blsct=True, storage_output=storage_output)
            wallet = self.nodes[1].get_wallet_rpc(name)
            address = wallet.getnewaddress(label="", address_type="blsct")
            self.funder.sendtoblsctaddress(address, 5)
            self.mine()
            wallet.sendtoblsctaddress(self.funder.getnewaddress(label="", address_type="blsct"), 1)
            for options in [{}, {"include_unsafe": True}]:
                assert_equal(wallet.listblsctunspent(1, 9999999, [], options), [])
                change, = wallet.listblsctunspent(0, 9999999, [], options)
                assert_equal(change["confirmations"], 0)
            self.sync_mempools()
            self.mine()
            confirmed, = wallet.listblsctunspent()
            assert_equal(confirmed["outid"], change["outid"])
            self.nodes[1].unloadwallet(name)

    def test_detect_and_spend(self):
        self.log.info("An imported destination is detected in the mempool and in blocks")
        v = random_scalar_hex()
        # S stands for S_a + S_b; the wallet does not care how it was formed.
        s = random_scalar_hex()
        S = self.point(s)

        res = self.watcher.importblsctdestination(v, S, "swap-1", False)
        address = res["address"]
        assert_equal(res["label"], "swap-1")
        # Importing the same destination again only updates the label, and
        # does not rescan (rescan defaults to true) without start_height.
        with self.nodes[1].assert_debug_log(expected_msgs=[], unexpected_msgs=["Rescan started"]):
            assert_equal(self.watcher.importblsctdestination(v, S, "swap-0")["address"], address)
        assert_equal(self.watcher.importblsctdestination(v, S, "swap-1", False)["label"], "swap-1")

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

        # rescan=true without start_height scans from genesis. This wallet
        # stores outputs rather than transactions.
        self.nodes[1].createwallet(wallet_name="watcher2", blsct=True, storage_output=True)
        watcher2 = self.nodes[1].get_wallet_rpc("watcher2")
        watcher2.importblsctdestination(v, S)
        utxos = self.watched(watcher2, address, 1)
        assert_equal(sorted(u["amount"] for u in utxos), [Decimal("1"), Decimal("2")])
        assert all(len(u["gamma"]) == 64 and u["watchonly"] and not u["spendable"] for u in utxos)
        assert_equal(watcher2.getbalances()["watchonly"]["trusted"], Decimal("3"))
        assert_equal(watcher2.getbalance(), Decimal("0"))
        self.late_address = address

        self.log.info("An output-storage watcher sees mempool payments, and stops after removal")
        self.funder.sendtoblsctaddress(address, 5)
        self.sync_mempools()
        # Unconfirmed: listed only with include_unsafe and minconf=0.
        assert not [u for u in watcher2.listblsctunspent(0) if u.get("address") == address and u["confirmations"] == 0]
        unconfirmed = [u for u in self.watched(watcher2, address) if u["confirmations"] == 0]
        assert_equal([u["amount"] for u in unconfirmed], [Decimal("5")])
        self.mine()
        assert_equal(watcher2.getbalances()["watchonly"]["trusted"], Decimal("8"))
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("watcher2")
        watcher2 = self.nodes[1].get_wallet_rpc("watcher2")
        assert_equal(len(self.watched(watcher2, address, 1)), 3)
        assert_equal(watcher2.removeblsctdestination(address), True)
        assert not self.watched(watcher2, address, 0)
        # Nothing is watched any more, so there is no watchonly section.
        assert "watchonly" not in watcher2.getbalances()
        self.nodes[1].unloadwallet("watcher2")

    def test_persist_and_remove(self):
        self.log.info("Watched destinations survive a restart")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("watcher")
        watcher = self.nodes[1].get_wallet_rpc("watcher")
        # 1, 2, and the 5 paid in the output-storage case.
        assert_equal(len(self.watched(watcher, self.late_address, 1)), 3)

        # And a new payment is detected after the restart.
        _, _, _, address = self.destination
        self.funder.sendtoblsctaddress(address, 4)
        self.mine()
        utxos = self.watched(watcher, address, 1)
        assert_equal([u["amount"] for u in utxos], [Decimal("4")])
        assert_equal(utxos[0]["label"], "swap-1")

        self.log.info("removeblsctdestination stops watching")
        # 1 + 2 + 5 at the late destination and 4 at the first one; read
        # first, so the removal below has a cached balance to invalidate.
        assert_equal(watcher.getbalances()["watchonly"]["trusted"], Decimal("12"))
        assert_equal(watcher.removeblsctdestination(self.late_address), True)
        assert not self.watched(watcher, self.late_address, 0)
        assert_equal(watcher.getbalances()["watchonly"]["trusted"], Decimal("4"))
        assert_equal(len(self.watched(watcher, address, 1)), 1)
        assert_raises_rpc_error(-5, "not a watched destination", watcher.removeblsctdestination, self.late_address)

        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("watcher")
        watcher = self.nodes[1].get_wallet_rpc("watcher")
        assert not self.watched(watcher, self.late_address, 0)
        assert_equal(len(self.watched(watcher, address, 1)), 1)

    def test_encrypted_wallet(self):
        self.log.info("A locked encrypted wallet imports and detects a destination")
        self.nodes[1].createwallet(wallet_name="locked", blsct=True, passphrase="pass")
        locked = self.nodes[1].get_wallet_rpc("locked")
        v = random_scalar_hex()
        S = self.point(random_scalar_hex())
        address = locked.importblsctdestination(v, S, "enc", False)["address"]
        self.funder.sendtoblsctaddress(address, 6)
        self.mine()
        utxos = self.watched(locked, address, 1)
        assert_equal([u["amount"] for u in utxos], [Decimal("6")])
        assert_equal(len(utxos[0]["gamma"]), 64)
        assert_equal(locked.removeblsctdestination(address), True)

    def spend_watched(self, utxo, v, s, dest, change_address=None):
        """Spend a watched coin to dest, optionally returning 1 to the watched destination."""
        value = int(utxo["amount"] * 100000000)
        one_time = self.funder.deriveblsctonetimekey(v, utxo["ephemeralKey"], s)
        outputs = [{"address": dest, "amount": value - 10000000}]
        if change_address:
            outputs = [{"address": change_address, "amount": 100000000},
                       {"address": dest, "amount": value - 110000000}]
        raw = self.funder.createblsctrawtransaction(
            [{"outid": utxo["outid"], "value": value, "gamma": utxo["gamma"], "spending_key": one_time["one_time_key"]}],
            outputs,
        )
        return self.funder.signblsctrawtransaction(self.funder.fundblsctrawtransaction(raw))

    def read_history(self, wallet, address):
        """What the read RPCs say about the wallet's history, in a stable order."""
        def entries(rows):
            return sorted((e["category"], e["amount"], e["confirmations"],
                           e.get("address", ""), e.get("label", ""), e.get("involvesWatchonly", False))
                          for e in rows)

        transactions = wallet.listtransactions("*", 100, 0, True)
        since = wallet.listsinceblock("", 1, True)["transactions"]
        details = []
        for txid in {e["txid"] for e in transactions + since}:
            tx = wallet.gettransaction(txid, True)
            details.append((tx["amount"],
                            sorted((d["category"], d["amount"], d.get("address", ""),
                                    d.get("label", ""), d.get("involvesWatchonly", False))
                                   for d in tx["details"])))
        unspent = wallet.listunspent(0, 9999999, [], True, {"include_immature_coinbase": True})
        received = wallet.listreceivedbyaddress(0, False, True)
        assert address in [row["address"] for row in received]
        for row in received:
            # Both come out in the wallet's unordered map order.
            row["txids"].sort()
            row["outputs"].sort()
        info = wallet.getaddressinfo(address)
        return {
            "listtransactions": entries(transactions),
            "listsinceblock": entries(since),
            "gettransaction": sorted(details),
            "listunspent": sorted(unspent, key=lambda u: u["outid"]),
            # Watched coins are never our change or a cover coming back, so
            # a view key makes no difference to their privacy scores either.
            "privacy_bits": sorted((u["amount"], u["privacy_bits"]) for u in self.watched(wallet, address)),
            "listreceivedbyaddress": received,
            "getreceivedbyaddress": wallet.getreceivedbyaddress(address, 0),
            "getreceivedbylabel": wallet.getreceivedbylabel("keyless", 0),
            "getaddressinfo": (info["address"], info["ismine"], info["iswatchonly"]),
        }

    def check_watched_coins(self, wallets, address, amounts):
        """Each wallet holds exactly the watched coins of these amounts."""
        amounts = sorted(Decimal(a) for a in amounts)
        for name, wallet in wallets.items():
            self.log.debug(f"Checking {name}")
            utxos = self.watched(wallet, address)
            assert_equal(sorted(u["amount"] for u in utxos), amounts)
            assert all(u["watchonly"] and not u["spendable"] for u in utxos)
            balances = wallet.getbalances()
            assert_equal(balances["mine"]["trusted"] + balances["mine"]["untrusted_pending"], 0)
            watchonly = balances["watchonly"]
            assert_equal(watchonly["trusted"] + watchonly["untrusted_pending"], sum(amounts))
            assert_equal(wallet.getwalletinfo()["walletname"], name)
            # A watcher with a view key is the reference for the history: the
            # two storage modes differ from each other, but having no view key
            # must make no difference.
            reference = wallets["keys_" + name.split("_")[1]]
            history = self.read_history(wallet, address)
            assert history["listtransactions"] and history["listsinceblock"]
            assert all(e[3:] == (address, "keyless", True) for e in history["listtransactions"] if e[0] == "receive")
            assert all(e[3:] == (address, "keyless", True) for e in history["listsinceblock"] if e[0] == "receive")
            assert_equal(sorted(u["amount"] for u in history["listunspent"]), amounts)
            assert all((u["address"], u["label"], u["solvable"]) == (address, "keyless", False)
                       for u in history["listunspent"])
            assert history["getreceivedbyaddress"] >= sum(amounts)
            assert_equal(history["getreceivedbylabel"], history["getreceivedbyaddress"])
            assert_equal(history, self.read_history(reference, address))

    def test_keyless_wallets(self):
        self.log.info("Wallets without a view key follow a watched coin until it is spent")
        v = random_scalar_hex()
        s = random_scalar_hex()
        S = self.point(s)
        node = self.nodes[1]

        wallets = {}
        for storage_output in [False, True]:
            for name, options in [("blank", {"blank": True}), ("nokeys", {"disable_private_keys": True}), ("keys", {})]:
                name = f"{name}_{'outputs' if storage_output else 'txs'}"
                node.createwallet(wallet_name=name, blsct=True, storage_output=storage_output, **options)
                wallets[name] = node.get_wallet_rpc(name)
                address = wallets[name].importblsctdestination(v, S, "keyless", False)["address"]
        dest = self.funder.getnewaddress(label="", address_type="blsct")

        self.log.info("A coin received through the mempool")
        self.funder.sendtoblsctaddress(address, 3)
        self.sync_mempools()
        self.check_watched_coins(wallets, address, ["3"])
        self.mine()
        self.check_watched_coins(wallets, address, ["3"])

        self.log.info("A coin first seen in a block")
        self.disconnect_nodes(0, 1)
        self.funder.sendtoblsctaddress(address, 2)
        self.generatetoblsctaddress(self.nodes[0], 1, self.miner_addr, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.check_watched_coins(wallets, address, ["3", "2"])
        coins = {u["amount"]: u for u in self.watched(wallets["keys_txs"], address)}
        # Scoring a coin first seen in a block asks whether it is our change,
        # which a wallet without a view key must answer (no), not abort on.
        # Neither payment spent a coin of ours: both score 0.
        for wallet in wallets.values():
            assert_equal(sorted((u["amount"], u["privacy_bits"]) for u in self.watched(wallet, address)),
                         [(Decimal("2"), Decimal("0")), (Decimal("3"), Decimal("0"))])

        self.log.info("A spend through the mempool, returning part to the watched destination")
        self.nodes[0].sendrawtransaction(self.spend_watched(coins[Decimal("3")], v, s, dest, address))
        self.sync_mempools()
        self.check_watched_coins(wallets, address, ["2", "1"])
        self.mine()
        self.check_watched_coins(wallets, address, ["2", "1"])

        self.log.info("A spend by a block the node never saw in its mempool")
        self.disconnect_nodes(0, 1)
        self.nodes[0].sendrawtransaction(self.spend_watched(coins[Decimal("2")], v, s, dest))
        self.generatetoblsctaddress(self.nodes[0], 1, self.miner_addr, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.check_watched_coins(wallets, address, ["1"])
        expected = [("receive", Decimal("1")), ("receive", Decimal("2")), ("receive", Decimal("3")),
                    ("send", Decimal("-2.99")), ("send", Decimal("-1.99"))]
        for wallet in wallets.values():
            entries = wallet.listtransactions("*", 100, 0, True)
            assert_equal(sorted((e["category"], e["amount"]) for e in entries), sorted(expected))

        self.log.info("A rescan and a reload give the same answers")
        for wallet in wallets.values():
            wallet.rescanblockchain()
        self.check_watched_coins(wallets, address, ["1"])
        self.restart_node(1)
        self.connect_nodes(0, 1)
        for name in wallets:
            node.loadwallet(name)
            wallets[name] = node.get_wallet_rpc(name)
        self.check_watched_coins(wallets, address, ["1"])

        self.log.info("Other RPCs that need the view key answer without one")
        raw = self.funder.createblsctrawtransaction([], [{"address": address, "amount": 100000000}])
        for name, wallet in wallets.items():
            if not name.startswith("keys"):
                assert "spending_key" not in wallet.decodeblsctrawtransaction(raw)["outputs"][0]

    def test_non_blsct_wallet(self):
        self.log.info("A wallet without BLSCT keys watching the placeholder script lists received")
        self.nodes[1].createwallet(wallet_name="plain", blsct=False, disable_private_keys=True, blank=True)
        plain = self.nodes[1].get_wallet_rpc("plain")
        # Every confidential output pays OP_TRUE.
        desc = self.nodes[1].getdescriptorinfo("raw(51)")["descriptor"]
        assert_equal(plain.importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
        # Creating a wallet sets up a BLSCT key manager even here; loading one
        # that has no BLSCT record does not.
        self.nodes[1].unloadwallet("plain")
        self.nodes[1].loadwallet("plain")
        self.funder.sendtoblsctaddress(self.funder.getnewaddress(label="", address_type="blsct"), 1)
        self.mine()
        # The wallet records the transaction, but has no address to list it by.
        assert plain.listtransactions("*", 100, 0, True)
        assert_equal(plain.listreceivedbyaddress(1, False, True), [])
        assert_equal(plain.listreceivedbylabel(1, False, True), [])
        unspent = plain.listunspent()
        assert unspent and all("address" not in u for u in unspent)


if __name__ == "__main__":
    BLSCTWatchDestinationTest(__file__).main()
