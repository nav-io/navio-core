#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Abandoning, or a conflict with, a disconnected BLSCT block transaction.

A wallet keeps its record of a disconnected block's aggregate. The transactions
it merged can be in the mempool again, creating the same outputs, so what spends
those outputs is not the aggregate's to abandon or to conflict.
"""

from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
)
from test_framework.wallet_util import bytes_to_wif


class WalletBlsctAbandonReorgTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        blocks = []
        while n > 0:
            batch = min(n, 4)
            blocks.extend(self.generatetoblsctaddress(self.nodes[0], batch, self.miner_addr))
            n -= batch
        return blocks

    def funded_wallet(self, name, storage_output, seed=None):
        """A wallet holding one confirmed coin of 10."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name, blsct=True, blank=seed is not None, storage_output=storage_output)
        wallet = node.get_wallet_rpc(name)
        if seed:
            wallet.setblsctseed(seed)
        self.funder.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), 10)
        self.mine()
        return wallet

    def send(self, wallet, outid, amount=Decimal("1")):
        """A send of amount from outid to the funder."""
        node = self.nodes[0]
        raw = wallet.createblsctrawtransaction(
            [{"outid": outid}], [{"address": self.miner_addr, "amount": int(amount * COIN)}])
        txid = node.sendrawtransaction(wallet.signblsctrawtransaction(wallet.fundblsctrawtransaction(raw)))
        node.syncwithvalidationinterfacequeue()
        return txid

    def change(self, wallet, txid):
        """The outid of the change the wallet got back from txid."""
        outids = {vout["hash"] for vout in self.nodes[0].getrawtransaction(txid, True)["vout"]}
        return max((u for u in wallet.listblsctunspent(0) if u["outid"] in outids), key=lambda u: u["amount"])["outid"]

    def parent_and_child(self, wallet):
        """Two sends of the wallet, the second spending the first's change."""
        parent = self.send(wallet, wallet.listblsctunspent()[0]["outid"])
        return parent, self.send(wallet, self.change(wallet, parent))

    def disconnect_and_rebroadcast(self, block_hash, raw):
        """A node need not return the sends by itself."""
        node = self.nodes[0]
        node.invalidateblock(block_hash)
        for hex_tx in raw:
            node.sendrawtransaction(hex_tx)
        node.syncwithvalidationinterfacequeue()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder", blsct=True, storage_output=True)
        self.funder = node.get_wallet_rpc("funder")
        self.miner_addr = self.funder.getnewaddress(label="", address_type="blsct")
        self.mine(110)

        self.test_abandon()
        self.test_conflict()

    def test_abandon(self):
        self.log.info("Abandoning the aggregate leaves the sends in the mempool alone")
        node = self.nodes[0]
        wallet = self.funded_wallet("abandon", storage_output=False)
        sends = self.parent_and_child(wallet)
        raw = [wallet.gettransaction(txid)["hex"] for txid in sends]
        balances = wallet.getbalances()["mine"]
        block_hash = self.mine()[0]
        aggregate = node.getblock(block_hash)["tx"][1]
        self.disconnect_and_rebroadcast(block_hash, raw)

        wallet.abandontransaction(aggregate)
        assert all(e["abandoned"] for e in wallet.gettransaction(aggregate)["details"] if e["category"] == "send")
        for txid in sends:
            details = wallet.gettransaction(txid)["details"]
            assert not any(e["abandoned"] for e in details if e["category"] == "send")
        assert_equal(wallet.getbalances()["mine"], balances)
        self.mine()
        assert_equal(node.getrawmempool(), [])

    def test_conflict(self):
        self.log.info("A conflict with the aggregate leaves what spends its change alone")
        node = self.nodes[0]
        seed = bytes_to_wif(bytes([3]) * 32)
        sender = self.funded_wallet("conflict_source", storage_output=True, seed=seed)
        parent, child = self.parent_and_child(sender)
        raw = [sender.gettransaction(txid)["hex"] for txid in (parent, child)]
        block_hash = self.mine()[0]
        aggregate = node.getblock(block_hash)["tx"][1]

        # Restored from the seed, the wallet knows the sends as the aggregate.
        node.createwallet(wallet_name="restored", blsct=True, blank=True, storage_output=True)
        restored = node.get_wallet_rpc("restored")
        restored.setblsctseed(seed)
        restored.rescanblockchain()
        self.disconnect_and_rebroadcast(block_hash, raw)

        # The sender names the coin: to the restored wallet it is not yet safe.
        spend = self.send(restored, self.change(sender, child), amount=Decimal("2"))
        for txid in (child, spend):
            node.prioritisetransaction(txid=txid, fee_delta=-COIN)
        partial = self.mine()[0]
        assert_equal(node.getblock(partial)["tx"][1], parent)
        node.syncwithvalidationinterfacequeue()
        assert restored.gettransaction(aggregate)["confirmations"] < 0
        assert_equal(restored.gettransaction(spend)["confirmations"], 0)
        for txid in (child, spend):
            node.prioritisetransaction(txid=txid, fee_delta=COIN)
        self.mine()
        assert_equal(node.getrawmempool(), [])


if __name__ == "__main__":
    WalletBlsctAbandonReorgTest(__file__).main()
