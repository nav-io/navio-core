#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unconfirmed BLSCT transactions across a restart, a reorg and a replacement.

On a BLSCT chain inputs name the output they spend rather than the parent's
txid, so the links between mempool transactions come from an index of output
ids that has to be rebuilt whenever transactions re-enter the mempool.

- mempool.dat: parents and a child spending unconfirmed change come back with
  the same links, fees and priority.
- Reorg: a block holds one aggregate of its transactions, and disconnecting it
  returns the transactions it was built from, so a child that stayed in the
  mempool depends on them again. After a restart the node no longer knows them
  and returns the aggregate, which the child then depends on. Reconnecting the
  block takes either out again and keeps the child. See mempool_blsct_reorg.py
  for the other reorgs.
- Conflicting spend: every BLSCT transaction is replaceable, and its fee is an
  explicit output. A second spend of one coin that pays no more is refused; one
  that pays enough more evicts the first together with its descendants.
"""

from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

FUNDING_AMOUNT = Decimal("10")
SEND_AMOUNT = Decimal("4")


class MempoolBlsctPersistReorgTest(BitcoinTestFramework):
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

    def send(self, wallet, address, amount):
        """Send and return the txid of the transaction put in the mempool."""
        before = set(self.nodes[0].getrawmempool())
        wallet.sendtoblsctaddress(address, amount)
        added = set(self.nodes[0].getrawmempool()) - before
        assert_equal(len(added), 1)
        return added.pop()

    def snapshot(self):
        """Everything about the mempool that a restart has to preserve."""
        node = self.nodes[0]
        entries = node.getrawmempool(True)
        for txid, entry in entries.items():
            entry["depends"].sort()
            entry["spentby"].sort()
            entry["hex"] = node.getrawtransaction(txid)
        return entries

    def restart_and_compare(self, *, ignore=()):
        node = self.nodes[0]

        def snapshot():
            return {txid: {k: v for k, v in entry.items() if k not in ignore} for txid, entry in self.snapshot().items()}

        before = snapshot()
        # Neither wallet is loaded on startup: a wallet resubmits its own
        # transactions on load, which would hide what mempool.dat restored.
        expected = f"Imported mempool transactions from disk: {len(before)} succeeded, 0 failed"
        with node.assert_debug_log(expected_msgs=[expected], timeout=60):
            self.restart_node(0)
            self.wait_until(lambda: node.getmempoolinfo()["loaded"])
        assert_equal(snapshot(), before)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder", blsct=True, storage_output=True)
        node.createwallet(wallet_name="sender", blsct=True, storage_output=True)
        funder = node.get_wallet_rpc("funder")
        self.miner_addr = funder.getnewaddress(label="", address_type="blsct")
        self.mine(110)

        sender = node.get_wallet_rpc("sender")
        for _ in range(2):
            funder.sendtoblsctaddress(sender.getnewaddress(label="", address_type="blsct"), FUNDING_AMOUNT)
        self.mine()
        assert_equal(len(sender.listblsctunspent()), 2)
        dest = funder.getnewaddress(label="", address_type="blsct")

        self.log.info("Two parents, and a child spending a parent's unconfirmed change")
        parents = [self.send(sender, dest, SEND_AMOUNT) for _ in range(2)]
        child = self.send(sender, dest, Decimal("1"))
        assert node.getmempoolentry(child)["depends"]
        assert set(node.getmempoolentry(child)["depends"]) <= set(parents)
        node.prioritisetransaction(txid=child, fee_delta=1000)

        self.log.info("A restart restores the transactions, their links and their priority")
        assert node.getmempoolentry(child)["unbroadcast"]
        self.restart_and_compare()

        self.test_reorg(parents, child)
        self.test_replacement()

    def test_reorg(self, parents, child):
        node = self.nodes[0]
        # Keeps the child out of the next block, so only the parents merge.
        node.prioritisetransaction(txid=child, fee_delta=-COIN)

        self.log.info("Disconnecting a block returns its transactions, which the child depends on")
        block_hash = self.mine()[0]
        block_txids = node.getblock(block_hash)["tx"]
        assert_equal(len(block_txids), 2)
        aggregate = block_txids[1]
        assert aggregate not in parents
        assert_equal(node.getrawmempool(), [child])

        node.invalidateblock(block_hash)
        self.check_disconnected(child, parents)

        self.log.info("They and the child survive a restart")
        # A negative delta would have the reload refuse the child.
        node.prioritisetransaction(txid=child, fee_delta=COIN)
        self.restart_and_compare()

        self.log.info("Reconnecting the block removes them and keeps the child")
        node.prioritisetransaction(txid=child, fee_delta=-COIN)
        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), block_hash)
        assert_equal(node.getrawmempool(), [child])
        assert_equal(node.getmempoolentry(child)["depends"], [])

        self.log.info("After a restart the block's aggregate is returned instead")
        node.prioritisetransaction(txid=child, fee_delta=COIN)
        self.restart_node(0)
        self.wait_until(lambda: node.getmempoolinfo()["loaded"])
        node.prioritisetransaction(txid=child, fee_delta=-COIN)
        node.invalidateblock(block_hash)
        self.check_disconnected(child, [aggregate])
        for txid in parents:
            assert_raises_rpc_error(-5, "Transaction not in mempool", node.getmempoolentry, txid)

        self.log.info("The returned aggregate and the child survive a restart")
        node.prioritisetransaction(txid=child, fee_delta=COIN)
        # The child entered at the height the disconnected block gave the chain,
        # and re-enters at the tip.
        self.restart_and_compare(ignore=("height",))
        node.prioritisetransaction(txid=child, fee_delta=-COIN)
        node.reconsiderblock(block_hash)
        assert_equal(node.getrawmempool(), [child])

        node.prioritisetransaction(txid=child, fee_delta=COIN)
        self.mine()
        assert_equal(node.getrawmempool(), [])

    def check_disconnected(self, child, parents):
        """The mempool is child and, under it, parents."""
        node = self.nodes[0]
        assert_equal(sorted(node.getrawmempool()), sorted(parents + [child]))
        entry = node.getmempoolentry(child)
        # The child spends the change of one of the sends.
        assert entry["depends"]
        assert set(entry["depends"]) <= set(parents)
        assert_equal(entry["ancestorcount"], 1 + len(entry["depends"]))
        for txid in parents:
            expected = [child] if txid in entry["depends"] else []
            assert_equal(node.getmempoolentry(txid)["spentby"], expected)
            assert_equal(node.getmempoolentry(txid)["descendantcount"], 1 + len(expected))

    def spend(self, wallet, outid, amount, fee=None):
        """Sign a spend of outid paying fee navoshis, or the minimum fee."""
        address = wallet.getnewaddress(label="", address_type="blsct")
        raw = wallet.createblsctrawtransaction([{"outid": outid}], [{"address": address, "amount": int(amount * COIN)}])
        funded = wallet.fundblsctrawtransaction(raw, None, False, fee, fee is None)
        return wallet.signblsctrawtransaction(funded)

    def test_replacement(self):
        self.log.info("A conflicting spend that pays no more is refused")
        node = self.nodes[0]
        node.loadwallet("sender")
        sender = node.get_wallet_rpc("sender")
        coin = max(sender.listblsctunspent(), key=lambda u: u["amount"])["outid"]
        original = node.sendrawtransaction(self.spend(sender, coin, Decimal("0.5")))
        node.syncwithvalidationinterfacequeue()
        outids = {vout["hash"] for vout in node.getrawtransaction(original, True)["vout"]}
        change = max((u for u in sender.listblsctunspent(0) if u["outid"] in outids), key=lambda u: u["amount"])
        descendant = node.sendrawtransaction(self.spend(sender, change["outid"], Decimal("0.1")))
        assert_equal(node.getmempoolentry(descendant)["depends"], [original])
        fees = [int(node.getmempoolentry(txid)["fees"]["base"] * COIN) for txid in (original, descendant)]

        same_fee = self.spend(sender, coin, Decimal("0.6"))
        assert_raises_rpc_error(-26, "insufficient fee", node.sendrawtransaction, same_fee)
        assert_equal(sorted(node.getrawmempool()), sorted([original, descendant]))

        self.log.info("One that pays enough more evicts the original and its descendant")
        replacement = node.sendrawtransaction(self.spend(sender, coin, Decimal("0.6"), fee=2 * sum(fees)))
        assert_equal(node.getrawmempool(), [replacement])
        # A lone transaction goes into the block unchanged.
        assert_equal(node.getblock(self.mine()[0])["tx"][1], replacement)
        assert_equal(node.getrawmempool(), [])


if __name__ == "__main__":
    MempoolBlsctPersistReorgTest(__file__).main()
