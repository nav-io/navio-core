#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The mempool across reorgs of BLSCT blocks.

A BLSCT block holds its coinbase and one aggregate of the transactions it
confirms. Disconnecting it returns those transactions to the mempool, not the
aggregate, when the node saw all of them:

- a parent and its child confirmed by one block, seen by both wallet storage
  modes;
- more transactions than the standard weight limit allows in one;
- a multi-block reorg whose later block spends an earlier one's output;
- a competing block that confirms some of the same transactions in its own
  aggregate, or double-spends one, and is later disconnected itself;
- a transaction with no output but its fee.

A block holding a transaction the node never saw returns its aggregate.

A wallet keeps its record of the aggregate beside the transactions that
returned, and the next confirmation settles it. A swap's own fee survives the
same block transaction confirming again, but a block with other transactions
confirming the swap can leave it reporting the whole fee, as the returned swap
does meanwhile.
"""

from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet_util import bytes_to_wif
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class MempoolBlsctReorgTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        # For the swap. Cover candidates would change what each send spends.
        self.extra_args = [["-p2pmsg=1", "-p2pmsgpowbits=1", "-servecandidates=0"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1, node=0, sync=True):
        blocks = []
        while n > 0:
            batch = min(n, 4)
            blocks.extend(self.generatetoblsctaddress(
                self.nodes[node], batch, self.miner_addr,
                sync_fun=self.sync_blocks if sync else self.no_op))
            n -= batch
        return blocks

    def spend(self, wallet, outid, amount, fee=None, address=None):
        """Sign a spend of outid paying amount, to the funder by default."""
        raw = wallet.createblsctrawtransaction(
            [{"outid": outid}], [{"address": address or self.miner_addr, "amount": int(amount * COIN)}])
        return wallet.signblsctrawtransaction(wallet.fundblsctrawtransaction(raw, None, False, fee, fee is None))

    def send(self, wallet, outid, address=None):
        txid = self.nodes[0].sendrawtransaction(self.spend(wallet, outid, Decimal("1"), address=address))
        self.nodes[0].syncwithvalidationinterfacequeue()
        return txid

    def change(self, wallet, txid):
        """The outid of the change the wallet got back from txid."""
        outids = {vout["hash"] for vout in self.nodes[0].getrawtransaction(txid, True)["vout"]}
        return max((u for u in wallet.listblsctunspent(0) if u["outid"] in outids), key=lambda u: u["amount"])["outid"]

    def coins(self, n):
        """Outids of n mature coinbases of the funder."""
        unspent = [u["outid"] for u in self.funder.listblsctunspent(100)]
        assert len(unspent) >= n
        return unspent[:n]

    def assert_mempool(self, expected):
        """expected maps every txid in the mempool to the txids it depends on."""
        entries = self.nodes[0].getrawmempool(True)
        assert_equal({txid: sorted(entry["depends"]) for txid, entry in entries.items()},
                     {txid: sorted(depends) for txid, depends in expected.items()})

    def mine_aggregate(self, **kwargs):
        block_hash = self.mine(**kwargs)[0]
        node = self.nodes[kwargs.get("node", 0)]
        assert_equal(len(node.getblock(block_hash)["tx"]), 2)
        return block_hash

    def wallet_view(self, wallet):
        self.nodes[0].syncwithvalidationinterfacequeue()
        history = sorted((e["txid"], e["category"], e["amount"], e["confirmations"] > 0)
                         for e in wallet.listtransactions("*", 1000))
        return wallet.getbalances()["mine"], history

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder", blsct=True, storage_output=True)
        self.funder = node.get_wallet_rpc("funder")
        self.miner_addr = self.funder.getnewaddress(label="", address_type="blsct")
        self.mine(170)

        self.test_parent_and_child(storage_output=False)
        self.test_parent_and_child(storage_output=True)
        self.test_multi_block()
        self.test_competing_block()
        self.test_competing_conflict()
        self.test_fee_only()
        self.test_merged_with_stranger()
        self.test_restored_wallet()
        self.test_swap_fee()
        self.test_standard_weight()

    def test_parent_and_child(self, *, storage_output):
        self.log.info(f"A parent and child in one block return to the mempool (storage_output={storage_output})")
        node = self.nodes[0]
        name = f"wallet_{int(storage_output)}"
        node.createwallet(wallet_name=name, blsct=True, storage_output=storage_output)
        wallet = node.get_wallet_rpc(name)
        node.createwallet(wallet_name=f"payee_{int(storage_output)}", blsct=True, storage_output=storage_output)
        payee = node.get_wallet_rpc(f"payee_{int(storage_output)}")
        address = payee.getnewaddress(label="", address_type="blsct")
        self.funder.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), 10)
        self.mine()
        self.disconnect_nodes(0, 1)

        parent = self.send(wallet, wallet.listblsctunspent()[0]["outid"], address=address)
        child = self.send(wallet, self.change(wallet, parent), address=address)
        unconfirmed = self.wallet_view(wallet)
        received = self.wallet_view(payee)
        child_change = self.change(wallet, child)
        block_hash = self.mine_aggregate(sync=False)
        grandchild = self.send(wallet, child_change)
        node.prioritisetransaction(txid=grandchild, fee_delta=-COIN)
        self.assert_mempool({grandchild: []})

        node.invalidateblock(block_hash)
        self.assert_mempool({parent: [], child: [parent], grandchild: [child]})
        for txid in (parent, child):
            entry = node.getmempoolentry(txid)
            assert_equal(entry["fees"]["base"], entry["fees"]["modified"])
            assert not entry["unbroadcast"]
        aggregate = node.getblock(block_hash)["tx"][1]
        payee_balances, payee_history = self.wallet_view(payee)
        assert_equal(payee_balances, received[0])
        balances, history = self.wallet_view(wallet)
        # Only a wallet keeping full transactions recorded the aggregate, and
        # it lists it next to what returned.
        for view in (payee_history, history):
            assert_equal(aggregate in [e[0] for e in view], not storage_output)
        assert_equal([e for e in payee_history if e[0] != aggregate], received[1])
        assert_equal([e for e in history if e[0] not in (grandchild, aggregate)], unconfirmed[1])
        assert_equal(balances["trusted"] + balances["untrusted_pending"],
                     Decimal("10") - 3 * Decimal("1") - sum(node.getmempoolentry(t)["fees"]["base"] for t in (parent, child, grandchild)))

        self.log.info("Reconnecting the block confirms them again, and they can be disconnected again")
        node.reconsiderblock(block_hash)
        self.assert_mempool({grandchild: []})
        node.invalidateblock(block_hash)
        self.assert_mempool({parent: [], child: [parent], grandchild: [child]})
        node.prioritisetransaction(txid=grandchild, fee_delta=COIN)
        self.mine_aggregate(sync=False)
        self.assert_mempool({})
        for view in (wallet, payee):
            _, history = self.wallet_view(view)
            assert all(e[3] for e in history)
        assert_equal(self.wallet_view(payee)[0]["trusted"], Decimal("2"))
        # Outgrow the peer's chain, so that it takes ours.
        self.mine(2, sync=False)
        self.connect_nodes(0, 1)
        self.sync_blocks()

    def test_multi_block(self):
        self.log.info("A reorg of two blocks, the later spending the earlier one's output")
        coins = self.coins(3)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)

        p, q = [self.send(self.funder, coin) for coin in coins[:2]]
        p_change = self.change(self.funder, p)
        self.mine_aggregate(sync=False)
        c = self.send(self.funder, p_change)
        r = self.send(self.funder, coins[2])
        c_change = self.change(self.funder, c)
        self.mine_aggregate(sync=False)
        g = self.send(self.funder, c_change)
        self.assert_mempool({g: []})

        self.mine(3, node=1, sync=False)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.assert_mempool({p: [], q: [], c: [p], r: [], g: [c]})
        self.mine_aggregate()
        self.assert_mempool({})

    def split(self, txids_for_both):
        """Stop relaying once both nodes hold txids_for_both."""
        self.sync_mempools()
        assert set(txids_for_both) <= set(self.nodes[1].getrawmempool())
        self.disconnect_nodes(0, 1)

    def rejoin_to_longer_chain(self):
        """Have node 0 reorg to node 1's chain."""
        self.mine(node=1, sync=False)
        self.connect_nodes(0, 1)
        self.sync_blocks()

    def test_competing_block(self):
        self.log.info("A competing block confirms some of the same transactions in its own aggregate")
        node0, node1 = self.nodes
        coins = self.coins(3)
        a, b, d = [self.send(self.funder, coin) for coin in coins]
        child = self.send(self.funder, self.change(self.funder, a))
        self.split([a, b, d, child])

        node0.prioritisetransaction(txid=d, fee_delta=-COIN)
        node0.prioritisetransaction(txid=child, fee_delta=-COIN)
        node1.prioritisetransaction(txid=b, fee_delta=-COIN)
        node1.prioritisetransaction(txid=child, fee_delta=-COIN)
        original = self.mine_aggregate(sync=False)  # a and b
        competing = self.mine_aggregate(node=1, sync=False)  # a and d
        self.assert_mempool({d: [], child: []})

        self.rejoin_to_longer_chain()
        # a is confirmed by the new chain, b is not, and a's child stays.
        self.assert_mempool({b: [], child: []})

        self.log.info("Disconnecting the competing block returns its transactions too")
        # d left node 0's mempool and a left its queue of disconnected
        # transactions, both into the competing aggregate.
        node0.invalidateblock(original)  # or node 0 would go back to it
        node0.invalidateblock(competing)
        self.assert_mempool({a: [], b: [], d: [], child: [a]})
        node0.reconsiderblock(competing)
        self.assert_mempool({b: [], child: []})

        node0.prioritisetransaction(txid=child, fee_delta=COIN)
        self.mine_aggregate()
        self.assert_mempool({})

    def test_competing_conflict(self):
        self.log.info("A competing block double-spends one of the transactions")
        node0, node1 = self.nodes
        coins = self.coins(3)
        a = self.send(self.funder, coins[0])
        c = self.send(self.funder, coins[1])
        self.split([a, c])

        b = self.send(self.funder, coins[2])
        child_a = self.send(self.funder, self.change(self.funder, a))
        child_c = self.send(self.funder, self.change(self.funder, c))
        for txid in (child_a, child_c):
            node0.prioritisetransaction(txid=txid, fee_delta=-COIN)
        original = self.mine_aggregate(sync=False)  # a, b and c

        fee = int(node1.getmempoolentry(c)["fees"]["base"] * COIN)
        conflict = node1.sendrawtransaction(self.spend(self.funder, coins[1], Decimal("2"), fee=2 * fee))
        assert_equal(sorted(node1.getrawmempool()), sorted([a, conflict]))
        competing = self.mine_aggregate(node=1, sync=False)  # a and the conflict

        self.rejoin_to_longer_chain()
        self.assert_mempool({b: [], child_a: []})

        self.log.info("A block holding a transaction never seen returns its aggregate")
        aggregate = node0.getblock(competing)["tx"][1]
        node0.invalidateblock(original)  # or node 0 would go back to it
        node0.invalidateblock(competing)
        self.assert_mempool({aggregate: [], b: [], child_a: [aggregate]})
        node0.reconsiderblock(competing)
        self.assert_mempool({b: [], child_a: []})

        node0.prioritisetransaction(txid=child_a, fee_delta=COIN)
        self.mine_aggregate()
        self.assert_mempool({})

    def funded_wallet(self, name, storage_output, seed=None):
        """A wallet holding one confirmed coin of 10."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name, blsct=True, blank=seed is not None, storage_output=storage_output)
        wallet = node.get_wallet_rpc(name)
        if seed:
            wallet.setblsctseed(seed)
        self.funder.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), 10)
        self.mine()
        assert_equal(len(wallet.listblsctunspent()), 1)
        return wallet

    def wallet_send(self, wallet, name):
        """A send of 1 to the funder made by the wallet itself, labelled name."""
        before = set(self.nodes[0].getrawmempool())
        wallet.sendtoblsctaddress(self.miner_addr, 1, "", False, False, name)
        (txid,) = set(self.nodes[0].getrawmempool()) - before
        return txid

    def sends(self, wallet):
        """The wallet's send entries as (txid, amount, label, confirmed)."""
        self.nodes[0].syncwithvalidationinterfacequeue()
        return sorted((e["txid"], e["amount"], e.get("to"), e["confirmations"] > 0)
                      for e in wallet.listtransactions("*", 1000) if e["category"] == "send")

    def restart_and_load(self, *names):
        """Restart node 0, so that it no longer knows what its blocks hold."""
        self.restart_node(0)
        node = self.nodes[0]
        for name in ("funder",) + names:
            node.loadwallet(name)
        self.funder = node.get_wallet_rpc("funder")
        return [node.get_wallet_rpc(name) for name in names]

    def outgrow_and_rejoin(self):
        self.mine(2, sync=False)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.assert_mempool({})

    def seed(self):
        return bytes_to_wif(bytes([3]) * 32)

    def restore(self, name, seed):
        node = self.nodes[0]
        node.createwallet(wallet_name=name, blsct=True, blank=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        wallet.setblsctseed(seed)
        wallet.rescanblockchain()
        return wallet

    def test_fee_only(self):
        self.log.info("A transaction with only a fee output returns with the rest")
        node = self.nodes[0]
        outid, fee_outid = self.coins(2)
        coin, = [u for u in self.funder.listblsctunspent(100) if u["outid"] == fee_outid]
        self.disconnect_nodes(0, 1)
        parent = self.send(self.funder, outid)
        child = self.send(self.funder, self.change(self.funder, parent))
        raw = self.funder.createblsctrawtransaction([{"outid": coin["outid"]}], [])
        funded = self.funder.fundblsctrawtransaction(raw, None, False, int(coin["amount"] * COIN), False)
        fee_only = node.sendrawtransaction(self.funder.signblsctrawtransaction(funded), 0)
        assert_equal(len(node.getrawtransaction(fee_only, True)["vout"]), 1)
        block_hash = self.mine_aggregate(sync=False)
        self.assert_mempool({})
        node.invalidateblock(block_hash)
        self.assert_mempool({parent: [], child: [parent], fee_only: []})
        self.mine_aggregate(sync=False)
        self.assert_mempool({})
        self.outgrow_and_rejoin()

    def test_merged_with_stranger(self):
        self.log.info("A full-transaction wallet merged with another sender loses nothing")
        node = self.nodes[0]
        wallet = self.funded_wallet("merged", storage_output=False)
        coin = wallet.listblsctunspent()[0]["outid"]
        self.disconnect_nodes(0, 1)
        stranger = self.send(self.funder, self.coins(1)[0])
        own = self.wallet_send(wallet, "own")
        unconfirmed = self.sends(wallet)
        balances = wallet.getbalances()["mine"]
        block_hash = self.mine_aggregate(sync=False)
        aggregate = node.getblock(block_hash)["tx"][1]

        node.invalidateblock(block_hash)
        self.assert_mempool({stranger: [], own: []})
        # The aggregate is listed next to the send until it confirms again.
        history = self.sends(wallet)
        assert_equal(sorted(e[0] for e in history), sorted([own, aggregate]))
        # Its label went when the aggregate replaced the record, at confirmation.
        assert_equal([e[:2] for e in history if e[0] == own], [e[:2] for e in unconfirmed])
        assert_equal(wallet.getbalances()["mine"], balances)
        unspent = [u["outid"] for u in wallet.listblsctunspent(0)]
        assert_equal(unspent, [self.change(wallet, own)])
        assert coin not in unspent

        # The same after a reload, which indexes the records anew.
        wallet, = self.restart_and_load("merged")
        assert_equal(wallet.getbalances()["mine"], balances)
        assert_equal([u["outid"] for u in wallet.listblsctunspent(0)], unspent)

        self.mine(sync=False)
        self.assert_mempool({})
        history = self.sends(wallet)
        assert all(e[3] for e in history)
        assert_equal(sum(e[1] for e in history), Decimal("-1"))
        confirmed = wallet.getbalances()["mine"]
        assert_equal(confirmed["trusted"], balances["trusted"])
        assert_equal(confirmed["untrusted_pending"], 0)
        self.outgrow_and_rejoin()

    def test_restored_wallet(self):
        self.log.info("A wallet that only knows the aggregate counts nothing twice when it all confirms again")
        node = self.nodes[0]
        seed = self.seed()
        sender = self.funded_wallet("restore_source", storage_output=True, seed=seed)
        self.disconnect_nodes(0, 1)
        own = self.wallet_send(sender, "own")
        stranger = self.send(self.funder, self.coins(1)[0],
                             address=sender.getnewaddress(label="", address_type="blsct"))
        block_hash = self.mine_aggregate(sync=False)

        restored = self.restore("restored", seed)
        history = self.sends(restored)
        node.invalidateblock(block_hash)
        self.assert_mempool({own: [], stranger: []})
        node.syncwithvalidationinterfacequeue()
        # The aggregate stays the wallet's only record of the send.
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", restored.gettransaction, own)

        self.mine_aggregate(sync=False)

        def assert_counted_once():
            assert_equal(restored.getbalances()["mine"], sender.getbalances()["mine"])
            assert_equal(self.sends(restored), history)

        assert_counted_once()
        sender, restored = self.restart_and_load("restore_source", "restored")
        assert_counted_once()
        self.outgrow_and_rejoin()

    def test_swap_fee(self):
        self.log.info("A swap confirmed again still reports what the wallet paid for it")
        node, maker_node = self.nodes
        for name, owner in (("taker", node), ("maker", maker_node)):
            owner.createwallet(wallet_name=name, blsct=True, storage_output=False)
            self.funder.sendtoblsctaddress(owner.get_wallet_rpc(name).getnewaddress(label="", address_type="blsct"), 100)
        self.mine()
        taker = node.get_wallet_rpc("taker")
        maker = maker_node.get_wallet_rpc("maker")
        token = maker.createtoken({"name": "SWAPTOK"}, 1000)["tokenId"]
        self.sync_mempools()
        self.mine()
        maker.minttoken(token, maker.getnewaddress(label="", address_type="blsct"), 10)
        self.sync_mempools()
        self.mine()

        one = 100_000_000
        expiry = 1893456000
        maker.setswapintent(token, "", one, 5 * one, 10_000_000, expiry)
        uuid = taker.requestquote(token, "", 5 * one, expiry)["uuid"]
        self.wait_until(lambda: len(maker.listpendingquoterequests()) >= 1)
        maker.replyquote(uuid)
        self.wait_until(lambda: len(taker.listquotes(uuid)) >= 1)
        quote = taker.listquotes(uuid)[0]
        swap = taker.acceptquotewallet(uuid, quote["quote_id"], quote["sell_cost"], quote["fill"])
        self.wait_until(lambda: swap in node.getrawmempool())
        other = self.send(self.funder, self.coins(1)[0])
        self.sync_mempools()

        def paid(txid):
            node.syncwithvalidationinterfacequeue()
            entry = taker.gettransaction(txid)
            return entry["amount"], entry["fee"]

        before = paid(swap)
        assert_equal(before[1], 0)
        self.disconnect_nodes(0, 1)
        block_hash = self.mine_aggregate(sync=False)
        aggregate = node.getblock(block_hash)["tx"][1]
        node.invalidateblock(block_hash)
        self.assert_mempool({swap: [], other: []})
        assert_equal(paid(aggregate), before)
        node.reconsiderblock(block_hash)
        self.assert_mempool({})
        assert_equal(paid(aggregate), before)

        self.log.info("Confirmed by a different block transaction, it reports the whole fee")
        node.invalidateblock(block_hash)
        self.assert_mempool({swap: [], other: []})
        whole_fee = -node.getmempoolentry(swap)["fees"]["base"]
        assert_equal(paid(swap)[1], whole_fee)
        node.prioritisetransaction(txid=other, fee_delta=-COIN)
        assert_equal(node.getblock(self.mine(sync=False)[0])["tx"][1], swap)
        assert_equal(paid(swap)[1], whole_fee)
        node.prioritisetransaction(txid=other, fee_delta=COIN)
        self.outgrow_and_rejoin()

    def test_standard_weight(self):
        self.log.info("A block over the standard transaction weight returns its transactions")
        self.restart_node(0, extra_args=["-acceptnonstdtxn=0"])
        node = self.nodes[0]
        node.loadwallet("funder")
        self.funder = node.get_wallet_rpc("funder")
        txids = [self.send(self.funder, coin) for coin in self.coins(45)]
        block_hash = self.mine_aggregate(sync=False)
        assert node.getblock(block_hash, 2)["tx"][1]["weight"] > 400_000
        node.invalidateblock(block_hash)
        self.assert_mempool({txid: [] for txid in txids})


if __name__ == "__main__":
    MempoolBlsctReorgTest(__file__).main()
