#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A send must not spend a coin a mempool transaction already spends.

The wallet can be behind the mempool: it holds its lock while a send is built,
so a transaction spending one of its coins (an aggregate that merged a cover
candidate it served, say) can be accepted before it hears of it. The send has
to leave that coin out and use others, rather than fail as a rejected
replacement or, with a higher fee rate, replace the other transaction.

removeprunedfunds puts the wallet in that state for good: it forgets a
transaction that stays in the mempool, so its coins look unspent again.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

# The puller fills node0's pool only with what the test serves by hand.
P2PMSG_ARGS = ["-p2pmsg=1", "-p2pmsgpowbits=1", "-candidatepullinterval=2", "-servecandidates=0"]
STAKE_LOG = "Leaving out staked commitment"


class BlsctSendMempoolSpentTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        # node0 sends; node1 only serves it cover candidates. Until it does,
        # node0's pool is empty and every send goes out unmerged.
        self.extra_args = [P2PMSG_ARGS + ["-consolidatestakedcommitments=0"], P2PMSG_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def mine(self, num_blocks=1):
        for _ in range(num_blocks):
            self.generatetoblsctaddress(self.nodes[0], 1, self.funder_addr)

    def address(self, wallet):
        return wallet.getnewaddress(label="", address_type="blsct")

    def make_wallet(self, name, amounts):
        """A wallet holding one confirmed coin of each amount. Coin selection
        is by value, so distinct amounts make it predictable."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        for amount in amounts:
            self.funder.sendtoblsctaddress(self.address(wallet), amount)
            self.mine()
        return wallet

    def submit(self, fn, *args, node=None):
        """Run a wallet call that broadcasts one tx and return that tx's txid."""
        node = node or self.nodes[0]
        before = set(node.getrawmempool())
        fn(*args)
        new = set(node.getrawmempool()) - before
        assert_equal(len(new), 1)
        return new.pop()

    def inputs(self, txid, node=None):
        node = node or self.nodes[0]
        return {vin["outid"] for vin in node.getrawtransaction(txid, True)["vin"]}

    def unspent(self, wallet):
        return {u["outid"] for u in wallet.listblsctunspent()}

    def forget(self, wallet, txid, node=None):
        """Drop an in-mempool send from the wallet, freeing its coins there."""
        node = node or self.nodes[0]
        node.syncwithvalidationinterfacequeue()
        spent = self.inputs(txid, node=node)
        wallet.removeprunedfunds(txid)
        assert txid in node.getrawmempool()
        return spent

    def check_avoids(self, taken, fn, *args):
        """The call must broadcast one tx that leaves `taken` alone, next to
        the transactions already spending those coins."""
        before = set(self.nodes[0].getrawmempool())
        txid = self.submit(fn, *args)
        assert before <= set(self.nodes[0].getrawmempool()), "a mempool transaction was replaced"
        assert not self.inputs(txid) & taken, "spent a coin the mempool had already spent"
        return txid

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder", blsct=True, storage_output=True)
        self.funder = node.get_wallet_rpc("funder")
        self.funder_addr = self.address(self.funder)
        self.mine(110)
        dest = self.address(self.funder)

        self.test_native(dest)
        self.test_token(dest)
        self.test_stake(dest)
        self.test_aggregatesend(dest)
        self.test_consolidate()
        self.test_candidate_and_swap(dest)
        self.test_with_cover(dest)
        self.test_consolidating_stake()

    def test_native(self, dest):
        self.log.info("A send leaves out the coin a forgotten send spent")
        wallet = self.make_wallet("native", [10, 5, 3])
        coins = self.unspent(wallet)
        taken = self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        assert taken and taken <= coins & self.unspent(wallet), "the wallet still knows the coin is spent"
        # Ordinary coins are never named in the log.
        with self.nodes[0].assert_debug_log(expected_msgs=[], unexpected_msgs=["Leaving out"]):
            self.check_avoids(taken, wallet.sendtoblsctaddress, dest, 1)
        self.mine()

        self.log.info("Each rebuild that hits another spent coin leaves that one out too")
        wallet = self.make_wallet("several", [10, 5, 3])
        first = self.submit(wallet.sendtoblsctaddress, dest, 8)
        second = self.submit(wallet.sendtoblsctaddress, dest, 1)
        assert not self.inputs(first) & self.inputs(second)
        taken = self.forget(wallet, second) | self.forget(wallet, first)
        self.check_avoids(taken, wallet.sendtoblsctaddress, dest, 1)
        self.mine()

        self.log.info("When the other coins cannot fund the send, it says so")
        node = self.nodes[0]
        wallet = self.make_wallet("short", [10, 5, 3])
        self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        mempool = node.getrawmempool()
        assert_raises_rpc_error(-6, "Not enough funds available", wallet.sendtoblsctaddress, dest, 9)
        assert_equal(node.getrawmempool(), mempool)
        self.mine()

    def fund(self, wallet, amount):
        self.funder.sendtoblsctaddress(self.address(wallet), amount)
        self.mine()

    def test_token(self, dest):
        # A token send takes fee coins in no particular order until they cover
        # its fee allowance, so a spent coin is certain to be among them only
        # while the free ones fall short of that together.
        node = self.nodes[0]
        wallet = self.make_wallet("token", [10])
        token_id = wallet.createtoken({"name": "spent"}, 1000)["tokenId"]
        self.mine()
        for amount in [10, 5]:
            wallet.minttoken(token_id, self.address(wallet), amount)
            self.mine()
        self.fund(wallet, 0.5)

        self.log.info("A token send leaves out a spent fee coin")
        taken = self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        self.check_avoids(taken, wallet.sendtokentoblsctaddress, token_id, dest, 1)
        self.mine()

        # A mint takes its fee coins the same way, and the wallet again holds
        # one larger coin next to small change.
        self.log.info("A mint leaves out a spent fee coin")
        supply = node.gettoken(token_id)["currentSupply"]
        taken = self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        self.check_avoids(taken, wallet.minttoken, token_id, self.address(wallet), 1)
        self.mine()
        assert node.gettoken(token_id)["currentSupply"] > supply

        # The same call again picks the coins it picked before, so these
        # need no particular amounts, only others to fall back on.
        self.log.info("A token send leaves out spent token and fee coins")
        self.fund(wallet, 5)
        taken = self.forget(wallet, self.submit(wallet.sendtokentoblsctaddress, token_id, dest, 1))
        self.check_avoids(taken, wallet.sendtokentoblsctaddress, token_id, dest, 1)
        self.mine()

    def test_stake(self, dest):
        wallet = self.make_wallet("stake", [1000, 20])
        for amount in [150, 250]:
            wallet.stakelock(amount)
            self.mine()

        self.log.info("An unstake leaves out a commitment a forgotten unstake spent")
        taken = self.forget(wallet, self.submit(wallet.stakeunlock, 50))
        self.check_avoids(taken, wallet.stakeunlock, 50)
        self.mine()

        self.log.info("A stake leaves out a spent coin")
        taken = self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        self.check_avoids(taken, wallet.stakelock, 100)
        self.mine()

    def test_aggregatesend(self, dest):
        self.log.info("aggregatesend leaves out a spent coin")
        wallet = self.make_wallet("aggregate", [10, 5, 3])
        taken = self.forget(wallet, self.submit(wallet.sendtoblsctaddress, dest, 1))
        self.check_avoids(taken, wallet.aggregatesend, dest, 1)
        self.mine()

    def test_consolidate(self):
        self.log.info("consolidate leaves out spent coins")
        wallet = self.make_wallet("consolidate", [10, 5, 3, 2])
        taken = self.forget(wallet, self.submit(wallet.consolidate, 1, 2))
        self.check_avoids(taken, wallet.consolidate, 1, 2)
        self.mine()

    def test_candidate_and_swap(self, dest):
        n0, n1 = self.nodes

        self.log.info("broadcastorder, replyquote, and acceptquotewallet leave out mempool-spent coins")
        n1.createwallet(wallet_name="swap_maker", blsct=True, storage_output=True)
        maker = n1.get_wallet_rpc("swap_maker")
        maker_addr = self.address(maker)
        self.fund(maker, 10)
        self.sync_blocks()
        tid = maker.createtoken({"name": "swapspent"}, 1000)["tokenId"]
        self.sync_mempools()
        self.mine()
        self.sync_blocks()
        for amount in [10, 5]:
            maker.minttoken(tid, maker_addr, amount)
            self.sync_mempools()
            self.mine()
            self.sync_blocks()
        for amount in [10, 5]:
            self.fund(maker, amount)
        self.sync_blocks()

        # broadcastorder: 10 NAV coin spent in mempool leaves only 5 NAV free.
        order_wallet = self.make_wallet("swap_order", [10, 5])
        self.forget(order_wallet, self.submit(order_wallet.sendtoblsctaddress, dest, 1))
        assert_raises_rpc_error(-6, "Not enough of the offer token", order_wallet.broadcastorder, "", 6.0, tid, 1, 1893456000)
        order_wallet.broadcastorder("", 2.0, tid, 1, 1893456000)
        self.mine()
        self.sync_blocks()

        # replyquote (maker on node1) + acceptquotewallet (taker on node0).
        taker = self.make_wallet("swap_taker", [10, 5])
        self.sync_blocks()
        taken_maker = self.forget(maker, self.submit(maker.sendtokentoblsctaddress, tid, dest, 1, node=n1), node=n1)
        self.sync_mempools()
        taken_taker = self.forget(taker, self.submit(taker.sendtoblsctaddress, dest, 1))
        self.sync_mempools()

        one = 100000000
        maker.setswapintent(tid, "", one, 5 * one, 10000000, 1893456000)
        uuid = taker.requestquote(tid, "", 2 * one, 1893456000)["uuid"]
        self.wait_until(lambda: any(r["uuid"] == uuid for r in maker.listpendingquoterequests()), timeout=60)
        maker.replyquote(uuid)
        self.wait_until(lambda: len(taker.listquotes(uuid)) >= 1, timeout=60)
        quote = taker.listquotes(uuid)[0]
        self.check_avoids(taken_maker | taken_taker, taker.acceptquotewallet, uuid, quote["quote_id"], quote["sell_cost"], quote["fill"])
        self.mine()
        self.sync_all()

        self.log.info("replycandidate leaves out a coin spent in the mempool")
        cand_wallet = self.make_wallet("candidate", [10, 5])
        # Both coins need >= SERVE_MIN_DEPTH (2) confirmations.
        self.mine()
        taken = self.forget(cand_wallet, self.submit(cand_wallet.sendtoblsctaddress, dest, 1))
        keys = []

        def got_n1_request():
            keys.extend(n0.listpendingcandidaterequests())
            return len(keys) > 0

        self.wait_until(got_n1_request, timeout=120)
        res = cand_wallet.replycandidate(keys[0])
        assert res["inputs"], "replycandidate returned no inputs"
        assert not set(res["inputs"]) & taken, "candidate spent a mempool-spent coin"
        # The remaining coin is now reserved and the other is spent in mempool.
        assert_raises_rpc_error(-4, "confirmations free to build a candidate from", cand_wallet.replycandidate, keys[0])
        self.mine()

    def serve_candidate(self):
        """Answer one of node0's pull requests from node1 and wait for node0 to
        pool the candidate. Returns the candidate's input outpoints."""
        n0, n1 = self.nodes
        # Older requests may carry reply keys node0 has dropped.
        n1.listpendingcandidaterequests(1000)
        keys = []

        def got_request():
            keys.extend(n1.listpendingcandidaterequests())
            return len(keys) > 0

        self.wait_until(got_request, timeout=120)
        before = n0.getaggregationhint()["available"]
        inputs = set(self.producer.replycandidate(keys[0])["inputs"])
        assert inputs, "replycandidate returned no inputs"
        self.wait_until(lambda: n0.getaggregationhint()["available"] > before, timeout=120)
        return inputs

    def forget_plain_send(self, wallet, dest):
        """Like forgetting a send of 1, but merging no pooled candidate."""
        coins = self.unspent(wallet)
        taken = self.forget(wallet, self.submit(wallet.aggregatesend, dest, 1, 0))
        assert taken and taken <= coins
        return taken

    def fee(self, txid):
        # The fee output is the only one carrying a plain value.
        return sum(Decimal(str(out["value"])) for out in self.nodes[0].getrawtransaction(txid, True)["vout"])

    def test_with_cover(self, dest):
        node = self.nodes[0]
        self.nodes[1].createwallet(wallet_name="producer", blsct=True, storage_output=True)
        self.producer = self.nodes[1].get_wallet_rpc("producer")
        for _ in range(6):
            self.fund(self.producer, 1)
        # A candidate is only built from a coin this deep.
        self.mine()

        # Funded before anything is pooled: the funder's sends would merge it.
        measure, send, aggregate, short = (
            self.make_wallet(name, [10, 5, 3]) for name in ["measure", "cover_send", "cover_aggregate", "cover_short"])

        self.log.info("A send with cover leaves out a spent coin")
        plain = self.submit(measure.aggregatesend, dest, 1, 0)
        plain_fee = self.fee(plain)
        self.mine()
        wallet = send
        taken = self.forget_plain_send(wallet, dest)
        covers = [self.serve_candidate(), self.serve_candidate()]
        txid = self.check_avoids(taken, wallet.sendtoblsctaddress, dest, 1)
        # Sized down to one candidate for so few inputs; the other stays.
        assert_equal(len([c for c in covers if c <= self.inputs(txid)]), 1)
        assert_equal(node.getaggregationhint()["available"], 1)
        cover_fee = self.fee(txid) - plain_fee
        assert cover_fee > 0
        self.mine()

        self.log.info("aggregatesend with cover leaves out a spent coin")
        wallet = aggregate
        taken = self.forget_plain_send(wallet, dest)
        self.serve_candidate()
        assert_equal(node.getaggregationhint()["available"], 2)
        coins = self.unspent(wallet)
        txid = self.check_avoids(taken, wallet.aggregatesend, dest, 1)
        assert self.inputs(txid) - coins, "no candidate was merged"
        assert_equal(node.getaggregationhint()["available"], 1)
        self.mine()

        self.log.info("With cover pooled, too little left still says so")
        wallet = short
        taken = self.forget_plain_send(wallet, dest)
        mempool = node.getrawmempool()
        assert_raises_rpc_error(-6, "Not enough funds available", wallet.sendtoblsctaddress, dest, 9)
        assert_raises_rpc_error(-6, "Not enough funds available", wallet.aggregatesend, dest, 9)
        assert_equal(node.getrawmempool(), mempool)

        self.log.info("A send that only the cover fee puts out of reach goes out plain")
        assert_equal(node.getaggregationhint()["available"], 1)
        others = self.unspent(wallet) - taken
        total = sum(Decimal(str(u["amount"])) for u in wallet.listblsctunspent() if u["outid"] in others)
        amount = total - plain_fee - (cover_fee / 2).quantize(Decimal("0.00000001"))
        txid = self.check_avoids(taken, wallet.sendtoblsctaddress, dest, amount)
        assert_equal(self.inputs(txid), others)
        self.mine()

    def test_consolidating_stake(self):
        self.log.info("A consolidating stake leaves out a spent commitment and logs it")
        self.restart_node(0, extra_args=P2PMSG_ARGS)
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        node.loadwallet("funder")
        self.funder = node.get_wallet_rpc("funder")
        wallet = self.make_wallet("consolidating", [1000, 500])
        wallet.stakelock(100)
        self.mine()
        taken = self.forget(wallet, self.submit(wallet.stakelock, 100))
        with node.assert_debug_log(expected_msgs=[STAKE_LOG]):
            self.check_avoids(taken, wallet.stakelock, 100)
        self.mine()
        # The left-out commitment went into the forgotten stake, so the new one
        # stands on its own.
        assert_equal(sorted(Decimal(c["amount"]) for c in wallet.liststakedcommitments()), [100, 200])


if __name__ == '__main__':
    BlsctSendMempoolSpentTest(__file__).main()
