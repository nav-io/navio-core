#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Aggregates whose input count crosses the CompactSize boundary.

A count of 253 or more serializes in three bytes instead of one. An own half of
252 inputs merged with one pooled cover candidate has 253 inputs, so the
combined tx is two bytes heavier than the own half plus the candidate's body.
The own half must pay for those bytes: under-funding them leaves the aggregate
below the consensus fee floor, the broadcast is rejected, the candidate is
evicted and the wallet falls back to a plain transaction.

Each aggregating wallet path is driven across the boundary: a default
aggregated send, aggregatesend and consolidate. aggregatesend is driven across
it while a mempool transaction the wallet has forgotten spends one of the coins
it would pick, so the rebuild for the count fee must leave that coin out too.
Finally an aggregatesend whose own half can fund the merge but not the count
bytes on top is refused before anything is broadcast.
"""

from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

PULL_ARGS = ["-p2pmsg=1", "-p2pmsgpowbits=1", "-candidatepullinterval=2", "-servecandidates=0"]

# One below the CompactSize boundary: one cover input takes the merged count to
# 253, the first count that needs three bytes.
OWN_INPUTS = 252


class P2PMsgAggregateCountBoundaryTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.extra_args = [PULL_ARGS, PULL_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def serve_candidate(self):
        """Answer one of node0's queued pull requests from w1 and wait for
        node0 to pool the candidate. Returns the candidate's input outpoints."""
        keys = []

        def got_request():
            keys.extend(self.nodes[1].listpendingcandidaterequests())
            return len(keys) > 0

        self.wait_until(got_request, timeout=120)
        before = self.nodes[0].getaggregationhint()["available"]
        inputs = self.w1.replycandidate(keys[0])["inputs"]
        assert inputs, "replycandidate returned no inputs; the merge assertions would be vacuous"
        self.wait_until(lambda: self.nodes[0].getaggregationhint()["available"] > before, timeout=120)
        return inputs

    def assert_merged_across_boundary(self, txid, cand_inputs):
        self.wait_until(lambda: txid in self.nodes[0].getrawmempool(), timeout=60)
        tx = self.nodes[0].getrawtransaction(txid, True)
        prevouts = {vin["outid"] for vin in tx["vin"] if "outid" in vin}
        for outpoint in cand_inputs:
            assert outpoint in prevouts, "fell back to plain: cover input %s missing" % outpoint
        assert_equal(len(tx["vin"]), OWN_INPUTS + len(cand_inputs))
        assert_equal(self.nodes[0].getaggregationhint()["available"], 0)
        # Two blocks: w1's next candidate spends the output of this one, and
        # a candidate is only built from a coin with two confirmations.
        self.generatetoblsctaddress(self.nodes[0], 2, self.miner0)
        self.sync_blocks()
        assert txid not in self.nodes[0].getrawmempool(), "boundary aggregate did not confirm"

    def mine_in_batches(self, node, count, address, batch_size=50):
        while count > 0:
            batch = min(batch_size, count)
            self.generatetoblsctaddress(node, batch, address)
            count -= batch

    def run_test(self):
        n0, n1 = self.nodes
        n0.createwallet(wallet_name="w0", blsct=True, storage_output=True)
        n1.createwallet(wallet_name="w1", blsct=True, storage_output=True)
        n0.createwallet(wallet_name="w2", blsct=True, storage_output=True)
        w0 = n0.get_wallet_rpc("w0")
        self.w1 = n1.get_wallet_rpc("w1")
        w2 = n0.get_wallet_rpc("w2")

        # w1 takes the oversized first-block reward (and serves candidates
        # from it), so every coin w0 mines is one equal block reward.
        self.generatetoblsctaddress(n1, 1, self.w1.getnewaddress(label="", address_type="blsct"))
        self.sync_blocks()
        # w2 holds exactly OWN_INPUTS coins, so a send of nearly all of it has
        # an own half of OWN_INPUTS inputs and nothing left to select. w0's
        # blocks below mature them. Mining is batched: one call for hundreds of
        # BLSCT blocks can outlast the RPC timeout on a loaded CI runner.
        self.mine_in_batches(n0, OWN_INPUTS, w2.getnewaddress(label="", address_type="blsct"))
        self.miner0 = w0.getnewaddress(label="", address_type="blsct")
        self.mine_in_batches(n0, 3 * OWN_INPUTS + 110, self.miner0)
        self.sync_blocks()
        amounts = {Decimal(str(u["amount"])) for u in w0.listblsctunspent()}
        assert_equal(len(amounts), 1)
        reward = amounts.pop()
        # Half a reward past OWN_INPUTS - 1 of them: coin selection needs
        # exactly OWN_INPUTS equal coins to fund it, with change to spare.
        amount = (OWN_INPUTS - 1) * reward + reward / 2
        dest = self.w1.getnewaddress(label="", address_type="blsct")

        cand_inputs = self.serve_candidate()
        w0.sendtoblsctaddress(dest, amount)
        self.wait_until(lambda: len(n0.getrawmempool()) == 1, timeout=60)
        self.assert_merged_across_boundary(n0.getrawmempool()[0], cand_inputs)
        self.log.info("default aggregated send paid for its 3-byte input count")

        # Equal coins sort the same way each time, so this send takes a coin
        # the aggregatesend below would otherwise take.
        before = set(n0.getrawmempool())
        w0.sendtoblsctaddress(dest, 1)
        forgotten, = set(n0.getrawmempool()) - before
        n0.syncwithvalidationinterfacequeue()
        taken = {vin["outid"] for vin in n0.getrawtransaction(forgotten, True)["vin"]}
        w0.removeprunedfunds(forgotten)

        cand_inputs = self.serve_candidate()
        res = w0.aggregatesend(dest, amount, 16)
        assert_equal(res["candidates_merged"], 1)
        assert forgotten in n0.getrawmempool()
        assert not taken & {vin["outid"] for vin in n0.getrawtransaction(res["txid"], True)["vin"]}
        # The fee this boundary aggregate paid, and its size, for the
        # unfundable count fee case at the end.
        boundary_fee = n0.getmempoolentry(res["txid"])["fees"]["base"]
        boundary_tx = n0.getrawtransaction(res["txid"], True)
        boundary_size = boundary_tx["size"]
        # The output count of that merge, which the unfundable case below must
        # match: the own half's payment, change and fee plus the cover's one.
        boundary_vout = len(boundary_tx["vout"])
        self.assert_merged_across_boundary(res["txid"], cand_inputs)
        self.log.info("aggregatesend paid for its 3-byte input count")

        cand_inputs = self.serve_candidate()
        txids = w0.consolidate(1, OWN_INPUTS)
        assert_equal(len(txids), 1)
        self.assert_merged_across_boundary(txids[0], cand_inputs)
        self.log.info("consolidate paid for its 3-byte input count")

        # An aggregate's fee is exactly its size times the fee rate (see
        # SumCandidateWeight), which gives the rate in satoshis.
        boundary_fee_sat = int(boundary_fee * COIN)
        assert_equal(boundary_fee_sat % boundary_size, 0)
        rate = boundary_fee_sat // boundary_size
        # w2's own half (OWN_INPUTS inputs, payment, change, fee) merged with
        # one candidate is meant to have the shape of the aggregatesend above,
        # so it needs the same boundary_fee_sat. Its first build funds the
        # merge but not the count bytes: boundary_fee_sat less the count fee,
        # which is the two extra bytes of the 3-byte input count, 2 * rate.
        # Leaving `rate` as change funds that build but not the rebuild that
        # adds the count fee, and every coin w2 has is already in it.
        unspent = w2.listblsctunspent()
        assert_equal(len(unspent), OWN_INPUTS)
        # The boundary send's input count is already asserted above
        # (assert_merged_across_boundary). w2's OWN_INPUTS coins match it
        # when they are all one reward, which is checked here. w2's send
        # fails, so its outputs can never be seen and its output shape is
        # assumed. What is checked is that boundary_fee_sat, which
        # short_amount is sized from, was paid by a 4-output tx.
        assert_equal({Decimal(str(u["amount"])) for u in unspent}, {reward})
        assert_equal(boundary_vout, 4)
        balance = sum(int(Decimal(str(u["amount"])) * COIN) for u in unspent)
        short_amount = Decimal(balance - boundary_fee_sat + rate) / COIN
        self.serve_candidate()
        assert_raises_rpc_error(
            -6, "Not enough funds available to cover the extra fee for the merged input/output count",
            w2.aggregatesend, dest, short_amount, 16)
        # Refused before the broadcast: nothing went out, w2 keeps its coins
        # and the candidate stays pooled.
        assert_equal(n0.getrawmempool(), [])
        assert_equal(len(w2.listblsctunspent()), OWN_INPUTS)
        assert_equal(n0.getaggregationhint()["available"], 1)
        self.log.info("aggregatesend refused a send that cannot fund its 3-byte input count")


if __name__ == "__main__":
    P2PMsgAggregateCountBoundaryTest(__file__).main()
