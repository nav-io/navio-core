#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Type-aware cover selection on the default send path and in getp2pmsgaggregate.

Whether a prev-out was a block reward is public, so cover candidates only
blend when their input type mirrors the initiator's own inputs. Node1 serves
node0 candidates spending block rewards (from wallets that only ever mined)
and candidates spending transfers (from a wallet only ever paid). A plain send
on node0 from a wallet holding only reward outputs must merge a reward-backed
cover, and one from a wallet holding only transfer outputs must merge a
transfer-backed cover.

Each section skews the pool against the type it wants, so a type-blind pick
almost surely includes a wrong-type cover. The reward send draws one cover from
one reward-backed and four transfer-backed candidates (a blind pick is wrong
four times in five). The transfer send then draws one from the four
transfer-backed candidates left in the pool plus sixteen reward-backed ones
(wrong four times in five again). A second reward send, after the
consolidation, draws one from one reward-backed and three transfer-backed
candidates (wrong three times in four). A missing RefineCoverSelection on the
send path is caught by at least one of these sends in all but about one run in
a hundred.

consolidate draws a full POOL_MAX_COMBINED cover set without input-derived
sizing, so refinement only changes its pick when the pool holds more than that.
With sixteen reward-backed and three transfer-backed candidates pooled, a
consolidation of block rewards must merge exactly the sixteen reward-backed
ones; a type-blind pick of sixteen from nineteen avoids all three
transfer-backed candidates only once in 969 draws.

getp2pmsgaggregate classifies a caller's signed half against the chainstate:
a half spending only block rewards must merge reward-backed covers, and one
spending only transfers must merge transfer-backed ones. The halves are built
with createblsctrawtransaction, fundblsctrawtransaction and
signblsctrawtransaction from wallets holding one kind of coin, and each is
aggregated with two covers from a pool skewed against its type: a type-blind
pick avoids the wrong type one time in ten for the reward half and one time
in five for the transfer half.

Node1 serves every candidate against one serve budget
(SERVE_MAX_COINS_PER_WINDOW in aggregation/pull.h) shared by all its wallets,
and the test runs close to it: check the total before adding candidates.

This exercises the pool admission classification (reward_input at AddCandidate),
CountRewardInputs, RefineCoverSelection and the getp2pmsgaggregate input
classification end to end.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PULL_ARGS = ["-p2pmsg=1", "-p2pmsgpowbits=1", "-candidatepullinterval=2", "-servecandidates=0", "-debug=net"]


class P2PMsgCoverTypesTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.extra_args = [
            PULL_ARGS,
            PULL_ARGS + ["-aggregatesends=0"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def mine(self, node, address, num_blocks, batch_size=4):
        remaining = num_blocks
        while remaining > 0:
            to = min(batch_size, remaining)
            self.generatetoblsctaddress(node, to, address)
            remaining -= to
        self.sync_blocks()

    def serve_candidate(self, producer_wallet):
        """Claim one of node0's pull requests on node1, answer it from
        `producer_wallet`, and wait for node0 to pool the candidate."""
        n0, n1 = self.nodes
        keys = []

        def got_one():
            keys.extend(n1.listpendingcandidaterequests())
            return len(keys) > 0

        self.wait_until(got_one, timeout=120)
        before = n0.getaggregationhint()["available"]
        reply = producer_wallet.replycandidate(keys[0])
        self.wait_until(lambda: n0.getaggregationhint()["available"] > before, timeout=120)
        assert reply["inputs"], "replycandidate returned no inputs; the type assertions would be vacuous"
        return set(reply["inputs"])

    def send_and_get_prevouts(self, node, wallet, dest, known_txids):
        wallet.sendtoblsctaddress(dest, 1.0)
        self.wait_until(lambda: len(set(node.getrawmempool()) - known_txids) == 1, timeout=60)
        txid = (set(node.getrawmempool()) - known_txids).pop()
        tx = node.getrawtransaction(txid, True)
        return txid, {vin["outid"] for vin in tx["vin"] if "outid" in vin}

    def build_signed_half(self, wallet, dest, covers):
        """A signed own half from `wallet`, over-funding the fee for `covers`
        merged fee-0 candidates."""
        extra = self.nodes[0].getaggregationhint()["extra_fee_per_candidate"]
        raw = wallet.createblsctrawtransaction([], [{"address": dest, "amount": 10_000_000}])
        funded = wallet.fundblsctrawtransaction(raw, fee=(covers + 1) * extra * 10)
        return wallet.signblsctrawtransaction(funded)

    def aggregate_prevouts(self, half, covers):
        """Aggregate `half` with up to `covers` pooled candidates and return the
        result's input outids."""
        n0 = self.nodes[0]
        res = n0.getp2pmsgaggregate(half, covers)
        assert_equal(res["candidates_merged"], covers)
        tx = n0.getrawtransaction(res["txid"], True)
        return {vin["outid"] for vin in tx["vin"] if "outid" in vin}

    def run_test(self):
        n0, n1 = self.nodes
        for node, name in ((n0, "reward_sender"), (n0, "transfer_sender"), (n0, "reward_consolidator"),
                           (n0, "reward_half"), (n0, "transfer_half"), (n0, "reward_sender2"),
                           (n1, "reward_producer"), (n1, "transfer_producer"), (n1, "funder"),
                           (n1, "reward_pool_producer"), (n1, "reward_late_producer"),
                           (n1, "reward_half_producer"), (n1, "reward_more_producer")):
            node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        reward_sender = n0.get_wallet_rpc("reward_sender")
        transfer_sender = n0.get_wallet_rpc("transfer_sender")
        reward_consolidator = n0.get_wallet_rpc("reward_consolidator")
        reward_sender2 = n0.get_wallet_rpc("reward_sender2")
        reward_half = n0.get_wallet_rpc("reward_half")
        transfer_half = n0.get_wallet_rpc("transfer_half")
        reward_producer = n1.get_wallet_rpc("reward_producer")
        transfer_producer = n1.get_wallet_rpc("transfer_producer")
        funder = n1.get_wallet_rpc("funder")
        # reward_producer's self-spend from a merged candidate is a transfer
        # output it may serve next, so the bulk reward-backed candidates come
        # from a wallet whose every coin is a block reward.
        reward_pool_producer = n1.get_wallet_rpc("reward_pool_producer")
        # Each reward-backed candidate merged on node0 leaves its producer a
        # transfer output, so the candidates served after the consolidation
        # come from wallets that have not been merged yet.
        reward_late_producer = n1.get_wallet_rpc("reward_late_producer")
        reward_half_producer = n1.get_wallet_rpc("reward_half_producer")
        reward_more_producer = n1.get_wallet_rpc("reward_more_producer")

        def addr(wallet):
            return wallet.getnewaddress(label="", address_type="blsct")

        self.log.info("Fund reward-only wallets by mining and transfer-only wallets by payment")
        self.mine(n1, addr(reward_producer), 4)
        self.mine(n1, addr(reward_pool_producer), 20)
        self.mine(n1, addr(reward_late_producer), 4)
        self.mine(n1, addr(reward_half_producer), 4)
        self.mine(n1, addr(reward_more_producer), 6)
        self.mine(n0, addr(reward_sender), 10)
        self.mine(n0, addr(reward_consolidator), 3)
        self.mine(n0, addr(reward_sender2), 3)
        self.mine(n0, addr(reward_half), 3)
        self.mine(n1, addr(funder), 120)
        # Four transfer outputs for four candidates, one each for the transfer
        # sender and the transfer half. Node1 runs -aggregatesends=0, so these
        # are plain transfers.
        recipients = [transfer_producer] * 4 + [transfer_sender, transfer_half]
        for wallet in recipients:
            funder.sendtoblsctaddress(addr(wallet), 10)
        self.wait_until(lambda: len(n1.getrawmempool()) == len(recipients), timeout=60)
        # Two blocks: a candidate is only built from a coin with two
        # confirmations.
        self.mine(n1, addr(funder), 2)
        self.wait_until(lambda: len(transfer_sender.listblsctunspent()) == 1, timeout=60)
        self.wait_until(lambda: len(transfer_half.listblsctunspent()) == 1, timeout=60)

        self.log.info("Pool one reward-backed and four transfer-backed candidates on node0")
        reward_inputs = self.serve_candidate(reward_producer)
        transfer_inputs = set()
        for _ in range(4):
            transfer_inputs |= self.serve_candidate(transfer_producer)
        assert_equal(len(reward_inputs), 1)
        assert_equal(len(transfer_inputs), 4)
        assert_equal(n0.getaggregationhint()["available"], 5)

        dest = addr(funder)
        with n0.assert_debug_log(expected_msgs=[], unexpected_msgs=["cover refinement skipped"]):
            self.log.info("A send spending block rewards merges a reward-backed cover")
            txid, prevouts = self.send_and_get_prevouts(n0, reward_sender, dest, set())
            assert prevouts & reward_inputs, "no reward-backed cover in %r" % sorted(prevouts)
            assert not prevouts & transfer_inputs, "transfer-backed cover merged: %r" % sorted(prevouts & transfer_inputs)
            assert_equal(n0.getaggregationhint()["available"], 4)

            self.log.info("Grow the pool to sixteen reward-backed and four transfer-backed candidates")
            for _ in range(16):
                reward_inputs |= self.serve_candidate(reward_pool_producer)
            assert_equal(n0.getaggregationhint()["available"], 20)

            self.log.info("A send spending transfers merges a transfer-backed cover")
            _, prevouts = self.send_and_get_prevouts(n0, transfer_sender, dest, {txid})
            assert prevouts & transfer_inputs, "no transfer-backed cover in %r" % sorted(prevouts)
            assert not prevouts & reward_inputs, "reward-backed cover merged: %r" % sorted(prevouts & reward_inputs)
            assert_equal(n0.getaggregationhint()["available"], 19)

            self.mine(n0, addr(funder), 1)
            assert_equal(n0.getrawmempool(), [])

            self.log.info("A consolidation of block rewards merges only reward-backed covers")
            txids = reward_consolidator.consolidate(1)
            assert_equal(len(txids), 1)
            self.wait_until(lambda: txids[0] in n0.getrawmempool(), timeout=60)
            tx = n0.getrawtransaction(txids[0], True)
            prevouts = {vin["outid"] for vin in tx["vin"] if "outid" in vin}
            assert not prevouts & transfer_inputs, "transfer-backed cover merged: %r" % sorted(prevouts & transfer_inputs)
            assert_equal(len(prevouts & reward_inputs), 16)
            assert_equal(n0.getaggregationhint()["available"], 3)

            self.mine(n0, addr(funder), 1)
            assert_equal(n0.getrawmempool(), [])

            self.log.info("A second reward send draws its cover from one reward-backed and three transfer-backed candidates")
            late_reward = self.serve_candidate(reward_late_producer)
            assert_equal(n0.getaggregationhint()["available"], 4)
            _, prevouts = self.send_and_get_prevouts(n0, reward_sender2, dest, set())
            assert prevouts & late_reward, "no reward-backed cover in %r" % sorted(prevouts)
            assert not prevouts & transfer_inputs, "transfer-backed cover merged: %r" % sorted(prevouts & transfer_inputs)
            assert_equal(n0.getaggregationhint()["available"], 3)
            self.mine(n0, addr(funder), 1)
            assert_equal(n0.getrawmempool(), [])

            self.log.info("getp2pmsgaggregate classifies a half spending block rewards")
            # Three transfer-backed candidates are pooled; two reward-backed
            # ones make a type-blind pick of two wrong nine times in ten.
            new_rewards = self.serve_candidate(reward_half_producer) | self.serve_candidate(reward_half_producer)
            assert_equal(len(new_rewards), 2)
            assert_equal(n0.getaggregationhint()["available"], 5)
            half = self.build_signed_half(reward_half, dest, 2)
            prevouts = self.aggregate_prevouts(half, 2)
            assert_equal(prevouts & transfer_inputs, set())
            assert_equal(prevouts & new_rewards, new_rewards)
            assert_equal(n0.getaggregationhint()["available"], 3)
            self.mine(n0, addr(funder), 1)
            assert_equal(n0.getrawmempool(), [])

            self.log.info("getp2pmsgaggregate classifies a half spending transfers")
            # Three more reward-backed candidates against the three transfer-backed
            # ones left: a type-blind pick of two avoids the reward-backed ones
            # only three times in fifteen.
            more_rewards = set()
            for _ in range(3):
                more_rewards |= self.serve_candidate(reward_more_producer)
            assert_equal(n0.getaggregationhint()["available"], 6)
            half = self.build_signed_half(transfer_half, dest, 2)
            prevouts = self.aggregate_prevouts(half, 2)
            assert_equal(prevouts & (new_rewards | more_rewards), set())
            assert_equal(len(prevouts & transfer_inputs), 2)
            assert_equal(n0.getaggregationhint()["available"], 4)

        self.mine(n0, addr(funder), 1)
        assert_equal(n0.getrawmempool(), [])


if __name__ == "__main__":
    P2PMsgCoverTypesTest(__file__).main()
