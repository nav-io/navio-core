#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet RPCs of an audit-key wallet, which has no private spend key.

The audit wallet (private view key + public spend key) is compared with the
full wallet for the same keys, both on one node. Calls that need the spend key
must say that it is missing and change nothing; calls that only read must keep
working. A locked full wallet must ask to be unlocked before it exports a key
or derives one, and before it writes anything or takes a pending quote request.
A non-BLSCT wallet must be refused alike before and after a reload, which
leaves it without a key manager, and must not crash the node.

Unlike blsct_cold_signing.py, this needs the full wallet on a synced node, and
p2pmsg for the swap and aggregation RPCs.
"""

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

NO_SPEND_KEY = ("This wallet has no private spend key. "
                "Use the wallet that holds the spend key.")
NEEDS_UNLOCK = "Please enter the wallet passphrase with walletpassphrase first"
ONLY_BLSCT = "Only BLSCT wallets are supported by this command"
ONE = 100_000_000
EXPIRY = 1893456000
# A min_amount above any balance here, which holds the first block's reward.
NOTHING_TO_COMPOUND = 200_000_000


class BLSCTAuditWalletRPCsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        # node 0 holds the wallets under test, node 1 asks node 0 for a quote.
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        args = ["-p2pmsg=1", "-p2pmsgpowbits=1"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, num_blocks):
        for _ in range(num_blocks):
            self.generatetoblsctaddress(self.nodes[0], 1, self.address)

    def run_test(self):
        node, peer = self.nodes
        self.connect_nodes(0, 1)

        node.createwallet(wallet_name="full", blsct=True)
        full = node.get_wallet_rpc("full")
        self.address = full.getnewaddress(label="", address_type="blsct")
        node.createwallet(wallet_name="watch", blsct=True, seed=full.getblsctauditkey())
        watch = node.get_wallet_rpc("watch")
        node.createwallet(wallet_name="other", blsct=True)
        foreign = node.get_wallet_rpc("other").getnewaddress(label="", address_type="blsct")

        self.mine(110)
        token = full.createtoken({"name": "AUDIT"}, 1000)["tokenId"]
        nft = full.createnft({"name": "AUDITNFT"}, 10)["tokenId"]
        self.mine(1)
        full.minttoken(token, self.address, 5)
        self.mine(1)
        full.mintnft(nft, 1, self.address, {"id": "1"})
        self.mine(1)
        full.delegatestake(1000, full.getblsctauditkey()[64:])
        self.mine(1)
        full.sendtoblsctaddress(self.address, 5)
        self.mine(1)

        self.check_listunspent(full, watch)
        self.check_refusals(full, watch, token, nft, foreign)
        self.check_sign_output(full, watch)
        self.check_swaps(peer, full, watch, token)
        self.check_reads(full, watch, token)
        self.check_watched(full, watch)
        self.check_locked(peer, full, token, nft, foreign)
        self.check_non_blsct(token, nft)

    def check_listunspent(self, full, watch):
        self.log.info("The audit wallet lists its outputs as neither signable nor spendable")
        mine = {u["outid"]: u for u in full.listblsctunspent()}
        seen = {u["outid"]: u for u in watch.listblsctunspent()}
        assert_equal(sorted(seen), sorted(mine))
        for outid, owned in mine.items():
            assert_equal((owned["spendable"], owned["signable"], owned["watchonly"]), (True, True, False))
            assert_equal((seen[outid]["spendable"], seen[outid]["signable"], seen[outid]["watchonly"]), (False, False, False))
            assert_equal(seen[outid]["amount"], owned["amount"])

        mine_std = {u["outid"]: u for u in full.listunspent()}
        seen_std = {u["outid"]: u for u in watch.listunspent()}
        assert mine_std
        assert_equal(sorted(seen_std), sorted(mine_std))
        for outid, owned in mine_std.items():
            assert_equal((owned["spendable"], owned["solvable"]), (True, True))
            assert_equal((seen_std[outid]["spendable"], seen_std[outid]["solvable"]), (False, True))
            assert_equal(seen_std[outid]["amount"], owned["amount"])

    def state(self, watch):
        """Mempool, coins, address book, history and order book.

        A subaddress drawn straight from the key manager does not show here.
        """
        node = self.nodes[0]
        return (
            node.getrawmempool(),
            sorted(u["outid"] for u in watch.listblsctunspent()),
            watch.listlabels(),
            watch.listreceivedbyaddress(0, True),
            watch.getwalletinfo()["txcount"],
            node.listorders(),
        )

    def check_refusals(self, full, watch, token, nft, foreign):
        self.log.info("Calls that need the private spend key say that it is missing")
        reply_key = full.getblsctauditkey()[64:]
        before = self.state(watch)
        for method, args in (
            ("createtoken", ({"name": "OTHER"}, 1000)),
            ("createnft", ({"name": "OTHERNFT"}, 10)),
            ("minttoken", (token, self.address, 1)),
            ("mintnft", (nft, 2, self.address, {"id": "2"})),
            ("consolidate", ()),
            ("stakelock", (1000,)),
            ("delegatestake", (1000, reply_key)),
            ("stakeunlock", (1000,)),
            ("redelegatestake", (reply_key, reply_key)),
            ("compounddelegations", ()),
            # Nothing to compound must not read as success either.
            ("compounddelegations", ("", NOTHING_TO_COMPOUND)),
            ("aggregatesend", (foreign, 1)),
            ("replycandidate", (reply_key,)),
            ("broadcastorder", ("", 1, token, 1, EXPIRY)),
            ("broadcastorder", (token, 1, "", 1, EXPIRY)),
        ):
            self.log.info(f"  {method}")
            assert_raises_rpc_error(-4, NO_SPEND_KEY, getattr(watch, method), *args)
            assert_equal(self.state(watch), before)

    def check_sign_output(self, full, watch):
        self.log.info("The audit wallet cannot sign for an output the full wallet created")
        node = self.nodes[0]
        full.sendtoblsctaddress(self.address, 1)
        block_hash = self.generatetoblsctaddress(node, 1, self.address)[0]
        signed = []
        for tx in node.getblock(block_hash, 2)["tx"]:
            for output in tx["vout"]:
                try:
                    full.signblsctoutput(tx["txid"], output["n"], "claim")
                except JSONRPCException:
                    continue
                signed.append((tx["txid"], output["n"]))
        assert signed, "the full wallet signed no output of its own send"
        txid, vout = signed[0]
        assert_raises_rpc_error(-4, NO_SPEND_KEY, watch.signblsctoutput, txid, vout, "claim")

    def check_swaps(self, peer, full, watch, token):
        self.log.info("A refused swap call leaves the request and the quote in place")
        node = self.nodes[0]
        node.setswapintent(token, "", ONE, 5 * ONE, 10_000_000, EXPIRY)
        uuid = peer.requestquote(token, "", ONE, EXPIRY)["uuid"]
        self.wait_until(lambda: len(node.listpendingquoterequests()) == 1, timeout=30)
        pending = node.listpendingquoterequests()

        assert_raises_rpc_error(-4, NO_SPEND_KEY, watch.replyquote, uuid)
        assert_equal(node.listpendingquoterequests(), pending)
        full.replyquote(uuid)
        self.wait_until(lambda: len(peer.listquotes(uuid)) == 1, timeout=30)
        quote = peer.listquotes(uuid)[0]

        # acceptquotewallet needs the quote on the audit wallet's node.
        own_uuid = node.requestquote(token, "", ONE, EXPIRY)["uuid"]
        quote_id = "%064x" % 1
        half = full.createblsctrawtransaction([], [{"address": self.address, "amount": 1000}])
        half = full.signblsctrawtransaction(full.fundblsctrawtransaction(half))
        assert node.addrfqquote(own_uuid, quote_id, quote["fill"], quote["sell_cost"], half)
        quotes = node.listquotes(own_uuid)
        before = self.state(watch)
        assert_raises_rpc_error(-4, NO_SPEND_KEY, watch.acceptquotewallet,
                                own_uuid, quote_id, quote["sell_cost"], quote["fill"])
        assert_equal(node.listquotes(own_uuid), quotes)
        assert_equal(self.state(watch), before)
        self.own_request = (own_uuid, quote_id, quote["sell_cost"], quote["fill"])

    def check_watched(self, full, watch):
        self.log.info("A watched output on the audit wallet is watch-only")
        view_key = "5e" * 32
        spend_pubkey = self.nodes[0].get_wallet_rpc("other").getblsctauditkey()[64:]
        address = watch.importblsctdestination(view_key, spend_pubkey, "swap", False)["address"]
        full.sendtoblsctaddress(address, 3)
        self.mine(1)
        unspent = watch.listblsctunspent()
        watched = [u for u in unspent if u["watchonly"]]
        assert_equal([u["address"] for u in watched], [address])
        assert len(unspent) > len(watched), "the wallet lists its own outputs too"
        for u in unspent:
            assert_equal((u["spendable"], u["signable"]), (False, False))

    def check_reads(self, full, watch, token):
        self.log.info("Calls that only read keep working on the audit wallet")
        assert_equal(watch.getblsctbalance(), full.getblsctbalance())
        assert_equal(watch.gettokenbalance(token), full.gettokenbalance(token))
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        watch.listwallettokens()
        watch.getwallettoken(token)
        delegations = full.listdelegations()
        assert_equal(len(delegations), 1)
        assert_equal(watch.listdelegations(), delegations)
        watch.liststakingrewards()
        blinding_key = "5e" * 32
        assert_equal(watch.deriveblsctnonce(blinding_key, self.address),
                     full.deriveblsctnonce(blinding_key, self.address))
        assert_equal(watch.getblsctauditkey(), full.getblsctauditkey())

    def check_locked(self, peer, full, token, nft, foreign):
        self.log.info("A locked wallet asks to be unlocked before using a key")
        node = self.nodes[0]
        blinding_key = "5e" * 32
        reply_key = full.getblsctauditkey()[64:]
        seed = full.getblsctseed()
        spending_key = full.deriveblsctspendingkey(blinding_key, self.address)
        uuid = peer.requestquote(token, "", ONE, EXPIRY)["uuid"]
        # The node's own request above matches its intent too, so look for this
        # one by uuid rather than counting.

        def is_pending():
            return uuid in [r["uuid"] for r in node.listpendingquoterequests()]
        self.wait_until(is_pending, timeout=30)
        own_uuid = self.own_request[0]
        quotes = node.listquotes(own_uuid)
        # Every staking call labels the staking address, which delegatestake
        # has done already. Change the label, so that writing it again shows.
        stake_address, = [e["address"] for e in full.listreceivedbyaddress(0, True) if e["label"] == "Delegated Stake"]
        full.setlabel(stake_address, "relabelled")
        full.encryptwallet("pass")

        before = self.state(full)
        for method, args in (
            ("getblsctseed", ()),
            ("deriveblsctspendingkey", (blinding_key, self.address)),
            ("deriveblsctspendingkey", (blinding_key, foreign)),
            ("createtoken", ({"name": "OTHER"}, 1000)),
            ("createnft", ({"name": "OTHERNFT"}, 10)),
            ("minttoken", (token, self.address, 1)),
            ("mintnft", (nft, 2, self.address, {"id": "2"})),
            ("aggregatesend", (foreign, 1)),
            ("broadcastorder", ("", 1, token, 1, EXPIRY)),
            ("replyquote", (uuid,)),
            ("acceptquotewallet", self.own_request),
            ("stakelock", (1000,)),
            ("delegatestake", (1000, reply_key)),
            ("stakeunlock", (1000,)),
            ("redelegatestake", (reply_key, reply_key)),
            ("compounddelegations", ()),
            # Nothing to compound must not read as success either.
            ("compounddelegations", ("", NOTHING_TO_COMPOUND)),
        ):
            self.log.info(f"  {method}")
            assert_raises_rpc_error(-13, NEEDS_UNLOCK, getattr(full, method), *args)
            assert_equal(self.state(full), before)
        # replycandidate has its own wording, and checks before taking a coin.
        assert_raises_rpc_error(-4, "wallet is locked", full.replycandidate, reply_key)
        assert is_pending(), "a refused replyquote took the pending request"
        assert_equal(node.listquotes(own_uuid), quotes)

        full.walletpassphrase("pass", 600)
        assert_equal(full.getblsctseed(), seed)
        assert_equal(full.deriveblsctspendingkey(blinding_key, self.address), spending_key)
        assert_raises_rpc_error(-4, "address may not belong to this wallet",
                                full.deriveblsctspendingkey, blinding_key, foreign)
        full.replyquote(uuid)
        self.wait_until(lambda: len(peer.listquotes(uuid)) == 1, timeout=30)

    def check_non_blsct(self, token, nft):
        self.log.info("A non-BLSCT wallet cannot send")
        node = self.nodes[0]
        for name, disabled in (("plain", False), ("keyless", True)):
            node.createwallet(wallet_name=name, blsct=False, blank=True, disable_private_keys=disabled)
        plain = node.get_wallet_rpc("plain")
        keyless = node.get_wallet_rpc("keyless")

        for reloaded in (False, True):
            self.log.info(f"  reloaded: {reloaded}")
            if reloaded:
                # Loading it again leaves it with no key manager.
                for name in ("plain", "keyless"):
                    node.unloadwallet(name)
                    node.loadwallet(name)
            for method, args in (
                ("aggregatesend", (self.address, 1)),
                ("sendtoaddress", (self.address, 1)),
                ("sendtoblsctaddress", (self.address, 1)),
                ("sendtokentoblsctaddress", (token, self.address, 1)),
                ("sendnfttoblsctaddress", (nft, 1, self.address)),
            ):
                assert_raises_rpc_error(-4, ONLY_BLSCT, getattr(plain, method), *args)
            assert_raises_rpc_error(-4, ONLY_BLSCT, keyless.aggregatesend, self.address, 1)
            assert_raises_rpc_error(-4, "Private keys are disabled", keyless.sendtoblsctaddress, self.address, 1)


if __name__ == '__main__':
    BLSCTAuditWalletRPCsTest(__file__).main()
