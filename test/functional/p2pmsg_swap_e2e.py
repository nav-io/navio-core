#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Funded two-node end-to-end RFQ atomic swap.

Node 1 (maker) holds a minted token and offers it for NAV. Node 0 (taker) holds
NAV and wants the token. The full bus flow runs across the wire:

  maker  setswapintent           offer token, receive NAV
  taker  requestquote            broadcast RFQ_REQ over the bus
  maker  (node matches inbound)  listpendingquoterequests surfaces it
  maker  replyquote              build + send the maker half (RFQ_QUOTE)
  taker  (quote arrives)         listquotes shows it
  taker  acceptquotewallet       build taker half, combine, broadcast swap

Then we mine and assert the swap confirms on-chain on both nodes.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class P2PMsgSwapE2ETest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        args = ["-p2pmsg=1", "-p2pmsgpowbits=1"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def gb(self, node, addr, num, batch=4):
        r = num
        while r > 0:
            t = min(batch, r)
            self.generatetoblsctaddress(node, t, addr)
            r -= t

    def check_taker_swap(self, taker, txid, sell_cost):
        tx = taker.gettransaction(txid)
        assert_equal(tx["fee"], 0)
        assert_equal(tx["amount"], -sell_cost)
        assert "fee_may_include_other_senders" not in tx
        sends = [d for d in tx["details"] if d["category"] == "send"]
        assert_equal(len(sends), 1)
        assert_equal(sends[0]["fee"], 0)
        assert_equal(sends[0]["amount"], -sell_cost)

    def run_test(self):
        taker_n, maker_n = self.nodes[0], self.nodes[1]
        self.connect_nodes(0, 1)

        # An output-storage taker (the BLSCT default, pinned here): recording
        # the swap mirrors its received token output into the wallet's outputs
        # (MirrorBlsctBroadcast), where only TxTrustCoversOutput keeps it
        # unspendable until the swap confirms.
        taker_n.createwallet(wallet_name="taker", blsct=True, storage_output=True)
        maker_n.createwallet(wallet_name="maker", blsct=True)
        taker = taker_n.get_wallet_rpc("taker")
        maker = maker_n.get_wallet_rpc("maker")
        taker_addr = taker.getnewaddress(label="", address_type="blsct")
        maker_addr = maker.getnewaddress(label="", address_type="blsct")

        # Fund the taker with NAV.
        self.gb(taker_n, taker_addr, 110)
        # Fund the maker with NAV (for token + swap fees) and mint a token.
        self.gb(maker_n, maker_addr, 110)
        self.sync_all()
        token = maker.createtoken({"name": "SWAPTOK"}, 1000)
        tid = token["tokenId"]
        self.gb(maker_n, maker_addr, 1)
        # Mint in two separate transactions so the maker's token balance is
        # SPLIT across two coins (3 + 2). The maker half must then gather more
        # than one input to fund a 5-token quote: input gathering that stops
        # after a single candidate (the nAmountLimit=0 bug) fails here with
        # "Not enough of the pay token".
        maker.minttoken(tid, maker_addr, 3)
        self.gb(maker_n, maker_addr, 1)
        maker.minttoken(tid, maker_addr, 2)
        self.gb(maker_n, maker_addr, 2)
        self.sync_all()
        assert maker.gettokenbalance(tid) >= 5, maker.gettokenbalance(tid)

        one = 100000000  # 1 token / 1 NAV in base units

        # Maker offers the token for NAV (price 0.1 NAV/token), sizes 1..5 tokens.
        maker.setswapintent(tid, "", one, 5 * one, 10000000, 1893456000)

        # Taker asks to buy 5 tokens paying NAV — the full split balance, so
        # the maker's quote half must combine both minted coins.
        res = taker.requestquote(tid, "", 5 * one, 1893456000)
        uuid = res["uuid"]

        # Maker's node matches the inbound request; build + send the quote.
        self.wait_until(lambda: len(maker.listpendingquoterequests()) >= 1, timeout=30)
        assert_equal(maker.listpendingquoterequests()[0]["uuid"], uuid)

        # A reply that fails, here from a wallet on the maker's node with none
        # of the token, leaves the request pending for another attempt.
        maker_n.createwallet(wallet_name="empty", blsct=True)
        empty = maker_n.get_wallet_rpc("empty")
        for _ in range(2):
            assert_raises_rpc_error(-6, "Not enough of the pay token", empty.replyquote, uuid)
            assert_equal([p["uuid"] for p in maker.listpendingquoterequests()], [uuid])
        maker.replyquote(uuid)
        # A successful reply consumes it.
        assert_equal(maker.listpendingquoterequests(), [])
        assert_raises_rpc_error(-8, "no pending request with that uuid", maker.replyquote, uuid)

        # Taker collects the quote and accepts it.
        self.wait_until(lambda: len(taker.listquotes(uuid)) >= 1, timeout=30)
        quote = taker.listquotes(uuid)[0]

        # A quote whose half cannot be broadcast fails the accept late, after
        # the request was claimed: its half carries far more fee than a swap
        # needs, but does not balance against the taker's. The failure must
        # hand the request back: retrying the same quote reaches the broadcast
        # again rather than "unknown quote", and the genuine quote below can
        # still be accepted.
        raw = maker.createblsctrawtransaction([], [{"address": maker_addr, "amount": 1000}])
        bad_half = maker.signblsctrawtransaction(maker.fundblsctrawtransaction(raw, None, False, 10000000))
        bad_quote_id = "%064x" % 1
        assert taker_n.addrfqquote(uuid, bad_quote_id, quote["fill"], quote["sell_cost"], bad_half)
        for _ in range(2):
            assert_raises_rpc_error(-25, "failed-signature-check", taker.acceptquotewallet, uuid, bad_quote_id,
                                    quote["sell_cost"], quote["fill"])
            assert_equal(len(taker.listquotes(uuid)), 2)
        # The raw acceptquote claims the request the same way: its failure
        # must release the claim too, or the accept below finds it taken.
        assert_raises_rpc_error(-22, "taker half decode failed", taker_n.acceptquote, uuid, bad_quote_id, "00")

        trusted_before = Decimal(str(taker.getbalances()["mine"]["trusted"]))
        assert_equal(taker.gettokenbalance(tid), 0)

        # Slippage bounds: accept exactly the quoted terms (max_pay=sell_cost,
        # min_recv=fill). A worse quote would be rejected by these bounds.
        txid = taker.acceptquotewallet(uuid, quote["quote_id"],
                                       quote["sell_cost"], quote["fill"])
        self.log.info("swap txid=%s" % txid)

        # Confirm on-chain.
        self.wait_until(lambda: txid in taker_n.getrawmempool(), timeout=20)

        # acceptquotewallet records the swap as the taker's own: its NAV
        # change is trusted at once, less only the sell cost (the taker pays
        # no fee). When only the sync callback adds the swap, the maker's
        # inputs leave it untrusted until it confirms. The received token is
        # funded by the maker's inputs alone, so it is not trusted yet.
        taker_n.syncwithvalidationinterfacequeue()
        balances = taker.getbalances()["mine"]
        assert_equal(balances["untrusted_pending"], 0)
        trusted = trusted_before - Decimal(quote["sell_cost"]) / one
        assert_equal(Decimal(str(balances["trusted"])), trusted)
        assert_equal(taker.gettokenbalance(tid), 0)
        # Nor can the received token be spent yet, though the wallet holds NAV
        # for the fee: it is the taker's only coin of the token.
        fill = Decimal(quote["fill"]) / one
        assert_raises_rpc_error(-6, "Not enough funds available", taker.sendtokentoblsctaddress,
                                tid, taker.getnewaddress(label="", address_type="blsct"), fill)

        # The maker's half funds the whole swap fee, so the taker reports no
        # fee and the full sell cost as sent. Taking the maker's fee as its own
        # moved that fee out of the amount. What the taker paid survives a
        # wallet reload.
        sell_cost = Decimal(quote["sell_cost"]) / one
        self.check_taker_swap(taker, txid, sell_cost)
        taker.unloadwallet()
        taker_n.loadwallet("taker")
        self.check_taker_swap(taker, txid, sell_cost)

        # A chained NAV send of the whole trusted balance needs the swap's
        # change: the other coins alone fall short of it.
        swap_outputs = {out["hash"] for out in taker_n.getrawtransaction(txid, True)["vout"]}
        other_coins = sum(Decimal(str(u["amount"])) for u in taker.listblsctunspent(0) if u["outid"] not in swap_outputs)
        assert other_coins < trusted, "the taker can fund the chained send without the swap's change"
        taker.sendtoblsctaddress(taker.getnewaddress(label="", address_type="blsct"), trusted, "", False, True)

        # Pin the split: the maker half must have combined BOTH token coins
        # (plus a NAV fee coin), the taker at least one NAV coin — so the
        # combined swap carries >= 4 inputs. Without this, coin-selection
        # changes (e.g. minttoken merging its own change) could quietly turn
        # the split-balance setup above into a single-coin swap that covers
        # nothing.
        swap_prevouts = {vin["outid"] for vin in taker_n.getrawtransaction(txid, True)["vin"]}
        swap_vin = len(swap_prevouts)
        assert swap_vin >= 4, f"expected a multi-input swap, got {swap_vin} inputs"

        blocks = self.generatetoblsctaddress(taker_n, 1, taker_addr)
        self.sync_all()
        # The miner merges the swap and the chained send into one block tx
        # under a new txid, so look for the swap's inputs rather than its id.
        assert_equal(taker_n.getrawmempool(), [])
        block_prevouts = {vin["outid"] for tx in taker_n.getblock(blocks[0], 2)["tx"] for vin in tx["vin"] if "outid" in vin}
        assert swap_prevouts <= block_prevouts, "swap not in the mined block"
        # Once the swap confirms, the received token is trusted and spendable
        # too.
        assert_equal(Decimal(str(taker.gettokenbalance(tid))), fill)
        taker.sendtokentoblsctaddress(tid, taker.getnewaddress(label="", address_type="blsct"), fill)

        self.log.info("two-node RFQ atomic swap confirmed on-chain OK")

        # NAV-pay fee headroom: an offer of (almost) a whole NAV coin must
        # still build — the fee comes on top of pay_amount from the same
        # token, so the maker needs a second coin for it. 6 NAV split 5 + 1,
        # offering 5, failed with "failed to build order half" when input
        # gathering stopped at the bare requirement.
        maker2_n = maker_n
        maker2_n.createwallet(wallet_name="maker2", blsct=True)
        maker2 = maker2_n.get_wallet_rpc("maker2")
        maker2_addr = maker2.getnewaddress(label="", address_type="blsct")
        maker.sendtoblsctaddress(maker2_addr, 5)
        self.gb(maker_n, maker_addr, 1)
        maker.sendtoblsctaddress(maker2_addr, 1)
        self.gb(maker_n, maker_addr, 2)
        self.sync_all()
        assert_equal(maker2.getbalance(), 6)

        # NB: broadcastorder amounts are RPCArg::Type::AMOUNT (decimal), not
        # raw base units like requestquote's size.
        res = maker2.broadcastorder("", 5.0, tid, 1, 1893456000)
        assert res, "NAV-pay order across a 5+1 split failed to build"
        self.log.info("NAV-pay order with fee headroom across split coins OK")

        # Same headroom on replyquote's NAV-pay path. Paying a 5 NAV fill, the
        # 5 NAV coin covers the fill exactly, so the quote half only builds
        # once the retry loop adds the 1 NAV coin as a fee spare. (The order
        # above built its half without spending anything.)
        maker2.setswapintent("", tid, one, 5 * one, 10000000, 1893456000)
        uuid2 = taker.requestquote("", tid, 5 * one, 1893456000)["uuid"]
        self.wait_until(lambda: uuid2 in [p["uuid"] for p in maker2.listpendingquoterequests()], timeout=30)
        quote_id = maker2.replyquote(uuid2)
        self.wait_until(lambda: quote_id in [q["quote_id"] for q in taker.listquotes(uuid2)], timeout=30)
        self.log.info("NAV-pay quote with fee headroom across split coins OK")

        # A reply that fails after it drew its receive address, here for want
        # of the fee on top of the amount, leaves the request pending too.
        maker_n.createwallet(wallet_name="short", blsct=True)
        short = maker_n.get_wallet_rpc("short")
        short_addr = short.getnewaddress(label="", address_type="blsct")
        maker.sendtoblsctaddress(short_addr, 5)
        self.gb(maker_n, maker_addr, 1)
        self.sync_all()
        uuid3 = taker.requestquote("", tid, 5 * one, 1893456000)["uuid"]
        self.wait_until(lambda: uuid3 in [p["uuid"] for p in maker.listpendingquoterequests()], timeout=30)
        assert_raises_rpc_error(-4, "failed to build quote half", short.replyquote, uuid3)
        assert uuid3 in [p["uuid"] for p in maker.listpendingquoterequests()]
        maker.sendtoblsctaddress(short_addr, 1)
        self.gb(maker_n, maker_addr, 2)
        self.sync_all()
        quote_id3 = short.replyquote(uuid3)
        self.wait_until(lambda: quote_id3 in [q["quote_id"] for q in taker.listquotes(uuid3)], timeout=30)

        # A half that is already mined is refused without a reason from the
        # mempool; the accept still says why. The half carries far more fee
        # than a swap needs.
        raw = maker.createblsctrawtransaction([], [{"address": maker_addr, "amount": 1000}])
        mined_half = maker.signblsctrawtransaction(maker.fundblsctrawtransaction(raw, None, False, 10000000))
        maker_n.sendrawtransaction(mined_half)
        self.generatetoblsctaddress(maker_n, 1, maker_addr)
        quote = next(q for q in taker.listquotes(uuid2) if q["quote_id"] == quote_id)
        assert taker_n.addrfqquote(uuid2, "%064x" % 2, quote["fill"], quote["sell_cost"], mined_half)
        assert_raises_rpc_error(-25, "Transaction already in block chain", taker.acceptquotewallet,
                                uuid2, "%064x" % 2, quote["sell_cost"], quote["fill"])


if __name__ == "__main__":
    P2PMsgSwapE2ETest(__file__).main()
