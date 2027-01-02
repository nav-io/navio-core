#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An RFQ swap whose taker half needs more coins than the fee covers.

The maker's half pays the fee of the whole swap, with room for a taker half of
up to candidate_weight bytes. Each coin the taker spends adds to that half, so
acceptquotewallet must refuse a half that no longer fits and say what to do,
rather than leave the mempool to refuse the swap. It refuses a quote that pays
too little as well.
"""

from decimal import Decimal
import re

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

COIN = 100000000
EXPIRY = 1893456000


class P2PMsgSwapManyCoinsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        # No cover: the coins each wallet holds stay the ones set up below.
        args = ["-p2pmsg=1", "-p2pmsgpowbits=1", "-aggregatesends=0", "-servecandidates=0"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, node, addr, num):
        while num > 0:
            batch = min(4, num)
            self.generatetoblsctaddress(node, batch, addr)
            num -= batch

    def wallet_state(self, wallet):
        return (
            sorted((u["outid"], u["amount"]) for u in wallet.listblsctunspent(0)),
            wallet.getbalances()["mine"],
            len(wallet.listtransactions("*", 100)),
        )

    def refused_as_too_large(self, accept, quote_id, coins):
        """Expect the refusal of a taker half spending `coins` coins, and
        return the bytes it adds and the fixed estimate of them that a quote
        normally pays the fee for (CANDIDATE_WEIGHT_ESTIMATE)."""
        try:
            accept(quote_id)
        except JSONRPCException as e:
            assert_equal(e.error["code"], -4)
            found = re.search(
                r"adds (\d+) bytes to the swap, spending (\d+) coins, more than the (\d+) bytes "
                r"a quote normally pays the fee for\. Combine your coins first, then accept again",
                e.error["message"])
            assert found, e.error["message"]
            added, spending, allowed = map(int, found.groups())
            assert_equal(spending, coins)
            assert added > allowed, e.error["message"]
            return added, allowed
        raise AssertionError("the oversized taker half was accepted")

    def run_test(self):
        taker_n, maker_n = self.nodes[0], self.nodes[1]
        self.connect_nodes(0, 1)
        taker_n.createwallet(wallet_name="taker", blsct=True, storage_output=True)
        maker_n.createwallet(wallet_name="maker", blsct=True, storage_output=True)
        taker = taker_n.get_wallet_rpc("taker")
        maker = maker_n.get_wallet_rpc("maker")
        taker_addr = taker.getnewaddress(label="", address_type="blsct")
        maker_addr = maker.getnewaddress(label="", address_type="blsct")

        self.mine(maker_n, maker_addr, 110)
        token = maker.createtoken({"name": "SWAPTOK"}, 1000)["tokenId"]
        self.mine(maker_n, maker_addr, 1)
        maker.minttoken(token, maker_addr, 100)
        self.mine(maker_n, maker_addr, 1)
        # Six coins of 1 NAV each, so paying 5.5 NAV takes all of them.
        for _ in range(6):
            maker.sendtoblsctaddress(taker_addr, 1)
        self.mine(maker_n, maker_addr, 2)
        self.sync_all()
        assert_equal(len(taker.listblsctunspent()), 6)

        maker.setswapintent(token, "", COIN, 10 * COIN, COIN, EXPIRY)
        uuid = taker.requestquote(token, "", 55 * COIN // 10, EXPIRY)["uuid"]
        self.wait_until(lambda: uuid in [p["uuid"] for p in maker.listpendingquoterequests()], timeout=30)
        quote_id = maker.replyquote(uuid)
        self.wait_until(lambda: len(taker.listquotes(uuid)) >= 1, timeout=30)
        quote = taker.listquotes(uuid)[0]
        assert_equal(quote["quote_id"], quote_id)

        # A quote that pays no fee at all: a cover candidate, which has none.
        reply_key = taker_n.mintp2pmsgreplykey(600)["reply_pubkey"]
        unpaid_half = maker.replycandidate(reply_key)["hex"]
        unpaid_id = "%064x" % 1
        assert taker_n.addrfqquote(uuid, unpaid_id, quote["fill"], quote["sell_cost"], unpaid_half)

        def accept(chosen):
            return taker.acceptquotewallet(uuid, chosen, quote["sell_cost"], quote["fill"])

        self.log.info("a taker half too large for the quote is refused")
        before = self.wallet_state(taker)
        # Twice: the first refusal must hand the claim on the request back.
        refusals = []
        for _ in range(2):
            refusals.append(self.refused_as_too_large(accept, quote_id, coins=6))
            assert_equal(len(taker.listquotes(uuid)), 2)
        assert_equal(refusals[0], refusals[1])
        # Combining coins cannot save a quote that pays this little.
        assert_raises_rpc_error(-25, "does not pay enough fee for this swap", accept, unpaid_id)
        assert_equal(self.wallet_state(taker), before)
        assert_equal(taker_n.getrawmempool(), [])

        self.log.info("the same quote is accepted once two coins are combined")
        taker.consolidate(1, 2)
        self.sync_mempools()
        self.mine(maker_n, maker_addr, 1)
        self.sync_all()
        coins = {u["outid"] for u in taker.listblsctunspent()}
        assert_equal(len(coins), 5)
        # A half within the usual size leaves only the quote to blame.
        assert_raises_rpc_error(-25, "does not pay enough fee for this swap", accept, unpaid_id)

        # Five coins with change is the most that fits.
        txid = accept(quote_id)
        spent = {vin["outid"] for vin in taker_n.getrawtransaction(txid, True)["vin"]}
        assert_equal(spent & coins, coins)
        self.wait_until(lambda: txid in maker_n.getrawmempool(), timeout=30)
        self.mine(maker_n, maker_addr, 1)
        self.sync_all()
        assert_equal(taker_n.getrawmempool(), [])
        assert_equal(Decimal(str(taker.gettokenbalance(token))), Decimal(quote["fill"]) / COIN)

        self.log.info("a token paid with too many coins is combined by one send to self")
        # On top of the 5.5 just bought, so paying 11 takes every coin.
        for _ in range(6):
            maker.sendtokentoblsctaddress(token, taker_addr, 1)
        self.mine(maker_n, maker_addr, 2)
        self.sync_all()
        maker.setswapintent("", token, COIN, 20 * COIN, COIN, EXPIRY)
        uuid = taker.requestquote("", token, 11 * COIN, EXPIRY)["uuid"]
        self.wait_until(lambda: uuid in [p["uuid"] for p in maker.listpendingquoterequests()], timeout=30)
        quote_id = maker.replyquote(uuid)
        self.wait_until(lambda: len(taker.listquotes(uuid)) >= 1, timeout=30)
        quote = taker.listquotes(uuid)[0]
        self.refused_as_too_large(accept, quote_id, coins=7)
        # The swap above left the taker the NAV to pay this send's fee.
        taker.sendtokentoblsctaddress(token, taker_addr, quote["sell_cost"] // COIN)
        self.sync_mempools()
        self.mine(maker_n, maker_addr, 1)
        self.sync_all()
        txid = accept(quote_id)
        self.wait_until(lambda: txid in maker_n.getrawmempool(), timeout=30)


if __name__ == "__main__":
    P2PMsgSwapManyCoinsTest(__file__).main()
