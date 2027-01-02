#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""listunspent/listtransactions on BLSCT output-storage wallets.

Under WALLET_FLAG_BLSCT_OUTPUT_STORAGE a locally-created send is kept in
mapWallet and its outputs are mirrored into mapOutputs, so the change of a send
is known to the wallet twice. This test pins how the listing RPCs present it:

* listunspent lists every output once (unique outids), renders every BLSCT
  coin with its nv1 address, and its amounts sum to the trusted plus
  untrusted-pending balance getbalances reports -- the same dedup rule
  GetBlsctBalance() uses.
* listtransactions/listsinceblock rows that come from mapOutputs alone carry
  the txid of the transaction holding the output, never their `outid` under
  that name, and any `txid` a row carries resolves via gettransaction.
* listreceivedbyaddress lists only transaction ids under `txids`, and the
  output ids separately under `outputs`: an unconfirmed receive names the
  mempool tx, a confirmed one the block tx that carries it.
* A chain of sends the miner merges into one block tx under a new txid: the
  wallet matches its sends to the block tx, and the final change is listed
  once by listunspent, never as a history row of its own, and the history
  sums to the balance in listtransactions and listsinceblock.
* A send that left the mempool unmined: its CWalletTx is neither confirmed
  nor in the mempool, and the history lists it through that CWalletTx only,
  without a second, output-storage row for an output it created. Its outputs
  are not in the balance, and listunspent does not list them either.
* A third-party payment to our change address, mined in one block tx with a
  send of ours, is listed as received, and our own change is not.
* The change of a send made by another copy of the wallet, merged with one of
  ours, is not listed as received.
* getblsctrecoverydata and getblsctrecoverydatawithnonce take the txid of a
  transaction the wallet does not hold, and list its stored outputs of it.
"""

from collections import Counter
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

SEND_AMOUNT = Decimal("10.00000000")
CHAIN_LENGTH = 3
NOT_FOUND = "Transaction or outpoint not found in wallet"
VOUT_UNKNOWN = "vout is not known for stored outputs: pass the output id instead"


def to_dec(value):
    return Decimal(str(value))


class BlsctOutputStorageRpcListingTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        # Plain sends: the chain below is merged by the miner, not by
        # aggregation with cover candidates.
        self.extra_args = [["-aggregatesends=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def generate_blsct_blocks(self, address, num_blocks, batch_size=10):
        remaining = num_blocks
        while remaining > 0:
            to_generate = min(batch_size, remaining)
            self.generatetoblsctaddress(self.nodes[0], to_generate, address)
            remaining -= to_generate

    def check_listunspent(self, wallet, label):
        balances = wallet.getbalances()["mine"]
        expected = to_dec(balances["trusted"]) + to_dec(balances["untrusted_pending"])
        unspent = wallet.listunspent(0)
        outids = [u["outid"] for u in unspent]
        self.log.info(f"[{label}] listunspent(0): {len(unspent)} entries, "
                      f"{len(set(outids))} unique, sum={sum(to_dec(u['amount']) for u in unspent)}, "
                      f"trusted+untrusted_pending={expected}")
        assert_equal(len(outids), len(set(outids)))
        for u in unspent:
            assert "address" in u, f"BLSCT coin {u['outid']} listed without an address"
        assert_equal(sum(to_dec(u["amount"]) for u in unspent), expected)

        # minconf=1 must list exactly the confirmed subset.
        confirmed = wallet.listunspent()
        assert_equal(sorted(u["outid"] for u in confirmed),
                     sorted(u["outid"] for u in unspent if u["confirmations"] >= 1))

        # The address filter must find each coin under the address it is
        # listed with, and only those coins.
        for address in {u["address"] for u in unspent}:
            filtered = wallet.listunspent(0, 9999999, [address])
            assert_equal(sorted(u["outid"] for u in filtered),
                         sorted(u["outid"] for u in unspent if u["address"] == address))
            # The limits count only the coins the filter keeps: a coin at
            # another address does not use up maximumCount or minimumSumAmount.
            limited = wallet.listunspent(0, 9999999, [address], True, {"maximumCount": 1})
            assert_equal(len(limited), 1)
            assert_equal(limited[0]["address"], address)
            smallest = min(to_dec(u["amount"]) for u in filtered)
            # Every coin reaches the smallest one's amount, so the listing
            # stops after its first coin.
            limited = wallet.listunspent(0, 9999999, [address], True, {"minimumSumAmount": smallest})
            assert_equal(len(limited), 1)
            assert_equal(limited[0]["address"], address)
            if len(filtered) > 1:
                self.sum_limit_stopped_early = True

        # Amount filters are applied to the recovered BLSCT amount.
        biggest = max(to_dec(u["amount"]) for u in unspent)
        assert_equal(sorted(u["outid"] for u in wallet.listunspent(0, 9999999, [], True, {"minimumAmount": biggest})),
                     sorted(u["outid"] for u in unspent if to_dec(u["amount"]) >= biggest))

        # maximumCount and minimumSumAmount limit the whole listing, not each
        # of the coin lists (wallet txs, output storage) it is merged from.
        for count in sorted({1, 2, len(unspent) - 1, len(unspent), len(unspent) + 1} - {0}):
            limited = wallet.listunspent(0, 9999999, [], True, {"maximumCount": count})
            assert_equal(len(limited), min(count, len(unspent)))
            assert set(u["outid"] for u in limited) <= set(outids)
        smallest = min(to_dec(u["amount"]) for u in unspent)
        for target in (smallest, (expected / 2).quantize(Decimal("0.00000001"))):
            limited = wallet.listunspent(0, 9999999, [], True, {"minimumSumAmount": target})
            limited_sum = sum(to_dec(u["amount"]) for u in limited)
            # Listing stops at the first coin that brings the sum to the
            # target: for the smallest coin's amount, that is the first coin.
            assert limited_sum >= target, f"[{label}] minimumSumAmount {target}: listed only {limited_sum}"
            assert limited_sum - to_dec(limited[-1]["amount"]) < target, f"[{label}] minimumSumAmount {target}: listed {limited_sum} in {len(limited)} coins"

        # An unconfirmed coin's mempool ancestry is found from its outid.
        for u in unspent:
            if u["confirmations"] == 0:
                assert_greater_than(u.get("ancestorcount", 0), 0)
        return unspent

    def check_txids(self, wallet, rows, label):
        output_storage_rows = 0
        for e in rows:
            if "outid" in e:
                assert e.get("txid") != e["outid"], f"[{label}] row reports its outid as txid: {e}"
            if e.get("output_storage"):
                output_storage_rows += 1
            if "txid" in e:
                assert_equal(wallet.gettransaction(e["txid"])["txid"], e["txid"])
        return output_storage_rows

    def history_sum(self, rows):
        """Balance delta the rows describe: the amounts, plus each send's fee
        once per txid (it is repeated on every send row of a tx)."""
        fees = {e["txid"]: to_dec(e["fee"]) for e in rows if e["category"] == "send"}
        return sum(to_dec(e["amount"]) for e in rows) + sum(fees.values())

    def check_history(self, wallet, start_block, label):
        """listtransactions and listsinceblock list no output twice and sum to
        the balance."""
        balances = wallet.getbalances()["mine"]
        total = sum(to_dec(balances[k]) for k in ("trusted", "untrusted_pending", "immature"))
        rows = wallet.listtransactions("*", 100000, 0, True)
        since = wallet.listsinceblock(start_block)["transactions"]
        for name, listed in (("listtransactions", rows), ("listsinceblock", since)):
            keys = Counter((e.get("txid"), e.get("outid"), e.get("vout"), e["category"]) for e in listed)
            dupes = [k for k, n in keys.items() if n > 1]
            assert_equal(dupes, [])
            outids = Counter(e["outid"] for e in listed if "outid" in e)
            assert_equal([k for k, n in outids.items() if n > 1], [])
            self.check_txids(wallet, listed, f"{label} {name}")
        self.log.info(f"[{label}] history sum={self.history_sum(rows)} balance={total}")
        assert_equal(self.history_sum(rows), total)
        return rows, since

    def test_payment_to_change_address(self, sender, receiver, sender_addr):
        self.log.info("A payment to our change address is listed as received")
        start_block = self.nodes[0].getbestblockhash()
        address = receiver.getrawchangeaddress()
        sender.sendtoblsctaddress(address, SEND_AMOUNT)
        mempool = self.nodes[0].getrawmempool()
        assert_equal(len(mempool), 1)
        txid = mempool[0]
        self.generate_blsct_blocks(sender_addr, 1)
        rows = [e for e in receiver.listtransactions("*", 100000, 0, True) if e.get("txid") == txid]
        assert_equal([(e["category"], to_dec(e["amount"])) for e in rows], [("receive", SEND_AMOUNT)])
        since = [e for e in receiver.listsinceblock(start_block)["transactions"] if e.get("txid") == txid]
        assert_equal([(e["category"], to_dec(e["amount"])) for e in since], [("receive", SEND_AMOUNT)])
        assert_equal(to_dec(receiver.gettransaction(txid)["amount"]), SEND_AMOUNT)
        assert_equal(to_dec(receiver.getreceivedbyaddress(address)), SEND_AMOUNT)

    def test_payment_to_change_address_in_merged_send(self, sender, sender_addr):
        node = self.nodes[0]
        self.log.info("A payment to our change address mined in one block tx with our own send is listed")
        node.createwallet(wallet_name="own_merge", blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc("own_merge")
        sender.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), 3 * SEND_AMOUNT)
        self.generate_blsct_blocks(sender_addr, 1)
        start_block = node.getbestblockhash()

        change_addr = wallet.getrawchangeaddress()
        wallet.sendtoblsctaddress(sender_addr, SEND_AMOUNT)
        payment_outid = sender.sendtoblsctaddress(change_addr, SEND_AMOUNT)
        # The payment is another wallet's tx: wait for this one to see it.
        node.syncwithvalidationinterfacequeue()
        unconfirmed = [u for u in wallet.listunspent(0) if u["confirmations"] == 0]
        assert_equal(len(unconfirmed), 2)
        own_change = [u for u in unconfirmed if u["outid"] != payment_outid]
        assert_equal(len(own_change), 1)
        assert_equal(own_change[0]["address"], change_addr)
        change_outid = own_change[0]["outid"]
        change_amount = to_dec(own_change[0]["amount"])

        self.generate_blsct_blocks(sender_addr, 1)
        block_txids = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(block_txids), 2)
        merged_txid = block_txids[1]
        for outid in (payment_outid, change_outid):
            assert_equal(node.gettxfromoutputhash(outid)["txid"], merged_txid)

        # The change address is only listed by listreceivedbyaddress once it
        # has a label.
        wallet.setlabel(change_addr, "payments")

        def check(wallet):
            # The funding and the payment are the only receives: our own change
            # is not one.
            for listed, amounts in (
                (wallet.listtransactions("*", 100000, 0, True), [SEND_AMOUNT, 3 * SEND_AMOUNT]),
                (wallet.listsinceblock(start_block)["transactions"], [SEND_AMOUNT]),
            ):
                receives = [e for e in listed if e["category"] == "receive"]
                assert_equal(sorted(to_dec(e["amount"]) for e in receives), amounts)
                assert_equal([(e["txid"], to_dec(e["amount"])) for e in receives if e.get("outid") == payment_outid],
                             [(merged_txid, SEND_AMOUNT)])
            assert_equal(to_dec(wallet.gettransaction(merged_txid)["amount"]), SEND_AMOUNT)
            # Our own change pays the same shared change subaddress, and these
            # two count it through our CWalletTx.
            assert_equal(to_dec(wallet.getreceivedbyaddress(change_addr)), change_amount + SEND_AMOUNT)
            rows = wallet.listreceivedbyaddress(1, False, True, change_addr)
            assert_equal(len(rows), 1)
            assert_equal(sorted(rows[0]["outputs"]), sorted([change_outid, payment_outid]))
            assert payment_outid in [u["outid"] for u in wallet.listunspent()]

        check(wallet)
        node.unloadwallet("own_merge")
        node.loadwallet("own_merge")
        check(node.get_wallet_rpc("own_merge"))
        node.unloadwallet("own_merge")

    def test_merged_sibling_change_hidden(self, sender, sender_addr, receiver_addr):
        node = self.nodes[0]
        self.log.info("Change of a sibling wallet's send merged with ours is hidden from received listings")
        node.createwallet(wallet_name="copy_a", blsct=True, storage_output=True)
        copy_a = node.get_wallet_rpc("copy_a")
        node.createwallet(wallet_name="copy_b", blsct=True, storage_output=False, seed=copy_a.getblsctseed())
        copy_b = node.get_wallet_rpc("copy_b")

        fund_addr = copy_a.getnewaddress(label="", address_type="blsct")
        sender.sendtoblsctaddress(fund_addr, 3 * SEND_AMOUNT)
        sender.sendtoblsctaddress(fund_addr, 3 * SEND_AMOUNT)
        self.generate_blsct_blocks(sender_addr, 1)
        start_block = node.getbestblockhash()

        assert_equal(len(copy_a.listunspent()), 2)
        assert_equal(len(copy_b.listunspent()), 2)

        # copy_a spends one of the two confirmed UTXOs and goes offline before
        # copy_b spends the other.
        copy_a.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
        node.unloadwallet("copy_a")
        node.syncwithvalidationinterfacequeue()

        # copy_b observes copy_a's mempool send via transactionAddedToMempool:
        # one confirmed UTXO remains, and copy_a's unconfirmed change is
        # locked so copy_b must spend the remaining confirmed UTXO.
        assert_equal(len(copy_b.listunspent(1)), 1)
        unconf_b = [u for u in copy_b.listunspent(0) if u["confirmations"] == 0]
        assert_equal(len(unconf_b), 1)
        change_a_amount = to_dec(unconf_b[0]["amount"])
        change_a_addr = unconf_b[0]["address"]
        change_a_outid = unconf_b[0]["outid"]
        copy_b.lockunspent(False, [{"outid": u["outid"]} for u in unconf_b])

        before_b = {u["outid"] for u in copy_b.listunspent(0)}
        copy_b.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
        change_b = [u for u in copy_b.listunspent(0) if u["outid"] not in before_b]
        assert_equal(len(change_b), 1)
        change_b_outid = change_b[0]["outid"]
        change_b_addr = change_b[0]["address"]
        assert_equal(change_b_addr, change_a_addr)

        # Mining merges both sends into one block tx. Reloading copy_a learns
        # copy_b's change only in mapOutputs (no CWalletTx, because copy_a's
        # spent input is already tracked in copy_a's mapTxSpends), while the
        # other confirmed UTXO's m_spent_by records merged_txid.
        self.generate_blsct_blocks(sender_addr, 1)
        block_txids = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(block_txids), 2)
        merged_txid = block_txids[1]
        assert_equal(node.gettxfromoutputhash(change_b_outid)["txid"], merged_txid)

        node.loadwallet("copy_a")
        copy_a = node.get_wallet_rpc("copy_a")

        # copy_b's change is still a spendable coin, but must not appear as
        # received in any listing or gettransaction(merged_txid).
        assert change_b_outid in [u["outid"] for u in copy_a.listunspent()]
        for listed in (
            copy_a.listtransactions("*", 100000, 0, True),
            copy_a.listsinceblock(start_block)["transactions"],
        ):
            assert_equal([e for e in listed if e.get("outid") == change_b_outid], [])
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", copy_a.gettransaction, merged_txid)
        by_outid = copy_a.gettransaction(change_b_outid)
        assert_equal(by_outid["txid"], change_b_outid)
        assert_equal(by_outid["details"], [])
        # Both wallets' change outputs pay to the shared BLSCT change subaddress:
        # getreceivedbyaddress counts copy_a's own CWalletTx change, while
        # copy_b's mapOutputs-only change is excluded.
        assert_equal(to_dec(copy_a.getreceivedbyaddress(change_b_addr)), change_a_amount)
        # listreceivedbyaddress only lists a change address that has a label.
        copy_a.setlabel(change_b_addr, "change")
        rows = copy_a.listreceivedbyaddress(1, False, True, change_b_addr)
        assert_equal([(to_dec(r["amount"]), r["outputs"]) for r in rows], [(change_a_amount, [change_a_outid])])
        assert all(change_b_outid not in r["outputs"] for r in copy_a.listreceivedbyaddress(1, False, True))

        node.unloadwallet("copy_a")
        node.unloadwallet("copy_b")

    def test_merged_chain(self, sender, receiver_addr):
        node = self.nodes[0]
        self.log.info(f"Chain {CHAIN_LENGTH} sends, each spending the previous one's unconfirmed change")
        start_block = node.getbestblockhash()
        txids = []
        for _ in range(CHAIN_LENGTH):
            mempool_before = set(node.getrawmempool())
            sender.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
            new = set(node.getrawmempool()) - mempool_before
            assert_equal(len(new), 1)
            txids.append(new.pop())
        unspent = self.check_listunspent(sender, "chain in mempool")
        change = [u for u in unspent if u["confirmations"] == 0]
        assert_equal(len(change), 1)
        change_outid = change[0]["outid"]

        self.log.info("Mine the chain: the miner merges it into one block tx under a new txid")
        self.generate_blsct_blocks(sender.getnewaddress(label="", address_type="blsct"), 1)
        block_txids = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(block_txids), 2)
        assert not set(txids) & set(block_txids)
        merged_txid = block_txids[1]
        assert_equal(node.gettxfromoutputhash(change_outid)["txid"], merged_txid)
        # The merged block tx holds our change, but it is a send of ours, not a
        # receive: gettransaction does not report the change as received by it.
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", sender.gettransaction, merged_txid)
        # So a lookup of the change by its outid does not name it either.
        assert_equal(sender.gettransaction(change_outid)["txid"], change_outid)
        # The receiver's payments from the chain were named by the chain's
        # mempool txs; confirmed, they are named by the merged block tx.
        received = [r for r in self.receiver.listreceivedbyaddress(1, True, False, receiver_addr)]
        assert_equal(len(received), 1)
        assert merged_txid in received[0]["txids"], received
        assert not set(txids) & set(received[0]["txids"]), received

        unspent = self.check_listunspent(sender, "chain merged")
        assert_equal([u["outid"] for u in unspent if u["outid"] == change_outid], [change_outid])
        assert_greater_than([u for u in unspent if u["outid"] == change_outid][0]["confirmations"], 0)
        rows, since = self.check_history(sender, start_block, "chain merged")
        # The change nets into the send rows; it is never a row of its own.
        for listed in (rows, since):
            assert_equal([e for e in listed if e.get("outid") == change_outid], [])
        sends = [e for e in rows if e["category"] == "send" and e["txid"] in txids]
        assert_equal(sorted(e["txid"] for e in sends), sorted(txids))
        assert all(e["confirmations"] > 0 for e in sends)
        return merged_txid

    def check_recovery_by_txid(self, wallet, txid, nonce):
        """The outputs both recovery RPCs list for a transaction the wallet
        does not hold, each as a lookup by its output id gives it."""
        outputs = wallet.getblsctrecoverydata(txid)["outputs"]
        out_hashes = [o["out_hash"] for o in outputs]
        # Ordered by output id, compared as the node does: from its last byte.
        assert_equal(out_hashes, sorted(set(out_hashes), key=lambda h: bytes.fromhex(h)[::-1]))
        # The index of an output in its transaction is not stored.
        assert_equal([o["vout"] for o in outputs], [0] * len(outputs))
        assert_equal(wallet.getblsctrecoverydatawithnonce(txid, nonce), {"txid": txid, "outputs": outputs})
        for o in outputs:
            assert_equal(wallet.getblsctrecoverydata(o["out_hash"]), {"outputs": [o]})
            assert_equal(wallet.getblsctrecoverydatawithnonce(o["out_hash"], nonce), {"txid": txid, "outputs": [o]})
            # A vout given with an output id is ignored.
            assert_equal(wallet.getblsctrecoverydata(o["out_hash"], 1), {"outputs": [o]})
            assert_equal(wallet.getblsctrecoverydatawithnonce(o["out_hash"], nonce, 1), {"txid": txid, "outputs": [o]})
        assert_raises_rpc_error(-8, VOUT_UNKNOWN, wallet.getblsctrecoverydata, txid, 0)
        assert_raises_rpc_error(-8, VOUT_UNKNOWN, wallet.getblsctrecoverydatawithnonce, txid, nonce, 0)
        # The identity is not a public key.
        assert_raises_rpc_error(-8, "Invalid nonce public key",
                                wallet.getblsctrecoverydatawithnonce, txid, "c0" + "00" * 47)
        return outputs

    def test_recovery_data(self, receiver, receiver_addr, single_txid, merged_txid, nonce):
        self.log.info("Recovery data by the txid of stored outputs")
        outputs = self.check_recovery_by_txid(receiver, single_txid, nonce)
        assert_equal([to_dec(o["amount"]) for o in outputs], [SEND_AMOUNT])
        # The merged block tx pays the receiver several times, beside the
        # sender's change.
        outputs = self.check_recovery_by_txid(receiver, merged_txid, nonce)
        assert_equal([to_dec(o["amount"]) for o in outputs], [SEND_AMOUNT] * CHAIN_LENGTH)
        received = receiver.listreceivedbyaddress(1, True, False, receiver_addr)[0]["outputs"]
        assert set(o["out_hash"] for o in outputs) <= set(received)

        for unknown in ("ab" * 32, "00" * 32):
            assert_raises_rpc_error(-8, NOT_FOUND, receiver.getblsctrecoverydata, unknown)
            assert_raises_rpc_error(-8, NOT_FOUND, receiver.getblsctrecoverydatawithnonce, unknown, nonce)

    def test_merged_self_payment(self, sender, receiver_addr, nonce):
        node = self.nodes[0]
        self.log.info("A self-payment the miner merges with another send")
        self_addr = sender.getnewaddress(label="", address_type="blsct")
        self_outid = sender.sendtoblsctaddress(self_addr, SEND_AMOUNT)
        sender.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
        self.generate_blsct_blocks(sender.getnewaddress(label="", address_type="blsct"), 1)
        block_txids = node.getblock(node.getbestblockhash())["tx"]
        assert_equal(len(block_txids), 2)
        merged_txid = block_txids[1]
        assert_equal(node.gettxfromoutputhash(self_outid)["txid"], merged_txid)
        # The sender's CWalletTx holds the self-payment, so the block tx did
        # not receive it.
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", sender.gettransaction, merged_txid)
        assert_equal(sender.gettransaction(self_outid)["txid"], self_outid)
        # Its rows still record the block tx, so their recovery data is found.
        outputs = self.check_recovery_by_txid(sender, merged_txid, nonce)
        assert self_outid in [o["out_hash"] for o in outputs], outputs
        assert_greater_than(len(outputs), 1)

    def test_restored_wallet(self, receiver, txids):
        node = self.nodes[0]
        self.log.info("A wallet restored from the seed lists the rescanned outputs the same way")
        node.createwallet(wallet_name="restored", blsct=True, storage_output=True, seed=receiver.getblsctseed())
        restored = node.get_wallet_rpc("restored")
        restored.rescanblockchain()
        for txid in txids:
            expected = receiver.gettransaction(txid)
            found = restored.gettransaction(txid)
            assert_equal((found["output_storage"], found["txid"], found["amount"]), (True, txid, expected["amount"]))
            assert_equal(restored.getblsctrecoverydata(txid), receiver.getblsctrecoverydata(txid))

    def test_full_transaction_wallet(self, sender, sender_addr, nonce):
        node = self.nodes[0]
        self.log.info("A wallet holding full transactions looks them up as before")
        node.createwallet(wallet_name="full", blsct=True, storage_output=False)
        full = node.get_wallet_rpc("full")
        outid = sender.sendtoblsctaddress(full.getnewaddress(label="", address_type="blsct"), SEND_AMOUNT)
        txid = node.getrawmempool()[0]
        self.generate_blsct_blocks(sender_addr, 1)
        outputs = full.getblsctrecoverydata(txid)["outputs"]
        assert_greater_than(len(outputs), 1)
        assert_equal([o["vout"] for o in outputs], list(range(len(outputs))))
        ours = [o for o in outputs if o["out_hash"] == outid]
        assert_equal(len(ours), 1)
        assert_equal(full.getblsctrecoverydata(txid, ours[0]["vout"]), {"outputs": ours})
        assert_equal(full.getblsctrecoverydata(outid), {"outputs": ours})
        # The txid reported for an output id is the transaction's.
        with_nonce = full.getblsctrecoverydatawithnonce(outid, nonce)
        assert_equal(with_nonce["txid"], txid)
        assert_equal([o["out_hash"] for o in with_nonce["outputs"]], [outid])
        assert_raises_rpc_error(-8, NOT_FOUND, full.getblsctrecoverydatawithnonce, "ab" * 32, nonce)

    def test_send_out_of_mempool(self, sender):
        node = self.nodes[0]
        self.log.info("A self-send that leaves the mempool unmined")
        start_block = node.getbestblockhash()
        self_addr = sender.getnewaddress(label="", address_type="blsct")
        sender.sendtoblsctaddress(self_addr, SEND_AMOUNT)
        self.check_history(sender, start_block, "self-send in mempool")
        # Drop the mempool and keep the wallet from resubmitting the send.
        self.restart_node(0, extra_args=["-aggregatesends=0", "-persistmempool=0", "-walletbroadcast=0"])
        node = self.nodes[0]
        node.loadwallet("sender")
        sender = node.get_wallet_rpc("sender")
        assert_equal(node.getrawmempool(), [])
        rows = sender.listtransactions("*", 100000, 0, True)
        unconfirmed = [e for e in rows if e["confirmations"] == 0]
        self.log.info(f"rows of the send out of the mempool: {[(e['category'], e['amount'], e.get('output_storage', False)) for e in unconfirmed]}")
        # Listed once, through its CWalletTx: a send row and a receive row for
        # the output paid to the wallet's own address.
        assert_equal(Counter(e["category"] for e in unconfirmed), Counter({"send": 1, "receive": 1}))
        assert not any(e.get("output_storage") for e in unconfirmed)
        self.check_txids(sender, rows, "send out of mempool")
        since = sender.listsinceblock(start_block)["transactions"]
        assert_equal(Counter(e["category"] for e in since if e["confirmations"] == 0), Counter({"send": 1, "receive": 1}))
        # Its outputs are no coins: neither confirmed nor in the mempool, and
        # not in the balance.
        assert_equal([u for u in sender.listunspent(0) if u["confirmations"] == 0], [])
        self.check_listunspent(sender, "send out of mempool")

    def run_test(self):
        self.sum_limit_stopped_early = False
        node = self.nodes[0]
        node.createwallet(wallet_name="sender", blsct=True, storage_output=True)
        node.createwallet(wallet_name="receiver", blsct=True, storage_output=True)
        sender = node.get_wallet_rpc("sender")
        receiver = node.get_wallet_rpc("receiver")
        self.receiver = receiver
        sender_addr = sender.getnewaddress(label="", address_type="blsct")
        receiver_addr = receiver.getnewaddress(label="", address_type="blsct")

        self.log.info("Fund the sender past coinbase maturity")
        self.generate_blsct_blocks(sender_addr, 201)
        start_block = node.getbestblockhash()
        self.check_listunspent(sender, "funded")

        self.log.info("Send with change; check the sender while the send is in the mempool")
        # sendtoblsctaddress returns the output hash paying the recipient.
        recipient_outid = sender.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
        self.log.info("listreceivedbyaddress names the mempool tx of an unconfirmed receive")
        mempool = node.getrawmempool()
        assert_equal(len(mempool), 1)
        self.wait_until(lambda: len(receiver.listreceivedbyaddress(0, True, False, receiver_addr)[0]["outputs"]) == 1)
        row = receiver.listreceivedbyaddress(0, True, False, receiver_addr)[0]
        assert_equal(row["txids"], mempool)
        assert_equal(row["outputs"], [recipient_outid])
        before = self.check_listunspent(sender, "send in mempool")
        # A lookup of the change names the send, which the wallet holds.
        change_outids = [u["outid"] for u in before if u["confirmations"] == 0]
        assert_equal(len(change_outids), 1)
        assert_equal(sender.gettransaction(change_outids[0])["txid"], mempool[0])
        assert any(u["confirmations"] == 0 for u in before), "unconfirmed change not listed"
        # listpendingtransactions shares the listings' row shape: the send is
        # listed under its real txid and no row repeats an outid as txid.
        pending = sender.listpendingtransactions("*", 100000, 0, True)
        assert_greater_than(len(pending), 0)
        self.check_txids(sender, pending, "sender listpendingtransactions")
        assert all("txid" in e for e in pending if not e.get("output_storage")), pending
        self.check_txids(receiver, receiver.listpendingtransactions("*", 100000, 0, True), "receiver listpendingtransactions")

        self.log.info("Confirm the send; check both wallets")
        self.generate_blsct_blocks(sender_addr, 1)
        self.check_listunspent(sender, "send confirmed")
        received = self.check_listunspent(receiver, "receive confirmed")
        confirming_block = node.getblock(node.getbestblockhash())["tx"]
        row = receiver.listreceivedbyaddress(1, True, False, receiver_addr)[0]
        # Mined on its own, the send confirms under its own txid.
        assert_equal(row["txids"], mempool)
        assert row["txids"][0] in confirming_block, (row, confirming_block)
        assert_equal(node.gettxfromoutputhash(row["outputs"][0])["txid"], row["txids"][0])
        assert_equal([u["address"] for u in received], [receiver_addr])
        assert_equal([to_dec(u["amount"]) for u in received], [SEND_AMOUNT])

        self.log.info("Second send, so both wallets hold more history")
        sender.sendtoblsctaddress(receiver_addr, SEND_AMOUNT)
        self.generate_blsct_blocks(sender_addr, 1)
        self.check_listunspent(sender, "second send")
        self.check_listunspent(receiver, "second receive")

        self.log.info("listsinceblock's removed rows name the detached tx")
        # The removed array is filled from a block read, so its output-storage
        # rows report the detached tx as txid.
        detached = node.getbestblockhash()
        block_txids = set(node.getblock(detached)["tx"])
        node.invalidateblock(detached)
        removed = receiver.listsinceblock(detached)["removed"]
        storage_rows = [e for e in removed if e.get("output_storage")]
        assert_greater_than(len(storage_rows), 0)
        for e in storage_rows:
            assert e["txid"] in block_txids, e
            assert e["txid"] != e["outid"], e
        node.reconsiderblock(detached)
        assert_equal(node.getbestblockhash(), detached)

        self.log.info("listtransactions/listsinceblock never report an outid as txid")
        for name, wallet in (("sender", sender), ("receiver", receiver)):
            rows = wallet.listtransactions("*", 100000, 0, True)
            since = wallet.listsinceblock(start_block)
            self.check_txids(wallet, rows, f"{name} listtransactions")
            self.check_txids(wallet, since["transactions"], f"{name} listsinceblock")

        # The receiver did not build the txs paying it: its receive rows exist
        # only in mapOutputs, which record the transaction holding them.
        receives = [e for e in receiver.listtransactions("*", 100000, 0, True) if e["category"] == "receive"]
        assert_equal(len(receives), 2)
        for e in receives:
            assert_equal(e["output_storage"], True)
            assert e["txid"] != e["outid"], e
            # The txid finds the same output-storage entry.
            by_txid = receiver.gettransaction(e["txid"])
            assert_equal(by_txid["output_storage"], True)
            assert_equal(to_dec(by_txid["amount"]), SEND_AMOUNT)
            # The output is still reachable by its output id.
            gt = receiver.gettransaction(e["outid"])
            assert_equal(gt["output_storage"], True)
            assert_equal(to_dec(gt["amount"]), SEND_AMOUNT)
            # The node finds the transaction holding it.
            holder = node.gettxfromoutputhash(e["outid"])
            assert_equal(holder["txid"], e["txid"])
            assert_equal(holder["blockhash"], e["blockhash"])
        assert_greater_than(self.check_txids(sender, sender.listtransactions("*", 100000, 0, True), "sender"), 0)

        self.log.info("listtransactions count/skip windows are slices of the full history")
        for name, wallet in (("sender", sender), ("receiver", receiver)):
            full = wallet.listtransactions("*", 100000, 0, True)
            n = len(full)
            assert_greater_than(n, 1)
            # The full history itself, checked against the chain rather than
            # against the same code: oldest first, so confirmations never
            # rise, and it spans more than one block.
            confs = [e["confirmations"] for e in full]
            assert_equal(confs, sorted(confs, reverse=True))
            assert_greater_than(confs[0], confs[-1])
            for count in (1, 2, 3, n, n + 5):
                for skip in (0, 1, 2, n - 1, n, n + 3):
                    window = wallet.listtransactions("*", count, skip, True)
                    # Newest-first slice [skip, skip+count), emitted oldest first.
                    end = max(n - skip, 0)
                    assert_equal(window, full[max(end - count, 0):end])

        self.test_payment_to_change_address(sender, receiver, sender_addr)
        self.test_payment_to_change_address_in_merged_send(sender, sender_addr)
        self.test_merged_sibling_change_hidden(sender, sender_addr, receiver_addr)
        merged_txid = self.test_merged_chain(sender, receiver_addr)
        nonce = receiver.deriveblsctnonce("11" * 32, receiver_addr)
        self.test_recovery_data(receiver, receiver_addr, mempool[0], merged_txid, nonce)
        self.test_restored_wallet(receiver, [mempool[0], merged_txid])
        self.test_merged_self_payment(sender, receiver_addr, nonce)
        self.test_full_transaction_wallet(sender, sender_addr, nonce)
        self.test_send_out_of_mempool(sender)

        # Some address held several coins, so the address-filtered
        # minimumSumAmount check had coins left to stop before.
        assert self.sum_limit_stopped_early


if __name__ == '__main__':
    BlsctOutputStorageRpcListingTest(__file__).main()
