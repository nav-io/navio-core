#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""removeprunedfunds must forget a send in an output-storage wallet too.

removeprunedfunds deletes a transaction from the wallet as if it had never
been seen. For a send that has two consequences, both visible in a full-tx
wallet:

* the send's own outputs (its change) are no longer the wallet's, and
* the coin it spent is no longer spent by anything the wallet knows of. The
  funding transaction is still in the wallet, so that coin is reported as
  unspent again -- the wallet has simply lost track of the spend.

A wallet with WALLET_FLAG_BLSCT_OUTPUT_STORAGE records a local send both as a
CWalletTx and in its per-output records: the change gets an output row and the
spent coin's row is marked spent by the send. Forgetting the send has to undo
both records, in memory and on disk, or the wallet keeps counting change it no
longer has a transaction for and keeps the funding coin spent by a transaction
it no longer has.

A full-tx wallet doing the same thing is the control: both must end up holding
exactly the funding coin, before and after a restart.

When the staker merges the send with another into one block transaction under a
different hash, that transaction spent the funding coin and created the change
on chain. Forgetting the local send must then leave both as they are: the
funding coin stays spent and the change stays held. (A full-tx wallet has no
counterpart: it replaces the local send with the block transaction as soon as
the block connects.)

If that block is disconnected when the send is forgotten, the merged
transaction is back in the mempool and still pays the change, so the wallet
keeps it, as an untrusted pending coin until the block is reconnected.

If another transaction (here from a copy of the wallet) double-spent the
send's coin instead, the send was conflicted, not merged: its change goes with
it, and the double-spend's change stays.

A transaction the user forgot while it sat in the mempool stays forgotten when
a later zap restores the merged change: only the merged transaction is
re-delivered to the wallet, not the whole mempool.

A change row kept or restored this way is an ordinary coin: a later send can
spend it.
"""

from decimal import Decimal
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FUND_AMOUNT = Decimal("500.00000000")
SEND_AMOUNT = Decimal("120.00000000")


def to_dec(value):
    return Decimal(str(value))


class BlsctOutputStorageRemovePrunedFundsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        # Node 1 holds a copy of one wallet, to double-spend its coin.
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        # Plain sends: if the copy's double-spend merged a cover candidate, the
        # original wallet could not vouch for the cover's input, so the change
        # would be untrusted there. The merged cases are merged by the staker,
        # not by aggregation with cover candidates.
        self.extra_args = [["-aggregatesends=0"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def generate_blsct_blocks(self, address, num_blocks, batch_size=2):
        remaining = num_blocks
        while remaining > 0:
            to_generate = min(batch_size, remaining)
            self.generatetoblsctaddress(self.nodes[0], to_generate, address)
            remaining -= to_generate

    def assert_holds_only(self, wallet, outid, scenario):
        """`wallet` holds exactly the coin `outid`, unspent, worth FUND_AMOUNT."""
        mine = wallet.getbalances()["mine"]
        unspent = wallet.listblsctunspent(0, 9999999)
        self.log.info(f"[{scenario}] getbalances.mine={mine} listblsctunspent="
                      f"{[(u['outid'], u['amount']) for u in unspent]}")
        assert_equal(to_dec(mine["trusted"]), FUND_AMOUNT)
        assert_equal(to_dec(mine["untrusted_pending"]), Decimal("0"))
        assert_equal(to_dec(wallet.getblsctbalance()), FUND_AMOUNT)
        assert_equal([(u["outid"], to_dec(u["amount"])) for u in unspent],
                     [(outid, FUND_AMOUNT)])

    def restart_to_forget_merge(self, name):
        """Restart node 0, so that it no longer knows what its blocks merged and
        disconnecting one returns the merged transaction to the mempool. Returns
        the wallet `name`."""
        node = self.nodes[0]
        self.restart_node(0)
        self.connect_nodes(0, 1)
        node.loadwallet("miner")
        node.loadwallet(name)
        self.miner = node.get_wallet_rpc("miner")
        return node.get_wallet_rpc(name)

    def fund_send_and_forget(self, storage_output):
        """Fund a fresh wallet, send from it with change, mine the send, then
        removeprunedfunds it. Returns (wallet name, funding coin outid)."""
        node = self.nodes[0]
        name = f"zap_storage_{int(storage_output)}"
        node.createwallet(wallet_name=name, blsct=True, storage_output=storage_output)
        wallet = node.get_wallet_rpc(name)
        addr = wallet.getnewaddress(label="", address_type="blsct")

        self.miner.sendtoblsctaddress(addr, FUND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        funding_outid = unspent[0]["outid"]
        self.assert_holds_only(wallet, funding_outid, f"storage={storage_output} funded")

        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        sends = [e for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send"]
        assert_equal(len(sends), 1)
        send_txid = sends[0]["txid"]
        # Before the zap the change is the only coin, and the funding coin is
        # spent.
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        assert unspent[0]["outid"] != funding_outid
        change = to_dec(unspent[0]["amount"])
        assert change < FUND_AMOUNT - SEND_AMOUNT
        assert_equal(to_dec(wallet.getbalances()["mine"]["trusted"]), change)

        wallet.removeprunedfunds(send_txid)
        self.assert_holds_only(wallet, funding_outid, f"storage={storage_output} zapped")
        return name, funding_outid

    def merge_send_and_forget(self):
        """Fund a fresh output-storage wallet, mine its send in one block with
        a send of the miner's so the two are merged, then removeprunedfunds
        the local send. Returns (wallet name, change outid, change amount)."""
        node = self.nodes[0]
        name = "zap_storage_merged"
        node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        addr = wallet.getnewaddress(label="", address_type="blsct")

        self.miner.sendtoblsctaddress(addr, FUND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        funding_outid = wallet.listblsctunspent(0, 9999999)[0]["outid"]

        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        self.miner.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        mempool = node.getrawmempool()
        assert_equal(len(mempool), 2)
        sends = [e for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send"]
        assert_equal(len(sends), 1)
        send_txid = sends[0]["txid"]
        assert send_txid in mempool
        block_hash = self.generatetoblsctaddress(node, 1, self.miner_addr)[0]
        assert_equal(node.getrawmempool(), [])
        assert send_txid not in node.getblock(block_hash)["tx"], "send was not merged"

        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        change_outid = unspent[0]["outid"]
        change = to_dec(unspent[0]["amount"])
        assert change_outid != funding_outid
        assert change < FUND_AMOUNT - SEND_AMOUNT

        wallet.removeprunedfunds(send_txid)
        self.assert_holds_change(wallet, change_outid, change, "merged zapped")
        return name, change_outid, change

    def merge_disconnect_and_forget(self):
        """Merge a fresh output-storage wallet's send into a block transaction,
        disconnect that block so the merged transaction is back in the mempool,
        removeprunedfunds the local send, then reconnect the block. Returns
        (wallet name, change outid, change amount)."""
        node = self.nodes[0]
        name = "zap_storage_merged_unconfirmed"
        node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        addr = wallet.getnewaddress(label="", address_type="blsct")

        self.miner.sendtoblsctaddress(addr, FUND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        funding_outid = wallet.listblsctunspent(0, 9999999)[0]["outid"]

        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        self.miner.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        sends = [e for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send"]
        assert_equal(len(sends), 1)
        send_txid = sends[0]["txid"]
        block_hash = self.generatetoblsctaddress(node, 1, self.miner_addr)[0]
        block_txs = node.getblock(block_hash)["tx"]
        # The coinbase and the transaction both sends were merged into.
        assert_equal(len(block_txs), 2)
        assert send_txid not in block_txs, "send was not merged"

        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        change_outid = unspent[0]["outid"]
        change = to_dec(unspent[0]["amount"])
        assert change_outid != funding_outid

        # Disconnecting the block puts the merged transaction back in the
        # mempool, so the change row is no longer confirmed when the send is
        # forgotten.
        wallet = self.restart_to_forget_merge(name)
        node.invalidateblock(block_hash)
        # The wallet learns of the mempool re-add asynchronously.
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getrawmempool(), [block_txs[1]])
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal([(u["outid"], u["confirmations"]) for u in unspent], [(change_outid, 0)])

        wallet.removeprunedfunds(send_txid)
        # The merged transaction is still in the mempool and pays the change,
        # so the wallet keeps it. It now stands for itself, not for our send,
        # and its other inputs are not ours, so the change is untrusted (and
        # not listed at 0 confirmations) until it confirms. The funding coin
        # stays spent by it.
        mine = wallet.getbalances()["mine"]
        self.log.info(f"[merged unconfirmed zapped] getbalances.mine={mine}")
        assert_equal(to_dec(mine["trusted"]), Decimal("0"))
        assert_equal(to_dec(mine["untrusted_pending"]), change)
        assert_equal(wallet.listblsctunspent(0, 9999999), [])

        # Reconnecting the block confirms the merged transaction again, and
        # with it the change.
        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), block_hash)
        self.assert_holds_change(wallet, change_outid, change, "merged unconfirmed reconnected")
        return name, change_outid, change

    def merge_disconnect_keeps_removed_tx_out(self):
        """Disconnect the block a merged send was merged into, removeprunedfunds
        a second send that is in the mempool next to the merged transaction,
        then removeprunedfunds the merged send. The zap re-delivers the merged
        transaction to restore its change, but not the rest of the mempool: the
        second send stays forgotten."""
        node = self.nodes[0]
        name = "zap_storage_resync"
        node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        # Two coins, so the second send does not need the merged one's.
        for _ in range(2):
            self.miner.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), FUND_AMOUNT)
            self.generate_blsct_blocks(self.miner_addr, 1)
        funding_outids = {u["outid"] for u in wallet.listblsctunspent(0, 9999999)}
        assert_equal(len(funding_outids), 2)

        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        self.miner.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        sends = [e for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send"]
        assert_equal(len(sends), 1)
        send_txid = sends[0]["txid"]
        block_hash = self.generatetoblsctaddress(node, 1, self.miner_addr)[0]
        block_txs = node.getblock(block_hash)["tx"]
        assert_equal(len(block_txs), 2)
        assert send_txid not in block_txs, "send was not merged"
        merged_txid = block_txs[1]
        # The merged send's change is the one coin that is not a funding coin.
        (change,) = [to_dec(u["amount"]) for u in wallet.listblsctunspent(0, 9999999)
                     if u["outid"] not in funding_outids]

        wallet = self.restart_to_forget_merge(name)
        node.invalidateblock(block_hash)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getrawmempool(), [merged_txid])

        # A second send, in the mempool next to the merged transaction, that
        # the user forgets again.
        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        sends = [e["txid"] for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send" and e["txid"] != send_txid]
        assert_equal(len(sends), 1)
        second_txid = sends[0]
        assert_equal(sorted(node.getrawmempool()), sorted([merged_txid, second_txid]))
        # The wallet learns of the mempool add asynchronously; a late one would
        # re-add the transaction after it is forgotten.
        node.syncwithvalidationinterfacequeue()
        wallet.removeprunedfunds(second_txid)

        wallet.removeprunedfunds(send_txid)
        assert second_txid in node.getrawmempool()
        wallet_txids = [e.get("txid") for e in wallet.listtransactions("*", 10 ** 9, 0, True)]
        assert second_txid not in wallet_txids, "the zap re-delivered the whole mempool"
        # The merged transaction did come back to restore the change.
        assert_equal([e["txid"] for e in wallet.listpendingtransactions()], [merged_txid])
        assert_equal(to_dec(wallet.getbalances()["mine"]["untrusted_pending"]), change)

        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), block_hash)
        # Mine the second send, so it does not sit in the mempool of what
        # follows.
        confirming_block = self.generatetoblsctaddress(node, 1, self.miner_addr)[0]
        assert second_txid in node.getblock(confirming_block)["tx"]
        assert_equal(node.getrawmempool(), [])

    def conflict_and_forget(self):
        """Double-spend an output-storage wallet's send with a copy of the
        wallet on node 1, so the send is conflicted, not merged. While the
        double-spend is in the mempool, removeprunedfunds the send: its change
        must go, and the double-spend's change stay. Returns
        (wallet name, double-spend change outid, its amount)."""
        node, other = self.nodes
        name = "zap_storage_conflicted"
        node.createwallet(wallet_name=name, blsct=True, storage_output=True)
        wallet = node.get_wallet_rpc(name)
        self.miner.sendtoblsctaddress(wallet.getnewaddress(label="", address_type="blsct"), FUND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        funding_outid = wallet.listblsctunspent(0, 9999999)[0]["outid"]
        backup = os.path.join(self.options.tmpdir, f"{name}.bak")
        wallet.backupwallet(backup)
        other.restorewallet(name, backup)
        copy = other.get_wallet_rpc(name)

        self.disconnect_nodes(0, 1)
        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        sends = [e for e in wallet.listtransactions("*", 10 ** 9, 0, True)
                 if e.get("category") == "send"]
        assert_equal(len(sends), 1)
        send_txid = sends[0]["txid"]
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        send_change_outid = unspent[0]["outid"]

        copy.sendtoblsctaddress(self.receiver_addr, 2 * SEND_AMOUNT)
        unspent = copy.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        double_spend_change_outid = unspent[0]["outid"]
        double_spend_change = to_dec(unspent[0]["amount"])
        conflicting_block = self.generatetoblsctaddress(other, 1, self.miner_addr, sync_fun=self.no_op)[0]
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), conflicting_block)
        # Disconnecting the block puts the double-spend back in the mempool;
        # the send it conflicted does not come back.
        node.invalidateblock(conflicting_block)
        node.syncwithvalidationinterfacequeue()
        double_spend = node.getblock(conflicting_block)["tx"][1]
        assert_equal(node.getrawmempool(), [double_spend])

        # The double-spend spends our coin too (the copy has our keys), so
        # its change is ours and trusted; the send's change goes with it.
        wallet.removeprunedfunds(send_txid)
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal([(u["outid"], to_dec(u["amount"]), u["confirmations"]) for u in unspent],
                     [(double_spend_change_outid, double_spend_change, 0)])
        assert send_change_outid != double_spend_change_outid
        # The send's change row is gone, not just hidden from the coin list.
        assert send_change_outid not in [e.get("outid") for e in wallet.listpendingtransactions()]
        assert_equal(to_dec(wallet.getbalances()["mine"]["trusted"]), double_spend_change)

        node.reconsiderblock(conflicting_block)
        assert_equal(node.getbestblockhash(), conflicting_block)
        self.assert_holds_change(wallet, double_spend_change_outid, double_spend_change, "conflicted reconnected")
        assert funding_outid != double_spend_change_outid
        return name, double_spend_change_outid, double_spend_change

    def spend_change(self, wallet, outid, change):
        """Send from `wallet`, whose only coin is the change `outid`, and mine
        the send: the change is spent and the new change is the only coin."""
        wallet.sendtoblsctaddress(self.receiver_addr, SEND_AMOUNT)
        self.generate_blsct_blocks(self.miner_addr, 1)
        unspent = wallet.listblsctunspent(0, 9999999)
        assert_equal(len(unspent), 1)
        assert unspent[0]["outid"] != outid
        new_change = to_dec(unspent[0]["amount"])
        assert new_change < change - SEND_AMOUNT
        assert_equal(to_dec(wallet.getbalances()["mine"]["trusted"]), new_change)

    def assert_holds_change(self, wallet, outid, change, scenario):
        """`wallet` holds exactly the confirmed change `outid`."""
        mine = wallet.getbalances()["mine"]
        unspent = wallet.listblsctunspent(0, 9999999)
        self.log.info(f"[{scenario}] getbalances.mine={mine} listblsctunspent="
                      f"{[(u['outid'], u['amount']) for u in unspent]}")
        assert_equal(to_dec(mine["trusted"]), change)
        assert_equal(to_dec(mine["untrusted_pending"]), Decimal("0"))
        assert_equal([(u["outid"], to_dec(u["amount"])) for u in unspent],
                     [(outid, change)])

    def run_test(self):
        node = self.nodes[0]

        node.createwallet(wallet_name="miner", blsct=True)
        self.miner = node.get_wallet_rpc("miner")
        self.miner_addr = self.miner.getnewaddress(label="", address_type="blsct")
        node.createwallet(wallet_name="receiver", blsct=True)
        self.receiver_addr = node.get_wallet_rpc("receiver").getnewaddress(label="", address_type="blsct")
        self.generate_blsct_blocks(self.miner_addr, 101)

        self.log.info("Control: removeprunedfunds of a send in a full-tx wallet")
        control = self.fund_send_and_forget(storage_output=False)

        self.log.info("removeprunedfunds of a send in an output-storage wallet")
        storage = self.fund_send_and_forget(storage_output=True)

        self.log.info("removeprunedfunds of a send merged into a block transaction")
        merged_name, merged_outid, merged_change = self.merge_send_and_forget()

        self.log.info("removeprunedfunds of a merged send while its block is disconnected")
        reconnected_name, reconnected_outid, reconnected_change = self.merge_disconnect_and_forget()

        self.log.info("A zap re-delivers the merged transaction, not the whole mempool")
        self.merge_disconnect_keeps_removed_tx_out()

        self.log.info("removeprunedfunds of a send double-spent by another transaction")
        conflicted = self.conflict_and_forget()

        self.log.info("Every wallet keeps what it held after a restart")
        self.restart_node(0)
        self.connect_nodes(0, 1)
        for name, outid in (control, storage):
            node.loadwallet(name)
            self.assert_holds_only(node.get_wallet_rpc(name), outid, f"{name} restarted")
        merged = ((merged_name, merged_outid, merged_change),
                  (reconnected_name, reconnected_outid, reconnected_change),
                  conflicted)
        for name, outid, change in merged:
            node.loadwallet(name)
            self.assert_holds_change(node.get_wallet_rpc(name), outid, change, f"{name} restarted")

        self.log.info("A change row kept or restored after the zap can be spent")
        for name, outid, change in merged:
            self.spend_change(node.get_wallet_rpc(name), outid, change)


if __name__ == '__main__':
    BlsctOutputStorageRemovePrunedFundsTest(__file__).main()
