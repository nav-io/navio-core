#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""-walletnotify and gettransaction ids in BLSCT output-storage wallets.

A received output is stored without a CWalletTx. -walletnotify's %s names the
transaction carrying it, or its output id when the row records none (written
by an older version), and such a row is not found by the null txid, neither
by gettransaction nor by the recovery data RPCs. An output marked as a cover
return is not received by its transaction.
"""

import os
import platform
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class BlsctOutputStorageWalletNotifyTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()
        self.skip_if_no_py_sqlite3()

    def setup_network(self):
        self.notify_dir = os.path.join(self.options.tmpdir, "walletnotify")
        os.mkdir(self.notify_dir)
        # %s is left unquoted, as in the option's help. The height is part of
        # the file name so that the notifications of the two states, which run
        # in their own threads, do not overwrite each other.
        command = f"echo %b > {os.path.join(self.notify_dir, '%s_%h')}"
        if platform.system() == 'Windows':
            # The wallet can notify the same id and height twice at once. cmd
            # lets one of the two commands open the file and the other one
            # complain on naviod's stderr, though the first writes the same
            # text. Hide that from this command only: what it fails to write,
            # expect_notify still misses.
            command = f"2>nul ({command})"
        self.extra_args = [
            ["-aggregatesends=0"],
            ["-aggregatesends=0", f"-walletnotify={command}"],
        ]
        super().setup_network()

    def generate_blsct_blocks(self, address, num_blocks, batch_size=10):
        remaining = num_blocks
        while remaining > 0:
            to_generate = min(batch_size, remaining)
            self.generatetoblsctaddress(self.nodes[0], to_generate, address)
            remaining -= to_generate

    def expect_notify(self, ident, height, block):
        path = os.path.join(self.notify_dir, f"{ident}_{height}")

        def written():
            try:
                with open(path, 'rt', encoding='utf-8') as f:
                    # echo on Windows keeps the space before the redirection
                    return f.read().strip() == block
            except (FileNotFoundError, PermissionError):
                return False

        self.wait_until(written, timeout=10)

    def clear_notifications(self):
        self.nodes[1].syncwithvalidationinterfacequeue()

        def removed():
            try:
                for name in os.listdir(self.notify_dir):
                    os.remove(os.path.join(self.notify_dir, name))
            except PermissionError:
                # Windows: a detached command still has the file open.
                return False
            return True

        self.wait_until(removed, timeout=10)

    def edit_row(self, wallet_name, outid, edit):
        """Rewrite the stored output row of an unloaded wallet."""
        import sqlite3
        path = os.path.join(self.nodes[1].wallets_path, wallet_name, self.wallet_data_filename)
        key = b"\x06output" + bytes.fromhex(outid)[::-1]
        conn = sqlite3.connect(path)
        with conn:
            value = conn.execute("SELECT value FROM main WHERE key = ?", (key,)).fetchone()[0]
            conn.execute("UPDATE main SET value = ? WHERE key = ?", (edit(value), key))
        conn.close()

    def set_cover_return(self, wallet_name, outid, flag):
        """The flag is the byte before the row's txid, which is followed by
        the 4-byte privacy score."""
        def edit(value):
            assert_equal(value[-37], int(not flag))
            return value[:-37] + bytes([flag]) + value[-36:]
        self.edit_row(wallet_name, outid, edit)

    def make_row_legacy(self, wallet_name, outid, blockhash):
        """Rewrite a confirmed output row as an older version's: without the
        trailing txid and privacy score, and with a block position that does not let the load
        recover it."""
        def edit(value):
            pos = value.index(bytes.fromhex(blockhash)[::-1]) + 32
            return value[:pos] + (1000).to_bytes(4, "little") + value[pos + 4:-36]
        self.edit_row(wallet_name, outid, edit)

    def run_test(self):
        n0, n1 = self.nodes
        n0.createwallet(wallet_name="sender", blsct=True, storage_output=True)
        n1.createwallet(wallet_name="receiver", blsct=True, storage_output=True)
        sender = n0.get_wallet_rpc("sender")
        receiver = n1.get_wallet_rpc("receiver")
        sender_addr = sender.getnewaddress(label="", address_type="blsct")
        receiver_addr = receiver.getnewaddress(label="", address_type="blsct")
        self.generate_blsct_blocks(sender_addr, 101)

        self.log.info("-walletnotify names the mempool tx of a receive")
        sender.sendtoblsctaddress(receiver_addr, Decimal("10"))
        mempool = n0.getrawmempool()
        assert_equal(len(mempool), 1)
        txid = mempool[0]
        self.sync_mempools()
        self.expect_notify(txid, -1, "unconfirmed")

        self.log.info("and the tx once it confirms")
        self.generate_blsct_blocks(sender_addr, 1)
        block = n0.getbestblockhash()
        height = n0.getblockcount()
        assert txid in n0.getblock(block)["tx"]
        self.expect_notify(txid, height, block)

        self.log.info("and again across a reorg")
        self.clear_notifications()
        n1.invalidateblock(block)
        self.expect_notify(txid, -1, "unconfirmed")
        self.clear_notifications()
        n1.reconsiderblock(block)
        self.expect_notify(txid, height, block)

        self.log.info("A cover return is not received by its transaction")
        # A block on top, and a load to record it as scanned, so that loading
        # the edited wallet does not scan the row's block again.
        self.generate_blsct_blocks(sender_addr, 1)
        self.sync_all()
        n1.unloadwallet("receiver")
        n1.loadwallet("receiver")
        coins = receiver.listunspent()
        assert_equal(len(coins), 1)
        outid = coins[0]["outid"]
        assert_equal(receiver.gettransaction(outid)["txid"], txid)
        n1.unloadwallet("receiver")
        self.set_cover_return("receiver", outid, True)
        n1.loadwallet("receiver")
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", receiver.gettransaction, txid)
        assert_equal(receiver.gettransaction(outid)["txid"], outid)
        n1.unloadwallet("receiver")
        self.set_cover_return("receiver", outid, False)
        n1.loadwallet("receiver")
        assert_equal(receiver.gettransaction(txid)["txid"], txid)

        self.log.info("A row that records no transaction")
        n1.unloadwallet("receiver")
        self.make_row_legacy("receiver", outid, block)
        n1.loadwallet("receiver")
        rows = receiver.listtransactions()
        assert_equal([r["outid"] for r in rows], [outid])
        assert "txid" not in rows[0], rows
        assert_equal(receiver.gettransaction(outid)["txid"], outid)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", receiver.gettransaction, "00" * 32)
        assert_raises_rpc_error(-8, "Transaction or outpoint not found in wallet", receiver.getblsctrecoverydata, "00" * 32)
        nonce = receiver.deriveblsctnonce("11" * 32, receiver_addr)
        assert_raises_rpc_error(-8, "Transaction or outpoint not found in wallet", receiver.getblsctrecoverydatawithnonce, "00" * 32, nonce)
        # With no transaction recorded, the output id is echoed as the txid.
        assert_equal(receiver.getblsctrecoverydatawithnonce(outid, nonce)["txid"], outid)

        self.log.info("-walletnotify names it by its output id")
        self.clear_notifications()
        # Spending the coin updates the row without telling its transaction.
        receiver.sendtoblsctaddress(sender_addr, Decimal("1"))
        self.expect_notify(outid, height, block)

        self.log.info("Change that records no transaction is named by the send holding it")
        mempool = n1.getrawmempool()
        assert_equal(len(mempool), 1)
        send_txid = mempool[0]
        self.sync_mempools()
        self.generate_blsct_blocks(sender_addr, 1)
        change_block = n0.getbestblockhash()
        assert send_txid in n0.getblock(change_block)["tx"]
        self.generate_blsct_blocks(sender_addr, 1)
        self.sync_all()
        n1.unloadwallet("receiver")
        n1.loadwallet("receiver")
        coins = receiver.listunspent()
        assert_equal(len(coins), 1)
        change_outid = coins[0]["outid"]
        n1.unloadwallet("receiver")
        self.make_row_legacy("receiver", change_outid, change_block)
        n1.loadwallet("receiver")
        # The row itself records none: gettransaction echoes the output id.
        assert_equal(receiver.gettransaction(change_outid)["txid"], change_outid)
        assert_equal(receiver.getblsctrecoverydatawithnonce(change_outid, nonce)["txid"], send_txid)


if __name__ == '__main__':
    BlsctOutputStorageWalletNotifyTest(__file__).main()
