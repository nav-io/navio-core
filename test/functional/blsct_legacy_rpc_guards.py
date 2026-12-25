#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Functional tests for the BLSCT guards on legacy ECDSA/script wallet RPCs.

navio's proper wallet format is BLSCT. A handful of legacy ECDSA/script wallet
RPCs either give a confusing internal error on a BLSCT wallet, or -- worse --
silently do the wrong thing. The most dangerous case is `dumpwallet`, which
dumps only the wallet's transparent (ECDSA) keys/scripts and gives no
indication that the BLS keys were not backed up at all.

This test asserts that:
 - dumpwallet, importwallet, sethdseed, and signmessage (on a BLSCT address)
   all raise clear, actionable errors naming the correct BLSCT equivalent when
   used on a BLSCT wallet.
 - importdescriptors/listdescriptors continue to raise their existing (already
   clear) "non-descriptor wallet" errors on a BLSCT wallet (left unchanged;
   asserted here to document the contract).
 - On an fBLSCT chain (both mainnet and testnet, and this blsctregtest chain),
   ConnectBlock consensus-rejects any non-coinbase transparent transaction
   ("non-blsct-tx-not-allowed"). Transparent (ECDSA) keys can therefore never
   send or usefully receive funds on this chain, for ANY wallet -- not just
   BLSCT-flagged ones. importprivkey/dumpprivkey/importaddress/importpubkey/
   importmulti are guarded on Params().GetConsensus().fBLSCT (a chain-level
   property, not the wallet's BLSCT flag) and now raise a clear error here.
 - The same chain-level guard covers the RPCs that only build, combine, sign,
   mine or price transparent transactions: generatetoaddress/
   generatetodescriptor/generateblock (a block here must pay a BLSCT coinbase
   reward), createrawtransaction/combinerawtransaction/
   signrawtransactionwithkey, and the wallet RPCs
   addmultisigaddress/newkeypool/settxfee.
 - The transparent wallet spend RPCs (sendmany/send/sendall/
   fundrawtransaction/signrawtransactionwithwallet/bumpfee) are refused on
   the chain for every wallet, and keypoolrefill for a plain wallet, while a
   BLSCT wallet can still refill its keypool.
 - A plain (non-BLSCT) wallet on this same fBLSCT chain is still subject to
   the chain-level guard (dumpwallet/sethdseed/signmessage remain unaffected
   since those are gated on the wallet's own BLSCT flag, not the chain).
 - migratewallet is gone: every wallet is SQLite, which it could never
   convert, and loading a legacy wallet no longer suggests it.
 - No new legacy wallet can be created on this chain, by createwallet or by
   navio-wallet, while an existing one still loads, backs up, restores and is
   recreated by createfromdump.
 - A wallet file with neither keys nor flags is refused rather than turned into
   a new legacy wallet, and gains no keys.
 - A wallet file with flags but no keys is refused, on either chain, by
   loadwallet, restorewallet and startup, and gains no keys or flags.

Node 1 runs regtest, which creates the legacy wallets that node 0 then opens.
"""

import contextlib
import os
import re
import subprocess

try:
    import sqlite3
except ImportError:
    pass

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error


class BLSCTLegacyRPCGuardsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        # Node 0 opens wallets a regtest node wrote, which record its genesis.
        self.extra_args = [["-walletcrosschain"], []]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        # Node 1 creates legacy wallets, which node 0's chain refuses to do.
        # The two stay unconnected.
        self.nodes[1].chain = 'regtest'
        self.nodes[1].replace_in_config([('blsctregtest=', 'regtest='), ('[blsctregtest]', '[regtest]')])
        self.start_nodes()
        self.init_wallet(node=0)

    def wallet_tool(self, *args):
        return subprocess.run(
            [self.options.naviowallet, f"-datadir={self.nodes[0].datadir_path}", f"-chain={self.chain}", *args],
            capture_output=True, text=True)

    def create_legacy_wallet(self, name, **options):
        """Give node 0 an existing, loaded legacy wallet.

        A BLSCT chain creates no new legacy wallet, but still opens one. Make
        it on regtest and restore its backup here. The two chains share the
        network magic, but not the genesis block, hence -walletcrosschain."""
        source = self.nodes[1]
        source.createwallet(wallet_name=name, descriptors=False, blsct=False, **options)
        backup_path = os.path.join(self.options.tmpdir, f"{name}.bak")
        source.get_wallet_rpc(name).backupwallet(backup_path)
        source.unloadwallet(name)
        self.nodes[0].restorewallet(name, backup_path)
        wallet = self.nodes[0].get_wallet_rpc(name)
        info = wallet.getwalletinfo()
        assert_equal(info["descriptors"], False)
        assert_equal(info["blsct"], False)
        return wallet

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Create a BLSCT wallet")
        node.createwallet(wallet_name="blsct_guards", blsct=True)
        blsct_wallet = node.get_wallet_rpc("blsct_guards")

        self.test_dumpwallet_guard(blsct_wallet)
        self.test_importwallet_guard(blsct_wallet)
        self.test_sethdseed_guard(blsct_wallet)
        self.test_signmessage_guard(blsct_wallet)
        self.test_preexisting_descriptor_guards(blsct_wallet)
        self.test_transparent_key_rpcs_guarded(blsct_wallet)
        self.test_transparent_tx_rpcs_guarded(blsct_wallet)
        self.test_transparent_spend_rpcs_guarded(blsct_wallet)
        self.test_new_blsct_wallet_keys(blsct_wallet)
        self.test_legacy_wallet_creation_refused()
        self.test_half_created_wallet_refused()
        self.test_existing_keyless_legacy_wallets_load()
        self.test_legacy_createfromdump()
        self.test_legacy_wallet_unaffected()
        self.test_migratewallet_removed()
        # Restarts both nodes, unloading the wallets the tests above use.
        self.test_half_created_wallet_with_flags_refused()

    def test_dumpwallet_guard(self, wallet):
        self.log.info("dumpwallet on a BLSCT wallet raises a clear guard error")
        dump_path = os.path.join(self.options.tmpdir, 'blsct_dumpwallet_should_not_exist.txt')
        assert_raises_rpc_error(
            -4,
            "dumpwallet only backs up this wallet's transparent (ECDSA) keys",
            wallet.dumpwallet,
            dump_path,
        )
        assert not os.path.exists(dump_path)

    def test_importwallet_guard(self, wallet):
        self.log.info("importwallet on a BLSCT wallet raises a clear guard error")
        # The guard fires before the file is even opened, so a nonexistent
        # path is fine here.
        assert_raises_rpc_error(
            -4,
            "importwallet only imports transparent (ECDSA) keys",
            wallet.importwallet,
            os.path.join(self.options.tmpdir, 'does_not_matter.txt'),
        )

    def test_sethdseed_guard(self, wallet):
        self.log.info("sethdseed on a BLSCT wallet raises a clear guard error")
        assert_raises_rpc_error(
            -4,
            "sethdseed only sets the seed for this wallet's legacy transparent keychain",
            wallet.sethdseed,
        )

    def test_signmessage_guard(self, wallet):
        self.log.info("signmessage on a BLSCT address raises a clear guard error")
        blsct_addr = wallet.getnewaddress(label="", address_type="blsct")
        assert_raises_rpc_error(
            -3,
            "Address is a BLSCT address; signmessage only supports transparent (ECDSA) addresses. Use signblsmessage",
            wallet.signmessage,
            blsct_addr,
            "hello",
        )

    def test_preexisting_descriptor_guards(self, wallet):
        self.log.info("importdescriptors/listdescriptors already error clearly on a BLSCT wallet (left unchanged)")
        assert_raises_rpc_error(
            -4,
            "importdescriptors is not available for non-descriptor wallets",
            wallet.importdescriptors,
            [{"desc": "pkh(0000000000000000000000000000000000000000000000000000000000000001)", "timestamp": "now"}],
        )
        assert_raises_rpc_error(
            -4,
            "listdescriptors is not available for non-descriptor wallets",
            wallet.listdescriptors,
        )

    def test_transparent_key_rpcs_guarded(self, wallet):
        """navio's mainnet/testnet (and this blsctregtest chain) set
        consensus.fBLSCT=true, so ConnectBlock consensus-rejects any
        non-coinbase transparent transaction ("non-blsct-tx-not-allowed").
        A transparent (ECDSA) key can therefore never send or usefully
        receive funds on this chain, for ANY wallet -- not just BLSCT-flagged
        ones. importprivkey/dumpprivkey/importaddress/importpubkey/
        importmulti are guarded on Params().GetConsensus().fBLSCT (the
        chain's consensus flag, not the wallet's BLSCT flag) and now raise a
        clear error here instead of silently operating on dead keys.

        The transparent address these RPCs are called with is minted by a
        separate plain wallet: a BLSCT wallet does not hand out transparent
        addresses at all (blsct_address_rpc.py covers that refusal). Its
        origin does not matter here -- every guard below fires before the RPC
        parses its arguments."""
        self.log.info("Transparent-key import/dump RPCs raise a clear guard error on an fBLSCT chain")

        source = self.create_legacy_wallet("transparent_addr_source")
        legacy_addr = source.getnewaddress(label="", address_type="legacy")

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so dumpprivkey is not available",
            wallet.dumpprivkey,
            legacy_addr,
        )

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so importprivkey is not available",
            wallet.importprivkey,
            "cNotAValidKeyButTheGuardFiresBeforeItIsParsed",
        )

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) addresses cannot send or receive here, so importaddress is not available",
            wallet.importaddress,
            legacy_addr,
        )

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so importpubkey is not available",
            wallet.importpubkey,
            "03" + "00" * 32,
        )

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys/scripts cannot send or receive here, so importmulti is not available",
            wallet.importmulti,
            [{
                "scriptPubKey": {"address": legacy_addr},
                "timestamp": "now",
                "watchonly": True,
            }],
        )

        # The BLSCT wallet holds no transparent key to sign with, so this
        # address is not its own. signmessage with a transparent key is
        # covered on a plain wallet in test_legacy_wallet_unaffected.
        assert_raises_rpc_error(
            -4,
            "Private key not available",
            wallet.signmessage,
            legacy_addr,
            "hello transparent",
        )

    def test_transparent_tx_rpcs_guarded(self, wallet):
        """The RPCs that only build, combine, sign, mine or price transparent
        transactions are dead on an fBLSCT chain for the same reason as the
        key RPCs above. Every block here must carry a BLSCT coinbase reward,
        so the transparent-coinbase miners can never produce a valid block;
        createrawtransaction/signrawtransactionwithkey only yield transparent
        transactions, which consensus rejects; combinerawtransaction only merges
        transparent signatures; and settxfee sets a rate that only transparent
        transactions use. The wallet RPCs are guarded on the chain, so a plain
        wallet is refused as well as a BLSCT one."""
        self.log.info("Transparent-only transaction, mining and fee RPCs raise a clear guard error on an fBLSCT chain")
        node = self.nodes[0]
        plain_wallet = node.get_wallet_rpc("transparent_addr_source")
        legacy_addr = plain_wallet.getnewaddress(label="", address_type="legacy")
        legacy_pubkey = plain_wallet.getaddressinfo(legacy_addr)["pubkey"]

        # The height is blsctregtest's nLastPOWHeight: above it a block must be
        # proof-of-stake, so generatetoblsctaddress is only an alternative up to it.
        coinbase_refusal = (
            "a block paying a transparent coinbase is always rejected here, so {} is not available. "
            "Blocks above height 25000 must be proof-of-stake; up to that height, "
            "generatetoblsctaddress can mine proof-of-work blocks instead."
        )
        assert_raises_rpc_error(
            -1,
            coinbase_refusal.format("generatetoaddress"),
            self.generatetoaddress,
            node,
            1,
            legacy_addr,
        )
        assert_raises_rpc_error(
            -1,
            coinbase_refusal.format("generatetodescriptor"),
            self.generatetodescriptor,
            node,
            1,
            "raw(51)",
        )
        assert_raises_rpc_error(
            -1,
            coinbase_refusal.format("generateblock"),
            self.generateblock,
            node,
            legacy_addr,
            [],
        )

        self.log.info("...while generatetoblsctaddress, the alternative they name, still mines")
        height = node.getblockcount()
        self.generatetoblsctaddress(node, 1, wallet.getnewaddress(label="", address_type="blsct"), sync_fun=self.no_op)
        assert_equal(node.getblockcount(), height + 1)
        assert_raises_rpc_error(
            -1,
            "JSON integer out of range",
            self.generatetoblsctaddress,
            node,
            1,
            wallet.getnewaddress(label="", address_type="blsct"),
            -1,
        )
        assert_equal(node.getblockcount(), height + 1)
        # maxtries is read as uint64_t, so a budget above INT_MAX is accepted.
        self.generatetoblsctaddress(node, 1, wallet.getnewaddress(label="", address_type="blsct"), 2**31, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), height + 2)

        assert_raises_rpc_error(
            -1,
            "a transparent transaction can never confirm here, so createrawtransaction is not available. Use createblsctrawtransaction instead.",
            node.createrawtransaction,
            [],
            {legacy_addr: 1},
        )
        # The guard fires before the hex is decoded, so a malformed one is fine.
        assert_raises_rpc_error(
            -1,
            "transparent (ECDSA) keys cannot send or receive here, so signrawtransactionwithkey is not available. Use signblsctrawtransaction instead.",
            node.signrawtransactionwithkey,
            "00",
            [],
        )
        assert_raises_rpc_error(
            -1,
            "a transparent transaction can never confirm here, so combinerawtransaction is not available.",
            node.combinerawtransaction,
            ["00"],
        )

        for w in (wallet, plain_wallet):
            assert_raises_rpc_error(
                -4,
                "transparent (ECDSA) multisig scripts cannot send or receive here, so addmultisigaddress is not available",
                w.addmultisigaddress,
                1,
                [legacy_pubkey],
            )
            assert_raises_rpc_error(
                -4,
                "transparent (ECDSA) keys cannot send or receive here, so newkeypool is not available",
                w.newkeypool,
            )
            assert_raises_rpc_error(
                -4,
                "their fees follow the consensus BLSCT fee rate, not this wallet setting, so settxfee is not available",
                w.settxfee,
                0.0001,
            )

    def test_transparent_spend_rpcs_guarded(self, wallet):
        """No wallet on an fBLSCT chain can hold a transparent coin: the
        coinbase must be BLSCT and consensus rejects every other transparent
        transaction. The transparent spend RPCs are guarded on the chain, so
        a plain wallet is refused as well as a BLSCT one (which
        EnsureNotBLSCTWallet already refused on any chain). keypoolrefill is
        refused only for a plain wallet, whose keypool is transparent keys
        alone; a BLSCT wallet still refills its BLSCT subaddress pool."""
        self.log.info("Transparent wallet spend RPCs raise a clear guard error on an fBLSCT chain")
        plain_wallet = self.nodes[0].get_wallet_rpc("transparent_addr_source")
        legacy_addr = plain_wallet.getnewaddress(label="", address_type="legacy")
        refusal = "This network only supports confidential (BLSCT) transactions; a transparent transaction can never confirm here, so {} is not available. {}"

        for w in (wallet, plain_wallet):
            assert_raises_rpc_error(
                -4,
                refusal.format("sendmany", "Use sendtoblsctaddress from a BLSCT wallet instead."),
                w.sendmany,
                "",
                {legacy_addr: 1},
            )
            assert_raises_rpc_error(
                -4,
                refusal.format("send", "Use sendtoblsctaddress from a BLSCT wallet instead."),
                w.send,
                {legacy_addr: 1},
            )
            assert_raises_rpc_error(
                -4,
                refusal.format("sendall", "Use sendtoblsctaddress from a BLSCT wallet instead."),
                w.sendall,
                [legacy_addr],
            )
            # The guards fire before the hex is decoded, so a malformed
            # transaction and an unknown txid are fine.
            assert_raises_rpc_error(
                -4,
                refusal.format("fundrawtransaction", "Use fundblsctrawtransaction from a BLSCT wallet instead."),
                w.fundrawtransaction,
                "00",
            )
            assert_raises_rpc_error(
                -4,
                refusal.format("signrawtransactionwithwallet", "Use signblsctrawtransaction from a BLSCT wallet instead."),
                w.signrawtransactionwithwallet,
                "00",
            )
            assert_raises_rpc_error(
                -4,
                refusal.format("bumpfee", "There is no BLSCT fee bump; send a new confidential transaction with sendtoblsctaddress from a BLSCT wallet instead."),
                w.bumpfee,
                "00" * 32,
            )

        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so keypoolrefill is not available on a non-BLSCT wallet. Use a BLSCT wallet instead.",
            plain_wallet.keypoolrefill,
        )

        self.log.info("...while a BLSCT wallet still refills its keypool")
        assert_equal(wallet.keypoolrefill(), None)

    def test_new_blsct_wallet_keys(self, wallet):
        """A new BLSCT wallet keeps its keys in the BLSCT keyman only, with no
        transparent (legacy) keychain beside it, so nothing may rely on that
        keychain to finish setting the wallet up."""
        node = self.nodes[0]

        self.log.info("keypoolrefill grows a BLSCT wallet's subaddress pool, not a transparent one")
        # The framework runs nodes with -keypool=1, so this adds keys.
        with node.assert_debug_log(["[blsct_guards] KeyMan::TopUpAccount(): added 4 keys for account 0, size=5"]):
            assert_equal(wallet.keypoolrefill(5), None)

        self.log.info("A BLSCT wallet is not left blank once its seed exists, with or without a passphrase")
        assert_equal(wallet.getwalletinfo()["blank"], False)
        node.createwallet(wallet_name="blsct_encrypted", blsct=True, passphrase="pass")
        encrypted = node.get_wallet_rpc("blsct_encrypted")
        assert_equal(encrypted.getwalletinfo()["blank"], False)
        encrypted.walletpassphrase("pass", 60)
        assert_equal(encrypted.keypoolrefill(5), None)
        encrypted.getnewaddress(label="", address_type="blsct")
        encrypted.walletlock()

        self.log.info("keypoolrefill refuses a view-only BLSCT wallet")
        node.createwallet(wallet_name="blsct_view_only", blsct=True, seed=wallet.getblsctauditkey())
        view_only = node.get_wallet_rpc("blsct_view_only")
        assert_equal(view_only.getwalletinfo()["private_keys_enabled"], False)
        assert_raises_rpc_error(-4, "Error: Private keys are disabled for this wallet", view_only.keypoolrefill)
        assert_raises_rpc_error(-4, "Error: Private keys are disabled for this wallet", view_only.keypoolrefill, 5)

    def test_legacy_wallet_creation_refused(self):
        self.log.info("No new legacy wallet on a BLSCT chain, and no file is left behind")
        node = self.nodes[0]
        wallets_dir = os.path.join(node.datadir_path, self.chain, "wallets")
        refusal = "Legacy wallets are not supported on this chain. Create a BLSCT wallet instead, by omitting blsct=false (createwallet) or -legacy (navio-wallet)."

        for name, options in (
            ("refused", {}),
            ("refused_blank", {"blank": True}),
            ("refused_no_keys", {"disable_private_keys": True}),
            ("refused_blank_no_keys", {"blank": True, "disable_private_keys": True}),
            ("refused_encrypted", {"passphrase": "pass"}),
            ("refused_storage", {"storage_output": True}),
            ("refused_nested/b/c", {}),
        ):
            assert_raises_rpc_error(-4, refusal, node.createwallet, wallet_name=name, descriptors=False, blsct=False, **options)
            assert not os.path.exists(os.path.join(wallets_dir, name.split("/")[0]))

        if self.is_wallet_tool_compiled():
            for name in ("refused_tool", "refused_tool_nested/b/c"):
                result = self.wallet_tool(f"-wallet={name}", "-legacy", "create")
                assert_equal(result.stderr.strip(), refusal)
                assert_equal(result.stdout, "")
                assert_equal(result.returncode, 1)
                assert not os.path.exists(os.path.join(wallets_dir, name.split("/")[0]))

            # Turning BLSCT off alone selects no type, and the error must not
            # offer the one this chain refuses.
            result = self.wallet_tool("-wallet=refused_no_type", "-blsct=0", "create")
            assert_equal(result.stderr.strip(), "One of -blsct or -descriptors must be set to true (or omitted)")
            assert_equal(result.stdout, "")
            assert_equal(result.returncode, 1)
            assert not os.path.exists(os.path.join(wallets_dir, "refused_no_type"))
        else:
            self.log.info("Skipping the navio-wallet create refusals: the wallet tool is not compiled")

    def wallet_records(self, wallet_file):
        """The records of a closed wallet file, by type."""
        with contextlib.closing(sqlite3.connect(wallet_file)) as db:
            # A record key starts with its type, prefixed with its length.
            return {key[1:1 + key[0]]: value for key, value in db.execute("SELECT key, value FROM main")}

    def keep_records(self, wallet_file, kept):
        """Delete every record of a closed wallet file but those of the kept types."""
        with contextlib.closing(sqlite3.connect(wallet_file)) as db, db:
            for key, in db.execute("SELECT key FROM main").fetchall():
                if key[1:1 + key[0]] not in kept:
                    db.execute("DELETE FROM main WHERE key = ?", (key,))

    def test_half_created_wallet_with_flags_refused(self):
        try:
            self.skip_if_no_py_sqlite3()
        except SkipTest as e:
            self.log.info(f"Skipping the refusal of a wallet with flags but no keys: {e.message}")
            return
        self.log.info("A wallet file with flags but no keys is refused, not asserted on")
        no_keys = "Wallet has no keys, so its creation probably did not complete. "
        refusal = no_keys + "Restore the wallet from a backup, or create a new one"
        # What a creation stopped after writing its flags leaves.
        kept = {b"version", b"minversion", b"flags"}

        # Node 0 requires BLSCT transactions and node 1 does not. Only node 1
        # creates legacy wallets; avoid_reuse gives one a flag to keep.
        for node_index, name, options in (
            (0, "half_descriptor", {}),
            (1, "half_descriptor", {}),
            (1, "half_legacy_flags", {"descriptors": False, "avoid_reuse": True}),
        ):
            node = self.nodes[node_index]
            wallets_dir = os.path.join(node.datadir_path, node.chain, "wallets")
            node.createwallet(wallet_name=name, blsct=False, **options)
            node.unloadwallet(name)
            wallet_file = os.path.join(wallets_dir, name, "wallet.dat")
            self.keep_records(wallet_file, kept)
            records = self.wallet_records(wallet_file)
            assert_equal(set(records), kept)
            assert int.from_bytes(records[b"flags"], "little") != 0

            assert_raises_rpc_error(-4, refusal, node.loadwallet, name)
            assert name not in node.listwallets()
            assert_equal(self.wallet_records(wallet_file), records)

            assert_raises_rpc_error(-4, refusal, node.restorewallet, f"{name}_restored/b", wallet_file)
            assert not os.path.exists(os.path.join(wallets_dir, f"{name}_restored"))

            self.stop_node(node_index)
            node.assert_start_raises_init_error(
                extra_args=self.extra_args[node_index] + [f"-wallet={name}"],
                expected_msg=re.escape(refusal),
                match=ErrorMatch.PARTIAL_REGEX)
            assert_equal(self.wallet_records(wallet_file), records)
            self.start_node(node_index)

    def test_half_created_wallet_refused(self):
        try:
            self.skip_if_no_py_sqlite3()
        except SkipTest as e:
            self.log.info(f"Skipping the half-created wallet refusal: {e.message}")
            return
        self.log.info("A wallet file with neither keys nor flags does not become a new legacy wallet")
        node = self.nodes[0]
        wallets_dir = os.path.join(node.datadir_path, self.chain, "wallets")
        refusal = "Wallet has no keys, so its creation probably did not complete. Restore the wallet from its mnemonic or seed, or from a backup"

        def record_types(wallet_file):
            return set(self.wallet_records(wallet_file))

        # An empty table, and one holding only 'version' and 'minversion', as
        # left by a creation stopped before writing its flags.
        for name, kept in (("half_empty", set()), ("half_minversion", {b"version", b"minversion"})):
            node.createwallet(wallet_name=name, blsct=True)
            node.unloadwallet(name)
            wallet_file = os.path.join(wallets_dir, name, "wallet.dat")
            self.keep_records(wallet_file, kept)
            assert_equal(record_types(wallet_file), kept)

            assert_raises_rpc_error(-4, refusal, node.loadwallet, name)
            assert name not in node.listwallets()
            # Loading records the client version, and nothing else.
            assert record_types(wallet_file) <= kept | {b"version"}

            assert_raises_rpc_error(-4, refusal, node.restorewallet, f"{name}_restored/b", wallet_file)
            assert not os.path.exists(os.path.join(wallets_dir, f"{name}_restored"))

    def test_existing_keyless_legacy_wallets_load(self):
        self.log.info("Existing blank, watch-only and encrypted legacy wallets still load")
        node = self.nodes[0]
        for name, options in (
            ("legacy_blank", {"blank": True}),
            ("legacy_no_keys", {"disable_private_keys": True}),
            ("legacy_blank_no_keys", {"blank": True, "disable_private_keys": True}),
            ("legacy_encrypted", {"passphrase": "pass"}),
        ):
            self.create_legacy_wallet(name, **options)
            node.unloadwallet(name)
            node.loadwallet(name)

    def test_legacy_createfromdump(self):
        if not self.is_wallet_tool_compiled():
            self.log.info("Skipping the createfromdump check: the wallet tool is not compiled")
            return
        self.log.info("navio-wallet createfromdump still recreates a legacy wallet")
        node = self.nodes[0]
        address = self.create_legacy_wallet("dump_source").getnewaddress(label="", address_type="legacy")
        node.unloadwallet("dump_source")
        dump_path = os.path.join(self.options.tmpdir, "dump_source.dump")
        for wallet_name, command in (("dump_source", "dump"), ("from_dump", "createfromdump")):
            result = self.wallet_tool(f"-wallet={wallet_name}", f"-dumpfile={dump_path}", command)
            assert_equal(result.stderr, "")
            assert_equal(result.returncode, 0)
        node.loadwallet("from_dump")
        wallet = node.get_wallet_rpc("from_dump")
        assert_equal(wallet.getwalletinfo()["blsct"], False)
        assert_equal(wallet.getaddressinfo(address)["ismine"], True)

    def test_legacy_wallet_unaffected(self):
        """A plain (non-BLSCT-flagged) wallet is unaffected by the 4
        wallet-flag guards (dumpwallet/sethdseed/signmessage/importwallet),
        since those only fire when WALLET_FLAG_BLSCT is set on the wallet.
        But this node's chain is still blsctregtest (fBLSCT=true), so the
        chain-level guard on importprivkey/dumpprivkey/importaddress/
        importpubkey/importmulti still applies -- it does not care about the
        wallet's own flags, only the chain's consensus rules."""
        self.log.info("A plain legacy (non-BLSCT) wallet is unaffected by the 4 wallet-flag guards")
        legacy_wallet = self.create_legacy_wallet("legacy_guards")

        dump_path = os.path.join(self.options.tmpdir, 'legacy_dump.txt')
        result = legacy_wallet.dumpwallet(dump_path)
        assert_equal(result["filename"], dump_path)
        assert os.path.exists(dump_path)

        legacy_wallet.sethdseed()

        addr = legacy_wallet.getnewaddress(label="", address_type="legacy")
        sig = legacy_wallet.signmessage(addr, "hello legacy")
        assert sig

        importer = self.create_legacy_wallet("legacy_guards_importer")
        importer.importwallet(dump_path)

        self.log.info("...but the chain-level fBLSCT guard still applies to this plain wallet's transparent-key RPCs")
        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so dumpprivkey is not available",
            legacy_wallet.dumpprivkey,
            addr,
        )
        assert_raises_rpc_error(
            -4,
            "transparent (ECDSA) keys cannot send or receive here, so importprivkey is not available",
            importer.importprivkey,
            "cNotAValidKeyButTheGuardFiresBeforeItIsParsed",
        )

    def test_migratewallet_removed(self):
        node = self.nodes[0]
        self.log.info("migratewallet no longer exists")
        assert_raises_rpc_error(-32601, "Method not found", node.migratewallet, "blsct_guards")

        self.log.info("Loading a legacy wallet does not point at migratewallet")
        legacy_wallet = self.create_legacy_wallet("legacy_unloaded")
        node.unloadwallet("legacy_unloaded")
        warnings = node.loadwallet("legacy_unloaded")["warnings"]
        assert_equal(warnings, ["Wallet loaded successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future."])

        self.log.info("An existing legacy wallet can still be backed up and restored")
        legacy_wallet = node.get_wallet_rpc("legacy_unloaded")
        address = legacy_wallet.getnewaddress(label="", address_type="legacy")
        backup_path = os.path.join(self.options.tmpdir, "legacy_unloaded.bak")
        legacy_wallet.backupwallet(backup_path)
        node.restorewallet("legacy_restored", backup_path)
        restored = node.get_wallet_rpc("legacy_restored")
        assert_equal(restored.getwalletinfo()["blsct"], False)
        assert_equal(restored.getaddressinfo(address)["ismine"], True)


if __name__ == '__main__':
    BLSCTLegacyRPCGuardsTest(__file__).main()
