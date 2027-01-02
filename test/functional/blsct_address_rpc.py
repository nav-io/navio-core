#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that address-generating RPCs are consistently BLSCT-aware.

On a BLSCT wallet, `getnewaddress` and `getrawchangeaddress` must both
return confidential (`rnv1...`) addresses, and requesting an explicit
transparent `address_type` must be rejected rather than silently handing
back an address that breaks the wallet's confidentiality guarantees.

Transparent wallets must be unaffected: `getrawchangeaddress` should keep
returning addresses of the wallet's configured change/address type.
"""

from test_framework.messages import ser_string
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

# A well-formed regtest BLSCT address whose view and spend keys are both the
# identity (point at infinity). It is not a valid address.
IDENTITY_KEY_ADDRESS = "rnv1cqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwwvmtas"


class BlsctAddressRpcTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Create a BLSCT wallet and a transparent (bech32) wallet")
        node.createwallet(wallet_name="blsct_wallet", blsct=True)
        node.createwallet(wallet_name="plain_wallet", blsct=False)
        blsct_wallet = node.get_wallet_rpc("blsct_wallet")
        plain_wallet = node.get_wallet_rpc("plain_wallet")

        self.log.info("getnewaddress on a BLSCT wallet returns an rnv1... address by default")
        addr = blsct_wallet.getnewaddress()
        assert addr.startswith("rnv1")
        assert_equal(blsct_wallet.getaddressinfo(addr)["isblsct"], True)

        self.log.info("getnewaddress with address_type=blsct explicitly also works")
        addr = blsct_wallet.getnewaddress(label="", address_type="blsct")
        assert addr.startswith("rnv1")
        assert_equal(blsct_wallet.getaddressinfo(addr)["isblsct"], True)

        self.log.info("getnewaddress rejects an explicit transparent address_type on a BLSCT wallet")
        for bad_type in ("bech32", "legacy", "p2sh-segwit", "bech32m"):
            assert_raises_rpc_error(
                -8,
                "This is a BLSCT wallet; addresses must be of type \"blsct\"",
                blsct_wallet.getnewaddress,
                "",
                bad_type,
            )

        self.log.info("getrawchangeaddress on a BLSCT wallet returns an rnv1... change address")
        change_addr = blsct_wallet.getrawchangeaddress()
        assert change_addr.startswith("rnv1")
        assert_equal(blsct_wallet.getaddressinfo(change_addr)["isblsct"], True)

        self.log.info("getrawchangeaddress with address_type=blsct explicitly also works")
        change_addr2 = blsct_wallet.getrawchangeaddress(address_type="blsct")
        assert change_addr2.startswith("rnv1")

        self.log.info("getrawchangeaddress rejects an explicit transparent address_type on a BLSCT wallet")
        for bad_type in ("bech32", "legacy", "p2sh-segwit", "bech32m"):
            assert_raises_rpc_error(
                -8,
                "This is a BLSCT wallet; addresses must be of type \"blsct\"",
                blsct_wallet.getrawchangeaddress,
                bad_type,
            )

        self.log.info("BLSCT change addresses are drawn from a distinct pool than receive addresses")
        receive_addr = blsct_wallet.getnewaddress()
        assert receive_addr != change_addr
        assert receive_addr != change_addr2
        # Every change-address call returns the same address on purpose: the
        # change account (CHANGE_ACCOUNT) is a single destination pinned to
        # sub-address index 0 in blsct::KeyMan::GetSubAddressFromPool. Reuse
        # leaks nothing because BLSCT outputs are stealth-derived -- each output
        # gets a fresh blinding key, so payments to one sub-address are
        # unlinkable on chain -- and a small sub-address set keeps wallet sync
        # cheap. Real sends through blsct::TxFactory take the identical path.
        assert_equal(change_addr, change_addr2)

        self.log.info("Transparent wallets are unaffected: getnewaddress/getrawchangeaddress keep working")
        plain_addr = plain_wallet.getnewaddress()
        assert not plain_addr.startswith("rnv1")
        assert_equal(plain_wallet.getaddressinfo(plain_addr).get("isblsct"), None)

        plain_change_addr = plain_wallet.getrawchangeaddress()
        assert not plain_change_addr.startswith("rnv1")

        # Default address/change type is bech32 (see DEFAULT_ADDRESS_TYPE);
        # explicit non-BLSCT address_type requests keep working unaffected.
        legacy_change = plain_wallet.getrawchangeaddress(address_type="legacy")
        info = plain_wallet.getaddressinfo(legacy_change)
        assert not info.get("iswitness", False)

        bech32_change = plain_wallet.getrawchangeaddress(address_type="bech32")
        info = plain_wallet.getaddressinfo(bech32_change)
        assert info.get("iswitness", False)

        if self.is_sqlite_compiled():
            self.test_stored_identity_label(node, blsct_wallet)

    def test_stored_identity_label(self, node, wallet):
        try:
            self.skip_if_no_py_sqlite3()
        except SkipTest as e:
            self.log.info(f"Skipping the stored label of an identity-key address: {e.message}")
            return
        self.log.info("A stored label of an identity-key address is not loaded")
        import sqlite3

        mine = wallet.getnewaddress()
        node.createwallet(wallet_name="receiver", blsct=True)
        receiver = node.get_wallet_rpc("receiver").getnewaddress()
        self.generatetoblsctaddress(node, 101, mine)
        wallet.sendtoblsctaddress(receiver, 1)
        self.generatetoblsctaddress(node, 1, mine)

        # setlabel refuses the address now, so write the records it used to.
        node.unloadwallet("blsct_wallet")
        rows = {ser_string(kind) + ser_string(IDENTITY_KEY_ADDRESS.encode()): ser_string(value)
                for kind, value in ((b"name", b"identity"), (b"purpose", b"send"))}
        db = sqlite3.connect(node.wallets_path / "blsct_wallet" / self.wallet_data_filename)
        with db:
            db.executemany("INSERT INTO main VALUES (?, ?)", rows.items())
        db.close()
        with node.assert_debug_log(["Skipping the label of invalid address",
                                    "Skipping the purpose of invalid address"]):
            node.loadwallet("blsct_wallet")

        sends = [tx for tx in wallet.listtransactions("*", 1000) if tx["category"] == "send"]
        assert sends
        assert all("label" not in tx for tx in sends)
        assert "identity" not in wallet.listlabels()
        assert all(entry["address"] for entry in wallet.listreceivedbyaddress(0, True))

        node.unloadwallet("blsct_wallet")
        db = sqlite3.connect(node.wallets_path / "blsct_wallet" / self.wallet_data_filename)
        stored = dict(db.execute("SELECT key, value FROM main"))
        db.close()
        for key, value in rows.items():
            assert_equal(stored[key], value)


if __name__ == "__main__":
    BlsctAddressRpcTest(__file__).main()
