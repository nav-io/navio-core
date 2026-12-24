#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression test: token/NFT minting and sends next to an own HTLC output.

When a wallet holds a custom-script output (such as an HTLC created with both
an own BLSCT address and an explicit HTLC scriptPubKey) whose value is >= 1 NAV,
two bugs previously caused minttoken, mintnft, and token/NFT sends to fail with
"Not enough funds available":
1. KeyMan::IsMineMode classified non-zero-spendingKey outputs with custom
   scriptPubKeys as ISMINE_SPENDABLE_BLSCT even though KeyMan::GetHashId returns
   null for non-spendable scripts and TxFactory cannot spend them.
2. TxFactory::AddAvailableCoins gathered native fee coins for TX_MINT_TOKEN and
   non-native NORMAL sends with min_sum_amount = COIN, so AvailableBlsctCoins /
   AvailableCoins stopped early after returning only the >= 1 NAV HTLC output,
   which the inner loop then skipped.
"""

from decimal import Decimal
import hashlib

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than


class BlsctMintNextToHtlcTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        self.extra_args = [['-servecandidates=0']]
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        while n > 0:
            batch = min(n, 2)
            self.generatetoblsctaddress(self.nodes[0], batch, self.maddr)
            n -= batch

    def send_raw(self, wallet, outputs):
        raw = wallet.createblsctrawtransaction([], outputs)
        funded = wallet.fundblsctrawtransaction(raw)
        signed = wallet.signblsctrawtransaction(funded)
        return self.nodes[0].sendrawtransaction(signed)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner", blsct=True)
        miner = node.get_wallet_rpc("miner")
        self.maddr = miner.getnewaddress(label="", address_type="blsct")
        self.mine(110)

        for idx, (mode, storage_output) in enumerate(
            [("output_storage", True), ("full_tx", False)], start=1
        ):
            self.log.info(f"Testing {mode} wallet (storage_output={storage_output})")
            node.createwallet(wallet_name=mode, blsct=True, storage_output=storage_output)
            wallet = node.get_wallet_rpc(mode)
            addr = wallet.getnewaddress(label="", address_type="blsct")

            miner.sendtoblsctaddress(addr, 40)
            miner.sendtoblsctaddress(addr, 5)
            self.mine()

            token_id = wallet.createtoken({"name": f"tok_{mode}"}, 1000)["tokenId"]
            nft_id = wallet.createnft({"name": f"nft_{mode}"}, 100)["tokenId"]
            self.mine()

            # Build and import an HTLC script, then fund a 30 NAV custom-script
            # output that also carries the wallet's own address (non-zero
            # blsctData.spendingKey + non-spendable HTLC scriptPubKey).
            blinding_key = f"{idx:02x}" * 32
            desc = {
                "type": "atomic_swap",
                "address_a": addr,
                "address_b": addr,
                "hash": hashlib.sha256(bytes([idx]) * 32).hexdigest(),
                "locktime": node.getblockcount() + 400,
                "blinding_key": blinding_key,
            }
            script_hex = wallet.importblsctscript(desc, False)["script"]
            self.send_raw(
                wallet,
                [{
                    "address": addr,
                    "script": script_hex,
                    "amount": 30 * COIN,
                    "blinding_key": blinding_key,
                }],
            )
            self.mine()

            # The custom-script HTLC output must be reported as watch-only and
            # non-spendable, and excluded from the default spendable balance.
            unspent = wallet.listblsctunspent(0)
            htlc_utxos = [u for u in unspent if u["scriptPubKey"] == script_hex]
            assert_equal(len(htlc_utxos), 1)
            assert_equal(Decimal(str(htlc_utxos[0]["amount"])), Decimal("30"))
            assert_equal(htlc_utxos[0]["watchonly"], True)
            assert_equal(htlc_utxos[0]["signable"], False)
            assert_equal(htlc_utxos[0]["spendable"], False)

            spendable_bal = Decimal(str(wallet.getbalance()))
            total_bal = Decimal(str(wallet.getbalance("*", 0, True)))
            assert_greater_than(spendable_bal, Decimal("10"))
            assert_equal(total_bal - spendable_bal, Decimal("30"))

            # Minting tokens/NFTs, sending tokens/NFTs, ordinary sends,
            # consolidation, and staking must all succeed next to the 30 NAV HTLC.
            for round_idx in range(1, 4):
                wallet.minttoken(token_id, addr, 1)
                wallet.mintnft(nft_id, round_idx, addr, {"round": str(round_idx)})
                self.mine()

                wallet.sendtokentoblsctaddress(token_id, self.maddr, 1)
                wallet.sendnfttoblsctaddress(nft_id, round_idx, self.maddr)
                wallet.sendtoblsctaddress(self.maddr, 0.1)
                wallet.consolidate()
                self.mine()

            miner.sendtoblsctaddress(addr, 105)
            self.mine()
            wallet.stakelock(100)
            self.mine()


if __name__ == '__main__':
    BlsctMintNextToHtlcTest(__file__).main()
