#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""getreceivedby* and listreceivedby* report NAV only.

Token and NFT outputs, minted or transferred, carry an amount or an NFT in the
same fields as a NAV output, so they must not be counted as NAV received. Both
wallet storage modes are covered, as each tallies from its own output map.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NAV_AMOUNT = Decimal("2")


class BlsctListReceivedTokensTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True
        # Keep the receiver wallets from serving their NAV coins as cover
        # candidates during slow runs, which would add a second receipt.
        self.extra_args = [["-servecandidates=0"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, num=1):
        self.generatetoblsctaddress(self.nodes[0], num, self.miner_address)

    def rows_by(self, rows, key):
        return {row[key]: row for row in rows}

    def run_test(self):
        self.nodes[0].createwallet(wallet_name="funder", blsct=True)
        funder = self.nodes[0].get_wallet_rpc("funder")
        self.miner_address = funder.getnewaddress(label="", address_type="blsct")

        receivers = []
        for storage_output in [False, True]:
            name = "outputs" if storage_output else "txs"
            self.nodes[1].createwallet(wallet_name=name, blsct=True, storage_output=storage_output)
            wallet = self.nodes[1].get_wallet_rpc(name)
            receivers.append((wallet,
                              wallet.getnewaddress(label="mixed", address_type="blsct"),
                              wallet.getnewaddress(label="tokens", address_type="blsct")))

        self.mine(101)
        token = funder.createtoken({"name": "Token"}, 1000)["tokenId"]
        nft = funder.createnft({"name": "Nft"}, 1000)["tokenId"]
        self.mine()
        # Tokens and an NFT for the funder to transfer later.
        funder.minttoken(token, self.miner_address, 100)
        for nft_id in range(1, len(receivers) + 1):
            funder.mintnft(nft, nft_id, self.miner_address, {})
        self.mine()

        self.log.info("Receive NAV")
        for _, mixed, _ in receivers:
            funder.sendtoblsctaddress(mixed, NAV_AMOUNT)
        self.mine()
        nav_height = self.nodes[0].getblockcount()
        nav_only = [self.rows_by(wallet.listreceivedbyaddress(), "address")[mixed]
                    for wallet, mixed, _ in receivers]

        self.log.info("Receive tokens and NFTs, by mint and by transfer")
        nft_id = len(receivers)
        for index, (_, mixed, tokens) in enumerate(receivers):
            for address in [mixed, tokens]:
                funder.minttoken(token, address, 5)
                self.mine()
                funder.sendtokentoblsctaddress(token, address, 7)
                self.mine()
                nft_id += 1
                funder.mintnft(nft, nft_id, address, {})
                self.mine()
            funder.sendnfttoblsctaddress(nft, index + 1, tokens)
            self.mine()

        for (wallet, mixed, tokens), before in zip(receivers, nav_only):
            self.log.info(f"Only NAV is reported by the {wallet.getwalletinfo()['walletname']} wallet")
            # The token receipts did arrive.
            assert_equal(wallet.gettokenbalance(token), 24)
            assert_equal(len(wallet.getnftbalance(nft)), 3)

            assert_equal(wallet.getreceivedbyaddress(mixed), NAV_AMOUNT)
            assert_equal(wallet.getreceivedbyaddress(tokens), 0)
            assert_equal(wallet.getreceivedbylabel("mixed"), NAV_AMOUNT)
            assert_equal(wallet.getreceivedbylabel("tokens"), 0)

            rows = self.rows_by(wallet.listreceivedbyaddress(), "address")
            assert tokens not in rows
            # The later token receipts add no txid or output, and do not lower
            # the confirmations of the NAV one.
            row = rows[mixed]
            assert_equal(row["amount"], NAV_AMOUNT)
            assert_equal(row["txids"], before["txids"])
            assert_equal(row["outputs"], before["outputs"])
            confirmations = self.nodes[1].getblockcount() - nav_height + 1
            assert_equal(row["confirmations"], confirmations)

            empty = self.rows_by(wallet.listreceivedbyaddress(1, True), "address")[tokens]
            assert_equal((empty["amount"], empty["confirmations"], empty["txids"], empty["outputs"]),
                         (0, 0, [], []))

            labels = self.rows_by(wallet.listreceivedbylabel(), "label")
            assert "tokens" not in labels
            assert_equal((labels["mixed"]["amount"], labels["mixed"]["confirmations"]),
                         (NAV_AMOUNT, confirmations))
            empty = self.rows_by(wallet.listreceivedbylabel(1, True), "label")["tokens"]
            assert_equal((empty["amount"], empty["confirmations"]), (0, 0))


if __name__ == '__main__':
    BlsctListReceivedTokensTest(__file__).main()
