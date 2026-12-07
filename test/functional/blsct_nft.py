#!/usr/bin/env python3
# Copyright (c) 2024 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.blocktools import assert_block_round_trips
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

# blsctregtest ('rnv' hrp) encoding of the ETH-serialized identity (0xc0 followed
# by 47 zero bytes) for both the view and the spend key.
NULL_KEY_ADDRESS = "rnv1cqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpsqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwwvmtas"

class NavioBlsctNftTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        # Set up two nodes for the test
        self.num_nodes = 2
        self.chain = 'blsctregtest'
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def generate_blsct_blocks(self, node, address, num_blocks, batch_size=2):
        blocks = []
        remaining = num_blocks
        while remaining > 0:
            to_generate = min(batch_size, remaining)
            blocks.extend(self.generatetoblsctaddress(node, to_generate, address))
            remaining -= to_generate
        return blocks

    def assert_nft_block_round_trips(self, node, block_hash):
        """The framework's CBlock parses a block holding NFT outputs, which
        carry BLSCT keys but no range proof, and serializes it back."""
        block = assert_block_round_trips(node, block_hash)
        assert any(out.tokenId.isNFT() and out.blsctData.has_keys() and not out.blsctData.rangeProof.Vs
                   for tx in block.vtx for out in tx.vout), \
            "block has no NFT output with keys and an empty range proof"

    def run_test(self):
        self.log.info("Creating wallet1 with BLSCT")

        # Create a new wallet

        #self.init_wallet(node=0, blsct=True)
        self.nodes[0].createwallet(wallet_name="wallet1", blsct=True)
        self.nodes[1].createwallet(wallet_name="wallet1", blsct=True)
        wallet = self.nodes[0].get_wallet_rpc("wallet1")
        wallet_2 = self.nodes[1].get_wallet_rpc("wallet1")

        self.log.info("Loading wallet1")

        # Ensure wallet is loaded
        wallets = self.nodes[0].listwallets()
        assert "wallet1" in wallets, "wallet1 was not loaded successfully"

        self.log.info("Generating BLSCT address")

        # Generate a BLSCT address
        blsct_address = wallet.getnewaddress(label="", address_type="blsct")
        blsct_address_2 = wallet_2.getnewaddress(label="", address_type="blsct")

        self.log.info(f"BLSCT address NODE 1: {blsct_address}")
        self.log.info(f"BLSCT address NODE 2: {blsct_address_2}")

        # Generate blocks and fund the BLSCT address
        self.log.info("Generating 101 blocks to the BLSCT address")
        block_hashes = self.generate_blsct_blocks(self.nodes[0], blsct_address, 101)

        self.log.info(f"Generated blocks: {len(block_hashes)}")

        # Check the balance of the wallet
        balance = wallet.getbalance()
        self.log.info(f"Balance in wallet1: {balance}")

        assert_equal(len(block_hashes), 101)
        assert balance > 0, "Balance should be greater than zero after mining"

        self.log.info("Creating NFT collection and mining 1 block")
        token = wallet.createnft({"name": "Test"}, 1000)
        block_hashes = self.generate_blsct_blocks(self.nodes[0], blsct_address, 1)

        tokens = self.nodes[0].listtokens()
        assert len(tokens) == 1, "length of tokens is not 1"

        self.log.info(f"Created NFT: {token['tokenId']}")

        assert tokens[0]['type'] == 'nft', "token type is not token"
        assert tokens[0]['metadata'] == [{'key':'name', 'value':'Test'}], "incorrect metadata"
        assert tokens[0]['maxSupply'] == 1000, "incorrect max supply"
        assert tokens[0]['mintedNft'] == [], "incorrect current supply"

        # A destination that is not a BLSCT address must be rejected: it would
        # otherwise mint into an output whose ownership keys are publicly
        # derivable constants, i.e. spendable by anyone.
        for bad_address in ["notanaddress", ""]:
            assert_raises_rpc_error(-5, "Invalid BLSCT address",
                                    wallet.mintnft, token['tokenId'], 1, bad_address,
                                    {"id": "null"})

        # A well-formed BLSCT address encoding the identity (point at infinity)
        # for both keys decodes fine and validateaddress calls it valid, but its
        # outputs are anyone-can-spend just the same, so it must be rejected.
        assert_raises_rpc_error(-5, "BLSCT address has null keys",
                                wallet.mintnft, token['tokenId'], 1, NULL_KEY_ADDRESS,
                                {"id": "null"})

        wallet.mintnft(token['tokenId'], 1, blsct_address, {"id": "null"})
        block_hashes = self.generate_blsct_blocks(self.nodes[0], blsct_address, 1)
        self.assert_nft_block_round_trips(self.nodes[0], block_hashes[0])

        tokenInfo = self.nodes[0].gettoken(token['tokenId'])

        assert tokenInfo['type'] == 'nft', "token type is not token"
        assert tokenInfo['metadata'] ==[{'key':'name', 'value':'Test'}], "incorrect metadata"
        assert tokenInfo['maxSupply'] == 1000, "incorrect max supply"
        assert tokenInfo['mintedNft'] == [{'index': '1', 'metadata': [{'key': 'id', 'value': 'null'}]}], "incorrect current supply"

        self.log.info(f"Minted 1 NFT")

        nft_balance = wallet.getnftbalance(token['tokenId'])
        nft_balance_2 = wallet_2.getnftbalance(token['tokenId'])

        self.log.info(f"Balance in NODE 1: {nft_balance}")
        self.log.info(f"Balance in NODE 2: {nft_balance_2}")

        assert nft_balance == [{'index': '1', 'metadata': [{'key': 'id', 'value': 'null'}]}], "incorrect nft balance in node 1"
        assert nft_balance_2 == [], "incorrect nft balance in node 2"

        # A second NFT of the collection is tallied apart from the first.
        wallet.mintnft(token['tokenId'], 2, blsct_address, {"id": "two"})
        self.generate_blsct_blocks(self.nodes[0], blsct_address, 1)

        nft_balance = wallet.getnftbalance(token['tokenId'])
        assert nft_balance == [{'index': '1', 'metadata': [{'key': 'id', 'value': 'null'}]},
                               {'index': '2', 'metadata': [{'key': 'id', 'value': 'two'}]}], "incorrect nft balance in node 1"

        self.log.info(f"Sending NFT with id #1 to NODE 2")

        wallet.sendnfttoblsctaddress(token['tokenId'], 1, blsct_address_2)
        block_hashes = self.generate_blsct_blocks(self.nodes[0], blsct_address, 1)
        self.assert_nft_block_round_trips(self.nodes[0], block_hashes[0])

        nft_balance = wallet.getnftbalance(token['tokenId'])
        nft_balance_2 = wallet_2.getnftbalance(token['tokenId'])

        self.log.info(f"Balance in NODE 1: {nft_balance}")
        self.log.info(f"Balance in NODE 2: {nft_balance_2}")

        assert nft_balance_2 == [{'index': '1', 'metadata': [{'key': 'id', 'value': 'null'}]}], "incorrect nft balance in node 2"
        assert nft_balance == [{'index': '2', 'metadata': [{'key': 'id', 'value': 'two'}]}], "incorrect nft balance in node"


if __name__ == '__main__':
    NavioBlsctNftTest(__file__).main()
