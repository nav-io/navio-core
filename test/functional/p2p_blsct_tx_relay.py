#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Relay of BLSCT transactions a node cannot accept as they arrive.

A BLSCT input names the output it spends, not the parent's txid, so a node
holding a child without its parent asks for the parent by output id. Its
validity rests on an aggregate BLS signature covering its inputs, outputs and
balance, which is checked for an orphan only once its parent is known.

- A child reaching a node that never saw its parent: the node fetches the
  parent from the announcing peer and accepts both.
- A transaction with a wrong signature is not accepted, whether its parents
  are known or it waits as an orphan, and does not stop the correctly signed
  transaction from being accepted afterwards.
"""

from decimal import Decimal

from test_framework.messages import CTransaction, from_hex, msg_generic
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FUNDING_AMOUNT = Decimal("10")


def with_signature_of(tx_hex, signer_hex):
    """tx_hex carrying the signature of signer_hex."""
    tx = from_hex(CTransaction(), tx_hex)
    assert_equal(tx.serialize().hex(), tx_hex)
    signature = from_hex(CTransaction(), signer_hex).txSig
    assert tx.txSig.sig != signature.sig
    tx.txSig = signature
    return tx.serialize().hex()


class RelayPeer(P2PInterface):
    """Records what the node requests."""

    def __init__(self):
        super().__init__()
        self.requested = set()

    def on_getdata(self, message):
        self.requested.update(inv.hash for inv in message.inv)


class P2PBlsctTxRelayTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 2
        self.chain = "blsctregtest"
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, node, n=1):
        while n > 0:
            batch = min(n, 4)
            self.generatetoblsctaddress(node, batch, self.miner_addr)
            n -= batch

    def send(self):
        """Send from node0's wallet and return the new transaction's txid."""
        node = self.nodes[0]
        before = set(node.getrawmempool())
        self.sender.sendtoblsctaddress(self.miner_addr, Decimal("1"))
        added = set(node.getrawmempool()) - before
        assert_equal(len(added), 1)
        return added.pop()

    def run_test(self):
        node0 = self.nodes[0]
        node0.createwallet(wallet_name="funder", blsct=True, storage_output=True)
        node0.createwallet(wallet_name="sender", blsct=True, storage_output=True)
        funder = node0.get_wallet_rpc("funder")
        self.sender = node0.get_wallet_rpc("sender")
        self.miner_addr = funder.getnewaddress(label="", address_type="blsct")
        self.mine(node0, 110)
        funder.sendtoblsctaddress(self.sender.getnewaddress(label="", address_type="blsct"), FUNDING_AMOUNT)
        self.mine(node0)

        self.test_missing_parent_fetched()
        self.test_wrong_signature()

    def test_missing_parent_fetched(self):
        self.log.info("A node sent only a child fetches the parent from the announcing peer")
        node0, node1 = self.nodes
        self.disconnect_nodes(1, 0)
        assert_equal(len(self.sender.listblsctunspent()), 1)
        # node0 announces a transaction when it enters the mempool and not again
        # on reconnect: only its periodic reattempt of unbroadcast transactions,
        # minutes later, would tell node1 about this parent.
        parent = self.send()
        # node1 dials node0, so it asks node0 for transactions without the
        # delay it applies to inbound peers.
        self.connect_nodes(1, 0)
        assert_equal(node1.getrawmempool(), [])
        with node1.assert_debug_log(expected_msgs=["stored orphan tx", "Requesting outid", "accepted orphan tx"], timeout=60):
            child = self.send()
            assert_equal(node0.getmempoolentry(child)["depends"], [parent])
            self.wait_until(lambda: sorted(node1.getrawmempool()) == sorted([parent, child]))
        assert_equal(node1.getmempoolentry(child)["depends"], [parent])

        self.log.info("The other node can mine what it fetched")
        self.mine(node1)
        assert_equal(node0.getrawmempool(), [])
        assert_equal(node1.getrawmempool(), [])
        node0.syncwithvalidationinterfacequeue()
        for txid in (parent, child):
            assert_equal(self.sender.gettransaction(txid)["confirmations"], 1)

    def test_wrong_signature(self):
        self.log.info("A wrongly signed transaction is refused, as a transaction and as an orphan")
        node0, node1 = self.nodes
        self.disconnect_nodes(1, 0)
        assert_equal(len(self.sender.listblsctunspent()), 1)
        parent = self.send()
        child = self.send()
        assert_equal(node0.getmempoolentry(child)["depends"], [parent])
        parent_hex = node0.getrawtransaction(parent)
        child_hex = node0.getrawtransaction(child)
        # Each takes the other's signature: well formed, but signing something else.
        bad_parent = with_signature_of(parent_hex, child_hex)
        bad_child = with_signature_of(child_hex, parent_hex)
        node0.decoderawtransaction(bad_parent)
        node0.decoderawtransaction(bad_child)

        peer = node1.add_p2p_connection(RelayPeer())

        with node1.assert_debug_log(expected_msgs=["was not accepted: failed-signature-check"]):
            peer.send_and_ping(msg_generic(b"tx", bytes.fromhex(bad_parent)))
        assert_equal(node1.getrawmempool(), [])

        self.log.info("A wrongly signed orphan is dropped once its parent arrives")
        [spent] = [vin["outid"] for vin in node0.getrawtransaction(child, True)["vin"]]
        with node1.assert_debug_log(expected_msgs=["stored orphan tx"]):
            peer.send_and_ping(msg_generic(b"tx", bytes.fromhex(bad_child)))
        peer.wait_until(lambda: int(spent, 16) in peer.requested)
        with node1.assert_debug_log(expected_msgs=["invalid orphan tx", "failed-signature-check"], timeout=30):
            peer.send_message(msg_generic(b"tx", bytes.fromhex(parent_hex)))
            self.wait_until(lambda: node1.getrawmempool() == [parent])
        peer.sync_with_ping()
        assert_equal(node1.getrawmempool(), [parent])

        self.log.info("The correctly signed child is still accepted")
        peer.send_and_ping(msg_generic(b"tx", bytes.fromhex(child_hex)))
        assert_equal(sorted(node1.getrawmempool()), sorted([parent, child]))


if __name__ == "__main__":
    P2PBlsctTxRelayTest(__file__).main()
