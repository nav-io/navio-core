#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Encrypted p2p messaging: navio-core running as a leaf (-p2pmsgleaf).

A leaf advertises NODE_P2PMSG_V2 plus NODE_P2PMSG_LEAF, receives and sends, and
relays nobody else's messages. p2pmsg_leaf.py covers how a relay treats a peer
with those bits; this covers the node that sets them.

PoW difficulty is 1 bit so the test does not burn CPU, and the background
candidate pull is pushed out of the way so the wire carries only what the test
sends.
"""

from test_framework.messages import (
    NODE_P2PMSG_LEAF,
    NODE_P2PMSG_V2,
    msg_dp2pmsg,
    msg_p2pmsg,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ARGS = ["-p2pmsg=1", "-p2pmsgpowbits=1", "-candidatepullinterval=3600"]
LEAF_ARGS = ARGS + ["-p2pmsgleaf=1"]


class P2PMsgLeafNodeTest(BitcoinTestFramework):
    def add_options(self, parser):
        # Without these the framework starts nodes with -disablewallet, and
        # no candidate serving thread could start on any of them.
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [ARGS, LEAF_ARGS, ARGS]

    def setup_network(self):
        # Each part of the test wires the nodes itself.
        self.setup_nodes()

    def sent_to(self, node, other):
        """Bytes of p2pmsg and dp2pmsg `node` has sent to node `other`."""
        tag = f"testnode{other}"
        peers = [p for p in node.getpeerinfo() if tag in p["subver"]]
        assert_equal(len(peers), 1)
        sent = peers[0]["bytessent_per_msg"]
        return sent.get("p2pmsg", 0), sent.get("dp2pmsg", 0)

    def send_and_receive(self, sender, recipient, stem):
        before = recipient.getp2pmsginfo()["pings_received"]
        inbox = recipient.getp2pmsginfo()["inbox_pubkey"]
        assert_equal(sender.sendp2pping(inbox, stem), True)
        self.wait_until(lambda: recipient.getp2pmsginfo()["pings_received"] == before + 1, timeout=30)

    def run_test(self):
        relay, leaf, far = self.nodes

        self.log.info("A leaf advertises the format bit and the leaf bit")
        relay_services = int(relay.getnetworkinfo()["localservices"], 16)
        assert_equal(relay_services & (NODE_P2PMSG_V2 | NODE_P2PMSG_LEAF), NODE_P2PMSG_V2)
        # Nothing else differs from a node run without the option.
        assert_equal(int(leaf.getnetworkinfo()["localservices"], 16), relay_services | NODE_P2PMSG_LEAF)
        assert "P2PMSG_LEAF" in leaf.getnetworkinfo()["localservicesnames"]
        assert_equal(leaf.getp2pmsginfo()["leaf"], True)
        assert_equal(relay.getp2pmsginfo()["leaf"], False)

        # Envelopes for the leaf that no node below has seen, to hand it later.
        self.log.info("Capture two envelopes on a node not yet connected")
        capture = far.add_p2p_connection(P2PInterface(), services=NODE_P2PMSG_V2)
        capture.sync_with_ping()
        leaf_inbox = leaf.getp2pmsginfo()["inbox_pubkey"]
        payloads = []
        for count in (1, 2):
            assert_equal(far.sendp2pping(leaf_inbox, False), True)
            capture.wait_until(lambda: capture.message_count["p2pmsg"] == count, timeout=30)
            payloads.append(capture.last_message["p2pmsg"].payload)
        far.disconnect_p2ps()

        self.log.info("A relay never stems to the leaf")
        self.connect_nodes(1, 0)
        info = relay.getp2pmsginfo()
        assert_equal(info["relay_capable_peers"], 0)
        assert_equal(info["leaf_peers"], 1)
        # With the leaf as its only peer there is no stem route: it fluffs.
        self.send_and_receive(relay, leaf, stem=True)
        fluff_bytes, stem_bytes = self.sent_to(relay, 1)
        assert fluff_bytes > 0
        assert_equal(stem_bytes, 0)
        self.send_and_receive(relay, leaf, stem=False)

        self.log.info("What the leaf sends arrives")
        self.send_and_receive(leaf, relay, stem=True)
        assert self.sent_to(leaf, 0)[1] > 0  # it originates as stem like any node
        self.send_and_receive(leaf, relay, stem=False)

        self.log.info("The leaf relays neither stem nor fluff for others")
        self.connect_nodes(1, 2)
        sender = leaf.add_p2p_connection(P2PInterface(), services=NODE_P2PMSG_V2)
        observer = leaf.add_p2p_connection(P2PInterface(), services=NODE_P2PMSG_V2)
        sender.sync_with_ping()
        observer.sync_with_ping()
        to_nodes = (self.sent_to(leaf, 0), self.sent_to(leaf, 2))

        def assert_observed(p2pmsg):
            # The leaf relays while it processes the message, so the pong on
            # `sender` means it is done, and the one on `observer` that
            # anything pushed to it has arrived.
            sender.sync_with_ping()
            observer.sync_with_ping()
            assert_equal(observer.message_count["p2pmsg"], p2pmsg)
            assert_equal(observer.message_count["dp2pmsg"], 0)

        def assert_delivered_only(msg):
            # Delivered to the leaf itself, so it was accepted, and yet
            # neither relayed nor answered.
            before = leaf.getp2pmsginfo()["pings_received"]
            heard = (sender.message_count["p2pmsg"], sender.message_count["dp2pmsg"])
            sender.send_message(msg)
            self.wait_until(lambda: leaf.getp2pmsginfo()["pings_received"] == before + 1, timeout=30)
            assert_observed(p2pmsg=0)
            assert_equal((sender.message_count["p2pmsg"], sender.message_count["dp2pmsg"]), heard)

        assert_delivered_only(msg_dp2pmsg(payloads[0]))
        assert_delivered_only(msg_p2pmsg(payloads[1]))
        # A duplicate of it goes nowhere either.
        sender.send_message(msg_p2pmsg(payloads[1]))
        assert_observed(p2pmsg=0)
        assert_equal(sender.message_count["p2pmsg"], 0)
        assert_equal((self.sent_to(leaf, 0), self.sent_to(leaf, 2)), to_nodes)

        # The leaf's own messages are treated the same, so a peer handing one
        # back learns nothing about who wrote it.
        self.log.info("The leaf neither forwards nor answers its own message")
        far_inbox = far.getp2pmsginfo()["inbox_pubkey"]
        for count, wrap in enumerate((msg_dp2pmsg, msg_p2pmsg), start=1):
            assert_equal(leaf.sendp2pping(far_inbox, False), True)
            observer.wait_until(lambda: observer.message_count["p2pmsg"] == count, timeout=30)
            sender.wait_until(lambda: sender.message_count["p2pmsg"] == count, timeout=30)
            sender.send_message(wrap(observer.last_message["p2pmsg"].payload))
            assert_observed(p2pmsg=count)
            assert_equal(sender.message_count["p2pmsg"], count)
            assert_equal(sender.message_count["dp2pmsg"], 0)

        self.log.info("Two leaves connected only to each other")
        leaf.disconnect_p2ps()
        self.disconnect_nodes(1, 0)
        self.disconnect_nodes(1, 2)
        self.restart_node(2, extra_args=LEAF_ARGS)
        self.connect_nodes(1, 2)
        for node in (leaf, far):
            info = node.getp2pmsginfo()
            assert_equal(info["relay_capable_peers"], 0)
            assert_equal(info["leaf_peers"], 1)
        for stem in (True, False):
            self.send_and_receive(leaf, far, stem)
            self.send_and_receive(far, leaf, stem)
        assert_equal(self.sent_to(leaf, 2)[1], 0)
        assert_equal(self.sent_to(far, 1)[1], 0)

        self.log.info("A leaf does not serve cover candidates unless told to")
        interaction = "parameter interaction: -p2pmsgleaf=1 -> setting -servecandidates=0"
        # The serving thread logs its start, and stopping the node joins it.
        served = ["candserve thread start"] if self.is_wallet_compiled() else []
        self.stop_node(1)
        with leaf.assert_debug_log(expected_msgs=[interaction], unexpected_msgs=["candserve thread start"]):
            self.start_node(1, extra_args=LEAF_ARGS)
            self.stop_node(1)
        with leaf.assert_debug_log(expected_msgs=served, unexpected_msgs=[interaction]):
            self.start_node(1, extra_args=LEAF_ARGS + ["-servecandidates=1"])
            self.stop_node(1)

        self.log.info("A leaf needs p2pmsg on")
        leaf.assert_start_raises_init_error(
            extra_args=["-p2pmsg=0", "-p2pmsgleaf=1"],
            expected_msg="Error: Cannot set -p2pmsgleaf together with -p2pmsg=0.",
        )
        # Turning p2pmsg off without the leaf option is still fine.
        self.start_node(1, extra_args=["-p2pmsg=0", "-p2pmsgleaf=0"])
        assert_equal(leaf.getp2pmsginfo(), {"enabled": False})


if __name__ == "__main__":
    P2PMsgLeafNodeTest(__file__).main()
