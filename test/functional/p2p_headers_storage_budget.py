#!/usr/bin/env python3
# Copyright (c) 2026 The Navio developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the per-peer budget of stored headers off our chain without block data."""

import time

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    MSG_BLOCK,
    MSG_TYPE_MASK,
    CBlock,
    CBlockHeader,
    HeaderAndShortIDs,
    msg_block,
    msg_cmpctblock,
    msg_headers,
)
from test_framework.p2p import (
    P2PInterface,
    p2p_lock,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# BLOCK_DOWNLOAD_WINDOW + 2 * MAX_HEADERS_RESULTS + ANTI_DOS_FORK_DEPTH
BUDGET = 1024 + 2 * 2000 + 144
MAX_HEADERS = 2000
BASE_HEIGHT = 10
LONG_HEIGHT = 2100
# Enough that a full headers message from genesis needs a headers sync.
LONG_MIN_HEIGHT = LONG_HEIGHT - 90
# A headers sync only releases headers as it goes beyond its redownload buffer,
# so these chains have to be longer than that by more than the budget.
DEEP_HEIGHT = 20000
REDOWNLOAD_BUFFER = 14441
# What is redownloaded before such a sync is cut short, short of DEEP_HEIGHT.
CUT_AT = 19800
RELEASED = CUT_AT - REDOWNLOAD_BUFFER
# A branch released in full, longer than the budget, and our height then. It
# stays below our tip, so that we ask for none of its blocks: this peer serves
# none and would be disconnected while we mine. It still reaches the work a
# headers sync needs, that of our block 144 below the tip.
LEFT_BEHIND = 5600
LEFT_BEHIND_TIP = 5700
REFUSED = "Ignoring headers exceeding the per-peer stored-header budget"


def work_hex(height):
    """The chain work of a regtest block at this height."""
    return hex(2 * (height + 1))


class ChainPeer(P2PInterface):
    """Answers getheaders and getdata from a chain, once it has one."""

    def __init__(self):
        super().__init__()
        self.chain = []
        self.positions = {}
        self.getheaders_count = 0
        # Blocks asked for while held back, until release_blocks().
        self.held = None

    def hold_blocks(self):
        self.held = []

    def release_blocks(self):
        with p2p_lock:
            held, self.held = self.held, None
        for block in held:
            self.send_message(msg_block(block))

    def serve(self, chain):
        self.positions = {block.sha256: i for i, block in enumerate(chain)}
        self.chain = chain

    def on_getheaders(self, message):
        self.getheaders_count += 1
        if not self.chain:
            return
        start = next((self.positions[h] + 1 for h in message.locator.vHave if h in self.positions), 0)
        self.send_message(msg_headers(self.chain[start:start + MAX_HEADERS]))

    def on_getdata(self, message):
        for inv in message.inv:
            if inv.type & MSG_TYPE_MASK == MSG_BLOCK and inv.hash in self.positions:
                block = self.chain[self.positions[inv.hash]]
                # Parts of a chain may be bare headers, which we cannot serve.
                if not isinstance(block, CBlock):
                    continue
                if self.held is None:
                    self.send_message(msg_block(block))
                else:
                    self.held.append(block)


class HeadersStorageBudgetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 7
        self.extra_args = [["-checkblockindex=0"] for _ in range(self.num_nodes)]
        self.extra_args[2].append("-whitelist=noban@127.0.0.1")
        self.extra_args[3].append(f"-minimumchainwork={work_hex(BASE_HEIGHT)}")
        self.extra_args[4].append(f"-minimumchainwork={work_hex(LONG_MIN_HEIGHT)}")
        self.extra_args[6].append(f"-minimumchainwork={work_hex(DEEP_HEIGHT)}")

    def setup_network(self):
        self.setup_nodes()

    def build_chain(self, node, fork_height, length, time_offset=1):
        """Blocks on top of our block at fork_height."""
        prev = node.getblockheader(node.getblockhash(fork_height))
        hashprev = int(prev["hash"], 16)
        blocks = []
        for i in range(length):
            block = create_block(hashprev, create_coinbase(fork_height + 1 + i), prev["time"] + time_offset + i, version=0x20000000)
            block.solve()
            blocks.append(block)
            hashprev = block.sha256
        return blocks

    def build_headers(self, prev, length, tag):
        """Bare headers on top of prev, a block or header with a known hash and time."""
        headers = []
        hashprev, block_time = prev.sha256, prev.nTime
        for i in range(length):
            header = CBlockHeader()
            header.nVersion = 0x20000000
            header.hashPrevBlock = hashprev
            header.hashMerkleRoot = (tag << 64) + i
            header.nTime = block_time + 1 + i
            header.nBits = 0x207fffff
            header.rehash()
            while header.sha256 > 0x7fffff << 232:
                header.nNonce += 1
                header.rehash()
            headers.append(header)
            hashprev = header.sha256
        return headers

    def genesis(self, node):
        header = node.getblockheader(node.getblockhash(0))
        prev = CBlockHeader()
        prev.sha256, prev.nTime = int(header["hash"], 16), header["time"]
        return prev

    def cut_short_sync(self, node, peer, branch):
        """A headers sync over branch which ends after releasing RELEASED headers."""
        with node.assert_debug_log(["reached sufficient work", "incomplete headers message"], unexpected_msgs=[REFUSED]):
            self.send_headers(peer, branch)
            self.send_headers(peer, branch[:CUT_AT])
        assert self.has_header(node, branch[RELEASED - 1])
        assert not self.has_header(node, branch[RELEASED])

    def send_headers(self, peer, blocks):
        for start in range(0, len(blocks), MAX_HEADERS):
            peer.send_and_ping(msg_headers(blocks[start:start + MAX_HEADERS]))

    def has_header(self, node, block):
        try:
            node.getblockheader(block.hash)
            return True
        except Exception as e:
            assert "Block not found" in str(e)
            return False

    def wait_for_getheaders_from(self, peer, block):
        peer.wait_until(lambda: "getheaders" in peer.last_message and peer.last_message["getheaders"].locator.vHave[0] == block.sha256)

    def run_test(self):
        blocks = self.generate(self.nodes[0], BASE_HEIGHT, sync_fun=self.no_op)
        for node in [self.nodes[i] for i in (1, 2, 3, 5, 6)]:
            for block_hash in blocks:
                node.submitblock(self.nodes[0].getblock(block_hash, 0))
            assert_equal(node.getbestblockhash(), blocks[-1])
        self.test_side_chain()
        self.test_headers_on_tip()
        self.test_other_ways_in()
        self.test_noban()
        self.test_below_minimum_chain_work()
        self.test_long_better_branch()
        self.generate(self.nodes[4], LONG_HEIGHT, sync_fun=self.no_op)
        self.test_headers_sync_release()
        self.test_repeated_headers_syncs()
        self.test_refused_block_is_requested()
        self.test_cut_short_sync_below_minimum_chain_work()
        self.test_cut_short_sync()

    def test_side_chain(self):
        node = self.nodes[0]
        peer = node.add_p2p_connection(ChainPeer())
        other = node.add_p2p_connection(P2PInterface())

        self.log.info("Headers off our chain are stored up to the budget")
        limit = BUDGET
        chain = self.build_chain(node, BASE_HEIGHT - 1, limit + 100)
        self.send_headers(peer, chain[:limit])
        assert self.has_header(node, chain[limit - 1])

        self.log.info("Headers over the budget are refused")
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, chain[limit:limit + 1])
        assert not self.has_header(node, chain[limit])

        self.log.info("Headers we already have cost nothing")
        with node.assert_debug_log([], unexpected_msgs=[REFUSED]):
            self.send_headers(peer, chain[:MAX_HEADERS])

        self.log.info("Compact block and block announcements share the budget")
        announced = HeaderAndShortIDs()
        announced.initialize_from_block(chain[limit])
        for message in [msg_cmpctblock(announced.to_p2p()), msg_block(chain[limit])]:
            with node.assert_debug_log([REFUSED]):
                peer.send_and_ping(message)
            assert not self.has_header(node, chain[limit])

        self.log.info("Another peer has its own budget")
        side = self.build_chain(node, BASE_HEIGHT - 1, 1, time_offset=2)
        self.send_headers(other, side)
        assert self.has_header(node, side[0])

        self.log.info("Announcements on top of refused headers are not held against the peer")
        with node.assert_debug_log([REFUSED], unexpected_msgs=["Misbehaving"]):
            for i in range(limit + 1, limit + 13):
                peer.serve(chain[:i + 1])
                asked = peer.getheaders_count
                peer.send_message(msg_headers([chain[i]]))
                # The announcement does not connect; the answer to our getheaders is refused.
                peer.wait_until(lambda: peer.getheaders_count > asked)
                peer.sync_with_ping()
        peer.serve([])
        assert peer.is_connected

        self.log.info("Refused headers are not asked for again while our tip is unchanged")
        node.setmocktime(int(time.time()) + 3 * 60)
        peer.last_message.pop("getheaders", None)
        peer.sync_with_ping()
        peer.sync_with_ping()
        assert "getheaders" not in peer.last_message
        node.setmocktime(0)

        self.log.info("Connecting the branch's blocks frees the budget and the refused headers are requested")
        # Leave an earlier getheaders unanswered: the request waits for it to expire.
        peer.send_message(msg_headers([chain[limit + 1]]))
        peer.wait_until(lambda: "getheaders" in peer.last_message)
        peer.last_message.pop("getheaders")
        for block in chain[:10]:
            peer.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), chain[9].hash)
        node.setmocktime(int(time.time()) + 3 * 60)
        self.wait_for_getheaders_from(peer, chain[limit - 1])
        self.send_headers(peer, chain[limit:])
        assert self.has_header(node, chain[-1])
        node.disconnect_p2ps()

    def test_headers_on_tip(self):
        node = self.nodes[1]
        peer = node.add_p2p_connection(P2PInterface())

        self.log.info("Headers on top of our tip are not limited, and more keep being requested")
        chain = self.build_chain(node, BASE_HEIGHT, 3 * MAX_HEADERS)
        assert len(chain) > BUDGET
        with node.assert_debug_log([], unexpected_msgs=[REFUSED]):
            for start in range(0, len(chain), MAX_HEADERS):
                peer.last_message.pop("getheaders", None)
                self.send_headers(peer, chain[start:start + MAX_HEADERS])
                self.wait_for_getheaders_from(peer, chain[start + MAX_HEADERS - 1])
        assert self.has_header(node, chain[-1])

        self.log.info("They count once our tip is on another branch")
        self.generate(node, 1, sync_fun=self.no_op)
        side = self.build_chain(node, BASE_HEIGHT, 1, time_offset=2)
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, side)
        assert not self.has_header(node, side[0])
        node.disconnect_p2ps()

    def test_other_ways_in(self):
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PInterface())
        fork = 5
        chain = self.build_chain(node, fork, BUDGET + 1, time_offset=11)

        self.log.info("Headers ahead of an invalid one are stored and count")
        future = create_block(chain[MAX_HEADERS - 2].sha256, create_coinbase(fork + MAX_HEADERS), int(time.time()) + 4 * 60 * 60, version=0x20000000)
        future.solve()
        peer.send_and_ping(msg_headers(chain[:MAX_HEADERS - 1] + [future]))
        assert self.has_header(node, chain[MAX_HEADERS - 2])
        assert not self.has_header(node, future)
        self.send_headers(peer, chain[MAX_HEADERS - 1:BUDGET - 2])

        self.log.info("So do the header of a compact block and of a block we do not keep")
        announced = HeaderAndShortIDs()
        announced.initialize_from_block(chain[BUDGET - 2])
        peer.send_and_ping(msg_cmpctblock(announced.to_p2p()))
        assert self.has_header(node, chain[BUDGET - 2])
        short = self.build_chain(node, fork, 1, time_offset=13)[0]
        peer.send_and_ping(msg_block(short))
        assert self.has_header(node, short)
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, chain[BUDGET - 1:BUDGET])
        assert not self.has_header(node, chain[BUDGET - 1])

        self.log.info("A block we would store is taken even over the budget")
        sibling = self.build_chain(node, node.getblockcount() - 1, 1, time_offset=17)[0]
        with node.assert_debug_log([], unexpected_msgs=[REFUSED]):
            peer.send_and_ping(msg_block(sibling))
        assert_equal(node.getblock(sibling.hash)["hash"], sibling.hash)
        node.disconnect_p2ps()

    def test_below_minimum_chain_work(self):
        node = self.nodes[3]
        peer = node.add_p2p_connection(P2PInterface())
        self.log.info("With our tip past the minimum chain work, branches from below it count")
        branches = [self.build_chain(node, BASE_HEIGHT - 1, MAX_HEADERS, time_offset=1 + i) for i in range(3)]
        for branch in branches[:2]:
            self.send_headers(peer, branch)
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, branches[2])
        assert not self.has_header(node, branches[2][0])
        node.disconnect_p2ps()

    def test_long_better_branch(self):
        node = self.nodes[5]
        peer = node.add_p2p_connection(ChainPeer())
        self.log.info("A node on a stale tip syncs a better branch longer than the budget")
        branch = self.build_chain(node, BASE_HEIGHT - 1, BUDGET + 32)
        peer.serve(branch)
        peer.hold_blocks()
        with node.assert_debug_log([], unexpected_msgs=["Misbehaving"]):
            with node.assert_debug_log([REFUSED], timeout=30):
                peer.send_message(msg_headers(branch[:MAX_HEADERS]))
            peer.release_blocks()
            self.wait_until(lambda: node.getbestblockhash() == branch[-1].hash)
        assert peer.getheaders_count < 10
        node.disconnect_p2ps()

    def test_headers_sync_release(self):
        node = self.nodes[4]
        peer = node.add_p2p_connection(ChainPeer())
        self.log.info("What a headers sync releases is stored, whatever the peer sent before")
        for i in range(BUDGET // 50):
            # Enough work to be stored, too little for their blocks to be asked for.
            self.send_headers(peer, self.build_chain(node, LONG_MIN_HEIGHT - 50, 50, time_offset=1 + i))
        branch = self.build_chain(node, 0, LONG_HEIGHT + 300)
        peer.serve(branch)
        peer.getheaders_count = 0
        with node.assert_debug_log(["Initial headers sync started"], unexpected_msgs=[REFUSED]):
            peer.send_message(msg_headers(branch[:MAX_HEADERS]))
            self.wait_until(lambda: node.getbestblockhash() == branch[-1].hash)
        assert peer.getheaders_count < 10
        node.disconnect_p2ps()

    def test_repeated_headers_syncs(self):
        node = self.nodes[4]
        peer = node.add_p2p_connection(P2PInterface())
        self.log.info("A peer with more released headers off our chain than the budget cannot start another sync")
        branches = [self.build_chain(node, 0, 2 * MAX_HEADERS, time_offset=100 + i) for i in range(3)]
        for branch in branches[:2]:
            # Presync, then the same headers again for the redownload.
            with node.assert_debug_log(["releasing all"]):
                self.send_headers(peer, branch)
                self.send_headers(peer, branch)
            assert self.has_header(node, branch[-1])
            peer.send_and_ping(msg_headers())
        peer.last_message.pop("getheaders", None)
        with node.assert_debug_log([REFUSED], unexpected_msgs=["Initial headers sync started"]):
            self.send_headers(peer, branches[2][:MAX_HEADERS])

        self.log.info("We ask at once to continue from the end of what was released")
        self.wait_for_getheaders_from(peer, branches[1][-1])
        node.disconnect_p2ps()

    def test_refused_block_is_requested(self):
        node = self.nodes[5]
        peer = node.add_p2p_connection(P2PInterface())
        self.log.info("We ask a refused peer for a block once another peer gave us its header")
        height = node.getblockcount()
        # Fill the budget with branches that stay below our tip.
        for i in range(BUDGET // 136):
            self.send_headers(peer, self.build_chain(node, height - 140, 136, time_offset=2 + i))
        better = self.build_chain(node, height - 1, 2, time_offset=100)
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, better)
        assert not self.has_header(node, better[0])

        def asked_of(other):
            message = other.last_message.get("getdata")
            return message is not None and better[-1].sha256 in [inv.hash for inv in message.inv]

        supplier = node.add_p2p_connection(P2PInterface())
        self.send_headers(supplier, better)
        supplier.wait_until(lambda: asked_of(supplier))
        assert not asked_of(peer)
        supplier.peer_disconnect()
        supplier.wait_for_disconnect()
        peer.wait_until(lambda: asked_of(peer))
        node.disconnect_p2ps()

    def test_cut_short_sync_below_minimum_chain_work(self):
        node = self.nodes[6]
        peer = node.add_p2p_connection(ChainPeer())
        self.log.info("Below the minimum chain work, a sync which was cut short does not keep another from starting")
        genesis = self.genesis(node)
        self.cut_short_sync(node, peer, self.build_headers(genesis, DEEP_HEIGHT, tag=1))
        # A different branch, of which the first blocks can be served.
        blocks = self.build_chain(node, 0, 32, time_offset=7)
        branch = blocks + self.build_headers(blocks[-1], DEEP_HEIGHT - 31, tag=2)
        peer.serve(branch)
        with node.assert_debug_log(["Initial headers sync started"], unexpected_msgs=[REFUSED]):
            peer.send_message(msg_headers(branch[:MAX_HEADERS]))
            self.wait_until(lambda: node.getbestblockhash() == blocks[-1].hash)
        node.disconnect_p2ps()

    def mine_to(self, node, height):
        address = node.get_deterministic_priv_key().address
        while node.getblockcount() < height:
            self.generatetoaddress(node, min(1000, height - node.getblockcount()), address, sync_fun=self.no_op)

    def test_cut_short_sync(self):
        node = self.nodes[4]
        genesis = self.genesis(node)
        self.mine_to(node, LEFT_BEHIND_TIP)
        behind = node.add_p2p_connection(P2PInterface())
        completed = self.build_headers(genesis, LEFT_BEHIND, tag=5)
        with node.assert_debug_log(["releasing all"]):
            self.send_headers(behind, completed)
            self.send_headers(behind, completed)
        assert self.has_header(node, completed[-1])
        self.mine_to(node, DEEP_HEIGHT)

        self.log.info("A completed sync whose branch our tip left behind is continued from its end")
        behind.last_message.pop("getheaders", None)
        with node.assert_debug_log([REFUSED]):
            self.send_headers(behind, self.build_headers(genesis, MAX_HEADERS, tag=6))
        self.wait_for_getheaders_from(behind, completed[-1])

        self.log.info("A reply too short to start a sync does not keep us from asking again")
        tip = node.getbestblockhash()
        with node.assert_debug_log(["Ignoring low-work chain"], unexpected_msgs=["Initial headers sync started"]):
            self.send_headers(behind, self.build_headers(completed[-1], MAX_HEADERS // 4, tag=7))
        other = self.build_headers(genesis, MAX_HEADERS, tag=6)
        behind.last_message.pop("getheaders")
        with node.assert_debug_log([REFUSED]):
            self.send_headers(behind, other)
        behind.sync_with_ping()
        assert "getheaders" not in behind.last_message
        with node.assert_debug_log([REFUSED]):
            self.send_headers(behind, other)
        self.wait_for_getheaders_from(behind, completed[-1])
        assert_equal(node.getbestblockhash(), tip)

        with node.assert_debug_log(["Initial headers sync started"], unexpected_msgs=[REFUSED]):
            self.send_headers(behind, self.build_headers(completed[-1], MAX_HEADERS, tag=8))

        peer = node.add_p2p_connection(P2PInterface())
        branch = self.build_headers(genesis, DEEP_HEIGHT, tag=3)
        self.cut_short_sync(node, peer, branch)

        self.log.info("After a sync was cut short, another branch is still refused, and we ask at once to continue")
        other = self.build_headers(genesis, MAX_HEADERS, tag=4)
        tip = node.getbestblockhash()
        peer.last_message.pop("getheaders", None)
        with node.assert_debug_log([REFUSED], unexpected_msgs=["Initial headers sync started"]):
            self.send_headers(peer, other)
        assert not self.has_header(node, other[0])
        self.wait_for_getheaders_from(peer, branch[RELEASED - 1])
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("A refusal right after our own request sends nothing until our tip changes")
        peer.last_message.pop("getheaders")
        with node.assert_debug_log([REFUSED]):
            # This also answers the request above, so another could be sent.
            self.send_headers(peer, other)
        peer.sync_with_ping()
        assert "getheaders" not in peer.last_message
        self.generatetoaddress(node, 1, node.get_deterministic_priv_key().address, sync_fun=self.no_op)
        self.wait_for_getheaders_from(peer, branch[RELEASED - 1])

        self.log.info("A continuation cut off before it released anything is asked for again at once")
        peer.last_message.pop("getheaders")
        tip = node.getbestblockhash()
        with node.assert_debug_log([REFUSED]):
            self.send_headers(peer, other)
        self.wait_for_getheaders_from(peer, branch[RELEASED - 1])
        peer.last_message.pop("getheaders")
        with node.assert_debug_log(["Initial headers sync started", "Initial headers sync aborted", REFUSED]):
            self.send_headers(peer, branch[RELEASED:RELEASED + MAX_HEADERS])
            self.send_headers(peer, other)
        self.wait_for_getheaders_from(peer, branch[RELEASED - 1])
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("The sync continues from the end of what was released")
        rest = branch[RELEASED:]
        with node.assert_debug_log(["Initial headers sync started", "releasing all"], unexpected_msgs=[REFUSED]):
            self.send_headers(peer, rest)
            self.send_headers(peer, rest)
        assert self.has_header(node, branch[-1])
        node.disconnect_p2ps()

    def test_noban(self):
        node = self.nodes[2]
        peer = node.add_p2p_connection(P2PInterface())

        self.log.info("A NoBan peer is not limited")
        chain = self.build_chain(node, BASE_HEIGHT - 1, BUDGET + 2)
        with node.assert_debug_log([], unexpected_msgs=[REFUSED]):
            self.send_headers(peer, chain)
        assert self.has_header(node, chain[-1])


if __name__ == '__main__':
    HeadersStorageBudgetTest(__file__).main()
