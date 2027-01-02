#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""A proof-of-stake block is still accepted after an altered copy of it.

The block hash does not commit to the proof of stake, so a copy of a block
with a changed proof has the same hash as the real block. Rejecting such a
copy must not stop the node from accepting the real block later.

The node also remembers the sender of a stored block until it checks the block,
even if the same hash arrives again, from that peer or from another one. The
last part of the test checks this on three more staked blocks: a failed check
disconnects the first sender only, and a good block sent more than once
disconnects nobody.

navio-staker stakes three blocks, B1, B2 and B3, each on the last, on node 0
while the other nodes are disconnected. Then:

- node 1 gets an altered B1 over RPC. The check made before a block that
  extends the tip is stored rejects it, so nothing is stored or dropped, and
  the real B1 is accepted.
- node 2 gets an altered B1 from a P2P peer, rejects it the same way and
  disconnects the peer, and then accepts the real B1.
- node 1 and node 2 also get a B1 whose proof does not decode. Nothing is
  stored. Over RPC submitblock answers "Block decode failed". Over P2P, in a
  block or a compact block, node 2 disconnects the peer, unless it has the
  noban permission. The peer is kept if only the number of rounds in the proof
  is out of bounds, or if the proof decodes and the transactions do not.
- node 3 gets an altered B2 (kernel range proof) and the real B3 while it
  does not have B1 yet, so both are stored. When the real B1 arrives, B2 fails
  to connect and its stored copy is dropped. After a restart, the real B2 is
  downloaded from node 0 and B3 connects on top of it.
- node 4 is the same with the set-membership proof altered and no restart.
- node 5 mines a block of its own and then gets an altered B1, which is stored
  without being connected. It connects to node 0, moves past B1 in what it
  has in common with that peer, and fetches B2. When B1 then fails to connect,
  it has to go back and fetch the real B1 from the same peer.
"""

from test_framework.messages import (
    CBlock,
    CBlockHeader,
    from_hex,
    HeaderAndShortIDs,
    msg_block,
    msg_generic,
)
from test_framework.p2p import P2PInterface
from test_framework.staker import stake_one_block
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MIN_STAKE = 100


def tweak_scalar(scalar):
    """Flip the low bit of a big-endian scalar, which keeps it in the field."""
    s = bytearray(scalar.s)
    s[-1] ^= 0x01
    scalar.s = bytes(s)


def altered(block_hex, field):
    block = from_hex(CBlock(), block_hex)
    if field == "omega":
        tweak_scalar(block.posProof.set_mem_proof.omega)
    else:
        tweak_scalar(block.posProof.range_proof.delta_prime)
    block.rehash()
    return block


# Bytes that are not a valid compressed G1 point, as BlstG1Point::Unserialize
# sees them: no compression flag (the 48 bytes cannot be a compressed point),
# and an x coordinate that is not below the field modulus.
BAD_POINT_ENCODINGS = {
    "compression flag cleared": b"\x00" + b"\x01" * 47,
    "x not below the modulus": b"\x9f" + b"\xff" * 47,
}


def with_bad_point(block_hex, encoding):
    """Return the block's wire bytes with the proof's first point replaced."""
    block = from_hex(CBlock(), block_hex)
    block.posProof.set_mem_proof.phi.p = encoding
    return block.serialize()


def malformed_proof_blocks(block_hex):
    """Yield (description, wire bytes, expected error) for undecodable proofs."""
    for name, encoding in BAD_POINT_ENCODINGS.items():
        yield f"a point with {name}", with_bad_point(block_hex, encoding), "BlstG1Point: invalid encoding"
    # The message ends a few points into the proof.
    cut = len(CBlockHeader(from_hex(CBlock(), block_hex)).serialize()) + 100
    yield "the data ending inside it", bytes.fromhex(block_hex)[:cut], "end of data"


def with_too_many_rounds(block_hex):
    """Return the block with more rounds in its proof than decoding allows."""
    block = from_hex(CBlock(), block_hex)
    proof = block.posProof.set_mem_proof
    proof.Ls = [proof.phi] * 11
    return block


def compact_block_bytes(block):
    """Return the wire bytes of the block as a compact block."""
    compact = HeaderAndShortIDs()
    compact.initialize_from_block(block, use_witness=True)
    return compact.to_p2p().serialize()


class BlsctPosBlockRelayTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 6
        self.chain = "blsctregtest"
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def store_altered_b2(self, victim, b1_hex, b2_hex, b2_hash, b3_hex, field):
        """Store an altered B2 and the real B3 before B1, then submit the real B1.

        B2 is stored because its parent has no data yet, so the check before
        storing does not apply. Connecting it after B1 fails and drops it.
        """
        victim.submitheader(b1_hex[:160])
        bad = altered(b2_hex, field)
        assert_equal(bad.hash, b2_hash)
        assert_equal(victim.submitblock(bad.serialize().hex()), "inconclusive")
        assert_equal(victim.submitblock(b3_hex), "inconclusive")
        with victim.assert_debug_log([f"Discarding the stored copy of block {b2_hash}"]):
            assert_equal(victim.submitblock(b1_hex), None)
        self.assert_not_invalid(victim, b2_hash)
        assert_raises_rpc_error(-1, "Block not found on disk", victim.getblock, b2_hash)

    def send_block(self, peer, block):
        peer.send_message(msg_block(block))
        peer.sync_with_ping()

    def check_stored_block_sender(self, victim, c1_hex, c2_hex, c2_hash, c3_hex, c3_hash):
        """The first sender of a stored block is disconnected if its check fails.

        The block arrives before its parent. Submitting the parent over RPC
        checks the stored block.
        """
        victim.submitheader(c1_hex[:160])

        self.log.info("The same peer sends the hash again")
        sender = victim.add_p2p_connection(P2PInterface())
        bad = altered(c2_hex, "delta_prime")
        self.send_block(sender, bad)
        assert_equal(victim.getblock(c2_hash, 0), bad.serialize().hex())
        self.send_block(sender, bad)
        with victim.assert_debug_log([f"Discarding the stored copy of block {c2_hash}"]):
            assert_equal(victim.submitblock(c1_hex), None)
        sender.wait_for_disconnect()

        self.log.info("Another peer sends the real block")
        sender = victim.add_p2p_connection(P2PInterface())
        other = victim.add_p2p_connection(P2PInterface())
        bad = altered(c3_hex, "delta_prime")
        self.send_block(sender, bad)
        assert_equal(victim.getblock(c3_hash, 0), bad.serialize().hex())
        self.send_block(other, from_hex(CBlock(), c3_hex))
        assert sender.is_connected
        with victim.assert_debug_log([f"Discarding the stored copy of block {c3_hash}"]):
            assert_equal(victim.submitblock(c2_hex), None)
        sender.wait_for_disconnect()
        other.sync_with_ping()
        assert other.is_connected
        victim.disconnect_p2ps()

    def check_good_block_duplicates(self, victim, c1_hex, c2_hex, c2_hash):
        """Sending a good block again disconnects nobody."""
        victim.submitheader(c1_hex[:160])
        peers = [victim.add_p2p_connection(P2PInterface()) for _ in range(2)]
        block = from_hex(CBlock(), c2_hex)
        self.send_block(peers[0], block)
        assert_equal(victim.getblock(c2_hash, 0), c2_hex)
        for peer in peers:
            self.send_block(peer, block)
        assert_equal(victim.submitblock(c1_hex), None)
        assert_equal(victim.getbestblockhash(), c2_hash)
        for peer in peers:
            self.send_block(peer, block)
        for peer in peers:
            peer.sync_with_ping()
            assert peer.is_connected
        victim.disconnect_p2ps()

    def assert_not_invalid(self, node, block_hash):
        for tip in node.getchaintips():
            assert not (tip["hash"] == block_hash and tip["status"] == "invalid"), tip

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w", blsct=True)
        wallet = node.get_wallet_rpc("w")
        node.createwallet(wallet_name="other", blsct=True)
        other = node.get_wallet_rpc("other")

        self.log.info("Stake from two wallets: a proof of stake needs a set of at least two staked commitments")
        self.generatetoblsctaddress(node, 101, wallet.getnewaddress(label="", address_type="blsct"))
        wallet.sendtoblsctaddress(other.getnewaddress(label="", address_type="blsct"), 2 * MIN_STAKE)
        self.generatetoblsctaddress(node, 1, wallet.getnewaddress(label="", address_type="blsct"))
        other.stakelock(MIN_STAKE)
        wallet.stakelock(MIN_STAKE)
        self.generatetoblsctaddress(node, 10, wallet.getnewaddress(label="", address_type="blsct"))

        self.log.info("navio-staker stakes three blocks the other nodes have not seen")
        self.sync_all()
        for i in range(self.num_nodes - 1):
            self.disconnect_nodes(i, i + 1)
        height_before = node.getblockcount()
        parent = node.getblockhash(height_before)
        dest = wallet.getnewaddress(label="staker", address_type="blsct")
        while node.getblockcount() < height_before + 3:
            stake_one_block(self, node, "w", dest)
        # Read B1, B2, B3 by height rather than as the tip: navio-staker can
        # stake an extra block before it stops.
        b1_hash = node.getblockhash(height_before + 1)
        b1_hex = node.getblock(b1_hash, 0)
        b2_hash = node.getblockhash(height_before + 2)
        b2_hex = node.getblock(b2_hash, 0)
        b3_hash = node.getblockhash(height_before + 3)
        b3_hex = node.getblock(b3_hash, 0)
        for b_hex in (b1_hex, b2_hex, b3_hex):
            assert from_hex(CBlock(), b_hex).IsProofOfStake()
        assert_equal(from_hex(CBlock(), b1_hex).hashPrevBlock, int(parent, 16))
        assert_equal(from_hex(CBlock(), b2_hex).hashPrevBlock, int(b1_hash, 16))
        assert_equal(from_hex(CBlock(), b3_hex).hashPrevBlock, int(b2_hash, 16))
        tip = node.getbestblockhash()
        for victim in self.nodes[1:]:
            assert_equal(victim.getbestblockhash(), parent)

        self.log.info("RPC: an altered copy of a block that extends the tip is rejected, then the real block is accepted")
        victim = self.nodes[1]
        for name, encoding in BAD_POINT_ENCODINGS.items():
            self.log.info(f"RPC: a proof point with {name} does not decode, nothing is stored")
            assert_raises_rpc_error(-22, "Block decode failed", victim.submitblock,
                                    with_bad_point(b1_hex, encoding).hex())
            assert_equal(victim.getbestblockhash(), parent)
            assert_raises_rpc_error(-5, "Block not found", victim.getblockheader, b1_hash)
        bad = altered(b1_hex, "omega")
        assert_equal(bad.hash, b1_hash)
        with victim.assert_debug_log(["AcceptBlock: bad-blsct-pos-proof"], unexpected_msgs=["Discarding the stored copy"]):
            assert_equal(victim.submitblock(bad.serialize().hex()), "bad-blsct-pos-proof")
        assert_equal(victim.getbestblockhash(), parent)
        self.assert_not_invalid(victim, b1_hash)
        assert_equal(victim.submitblock(b1_hex), None)
        assert_equal(victim.getbestblockhash(), b1_hash)
        assert_equal(victim.submitblock(b2_hex), None)
        assert_equal(victim.getbestblockhash(), b2_hash)

        self.log.info("P2P: a block whose transactions do not decode is dropped and the peer is kept")
        victim = self.nodes[2]
        peer = victim.add_p2p_connection(P2PInterface())
        with victim.assert_debug_log(["ProcessMessages(block,", "end of data"],
                                     unexpected_msgs=["received block", "Misbehaving"]):
            peer.send_message(msg_generic(b"block", bytes.fromhex(b1_hex)[:-1]))
            peer.sync_with_ping()
        assert peer.is_connected

        self.log.info("P2P: the sender of a proof with too many rounds is kept")
        too_many = with_too_many_rounds(b1_hex)
        for msgtype, data in ((b"block", too_many.serialize()), (b"cmpctblock", compact_block_bytes(too_many))):
            with victim.assert_debug_log([f"ProcessMessages({msgtype.decode()},", "element count exceeds protocol maximum"],
                                         unexpected_msgs=["Misbehaving"]):
                peer.send_message(msg_generic(msgtype, data))
                peer.sync_with_ping()
            assert peer.is_connected
        assert_equal(victim.getbestblockhash(), parent)
        victim.disconnect_p2ps()

        bad_compact = from_hex(CBlock(), b1_hex)
        bad_compact.posProof.set_mem_proof.phi.p = BAD_POINT_ENCODINGS["x not below the modulus"]
        cases = [(b"block", *case) for case in malformed_proof_blocks(b1_hex)]
        cases += [(msgtype, "a bad point", compact_block_bytes(bad_compact), "BlstG1Point: invalid encoding")
                  for msgtype in (b"cmpctblock", b"cmpctaggblk")]
        for msgtype, name, data, error in cases:
            self.log.info(f"P2P: the sender of a {msgtype.decode()} whose proof has {name} is disconnected")
            peer = victim.add_p2p_connection(P2PInterface())
            with victim.assert_debug_log([f"ProcessMessages({msgtype.decode()},", error,
                                          "DISCOURAGE THRESHOLD EXCEEDED: malformed proof of stake"]):
                peer.send_message(msg_generic(msgtype, data))
                peer.wait_for_disconnect()
            victim.disconnect_p2ps()
            assert_equal(victim.getbestblockhash(), parent)
            assert_raises_rpc_error(-5, "Block not found", victim.getblockheader, b1_hash)

        self.log.info("P2P: a noban peer sending a proof that does not decode is kept")
        self.restart_node(2, extra_args=["-whitelist=noban@127.0.0.1"])
        peer = victim.add_p2p_connection(P2PInterface())
        with victim.assert_debug_log(["malformed proof of stake", "not punishing noban peer"]):
            peer.send_message(msg_generic(b"block", with_bad_point(b1_hex, BAD_POINT_ENCODINGS["x not below the modulus"])))
            peer.sync_with_ping()
        assert peer.is_connected
        victim.disconnect_p2ps()
        self.restart_node(2)

        self.log.info("P2P: the peer relaying an altered copy is disconnected, then the real block is accepted")
        peer = victim.add_p2p_connection(P2PInterface())
        with victim.assert_debug_log(["AcceptBlock: bad-blsct-pos-proof"], unexpected_msgs=["Discarding the stored copy"]):
            peer.send_message(msg_block(altered(b1_hex, "delta_prime")))
            peer.wait_for_disconnect()
        assert_equal(victim.getbestblockhash(), parent)
        self.assert_not_invalid(victim, b1_hash)
        assert_equal(victim.submitblock(b1_hex), None)
        assert_equal(victim.getbestblockhash(), b1_hash)

        self.log.info("A stored copy whose kernel range proof fails is dropped on connect")
        victim = self.nodes[3]
        self.store_altered_b2(victim, b1_hex, b2_hex, b2_hash, b3_hex, "delta_prime")
        assert_equal(victim.getbestblockhash(), b1_hash)

        self.log.info("After a restart the real block is downloaded and its stored descendant connects")
        self.restart_node(3)
        assert_equal(victim.getbestblockhash(), b1_hash)
        self.assert_not_invalid(victim, b2_hash)
        self.connect_nodes(3, 0)
        self.wait_until(lambda: victim.getbestblockhash() == tip)
        assert_equal(victim.getblockhash(height_before + 3), b3_hash)

        self.log.info("A stored copy whose set-membership proof fails is dropped on connect, and the real block is downloaded")
        victim = self.nodes[4]
        self.store_altered_b2(victim, b1_hex, b2_hex, b2_hash, b3_hex, "omega")
        self.connect_nodes(4, 0)
        self.wait_until(lambda: victim.getbestblockhash() == tip)
        assert_equal(victim.getblockhash(height_before + 3), b3_hash)

        self.log.info("A peer already past a discarded block is asked for it again")
        victim = self.nodes[5]
        # A block with the same work as B1, seen first, keeps B1 from
        # connecting until node 0 is asked for B2.
        own_hash = self.generatetoblsctaddress(victim, 1, dest, sync_fun=self.no_op)[0]
        victim.submitheader(b1_hex[:160])
        assert_equal(victim.getblockheader(b1_hash)["chainwork"], victim.getblockheader(own_hash)["chainwork"])
        assert_equal(victim.submitblock(altered(b1_hex, "omega").serialize().hex()), "inconclusive")
        assert_equal(victim.getbestblockhash(), own_hash)
        with victim.assert_debug_log([f"Discarding the stored copy of block {b1_hash}"]):
            self.connect_nodes(5, 0)
            self.wait_until(lambda: victim.getbestblockhash() == tip)
        assert_equal(victim.getblockhash(height_before + 3), b3_hash)

        self.log.info("All nodes agree on the chain")
        for i in range(1, self.num_nodes - 1):
            self.connect_nodes(i, i + 1)
        self.sync_blocks()

        self.log.info("The sender of a stored block is remembered until the block is checked")
        self.disconnect_nodes(1, 2)
        self.disconnect_nodes(2, 3)
        # Read the blocks by height: stake_one_block returns the tip, and the
        # staker can stake more than one block before it stops.
        height = node.getblockcount()
        while node.getblockcount() < height + 3:
            stake_one_block(self, node, "w", dest)
        (c1_hash, c1_hex), (c2_hash, c2_hex), (c3_hash, c3_hex) = [
            (block_hash, node.getblock(block_hash, 0))
            for block_hash in (node.getblockhash(height + i) for i in (1, 2, 3))]
        self.check_stored_block_sender(self.nodes[1], c1_hex, c2_hex, c2_hash, c3_hex, c3_hash)

        self.log.info("A good block sent more than once disconnects nobody")
        self.check_good_block_duplicates(self.nodes[2], c1_hex, c2_hex, c2_hash)


if __name__ == "__main__":
    BlsctPosBlockRelayTest(__file__).main()
