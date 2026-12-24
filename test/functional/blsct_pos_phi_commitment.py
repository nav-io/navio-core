#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""The coinbase of a proof-of-stake block commits to its proof's phi.

From -posphicommitheight (0 on blsctregtest) the coinbase of a PoS block must
carry exactly one output OP_RETURN <"phic" || H(phi)>, where phi is
posProof.setMemProof.phi. The block hash does not cover posProof; the
commitment makes it bind the full proof.

- getblocktemplate reports the rule and requires the "phicommit" client rule
  while it applies.
- navio-staker adds the commitment, and the block is accepted.
- A copy of the block whose proof has another phi has the same hash. It is
  rejected as mutated, over RPC and P2P: nothing is stored, the hash is not
  marked invalid, and the real block is accepted afterwards.
- A block whose coinbase has no commitment, or two, is rejected and marked
  invalid.
- A node on which the rule is not active accepts blocks that carry it.
- A copy with another phi, stored while the rule was inactive, is checked
  when it is connected: it is dropped, and the real block is downloaded again
  from a peer that had already sent the blocks above it.
- Across the activation height, the block below it carries no commitment and
  the block at it does; every node accepts both, also on -reindex-chainstate.
- A block without the commitment that was connected while the rule was
  inactive is rejected by -reindex-chainstate once the rule covers its height.
"""

import copy

from test_framework.messages import CBlock, CTxOut, from_hex, hash256, msg_block, ser_string
from test_framework.p2p import P2PInterface
from test_framework.staker import stake_one_block
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

MIN_STAKE = 100
OP_RETURN = 0x6a
PHI_COMMITMENT_TAG = b"phic"
INACTIVE = 1000000


def phi_commitment_script(phi):
    digest = hash256(ser_string(b"NAVIO_POS_PHI_COMMITMENT") + phi.p)
    return bytes([OP_RETURN, 0x24]) + PHI_COMMITMENT_TAG + digest


def is_phi_commitment(script):
    return len(script) == 38 and script[0] == OP_RETURN and script[1] == 0x24 and script[2:6] == PHI_COMMITMENT_TAG


def phi_commitments(block):
    return [out.scriptPubKey for out in block.vtx[0].vout if is_phi_commitment(out.scriptPubKey)]


def with_coinbase_outputs(block_hex, edit):
    """Return the block with its coinbase outputs changed, merkle root updated."""
    block = from_hex(CBlock(), block_hex)
    block.vtx[0].vout = edit(block.vtx[0].vout)
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    block.rehash()
    return block


def with_other_phi(block_hex):
    """Return the block with its proof's phi replaced by another valid point."""
    block = from_hex(CBlock(), block_hex)
    proof = block.posProof.set_mem_proof
    proof.phi.p = proof.A1.p
    block.rehash()
    return block


class BlsctPosPhiCommitmentTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, blsct=True)

    def set_test_params(self):
        self.num_nodes = 3
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.extra_args = [[], [], [f"-posphicommitheight={INACTIVE}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def stake_to_height(self, node, height, dest):
        """Stake until the chain reaches height, return the block at height.

        navio-staker can stake more than one block before it is stopped, so
        blocks are fetched by height rather than taken from the tip.
        """
        while node.getblockcount() < height:
            stake_one_block(self, node, "w", dest)
        block_hash = node.getblockhash(height)
        block_hex = node.getblock(block_hash, 0)
        assert from_hex(CBlock(), block_hex).IsProofOfStake()
        return block_hash, block_hex

    def template_requires_commitment(self, node, dest):
        template = node.getblocktemplate({"rules": ["phicommit"], "coinbasedest": dest})
        assert_equal("!phicommit" in template["rules"], template["pops_phi_commitment"])
        return template["pops_phi_commitment"]

    def chain_tip_status(self, node, block_hash):
        for tip in node.getchaintips():
            if tip["hash"] == block_hash:
                return tip["status"]
        return None

    def assert_not_invalid(self, node, block_hash):
        assert self.chain_tip_status(node, block_hash) != "invalid"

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
        self.sync_all()
        dest = wallet.getnewaddress(label="staker", address_type="blsct")

        self.log.info("getblocktemplate reports whether the next block must carry the commitment")
        assert_equal(self.template_requires_commitment(node, dest), True)
        assert_equal(self.template_requires_commitment(self.nodes[2], dest), False)

        self.log.info("getblocktemplate requires the phicommit rule while the rule applies")
        assert_raises_rpc_error(-8, "getblocktemplate must be called with the phicommit rule set",
                                node.getblocktemplate, {"rules": ["signet"], "coinbasedest": dest})
        assert_equal(self.nodes[2].getblocktemplate({"rules": ["signet"], "coinbasedest": dest})["pops_phi_commitment"], False)

        self.log.info("navio-staker commits to the proof's phi in the coinbase")
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)
        parent = node.getbestblockhash()
        b1_hash, b1_hex = self.stake_to_height(node, node.getblockcount() + 1, dest)
        b1 = from_hex(CBlock(), b1_hex)
        assert_equal(b1.hashPrevBlock, int(parent, 16))
        assert_equal(phi_commitments(b1), [phi_commitment_script(b1.posProof.set_mem_proof.phi)])
        commitment_out = next(out for out in b1.vtx[0].vout if is_phi_commitment(out.scriptPubKey))
        assert_equal(commitment_out.nValue, 0)

        receiver = self.nodes[1]
        assert_equal(receiver.getbestblockhash(), parent)

        self.log.info("P2P: a copy whose proof has another phi is rejected as mutated, and the peer is disconnected")
        bad = with_other_phi(b1_hex)
        assert_equal(bad.hash, b1_hash)
        peer = receiver.add_p2p_connection(P2PInterface())
        with receiver.assert_debug_log(["AcceptBlock: bad-blsct-pos-phi-commitment"], unexpected_msgs=["Discarding the stored copy"]):
            peer.send_message(msg_block(bad))
            peer.wait_for_disconnect()
        assert_equal(receiver.getbestblockhash(), parent)
        self.assert_not_invalid(receiver, b1_hash)

        self.log.info("RPC: the same copy is rejected, nothing is stored, and the real block is accepted")
        with receiver.assert_debug_log(["AcceptBlock: bad-blsct-pos-phi-commitment"]):
            assert_equal(receiver.submitblock(bad.serialize().hex()), "bad-blsct-pos-phi-commitment")
        assert_equal(receiver.getbestblockhash(), parent)
        self.assert_not_invalid(receiver, b1_hash)
        assert_raises_rpc_error(-1, "Block not found on disk", receiver.getblock, b1_hash)
        assert_equal(receiver.submitblock(b1_hex), None)
        assert_equal(receiver.getbestblockhash(), b1_hash)

        self.log.info("A coinbase without the commitment is rejected and the block marked invalid")
        missing = with_coinbase_outputs(b1_hex, lambda vout: [o for o in vout if not is_phi_commitment(o.scriptPubKey)])
        assert_equal(phi_commitments(missing), [])
        assert_equal(receiver.submitblock(missing.serialize().hex()), "bad-cb-pos-phi-commitment-missing")
        assert_equal(self.chain_tip_status(receiver, missing.hash), "invalid")

        self.log.info("A coinbase with two commitments is rejected and the block marked invalid")
        twice = with_coinbase_outputs(b1_hex, lambda vout: vout + [copy.deepcopy(commitment_out)])
        assert_equal(len(phi_commitments(twice)), 2)
        assert_equal(receiver.submitblock(twice.serialize().hex()), "bad-cb-pos-phi-commitment-multiple")
        assert_equal(self.chain_tip_status(receiver, twice.hash), "invalid")
        other_phi = with_coinbase_outputs(b1_hex, lambda vout: vout + [CTxOut(0, phi_commitment_script(b1.posProof.set_mem_proof.A1))])
        assert_equal(receiver.submitblock(other_phi.serialize().hex()), "bad-cb-pos-phi-commitment-multiple")
        assert_equal(receiver.getbestblockhash(), b1_hash)

        self.log.info("A node on which the rule is not active accepts a block that carries the commitment")
        self.connect_nodes(1, 2)
        self.connect_nodes(0, 1)
        self.sync_all()

        self.log.info("A copy with another phi stored while the rule was inactive is dropped when connected")
        # Node 2 (rule inactive) builds two blocks of its own, so the staked
        # block C1 does not extend its tip and is stored without its proof
        # being checked. Once node 2 enforces the rule and downloads C2 and C3
        # from node 0, the reorg connects the stored copy of C1. Only the
        # ConnectBlock check reports the commitment mismatch; the copy is
        # dropped, node 0 is asked for C1 again although it already sent the
        # blocks above it, and node 2 reaches node 0's tip.
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)
        late = self.nodes[2]
        fork_height = node.getblockcount()
        own_tip = self.generatetoblsctaddress(late, 2, dest, sync_fun=self.no_op)[-1]
        c1_hash, c1_hex = self.stake_to_height(node, fork_height + 1, dest)
        c3_hash, _ = self.stake_to_height(node, fork_height + 3, dest)
        assert_greater_than(int(late.getblockheader(own_tip)["chainwork"], 16), int(node.getblockheader(c1_hash)["chainwork"], 16))
        assert_greater_than(int(node.getblockheader(c3_hash)["chainwork"], 16), int(late.getblockheader(own_tip)["chainwork"], 16))
        late.submitheader(c1_hex[:160])
        bad_c1 = with_other_phi(c1_hex)
        assert_equal(bad_c1.hash, c1_hash)
        assert_equal(late.submitblock(bad_c1.serialize().hex()), "inconclusive")
        assert_equal(late.getblock(c1_hash, 0), bad_c1.serialize().hex())
        self.restart_node(2, extra_args=[])
        assert_equal(late.getbestblockhash(), own_tip)
        assert_equal(late.getblock(c1_hash, 0), bad_c1.serialize().hex())
        with late.assert_debug_log(["ConnectBlock: bad-blsct-pos-phi-commitment",
                                    f"Discarding the stored copy of block {c1_hash} (bad-blsct-pos-phi-commitment)"], timeout=60):
            self.connect_nodes(2, 0)
            self.wait_until(lambda: late.getbestblockhash() == node.getbestblockhash())
        assert_equal(late.getblock(c1_hash, 0), c1_hex)
        self.assert_not_invalid(late, c1_hash)
        self.disconnect_nodes(2, 0)
        self.connect_nodes(1, 2)
        self.connect_nodes(0, 1)
        self.sync_all()

        self.log.info("Across the activation height: no commitment below it, a commitment at it")
        activation = node.getblockcount() + 2
        for i in range(self.num_nodes):
            self.restart_node(i, extra_args=[f"-posphicommitheight={activation}"])
        node.loadwallet("w")
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        assert_equal(self.template_requires_commitment(node, dest), False)
        below_hash, below_hex = self.stake_to_height(node, activation - 1, dest)
        assert_equal(phi_commitments(from_hex(CBlock(), below_hex)), [])
        self.sync_all()
        if node.getblockcount() == activation - 1:
            assert_equal(self.template_requires_commitment(node, dest), True)
        _, at_hex = self.stake_to_height(node, activation, dest)
        at = from_hex(CBlock(), at_hex)
        assert_equal(phi_commitments(at), [phi_commitment_script(at.posProof.set_mem_proof.phi)])
        self.sync_all()

        self.log.info("-reindex-chainstate reconnects blocks on both sides of the activation height")
        tip = node.getbestblockhash()
        self.restart_node(1, extra_args=[f"-posphicommitheight={activation}", "-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == tip)

        self.log.info("-reindex-chainstate rejects a connected block without the commitment once the rule covers it")
        # Node 1 connected the block below the activation height while the rule
        # did not apply to it. With the rule moved down to that height it is
        # only checked again when it is reconnected, by ConnectBlock.
        below_parent = node.getblockhash(activation - 2)
        with self.nodes[1].assert_debug_log(["ConnectBlock: bad-cb-pos-phi-commitment-missing"], timeout=60):
            self.restart_node(1, extra_args=[f"-posphicommitheight={activation - 1}", "-reindex-chainstate"])
            self.wait_until(lambda: self.nodes[1].getbestblockhash() == below_parent)
        assert_equal(self.nodes[1].getblockheader(below_hash)["confirmations"], -1)
        assert_equal(self.chain_tip_status(self.nodes[1], tip), "invalid")


if __name__ == "__main__":
    BlsctPosPhiCommitmentTest(__file__).main()
