#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reserved BLSCT curve tags are refused, and nothing about BLS12-381 changed.

See doc/design/blsct-curve-agility.md. BLS24-509 is reserved: an address
under its HRP, a transaction carrying the curve serialization flag, and an
attempt to activate it on regtest must all be refused with a distinct
reason, while BLS12-381 addresses and the deployment RPCs are unaffected.
"""

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2bc830a3

# A BLS12-381 double public key (view || spend) and its testnet address, from
# src/test/blsct/curve_fixture_tests.cpp ("double_pubkey", "address_test").
DPK = bytes.fromhex(
    "b533df197460f81a00082a3bc7adceee517f558abed8eeb4cbfaad34c7e1ca5283507f8e5ddeb63598022f2a53607c4a"
    "8829681c5dfc75243e0b2ba252cde9e00000964c942b0e6b1149a4dd33208d9472726f73c3ab617cf7b92f653b638175")
DPK_TESTNET_ADDRESS = "tnv1k5ea7xt5vrup5qqg9gau0twwaegh74v2hmvwadxtl2knf3lpeffgx5rl3ewaad34nqpz72jnvp7y4zpfdqw9mlr4yslqk2az2tx7ncqqqztye9ptpe43zjdym5ejprv5wfex7u7r4dsheaae9ajnkcupw5pz53tvev"


def bech32_mod_polymod(values):
    """Port of src/blsct/bech32_mod.cpp PolyMod (8-character checksum)."""
    c = 1
    for v in values:
        c0 = c >> 35
        c = ((c & 0x07ffffffff) << 5) ^ v
        if c0 & 1:
            c ^= 0xf0732dc147
        if c0 & 2:
            c ^= 0xa8b6dfa68e
        if c0 & 4:
            c ^= 0x193fabc83c
        if c0 & 8:
            c ^= 0x322fd3b451
        if c0 & 16:
            c ^= 0x640f37688b
    return c


def bech32_mod_encode(hrp, payload):
    data = []
    acc, bits = 0, 0
    for b in payload:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    mod = bech32_mod_polymod(exp + data + [0] * 8) ^ BECH32M_CONST
    checksum = [(mod >> (5 * (7 - i))) & 31 for i in range(8)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


class msg_raw_tx:
    """A tx message carrying raw bytes, to send a deliberately unparseable tx."""
    msgtype = b"tx"

    def __init__(self, raw):
        self.raw = raw

    def serialize(self):
        return self.raw


class BlsctCurveAgilityTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]

        self.log.info("A BLS12-381 address still validates (python encoder agrees with the node)")
        assert_equal(bech32_mod_encode("tnv", DPK), DPK_TESTNET_ADDRESS)
        addr12 = bech32_mod_encode("rnv", DPK)
        assert_equal(len(addr12), 3 + 1 + 154 + 8)
        assert_equal(node.validateaddress(addr12)["isvalid"], True)

        self.log.info("A well-formed BLS24-509 address is refused with the curve reason")
        addr24 = bech32_mod_encode("r24", bytes([0x5a]) * 128)
        assert_equal(len(addr24), 3 + 1 + 205 + 8)
        res = node.validateaddress(addr24)
        assert_equal(res["isvalid"], False)
        assert "bad-blsct-curve-version" in res["error"], res
        assert "BLS24-509" in res["error"], res

        self.log.info("A BLS12-381-sized payload under the reserved HRP is just invalid")
        res = node.validateaddress(bech32_mod_encode("r24", DPK))
        assert_equal(res["isvalid"], False)
        assert "bad-blsct-curve-version" not in res.get("error", ""), res

        self.log.info("A transaction with the reserved curve serialization flag does not decode")
        # nVersion = 2 | BLSCT_MARKER, extended format: dummy 0x00, flags 0x80,
        # curve id 1, then an arbitrary body.
        tagged = (34).to_bytes(4, "little") + bytes([0x00, 0x80, 0x01]) + bytes(64)
        assert_raises_rpc_error(-22, "TX decode failed", node.decoderawtransaction, tagged.hex(), True)
        assert_raises_rpc_error(-22, "TX decode failed", node.sendrawtransaction, tagged.hex())

        self.log.info("...and a peer relaying it is logged with the curve reason")
        # Leave IBD first: transactions received during IBD are dropped unparsed.
        self.generatetoblsctaddress(node, 1, addr12)
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(["bad-blsct-curve-version"]):
            peer.send_and_ping(msg_raw_tx(tagged))
        node.disconnect_p2ps()

        self.log.info("The curve placeholder is not a versionbits deployment")
        info = node.getdeploymentinfo()
        assert not any("bls24" in name.lower() for name in info["deployments"]), info["deployments"].keys()

        self.log.info("The BLS24-509 switch cannot be activated, even on regtest")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=["-testactivationheight=bls24@10"],
            expected_msg="the BLS24-509 curve switch is reserved and cannot be activated",
            match=ErrorMatch.PARTIAL_REGEX,
        )


if __name__ == "__main__":
    BlsctCurveAgilityTest(__file__).main()
