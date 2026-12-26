#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that /rest/getutxos is refused on BLSCT chains."""

import http.client
import json
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DUMMY_OUTPOINT = "0" * 64
EXPECTED_ERROR = "/rest/getutxos is not supported on BLSCT chains because output amounts are blinded"


class BLSCTRestGetutxosTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.chain = "blsctregtest"
        self.setup_clean_chain = True
        self.extra_args = [["-rest"]]
        self.supports_cli = False

    def rest_request(self, uri, method="GET", body=b""):
        conn = http.client.HTTPConnection(self.url.hostname, self.url.port)
        try:
            conn.request(method, uri, body)
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8")
        finally:
            conn.close()

    def run_test(self):
        self.url = urllib.parse.urlparse(self.nodes[0].url)

        self.log.info("Verify /rest/chaininfo.json still returns HTTP 200 on blsctregtest")
        status, body = self.rest_request("/rest/chaininfo.json")
        assert_equal(status, 200)
        chaininfo = json.loads(body)
        assert_equal(chaininfo["chain"], "blsctregtest")
        assert_equal(chaininfo["bestblockhash"], self.nodes[0].getbestblockhash())

        self.log.info("Verify /rest/getutxos returns HTTP 400 on blsctregtest")
        for uri in (
            f"/rest/getutxos/{DUMMY_OUTPOINT}.json",
            f"/rest/getutxos/checkmempool/{DUMMY_OUTPOINT}.json",
            f"/rest/getutxos/{DUMMY_OUTPOINT}.hex",
            f"/rest/getutxos/{DUMMY_OUTPOINT}.bin",
        ):
            status, body = self.rest_request(uri)
            assert_equal(status, 400)
            assert_equal(body.rstrip(), EXPECTED_ERROR)

        status, body = self.rest_request(
            "/rest/getutxos.bin",
            method="POST",
            body=b"\x00\x01" + bytes.fromhex(DUMMY_OUTPOINT),
        )
        assert_equal(status, 400)
        assert_equal(body.rstrip(), EXPECTED_ERROR)


if __name__ == "__main__":
    BLSCTRestGetutxosTest(__file__).main()
