#!/usr/bin/env bash
# Copyright (c) 2026-present The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Drop from the ccache what the build didn't use, so that old objects don't pile
# up in the cache CI saves, then print its size and hits.
#
# Usage: ci/trim_ccache.sh <start of the build, in seconds since the epoch>

export LC_ALL=C

set -euo pipefail

BUILD_START="${1:?usage: $0 <start of the build, in seconds since the epoch>}"

# A hit refreshes a file's time. ccache reads the clock again, after this script
# does, so its cut-off falls a little after the build's start. Without a margin
# it also drops what the build touched in its first moments. Objects from earlier
# runs are far older.
#
# The trim relies on that refresh. If hits stopped refreshing the times (say, a
# future setup with ccache's read_only option), this would evict every object
# the build used and silently empty the cache.
MARGIN=60

ccache --evict-older-than "$(( $(date +%s) - BUILD_START + MARGIN ))s"
ccache --show-stats
