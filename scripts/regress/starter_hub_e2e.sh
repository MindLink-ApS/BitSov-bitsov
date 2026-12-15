#!/usr/bin/env bash
# N4 hub stage 1 alone: an invited empty-wallet newcomer gets a zero-conf
# starter channel from a [starter_hub] node and pays its first message through
# it. The three-node lane runs it too (it lives under regtest_e2e::three_node).
set -euo pipefail
export REGTEST_TEST=regtest_e2e::three_node::starter_hub_e2e::invited_newcomer_gets_a_starter_channel_and_pays_its_first_message
export REGTEST_EXACT=1
export REGTEST_ALLOW_MISSING=1
export REGTEST_TIMEOUT_SECONDS="${REGTEST_TIMEOUT_SECONDS:-1200}"
exec bash "$(dirname "$0")/regtest_e2e.sh"
