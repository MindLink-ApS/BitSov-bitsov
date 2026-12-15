#!/usr/bin/env bash
# Owner-limited service requests on two nodes with real regtest settlement.
set -euo pipefail
export REGTEST_TEST=regtest_e2e::ai_peer_service::owner_limited_service
export REGTEST_ALLOW_MISSING=1
export REGTEST_TIMEOUT_SECONDS="${REGTEST_TIMEOUT_SECONDS:-1200}"
exec bash "$(dirname "$0")/regtest_e2e.sh"
