#!/usr/bin/env bash
# An automated paired client pays an unlisted stranger under owner approval.
set -euo pipefail
export REGTEST_TEST=regtest_e2e::ai_peer::
export REGTEST_ALLOW_MISSING=1
export REGTEST_TIMEOUT_SECONDS="${REGTEST_TIMEOUT_SECONDS:-1200}"
exec bash "$(dirname "$0")/regtest_e2e.sh"
