#!/usr/bin/env bash
# move-home on local regtest (bitcoind only): closes real channels, together and
# one-sided, and sends everything to one address. No downloads.
set -euo pipefail
export REGTEST_TARGET=move_home_regtest REGTEST_NAME=
# It may have to mine and sync LDK's pruning delay of 4,038 blocks.
export REGTEST_TIMEOUT_SECONDS="${REGTEST_TIMEOUT_SECONDS:-1800}"
exec "$(dirname "$0")/recover_regtest.sh"
