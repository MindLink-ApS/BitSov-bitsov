#!/usr/bin/env bash
# A box restored from its words finds its on-chain money on Electrum and on
# Esplora (local bitcoind and electrs). No downloads.
set -euo pipefail
: "${ELECTRS_EXE:?set ELECTRS_EXE to a local Esplora build of electrs}"
export ELECTRS_SKIP_DOWNLOAD=1 ELECTRSD_SKIP_DOWNLOAD=1
export REGTEST_TARGET=restored_wallet_e2e REGTEST_NAME=
export REGTEST_FEATURES=ldk-integration-test
exec "$(dirname "$0")/recover_regtest.sh"
