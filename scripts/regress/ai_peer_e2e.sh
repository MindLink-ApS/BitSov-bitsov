#!/usr/bin/env bash
# Owner-local pairing and an automated client paying under owner approval.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
# Build once outside the test process: never nest cargo inside cargo test.
wait_for_cargo_slot() {
  while [[ "$(pgrep -x cargo | wc -l)" -ge 2 ]]; do sleep 2; done
}
wait_for_cargo_slot
cargo build --offline --locked -p konsensus-node --example local_pair
export AI_PEER_PAIR_HELPER="$(cd "$CARGO_TARGET_DIR/debug/examples" && pwd)/local_pair"
export REGTEST_TEST=regtest_e2e::ai_peer::
export REGTEST_ALLOW_MISSING=1
export REGTEST_TIMEOUT_SECONDS="${REGTEST_TIMEOUT_SECONDS:-1200}"
wait_for_cargo_slot
exec bash scripts/regress/regtest_e2e.sh
