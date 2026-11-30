#!/usr/bin/env bash
# check-dalek-backend.sh — keep the RUSTSEC-2026-0620 waiver true.
#
# The waiver in .cargo/audit.toml rests on one fact: curve25519-dalek never
# selects its AVX-512 backend in our builds. For the locked 4.1.x line that
# backend needs a nightly compiler. Later lines need an explicit
# `curve25519_dalek_backend` cfg or AVX-512 target features.
#
# Fails if:
#   a. rust-toolchain.toml or scripts/release-toolchain is not an exact x.y.z
#      stable version (a nightly or beta pin)
#   b. a tracked file outside vendor/, docs/ and the advisory configs sets a nightly toolchain
#      (`+nightly`, `RUSTUP_TOOLCHAIN=nightly`, `toolchain: nightly`)
#   c. a tracked file outside vendor/, docs/ and the advisory configs mentions the
#      `curve25519_dalek_backend` cfg, `avx512` target features or
#      `target-cpu=native`. Any backend cfg fails, even a safe one such as
#      `serial`, so that a backend change gets the waiver rechecked.
#
# Exit 0 prints "DALEK-BACKEND: OK". Any failure prints
# "DALEK-BACKEND: FAIL <reason>" and exits 1.
#
# Usage: scripts/check-dalek-backend.sh [repo-root]   (default: parent of scripts/)

set -euo pipefail

root=${1:-"$(cd "$(dirname "$0")/.." && pwd)"}
cd "$root" || exit 1

fail() { echo "DALEK-BACKEND: FAIL $*"; exit 1; }

channel=$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]*)".*$/\1/p' rust-toolchain.toml)
[[ $channel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "rust-toolchain.toml channel '$channel' is not an exact stable version"
release=$(tr -d '[:space:]' < scripts/release-toolchain)
[[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "scripts/release-toolchain '$release' is not an exact stable version"

self=scripts/check-dalek-backend.sh
files=()
while IFS= read -r file; do
  [ "$file" = "$self" ] && continue
  [ -f "$file" ] && files+=("$file")
done < <(git ls-files -- . ':!:vendor/**' ':!:docs/**' ':!:*.md' ':!:Cargo.lock' \
  ':!:.cargo/audit.toml' ':!:.cargo/waiver-deadlines.toml' ':!:osv-scanner.toml' ':!:deny.toml')

[ "${#files[@]}" -gt 0 ] || fail "no tracked files found"

if hits=$(grep -nE '\+nightly|RUSTUP_TOOLCHAIN[=: ]+"?nightly|toolchain:[[:space:]]*"?nightly' "${files[@]}"); then
  fail "nightly toolchain selected:"$'\n'"$hits"
fi
if hits=$(grep -nE 'curve25519_dalek_backend|avx512|target-cpu=native' "${files[@]}"); then
  fail "AVX-512 backend or target feature:"$'\n'"$hits"
fi

echo "DALEK-BACKEND: OK stable $channel, release $release, no AVX-512 backend"
