#!/usr/bin/env bash
# rebuild-compare.sh: rebuild one release binary from source and compare its
# SHA-256 with the line for that binary in a release's SHA256SUMS.
#
#   scripts/rebuild-compare.sh <SHA256SUMS> <target-triple>
#   scripts/rebuild-compare.sh --built <binary> <SHA256SUMS> <target-triple>
#
# Run it from a clean checkout of the release tag (`git status` empty). It
# builds with scripts/release-build.sh, the same recipe CI and the signer use,
# so it needs the Rust version in scripts/release-toolchain and, for a macOS
# target, the Xcode that scripts/release-macos-toolchain.sh pins. --built skips
# the build and compares a binary you already built.
#
# This script only compares hashes. It does not check the signature. Pass the
# SHA256SUMS from the seal directory that scripts/verify-release.sh printed,
# so the list you compare against is the one the release key signed.
#
# Exit 0 and "rebuild-compare: MATCH" when the hashes are equal; exit 1 on a
# mismatch; exit 2 on a usage error or a SHA256SUMS that does not name the
# binary exactly once.
set -euo pipefail

# Same order as TARGETS/ASSETS in scripts/release-sign.sh; the test keeps them equal.
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu x86_64-pc-windows-msvc)
ASSETS=(bitsov-darwin-aarch64 bitsov-darwin-x86_64 bitsov-linux-aarch64 bitsov-linux-x86_64 bitsov-windows-x86_64)

usage() {
  echo "usage: $0 [--built <binary>] <SHA256SUMS> <target-triple>" >&2
  exit 2
}
die() { echo "rebuild-compare: $*" >&2; exit 2; }

BUILT=''
if [ "${1:-}" = --built ]; then
  [ $# -ge 2 ] || usage
  BUILT=$2
  shift 2
fi
[ $# -eq 2 ] || usage
SUMS=$1
TARGET=$2

ASSET=''
for i in "${!TARGETS[@]}"; do
  [ "${TARGETS[$i]}" != "$TARGET" ] || ASSET=${ASSETS[$i]}
done
[ -n "$ASSET" ] || die "unknown target $TARGET (one of: ${TARGETS[*]})"
[ -f "$SUMS" ] && [ ! -L "$SUMS" ] || die "not a regular file: $SUMS"

# Exactly one line "<64 lowercase hex><two spaces><asset>". The name is
# compared as a whole string, never as a pattern, so bitsov-linux-x86_64.sha256
# or a name with a trailing space is not the binary's line.
published=''
count=0
while IFS= read -r line || [ -n "$line" ]; do
  name=${line:66}
  [ "$name" = "$ASSET" ] || continue
  hash=${line:0:64}
  [ "${line:64:2}" = '  ' ] && [[ $hash =~ ^[0-9a-f]{64}$ ]] || die "malformed SHA256SUMS line for $ASSET"
  published=$hash
  count=$((count + 1))
done < "$SUMS"
[ "$count" -eq 1 ] || die "SHA256SUMS names $ASSET $count times, expected once"

if [ -z "$BUILT" ]; then
  ROOT=$(git rev-parse --show-toplevel)
  [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=normal)" ] ||
    die 'the checkout has local changes; rebuild from a clean checkout of the release tag'
  (cd "$ROOT" && bash scripts/release-build.sh "$TARGET") >&2
  bin=konsensus
  case "$TARGET" in *-windows-msvc) bin=konsensus.exe ;; esac
  BUILT="$ROOT/target/$TARGET/release/$bin"
  COMMIT=$(git -C "$ROOT" rev-parse HEAD)
else
  COMMIT=prebuilt
fi
[ -f "$BUILT" ] || die "no binary at $BUILT"

built=$(shasum -a 256 "$BUILT" | cut -d' ' -f1)
printf 'rebuild-compare %s %s %s\n  built     %s\n  published %s\n' \
  "$TARGET" "$ASSET" "$COMMIT" "$built" "$published"
if [ "$built" = "$published" ]; then
  echo 'rebuild-compare: MATCH'
else
  echo 'rebuild-compare: MISMATCH' >&2
  exit 1
fi
