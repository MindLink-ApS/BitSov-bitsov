#!/usr/bin/env bash
# rebuild-compare.sh: rebuild one release binary from a release tag's source
# and compare its SHA-256 with the line for that binary in the release's
# SHA256SUMS.
#
#   scripts/rebuild-compare.sh --source <tag-checkout> <SHA256SUMS> <target-triple>
#   scripts/rebuild-compare.sh --source <tag-checkout> --built <binary> <SHA256SUMS> <target-triple>
#   scripts/rebuild-compare.sh --built <binary> <SHA256SUMS> <target-triple>
#
# Run this script from a current checkout of the main branch. It works with
# releases older than itself: --source names a separate, clean checkout of the
# release tag, and the build runs that tag's own scripts/release-build.sh, so
# the recipe and its pins (scripts/release-toolchain, the macOS toolchain pin,
# Cargo.lock) are the release's, never this checkout's.
#
# The source checkout must have no local changes, its HEAD must be exactly one
# release tag, and the build output must not exist before the build: a binary
# left in the ignored target/ folder would otherwise be compared with itself.
#
# --built compares a binary you already built and skips the build. Without
# --source it checks no source at all.
#
# This script only compares hashes. It does not check the signature. Pass the
# SHA256SUMS from the seal directory that scripts/verify-release.sh printed,
# so the list you compare against is the one the release key signed.
#
# Exit 0 and "rebuild-compare: MATCH" when the hashes are equal; exit 1 on a
# mismatch; exit 2 on a usage error, a refused source checkout, or a SHA256SUMS
# that does not name the binary exactly once.
set -euo pipefail

# Same order as TARGETS/ASSETS in scripts/release-sign.sh; the test keeps them equal.
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu x86_64-pc-windows-msvc)
ASSETS=(bitsov-darwin-aarch64 bitsov-darwin-x86_64 bitsov-linux-aarch64 bitsov-linux-x86_64 bitsov-windows-x86_64)

usage() {
  echo "usage: $0 [--source <tag-checkout>] [--built <binary>] <SHA256SUMS> <target-triple>" >&2
  exit 2
}
die() { echo "rebuild-compare: $*" >&2; exit 2; }

# sha256sum on Linux, shasum on macOS; either prints "<hash>  <file>".
sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum -- "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null; then
    shasum -a 256 -- "$1" | cut -d' ' -f1
  else
    die 'need sha256sum or shasum'
  fi
}

SOURCE=''
BUILT=''
while [ $# -gt 0 ]; do
  case "$1" in
    --source) [ $# -ge 2 ] || usage; SOURCE=$2; shift 2 ;;
    --built) [ $# -ge 2 ] || usage; BUILT=$2; shift 2 ;;
    --*) usage ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || usage
SUMS=$1
TARGET=$2
[ -n "$SOURCE" ] || [ -n "$BUILT" ] || die '--source <tag-checkout> is required unless you pass --built'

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

# commit= names what was built. A binary passed with --built was not built
# here, so it is always "prebuilt", even when --source checked a tag: such
# output must never read like a rebuild of the tag.
PREBUILT=false
[ -z "$BUILT" ] || PREBUILT=true
TAG=none
SOURCE_COMMIT=none
if [ -n "$SOURCE" ]; then
  [ -d "$SOURCE" ] || die "no source checkout at $SOURCE"
  ROOT=$(git -C "$SOURCE" rev-parse --show-toplevel) || die "not a git checkout: $SOURCE"
  [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=normal)" ] ||
    die "$ROOT has local changes; use a fresh checkout of the release tag"
  tags=$(git -C "$ROOT" tag --points-at HEAD)
  [ -n "$tags" ] || die "HEAD of $ROOT is not a release tag; check out the tag you are verifying"
  [ "$(printf '%s\n' "$tags" | wc -l | tr -d ' ')" -eq 1 ] || die "HEAD of $ROOT carries several tags: $(echo $tags)"
  TAG=$tags
  SOURCE_COMMIT=$(git -C "$ROOT" rev-parse HEAD)
  [ -f "$ROOT/scripts/release-build.sh" ] || die "$TAG has no scripts/release-build.sh"
  if [ -z "$BUILT" ]; then
    bin=konsensus
    case "$TARGET" in *-windows-msvc) bin=konsensus.exe ;; esac
    BUILT="$ROOT/target/$TARGET/release/$bin"
    [ ! -e "$BUILT" ] && [ ! -L "$BUILT" ] ||
      die "$BUILT exists before the build; remove $ROOT/target and run again"
    (cd "$ROOT" && bash scripts/release-build.sh "$TARGET") >&2
  fi
fi
[ -f "$BUILT" ] || die "no binary at $BUILT"

COMMIT=$SOURCE_COMMIT
"$PREBUILT" && COMMIT=prebuilt
built=$(sha256 "$BUILT")
printf 'rebuild-compare %s %s tag=%s commit=%s\n' "$TARGET" "$ASSET" "$TAG" "$COMMIT"
"$PREBUILT" && printf '  source    %s (checked, not built here)\n' "$SOURCE_COMMIT"
printf '  built     %s\n  published %s\n' "$built" "$published"
if [ "$built" = "$published" ]; then
  echo 'rebuild-compare: MATCH'
else
  echo 'rebuild-compare: MISMATCH' >&2
  exit 1
fi
