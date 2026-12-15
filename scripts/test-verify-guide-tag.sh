#!/usr/bin/env bash
# Runs docs/VERIFY-A-RELEASE.md against real, older release tags (rc25, rc26): the
# checking scripts come from this checkout (the trusted "bitsov-tools"), the
# source is a separate clone of the tag (the guide's "bitsov-src"). It proves
# the guide works for a release that does not contain the guide or
# scripts/rebuild-compare.sh.
#
#   scripts/test-verify-guide-tag.sh [<remote-url>]
#
# Needs network to clone the tag (default: the public repository). It does not
# download release binaries and does not build: the tag's signed SHA256SUMS
# and SHA256SUMS.asc are fixtures in scripts/testdata/<tag>/, and the full
# rebuild stays a manual step (see the guide, step 6).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="$(cd "$HERE/.." && pwd)"
REMOTE=${1:-https://github.com/MindLink-ApS/BitSov-bitsov.git}
FPR=B299274C200301714DC6F51A7C2D6F8AC842EF6E
# tag, its commit, and the published bitsov-darwin-aarch64 hash. Each tag's
# signed SHA256SUMS and SHA256SUMS.asc are in scripts/testdata/<tag>/.
TAGS=(
  'v0.3.0-rc25 349c6e5f3b410b8acc7bdd939ff22b9cce9f6b9b 13caae92a92e88b85eb698fdb3e2913c71e7cf55ef20d797187f08f01c609768'
  'v0.3.0-rc26 4f5500673da8340505e836309829f704a538dd71 9e6a5812ff26d03ea0db7caad0cda53dc025a2fe51eb6bcefbba967274966752'
)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/verify-guide-tag.XXXXXX")
cleanup() {
  if command -v gpgconf >/dev/null && [ -d "$WORK/gnupg" ]; then
    GNUPGHOME="$WORK/gnupg" gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
export GNUPGHOME="$WORK/gnupg" LC_ALL=C
mkdir -m 700 "$GNUPGHOME"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }

# Step 1: the tools checkout's key has the pinned fingerprint.
key=$(gpg --show-keys --with-colons "$TOOLS/RELEASE_KEY.asc" | awk -F: '$1 == "fpr" {print $10; exit}')
[ "$key" = "$FPR" ] || fail "RELEASE_KEY.asc fingerprint $key"
gpg --batch --quiet --import "$TOOLS/RELEASE_KEY.asc"
ok 'step 1: release key fingerprint'

check_tag() {
  local TAG=$1 COMMIT=$2 DARWIN_AARCH64=$3 FIX SRC status line toolchain target got f
  FIX="$HERE/testdata/$TAG"
  mkdir -p "$WORK/$TAG"
  # Step 2: a separate clone of the tag, as the guide writes it.
  git clone --quiet --depth 1 --branch "$TAG" "$REMOTE" "$WORK/$TAG/bitsov-src" 2>/dev/null \
    || fail "cannot clone $TAG from $REMOTE"
  SRC="$WORK/$TAG/bitsov-src"
  [ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || fail "$TAG is not $COMMIT"
  [ ! -e "$SRC/scripts/rebuild-compare.sh" ] && [ ! -e "$SRC/docs/VERIFY-A-RELEASE.md" ] \
    || fail "$TAG already has the guide; pick an older tag for this test"
  ok "step 2: $TAG cloned separately; it predates the guide"

  # Step 4, on the fixture: the signed SHA256SUMS of the release. The signature
  # counts only with the pinned fingerprint in VALIDSIG field 10.
  status=$(gpg --batch --status-fd 1 --no-auto-key-retrieve --verify "$FIX/SHA256SUMS.asc" "$FIX/SHA256SUMS" 2>/dev/null) \
    || fail 'fixture signature does not verify'
  printf '%s\n' "$status" | awk -v k="$FPR" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && $12 == k {f = 1} END {exit !f}' \
    || fail 'fixture is not signed by the release key'
  ok "step 4: $TAG SHA256SUMS fixture is signed by the release key"

  # Step 5, verbatim: the tag is signed by the same key.
  line=$(git -C "$SRC" verify-tag --raw "$TAG" 2>&1 | grep VALIDSIG) || fail 'tag signature does not verify'
  [ "${line##* }" = "$FPR" ] || fail "tag VALIDSIG ends with ${line##* }"
  ok "step 5: git verify-tag $TAG ends with the release fingerprint"

  # Step 6: the pins the guide's table names are in the tag.
  toolchain=$(cat "$SRC/scripts/release-toolchain")
  [[ $toolchain =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "tag toolchain pin is [$toolchain]"
  for f in scripts/release-build.sh scripts/release-macos-toolchain.sh Cargo.lock; do
    [ -f "$SRC/$f" ] || fail "$TAG lacks $f"
  done
  grep -q -- '--check-toolchain' "$SRC/scripts/release-build.sh" || fail "$TAG recipe lacks --check-toolchain"
  grep -q '^MACOS_XCODE_BUILD=' "$SRC/scripts/release-macos-toolchain.sh" || fail "$TAG lacks the Xcode pin"
  ok "step 6: $TAG pins Rust $toolchain, the macOS toolchain and Cargo.lock"

  # Step 6: the tools checkout's rebuild-compare.sh against the tag checkout.
  # Every target's line is found once; a binary that is not the release
  # mismatches, and the tag and commit are named.
  printf 'not the release\n' > "$WORK/$TAG/other"
  for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu x86_64-pc-windows-msvc; do
    got=0
    (cd "$TOOLS" && bash scripts/rebuild-compare.sh --source "$SRC" --built "$WORK/$TAG/other" "$FIX/SHA256SUMS" "$target") \
      >"$WORK/$TAG/out" 2>&1 || got=$?
    [ "$got" -eq 1 ] || { cat "$WORK/$TAG/out" >&2; fail "$target exit $got, expected a mismatch"; }
    grep -q "tag=$TAG commit=prebuilt$" "$WORK/$TAG/out" || fail "$target: --built must print commit=prebuilt"
    grep -q "source    $COMMIT (checked, not built here)" "$WORK/$TAG/out" || fail "$target: checked commit not named"
  done
  grep -q "published $DARWIN_AARCH64" <(cd "$TOOLS" && bash scripts/rebuild-compare.sh --source "$SRC" \
    --built "$WORK/$TAG/other" "$FIX/SHA256SUMS" aarch64-apple-darwin 2>&1 || true) \
    || fail 'wrong published hash for bitsov-darwin-aarch64'
  ok "step 6: rebuild-compare from the tools checkout reads $TAG and its signed list"

  # A binary planted in the tag checkout's ignored target/ is refused before any
  # build, using the tag's own .gitignore.
  mkdir -p "$SRC/target/aarch64-apple-darwin/release"
  printf 'planted\n' > "$SRC/target/aarch64-apple-darwin/release/konsensus"
  [ -z "$(git -C "$SRC" status --porcelain)" ] || fail "$TAG does not ignore target/; test is void"
  got=0
  (cd "$TOOLS" && bash scripts/rebuild-compare.sh --source "$SRC" "$FIX/SHA256SUMS" aarch64-apple-darwin) \
    >"$WORK/$TAG/out" 2>&1 || got=$?
  [ "$got" -eq 2 ] && grep -q 'exists before the build' "$WORK/$TAG/out" || { cat "$WORK/$TAG/out" >&2; fail 'planted binary not refused'; }
  grep -q 'release build:' "$WORK/$TAG/out" && fail 'a build started'
  rm -rf "$SRC/target"
  ok "step 6: a binary planted in $TAG's ignored target/ is refused before building"

}

for row in "${TAGS[@]}"; do
  # shellcheck disable=SC2086
  check_tag $row
done

echo "verify-guide tag tests (${#TAGS[@]} tags): $pass passed"
