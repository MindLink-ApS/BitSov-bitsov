#!/usr/bin/env bash
# Offline tests for scripts/rebuild-compare.sh and the stranger's guide
# docs/VERIFY-A-RELEASE.md. No network, no Rust build: the build path runs
# against a stub release-build.sh in a throwaway git repository.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
if [ "${1:-}" != --isolated ]; then
  exec env -i PATH="$PATH" "$BASH" "$HERE/test-rebuild-compare.sh" --isolated
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/rebuild-compare-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
export HOME="$WORK/home" LC_ALL=C GIT_CONFIG_NOSYSTEM=1
mkdir "$HOME"
SCRIPT="$HERE/rebuild-compare.sh"
DOC="$REPO/docs/VERIFY-A-RELEASE.md"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

# run <expected-exit> <args...>: output in $WORK/out.
run() {
  local want=$1 got=0
  shift
  bash "$SCRIPT" "$@" >"$WORK/out" 2>&1 || got=$?
  [ "$got" -eq "$want" ] || { cat "$WORK/out" >&2; fail "exit $got, expected $want: $*"; }
}

printf 'release binary\n' > "$WORK/bin"
printf 'other binary\n' > "$WORK/other"
H=$(sha "$WORK/bin")
O=$(sha "$WORK/other")
sums() { printf '%s\n' "$@" > "$WORK/SHA256SUMS"; }

sums "$O  bitsov-darwin-aarch64.sha256" "$H  bitsov-darwin-aarch64" "$O  bitsov-linux-x86_64"
run 0 --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -qx 'rebuild-compare: MATCH' "$WORK/out" || fail 'no MATCH line'
grep -q "published $H" "$WORK/out" || fail 'published hash not printed'
ok 'equal hashes print MATCH and exit 0'

run 1 --built "$WORK/other" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -qx 'rebuild-compare: MISMATCH' "$WORK/out" || fail 'no MISMATCH line'
ok 'different hashes print MISMATCH and exit 1'

run 1 --built "$WORK/bin" "$WORK/SHA256SUMS" x86_64-unknown-linux-gnu
ok 'each target is compared with its own file'

run 2 --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-ios
grep -q 'unknown target' "$WORK/out" || fail 'unknown target not named'
run 2 --built "$WORK/bin" "$WORK/SHA256SUMS"
run 2 "$WORK/SHA256SUMS"
ok 'an unknown target or missing argument is a usage error'

sums "$H  bitsov-darwin-aarch64.sha256" "$H  bitsov-darwin-aarch64 " "$H  ./bitsov-darwin-aarch64"
run 2 --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q '0 times' "$WORK/out" || fail 'near-miss names were counted'
ok 'only the exact file name counts, never a prefix, suffix or path'

sums "$H  bitsov-darwin-aarch64" "$O  bitsov-darwin-aarch64"
run 2 --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q '2 times' "$WORK/out" || fail 'duplicate not refused'
ok 'a file listed twice is refused, even when one line matches'

U=$(printf '%s' "$H" | tr 'a-f' 'A-F')
for bad in "$U  bitsov-darwin-aarch64" "${H:1}0 bitsov-darwin-aarch64" "${H:0:63}  bitsov-darwin-aarch64" "$H *bitsov-darwin-aarch64"; do
  sums "$bad"
  run 2 --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin
done
ok 'a malformed hash or separator is refused'

ln -s "$WORK/SHA256SUMS" "$WORK/link"
run 2 --built "$WORK/bin" "$WORK/link" aarch64-apple-darwin
run 2 --built "$WORK/missing" "$WORK/SHA256SUMS" aarch64-apple-darwin
ok 'a symlinked list or a missing binary is refused'

# Build path: a throwaway repository with the real script and a stub recipe.
R="$WORK/repo"
mkdir -p "$R/scripts"
cp "$SCRIPT" "$R/scripts/rebuild-compare.sh"
cat > "$R/scripts/release-build.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "stub build $1" >&2
mkdir -p "target/$1/release"
bin=konsensus
case "$1" in *-windows-msvc) bin=konsensus.exe ;; esac
printf 'release binary\n' > "target/$1/release/$bin"
STUB
printf 'target/\n' > "$R/.gitignore"
git -C "$R" init -q
git -C "$R" add -A
git -C "$R" -c user.name=t -c user.email=t@example.invalid commit -qm init
sums "$H  bitsov-darwin-aarch64" "$H  bitsov-windows-x86_64"
(cd "$R" && bash scripts/rebuild-compare.sh "$WORK/SHA256SUMS" aarch64-apple-darwin) >"$WORK/out" 2>&1 \
  || { cat "$WORK/out" >&2; fail 'clean build path did not match'; }
grep -q 'stub build aarch64-apple-darwin' "$WORK/out" || fail 'recipe was not run'
grep -q "$(git -C "$R" rev-parse HEAD)" "$WORK/out" || fail 'commit not printed'
(cd "$R" && bash scripts/rebuild-compare.sh "$WORK/SHA256SUMS" x86_64-pc-windows-msvc) >"$WORK/out" 2>&1 \
  || { cat "$WORK/out" >&2; fail 'windows binary name'; }
ok 'a clean checkout runs the release recipe and compares its output'

printf 'local edit\n' > "$R/untracked"
rm -rf "$R/target"
got=0
(cd "$R" && bash scripts/rebuild-compare.sh "$WORK/SHA256SUMS" aarch64-apple-darwin) >"$WORK/out" 2>&1 || got=$?
[ "$got" -eq 2 ] || fail "dirty checkout exit $got"
grep -q 'local changes' "$WORK/out" || fail 'dirty checkout not named'
[ ! -d "$R/target" ] || fail 'dirty checkout was built'
ok 'a checkout with local changes is refused before building'

# The target-to-file map must be the signer's.
arrays() { grep -E '^(TARGETS|ASSETS)=' "$1"; }
diff <(arrays "$HERE/release-sign.sh") <(arrays "$SCRIPT") >/dev/null \
  || fail 'TARGETS/ASSETS differ from release-sign.sh'
ok 'target-to-file map equals release-sign.sh'

# The guide: everything a stranger is told to run or read exists and agrees.
[ -f "$DOC" ] || fail 'guide missing'
fpr=$(sed -n 's/^KEY_FPR=//p' "$HERE/verify-release.sh")
[ "$fpr" = B299274C200301714DC6F51A7C2D6F8AC842EF6E ] || fail 'verifier pin moved'
[ "$(grep -c "$fpr" "$DOC")" -ge 2 ] || fail 'guide does not show the pinned fingerprint'
others=$(grep -oE '\b[0-9A-F]{40}\b' "$DOC" | sort -u | grep -vx "$fpr" || true)
[ -z "$others" ] || fail "guide shows another fingerprint: $others"
key_fpr=$(gpg --show-keys --with-colons "$REPO/RELEASE_KEY.asc" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
[ "$key_fpr" = "$fpr" ] || fail 'RELEASE_KEY.asc is not the pinned key'
compact=$(grep -oE 'B299 274C 2003 0171 4DC6  F51A 7C2D 6F8A C842 EF6E' "$REPO/SECURITY.md" | head -1 | tr -d ' ')
[ "$compact" = "$fpr" ] || fail 'SECURITY.md does not show the same fingerprint'
ok 'guide, RELEASE_KEY.asc, SECURITY.md and the verifier name one fingerprint'

while IFS= read -r path; do
  [ -e "$REPO/$path" ] || fail "guide names a missing file: $path"
done < <(grep -oE '(scripts|docs)/[A-Za-z0-9_./-]+\.(sh|md)|RELEASE_KEY\.asc|SECURITY\.md|Cargo\.lock|scripts/release-toolchain' "$DOC" | sort -u)
grep -q -- '--check-toolchain' "$HERE/release-build.sh" || fail 'recipe lost --check-toolchain'
grep -q 'verify-release: sealed' "$HERE/verify-release.sh" || fail 'verifier no longer prints its seal line'
grep -q -- '--cleanup' "$HERE/verify-release.sh" || fail 'verifier lost --cleanup'
ok 'every file, flag and output line the guide relies on exists'

# The guide reads the Rust version from the tag; it never hardcodes one.
if grep -nE '\b1\.[0-9]{2}\.[0-9]+\b' "$DOC"; then fail 'guide hardcodes a Rust version'; fi
grep -qF '"$(cat scripts/release-toolchain)"' "$DOC" || fail 'guide does not read scripts/release-toolchain'
ok 'guide takes the Rust version from scripts/release-toolchain'

table=$(awk -F'`' '/^\| `[a-z0-9_]+-[a-z0-9_-]+` \| `bitsov-/ {print $2 " " $4}' "$DOC")
want=$(eval "$(arrays "$SCRIPT")"; for i in "${!TARGETS[@]}"; do echo "${TARGETS[$i]} ${ASSETS[$i]}"; done)
[ "$table" = "$want" ] || { printf 'guide:\n%s\nscript:\n%s\n' "$table" "$want" >&2; fail 'guide target table differs'; }
ok 'guide target table equals the release targets'

echo "rebuild-compare tests: $pass passed"
