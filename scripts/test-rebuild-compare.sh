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
grep -q 'tag=none commit=prebuilt$' "$WORK/out" || fail '--built alone must print commit=prebuilt'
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

# A missing hasher is named; either sha256sum (Linux) or shasum (macOS) works.
# PATH holds only cut and a wrapper, so the system hashers are out of reach.
REAL_SHASUM=$(command -v shasum || true)
REAL_SHA256SUM=$(command -v sha256sum || true)
REAL_CUT=$(command -v cut)
for tool in sha256sum shasum none; do
  P="$WORK/path-$tool"
  mkdir "$P"
  ln -s "$REAL_CUT" "$P/cut"
  case "$tool" in
    sha256sum)
      if [ -n "$REAL_SHA256SUM" ]; then inner="\"$REAL_SHA256SUM\" \"\$@\""
      else inner="shift; \"$REAL_SHASUM\" -a 256 \"\$@\""; fi
      ;;
    shasum)
      if [ -n "$REAL_SHASUM" ]; then inner="\"$REAL_SHASUM\" \"\$@\""
      else inner="shift 2; \"$REAL_SHA256SUM\" \"\$@\""; fi
      ;;
  esac
  if [ "$tool" != none ]; then
    printf '#!%s\necho used >> "%s/used-%s"\n%s\n' "$BASH" "$WORK" "$tool" "$inner" > "$P/$tool"
    chmod +x "$P/$tool"
  fi
done
sums "$H  bitsov-darwin-aarch64"
for tool in sha256sum shasum; do
  PATH="$WORK/path-$tool" "$BASH" "$SCRIPT" --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin >"$WORK/out" 2>&1 \
    || { cat "$WORK/out" >&2; fail "no MATCH with only $tool"; }
  [ -s "$WORK/used-$tool" ] || fail "$tool was not used"
done
got=0
PATH="$WORK/path-none" "$BASH" "$SCRIPT" --built "$WORK/bin" "$WORK/SHA256SUMS" aarch64-apple-darwin >"$WORK/out" 2>&1 || got=$?
[ "$got" -eq 2 ] && grep -q 'need sha256sum or shasum' "$WORK/out" || fail 'missing hasher not refused'
ok 'sha256sum or shasum is used, whichever exists; neither is refused'

# Source path: the script runs from a tools folder, the release source is a
# separate tagged repository with its own stub recipe.
R="$WORK/src"
mkdir -p "$R/scripts"
cat > "$R/scripts/release-build.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "stub build $1 in $PWD" >&2
mkdir -p "target/$1/release"
bin=konsensus
case "$1" in *-windows-msvc) bin=konsensus.exe ;; esac
printf 'release binary\n' > "target/$1/release/$bin"
STUB
printf 'target/\n' > "$R/.gitignore"
git -C "$R" init -q
git -C "$R" add -A
git -C "$R" -c user.name=t -c user.email=t@example.invalid commit -qm init
TOOLS="$WORK/tools"
mkdir "$TOOLS"
src() { # src <expected-exit> <args...>: runs from the tools folder
  local want=$1 got=0
  shift
  (cd "$TOOLS" && bash "$SCRIPT" "$@") >"$WORK/out" 2>&1 || got=$?
  [ "$got" -eq "$want" ] || { cat "$WORK/out" >&2; fail "exit $got, expected $want: $*"; }
}
sums "$H  bitsov-darwin-aarch64" "$H  bitsov-windows-x86_64"

src 2 "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q -- '--source' "$WORK/out" || fail 'missing --source not explained'
ok 'without --built a source checkout is required'

src 2 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q 'not a release tag' "$WORK/out" || fail 'untagged HEAD not refused'
[ ! -d "$R/target" ] || fail 'untagged checkout was built'
git -C "$R" tag v9.9.9-test
git -C "$R" tag v9.9.9-other
src 2 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q 'several tags' "$WORK/out" || fail 'two tags not refused'
git -C "$R" tag -d v9.9.9-other >/dev/null
ok 'HEAD must carry exactly one tag'

src 0 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q "stub build aarch64-apple-darwin in $R" "$WORK/out" || grep -q "stub build aarch64-apple-darwin in $(cd "$R" && pwd -P)" "$WORK/out" \
  || fail 'the tag checkout recipe did not run in the tag checkout'
grep -q "tag=v9.9.9-test commit=$(git -C "$R" rev-parse HEAD)" "$WORK/out" || fail 'tag and commit not printed'
[ ! -e "$TOOLS/target" ] || fail 'built in the tools folder'
ok "a clean tagged checkout runs the tag's own recipe and compares its output"

src 2 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q 'exists before the build' "$WORK/out" || fail 'leftover output not refused'
rm -rf "$R/target"
mkdir -p "$R/target/x86_64-pc-windows-msvc/release"
printf 'release binary\n' > "$R/target/x86_64-pc-windows-msvc/release/konsensus.exe"
git -C "$R" status --porcelain | grep -q . && fail 'planted output is not ignored, test is void'
src 2 --source "$R" "$WORK/SHA256SUMS" x86_64-pc-windows-msvc
grep -q 'exists before the build' "$WORK/out" || fail 'planted ignored output not refused'
rm -rf "$R/target"
mkdir -p "$R/target/aarch64-apple-darwin/release"
ln -s "$WORK/bin" "$R/target/aarch64-apple-darwin/release/konsensus"
src 2 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
rm -rf "$R/target"
src 0 --source "$R" "$WORK/SHA256SUMS" x86_64-pc-windows-msvc
rm -rf "$R/target"
ok 'a binary already in the ignored target folder is refused, never compared with itself'

src 1 --source "$R" --built "$WORK/other" "$WORK/SHA256SUMS" aarch64-apple-darwin
grep -q 'tag=v9.9.9-test commit=prebuilt$' "$WORK/out" || fail '--built with --source must print commit=prebuilt'
grep -q "source    $(git -C "$R" rev-parse HEAD) (checked, not built here)" "$WORK/out" || fail 'checked source commit not shown'
grep -q "commit=$(git -C "$R" rev-parse HEAD)" "$WORK/out" && fail '--built output reads like a tag rebuild'
[ ! -d "$R/target" ] || fail '--built ran a build'
ok '--built with --source checks the tag and skips the build'

printf 'local edit\n' > "$R/untracked"
src 2 --source "$R" "$WORK/SHA256SUMS" aarch64-apple-darwin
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
grep -qF '"$(cat ../bitsov-src/scripts/release-toolchain)"' "$DOC" || fail "guide does not read the tag's scripts/release-toolchain"
grep -qF 'rebuild-compare.sh --source ../bitsov-src' "$DOC" || fail 'guide does not rebuild from the tag checkout'
grep -qF 'git clone --branch <tag>' "$DOC" || fail 'guide does not clone the tag separately'
ok "guide builds the tag's source with the tag's Rust version, scripts from main"

table=$(awk -F'`' '/^\| `[a-z0-9_]+-[a-z0-9_-]+` \| `bitsov-/ {print $2 " " $4}' "$DOC")
want=$(eval "$(arrays "$SCRIPT")"; for i in "${!TARGETS[@]}"; do echo "${TARGETS[$i]} ${ASSETS[$i]}"; done)
[ "$table" = "$want" ] || { printf 'guide:\n%s\nscript:\n%s\n' "$table" "$want" >&2; fail 'guide target table differs'; }
ok 'guide target table equals the release targets'

# The download loop fetches exactly the files verify-release.sh requires.
eval "$(arrays "$SCRIPT")"
got_assets=$(sed -n 's/^for a in \(.*\); do$/\1/p' "$DOC")
[ "$got_assets" = "${ASSETS[*]}" ] || fail "guide downloads other binaries: $got_assets"
extra=$(sed -n 's/^for f in \(bitsov-darwin.*\); do$/\1/p' "$DOC")
[ "$extra" = 'bitsov-darwin-aarch64.toolchain.txt bitsov-darwin-x86_64.toolchain.txt SHA256SUMS SHA256SUMS.asc' ] \
  || fail "guide downloads other extra files: $extra"
grep -qF 'for f in "$a" "$a.sha256" "$a.sbom.spdx.json"; do' "$DOC" || fail 'guide skips per-binary files'
(
  # shellcheck disable=SC1091
  source "$HERE/verify-release.sh"
  load_allowed_names
  want=$(for a in "${ASSETS[@]}"; do printf '%s\n' "$a" "$a.sha256" "$a.sbom.spdx.json"; done
    printf '%s\n' bitsov-darwin-aarch64.toolchain.txt bitsov-darwin-x86_64.toolchain.txt)
  [ "$(printf '%s\n' "${ALLOWED[@]}" | sort)" = "$(printf '%s\n' "$want" | sort)" ] || exit 1
) || fail "guide download list differs from verify-release.sh's allowed files"
ok 'guide downloads exactly the files verify-release.sh requires'

echo "rebuild-compare tests: $pass passed"
