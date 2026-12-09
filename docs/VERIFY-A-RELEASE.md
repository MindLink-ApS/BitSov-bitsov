# Verify a node release yourself

This guide is for someone who has never worked on BitSov and wants to check a
`konsensus` node release without trusting us. It has three checks:

1. the files you downloaded are the ones the release key signed;
2. the git tag is signed by the same key;
3. rebuilding the tag from source gives the same binary.

Checks 1 and 2 take a few minutes on any Mac or Linux machine. Check 3 builds
the node from source; it takes 15 to 40 minutes and needs the exact compiler
versions the release pins. If you stop after check 2, you have checked our
signature but are still trusting our build machines. Check 3 is what removes
that trust.

Throughout, `<tag>` is the release you are checking, for example
`v0.3.0-rc26`.

## What you need

- `git`, `gpg` (GnuPG 2.2 or newer), `shasum` (macOS) or `sha256sum` (Linux).
- To download: a browser, or the GitHub CLI `gh`.
- For check 3: `rustup`, and for a macOS binary the pinned Xcode (step 5).

## 1. Get the source and the release key

```sh
git clone https://github.com/MindLink-ApS/BitSov-bitsov.git
cd BitSov-bitsov
git checkout <tag>
```

The release key is `RELEASE_KEY.asc` in the repository root. Its primary
fingerprint must be:

```
B299274C200301714DC6F51A7C2D6F8AC842EF6E
```

Check it without touching your own keyring:

```sh
gpg --show-keys --with-colons RELEASE_KEY.asc | awk -F: '$1 == "fpr" {print $10; exit}'
```

The line it prints must equal the fingerprint above. Compare it with the
fingerprint in `SECURITY.md` and with one that reached you some other way
(not this repository): someone who can change the repository could change
both the key and this page.

## 2. Download every file of the release

Download all assets of the release into a new, empty folder, for example
`dl/`. With the GitHub CLI:

```sh
gh release download <tag> -R MindLink-ApS/BitSov-bitsov -D dl
```

Or open the release page in a browser and save every file into `dl/`. You
need all of them: the check refuses a folder with only your own platform's
binary.

## 3. Check the signature and every checksum

```sh
bash scripts/verify-release.sh dl RELEASE_KEY.asc
```

It checks that `SHA256SUMS.asc` is a good signature by the key above (it
reads the fingerprint itself, so a different key is refused), that
`SHA256SUMS` names exactly the files a release has, and that every file's
hash matches. It works offline and never imports into your own keyring.

On success the last line is `verify-release: sealed <path>`. That folder holds
checked copies of every file. Use the `SHA256SUMS` in that folder for step 5,
and install from that folder if you install. Remove it when you are done:

```sh
bash scripts/verify-release.sh --cleanup <path>
```

Any other ending means stop: do not use the files.

## 4. Check the tag

The download check does not cover the source. Check that the tag you checked
out is signed by the same key, in a throwaway GnuPG home:

```sh
(
  export GNUPGHOME="$(mktemp -d)"
  gpg --quiet --import RELEASE_KEY.asc
  git verify-tag --raw <tag> 2>&1 | grep VALIDSIG
  rm -rf "$GNUPGHOME"
)
```

The `VALIDSIG` line must end with
`B299274C200301714DC6F51A7C2D6F8AC842EF6E`. Then check that your checkout is
that tag and nothing else:

```sh
git describe --exact-match --tags HEAD
git status --porcelain
```

The first prints `<tag>`; the second prints nothing.

## 5. Rebuild and compare

The release binaries are built by `scripts/release-build.sh`. The tag pins
everything that script needs:

| File in the tag | Pins |
|---|---|
| `scripts/release-toolchain` | the exact Rust version |
| `scripts/release-macos-toolchain.sh` | Xcode version and build, macOS SDK, Apple clang (macOS targets only) |
| `Cargo.lock` | every dependency version and checksum |

Install the pinned Rust version and your target:

```sh
rustup toolchain install "$(cat scripts/release-toolchain)" --profile minimal
rustup target add --toolchain "$(cat scripts/release-toolchain)" <target-triple>
```

Pick the target for the binary you want to check:

| Target triple | Release file | Where you can rebuild it |
|---|---|---|
| `aarch64-apple-darwin` | `bitsov-darwin-aarch64` | a Mac with the pinned Xcode selected |
| `x86_64-apple-darwin` | `bitsov-darwin-x86_64` | a Mac with the pinned Xcode selected |
| `aarch64-unknown-linux-gnu` | `bitsov-linux-aarch64` | Linux with `aarch64-linux-gnu-gcc` |
| `x86_64-unknown-linux-gnu` | `bitsov-linux-x86_64` | Linux x86_64 |
| `x86_64-pc-windows-msvc` | `bitsov-windows-x86_64` | Windows with matching MSVC tools |

For a macOS target, check your Xcode before the long build. This stops at
once and names what differs:

```sh
bash scripts/release-build.sh --check-toolchain <target-triple>
```

Then rebuild and compare with the checked `SHA256SUMS` from step 3:

```sh
bash scripts/rebuild-compare.sh <sealed-path>/SHA256SUMS <target-triple>
```

It refuses a checkout with local changes, builds with the release recipe and
prints both hashes. The last line is `rebuild-compare: MATCH` when your
binary is byte for byte the one we published.

If you built the binary some other way, compare it without rebuilding:

```sh
bash scripts/rebuild-compare.sh --built <your-binary> <sealed-path>/SHA256SUMS <target-triple>
```

## If the hashes differ

A mismatch is not proof of tampering, but it is not a pass either. The usual
causes are a different compiler, SDK or linker version, a local Cargo config
(`~/.cargo/config.toml`), or environment variables such as `RUSTFLAGS`
(the recipe clears the common ones). The Linux and Windows builds depend on the
host's C toolchain and system libraries, which the tag does not pin, so a
Linux or Windows mismatch on a different distribution is expected more often
than a macOS one. `docs/ops/RELEASE_POLICY.md` ("Reproducibility inputs") lists
what the recipe fixes and what it does not.

Please report a mismatch, with the two hashes, `rustc -vV` and your OS and
compiler versions, as described in `SECURITY.md`.
