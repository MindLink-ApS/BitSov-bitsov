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

You use two checkouts of the repository:

- `bitsov-tools`, the main branch. The checking scripts come from here, so
  they work for releases older than the scripts themselves.
- `bitsov-src`, the release tag. This is the source you check and rebuild.
  Its own build recipe and pins are used, never the main branch's.

Throughout, `<tag>` is the release you are checking, for example
`v0.3.0-rc26`, and `<target-triple>` is the platform (step 6).

## What you need

- `git`, `gpg` (GnuPG 2.2 or newer), and `sha256sum` (Linux) or `shasum`
  (macOS).
- `curl`, or a browser, to download.
- For check 3: `rustup`, and for a macOS binary the pinned Xcode (step 6).

## 1. Get the checking scripts and the release key

```sh
git clone https://github.com/MindLink-ApS/BitSov-bitsov.git bitsov-tools
cd bitsov-tools
```

The release key is `RELEASE_KEY.asc` in this checkout. Its primary
fingerprint must be:

```
B299274C200301714DC6F51A7C2D6F8AC842EF6E
```

Check it without touching your own keyring:

```sh
gpg --show-keys --with-colons RELEASE_KEY.asc | awk -F: '$1 == "fpr" {print $10; exit}'
```

The line it prints must equal the fingerprint above. Someone who can change
the repository could change both the key and this page, so also compare the
fingerprint with one that reached you outside this repository:

- `SECURITY.md` in this repository (same source, so it only catches mistakes);
- **second channel: not published yet.** The project will publish the
  fingerprint outside GitHub and link it here. Until then, ask a maintainer for
  it over a channel you already trust.

## 2. Get the release source

Next to `bitsov-tools`, not inside it:

```sh
cd ..
git clone --branch <tag> https://github.com/MindLink-ApS/BitSov-bitsov.git bitsov-src
cd bitsov-tools
```

## 3. Download every file of the release

Download all files of the release into a new, empty folder `dl/` inside
`bitsov-tools`. Each file has a fixed public address, so `curl` needs no
account:

```sh
mkdir dl
base=https://github.com/MindLink-ApS/BitSov-bitsov/releases/download/<tag>
for a in bitsov-darwin-aarch64 bitsov-darwin-x86_64 bitsov-linux-aarch64 bitsov-linux-x86_64 bitsov-windows-x86_64; do
  for f in "$a" "$a.sha256" "$a.sbom.spdx.json"; do curl -fsSL -o "dl/$f" "$base/$f"; done
done
for f in bitsov-darwin-aarch64.toolchain.txt bitsov-darwin-x86_64.toolchain.txt SHA256SUMS SHA256SUMS.asc; do
  curl -fsSL -o "dl/$f" "$base/$f"
done
```

Or open the release page in a browser and save every file into `dl/`. You
need all of them: the check refuses a folder with only your own platform's
binary. A release still marked as a draft is not public, and these addresses
do not work for it; you cannot check it until it is published.

## 4. Check the signature and every checksum

```sh
bash scripts/verify-release.sh dl RELEASE_KEY.asc
```

It checks that `SHA256SUMS.asc` is a good signature by the key above (it
reads the fingerprint itself, so a different key is refused), that
`SHA256SUMS` names exactly the files a release has, and that every file's
hash matches. It works offline and never imports into your own keyring.

On success the last line is `verify-release: sealed <path>`. That folder holds
checked copies of every file. Use the `SHA256SUMS` in that folder for step 6,
and install from that folder if you install. Remove it when you are done:

```sh
bash scripts/verify-release.sh --cleanup <path>
```

Any other ending means stop: do not use the files.

## 5. Check the tag

The download check does not cover the source. Check that the tag you cloned
is signed by the same key, in a throwaway GnuPG home:

```sh
(
  export GNUPGHOME="$(mktemp -d)"
  gpg --quiet --import RELEASE_KEY.asc
  git -C ../bitsov-src verify-tag --raw <tag> 2>&1 | grep VALIDSIG
  rm -rf "$GNUPGHOME"
)
```

The `VALIDSIG` line must end with
`B299274C200301714DC6F51A7C2D6F8AC842EF6E`.

## 6. Rebuild and compare

The release binaries are built by the tag's `scripts/release-build.sh`. The
tag pins everything that script needs:

| File in the tag | Pins |
|---|---|
| `scripts/release-toolchain` | the exact Rust version |
| `scripts/release-macos-toolchain.sh` | Xcode version and build, macOS SDK, Apple clang (macOS targets only) |
| `Cargo.lock` | every dependency version and checksum |

Pick the target for the binary you want to check:

| Target triple | Release file | Where you can rebuild it |
|---|---|---|
| `aarch64-apple-darwin` | `bitsov-darwin-aarch64` | a Mac with the pinned Xcode selected |
| `x86_64-apple-darwin` | `bitsov-darwin-x86_64` | a Mac with the pinned Xcode selected |
| `aarch64-unknown-linux-gnu` | `bitsov-linux-aarch64` | Linux with `aarch64-linux-gnu-gcc` |
| `x86_64-unknown-linux-gnu` | `bitsov-linux-x86_64` | Linux x86_64 |
| `x86_64-pc-windows-msvc` | `bitsov-windows-x86_64` | Windows with matching MSVC tools |

Install the tag's Rust version and your target:

```sh
rustup toolchain install "$(cat ../bitsov-src/scripts/release-toolchain)" --profile minimal
rustup target add --toolchain "$(cat ../bitsov-src/scripts/release-toolchain)" <target-triple>
```

For a macOS target, check your Xcode before the long build. This stops at
once and names what differs:

```sh
(cd ../bitsov-src && bash scripts/release-build.sh --check-toolchain <target-triple>)
```

Then rebuild and compare with the checked `SHA256SUMS` from step 4:

```sh
bash scripts/rebuild-compare.sh --source ../bitsov-src <sealed-path>/SHA256SUMS <target-triple>
```

It refuses a source checkout with local changes, one whose HEAD is not a
release tag, and one that already holds a built binary. It builds with the
tag's recipe and prints the tag, the commit and both hashes. The last line is
`rebuild-compare: MATCH` when your binary is byte for byte the one we
published. A second run needs a fresh `bitsov-src` (or remove its `target/`
folder first).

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
