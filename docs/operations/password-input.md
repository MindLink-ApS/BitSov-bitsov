# Passing a seed password from a launcher

`konsensus init --password-fd <n>` encrypts the new recovery phrase without
putting the password in argv, environment variables, or a plaintext file.
`konsensus start --password-fd <n>` unlocks that encrypted seed.
`konsensus sign-challenge --password-fd <n>` uses the same descriptor to
decrypt `mnemonic.enc` before signing a live `/api/v1/auth/challenge` string.
`--password-file` follows the same rules as `start` (the file
must be a regular chmod-600 file). With none of those flags, an `.enc`
mnemonic prompts on the terminal and the password is not echoed.
`docs/ops/owner-token.sh` forwards `KONSENSUS_PASSWORD_FD`,
`KONSENSUS_PASSWORD_FILE`, or `KONSENSUS_PASSWORD` (set only one).
Descriptor `0` selects stdin; other inherited descriptors are supported on
Unix (including macOS). On other platforms only `0` is supported.

For a Keychain-backed Mac launcher:

1. Retrieve the password into protected memory in the launcher.
2. Spawn `konsensus init --dir <dir> --non-interactive --tier full --password-fd 0`
   with piped stdin. On later launches, spawn
   `konsensus start --config <dir>/konsensus.toml --password-fd 0`.
3. Write the UTF-8 password to the child's stdin, then **close the write end**.
   Do this for each invocation; the node reads to EOF once and never retries or
   caches the password. Do not also put it in arguments, environment, or logs.
4. Erase the launcher's password buffer after writing it.

A dedicated inherited pipe is also supported: arrange for its read end to be
open as descriptor 3 in the child (clear close-on-exec), then use
`--password-fd 3`. Close unused pipe ends, especially all copies of the write
end, so the child receives EOF. The node borrows the supplied descriptor,
advances it to EOF, and closes its own duplicate; it does not close the original.

Piped stdin and inherited pipes can unlock the seed on both Linux and macOS.
The unattended device-approval setting below additionally checks their owner and
mode. Ordinary unnamed pipes normally have mode `0600` on Linux and qualify;
on macOS they normally have mode `0660` and keep unattended approvals off. An
owner-only FIFO or a connected Unix stream socket with the same-user peer also
qualifies on both platforms.

The input is a nonempty UTF-8 password, at most **4096 bytes**, including any
line ending. Trailing CR and LF bytes are removed; spaces and interior newlines
are preserved. Empty, invalid UTF-8, oversized, unreadable, and closed-descriptor
inputs fail without a prompt or a fallback to plaintext initialization. An open
pipe whose writer has not closed will wait for EOF. When creating an encrypted
mnemonic (`init` or first-run bootstrap), whitespace-only passwords are also
rejected. Existing encrypted files retain their original password semantics.
Use `--non-interactive` for unattended init so its backup ceremony does not also
consume stdin.

`start` rejects combinations of `--password-fd`, `--password`, and
`--password-file`. `init --password-fd` implies encryption and conflicts with
`--encrypt` (including its interactive form); omit `--encrypt` entirely.
**Breaking change (H2): argv secrets are deprecated and refused by default.**
Every `--password <secret>` option, `init/restore --encrypt <password>`,
`restore/approve-replacement --mnemonic <words>`, and nonempty
`node-id/sign-challenge --passphrase <secret>` prints a warning to stderr and
requires explicit `--insecure-argv`. The flag may appear before or after the
subcommand. Even with this opt-in, the warning remains: other local users may
read argv through `ps` or `/proc/<pid>/cmdline`, and shell history may retain it.
The warning never includes the supplied secret. Refusal occurs before command I/O.

For a nonempty BIP-39 passphrase, use `--passphrase-fd N` on `node-id` or
`sign-challenge`. It uses the same UTF-8/EOF/4096-byte contract as password fds,
including trailing CR/LF removal; use separate descriptors when supplying both
secrets. Omitting the passphrase means the empty BIP-39 passphrase and derives a
different identity. Password fds/files decrypt the seed; they do not replace the
BIP-39 passphrase.

Migrate automation to `--password-fd N` (preferred) or `--password-file PATH`
where supported; otherwise omit the secret option and use the interactive prompt.
`whitelist backup/restore` accept both fd and file inputs. `seed encrypt` already
uses a terminal prompt and accepts no argv password. SCB restore remains disabled.
For `restore`, omit `--mnemonic` and enter the phrase at the prompt; omit the
value after `--encrypt` to prompt for its password. `--mnemonic PATH` on
`node-id` and `sign-challenge` is a filename, not a phrase, and needs no opt-in.

`docs/ops/owner-token.sh` prefers `KONSENSUS_PASSWORD_FD`, also supports
`KONSENSUS_PASSWORD_FILE`, and prompts when neither is set. Its legacy
`KONSENSUS_PASSWORD` shell variable is sent through stdin with `--password-fd 0`,
never argv. Avoid exporting that variable; prefer a launcher-owned pipe.

`init --encrypt` and `restore --encrypt` require a password with at least one
non-whitespace character; a blank prompt answer is an error, never a request for
plaintext. `init --non-interactive --encrypt` without a value is also an error;
use `--password-fd` for unattended encrypted initialization. Omit encryption
options to deliberately create a plaintext mnemonic. `seed encrypt` keeps its
minimum of ten characters and also rejects whitespace-only passwords. Invalid
encryption passwords leave existing files untouched and create no new files.
Passwords containing non-whitespace characters keep their spaces; only trailing
CR/LF input terminators are removed from prompt and descriptor input.

The node reads into a bounded zeroizing buffer, never prints the supplied bytes,
and zeroizes the owned password after encryption or startup's last password use,
including on ordinary errors and cancellation. OS pipe buffers and the sender's
memory remain the sender/OS's responsibility; abrupt process termination cannot
run Rust destructors.

Descriptor input alone is **non-interactive**: Touch ID device approvals remain
off with `seed_password_not_typed`, just as with `--password-file`. The explicit
local-owner exception and the owner's unattended setting are described below. The
node does not implement Keychain access.

For an initialized local node with a first-run or console-enrolled owner device,
start with `--password-fd 0 --local-owner-device` to enable device-signed,
recipient-bound spend envelopes. This flag is required on every start; it is
not a config setting. It requires `--password-fd` or `--remote-unlock` and conflicts with
`--password`, `--password-file`, and `--owner-control`.

The seed must be encrypted with no sibling `mnemonic.txt`. At startup the node
derives owner authority from the seed and password, then drops the password.
Only local-owner mode retains the owner signing key in zeroizing memory for
[device delegation](../security/device-keys.md#delegating-another-owner-device). No owner public key is trusted from disk.
Console-enrolled device records work unchanged; their owner signatures are
verified on every intent. A restart without the flag disables descriptor-based
device approval again (`seed_password_not_typed`) and honours no spend grants.

This mode opens no control socket. Later enrollment requires an existing owner
device signature over the pending delegation tuple. Console grants, elevation,
front-door, identity replacement, pairing-window control and first-contact
approval retain their console-only rules. Only live `device:` grants with
`recipients_only` budgets supply spend scope and spending authority; `cli`
grants on disk remain inactive. Caps and dispatch deadlines still apply.
On a positively empty directory, `--password-fd` retains the password in
zeroizing memory for encrypted bootstrap. Adding `--local-owner-device` enables
first-run owner enrollment: create a pending identity, record the phrase once,
and finalize with three backup words and the device's P-256 possession proof.
The password is never an HTTP field. Empty or whitespace-only passwords are
rejected before serving.
Without the enrollment flag, encrypted two-phase creation is available without
a device. Legacy HTTP create/restore also write `identity/mnemonic.enc` whenever
a startup password is supplied (including flag/file passwords, which still
confer no local owner authority). With no password they retain plaintext behavior.
After finalize the process exits; the launcher restarts explicitly with the same
password and flag. Device delegation remains separate work.
See [the ceremony and crash rules](../security/pairing.md#two-phase-local-bootstrap).

The launcher must protect its Keychain password: anyone with that password and
the seed can derive the owner signing key. Release of the Mac launcher requires
Developer ID signing and hardened runtime; an unsigned build must label the
badge **local owner (unsigned app)**. The node cannot attest that a registered
P-256 key lives in Secure Enclave hardware.

Persisted spend grants remain trusted state: the `device:` provenance prefix
and budget fields are not signed grants. A writer of `pairing/clients.json` can
forge those fields. Owner signatures protect device registration records, not
the grant ledger; this mode retains that existing account-layer limitation.

## Unattended box: device approvals from a stored password

A box that restarts with nobody at its keyboard has its password in a file or a
launcher. By default device approvals stay off there, and the terminal is the
only owner authority. The owner can choose otherwise, once per box:

```toml
[pairing]
unattended_device_approvals = true
```

**The owner devices are the approval root, not the password.** With this setting
on, the owner devices enrolled on the box (each a Secure Enclave or Keystore key
that needs the owner's biometric for every signature) approve spending from
another paired app (owner approval v1), relation envelopes and weekly budgets.
The node keeps only the public half of the owner key; the password is never
the approval itself.

What the password can still do is enroll a *new* owner device at the console.
So on these starts **every owner device added or removed after setup pauses all
device approvals for 3 days** (`approval_key_cooldown`, HTTP 409, with the end
time). A device enrolled by someone holding the password cannot approve before
the owner can see it in the device list, and the owner's own devices stop
approving too, which the owner notices. The key enrolled together with a new
identity at setup (`local_first_run` or `remote_first_run`) is the starting
point, not a change. A pairing store from before this rule holds keys whose
history is unknown, so the first start after the upgrade begins a cooldown.
The owner can end that one, and only that one, at the box:

```sh
konsensus device confirm-owners --config /path/to/konsensus.toml
```

It lists every owner device key on the box (id, name, pairing, provenance,
enrollment time). Typing `confirm` records exactly that list as reviewed and
ends the upgrade pause; the confirmation is bound to the list shown, so a key
added in between makes it fail. A pause caused by an owner device added or
removed is refused and runs out on its own. The command needs `--owner-control`
and writes the audit event `pair.owner_devices_confirmed` with the key ids.
`GET /api/v1/pair/device-keys` reports `owner_device_root` and
`owner_key_cooldown_until`. The console (`konsensus grant`) keeps working
during a cooldown.

**How the pause is kept.** The 3 days are the node's own running time, never
the wall clock: the node writes down what is left (at least every 10 minutes
while a pause runs) and counts it down with the monotonic clock, so moving the
system clock forward or back neither ends nor shortens a pause, and time the
node is stopped does not count. The record of the owner devices and the pause
carries a seal keyed from the owner key, which the node derives at each start
that unlocks device approvals. If the record on disk lacks this node's seal or
the seal does not match (the pause edited out, the key list rewritten, a key
relabelled as the setup key), the start pauses device approvals in full again,
and `confirm-owners` cannot end that pause. Deleting the record altogether
reads as a store from before this rule: the upgrade pause, which only the
console can end after listing every owner device. Setup seals the record it
writes with the same key, so the first start after setup finds its own seal and
does not pause. A start without device approvals cannot seal; if it changes the owner devices, the next start with
them pauses in full.

**The trade that remains.** Whoever gets the disk and the password file can
still enroll a device and approve after the pause, can recompute the seals,
and can open the wallet itself; any program running as the node's OS user acts
as the node. The seals stop edits by anyone without the password. Keep the
file owner-only and out of backups, and do not use this setting on a machine
someone else runs for you.

**Default.** `konsensus init` writes `unattended_device_approvals = true` into a
fresh config (not for `tier = "cloud"`), so on a new box the owner devices are
the approval root from the start, with the pause above as their check. A
config without the line, which is every config written before this change,
keeps it off; set it explicitly to `false` to turn it off on a fresh box.

What it needs, on every start:

| Condition | If it does not hold |
|---|---|
| The seed is encrypted, with no `mnemonic.txt` beside it | Off, `seed_not_encrypted` |
| `--password-file`: a regular file you own, with no group or other permissions (`chmod 600`), not a symlink | `start` refuses to run |
| `--password-fd`: an owner-only regular file or FIFO (including an unnamed pipe with owner-only mode), or a connected AF_UNIX stream socket whose peer UID equals the node's `getuid()` (Linux and macOS) | Off, `seed_password_not_typed` |
| The password opens the seed | `start` refuses to run |
| The machine is not declared as run for someone else (`tier = "cloud"`, `[identity] hosted = true`) | Off, `seed_password_not_typed` |

`--password` on the command line never qualifies, because other OS users can read
a process's arguments. Use a file or a descriptor. A platform without Unix file
modes also stays off, because the node cannot check who can read the file. Regular
files and FIFOs must belong to the node's OS user and have no group or other
permissions (`mode & 077 == 0`). Sockets use peer credentials instead of mode bits:
`SO_PEERCRED` on Linux and `getpeereid` on macOS. Internet sockets (AF_INET and
AF_INET6), listening sockets, datagram sockets, sockets without a connected peer,
and sockets on other platforms do not qualify. The file/FIFO check reads the
owner and mode bits; it does not read access-control lists
that grant more than those bits show (for example `chmod +a` on macOS), so do not
add any to this file. `chmod 600` alone does not remove existing macOS ACL entries;
remove them separately before use. Refusals keep the reason code
`seed_password_not_typed`, so existing apps show what they already show. The
startup log says which rule applied:

- `mode="owner_setting"` with the trade above: on, by this setting.
- `mode="typed_password"` or `mode="local_owner"`: on, and this setting played no
  part.
- `device approvals (Touch ID) are OFF`, plus `is set but does not apply: <why>` when
  the setting is on but refused.

The `owner_setting` notice is also written directly to stdout, including when
`RUST_LOG=error` or `RUST_LOG=off` suppresses the startup log.

What it does not change:

- It loads the owner key's **public half** only. The signing key is derived at
  start and dropped; it is kept only with `--local-owner-device`, which this setting
  does not imply and cannot reach. No key or password is written anywhere new.
- What a device approval can authorize, every spending limit, and the budget and
  rate checks stay as they are. A device still needs an owner-signed registration.
- Starts with a typed password, `--local-owner-device` or `--remote-unlock` have
  no key-change cooldown; it applies only where this setting turned approvals on.
- `konsensus device approve` still prompts for the typed password; it never reads the
  file. `--owner-control`, `--local-owner-device`, `--remote-unlock` and `--home` remain
  flags, and remote unlock without `--local-owner-device` stays off.

**If you run a box for another person, do not set this.** A password file on a
machine you operate means you hold what decrypts their seed. Declare such a machine
(`[identity] hosted = true`) so the node refuses this setting and reports
`hosted_custody`. The node cannot detect an undeclared one: this limit depends on
the declaration, and the [charter](../../CHARTER.md) forbids the product either way.
`[node] hosted_by` is only a display label, including for an owner-operated box;
it does not declare custody or change whether this setting applies.

## Remote unlock after reboot

For an initialized home node with an encrypted seed, start with
`--remote-unlock --local-owner-device`. The node waits for an already paired,
owner-approved device over the box-static Noise tunnel. It accepts no password
flag, file, descriptor, or owner console in this mode. The password is held in
zeroizing memory only, never logged, returned, or written to disk, and handed to
the normal startup path after device possession, seed decryption, owner approval,
and the saved node identity all verify. A failed unlock leaves the node locked.
Do not provide a systemd credential containing the seed password.

`--remote-unlock` alone unlocks receiving but keeps device spend approvals off
(`seed_password_not_typed`). Add `--local-owner-device` on each start to enable
existing owner-approved device intents. Neither switch is a configuration key.
The mode rejects plaintext seeds and uninitialized data directories; remote
first-run bootstrap is not part of this release. See [home-node.md](home-node.md)
for migration, listener behavior, and the Lightning risk while locked.

Remote unlock uses zeroizing buffers for tunnel decryption, the collected request,
JSON password decoding and the password handoff, including errors and cancellation.
This does not guarantee erasure of library-owned HTTP read buffers, kernel socket
buffers, compiler temporaries, or memory after abrupt process termination. The
in-process loopback bridge is part of the trusted local process/OS boundary.
