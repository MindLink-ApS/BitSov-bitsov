# Home node: unlock after a restart

For a first developer node on signet without remote unlock, start with the
[signet quickstart](../QUICKSTART-SIGNET.md) instead.

Run one process, data directory, identity and password per person. Use one
command throughout setup and later reboots:

```sh
konsensus start --config /path/to/konsensus.toml --home
```

`--home` combines `--remote-unlock` and `--local-owner-device`. The existing
flags remain supported on initialized boxes and may also be supplied alongside
`--home`. Empty-box remote first run now requires `--home`, because SAS
finalization needs the LAN box approval surface.
It conflicts with `--owner-control`, `--password`, `--password-fd` and
`--password-file`. It never opens the owner-control console or grants console
spend authority. After unlock it retains the owner key in memory for existing
owner-device spend envelopes and delegation.

```text
SETUP --remote first-run commit--> exit 75 --service restart--> LOCKED
LOCKED --owner-device unlock--> UNLOCKED (same process)
UNLOCKED --power cut / restart--> LOCKED
```

On a **positively empty box**, install the service before enrollment and follow
[remote first run](#remote-first-run-on-an-empty-box). Setup commits the encrypted
seed and first owner device, then exits 75; the service restarts the same command
into locked mode. No API call starts live services during setup.

On an **already initialized box**, [enroll an owner device](#enroll-your-first-owner-device)
first. On a U1-capable unlocked start, the node writes `identity/identity.json`
and advertises its identity-signed box transport public key to paired clients.
Connect a supporting client to that unlocked node so it pins the signed key
before enabling the service. Never learn a new pin from a locked node. Keep
`pairing/box-transport.key` (0600) and public identity metadata across restarts.
Plaintext seeds and missing/stale public identity metadata are refused; repair
metadata by starting normally with the correct encrypted seed first.

Configure `[api].listen_addr` on loopback and `[remote_access].listen_addr` for
the Noise listener. `advertised_endpoint` is optional: the node discovers local
addresses automatically (see [endpoint discovery](#endpoint-discovery)). To reach
it off the LAN, see [reachability](reachability.md). The separate home page is
LAN-only at `http://bitsov.local:8080` (with mDNS enabled), or the box IP and port.
There is no password file, systemd password credential, or password in
argv/environment. On reboot the box waits for a device to unlock it.

While locked, the only routes are `GET /livez`, `GET /api/v1/node/lock`,
`POST /api/v1/node/unlock/challenge` and `POST /api/v1/node/unlock`. The first two
are public on the loopback API. The unlock routes require an existing paired
client authenticated by the Noise tunnel, even on loopback. The tunnel uses the
box static and cannot create pairings. There is no `/api/v1/health`, `/auth/local`,
pairing API, WebSocket, peer TCP listener (normally 9736), Lightning, chain source,
or gossip.

Run monitors as the node's OS user and poll the owner-only control socket:

```sh
konsensus lock-status --config /path/to/konsensus.toml
# For the system service:
sudo -u bitsov konsensus lock-status --config /var/lib/bitsov/konsensus.toml
```

The command prints JSON with `state`, `node_id`, `fingerprint`, `locked_since`,
process-wide `attempts_left` and `hosted_by` (null when unset). While locked, it
returns the same JSON as the HTTP route. After unlock, `state` is `unlocked` and
`locked_since` and `attempts_left` are null. The socket is `<data-dir>/control.sock`
(mode `0600`, parent directory `0700`) on Unix. `--home` and `--remote-unlock`
provide it in status-only mode while locked and after unlock; `--owner-control`
also supports the command on an unlocked node. Status-only mode cannot approve,
list pairings, open pairing windows, or grant console authority. Retry a failed
poll during the locked-to-unlocked startup transition; a connection failure is
not evidence that the node is unlocked. It is not available during first-run SETUP.

`GET /api/v1/node/lock` is **deprecated for monitoring**. Its current access rules
and JSON fields remain unchanged in this step; it will be restricted in a later
step. Move local monitors to `konsensus lock-status` now. The live HTTP router
still does not expose this locked-only route.

Unlock uses a fresh 32-byte hex challenge, valid for 120 seconds and consumed on
its first use. The P-256 signature binds the fingerprint, client, pairing epoch,
device key, challenge and pinned box static. Device possession is checked before
password decryption. The password-derived owner approval is then verified again
against the durable device record, and the seed must match the saved identity.
A forged `clients.json` device record cannot unlock the node. Success returns
204, closes the locked listeners within 250 ms, and continues normal startup in
the same process. Clients reconnect to the normal seed-static tunnel after start.
Wrong unlocks are limited to five per key in a sliding 15-minute window and 20
per process run; exhaustion returns 429 (the process cap requires a restart).
`--home` includes local owner-device authority for existing owner-approved spend
intents. With `--remote-unlock` alone those intents remain off with
`seed_password_not_typed`.

## Install the system service

The [bitsov.service system unit](bitsov.service) runs as a dedicated `bitsov`
user, starts at boot, and restarts after failures and setup exit 75. The older
[konsensus.service user unit](konsensus.service) remains available for existing
installations. Run only one service against a data directory.

On a Linux system with systemd, from the repository root, verify the release
directory and install the Linux binary at `/usr/bin/konsensus`. The install
runs only when the verifier exits 0. The verifier checks the detached
signature's primary-key fingerprint and every hash in `SHA256SUMS`. It copies
`SHA256SUMS`, `SHA256SUMS.asc`, and each of the seventeen payloads into a
private mode-0700 seal directory and hashes those copies. Copying the manifest
does not seal the payloads. Install from the seal path the script prints.
Mode 0700 stops a different user from writing the seal. It does not stop a
process running as the same user. The script does not install and does not
download the key or the binaries. `RELEASE_KEY.asc` is the reviewed copy, not
a file fetched from `main`.

```sh
out=$(bash scripts/verify-release.sh /path/to/download RELEASE_KEY.asc) &&
  printf '%s\n' "$out" &&
  seal=$(printf '%s\n' "$out" | sed -n 's/^verify-release: sealed //p') &&
  test -n "$seal" &&
  test -f "$seal/bitsov-linux-x86_64" &&
  test ! -L "$seal/bitsov-linux-x86_64" &&
  sudo install -m 0755 "$seal/bitsov-linux-x86_64" /usr/bin/konsensus &&
  bash scripts/verify-release.sh --cleanup "$seal"
```

On `aarch64`, install `bitsov-linux-aarch64` from that same seal in place of
`bitsov-linux-x86_64`.

Then create the account and data directory:

```sh
sudo useradd --system --user-group --home-dir /var/lib/bitsov --shell /usr/sbin/nologin bitsov
sudo install -d -o bitsov -g bitsov -m 0700 /var/lib/bitsov
```

Prepare `/var/lib/bitsov/konsensus.toml` with ownership `bitsov:bitsov` and mode
0600. Use the node configuration for your chain and Lightning provider, a
loopback API, and a reachable Noise listener with an explicit advertised
endpoint. Keep all writable paths (seed, SQLite database, LDK state, backups,
and logs) under `/var/lib/bitsov`; the unit makes the rest of the filesystem
read-only and hides home directories. Provider credential files must be readable
by `bitsov`. Adjust binary and data paths in the unit if your layout differs.
The config itself must be writable by `bitsov` for first-run finalization.

For a **new box**, point `identity.mnemonic_file` at the not-yet-created
`/var/lib/bitsov/identity/mnemonic.enc`. Do not run `konsensus init`: remote first
run creates the identity and enrolls the first device. Apart from the config
and pairing material, leave the data directory empty. Issue the ticket as the
service user, on a trusted terminal (never in `ExecStartPre` or the journal):

```sh
sudo -u bitsov /usr/bin/konsensus pair-ticket --config /var/lib/bitsov/konsensus.toml --qr
```

For a **retained box**, finish the enrollment and key-pinning steps above first;
preserve the existing identity, pairing records and channel state. Stop its old
process before enabling this unit, and ensure `bitsov` owns the data directory
and can access every configured path. Do not reinitialize or wipe retained data.

Install and enable the system unit (no `--user`):

```sh
sudo install -m 0644 docs/operations/bitsov.service /etc/systemd/system/bitsov.service
sudo systemd-analyze verify /etc/systemd/system/bitsov.service
sudo systemctl daemon-reload
sudo systemctl enable --now bitsov.service
sudo systemctl status bitsov.service
sudo journalctl -u bitsov.service -n 50 --no-pager
```

An empty box is now in SETUP; use a client supporting remote first run to finish
the ceremony below. An initialized box waits in LOCKED. After setup, systemd
restarts it automatically, and the device unlocks it into UNLOCKED without a
second process restart. No mode change is needed between these states.

The unit uses `Restart=on-failure`, `RestartForceExitStatus=75`, a 10-second
restart delay, and at most five starts per 300 seconds. A repeated configuration
failure therefore stops retrying rather than looping indefinitely. Inspect the
journal and fix the reported cause, then run
`sudo systemctl reset-failed bitsov.service` and
`sudo systemctl start bitsov.service`. An explicit
`systemctl stop` keeps it stopped. See the upstream
[systemd service documentation](https://github.com/systemd/systemd/blob/main/man/systemd.service.xml)
for restart semantics. `NoNewPrivileges`, `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/bitsov`, and `PrivateTmp` confine the service's writes;
none supplies or stores the seed password.

Stop the node only with `systemctl stop` (SIGTERM) or Ctrl-C (SIGINT), never
`kill -9` or a power cut, and keep `TimeoutStopSec` at 30 seconds or more (the
units use 45). Put a home box on a UPS. A hard kill right after a payment can
force-close a channel; see [stop the node cleanly](clean-stop.md).

## Enroll your first owner device

For an already initialized box with an encrypted seed, use **option A: console
approval during an unlocked start**. A ticket pairs a client; it does not approve
its owner key. A locked node needs an already approved key, so first enrollment
must happen before enabling remote unlock.

While unlocked, the Noise tunnel exposes enrollment requests, status polling,
cancellation, and read-only key listing. A tunnel-only paired client can request
its key and wait for console approval. The HTTP API stays bound to loopback;
no SSH port forward is needed for those operations. An already enrolled owner
device can also issue a short-lived ticket and approve a new device with a
claim-bound SAS delegation over its own tunnel; see option D below. A paired
token alone cannot issue tickets or approve a key.

Pending registrations are capped at eight node-wide across local and tunnel
requests (HTTP 429 at capacity), with the existing 30-second per-client floor,
one in flight per client, 15-minute expiry, and four live keys per client.
Replacing your own pending request after the floor uses the same slot;
cancellation, approval, or expiry frees a slot.
1. Stop the node service. Use the same config, data directory and OS account for
   every step. Configure the Noise endpoint your device can reach; see the
   [`[remote_access]` Tailscale example](reachability.md#settings). Keep the HTTP
   API on loopback.
2. Start unlocked at the box's terminal (an SSH terminal on the box is fine):

   ```sh
   konsensus start --config /path/to/konsensus.toml --owner-control
   ```

   Type the seed password when prompted. For this console-approval mode,
   `--password-fd` does **not** enable device authority: descriptor-based
   authority requires `--local-owner-device`, which conflicts with
   `--owner-control`. Do not put the password in argv, environment variables or
   a persistent file. Do not combine this start with `--remote-unlock` or
   `--local-owner-device`.
3. In another terminal on the box, issue a private enrollment ticket:

   ```sh
   konsensus pair-ticket --config /path/to/konsensus.toml --qr --ttl 24h
   ```

   Open/scan it on the device and complete pairing. The device must verify and
   save the identity-signed box transport key while the node is unlocked.
4. On the paired device, request owner-key enrollment (for example, **Set up
   Touch ID approvals** in a supporting app). The device creates its P-256 key,
   proves possession, and sends `POST /api/v1/pair/device-key` with its paired
   token over the unlocked Noise tunnel (or to the owner-local API). It receives
   a pending `op_id` and fingerprint. Poll `GET /api/v1/pair/device-key/{op_id}`
   until registered; `DELETE` on that path cancels the request, and
   `GET /api/v1/pair/device-keys` lists this client's registered keys.
   At the box, run:

   ```sh
   konsensus device approve --op <id> --config /path/to/konsensus.toml
   ```

   Compare the fingerprint printed by the command with the device's screen
   before proceeding. Enter the short code from the node's terminal (or the
   owner-only `pairing/owner-approval-<id>` file on a headless start), then type
   the seed password at the approval prompt. Wait until the device reports the
   key as registered. See [device keys](../security/device-keys.md) for details.
5. Stop the foreground node, then restart with:

   ```sh
   konsensus start --config /path/to/konsensus.toml --home
   ```

   Or start the [system unit](bitsov.service) configured with `--home`.
   The node now waits locked. A supporting device connects using its saved box
   pin, requests an unlock challenge, and submits its approved key's signature
   plus the seed password over Noise. Success returns 204; reconnect after normal
   startup. Password entry/storage and biometric prompts depend on the client;
   enrollment alone does not store the seed password on the device.

### Add further devices by delegation

Use **option D** while the node is unlocked after `--home` (or
`--remote-unlock --local-owner-device`). With client support, the already enrolled
owner device can add a phone over its existing Noise session, without an SSH
forward, console approval, or node restart:

1. The owner device requests `GET /api/v1/pair/ticket?approver_key_id=<key>` and
   signs the returned `bitsov-ticket-v1` message with its enrolled P-256 key.
   It posts `{approver_key_id, nonce, signature}` to `POST /api/v1/pair/ticket`.
   The response contains a `bitsov://pair` URI for the new device's QR/link.
   Tickets expire in five minutes, work once, and are lost on restart. The node
   allows five tickets per rolling 15 minutes, shared across all owner devices.
2. The new device consumes the ticket over Noise, then requests
   `POST /api/v1/pair/device-key` with `sas_version: 1`, its key, name and
   possession proof. It uses the returned `box_nonce`, its Noise transcript and
   the existing claim-code ceremony to compute the four SAS words, then submits
   its SAS-bound possession proof to `/api/v1/pair/device-key/{op_id}/finalize`.
   The claim code remains required; the ticket does not replace it.
3. The owner device discovers the pending request with
   `GET /api/v1/pair/device-key/pending?approver_key_id=<key>` over its own
   tunnel. It can refresh that operation at
   `/api/v1/pair/device-key/{op_id}/delegation?approver_key_id=<key>`. Both
   devices display the four words. After the owner compares them, the enrolled device signs the exact v2 `delegation_message` and posts
   `{approver_key_id, signature}` to `/api/v1/pair/device-key/{op_id}/delegate`
   using **the approving device's paired token**. The message is available only
   after the new device completes SAS finalization.

See the [wire contract](../security/device-keys.md#adding-a-device-over-the-noise-tunnel)
for signature bytes, refusal rules and client integration details. The node
provides these capabilities; the app must implement the QR and approval screens.
Existing owner-local delegation remains available.

The new device polls its pending operation until registered. After a restart,
each paired device's unlock challenge lists its own approved `key_ids`; a pending,
unapproved key is absent and cannot unlock. The node retains the owner signing
key in memory after local-owner unlock so it can approve delegation. No console
approval command is available in this mode. If there is no approved device,
return to option A rather than trying to enroll while locked. Enrollment does
not transfer the seed password; the new device still needs it for later unlock.

## Receiving and channel safety while locked

LDK is not running: there is no ChainMonitor, breach punishment or HTLC claim
processing. A counterparty broadcasting a revoked state can steal funds if the
box does not unlock in time to respond within `to_self_delay` (the current LDK
default is 144 blocks, roughly a day; block times vary). Incoming payments fail
or time out. HTLCs already in flight can cause the peer to force-close after the
CLTV deadline (the default `cltv_expiry_delta` is 72 blocks, roughly 12 hours).
Resolution moves funds on-chain, with fees; exact settlement depends on the HTLC
state and deadlines. Outgoing HTLCs also resolve on-chain through the peer.
Unlock promptly after every restart; do not treat these estimates as guarantees.

The local watchtower client core cannot yet send to a guard. There is no active
keyless watch-only protection in W2a. Started with `--remote-unlock`,
the node therefore opens and accepts new channels only with the configured
hub/LSPs (see [channel capacity and hub-only admission](#channel-capacity-and-hub-only-admission)).
A longer breach window (below) gives more time to unlock but does not lift that
rule.

### Local watchtower staging (W2a, optional)

Omitting `[tower.clients]`, or leaving it empty, keeps tower staging off and
preserves existing node behaviour. Only the embedded `ldk` backend supports it.
To opt into local staging, configure up to five named entries:

```toml
[tower.clients.friend]
node_id = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
endpoint = "guard.example:9736"
```

This is an example key/address, not a recommended guard. Unknown fields are
rejected. W2a stores candidates and encrypted outbox data under `ldk/tower/`;
it does not connect, create sessions, spend sats or generate tower acks.
Pricing, retention periods and payment caps are TODO(W2b), pending decisions.
The hub-only channel rule remains unchanged.

Owner-authenticated `GET /api/v1/tower/status` returns a cached snapshot with
per-channel guarded/unguarded state counts, queued/sent/acked/expired deliveries,
W1 quarantine/retirement counts, capacity and coverage-gap flags, and the last
64 tower warnings from the current process. `available = false` and `error`
mean the snapshot is incomplete or stale. W1 record counts survive restarts;
warning history does not. Counts describe `to_local_only`; they make no HTLC
coverage claim. Corrupt unsigned journals may contain an unknown number of
missing states, so a coverage-gap flag is significant even when counts are zero.
Enabling staging after channel use cannot recover all missed historical states.

A channel counterparty is always excluded as its own guard. At least one
eligible ack is needed to count a state as guarded; every assigned delivery
must ack before the W1 signed source is removed. The signed handoff and outbox
have hard 10,000-state limits per channel. At capacity W1 retains unsigned
recovery data and reports deferred unguarded states; that recovery journal can
still grow. W2a has no sender to drain it, so this opt-in mode is for preparing
the core, not for claiming offline protection on a busy node.

Removed towers lose their local guard receipts; newly configured towers receive
candidates still in W1. Backfilling already-drained historical states and session
renewal are TODO(W2b). Explicit service expiry prunes local payloads once no
queued/sent delivery remains and makes expired receipts unguarded; commitment
age alone never expires a state. Runtime close pruning waits for LDK to archive
a resolved monitor, rather than the earlier `ChannelClosed` notification.
Remote sends/acks/deletes and authenticated expiry triggers are TODO(W2b).

### Longer breach window (optional)

Home starts with `--remote-unlock` (with or without `--local-owner-device`),
or with `--local-owner-device` and any password source, default to **2016 blocks**
(about two weeks) on the embedded LDK backend. This includes the
`HUB_ONLY_WHILE_LOCKABLE` profile for the whole run, after unlock too. There is
no separate home-node config flag: the startup flags select this policy, not
`tier`, `identity.hosted`, or the display-only `node.hosted_by` label.

An explicit value overrides the default, with a **288-block floor** (about two
days) for home nodes:

```toml
[lightning]
backend = "ldk"
our_to_self_delay_blocks = 500  # optional: about 3.5 days instead of two weeks
```

Home values outside 288..=2016 are refused at startup, before serving locked
mode or building the node, with an error naming
`lightning.our_to_self_delay_blocks` and the allowed range. The hub/LSP service
role (`[lightning.lsps2_service] enabled = true`) and ordinary starts without
either home flag retain W0's 144..=2016 range and LDK's 144-block default when
unset. A local-owner flag does not turn an enabled service into a home node;
`--remote-unlock` still refuses that conflicting service role under #257.

The value is the number of blocks a peer must wait before it can claim its own
balance after it force-closes. During that wait the unlocked node can punish a
revoked state. **This applies only to new channels**, in both directions,
including LSPS2 channels the hub opens to you. Existing channels keep their
negotiated value; restarting or changing this setting does not extend their
window.

The peer must agree. LDK peers accept up to 2016 by default, which is why the
setting cannot exceed 2016. **A peer whose maximum is below 2016 will refuse a
channel requesting the home default.** There is no automatic fallback to 144
or another shorter value. A channel open may initially return a channel id
before the peer rejects the handshake; the channel then never becomes ready,
and the node logs `LDK: channel closed` with the reason when LDK reports the
closure. An immediate failure is returned as a channel-open error. Inspect the
node/LDK logs for the peer's rejection reason; for a hub-initiated open, the hub
also sees the refusal. Agree on a supported delay (at least 288 for a home
node) with the hub/LSP before retrying.

The trade-off is the hub's liquidity: **the hub's own funds are locked for up
to about two weeks after the hub itself force-closes** under the home default
(the relative delay runs from commitment confirmation; block times vary).
A hub or LSP may price that lock-up into its fees. This setting does not set
your own wait when you force-close; that is chosen by the peer. It is not a
watchtower: if the box stays locked or offline beyond the breach window, the
risk above still applies.

## Channel capacity and hub-only admission

For embedded LDK (`[lightning] backend = "ldk"`), new channels have inclusive
capacity ceilings in **satoshis**. Defaults apply to existing configs that omit
the keys, in every start mode:

```toml
[lightning]
backend = "ldk"
max_channel_capacity_sats = 1000000       # 0.01 BTC per channel
max_total_channel_capacity_sats = 2000000 # 0.02 BTC across channels
hub_only_channels = true
```

The caps count the **full funding capacity**, including the peer's contribution,
not just your local balance. Manual outbound opens, automatic onboarding opens,
LSPS2 service opens and inbound requests (including trusted zero-confirmation
LSP requests) use the same admission lock. Ready, disconnected, unusable and
accepted-but-unfunded channels in LDK's channel manager all count. The snapshot
is taken from current manager state, including restored channels, on each
admission; parallel requests cannot each spend the same capacity allowance.
Unaccepted requests do not reserve capacity. Overflow or an unavailable admission
lock fails closed. Exact ceilings are allowed; zero refuses positive new capacity.

An outbound cap refusal reaches the owner API as HTTP 403 with
`"code": "CHANNEL_CAPACITY_EXCEEDED"` (per-channel) or
`"TOTAL_CHANNEL_CAPACITY_EXCEEDED"` (total), and `"retry_allowed": false`.
No channel is created by that refused operation. Inbound requests are rejected
before acceptance with the same code in the peer rejection and `ldk_node.log`.
LDK service retries still obey both ceilings. Changing config requires a restart.
An LSPS2 hub service has the same default caps; its operator must explicitly
raise them for a larger deployment. The onboarding subsidy
`[onboarding_subsidy] max_channel_sats` remains a separate spend ceiling and
neither overrides nor replaces these capacity limits.

For this **channel policy**, a home node is any embedded LDK node without
`[lightning.lsps2_service] enabled = true`. It defaults to hub-only whether the
seed is plaintext, typed at startup, supplied by descriptor, or remotely unlocked,
and whether or not `--local-owner-device` is used. This classification is broader
than the flag-based longer-breach-window profile described above.
Allowed peers are every node id in `[lightning.liquidity] providers` plus the
legacy `lightning.lsp_node_id`, if configured; selection or enabled state of
liquidity purchasing does not narrow this set. No configured peers means no new
channels. Invalid peer keys fail LDK startup.

Owner `POST /api/v1/payments/open-channel` to any other peer returns HTTP 403,
`"code": "HUB_ONLY_WHILE_LOCKABLE"`, and `"retry_allowed": false` before
connection or funding. Automatic opens get the same refusal; inbound non-hub
requests are rejected before acceptance. The owner can explicitly set
`hub_only_channels = false` to allow other peers only in non-lockable start
modes; the capacity caps still apply. Under `--remote-unlock`, this opt-out is
ignored: hub-only is mandatory for the whole run, including after unlock, and
an empty hub set refuses every new channel (`HUB_ONLY_WHILE_LOCKABLE`). Opting
out in a non-lockable mode increases the set of counterparties the owner must
trust during unmonitored periods. An enabled
LSPS2 service defaults to unrestricted peers, refuses explicit hub-only config,
and still cannot run with `--remote-unlock`.

Owner-authenticated `GET /api/v1/status` exposes the active backend policy:

```json
"channel_safety": {
  "max_channel_capacity_sats": 1000000,
  "max_total_channel_capacity_sats": 2000000,
  "hub_only": true
}
```

This object is absent from public health, and is `null` in owner status when the
backend is unavailable or does not implement capacity enforcement. Locked mode
has no live owner status or LDK backend. These caps are implemented only for the
embedded LDK backend, not external LND or mock backends. The pre-existing
remote-unlock outbound peer refusal on non-LDK backends remains, but does not
claim control over their inbound channels.

### Limits and hub trust

**Hub-only is a trust restriction, not protection against a dishonest hub.**
The home node retains its keys, but while it is locked/offline no local LDK
monitor checks the chain or punishes a revoked commitment. Without an effective
independent watchtower, the owner trusts the hub/LSP not to exploit that absence.
A tower operated only by the channel counterparty is not independent protection
against that counterparty. The current tower staging/transport work must not be
read as a promise of deployed watchtower coverage.

Caps bound **newly admitted channel capacity**, not all possible losses or the
wallet's total value. They do not close, shrink or reject startup because of
existing over-cap or non-hub channels. Existing channels continue payments,
forwarding and closes; their full listed capacity counts against subsequent
opens. If already above the total ceiling, no positive-capacity open fits. Review
and close unwanted existing channels before relying on this policy. Lowering
config does not retroactively make existing exposure comply. Closing/on-chain
claims no longer listed by the channel manager, wallet funds, fees and HTLC
resolution risks are not included in the total; the policy is not a lifetime
spend budget or a guaranteed maximum loss.

Capacity-changing splices could otherwise bypass these ceilings. Embedded LDK
therefore rejects new inbound splices and both outbound splice-in and splice-out
operations while caps are active. A splice already negotiated before upgrading
is not undone; let it resolve and inspect actual capacity. There is no automatic
fund movement or channel closure on upgrade, and the caps do not extend breach
windows or keep a locked/offline box monitored.

Peers get connection refused while the node is locked. The tier-2 relay is not a
session forwarder and does not queue messages for it. Paid messages are not
accepted, settlement fails, and senders are not charged for delivery.

## Remaining trust boundary

A stolen disk exposes the encrypted seed, box key and pairing records, but no
seed password. An attacker with both that disk and control of the pinned network
endpoint can impersonate the box at the next unlock and capture the password.
The same risk applies to an untrusted box operator. A secure element or PAKE
could change this boundary in a future release; neither is implemented here.
One person's box hosting another person's process remains self-custody in this
model, distinct from the `identity.hosted` hosted-custody setting.


## Enrollment tickets and box labels

On the box, with remote access configured, run:

```sh
konsensus pair-ticket --config /path/to/konsensus.toml --qr --ttl 24h
```

The CLI prints a `bitsov://pair/…` URI to its own terminal and, with `--qr`,
a terminal QR of that same URI. It never needs `--owner-control` or a control
socket. Package hooks can call this command; keep the output private and out of
service journals. Anyone who can read the ticket can pair once as `read+receive`.
Owner-device enrollment still requires [console approval or delegation](#enroll-your-first-owner-device);
a ticket never grants spend or identity authority on an initialized node.

On initialized, unlocked nodes, the protected file
`pairing/remote-access-link` (0600) is the ticket authority.
Home SETUP uses the in-memory authority described below instead.
The daemon reloads atomic replacements within a second and at authentication.
Issuing a new ticket replaces the previous one. The default lifetime is 24 hours;
`--ttl` accepts positive `s`, `m`, `h` and `d` durations up to 365 days. Expiry is
stored as Unix seconds, so a restart never resets it. Unused tickets survive
shutdown and restarts, including a locked interval, but cannot be used while
locked. Consumption removes and syncs the file before creating a pairing: a crash
in that interval burns the ticket, so issue another if necessary. An already
created pairing can retry a lost response with the same device keys.

`pair-ticket` refuses while locked. Its conservative locked marker remains after
a stopped/crashed locked run, until a successful unlocked start refreshes public
identity metadata. For an initialized node, start unlocked with this version once
before issuing tickets: `identity/identity.json` contains both signed transport
proofs, and the CLI never reads or decrypts the seed. Pre-bootstrap tickets omit
`node_id` and identity signatures and carry only the persistent box public key.
On an empty box such a ticket grants the one first-run pairing, which can create
the identity (see below), so guard it like the seed itself.

Outside home SETUP, the daemon continues to create a five-minute first-pairing ticket when no ticket
or paired clients exist. It only prints the protected file's path, never its URI
or code. CLI tickets can pair a second device on a running node. A ticket is
its own one-shot grant: it never opens the local `/api/v1/pair/request` window,
which still needs `pair-window` or an `admin` client.

Set a human-readable box label independently of custody:

```toml
[node]
hosted_by = "Alice's Pi"
```

The label appears in tickets, `/api/v1/node/lock` and `/api/v1/health` (`null` when
unset). Unknown `[node]` fields are rejected. The label must be 1–64 printable
characters without leading or trailing whitespace; control, bidi-override and
zero-width characters are refused. It is display text only: it neither
sets `identity.hosted` nor changes the sovereignty tier. A box hosting another
person's self-custody node is not the Cloud hosted-custody tier. Use one process,
data directory, seed, password, ticket and set of ports per person (for example,
`konsensus@<name>.service` instances). The OS operator can take a node offline and
read its encrypted seed, box key and pairing records; the network-impersonation
risk above still applies per person.

## Remote first run on an empty box

A headless box can be set up from a supporting phone or Mac app. Configure
`[api]`, `[remote_access]` and an `identity.mnemonic_file` that does not exist
yet, leave the data directory otherwise empty, and start `--home`. Open
`http://<box-LAN-IP>:8080` or `http://bitsov.local:8080` with mDNS enabled.
The node binds this separate HTTP listener only to its private LAN interfaces;
it accepts RFC1918, link-local and IPv6 ULA sources, excluding Tailscale IPv4
CGNAT and IPv6 addresses. Loopback, public addresses and proxy-forwarded source
headers cannot authorize page requests. Do not reverse-proxy it from an
untrusted network.

The port is configurable (nonzero; default 8080):

```toml
[setup_page]
port = 8080
```

Port 80 needs the appropriate OS binding capability or packaging support.
The exact box IP/port or `bitsov.local`/port must be the HTTP Host. The page
uses no external assets and has no password, claim-code or recovery-phrase field.
The physical claim code comes only from the sticker or trusted local console.

1. Click **Start setup**. The page shows a QR, link and copyable text for a
   five-minute, one-use bootstrap ticket. Clicking again rotates it.
2. The app pins the box key, pairs, reads the box's configured Bitcoin network
   from `GET /api/v1/bootstrap/state` (`network`: `bitcoin`, `testnet`,
   `signet` or `regtest`) and must refuse to continue if it is not the network
   it expects. It then commits its device key and password hash, and shows
   the recovery phrase and backup check. Only one client can claim the box.
   The page shows the claimed device; it hides the ticket.
3. Compare the four SAS words in the app and page. Click **Approve** on the
   page, then finish the backup check and device proof in the app. The app
   sends its password only over the pinned Noise tunnel. Finalize before box
   approval returns `409 box_approval_pending`.
4. If the device is not yours or the words differ, use **Words differ / Not me**.
   This revokes the bootstrap pairing, discards the ceremony and ticket, and
   permits another attempt. If your app cannot pair, someone else may have
   claimed this empty box: cancel before proceeding or funding it.

Setup closes 15 minutes after process startup, or after three mismatches/cancels;
restart the box to reopen it. Tickets cannot outlive that window. In LOCKED or
UNLOCKED, the page contains only label, state, fingerprint and “Use the BitSov
app”; no QR, approval controls or secrets. Adding later devices still requires
an existing owner device or the trusted console flow, with SAS on claimed boxes.
Client app support is delivered separately; old clients cannot downgrade a
box that has a claim code.

**Ticket authority (design open item 9):** in home SETUP, the daemon's single
in-memory ticket slot is authoritative. The page mints directly into that slot.
`pairing/remote-access-link` is only a protected CLI-to-daemon mailbox: a
`pair-ticket` issued before or during setup is imported once, unlinked, and
limited to five minutes and the remaining setup window. CLI imports and page
rotation replace the same slot. Consumption and cancellation share its lock;
a claimed box accepts no replacement ticket. Outside the window, imports are
discarded. Page tickets are never written to disk or logs; restart discards them.
The CLI remains an explicit local operator action and may supply a ticket
without pressing Start setup. It does not bypass box approval or the window.

The app re-pins the box key from the identity-signed finalize response.

The box writes only `identity/mnemonic.enc`, records the device as
`enrolled_by: remote_first_run`, and exits with status 75. The system unit
restarts it into locked mode, and the client performs the first unlock with the
stored password immediately. Under a supervisor that does not restart on 75,
start the same command again yourself. If the password is lost before that
unlock, only the recorded phrase can recover the node. Details and error codes:
[remote first run](../security/pairing.md#remote-first-run-over-the-tunnel).
### Local offline safety alert

The unlocked node saves `offline-heartbeat.json` in its data directory: the last
successfully synced chain height and a Unix wall-clock timestamp. It atomically
replaces and syncs this file only when the synced height advances. Keep it with
the node data across restarts. Locked mode does not update it. The checkpoint comes from completion of the full
Lightning sync, not the manager height that can advance during a partial scan.
A separate atomic `offline-channel-windows.json` caches channel IDs and negotiated
windows when that list changes. This allows the reminder to work even when
startup cannot construct LDK because the chain source is unreachable. Such
cached channel data is marked `coverage_complete: false` until LDK is available;
it may include channels that have since closed. Neither file contains amounts.

On each start/unlock, and every 30 seconds while running, the node compares the
chain tip with that heartbeat. Each funded channel still listed by LDK is checked,
including disconnected or unusable channels. The window is **that channel's
negotiated `our_to_self_delay`**: how long the counterparty must wait after its
commitment confirms. It is not the delay on our own force-close, and is not read
from today's configuration. The shortest known window determines the overall
severity:

- Below 50%: no alert.
- At least 50%: **warning**.
- At least 80%: **critical**.

For a 2016-block channel, warning starts at 1008 blocks and critical at 1613
blocks. Existing channels may have much shorter windows. No open channels means
no breach-window alert. If the tip cannot be read or stops advancing, elapsed
time since the heartbeat is converted at 600 seconds per block; the larger of
observed lag and that estimate is used. `estimated: true` identifies this
fallback: it is a reminder based on time, not proof that those blocks were mined.
Clock jumps or unusually slow blocks can therefore produce an early reminder.

Read the amount-free `offline_safety` object on the existing owner-authenticated
`GET /api/v1/status`. It contains `blocks_offline`, `smallest_window_blocks`,
`percentage`, `severity` (`null`, `warning`, or `critical`), `estimated`, and
per-channel IDs, negotiated windows, percentages and severities. It is available
even when sync failure blocks payment operations. It is absent from the public
health response; unsupported Lightning backends return `offline_safety: null`.
`startup_alert` retains a startup warning/critical finding until exit, even after
catch-up makes the current severity clear. One WARN/ERROR alert line is emitted
per run when an alert is first raised; the status continues to update if the
severity changes.

A missing heartbeat (including the first start after upgrading) cannot establish
past offline time: `blocks_offline` is `null` until a heartbeat is established.
`coverage_complete: false` means heartbeat history or a channel's window is
unknown, or only cached channel data is available. `history_available_on_start` preserves whether this run had history;
`heartbeat_error` reports an unreadable heartbeat or a failed durable write.
Unknown history is not a clean bill of health.

**Unlock now**, leave the node running, and restore connectivity to its configured
chain source so it can sync and react. **Then check channels** in the owner status
and channel list for unexpected closes or pending recovery. For a critical alert,
act immediately; the remaining window may be short. An alert indicates time at
risk, not evidence that a peer cheated, and catching up does not prove a prior
breach was harmless. Do not reset the heartbeat to silence it. Keep the node
unlocked and syncing whenever channels are open.

This is a node-local reminder. The hub neither computes nor pushes it, and an
offline/locked node cannot deliver a live notification: it reports on unlock.
It does not extend negotiated windows or replace monitoring or a watchtower.


## Endpoint discovery

New tickets use PairLink v2 with an ordered `endpoints` list. The optional
`[remote_access].advertised_endpoint` comes first, followed by sorted local
addresses, then Tailscale addresses (CGNAT IPv4 / Tailscale ULA IPv6) if assigned
to an active interface. Duplicate addresses are removed. Discovery is local;
it does not run `tailscale`, contact an external service, or guess a public IP.
Each discovered endpoint uses the listener's actual port and respects its bound
IP and address family; `[::]:port` is explicitly dual-stack and includes IPv4. Loopback, wildcard, multicast and unscoped IPv6 link-local
addresses are not LAN candidates; a loopback-bound listener advertises only its
loopback endpoint. Automatic discovery cannot prove firewall/NAT reachability.
Set `advertised_endpoint` for a forwarded address or DNS/MagicDNS name.

`endpoint` equals the first entry. Strict older apps reject a v2 link, so issue
`konsensus pair-ticket --legacy --config /path/to/konsensus.toml` for those apps.
This emits the exact v1 schema and uses the first endpoint with the same transport
pins and one-use semantics. The tunnel/auth protocol remains version 1.

Unlocked startup signs the complete ordered endpoint descriptor and caches its
public signature in `identity/identity.json`. The CLI verifies and reuses it
without accessing the seed. If the interface addresses or configured endpoint
change, restart unlocked to refresh this signature before issuing another ticket.
Existing tickets remain snapshots until replaced. For an ephemeral listener
(`listen_addr` port `0`), the CLI reuses the signed actual endpoints; before
bootstrap, an explicit `advertised_endpoint` is required for that configuration.
Before an identity exists, a ticket is box-key pinned and has no identity signature, as before.

### Optional LAN mDNS

Build with `cargo build -p konsensus-node --release --features mdns`, then start
with `--home`. Without that build feature there is no mDNS responder. In a build
with the feature, `--home` enables LAN advertising by default; set
`[remote_access].mdns = false` to opt out. Every other start mode stays silent,
even with `mdns = true`; the older `--remote-unlock --local-owner-device` pair
does not opt into mDNS. Remote access must also be configured.

The responder publishes `bitsov.local.` and a `bitsov-<prefix>._bitsov._tcp.local.`
service while the remote listener is running in bootstrap, locked or unlocked
mode. DNS-SD carries the Noise TCP port and only `fp=<12 hex characters>` in TXT.
Before bootstrap, the prefix identifies the persistent box public key; afterwards
it is the node identity fingerprint prefix. Neither is an authentication pin.
There are no tickets, passwords, full keys, labels or other secrets in mDNS.
Only reachable private/link-local IPv4 or ULA IPv6 LAN addresses are published;
Tailscale and loopback are excluded. Name collisions may rename the host, so
clients should browse the service instead of assuming the hostname is unique.
An mDNS failure does not stop the node; use the ticket's numeric endpoints.
Restart after network changes to refresh the interface selection.

This is discovery for the encrypted Noise listener, not an HTTP setup page.
Clients must verify the descriptor with their saved node identity and pin the
Noise responder key **before** sending a ticket or password. A spoofed DNS answer
can cause a failed connection but cannot replace an existing pin. Initial pairing
still requires obtaining the ticket from a trusted box; discovery alone supplies
no first-use authenticity. The setup page and per-box claim-code ceremony are
separate later onboarding work.
## Copied directories and hardware moves (#271)

Choose the command in [restore paths](restore-paths.md). `rebind-instance` does
not prove freshness.

**Never restore a copied data directory, rsync backup, VM snapshot or SD-card
image as a running Lightning node.** It may contain revoked commitments:
broadcasting one can lose the whole channel balance, even before reconnecting
to the peer. `STATE_GENERATION` travels with a copy and proves no freshness.

On init or first upgraded start, the node writes `ldk/INSTANCE` beside the LDK
store (under the configured mnemonic's parent). It records a random instance ID
and a hash binding it to the machine and the filesystem containing `ldk/`.
Linux uses `/etc/machine-id` (with `/var/lib/dbus/machine-id` as a fallback) and
the kernel filesystem ID; macOS uses `IOPlatformUUID` and the volume UUID.
On XFS and F2FS, Linux `statfs` `f_fsid` is derived from the device number, so
renumbering a device can trip `host_binding_mismatch` on a legitimate live
store (fail-closed; `konsensus rebind-instance` is the fix).
Raw machine IDs are not saved. A changed host or filesystem refuses startup
before LDK is constructed; `move-home` also checks the fence. Missing, invalid
or unavailable platform IDs fail closed with an explanation, including during
an override. Provision a persistent, unique Linux machine-id using your OS
installation tooling; do not substitute a shared or temporary ID.

**Limits:** this is an accidental-copy fence, not a freshness proof or an
anti-tamper boundary. Same-host SD-image rollback is **not detected yet**.
Copies on the same host/filesystem, cloned machine/volume identifiers, deleted
binding files, and old directories without a binding can escape detection.
Existing installations without `INSTANCE` bind on their first upgraded start
without refusing; that upgrade cannot determine whether their state is stale.
Never delete or edit safety markers to get a node to start.

### Lost-disk recovery (R1/R2)

For a lost/wiped disk, disable the old node and follow the full
[R1/R2 recovery runbook](../v2/RECOVERY.md#r1--lost-or-wiped-disk-original-hub-reachable).
Restore the seed into an empty directory with `konsensus restore --dir
<absolute-dir> --tier full --encrypt`. Set the generated config to the original
network, BIP-39 passphrase, chain source and hubs before previewing
`konsensus recover --config <new-config>`. An optional `--backup <encrypted-scb>`
narrows the scan using metadata only; no historical channel state enters LDK.

Add `--confirm` from the owner console to reconnect to the hubs, wait for their
closes and approve each sweep's amount, fee and destination. The default
sweep goes to the seed's own on-chain wallet. Completion also needs a fresh
LSPS2 channel funded **from another wallet** and a settled 1-sat hub test.
Keep the journal and new live verification store; resume the same command and
plan after interruption. Normal startup remains fenced until completion.

If the hub cannot be reached or does not close (R2), preserve the journal and
contact its operator. An empty scan does not complete recovery, and there is
no backup force-close fallback. The hub is trusted to close its latest state;
in-flight HTLCs may be lost. Keep the seed for late closes even after success.
For a healthy node, use [`konsensus move-home`](move-home.md) on the original
live store. Lost owner devices with a healthy box call for console re-pairing,
not restoring another node with the same seed.

When the normal API is available, owner `/api/v1/status` exposes only
`recovery.state`: `absent`, `open`, `done` or `unavailable`. This read-only field
can support “Recovery in progress” / “Recovered” displays; it cannot authorize
recovery and is absent from public health. The recovery command has no HTTP API,
and the startup fence blocks normal service while its journal is open. Follow
the console for active progress, and inspect current readiness after normal
startup. See the [status contract](../v2/RECOVERY.md#read-only-owner-status).

### Owner override for a legitimate hardware move

Use this only when relocating the **latest, cleanly stopped live store**, never
a backup or snapshot. It changes the binding; it does not verify freshness.

1. Stop the service on both machines. Verify the source shut down cleanly,
   preserve its latest state, and ensure the old node cannot restart. Never
   run two nodes with this identity.
2. Move the current store and update paths in `konsensus.toml` as needed.
3. At the destination's owner console (a terminal or SSH with a controlling
   terminal), run `konsensus rebind-instance --config /path/konsensus.toml`.
   Read the warning and type the exact `REBIND … TO …` challenge displayed.
   Confirmation is read from `/dev/tty`, never stdin, a flag, or an API.
   Wrong text, EOF or no console leaves the binding unchanged. This command
   constructs no LDK node and does not start the service.
4. Start normally. Keep the old node disabled. Do not add the override to a
   service or unattended script. An open recovery or move-home journal cannot
   be bypassed by rebinding.

The recovery journal is `ldk/recover.json`, version 1, with `state` `open` or
`done`. Full-tier seed restore creates it; `recover` adds the immutable plan,
approved sweeps, verification progress and completion report. Open, malformed,
unreadable or unsupported journals refuse normal startup before LDK; a full
recovery record marked done without its report also refuses. Keep this file
with the recovery-created live store. Do not create, delete or mark it done
manually to bypass recovery.

The example systemd unit limits starts to three within 300 seconds. After a
panic or safety refusal, inspect `journalctl --user -u konsensus.service` and
resolve the cause before `systemctl --user reset-failed konsensus.service`
and a deliberate restart. This caps rapid crash loops; it cannot suppress a
revoked-commitment broadcast or stop failures spaced outside the limit window.


## Box claim code and SAS enrollment

N3 initializes a per-box claim code on `konsensus init` or the first empty-box
SETUP start. Keep it on a sticker with the box. It is shown once on a controlling
console, never in the service journal. A service without a terminal still creates
the protected `claim-code` file; the owner can display it locally with:

```sh
konsensus claim-code --show --config /var/lib/bitsov/konsensus.toml
```

Run as the data-directory owner from a console (including the existing owner SSH
console). Redirection will not capture the code: the command requires and writes
to the terminal itself. On a live node the app can also show it to the owner
through the loopback-only, owner-authenticated `GET /api/v1/owner/claim-code`
(a local console session or an already enrolled owner device), and only while a
new device's claim-bound enrollment is waiting for it. It is never available via
the pairing link, the tunnel, the LAN box page or an ordinary pairing. Do not
delete or edit the file; it is stable across restarts and stored with `0600`
permissions. A damaged code file fails closed. See
[owner claim-code display](../security/pairing.md#owner-claim-code-display).

SAS-capable clients opt into four BIP-39 comparison words bound to the completed
Noise session, device key, fresh box nonce and this physical code. Enter only the
code from the sticker or trusted console into the client. Do not use a code
provided by an untrusted setup page. Compare before submitting the password.
Only one ceremony can be pending. Setup closes after 15 minutes, or after three
mismatches/cancels; restart to reopen it. Reconnecting requires cancelling the
pending SAS ceremony and starting again.

The node box page is available; app integration follows separately. On boxes with
a claim code, enrollment without `sas_version` is refused, including legacy
console/delegation pending operations. Already initialized legacy boxes without
a claim code retain their existing path; this does not migrate a funded box. See [the SAS wire contract](../security/pairing.md#sas-v1-and-the-box-claim-code-n3)
for the exact digest, signature domains and compatibility behavior.


## Add a contact from the owner console

On an owner-managed node started with `--owner-control`, run this in another
terminal under the same OS account (use the running node's config path):

```sh
konsensus peer add --node-id <64hex> --addr 203.0.113.7:9735 --label Bob --config /path/to/konsensus.toml
```

Review the node ID, fingerprint, address and label, then press Enter. Use `--yes`
to skip confirmation in scripts. Addresses must be an IP and port, with IPv6
written as `[address]:port`; hostnames are not accepted. Labels are limited to
256 bytes and cannot contain control characters. This admits the key for paid
traffic and keeps a connection to it; it does not grant spend authority.

The node saves the contact before whitelisting it, attempts a connection for up
to 10 seconds, and keeps retrying in the background. Both `connected` and
`not reachable yet` mean the contact was added successfully (exit status 0).
For an unreachable contact, check the address and have the other node whitelist
your node ID too. The saved contact is whitelisted and reconnected after restart
without editing `konsensus.toml`.

If that node ID also appears in `[[peers]]`, the CLI warns: **the config entry
wins at the next restart**. Remove that entry from the config if you want the
console-saved address to stick. This command does not edit the config.

The socket is local and owner-only (`control.sock`, mode `0600`). Console
authority requires `--owner-control`; home/remote-unlock sockets are status-only,
and packaged sidecars do not provide it. The complete
owner-typed tuple is consent, as with other tuple-based console commands;
Enter/`--yes` is a client courtesy, not a boundary against same-UID processes.
Admissions appear in the audit log as `peer.added` with `source: owner_control`.
See the [design note](../design/owner-console-peer-add.md) for the trust boundary
and restart behavior.

## Add and recover a second owner device (rc20)

The claimless flow is opt-in: set `[pairing] second_device_enrollment = true`
and restart unlocked in owner-device mode. The default remains `false`.
First-device claiming is unchanged. For a console QR:

```sh
konsensus pair-ticket --config /path/to/konsensus.toml --second-device --qr
```

Open **Add a device** on an already enrolled owner device now, so it can poll
and approve. Scan with the new device, compare its four words with the approving
device, and approve with Touch ID / Face ID. The app must wait until
`approval_message` is non-null before showing SAS words. Console tickets expire
in 10 minutes (maximum `--ttl 30m`); each request lasts five minutes and the
provisional pairing lasts at most fifteen minutes. Use a fresh QR after that.
Older apps cannot finish a second-device QR; update the app first.

The owner control socket is required for `pair-ticket --second-device`,
`pair-status`, `device list`,
`device approve/reject`, revocation, `pair-cancel` and `pair-reset-sas`. These are
local operator commands; they are not HTTP approval routes. For these commands,
start the unlocked operator-run process with `--password-fd <fd>
--local-owner-device --owner-control` and the N-2DEV config flag enabled. This
explicit combination retains the owner signer and opens the console socket.
`--home` and `--remote-unlock` still exclude `--owner-control`; they expose no
console authority (their control socket accepts only `lock-status`). Stop the
home service before starting this operator process; never run two processes against the same data directory. A console approval
still needs the owner code and protected encrypted recovery phrase.

```sh
konsensus pair-status --config /path/to/konsensus.toml
konsensus pair-cancel --op <id> --config /path/to/konsensus.toml
konsensus pair-reset-sas --config /path/to/konsensus.toml
konsensus device list --config /path/to/konsensus.toml
konsensus device revoke --key <id> --with-pairing --config /path/to/konsensus.toml
konsensus device revoke --approved-by <id> --keep <trusted_id> --config /path/to/konsensus.toml
```

Status shows provisional deadlines, confirmed v2 words and late QR-rescan alerts:
“This QR was used again after you approved {name}. Revoke it if it wasn't yours.”
A late rescan refuses the second attempt but preserves the enrolled device.
Review and revoke it if unrecognized. Before enrollment, a contested QR kills
the provisional pairing and both attempts must start over.

Revocation prints the affected chain and remaining owner count, then requires
the typed word `revoke`. The CLI checks the running process and stored device
keys over the control socket. Disabling enrollment or restarting with the flag
off does not bypass review of existing authority. While enrollment is enabled,
legacy console `pair-revoke` (including `--keep-pairing`) and raw single-key
revoke requests are refused.

The HTTP `POST /api/v1/pair/revoke` route (including `keep_pairing`), device
self-retirement (`DELETE /api/v1/pair/device-keys/{id}`), and pairing-key rotation
refuse with 403 when they would retire device keys while enrollment is enabled,
or orphan stored `device:` / `second_device:` approvals, or remove the last
owner device. These checks run under the pairing lock, including after a flag-off
restart; rotation also checks the destination pairing's keys. Re-pairing an
already-paired public key runs the same guard before advancing its epoch and
making its device keys stale. The refusal points
to `device revoke --key <id>` on the owner console. Add `--with-pairing` to remove
its pairing, or `--cascade` to remove its approval chain. Console revocation
remains available with enrollment disabled and requires a fresh preview digest
at commit; changed options or authority invalidate the confirmation.

For incident response, a node running without `--owner-control` fails closed:
a pairing holding the last owner key, or a stored owner-signed device key whose
signature the running process cannot verify, cannot be revoked until the node
is restarted with `--owner-control`. Stop the home service and use the unlocked
operator process described above, then review and confirm `device revoke` on
the owner console. Removing the last owner also requires `--allow-zero-owner`.
Disabling enrollment or re-pairing the same public key does not bypass this
review.

A cascade visits approvals by every key on each pairing it removes, including
independently enrolled sibling keys. `--keep` preserves the specified key but
still visits its children; keeping a key on a pairing being removed is refused.
With `--with-pairing` but no `--cascade`, the preview also lists sibling-approved
devices that will remain enrolled. Walking from an already revoked approver is
supported. Zero remaining owners
requires `--allow-zero-owner` and leaves console-only recovery. See
[device keys](../security/device-keys.md#claimless-second-devices-rc20-opt-in).

### T18 signet acceptance record

Use `bash scripts/regress/second-device-signet.sh NODE_BINARY CONFIG` as an
interactive checklist, or follow the steps below. Run on an opt-in signet box with an enrolled Mac and an iPhone using Secure
Enclave keys. Record the node commit, app commit, OS versions and timestamp;
never save the QR URI, ticket code, tokens, mnemonic or signing keys.

1. On the Mac open **Add a device**, display its QR, and scan it on the iPhone.
2. Verify no claim code is requested, words appear only after finalization
   (`approval_message != null`), and both devices display the same four words.
3. Approve on the Mac with Touch ID (or Face ID on a supported approver).
   Verify the iPhone reports registered and can read/receive. Record its public
   key id and `second_device:<Mac key id>` provenance using `device list`.
4. Open a per-contact envelope from the iPhone and verify it is usable.
5. Run `device revoke --key <iPhone key id> --with-pairing`, review and confirm.
   Verify the old iPhone token is refused and its next envelope request fails.
6. Repeat with a console QR while **Add a device** is open on the Mac; check the
   console reminder and identical approval flow.

A passing automated suite does not substitute for this hardware acceptance run.
Record PASS only after these checks have been observed on the stated commits.

## Pairing store version 10: the upgrade backup and old pairings

The first start of a version-10 node on an older pairing store copies
`pairing/clients.json` to `pairing/clients.v9.json.bak` (mode `0600`, the
exact bytes, sealed records still sealed) before it writes anything, then
upgrades the store. If that name already holds a different file, the copy goes
to `clients.v9.<unix-seconds>.json.bak`; a backup is never overwritten. If the
copy cannot be written, the node refuses to start and the old store is left as
it was. The startup log names the backup.

Every pairing from before the upgrade becomes `legacy` and keeps exactly what
it could do: its `read` is stored as `read`, `wallet_read` and
`messages_read`. A pairing that holds an owner-approved device key for its own
client id and epoch becomes `owner_device` instead. Review the rest:

    konsensus pair-review --config /path/to/konsensus.toml
    konsensus pair-mark --client-id <id> --as app --config /path/to/konsensus.toml
    konsensus pair-mark --client-id <id> --as owner_device --config /path/to/konsensus.toml
    konsensus pair-narrow --client-id <id> --config /path/to/konsensus.toml

`pair-mark` keeps the pairing's scopes. `pair-narrow` removes `wallet_read` and
`messages_read` and bumps the pairing's epoch, so every live token for it stops
at once. A client's name is what it calls itself, not proof of what it is.

A version-9 node refuses a version-10 store ("written by a newer node").
Going back means stopping the node and copying the backup over
`clients.json` by hand. Restoring this backup un-revokes every pairing, device
key and grant revoked since the upgrade, and drops every pairing made after
it; re-revoke after a restore. Nothing refuses a restored backup. Keep the
backup until you no longer need a way back, then delete it.
