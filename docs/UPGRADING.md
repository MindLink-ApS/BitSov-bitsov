# Upgrading a retained node

This note covers common failure modes when replacing the `konsensus` binary on a
retained data directory without re-running `konsensus init`.

## Installing a release binary

Release binaries are named `bitsov-<os>-<arch>` (for example
`bitsov-darwin-aarch64`); this note calls the binary `konsensus`. Verify the
download, rename it to the path your service runs, make it executable and, on
macOS, remove the browser's download mark, as in
[install a signed pre-release binary](QUICKSTART-SIGNET.md#1b-or-install-a-signed-pre-release-binary),
including its signature check (or `scripts/verify-release.sh` for a download of
every asset). Use `shasum -a 256 -c SHA256SUMS --ignore-missing` (Linux:
`sha256sum -c --ignore-missing SHA256SUMS`): without `--ignore-missing` the
check fails on the other platforms' files. Stage the new binary beside the old
one and check `./konsensus --version` before you switch.

A running node does not print its release on start. Builds that include #540
(none signed yet) report it as `node_version` in the owner's
`GET /api/v1/status`; `version` there and in `/api/v1/health` stays the API
version, `2`. On rc22 and earlier, check the
binary with `--version`.

## rc27 → rc28

rc28 adds no SQL migration. From rc27 the upgrade is a binary swap, but two
things make it **one-way**: the first approved invoice payment, and a `[spend]`
section in the config. End calls and reconcile pending payments using their
existing operation IDs before stopping BitSov. Take a consistent backup of the
complete data directory, including `pairing/clients.json`, and, when used, the
PostgreSQL database. Verify the future signed artifact, stage it beside the
retained binary, and check that `--version` reports `konsensus 0.3.0-rc28`.
Switch the binary and restart with the same config, data and normal owner
controls. Do not re-run `init`. Upgrade a signet node first.

**Pairing storage v10.** The store stays v9 until an owner device approves the
first invoice payment (#823) and is then written as v10, with the record of open
and paid invoices. rc27 and older binaries refuse a v10 store ("written by a
newer node") instead of forgetting them. Do not restore an older
`pairing/clients.json` over it; roll forward. See
[paying one invoice](v2/OWNER-APPROVALS.md#paying-one-invoice).

**New setting: `[spend]`** (#819). Optional; it raises, within hard maximums,
what an owner device may approve. Without it a box keeps 2,500 sats per payment,
1,000 in ten minutes, 2,500 a day and 17,500 a week. The last three hold for all
paired apps together; what the owner pays at the terminal, with the owner's own key,
neither counts nor is stopped. See
[spend bounds](SPEND_BUDGET_GRANTS.md#spend-bounds-spend). An rc27 binary refuses
a config that has the section, so remove it before any rc27 binary reads the
config; a weekly budget approved above the defaults then authorizes nothing
there.

**Scripts** (#842). `POST /api/v1/payments/send-onchain` requires `request_id`, and
`POST /api/v1/payments/open-channel` requires `operation_id`: a UUIDv4 you repeat on every
retry. Without it the answer is `400` and nothing is sent. A fee above one tenth of the
amount must be accepted with `max_fee_sats` or `max_funding_fee_sats`; `dry_run: true`
shows it. A calendar message without `max_total_msat` pays at most 100,000 msat per
person. An rc27 binary refuses a config with `max_onchain_fee_rate_sat_per_vb`.

**Home boxes: remove `[api] jwt_secret`** (#844). A box started with `--home`,
`--remote-unlock` or `--local-owner-device` stops with `HOME_SESSION_SECRET` while the line
is there. Remove it before the upgrade; paired devices then sign in again.

**A box that `konsensus move-home` locked** (#840). A journal from v0.3.0-rc10 to rc27 is
read and goes on. See [move-home](operations/move-home.md).

**Starter hubs.** `[starter_hub] enabled = true` now refuses to start with
`starter_hub_requires_lightning_settings` unless `[lightning]` has
`hub_only_channels = false` and `forward_to_private_channels = true` (#816). Set
both before the upgrade.
The new `admit_without_invite` (#833) is off by default; a hub that sets it, or
`max_uninvited_opens_per_hour` or `uninvited_slot_minutes`, must remove them
before an older binary reads the config. The default `max_concurrent_opens` is
now 8 (was 4): set 4 to keep the earlier limit.

**Three days' pause after a change of owner key.** Adding or removing an owner
device key after setup now also stops every approved invoice payment for three
days of running time, whichever device approves (HTTP 409
`approval_key_cooldown`). A single owner device cannot approve its own budget,
first contact or invites either, and a budget it approved itself stops paying. The
key from setup does not count. A box set up before rc27 begins this pause once,
at its first start with rc27 or later. `konsensus device confirm-owners` ends
that one where there is an owner console; a box run from an app alone waits it
out.

**Owner-visible behaviour.** Cancelling a pending invite now also withdraws the
admission it gave, and accepting one dials the inviter at once (#817, #821,
#824). A send right after two contacts connect waits up to 5 seconds for the
session instead of failing (#822). `GET /api/v1/peers` gains the optional
`proven_ln_pubkey` (#828). `start --exit-with-parent <pid>` is for an app that
runs the node as its child; leave it out of services (#829).

**From rc26 or older.** Follow [rc26 → rc27](#rc26--rc27) as well: the first
start writes the pairing store as v9, which rc26 refuses, and that section's new
settings, mainnet start refusals and payee binding all apply. From rc25,
migration 043 runs once; from rc24 or older, 040, 041 and 042 run first.

Prefer rolling forward. No rc28 → rc27 retained-node rollback rehearsal is
recorded. Existing [rollback constraints](#rollback-constraints) remain.

## rc26 → rc27

rc27 adds no SQL migration, but its first start writes the pairing store as
**v9** (#696). End calls and reconcile pending payments using their existing
operation IDs before stopping BitSov. Take a consistent backup of the complete
data directory, including `pairing/clients.json`, and, when used, the
PostgreSQL database. Verify the future signed artifact, stage it beside the
retained binary, and check that `--version` reports `konsensus 0.3.0-rc27`.
Switch the binary and restart with the same config, data and normal owner
controls. Do not re-run `init`.

**Pairing storage v9.** The v9 store adds the owner device key history and
weekly budgets approved by an owner device. rc26 and older binaries refuse a v9
store ("written by a newer node") instead of dropping them, so this is the
rollback limit of rc27: keep the backup and roll forward.

On a box started with `[pairing] unattended_device_approvals = true`, the first
start after the upgrade begins a 3-day pause of device approvals: the store did
not record when its owner devices last changed. Use the console during that
time, or end that pause after checking the list with
`konsensus device confirm-owners`. The pause counts the node's running time,
not the clock. The owner device record and device-approved weekly budgets are
sealed with a key derived from the owner key; a start without device approvals
cannot seal them, so if such a start changes them, the next start with device
approvals pauses in full or removes the weekly budget (the owner approves a new
one). See [password input](operations/password-input.md#unattended-box-device-approvals-from-a-stored-password).
A fresh `konsensus init` now writes `unattended_device_approvals = true` (not
for the cloud tier); existing configs without the line keep it off.

**New settings.** Both are optional; an rc26 binary refuses a config that sets
either, so remove them before any rc26 binary reads the config.

- `[calls] max_renewed_call_minutes` (1 to 240, default 120) caps the minutes
  one call may last once a paired app renews its hold through the new
  `POST /api/v1/calls/renew` (#697, #699). A renewal past it is refused with
  `call_total_cap`.
- `[payments] allow_unbound_invoice_payee` (off by default; only a literal
  `true` turns it on) (#769). See the payee binding below.

**Mainnet start refusals.** On mainnet, `start` now refuses, with
`mainnet_liquidity_not_allowed` and whatever `allow_mainnet` says, an enabled
`[lightning.lsps2_service]`, a `[lightning.liquidity]` provider that is enabled,
selected or trusted without our anchor reserve (`trust_no_reserve`), and an
enabled `[starter]` or `[starter_hub]` (#793, #795). Signet and regtest are
unchanged. Remove those settings before a mainnet start.

**Contacts on older nodes.** Every invoice an rc27 node issues to a peer
carries an optional `payee_binding`, and `LightningInfo` carries optional
route hops and an optional Lightning key proof (`ln_key_sig`) (#720, #769);
older nodes ignore the new fields. An rc27 payer pays a contact's invoice only
to a Lightning key the contact's identity signed: an invoice without a binding
is paid only to a signed key already on record, otherwise it is refused with
503 ("contact must update") and nothing is paid (#769). Upgrade both ends of a
pair. Turn on `[payments] allow_unbound_invoice_payee` only for contacts that
cannot update yet; it lets a missing binding through, logged and counted, and
never an invalid binding or a different payee.

**Owner-visible behaviour.** A paid message, file or calendar send is priced at
the recipient's price, never this node's own tariff: compose asks the contact,
and with no answer refuses with HTTP 409 `peer_price_unknown` and nothing paid
(#728, #742, #792). A single-recipient chat to a contact that has not admitted
this link pays the contact's signed admission quote by invoice, within the
caller's caps or grant (#785); the owner's uncapped send keeps the 409. Send
replies carry `paid`, true only when money settled (#802). Token scope `read`
is split into `wallet_read` and `messages_read`; an existing non-agent token
that holds `read` keeps both (#807). A removed contact no longer comes back
after a restart (#809), and a `bitcoind` node no longer reports `money_ready`
false on a quiet chain (#810). A call offer may set the optional
`max_total_hold_msat` (#811).

**From rc25 or older.** The `v0.3.0-rc26` tag includes migration **043**
(held delivery, #671), although the rc25 → rc26 section below says rc26 adds
none. First start of rc27 on rc25 data applies 043 once, on SQLite and
PostgreSQL. There is no down migration and no rollback to rc25 on that data has
been rehearsed. From rc24 or older, the rc25 migrations 040, 041 and 042 run
first; follow [rc25 → rc26](#rc25--rc26) and [rc24 → rc25](#rc24--rc25) as
well.

Prefer rolling forward. No rc27 → rc26 retained-node rollback rehearsal is
recorded. Existing [rollback constraints](#rollback-constraints) remain.

## rc25 → rc26

rc26 adds no migration and changes no storage format, so from rc25 the upgrade
is a binary swap. End calls and reconcile pending payments using their existing
operation IDs before stopping BitSov. Take a consistent backup of the complete
data directory and, when used, the PostgreSQL database. Verify the future
signed artifact, stage it beside the retained binary, and check that
`--version` reports `konsensus 0.3.0-rc26`. Switch the binary and restart with
the same config, data and normal owner controls. Do not re-run `init`.

**New switch, off by default: `[calls] call_hangup_invoice_v1`.** It acts only
between two nodes that both turn it on (each advertises it only while it is
on); with it off at either end, hangups are paid as on rc25. Leave it off while
you upgrade. Turn it on for a pair only after both nodes run rc26 and a paid
call between them works. See the changelog for what it changes.

**From rc24 or older.** First start of rc26 on rc24 data applies the rc25
migrations **040, 041 and 042** once, in order, on SQLite and PostgreSQL. Take
the backup above before that first start, and follow [rc24 → rc25](#rc24--rc25)
as well (and, from rc23 or earlier, the older sections below). After those
migrations, running rc24 or older on the data is unsafe: there is no down
migration, and no rollback to rc24 has been rehearsed.

Prefer rolling forward. No rc26 → rc25 retained-node rollback rehearsal is
recorded. Existing [rollback constraints](#rollback-constraints) remain.

## rc24 → rc25

End calls and reconcile pending payments using their existing operation IDs
before stopping BitSov. On restart, rc25 ends a callee's previously attached
live call with a hangup, and the remaining prepaid coverage on that call can no
longer be used (#574). Take a consistent backup of the complete data directory
and, when used, the PostgreSQL database. Retain config, wallet/channel,
pairing, session and operation state together. Leave separately managed
Lightning services running. Do not re-run `init` or rewind current state to an
older copy.

Verify the future signed artifact for the correct platform, stage it beside
the retained binary, and check that `--version` reports `konsensus 0.3.0-rc25`.
Switch the binary and restart with the same config, data and normal owner
controls. First start applies the forward-only migrations **040, 041 and 042**
on SQLite and PostgreSQL: durable call media teardown records (#574), the
caller's current offer per call (#586) and free-reply receipts on the call row
(#613, #616). Pairing storage remains **v8**; the new pairing fields are
optional. Nodes coming from rc23 or earlier must also follow
[rc23 → rc24](#rc23--rc24) and, from rc22 or earlier, [rc22 → rc23](#rc22--rc23).

**Mainnet refusal at start (#581).** `start` refuses a mainnet
`[lightning] network` with `mainnet_not_approved` unless `[node] allow_mainnet
= true` is set by hand; `starter_hub.allow_mainnet` does not count. An existing
mainnet config, including a start with no config file, is refused until that
key is added. `start` also refuses a known public server on another network
than `[lightning] network` before any network I/O, and the runtime source
check reports `chain_network_mismatch`. Check `[lightning] network` and the
`[chain]` URLs before switching. A CLN `[lightning] network` now reads the same
way as an LDK one, so a value such as `Signet` maps to `signet` (#589).

**New switches, all off by default.** Anything but a literal `true` leaves
each one off, and nothing changes unless you set it:

- `[calls] call_continuity_v1` keeps an admitted call through its grant's
  expiry or renewal, paid only from the hold pinned at admission (#612, #622).
- `[calls] call_reply_free_v1` makes the answer or decline to a ringing call
  free, only when the caller's node also advertises `call_reply_free_v1`.
  Every other reply is paid as before (#613).
- `[pairing] standing_allowance_v1` lets `pair-ticket --allow` attach a
  standing allowance to one pairing (#614).
- `[pairing] unattended_device_approvals` loads the owner's approval verifier
  on a box with an encrypted seed and its unlock secret in an owner-only file
  or descriptor (#508). Read [the trade](operations/password-input.md#unattended-box-device-approvals-from-a-stored-password)
  first.

`GET /api/v1/status` lists `call_continuity_v1`, `call_reply_free_v1` and
`standing_allowance_v1` only while they are on. An older binary refuses a
config that sets any of these keys or `[node] allow_mainnet` (`[calls]`,
`[pairing]` and `[node]` reject unknown fields); remove the lines before
downgrading. A config saved with a setting off does not contain it.

**Both nodes and the app.** Message payments by keysend now go only to a
Lightning key the contact's identity signed (#440). A contact on rc24 or
earlier that advertises an unsigned key is refused with "contact must update",
and the payment does not fall back to an invoice. An older node can still pay
an rc25 node. A newcomer onboarding against an older inviter waits until the
inviter updates. Update both nodes before paid messages in both directions.
Device-signed relation intents are bound to the pairing epoch
(`bitsov-relation-intent-v2`); v1 signatures are refused (#478). Call invites
now wait up to 15 s for a paired device before ringing, and end with
`call_not_reachable` when no device receives them (#586). A call block invoice
is minted only at the callee's current, floored minute price; the caller treats
`call_price_changed` as terminal (#496, #604). As for rc24, update both nodes
before paid calls and do not run paid calls while versions are mixed.

**Owner API clients.** Every message or call send to a peer without an open
session (first contact or re-admission) now needs an explicit
`max_total_msat`; without it the owner's key gets `409 price_cap_exceeded`
with `total_cap_required` (#578). A value of 0 means pay nothing new. A pending
elevation request reads as `granted` only when a live owner window covers every
term it asked for (#620). The unauthenticated `GET /api/v1/bootstrap/state`
reports `network` when the backend states one (#443).

After start, inspect migration logs and keep every completion marker. Check
`node_version`, health, identity, contacts, channels, chain source and
`money_ready`. Initial wallet sync alone does not establish payment readiness.
Resolve `chain_unavailable` by restoring source availability and freshness
before priced work. Read session state on both peers and confirm a message in
each direction on signet. Reconcile pending results before retrying.

Prefer rolling forward. After rc25 first opens the retained data, do not run
rc24 or older on it: there is no down migration for 040–042 on either
database. Never delete migration rows or completion markers to make an older
binary start. Existing [rollback constraints](#rollback-constraints) remain.
No rc25 → rc24 retained-node rollback rehearsal is recorded. See the
[rc25 operator checklist](releases/v0.3.0-rc25.md#4-retained-nodes-rc24--rc25)
for the complete upgrade sequence and remaining release gates.

## rc23 → rc24

End calls and reconcile pending payments using their existing operation IDs
before stopping BitSov. Take a consistent backup of the complete data directory
and, when used, the PostgreSQL database. Retain config, wallet/channel, pairing,
session and operation state together. Leave separately managed Lightning
services running. Do not re-run `init` or rewind current state to an older copy.

Verify the future signed artifact for the correct platform, stage it beside
the retained binary, and check that `--version` reports `konsensus 0.3.0-rc24`.
Review tier consistency, API bind settings, optional media settings and the
configured source with `chain-tip` without changing or accepting it implicitly.
Switch the binary and restart with the same config, data and normal owner
controls. There are no new SQL migrations or stored-format changes since rc23;
the forward-only migrations and encrypted record markers from rc23 still apply.
Nodes coming from rc22 or earlier must also follow [rc22 → rc23](#rc22--rc23).

Inspect migration and aggregate record-upgrade logs; retain every completion
marker and investigate unreadable or unwritable data. Check `node_version`,
health, identity, contacts, channels, chain source and `money_ready`. Initial
wallet sync alone does not establish payment readiness. Resolve
`chain_unavailable` by restoring source availability and freshness before
priced work. Read session state on both peers and confirm a message in each
direction on signet. Reconcile pending results before retrying.

A paid call now ends after the callee's app connection is lost, including a
brief network interruption, when the callee's node records the disconnect.
The cutoff runs on the callee's node and requires rc24 there. With an rc23
callee, the old behaviour remains and the caller can pay further blocks.
Update both nodes before paid calls; do not run paid calls while versions are
mixed. After both nodes are upgraded, wait until both report payment-ready
(`money_ready` is true) and their channels are usable before the paid check.
Then check a call and its closing result within the configured cap. Keep the
upgraded data intact.

If the callee's node cannot record the disconnect, either because the write
still fails after its retries or because the node stops before the write,
the call can stay live without media until it expires unpaid. The caller can
keep paying for blocks meanwhile. Hang up from the caller side as soon as
audio stops and reconcile any further paid blocks. A pending disconnect is
not replayed after a restart; durable replay is planned for a later release.

A media-drop hangup does not notify the peer; after a recorded cutoff, the
peer's node ends the call at the next refused renewal, observed at about
66 to 67 seconds. Keep unresolved operation IDs and reconcile results
before further spending. Prefer rolling forward; existing
[rollback constraints](#rollback-constraints) remain. No rc24 → rc23 retained-node
rollback rehearsal is recorded. See the [rc24 operator checklist](releases/v0.3.0-rc24.md#4-retained-nodes-rc23--rc24)
for the complete upgrade sequence and remaining release gates.

## rc22 → rc23

rc23 includes forward-only storage upgrades and session recovery changes. Stop
BitSov after ending calls and reconciling pending operations by their existing
IDs. Take a consistent backup of the complete data directory and, when used,
the PostgreSQL database. Retain config, wallet/channel, pairing, session and
operation state together. Do not re-run `init` or rewind a live node to an
older snapshot after it has written new state.

Stage the future verified signed binary beside rc22 and confirm
`konsensus 0.3.0-rc23` before switching. Start with the retained config and data;
leave separately managed Lightning services alone. Correct any mismatch between
`tier` and `[network].tier`. An existing non-loopback API bind now requires
`[api].allow_non_loopback_bind = true`; remote access still requires a loopback
API. Review optional call-media limits and `accept_third_party_tip` before
adding them: older binaries reject unknown keys. Use `chain-tip` to inspect the
configured source without changing it or accepting a third-party source.

First start applies migrations **033, 038 and 039** on SQLite and PostgreSQL
and begins the [encrypted record upgrade](#location-bound-storage-records-after-rc22).
Keep the completion markers. Inspect aggregate migration and record-upgrade
logs and investigate unreadable or unwritable fields. Pairing storage remains
**v8**, which does not establish compatibility with an older binary. Check
`node_version`, health, identity, contacts, channels and `money_ready` before
priced work. Resolve `chain_unavailable` by restoring source availability and
freshness; initial wallet sync alone does not establish payment readiness.

Recovery may hold new sends with `session_handover` and defer an unreadable paid
envelope. Retain and retry the existing operation ID after recovery; do not
create a new paid operation to resolve an uncertain result. Mixed rc22/rc23
deferred messages can stall after **10 attempts**. Reconcile payment and delivery
on both peers; upgrading neither confirms delivery nor refunds earlier payments.
Mixed-version and retained-node rehearsals for the complete rc23 candidate
remain outstanding.

Prefer rolling forward. After rc23 first opens the retained data, do not run
rc22 or older on it. There is no in-place downgrade for the migrations or record
format. Crossing migrations 038/039 on SQLite requires restoring pre-upgrade
`konsensus.db` under a separately established consistent-state recovery plan;
a database-only rewind beneath newer wallet/channel or session state is not
supported. PostgreSQL also has no down migration. Never delete migration rows
or completion markers to make an older binary start. Follow the existing
[rollback constraints](#rollback-constraints) and the
[rc23 operator checklist](releases/v0.3.0-rc23.md), including its detailed
[rollback and recovery steps](releases/v0.3.0-rc23.md#5-rollback-and-recovery).
This preparation records no rc23 → rc22 rollback rehearsal.

## Location-bound storage records (after rc22)

The encrypted record format is **forward-only**. New writes bind encrypted
fields in messages, peers, rooms, files, outbox operations and channel/payment
operations to their table, column and row ID. Cached message plaintext and
persisted sessions use the same location binding. The background pass converts
readable fields before persisting a local completion marker. After that marker
exists, unbound v1 records are refused, including after a restart. The cache and
session cutoff also remains effective across storage-mode changes.

Fields are converted independently. A corrupt optional message cache is cleared
so it cannot prevent readable message content from upgrading. Invalid file data
is retained and still rejected; readable file names and MIME types are upgraded
so metadata reads and listings continue to work. Other unreadable fields are
retained for recovery. The log reports table names and aggregate unreadable,
unwritable and discarded-cache counts, without record IDs or field contents.

SQLite snapshot comparisons account for TEXT/BLOB storage classes. After a
rejected swap, including a row data or constraint rejection, the pass rereads
that row once: an unchanged snapshot is reported
as unwritable rather than retried forever. Such blocked rows are retained and
may require recovery after cutoff. A changed snapshot or an operational database error
still defers completion and retries with exponential backoff, from one minute
to at most one hour; ongoing writes can therefore delay completion. Held call
messages are included in maintenance while hidden from ordinary message reads.

Retain the latest complete data directory, including the completion markers.
Do not delete a marker or restore an older database beneath it to re-enable old
records. Do not run rc22 or an older binary on this data: migration 033 is a
separate schema fence, and the encrypted record wrapper alone is not a
binary-version fence. On SQLite, those binaries refuse the database at start
with `migration 33 was previously applied but is missing in the resolved
migrations` (sqlx `VersionMissing`). Released PostgreSQL binaries (rc22 and
older) have no such check: they skip migration versions they don't know and
start anyway, so never run them on this data. Recover by rolling forward using consistent
state, following the existing channel and ratchet rollback constraints.

Only the encrypted fields are bound. Plain sibling columns (for example file
associations and hashes, room creators, and operation state) are outside this
binding, except for message-envelope fields checked through the message ID.
Recovery shards and whitelist backups retain their separate existing formats.
The format version is authenticated in the AAD; no trusted per-record generation
counter is included. Replaying an older valid ciphertext at the same location
can still succeed, so this change does not prevent same-record or whole-database
rollback by an attacker with write access.

Library defaults accept v2 only. Embedders migrating v1 data must explicitly
supply a data-directory policy to storage, cache and session constructors, run
the format upgrade, and retain its marker across restarts.

## rc21 → rc22

An E2EE send now saves its advanced send chain before the ciphertext leaves the
session; if the save fails, nothing is sent (#519). Session setup applies
stricter consistency checks to the keys it receives (#520). File sends report
the routing fee actually paid (#521). There are no new SQL migrations or pairing-store or peer-store schema version changes since rc21;
pairing storage remains **v8**, and stored session state keeps its format.
Retain the latest data directory, config and encrypted seed; do not re-run
`init` or restore a historical snapshot. Existing rollback constraints still
apply. This change does not extend to a database restored from an older copy.

Operators stop BitSov, switch its binary and restart with the same config and
data. No config change or grant re-issue is needed. A node running rc20 follows
[rc20 → rc21](#rc20--rc21) too.

A send the node cannot save is now refused with `not_dispatched`, reason
`session_save_failed`, before any payment for it. An admission already settled
in the same call stays settled and is reported as paid, with the same reason.
In a room or calendar fan-out, that recipient is skipped and nothing is paid to
it. When this reason appears, check disk and database health.

An rc22 node refuses a prekey bundle or session init that fails the stricter
checks. It logs a warning and adds no reply frame, so that peer gets no new
session from it. If a session with a contact does not form after the upgrade,
read the node log.

`POST /api/v1/files/:id/send` now returns optional `fee_paid_msat`. It is omitted
when any component fee is unknown and on backends other than LDK; absence does
not mean zero.

The diff from rc21 changes no frame, envelope, ratchet message, prekey bundle or
session init format. One-time prekey id values change; the field and its type do
not. From the source, the bundles and inits an rc21 node builds pass the stricter
checks, so rc21 and rc22 should interoperate. The source supports this
reading, and it was also run on regtest (below); not on real hardware.

Mixed rc21 and rc22 operation: tested on regtest at `9c923c98`. Upgrade in place
in both id orders, fresh sessions and file sends to and from rc21 passed. Not run
on real hardware.

Rollback from rc22 to rc21: tested on regtest in both id orders. rc21 started on
the candidate's data, and chat, calls and files passed. The earlier guidance that
prefers rolling forward stands.

To roll back rc22 → rc21:

1. Get rc21's binary and verify it the same way, against the `SHA256SUMS` of
   release `v0.3.0-rc21` (same release key). `--version` prints
   `konsensus 0.3.0-rc21`.
2. Let calls end. Stop only BitSov.
3. Keep the data directory, config and encrypted seed as they are. rc22 adds
   no SQL migration, config key or storage format since rc21, so rc21 reads
   what rc22 wrote. Do not re-run `init` or restore an older snapshot.
4. rc21 refuses a `konsensus.toml` key it does not know. If the config was
   changed after the upgrade, for example for a later build, put back the copy
   you kept before upgrading first.
5. Put rc21 at the path your service runs and start it with the same config,
   data and options.
6. If you run two nodes that talk to each other, roll back one at a time and
   let the first reconnect before restarting the second: two nodes that
   reconnect at nearly the same moment can end up on different sessions (known
   limit below).
7. Check as after an upgrade: `/api/v1/health`, contacts and channels, and a
   message in each direction.

This applies only to data that rc22 or rc21 last ran on. Data a later build
has used can carry migration 033 and the location-bound record format
([above](#location-bound-storage-records-after-rc22)). On SQLite, rc22 and
older refuse a database with migration 033 at start. Released PostgreSQL
binaries (rc22 and older) do not: they skip migration versions they don't know
and start anyway. Never run them on a PostgreSQL database that a later build
has used.

Not included: call cutoff is not yet verified on real hardware, and this release
does not fix the other open reports.

Known limit, also present in rc21: If a link drops during a call and both nodes reconnect at nearly the same moment,
the two nodes can end up on different sessions. Messages and call minutes sent
then can be paid for and not read. It can clear within about a minute; otherwise
follow the steps below. This release does not change it, and a fix is planned.

If messages stop being read after a dropped link:

1. Stop sending; a send can be paid for and not read.
2. Restart one node with its existing config and data, and allow up to about 90
   seconds; early sends may fail with nothing paid.
3. In any app that reports a pending result, use Check pending result.
4. In any app that still shows the call, use End call, or Hang up while the
   call still shows as live.
5. Check that messages are read in both directions, then call again.

Amounts already paid for messages or minutes that were not read are not refunded.
Tested on regtest on this release and on rc21, by calling the app's host
functions, not on real hardware.

Also present in rc21 and rc22: after a reconnect, one node can be left without
an E2EE session. If that node holds the lower id, it stays stuck until a new
connection. The fix is on main (#514) and not in either signed release; see
[recovering a stuck E2EE session](operations/e2ee-session-recovery.md).

Follow the [rc22 signing and node checklist](releases/v0.3.0-rc22.md).

## rc20 → rc21

rc21 fixes app-grant call spending and closing signals (#493, #498). There
are no new SQL migrations or pairing-store or peer-store schema version
changes since rc20; pairing storage remains **v8**. Retain the latest data
directory, config and encrypted seed; do not re-run `init` or restore a
historical snapshot. Existing rollback constraints still apply.

Existing app grants bind calls at their stored **6,000 msat per payment**
until re-granted. Re-issue each app client's grant with
`konsensus grant --op <op>`. With no `--per-call`, the client's proposed
per-payment value is signed, capped at the budget; pass `--per-call <sats>`
to set the limit explicitly, and review the value shown before signing.
The owner now sees and signs the real per-payment value; paid messages,
files, rooms and admission still use the lower of that value and 6 sats.
Calls use the signed value and their pinned per-block ceiling, with the
offer bounded by its own cap. Every draw re-checks the signed value.

Set `[calls] max_call_minutes` so a call's hold fits typical app budgets.
For example, use **10 minutes for a 500-sat grant at 10 sat/min**; the
default 60-minute hold would exceed that budget even before fees. Allow
room for routing fees, the offer and the closing allowance. The closing
signal is paid by the call's grant, with its allowance reserved outside
the caller's hold consent (`max_hold_msat`); it still counts against the
grant's budget and available liquidity. An offer may also set the optional
`max_total_hold_msat` ceiling to bound that whole reservation, closing reserve
included, before anything is paid. Omitting it preserves the minutes-only
`max_hold_msat` behavior. A refused closing payment leaves
the call ended without an owner debit.

PostgreSQL in rc21 (and rc22) does not refuse a database whose
`_konsensus_migrations` rows include a version the binary does not know: it
skips that version and starts. Only SQLite refuses that case
(`VersionMissing`). The PostgreSQL check (`FutureSchema`) came with #504, on
main after rc22, and is not in any signed release. Do not run an older binary
on a newer PostgreSQL schema, and do not delete migration history to make one start.

Follow the [rc21 signing and beta-node checklist](releases/v0.3.0-rc21.md).

## rc19 → rc20

rc20 adds M6 paid calls and the onboarding/pairing work merged since rc19.
SQL migrations **031** and **032** (starter requests and queries, signet,
off by default) and **035**, **036** and **037** (call blocks, the Unpaid
notice and call-block invoice provenance) run on first start. They are
additive and have no down migration. Keep a consistent database backup
before upgrading. Do not downgrade; roll forward on the migrated database.
On SQLite, an older binary refuses startup when the database records a
migration version the binary does not know (`VersionMissing`). The
PostgreSQL backend in rc20, rc21 and rc22 has no such check and would start
on the newer schema; the check (`FutureSchema`) came with #504, after rc22,
and is not in any signed release.

Migration **035** ends every in-flight live call;
restart calls after the upgrade (their replay tombstones are kept and no
unpaid media interval is granted). The two sections below cover the call
ledger and invoice bindings in detail.

## Call-block invoice provenance (migration 037)

Migration **037** adds invoice-hash bindings to `(peer, call_id, seq)` on
SQLite and PostgreSQL. It is additive and idempotent, with no down migration.
Keep a consistent database backup before upgrading. Do not downgrade; roll
forward. On SQLite, an older binary that does not know version 037 refuses
the upgraded database (`VersionMissing`). A released PostgreSQL binary
(rc22 and older) does not refuse it and would start; only builds that include
#504 (none signed yet) refuse an applied version they do not know
(`FutureSchema`). Do not run an
older binary on the upgraded database, and do not delete migration history
or invoice bindings to make one start.

## Call reservations (#460)

`[calls] max_call_minutes` defaults to 60 and accepts 1–240. It sizes the
paired-app block reservation and caps outgoing paid media duration; the cap is
included in call reservation status. Existing holds keep their original cap
(240 minutes for holds written before the setting existed).

Pre-#460 binaries cannot parse a ledger while call holds or retained receipts
exist. Downgrade is unsupported until all calls end, unresolved payments are
reconciled, and the new binary has pruned the finished receipts and call-row
tombstones after at least 24 hours. Remove `calls.max_call_minutes` from config
before using an older binary. Do not remove ledger data to force a downgrade.
See [call spending and downgrade details](v2/API_CALLS.md#paired-app-call-spending-m6-n3).
No SQL migration is introduced.

## rc18 → rc19

rc19 is rc18 (`20c6449e`) plus #330, #332, #333, #334, #335, #337, #339,
#340, #341 and #342. See the [rc19 signing and beta-node checklist](releases/v0.3.0-rc19.md).
Retain the latest data directory, config and encrypted seed; do not re-run
`init`. Review the two startup changes below before replacing the binary.

### Breaking change: argv secrets require explicit opt-in (H2, #340)

Secret-valued `--password`, `init/restore --encrypt <password>`,
`restore/approve-replacement --mnemonic <words>`, and nonempty
`node-id/sign-challenge --passphrase <secret>` now refuse execution unless
`--insecure-argv` is explicit. Even with opt-in, a warning is printed to stderr.
Migrate launchers to `--password-fd N` (preferred), `--password-file PATH`
(a regular mode-0600 file), or the interactive prompt. For BIP-39 passphrases,
use `--passphrase-fd N`; use a separate descriptor from the seed password.
Omitting a BIP-39 passphrase changes the derived identity, so do not drop it.
For recovery phrases, omit the argv phrase and use the prompt. A
`--mnemonic PATH` filename on `node-id`/`sign-challenge` is not an argv secret.
The owner-token helper forwards its legacy password variable over stdin,
not argv. See [password input](operations/password-input.md) for exact contracts.

### Dedicated config parent directory required (#337)

The config's parent directory must be a **dedicated directory owned by the
node user**. On Unix it is forced to **0700** before the owner control socket
is bound; the socket is restricted to **0600**. Startup refuses if the
required permissions cannot be enforced. Do not put `konsensus.toml` directly
in `$HOME` or a shared directory: the parent itself is restricted.
Before restarting, check the service account and ownership of container or
mounted volumes. If relocating the config, move the retained node directory
as a unit and update the service's config path; preserve its seed, wallet,
channels and stores. Do not initialize a fresh directory to bypass a refusal.

### API, channel operations and storage

Host/Origin checks now gate local token issuance, local-only reads and
WebSocket admission (#339); native clients without Origin remain supported.
Check browser/proxy Host and Origin configuration when local access is refused.
Wildcard and `null` CORS origins are rejected; query tokens are omitted from
HTTP traces and WebSocket subprotocol tokens are preferred (#337).

For LDK, channel opens expose a decimal-string `user_channel_id`, hex
`channel_id` and `funding_txo`; use `user_channel_id` as the stable identifier
(#330). Other backends return null for `user_channel_id` and retain their
native `channel_id` formats.
SQLite and PostgreSQL migration **030** adds `channel_open_operations` (#332,
implementing #331). Clients can send an optional UUIDv4 `operation_id` and
reuse the same ID and parameters on retry; different parameters return
`409 operation_mismatch`. Requests without an ID retain their prior behavior.
Recording completes after HTTP disconnects; on retry, crash-left pending
operations older than ten minutes are reconciled against channels without
redispatch. Proven LDK pre-dispatch refusals release the ID (#334).
Do not create a fresh operation ID to bypass an uncertain result: inspect
channels and reconcile first. See [channel-open operations](ops/funding-fees.md).

LND settled dispatch amounts must match the invoice; missing/mismatched amounts
fail without releasing the budget reservation. Settled zero amounts and
satoshi-to-msat overflows are rejected (#342). Reconcile an uncertain payment
before retrying. #335 updates the modern WebPKI verifier/root lines and vendors
electrum-client; documented legacy SQLx/test-only exceptions remain.

### Rollback constraints

Pairing remains **v8**, with no new pairing-store or peer-store schema version.
Migration 030 is new SQL state; rc18 lacks channel-open operation tracking and
interrupted-operation reconciliation. Do not assume safe rollback or replay
pending opens against rc18. Preserve the latest state, resolve pending operations
and prefer rolling forward. Never restore an older wallet/channel or pairing
snapshot. Existing fences remain: **no rc16 or older on a v8 pairing store**,
and **no rc14 after running with embedded LDK**. On Umbrel, touch only BitSov's
binary/service/data, never Umbrel's own LND or wallet.

## rc17 → rc18

rc18 is rc17 (`ce7fb53`) plus #321, #322, #323, #324, #326, #327 and #329.
Replace the binary, retain the data directory and config, and start as before.
No SQL, pairing-store or peer-store schema version changes, data migration or
required config edits are introduced. Pairing storage remains **v8**. The
existing fences still apply: no rc16 or older on a v8 pairing store, and no
rc14 after running with embedded LDK. See the
[rc18 signing and beta-node checklist](releases/v0.3.0-rc18.md).

### Optional liquidity and channel-push settings

The new `trust_no_reserve` key belongs to each
`[[lightning.liquidity.providers]]` entry and defaults to `false`. Existing
configs keep reserve trust off. Set it to `true` only when you trust that provider
to confirm closing transactions. It takes effect at startup only when liquidity
is enabled and that provider is selected. Switching providers requires restart.

The waiver applies only to inbound anchor channels whose **full funding amount
is at most 200,000 sats per channel**, not an aggregate cap per peer. Larger
inbound channels and all outbound channels retain the normal local reserve
(default 25,000 sats per channel). With #329, **every inbound or JIT channel
must be an anchor channel**, including on the hub: it must have the reserve
available or qualify for the selected-provider `trust_no_reserve = true`
waiver. A 200,001-sat inbound anchor channel exceeds the waiver cap, so the
reserve check refuses it on an empty wallet; LDK's non-anchor downgrade retry
is also refused by anchor-only admission. External peers that can only open
non-anchor channels are refused. See the
[inbound handler](../vendor/ldk-node/src/event.rs) and
[anchor-only patch notes](../vendor/ldk-node/BITSOV-PATCH.md#anchor-only-inbound-admission-2026-10-20).
Force-close still requests broadcasting the latest commitment;
fee-bumping is skipped only while live channel details prove eligibility.
Missing details fall back to local fee-bumping, even for a previously waived
channel, so the waiver does not promise that local close fees are never spent.
See [liquidity configuration](LSPS2-LIQUIDITY.md).

The owner channel-open API also accepts optional `push_sats`, capped at half
the channel amount. Omitted or null means no push; explicit pushes, including
zero, are rejected by unsupported backends before dispatch. This is an API
request field, not a config key. Existing unpaired Spend authorization still
applies; paired budget grants cannot open or push. No automatic onboarding
opens are enabled. Option-A N1/N4/N5 and the T4a starter policy target the signet
lane; this release does not approve mainnet sizes or policy. See
[initial balance push](ops/funding-fees.md#initial-balance-push).

### Recovery verification

#329's Option-A Phase 0 regtest proof accompanies the anchor-only fix and the
recovery reserve/waiver requirements. Recovery must verify a fresh channel
before normal startup: the verification store must see at least 25,000 sats of
available on-chain reserve, or the selected provider must have
`trust_no_reserve = true` for an inbound anchor channel funded with at most
200,000 sats per channel. Without visible reserve or a qualifying waiver,
verification cannot complete and normal startup remains fenced. See
[recovery verification requirements](v2/RECOVERY.md#4-verify-a-fresh-channel-before-normal-startup).

### Contacts and encrypted seeds

`konsensus node-id` can now decrypt `mnemonic.enc` using the same terminal,
`--password-fd` or `--password-file` sources as `sign-challenge`.
Argv secrets now require `--insecure-argv`; see [password input](operations/password-input.md).
The funding-address API reports the configured network, including signet;
`GET /api/v1/peers/export` now accepts Read scope.

For live admission, start with `--owner-control` and use `konsensus peer add`
under the same OS account with the running node's config. The contact is saved,
whitelisted and supervised without restart; an unreachable peer remains saved
and retried. A matching `[[peers]]` config entry overrides its saved address
at restart. Imports never overwrite existing peers (`skip_existing` is a
compatibility no-op); invalid entries are reported individually. Labels are
plaintext audit metadata. See [owner console admission](operations/home-node.md#add-a-contact-from-the-owner-console)
and [audit retention guidance](operations/LOGGING.md).

### Rollback to rc17

Keep the previous rc17 binary beside the staged rc18 binary. There is no new
schema downgrade fence between these two releases. Stop BitSov before switching
back and retain its latest data directory; do not restore an old wallet/channel
or pairing snapshot. Remove `trust_no_reserve` from provider entries before
starting rc17, even if set to false: rc17 rejects this unknown config field.
rc17 also lacks the new push API and restores its normal reserve policy; check
available on-chain reserve for channels admitted using the rc18 waiver before
rollback. Earlier forward-only fences remain in force. On Umbrel, operate only
on BitSov's binary, service and data: never touch Umbrel's own LND or wallet.

## rc16 → rc17: pairing storage v8

Relation-envelope identity support (`relation_envelope_id_v1`) writes
`pairing/clients.json` as **v8**. v2–v7 stores remain readable and migrate on
the next successful pairing-store write. Existing budgets, accounting, replay
nonces, breakers and expiries are preserved; envelopes without an identity
stay unknown (`null` in the API) until explicitly approved again. Each new
approval/renewal writes a fresh random ID atomically with its terms and nonce,
and retains that binding across restart.

This is **forward-only**, with no reverse migration. Older binaries refuse v8;
keep the latest store and upgrade forward. Do not lower the version, strip
identity fields or restore an older pairing file to bypass the fence. rc17
(`0.3.0-rc17`) is the first release that writes v8; this bumps the pairing
file schema, not the SQL database schema. Replace the binary, keep the data
directory, and start as before. A node on rc16 or older must not be started on
a data directory that rc17 has already written.

rc17 also fixes `konsensus sign-challenge` for encrypted seeds (#317), which
is needed to mint the owner token for `open-channel`. No config change is
required for either change.
API details:
[per-approval envelope identity](security/device-keys.md#per-approval-envelope-identity).

## rc15 → rc16

rc16 is rc15 (`87b02bc`) plus the test-only zip advisory triage. The rc15 tag
exists, but Cargo Audit failed and its release build was skipped; rc16 is the
first signed build of this content once the [signing checklist](releases/v0.3.0-rc16.md)
is completed. `paste` remains an allowed unmaintained warning; dependencies,
storage formats and migrations are unchanged from rc15. There is no additional
operator impact beyond the [rc15 release notes](releases/v0.3.0-rc15.md).

**Pilots still on rc14 upgrade directly to rc16.** Follow the complete
[rc14 → rc15 procedure](#rc14--rc15-procedure) below, including the retained-Pi
checks, using the signed rc16 artifact/checksums and expecting
`konsensus 0.3.0-rc16` wherever that procedure says rc15. All startup, backup
and rollback cutoffs apply equally to rc16: **no downgrade to rc14 after
running rc16 with embedded LDK**; preserve the latest state and roll forward.
There is no intermediate rc15 installation step.

### Historical rc15 preparation

**rc15 preparation (2026-10-14):** six merged PRs after `v0.3.0-rc14`
(`d55a88e4`): #301, #302, #303, #304, #306 and #307, plus
`fix/ldk-0.2.7-security`, `fix/ldk-node-071-backports` and
`fix/ldk-node-late-failure`. The candidate is `main` at
`3088c53cbb3f6b609545e93844f3d1eec84cbdea` plus the reviewed release/upgrade
docs and this security update on `docs/rc15-release-notes-security`. This
update changes documentation only; versions remain rc14. The release operator will select
the final rc15 release commit and tag/sign separately. See the
[signing checklist](releases/v0.3.0-rc15.md).
For nodes skipping releases, apply the earlier procedures first, then
rc14 → rc15. Historical sections describe their release's behavior; the rc15
pairing v7 and independent owner-device reset guidance supersede rc14's v6
and console-only reset descriptions.

## rc14 → rc15 procedure

**Read these security changes before replacing the binary:**

- Vendored `lightning` moves from **0.2.2 to 0.2.7**, bringing the funds-theft
  fixes **#5057** (commitment rollback) and **#5042** (underfunded LSPS2
  forwarding), and the **#4867 Electrum DoS fix**. The locked liquidity and
  transaction-sync companions also move to 0.2.7; both core and liquidity
  changes are required for LSPS2. See [Lightning evidence](security/ldk-0.2.7/README.md).
- Vendored `ldk-node` remains **0.7.0 with selected 0.7.1 backports**:
  **#1032** fails closed on ChannelManager read errors other than `NotFound`;
  **#899** rejects unauthorized nonzero skims on unregistered receives;
  **#1157** rejects unknown required custom TLVs before exposing claimability;
  **#1035** removes preimages from successful-send logs (receipts/events retain
  them). **possiblyrandom 0.2.1** restores default-feature OS entropy on
  supported targets; unsupported targets or OS failure can still yield zeros.
  See [backport evidence](security/ldk-node-0.7.1/README.md).
- Late `PaymentFailed` events no longer overwrite a successful outbound
  Lightning receipt or emit a contradictory failure event. Circular inbound
  HTLCs using an outbound hash are still rejected without changing that
  outbound payment's status. This includes the circular-payment part of
  **#1157**. A stale failure notification is not permission to repay; reconcile
  the persisted receipt. See [payment-status evidence](security/ldk-node-0.7.1/PAYMENT-STATUS.md).

**No downgrade to rc14 after running rc15 with embedded LDK.** New optional
fields persisted by Lightning 0.2.7 are skipped by 0.2.2 and dropped if it
rewrites the state. Read compatibility does not mean safe downgrade; the
existing LDK rollback rule already forbids it. Keep the latest state and roll
forward. Step 8's reviewed cutoff and narrow restoration exception for a
failed start before LDK remain unchanged; generation 3 does not make a
downgrade safe.
A `ReadFailed` / "Failed to read channel manager from store" start always
occurs after storage has opened and migrations have run, past step 8's
cutoff, so it never qualifies for this exception and you must never restore
the pre-swap backup because of it.

**If startup now fails closed:** look for
`Failed to read channel manager from store: <error>` in the LDK log
`ldk_node.log` in the storage directory. This
returns `BuildError::ReadFailed`; BitSov surfaces
`lightning backend error: failed to build LDK node: Failed to read from store.`
The latter can also
refer to other store reads, so use the log to identify the failing component.
Stop, preserve the latest state, and diagnose storage availability,
permissions or corruption. **Do not delete or replace the ChannelManager to
"fix" the error**, copy in an older manager, or initialize fresh state.
Only `NotFound` permits fresh manager creation; making retained state look
missing bypasses the protection and can endanger channel funds.

**On the hub, drain or inspect old queued LSPS2/JIT HTLCs before relying on
the fix.** HTLCs queued by the old LSPS2 code keep their unchecked amounts;
upgrading/restarting does not retroactively validate them. Account for these
flows during step 1's reconciliation. No deployed queue inspection or live
upgrade is recorded by the security evidence.

1. **Prepare the retained node and pre-swap backup.** Complete any seed
   encryption or rc14 maintenance described in step 4 before the final shutdown.
   Reconcile pending payments, message operations, channel opens and top-ups.
   Verify the released
   rc15 artifact and signed checksums under the [release policy](ops/RELEASE_POLICY.md),
   then stop the node cleanly. Before replacing or starting it, take a coherent
   pre-swap backup of the config and complete retained state, including pairing
   and grant records, transport pins, the database (including any SQLite WAL),
   current LDK state, heartbeat and safety markers. Include separately located
   database/state paths; PostgreSQL needs its own consistent database backup.
   Keep the verified rc14 binary with this backup. Protect the backup as secret
   node state; it is not a second runnable node. Do not start either binary
   between this final backup and replacement. If any node starts in between,
   stop cleanly and take a new pre-swap backup. Keep the live config/data on
   the same host/filesystem, and do not re-run `init`.
2. **Plan for pairing file v7 (#304).** rc15 reads v2–v6 stores and migrates
   `pairing/clients.json` to v7 on its first write, including device-reset
   history/generation and observed rolling refusals. Once written, **rc14 refuses v7**. There is no
   reverse migration: do not lower the file version, remove security fields,
   or restore an older pairing file by itself. For a v7 file, **do not follow
   rc14's refusal hint “remove the file to re-pair from scratch”**; preserve
   the file and use rc15. Existing grants and their restrictions are retained; upgrading does not replace a legacy grant.
3. **Keep embedded migrations enabled (#306).** Migration
   `029_operation_abandon.sql` is **forward-only** for SQLite and PostgreSQL.
   It adds `abandoned` operations and retention support; SQLite rebuilds the
   table while copying receipt metadata, CAS versions and opaque recovery bytes.
   Leave **`KONSENSUS_SQLITE_MIGRATIONS_DIR` unset**, including in the service
   environment, so the release binary applies its embedded migrations. An old
   override missing 029 fails validation; do not point at an rc14 migration
   tree, edit migration history or attempt a hand-written down migration.
4. **Check seed encryption and approval readiness (#302, #303).** New
   mnemonic-file encryption passwords cannot be empty or whitespace-only;
   init, restore, seed encryption and encrypted bootstrap reject them before
   mnemonic writes. Existing plaintext/encrypted files remain readable.
   Upgrading alone does not encrypt the seed. Before running `seed encrypt`,
   confirm your offline recovery-phrase backup is complete and readable, and
   record the new encryption password somewhere safe. The command shreds the
   plaintext seed file (overwrites, flushes and deletes it). If encryption is
   needed, stop the service and use `konsensus seed encrypt --config <path>`
   before step 1's final backup.
   For owner-console approval checks after installing rc15 in step 7, start
   with `--owner-control` and **type the seed password at startup**.
   The seed must be encrypted with no adjacent plaintext `.txt` copy.
   `GET /api/v1/pair/device-keys` exposes `device_approvals`: expect `enabled`;
   `seed_not_encrypted` means plaintext seed/copy, and
   `seed_password_not_typed` means an ineligible password source. Capability
   flags alone do not establish readiness. The explicit local-owner exception
   also permits `--password-fd` or authenticated remote unlock with
   `--local-owner-device` (`--home` includes it); `--password` and
   `--password-file` still do not qualify. Invalid explicit local-owner starts
   refuse before startup proceeds. Follow the
   [owner-console runbook](operations/home-node.md#enroll-your-first-owner-device)
   and [password-input guide](operations/password-input.md); never run console
   maintenance alongside the home service.
5. **Use independent owner-device authority (#301, #303, #304).** With client
   support, an enrolled owner can add another device over its own unlocked
   Noise tunnel using signed, five-minute, single-use tickets, owner-only SAS
   inspection and v2 delegation. Tickets are limited to five per rolling
   15 minutes node-wide. Keep an independent owner device available.
   `owner_device_approval_v1` allows spend-window and one-use first-contact
   requests, approved only by a different pairing's enrolled owner device on
   its own token and matching Noise session. Display/sign the exact node
   terms; a request grants nothing. Refresh the requester's token after spend
   approval to obtain spend scope. Pending requests expire and are lost on
   restart. Check the separate `owner_device_approval_breaker_reset_v1` flag
   before offering reset: a pairing cannot reset itself. Device resets require
   a current signed snapshot and are limited to three successful resets per
   grant per rolling day across restart. Reset preserves spent budget,
   pending/unknown reservations, expiry, payee restrictions and dedupe; it
   cannot authorize retrying an uncertain payment. Console reset remains
   available. See [owner approvals](v2/OWNER-APPROVALS.md#owner-device-approvals-v1).
6. **Reconcile abandoned operations (#306).** Clients supporting
   `message_operation_abandon_v1` can use
   `POST /api/v1/messages/operations/{id}/abandon` to fence an unused ID or a
   prepared/released operation proven unpaid. Late compose returns
   `operation_abandoned`; the tombstone survives recovery and compaction.
   Payment, admission-journal and wallet evidence prevent unsafe abandonment.
   A 409 contains the current receipt, including for an already abandoned ID:
   inspect it rather than assuming no money moved or retrying with a new ID.
   Proven-unpaid linked budget and orphan call reservations are released by
   recovery without reopening abandoned operations. See
   [durable operations](v2/EXACTLY-ONCE-OPERATIONS.md#abandoning-an-unused-operation-id).
7. **Replace, restart and inspect.** Install the verified rc15 binary and
   check `konsensus --version` reports `konsensus 0.3.0-rc15`. This docs branch
   itself still reports rc14; wait for the separately prepared release.
   Restart the same service, reconnect with the existing owner device/pins and
   unlock. Check owner status, chain sync, balances, channels, `channel_safety`,
   offline-safety diagnostics, grant/breaker views and `device_approvals`.
   Confirm migration 029 applied with this read-only query, using the actual
   SQLite database file resolved from the service's `[storage].path` (not a
   SQLite connection URL or the backup):

   ```sh
   sqlite3 -readonly /absolute/path/to/live/database.sqlite 'SELECT version FROM _sqlx_migrations WHERE version = 29 AND success = 1;'
   ```

   Expect `29`. No row or a query error is not evidence that rollback is safe;
   apply step 8. Inspect `pairing/clients.json`: a retained v6 file can remain
   v6 until its first write; the first write persists v7 (including an expiry
   cleanup write). Do not force a pairing mutation merely to change its version.
   #307 updates locked `quinn-proto` from 0.11.15 to 0.11.18; it needs no
   operator config change. No backend switch, fresh seed or recovery drill is part of this upgrade.
8. **Rollback is a matched restore, not a binary swap.** Stop the node and
   preserve the failed-upgrade state for diagnosis. Rollback means restoring
   the coherent **pre-swap backup together with the rc14 binary**, including
   its pre-029 database and pre-v7 pairing store. Never run rc14 against the
   upgraded store or mix old pairing/accounting files with new state.
   **For embedded LDK, conservatively treat LDK as started and never restore
   the pre-swap backup if any of these is true:** rc15 ever reached `UNLOCKED`;
   rc15 was ever started with a descriptor (`--password-fd`) or `--home`
   password; migration 029 is recorded as applied; or you cannot tell.
   Check the live SQLite database read-only:

   ```sh
   sqlite3 -readonly /absolute/path/to/live/database.sqlite 'SELECT version FROM _sqlx_migrations WHERE version = 29 AND success = 1;'
   ```

   `29` closes the rollback window. No row/error alone does not open it.
   In all four cases, **keep the latest state and roll forward**. Restoration
   is allowed only when none applies and you can establish that rc15 stopped
   while still `LOCKED` or failed before storage opened. Storage opening
   applies 029 and is immediately followed by Lightning provider construction;
   do not wait for a payment or channel change as evidence. Descriptor starts
   skip the remote `LOCKED` wait; `--home` waits for remote unlock, after which
   construction proceeds. An active service alone does not prove it is still
   `LOCKED`.
   **After the first rc15 unlock**, rename the pre-swap backup's `ldk/` to
   `ldk.STALE-DO-NOT-RESTORE/` (or quarantine it separately), and add a note
   with the unlock time and “Stale after rc15 unlock; never restore or run
   this channel state; keep latest state and roll forward.” Mark it stale
   likewise if another cutoff above applies. Change only the backup's `ldk/`,
   never the live directory. External Lightning backends need their own
   reconciliation and recovery policy. Generation 3 and host/volume fences
   do not prove freshness. Do not delete/lower `STATE_GENERATION`, `ldk/INSTANCE`
   or recovery/move-home journals to force startup. See
   [rollback safety](#state-generation-and-rollback-safety).

### Test Pi: retained rc14 → rc15 upgrade

This is an operator procedure, **not a completed Pi smoke test**. Keep the
retained rc14 node's identity, funds, channels, owner enrollment and pins.
For the system unit in the [home-node guide](operations/home-node.md#install-the-system-service),
confirm `uname -m` is `aarch64`, inspect `systemctl cat bitsov.service`, and use
its actual account, binary/config paths and environment. Check unit drop-ins
and environment files too: `KONSENSUS_SQLITE_MIGRATIONS_DIR` must be unset.
Do not run a user unit and system unit together.

Independently verify the published Linux aarch64 artifact and signed checksums,
check its `--version`, reconcile outstanding work, then stop the service and
confirm it is inactive with no node process left running. Complete and verify
the protected pre-swap backup in step 1 **before** installing the new binary.
Only then replace `/usr/bin/konsensus` (or the unit's actual binary path),
verify the installed version, start the service and inspect its status/logs.
For a remote-unlock/`--home` unit, wait for LOCKED, reconnect with existing
pins, and unlock into UNLOCKED. A descriptor-password start skips that wait;
treat it as past the rollback cutoff from startup. After the first rc15
unlock, mark the backup's `ldk/` stale as in step 8.
Perform step 7's checks; exercise enrollment, independent approval/reset and
abandonment only with a compatible client and deliberate test operations.
Record artifact checksum, version, backup location, migration/pairing versions
and smoke result in the release evidence.

**On refusal**, retain the latest state and follow step 8. Treat LDK as started
and never restore the pre-swap backup if rc15 ever reached `UNLOCKED`, ever
started with a descriptor (`--password-fd`) or `--home` password, migration
029 is recorded as applied, or you cannot tell. Against the actual live SQLite
database file, use the read-only command:

```sh
sqlite3 -readonly /absolute/path/to/live/database.sqlite 'SELECT version FROM _sqlx_migrations WHERE version = 29 AND success = 1;'
```

`29` closes the rollback window; no row/error alone does not prove safety.
In all four cases keep the latest state and roll forward. Restore only if none
applies and rc15 stopped while `LOCKED` or failed before storage opened. After
the first rc15 unlock (or another cutoff), rename the backup's `ldk/` to
`ldk.STALE-DO-NOT-RESTORE/` or quarantine it, with a dated note saying it is
stale and must never be restored/run; do not rename the live `ldk/`. For v7
pairing files, ignore rc14's “remove the file to re-pair from scratch” hint.
Neither a wipe nor an old SD-image restore is authorized.

**rc14 preparation (2026-10-09):** seven merged PRs after `v0.3.0-rc13`
(`d625e85`): #289–#293, #295 and #297. CLN receive/read (#297) is included
at integration commit `8644edacd9b4231ad72006605b8a6d1daf457f48`. The release
commit is the `main` HEAD after this docs/version PR merges, recorded
at signing time. See the [signing checklist](releases/v0.3.0-rc14.md).
For nodes skipping releases, apply the earlier procedures first, then
rc13 → rc14, then the rc14 → rc15 procedure above. This retained rc14 section
describes rc14 behavior; rc15 supersedes its pairing schema and device-reset
authority guidance.

## rc13 → rc14 procedure

1. **Prepare the retained node.** Reconcile pending payments, channel opens
   and top-ups, verify the rc14 artifact and signed checksums under the
   [release policy](ops/RELEASE_POLICY.md), then stop the node cleanly. Keep the
   same config and latest live data directory on the same host/filesystem.
   Preserve identity, pairings/grants, transport pins, current LDK state,
   heartbeat and safety markers. Do not re-run `init`, restore an SD image or
   start a copied directory. Install the verified binary and check that
   `konsensus --version` reports `konsensus 0.3.0-rc14` before restarting.
2. **Plan for pairing file v6 (#290).** rc14 reads v2–v5 pairing stores and
   persists `pairing/clients.json` as v6. Once written, rc13 and older binaries
   refuse it. There is no reverse migration: preserve the latest store and
   roll forward; never lower the version, remove breaker fields or restore an
   older pairing file to bypass restrictions. The existing generation-3 LDK
   fence remains forward-only, including `ldk/INSTANCE`, recovery and move-home
   journals. Do not delete or edit those markers to downgrade or resume.
3. **Review and replace legacy grants deliberately (#290).** Persisted grants
   without breaker fields load all four limits as `u64::MAX`; their original
   budget, recipient caps and expiry remain in force, but upgrading alone
   adds no finite burst protection and cannot reconstruct history. Explicitly
   replace them with newly approved grants to gain breakers. Relation-envelope
   renewal preserves grandfathered limits too; it is not replacement.
   This is the **first node release with breakers**, required by the app's
   separate AI pairing (#195). That app feature is not delivered by this node
   release, and must not assume an old grant acquired the new defaults.
4. **Account for the defaults and the fixed relation-grant breaker.** New
   grants default to **10 attempts/minute, 60/hour, 5 consecutive failures and
   1,000 sats/10 minutes**, using rolling windows. Console approval can choose
   other positive limits with `--max-payments-per-minute`,
   `--max-payments-per-hour`, `--max-consecutive-failures` and
   `--max-sats-per-10-minutes`; zero is invalid. New device relation grants use
   these fixed defaults, shared across all their recipient envelopes. A larger
   envelope or per-act allowance does **not** raise the 1,000-sat/10-minute
   ceiling, and the device intent has no breaker override. Envelope renewal
   preserves history and pause. A live console grant must be revoked through
   the console before a device can open a relation grant in its place.
   Every positive charge counts, including fan-out members and additional
   admission reservations. Velocity includes the fee ceiling and is not
   refunded by failure or a lower final fee. Budget availability alone does
   not guarantee another dispatch.
5. **Handle refusals without blind retries.** HTTP 409 `budget_exceeded` adds
   `rate_limit_minute`, `rate_limit_hour`, `velocity_limit`, `grant_paused` and
   `failure_limit_pending`. Rolling limits expire with usage; the failure pause
   stays latched across time, restart, refresh and renewal. Pending/unknown
   payments occupy possible failure slots until resolved. Inspect
   `konsensus pair-status`, owner socket status or `/api/v1/pair/grant` for
   breaker limits, usage and pause. Only an independent owner-control session
   may run `konsensus grant-reset-breakers --client-id <id> --op <grant-op-id>`.
   A `--home` service does not provide that console authority: use the
   [owner-console procedure](operations/home-node.md#enroll-your-first-owner-device)
   with the service stopped and typed-password `--owner-control` startup.
   Reset clears rolling history, the failure streak and pause, but preserves
   spent budget, pending/unknown reservations, expiry, payee restrictions and
   consumed payment IDs. It cannot make an uncertain payment safe to repeat.
   No paired HTTP/device-intent reset exists. See
   [the breaker contract](SPEND_BUDGET_GRANTS.md#circuit-breakers-n2).
6. **Retain the backend and home setup policy.** Embedded LDK remains the Pi's
   normal backend. CLN is an opt-in preview, not an LDK wallet migration: use
   pinned HTTPS, the correct network and CLN >= v24.11, and a private mode-0600
   rune file. rc14 includes invoice creation, incoming settlement verification
   (including keysend receipts and overpayment), merged payment history,
   channel listing and balances (#297). When upgrading from the getinfo-only
   preview (#293), permit `getinfo`, `invoice`, `listinvoices`, `listpays`,
   `listpeerchannels` and `listfunds` in the restricted rune; restart after
   rotating the file. **CLN cannot pay**: outgoing invoice payments and keysend
   refuse before dispatch; payment capability and money readiness stay false.
   Stateless quotes, hold invoices, inbound keysend TLV watching, channel
   management and on-chain sends remain unsupported. CLN funds require CLN's
   own backups, not the BitSov seed.
   The LAN page now limits per-IP requests, bodies to 2 KiB, header/body reads
   to five seconds each and concurrent connections to 32 across listeners
   (#292). Avoid aggressive polling; SAS approval, the 15-minute setup window
   and three-cancel limit still apply. Retained enrollment and pins remain.
7. **Restart and inspect.** Start the same home service, reconnect with the
   existing pinned owner device and unlock. Check owner status, chain sync,
   balances, channels, `channel_safety`, offline-safety diagnostics and grant
   breaker views. An open/invalid recovery journal or host-binding refusal is
   not an upgrade prompt to wipe state. For lost disks use the
   [rc14 recovery procedure](#rc14-lost-disk-recovery-271) below; a healthy
   hardware move uses [move-home](operations/move-home.md).

### Test Pi: retained rc13 → rc14 upgrade

This is an operator procedure, **not a completed Pi smoke test**. It assumes the
rc13 home node is already enrolled and its funds/channels are retained. The
older fresh-onboarding exercise below does not authorize wiping this node.
For the dedicated-user system unit from the [home-node guide](operations/home-node.md#install-the-system-service),
confirm `uname -m` is `aarch64`, the service uses `/usr/bin/konsensus` and the
config is `/var/lib/bitsov/konsensus.toml`. If the Pi still uses a user unit or
other paths, use that unit's actual account and paths; do not run both services.

After downloading the **published** rc14 Linux aarch64 artifact, verify it
before it runs.

Do not run the block below. It makes `./bitsov-linux-aarch64` executable,
runs that download-directory path, and installs the same path. Verify with
`bash scripts/verify-release.sh <download-dir> RELEASE_KEY.asc` and install
`bitsov-linux-aarch64` from the seal path the script prints. The home-node
guide shows that command. The block stays as the record of this rc14 note.

```sh
uname -m
systemctl cat bitsov.service
chmod 0755 ./bitsov-linux-aarch64
./bitsov-linux-aarch64 --version
# Expect konsensus 0.3.0-rc14. Reconcile outstanding work before stopping.
sudo systemctl stop bitsov.service
systemctl is-active bitsov.service
# Expect inactive; do not replace while a node process is still running.
sudo install -o root -g root -m 0755 ./bitsov-linux-aarch64 /usr/bin/konsensus
/usr/bin/konsensus --version
sudo systemctl start bitsov.service
systemctl status bitsov.service --no-pager
sudo journalctl -u bitsov.service -n 100 --no-pager
```

Wait for LOCKED, reconnect using the existing owner device and pins, then
unlock into UNLOCKED. Verify the checks in step 7, including the pairing v6
upgrade and the distinction between legacy and new breaker limits. Review any
legacy grants before using the app's AI pairing; a renewed old relation grant
still has grandfathered limits. Use owner-console maintenance separately if
revocation/replacement or a breaker reset is needed, then stop that console
process before restarting the home service. Record the artifact checksum,
version, status and smoke result with the release evidence. If startup refuses,
retain the latest state, inspect the refusal and roll forward; do not reinstall
rc13 against v6 or restore an old SD image. No recovery drill, fresh seed or
CLN backend switch is part of this retained-node upgrade.

## rc14: lost-disk recovery (#271)

PRs #289 and #291 add the encrypted backup index and owner-console
`konsensus recover` flow; #295 documents it and adds read-only owner status.
For a lost/wiped disk, follow [R1/R2](v2/RECOVERY.md#r1--lost-or-wiped-disk-original-hub-reachable):
`konsensus restore --dir <empty-absolute-dir> --tier full` writes an open
`ldk/recover.json`, then `konsensus recover --config <new-config>` previews
without starting LDK or contacting the chain. Restore the original network,
BIP-39 passphrase and hub/chain configuration first. `--backup <encrypted-scb>`
is optional and supplies metadata only, never live channel state.

`recover --confirm` requires typed owner-console consent for hub closure and
each sweep. Completion requires confirmed sweeps, a fresh LSPS2 channel funded
from another wallet, and a settled 1-sat hub payment. It retains the new live
verification store and marks the journal done only after the final chain
recheck. That fresh store must also see at least 25,000 sats of available
on-chain anchor reserve, unless the selected provider is explicitly trusted:
set `trust_no_reserve = true` in its existing
`[[lightning.liquidity.providers]]` entry, with
`lightning.liquidity.enabled = true` and
`lightning.liquidity.selected_provider` matching its `node_id`. The default
remains false. This permits only inbound anchor channels with full funding of
at most 200,000 sats; the self-test invoice amount does not set channel capacity.
Trusting the hub means trusting it to confirm closes for small starter channels.
Set the key before recovery, or Ctrl-C, edit the same config, and resume
`konsensus recover --config <new-config> --confirm` with all previous plan
options and the same selected hub. There is no corresponding recovery CLI flag.
An external `--destination` or a balance below 25,000 sats may leave no reserve;
a fresh bitcoind-backed verification wallet also starts at the current tip and
does not automatically see earlier same-seed sweep funds. The recovery console
has no on-chain funding-address command/API for that store. Follow
[the verification requirements and config example](v2/RECOVERY.md#4-verify-a-fresh-channel-before-normal-startup).
Without visible reserve or a qualifying waiver, verification cannot complete.
Normal startup stays fenced until completion; resume with the same
plan after interruption. An unreachable hub means waiting/contacting its
operator, never force-closing from a backup. Preserve the journal, seed and
report; a seed-only scan cannot prove all old channels have closed.

Owner `GET /api/v1/status` now includes read-only `recovery.state` for embedded
LDK (`absent`, `open`, `done`, `unavailable`). It exposes no journal contents or
secrets and adds no recovery controls or public-route data. `recover` serves
no API, so use its console while maintenance is active. See the
[status contract](v2/RECOVERY.md#read-only-owner-status).

Retained healthy nodes continue the normal upgrade path; hardware migration
uses [move-home](operations/move-home.md) on the current live store. The SCB
import lock and copied-state fence remain in force. Do not downgrade, delete
markers, or restore a directory snapshot to bypass them.

## rc12 → rc13 procedure

1. **Prepare and replace the binary.** Reconcile pending payments, channel
   opens and top-ups, verify the rc13 artifact and signed checksums under the
   [release policy](ops/RELEASE_POLICY.md), then stop the node cleanly. For the
   test Pi use the Linux aarch64 artifact after confirming its OS architecture.
   Keep the same config and latest live data directory on the same host and
   filesystem. Do not re-run `init`, restore an SD image, or start a backup.
   Preserve identity, pairing/grant records, box transport key, LDK state,
   offline heartbeat and safety markers. Confirm `konsensus --version` reports
   `konsensus 0.3.0-rc13` before restarting.
2. **Configure hubs and capacity limits before opening channels (#275).**
   Embedded LDK defaults to `lightning.max_channel_capacity_sats = 1000000`
   and `lightning.max_total_channel_capacity_sats = 2000000`. These inclusive
   full-capacity ceilings include accepted pending and disconnected channels;
   zero refuses positive new capacity. Hub services also receive the caps and
   should set appropriate explicit values. The separate onboarding subsidy
   `max_channel_sats` is unchanged. Non-service LDK nodes now default to
   `lightning.hub_only_channels = true` in every start mode. Configure the hub
   keys in `[lightning.liquidity] providers` or legacy `lightning.lsp_node_id`:
   **hub-less nodes refuse every new channel** under this policy. Explicit
   `hub_only_channels = false` opts out only in non-lockable starts;
   `--remote-unlock` and `--home` enforce hub-only for the entire run, including
   after unlock (`HUB_ONLY_WHILE_LOCKABLE`). Enabled LSPS2 services default to
   unrestricted peers and cannot start lockable or explicitly hub-only.
   Existing non-hub or over-cap channels are not closed or shrunk; they count
   toward subsequent admission. Splices are refused; already-negotiated splices
   are not undone. External LND/mock inbound policy is outside this change.
3. **Keep the live store in place; the copied-state fence is forward-only
   (#276).** On init or first upgraded start, `ldk/INSTANCE` binds a random
   instance ID to the host and filesystem/volume. Legacy stores without it bind
   automatically, so this cannot recognize an already-stale copy. A later
   host/volume mismatch, missing platform ID or corrupt marker refuses startup
   before LDK construction. State generation **3** prevents older guard-aware
   binaries from ignoring the fence and `ldk/recover.json`; open, invalid,
   unreadable or unsupported recovery journals refuse startup. Do not lower,
   delete or hand-edit these files. Same-host SD-image rollback and copies or
   clones retaining both identifiers can escape detection: this is not a
   freshness proof. XFS/F2FS device renumbering may also trigger a legitimate
   mismatch (#285). Only a move of the latest cleanly stopped live store may
   use console-only `konsensus rebind-instance --config …`, with the exact typed
   challenge and the old process disabled. It cannot bypass journals or prove
   freshness. Follow the [hardware-move runbook](operations/home-node.md#owner-override-for-a-legitimate-hardware-move).
   The rc13 preparation baseline contained only the #282 recovery library.
   rc14 adds `konsensus recover`; follow the [rc14 recovery
   procedure](#rc14-lost-disk-recovery-271) for lost disks. For a healthy
   source use [move-home](operations/move-home.md).
4. **Treat pairing schema v5 as forward-only (#278).** rc13 reads existing
   v2–v4 grant stores, but writes `pairing/clients.json` as v5; older nodes
   refuse v5 instead of ignoring payee restrictions or duplicate-payment
   records. Preserve the current store and roll forward; no reverse migration
   is provided. An omitted/null `payee_allowlist` retains existing recipient
   rules, an empty list denies all, and an explicit list permits only its keys.
   Owner approval is required; recipient budget caps do not create an allowlist.
   Unlisted recipients return HTTP 409 `budget_exceeded` with reason
   `payee_not_allowed`. Within a grant, invoice hashes and optional pay/keysend
   `request_id` values remain consumed across restart and even failed attempts;
   duplicates return `duplicate_payment` without another debit or dispatch.
   This is refusal, not replay of the original response: reconcile invoices via
   `/payments/:hash`. Keysend without an ID is not deduplicated. See
   [grant rules and retry limits](SPEND_BUDGET_GRANTS.md#optional-payee-allowlist-and-payment-retries).
5. **Update the service deliberately (#277, #286).** On retained boxes, an
   existing `--remote-unlock --local-owner-device` start can become `--home`.
   Existing initialized-box flags remain supported. `--home` is a CLI switch,
   not a config key; it conflicts with `--owner-control` and `--password`,
   `--password-fd`, `--password-file`. It grants local owner-device authority,
   never console authority. Retained remote-unlock boxes still need an enrolled
   owner device and a verified identity-signed box pin. Do not reinitialize them
   to obtain the new ceremony. **On empty boxes, `--remote-unlock` without
   `--home` (even with `--local-owner-device`) now refuses remote first run.**
   Use `--home` so SAS finalization has the required LAN approval surface.
   The new [system unit](operations/bitsov.service) runs as `bitsov`, restarts
   on setup exit 75 and permits five starts per 300 seconds; the older user
   unit permits three. Follow [service installation](operations/home-node.md#install-the-system-service)
   for permissions and writable paths. Stop the old service before enabling a
   replacement; never run two processes on one identity. Reload the correct
   system or user daemon and fix failures before resetting a start limit.
6. **Check client compatibility and discovery (#281, #284, #286, #287).**
   PairLink v2 carries an ordered endpoint list, signed after identity exists.
   Strict older clients may need `pair-ticket --legacy`, but that only changes
   link format: it cannot bypass mandatory SAS on a box with a claim code.
   Initialized legacy boxes without a claim code keep their existing enrollment
   flow. New boxes require a supporting client; node changes do not establish
   app support. Preserve the full **18-character claim code** (16 random
   base32 characters plus 2 checksum characters); never shorten it or replace
   it with the four SAS comparison words. Read it only from the box sticker or
   trusted owner console, never the setup page. Verify signed endpoint and
   transport descriptors against the saved identity before sending credentials.
   First-run finalize now returns `client_id`, `epoch`, `transport_pubkey` and
   `transport_signature` as well as the signed box pin: save the verified box
   pin for LOCKED and the verified live pin for UNLOCKED. Never learn a new pin
   from a locked node or discovery response. Endpoint changes require an
   unlocked restart to refresh the cached signed descriptor before issuing new
   tickets. mDNS requires a build with `--features mdns` **and `--home`**,
   configured remote access, and no `remote_access.mdns = false`. Default release
   builds have no mDNS responder; use the numeric LAN address. The old flag pair
   alone does not enable mDNS even in a feature-enabled build. See
   [endpoint discovery](operations/home-node.md#endpoint-discovery).
7. **Restart, unlock and inspect the retained node.** Start exactly one configured
   service, check the journal for startup refusals, then unlock with the enrolled
   device and wait for chain sync. Inspect owner `/api/v1/status` for
   `channel_safety`, `offline_safety` and money readiness, then reconcile channels
   and payment state. Preserve the rc12 delay policy: new home channels default
   to 2016 blocks and explicit values must be 288–2016; existing channels keep
   their negotiated delay. Hub-only and capacity caps do not protect against
   a cheating hub while locked/offline, replace a monitor/watchtower, or bound
   wallet funds, closing claims, fees and all losses. The owner still trusts
   the hub during periods without an active local monitor or independent
   watchtower. See [channel safety](operations/home-node.md#channel-capacity-and-hub-only-admission).

### Test Pi: planned wipe and fresh rc13 onboarding

**The test Pi will be wiped and set up fresh with the new onboarding.** This is
an intentional new installation, separate from the retained-state procedure
above; this release-docs preparation does not perform the wipe. Before wiping,
reconcile outstanding payments, close/resolve channels and move any funds from
the live node using the [move-home procedure](operations/move-home.md). Verify
that no funds or unresolved claims depend on the old store, retain required
recovery records securely, and disable the old service. Do not wipe a funded or
unresolved node for this onboarding exercise; lost-disk recovery is the separate
[R1/R2 procedure](v2/RECOVERY.md).

1. After the old node is safely retired, wipe/reimage the test Pi for a new
   identity, provision a persistent unique machine ID and install the verified
   rc13 Linux aarch64 binary. Follow the [system-service guide](operations/home-node.md#install-the-system-service)
   to create the `bitsov` account and protected `/var/lib/bitsov` directory.
   Do not restore old LDK state, pairings, pins or safety markers into this new
   installation.
2. Prepare the service-owned config with a loopback API, a reachable Noise
   listener, the intended hub keys/capacity limits and a not-yet-created
   `/var/lib/bitsov/identity/mnemonic.enc`. Keep writable paths under
   `/var/lib/bitsov`. **Do not run `konsensus init`** for remote first run.
   Install and enable the system unit with `--home`; an empty box enters SETUP.
3. On a trusted controlling terminal, as the data-directory owner, run
   `sudo -u bitsov /usr/bin/konsensus claim-code --show --config /var/lib/bitsov/konsensus.toml`.
   Record all **18 characters** securely with the physical box. Never shorten
   the code, publish it, put it in the service, or enter it into the LAN page.
4. Within 15 minutes of startup, open `http://<Pi-LAN-IP>:8080` from the private
   LAN and click **Start setup**. `http://bitsov.local:8080` is available only
   with the optional mDNS build and home configuration. Use a supporting app
   to scan the five-minute one-use ticket, enter the physical claim code in
   the app, commit its device key and complete the recovery-phrase backup check.
   Compare **all four SAS words** between app and box page, then approve on
   the page and finalize in the app. Passwords travel only over pinned Noise;
   the page has no password, claim-code or recovery-phrase field. A mismatch
   means cancel, not approve; three mismatches/cancels or the elapsed setup
   window require a restart. See [remote first run](operations/home-node.md#remote-first-run-on-an-empty-box).
5. Have the app verify and retain both identity-signed transport pins from
   finalize. Setup exits **75**; systemd restarts the same command into LOCKED.
   Unlock with the newly enrolled device, then reconnect using the verified
   live pin. Check readiness, chain sync and `channel_safety` before funding.
   Reboot once to verify LOCKED → device unlock → UNLOCKED, the status-only
   box page and the absence of seed/password prompts in the service. Record
   results separately; this checklist does not claim the Pi smoke test ran.

## rc11 → rc12 procedure

1. **Replace the binary without reinitializing.** Verify the rc12 artifact and
   signed checksums under the [release policy](ops/RELEASE_POLICY.md), stop the
   node cleanly, and retain the same config and data directory. Follow the
   [signing checklist](releases/v0.3.0-rc12.md) for release verification.
2. **Home-node breach window (#269).** On embedded LDK, starts with
   `--remote-unlock` or `--local-owner-device` now default to **2016 blocks**
   (about two weeks). Under `[lightning]`, an explicit
   `our_to_self_delay_blocks` must be **288–2016** for this profile. Raise or
   remove a retained value below 288 before starting; it now fails startup.
   Ordinary non-home starts and the enabled hub/LSP service role
   (`[lightning.lsps2_service] enabled = true`) retain the 144-block default
   and 144–2016 explicit range. **Only new channels are affected**; restarting
   does not extend existing channels' negotiated delay. Peers with a lower
   maximum may refuse the channel; there is no automatic fallback. The delay
   holds the peer's own funds after its force-close, which a hub/LSP may price
   into fees. It does not provide watchtower protection or lift the hub-only
   restriction. See [breach windows](operations/home-node.md#longer-breach-window-optional).
3. **Check the owner offline alert (#270).** Owner `GET /api/v1/status` now
   includes amount-free `offline_safety` diagnostics: warning at **50%** and
   critical at **80%** of each channel's negotiated breach window. Preserve
   `offline-heartbeat.json` and `offline-channel-windows.json` with the node
   data. On the first upgraded start, missing heartbeat history cannot establish
   past offline time. `estimated: true` marks a time-based estimate when chain
   observation stalls; `startup_alert` retains a startup warning after catch-up.
   Unlock, restore chain connectivity, let the node sync, then check channels.
   This is a local reminder, with no hub push or live notification from a
   locked/offline node, and no active offline protection. See
   [offline safety](operations/home-node.md#local-offline-safety-alert).
4. **Paired tunnel clients can request device-key enrolment (#273).** While
   unlocked, the Noise tunnel now allows four operations:
   `POST /api/v1/pair/device-key`, `GET /api/v1/pair/device-key/{op_id}`,
   `DELETE /api/v1/pair/device-key/{op_id}`, and
   `GET /api/v1/pair/device-keys`. These request, poll, cancel and list keys for
   the paired client; they do not approve a key. Pending registrations are
   capped at **eight node-wide** (HTTP 429), with existing per-client limits
   retained. For this enrolment flow, approval remains at the node's console
   via `konsensus device approve`; compare fingerprints before approving.
   Existing owner-local delegation remains separate and unavailable through the
   tunnel. The locked router retains its four routes; it cannot enrol keys.
5. **Use a typed password for console approval.** Start with `--owner-control`
   and type the encrypted seed's password at the prompt. `--password-fd`
   disables owner device authority in this mode. Descriptor-based authority
   requires `--local-owner-device`, which conflicts with `--owner-control`.
   These are existing authority rules clarified by #273, not a new approval
   capability. Follow the [owner-enrolment runbook](operations/home-node.md#enroll-your-first-owner-device)
   before restarting for remote unlock. Tunnel enrolment and status display
   require supporting client software; the node release alone does not establish
   app support.

## rc9 → rc11 procedure

1. **Before stopping rc9**, reconcile pending payments, channel opens and LSPS2
   top-ups as for rc9. Upgrade one host at a time. Verify the replacement
   artifact against the signed `SHA256SUMS` (`SHA256SUMS.asc`, release key
   `B299274C200301714DC6F51A7C2D6F8AC842EF6E`) under
   [release policy](ops/RELEASE_POLICY.md). Then stop the node cleanly and keep
   the same config and data directory. Do not re-run `init`.
2. **State generation 2 makes the upgrade one-way.** The first rc11 start
   raises `STATE_GENERATION` to `bitsov-state-v1:2` before SQLite or LDK opens.
   With `--remote-unlock`, that happens at unlock, not while locked. After that,
   an rc9 binary refuses the directory with `state_generation_newer`. A stopped
   copy of the rc9 directory is a rollback option only **before** the first
   rc11 start. Never lower or delete the marker, and never restore a
   pre-upgrade LDK directory; see
   [state generation](#state-generation-and-rollback-safety). No numbered SQL
   migration was added: the embedded set remains **001–028**.
3. **No config change is required.** Every new key below is optional and
   defaults safely. Add any of them only after the binary is replaced: rc9
   rejects unknown fields, so a config containing `[dos_edge]`, `[node]`,
   `[tower.clients]` or `[lightning] our_to_self_delay_blocks` will not load
   on rc9.
4. **Peer doorway defaults change (#250).** `cookie_mode` now
   defaults to `adaptive` (was `disabled`), and the new `[dos_edge]` limits
   always apply. Under load, sources must return a stateless cookie before the
   node does Noise work. Peers that cannot answer a cookie challenge cannot
   connect while cookies are demanded. To keep the old cookie-free protocol, set
   top-level `cookie_mode = "disabled"` (above any table header); the rate and
   concurrency limits still apply. Many honest nodes behind one NAT or IPv6 /64
   share one budget, so on a shared network raise `connection_burst`,
   `handshake_burst`, `max_per_ip` or `max_per_subnet` carefully. The IPv4 /24
   aggregation is gone, so each IPv4 address now gets its own budget. Keep
   upstream firewall/SYN-flood protection. See
   [protecting the peer doorway](operations/dos-edge.md).
5. **Pricing floor (#245, #248, #253).** Every paid admission must now carry at
   least 1,000 msat, including discounted prices and older delivery quotes.
   Update custom or older senders that pay 1–999 msat. Advertised and
   first-contact prices may rise. They now include `min_admission_cost_msat`
   when it exceeds `chat_msat`, and a zero `chat_msat` quotes 1 sat. No config
   change is required; see [paid admission minimum](#paid-admission-minimum-t18).
6. **SCB restore and move-home (#246).** `konsensus scb restore` now always
   refuses, including preview. Update runbooks that relied on it. Use
   `konsensus move-home` on the healthy source, and restore the whitelist
   explicitly with `konsensus whitelist restore --from <file>`. While `ldk/move-home.json`
   exists, normal startup refuses: resume the maintenance command, and keep the
   journal with the live store. During move-home, LSPS2 service/client and
   `forward_to_private_channels` are forced off for the maintenance run only;
   the config is not changed. See
   [SCB restore lock and move-home](#scb-restore-lock-and-move-home-157).
7. **Box transport key (#244).** The first unlocked rc11 start creates
   `pairing/box-transport.key` (0600) and signs it into `identity/identity.json`.
   The data directory must be on a filesystem with hard links; key publication
   fails on exFAT/FAT. Preserve both files from then on and back them up with
   the identity. Paired clients learn the signed key on their next connection
   to the unlocked node.
8. **Remote unlock (#247) is opt-in** with `--remote-unlock`, which is an argv
   switch, not a config key. Follow [Remote unlock (U2)](#remote-unlock-u2)
   below before adopting it. The example
   [systemd unit](operations/konsensus.service) changed from `--owner-control`
   to `--remote-unlock --local-owner-device`. If you installed the old
   example, do not replace your unit unless you are adopting remote unlock.
   While locked, the node does not monitor channels or accept messages.
9. **Owner-device delegation (#251).** With `--local-owner-device` (which
   needs `--password-fd` or `--remote-unlock`), the node now keeps the owner signing key in zeroizing memory for the life of
   the process, so an enrolled owner device can approve another device. Without
   that flag, delegation is refused. Pending device-key requests created on rc9
   have no nonce: request them again to delegate. Check
   `owner_device_count` in `GET /api/v1/pair/device-keys`. Keep at least one
   non-phone owner device; console revoke and recovery are unchanged.
10. **Pairing tickets and box label (#252).**
    `konsensus pair-ticket --config <cfg> [--qr] [--ttl 24h]` needs
    `[remote_access]` with `listen_addr` and `advertised_endpoint`, Unix file
    locking, and, on an initialized node, one unlocked rc11 start first so
    `identity/identity.json` holds both signed transport proofs.
    It is refused while locked. Keep its output out of service journals and
    package logs: anyone holding the ticket can pair once as `read+receive`.
    The automatic five-minute first-pairing link is unchanged; the daemon only
    prints the protected file's path. Optionally set `[node] hosted_by`. See
    [enrollment tickets](operations/home-node.md#enrollment-tickets-and-box-labels).
11. **Remote first run (#256).** Only fresh
    installs are affected: `start --remote-unlock --local-owner-device` on a
    positively empty data directory serves two-phase bootstrap over the tunnel
    to the client that consumed a pre-bootstrap `pair-ticket`, then exits 75.
    The supervisor must restart on failure (`Restart=on-failure`) to come back
    locked for the first remote unlock. Retained nodes need no action.
12. **Longer breach window (#261, W0) is optional.** Under `[lightning]`,
    `our_to_self_delay_blocks` accepts 144–2016; omission retains LDK's 144.
    A value of 288 is about two days, with variable block times. It applies only
    to new channels in either direction, including LSPS2; existing channels keep
    their negotiated delay. Peers may refuse a longer value. This does not
    provide watchtower protection or lift the hub-only restriction.
13. **Local watchtower staging (#262–#265) is off by default.** Omit
    `[tower.clients]` or leave it empty to keep it off. Only the embedded LDK
    backend supports opt-in entries under `[tower.clients.NAME]`, each with
    `node_id` and `endpoint` (at most five). W1/W2a writes local candidates and
    encrypted outbox data under `ldk/tower/`, with owner-only
    `GET /api/v1/tower/status` diagnostics. It has **no transport, no payments,
    no generated acknowledgments and no active offline protection**. Coverage
    counts are `to_local_only`, not HTLC protection. The bounded outbox has no
    sender to drain it, and unsigned recovery data can still grow; enabling it
    later cannot recover all missed historical states. The hub-only restriction
    remains. See [local staging](operations/home-node.md#local-watchtower-staging-w2a-optional).
14. **Hardening and ticket revocation (#259, #266).** Owner front-door price
    overrides now respect the admission floor. Remove U+206A–U+206F and Unicode
    tag characters from any retained `hosted_by` label. Ticket replacement now
    revokes the old code even if file timestamp and length are unchanged; no
    ticket format or config migration is needed.
15. **After restart:** inspect authenticated `/api/v1/status` as in the rc9
    procedure. For remote unlock, also check `GET /api/v1/node/lock`.
    App-side remote unlock, delegation and tickets need an app build re-pinned to
    rc11; the node cannot establish app support.

### New config keys and switches (rc9 → rc11)

| Key / switch | Where | Default | Source |
|---|---|---|---|
| `cookie_mode` | top level | **`adaptive`** (was `disabled`); also `required`, `disabled` | #250 |
| `connections_per_second`, `connection_burst` | `[dos_edge]` | `10.0`, `40` | #250 |
| `handshakes_per_second`, `handshake_burst` | `[dos_edge]` | `2.0`, `8` | #250 |
| `max_pending`, `max_handshakes` | `[dos_edge]` | `128`, `64` | #250 |
| `max_per_ip`, `max_per_subnet` | `[dos_edge]` | `4`, `8` | #250 |
| `cookie_threshold`, `max_tracked_sources` | `[dos_edge]` | `32`, `4096` | #250 |
| `cookie_timeout_secs`, `handshake_timeout_secs` | `[dos_edge]` | `3`, `10` | #250 |
| `hosted_by` | `[node]` | unset (`null` in API) | #252 |
| `our_to_self_delay_blocks` | `[lightning]`, embedded LDK | unset (LDK uses `144`); optional `144`–`2016`, new channels only | #261 |
| `clients` | `[tower]` / `[tower.clients]` | empty (off); at most five named entries, embedded LDK only | #264 |
| `node_id`, `endpoint` | `[tower.clients.NAME]` | required per entry: unique compressed Lightning public key and `host:port`; endpoint is reserved, never contacted in W2a | #264 |
| `forward_to_private_channels` | `[lightning]` | `false` (unchanged since rc9, #226) | forced off only during `move-home` (#246) |
| `--remote-unlock` | `start` argv | off; excludes `--password`, `--password-file`, `--password-fd`, `--owner-control` | #247 |
| `konsensus pair-ticket [-c <cfg>] [--qr] [--ttl 24h]` | CLI | config `konsensus.toml`; TTL `24h`, `s`/`m`/`h`/`d`, max 365 days | #252 |
| `konsensus move-home [-c <cfg>] --destination <addr> [--fee-rate 2] [--confirm] [--password-fd <n>]` | CLI, owner's `/dev/tty` | preview unless `--confirm`; fee rate 1–10000; `--force-close <channel>` also needs `--confirm --confirm-force-close` | #246 |
| `konsensus whitelist restore --from <file> [-c <cfg>]` | CLI | explicit only | #246 |

`[dos_edge]` rejects unknown keys and zero, non-finite, out-of-range or
inconsistent limits (for example `max_per_ip` > `max_per_subnet`, or
`cookie_threshold` ≥ `max_handshakes`); see
[protecting the peer doorway](operations/dos-edge.md).
`[node]` rejects unknown fields; `hosted_by` must be 1–64 printable characters
without surrounding whitespace, control, bidi-override, zero-width or Unicode
tag characters. `[tower]` and its named clients reject unknown fields; there
are no tower pricing, retention or payment-cap config keys in W2a.

**Hubs and `forward_to_private_channels`:** rc11 does not change this key. An
ordinary LDK hub that forwards into its clients' unannounced channels still
needs `forward_to_private_channels = true` in `[lightning]`. The default is
false. An LSPS2 service hub (`[lightning.lsps2_service] enabled = true`)
enables private forwarding by itself. `konsensus move-home` disables
forwarding, LSPS2 service and LSPS2 client for the maintenance run only. Moving
a hub closes its client channels, and it forwards nothing during the run.
Clients need new channels to the destination hub, so tell them before moving a
hub.

## Remote unlock (U2)

For an already initialized box, before enabling `--remote-unlock` (or `--home`),
start unlocked once on U1 or newer, enroll an owner device, and connect a
supporting client so it pins the identity-signed box transport key. Preserve `identity/identity.json` and `pairing/box-transport.key`.
The legacy user unit uses `--remote-unlock --local-owner-device`; the new system
unit uses the equivalent `--home`. In either case, remove any password file or
credential directive when adopting it. Existing
manual/descriptor startup remains available. New pairing while locked is not
supported. Remote first-run bootstrap on an empty data directory (#256) is
supported; see
[remote first run on an empty box](operations/home-node.md#remote-first-run-on-an-empty-box).
A locked node does not monitor channels. rc11 enforces this (#257): with
`--remote-unlock`, new channels in or out are refused with `HUB_ONLY_WHILE_LOCKABLE`
unless the peer is in `[lightning.liquidity] providers`; existing non-hub channels
are not closed, so close them first. Read
[the home-node runbook](operations/home-node.md) before changing unattended
startup. `--remote-unlock` is an argv switch, never a configuration setting.

**rc9 preparation:** covers `main` through #240 (`7fde729`), 2026-10-06.
Read this before replacing a retained node's binary. The older rc7 → rc8
procedure and compatibility inventory remain below for reference. Fresh rc9
`konsensus init` installs do not need retained-node marker repair. For VMs,
also read **VM / multi-host upgrade rules** and **Encrypted seed / custody**.

## SCB restore lock and move-home (#157)

SCB restore now always refuses, including preview and `--confirm`; there is no
bypass. Previous preview started a node from historical channel state and could
broadcast a revoked commitment. Do not downgrade to recover that behavior or
roll back a live LDK directory. On current main, encrypted backups can serve
as read-only indexes for [lost-disk recovery](v2/RECOVERY.md); they are never
imported into the live store. Whitelist sidecars must now be restored explicitly with
`konsensus whitelist restore`; they are no longer applied by SCB restore.

To move funds from a healthy node, stop the normal service and follow
[close and send home](operations/move-home.md). This owner-console command uses
current live state, cooperative closure, separate force-close consent for named
channels regardless of peer connection state, and exact sweep amount/fee
confirmation. It records `ldk/move-home.json` beside the live LDK database. Keep this journal together
with the live store: it binds the destination and records signed transactions
for idempotent replay. Normal startup refuses while the journal exists,
including after completion; resume the maintenance command instead. Do not
remove the journal or run an older binary against a migrating store. The new
node should have its own fresh identity. State generation increases to **2** so older generation-1 binaries refuse the
store instead of ignoring migration consent. No numbered SQL migration is added.

## Paid admission minimum (T18)

Receiving nodes now enforce at least **1,000 msat (1 sat) for every paid
admission**, including discounted prices and previously issued delivery quotes.
Higher prices and configured admission costs still apply. Older or custom
senders that pay 1–999 msat will be rejected even if a price table or old quote
listed less; update them to pay at least 1,000 msat before retrying. The current
API compose path already rounds up to whole sats. Zero-priced new admissions also
require the minimum. Replies bound to an outstanding paid page/manifest request
and authenticated retries of already accepted envelopes retain their existing
handling. No storage migration or configuration change is required.

## rc7 → rc9 procedure

1. Record the installed version, config path and selected chain source. Stop
   the node cleanly; preserve the latest data directory and verify your normal
   backup/recovery procedure. Do not re-run `init`, copy/export the seed, or
   delete state to resolve an upgrade refusal. Upgrade one host at a time.
2. Verify the replacement artifact's signed checksums and provenance under
   [release policy](ops/RELEASE_POLICY.md). Source builds require Rust 1.89+
   and the release lockfile. These preparation notes do not publish a release.
3. Remove stale `KONSENSUS_SQLITE_MIGRATIONS_DIR`, or ensure it contains every
   embedded SQLite migration **001–028**. rc7 ends at **019**; rc9 applies
   **020–028** at first database open. There are no new numbered migrations
   since rc8. Preserve the existing wallet, pairing, config and seed files;
   check free space against the 2 GiB default reserve.
4. Review the rc8 config/API inventory below and the rc9 changes in the next
   section. In particular, rc7 init writes `[pricing] web_content_msat = 50`:
   **raise it to at least `1000`** (1 sat), or remove it to use rc9's default.
   A retained value below 1000 causes startup validation to refuse, even with
   `[web] enabled = false`. Valid higher operator prices are preserved. Arrange
   encrypted-seed password input before restarting an unattended service.
5. Start rc9 with the existing config. A legacy identity without
   `NODE_INITIALIZED` refuses with **`identity_without_marker`** (identity only)
   or **`identity_and_state_without_marker`** (identity and retained state).
   If inspection confirms a healthy legacy installation, explicitly consent:

   ```bash
   konsensus repair mark-initialized --config /path/to/konsensus.toml --confirm
   konsensus start --config /path/to/konsensus.toml
   ```

   Repair writes only `NODE_INITIALIZED`; it does not recreate keys, migrate
   SQL, repair config, rebind pairing or enroll devices. Normal startup writes
   `STATE_GENERATION` and applies the pending SQL migrations. Never fabricate
   markers for missing identity material or wipe state to reopen bootstrap.
6. Inspect authenticated `/api/v1/status`: `disk_low`, `money_ready`,
   `chain_view`, `chain_sync`, `custody_mode`, storage diagnostics and
   `local_spends` where present. API availability or a successful mock startup
   does not prove Lightning readiness. Reconcile pending payments, top-ups and
   channel opens before retrying; timeouts are not proof of non-dispatch.
7. Verify the app compatibility requirements below (including scoped tokens,
   owner grants, `porch_quote_v1` and remote retry hints). A stopped pre-upgrade
   copy is a rollback option only **before the first LDK start on rc9**. After
   that, keep current state together and roll forward; never run rc7 against
   migrated SQL or restore stale Lightning state.

The executed [rc7 → rc9 upgrade check](releases/v0.3.0-rc9.md#upgrade-check)
uses the verified rc7 release sidecar (SHA-256 `e7429f6a…`) and records the
marker refusal, explicit repair, pricing adjustment and mock start. That sidecar
still generates `web_content_msat = 50`: after marker repair, rc9 refuses until
it is raised to at least 1000 or removed, because the Porch floor is validated
even when web serving is disabled. Marker repair does not change this config.
It is not a funded-wallet or live-channel migration qualification.

## rc8 → rc9 procedure

1. Stop cleanly, preserve current state, verify release provenance, and keep
   the same config/data directory. The one-host-at-a-time and pre-LDK-only
   rollback rules above apply. **No new numbered SQL migration** was added:
   the embedded set remains **001–028**. Do not interpret this as downgrade
   compatibility: local-spend, LSPS2 and owner-device state changed outside SQL.
2. A healthy rc8 installation already has `NODE_INITIALIZED`; no routine repair
   or reinitialization is needed. If the marker is absent, inspect the refusal
   and use the same consent repair only for a verified healthy identity. A
   deleted key or interrupted encrypted bootstrap needs its specific recovery,
   not a blind marker write. Check retained `web_content_msat >= 1000` as above.
3. Remove external `node.log` append/`tee` redirection before restart; node and
   LDK files now rotate (10 MiB × 5 files each by default). Journald retention
   and the security audit log remain separate. Set a supervisor stop budget
   above the initialized node's 30-second shutdown deadline (the supplied unit
   uses 45 seconds; bootstrap/password input is outside that bound).
   See [logging](operations/logging.md) and the [service example](operations/konsensus.service).
4. New capabilities remain opt-in: `--local-owner-device` on each start,
   `[lightning.lsps2_service] enabled = true`, ordinary
   `forward_to_private_channels = true`, Esplora `credentials_file`, and custom
   sync intervals. Hub LSPS2 and LSPS2 client mode cannot run together; service
   mode itself enables private forwarding. Omission does not enable a paid
   chain provider, hub, owner console, STUN or remote access.
5. Upgrade reader and serving nodes for `porch_quote_v1`; old serving nodes
   refuse before payment. Raised tariffs **do not revoke old offers**; see
   **Porch availability quotes** below. Remote clients may implement bounded
   `rate_limited` handshake hints; a hint is unauthenticated and grants nothing.
   Headless owner approvals remain local to the node host. Their files are
   owner-only, not an isolation boundary against apps under the same OS account.
6. Restart, inspect owner status and reconcile uncertain operations as in the
   rc7 procedure. Channel-open `pending_visibility` is a pending success, not
   retry permission. LSPS2's upstream pre-delivery crash window remains; its
   at-least-once metrics are not an accounting ledger. Preserve journals and
   reservations rather than deleting them to unblock funding.

## Opt-in local owner devices (rc9)

Existing console-enrolled devices can use `start --password-fd <n>
--local-owner-device` on an initialized node. Supply the flag on every launch;
there is no config migration or stored authority flag. It requires an encrypted
seed without a plaintext sibling. Existing device records without `enrolled_by`
read as `console`; the owner signature remains mandatory. Never install an
owner public key file as a replacement for startup derivation.

Without this flag, descriptor passwords keep `seed_password_not_typed` and
sidecar grants remain inactive. From rc11 (#251), local mode retains the
zeroizing owner signing key for enrollment delegated by an existing owner
device. The live mode does
not open `control.sock`, enable console grants or alter remote rules. Apps can
read `owner_device_count` to warn when only one owner device remains; the phone
must never be the only owner device. On a positively empty
directory it now enables encrypted two-phase bootstrap and one first owner
device enrollment. Legacy HTTP create/restore now write `mnemonic.enc` whenever
a startup password is present, including `--password` and `--password-file`
without local owner authority; no-password bootstrap retains plaintext behavior. This does not
automatically encrypt an existing plaintext seed. Review
[password input](operations/password-input.md), including the Mac launcher's
signing/hardened-runtime release requirement.

After a failed encrypted bootstrap commit, `/api/v1/bootstrap/state` reports
`state: "refused"`, `can_create: false`, `can_restore: false`, with no public
refusal reason or repair details. Restart for CLI diagnostics. If the crash
preceded config alignment, explicitly align `identity.mnemonic_file` to
`identity/mnemonic.enc` before live startup. Marker repair alone does not do
that, rebind an old empty-fingerprint pairing, or install a missing device
record. Recover pairing/device authority through the owner console; bootstrap
must not reopen or show the phrase again. See the
[two-phase crash rules](security/pairing.md#two-phase-local-bootstrap).

## rc7 → rc8 procedure

1. Record the installed version and config path. Stop the node cleanly; keep its
   latest state together and verify your normal backup/recovery procedure. Do
   not run `init` again or export/copy the seed as part of this upgrade. Upgrade
   one host at a time. A stopped pre-upgrade copy is only a rollback option
   **before the first LDK start on rc8**; it must never replace newer live state.
2. Verify the replacement artifact's signed checksums and release provenance as
   required by [release policy](ops/RELEASE_POLICY.md). These notes alone are not
   a release artifact or permission to publish. For source builds use Rust 1.89+
   and the release lockfile.
3. Review the config inventory below. **In rc8, Esplora was the default unless the
   owner explicitly configured `[chain] backend = "bitcoind"` or `"electrum"`.**
   Keep the selected server on the same Bitcoin network as Lightning. Neither
   backend silently falls back to Esplora. Retained configs keep their selected
   source. Current fresh `init --tier full` defaults to owned Core; Electrum is
   explicit and Esplora requires `--accept-third-party-tip`. Follow
   [chain source](CHAIN-SOURCE.md) and the init network notice for fresh setups.
4. Remove stale `KONSENSUS_SQLITE_MIGRATIONS_DIR`, or supply the complete embedded
   SQLite set **001–028**. Check free space against the new 2 GiB default reserve.
   Keep the existing mnemonic, wallet, config, and pairing files in place. For
   encrypted seeds, arrange the interactive password or `--password-file` before
   starting the service.
5. Install rc8 and start using the same config. If a healthy legacy node refuses
   solely for missing `NODE_INITIALIZED`, use the explicit repair below. Startup
   writes `STATE_GENERATION` and applies pending migrations **020–028** before
   serving traffic. Do not delete safety markers or rewrite migration history.
6. Using your existing authenticated owner connection, inspect `/api/v1/status`:
   `disk_low`, `money_ready`, `chain_view`, `chain_sync`, `custody_mode`, and optional
   endpoint/STUN fields. A reachable API or a null diagnostic does not establish
   money readiness. Reconcile pending payments and outbox operations before
   retrying; never infer non-dispatch from a timeout or a missing fee field.
7. Update app decoders and capability checks using the compatibility section
   below, then verify ordinary reads and intended paid flows. Once LDK has
   started on rc8, preserve current state and roll forward only.

## MSRV (Rust 1.89+)

Workspace `rust-version` is **1.89** (raised from 1.88 to match the
lockfile). The locked `uuid` 1.28.0 declares `rust-version = "1.89.0"`, the
highest requirement in the resolved dependency metadata. Dependencies are not
downgraded to support an older compiler. Build with Rust 1.89 or newer; CI
continues to use stable, and release builds use `scripts/release-toolchain`.

Verified on 2026-10-22 with the rustup-installed Rust 1.89.0 toolchain on
`aarch64-apple-darwin`: `cargo +1.89.0 check --workspace --locked` passed
without changing `Cargo.lock`.

## Missing `NODE_INITIALIZED` after upgrade (pre-#76/#77 nodes)

Nodes deployed before bootstrap (#76/#77) never wrote a `NODE_INITIALIZED` marker. After
upgrading the binary, `konsensus start` refuses with reason
`identity_without_marker` when only identity material exists, or
`identity_and_state_without_marker` when identity and wallet/channel state exist,
but the marker is absent.

This is expected for a healthy legacy installation — not a signal to wipe the data directory.
Finish the one-time marker write (the node will **not** do this automatically):

```bash
konsensus repair mark-initialized --config /path/to/konsensus.toml --confirm
```

Use the same config path you pass to `konsensus start` (`-c` / `--config`). The repair
writes `NODE_INITIALIZED` and nothing else. Normal startup still validates config
and identity and applies pending migrations; repair does not bypass those checks.

See also [pairing security](security/pairing.md) for how the marker fits into bootstrap.

## Stale `KONSENSUS_SQLITE_MIGRATIONS_DIR`

Released binaries embed the full SQLite migration set. You normally **do not** need
`KONSENSUS_SQLITE_MIGRATIONS_DIR` on a production host.

If a systemd unit or shell profile still sets it to an **old on-disk migrations tree**
(from a July build, for example), the new binary may start against a database that never
receives migrations 020–028. That produces recurring storage errors (for example outbox
reconciliation failures, missing `outstanding_web_requests` for bound web replies, or
missing call-state tables) instead of a clean refusal.

From current releases, startup **fails closed** when the directory is missing any migration
version embedded in the binary. The error names the directory and the missing version numbers.

**Fix:**

1. Remove `KONSENSUS_SQLITE_MIGRATIONS_DIR` from the unit/environment so embedded migrations
   apply, **or**
2. Point it at a directory that includes **every** migration version the binary embeds (extra
   files are fine; the directory must be a superset).

After fixing the migrations source, restart the node. The node applies any pending schema
migrations itself on first open before serving traffic.

## Migrations 020–028 (rc7 → rc8)

`v0.3.0-rc7` (`958e399`) ends at migration **019**. rc8 embeds **020–028** (nine
SQLite migrations). Upgrades from rc7 apply them automatically when using
embedded migrations. If you override `KONSENSUS_SQLITE_MIGRATIONS_DIR`, that
directory must include **all nine** (plus every earlier version the binary
embeds) or startup refuses.

All nine are forward migrations; there are no shipped down migrations. Do not
run rc7 against the migrated database or drop these columns/tables to make it
start. The rollback constraints below apply to each listed migration, including
its PostgreSQL implementation; after the first rc8 LDK start, restoring an older
whole data directory is also unsafe even if SQL appears compatible.

| Ver | SQLite file | Purpose / introducing PR | State that must survive; rollback constraint |
| --- | --- | --- | --- |
| **020** | `020_pending_delivery_state.sql` | Delivery state and dispatch tracking (#103) | Preserve pending/paid dispatch evidence; no downgrade that forgets queued paid work. |
| **021** | `021_paid_delivery_rejections.sql` | Dispatch reset, retry/rejection fields, receipt acceptance backfill (#103) | Preserve paid-retry and acceptance tombstones; rc7 cannot enforce these semantics. |
| **022** | `022_receipt_bindings.sql` | Durable receipt bindings for duplicate ACKs (#103) | Do not discard receipt bindings after message retention; they prevent replay/duplicate acceptance. |
| **023** | `023_delivery_price_quotes.sql` | Durable recipient-issued quotes (#103) | Keep issued quote validity/expiry evidence through restart; do not roll back to earlier pricing state. |
| **024** | `024_outbox_operations.sql` | Exactly-once compose journal and legacy paid-row backfill (#113) | Keep operation IDs, payment identities and unresolved states; losing them can pay twice. |
| **025** | `025_outbox_recovery.sql` | Recovery accounting and compaction markers (#116) | Keep accounting/replay tombstones; do not restore older journal recovery blobs. |
| **026** | `026_outstanding_web_requests.sql` | Paid web-request reply bindings (#132) | Preserve outstanding request hashes and one-use consumption; rollback can lose or replay reply authority. |
| **027** | `027_call_state.sql` | Call state and replay lifetimes (#131) | Preserve used call IDs and pending operation reservations; downgrade loses call replay protection. |
| **028** | `028_call_request_hold.sql` | Pending request hashes and call admission holds (#131) | Keep request-bound reservations and holds; downgrade can expose unfinalized call signals. |

Files are under `crates/konsensus-storage/migrations/`. **PostgreSQL** applies
versions **020–028** through its embedded `pg_migrations()` runner. Dedicated
SQL dialect files under `migrations/postgres/` are
`021_paid_delivery_rejections.sql`, `024_outbox_operations.sql`, and
`025_outbox_recovery.sql`; 020 is inline PostgreSQL SQL, while 022–023 and
026–028 reuse the common files. `KONSENSUS_SQLITE_MIGRATIONS_DIR` affects SQLite
only; PostgreSQL does not load that directory. Migration-recovery bookkeeping
now follows the embedded PostgreSQL set (#142).

No additional numbered SQL migration landed in `5cf12a5..62238c2`. Rooms,
Browse, remote pairing bindings, paid peer exchange, fee evidence in recovery
blobs, and the generation marker still change protocol or persisted behavior;
absence of a new SQL number is not permission to downgrade.


## `[pricing] call_msat`

rc8 prices a call **offer** (kind 400) with `[pricing] call_msat` (default **10 000** msat).
The value must be **> 0** or config validation refuses. Answers (401), ICE (402), and hangup
(403) keep `realtime_signal_msat`. Omit the key to take the default; set it explicitly if you
want a different offer price on this node.

```toml
[pricing]
call_msat = 10000
```

## STUN (optional node listener + app setting)

Call **media** is WebRTC in the end-user app. Across NATs each peer needs a public
address. **Off by default** the node does not listen for STUN. The owner may enable an
optional binding-only responder:

```toml
[calls]
stun_listen = "0.0.0.0:3478"   # UDP; omit to keep it off (default)
```

- RFC 5389 **binding request → XOR-MAPPED-ADDRESS** only. No TURN, no relay, no auth,
  no per-call state (#136).
- **Firewall:** open **UDP** on the chosen port to hosts that should learn their mapped
  address (typically the public Internet, or a VPN path). Binding fails boot if the
  address cannot be listened on.
- Owner-only `GET /api/v1/status` reports `stun_port` and, when applicable,
  `stun_url` (`stun:host:port`) with `stun_source` (`own` or `configured` for a
  valid `[network] stun_server` fallback). `/health` reports neither.
- In the app, Settings → Calls still requires the owner to set (or confirm) a
  `stun:host[:port]`; nothing switches on automatically. With no STUN URL saved, calls
  use host candidates only (same network / VPN). TURN is unsupported.

See [`docs/v2/CALLS-PROTOTYPE.md`](v2/CALLS-PROTOTYPE.md).

## VM / multi-host upgrade rules (rc8 / rc9)

These rules apply when replacing the binary on a long-lived data directory (Mac pilot
or hosted VMs). They are operational constraints, not a claim that a particular
upgrade script is safe.

1. **Rollback window.** Restoring the old data directory after the new binary has
   started LDK and published Lightning state can get a channel **punished (funds
   lost)**. Rollback of the data dir (and any restored `migrations.old`) is only
   allowed **before the first LDK start on the new binary**. After that, roll
   forward only.
2. **No seed copy.** Do not write an extra mnemonic copy during upgrade. Leave the
   existing seed path alone (plaintext or encrypted).
3. **One VM at a time.** Upgrade hosts sequentially so calls, meetings, and front
   door are not split across mixed builds longer than necessary. Aim for the Mac
   pilot and each VM to end on the same build.

Migrations **020–028** apply at first open on the new binary (rc7 ends at **019**).
Confirm the live schema before upgrade; never run the old binary against the new
SQL after migrations have applied.

## Encrypted seed, password input, and custody labeling

Seed encrypt and `--password-file` shipped in #153. Custody labeling and
the remote-signer design note shipped in #154.

- Interactive `konsensus start` can prompt for the seed password. A **systemd** unit
  cannot type into that prompt. For an encrypted seed under systemd, use the opt-in
  `--password-file <path>` (regular file, mode `0600`, owner-only, **no symlink**).
  Starting this way leaves Touch ID approvals off (`seed_password_not_typed`).
- Launchers can use `init --password-fd <n>` (implies encryption) and
  `start --password-fd <n>` to hand over a password through a pipe; `0` means
  stdin. Write once, then close the writer for EOF. This avoids argv and a
  plaintext password file, and still leaves Touch ID approvals off. See
  [the handoff contract](operations/password-input.md) for limits and conflicts.
- A password file is readable by any process running as that user (including a paired
  app). It protects against **other OS users**, not same-user compromise.
- An encrypted seed on a VM the operator controls is **not** self-custody of a
  different kind: the node decrypts the seed into that machine's memory. Label it
  honestly via `[identity] hosted = true` (or cloud tier) so owner `/status`
  reports `custody_mode: hosted_custody`. Prefer that over implying the VM is a
  remote signer.
- `remote_signer` in `/status` is **reserved**. No config in this release produces
  it; see [`docs/protocol/REMOTE-SIGNER.md`](protocol/REMOTE-SIGNER.md) for the
  design only.

## Disk admission floor

The top-level `konsensus.toml` setting `disk_free_floor_bytes` defaults to
**2147483648 bytes (2 GiB)**. Put it before any `[section]` header:

```toml
disk_free_floor_bytes = 2147483648
```

The node probes available space (excluding filesystem blocks reserved for root)
on the directory containing its configured mnemonic and `ldk/` state at startup,
every five seconds while running, and before new invoice/payment/channel dispatch.
Below the floor, or if probing fails, new work is refused with `disk_low`; the
owner-only `/api/v1/status` reports `disk_low`, `disk_free_bytes` (null on probe
failure), and `disk_free_floor_bytes`. HTTP refusals use 503 and code `disk_low`.
The refusal occurs before dispatch: no payment is sent or invoice issued by that
refused operation. Work already paid for, status and other reads, channel closes,
settlement reconciliation, recovery and shutdown remain available. Admission
resumes automatically when space is at least the floor. A value of zero disables
the reserve, but probe failures still refuse new work.

This is a reserve, not a guarantee against filesystem exhaustion: other processes
and already admitted work can consume it. It checks the local state filesystem;
separately mounted SQLite/backup paths and external LND storage require their own
operator monitoring. Embedded LDK also checks the same floor before claiming incoming HTLCs or
accepting new inbound channels, including invoices issued before space dropped.
A refused HTLC is failed without revealing the preimage. Already claimed payments
continue through persistence/recovery. It does not make a remote Lightning server
stop accepting payments or channels; its own storage/admission policy remains
that server's responsibility.

## State generation and rollback safety

Before opening SQLite or constructing LDK, startup durably writes
`STATE_GENERATION` beside the configured mnemonic (the same parent as `ldk/`).
The marker uses format `bitsov-state-v1:<generation>`; this release introduces
binary/state compatibility generation **3** (host-binding and recovery journal safety). Future incompatible migrations or
LDK persistence changes must increment `STATE_GENERATION` in the binary before
state is opened. Publication uses a temporary file, file fsync, atomic rename,
and directory fsync. A process lease (`STATE_GENERATION.lock`) prevents concurrent
nodes from changing generation while another node owns this state.

An older guard-aware binary refuses a higher generation with
`state_generation_newer`; malformed or unreadable markers also refuse startup.
Keep the newer binary with its current data directory. Do not delete or lower
the marker to force a downgrade. Existing installations without a marker adopt
the current generation on first guarded startup. Binaries released before this
guard cannot enforce it.

**Never roll back a live data directory after the first LDK start.** Restoring a
pre-upgrade directory, VM snapshot, or old channel-state backup can broadcast a
revoked commitment and get a channel punished, losing funds. This applies even
when the binary's generation has not changed. The marker detects an older binary
opening newer retained state; it cannot detect restoring the whole directory
(including the marker) to an older snapshot, or establish channel-state freshness.
It is not permission to restore stale LDK state. Preserve the latest state and
follow [the recovery guidance](v2/RECOVERY.md); recovery commands themselves are
not gated by the disk admission floor.

## New config keys and changed defaults since rc7

Older binaries may reject these keys; do not reuse an rc8 config with rc7 as a
rollback workaround. Omitted opt-ins remain off. Chain backend selection also
selects embedded LDK's chain source; it does not reconfigure an external LND.

| Section | Keys / values | Default and compatibility |
| --- | --- | --- |
| Top level | `disk_free_floor_bytes` | `2147483648` (2 GiB); place before any TOML section. Zero removes the reserve, not probe-failure refusal. |
| `[chain]` Bitcoin Core | `backend = "bitcoind"`, `rpc_host`, `rpc_port`, `cookie_file`; alternatively `rpc_user` + `rpc_password_file` | Opt-in for rc8 and retained Esplora configs; the default for current fresh Full init. Bare host + port and exactly one file-based auth mode. No inline password or credential URL. When switching a retained config, replace the Esplora stanza rather than mixing backend keys. |
| `[chain]` Electrum | `backend = "electrum"`, `server_url`, `operator = "own"` or `"third_party"` | Server URL required; no default/discovery. `operator` defaults to `third_party`, even on loopback/LAN. `own` is the owner's declaration, not proof of validation. |
| `[remote_access]` | `listen_addr`, `advertised_endpoint`, `mdns` | Off unless a listener is set; `advertised_endpoint` optionally overrides the first auto-discovered endpoint. `[api] listen_addr` must stay loopback. Optional `mdns` build feature advertises only under `--home`; `mdns = false` opts out. Old apps use `pair-ticket --legacy`. Avoid API/P2P/Lightning TCP port collisions. |
| `[api]` | `allow_non_loopback_bind` | Default false. `listen_addr` must be loopback (`127.0.0.1` or `::1`). `0.0.0.0`, `::`, and LAN addresses fail validation until `allow_non_loopback_bind = true`. The flag does not relax the `[remote_access]` loopback requirement. |
| `[privacy]` | `peer_exchange = "off"` or `"paid"`, `shareable_peers`, `share_peer_labels` | Off and empty lists. Node-ID allowlists explicitly consent to sharing peers and, separately, their labels. Restart to apply; already issued quotes stay redeemable until expiry. |
| `[network]` | `advertised_addr`, `stun_server` | Optional; explicit advertised address wins. Discovery uses only owner-set STUN; no default third-party server. |
| `[calls]` | `stun_listen`, `max_call_minutes`, `media_max_frames_per_second`, `media_max_bytes_per_second`, `media_drop_bulk_over_share` | STUN omitted/off; outgoing paid call cap defaults to 60 minutes, bounded 1–240.; media limits default to 100 packets and 65536 bytes per second, per direction, and the socket closes past them |
| `[pricing]` | `call_msat` | New, default `10000`, must be positive; offer kind 400 only. |
| `[pricing]` / `[web]` | Existing `web_content_msat` / `page_price_msat` | Defaults changed from 50 to 1000 msat before rc8 (#167, #173). Retained `web_content_msat < 1000` is rejected at startup, even if web serving is disabled; raise or remove it. `page_price_msat` is legacy, not a separate charge override. Porch floors still apply to advertised and paid prices. |
| `[identity]` | `hosted` | Default false; true or cloud tier reports hosted custody. Seed encryption does not turn a hosted node into a remote signer. |
| `[routing_fees]` | `minimum_msat`, `proportional_millionths`, `maximum_msat` | Defaults `5000`, `10000` (1%), `10000`; callers can tighten the computed ceiling, not widen it. Principal-only app caps may now refuse. |
| `[lightning.liquidity]` (LDK) | `enabled`, `selected_provider`, `providers` entries with `node_id`, `address`, optional `token` | Off, no providers; LSPS2 funding pilot needs explicit provider/fee consent. No automatic failover. See [liquidity](LSPS2-LIQUIDITY.md). |
| `[lightning]` test backend | `backend = "shared_mock"`, `ledger_path`, `initial_balance_msat` | New local-only shared simulated settlement ledger for integration/rehearsal; no real funds. |
| `[sponsor]` | `enabled`, `gift_sats`, `fee_sats`, `purse_sats`, `kits_per_day` | Off; defaults 20000 / 100 / 100000 sats and 2 kits per rolling day. |
| `[onboarding_subsidy]` | `max_funding_fee_rate_sat_per_vb` | Default 0 forbids new subsidized opens. The worker requests the lower of operator/invite ceilings; backends unable to enforce it (including LDK) refuse before dispatch. |

**Existing LNbits configurations:** `[lightning] backend = "lnbits"` now fails
validation/startup with `not_supported` because this integration cannot enforce
per-payment routing-fee ceilings (#99). Select an explicitly configured LDK or
LND backend through a separate wallet migration; replacing config is not a fund
transfer.

For Core, keep RPC private/authenticated; restart BitSov after cookie rotation
because LDK captures credentials at startup. Pruned Core needs enough retained
blocks for wallet catch-up; missing historical data is unavailable, not a claim
of no confirmation. Electrum requires `ssl://host:port` for public endpoints;
plaintext `tcp://` is limited to loopback/private IPs (or `localhost`). LAN
hostnames require TLS. `.onion` is rejected for both schemes: no Tor proxy is
implemented. TLS IPv6 literals are also rejected by the pinned client's parser;
use a DNS hostname for TLS. Neither backend falls back to a public explorer.
See [chain source setup and limits](CHAIN-SOURCE.md) for exact constraints.

## App API and protocol compatibility

Accept additive response fields and tolerate absent optional fields when an app
also supports rc7. Check peer capabilities before offering new wire behavior;
a node implementation is not a claim that a matching app screen has shipped.

- **Scoped-token break (#73):** tokens without an `scp` (scope) claim are
  rejected (`401`), so rc7-era sessions/tokens fail after upgrade. Re-login via
  `POST /api/v1/auth/local` or re-pairing restores only `read` + `receive`, not
  rc7's full loopback authority. With those scopes, message/compose and file
  sends, pay/keysend, channel and on-chain operations, peer administration and
  live identity routes return `403` (`token lacks required scope`). Apps that
  sent over a loopback token must pair and obtain an owner `spend` grant, or use
  the Ed25519 key-proof `POST /api/v1/auth/token`. Only that key-proof endpoint
  mints full scopes: `admin`, `identity` and `credential` are not grantable to a
  pairing, and admin and live identity routes remain unavailable to it. Discard
  cached rc7 tokens; do not keep retrying them.
- **Restore route removed (#77):** live `POST /api/v1/identity/restore` returns
  `404`. Restore exists only on the bootstrap router before identity exists.
  Move first-run restore into that bootstrap flow; live replacement uses the
  owner-control workflow described in [pairing](security/pairing.md#live-identity-replacement-binds-five-fields).
- **Mnemonic verification (#164):** `POST /api/v1/identity/verify-mnemonic`
  now returns `400` if `passphrase` is omitted while the node has a BIP-39
  passphrase configured. Prompt for and submit the recovery passphrase.
- **Upload IDs and lifetime (#83):** `POST /api/v1/files` now returns opaque
  `stage-*` IDs rather than persistent upload UUIDs. Upload staging expires after
  five minutes and is lost on restart or paired-grant expiry/revocation. Once
  claimed by a send, it is consumed even on error/cancellation. Keep local bytes
  for re-upload; do not infer permission to retry an unresolved paid send.
- **Balance (#178):** read-scoped `GET /api/v1/payments/balance` retains
  `balance_msat` unchanged and adds flat optional satoshi fields
  `onchain_spendable_sats`, `onchain_total_sats`, `anchor_reserve_sats`,
  `lightning_spendable_sats`, `closing_sats`, `contested_sats`. Absent means
  unknown, not zero; explicit zero is known. LDK supplies the breakdown;
  unsupported providers omit unknown categories. Do not sum them: anchor reserve
  is within on-chain total and closing sweeps can overlap wallet funds. Contested
  claims are conditional; Lightning spendable is outbound capacity, not a
  guaranteed routable amount. The old aggregate is not spendable Lightning.
- **Chain status (#175, #179, #180):** owner `/api/v1/status` adds
  `chain_view.{backend,trust_level,host}`. **`own_node`** labels a configured
  Bitcoin Core source or Electrum declared with `operator = "own"`; other
  Electrum sources use the default `third_party`. Only apps used with `main`
  between #175 and #179 need to replace the interim `trustless` value in enum
  comparisons; `trustless` was never on the rc7 tag. These are configured
  ownership labels, not validation, sync, privacy, or custody guarantees.
  Nullable `chain_sync` has `state: "stalled"`, `since` (Unix seconds), and
  `last_error_kind: "sync_failed"`. It records observed LDK wallet failures,
  resets on restart, and clears as failing wallets recover. Null can mean no
  observed failure or no diagnostic support; it does **not** prove readiness.
  Use `money_ready` for money readiness; the diagnostic does not itself gate it.
- **Actual routing fees (#184):** compose results (including tracked operation
  lookup), payment-status, pay and keysend responses may add **`fee_paid_msat`**.
  It is omitted unless settled outgoing LDK fee evidence is known (including all
  admission/re-admission components for a compose aggregate). Older recovery
  records or unresolved/unsupported payments may omit it. Known zero stays zero.
  `max_routing_fee_msat` remains an authorization ceiling, not an actual fee;
  do not substitute it for a missing fee, infer settlement from fees, or change
  retry/accounting authority based on this reporting field.
- **Disk guard (#169):** owner status adds `disk_low`, nullable `disk_free_bytes`
  and `disk_free_floor_bytes`. HTTP `503` / `code: "disk_low"` means the refused
  new work was not dispatched; retain existing reconciliation paths. On platforms
  without the Unix disk probe, probing fails closed; this is not a supported
  Windows-money-operations claim.
- **Readiness, pricing and exactly-once:** use `money_ready`, `readiness`,
  `api_capabilities`, freshness headers, `operation_id`, operation `state`,
  `accepted`, `retry_allowed`, and explicit `not_dispatched`/`reason` semantics.
  Confirm all-in totals (principal plus routing ceilings), including first-contact
  grants, rather than retrying on generic errors. See [fee caps](v2/ALL-IN-FEE-CAPS.md)
  and [compose operations](v2/EXACTLY-ONCE-OPERATIONS.md).
- **Rooms (#155):** `room_binding_v1` carries a fixed 2–4-node roster in encrypted
  ordinary kind-0 chat. Compose returns `member_outcomes`; history returns `room`, `room_msg` and
  `copies`. History does not provide per-member payment retry authority. No new
  room SQL table or kind is added. Fan-out is untracked; never resend a
  whole room after partial payment. Retry only proven-unpaid `refused` members,
  using the same binding/message ID and capped, journaled 1:1 legs. `settled` and
  `unknown` members are not retry permission. Existing E2EE sessions and peer
  capability are required; a room leg never buys first contact. See [Rooms](protocol/ROOMS.md).
- **Browse (#149, #167, #173):** `porch_read_v1`, `POST /api/v1/browse/fetch`
  (`node_id`, `path`, optional `max_total_msat`, `max_routing_fee_msat`) and
  `GET /api/v1/browse/cards` implement paid text/card reads. Knock/session first;
  no implicit first-contact purchase. Kinds 500/501/510 bind the response to one
  paid request; a reply never grants admission. Card cache is memory-only.
  Update app price displays to the enforced 1-sat minimum. See [Browse](protocol/BROWSE.md).
- **Peer exchange (#170):** old unpaid `PeerExchangeRequest` is refused with
  `peer_exchange_requires_quote_and_payment`; `POST /api/v1/peers/:node_id/discover`
  now returns `400` for an authorized request with a valid node ID. Its former
  `requested`/`note` success fields are gone; disable the old unpaid app flow.
  Use the signed quote + paid kind-903 redemption protocol
  only with explicit spending authority. This cut ships the receiving service,
  not an HTTP buyer workflow or automatic discovery. Off/empty owner policy
  discloses nothing. A downgrade to the former unpaid-discovery behavior would
  lose these privacy controls. See [peer exchange](protocol/PEER-EXCHANGE.md).
- **Remote access (#156):** opt-in Noise tunnel with transport-key pinning and
  single-use pairing code; persisted pairing records gain a client transport
  binding. The app must implement the framing/auth protocol and still use paired
  JWT scopes. Local token minting is unavailable through the tunnel. Preserve
  pairing/revocation state; an older binary does not implement this transport.
  See [remote access](protocol/REMOTE-ACCESS.md).
- **Front door, invites and owner scopes:** front-door cards are the profile
  surface; `front_door` scope requires an owner grant. Legacy `/api/v1/invite`
  and `/api/v1/invite/redeem` return `410` / `legacy_invite_removed` (#151);
  move to invitee-bound `/api/v1/invites` and `/api/v1/invites/accept`.
  Introduction routes remain for sponsor kits, deprecated as profile routes.
  Preserve device/owner-approval keys, pairing scope/revocation state, and
  encrypted seed configuration; older binaries cannot be assumed to read them.
- **Calls/custody:** gate mesh legs on `call_meeting_v1`; kinds 400–403 remain
  a regtest signalling prototype. Optional `stun_port`, `stun_url`, `stun_source`,
  `peer_endpoint`, `peer_endpoint_source`, `peer_endpoint_reason` are owner status
  metadata, not automatic app settings. `custody_mode` reports `local_seed`,
  `encrypted_seed`, or `hosted_custody`; `money_signer` and `remote_signer`
  remain reserved and are not produced by configuration in this cut.

All protocol/persisted-state changes above share the migration rollback rule:
keep current payment, replay, pairing and LDK state; roll forward after the first
rc8 LDK start. Disabling a new opt-in does not undo already settled payments,
issued quotes, or persisted authorizations. This release does not provide a
reverse protocol or schema migration.


### Porch availability quotes

Upgrade both reader and serving node for `porch_quote_v1`. The node now checks
availability and the recipient's current price before any single-peer kind-500
payment, including `/api/v1/browse/fetch`. An older serving node fails closed
before payment. Content remains paid and single-use; quotes return no content.
Room compose rejects page/manifest kinds 500, 501, and 510 before payment
(HTTP 400, `porch_room`); use a single peer for these messages.

**Raising a tariff does not revoke outstanding offers.** A custom client can
pay the older kind-500 price until its offer expires: five minutes for a porch
quote, up to one hour for ordinary price offers. Timely settled payments have
up to one further hour to deliver. These offers survive restart. Safely
superseding them requires tariff/payment bindings that v1 does not store;
deleting them would also reject reads already paid before the raise. See the
[tariff-raise limitation](protocol/BROWSE.md#quote-before-payment-porch_quote_v1)
before treating a higher configured tariff as an immediate hard minimum.

Applications can call `POST /api/v1/browse/quote` with `node_id` and `path` to
preview availability, principal, and the routing ceiling. Handle HTTP 404
`porch_not_found` and the `porch_quote_unavailable`, `porch_quote_invalid`, and
`porch_unavailable` reasons as prepayment refusals. Do not auto-retry paid
failures. The safe default remains **1,000 msat = 1 sat**; explicit operator
prices at or above that floor are preserved. Lower retained values must be
raised or removed before startup. See [BROWSE.md](protocol/BROWSE.md) and
[NOTES-PORCH.md](../NOTES-PORCH.md) for compatibility and availability limits.

## N-M7a newcomer starter requests (PR-2)

The optional `[starter]` section exposes the paired `receive` starter-channel API
on embedded LDK signet nodes (regtest for tests). It defaults off; mainnet and
`allow_mainnet = true` remain refused. See [newcomer setup and recovery](ops/starter-newcomer.md).
No SQL migrations are added beyond PR-1's 031/032. New LDK channel records retain
initial-push evidence in optional TLV fields; older channels without that evidence
cannot be automatically verified as starter gifts. Ordinary channels and balances
remain usable. Automatic retries preserve an uncertain operation's UUID, and only
a proven hub refusal allows a bounded successor. The node never opens an
onboarding channel by itself: each starter still requires an owner request and a
hub invite, or a signet or regtest hub whose operator set `admit_without_invite`
(off by default; see [the hub guide](ops/starter-hub.md)). An app built for a test network (`BITSOV_BUILD_NETWORK=signet` or
`regtest`, which turns on `VITE_STARTER_AUTO`) sends that request on the owner's
behalf once, only right after a local box is set up on that Mac, and never after
the owner chose "Not now". Builds for any other network cannot send it.
