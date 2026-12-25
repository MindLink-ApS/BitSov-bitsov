# Starter hub (N-M7a PR-1, rc20)

This opt-in hub service requires embedded LDK on **signet** or **regtest**. Regtest is for tests. Mainnet, testnet, non-LDK backends, `allow_mainnet = true`, and `--home` / `--remote-unlock` are refused at startup. Existing configurations remain disabled. The [newcomer API and worker](starter-newcomer.md) are separately enabled on the newcomer.

```toml
[starter_hub]
enabled = true
capacity_sats = 100000
push_sats = 10000
funding_priority = "economy"
max_funding_fee_sats = 2000
max_opens_per_day = 20
max_concurrent_opens = 8
lifetime_budget_sats = 2000000
allow_mainnet = false
```

A hub opens a channel to each invited newcomer and carries their payments over those unannounced channels, so it also needs both of these, and startup refuses `enabled = true` without them (`starter_hub_requires_lightning_settings`, naming what is missing):

```toml
[lightning]
hub_only_channels = false
forward_to_private_channels = true
```

They are named, not implied: each is an owner opt-in with its own risk (see the `[lightning]` reference), and a node never changes its owner's configuration.

While the hub's Lightning backend is not up yet (its chain source was unreachable at start), a request is answered `hub_busy` with a retry time. Nothing is stored and no attempt window is opened.

Unless the hub serves boxes without an invite (next section), issue a pending invite for the newcomer's mesh identity through the existing Admin invite API. Issuance updates the live transport whitelist, including an existing connection. The newcomer connects its Lightning peer to the hub and sends a signed `StarterRequest` over the privileged Noise connection. Amounts are always selected by the hub configuration. Grant and operation records precede dispatch. ONB5 and the starter worker compete for the same pending invite before either may open.

The daily allowance resets at UTC midnight. The lifetime budget does **not** reset: it charges the full channel capacity, including ready and operator-resolved grants. At the defaults, twenty 100,000-sat channels exhaust the lifetime budget even if issued on different days. Increasing that budget is an operator configuration change and restart; a daily reset or channel close does not replenish it.

## Serve boxes without an invite (test networks)

A new box has no mesh identity until it is set up, and its app asks for the
starter channel by itself minutes later. An invite is bound to that identity, so
it can only come too late. For an evening where people set up their own boxes, a
hub on **signet or regtest** can serve them without one:

```toml
admission_mode = "price_open"      # top level, not in a section

[starter_hub]
enabled = true
admit_without_invite = true        # default false
max_uninvited_opens_per_hour = 10  # 1-100, any 60 minutes, not clock hours
uninvited_slot_minutes = 10        # 5-1440
```

Startup refuses `admit_without_invite` on any other network, also when the hub is
disabled (`starter_uninvited_network_not_allowed`), and with
`allow_mainnet = true`. It also refuses it without `price_open`
(`starter_uninvited_requires_price_open`): with whitelist admission a box the hub
does not know is turned away at the handshake and never gets an answer.

The request is the only frame that passes. The connection gains no standing: every
other unpaid frame from it is still dropped, and every message is still paid.

An invited box is served as before and does not count in the hour. For the rest:

| Limit | Setting | Refusal on the wire | Ask again |
|---|---|---|---|
| Once per mesh identity and once per Lightning key, for ever | none | `already_served` | never |
| Admissions in any 60 minutes | `max_uninvited_opens_per_hour` | `rate_limited` | when the oldest leaves the hour, at least 10 min |
| Hub-wide per UTC day | `max_opens_per_day` | `daily_cap_reached` | next UTC midnight |
| Hub-wide at the same time | `max_concurrent_opens` | `hub_busy` | 10 min |
| Hub-wide in total | `lifetime_budget_sats` | `budget_exhausted` | never |
| An invite for the box was revoked | none | `not_invited` | never |

A full hour is answered `rate_limited` because boxes already in use retry that
code by themselves; they treat a code they do not know as final. On the hub it is
counted in `konsensus_starter_uninvited_hour_full_total`.

**What holds a slot, and what frees it.** After `uninvited_slot_minutes`:

- A box that was admitted but left before its open is refused
  (`ln_peer_not_connected`, retry) and refunded. It stays counted in the hour.
- A box whose channel never completes gives its slot back. The grant becomes
  `resolved` with reason `slot_time_limit`. Its capital, day and identity stay
  charged, nothing is opened again, and if the channel completes later (a Mac that
  slept) it is still recorded as `ready`.

An invited box that gets stuck still holds its slot until an operator acts, as
described below.

**What someone with any number of identities can take.** At most
`max_uninvited_opens_per_hour` opens an hour, `max_opens_per_day` a day and
`lifetime_budget_sats` in all, plus the funding fee of each open (at most
`max_funding_fee_sats`). With the defaults: 10 opens in an hour, and 20 opens
(2,000,000 sats of channels and at most 40,000 sats of funding fees) in the life
of the hub. Of each channel only the push (10,000 sats) is given away; the rest
comes back when it closes, less closing fees. A refused request leaves no row and
costs no signature check once the hour is full.

They can also use up the hour, the day or the budget so that nobody else is
served. The limits bound the money, not that. If it happens, invite the boxes you
know (an invite skips the hour, not the day or the budget), raise the limit, or
turn the setting off. Turning it off refuses admissions not yet dispatched;
channels already open stay. Leave it on only while you expect people.

**Your friends count as uninvited too.** They share the hour, the day and the budget
with every stranger who can reach the hub. On a public address two hours of strangers
(ten an hour) use up a day of twenty, and with the defaults the budget as well. A
friend is then refused `daily_cap_reached` until the next UTC midnight, or
`budget_exhausted` for good. So for a first evening let only your friends reach it.

## Funding the hub for several opens in a row

Each admission needs `capacity_sats + max_funding_fee_sats + 25,000` spendable
sats on-chain: 127,000 with the defaults. Five opens need 635,000 (each keeps a
25,000-sat anchor reserve behind), a full hour of ten needs 1,270,000. Your deposit
must have one confirmation first.

One coin is enough in principle. Opens run one after another, and the change of one
is spendable for the next, unconfirmed, as soon as the hub's chain source shows the
funding transaction. The hub waits ten seconds for that. If the explorer is slower,
the change is held back, the next open finds no coin and is tried again on the
15-second tick; after three attempts the box is refused `open_failed` and retries an
hour later. **Separate coins avoid it: one confirmed coin of 150,000 sats per box you
expect.** Send them as separate outputs or separate payments to fresh addresses.

`max_total_channel_capacity_sats` (default 2,000,000, `[lightning]`) counts all the
hub's channels, also those that are not starters. When it is reached the answer is
`hub_capacity`, which a box does not retry. Leave room for 100,000 sats per box.

## Checklist: five boxes in ten minutes

Four friends and **you**. Friends reach each other, and you, only through the hub:
each box has one channel, to it. A box without one can neither pay nor be paid, and
that includes the owner's own. Yours is served like the others when its app asks.

The day before:

1. The hub runs on signet with these keys, all set before it is started on this
   version. Without the two under `[lightning]` it refuses to start
   (`starter_hub_requires_lightning_settings`, naming the missing one).

   ```toml
   admission_mode = "price_open"

   [lightning]
   hub_only_channels = false
   forward_to_private_channels = true

   [starter_hub]
   enabled = true
   admit_without_invite = true
   ```

2. Read this line in the hub's log after the start. If it is not there, the hub is
   not serving anyone:

   ```text
   starter hub on hub_only_channels=false forward_to_private_channels=true admit_without_invite=true max_uninvited_opens_per_hour=10 max_concurrent_opens=8 …
   ```

   An older config may name `max_concurrent_opens = 4` itself. Raise it to 8, or the
   fifth box waits at least ten minutes.
3. **The hub listens on your private network only**, the one your friends' computers
   are on (a VPN such as Tailscale). Bind both ports to the hub's address there, not
   to `0.0.0.0`:

   ```toml
   [network]
   listen_addr = "<hub's private address>:9736"

   [lightning]
   listening_address = "<hub's private address>:9735"
   ```

   Both ports answer from a friend's computer on that network and not from outside it.
   The app build names the same two addresses (it needs `BITSOV_HUB_PRIVATE_OK=1` for
   a private one).

   If the hub must be on a public address, count on strangers using it. Beforehand,
   raise `max_opens_per_day`, `max_uninvited_opens_per_hour` and
   `lifetime_budget_sats` **together**, with coins and
   `max_total_channel_capacity_sats` to match: the lowest of them is the real limit,
   and what you raise is what strangers can take. Set `admit_without_invite = true`
   only just before the evening.
4. **Ten separate confirmed coins of 150,000 sats** (1,500,000 in all). Five are the
   least; the rest cover a box that is set up again, and your rehearsals.
5. Room for five boxes and the rehearsals under `max_total_channel_capacity_sats`,
   `max_opens_per_day` and `lifetime_budget_sats`. Every rehearsal is charged to the
   budget for good.
6. One rehearsal with **two** new boxes and the final app, one of them on another
   network, no invite: from set-up to a usable balance with a clock, then one paid
   message each way.
7. Look at the hub's channel list: every rehearsal channel is ready or closed.

The same afternoon, after the last rehearsal and before anyone starts:

- **Budget.** `konsensus_starter_capital_committed_sats` on the hub's `/metrics` is what
  has been charged for good, rehearsals and closed channels included. Take it from
  `lifetime_budget_sats` and divide by 100,000: at least ten boxes left.
- **Day.** No number shows it. Count the boxes served since the last UTC midnight,
  rehearsals too, and take them from `max_opens_per_day`: at least ten left. In
  Denmark that midnight is 01:00 in winter and 02:00 in summer.
- If either is short, raise it in the config and restart the hub now.

On the evening:

8. No rehearsals in the last hour: they count in the hour.
9. Set up your own box first and wait for its channel. Then let the others start when
   they like.
10. Watch `GET /api/v1/payments/channels` on the hub: one private channel of 100,000
    sats per box. No block is needed.
11. A box that is refused asks again by itself after ten minutes or more, at most three
    times. Its owner can also ask again in the app after a refusal.
12. Keep the hub running and awake all evening, also after everyone has a channel. While
    it is off, nobody can pay anybody: every message and bill goes through it.
13. If more boxes are being served than you have friends, strangers have found the hub:
    set `admit_without_invite = false`, restart, and invite the friends who are missing.
    `konsensus_starter_refusals_total` on `/metrics` counts refusals by reason
    (`daily_cap_reached`, `hub_busy`, `budget_exhausted`).
14. Afterwards: `admit_without_invite = false` and restart. Keep the two `[lightning]`
    keys; the boxes still pay each other through the hub.

## Resolve an uncertain grant

After ten minutes without an unambiguous channel match, an operation is uncertain. A timeout, missing channel, or missing event never proves non-dispatch. Do not delete its rows or reduce its counters manually.

Inspect the hub's channel list and funding transactions. If the outcome remains unknown, the Admin-only endpoint below accepts the possible loss and releases the in-flight slot:

```http
POST /api/v1/onboarding/starter-grants/{request_id}/resolve
Authorization: Bearer <operator-admin-token>
Content-Type: application/json

{"resolution":"charge"}
```

The grant becomes `resolved`. Its capital charge, original admission-day charge and one-per-node/LN-key reservation remain. Repeating the resolution is safe. The endpoint has no refund option. A live dispatcher's proven `PaymentNotDispatched` result can release money. An expired or revoked invite also releases an admission when the transaction proves no dispatch operation exists. A later channel observation still reconciles the grant to ready.

## Funded channel that never becomes ready

This section is about invited boxes; one admitted without an invite gives its slot
back by itself.

A channel that still matches the grant but never reports durable readiness remains
`opening` and holds one concurrency slot indefinitely. The ten-minute uncertain
rule does **not** apply while that channel is listed, even if its peer is offline.
At the default limit, eight such channels block new admissions with `hub_busy`.
Calling `resolve` at this point returns a conflict; it cannot release the slot.

1. Inspect `GET /api/v1/payments/channels` and the funding transaction. Confirm the
   grant's channel ID, peer and capacity. Check confirmations and peer connectivity;
   allow normal recovery if the newcomer is expected to return.
2. If the operator decides to abandon the channel, use the existing close API with
   an operator token carrying Spend scope:

   ```http
   POST /api/v1/payments/close-channel
   Authorization: Bearer <operator-spend-token>
   Content-Type: application/json

   {"channel_id":"<listed channel_id or user_channel_id>","force":true}
   ```

   Force-close broadcasts the latest commitment when available; it incurs on-chain
   fees and funds may remain timelocked. It is not a refund of the starter grant.
   The close API requires the money backend to be ready.
3. Confirm the channel disappears from the hub's channel list. A `closing`
   response alone is insufficient. Keep the starter worker enabled and wait for
   its next 15-second reconciliation tick. Once the original open operation is at
   least ten minutes old **and** no channel matches, it becomes `uncertain`.
4. Call the Admin `resolve` endpoint above with `{"resolution":"charge"}`. Verify
   `state: "resolved"` and `inflight_released: true`. This releases only the slot:
   capital, admission-day usage and identity reservations remain charged, even
   when closing funds later return. The worker never reopens this grant. A later
   durable ready observation can still reconcile it to `ready`.

Recovery scans opening grants periodically and after startup, including operations already recorded as opened; it reads durable readiness rather than waiting for a replayed `ChannelReady` event. Ordinary pre-dispatch errors get at most three attempts. A refusal on the hub's own fee limit ends the grant immediately as `fee_too_high`, before the box is dialed or, if the hub's coins changed, when the transaction is built. Only the newest refused grant per requester is retained; a new admission replaces it. A refusal of a box without an invite is not stored, except one that was admitted first, which is kept while it counts in the hour. Rate-limited responses are not persisted and do not extend the ten-minute per-node admission throttle. Retained refusal UUIDs replay their status; older pruned UUIDs are evaluated again. Retryable refusals require a fresh request UUID.

## Privacy and rollback

Starter tables retain the LN key for uniqueness and recovery, but no IP/socket address or LN alias. Before dispatch the hub removes any previously persisted peer address and durably suppresses future `PeerInfo` persistence for that key. The newcomer must reconnect to the hub. Identity-bearing LDK connection/channel diagnostic records for marked starter peers are below INFO; ordinary peer and node lifecycle diagnostics retain their original levels; the hub's starter logs contain mesh id/request id and fixed outcomes only.

Set `enabled = false` and restart to stop the worker and capability advertisement. Existing channels remain intact. The Admin charged-resolution endpoint remains available for previously created uncertain grants.

PR-2 implements durable negotiated initial-push evidence and bounded, persisted retry successors. Timeouts reuse the same UUID; only an explicit retryable refusal permits a successor UUID. See [newcomer operations](starter-newcomer.md) for bounds, backoff and status. Mainnet still requires an explicit policy decision and idle reclaim.

## Confirmation policy and before-mainnet checklist

The starter channel is usable before its funding transaction confirms, on signet as
on regtest. The newcomer selects the hub as its `[lightning.liquidity]` provider, and
LDK accepts channels from a selected provider at zero confirmations. The regtest
scenarios (`scripts/regress/three_node_paid_e2e.sh`) check it with no block mined and
the funding transaction still in the mempool. `trust_no_reserve` is a separate
choice: it waives the anchor reserve. Until the funding confirms the newcomer trusts
the hub not to double-spend it. The time it takes on signet has not been measured.

The newcomer's `ready` request state is terminal. Once verified, it is not
re-checked for confirmation depth, a later deep reorg, or channel closure.
Before mainnet GO, decide and implement ongoing readiness/reorg/closure handling
and idle reclaim; a historical `ready` request must not be treated as proof of
current spendable channel liquidity. Mainnet remains disabled.


## App discovery and owner activity

On the **newcomer**, optionally configure an operator display name:

```toml
[starter]
enabled = true
hub_node_id = "<64-hex hub mesh identity>"
hub_alias = "MindLink signet hub"
```

This alias is display-only, not the hub's LN alias, address or identity. The
owner/paired `read` GET `/api/v1/onboarding/starter-channel` returns 200 before
any request, with `state: "not_requested"`, `hub_configured`, and `hub_alias`
when configured. Existing request responses include these discovery fields too.
`hub_configured` checks local enabled hub configuration, not reachability,
funds, invites or readiness. The capability advertisement is unchanged. These
fields are not published on unauthenticated health or discovery surfaces.

A paired `receive` POST accepts only `request_id`. Cost, fee, amount and push
fields are rejected before dispatch: the newcomer cannot spend through this
flow. Retrying the same UUID is idempotent; it does not create a second grant
or change the requesting device attribution. No additional owner approval kind
is needed for this receive-only request.

The newcomer's configured `api.audit_log_path` contains owner activity events
`starter.requested`, `starter.ready` and `starter.refused`. Each carries the
requesting `paired_device_id`, operation UUID, root request UUID, state and
terminal refusal reason. Retries and adopted operations retain the original
paired device after restart; historical requests predating attribution use
`unknown`. A requested entry is an intent recorded before persistence and may
remain if the process stops before creating the request. Audit write failure
blocks new dispatch until logging succeeds. Keep the audit file across restarts.
For a local console listing (using the configured path):

```sh
jq -c 'select(.event | startswith("starter.")) | {timestamp,event,actor,detail}' /path/to/audit.jsonl
```

These are private owner activity records; do not publish the log. No database
migration is required.

Conflicts before operation creation are separate `starter.request_conflict`
events, not terminal hub refusals; that UUID can be accepted later. Attribution
binds to the first device that requested the UUID. If authenticated adoption
revives a refused UUID, a new `starter.requested` transition allows its next
terminal outcome to be logged. Reconciliation repairs missing terminal events
for earlier operations even after a newer request becomes current. Startup
separates a crash-truncated journal tail before appending new records.
