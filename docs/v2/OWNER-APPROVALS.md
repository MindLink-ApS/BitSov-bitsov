# Owner approvals from the local CLI

The app hands off two decisions to the node owner. Run these commands in the
owner's terminal on the machine running the node. Each prints the complete
approval tuple before submitting it and exits nonzero if the node refuses it.
The explicit arguments are the approval: there is no additional yes/no prompt.

Both commands reject control characters, Unicode bidi controls, and invisible
formatting controls (U+061C, U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, and
U+FEFF) anywhere in string arguments, including in `--config`, and reject
leading or trailing whitespace. Values are never
silently trimmed. Summary strings are quoted and escaped (for example, a literal
backslash is displayed as `\\`); the control socket receives the original values.
Parse errors for these string/path fields also escape rejected values so they
cannot alter terminal output. Socket connection errors quote and escape paths.

Start the owner-managed node with its existing configuration:

```sh
konsensus start --config /path/to/konsensus.toml --owner-control
```

Both commands use the existing Unix control socket next to that configuration
(`control.sock`, mode `0600`). Add `--config /path/to/konsensus.toml` to either
command when not running from the node's data directory. The default is
`./konsensus.toml`. There is no HTTP fallback, token argument, or owner credential
returned to the app. Unix is required. A packaged app sidecar does not enable
this socket. Keep the owner node and terminal outside the paired app's control;
the socket is not a security boundary against a process running as the owner OS
user. Spend elevation requires a separate owner code, delivered to the node's
terminal or a protected file when headless. Identity replacement still requires
its owner-terminal confirmation.

## Headless approvals (systemd / no controlling terminal)

Start the node with `--owner-control`. A paired client's spend, front-door, or
device-key registration request creates a pending operation, never authority.
If the node cannot write to `/dev/tty`, it writes the approval instructions to
`<data_dir>/pairing/owner-approval-<op_id>` (`0600` in a `0700` directory).
The journal contains only that path and expiry; the path includes the `op_id`.
Do not copy the code into logs, shell arguments, or a journal-captured command.

1. Read the `op_id` from the journal path, or run
   `konsensus pair-status --config /path/to/konsensus.toml` as the owner to find it.
2. Read the matching protected file privately, for example in an editor over an
   owner SSH session. Check its operation id and expiry.
3. Run `konsensus grant --op <op_id> --config /path/to/konsensus.toml`, supplying
   budget flags when the client proposed none. Review the displayed terms and
   type the short code (or full `GRANT … CODE` line) at the prompt. For device
   registration, run `konsensus device approve --op <op_id> --config
   /path/to/konsensus.toml` and review the device fingerprint before entering its
   code. Device approval also requires the encrypted recovery phrase.

Both commands send approval only through `control.sock`; neither `pair-status` nor
socket descriptions return codes. Successful approval removes the file. Withdrawal,
wrong-code cancellation, expiry (within the one-second cleanup sweep), and clean
shutdown also remove it. Restart removes stale files and reissues codes for
unexpired pending requests; read the new file, since the old code is invalid.

Without owner-run mode, or if both the terminal and protected-file delivery are
unavailable, `POST /api/v1/pair/elevation-request` returns HTTP 409 with
`owner_approval_unavailable`; no pending operation is created. Device-key
registration on an owner-run node returns the same 409 if neither delivery
channel is available.

The file fallback trusts the node's OS user: an app with the same file access
can read and submit the code. Use an owner-managed account/data directory outside
the paired app's control. Terminal-delivered codes remain off disk. Device-key
registration uses the same protected-file fallback. Identity replacement still
requires the node's terminal and returns HTTP 409 `owner_approval_unavailable`
when terminal delivery fails, without creating a pending operation. Startup
warns and skips unavailable approvals, continuing with the remaining requests.

Doctrine: lines 1, 3, 5 and 6 hold. Local consent delivery does not settle a
payment or grant network admission; keys and bounded owner grants retain
authority, custody stays with the owner, and the access boundary is stated.

## First contact

```sh
konsensus approve first-contact --client <id> --op <grant_op_id> --to <recipient> --max-msat N [--contact-budget-msat M]
```

Copy the paired client id, its **current budget grant operation id**, the
recipient's 64-hex node key and the reviewed total first-contact ceiling. `N`
is in millisatoshis and covers admission plus the first message. The command
approves that ceiling; it does not fetch a quote or pay a message itself. The
app must still send within the approved cap. This command cannot create the
underlying spend grant.

The node requires that exact live client/grant binding and checks the ceiling
against its per-call, remaining total and existing recipient limits. Invalid,
revoked or replaced grants fail closed. `M`, if supplied, must cover `N`, fit the
grant's total budget and equal any existing cap for this recipient; it is never
silently clamped or ignored. When the contact has no cap yet, `M` establishes
one, allowing subsequent re-admission within that budget without a new prompt.
Omit it to leave the contact budget unchanged.

The authorization expires after at most two minutes, stays bound to this grant
and recipient, and is consumed once. A mismatched recipient cannot consume it;
a send replay cannot reuse it. Restart drops unused authorizations. Running the
owner command again is a fresh owner approval and replaces that client's unused
first-contact authorization; it does not reset any spending tally. A new quote
or renewed approval is needed when the old one expires.

## Sponsor gift

```sh
konsensus approve gift --intro <id> --newcomer <key> --hash <payment_hash> --gift-msat N --fee-max-msat F --code <6 digits>
```

Review the frozen candidate shown by the app and compare its six-digit code
with the newcomer. Supply the introduction id, newcomer node key, invoice hash,
exact gift amount and exact fee ceiling, all from that same candidate. Amounts
are in millisatoshis; preserve leading zeros in the code, for example `012345`.
Every field is required. The code must contain exactly six ASCII digits.

The node compares every field with the frozen funding intent before reserving
or paying. A mismatch leaves it awaiting approval and pays nothing. The same
sponsor policy, purse, fee and expiry checks apply as for owner HTTP approval.
Approval consumes the kit durably before dispatch: repeating the command cannot
pay it twice, including after restart. A reported `Unknown` state means the
outcome is uncertain and its purse reservation remains held; it is not a retry
instruction. Reconcile the existing kit before creating another one.

## App handoff and authority

The paired app may show or copy these command templates with the tuple filled
in, but must never execute the owner command, access the owner socket, or hold
an owner credential. Pass values as individual arguments if displaying them
through an integration; do not interpolate untrusted values into executable
shell text.

The existing HTTP boundaries remain enforced:

- Paired tokens calling `POST /api/v1/pair/first-contact-grant` receive **403**.
- A paired spend token calling `POST /api/v1/sponsor/approve` receives **409**
  (`sponsor_owner_approval_required`); a token without spend authority gets **403**.

These local commands do not add an app-callable approval route. See also
[F1 capped first contact](F1-CAPPED-FIRST-CONTACT.md) and
[K1 sponsor kit](K1-SPONSOR-KIT.md).

---

# Owner device approvals (v1)

`owner_device_approval_v1` in `/api/v1/status` advertises support for
`spend_grant` and `first_contact`. The additive sub-flag
`owner_device_approval_breaker_reset_v1` advertises `breaker_reset`; clients must
check this sub-flag before offering device resets. This is the node portion of the feature;
apps must implement display, biometric signing, discovery and continuation.
Older apps and the existing owner console continue to work.

A paired client, including an AI or read-only client, may **request** an
approval. A request grants nothing. Approval requires a **different pairing**
with an enrolled owner-approved P-256 device key at its current epoch, its own
paired token, and its own matching authenticated Noise session. Possession of
a token, a requester signature, or a claimed biometric result is insufficient.
`intent_key` re-verifies the enrolled key's seed-derived owner attestation for
this node. Unknown, revoked, forged and old-epoch keys cannot approve.
Even an enrolled owner device cannot approve its own pairing's request, except
one the node marks `self_approval` for the box's only owner device
([below](#one-owner-device-approves-its-own-weekly-budget)). An app on the same
machine as its box approves those, and only those,
[on the local API](#an-app-on-the-boxs-own-machine).

The node must be running with `--owner-control` or `--local-owner-device`
(including `--home`), with device approvals enabled. Capability advertisement
indicates protocol support, not that device authority is currently enabled.
Consult the existing `device_approvals` readiness signal before offering approval.
An unattended box has them off unless its owner chose
[`[pairing] unattended_device_approvals`](../operations/password-input.md#unattended-box-device-approvals-from-a-stored-password).
There the enrolled owner devices are the approval root, and every owner device
added or removed after setup pauses every approval below, relation envelopes
and weekly budget windows (a window already open included) for 3 days of the
node's running time: approval returns HTTP 409 with reason
`approval_key_cooldown` and the end time, stated against the node's clock. Check `owner_key_cooldown_until` in
`GET /pair/device-keys` before offering approval. Nothing else below changes.

## Request and discover

All paths below are relative to `/api/v1`. Use a paired read token.

```http
POST /pair/approval-request
{"kind":"spend_grant","terms":{"budget_msat":100000,"per_call_max_msat":10000,"window_secs":600}}
```

Spend terms use the console's normalized window limits and conservative default
circuit breakers (the 10-minute amount follows
`[spend] breaker_sats_per_10_minutes` when set). The amounts are held to
`[spend]` as well: `budget_msat` is at most the box's daily bound and
`per_call_max_msat` at most its per-payment bound (2,500 sats each by default),
or the request is refused with HTTP 400 before anybody signs. Without
`per_call_max_msat` the highest allowed value is filled in and signed. A grant
approved under higher bounds is lowered to the ones in effect at the next start.
An optional `recipient` is a 64-hex
node id; when present, that recipient is the exclusive payee and its cap is
the total budget. A request cannot customize breakers, authorize liquidity
fees, grant other scopes, or specify multiple recipients.

```http
POST /pair/approval-request
{"kind":"first_contact","terms":{"recipient":"<64-hex node id>","max_total_msat":1000,"budget_msat":50000}}
```

First contact requires a current live spend grant. `max_total_msat` is
1–100,000 msat. Optional `budget_msat` means the console's contact budget:
a persistent recipient cap covering this payment, no larger than the total
budget and equal to an existing recipient cap, if any. First-contact approval
uses the same per-call, remaining-total and remaining-recipient checks as the
console, rechecked at approval time. It does not itself debit money. Compose
consumes its authorization once and still reserves against the live budget.
The device-issued first-contact grant lasts at most **120 seconds**, and never
past the spend window. The console's existing lifetime is unchanged.

All request bodies reject unknown fields. Client identity, epoch, node,
live `grant_op`, nonce and operation id come exclusively from node state.
The response includes `op_id`, `expires_at`, `approval_message`, `owner_action`,
`status` and the structured operation. After a spend grant is approved, the
requester must refresh its paired token to obtain the new spend scope before
sending; approval does not widen a previously issued read/receive token. Requests expire after five minutes;
restart discards all pending operations. Limits: three unconsumed live requests
and 30 requests per hour per pairing, plus a node-wide bound of 1,024 live
operation records. Consumed records remain readable until expiry/cleanup.

`GET /pair/approval/{op_id}` is restricted to the requesting pairing and epoch.
`GET /pair/approvals/pending?approver_key_id=<key>` requires the owner's token
and matching Noise session and returns `{"pending":[...]}` with exact messages.
Discovery excludes the approver's own requests. `konsensus pair-status` also
lists pending operations, without granting authority.

## Exact bytes to display and sign

The owner app displays and signs the **node-returned** message from discovery,
not text supplied by the requester. UTF-8, no trailing newline:

```text
bitsov-owner-approval-v1
node:{fingerprint}
kind:{spend_grant|first_contact|breaker_reset}
client:{requesting client id}
client_pubkey:{requesting pairing public key}
epoch:{requesting pairing epoch}
grant_op:{current live grant op or -}
recipient:{canonical node id or -}
max_total_msat:{maximum first-contact payment or spend total}
budget_msat:{spend total or optional contact budget or -}
per_call_max_msat:{spend per-call cap or -}
window_secs:{spend window or -}
op_id:{server operation id}
nonce:{server 16-byte hex nonce}
expires_at:{absolute approval deadline in Unix seconds}
```

The deadline is signed as well as enforced by both wall time and elapsed time.
The first-contact authorization's separate 120-second lifetime begins when
approved. All numeric values are decimal integers; recipients are lowercase.

```http
POST /pair/approval/{op_id}/approve
{"approver_key_id":"<owner key id>","signature":"<hex DER P-256/SHA-256 signature>"}
```

Owner discovery is exposed only on the unlocked remote router. So is approval,
except for a pairing's own `self_approval` operation on a
`--local-owner-device` start ([below](#an-app-on-the-boxs-own-machine)).
Requests and own status are also available locally. Approval checks mode,
`intent_key`, expiry, consumption, distinct pairing, requester/node bindings,
signature and the live grant snapshot while holding the pairing mutex.
A replacement/expired grant invalidates the request. Verification, grant write
and single-use consumption cannot race revocation or another approval. Failed
persistence restores the previous grant and leaves the operation unconsumed.
Approval attempts are limited to 30 per hour per enrolled key, including failed
signatures; rate refusals are HTTP 429. Signature/self/binding refusals are 403,
expired operations 409, unknown operations 404; budget failures retain the
console path's `BudgetRefusal` API representation.

Spend grants record `granted_by: device:<key>` and persist the exact operation,
owner-attested device key and signature. The node verifies that evidence and
the immutable grant bounds before using these grants, including in home mode
and after restart. Revocation/epoch checks apply when approving: revoking the
approver later does not retroactively revoke another pairing's completed grant.
Revoke the requesting pairing or its grant to end that authority. First-contact evidence is memory-only with its one-use
authorization, so restart drops it. These receipts do not make the entire
mutable accounting ledger tamper-proof or change the trust model of older
console grants and relation envelopes.

Audit events `pair.owner_approved` and `pair.owner_approval_refused` contain the
approver key id, operation id and kind. They never contain signatures, tokens,
nonce, recovery phrase or other secret material. Invalid transport reaching
the handler is also audited; authentication/malformed-body middleware may
reject a request before the handler runs.

## Breaker reset (v1 sub-flag)

```http
POST /pair/approval-request
{"kind":"breaker_reset","terms":{}}
```

This requests a reset of the requesting pairing's current live spend grant.
No grant id, counters, budget or reset limits may be supplied by the caller.
A grant with no tripped breaker is refused. A **different enrolled owner
pairing** must approve, even when the paused pairing has an enrolled owner key.
OWNER authority means the node-verified owner attestation on the device key;
a read/spend token by itself never supplies it. The token and authenticated
Noise session must belong to the approving pairing.

The structured `breaker_reset` snapshot includes `tripped`, `breakers`, the
original `budget_msat` and `per_call_max_msat`, `remaining_msat`,
`grant_expires_at`, `resets_last_day`, and `state_digest`. Failure pause is
latched; minute/hour rate and ten-minute velocity limits recover with time.
`tripped` lists `grant_paused`, `rate_limit_minute`, `rate_limit_hour`, and/or
`velocity_limit`. Rolling refusals are recorded by the node, including a batch
that crosses a limit before the counter reaches it; they remain relevant for
that rolling window. Recent failures are shown as the consecutive failure
streak, alongside unresolved payment slots. No payment identifiers or backend
error text are exposed.

For reset messages the base fields use `recipient:-`, `max_total_msat:0`, the
original grant budget/per-call cap, and `window_secs:-`. After `expires_at`,
the node appends these lines in this exact order (still no trailing newline):

```text
tripped:{comma-separated reasons, failure/minute/hour/velocity order}
remaining_msat:{remaining budget}
grant_expires_at:{original Unix deadline}
paused:{true|false}
consecutive_failures:{count}
unresolved_payments:{count}
payments_last_minute:{count}
payments_last_hour:{count}
reserved_msat_last_10_minutes:{msat}
max_payments_per_minute:{limit}
max_payments_per_hour:{limit}
max_consecutive_failures:{limit}
max_msat_per_10_minutes:{limit}
resets_last_day:{count}
max_resets_per_day:3
state_digest:{lowercase BLAKE3 digest of the durable meter}
```

The owner displays and signs the entire node-returned message. Existing spend
and first-contact message bytes are unchanged. A payment reservation, outcome,
changed budget, grant replacement or intervening reset invalidates the reviewed
snapshot; request fresh terms. Even identical counters after a later pause
cannot revive old approval: every reset advances a durable generation.

At most **three successful device resets per grant per rolling 86,400 seconds**
are allowed, shared across approvers and pending operations. The count and
approver key/approval operation metadata are persisted atomically with reset;
restart, token refresh and console reset cannot clear this allowance. Future
timestamps still count after clock rollback. Over-limit approval returns 429
and leaves the breaker and request unchanged. Existing request and per-key
attempt limits apply too. Successes and refusals use the existing
`pair.owner_approved` / `pair.owner_approval_refused` audit events with
`kind:breaker_reset`; signatures and nonce are never logged.

Reset clears only rolling history, the failure streak and pause. It never
refunds spent budget, clears pending/unknown reservations or payment dedupe,
changes expiry/payees/caps, or replenishes unresolved failure slots. Write
failure rolls back the meter and leaves approval unconsumed. The original
spend approval receipt is preserved. The console command, its authorization
and its unlimited manual reset policy remain unchanged.

Pairing storage advances to **v7** for reset history/generation and rolling
refusal evidence. Existing v2–v6 files load with empty reset history and
migrate on write; older binaries refuse v7 instead of dropping this state.
Back up before upgrading; do not downgrade a v7 pairing store.

## Weekly budget (v1 sub-flag)

`owner_device_approval_weekly_budget_v1` advertises the `weekly_budget` kind:
one approval for a standing messaging budget of up to seven days, instead of a
spend window of at most 24 hours.

```http
POST /pair/approval-request
{"kind":"weekly_budget","terms":{"weekly_msat":10000000}}
```

| Term | Default | Bounds |
|---|---|---|
| `weekly_msat` | required | at least `daily_msat`, at most `daily_msat` × `days` |
| `daily_msat` | `weekly_msat`, at most 2,500,000 | 1 – 2,500,000 msat over any rolling 24 hours |
| `per_call_max_msat` | 700,000, at most `daily_msat` | 1 – `daily_msat`; messages keep the 6-sat cap |
| `days` | 7 | 1 – 7 |

These are the default bounds. The node config's `[spend]` section may raise
them up to hard maximums: daily 25,000,000, weekly 25,000,000 (and never
above `daily_msat` × `days`), per call 6,010,000, and the windows' breaker to
12,100,000 msat per 10 minutes. See
[Spend bounds](../SPEND_BUDGET_GRANTS.md#spend-bounds-spend).

The node normalizes every default into the operation before anyone signs, so
the displayed and signed numbers are the enforced ones. The message uses the
base fields with `recipient:-`, `max_total_msat` and `budget_msat` set to the
weekly total, `per_call_max_msat`, and `window_secs` = `days` × 86,400, then
appends one line (still no trailing newline):

```text
daily_msat:{daily cap}
```

A **different** enrolled owner device approves it exactly as a spend grant.
The node then writes a standing allowance on the requesting pairing:
`set_by: device:<key>`, the daily cap, the per-call cap, `until` = approval time
plus `window_secs`, the default breakers, `weekly_msat`, and the signed receipt.
From then on the app asks for a window as before
(`POST /pair/elevation-request` with a budget proposal) and the node opens one
itself when it fits: at most 24 hours, inside the per-call cap, the rolling
daily cap and what is left of the weekly total (refusals fall through to the
owner path unchanged). Each window is marked as opened under this approval
when it opens, so the weekly total counts it whatever the clock does later.
Windows carry the receipt and pay messages and calls only, never an invoice or
a keysend. Every use of a window (grant view, staging, reservation, dispatch)
checks again that its receipt verifies, that the budget on the pairing is still
the one that receipt approved and is honoured now, that the ledger records
exactly this window under the approval with at least its budget, that every
window opened under the approval together stays within `weekly_msat`, and that
no other grant carries its id. Anything else refuses the spend. The budget's
record, its windows and their grants carry a seal keyed from the owner key
(see [password input](../operations/password-input.md#unattended-box-device-approvals-from-a-stored-password)):
a start that finds them edited on disk, or changed by a start without device
approvals, removes the budget, and the owner approves a new one.
Breaker history carries from window to window as for every allowance.

This works without `[pairing] standing_allowance_v1`, which still governs only
console allowances from `pair-ticket --allow`. A weekly budget is honoured only
while device approvals are on (owner-run or local-owner mode), its receipt
verifies against the stored terms, and its approving key is still enrolled at
its epoch. It ends when:

- its days are over;
- the approving key is revoked, or its pairing is revoked, rotated or moved to
  a new epoch (the open window ends with it);
- the owner runs `konsensus grant-revoke --client-id <id>` (or `--all`);
- the requesting pairing is revoked or its epoch changes;
- a new weekly approval replaces it. The rolling daily ledger carries over, and
  the weekly total starts again from the new approval.

### One owner device approves its own weekly budget

`owner_device_approval_weekly_budget_self_v1` advertises this. When the box
has **exactly one** owner device key whose owner approval verifies, and the
`weekly_budget` request comes from the pairing that holds it, the node marks
the operation `self_approval: true` (in the request response and in
`GET /pair/approval/{op_id}`), its `owner_action` says to approve on this
device, and its message ends with one more line after `daily_msat`:

```text
self_approval:true
```

The device finds it in its own `GET /pair/approvals/pending?approver_key_id=<key>`
(discovery lists other pairings' requests plus this pairing's self-approval
requests) and approves it on the same route,
`POST /pair/approval/{op_id}/approve` with
`{"approver_key_id":"<its own key id>","signature":"<hex DER over approval_message>"}`,
using its own token and authenticated Noise session. At approval the node
checks again that the key is the box's only owner device and belongs to the
requester at its epoch, and that no owner key was added or removed in the last
3 days on **any** start (HTTP 409 `approval_key_cooldown`). The limits are
those of every weekly budget. With two or more owner devices nothing is marked
and a different device must approve; a self-marked operation can only be
approved by its requester, and no kind but `weekly_budget`, `first_contact` and
`pay_invoice`
(next section) is ever self-approved (HTTP 403).
A self-approved budget opens windows only while its device is still the only
owner device and no key-change pause is running, and the window it already
opened stops paying with the store write that enrolls a second owner device
or starts such a pause.

### One owner device approves its own first contact

`owner_device_approval_first_contact_self_v1` advertises this. The same rule,
for one more kind: on a box with **exactly one** owner device key, a
`first_contact` request from the pairing that holds it is marked
`self_approval: true`, its message ends with the `self_approval:true` line,
and that device approves it on the same route with its own key. Without this,
an owner with a single device could write to a new contact only from the
console.

Nothing else about a first contact changes. It still needs the pairing's live
spend grant (for a single device, the window its weekly budget opened). The
authority issued is for the one recipient named in the signed message, at most
the signed total, at most 100 sats and at most the grant's per-payment term;
it is used once and lapses after 120 seconds. The grant's remaining budget,
recipient caps and breakers apply when it is approved and again when it is
spent. The signature is over the node's nonce and expiry and is consumed with
the operation, so it approves that operation once. The owner-device and
key-change checks are those of the weekly budget above, made when the request
is created and again when it is signed (HTTP 403, or 409
`approval_key_cooldown`).

A pairing that does not hold the box's only owner device key is never marked:
its first contact is approved by an owner device on another pairing, as
before. `spend_grant` and `breaker_reset` are never self-approved.

To decide whether to offer it, read `owner_device_count` (1) and
`self_approval_cooldown_until` (null) in `GET /pair/device-keys`, then trust
the node's `self_approval` on the operation. `owner_key_cooldown_until` is
null on starts whose root is not the owner devices (password typed, local
owner authority), while a self approval still waits out the pause there;
`self_approval_cooldown_until` reports it on every start.

### An app on the box's own machine

`owner_device_approval_local_self_v1` advertises this. An app that runs its own
box on the same machine is paired over the local API and has no tunnel, so it
could ask for a self approval but never give it. On a `--local-owner-device`
start (`--home` includes it) the same route is therefore also on the local API:

```http
POST /pair/approval/{op_id}/approve
{"approver_key_id":"<its own key id>","signature":"<hex DER over approval_message>"}
```

It takes only an operation the node marked `self_approval`: the caller's own
`weekly_budget`, `first_contact`, `pay_invoice` or one of the invite kinds of the
next section, on a box with exactly one owner device. For a weekly budget and a
first contact, the signed bytes, the limits and the checks at request and at
signature are those of the two sections above, run by the same code.

Reaching the local API authorizes nothing, and neither does a paired token. The
owner key's signature over that exact operation does. Another program on the
machine without a paired token gets HTTP 401. One that is paired itself gets
unmarked operations, which this route refuses. One that holds the app's token
can ask but not sign. The app must keep the key where every signature needs the
owner (Touch ID, for instance); the node cannot check that. An approval widens
no pairing: `spend` still comes only from a live grant, as before.

HTTP 403 refusals that only this route gives carry a `reason`:

| `reason` | Meaning |
|---|---|
| `local_owner_device_required` | The node was not started with `--local-owner-device`. |
| `noise_required` | The pairing has a tunnel key: it approves over its own Noise session. |
| `self_approval_required` | The operation is not marked `self_approval`: a different owner device approves it, over its tunnel. |

On this route an attempt without a valid owner signature counts against the
pairing (30 per hour), not against the key, so a program that got hold of the
app's token cannot use up the owner's attempts: a valid signature still gets
through. Valid ones count against the key's 30 per hour. (Such a program can
still fill the pairing's limits on *asking*. It gains nothing by it.)

`GET /pair/approvals/pending` stays tunnel-only; the app signs the
`approval_message` its own request returned.

A first message from such an app:

1. Check `owner_device_approval_local_self_v1` in `GET /status`, and in
   `GET /pair/device-keys` that `local_owner_device` is true,
   `device_approvals` is `enabled`, `owner_device_count` is 1 and
   `self_approval_cooldown_until` is null.
2. Hold a live grant: either a window inside a weekly budget (`weekly_budget`
   signed once, then `POST /pair/elevation-request`), or a signed contact
   envelope for this contact (`POST /pair/relation-intent`). Its per-payment
   limit must cover the whole first contact. One kind at a time: while one is
   live the node does not open the other. Then refresh the paired token.
3. `POST /pair/approval-request` with `first_contact`, the contact's node id and
   the total shown to the person: admission, message and both routing-fee
   ceilings.
4. Check that `self_approval` is true, sign `approval_message`, and approve.
5. `POST /messages/compose` within 120 seconds, with `max_total_msat` at most
   that total.

A call never pays a first contact: without a session it is refused with
`call_needs_contact`, so the first message comes first. The call is then paid
from the live grant with no first-contact approval. The grant's per-payment
limit (`per_call_max_msat` of a window, `per_act_max_msat` of an envelope) must
cover the contact's call price plus the routing-fee ceiling, for the offer and
for each block, and what is left of the grant must hold the offer, every block
the call may last, and the closing signal.

A first contact opens one door, not two. The writer paid for the other node's
admission; a `price_open` writer still charges that node for its own, and
refuses its answer and its call signals until it paid or was listed. The answer
is then refused unpaid with HTTP 409 `first_contact`, although there is a
session. Do not ask for a first-contact approval there: it is granted, but does
not carry the send. With a session, admission and message together stay under
the 6-sat messaging limit, which the default routing-fee ceilings exceed, and
the send is refused unpaid with `per_call`. The approved total raises that limit
only for a contact without a session.

So let the other person in when writing to them: have the owner device sign an
`invite_create` for that node (next section). It lists the node at once, on the
live connection too, and its answers then cost the message price only. The other
person should accept it as well: until they list the writer, the writer owes
admission again after every reconnect, and meets the same limit.

### Invites from an app on the box's own machine

`owner_device_approval_local_invites_v1` advertises three more kinds. The
owner's own invite routes need `admin`, which no pairing gets. This app asks for
one act at a time instead, signs it, and the node carries out exactly that act:

```http
POST /pair/approval-request
{"kind":"invite_create","terms":{"invitee_pubkey":"<64-hex node id>","addr":"<host:port>","expiry_unix":1798000000}}
{"kind":"invite_accept","terms":{"token":"<invite token>"}}
{"kind":"invite_cancel","terms":{"invite_id":"<invite id>"}}
```

The node checks the request as its invite routes do and answers with an
operation marked `self_approval`. The base fields of its message use
`grant_op:-`, `max_total_msat:0` and `-` for every other amount; `recipient` is
the other node (whom we invite, or who invited us). After `expires_at` come:

```text
invite_address:{address the invite carries, or -}
invite_expiry_unix:{when the invite ends, Unix seconds}
invite:{- to create, BLAKE3 hex digest of the exact token to accept, invite id to cancel}
self_approval:true
```

The structured operation repeats these as `invite: {peer, address, expiry_unix,
invite}`. Show the person the node and address from there, not from the link. An
address with a space, a control or a non-ASCII character is refused.

Approve it on the local route above, within five minutes. The signature uses the
operation up and the act runs at once. The answer is the operation plus
`result`: what the owner's route for that act returns (`invite_id`,
`invite_token_b64` and `invite_link`; or `inviter_pubkey`, `addr` and the rest;
or `revoked` and `contact_removed`). If the act
itself fails, the answer is its error with `reason: "approval_used"`: the
operation is spent and the same signature can never work, so make a new request
and ask again. Accepting the same invite again is safe.

- Only the pairing without a tunnel key that holds the box's only owner device
  key, on a `--local-owner-device` start, gets such an operation. Anyone else is
  refused with HTTP 403 `local_app_required`, already when asking. These kinds
  are never approved over a tunnel or by another device.
- No pairing gains `admin` or any other scope, and nothing stays approved after
  the act.
- An invite created here names no channel size, fee rate or channel deadline.
  The node's defaults hold, as for an invite that leaves them out.
- Cancelling ends the invite and takes back the admission it gave, so the
  invited node can no longer connect with it (`contact_removed: true`). A
  contact added another way (an invite this node accepted, by hand, from its
  config), or one that has completed a handshake even once (also while it is
  offline now), stays (`contact_removed: false`): ending that is the owner's
  `DELETE /peers/{id}`.

Listing needs no signature: `GET /invites` takes `read`.

`GET /pair/grant` adds an `allowance` object whenever the pairing has one:
`daily_msat`, `per_call_max_msat`, `until`, `set_by`, `set_at`,
`remaining_msat` (daily), and for a weekly budget `weekly_msat` and
`weekly_remaining_msat`. Pairing storage is **v9**.

### Paying one invoice

`owner_device_approval_pay_invoice_v1` advertises the `pay_invoice` kind. Every
budget above pays messages and calls only. This kind pays one invoice, once, and
approving it is what pays it. Only an app on the box's own machine may ask (a
`--local-owner-device` start, a pairing without a tunnel key; otherwise HTTP 403
`local_app_required`).

```http
POST /pair/approval-request
{"kind":"pay_invoice","terms":{"invoice":"<BOLT11>","max_fee_msat":5000}}
```

The node reads the amount, payee, hash and expiry from the invoice itself.
`max_fee_msat` is optional and can only lower the node's own routing-fee
ceiling. Where the limit for one payment leaves less than that ceiling, the node
lowers it, but never below the smallest ceiling it uses (5 sats by default). The
answer has the usual fields and `payment`:

```json
{"payment_hash":"…","payee":"…","amount_msat":400000,"max_fee_msat":5000,
 "max_total_msat":405000,"invoice_expires_at":1766400000}
```

In the signed message `grant_op`, `budget_msat`, `per_call_max_msat` and
`window_secs` are `-`, `recipient` is the payee's Lightning key and
`max_total_msat` is the most the payment can cost. After `expires_at` follow:

```text
payment_amount_msat:400000
payment_max_fee_msat:5000
payment_hash:<64 hex>
payment_expires_at:<Unix seconds>
self_approval:true
```

`self_approval:true` is there when the box's only owner device asked. It then
approves with `POST /pair/approval/{op_id}/approve` on the local API; on a box
with more owner devices, another one approves over its tunnel. A signature is
needed every time, and nothing stands afterwards.
For three days after an owner key was added or removed no payment can be asked for
or approved, by any device (HTTP 409 `approval_key_cooldown`).
`GET /pair/device-keys` says until when (`self_approval_cooldown_until`, Unix
seconds). The key a box is set up with is not a change. The three days count
only while the node runs, so that time moves on while the computer sleeps or is
off. A box set up before version 0.3.0-rc27 has no record of its key: its first
start with rc27 or later begins the same three days, once.

The approval answers with the operation and `result`, the body
`POST /payments/pay` gives: HTTP 200 with `status: settled`, or HTTP 202 with
`status: in_flight`. `GET /pair/approval/{op_id}` answers the same later, also
after a restart, with `status: failed` once it is proven that nothing was paid.
The pairing that asked and the one that approved read `result` with `read`;
nobody else reads it. Approving again never pays again: it answers what
became of the payment. After a failed payment it is refused with
`approval_used`; ask for a new approval.

Asking is refused, before anything is signed, with:

| HTTP | `reason` |
|---|---|
| 400 | `payment_invoice_invalid`, `payment_no_amount`, `payment_invoice_expired`, `payment_own_invoice`, `payment_wrong_network` |
| 409 | `payment_unresolved`: an earlier payment has no final outcome yet; `open_op_id` names it if it is yours, `unknown_from` (Unix seconds) is about when it can end as unknown, at ten minutes for each block to come, or `null` while the block height or a block's time is not known within a second |
| 409 | `payment_invoice_used`: this invoice was tried before; ask for a new one. Also said of an invoice whose payment ended as `unknown`: it may have been paid, so ask the recipient first |
| 409 | `payment_already_made`: this invoice was paid |
| 409 | `payment_limit_per_payment`, `payment_limit_10_minutes`, `payment_limit_daily`, `payment_limit_weekly` |

The same checks run again, with the record, when the signature arrives.

**One payment at a time.** A payee can hold a payment for a long time. Until the
wallet reports that it settled or failed, its amount stays reserved and no other
invoice can be approved, however long that takes. Messages and calls go on in
what is left of the box's total.

The embedded wallet writes its record of a payment before it sends it
(`vendor/ldk-node/src/payment/outbound.rs`). So a payment on its way is always
known to it, and one that was recorded but never sent is reported as failed after
the next start. Earlier versions sent first and wrote second, and a stop in
between lost the record for good. An approval does not say which version it was
tried with, so "not known" must still never be read as "not paid". `failed` needs positive proof: the wallet reported a failure or refused
before sending, or the node's own mark, saved before the wallet is asked, shows
that it never was.

If the node stopped after that mark and the wallet does not know the payment, the
node reports `in_flight` and does not guess. It ends such a payment as
`status: unknown` once the wallet is ready, still does not know it, 2,016 blocks
have passed since the wallet was asked, and the newest block was made at least
eight days after the one 1,008 blocks after that moment. A payment can be held
for at most 1,008 blocks and would then count for a week; the eighth day covers
how far a block's timestamp may be off, and that block is read once more before
the wait ends. Blocks and their timestamps decide, never the box's clock; without
them the node waits. Nothing is sent again, and new
payments work from then on. If the wallet learns of it after all, the outcome is
corrected and counts for the limits. `unknown` is not `failed`: the recipient can tell whether the money
arrived. An invoice can live longer than these blocks take, so it is not approved
a second time: the record is kept for as long as the invoice can be paid, and at
least 30 days.

**One invoice, one payment, by any route.** Before the box hands an invoice to the
wallet it writes down the payment hash, once, and it looks for the hash in all its
own records: approved payments, `POST /payments/pay`, messages and admissions, and
sponsor gifts. The rule is the same for every one of them. One that was
settled, is on its way or ended without an answer is not paid again, whoever asks,
the owner's own key included: HTTP 409 `payment_already_made`,
`payment_unresolved` or `payment_invoice_used`. The recipient can make a new
invoice. A payment that is proven to have failed may be tried again, as far as the
wallet takes the same invoice twice. The built-in wallet does not: it refuses a hash
it knows, and nothing is paid. If the answer to that second try is lost, the
wallet can go on naming the first failure, so the invoice is not tried a third time:
ask for a new one. That second try ends as `unknown` by the same blocks as an approved
payment above, for a message, an admission and a sponsor gift too, and the invoice stays
used. So does the first try of a message, an admission or a gift whose answer was lost, if
the wallet has no record of it; for one that an earlier version sent, the blocks count
from the first time this version asks. What was held for it then counts as spent, and nothing is
held any more. If the wallet learns after all that it arrived, that is told. A repeat
under the same `request_id`, also at the same moment, is
told what became of that one payment.

If one of these records cannot be read, no invoice is paid, not by a message
either: it may be the one that says so. The answer is `payment_records_unreadable`
and names the record. The box reads it again at the next payment, so nothing has to
be restarted once it can be read.

Admissions and gifts are kept in files: `admission-attempts/<contact>` and
`sponsor/kits.json` in the data folder. They have to be readable once, at the first
payment with this version. From then on the box knows the invoices they name from its
database, and a file that goes bad later stops nothing. If one is damaged before that
and cannot be repaired, keep a copy and move that one file out of its folder: the box
then goes on. Do this last: the file is the only record of the invoices it names, and
the box could pay one of them again.

The same holds for a damaged row of the payment ledger or of the sent messages: until
every row could be read once, a row that cannot be read stops all invoice payments. The answer to the owner's own
key names up to three such rows; an app is told how many there are. On the box, with the
node running or stopped, its owner sees what is left of each (id, date, amount, payment
hash) with

```sh
konsensus repair payment-records --config /path/to/konsensus.toml
```

Ask the recipient whether that payment arrived. Then retire the row:

```sh
konsensus repair payment-records --config /path/to/konsensus.toml --retire <ID> --confirm
```

The box goes on at the next payment. Nothing is deleted: the damaged row stays in the
database under an id that begins with `retired:`, and a note takes its place, so a repeat
of that request is refused and not paid again. A row whose id is damaged is shown under
`hex:` and the bytes of that id, or as the id reads now if it is still text; it stays where it is, as does a row on a part of the disk
that cannot be written, and the note says that it is retired. If not even the ids on a
bad part can be read, its place is named, such as `rows:messages:120-139`: retiring that
means that the box goes on without whatever stood there. If the payment hash could
still be read, the invoice stays used. If not, the box no longer knows which invoice it
was and could pay it again; an earlier invoice that no record settles is then refused
unless the wallet says that its payment failed. A row that can be read is never retired. Do not put an old copy of the
database back: it does not know what the box has paid since.

The list of the invoices from before is kept twice, in the database and in the file
`invoices-read-from-before.json` in the data folder, and is made again from the records if
both are damaged. If the note of one invoice (`invoice:<payment hash>`) is damaged,
only that invoice is held back. That its payment is on its way or arrived is still told. A
failure is not, because it can be the one of an earlier try: like a payment the wallet
knows nothing of, it is held, ends as `unknown` by the blocks and then counts as spent. If the database does not answer at
all, no payment is made; if that stays so after a restart, the database file itself is
damaged and there is no repair for it here. If only a part of it cannot be read, the box
goes by the rest: rows there are damaged rows as above, and a note of one invoice that
cannot be read there gets another beside it, which counts for as long as that is so. If
the index is damaged and the rows are whole, all of them are still read; new rows that
belong on the bad part of the index are refused. On a box with few payments that is every
new one. `konsensus repair payment-records` names a damaged index, and says whether new rows
can be written: it writes one that stands for no payment and deletes it again. If it says
that the records and their index do not agree, do not repair it: one of the two names an
invoice wrongly, nobody can tell which, and the repair keeps only what the rows say. Keep the
database as it is. If only the index is damaged, stop the node, keep a copy of the database, and write the rows into a new file. No
file with the name `new.db` may be there before:

```sh
sqlite3 <database> .dump | sqlite3 -bail new.db
sqlite3 new.db "PRAGMA integrity_check"
for t in channel_open_operations outbox_operations messages; do
  sqlite3 <database> "SELECT COUNT(*) FROM $t NOT INDEXED"
  sqlite3 new.db "SELECT COUNT(*) FROM $t"
done
```

Only if no command shows an error, the check says `ok` and both counts of each table are the
same may `new.db` take the place of the database, with the same owner and permissions; move
the `-wal` and `-shm` files of the old one away with it. If anything differs, do not use
it: a record that is missing is an invoice the box could pay again. That is also so if rows
are damaged too; `new.db` is then empty.

If the part of the table that new rows go to is damaged, every payment is refused, and
there is no repair here that keeps every record. Keep the database as it is. If the disk
takes no writes, every payment is refused too: that is the disk's fault, and the database can
be whole.

If the box stops after it wrote the hash down and before it is sure that the wallet
was asked, that invoice stays refused with `payment_invoice_used`, although nothing
may have been sent: ask the recipient for a new one. The hash is given back only when
it is proven that nothing was sent or that the payment failed.

A box restored from its 24 words starts without these records, and its wallet without
the memory of its payments. Nothing knows which invoices the lost box paid.

**One total for the box.** Per ten minutes, day and week, everything the paired
apps spend counts together against the box's spend bounds: these payments,
messages, calls and console budgets, whichever app they come from. The bounds are
1,000, 2,500 and 17,500 sats, and at most 2,500 sats for one payment, unless the
owner raised them in `[spend]` (`GET /pair/grant` reports them as
`spend_bounds`). With the defaults the ten-minute one is the one a payment meets
first. What a message or a call would cost beyond the total is refused with HTTP
409 `budget_exceeded` and `box_limit_10_minutes`, `box_limit_daily` or
`box_limit_weekly`. That is the owner's limit, not a fault: nothing was sent or
paid, and there is room again as earlier spending ages. What is held by payments and
calls that have not finished (`held_msat`) does not age: it comes back when they end.
What the owner pays at the
terminal, with the owner's own key, neither counts nor is stopped. How it is counted, and
what is outside of it, is in
[one total for the box](../SPEND_BUDGET_GRANTS.md#one-total-for-the-box).

A payment that is not settled yet can still leave the box, so its whole amount
counts for the day and the week until it settles or fails, however long that is,
and what it cost counts from the moment it settles. A payee who holds a payment
therefore takes that amount from what messages and calls may cost, and no more.
For the ten minutes it counts when it is approved and when it settles, not in
between.

**Going back to an older version.** Once a payment was approved, the pairing
store (`pairing/clients.json`) is written as version 10. An older node refuses to
start with it, and says that the store was written by a newer node and to upgrade.
It would otherwise forget which payment is still open and which invoices were
paid. Go back up to a current version; removing the file instead means pairing
every app again. The store returns to version 9 by itself when no payment is on
record any more: 30 days after the last one settled, or a day after it was
approved if it failed. A box on which no payment was ever approved is not
affected.

## Boundaries and fallback

Identity replacement, recovery/restore, revoking/opening windows for other pairings,
revoking other device keys, and first-owner enrollment without bootstrap stay
on their existing console/root-of-trust paths. No approval route enables them.

Without the capability or enabled device authority, use the existing console
workflow. Console requests/codes are independent; device requests never expose,
consume or bypass those codes. To approve from the console, use the existing
elevation/first-contact workflow rather than a device-approval operation id.
