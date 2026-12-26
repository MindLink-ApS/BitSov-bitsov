# Budget-scoped spend grants (G1)

`GET /api/v1/status` advertises `spend_budget_grant_v1` in `api_capabilities`.

A paired client's `spend` now comes only from a **budget grant**: an absolute
expiry (at most 24 h), a total budget, optional per-recipient budgets and a
per-call maximum. A standing allowance, set at the console or as a weekly budget
approved by an owner device (up to 7 days, with a weekly total, see
[owner approvals](v2/OWNER-APPROVALS.md#weekly-budget-v1-sub-flag)), opens such
windows by itself; every window is still at most 24 h. The 30-day unmetered grant is gone. A pre-G1 grant without a
budget is dropped when the pairing store is opened and is never honoured. The
store is now version 9. Older nodes refuse to open it rather than ignore
allowlists, payment deduplication, circuit breakers, device-reset limits,
envelope identities, the owner device history or device-approved weekly
budgets; existing version 2–8 grants remain readable.

Non-call payments (messages, room fan-out, first contact, re-admission,
files and porch pages) are limited to `min(per_call_max_msat, 6_000)` msat,
including routing fees. Call offers and blocks use the stored per-call value,
or a relation envelope's per-act maximum, together with that call's pinned
per-block ceiling. Answers, ICE candidates and hangups stay within the
non-call cap. This applies at reservation time to every grant type, including
console grants and existing live grants, without migration or changes to
signed terms. The grant view reports the signed value as `per_call_max_msat`,
the non-call cap as `message_per_payment_max_msat`, and the call cap as
`call_per_payment_max_msat`. `pair-status` prints the signed per-call figure
and the message cap. Explicit invoice payments and keysend retain the console
grant's owner-approved per-call limit; messaging-only grants cannot fund them.

## Owner flow (one command per budget window)

1. The app asks: `POST /api/v1/pair/elevation-request` with
   `{"scopes":["spend"],"budget":{"budget_msat":2000000}}`. The `budget`
   object is optional and is only a proposal. Its fields are `budget_msat`,
   optional `per_call_max_msat`, `per_recipient_msat` (map of lowercase hex
   node id or Lightning pubkey to msat) and `ttl_secs` (default and maximum
   86400). A proposal the node cannot enforce is a 400, and nothing is left
   pending.
2. The owner runs `konsensus grant --op <id> --config <path> [--budget <sats>]
   [--for 24h] [--per-call <sats>] [--recipient <key>=<sats> ...]`. The
   elevation response's `owner_action` states this command with the node's
   absolute config path, and the node's terminal prints it too. Each flag
   overrides the proposal. With neither a proposal nor `--budget`, the command
   refuses. The CLI prints the request and the exact terms being granted, then
   asks for the short approval code (`XXXX-XXXX`) that the node printed on its
   own terminal when the request arrived. Typing it is the approval; an empty
   line cancels. The full `GRANT … CODE <nonce>` line printed there is accepted
   too. Three wrong codes cancel the request. `--yes` is accepted for older
   scripts and has no effect. See `docs/security/pairing.md` for why this still
   proves the owner is present.

   A node restart prints fresh codes for pending requests (old ones stop
   working). A request cancelled by wrong codes returns `"status": "lost"`
   from `GET /api/v1/pair/elevation/{op_id}`; the app asks again. A paired
   client may withdraw its own request with `DELETE` on that path.

   With a registered device key the app skips this step entirely: it signs a
   per-contact `RelationIntent` with Touch ID (`docs/security/device-keys.md`).
   This console path stays as the recovery fallback.
3. The app re-issues its token. `GET /api/v1/pair/grant` returns the live
   grant (`budget_msat`, `used_msat`, `remaining_msat`, `per_call_max_msat`,
   `message_per_payment_max_msat`, `call_per_payment_max_msat`,
   `per_recipient_msat`, `used_by_recipient`, `granted_at`, `expires_at`), or
   `{"grant": null}`.

Relation grant views also expose `envelope_id_by_recipient`: each recipient's
current approval ID, or null when unknown/legacy. `POST /pair/relation-intent`
returns the accepted `envelope_id` alongside `grant`. Renewing the same peer
creates a new ID even when the aggregate `op_id` and terms are unchanged.
See [the envelope identity contract](security/device-keys.md#per-approval-envelope-identity).

Revoke now: `konsensus grant-revoke --client-id <id>` (or `--all`). The pairing
stays with read+receive. Revoking, bumping or deleting a pairing, rotating its
key, or rebinding the identity also removes the grant. Every authenticated
request recomputes the pairing's scopes, so a token that still claims `spend`
gets a 401 on its next request. `konsensus pair-status` lists live grants with
what is left. Requests already waiting for an invoice and queued room members
also recheck their original grant before dispatch. Revocation, rotation,
replacement or expiry stops those undispatched payments; it cannot recall a
payment already handed to the Lightning backend.

## Optional payee allowlist and payment retries

Grant terms, proposals and grant views accept `payee_allowlist`, an optional
array of node IDs or Lightning pubkeys. The owner can set it with repeatable
`konsensus grant --payee <key>` flags. `--deny-all-payees` approves an empty
allowlist. A proposal is only a request: only the existing owner console
approval can create or replace this grant. Paired clients cannot edit it.
The approval summary displays the exact list independently of recipient caps.

Omitting the field (or `null`) preserves legacy recipient behavior: entries in
`per_recipient_msat` are caps, and other recipients remain bounded by the total
and per-call caps. An empty allowlist denies every recipient. A nonempty list
allows only its canonical lowercase hex keys; all existing budget and fee caps
still apply. At most 256 payees are accepted. Every charge in a fan-out must
be allowed before any budget is reserved. Adding a first-contact cap does not
add a payee to the allowlist. Refusals are HTTP 409 with `code: budget_exceeded`
and `reason: payee_not_allowed`; nothing is dispatched.

Within each grant, `/payments/pay` automatically deduplicates by the invoice's
payment hash. Both `/payments/pay` and `/payments/keysend` require a
`request_id` (1–128 printable ASCII bytes, without spaces); a request without
one is HTTP 400 before anything is looked up or debited. Reuse the same ID on
retries. The ID is recorded in the node's operation ledger before the budget
debit, so a repeat with the same ID and parameters is answered from that
record (`replayed: true`, or `202 in_flight` while the outcome is not final)
without another debit or backend call; the same ID with other parameters is
`409 operation_mismatch`. See [docs/v2/API_PAYMENTS.md](v2/API_PAYMENTS.md).

Within the grant the node still atomically persists the ID and the invoice
hash with the reservation before dispatch. A payment of the same invoice under
a new ID, or a new payment reusing an ID the grant already consumed (for
example after a refusal before dispatch freed it in the ledger), receives HTTP
409, `code: budget_exceeded`, `reason: duplicate_payment`, without another
debit or backend call.
For an invoice, read `/payments/:hash` for payment status. Reusing an ID with
changed parameters is also refused. IDs remain consumed after settlement,
confirmed failure, cancellation, unknown outcomes and restart, until the grant
is replaced, revoked or expires. A failed keysend may be explicitly attempted
again with a new ID. An invoice hash cannot be retried under the same grant.
The ledger holds at most 4096 identifiers per grant; reaching that bound
refuses new identified payments (`reason: ledger`) rather than evicting records.
No payment identifiers are exposed in the grant view.

## Circuit breakers (N2)

New grants default to **10 payment attempts per rolling minute, 60 per rolling
hour, 5 consecutive failures, and 1,000 sats per rolling 10 minutes**. These
limits supplement the total, recipient and per-call caps. A node with
`[spend] breaker_sats_per_10_minutes` set gives the grants an owner device
approves that amount instead (at most 12,100 sats; see
[Spend bounds](#spend-bounds-spend)); the count limits do not change. The owner chooses
other positive limits when granting, for example:

```sh
konsensus grant --op <id> --budget 1000 --per-call 55 \
  --max-payments-per-minute 3 --max-payments-per-hour 20 \
  --max-consecutive-failures 3 --max-sats-per-10-minutes 110
```

The approval summary shows all four limits. The owner socket's `GrantTerms`
accepts a `breakers` object with `max_payments_per_minute`,
`max_payments_per_hour`, `max_consecutive_failures` and
`max_msat_per_10_minutes`. Zero is invalid, never an off switch. The CLI uses
owner flags or conservative defaults, never an app proposal to widen breakers.
New device relation grants also receive the defaults; renewing an envelope
preserves its grant's history and pause. A device intent cannot replace a live
console grant: revoke it through the owner console first. This prevents a
conversion from clearing breakers or unresolved failure slots.

Every positive charge counts as an attempt, including each room fan-out member
and any extra reservation for admission. A combined first-contact approval
reserves admission plus its first message as one charge, so it counts as one
attempt and one terminal outcome; velocity includes their full combined amount.
Empty or zero-value charges do not
consume rate or velocity capacity. The full all-in reservation, including the
fee ceiling, counts toward velocity. Failure or a lower final fee does **not**
refund that rolling allowance. A provider overrun adds the excess at resolution.
Refused reservations consume nothing. The atomic pairing-store transaction
checks all limits and records history before authorizing dispatch. History uses
one-second buckets for the previous hour; windows are `(now - window, now]`.
A persisted clock high-water mark prevents a backward clock step from granting
fresh capacity. Forward wall-clock movement expires rolling history normally;
grant expiry remains an independent absolute deadline.

Each terminal positive recipient reservation resolves once: zero paid
(including a known pre-dispatch refusal) increments the failure streak; a known
positive settlement resets the streak. Outcomes are ordered by their atomic
resolution, not request start time. At the threshold, the grant latches paused.
A later success, elapsed time, token refresh, envelope renewal or restart cannot
unpause it. Pending/unknown payments consume possible failure slots as well:
a crash between backend failure and durable resolution must not give the client
fresh attempts. `failure_limit_pending` blocks when those slots are exhausted;
known resolution can free them. A room's charges for the same recipient resolve
as one aggregated recipient outcome. This accounting deliberately favors
refusing uncertain work over under-counting it.

HTTP refusals remain 409 with `code: budget_exceeded` and a clear `reason`:
`rate_limit_minute`, `rate_limit_hour`, `velocity_limit`, `grant_paused`, or
`failure_limit_pending`. The first three recover as their rolling usage ages
out. Pausing also blocks reserved work at the existing dispatch authority gate;
a payment already handed to the backend cannot be recalled.

`konsensus pair-status`, owner socket status and `/api/v1/pair/grant` expose a
`breakers` view: limits, minute/hour attempt counts, reserved msat in the last
10 minutes, consecutive failures, unresolved payments, and `paused`.
The owner console can reset the exact reviewed grant:

```sh
konsensus grant-reset-breakers --client-id <id> --op <grant-op-id>
```

This clears rolling history, the failure streak and the pause atomically. It
preserves spent budget, pending/unknown reservations, expiry, payee restrictions
and consumed payment IDs. Thus a reset cannot refund money or make an uncertain
payment safe to repeat; pending failure slots still apply. The console reset
requires the owner control channel and names the grant operation to prevent
resetting a replacement by accident. Its command and authorization are unchanged.

With `owner_device_approval_breaker_reset_v1`, a paired client may also request
`breaker_reset` through [owner-approval-v1](v2/OWNER-APPROVALS.md#breaker-reset-v1-sub-flag).
Only a different enrolled owner device, using its own token and matching Noise
session, can sign the node-rendered grant/breaker/remaining-budget/failure terms.
Even an enrolled owner device cannot reset its own pairing. Three successful
device resets per grant per rolling day are allowed, durably and atomically;
console reset cannot erase that quota. Accounting changes or an intervening
reset invalidate old terms. Pairing storage v7 retains the quota, reset
generation and observed rate/velocity refusal; older binaries refuse v7.
A failed write refuses reservation/reset and restores the previous meter; a
failed resolution retains the original reservation and its possible failure slot.

**Legacy compatibility:** persisted grants without breaker fields receive
`u64::MAX` for all four limits. No finite new threshold can guarantee preserving
all previously approved usage patterns; this explicit grandfathering adds no
new restriction to those already bounded, at-most-24-hour grants. Their next
owner-approved replacement uses conservative defaults. Legacy grants do not gain
burst protection until replaced. Relation-envelope renewal also preserves grandfathered limits,
so legacy relation grants need explicit replacement to gain these protections.
Existing history cannot be reconstructed.
The schema upgrade prevents older nodes from silently ignoring the new limits.
Direct payment audit rows (`spend.payment_result`) include pairing ID, epoch,
route, API result and refusal reason, without invoice, memo, payee or request ID.
Reservation/resolution/reset diagnostics also name pairing and grant operation.

## What is debited, and when

| Route | Recipient key | Amount reserved |
|---|---|---|
| `POST /messages/compose` (peer) | node id | quoted principal (1-sat minimum) + fee ceiling |
| `POST /messages/compose` (room) | each member's node id | sum of each member's principal + fee ceiling, as **one** call |
| `POST /files/:id/send` | node id | file principal (1-sat minimum) + fee ceiling |
| `POST /payments/pay` | invoice payee pubkey | invoice principal + fee ceiling |
| `POST /payments/keysend` | `dest_pubkey` | `amount_msat` + fee ceiling |

The debit happens under the pairing store's mutex and is persisted **before**
any ratchet is advanced, invoice is requested or payment is dispatched. The
original reservation is checked under that same mutex before starting an invoice
request and on every poll of payment futures, including fallback and room-member
operations. A started invoice-request frame is allowed to finish its write to
keep the shared encrypted connection intact; its later payment is checked again.
No mutex is held across an async suspension. If a provider has already been
polled when its grant becomes invalid, its outcome is conservatively unknown:
it may have handed the payment to the backend before suspending.

A budget or price-cap refusal precedes encryption. An encryption failure
before dispatch releases the reservation. A budget refusal is HTTP 409:

```json
{"code":"budget_exceeded","reason":"total","remaining_msat":500,"error":"…"}
```

`reason` is one of `no_grant`, `per_call`, `total`, `recipient`, `unpriced`
(an amountless invoice, whose price is not known before paying),
`first_contact` (a first contact without the owner's one-time confirmation for
that contact; see below) or `ledger` (the ledger could not be written). Nothing
was reserved and nothing was paid.

Outcomes follow the #80 all-in debit rules. Reserve principal plus approved
maximum routing fee before dispatch; a settled payment charges actual principal
plus the actual reported fee. A refusal before dispatch or a confirmed failure is
released. An unknown outcome (transport loss, still in flight, a crash in
between) stays reserved. For rooms, `settled` / `refused` / `unknown` members
resolve the same way. Missing actual fees or absent fee records retain the
reservation. The tally can over-count, never under-count. Routing fee ceilings
are enforced by the provider and included in both #80 caps and G1 limits.

`POST /messages` (a pre-encrypted message carrying a proof the caller already
paid) accepts a budget grant but debits nothing: it requests no invoice and
dispatches no payment. A proof paid through `/payments/pay` or `keysend` was
debited there.

Routes that move value but are not metered (`send-onchain`, `open-channel`,
`close-channel`, calendar fan-out) refuse a paired caller with 403, whatever
its budget. Only the owner's own key-proof token reaches them. A structural
test fails if a `MeteredSpend` handler can pay before it debits.

## Persistence

The budget, what has been used and the absolute expiry live in
`pairing/clients.json` (0600, write-then-rename). A restart keeps the tally and
cannot extend the window. Store reads and writes purge expired grants under
one mutex. Opening the store must finish the purge before startup can proceed.
The API checks again before binding its listener, covering expiry during startup;
failed cleanup prevents the API from serving any request.
Startup also deletes abandoned `clients.json.tmp` files from interrupted writes;
these uncommitted records are never promoted over the authoritative file.
The running node schedules cleanup for the earliest absolute expiry, waking
when grants change; it also rechecks the wall clock at least once a second.
A hand-edited expiry more than 24 h after `granted_at` is treated as expired.
Granting a new window for a client replaces its previous grant and tally.

Expiry is rechecked after synchronizing a temporary file and after publishing
it. If a write crosses a deadline, the expired grant is removed and the write
is repeated before success is returned. Reads never expose expired records;
a fallible disk read reports a cleanup failure instead of returning stale data.
Failed deletions stay queued and the scheduler retries them once a second.
Revocation removes spend authority immediately but keeps an inert, budgetless
record in memory until its deletion is durable. A failed write therefore cannot
make reads, sweeps or shutdown forget the deletion, even before the original
expiry. The same rule applies to pairing revocation, epoch/key changes, identity
rebind and grant replacement. A failed revocation still reports an error: if the
process crashes before a retry succeeds, only the previously durable state can
be recovered; startup always removes records whose absolute expiry has passed.

Graceful shutdown purges expired grants when the scheduler stops and again after
the API and backend tasks drain. The node waits for the scheduler and reports a
failed final purge as a shutdown error. Live grants keep their original expiry
and tallies across shutdown and restart.

Deletion requires a running process and writable storage. While the process is
stopped, suspended, or unable to write, physical bytes can remain on disk;
they confer no authority. Restart purges them before opening the service, and
read/scheduler retries finish cleanup once storage recovers. Deadline scheduling
is not a guarantee of physical erasure while the process cannot execute.
The expiry gate is that a grant is never honored at or after its absolute expiry
and is purged at the next opportunity: sweep, graceful shutdown, or startup before
API access. A record left while powered off at expiry is acceptable only because
it remains inert and startup purges it before serving requests.

An expiry that occurs while the debit is persisted refuses dispatch rather than
returning a reservation that was pruned. Failed expiry deletions remain in
memory until a successful write, so a later sweep retries after an I/O failure.

## First contact: one confirmation per new contact

A budget never pays a first contact on its own. Reaching a stranger (a
`price_open` node with no session yet) means paying its admission, and the owner
decides that once per contact. The app asks in its own window, and the node
backs that one answer with a short, single-use **first-contact grant**.
`GET /api/v1/status` advertises `first_contact_grant_v1`.

1. **Quote.** `POST /api/v1/messages/first-contact/quote {"recipient"}` asks the
   connected stranger for its signed admission quote. This is F1's bounded
   payment preparation (`docs/v2/F1-CAPPED-FIRST-CONTACT.md`). The node
   validates the quote as a send would and returns `admission_msat`,
   `message_msat`, `max_routing_fee_msat`, `total_msat` and `expires_at` (≤ 300 s). It pays and
   reserves nothing, and needs only paired `read` authority. The node keeps the quote for
   its validity, so the send pays exactly this invoice while it is live.
   After expiry the approved send requests a fresh quote, still bounded by the
   approved all-in cap. A paid or unresolved attempt is reconciled first and
   never becomes a second payment merely because its quote expired. For a stranger, it returns 409 if a first contact is
   already paid or in flight. For a contact that needs admission again after a
   reconnect (see below), it returns that contact's quote, reusing one the node
   already holds.
2. **Confirm.** The owner sends `POST /api/v1/pair/first-contact-grant`
   with their independent owner credential and `{ "client_id", "grant_op_id",
   "recipient", "max_total_msat", "contact_budget_msat"? }`.
   Paired tokens are refused, including tokens with a live spend budget. The
   owner's credential must stay outside the delegated paired app. The client
   and exact budget operation ID bind the approved terms; a stale operation ID
   cannot authorize a replacement grant.
   - `contact_budget_msat` is the contact's budget the owner chose on the door
     card. If the budget grant has no cap for this contact yet, it becomes one
     (bounded by the grant's total). This only narrows the grant, and it makes
     the contact *budgeted* (next section).
   - It needs a live budget grant, and the amount must fit it: per-call maximum,
     what is left of the budget, and the recipient's budget if set. It is at most
     100,000 msat (F1's first-contact ceiling).
   - Nothing is reserved yet.
   - The grant expires after 300 s, or with the budget grant if that is sooner.
   - It is single use and for exactly this recipient. A new confirmation replaces
     an unused one.
   - It is held in memory only: never written down, and dropped on restart,
     revocation, rotation or replacement of the budget grant.
   The owner can instead run `konsensus approve first-contact --client <client>
   --op <grant-op> --to <recipient> --max-msat <cap>` on the node host. The
   existing CLI output/local receipt flow remains compatible.

   **Remote observation (issue #205).** The paired app polls
   `GET /api/v1/pair/first-contact-grant/<grant-op>?recipient=<64-hex-node-id>`
   with its ordinary paired bearer token (`read` scope). `<grant-op>` is the
   exact budget operation passed to CLI `--op`, not a quote or message ID.
   No receipt file has to cross machines. The response has `Cache-Control:
   no-store` and this shape:

   ```json
   {
     "grant_op_id": "<grant-op>",
     "recipient": "<64-hex-node-id>",
     "state": "approved",
     "approval_window_secs": 300,
     "approval": {
       "recipient": "<64-hex-node-id>",
       "max_total_msat": 4000,
       "expires_at": 1791000300
     }
   }
   ```

   `state` is `pending` (no matching approval; `approval: null`), `approved`,
   `consumed`, or `expired`. Reads never approve, consume, reserve, or pay.
   The app checks the returned recipient/cap and waits at most
   `approval_window_secs` for the owner; this app polling change is separate.
   Approval expires five minutes after the owner confirms, capped by the
   budget's expiry. Unknown, foreign, replaced, revoked, or expired budget
   operations return 404; unauthenticated callers cannot read status. A
   restart drops approvals; a new owner confirmation replaces the previous
   record for that client. These observations are not payment credentials:
   compose atomically consumes the node-held approval, once, under the same
   grant and recipient binding. A consumed state does not imply settlement;
   use the compose operation's result to learn the payment outcome.

   The named limits are `FIRST_CONTACT_QUOTE_VALIDITY_SECS` (core) and
   `FIRST_CONTACT_APPROVAL_WINDOW_SECS` (API), both five minutes. Signed
   invoices can expire slightly earlier to allow clock skew; older nodes may
   issue shorter quotes. Always honor returned deadlines. Headless owner-only
   challenge files from #194/#197 remain node-local and are never returned by
   this endpoint.

3. **Send.** `POST /api/v1/messages/compose` to that stranger consumes the grant.
   - The grant's amount caps the whole first contact: admission principal, first
     message principal, and both approved routing ceilings, together with any
     `max_total_msat`. Confirm `quote.total_msat` (already all-in); display
     `quote.max_routing_fee_msat` without adding it to the total a second time.
   - Consumption carries the original grant identity into reservation. Grant
     replacement or expiry during that handoff refuses the send.
   - The node reserves that cap **once** against the budget grant before
     requesting the admission invoice.
   - The same reservation is carried through the invoice request
     (`Debit::request_invoice`), the admission payment (`Debit::dispatch`,
     re-checked on every poll) and the message (`create_metered_payment_proof`).
   - It is resolved **once** from the aggregate outcome: settled is charged what
     settled in this call; unknown stays reserved; a call that moved nothing is
     released.
   - A paid admission whose session or message then fails stays charged for the
     admission only.

Without a matching grant, a paired first contact is refused with
`budget_exceeded` / `first_contact` before anything is asked of the stranger. The
owner's own key is not metered; the #80 caps still bound it. It is also outside
[the box's total](#one-total-for-the-box).

## Re-admission after a reconnect: paid from the budget for a budgeted contact

Admission is per connection; there is no durable admission object. After a
reconnect the recipient holds the connection as unpaid and refuses a message
invoice with `admission_required` (an N2 event on its side). The sender then
pays admission again on the normal paid path: the recipient's signed quote
(F1), the admission payment and its signed proof, then the message.

CoS decision (2026-09-27): **a budget may pay that re-admission for a contact
the owner already budgeted**, without a prompt.

- *Budgeted* means the live budget grant has a cap for this contact: set when
  the owner granted the budget, or by `contact_budget_msat` on the contact's
  first-contact confirmation.
- The node first asks for the recipient's signed quote, then reserves exactly
  the quoted admission plus its routing ceiling against the grant before paying anything. The
  reservation must fit the contact's cap and what is left. The message and
  every re-admission in the same API call share one per-call maximum, including
  all members of a room fan-out. Separate reservations track their financial
  outcomes without granting a separate per-call allowance. Eligibility and
  reservation use the same ledger transaction and the same original grant.
- The payment is resolved once (settled, released if never dispatched, kept
  reserved if unknown). The sender records it as an outbound N2 membrane event
  `readmission`, with the amount and the original contact's cap. A recovered
  settlement emits that event once; reusing its proof does not emit it again.
  Payment-attempt metadata retains that notification context across restart;
  it does not grant admission.
- A contact the grant does not budget is refused with `budget_exceeded` /
  `first_contact` before the recipient is asked for anything. The owner's
  one-time confirmation for exactly that contact (steps 1 and 2 above) then
  covers the re-admission, is consumed by it, and bounds its amount. Never for a
  stranger without it.
- A confirmed `max_total_msat` may cover reconnect re-admission for
  **single-recipient chat** only, and only when the payee returns a fresh signed
  quote and admission + message + both routing fee ceilings fit that cap (and
  the grant). The all-in amount is reserved before dispatch, as for first
  contact. Rooms, files, and other non-chat kinds refuse a capped reconnect
  before any quote. A chat call with a zero or below-message-all-in cap also
  refuses before asking. No quote, or a quote that does not fit, is refused
  before payment (`price_cap_exceeded` / grant refusal). Without a request cap,
  existing admission authority may pay it under G1 all-in limits. The reply's
  `amount_msat` remains message principal; `readmission_msat` reports admission
  principal and `max_routing_fee_msat` sums authorized fees.

The node enforces independent owner authority for confirmation, exact client
and grant binding, exact recipient, bounded amount, single use, short life, and
reservation inside that same budget. A delegated paired program cannot issue
its own first-contact approval.

Routing policy defaults to `min(max(5000, floor(P / 100)), 10000)` msat per
payment, with caller tightening. A 1,000-msat principal therefore needs a
6,000-msat all-in allowance by default. See [fee caps](v2/ALL-IN-FEE-CAPS.md)
for backend support, single-use invoice hashes, and the app migration.

## Standing allowance (optional, off by default)

With `[pairing] standing_allowance_v1 = true` (only the value `true` turns it
on), the owner can approve a series of budget windows for one app at once,
when the app is paired:

```
konsensus pair-ticket --allow [<sats per day>] [--per-call <sats>] [--days <n>] --config <path>
```

Without values the terms are 2,500 sats in any 24 hours, 700 sats per call
(or the daily cap, if lower) and 30 days. The ticket lasts 15 minutes by
default and at most an hour. The terms are bound to that one ticket on the
node, in an owner-only file next to it, and are never part of the link. They
are copied onto the pairing the ticket creates, with who set them and the
ticket's hash as a receipt. A ticket that has expired, was already used, or
re-binds an existing pairing attaches nothing.

Inside the allowance, `POST /api/v1/pair/elevation-request` opens the window
at once: a spend window marked `granted_by: "allowance"`, which the app reads
as `granted` with the same status call as before. A request opens a window
only if:

- it asks for `spend` alone, with a budget;
- its budget fits what is left of the daily cap (see below), its per-call
  maximum is within the allowance's, and it asks for no liquidity fees;
- the allowance has not ended. A window never lasts past the end date, and one
  with less than a minute left is not opened.

Anything else takes the owner path, unchanged, and its status stays `pending`
until the owner acts, even while an earlier allowance window is live.
While a window the owner wrote (at the console, by device approval or a
relation envelope) is live for the app, the owner's window governs: the
allowance opens nothing and never replaces or ends it, and the request takes
the owner path. A new allowance window replaces only earlier allowance
windows. Payments still in flight move with their payment identities, and a
payment identity paid from any of the allowance's windows, settled or not,
stays used for as long as that window is still counted in the day's record,
so no later window pays the same one again. A new
window replaces the app's previous one, as every window does.

In a window the allowance opened, the per-call cap bounds **the whole call**:
its hold (every minute and the closing signal) plus every offer sent for it,
each offer counted once it is reserved, and not given back if it fails. A call
or offer that would go past the cap is refused before anything is reserved.
In a window the owner wrote, the per-call maximum keeps its meaning as the
limit on each payment. Breakers are the allowance's and
carry their history from one window to the next; a renewal never resets them.
Payments whose outcome is not yet known move to the new window with their
failure slots, and their outcome is recorded there when it arrives, so a
renewal cannot free slots the breaker is holding.

**The daily cap counts any 24 hours, not each window.** Every window is
recorded with the most it could spend: its whole budget while it can spend,
or more if it carries more, and what it used (settled, reserved or of unknown
outcome) once it has ended. What a renewal moves to the next window (payments
in flight, and with continuity the calls the next window now holds) counts on
the next window only; what was paid, or did not move, stays counted where it
was. An ended window keeps counting until 24 hours after its end, plus the
longest call. A window opens only if what it will count fits under the cap
together with what is still counted, worked out from the move it would
make. This may hold back sats that were not spent; it never lets
more than the cap be spent in any 24 hours. The record is stored with the
pairing, so a restart does not reset it. Old entries are merged, never
dropped, so a clock that jumps forward and comes back still finds them. Every
request records the time it saw, refused ones included, and the end date is
compared against the latest such time: a clock moving backward cannot reopen
an allowance the node has already seen end. New terms for a pairing keep the record, so a lower cap applies
from then on and counts what was already spent.

**Only an owner channel writes an allowance.** No request body can set or
raise one, and the first app to pair gets nothing for arriving first. An
allowance written with `pair-ticket` is honoured only on a node started with
its owner control socket; elsewhere its windows authorize nothing and none
open. Revoking the app's grants (`konsensus grant-revoke`), an epoch bump,
rotating its key or removing the pairing removes the allowance with them.
With the switch off nothing is written, nothing opens, and a window opened
earlier authorizes nothing. `GET /api/v1/status` lists
`standing_allowance_v1` only while the switch is on.

The new fields are optional in `pairing/clients.json`, and the file version
does not change: an older node ignores the allowance (and drops it on its
next write); a window it finds is treated like a console window, so it is
honoured on an owner-run node until it expires, never longer than 24 hours.

## One total for the box

Every limit above belongs to one grant or one paired app. Over all of them stands
one total: what may leave the box in any ten minutes, day and week is at most
`breaker_sats_per_10_minutes`, `max_daily_sats` and `max_weekly_sats` of
[`[spend]`](#spend-bounds-spend), or their defaults of 1,000, 2,500 and 17,500
sats. A Mac and a phone paired with one box, each with its own budget, share that
total. An app's own limits stay and can only be tighter.

**What counts.** Everything a paired app spends, once: messages, room members,
files and porch pages, first contact and re-admission, call holds, their offers
and renewals, invoices and keysends, channel fees and sponsor gifts, under a
console grant, a `pair-ticket --allow` window, a weekly budget, a device-approved
or a relation grant, and invoices an owner device approved one by one.

**How it counts.**

- For the day and the week, what is reserved or held counts in full for as long
  as it is, also past midnight. An unknown outcome is held. It ends by the same
  blocks as an [approved payment](v2/OWNER-APPROVALS.md) for a second try of a failed
  invoice whose answer was lost, and for a payment that no record names: one an earlier
  version reserved money for, or a file, a room or shared content whose answer was lost.
  Those blocks count from when the box first looked for it. Had it left, it would be out
  of the week by then, so the total lets go of it; the app's own budget keeps it as spent.
  A keysend of this version whose answer was lost stays held. What turns out not to
  be spent is given back at once; what was spent counts from when that is known,
  for its period and up to ten minutes longer. A slow `/payments/pay` or
  `/payments/keysend` tells the budget and the box how it ended as soon as the box
  learns it, also after a restart and without being asked again. One that an earlier
  version made is found again in the box's records after the update.
- For the ten minutes, what is started counts when it is started, as in the
  circuit breaker: a failure or a lower price is not given back. A payment that
  cost more than was reserved adds the difference when that is known.
- The check and the reservation are one step under the pairing lock. Two apps at
  the same instant cannot both have the last of it.
- The record belongs to the box, not to an app or a grant. A new budget, a revoked
  one, a removed or repeated pairing, a new key, a breaker reset or a restart
  gives no fresh total. Records are kept for 30 days, so that a clock that jumped
  ahead and came back finds them.
- The bounds are those in effect now, for what was spent before a restart too.

An app's own limit is named first. Where only the total is in the way, the
refusal is `box_limit_10_minutes`, `box_limit_daily` or `box_limit_weekly`.
Nothing was reserved or sent. A call that is running is not cut off: its minutes
come out of the hold it already has. Renewing it needs room in the total. For the day
and the week the refusal names in `held_msat` how much is held by payments and calls that
have not finished. That room comes back when they end, not with time.

**What the app can say.** With `box_spend_total_v1` in `GET /api/v1/status`, a
paired app with `wallet_read` reads what is left of the total in
`GET /api/v1/pair/grant`, whether it has a grant or not, and beside its own
`remaining_msat` in its row of `GET /api/v1/pair` (`spend.box_room`):

```json
"box_room": {"ten_minutes_remaining_msat": 300000,
             "daily_remaining_msat": 1800000,
             "weekly_remaining_msat": 16800000,
             "held_msat": 0}
```

`held_msat` is what payments and calls that are not finished hold. It is already
taken off the day and the week.

It is the same for every app and never says which app spent. What an app can
spend now is the lowest of these and its own numbers.

**The owner's own key is outside of it.** It is not a paired app and was never
metered: only the [all-in caps](v2/ALL-IN-FEE-CAPS.md) of a single payment bound
it. The total does not hold it back, so an owner at the terminal can always close
a channel, send on-chain and pay, and what it spends takes no room from the apps.

**What it is a brake against.** Apps, not whoever owns the machine. The periods are
measured by the machine's clock: who can set that clock forward makes room, and who
can change `[spend]` or use the owner's key needs no room at all.

**Upgrading.** The store keeps its version. A store that already has the box's
record goes on from it. In an older one, what live grants have used and hold,
weekly budgets' ended windows and the last ten minutes are taken over at the first
start; what a console grant spent before it ended was not kept and does not
count.

## Spend bounds (`[spend]`)

The bounds hold for what an owner device may approve, and the last three also for
[the whole box](#one-total-for-the-box): for all paired apps together. What the owner
pays at the terminal, with the owner's own key, neither counts nor is stopped.

Every key is optional. Unset, the node uses the numbers above and in
[owner approvals](v2/OWNER-APPROVALS.md#weekly-budget-v1-sub-flag): nothing
changes for a box that does not set them. Each key has a hard maximum; a
value of zero or above it refuses to load, as does an unknown key.

| Key | Default | Hard maximum | Bounds |
|---|---|---|---|
| `max_per_payment_sats` | 2,500 | 6,010 | `per_call_max_msat` of a weekly budget and of a spend grant an owner device approves |
| `max_daily_sats` | 2,500 | 25,000 | `daily_msat` of a weekly budget and `budget_msat` of a spend grant an owner device approves |
| `max_weekly_sats` | 17,500 | 25,000 | `weekly_msat` of a weekly budget |
| `breaker_sats_per_10_minutes` | 1,000 | 12,100 | the 10-minute breaker of spend grants and weekly budgets an owner device approves |
| `allow_on_mainnet` | `false` | – | must be `true` for raised bounds (any bound above its default) on a node that is not on signet, testnet or regtest; bounds set below their defaults need nothing |

The beta setting (6,000 sats per payment plus a 10-sat routing allowance,
25,000 sats in any 7 days, two such payments per 10 minutes):

```toml
[spend]
max_per_payment_sats = 6010
max_daily_sats = 25000
max_weekly_sats = 25000
breaker_sats_per_10_minutes = 12100
allow_on_mainnet = true
```

Each key stands alone: one that is not set keeps its default and never
grows with another key. The values in effect must then hold per payment ≤
daily ≤ weekly, or the node refuses to load; raising the daily cap alone, for
example, is refused because the week stays 17,500. A request is also never
above the daily cap times its days.

A per-payment bound raised above 2,500 also needs a breaker in effect at
least as large, or the node refuses to start and names both keys:
`max_per_payment_sats = 6000` with the breaker left at 1,000 would approve
payments the breaker then stops. The rule applies only to a raised
per-payment value. A box without the section keeps its old defaults, 2,500
per payment against 1,000 per 10 minutes, unchanged.

The bounds are read at start. A weekly budget approved earlier is never
changed, raised or voided by them, but every payment from it is held to the
lower of its own numbers and the bounds in effect: per payment (for a call,
the call in all), per rolling day and in the week, counted with what its
windows have already used. Lowering the section therefore reaches budgets
approved under higher bounds at the next start; raising it again gives back
at most the approval's own numbers. `GET /api/v1/pair/grant` reports these
limited numbers for the allowance and its window. The breaker stored with a
weekly budget or a device-approved grant is tightened at start to the one in
effect where that is lower, also when it was stored above what is allowed
now; a grant approved under an earlier, lower raise keeps its lower breaker
after a further raise. A stored breaker never lifts a limit.
The budget and per-payment amount of a device-approved spend grant are lowered at
start in the same way, and a call hold above the new per-payment amount is closed
there: what it had not drawn is free again, a minute on its way stays held.

When a `[spend]` section leaves the ten-minute breaker below the per-payment
maximum, the node logs one warning line at start: a payment between the two
is approved and then always stopped by the breaker. A node with no amounts in
the section runs on this version's own numbers and does not warn about them.
Console grants (`konsensus grant`) and `pair-ticket --allow` keep their own
flags and defaults, and what they spend stays within the box's total. A console
grant above the bounds is written as asked, but the box stops at its total.

A paired app with `wallet_read` reads the bounds in effect in
`GET /api/v1/pair/grant`, next to its grant, as `spend_bounds` (msat, the
same for every client): `per_payment_max_msat`, `daily_max_msat`,
`weekly_max_msat` (over 7 days) and `max_msat_per_10_minutes`. A box that
reports them advertises `spend_bounds_v1` in `GET /api/v1/status`; an older
box has neither.
