# Node-routed calls and paid blocks (M6)

Calls route media **app → own node → peer node → peer app**. Both media
paths terminate at the participating nodes. There is no app-to-app media
path, direct WebRTC bypass, or unpaid media relay. The separate media-frame
implementation must consult the call admission hook before forwarding frames.

## Signalling and money

All signals use the normal authenticated `POST /api/v1/messages/compose`
path: encryption, recipient payment, signing, gate verification, durable
operation recovery, and application admission. Each call is scoped to exactly
one `(peer, call_id)`. A `call_id` is 32 lowercase hexadecimal characters.
Signals 400–403 carry `v: 1`; 404 accepts the minimal payload below (and
optionally `v: 1`). Unknown fields and fields from another kind are refused.
SDP/ICE fields are retained for signalling compatibility; M6 media uses
the existing TCP Noise peer link, with no UDP or STUN on the call path.
Only one node must be reachable; the other dials out and holds the connection.
The initial media transport is encrypted hop by hop: each owner's own node
can hear it. App-to-app end-to-end media encryption is a separate milestone.

| Kind | Payload fields beyond version and call id | Price at receiver |
| --- | --- | --- |
| 400 offer | `media`, `sdp`, optional `meeting` | `call_msat` |
| 401 answer | `sdp` | `realtime_signal_msat` |
| 402 transport candidate | `candidate`, optional `sdp_mid`, `sdp_mline_index` | `realtime_signal_msat` |
| 403 hangup | optional `reason`, including `unpaid` | `realtime_signal_msat` |
| 404 CALL_BLOCK | `seq` | **callee's `call_block_msat`** |

```json
{"call_id":"0123456789abcdef0123456789abcdef","seq":0}
```

The offer fee pays for ringing, not ongoing media or a live admission grant.
The caller pays every block to the callee. The callee's `[pricing]
call_block_msat` defaults to 10 000 msat and must be positive. It is a
per-kind override and appears as `kind:404` in price adverts whenever it
differs from the realtime category, following `call_msat` / `kind:400`.
Chain pricing and trust discounts apply through the existing pricing engine
and gate, including the gate's admission floor.

Before paying 400 or 404, the caller node asks the recipient for that exact
kind (`PriceQuery` / `PriceResponse`). Only a fresh answer after that query
counts; another kind's answer cannot satisfy it. Queries are coalesced per
peer and kind for two seconds, in a bounded cache. There is **no fallback to
the caller's tariff** for these payments. Without the callee's answer,
compose refuses `call_price_unknown` before paying.

## Paid interval state machine

An offer rings for 60 seconds. A callee's paid answer (401) starts the call's
clock and a thirty-second initial payment window. The answer itself grants no
media. On receiving 401 the caller app requests block 0 through its own
node's authenticated compose endpoint, using its existing spend grant and
payment caps. The node refuses a block sent by the callee or for an unknown,
unanswered, or ended call.

Block 0 purchases `[answer, answer + 60 seconds]`. Only its settled payment
admits media. The caller app requests block `k + 1` **20 seconds before**
block `k` ends, again through compose. `GET /api/v1/calls?peer=…` exposes
`paid_until_ms`, `next_block_seq`, and `next_block_due_ms` to resume scheduling.
The node never manufactures caller spend authority for background renewals.
Stopping the app or losing its spend grant therefore stops renewals.

The owner policy is **stop early + honour** (26 October 2026). Only the
next sequence is served, beginning at zero. Replays cannot grant it twice.
New invoice requests carry `konsensus:call_block:<call_id>:<seq>`; the callee
checks its own call state before issuing an invoice and again before returning
it. Less than `CALL_BLOCK_INVOICE_MARGIN_MS` (15 seconds) before `deadline_ms`
is a clear `call_block_unpayable` refusal with no invoice returned and no payment,
and so is a callee holding no E2EE session with the caller: it could not read the
block, so that minute is never paid for.
The deadline already includes the 10-second grace (or the 30-second initial
window). The caller retains its independent 5-second pre-dispatch check.

On-time payments, including the inclusive grace endpoint, extend the previous
paid boundary by exactly 60 seconds. After grace, expiry records `ended` /
`Unpaid` and preserves the tombstone and pending financial evidence. If the
expected next block settles within `CALL_BLOCK_RESUME_MS` (60 seconds,
inclusive) after that end, the callee reopens the call and grants a full usable
60 seconds **from receipt**, with a new grace period. An unswept expired Live
row follows exactly the same rule. Explicit hangup/decline never resumes.
Calls remain capped at 240 paid blocks (four hours of purchased intervals).

The callee includes optional `paid_until_ms` in its ordinary `MessageAck`.
The caller binds it to its dispatched outgoing 404 and durable operation's
recipient, call id and sequence (independent of the plaintext cache),
and updates the interval before completing delivery, even if it already
received the single-use Unpaid notice. A failed grant write leaves delivery
pending for retry. The callee durably stores grant metadata before committing
the interval. Both peers must run this call-block protocol version. Duplicate delivery repeats the latest grant without extending it;
older blocks cannot rewind a newer interval. A delayed Unpaid notice cannot
revoke current paid media, and settlement of a notice reserved before revival
cannot end the revived call. Notice single-use resets for the new paid interval.

Outside the resume window, or with an unserviceable sequence, the settled
payment is an **overpayment requiring reconciliation**. The callee consumes its
proof once, retains an application-rejected payment receipt, writes and syncs a
`call.block_overpayment` audit containing payment hash, message id, call id,
sequence, amount and reason, and emits an error log. It sends the terminal
`call_block_overpayment` rejection to the caller. Audit-write failure is itself
an error; the retained payment receipt remains financial evidence. No preimage
or decrypted payload is included. A call-state write failure after acceptance
retains the existing `call.block_commit_failed` reconciliation path.

Block invoices use a 5-second BOLT11 expiry (`CALL_BLOCK_INVOICE_EXPIRY_SECS`)
instead of the ordinary one hour. **Residual settlement window:** BOLT11 expiry
stops conforming payers starting new payments; it cannot cancel an in-flight
HTLC. The vendored LDK `ln/inbound_payment.rs::calculate_absolute_expiry` adds
7,200 seconds to the invoice delta against the highest observed block timestamp,
and verifies against that chain-derived timestamp. Thus the receiver does not
have a strict five-second wall-clock cutoff, and stale chain timestamps can
extend the residual further. The bounded honour policy plus durable overpayment
reconciliation covers this residual; no automatic refund is implemented.

A one-second maintenance timer ages calls independently
of connected apps; only the callee then attempts a 403 `reason: "unpaid"` through normal paid
compose with at most eight concurrent notifications, a five-second attempt deadline,
a 1 000 msat total cap, zero routing fees, and no peer re-admission. Excess
notifications are dropped rather than blocking expiry. The notification
is best effort; transport, wallet, or process failure never extends media
admission. An operation already dispatched retains ordinary journal recovery.

## Media admission interface

The media-frame path calls:

```rust,ignore
konsensus_api::calls::call_media_admitted(storage, peer, call_id, now_ms).await
```

Time is Unix milliseconds. The result is true only for a live call with a
settled block and a paid boundary whose grace has not elapsed. Unknown peer,
unknown call, ringing, ended, unpaid first block and storage errors all fail
closed. The pure `CallEntry::media_admitted(now_ms)` uses the same rule. No
unpaid timeout notification or outstanding reservation can authorize media.

## Media limits

Each direction of each routed call is capped per second, at the router and at
the owner's media socket. The defaults are the limits every node has always
applied; an operator can raise them under `[calls]`. Both nodes of a call must
allow a rate for the call to reach it, because each caps both directions.

| Key | Default | Range |
|---|---|---|
| `media_max_frames_per_second` | 100 | 100 to 1000 |
| `media_max_bytes_per_second` | 65536 | 65536 to 1048576 |
| `media_drop_bulk_over_share` | `false` | |

Packets of 512 bytes or less ride a priority lane; larger ones ride a bulk lane.
The node reads no payload to do this, only the size it already sees. A bulk packet
can evict only another bulk packet, leaves only after queued priority packets, and
may use only what the cap leaves after 60 packets and 12 KiB per second, so bulk
data cannot push out or outspend audio. Every audio packet is under the line, so
a call with only audio behaves exactly as if the bulk lane did not exist. At the
socket, going past the budget closes it. With `media_drop_bulk_over_share` on, bulk
packets count against their own share and are dropped past it, so audio catching up
after a stall has the whole budget to itself. The socket then closes for bulk only if
it passes the whole budget again on top.

A node with raised limits says so in the socket's handshake answer, in the header
`x-bitsov-media-limits: <packets> <bytes>`, so the owner's app can pace to them. A
node at the default rates sends no such header and answers as it always did.

Nothing here changes a price or admission: a call is admitted and paid the same
whatever it carries and whatever these limits are.

## Live-call continuity

`[calls] call_continuity_v1` is off by default. Only the value `true` turns it
on; any other value leaves it off. While it is on, `GET /api/v1/status` lists
`call_continuity_v1` in `api_capabilities`.

With it on, a call admitted while the paired app held a live spend grant
survives that grant ending by expiry or by the owner writing a newer grant:

- The app keeps the call's media socket, and may reattach to that same call
  with a fresh token that no longer carries `spend`, while the call's hold is
  open and the app's pairing owns the call.
- Minute blocks keep drawing on the hold reserved at admission, within its
  pinned price, routing ceiling, minute limit and amount. Nothing new is
  reserved: no second call, offer or other payment can use the ended grant.
- A newer grant takes over the call's open hold once, charged only what the
  hold still has; minutes already paid are not charged again, and the hold's
  release returns its unspent part once. It takes the hold over only if it
  could fund it as a new reservation: not paused, the peer allowed by its
  payee list, the per-block and closing amounts within its per-payment limits
  (and a live envelope for the peer on a device relation grant), and room in
  its recipient budget and total. Otherwise the call's hold is closed: its
  unpaid part is released at once, and a block already in flight settles on
  the earlier grant, which is kept inert only until then. The newer grant's
  own limits apply from then on, so a lower per-payment value closes the hold.
  A renewal whose write fails leaves the hold and its funding exactly as
  they were. This holds for console renewals too, with the switch on or
  off: a failed write restores the whole pairing state in memory, so it
  never differs from what is on disk.
- On a device relation grant the same holds for the peer's envelope: its
  deadline ends new spending for that peer, but an admitted call's own hold
  keeps paying past it within the same bounds, unless revoked.
- The grant record stays on file, marked `ended: expired`, until its calls
  close, and at most the longest call (240 minutes) plus a minute after its
  window. A restart drops it, as it drops call media ownership.

A revocation, an epoch bump, a removed pairing or an identity change ends the
grant as revoked: draws are refused and the media socket closes at its next
one-second recheck, with the switch on or off. With the switch off, expiry and
replacement end a call's grant authority exactly as before.

After an expiry with no renewal the app's fresh token has no `spend`. On
`POST /api/v1/messages/compose`, and only there, such a paired token may still
send a minute block (kind 404) of a call its pairing owns, while that call's
hold is funded as above. The block is drawn on that hold alone, at its pinned
price, routing ceiling, minute limit and amount. The same token may also hang
up that call once: a hangup (kind 403) with no reason or reason `hangup` is
paid from the closing reserve the hold set aside at admission, within that
reserve and the per-payment limit a closing signal is held to, exactly as the
node's own closing notice would be. Nothing new is reserved, and a price above
the reserve is refused unpaid. The hangup pays the callee's latest hangup
quote as read when the request starts; that quote is not pinned, the reserve
is what bounds it. A revocation or re-pairing after the hangup was admitted
still stops its payment, and two hangups sent at once pay one. Once the hangup is paid the call ends, its
minutes stop and the rest of the hold is released; a second hangup is refused
unpaid. Any other request
without `spend` on that route (another call, a new call, an offer, another
call's hangup, a hangup with any other reason, a chat message) and every other
paid route refuse it exactly as before. With the switch off the route refuses
it too. A renewal gives the token `spend` again, on the same hold.
Only the party that placed a call holds a hold for it, so only that party's app
can pay a minute block or this hangup without `spend`.
## Free call replies

`[calls] call_reply_free_v1` is off by default. Only the value `true` turns it
on; any other value leaves it off. While it is on, the node lists
`call_reply_free_v1` in `GET /api/v1/status` `api_capabilities` and advertises
it to peers in its handshake (`Custom("call_reply_free_v1")`).

With it on, two replies to a ringing call cost nothing:

- **Sending (callee).** An answer, or a hangup whose reason is `declined`, for
  a call this node is ringing for (a decline also while the call still waits
  for a device to fetch it) goes out with no quote, no invoice, no grant
  debit, no reservation and no payment, but only to a connected caller whose
  node advertised the capability and only with no other reference. The
  envelope carries amount 0, a fresh preimage that only keeps its replay keys
  unique, and one reference derived from the call id. It is journaled and
  resent like any other signal, so a double tap or a lost receipt still
  sends one reply; it is never retried as a paid one, and never buys admission
  when the caller refuses it for that. Once both nodes offer
  the free reply, a call that cannot be read, or is no longer ringing when the
  reply is judged or right before it goes out, refuses the reply unsent; it is
  never paid instead. The paid path stays only for compatibility: the switch
  off here, a caller that does not advertise it, or a signal that is not an
  answer or decline.
- **Receiving (caller).** The payment gate accepts such a reply without
  payment only when its sender is the callee of a call this node placed,
  whose paid offer is bound and which is still ringing, and its reference
  names that call. After decryption the payload must be that exact answer or
  decline; anything else is withdrawn. A late reply, a second reply, a reply
  for another call or peer, or an unsolicited one meets the price floor and
  is refused as before. The reply's nonce and preimage are burned like any
  accepted envelope's, so the same reply is never admitted twice.

A free reply is not a free message channel: it is bound to an offer the
caller already paid for, at most one per call, inside the ring window.

The callee's app still needs a token with `spend` to submit the answer, and
its media socket still needs `spend` for an answered call: this switch makes
the reply free, not grant-free.

## Call-bound hangups

`[calls] call_hangup_invoice_v1` is off by default. Only the value `true`
turns it on; any other value leaves it off. While it is on, the node lists
`call_hangup_invoice_v1` in `GET /api/v1/status` `api_capabilities` and
advertises it to peers in its handshake (`Custom("call_hangup_invoice_v1")`).

With it on, and to a connected peer that advertises it, a hangup (403) of a
call this node holds live is paid only through an invoice bound to that call:

- **Sending.** Instead of keysend or a generic invoice, the node asks the peer
  for an invoice with purpose `konsensus:call_hangup:<call_id>:<side>`, where
  `<side>` is this node's side of the call (`caller` or `callee`), for the
  ordinary hangup price. It pays only that invoice. If the peer answers
  `konsensus:call_hangup_ended`, or does not answer within ten seconds,
  nothing is paid: the call ends here (no media, its hold is released), and
  compose answers `not_dispatched` with reason `call_ended` or
  `call_hangup_unanswered` and `retry_allowed: false`. A second tap, of the
  same operation or a new one, finds the call ended and pays nothing. Any
  other refusal (session handover, price change, limits) leaves the call live
  and the hangup retryable, with nothing paid.
- **Issuing.** The peer issues the invoice only while its own row for that
  call and pair is live, on the other side, and (as callee) its media is
  still attached; it checks again after the wallet and before answering. A
  call that ended there, by media detach or otherwise, is answered
  `call_hangup_ended`. The price bounds are those of an ordinary hangup:
  above zero, at least the admission floor, at most its kind-403 price. The
  invoice has the short call-invoice expiry and is bound to the peer and
  call in `call_block_invoices` under the reserved slot `u32::MAX`, past
  every block sequence, so it can never buy a block and a block invoice can
  never pay it. At most eight bindings per call bound repeated requests.
- **Receiving.** A hangup paid through a bound invoice is delivered even if
  the call ended at the recipient between issuing the invoice and the hangup
  arriving: it accepted that hangup by issuing the invoice. The call is not
  changed. A hangup paid any other way for an ended call is refused as
  before.

Unpaid and duration-cap notices are for calls already over, and keep their
paths; so do replies to a ringing call. With the switch off on either node,
hangups are paid exactly as before.

## Persistence, recovery and bounds

`call_state` stores side, phase, effective deadline, replay deadline,
`paid_until_ms`, next sequence, end reason, the Unpaid notice flag and any outgoing reservation.
Migration 037 adds `call_block_invoices` for SQLite and PostgreSQL. Before
publishing a short-lived block invoice, the callee durably binds its payment
hash to the peer, call id and sequence. A generic invoice or keysend cannot
admit a 404: its settled proof is consumed and audited as an overpayment.
Bindings survive restarts and are swept after the call's resume window.
Invoices issued before this upgrade have no binding and likewise become
an audited overpayment if delivered after the upgrade.

Migration 036 adds the notice flag for SQLite and PostgreSQL.
Migration 035 adds paid intervals in SQLite and PostgreSQL; versions 033/034
are reserved by the schema-parity and call-invite changes. Existing live
rows with no block proof are ended while retaining their entire replay
window. New calls and paid intervals survive restarts.

Outgoing signals reserve under a canonical operation id and exact request
hash before any quote or payment. Settlement commits before envelope
publication. Definite nonpayment releases the reservation; ambiguous payment
keeps it for same-operation recovery. A block reservation does not advance
the sequence until payment settles. A recovered payment follows the bounded honour policy. Even beyond the caller's local resume window, the paid envelope is delivered for the callee's service or overpayment decision. Before every new block charge, including after a failed-payment
retry and after invoice response, the call is revalidated. After journal
writes, phase, sequence and deadline are checked again under the call
transition lock, held through the first wallet poll. A new wallet dispatch
requires at least five seconds before the local deadline to allow for the
callee's earlier answer time and payment/delivery latency. Already-dispatched
payments retain normal settlement recovery, even if they settle after expiry. One operation cannot settle or release another request.

Incoming call envelopes are held before paid acceptance. Only a
payment-gate-accepted, decrypted, valid transition is released to the app.
Refusals withdraw message and plaintext, mark the receipt application-rejected,
and retain the burned payment hash and nonce. Startup and periodic sweeps
withdraw abandoned holds. Freshly paying a duplicate sequence does not buy
another interval.

Open calls remain bounded at four per peer and 4 096 globally, including
unsettled reservations; none are evicted. Burned ids have separate bounds
of 256 per peer and 65 536 globally. Pressure may evict the oldest ids only
after at least one hour of replay protection; otherwise tombstones remain
for 24 hours after ending. Expired tombstones are swept in bounded batches;
ended caller reservations are released after explicit hangup or the bounded
Unpaid resume window. The independent outbox journal retains payment evidence
and drives delivery to the unchanged callee overpayment audit. Callee ACKs
more than one block beyond the caller's expected boundary are ignored.

Mesh meetings remain sets of ordinary pairwise calls with at most four
participants. The earlier participant in the fixed roster places and pays
each leg, including its blocks. The `call_meeting_v1` capability guards
meeting offers. Every leg uses both nodes for media and the same paid
admission rule; no meeting-level grant bypasses it.

Calls require an existing E2EE contact. First-contact admission stays on the
ordinary owner-approved chat path. Existing operation idempotency, budget
grants, recipient and aggregate caps, routing-fee limits, and reconnect
admission rules apply to calls as to other paid messages.
