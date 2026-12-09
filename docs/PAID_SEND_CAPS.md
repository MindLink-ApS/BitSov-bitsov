# Paid-send caps and room outcomes

`GET /api/v1/status` advertises `api_capabilities` containing
`paid_send_caps_v1` and `room_terminal_outcomes_v1`.

`POST /api/v1/messages`, `/messages/compose`, and `/files/:id/send` accept
optional `max_total_msat`. Message endpoints also accept optional
`max_recipient_msat`, an object mapping canonical lowercase node IDs to caps.
For room compose, the map must match every current non-self member exactly. A joined
or removed member therefore requires a fresh quote before any payment.

The cap covers all-in wallet debit: recipient principal (including the 1-sat
minimum for nonzero prices) plus the approved maximum routing fee. The default
fee ceiling is `min(max(5000, floor(P / 100)), 10000)` msat; an optional
`max_routing_fee_msat` tightens it. Zero-price proofs reserve no fee. The raw
`/messages` endpoint receives an already-paid proof; it checks that proof's
amount before storage/delivery and does not create or pay an invoice itself.
It cannot undo a payment the caller made before submitting the proof.

Compose captures the current prices once, checks the full total and each
recipient cap before any invoice request or payment, then pays those captured
amounts. Concurrent pricing updates cannot increase the dispatched amount.
An invoice response must still match the exact amount requested. Cap refusal
returns HTTP 409 with `{"code":"price_cap_exceeded","error":"…"}` and no
invoice or payment dispatch. Existing errors retain their numeric HTTP code.
Omitting total/recipient caps leaves principal uncapped; the routing policy still applies.

A paid send to a contact is priced by that contact, never by this node's own
tariff: a payment below the contact's price is refused by its gate, and a
keysend settles before that gate runs. Without a fresh price table from the
contact, compose asks it (`PriceQuery`) and pays its answer. With no answer it
refuses with HTTP 409 `reason: peer_price_unknown`, `state: released`, and
nothing paid; an offline contact keeps the 400 "Recipient is offline" refusal.
File sends and RSVPs are priced and refused the same way. In a calendar invite
or update, an attendee that cannot be priced (no answer, or offline with no
price held) is listed in `failed_for`, unpaid, and the other attendees are
still sent and paid. A payment that fails for one attendee, or a paid envelope
that cannot be stored, also fails that attendee alone: `failures` gives the
reason and whether money moved (`refused`, `settled`, or `unknown`: do not
retry). An invite or update never returns an error after a payment.
`failures` has one entry per `failed_for` attendee, matching the attendee at
the same position. For each `failures[].payment` value, a client should tell
the owner:

- `refused`: nothing was paid for this attendee. This version has no way to send
  to one attendee alone: sending again means editing the event
  (`PUT /api/v1/calendar/events/:id`), which pays every attendee again, or
  creating a new event, which pays everyone again and leaves a duplicate event.
- `settled`: paid, not delivered. Do not invite again or edit the event: both
  pay again. This version has no way to resend the paid invitation;
  `POST /api/v1/calendar/events/:id/redeliver` arrives with a later change.
  `amount_msat` is what was paid.
- `unknown`: the payment is not yet known. Do not retry, invite again or edit
  the event. `amount_msat` is the price that may have been paid, plus routing
  fees up to the response's `max_routing_fee_msat` (one ceiling for the whole
  invite or update).

A node answers a price query only from a contact it has listed or that paid
admission on the current connection, so after a reconnect, chat to an unlisted
price-open contact is refused this way until that contact lists the sender. A
first contact is priced by the target's admission quote; if a session opens
while it is being priced, so no admission runs, the send is refused the same
way before anything is paid. In a room, a member that cannot give its price
(no session, offline, or no answer) is refused on its own row with nothing
paid; the other members are unaffected. Such a member counts as 0 toward the
room's `max_total_msat`, `max_recipient_msat` and budget debit, so it never
blocks the members that can be paid.

A price answer applies to the exact kind it was asked for, never to the other
kinds in its category: kinds in one category can have different tariffs
(chat and long-form mail are both communication). A price table carries the
category prices plus a `kind:<n>` entry for every kind whose tariff differs
from its category's, and that entry wins over the category price.

First-contact compose checks the aggregate admission/message principal and
both fee ceilings against the confirmed cap. The app confirms `quote.total_msat`
and displays `quote.max_routing_fee_msat` separately (already included in total).
A capped reconnect re-admission is allowed for **single-recipient chat** only,
and only when the payee returns a fresh signed quote whose admission, message,
and both fee ceilings fit that same caller cap (and any grant); the all-in
amount is reserved before dispatch. Rooms, files, and other non-chat kinds keep
refusing a capped reconnect before any quote (`caller_cap = Some(0)`). A chat
call with `Some(0)` or a cap below the message all-in also refuses before
asking. No quote, or a quote that does not fit, is refused before payment. An
uncapped authorized request may reserve and pay that additional all-in
admission under existing G1 admission authority.

The node advertises this as `quoted_readmission_v1`. The quote is bound to the
connection generation that asked for it: captured before the request, required
unchanged when the response arrives and again before dispatch, never recaptured.
A reconnect at any of those points refuses with 400 `not_dispatched` (nothing
was paid). A capped refusal is 409 `price_cap_exceeded` with
`reason: readmission_required`. When the node fetched a quote for it, that
quote stays cached for the same connection, and
`POST /messages/first-contact/quote` returns it (admission, message, both fee
ceilings, `total_msat`). The client shows it and sends the same `operation_id`
again with `max_total_msat` = that total; the node pays exactly that invoice.
Whatever branch the re-admission took (a fresh quote, or resuming an admission
an earlier call paid or left in flight, or a connection already admitted), the
message price it carries is checked again before the message is paid: its
all-in must fit what is left of the cap after admission, and a paired caller
pays a price above its reservation only when this call reserved the increase.
Otherwise the send is refused (409 `readmission_required`, or the grant's
`unpriced` refusal) with nothing more paid. A peer with no live connection
generation is never quoted. Each connection generation pays admission at most once; a retry of a settled
operation pays nothing. The response's `max_routing_fee_msat` (and the error's)
is the sum of the ceilings actually given to the wallet. An admission fee
ceiling is recorded only at wallet dispatch, so a 409/400 refusal that never
pays (cap, grant reservation, or connection-generation change) reports no
admission ceiling. A message repriced by a fresh quote contributes its ceiling
once that message is dispatched.

Room compose returns `member_outcomes` for every non-self recipient, including
when no message could be stored. Each row has `recipient`, `status`,
`amount_msat`, nullable `message_id`, and nullable `reason`:

- `settled`: payment is confirmed; amount is the settled principal. A missing
  message ID means payment succeeded but proof construction/storage failed;
  this is not a queued or delivered message.
- `refused`: nothing was dispatched, or the payment was confirmed failed or
  expired. Amount is zero.
- `unknown`: payment may be in flight or its terminal state cannot be verified.
  The response amount describes attempted principal. The held liability includes
  that principal plus the approved fee ceiling and is not released for retry.

Top-level `amount_msat` sums settled amounts plus the reserved principal of
unknown members. An unknown row does not establish settlement.
Top-level `message_id` is one stored member envelope, or the empty string if none was stored.
`delivered` means at least one envelope reached a connected member; HTTP 200
and a canonical message ID do not establish every member's success.

Clients must validate all rows against the confirmed member set, preserve an
ambiguity fence for any missing/unknown/inconsistent row, and never infer room
settlement from one canonical message. This API does not provide aggregate
reconciliation for a completely lost room reply. A terminal partial result
must still disclose refused or paid-but-unstored members; retrying the whole
room message may duplicate payments to successful members.

Keysend fallback requires `LightningError::PaymentNotDispatched`: a typed
provider guarantee that dispatch never began (for example, unsupported keysend
or rejected local key validation). Generic connection/backend/payment errors,
including response read/parse failures and timeouts, are unknown; they never
trigger an invoice request or a second payment. Even generic connection errors
are conservative unless the provider can positively prove pre-dispatch failure.
A room member with such an error remains unknown with its checked price reserved.

`amount_msat` always describes principal. `max_routing_fee_msat` reports the
aggregate authorized fee ceiling, including paid or unresolved file errors and
calendar fanout/RSVP. Known settlement reconciles actual principal plus actual
fees; unknown outcomes or missing fee records retain the all-in reservation.
Capped invoice payments require a fresh hash, including after a route miss;
request a new invoice to try a wider fee allowance. See
[all-in fee policy and backend support](v2/ALL-IN-FEE-CAPS.md).
