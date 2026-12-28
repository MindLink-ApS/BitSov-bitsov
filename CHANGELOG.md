# Changelog

All notable BitSov node (`konsensus`) releases are documented here. Pre-rc8 notes
also live on the corresponding GitHub pre-release pages.

## Unreleased

- An empty box pairs with the app again. Its first reply held a key with an empty proof,
  which the app refused ("box transport proof is invalid"), so setup could not go on.
- **Change for configs:** a home box (`--home`, `--remote-unlock` or
  `--local-owner-device`) does not start while `[api] jwt_secret` is set. It stops with
  `HOME_SESSION_SECRET` and names the line to remove; paired devices then sign in again.
- **One spending limit for the whole box.** What may leave a box in ten minutes,
  a day and a week (`[spend]`, by default 1,000, 2,500 and 17,500 sats) now holds
  for all paired apps together and for every kind of spending: messages, calls,
  invoices, console and device-approved budgets, holds included. Before, each
  paired app had limits of its own, so two apps could together spend twice as
  much. A refusal says `box_limit_10_minutes`, `box_limit_daily` or
  `box_limit_weekly`, and in `held_msat` how much unfinished payments and calls hold of
  it, which comes back when they end and not with time. A console grant or a `pair-ticket --allow` window above
  these amounts now stops at them; raise `[spend]` if that is too little. An
  approved invoice payment that is still on its way counts too. The owner's own
  key at the terminal is not limited by this, as before. No migration. See "One
  total for the box" in `docs/SPEND_BUDGET_GRANTS.md`.
- A payment through `/payments/pay` or `/payments/keysend` that took longer than
  three seconds kept its money reserved for good, also after the box had learned
  how it ended. The budget and the box's total now learn it in the same step, by
  themselves, also after a restart. Payments an earlier version left reserved are
  found in the box's records after the update and end the same way. Where there is no
  such record, and for a second try of a failed invoice whose answer was lost, the
  payment is over after 2,016 blocks and eight days: it then no longer takes room in
  the box's total and stays spent in its own budget. A keysend of this version whose
  answer was lost stays reserved, as before.
- `GET /api/v1/pair/grant` reports what the box may still spend over all its apps
  as `box_room` (ten minutes, day and week, msat, and in `held_msat` what is held by
  payments and calls that are not finished), and `GET /api/v1/pair` beside
  what each app has left of its own. Advertised as `box_spend_total_v1`.
- A spend grant approved on an owner device is held to the `[spend]` amounts, as
  a weekly budget is: at most the daily bound in all and the per-payment bound a
  payment. Before, only its breakers were.
- Looking up what became of approved payments no longer holds up message recovery
  or a new payment when there are many of them and the wallet answers slowly: at
  most 20 seconds at a time, one after the other, and each gets its turn.
- An approved payment the wallet does not know now also waits until eight days
  have passed, by the timestamps of the blocks, after the last block in which it
  could settle. The 2,016 blocks alone could be over sooner when blocks come fast,
  while such a payment still counted for the week. `unknown_from` says the later
  moment.
- An invoice the box has paid, is paying, or may have paid (an earlier payment
  ended without an answer) is not paid again by any route: an approval on an owner
  device, `POST /payments/pay` with a paired app or the owner's own key, a message,
  an admission or a sponsor gift. HTTP 409 with `payment_already_made`,
  `payment_unresolved` or `payment_invoice_used` (a message: 400 `not_dispatched`
  with the same `reason`). Ask the recipient; they can make a new invoice. The box
  writes down each invoice before it pays it and looks for it by its hash, so an
  invoice it never saw costs the same however many payments there are. No migration.
  If a record of earlier payments cannot be read, no invoice is paid until it can be
  (`payment_records_unreadable`, naming the record and the way out); no restart is
  needed. The files of admissions and gifts and the rows of the payment ledger have to
  be readable once; one that goes bad later stops nothing. A payment record that is
  damaged before that is shown by `konsensus repair payment-records` on the box, and
  retired with `--retire <ID> --confirm`; it is not deleted. That also holds for a
  record whose id is damaged, or that lies on a part of the disk that cannot be read,
  and for sent messages there.
  The command also names a damaged index, and writes and deletes a row to say whether new
  records can be written. If they cannot, or the disk fails, the refusal says so and does
  not advise a new invoice. If the record of the invoice itself cannot be read, what the
  other records and the wallet know of it is told first, and otherwise that it may be paid.
  A box restored from its 24 words does not have these records. The wallet refuses an invoice it knows, also after a failure: ask for a
  new one.
- A second try of a failed invoice whose answer is lost no longer shows as on its way
  for ever. After 2,016 blocks, by the same rule as an approved payment,
  `POST /payments/pay` answers `202` with `status: "unknown"` and
  `GET /payments/{payment_hash}` says `Unknown`. The invoice is still not paid again.
  A message, an admission and a sponsor gift end the same way, also at the first try if
  the wallet has no record of it, and if an earlier version sent it: what a budget or the purse held for them counts as
  spent and is no longer held.
- A payment that failed, or an approval that was refused before anything was sent, is
  not told the end of a later payment of the same invoice.
- A gift that could not be paid because the box could not read its records can be
  approved again.
- `POST /payments/pay` gives the wallet the invoice it has read. With a space or a
  line break around it the wallet could not read it, and the invoice was kept as one
  that may have been paid.
- **Change for scripts:** `POST /api/v1/payments/send-onchain` now requires
  `request_id`, and `POST /api/v1/payments/open-channel` requires `operation_id`
  (both a UUIDv4 you repeat on every retry). Without it the answer is `400` and
  nothing is sent or opened. Before, a retry after a lost answer sent the money,
  or opened a channel, a second time. A send whose outcome is unknown answers `202`
  `outcome_uncertain` under its id, not `502`. Previews (`dry_run`) take no id.
- A box restored from its words shows its old on-chain money. With Bitcoin Core
  as source, `konsensus recover` ended with "Recovered" and a wallet at 0,
  because a new wallet starts at today's block. It now asks Core for its list of
  unspent coins, whatever their age, and says what it finds. A pruned Core that
  no longer has the blocks is an error that names the amount, never a 0. New
  wallets start as before.
- `konsensus recover` with Bitcoin Core finishes on a chain that goes on while it
  reads. Listing the coins was cut off after 30 seconds and refused if a block
  had arrived meanwhile, both of which a real network makes likely. The blocks
  since are now read as well, for channel money too.
- A recovery from words alone no longer ends the search. `konsensus recover` can
  be run again at any time, also on a box that is in use again, and collects
  channels that closed later. A close of any age is found on a Core without a
  transaction index. The on-chain money is said first, and on Electrum and
  Esplora the wallet of a recovered box looks past 1,000 unused addresses instead
  of 20. What the words cannot bring back is said too.
- `konsensus recover --send-everything-to ADDRESS` sends all on-chain money of a
  restored box out without a hub: old, recovered, and money of closed channels
  that was not swept yet. Before, it stayed locked until a hub opened a new
  channel, and mainnet has no such hub. Channel money can now be brought home
  without a selected hub too. See "Leave without a hub" in
  `docs/operations/recover.md`.
- `konsensus move-home` can close channels again. In every release from
  v0.3.0-rc10 it wrote a channel's id in a form that it could not read back, so
  it closed nothing, with `--force-close` neither, and still left the journal
  that makes `konsensus start` refuse. A journal from those releases is read and
  goes on. A move that has closed and sent nothing can be taken back with
  `konsensus move-home --cancel`. See "A box that an earlier version locked" in
  `docs/operations/move-home.md`.
- The fee rate of `konsensus recover` and `konsensus move-home` can be corrected
  until a transaction is approved. Before, one mistyped digit in the first run
  was fixed for ever. The chain source is asked first whether it takes the
  transaction. In `recover` one that it refuses no longer holds back other money, and
  can be offered again with a higher fee: the same coins, the same address, a new
  consent. In `move-home` the console says that it was refused, and the way on.
- `konsensus move-home` says before a one-sided close, and while it waits, that
  nothing is sent home for 4,038 more blocks, with the date. A consent to such a close
  that a release up to v0.3.0-rc27 saved and never carried out is asked for again.
- `konsensus move-home` ends when another transaction has sent the coins of an approved
  sweep, for example a recovery of the same words with a higher fee. Before, it stopped
  with an error at every run.
- `konsensus recover --send-everything-to` never leaves behind money of a channel that
  the box closed itself: only this box can claim it. It says when that money is free,
  and every later run collects it. A partner's open channel can be brought home after
  the last test began.
- `konsensus recover --send-everything-to` keeps the fee money for a close that only
  this box can make: 25,000 sats, or more when fees are high or a payment in the channel
  must be claimed, until that is in a block. They come from channel money if the wallet
  has too little. The console says before each consent how much really stays. If a
  payment is still under way in the channel of the last test, it names the block at
  which this box closes the channel, and does not ask the owner to leave that money. If
  the wallet has no coin for the fee, it names the amount and the address for
  a deposit, and the block before which it must be here if the hub can take a payment
  after that. The amount follows the owner's own money in the channel, not its size.
- An approved transaction that lost a coin to another one no longer holds its other
  coins for ever. They are offered again, and once that is approved the old transaction
  is never sent. The store of the last test does not pay a fee with coins that are
  approved for a send, unless no source takes that send, and money that this store
  collects itself is not offered twice.
- `--fee-rate` of `konsensus recover` and `konsensus move-home` is held to the box's ceiling
  for on-chain fees, 300 sat/vB unless `max_onchain_fee_rate_sat_per_vb` is set. A move
  that was begun with a higher rate goes on at the new one.
- `konsensus move-home` works again on a box with `[chain] backend = "mock"`.
- The first reading of a restored wallet on a public Esplora server waits when the
  server wants a pause, and goes on where it was.
- An on-chain fee the box chooses itself now has a ceiling, 300 sat/vB unless
  `[lightning] max_onchain_fee_rate_sat_per_vb` says otherwise. Before, a chain
  server that reported 5,000 sat/vB was believed. Sends and channel opens above it
  are refused with the rate, the fee in sats and what to do, and so is an estimate
  that is too old. Sweeps of closed channels are offered at the ceiling. Penalties
  and other claims on the peer's commitment race a deadline and are not limited. An
  older binary refuses a config that has the new key. See `docs/ops/onchain-fees.md`.
- One absurd fee estimate no longer keeps our side of a one-sided close from the
  chain. Before, the box went on asking for that rate for as long as the close was
  open, the wallet's reserve could not pay it, and nothing was sent. Now the wallet
  pays what its coins can, follows today's estimate again, and spends at most half
  of what a claim is worth when the rate is above the ceiling.
- The coins of a closed channel wait for a lower fee when moving them would cost
  more than one tenth of them at more than 5 sat/vB. `local_spends.closed_channel_sweep`
  in `GET /api/v1/status` says so.
- A box on its own Bitcoin Core reads the fees again also when no block comes for ten
  minutes, so they do not grow too old to send or open a channel with.
- **Change for scripts:** an on-chain send whose fee is above one tenth of the amount
  is refused unless the owner accepts it with the new `max_fee_sats`. A named rate
  above the ceiling needs `max_fee_sats` too. A channel open is held to the same
  tenth, with `max_funding_fee_sats`. `dry_run: true` shows the exact fee of a send
  or an open without doing it. The answer to a send holds `fee_sats` and
  `fee_rate_sat_per_vb`, and a plain channel open now reports `funding_fee` too,
  with the exact `fee_sats`. A payment row for an on-chain transaction names its
  txid in `memo`.
- **Change for scripts:** calendar invites, updates and RSVPs no longer pay
  whatever the other node asks. They take `max_total_msat` like messages do;
  without it at most 100,000 msat per person is paid. The same bound now holds for
  messages, room messages, files and call signals sent with the owner's key and no
  cap. It covers the admission a node may ask again after a reconnect too. A retry
  of one message (the same `operation_id`) never gets fresh money: the bound, or the
  `max_total_msat` it names, covers what earlier tries paid, and the refusal names that
  (`already_paid_msat`) and the total needed (`required_msat`). A message sent without
  a cap that is paid when its contact asks for admission again now gets it within the
  same bound; before, it stayed paid and not delivered. Whatever is paid to deliver a
  message that is already paid is held to the cap of the request that paid it, not to
  the first one's. Porch traffic, a call block and a free call reply never buy admission.
  Before, a node could get an entry fee for a read that was already paid. A paid
  message is sent again for free on a connection that is admitted already, also when it
  may buy nothing. A node that asks more than
  100,000 msat for admission is refused with `409 price_cap_exceeded`
  (`admission_above_limit`), not `502`, and a room's outcome row says what a member
  asked. See `docs/PAID_SEND_CAPS.md`.
- A channel open whose fee is above the `max_funding_fee_sats` you named is refused
  before the peer is dialed. Before, the peer was dialed first.
- A channel is no longer funded from an unconfirmed coin that can still be replaced: a
  deposit from someone else, the change of a closing channel's fee transaction or the
  coins of a closed channel. The spendable balance counts the last two before they
  confirm. See `docs/ops/funding-fees.md`.
- Only the organizer's own node can send or change a calendar event. Before, any node
  that knew an event's id could replace its attendee list, and the organizer's next
  update paid the new names. Such a message is refused with `calendar_not_organizer`.
- An attendee named twice in an invite is sent and paid one copy, not two.
- `local_spends` in `GET /api/v1/status` and `POST
  /api/v1/payments/release-local-spend` work in the running node. Before, the
  list was always empty and the release always failed.
- A node with a fallback Esplora source now switches to it while it runs, not
  only at start. Before, a first source that began to limit requests or stopped
  answering left the wallet not ready until a restart, although the fallback
  worked. See "While the node runs" in `docs/CHAIN-SOURCE.md`.
- A starter hub on signet or regtest can serve boxes it holds no invite for:
  `[starter_hub] admit_without_invite = true`, off by default, refused on every
  other network and without `admission_mode = "price_open"`. A new box has no
  identity to invite until it is set up, and by then it has already asked. Such
  boxes are limited to `max_uninvited_opens_per_hour` (10) on top of the hub's
  existing limits, get one grant per identity and per Lightning key, and give
  back their slot after `uninvited_slot_minutes` (10) if their channel does not
  complete. The hub's default `max_concurrent_opens` is now 8 (was 4), so that
  five boxes set up together do not wait for each other. A hub logs its settings
  in one line at start. All other nodes behave as before. No migration.
- `konsensus start --exit-with-parent <pid>` ends the node in order, exactly as
  SIGTERM does, once the process that started it is gone. It is for an app that
  runs the node as its own child: when the app crashes, no node is left behind
  holding the data directory. The node asks who its parent is, so a reused pid
  cannot stand in for it, and a pid that is not the parent refuses the start
  (`parent_mismatch`) before any data is touched. A node in first-run setup or
  waiting for its password, on the terminal or from a device, ends too. Unix
  only. Without the flag nothing changes.
- The status screens no longer cancel a slow block height read. `/health` and
  `/status` still answer within a second, but the read now runs to its end and
  the next poll finds the height. Before, a source that needed longer than a
  second never got the height shown, and after an HTTP 429 the cancelled reads
  could hold wallet and Lightning sync back until the node was no longer ready.
  Payments read the chain tip as before.
- A node whose console pipe has no reader any more (its launcher crashed) still
  shuts down in order. Before, its next log line could panic, also in the middle
  of a shutdown, before Lightning state was saved the ordinary way.
- `GET /api/v1/peers` and `GET /api/v1/peers/{id}` (and the add and update
  answers) gain an optional `proven_ln_pubkey`: the contact's Lightning node
  key, present only while both the contact's identity-signed binding and the
  key's own proof naming that contact were received in its latest
  announcement and are for the same key. It is absent in every other case,
  so an app can name the person a bill pays only when its payee key equals
  it. See `docs/v2/API_PAYMENTS.md`.
- Starter channels now work in the shipped node on signet and regtest. The
  starter capability and the peer and channel calls it needs reach embedded
  Lightning through the startup wrapper; before, a newcomer's request answered
  `400 network_not_allowed` and a hub refused every request. Any other network
  still reads as "no starter". A hub whose Lightning backend is not up yet or
  still synchronizing answers a new request with `hub_busy` and a retry time
  (instead of `network_mismatch`, or no reply) and stores nothing for it, so
  the request does not count against the newcomer's ten-minute window. A
  request the hub has already accepted gets its stored status back whatever
  the hub's readiness, and a newcomer that already has terms from the hub no
  longer gives up its request on a `hub_busy` or `rate_limited` reply.
- `[starter_hub] enabled = true` now refuses to start unless `[lightning]` has
  `hub_only_channels = false` and `forward_to_private_channels = true`
  (`starter_hub_requires_lightning_settings`, naming what is missing). Without
  them a hub granted channels it then refused to open or to route through.
- `POST /api/v1/invites/accept` now dials the inviter at once, at the address
  the signed invite carries, on the same path as `POST /peers/{id}/connect`
  (first dial, then supervised retries). Before, both sides were whitelisted
  but nobody connected until that second call. The accept still answers `202`
  as soon as it is stored: it does not wait for the dial, and an inviter that
  cannot be reached right now does not fail it. An invite without a dialable
  socket address is accepted as before, with no dial. The inviter needs no
  change: it learns of the accept as the invitee's inbound connection.
  After a restart the invitee dials the stored inviter again, as it does
  every saved contact with a stored address, whatever its `auto_connect`
  flag. On start a stored address now gets the same check as that connect
  route: a multicast or broadcast address is no longer dialed.
- On a box with exactly one owner device, that device may approve its own
  first contact (`owner_device_approval_first_contact_self_v1`), as it already
  approves its own weekly budget: the operation says `self_approval`, the
  signed message ends `self_approval:true`, and the same only-owner-device and
  key-change checks run at request and at signature. The first-contact limits
  are unchanged: one recipient, one use, 120 seconds, at most the signed
  total, 100 sats and the grant's per-payment term. Other pairings, and the
  `spend_grant` and `breaker_reset` kinds, still need a different owner device.
- A node now answers a `PriceQuery`, and accepts the price answer, from a
  peer it already holds an E2EE session with, even on a fresh unpaid
  connection. After a reconnect, paid chat to such a contact is priced again
  instead of being refused as `peer_price_unknown`. A node with no session
  still gets no answer. The answer reveals only this node's own tariff.
- Files, calendar invites and updates, and RSVPs are paid at the recipient's
  price, never this node's own tariff. As for chat, the recipient is asked
  when no fresh price is held. A file or RSVP with no answer is refused
  `409 peer_price_unknown` with nothing paid. In an invite or update, an
  attendee who cannot be priced (no answer, or offline with no price held)
  is listed in `failed_for`, unpaid, and the others are still sent and paid;
  the request returns their receipts, never an error after a payment. The
  same holds for an attendee whose payment fails, or whose paid envelope
  cannot be stored: a new `failures` list gives, per attendee, the reason
  and whether money moved (`refused`, `settled`, or `unknown`: do not retry). For
  `unknown`, `amount_msat` is the unresolved message payment alone, and
  `settled_admission_msat` is any admission already paid for that attendee;
  the response's total `amount_msat` counts that admission. `unresolved`
  says which payment is unknown: `message`, or `admission` when a
  re-admission is unresolved; the event was then not sent to that attendee,
  and `amount_msat` is the admission's amount, not the event's price. An
  attendee with no E2EE session fails at once, refused with nothing paid. The price is asked before the session ratchet
  advances. A missing file is still `404`, whatever the recipient's state.
- A paid message to a contact is no longer priced at this node's own tariff
  when no fresh price from the contact is held. Compose now asks the contact
  for its price and pays that; with no answer it refuses with HTTP 409
  `peer_price_unknown` and nothing paid (an offline contact still gets 400).
  Before, a tariff below the contact's could be paid by keysend and then be
  refused by the contact's gate, with the payment settled. Behaviour change:
  after a reconnect, chat to an unlisted price-open contact is refused this way
  instead of paying re-admission, until that contact lists the sender. A room
  member that cannot give its price is refused on its own row, and counts
  as 0 toward the room's caps and budget debit. A price answer applies only
  to the kind it was asked for, and price tables now carry each kind whose
  tariff differs from its category's (such as long-form mail), so one kind is
  never paid at a sibling kind's tariff. See
  `docs/PAID_SEND_CAPS.md`.
- A contact's invoice is now paid only to a Lightning key the contact's
  identity signed. Every invoice a node issues to a peer (admission, message,
  call block, call hangup) carries an optional `payee_binding` (the same
  signature as `LightningInfo`). The payer verifies it against the contact it
  is paying, requires the invoice to pay that key and records it as the
  contact's invoice-bound key (a different signed key replaces an older one,
  logged as a rotation). An invoice-bound key is used only to check later
  invoices: keysend still targets only a key from `LightningInfo`, which a
  node sends only to peers it privileges, so a contact's admission checks are
  never skipped. An invoice without a binding is paid only to a signed key
  already on record; otherwise it is refused with 503 and the existing
  "contact must update" reason, and nothing is paid. Until now a contact
  could name any payee, first contact included. New switch `[payments] allow_unbound_invoice_payee` (off by
  default) pays such invoices from contacts that have not updated yet, with a
  warning and a count per payment; it never lets an invalid binding, another
  connection's answer or a different payee through. The owner decides when the
  switch is removed. `GET /api/v1/membrane` adds `invoice_payee` counts.
- Route paid messages over private channel hops shared by settled contacts whose Lightning keys prove their identities, with bounded search and per-contact retries.
- Add `docs/VERIFY-A-RELEASE.md`, a step-by-step guide for someone outside the
  project to check a node release: the signature and checksums, the signed tag,
  and a rebuild from source compared byte for byte with the published binary.
  The checking scripts run from a main-branch checkout and the source is a
  separate clone of the tag, so the guide also works for releases older than
  it. `scripts/rebuild-compare.sh --source <tag-checkout> <SHA256SUMS>
  <target>` builds with the tag's own recipe and prints `MATCH` or `MISMATCH`;
  it refuses a checkout with local changes, a HEAD that is not exactly one tag,
  and a binary already present in the ignored `target/`.
  `scripts/test-rebuild-compare.sh` (offline) and
  `scripts/test-verify-guide-tag.sh` (against the real `v0.3.0-rc25` and
  `v0.3.0-rc26` tags) run in CI.
- A message, file, room message, calendar invite, update or RSVP sent right
  after adding a contact no longer fails with `E2EE encryption failed (session
  may not be established)`. When the contact's node started the session, this
  node can send on it only after that node's first message arrives, usually one
  round trip later. The send now waits for it, until the session is at most 5
  seconds old (2 for call signals), before anything is priced, recorded,
  reserved or paid. If the session is still not ready, or the contact went
  offline, the send is refused `400 not_dispatched` with reason
  `session_handover`, unpaid and safe to try again. In a room or a calendar
  event only that recipient is refused. A retry of a message whose admission
  an earlier attempt already paid says so instead
  (`502 payment_settled_send_incomplete`, same reason).
- On a box that reads its password from a file or descriptor with `[pairing]
  unattended_device_approvals = true`, the enrolled owner devices are now the
  approval root, not the password: every owner device added or removed after
  setup pauses device approvals (owner approval v1, relation envelopes, weekly
  budget windows) for 3 days, with HTTP 409 `approval_key_cooldown`. The key
  enrolled with a new identity at setup is exempt; an upgraded store starts
  with a pause. `GET /api/v1/pair/device-keys` adds `owner_device_root` and
  `owner_key_cooldown_until`. Typed, local-owner and remote-unlock starts are
  unchanged. The pause counts the node's running time (the wall clock moved
  either way does not end it), and its record carries a seal keyed from the
  owner key: a record edited on disk pauses in full again. Setup seals the
  store it writes, so the first start after setup reads nothing as edited.
- Add the `weekly_budget` owner device approval
  (`owner_device_approval_weekly_budget_v1`): approved once by a different
  owner device, a messaging budget of up to 7 days (default 7) with a weekly
  total, a rolling daily cap of at most 2,500 sats and a per-call cap, inside
  which the node opens the app's 24-hour windows by itself. Revocable by
  `grant-revoke`, by revoking the approving key or the pairing. Pairing storage
  moves to v9. The spend gate checks the live approval, the window's ledger
  entry and the weekly total at every use of a window, not only when it opens;
  a ledger or window grants edited on disk fail their seal and the budget is
  removed.
- A node on a computer that slept is ready for payments again soon after it
  wakes. Its wallet and fee syncs waited on a clock that stands still during
  sleep, so it could refuse paid messages, calls and payments for up to ten
  minutes. They now run within seconds of waking, and so do the reconnects to
  Lightning peers and to contacts. What counts as ready is unchanged.
- On a box with exactly one owner device, that device may approve its own
  weekly budget (`owner_device_approval_weekly_budget_self_v1`, operation field
  `self_approval`, signed `self_approval:true` line), with the same limits and a
  3-day key-change cooldown on every start.
  Enrolling a second owner device, or a key-change pause, also ends the window
  such a budget already opened. `GET /api/v1/pair/device-keys` adds
  `self_approval_cooldown_until`, which reports that pause on every start.
- `konsensus device confirm-owners` lists the owner devices and, on `confirm`,
  ends the device-approval pause that the upgrade started (never a pause from a
  key change). Audited as `pair.owner_devices_confirmed`.
- `konsensus init` writes `[pairing] unattended_device_approvals = true` into a
  fresh config (not for the cloud tier). Existing configs without the line keep
  it off.
- Add `[calls] max_renewed_call_minutes` (1 to 240, default 120): the most
  minutes one call may last once its hold is renewed. `POST
  /api/v1/calls/renew` refuses a renewal past it with `call_total_cap` and
  reserves nothing; renewing up to exactly the cap is allowed. The first
  hold is unchanged.
- The embedded wallet now writes its record of an outgoing payment before the
  payment is sent, not after. A node that stops in between no longer loses the
  record of a payment that is on its way, and a payment that ends very fast no
  longer stays pending for good. At start, a payment that was recorded but
  never sent is set to failed instead of staying pending. Payments recorded
  by earlier versions are left as they are.
- Add `POST /api/v1/calls/renew` (capability `call_hold_renew_v1`): a paired
  app renews its live outgoing call's hold by more minutes, at the hold's
  pinned per-minute price, once at most two of its minutes are unpaid. The
  renewal is a new reservation under every grant check (live grant, budget,
  recipient budget, breakers including the 10-minute velocity limit,
  per-payment limit, allowance and liquidity) and the caller's consent
  (`max_hold_msat`); a call covers at most 240 minutes in all. A refused
  renewal changes nothing, and the call ends at its paid boundary with
  `duration_cap` as before. No migration and no wire change.
- `LightningInfo` carries an optional Lightning key proof (`ln_key_sig`):
  the Lightning node key's own signature, in the Lightning signed-message
  format, over `bitsov-lightning-key-proof/v1\0 || identity node id ||
  Lightning key (lowercase hex)`. Where the existing identity signature says
  the identity claims the key, the proof says the key's holder names that
  identity, so no other identity can reuse it. A node with the embedded (LDK)
  backend sends it; others send none. On receipt the key is recorded as
  proven for that peer only when both signatures verify for the same key, and
  any later announcement without a valid proof removes it. Nothing reads it
  yet: what is paid, and how, is unchanged. Nodes that predate it ignore the
  field. No migration: proofs are kept in memory only.
- Fresh Full `init` and `restore` start on the owner's own chain tip: `[chain]
  backend = "bitcoind"` on loopback with the Core RPC port and cookie path of
  the chosen `--network` (signet `38332` and `signet/.cookie`, regtest
  `18443`, mainnet `8332`) under Bitcoin Core's default data directory for
  the platform (`~/Library/Application Support/Bitcoin` on macOS,
  `~/.bitcoin` on Linux, `%APPDATA%\Bitcoin` on Windows), read by both the
  chain view and embedded LDK, and no public Esplora URL anywhere in the file. New `init` flags:
  `--chain bitcoind|electrum|esplora`; Electrum needs `--electrum-server-url`
  and `--electrum-operator own|third_party`; Esplora needs
  `--accept-third-party-tip`, writes that network's public pair with
  `accept_third_party_tip = true`, and reports `third_party`. Every refusal happens before a password prompt or any file.
  Light and Cloud keep Mock. Existing configs are not migrated; the
  start-time explorer warning still covers them. Mainnet still needs
  `[node] allow_mainnet = true` to start (#648).
- Add `[calls] call_hangup_invoice_v1` (off by default; anything but `true`
  leaves it off). With it on at both ends, a hangup of a live call is paid
  only through an invoice the other node issues for that call
  (`konsensus:call_hangup:<call_id>:<side>`) after checking the call is still
  live there, never by keysend, at the ordinary hangup price. If the other
  node answers that the call already ended, or does not answer within ten
  seconds, nothing is paid: the call ends here and compose answers with the
  terminal reason `call_ended` or `call_hangup_unanswered` and
  `retry_allowed: false`, instead of a paid hangup that the other node
  refuses as `rejected_retryable`. A hangup paid through such an invoice is
  delivered even if the call ended there after the invoice was issued. The
  node advertises `call_hangup_invoice_v1` to peers and in
  `GET /api/v1/status` only while the switch is on; with it off, or to a peer
  without it, hangups are paid as before. Unpaid and duration-cap notices
  keep their existing path. No migration: the invoice is bound in the
  existing call invoice bindings (#623).
- An app that runs its own box on the same machine can approve its own weekly
  budget and first contacts (`owner_device_approval_local_self_v1`), so it can
  write to a new contact without a second device or a terminal. On a
  `--local-owner-device` start, `POST /pair/approval/{op_id}/approve` is also
  on the local API, for operations the node marked `self_approval` only. The
  enrolled owner key's signature over the exact operation authorizes, with the
  checks and limits of the tunnel route; reaching the local API or holding a
  paired token does not. Any other operation, a pairing that has a tunnel key,
  and a start without the flag are refused (HTTP 403 with a `reason`). The
  tunnel route is unchanged.
- An app on its box's own machine can pay an invoice
  (`owner_device_approval_pay_invoice_v1`). It asks with
  `{"kind":"pay_invoice","terms":{"invoice":…}}`; the node reads the invoice and
  states amount, fee ceiling, payee, hash and expiry; the owner device signs
  that, and `POST /pair/approval/{op_id}/approve` pays it, once. Before, no
  approval such a box can give paid an invoice. One payment can be open at a
  time, and one of unknown outcome is never paid again.
- Once such a payment settled, payments, messages and calls share one total per
  ten minutes, day and week for the whole box. New `budget_exceeded` reasons:
  `box_limit_10_minutes`, `box_limit_daily`, `box_limit_weekly`. A payment that
  has not settled never holds back messages, so the total can be passed by at
  most that one payment.
- One-way step: after the first approved payment the pairing store is version
  10. An older node refuses to start with it and asks to upgrade, instead of
  forgetting open and paid invoices. Boxes that never approved a payment keep
  version 9 (see `docs/v2/OWNER-APPROVALS.md`).
- An approved payment the wallet does not know ends as `unknown` after 2,016
  blocks, no longer after 14 days by the clock, which could jump while the
  payment was still on its way. If it settles after all, it counts for the box's
  limits without being asked about. A slow answer from the wallet that a payment
  is over is taken as its outcome. The device that approved a payment can read
  what became of it, not only the one that asked. The first start on an older
  store takes over the reservations of the last ten minutes.
- That same app can create, accept and cancel invites
  (`owner_device_approval_local_invites_v1`), so two people who each run a box
  from their own computer can add each other. `POST /pair/approval-request`
  takes `invite_create`, `invite_accept` and `invite_cancel`; the owner device
  signs the act, the other node, the address and the end, and the node carries
  out that one act once. Only the app on the box's own machine that holds the
  only owner device key can ask. No pairing gains `admin`.
- Cancelling a pending invite (`DELETE /invites/{id}` too) now also withdraws
  the admission it gave. Before, the invited node stayed admitted, so its holder
  could still accept the cancelled invite and connect. A contact added another
  way, or one that already connected, stays. The answer adds `contact_removed`.
- Cancelling an invite no longer removes a contact the invite did not make or
  that has connected. A cancel arriving while the invite was still being
  issued could leave the cancelled invite's node admitted; a contact from an
  invite this node accepted earlier was removed when the invite back was
  cancelled; and a node that had connected once but was offline was removed by
  a late cancel. The node now records a contact's first completed handshake,
  and issuing, accepting and cancelling are ordered with each other. Two
  invites issued for the same node at once no longer both stay pending.
- Issuing an invite now admits the invited node at the payment gate at once,
  not only at the transport. On a `whitelist` node its first paid messages were
  refused until the inviter restarted.
- A new optional `[spend]` config section raises the spend bounds an owner
  device may approve, each under a hard maximum: `max_per_payment_sats`
  (6,010), `max_daily_sats` (25,000), `max_weekly_sats` (25,000) and
  `breaker_sats_per_10_minutes` (12,100, count limits unchanged). A key left
  unset keeps its default (2,500 per payment, 2,500 a day, 17,500 a week,
  1,000 sats per 10 minutes) and never grows with another key; the values
  in effect must hold per payment ≤ daily ≤ weekly, and a per-payment bound
  raised above 2,500 needs a breaker at least as large (the defaults are
  unchanged). A value of zero or above
  its maximum refuses to load; raised bounds (any bound above its default)
  on a node not on a test network also need `allow_on_mainnet = true`, while
  bounds set below their defaults need nothing. The breaker stored with a weekly
  budget or device-approved spend grant is tightened at start to the one in
  effect where that is lower, and never lifts a limit. A weekly budget
  approved under higher bounds stays as signed, but every payment from it is
  held to the lower of its numbers and the bounds in effect (per payment, day
  and week, counting what was spent), and the grant status reports those. A
  `[spend]` section whose breaker is below its per-payment maximum logs one warning
  line at start. A paired app
  with `wallet_read` reads the bounds in effect as `spend_bounds` in
  `GET /api/v1/pair/grant`, advertised as `spend_bounds_v1`. See
  `docs/SPEND_BUDGET_GRANTS.md`.

## [0.3.0-rc25] — 2026-11-22

- Add `[calls] call_continuity_v1` (off by default; anything but `true`
  leaves it off). With it on, a call admitted under a live spend grant keeps
  its media socket and its pinned hold when that grant expires or is
  replaced: blocks draw only on that hold, within its price, minute limit and
  amount (also past a device relation envelope's deadline), a renewal takes the hold over once without charging paid minutes
  again, and only when the hold fits every limit of the renewed grant (it is
  closed otherwise), and nothing new is admitted on the ended grant. Spend grants record
  how they ended (`expired`, `replaced` or `revoked`, an optional field older
  nodes ignore); a revocation, epoch bump, pairing removal or identity change
  still closes the media within a second. After an expiry the app's token
  without `spend` may still pay that call's minute blocks on
  `POST /api/v1/messages/compose`, from the call's pinned hold only, and may
  hang that call up once (kind 403, no reason or `hangup`), paid from the
  closing reserve the hold set aside at admission; nothing else moves without
  `spend`. `GET /api/v1/status` lists
  `call_continuity_v1` only while it is on. Independently of the switch, a
  console grant whose write fails now leaves the pairing state in memory as
  it was, instead of a new grant the disk never took.
- Add `[calls] call_reply_free_v1` (off by default; anything but `true` leaves
  it off). With it on, the answer or the declined hangup a callee sends to its
  own ringing incoming call (a decline also while the call waits for a
  device; a reply is refused unsent, never paid, if the call cannot be read
  or is no longer ringing)
  costs nothing (no quote, invoice, grant debit,
  reservation or payment) when the caller's node advertises
  `call_reply_free_v1`, and the caller's node accepts such a reply without
  payment only when it names its own ringing, paid offer from that peer. Every
  other signal, and every reply to a node without the switch, is paid as
  before. `GET /api/v1/status` and the peer handshake list
  `call_reply_free_v1` only while it is on.
- Pay a contact by keysend only at a Lightning key their identity signed. A
  `LightningInfo` announcement now carries an Ed25519 signature by the node's
  identity key over a domain-separated binding of its Lightning pubkey; the
  receiver verifies it and trusts only verified bindings; an unsigned,
  malformed or rejected announcement leaves the contact unpayable, also when
  an earlier key had been verified. Message payments
  refuse, before any dispatch, when a contact's advertised key is unsigned or
  the keysend destination differs from the verified key (a contact that never
  advertised a key is still paid through the invoice round-trip). A contact on
  an older version that advertises an unsigned key is refused with the fixed
  reason "contact must update"; the payment never falls back to an invoice to
  the unbound node.
- Report the node's configured Bitcoin network (`bitcoin`, `testnet`, `signet`
  or `regtest`) as `network` in the unauthenticated `GET /api/v1/bootstrap/state`
  response, so a client can confirm the network during remote-owner first run
  before any identity exists. The field is absent when the lightning backend
  does not state a network; no other field, route or authentication rule of the
  bootstrap router changes (#443).
- A CLN `[lightning] network` now reads the same way as an LDK one: `mainnet`
  and `testnet3` and any letter case map to `bitcoin`, `testnet`, `signet` or
  `regtest`, and any other text states no network. Before, CLN passed its
  setting through unchanged, so `bootstrap/state` left `network` out for a
  value such as `Signet`.
- Bind device-signed relation intents to the pairing epoch (`bitsov-relation-intent-v2`; `relation_intent_v2`). v1 signatures are refused. The remote route uses the same authenticated Noise session as the other signed tunnel intents. `GET /api/v1/pair/device-keys` returns that epoch.
- `init` and `restore` take `--network signet|regtest|bitcoin` (default
  `signet`) and write `[lightning] network` and the matching `[lightning]` and
  `[chain]` server URLs. The last line printed names the network.
- `start` refuses a mainnet `[lightning] network` with `mainnet_not_approved`
  unless `[node] allow_mainnet = true` is set by hand. `starter_hub.allow_mainnet`
  does not count. **An existing mainnet config, including a start with no config
  file, is refused until that key is added.**
- `start` refuses a known public server on another network than
  `[lightning] network` before any network I/O; the runtime source check now
  reports `chain_network_mismatch`.
- New owner setting `[pairing] unattended_device_approvals` (default off): a box
  with an encrypted seed and its password in an owner-only file or a descriptor
  can load the owner's approval verifier, so device approvals work while nobody
  is at the keyboard. Whoever gets the disk and the password file can then
  approve as the owner; the node says so at start. Refused for a plaintext seed,
  a password on the command line, and a machine declared as run for someone else.
  What an approval can authorize and all spending limits are unchanged.

- Bound inbound calendar payloads before any copy or expansion: invites,
  updates and RSVPs from peers are decoded under byte caps (64 KiB per event,
  4 KiB per RSVP), per-field string caps, an attendee cap (100) and a
  recurrence cap (5000 implied instances by `COUNT` or `UNTIL`), checked
  after the transport's per-peer byte budget and the payment gate and before
  the plaintext cache, the stored record or any recurrence expansion. An
  over-cap payload is withdrawn and refused with a typed `calendar_*` reason
  the sender can read; the sender records such a refusal as final
  (`failed_paid`) and never retries it. Calendar envelopes are held from
  before paid acceptance until the caps pass, like call signals and room
  chats, and the event or RSVP is written and the hold released in one
  storage transaction (`commit_calendar_admission`) that requires the hold
  and, on PostgreSQL, locks it against the hold sweep, so a failed withdrawal
  leaves them hidden for the hold sweep with no calendar change behind and an
  admitted decryptable envelope never lacks its change. Held kinds (call
  signals, room chats, calendar) are accepted under their hold inside the
  acceptance transaction, so a hold the sweep withdrew cannot be followed by
  an unheld acceptance. A held envelope whose paid acceptance returns an
  error keeps its hold (the acceptance may have committed); a retry re-admits
  it or the sweep withdraws it. A calendar envelope that cannot be decrypted
  is refused before paid acceptance like any other unreadable envelope, and
  is never admitted or acknowledged, and a resend is acknowledged as
  a duplicate only on positive evidence of its durable admission, never on
  the mere absence of a hold, so an envelope the sweep withdrew meanwhile is
  refused. Calendar timestamps past the representable range are refused
  (`calendar_timestamp_out_of_range`). A resend of any envelope this node
  withdrew at the application is answered with a terminal reason
  (`message withdrawn`, or `application_rejected:` for a withdrawal recorded
  on the receipt) instead of a payment-reuse one, which a sender's
  compatibility path could read as delivered. The owner
  API refuses the same payloads before they are stored or paid for,
  including a partial update whose retained recurrence would exceed the cap
  from its new start.
- Storage upgrades are forward-only: migrations 040, 041 and 042 add call media
  teardown records, the caller's offer binding and free-reply receipts on SQLite
  and PostgreSQL. New switches are off by default. See the
  [rc25 notes and checklist](docs/releases/v0.3.0-rc25.md) and
  [rc24 → rc25 upgrade steps](docs/UPGRADING.md#rc24--rc25).

## [0.3.0-rc24] — 2026-11-12

- A paid call now ends after the callee's app connection is lost, including a
  brief network interruption, when the callee's node records the disconnect.
  This protection requires the callee's node to run rc24. With an rc23 callee,
  the old behaviour remains and further blocks can be paid. Update both nodes
  before paid calls; do not run paid calls while versions are mixed.
- If the callee's node cannot record the disconnect, either because the write
  still fails after its retries or because the node stops before the write,
  the call can stay live without media until it expires unpaid. The caller
  can keep paying for blocks meanwhile. Hang up from the caller side as soon
  as audio stops and reconcile any further paid blocks. A pending disconnect
  is not replayed after a restart; durable replay is planned for a later release.
- A media-drop hangup does not notify the peer; after a recorded cutoff, the
  peer's node ends the call at the next refused renewal, observed at about
  66 to 67 seconds. See the [rc24 notes and checklist](docs/releases/v0.3.0-rc24.md)
  and [rc23 → rc24 upgrade steps](docs/UPGRADING.md#rc23--rc24).

## [0.3.0-rc23] — 2026-11-09

- Setup cancellation leaves the comparison-attempt budget unchanged. Setup
  requests keep a per-source backoff that refills automatically. Cap pending
  pairing requests per client key and in a shared pool, and refuse further
  requests at either cap without evicting an existing ceremony.
- Limit local sign-in challenges per source, rate-limit issuance, and apply
  Host admission to challenge issuance. Local authentication endpoints refuse
  cross-site and same-site browser fetches; Origin, when present, must name
  this API's loopback origin. Clients without browser headers remain supported.
- The node refuses to start when its chain source is on another network than
  `[lightning] network`, naming both networks, and tries no other source. Bitcoin
  Core is checked through `getblockchaininfo`; Electrum and Esplora through their
  height-0 header, hashed by the node. Until a source has answered on the
  configured network, nothing reads or syncs from it: the node starts not ready
  and the embedded LDK node retries without starting. With `credentials_file`,
  an unanswered primary is skipped and LDK uses the verified fallback without
  credentials. Each Esplora endpoint is checked within its own ten seconds, so
  a slow or silent endpoint never discards another one's answer. Sources are
  asked again after a lost connection and at least every 60 seconds, and
  `konsensus recover` checks its source too. A custom signet passes as
  `signet`. With LND, LNbits or mock Lightning a real `[chain]` source is not
  checked.
- The owner's `GET /api/v1/status` reports the running release as
  `node_version` (for example `0.3.0-rc23`). `version` stays the API version,
  `2`. The public `/api/v1/health` is unchanged and does not name the release.
- Console times for grants, pending requests and the pairing window print as
  ISO-8601 UTC next to the Unix time, for example
  `until 2026-11-09T16:01:22Z (unix 1794240082)`; `pair-status` keeps
  `expires_at=<unix>` and adds the UTC time after it.
- The console log has no colour codes when stdout is not a terminal (a launcher
  or service writing to a file or pipe), and none when `NO_COLOR` is set. A
  terminal keeps colour. The `node.log` file already had none.
- Docs: installing a signed pre-release binary (rename to `konsensus`,
  `chmod +x`, macOS download mark), checking one platform with
  `--ignore-missing`, the signature check with the pinned fingerprint, and
  rollback steps from rc22 to rc21.
- **Breaking for exposed APIs:** a non-loopback `[api].listen_addr` now fails config validation unless
  `[api].allow_non_loopback_bind = true` is set, because the owner API is
  plaintext HTTP (#412). The default remains loopback-only. A node that already
  binds the API off-loopback refuses to start with an error naming the flag; add
  it to keep that bind. `[remote_access]` still requires a loopback API, and the
  flag does not lift that rule.
- A node whose chain tip is a public explorer it never explicitly accepted
  (earlier generated Full configs or omitted Esplora URLs) now logs one warning
  at start naming the explorer hosts, and owner status reports
  `chain_view.explorer_default: true` with `trust_level: "third_party"`. The
  field is omitted otherwise. The node starts as before and its config is not
  changed. `konsensus chain-tip --config <path>` shows the source and changes
  nothing. To move to your own Bitcoin Core or Electrum server, or to keep the
  explorer by adding `accept_third_party_tip = true` to `[chain]`, edit the
  config by hand; see `docs/CHAIN-SOURCE.md`. A fresh explorer tip is still
  someone else's view of the chain. Releases before this key reject configs
  that contain it.
- A chain tip that cannot be read is no longer treated as height 0. Paid sends
  (single and room), admission and call quotes, the introduction card and front
  door publishing now refuse with `503` `not_ready` (`reason: chain_unavailable`)
  before anything is paid or signed; web manifests are not sent; peer price
  tables are listed as stale; chain-aware pricing refuses a price instead of
  pricing at height 0. With Bitcoin Core, Electrum or Esplora, the tip is also
  not ready when its best block is older than 3 hours on `bitcoin` or 24 hours on
  test networks (no limit on regtest). See `docs/CHAIN-SOURCE.md`, "Tip
  readiness". A call quote checks the tip before it sends a price query; a send
  begun while the wallet was not ready re-quotes any price to pay against a real
  tip; a changed front door page price is re-signed only with a tip. These
  refusals say the chain source has no current tip. Every payment of a peer's
  price needs a usable tip observation, shared between quoting and payment
  where possible for up to 30 seconds and refreshed before dispatch after a
  longer wait. Established free conversations need no tip or wallet payment
  and can still send when the chain source is unavailable or the wallet is
  not money-ready. A kept tip is dropped once its source refuses its
  network. Direct invoice and keysend payments, including those under paired
  spend grants, remain outside this peer-price check; grant limits still apply.
  On-chain sends, channel opens, liquidity, sponsor gifts, the dormant daily
  hosting keysend and opt-in invite auto-channel opens are also outside it.
  Prices are unchanged.
- A node that lost its E2EE session with a connected peer gets it back on the
  same connection. When the lower-id node lost it, about 25 seconds: the higher-id
  peer now answers a PrekeyOffer with its own, at most once per ten seconds per
  peer. When the higher-id node lost it, up to about a minute.
- A reconnect no longer replaces a healthy E2EE session. The lower-id node acts on
  a PrekeyOffer only with no session, one marked for renegotiation or not yet
  confirmed, or on a second offer on the same connection a self-heal tick or more
  after the first. Two stale offers can still start a replacement; closing that
  needs key confirmation, which is separate work.
- A reconnect now shows whether two E2EE sessions still agree, with nothing
  paid. The lower-id node sends a `RatchetInit` under the session in use on each
  new connection, and both nodes send one on a self-heal tick once the
  connection and any negotiation are ten seconds old. Each takes its own send
  chain position, saved first. A peer still on the session before moves over on
  it, which also recovers a `RatchetInit` lost with its connection; a peer that
  cannot read it asks for a new session. Peers on earlier versions read it like
  any `RatchetInit`, and drop their session if they cannot. No frame or message
  format changes.
- A replaced E2EE session keeps reading for up to an hour, in memory only, so a paid
  envelope encrypted under it just before the switch, or resent later, is still read
  rather than refused.
- A callee with no readable E2EE session with the caller refuses a call block
  invoice (`call_block_unpayable`, nothing paid), so no minute is paid for a
  session that cannot read it. Messages and other call signals have no such step
  before payment.
- A call block from the higher-id side that its recipient cannot read is now
  refused for good (`undecryptable:`), rather than retried for up to an hour. The
  legacy `invalid call signal: undecryptable` stays retryable.
- One envelope or control frame can no longer cost a working E2EE session. A paid
  envelope that cannot be decrypted is refused as before and the session stays;
  from after the session settled it also starts a new negotiation, repeated on the
  self-heal tick until it completes or a readable message clears it. A new session
  retires the current one only on an answer from the peer: for the initiator a
  `SessionAck`, which names no session and so does not show the keys match; for
  the acceptor a message that decrypts under the new session. A stale prekey
  offer the peer refuses, or a well-formed init with other keys, changes nothing.
  Two stale offers, or a late `SessionAck`, can still retire a working session
  until key confirmation lands. No frame or message format changes.
- A normal start no longer logs `lightning health check FAILED — payments will
  not work` and a `Fix:` hint while the wallet is still syncing. The startup
  check reads the Lightning readiness phase: a sync is INFO ("payments start
  when it is ready"); an unreachable chain service is one WARN naming the
  service kind (`LIGHTNING_CHAIN_SOURCE_UNAVAILABLE`), not repeated on each
  retry; a failed or stopped Lightning, or a backend error, still warns with
  the `Fix:` hint, as soon as it is seen. A sync still running after ten minutes
  warns once, and the node says at INFO when payments are on. Payments are
  refused until Lightning is ready, as before.

- Storage upgrades are forward-only: migration 033 aligns SQLite and PostgreSQL,
  migrations 038/039 retain deferred envelopes and their expiry, and encrypted
  records gain location binding. Preserve the complete current state and its
  completion markers; follow [rc22 → rc23](docs/UPGRADING.md#rc22--rc23).
- Session recovery holds new sends and durably defers unreadable paid envelopes.
  Retry the existing operation after recovery to retain its payment. Mixed
  rc22/rc23 deferred messages may stall after ten attempts; an upgrade does not
  confirm delivery or refund. See the [candidate checklist](docs/releases/v0.3.0-rc23.md)
  for scope, remaining limits and release gates.

## [0.3.0-rc22] — 2026-11-05

- An E2EE send now saves its advanced send chain before the ciphertext leaves
  the session; if the save fails, nothing is sent. The send is refused with
  `not_dispatched`, reason `session_save_failed`, before any payment for it. An
  admission already settled in the same call stays settled and is reported as
  paid, with the same reason. Saves and deletes of session state now run to
  completion under the session lock even if the request that started them goes
  away (#519).
- Session setup applies stricter consistency checks to the keys it receives. A
  prekey bundle or session init that fails them is refused before anything
  changes (#520).
- File sends report the routing fee actually paid: `POST /api/v1/files/:id/send`
  now returns optional `fee_paid_msat`, as compose does. It is omitted when any
  component fee is unknown and on backends other than LDK; absence does not mean
  zero (#521).
- Docs now say what encryption covers today: message content and call audio are
  encrypted between nodes, and either node can read them. Encryption that
  reaches the app is planned (#512).
- RUSTSEC-2026-0429 is waived in the audit, deny and OSV configs for the
  test-only `zip` 0.6.6, which is absent from the shipped binary (#505).
- Not included: call cutoff is not yet verified on real hardware, and this
  release does not fix the other open reports.
- Known limit, also present in rc21: If a link drops during a call and both nodes reconnect at nearly the same moment,
  the two nodes can end up on different sessions. Messages and call minutes sent
  then can be paid for and not read. It can clear within about a minute; otherwise
  follow the steps in [rc21 → rc22](docs/UPGRADING.md#rc21--rc22). This release
  does not change it, and a fix is planned.

## [0.3.0-rc21] — 2026-11-01

- App spend grants now show, sign and store the owner's real per-payment
  value. Paid messages, files, rooms and admission remain capped at 6 sats
  (or the signed value when lower). Calls are bounded by the signed value
  and the call's pinned per-block ceiling; the offer has its own cap. A
  direct-channel contact is paid with no routing fee when the channel can
  carry the payments; a failed direct payment never falls back to a route
  with a fee. A call's hold and offer are reserved together, and every draw
  from a hold re-checks the signed value. Existing grants stored at 6,000
  msat per payment bind calls at that value until re-granted (#493).
- A grant-funded call's closing signal is paid by its grant. Its closing
  allowance is reserved from the grant outside the caller's hold consent;
  a refused closing payment leaves the call ended without an owner debit
  (#498).
- Grant-funded calls: every paid call signal (offer, block, answer, ICE,
  hangup and the closing signal) is checked again at wallet dispatch against
  the grant's current per-payment limit, so a relation envelope renewed lower
  never pays the earlier amount. Answers, ICE candidates and hangups,
  including the closing signal, stay within the 6 sat message cap. A call
  whose quoted closing signal cannot fit is refused before any hold or payment
  (`budget_exceeded`, reason `call_closing_above_limit`) (#500).

## [0.3.0-rc20] — 2026-10-31

- Payment truth on the owner API: `POST /payments/pay` and `/payments/keysend`
  answer `202 Accepted` with `status: in_flight` (payment hash and operation id,
  no preimage or fee) until the backend reports a final state, and `200` with
  `status: settled`, the preimage and the actual fee only once settled; a
  failure is its proper error. Both routes now require a client `request_id`
  (`400` without it), recorded in the encrypted operation ledger before any
  debit or dispatch: a repeat with the same id answers from the record and
  never pays again, the same id with other parameters is `409
  operation_mismatch`. Nodes advertise `direct_payment_operations_v1`. A paid
  web request (kinds 500/510) now commits its outstanding-reply row in the same
  transaction as its envelope, and every resend restores the row. See
  [docs/v2/API_PAYMENTS.md](docs/v2/API_PAYMENTS.md) for the status codes and
  the compatibility notes.
- Call-block settlement policy: **stop early + honour** (owner decision,
  26 October 2026). The callee refuses new invoices inside a 15-second deadline
  margin; expected late blocks resume an Unpaid call within 60 seconds and buy
  a fresh 60-second interval. The callee confirms its paid boundary to the caller.
  Unserviceable settlements retain payment receipts and synced overpayment
  audits for reconciliation. Block invoices expire after 5 seconds; LDK's
  inbound expiry buffer and in-flight HTLC residual are documented in
  `docs/v2/CALLS-PROTOTYPE.md`.
- Deployment note: migration 035 ends every in-flight live call when upgrading
  to paid call blocks. Existing calls must be restarted after the upgrade;
  their replay tombstones are retained and no unpaid media interval is granted.
- Callee nodes start the 60 s ring clock and the caller's ringing `MessageAck`
  only when a paired device fetches or streams a call invite; when no device
  takes it within 15 s the caller gets a `MessageReject` with reason
  `call_not_reachable`, and resends or duplicates repeat the same answer
  without a second charge (#422).

- Add owner-authenticated claim-code display for app onboarding:
  `GET /api/v1/owner/claim-code` on the owner-local API only (loopback source,
  local console session or enrolled owner device), rate limited, `no-store`,
  never logged, returning the code only while a claim-bound enrollment is
  pending and a clear `claimed`/`closed`/`unavailable` state otherwise. The LAN
  box page no longer publishes the SAS digest (the finalize proof derived from
  the claim code); `/setup/approve` now takes the four compared words.
- Validate a peer's `PrekeyOffer` or `SessionInit` in full (key formats, the
  node id the bundle names, the signed pre-key signature, a one-time pre-key
  this node holds) before touching the session it replaces; the working
  session stays usable until a new one is fully derived, and the swap is one
  atomic write. A malformed or forged offer no longer erases a good session.
- Never acknowledge a paid message as delivered when its plaintext cannot be
  produced and kept: an undecryptable chat (no session, not a ratchet message,
  or a failed decryption), a plaintext or file that could not be stored, and a
  file that fails its integrity check are withdrawn and refused with a typed
  `MessageReject` (`undecryptable:`, `not_persisted:`, `file_corrupted:`),
  which the sender records as terminal `failed_paid`. A damaged file is never
  listed, stored or shown to the app as received. Every paid envelope is now
  held, like calls and chats were, until its plaintext is kept (a file until
  stored), so a refusal whose withdrawal fails stays hidden and unacknowledged
  until the sweep. A resend of any withdrawn envelope is answered
  `message withdrawn` (terminal), never the reused-proof reply, so a lost
  refusal cannot become a delivery on retry.
- A paid call block's grant and the release of its admission hold are now one
  storage transaction (SQLite and PostgreSQL). A committed block can no longer
  be left held after its grant, where a restart or the sweep would withdraw it
  and mark its payment rejected while the callee kept the interval and the
  caller never got the grant ACK. If the release fails, the grant rolls back
  with it and the block is refused with a reconciliation record. A committed
  grant is acknowledged with the boundary it committed, and a retry replays it.
- Bound seed-only recovery chain reads: after a pass discovers hub close
  outputs, the 30-second unconfirmed-close polls read only those outputs'
  scripts instead of all 2000 derived scripts. Before each focused sweep preview,
  a full scan combines other closes so small outputs are not stranded. A vanished
  focus and the post-sweep late-close check also scan in full. A backup index
  still scans its active channels every pass. The Esplora warning includes these
  full-scan bursts (#414).
- Pin the development and CI Rust toolchain to 1.99.1 in `rust-toolchain.toml`;
  every workflow installs the version from that file instead of floating
  `stable`, and a guard script fails CI if a workflow or the pin drifts (#394).
- Raise the source-build MSRV to Rust 1.89 to match locked `uuid` 1.28.0.
- Discard serde diagnostics from peer session-value decodes; add relay and
  file-payload guard regressions and use unique temporary mutation-log directories.

- Pin release asset IDs and SHA-256 digests, verify downloaded bytes, and
  refuse signing/upload if draft assets change during verification or signing
  (security sweep #2, M3).
- Refuse signing release versions at or below the newest published release in
  the same major/minor line, including ordered `-rcN` and `-rcN.M` prereleases;
  no downgrade override (security sweep #2, M4).
- Return an error when LNbits sat-to-msat balance conversion overflows
  (security sweep #2, L2).
- Require the reviewed commit argument to be a full 40-character lowercase
  hexadecimal SHA before any release-sign fetch; movable refs and abbreviated
  SHAs are rejected (#360).
- Make Darwin release binaries independent of the build path: link with
  `-Wl,-S` so ld64's `LC_UUID` no longer hashes absolute debug-map paths, which
  made every H3 host rebuild mismatch CI. Add `scripts/release-repro-check.sh`
  for a two-path reproducibility check.
- Update shipped binary dependencies to bitcoin 0.32.102, zeroize 1.9.1, hyper 1.12.0, and tokio-rustls 0.26.6 (#338).
- Return HTTP 400 with `code: "not_dispatched"` and the specific `reason` for
  call-rule refusals before an operation is created, quoted, or paid
  (`call_id_used`, `call_busy`, `call_signal_in_flight`, `call_signal_invalid`,
  `call_not_live`). Refusals on retries of existing operations do not claim
  non-dispatch, since an earlier attempt may already have dispatched payment.
- Fix ONB5 channel opens on LDK hubs (#349): use the six-block funding priority
  with a checked LDK quote and a hard total-fee cap from the existing fee buffer,
  instead of an exact rate that LDK rejects. Non-LDK fee handling is unchanged;
  channels remain private with no balance push, and automatic onboarding opens
  remain disabled by default.

## [0.3.0-rc19] — 2026-10-21 (prep; not tagged yet)

**Pre-release.** Not for production use. rc19 is rc18 (`20c6449e`) plus
#330, #332, #333, #334, #335, #337, #339, #340, #341 and #342: stable channel
IDs and idempotent channel opens with interrupted-operation reconciliation,
CI test fixes, patched modern WebPKI dependencies, local API/permission/parser
hardening, explicit opt-in for argv secrets, LND settlement amount checks,
and release-signature validation with exact-tag host rebuilds. See the
[rc19 signing checklist](docs/releases/v0.3.0-rc19.md) and
[rc18 → rc19 upgrade guidance](docs/UPGRADING.md#rc18--rc19).
SQL migration 030 adds channel-open operation storage; pairing remains v8.
Existing forward-only fences still apply.

### Node / Dependencies

- Finish channel-open operation recording after HTTP disconnects; reconcile
  crash-left `pending` operations older than ten minutes against the node's
  channels on retry, without dispatching again. Proven LDK pre-dispatch refusals
  release the operation ID. Uses the existing migration 030 schema.
- Deflake locked-mode shutdown and unpaid-request flood tests with independent,
  generous hang guards for slow CI runners. Fixes #325.
- Update rustls-webpki 0.103.15 to 0.103.16 and webpki-roots 1.0.6 to 1.0.10
  for RUSTSEC-2026-0382 / RUSTSEC-2026-0381 (distrusted emSign certificates).
  Vendor electrum-client 0.24.1 to use webpki-roots >=1.0.10 and the current
  trust-anchor API. Document RUSTSEC-2026-0382 and RUSTSEC-2026-0381 exceptions
  for the remaining SQLx Postgres TLS / test-only minreq verifier and root
  bundle, including residual risk and removal on the sqlx/ldk-node island
  upgrade (#59). Mirror both exceptions and their shared CVE alias across
  the advisory scanner configurations; the patched modern lines stay required.

- Make `POST /api/v1/payments/open-channel` idempotent with an optional UUIDv4
  `operation_id` (#331, capability `channel_open_operations_v1`): recorded
  before dispatch (migration 030), a retry with the same id returns the recorded
  channel or its uncertain status without opening again; different parameters
  return `409 operation_mismatch`. Requests without it are unchanged.
- Fix LDK open-channel identifiers at the source: retain the typed user ID
  through funding reconciliation, avoiding the rc17 post-dispatch parse error
  that could return HTTP 502 after opening a channel. rc18's wrapper parser was
  a partial fix; open/list now return decimal `user_channel_id`, hex `channel_id`,
  and `funding_txo` (`txid:vout`). Close accepts either listed ID and legacy
  `UserChannelId(n)` values. Clients should use `user_channel_id` for a stable ID.
- Report the configured Bitcoin `network` in owner `/api/v1/status`, including
  LDK signet, using the same configuration as funding-address (#321).

### Security

- Validate Host and Origin before local token issuance and local-only reads/WebSocket admission to prevent browser DNS rebinding; preserve native clients without Origin.
- **Breaking change (H2):** argv passwords and mnemonic phrases are deprecated,
  warn on stderr, and refuse execution unless `--insecure-argv` is explicit.
  This includes `--encrypt <password>` and nonempty BIP-39 `--passphrase` values.
  Use `--password-fd`, `--password-file`, `--passphrase-fd` (BIP-39), or the
  interactive prompt instead.
  The owner-token helper now sends its legacy password variable through an fd.
- **Behaviour change (#337):** the node forces its data directory (the folder
  that holds `--config`) to 0700 and the control socket to 0600 before binding,
  and refuses to start if it cannot. Keep the config inside a dedicated data dir
  (not `$HOME` directly) and make sure the node's user owns that directory,
  e.g. on container volumes.

- Tighten CORS, omit query tokens from HTTP traces, prefer WebSocket subprotocol
  tokens, reject zero channel amounts before dialing, and enforce canonical
  Ed25519 signatures and exact invite lengths; add parser property tests (#337).
- Require settled LND dispatch amounts to match the invoice; missing or
  mismatched amounts fail without releasing the budget reservation. Reject
  settled zero amounts and overflowing satoshi-to-msat conversions (#342).

### Release signing

- Validate the pinned primary fingerprint in field 10 of an anchored GnuPG
  `VALIDSIG` status record, rejecting bad/expired/revoked signatures. Sign a
  `SHA256SUMS` covering five binaries, five checksum files and five SBOMs;
  the current signer requires 17 entries including the two Darwin
  `.toolchain.txt` records added by #355. Retries allow only existing
  `SHA256SUMS`/`SHA256SUMS.asc` extras (#342).
- Rebuild the exact tag commit for the signing host with the pinned release
  recipe before signing artifacts. Retain mismatch evidence; proceeding after
  investigation requires a logged `--accept-unverified-host` reason. Other
  targets need explicit waivers; build failures still block signing (#341).

### Release metadata

- Bump all 14 workspace packages to `0.3.0-rc19`; this preparation changes no
  third-party dependency versions beyond those already merged in #335.

## [0.3.0-rc18] — 2026-10-20 (prep; not tagged yet)

**Pre-release.** Not for production use. rc18 is rc17 (`ce7fb53`) plus
#321, #322, #323, #324, #326, #327 and #329: encrypted-seed node identity, live
peer admission and hardening, starter-channel doctrine, opt-in channel
pushes with bounded reserve trust (Option-A N1/N4/N5, signet), and the Option-A
Phase 0 regtest proof with anchor-only inbound admission and recovery
reserve/waiver requirements. See the
[rc18 signing checklist](docs/releases/v0.3.0-rc18.md) and
[rc17 → rc18 upgrade guidance](docs/UPGRADING.md#rc17--rc18).
No new storage schema migration; existing forward-only fences still apply.

### Node / Security

- Document recovery's fresh-channel requirement (#329): a visible 25,000-sat
  on-chain reserve in the verification store, or explicit selected-provider
  `trust_no_reserve = true` for an inbound anchor channel of at most 200,000 sats;
  otherwise recovery and normal startup remain fenced.
- Refuse all non-anchor inbound channels (#329), including LDK downgrade retries,
  so a rejected anchor request cannot bypass the selected-provider reserve-waiver
  policy. Every inbound or JIT channel must be an anchor channel and either have
  the on-chain anchor reserve available (default 25,000 sats per channel) or come
  from the selected provider with `trust_no_reserve=true` and funding of at most
  200,000 sats per channel. An empty-wallet node must qualify for that waiver
  or fund its reserve first; otherwise the channel is refused. Previously LDK could fall
  back to a non-anchor channel. External peers that can only open non-anchor
  channels are now refused by every BitSov node, including the hub. Outbound
  channel defaults remain anchored.
- Fix funding-result reconciliation for displayed `UserChannelId(n)` IDs by
  sharing the existing channel-close parser, while retaining bare decimal IDs.
- Add opt-in `trust_no_reserve` for the selected liquidity provider, default
  false. This trusts the hub to confirm closing transactions and waives its
  local anchor emergency reserve only for inbound channels funded with at most
  200,000 sats per channel (`MAX_TRUSTED_NO_RESERVE_INBOUND_SATS`), including
  for an empty-wallet acceptor. This is not an aggregate cap per trusted peer.
  Larger inbound channels and all outbound channels
  require the normal reserve; a 200,001-sat inbound anchor channel is refused
  on an empty wallet by the reserve check, and any non-anchor downgrade retry
  is also refused (#329).
  Force-close still requests broadcasting our latest commitment transaction.
  Close fee-bumping is skipped only while live channel details prove waiver
  eligibility; closed channels are usually no longer listed, so missing details
  fail safe to local fee-bumping, even for previously waived channels.
- Thread optional channel pushes through the Lightning funding interface and
  LDK opener. Unsupported backends refuse explicit pushes before dispatch.
- Add owner API `push_sats` to channel opens, capped at half the channel amount,
  with unchanged owner/unpaired Spend authorization and no push by default.

- Document free-text contact labels in `peer.added` audit entries and the
  associated plaintext metadata, retention and support-sharing considerations.

- Reject unspecified, IPv4 broadcast (`255.255.255.255`), multicast and port-zero
  peer dial targets with HTTP 400, including IPv4-mapped IPv6. Import validates
  per entry and reports each outcome in `results`; it never overwrites an
  existing peer. `skip_existing` remains accepted as a compatibility no-op.

- Share peer-label validation across console, admission, PUT and import: allow
  U+200C/U+200D (ZWNJ/ZWJ) in labels while blocking U+200B/U+200E/U+200F,
  control characters and bidi controls, and prevent self-ID updates.

- Serialize peer updates, connect admission and imports with deletion; persist
  first so failed writes and concurrent DELETEs cannot resurrect contacts.

- Persist peer deletion before revoking live admission, so storage errors leave
  registry, transport and restart state consistent.

- Dial newly admitted peers outside the registry lock; generation checks keep
  concurrent removal or replacement authoritative without stalling message gates.
  Cancel stale retries for re-added inbound-only contacts without temporarily
  revoking their restored transport whitelist entry.

- Fix `konsensus node-id` with encrypted mnemonics: reuse the terminal prompt,
  `--password-fd`, `--password-file` and `--password` inputs from `sign-challenge`.
- Report the configured Bitcoin network from `GET /api/v1/payments/funding-address`,
  including signet, instead of always reporting `bitcoin`.
- Allow `GET /api/v1/peers/export` with Read scope: its peer fields are already
  exposed by `GET /peers`, with no additional secrets or private addresses.
- Add `konsensus peer add --node-id <64hex> --addr <ip:port> [--label <text>] [--yes]`
  over the owner control socket: persist, whitelist, dial and supervise contacts
  without a restart. HTTP and console admission share self-ID and control-label
  rejection; console adds are audited as `owner_control`. The CLI warns when a
  matching `[[peers]]` entry will override the saved address at restart.

### Documentation

- Record the operator-funded starter channel as the T4a labelled departure
  from principle 3 (#323): opt-in, exit-able and never the only path. Pushed
  sats belong to the recipient; the 1,000 msat admission floor is unchanged.
  The starter policy is for signet; mainnet sizes and policy remain out of scope.

### Release metadata

- Bump all 14 workspace packages to `0.3.0-rc18`; dependency versions are unchanged.

## [0.3.0-rc17] — 2026-10-19 (prep; not tagged yet)

**Pre-release.** Not for production use. rc17 is rc16 (`8c6565f`) plus the
relation envelope identity (#312), the `sign-challenge` encrypted-seed fix
(#317) and the LAW 02 floor docs (#316). See the [rc17 signing checklist](docs/releases/v0.3.0-rc17.md).
**Pairing storage becomes v8 (forward-only):** after rc17 writes it, rc16 and
older refuse the pairing store. Upgrade forward only.

### Node / Security

- Add `relation_envelope_id_v1`: every accepted contact relation intent returns
  a fresh random `envelope_id`; pair/grant exposes the current identity in
  `grant.envelope_id_by_recipient`. Replacement/renewal A→B reports B without
  changing other peers' identities, and bindings survive restart. Pairing
  storage v8 migrates v2–v7 on write, leaving legacy/unknown identities null.
  The migration is forward-only; older binaries refuse v8. See
  [envelope identity](docs/security/device-keys.md#per-approval-envelope-identity)
  and [upgrade guidance](docs/UPGRADING.md#rc16--rc17-pairing-storage-v8).
- Fix `konsensus sign-challenge` with an encrypted `mnemonic.enc` (#317). It
  previously always decrypted with an empty password and failed, so no owner
  could mint the full-scope `/api/v1/auth/token` that `open-channel`,
  `send-onchain`, `close-channel` and the admin (write) operations on `/peers`
  and `/invites` require; read-only `GET` calls already worked. It now
  takes the password like `start`: terminal prompt (not echoed),
  `--password-fd`, `--password-file` (regular chmod-600 file) or `--password`.
  `docs/ops/owner-token.sh` forwards `KONSENSUS_PASSWORD_FD`,
  `KONSENSUS_PASSWORD_FILE` or `KONSENSUS_PASSWORD`. Known gap: `konsensus
  node-id` still cannot read an encrypted seed (fails closed, prints nothing).

### Release metadata

- Bump all 14 workspace packages to `0.3.0-rc17`; dependency versions are unchanged.

## [0.3.0-rc16] — 2026-10-17 (prep; not tagged yet)

**Pre-release.** Not for production use. Includes the rc15 content and security
updates described in the [rc15 release notes](docs/releases/v0.3.0-rc15.md),
plus the zip advisory triage below. The rc15 release build was skipped after
Cargo Audit failed. The [rc16 signing checklist](docs/releases/v0.3.0-rc16.md)
tracks the remaining release gates. Pilots on rc14 upgrade directly to rc16;
rc15's **no downgrade to rc14 after running with embedded LDK** rule still applies.

### Audit triage

- Document and mirror the accepted risk for RUSTSEC-2026-0367, -0368 and -0369
  across Cargo Audit, cargo-deny and OSV. `zip 0.6.6` is confined to optional
  test-harness build dependencies and is absent from the shipped binary.
  Pinned archives are SHA-256 checked before extraction; the harnesses do not
  use bulk extraction, archive symlinks or archive-derived permissions. The
  dependency remains vulnerable; no compatible harness upgrade removes it.
  See [applicability, residual risk and recheck triggers](.cargo/audit.toml).
- Mirror the existing rustls 0.21 / SQLx exceptions for RUSTSEC-2026-0346 and
  -0349, including their GHSA aliases, into cargo-deny and OSV. This preserves
  the existing per-advisory triage; it does not patch the legacy dependency.
  The transitive `paste` unmaintained warning remains documented pending the
  SQLx/LDK SQLite dependency update (#59).
- Bump all 14 workspace packages to `0.3.0-rc16`; dependency versions are unchanged.

### Node / Security

- Add `POST /api/v1/messages/operations/{id}/abandon`, advertised by
  `message_operation_abandon_v1`. Under the compose lock, unused IDs and
  prepared/released operations without payment evidence become durable
  tombstones; late compose requests return `operation_abandoned`. Conflicts
  return the current operation receipt, including paid admission evidence.
  Admission journal and wallet evidence also gate abandonment. Recovery clears
  proven-unpaid linked budget reservations while preserving abandoned IDs and
  their replay protection after compaction. Migration 029 adds
  SQLite/PostgreSQL state and retention support.
  See [durable message operations](docs/v2/EXACTLY-ONCE-OPERATIONS.md#abandoning-an-unused-operation-id).
- Update transitive `quinn-proto` from 0.11.15 to 0.11.18 to fix RUSTSEC-2026-0338, RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341 and RUSTSEC-2026-0342.

- Add owner-device `breaker_reset` approvals, advertised by
  `owner_device_approval_breaker_reset_v1`. A different enrolled owner device
  signs node-rendered grant, breaker, remaining-budget and failure terms; a
  paused pairing cannot reset itself. Reset preserves all spending accounting
  and pending slots, rejects stale snapshots, and is audited and limited to
  three successful device resets per grant per rolling day across restarts.
  Pairing storage v7 retains reset history/generation and observed rolling
  refusals; v2–v6 migrate on write and older binaries refuse v7. The console
  reset command and authority are unchanged. See
  [owner approvals](docs/v2/OWNER-APPROVALS.md#breaker-reset-v1-sub-flag).

- Add `owner_device_approval_v1`: paired clients can request bounded spend
  windows and one-use first-contact approvals; only a different enrolled owner
  device on its own token and authenticated Noise session can approve the exact
  node-rendered terms. Includes atomic consumption, signed spend receipts,
  current-epoch checks, request/approval limits, secret-free audit events and
  pending/status discovery. Works in owner-control and home modes; console
  approvals remain available. Breaker reset and root-of-trust operations are
  outside this change. See [owner approvals](docs/v2/OWNER-APPROVALS.md).

- Enrolled owner devices can add another device over their existing Noise tunnel
  while unlocked in `--home` / local-owner mode. Device-signed ticket issuance
  produces five-minute, single-use tickets with replay protection, rate limits,
  issuer revocation checks and audit events. Owner-only SAS inspection and v2
  delegation retain the existing claim, possession, epoch and owner-approval
  checks. Non-owner pairings cannot issue tickets or approve keys; locked-mode
  and console-only authority boundaries remain unchanged. Client QR/approval
  UI support is required. See [home-node operations](docs/operations/home-node.md#add-further-devices-by-delegation).
- Reject empty or whitespace-only mnemonic-file encryption passwords in restore,
  init (including descriptor input), seed encryption, and encrypted bootstrap.
  Invalid passwords fail before writing files instead of silently saving a
  plaintext mnemonic. Existing encrypted and plaintext files remain readable.

## [0.3.0-rc14] — 2026-10-09 (prep; not tagged yet)

**Pre-release.** Not for production use. Includes the seven PRs merged after
`v0.3.0-rc13` (`d625e85`): #289–#293, #295 and #297. CLN receive/read
(#297) is included at integration commit
`8644edacd9b4231ad72006605b8a6d1daf457f48`.
The [signing checklist](docs/releases/v0.3.0-rc14.md) records the scope and
merge gate. Upgrade steps, including the retained test Pi:
[UPGRADING](docs/UPGRADING.md#rc13--rc14-procedure).

### Security

- First release with spend-grant circuit breakers (#290; `f88f594`), required
  by the app's separate AI pairing work (#195). New grants default to 10 payment
  attempts per rolling minute, 60 per rolling hour, 5 consecutive failures and
  1,000 sats per rolling 10 minutes. Velocity includes the full reservation and
  fee ceiling; failed attempts do not refund rolling usage. History and limits
  are persisted atomically before dispatch, and unresolved outcomes retain
  possible failure slots across crashes. Failure pause is latched: time,
  restart, token refresh and envelope renewal cannot clear it.
- Breaker upgrade and authority boundaries (#290). Pairing file **v6 is
  forward-only**; rc13 and older nodes refuse it. Existing v2–v5 grants without
  breaker fields keep `u64::MAX` limits until explicitly replaced, including
  relation grants whose envelopes are renewed. New relation grants use the
  **fixed defaults above**, shared across their envelopes; a larger envelope
  does not raise the 1,000-sat/10-minute breaker. Console grant approval can
  choose other positive limits; zero is invalid. Only the owner console can
  run `grant-reset-breakers --client-id <id> --op <grant-op-id>`; reset preserves
  spent budget, pending reservations, expiry, payee restrictions and consumed
  payment IDs. A device intent cannot replace a live console grant. See
  [spend grants](docs/SPEND_BUDGET_GRANTS.md#circuit-breakers-n2).
- Bound LAN setup-page resource use (#292; `62d4d52`): shared per-IP read and
  POST budgets, bounded source tracking, a 2 KiB request-body limit, absolute
  five-second header/body read deadlines and a shared 32-connection cap across
  LAN listeners. Existing SAS, box approval and setup-window rules still apply.

### Node / Recovery

- Encrypted backup index (#289; `bbf9e89`). Decrypt and parse SCB metadata in
  memory with bounded framing and seed-derived v2 static-script checks. This
  is a **read-only index**, never a manager/monitor import, current-balance
  proof or permission to start old channel state.
- Owner-console `konsensus recover` (#291; `6f4ba63`). Full-tier seed restore
  into an empty directory writes an open recovery journal; normal startup
  remains fenced. Offline preview does not start LDK or contact the chain.
  Confirmed recovery requires a reachable original hub to close from its
  state, typed console consent for closure and each sweep, confirmed receipts,
  then an externally funded fresh LSPS2 channel and a settled 1-sat hub test.
  Resume the same plan after interruption and retain the new verification
  store. There is **no backup force-close fallback** for an unreachable hub;
  seed-only scanning cannot prove every old channel closed. Embedded LDK only;
  HTLCs and legacy non-v2 channel keys are outside the recovery scope.
- Recovery runbook and owner status (#295; `945eaf2`). Document R1/R2, hub trust,
  sweep consent and completion limits. Owner `GET /api/v1/status` exposes only
  read-only `recovery.state` (`absent`, `open`, `done`, `unavailable`) for LDK;
  public/non-owner callers receive no recovery state. Recovery maintenance
  serves no API and has no paired-app restore control. See
  [recovery](docs/v2/RECOVERY.md).

### Lightning

- CLN backend preview (#293; `168a271`): opt-in `backend = "cln"`, pinned-CA
  HTTPS without public roots, a restricted rune read from a mode-0600 file,
  and `getinfo` checks for CLN >= v24.11 and the configured network. This
  established connectivity and node identity; #297 adds receive/read below.
  CLN owns its wallet and backups; the BitSov mnemonic does not recover CLN funds. See [configuration](docs/CLN.md).
- CLN receive/read preview (#297; `8644eda`): adds invoice
  creation, incoming settlement verification (including keysend receipts and
  overpayment), merged payment history, channel listing and balances.
  Outgoing invoice payments and keysend still refuse before dispatch;
  **CLN cannot pay**, and payment capability / money readiness remain false.
  Reading outgoing history does not enable sending. Use a restricted rune for
  `getinfo`, `invoice`, `listinvoices`, `listpays`, `listpeerchannels` and
  `listfunds`; rotate/restart if upgrading from the getinfo-only preview.
  Stateless quotes, channel management, on-chain sends, hold invoices and
  inbound keysend TLV watching remain unsupported. Includes mocked REST
  status and payment-gate tests, credential redaction and local rustls
  transport tests; these do not replace real HTLC settlement testing.

## [0.3.0-rc13] — 2026-10-08 (prep; not tagged yet)

**Pre-release.** Not for production use. Includes all 12 PRs merged after
`v0.3.0-rc12` (`41b9e78`), through preparation tip `fc103f1`: #275–#282 and
#284–#287. The [signing checklist](docs/releases/v0.3.0-rc13.md) lists every
squash-merge commit. Upgrade steps, including the test Pi's planned fresh setup:
[UPGRADING](docs/UPGRADING.md#rc12--rc13-procedure).

### Security

- Channel admission caps and hub-only defaults (#275; `3290694`). Embedded LDK
  enforces full-capacity ceilings of 1,000,000 sats per channel and 2,000,000
  sats total by default, including accepted pending channels. Inbound,
  manual/automatic outbound and LSPS2 service admissions share atomic accounting;
  splices are refused. Configure `lightning.max_channel_capacity_sats` and
  `lightning.max_total_channel_capacity_sats` explicitly for other limits.
  Non-service LDK nodes default to configured-hub/LSP-only channels in every
  start mode; **an empty hub set refuses all new channels**. Explicit
  `lightning.hub_only_channels = false` opts out only in non-lockable modes;
  `--remote-unlock` and `--home` remain hub-only after unlock. Enabled LSPS2
  services default to unrestricted peers, with the capacity caps still applied.
  Existing channels and the separate onboarding subsidy `max_channel_sats`
  are unchanged. Owner status exposes `channel_safety`. This does not provide
  active protection while locked/offline or bound all possible losses.
- Copied-state fence (#276; `03701b5`). Bind `ldk/INSTANCE` to a random instance
  ID, host and filesystem/volume; refuse mismatches before constructing LDK.
  Existing nodes bind on their first upgraded start. Missing platform IDs fail
  closed. State generation 3 prevents older guard-aware binaries from ignoring
  the fence and open/invalid `ldk/recover.json` journals. A legitimate move of
  the latest cleanly stopped live store requires console-only `rebind-instance`
  with an exact typed challenge. **Never restore a copied data directory.**
  Same-host SD-image rollback and copies retaining both identifiers can escape
  detection; the fence is not a freshness proof. See the
  [hardware-move runbook](docs/operations/home-node.md#copied-directories-and-hardware-moves-271).
- Spend-grant payee allowlists and payment deduplication (#278; `c9d1e36`).
  Owner-approved `payee_allowlist` restricts payees independently of recipient
  budget caps; omitted/null preserves existing rules and an empty list denies
  all payees. Refusals use `budget_exceeded` / `payee_not_allowed` before dispatch.
  Invoice payment hashes and optional pay/keysend `request_id` values are
  durably deduplicated within each grant, atomically with budget reservation.
  Duplicates return `budget_exceeded` / `duplicate_payment`, without a second
  debit or dispatch; this does not replay the original result. Keysend without
  an ID remains a separate payment on each call. **Pairing schema v5 is
  forward-only**: older nodes refuse it. See [spend grants](docs/SPEND_BUDGET_GRANTS.md).
- Credential Debug redaction (#280; `9c30179`). Secret-bearing configuration
  formatters redact dedicated credentials and URLs containing userinfo, query
  parameters or fragments, including nested provider and node configuration.
- Physical claim codes and SAS enrollment (#284; `ce079c3`). A per-box code is
  created on init or empty-box setup and disclosed only through the trusted
  owner console, never an API, ticket, setup page or service journal. Preserve
  **all 18 characters: 16 random base32 characters plus 2 checksum characters**;
  never shorten the code. Four BIP-39 SAS words bind the completed Noise
  transcript, device key, fresh box nonce and claim code. Finalization requires
  the matching digest and device proof. Only one ceremony is pending, with a
  15-minute expiry and three mismatch/cancel attempts per run. Boxes with a
  claim code refuse legacy enrollment, including pre-existing legacy pending
  operations (#286); legacy initialized boxes without a code retain their flow.
- LAN-only box setup page (#286; `88bab0e`). `--home` serves a separate page
  on port 8080 with one-use QR tickets, four-word SAS comparison and box approval.
  Finalize requires that approval. The 15-minute startup window, three-cancel
  limit, private-source/Host checks, CSRF, Strict cookies and nonce-only CSP
  bound setup. Page and CLI tickets share one in-memory authority. After setup
  the page is status-only; it never handles passwords, claim codes or recovery
  phrases. **Empty-box remote first run now requires `--home`**; the old
  `--remote-unlock` flags alone are refused. Supporting app integration is
  separate from this node release.
- Signed live transport pin after first run (#287; `fc103f1`). Finalize returns
  `client_id`, `epoch`, `transport_pubkey` and `transport_signature`, alongside
  the signed box key. Clients can verify and retain the seed-derived live
  transport pin before restarting into LOCKED, then reconnect securely after
  unlock. The locked box pin and unlocked live pin are distinct; clients must
  verify identity signatures and never replace pins based on discovery alone.

### Node

- Home mode and system service (#277; `1a013b6`). `konsensus start --home`
  combines remote unlock and local owner-device authority without owner-control
  console authority. Empty-box setup exits 75 for a supervised restart into
  LOCKED; device unlock continues into UNLOCKED in the same process. Initialized
  boxes retain existing flags. Home mode conflicts with console mode and every
  startup password source. The dedicated-user
  [system unit](docs/operations/bitsov.service) forces restart on exit 75 and
  limits starts to five per 300 seconds; the older user unit allows three.
- Signed endpoint lists and optional LAN mDNS (#281; `ddf4947`). PairLink v2
  carries an ordered, identity-signed endpoint descriptor after identity exists:
  configured endpoint first, then discovered LAN and Tailscale addresses.
  Discovery uses local interfaces, not an external service. `pair-ticket --legacy`
  emits v1 for compatible legacy flows. mDNS requires **both the `mdns` build
  feature and `--home`**, configured remote access, and no explicit
  `remote_access.mdns = false`; other start modes stay silent. It advertises
  LAN discovery information, not authentication authority. New direct
  dependencies include `if-addrs` and optional `mdns-sd`; the default release
  build does not enable mDNS. See [endpoint discovery](docs/operations/home-node.md#endpoint-discovery).
- Recovery library groundwork (#282; `dbb893c`). Add `konsensus-recovery` for
  offline derivation and sweep construction for LDK v2 static `to_remote`
  outputs from a 32-byte LDK seed. It is **not wired into the node** and does
  not scan the chain or broadcast. HTLCs and v1 keys are outside its scope.
  **`konsensus recover` is not shipped**; this is not an operational recovery
  procedure or permission to restart a backup.

### CI / Docs

- Pin Semgrep to 1.179.0 (#279; `255d7bb`), avoiding the 1.180.0 installation
  failure caused by missing `semgrep-core`.
- Clarify the Linux filesystem-ID caveat and polish review nits (#285;
  `d25cdd6`): XFS/F2FS device renumbering may trip the copied-state fence on a
  legitimate live store. Consult the hardware-move runbook before rebinding.

## [0.3.0-rc12] — 2026-10-07 (prep; not tagged yet)

**Pre-release.** Not for production use. Includes all three PRs merged after
rc11 release commit `834968b`: #269 (`0425505`), #270 (`4ce5a37`) and #273
(`c5b2119`). These are the squash-merge commits in `git log 834968b..HEAD` at
preparation time; there are no two-parent merge commits in that range.
Signing checklist: [`docs/releases/v0.3.0-rc12.md`](docs/releases/v0.3.0-rc12.md).
Upgrade steps: [UPGRADING](docs/UPGRADING.md#rc11--rc12-procedure).

### Security

- Tunnel device-key enrolment (#273; squash merge `c5b2119`). Four operations
  let paired clients on the unlocked Noise tunnel request, poll and cancel
  device-key registration and list their keys. Cap pending registrations at
  eight node-wide (HTTP 429), preserving per-client limits. Approval authority
  is unchanged: console approval or owner-local delegation; delegation,
  self-revocation and other owner-management writes stay off the tunnel.
  Locked mode retains its four routes. Tests cover the route boundary and
  tunnel registration → console approval → locked restart → signed unlock.

### Money

- Home-node breach window (#269; squash merge `0425505`; v1 safety PR 1,
  building on W0/#261): embedded LDK starts with `--remote-unlock` or
  `--local-owner-device` default to 2016 blocks
  (about two weeks). Explicit `lightning.our_to_self_delay_blocks` values must
  be 288..=2016 for this profile; lower values fail startup. The enabled
  hub/LSP service role and plain non-home starts retain W0's 144-block default
  and 144..=2016 explicit range. Applies only to new channels; existing
  channels retain their negotiated delay. Peers with a lower maximum refuse
  the channel without fallback. The hub's funds can remain locked for about
  two weeks after its own force-close, which a hub/LSP may price into fees.
  See [the home-node runbook](docs/operations/home-node.md#longer-breach-window-optional).

### Node

- Node-local offline safety alert (#270; squash merge `4ce5a37`; v1 safety PR 2):
  persist an atomic synced-height heartbeat while unlocked, warn at 50% and
  report critical at 80% of each open
  channel's negotiated breach window. Owner `GET /api/v1/status` exposes
  amount-free diagnostics and retains startup alerts after catch-up; stalled
  chain observation uses an explicitly marked time estimate. No hub push.
  See [the home-node runbook](docs/operations/home-node.md#local-offline-safety-alert).

### Docs

- Update the [owner-enrollment runbook](docs/operations/home-node.md#enroll-your-first-owner-device):
  `--owner-control` requires a typed password; `--password-fd` disables owner
  device authority in that mode (#273).

## [0.3.0-rc11] — 2026-10-07 (prep; not tagged yet)

**Pre-release.** Not for production use. Includes everything since rc9
(`cd75c69`): the rc10 scope through #257, its docs/version PR #255 (`83fb6c6`),
and all eight PRs merged after `83fb6c6`, through #266 (`52670e7`).
rc10 was tagged at `83fb6c6` but never published: tag CI failed on the
pairing-ticket revocation bug fixed by #266. rc11 supersedes it.
Signing checklist: [`docs/releases/v0.3.0-rc11.md`](docs/releases/v0.3.0-rc11.md).
Upgrade steps: [UPGRADING](docs/UPGRADING.md#rc9--rc11-procedure).

### Security

- Pairing-ticket revocation fix (#266; merge `52670e7`). The cache uses a
  content digest and byte length instead of file modification time, so replacing
  a ticket revokes the old code even when timestamp and length are unchanged.
  Missing/deleted tickets invalidate the cache; unchanged tickets retain expiry
  and single-use handling. This fixes the failure that blocked rc10 publication.
- Hardening sweep (#259; merge `9a059a1`): owner front-door admission/message
  price overrides pass the admission floor; `[node] hosted_by` also rejects
  U+206A–U+206F and Unicode tag characters. Regression coverage confirms that a
  `remote_first_run` owner device counts and can approve delegated enrollment.
- DoS edge on the unpaid peer doorway (#250). Per-IP and per-IPv6-/64
  connection and handshake token buckets, per-source and global concurrency
  caps, and bounded source tables apply before any Noise work, in both
  `whitelist` and `price_open` modes. New `[dos_edge]` table; partial tables
  inherit defaults. **`cookie_mode` now defaults to `adaptive`** (was
  `disabled`): under load, unverified sources must echo a stateless `BSc1`
  cookie before the node does DH work. Peers that cannot answer a cookie cannot
  connect while cookies are demanded. The old IPv4 /24 aggregation is removed.
  This does not make a distributed flood starvation-proof; keep upstream
  firewall/SYN protection. See [docs/operations/dos-edge.md](docs/operations/dos-edge.md).
- `scripts/release-sign.sh <tag> <commit-on-main>` does the operator's signing in
  one run: signed tag (or verify an existing one), wait for the exact-commit tag
  CI, check every draft binary against its `.sha256`, then write, sign, verify
  and attach `SHA256SUMS`/`SHA256SUMS.asc`. It never publishes. It refuses
  expired, revoked or bad signatures (#242). A non-UTF-8 locale `unbound TAG`
  abort is fixed, and the script is exercised offline in PR CI across three
  locales (#243).

### Money

- Every paid admission must carry at least **1,000 msat (1 sat)**, enforced
  after discounts and on previously issued delivery quotes. Bound web replies
  and accepted-envelope retries keep their existing handling. Older or custom
  senders paying 1–999 msat are now refused (#245, T18).
- Every advertised price (peer price tables, delivery prices and front-door
  quotes) passes the same admission floor the gate enforces, so advertised and
  enforced prices cannot drift (#248, T18b).
- First-contact prices (introduction card, front-door defaults, stateless quote)
  include `min_admission_cost_msat` when it exceeds `chat_msat`. A stranger is
  no longer refused after paying an understated quote. A zero chat price now
  quotes 1 sat instead of a free message (#253, T18c).
- **SCB restore is locked**, including preview and `--confirm`, with no bypass.
  Starting historical channel state could broadcast a revoked commitment. New
  owner-console `konsensus move-home` moves funds from a healthy node's current
  live state: cooperative close, separately consented force-close of named
  channels, and exact amount/fee sweep confirmation. Its journal
  `ldk/move-home.json` blocks normal startup until the move completes.
  **State generation rises to 2.** Whitelist sidecars are restored with
  `konsensus whitelist restore`, and export restore steps now point to
  move-home. Lightning 0.2.2 is vendored with narrow, documented patches (#246;
  #157).

### Pairing and home node

- Seed-independent X25519 box transport key (`pairing/box-transport.key`,
  0600), signed by the node identity on every unlocked start and recorded in
  `identity/identity.json`. Successful remote auth carries the proof, so
  existing clients can pin it under their trusted `node_id`. The live responder
  stays on the seed-derived static. Publishing the key needs hard links, so it
  fails on a data directory on exFAT/FAT (#244, U1).
- `start --remote-unlock`: after a reboot an encrypted home node waits for an
  existing owner-approved device over the pinned box-static Noise tunnel.
  Locked nodes serve four routes only, do not receive messages or watch
  Lightning channels, and never persist the unlock password. Wrong unlocks are
  limited per key and per process. The systemd example now runs
  `--remote-unlock --local-owner-device` instead of `--owner-control` (#247, U2).
  See [the home-node runbook](docs/operations/home-node.md).
- Owner-device delegation (#251, PR C). In `--local-owner-device`
  mode the owner signing key stays in zeroizing memory, so an enrolled owner
  device can approve another device. It signs the exact
  `bitsov-owner-delegation-v1` tuple via
  `POST /api/v1/pair/device-key/{op_id}/delegate`, and the new record shows
  `enrolled_by: "device:<approver>"`. Console `device revoke` and epoch bumps
  retire delegated keys. `GET /api/v1/pair/device-keys` adds
  `owner_device_count`; the app must keep a non-phone owner device.
- One-shot pairing tickets (#252, P1):
  `konsensus pair-ticket --config <cfg> [--qr] [--ttl 24h]` writes a file-backed
  `read+receive` ticket (TTL in `s`/`m`/`h`/`d` up to 365 days, survives
  restart, refused while locked) and prints the URI or a terminal QR only to
  the CLI's own stdout. Optional `[node] hosted_by` display label (1–64
  printable characters) appears in tickets, `/api/v1/node/lock` and
  `/api/v1/health`. It is display only and does not imply `identity.hosted`
  custody.
- Remote first run (#256, P2; merge `d59031f`):
  `start --remote-unlock --local-owner-device` on a positively empty data
  directory serves two-phase bootstrap over the box-static Noise tunnel to the
  one client that consumed a pre-bootstrap `pair-ticket`. `create-pending`
  takes a `password_commitment` and `finalize` takes the password over the
  tunnel only (`400 tunnel_required` on loopback). The commit writes only
  `mnemonic.enc`, records `enrolled_by: "remote_first_run"`, writes signed
  public identity metadata, returns the box proof, and exits 75 so
  `Restart=on-failure` restarts into locked mode for the first remote unlock.
  Legacy create/restore are not routed in this mode. See
  [remote first run](docs/security/pairing.md#remote-first-run-over-the-tunnel).
- Hub-only channels while a node can sit locked (#257; merge `1ae4e62`). For
  the whole `start --remote-unlock` run, after unlock too, new channels in
  either direction are limited to the node ids under `[lightning.liquidity]
  providers` until a watchtower exists. Other API and auto-channel opens are
  refused with `HUB_ONLY_WHILE_LOCKABLE` (API 403, `retry_allowed: false`)
  before anything is dialed or funded. Inbound requests from other peers are
  rejected before acceptance; the hub's LSPS2 JIT channels still pass. With no
  provider listed, or a non-LDK backend, every new channel is refused.
  `[lightning.lsps2_service] enabled = true` cannot start with the flag.
  Existing channels are not closed. Starts without the flag are unchanged. See
  [hub-only channels](docs/operations/home-node.md#hub-only-channels-hub_only_while_lockable).

### Lightning and local watchtower staging

- Optional `[lightning] our_to_self_delay_blocks` (144 to 2016) sets the breach
  window peers must accept on new inbound, outbound and LSPS2 channels (#261,
  W0; merge `a28c84d`). Home nodes that may stay locked can set 288 (about two
  days). Omitting it keeps LDK's 144; existing channels keep their negotiated
  value. Peers may refuse a longer window. See
  [the home-node runbook](docs/operations/home-node.md#longer-breach-window-optional).
- W1 vendor hook stages durable signed `to_local` justice candidates (#262;
  merge `6bacdb0`). W1 hardening handles unsignable splice heads, corrupt-record
  quarantine, bounded pruning and replay coverage (#263; merge `f4aee2f`).
- W2a client core adds encrypted blind blobs, a durable bounded outbox and
  owner-only `GET /api/v1/tower/status` guarded/unguarded diagnostics (#264;
  merge `110bb5c`). Follow-up isolates reconciliation errors per channel and
  writes monitor mappings only when changed (#265; merge `a540c03`).
- **All W1/W2a functionality is off by default.** Omitting `[tower.clients]`
  or leaving it empty keeps staging off. Configured clients enable local LDK
  staging only: **no transport, no payments, no generated tower acknowledgments
  and no active offline protection**. Counts cover `to_local_only`, not HTLCs;
  staging cannot recover all missed historical states. The signed handoff and
  outbox are bounded, but unsigned recovery data can still grow. The hub-only
  channel restriction remains. See
  [local watchtower staging](docs/operations/home-node.md#local-watchtower-staging-w2a-optional).

### CI

- Reduce Actions minutes (#260; merge `44e3628`) with fail-closed docs-only PR
  classification, Rust dependency caching and cancellation of superseded PR
  runs. Draft PRs use the same checks as ready PRs; main and release-tag pushes
  retain full validation. No measured overall savings are claimed.

### Docs

- Reaching a home node off the LAN over Tailscale: listeners and
  advertised addresses on the tailnet address, `[api]` on loopback, what the
  tailnet can see, and that the hub never relays for its LSP role. Port mapping
  and Tor are documented as not shipped (#254;
  [docs/operations/reachability.md](docs/operations/reachability.md)).
- rc11 release notes and signing checklist, plus an rc9 → rc11 upgrade
  procedure with every new config key and the state-generation-2 rollback rule.

### Upgrade and version

- **State generation 2:** the first rc11 node start raises `STATE_GENERATION`.
  rc9 then refuses the data directory with `state_generation_newer`. Roll
  forward only.
- No numbered SQL migration since rc9 (still **001–028**).
- `[dos_edge]`, `[node]` and `[tower.clients]` are new since rc9, as is
  `[lightning] our_to_self_delay_blocks`. rc9 rejects these unknown fields.
- Workspace version is `0.3.0-rc11` (all 13 packages).

## [0.3.0-rc10] — 2026-10-06 (tagged, never published, superseded by rc11)

Tagged at `83fb6c6`, but tag CI failed on pairing-ticket revocation (#266).
No release was published. Its full scope is included in rc11 above; upgrade
from rc9 directly to rc11. The historical
[rc10 checklist](docs/releases/v0.3.0-rc10.md) is retained for reference.

## [0.3.0-rc9] — 2026-10-06

**Pre-release.** Not for production use. Covers all 32 merged commits from
`v0.3.0-rc8` (`f125aab`) through **#240** (`7fde729`). Full notes and the executed
upgrade check: [`docs/releases/v0.3.0-rc9.md`](docs/releases/v0.3.0-rc9.md).

### Local owner and encrypted bootstrap

- `init/start --password-fd <n>` reads a bounded, one-shot UTF-8 password from an
  inherited descriptor (`0` = stdin), with mutually exclusive password sources
  and zeroizing buffers (#232). Descriptor input alone retains
  `seed_password_not_typed`; it does not enable device approval.
- Opt-in `start --password-fd <n> --local-owner-device` derives owner authority
  at startup for existing owner-approved devices' recipient-bound spend
  envelopes (#235). Requires an encrypted seed without a plaintext sibling,
  opens no console socket, and must be supplied on every launch. Older device
  records default to `enrolled_by: "console"`; console and remote rules remain.
- Encrypted two-phase local bootstrap returns a pending phrase once, then
  requires backup-word confirmation and, in enrollment mode, P-256 possession
  plus node-signed first owner enrollment (#237). Seed, pairing and config are
  committed before `NODE_INITIALIZED`; finalize exits for an explicit restart.
  **Legacy HTTP create/restore also write `mnemonic.enc` whenever a startup
  password is present**, including flag/file input without local owner mode.
  No-password bootstrap retains plaintext behavior; existing seeds are not
  automatically converted.
- After an interrupted local-owner commit, `/api/v1/bootstrap/state` reports
  `refused` and disables create/restore even before restart (#238). Public state
  contains no disk diagnostics or repair instructions; restart CLI diagnostics
  explain the refusal. Repair remains explicit and writes only the marker.

### Lightning and funding

- Opt-in hub LSPS2 provider with opening skim, channel overprovisioning and a
  nonzero forwarding tariff (#233). Requires LDK and a private pilot token;
  off by default, mutually exclusive with the LSPS2 client. Service mode enables
  private-channel forwarding; opening fees buy liquidity, never admission.
- Durable JIT funding fee, concurrency and capital caps, bounded open retries,
  tariff retries/restart recovery and hub metrics (#236). Ambiguous dispatch
  retains reservations. **Upstream lightning-liquidity's pre-delivery crash
  window remains**; telemetry is at-least-once, not an accounting ledger.
- Owner channel opens gain `economy`/`normal`/`fast` funding priorities, preview,
  and optional whole-transaction fee caps checked before signing (#224; #190).
  Missing/stale estimates refuse; no automatic fee escalation.
- On-chain opens/sends/closes/bumps serialize and persist local-spend reservations
  through cancellation, restart, eviction and shallow reorgs (#191; #189).
  Slow funding visibility can return successful `pending_visibility`; uncertainty
  is not permission to repeat an open. Owner release requires proven absence.
- Ordinary hub forwarding into unannounced channels is opt-in via
  `forward_to_private_channels = true`, default false (#226; #225).
  Closing balances exclude unfunded channels only on proven absence (#192).

### Porch

- `porch_quote_v1` checks availability and the recipient's current price before
  single-peer kind-500 payments, including Browse (#234). Old serving nodes fail
  closed; room compose rejects kinds 500/501/510 before payment. Default
  web-content pricing remains 1 sat; valid higher configured prices remain. Retained
  values below 1000 msat must be raised or removed before startup.
- **Superseding old Porch quotes is deferred.** Raised tariffs do not revoke
  persisted offers: five-minute Porch quotes or ordinary offers up to one hour,
  with up to one further hour for delivery after timely settlement. See the
  release notes before relying on a raised tariff as a hard minimum.

### Pairing, storage and operations

- Remote pairings can request spend elevation and read first-contact quotes;
  approval/grant authority stays local (#192). Headless approvals use owner-only
  files, including device approvals and restart reissue; unavailable delivery
  returns `409 owner_approval_unavailable` (#194, #197). Paired clients can poll
  their own recipient-bound first-contact approval state (#211; #205).
- Remote handshake budgets decay and return bounded, unauthenticated retry hints
  (#214; #208); post-handshake quotas bind to the authenticated pairing and
  survive reconnects (#220; #193).
- Unreadable at-rest rows no longer fail whole lists. Preserve response bodies,
  expose diagnostic/continuation headers, refill bounded pages, and retain
  cursors across all-unreadable pages; strict item reads and backups stay strict
  (#187, #221; #186, #188).
- Chain sync has bounded independent retries, cancellation-safe ownership,
  shared Esplora rate-limit cooldowns and bounded transaction rebroadcasts;
  ghost funding is suppressed only on proven absence (#196, #200).
- Admission readiness refusals precede invoice creation; shared height caches,
  fallback on unavailable height, zero-height price rejection and sanitized
  privileged refusal codes improve readiness handling (#198, #202, #210, #218).
- Optional file-backed OAuth for an explicitly selected Esplora API, with token
  refresh, fallback, bounded timeouts/backoff and preserved upstream status
  (#215, #217; #209, #216). No paid provider is enabled by default.
- Configurable LDK Esplora sync intervals support an opt-in low-traffic profile;
  existing defaults remain 80/30/600 seconds (#223).
- Initialized-node SIGTERM/SIGINT handling uses bounded shutdown (30-second
  process deadline; excludes bootstrap/password input); service example allows
  45 seconds (#212; #206). Node and LDK logs rotate by size,
  default 10 MiB × 5 files each; remove external `node.log` redirection
  (#213; #207).
- Three-node paid regtest harness and idle-link/ghost-retry fixes (#201, #203).
  Real regtest scenarios remain separate from ordinary workspace tests.
- Regtest `hub_jit_then_stateless_admission` waits for the settled JIT channel
  capacity instead of racing the client's `revoke_and_ack`; test-only, root cause in
  [docs/qa/regtest-hub-jit-capacity-race.md](docs/qa/regtest-hub-jit-capacity-race.md) (#240).

### Upgrade and version

- Workspace and all 13 lockfile package versions: `0.3.0-rc9`.
- No new numbered SQL migrations since rc8 (still **001–028**); rc7 applies
  **020–028**. New journals/device metadata still require preserving current
  state and rolling forward after LDK starts. See [UPGRADING](docs/UPGRADING.md)
  for rc7 → rc9, rc8 → rc9 and explicit `NODE_INITIALIZED` consent repair.

## [0.3.0-rc8] — 2026-10-02

**Pre-release.** Not for production use. Source range: `v0.3.0-rc7` (`958e399`) →
`main` through **#184** (`62238c2`). Full narrative: [`docs/releases/v0.3.0-rc8.md`](docs/releases/v0.3.0-rc8.md).
Retained-node upgrade: [`docs/UPGRADING.md`](docs/UPGRADING.md).

Reuses the older release-branch draft refreshed through #154 (`5cf12a5`), then adds all
17 commits through `62238c2`. Noise remote access, Browse and Rooms are now
merged. No tag or publication is part of this preparation.

### Refresh since `5cf12a5`
- Noise-only remote app access with pinned transport keys and durable pairing bindings, opt-in (#156).
- Paid porch Browse (`porch_read_v1`), text/card serving and memory-only cache (#149); enforced 1-sat floor (#167) and matching advertised prices (#173).
- Rooms MVP (`room_binding_v1`): fixed 2–4-node roster in encrypted ordinary chat, per-member payment outcomes, no new wire kind or room table (#155).
- Owner-scoped paid peer-exchange quotes and kind-903 redemption; off by default; no unpaid discovery or automatic buyer (#170).
- Disk reserve/admission guard (2 GiB default) and `STATE_GENERATION` 1 with startup lease; not backup freshness proof (#169).
- Explicit file-authenticated Bitcoin Core chain source for chain reads and LDK (#175); explicit Electrum source and `operator` declaration (#180). No public Esplora fallback for either; `.onion` Electrum rejected (#182).
- `chain_view.trust_level`: `own_node` labels a configured Bitcoin Core / declared-own Electrum source; nullable `chain_sync` diagnoses observed LDK sync stalls, not readiness (#179). The interim `trustless` value existed only on `main` between #175 and #179, never on the rc7 tag.
- Read-scoped balance breakdown in sats alongside unchanged `balance_msat`; omitted categories mean unknown and categories may overlap (#178).
- Optional `fee_paid_msat` on payment and compose results: actual settled outgoing LDK routing fees when known; never substitute the authorization ceiling (#184).
- BIP-39 passphrase-aware mnemonic verification (#164); zeroizing mnemonic requests and seed/key material, including vendored X25519 support (#174).
- Isolated owner-token test probes (#177); argued design anchor `docs/DESIGN-REASONING.md` (#159), without treating proposals as shipped code.

### App and operator compatibility
- Tokens without an `scp` (scope) claim are rejected (`401`, #73): rc7-era sessions/tokens fail after upgrade. Re-login via `POST /api/v1/auth/local` or re-pairing restores only `read` + `receive`, not rc7's full loopback authority. With those scopes, pay/compose/file sends, channel and on-chain operations, peer administration and live identity routes return `403` (`token lacks required scope`). Sends require pairing plus an owner `spend` grant, or the Ed25519 key-proof `POST /api/v1/auth/token`; only that key-proof endpoint mints full scopes. `admin`, `identity` and `credential` are not grantable to a pairing; admin and live identity routes remain unavailable to it. Do not keep retrying a cached rc7 token.
- Live `POST /api/v1/identity/restore` is removed (`404`); restore exists only on the bootstrap router before identity exists (#77). Live replacement requires the owner-control workflow.
- `POST /api/v1/identity/verify-mnemonic` now requires `passphrase` when the node has a BIP-39 passphrase configured; omission returns `400` (#164).
- Uploaded file IDs are now temporary `stage-*` IDs, not persistent upload UUIDs (#83). Treat IDs as opaque; staging expires after five minutes, restart or paired-grant expiry/revocation, and is consumed once claimed by a send even on error/cancellation. Keep local bytes; never automatically retry an unresolved paid send.
- `POST /api/v1/peers/:node_id/discover` now returns `400` for authorized, valid-node requests; its old `requested`/`note` success fields are gone (#170). Disable unpaid discovery; this cut has no HTTP buyer replacement.
- **Esplora remains the default unless the owner configures bitcoind/electrum.** New chain keys: Core `rpc_host`, `rpc_port`, `cookie_file` or `rpc_user` + `rpc_password_file`; Electrum `server_url`, `operator` (default `third_party`). `own` is a declaration, not proven ownership or validation.
- New disk, privacy, remote-access, routing-fee, liquidity, sponsor, identity, endpoint and call config keys/defaults are inventoried in [UPGRADING](docs/UPGRADING.md#new-config-keys-and-changed-defaults-since-rc7).
- App decoders must handle `own_node`, nullable `chain_sync`, optional `fee_paid_msat`, disk/status fields, and optional balance fields `onchain_spendable_sats`, `onchain_total_sats`, `anchor_reserve_sats`, `lightning_spendable_sats`, `closing_sats`, `contested_sats`. Missing fees/balances mean unknown, not zero; null sync is not ready.
- Gate new peer flows on capabilities; preserve all-in spend caps and per-member/journal retry rules. Legacy unbound invite routes return `410` / `legacy_invite_removed`; use invitee-bound routes (#151). New node features do not establish app UI support.
- No down migrations; no rc7 binary against migrated SQL. Roll forward with latest state after the first rc8 LDK start. Preserve pairing/device/owner keys, encrypted seed config, quote/replay state and fee-recovery evidence as well as SQL. See the per-migration rollback constraints in [release notes](docs/releases/v0.3.0-rc8.md#config-api-protocol-migration-and-rollback).

### Identity / pairing / custody
- Touch ID device keys, owner-approval key, and optional seed encrypt (#153).
- `konsensus start --password-file` for encrypted seed without a TTY (0600 regular file, no symlink; Touch ID approvals stay off) (#153).
- Owner `/status` reports `custody_mode`; `docs/protocol/REMOTE-SIGNER.md` design note; hosted/cloud labeled **hosted custody** (#154). `money_signer` and `remote_signer` are reserved, not implemented.

### Network / ops
- Optional `[network] stun_server` address discovery when `advertised_addr` unset (#148).
- Relative `--config` resolves to an absolute `data_dir` (#143).
- Compose ops that fail before any payment release to `released`; restart heals stuck proven-unpaid `prepared` rows (#144).

### Payments safety
- Proven `PaymentNotDispatched` survives API conversion as `400` / `not_dispatched` across pay, keysend, open-channel, send-onchain, and related paths (#115, #117).
- LNbits configurations refuse with `not_supported` because the integration cannot enforce routing-fee ceilings (#99); LDK/LND require explicit configuration.
- Lightning spend caps cover principal **and** routing fees (#99); node-enforced paid-send caps (#80); capped re-admission refuses with a stable reason (#121).
- Quoted capped re-admission is generation-bound (#127); admission fee ceilings are reported only at wallet dispatch (#128).
- Invoice timestamps tolerate small recipient clock skew (#126).
- Incomplete paid recovery fails closed to `payment_unknown` (#119); paid resends back off while the peer is offline (#118); outbox scans are bounded and keep replay tombstones (#116).
- Paid envelopes are retained until atomic acceptance ACK (#103); channel fee/announcement requests are enforced (#101).
- Lightning circuit breaker: stabilize timing and concurrent admission — no queued call after open, no older success closing a new circuit, no older failures extending cooldown, cooldown expiry admits a single recovery probe (#112).

### Calls (regtest prototype)
- Paid 1:1 call signalling, kinds **400–403** (#131); durable call state and admission holds (migrations **027**, **028**).
- `[pricing] call_msat` (default 10 000 msat, must be > 0) prices the offer; answers / ICE / hangup keep `realtime_signal_msat`.
- Optional node STUN binding responder: `[calls] stun_listen` (UDP, **off by default**); open the port in the firewall when enabled (#136).
- Media path is WebRTC in the app; ICE uses an **owner-set** `stun:` URL (may be the node's own `stun_url` from `/status`). No TURN / no hard-coded third-party STUN.
- Mesh meetings prototype + `call_meeting_v1` (#138, #141); call/STUN follow-ups (#137).

### Web services
- Web service replies bind to the requester's paid proof (#129); outstanding paid requests persist in SQLite/Postgres (migration **026**) with expiry sweep (#132).

### Front door
- FrontDoorCard v1 with owner API and unprivileged open for Knock (#130).
- Seq floor survives corrupt cards; foreign cards ignored; verify fails closed without a Bitcoin network (#133).
- Adopted seq floor is capped so a hand-edited `u64::MAX` cannot lock publishing forever (#135).
- `front_door` scope after owner grant (#140).

### Owner / CLI / demo
- `sign-challenge` aligns with `/auth/token` owner-token challenges (#125).
- One-step owner grant with a short owner code (#145).
- One-command regtest rehearsal (#122); rehearsal **v2** adds front-door, voice-note, and 1:1 call beats (#134).
- No mock-proof profile on real backends (#123).

### Exactly-once
- Compose operations persist for exactly-once delivery (#113).
- Event-driven payment settlement reduces polling latency (#108).
- Instant paid first contact / payer-side reply acceptance (#102, #100); reconnect re-proves admission (#86).
- Pre-payment failures release proven-unpaid ops (#144).

### Readiness
- Local services stay available while Lightning recovers (BOOT-2) (#107).
- LDK startup fee fetch retries with bounded backoff (#98).
- BitSov-Data-As-Of / Data-Stale on pinned reads (#78, #79, #84); node energy (N1) and membrane events (N2) (#82, #96, #97).

### Upgrade path
- Fail closed when `KONSENSUS_SQLITE_MIGRATIONS_DIR` omits embedded migration versions (#120).
- rc7 (`958e399`) ends at **019**; rc8 adds SQLite **020–028** (#103 → 020–023; #113 → 024; #116 → 025; #132 → 026; #131 → 027–028) plus Postgres dialect files **021** / **024** / **025**. Full table: [`docs/UPGRADING.md`](docs/UPGRADING.md).
- Document `NODE_INITIALIZED` repair for pre-#76/#77 retained nodes (`konsensus repair mark-initialized`) (#120, #76/#77).
- Pairing, identity-free bootstrap, owner CLI, and scoped tokens (#72/#73, #76/#77, #92, #94).
- MSRV **1.88** (#128).
- VM upgrade: rollback only before first LDK start on the new binary; no seed copy; one VM at a time; honest hosted-custody labeling / `--password-file` for encrypted seed under systemd (see UPGRADING).

### Dependencies
- Workspace crate version set to `0.3.0-rc8` (was `0.1.0` for earlier RCs).
- `base64` 0.23.1 (#46), `mockall` 0.15.0 (#47), rust minor/patch group (#88).
- Prior rc7 TLS fix (rustls 0.23.45 / RUSTSEC-2026-0285) remains in the line of descent (#70).

### Also since rc7 (product surface)
- Budget-scoped spend grants (G1) (#81); first contact under a budget grant (#85); F1 capped first contact (#83).
- Signed introductions + capped sponsor kit (K1) (#89, #91); LSPS2 funding pilot (#87).

## Earlier pre-releases

| Tag | Notes |
| --- | --- |
| [`v0.3.0-rc7`](https://github.com/MindLink-ApS/BitSov-bitsov/releases/tag/v0.3.0-rc7) | Chain probe validates fee data; rustls 0.23.45; disclosure-key certification |
| [`v0.3.0-rc6`](https://github.com/MindLink-ApS/BitSov-bitsov/releases/tag/v0.3.0-rc6) | Non-colliding P2P port; embedded SQLite migrations |
| [`v0.3.0-rc5`](https://github.com/MindLink-ApS/BitSov-bitsov/releases/tag/v0.3.0-rc5) | Signed macOS + Windows CLI sidecars on `v*` tags |
