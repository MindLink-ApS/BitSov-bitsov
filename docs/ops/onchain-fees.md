# On-chain fees: the ceiling, the preview and the answer

The chain source (your Bitcoin Core, an Electrum or an Esplora server) tells the
box what a transaction should pay. A server that is wrong, or lies, must not be
able to spend the wallet on fees. So the box holds every estimate to a ceiling.

```toml
[lightning]
max_onchain_fee_rate_sat_per_vb = 300   # default; 1 to 10000
```

**Why 300 sat/vB.** On busy mainnet days a six-block estimate has been about 50
to 200 sat/vB. Only a few extreme days, such as the block subsidy halving in April
2024 and the peak of December 2017, went above 300 for hours. A wrong estimate is
typically in the thousands. At 300 sat/vB a small transaction (141 vbytes) costs
about 42,300 sats; at 5,000 it would cost 705,000. These figures are from memory
of public fee history, not from a measurement made for this release. An owner who
never wants to pay more than, say, 50 sets 50.

## What happens above the ceiling

| Use | Above the ceiling |
| --- | --- |
| On-chain send without `fee_rate_sat_per_vb` | Refused before anything is signed. The refusal names the rate, the fee of a small transaction in sats, the ceiling and what to do. |
| On-chain send with a named rate above the ceiling | Refused until you also name the fee, with `max_fee_sats`. A rate typed a thousand times too high would otherwise pass the check on the share of a large amount. |
| Channel open: plain, with a priority or fee cap, a starter hub's or an automatic one, and its preview | Refused the same way as a send, before the peer is dialed. |
| Channel a liquidity (LSPS2) service opens for a client | Not opened at that rate. Tried again until the request expires, and logged each time. |
| Splice in or out (no BitSov route uses it) | Refused. |
| Sweep of a closed channel's coins to the wallet | Offered **at the ceiling**, and may wait until fees fall. Only this node can spend these coins and there is no deadline; the sweep is built again at every block. |
| Cooperative close, commitment fee, and the lowest commitment fee accepted from a peer | Lowered to the ceiling, or to 300 when the owner's ceiling is lower. These fees are agreed with the channel peer: a much lower one could make the peer close by force. |
| Penalty against a cheating peer, and claims on the peer's own commitment | **Not limited**, also with a low ceiling and when no payment is pending. They race a deadline, and a transaction that comes too late loses the channel's money. They pay from what they claim: the library starts at no more than half of it. |
| The bump that gets our own one-sided close mined, and the claims of its payments (HTLCs) | The Lightning library chooses, as before, up to the ceiling, or to 300 when the owner's ceiling is lower. **Above that**, because the on-chain wallet pays, only as far as today's estimate supports it (at most five times the estimate) and at most half of what the claim is worth. |
| A penalty prepared for a watchtower | The lowest of its three steps is held to the ceiling, or to 300 when the owner's ceiling is lower. The higher steps, 4 and 16 times that, are kept. When all three cost more than half of the channel, one that the channel can pay is kept when there is one: each state is prepared only once. |
| `move-home` and `recover` sweeps | Refused: `--fee-rate` can be at most the ceiling, and the refusal names the setting that allows more. The owner confirms the exact fee on the console. A transaction that was approved before is still sent as it is. |

**When the wallet cannot pay a claim's rate.** A one-sided close and its HTLC
claims pay their fee from the on-chain wallet, usually from the 25,000 sats kept
in reserve per channel. The library remembers the highest rate it ever asked for.
Before, a single estimate of 5,000 sat/vB therefore stopped our own commitment for
good: the coins could not pay it, and nothing was sent. Now the box pays what the
coins can, in steps of a fifth, and sends the commitment with the fee it already
has when they can add nothing. An HTLC claim cannot go out without any fee, so
keep some coins in the wallet.

**What remains.** A chain server that reports an absurd rate exactly while a
channel is closing one-sidedly can still make the box overpay: up to half of what
is claimed on the peer's commitment at the start, more as the library raises an
unconfirmed claim, and up to half of the claim's worth from the wallet for our own
commitment. A server that reports far too little makes these transactions slow,
which the library answers by raising the rate a quarter at a time as the deadline
comes closer. Your own Bitcoin Core has neither problem.

**A share of the amount.** A rate below the ceiling can still take most of a small
amount. Unless you say otherwise, a fee above **one tenth** is not paid:

- A send needs `max_fee_sats`, a channel open `max_funding_fee_sats`. The refusal
  names the exact fee and the value that accepts it.
- A sweep of a closed channel waits, and the box keeps trying, unless the rate is
  5 sat/vB or less. While it waits, or is offered at the ceiling below
  the estimate, `local_spends.closed_channel_sweep` in `GET /api/v1/status` says
  why. It does not wait while `move-home` is closing the channels: that owner is
  waiting for the coins.

When the estimate is above the ceiling the node logs a warning at each fee
refresh. It never waits silently: a send or open answers with a refusal.

**Old estimates.** A send or open also refuses an estimate older than twice the
fee refresh interval (at least 900 seconds, 1,200 by default), and on mainnet a
missing one. Estimates from your own Bitcoin Core are read again at every block, and
when they reach half of that age without one. A test network whose source has no
estimates keeps the built-in rate, also when it is old. Transactions that go out
without asking you use the last estimate.

## Sending on-chain

`POST /api/v1/payments/send-onchain` (owner key):

| Field | |
| --- | --- |
| `request_id` | **Required.** A UUIDv4 you make for this send and repeat unchanged on every retry. |
| `address`, `amount_sats` | |
| `fee_rate_sat_per_vb` | Optional, 1 to 10,000. A rate you name may be above the ceiling, but then `max_fee_sats` is required. |
| `max_fee_sats` | Optional. The most this send may pay in fees. **Without it a fee above one tenth of the amount is refused, and so is a named rate above the ceiling.** |
| `dry_run` | Optional. Build the transaction and report its fee. Nothing is signed, reserved, recorded or sent. Refused together with `request_id`. |

A preview, then the send with that fee as the limit:

```json
{"address": "bcrt1q…", "amount_sats": 100000, "dry_run": true}
```

```json
{"status": "preview", "amount_sats": 100000, "fee_sats": 705,
 "fee_rate_sat_per_vb": 5.0, "allowed_fee_sats": 10000, "…": "…"}
```

```json
{"request_id": "6f1c9a52-6c8e-4c1e-9f3b-2d6a0e7b5c41",
 "address": "bcrt1q…", "amount_sats": 100000, "max_fee_sats": 705}
```

If fees rise in between, the send is refused with `not_dispatched`, the exact new
fee and the `max_fee_sats` that would accept it. The `request_id` stays free.
The answer to a send holds `txid`, `fee_sats` and `fee_rate_sat_per_vb`.

After a crash or a lost answer, repeat the request with the **same**
`request_id`. It never sends twice. If the outcome was not recorded it answers
`202 pending`; the transaction, if one was made, is listed under `local_spends`
in `GET /api/v1/status`, and its row in `GET /api/v1/payments` has the `memo`
`on-chain transaction <txid>`.

For channel opens see [funding-fees.md](funding-fees.md).
