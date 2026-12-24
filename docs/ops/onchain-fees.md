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
| Channel open: plain, with a priority or fee cap, a starter hub's or an automatic one, and its preview | Refused the same way, before the peer is dialed. |
| Channel a liquidity (LSPS2) service opens for a client | Not opened at that rate. Tried again until the request expires, and logged each time. |
| Splice in or out (no BitSov route uses it) | Refused. |
| Sweep of a closed channel's coins to the wallet | Goes out **at the ceiling**. Only this node can spend these coins and there is no deadline; the sweep is built again at every block. |
| Cooperative close, commitment fee, and the lowest commitment fee accepted from a peer | Lowered to the ceiling, or to 300 when the owner's ceiling is lower. These fees are agreed with the channel peer: a much lower one could make the peer close by force. |
| Penalty against a cheating peer, HTLC claims, and the bump that gets a one-sided close mined | **Not limited.** They race a deadline, and a transaction that comes too late loses the channel's money. The Lightning library's own fee bumping decides, as before. |
| `move-home` and `recover` sweeps | Not limited here: the owner types the rate and confirms the exact fee on the console. |

The last-but-one row is a known remaining risk. A chain server that reports an
absurd rate exactly while a channel is closing one-sidedly can still make the box
overpay, up to the value being claimed, or for the bump up to the coins in the
on-chain wallet. Your own Bitcoin Core does not have this problem.

When the estimate is above the ceiling the node logs a warning at each fee
refresh. It never waits silently: a send or open answers with a refusal.

**Old estimates.** A send or open also refuses an estimate older than twice the
fee refresh interval (at least 900 seconds, 1,200 by default), and on mainnet a
missing one. A test network whose source has no estimates keeps the built-in
rate, also when it is old. The rows above that go out anyway use the last estimate.

## Sending on-chain

`POST /api/v1/payments/send-onchain` (owner key):

| Field | |
| --- | --- |
| `request_id` | **Required.** A UUIDv4 you make for this send and repeat unchanged on every retry. |
| `address`, `amount_sats` | |
| `fee_rate_sat_per_vb` | Optional, 1 to 10,000. A rate you name is yours: the ceiling does not apply, the next row does. |
| `max_fee_sats` | Optional. The most this send may pay in fees. **Without it a fee above one tenth of the amount is refused.** |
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
