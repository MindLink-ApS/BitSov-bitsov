# A message through one relay

**Status: experimental, off by default, test networks only.** A node with
`client_relay` set refuses to start unless its Lightning backend says it is on
signet, regtest or testnet. LND and LNbits do not say, so they are refused too.

Use it when two contacts who already know each other cannot connect directly,
but both can reach a third node. All three nodes must be online. The third node
runs the relay role described in [RELAY_PROTOCOL.md](RELAY_PROTOCOL.md).

## Set it up

The relay's operator turns the role on:

```toml
[relay]
enabled = true
durable_db_path = "/path/to/relay.db"
```

Both contacts connect to the relay and exchange one paid message with it, like
with any other contact. Then each of them names it:

```toml
[relay]
client_relay = "<the relay's node id>"
# Only the sender needs this: who may be reached through the relay.
client_contacts = ["<the contact's node id>"]
```

The receiving owner registers once, and states the most it may cost:

```http
POST /api/v1/relay/register
{"operation_id": "<a new UUIDv4>", "max_total_msat": 10000}
```

Nothing registers, pays or asks the relay for anything by itself.

The setting is read at start, and the contact's price and Lightning key are kept
in memory only. After a restart, send one ordinary paid message to the relay,
and one to the contact over the direct connection, before relying on the relay.

## What happens to a message

A chat takes the direct connection whenever there is one. If there is none, the
node tries the contact's address once more. Only then, and only for a contact in
`client_contacts`, does it use the relay:

1. It checks everything it can for free: a session with the contact, the
   Lightning key the contact proved, the contact's price from the last hour, the
   relay's price asked now, and that message, relay and both routing-fee
   ceilings fit `max_total_msat`. That total is required. If anything is missing
   the send is refused and nothing is paid.
2. It pays the contact over Lightning and seals the message with that payment.
3. It pays the relay and gives it the sealed message.
4. The relay stores it for up to five minutes and hands it to the contact at
   once if the contact is connected.
5. The contact's node checks the payment as for any other message.

The answer carries `relay: {"node", "state", "paid_msat"}`. `state` is
`not_sent`, `unconfirmed`, `held` or `refused`. The message itself stays `paid`
with `accepted: false`, because the relay's word is not the contact's receipt.
When the two nodes are connected directly again, the same paid message is sent
again for free. If the contact already has it, it answers so, and the message
becomes `acked`. It is shown once either way.

A repeated request with the same `operation_id` never pays the contact again,
and buys at most one relay deposit for the message.

## Who is paid

| Paid by | To | For | When |
| --- | --- | --- | --- |
| Receiver | Relay | Registering | Once, when the owner asks for it |
| Sender | Contact | The message, at the contact's price | Before the relay gets it |
| Sender | Relay | One deposit, at the relay's price | After the contact is paid |

## What a bad relay can do

- **Keep the message back.** The contact has then been paid for a message it has
  not seen, until the two nodes connect directly. If they never do, that price
  bought nothing. This is the known limit, and why this is not for mainnet.
- **Keep its own fee** and do nothing for it.
- **Learn** who writes to whom, when, how much, the message kind, and the
  payment hash and amount.

It cannot read or change a message, keep the message price (that is paid to the
contact's own Lightning node), make the sender pay twice, make the message
appear twice, or make it count as delivered.

Removing the limit means paying only after the contact has the sealed message.
The receiving node admits only messages that are already paid, and its receipt
is trusted only on its own connection, so that needs either unpaid messages at a
relay or a signed receipt. Neither exists today. The first is an open question
in [M2-OFFLINE-DELIVERY.md](../design/M2-OFFLINE-DELIVERY.md) (Q1).

## What it does not do

- Reach a contact whose node is off: Lightning cannot pay a node that is off.
- Reach someone you never connected to directly.
- Work much longer than an hour after the last direct connection, or after the
  sender's node restarted without one: the contact's price or key is then
  unknown, and the send is refused unpaid.
- Send files, calls or room messages, or text above 16 KiB.
- Carry a paired app's message. Only the owner's key uses the relay; for an app
  the setting changes nothing, and an unreachable contact is reported as offline.
- Use more than one relay, or delete a message at the relay before its time.

## Test it

```sh
cargo test -p konsensus-node --bins relay_one_hop
REGTEST_TEST=regtest_e2e::real_ldk_regtest_relay_one_hop REGTEST_EXACT=1 \
  scripts/regress/regtest_e2e.sh
```

The first runs three nodes over a mock ledger, with honest, lying, silent,
repeating and restarting relays. The second uses real Lightning nodes on
regtest, with the direct path between sender and contact shut.
