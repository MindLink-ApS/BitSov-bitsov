# Catalogue v0: signed open-source entries, shared with contacts

Status: **v0, built behind a flag, off by default.** Test networks only (testnet, signet, regtest). This is a read-only catalogue: there is no buy step yet, and nothing in it moves money.

## 1. Goal and the claim we may make

The first catalogue shows **only open source that runs on a node**. A seller node describes something it offers; its contacts can see it, check who offers it, read its licence and price, and find its source code.

The claim v0 supports: *every entry a node lists was signed by the node key of the seller it names, carries an open-source licence from a fixed list, and reached this node directly from that seller over a settled contact's connection.* It does not claim that the source at the address matches what the seller runs, that the service works, or that the price will be honoured. Those need a later buy step and build checks (§8).

There is no global list, no catalogue server, no search and no gossip. A website may later mirror entries as a convenience, but it is never the authority and cannot remove a seller from the network.

## 2. What an entry is

One JSON object, at most **2,048 bytes** including the signature. Unknown fields are refused.

| Field | Meaning | Rule |
|---|---|---|
| `v` | Format version | `1` |
| `network` | Network the entry is for | `testnet`, `signet` or `regtest`. Mainnet entries are refused. |
| `seller` | Seller node id | Ed25519 public key, 64 lowercase hex characters |
| `id` | Short stable name, unique per seller | `[a-z0-9-]`, 1 to 48 bytes |
| `name` | Display name | 1 to 64 bytes, not blank, no control characters |
| `summary` | One or two sentences | up to 280 bytes, no control characters |
| `source_url` | Where the source code lives | `https://` with a host, no user part, no spaces, up to 256 bytes |
| `licence` | Licence of that source | An SPDX identifier from the list in §4, or `A OR B` of listed identifiers |
| `service` | The node service it runs as, for example `messages` or `calls` | `[a-z0-9_-]`, 1 to 32 bytes |
| `price` | `{ "unit": ..., "msat": ... }` | `unit` is `free`, `message`, `minute` or `call`. `free` needs `msat = 0`; any other unit needs `1 ≤ msat ≤ 100,000,000,000` (one bitcoin) |
| `sig` | Seller's signature | 128 lowercase hex characters (§3) |

`free` means the seller charges nothing on top of the node's normal per-act price. The energy wall still applies: every act still pays at least the admission floor.

The price is what the seller states. It is shown to people; it does not bind anything. A later buy step must still take a quote through the node's normal quote and payment path.

## 3. Signature

```text
sig = Ed25519( seller key, BLAKE3( "bitsov-catalogue-entry/v1\0" || canonical JSON of every field except sig ) )
```

The canonical JSON has the fields in the table order above and no extra whitespace. The construction is the same as the front-door card's, but under its own domain tag, so a signature made for a card never verifies as an entry, and the reverse. Verification uses strict Ed25519 (`verify_strict`).

The seller's node signs its own entries at start, from the owner's configuration (§6). Code: `crates/konsensus-core/src/catalogue.rs`.

## 4. Licences

Only licences approved by the Open Source Initiative are accepted, written as SPDX identifiers:

`0BSD`, `AGPL-3.0-only`, `AGPL-3.0-or-later`, `Apache-2.0`, `Artistic-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CDDL-1.0`, `EPL-2.0`, `EUPL-1.2`, `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later`, `ISC`, `LGPL-2.1-only`, `LGPL-2.1-or-later`, `LGPL-3.0-only`, `LGPL-3.0-or-later`, `MIT`, `MIT-0`, `MPL-2.0`, `MS-PL`, `OSL-3.0`, `UPL-1.0`, `Unlicense`, `Zlib`.

A choice between listed licences (`MIT OR Apache-2.0`) is accepted. Everything else is refused: unknown identifiers, wrong case, `AND`, `WITH` (for example a Commons Clause), `+`, brackets, and source-available licences such as `BUSL-1.1`, `SSPL-1.0` or `Elastic-2.0`. The list is short on purpose; adding an OSI-approved licence is a one-line change with a test.

The licence is checked twice: when the seller signs (a node will not start with a closed-licence entry in its configuration) and when a contact receives the entry (a seller running other code can sign anything).

## 5. How entries are shared

Entries travel the same way as the private route hops in the multi-hop routing work and the identity-signed Lightning key: **only to settled contacts, only on their authenticated connection, never passed on.**

1. When a settled contact connects, a seller with publishing on sends one `CatalogueEntries` frame with its whole list: at most 16 entries, each one a JSON string of at most 2,048 bytes. Both limits are enforced while the frame is decoded, before any string is copied (`crates/konsensus-message/src/wire.rs`).
2. The receiving node acts on the frame only if the connection is privileged (the peer is whitelisted or has paid admission). An unpaid stranger's frame is dropped and counted as `catalogue_before_payment` in the pre-payment refusal counters. No identity or text from it is kept.
3. Each entry is parsed and checked on its own: size, fields, licence, signature, network, and **the signer must be the node that sent the frame**. A contact cannot pass on someone else's entries, so there is no transitive spread and no global view. Bad entries are dropped; the good ones in the same frame are kept.
4. A frame replaces everything held for that sender. An empty frame withdraws the sender's list.

Older nodes do not know the frame. They count it as one invalid frame (the same small, decaying allowance any unknown frame uses) and carry on. Because publishing is off by default, nothing is sent to them unless an owner turns it on.

## 6. Configuration

```toml
[catalogue]
enabled = false            # keep and list entries that settled contacts send
publish = false            # also send our own entries to settled contacts (needs enabled)
first_party_nodes = []     # node ids run by the same operator as this node

[[catalogue.entries]]
id = "voice-notes"
name = "Voice notes"
summary = "Leave a voice note on my node."
source_url = "https://example.org/voice-notes"
licence = "MIT"
service = "messages"
price = { unit = "message", msat = 2000 }
```

Everything is off by default. `enabled` on a mainnet node, `publish` without `enabled`, more than 16 entries, a repeated `id`, an invalid field or a closed licence each stop the node at start with a message naming the entry; nothing is skipped silently.

## 7. Limits that keep the store bounded

| Limit | Value |
|---|---|
| Bytes per entry | 2,048 |
| Entries per seller (and per frame) | 16; extra entries in a frame are refused |
| Sellers held | 256; the least recently updated seller is dropped first |
| Updates per seller | one list per 5 seconds; faster lists are ignored |
| Storage | in memory only; after a restart, contacts send their lists again when they reconnect |

At most 256 × 16 entries of 2 KiB are held: about 8 MiB in the worst case. Every entry costs one Ed25519 verification, at most 16 per accepted frame and one frame per seller per 5 seconds.

## 8. Reading it

`GET /api/v1/catalogue` (owner token, read scope) returns:

```json
{
  "enabled": true,
  "publishing": false,
  "outside_sellers": 1,
  "entries": [
    { "v": 1, "network": "signet", "seller": "…", "id": "voice-notes", "name": "Voice notes",
      "summary": "…", "source_url": "https://…", "licence": "MIT", "service": "messages",
      "price": { "unit": "message", "msat": 2000 }, "sig": "…", "own": false, "outside": true }
  ]
}
```

Own entries come first, then contacts' entries, newest seller first. `/status` lists the capability `catalogue_v0` while the catalogue is enabled.

## 9. What "outside seller" means

An **outside seller** is a node whose signed entry this node holds and which is not run by the same operator as this node. Concretely, an entry is `outside: true` when its `seller` is neither this node's own id nor one of the owner's `first_party_nodes`. `outside_sellers` counts distinct outside sellers.

A node cannot tell on its own who runs another node; the `first_party_nodes` list is the owner's statement. The release milestone that waits for "at least one outside seller in the catalogue" is met when a node run by the project, with all of the project's own nodes in `first_party_nodes`, reports `outside_sellers ≥ 1` for an entry that is signed, open source and runs on the seller's node.

## 10. Not in v0

- No buy button and no buy step. A buy needs a quote bound to the entry, through the existing quote and payment path.
- No check that `source_url` holds the code the seller runs, or that it builds reproducibly.
- No re-send when the owner changes entries while contacts are connected (a restart, or a reconnect, sends the new list), and no send when a stranger is promoted to a contact mid-connection (the next connection sends it).
- No persistence of contacts' entries, no expiry date and no sequence number: the latest list from the seller's own connection wins.
- No website mirror.

## 11. Tests

- `crates/konsensus-core/src/tests/catalogue.rs`: signing and verification (tampered fields, tampered or missing signature, wrong seller, cross-domain signature, network), the licence list, field and size limits, prices, and the store's bounds, replacement, withdrawal, rate limit and outside marking.
- `crates/konsensus-message/tests/catalogue_frame.rs`: the frame round-trips and is bounded at decode.
- `crates/konsensus-node/src/tests/catalogue_two_node.rs`: two nodes over loopback. A published entry reaches a settled contact and shows in the API as outside; nothing is sent with publishing off; unsigned, closed-licence and someone-else's entries are refused while a good one in the same frame is kept; an unpaid stranger's list is refused and counted.
