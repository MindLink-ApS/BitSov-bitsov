# Mesh surf v0: browsing your contacts' own nodes, paid per fetch

Status: design plus a spike behind a flag that is off by default. Not a
protocol commitment. It builds on the porch (`docs/protocol/BROWSE.md`) and
changes none of its rules.

## 0. What "mesh surf" means here

The owner's instruction was short: browsing and mesh surf are a go. This
document reads it as follows, and every rule below follows from that reading.
If the reading is wrong, the rules change with it.

> People browse pages and small services that their contacts host on their
> own nodes. Every fetch is a paid act ("no payment, no packet"). There is no
> central server, no directory, no crawler and no search index.

What it is **not**, in v0:

- not a web browser: no HTML, no scripts, no styles, no remote images, no
  forms, no cookies;
- not anonymous: the serving node learns who fetched (section 7);
- not a relay: a page is fetched from the owner's node or not at all;
- not a public web: a node serves its surf pages to its own contacts only.

## 1. What a page is

A node serves **one static bundle**: a small site of flat text pages.

| Rule | Value | Where |
|---|---|---|
| Porch path of the bundle | `/surf.json` | `payloads::content::SURF_BUNDLE_PATH` |
| Page names | flat `.md` or `.txt` names, the same rule as porch pages (no subdirectories, no hidden files) | `is_site_page` |
| Page content types | `text/markdown` or `text/plain`, and the one the name implies | `SURF_PAGE_TYPES` |
| Start page | `/index.md`, first in the bundle, required | `SURF_INDEX_PATH` |
| Pages per bundle | at most 32 | `MAX_SURF_PAGES` |
| Title | at most 80 bytes | `MAX_SURF_TITLE_BYTES` |
| Whole bundle, as served | at most 256 KiB, the porch reply cap | `MAX_PORCH_BODY_BYTES` |
| Unknown fields | refused (`deny_unknown_fields`) | `SurfBundle` |

**No active code.** A bundle carries text only. The reader renders markdown
itself into text nodes (headings, paragraphs, lists, quotes, code, rules,
emphasis). A tag in a page is shown as the characters it is. Images are shown
as their alt text. A link to another page in the same bundle opens that page
locally; any other link is shown as text and never opened or fetched.
Sandboxed HTML is deliberately left out of v0 (owner question 4).

**Why one bundle and not one read per page.** One payment buys the whole
site, so moving between pages is free and instant, and the reader never pays
twice for the same visit. A per-page porch read still exists for the flat
pages in `[web] content_dir`; surf does not replace it.

The serving node builds the bundle from its `[web.surf] dir` when it is
asked. Metadata is checked before any file is read: more than 32 pages, or
raw bytes over the cap, is refused without reading. At most one porch reply's
worth of bytes is ever read. Symlinks that resolve outside the directory are
ignored, the same containment rule as porch pages.

Configuration (both default off):

```toml
[web]
enabled = true          # the content server (porch pages)

[web.surf]
enabled = true          # serve /surf.json to contacts
dir = "surf"            # index.md plus up to 31 more .md/.txt pages
title = "Carol's corner"
```

## 2. How a fetch works

A surf fetch is an ordinary porch read of `/surf.json`. Nothing new is added
to the wire or to the payment gate.

```
reader app ──▶ reader node: POST /api/v1/browse/quote {node_id, "/surf.json"}
               reader node ──Noise control frame──▶ owner node: PorchQuoteRequest
               owner node: contact? bundle fits? ──▶ PorchQuoteResponse {status, amount}
reader app shows one review: "Visit pages from Carol · 1 sat + network fee"
reader app ──▶ reader node: POST /api/v1/browse/fetch {node_id, "/surf.json", caps}
               reader node: fresh quote again, then pays kind 500 through compose
               (same spend authority, caps, budget and journal as a message)
               owner node: payment gate verifies settlement, then serves the bundle
               owner node ──kind 501, bound to the paid request──▶ reader node
reader node: checks the bundle against every limit, returns it
reader app: checks it again, shows /index.md; moving between pages is local
```

- **Paid per fetch.** The price is the owner's web-content tariff (1 sat
  floor), quoted fresh before every payment. One fetch pays once. A retry is a
  new fetch and pays again; the app never retries on its own.
- **Bound reply.** The reply reuses the request's payment proof at zero
  amount and references the request id. It moves no money and promotes
  nothing (`BROWSE.md` §4).
- **Unpaid gets nothing.** An envelope without a settled payment is dropped by
  the gate before any handler runs. Test:
  `surf_two_node::unpaid_surf_request_gets_nothing`.
- **Refused before paying**, all from the free quote:
  - the reader is not one of the owner's contacts: `surf_contacts_only`
    (HTTP 403);
  - the bundle does not fit one reply, or has too many pages: `surf_too_large`
    (HTTP 409);
  - surf is off, or there is no `index.md`: `porch_not_found` (HTTP 404);
  - no session yet, a reconnect that needs admission again, a read already in
    flight, an owner node that is not connected: the existing porch refusals.
- **Paid but not served** (a race after the quote, or a client that skipped
  the quote): the owner answers with a bound `Forbidden`, `PayloadTooLarge` or
  `NotFound` reply and no pages. The payment is not refunded. This is the
  same rule as porch pages today (owner question 3).

### Caching

- The owner sets a cache hint (`[web] page_cache_secs`, default 300 s) on the
  reply.
- v0 keeps a fetched bundle in the reader's memory for the visit only. Moving
  between its pages never fetches again. Leaving and coming back is a new,
  paid fetch.
- Not built: a durable reader cache keyed by a content hash, and a free "has
  it changed?" check. Both are cheap to add, but a free change check is a new
  free surface and needs the same scrutiny as the porch quote.
- Nobody else caches a bundle on the owner's behalf. Serving someone else's
  pages would reveal who is in your contacts (owner question 6).

## 3. Reach over several hops

Two different things travel between the nodes, and only one of them is
routed.

| What | How it travels | Reach today |
|---|---|---|
| The request and the pages | Noise, directly between the two nodes, end-to-end encrypted with the Double Ratchet | Direct connection only. There is no relay. |
| The payment | Lightning, over private channels | 1 to 2 hops on `main`; 3 to 4 hops with the route-hint draft (#687) |

The route-hint draft lets a node share the private channels *into itself*
with its settled contacts, in the same form its invoices already carry. A
reader whose own channels do not reach the owner directly can then pay over
3 to 4 private hops (measured on regtest: about 99 % of sends at 3 and 4
hops, 11 msat routing fee per hop on a 1-sat act). A surf fetch uses the same
compose payment path as a message, so it gains the same reach with no change
here once that draft lands.

Honest limits:

- "Mesh" in v0 means the payment mesh plus your contact graph. Data still
  needs a direct connection to the owner's node.
- A 3-hop route needs the middle nodes and the owner to be the reader's
  contacts (hints come only from settled contacts, and are not re-shared).
- 5 or more hops do not route.
- If a router on the only path drops, a fetch can be dispatched and end
  `payment_unknown` for up to one hint refresh (about 15 s). The page is then
  either delivered once, or nothing is paid.

## 4. Abuse limits

| Limit | Where | Value |
|---|---|---|
| Payment per fetch | owner gate | at least 1 sat, settled before any work |
| Free quotes | owner | 16 per peer per second, 256 peer entries; privileged connections only |
| Refusals to unprivileged peers | owner | 4 per source address, 32 in all, per second |
| Contacts only | owner quote and serve | not in the owner's peer list: refused, directory not read |
| Bundle size | owner and reader | 256 KiB serialized; 32 pages; 80-byte title |
| Content types | owner, reader node, reader app | markdown and plain text only |
| Reads in flight | reader | one per owner node (`porch_busy`) |
| Reply wait | reader | 20 s, then reported as paid with no reply, never retried |
| Spend | reader | the caller's spend authority, caps and budget, as for a message |
| Breakers | owner | the existing settlement-verification circuit breaker fails the gate closed when the backend is slow or down |

What the price buys: at 1 sat per 256 KiB the owner earns more than the
egress costs (`BROWSE.md` §3). A flood pays its victim.

Known gap, inherited from the porch: there is no per-peer limit on invoices
for paid reads, so a contact can pay for reads as fast as its money allows.

## 5. How it relates to the catalogue

The catalogue (a website listing open-source node software) is a convenience
cache. It is never the authority and it cannot cut a seller off.

- Surf is the other half: the seller's own words, served from the seller's
  own node, to people who already know them.
- A catalogue entry may carry a front-door card link. A reader who follows it
  Knocks (paid admission), becomes a contact if the owner adds them, and only
  then can surf.
- Surf adds nothing to the catalogue and the catalogue adds nothing to surf.
  No node reports to it, and it holds no surf content.
- Later, a seller may want surf pages readable by paying strangers, not only
  contacts. That is owner question 1, and it is the point where surf and the
  catalogue would meet.

## 6. What the app shows

A minimal reader, not a browser. It sits in the existing Porch panel and is
built in only when the app is built with `VITE_MESH_SURF=1`.

- Each contact whose node offers porch reads gets a **Visit pages** button
  with the quoted price.
- One review before paying: "Visit pages from Carol", the read price, the
  network fee ceiling and the total, and one line: one payment opens every
  page, moving between pages is free.
- After paying: the site's title, "Paid 1 sat once for every page", a list of
  its pages, and the open page. Links to pages in the bundle open locally.
  Other links are shown as text.
- Refusals are plain sentences that end with "Nothing was paid."
- No address bar, no history beyond the open visit, no downloads, no
  background fetching, no prefetch.

## 7. Privacy: who learns what

| Party | Learns | Does not learn |
|---|---|---|
| The owner's node | which contact fetched the bundle, and when; the payment | which pages the reader then opened (that is local) |
| The reader's node | the bundle and the price | anything else on the owner's node |
| Lightning routing nodes (1 to 4) | a small payment and its timing | content, or that it was a surf fetch |
| The owner's channel peer or liquidity provider | that the owner received a payment | content |
| Other contacts of the owner | nothing | that the reader exists |
| The catalogue | nothing | anything about surf |
| Anyone on the network path | that two nodes talk (Noise traffic) | content |

Contacts-only refusals tell a non-contact that the owner serves surf pages.
That is a small leak, accepted in v0 for a clear message (owner question 2).

## 8. What the spike ships

Node (`[web.surf] enabled = false` by default):

- `SurfBundle` with every limit, in `konsensus-core` (`payloads/content.rs`).
- `ContentServer::surf_bundle`, `surf_status`, `surf_response`: built from the
  directory, contacts only, metadata checked first.
- The quote and the page handler answer `/surf.json`; the reader's fetch
  refuses `surf_contacts_only` and `surf_too_large` before paying, and checks
  the bundle again on arrival.

Tests:

- `surf_two_node::surf_contact_pays_once_and_gets_every_page`
- `surf_two_node::surf_refuses_a_reader_who_is_not_a_contact_before_paying`
- `surf_two_node::surf_refuses_an_oversize_bundle_before_paying`
- `surf_two_node::surf_off_or_empty_is_not_found_before_paying`
- `surf_two_node::unpaid_surf_request_gets_nothing`
- `content_server::tests::surf_*` (flat text pages only, index first,
  symlinks, too many pages, non-contacts get no pages)
- `payloads::content::tests::surf_*` (round trip, oversize on both ends,
  active or unknown content, index and bounds)

App: the reader above, with host-side bundle checks and plain-language
refusals.

## 9. Open owner questions

1. **Who may surf?** v0: contacts only. Alternative: anyone who has paid
   admission (a Knock), which makes surf a shop window for strangers.
2. **What does a non-contact see?** v0 says "contacts only" (and so reveals
   that surf is on). Alternative: plain "not found".
3. **Refund on a paid miss?** A fetch that was paid but not served (race,
   or a page removed after the quote) is not refunded, as for porch pages.
4. **Sandboxed HTML later?** v0 is text only. The public-package design
   (signed manifest, sandboxed view, per-file payment) is the larger
   successor; is it the next step, or is text enough for v1?
5. **Price.** One bundle for one read at the porch price (1 sat), or a
   separate surf price the owner sets?
6. **Caching by others.** Never (v0), or may a contact re-serve your bundle
   with your consent, which reveals the contact relation?
7. **Size.** Is 256 KiB and 32 pages enough for a first site, or should a
   bundle span several paid reads?
