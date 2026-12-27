# Choose your chain source

Setting up a first node on signet, end to end, is covered in the
[signet quickstart](QUICKSTART-SIGNET.md); this note is the reference for the
chain source it configures.

BitSov can use your own Bitcoin Core (pruned or full) for both embedded LDK
Lightning and chain height, headers, fees and transaction confirmation. MindLink
does not run a default chain server. Fresh `init --tier full` starts on an owned
tip: loopback Bitcoin Core by default, or an explicitly selected Electrum server.
Embedded LDK uses the same source, with no public Esplora URLs or fallbacks in
the generated config. Light and Cloud keep their Mock backends. Existing config
files retain their frozen URL deserialization defaults; upgrading does not
silently select a different provider. Neutrino remains a later step.

```sh
konsensus init --tier full --non-interactive
konsensus init --tier full --non-interactive --chain bitcoind
konsensus init --tier full --non-interactive --chain electrum \
  --electrum-server-url tcp://127.0.0.1:50001 --electrum-operator own
```

The Core defaults follow `--network` (signet unless told otherwise), so
`[lightning] network` and the Core RPC port and cookie name the same chain:

| `--network` | Core RPC | Cookie, under Core's data directory |
| --- | --- | --- |
| `signet` (default) | `127.0.0.1:38332` | `signet/.cookie` |
| `regtest` | `127.0.0.1:18443` | `regtest/.cookie` |
| `bitcoin` | `127.0.0.1:8332` | `.cookie` |

The data directory is Bitcoin Core's own default for the platform `init` runs
on:

| Platform | Core data directory |
| --- | --- |
| macOS | `$HOME/Library/Application Support/Bitcoin` |
| Linux and other Unix | `$HOME/.bitcoin` |
| Windows | `%APPDATA%\Bitcoin` if that directory already exists (older Core installs), otherwise `%LOCALAPPDATA%\Bitcoin` (Core 28 and later) |

So a fresh signet config on macOS names
`$HOME/Library/Application Support/Bitcoin/signet/.cookie`, and on Linux
`$HOME/.bitcoin/signet/.cookie`. `$HOME` (`%APPDATA%` or `%LOCALAPPDATA%` on Windows) is expanded
when the config is generated; if it is unavailable, replace the literal
placeholder before starting. A Core with a custom
data directory or port needs those two keys edited. Configure Core and grant
the BitSov process read access to the cookie first. `start` checks that Core
serves the configured network and refuses a mismatch
(`chain_network_mismatch`). Mainnet is not supported in this beta:
`--network bitcoin` writes a mainnet Core config, and `start` refuses it unless
`[node] allow_mainnet = true`. Init does not start or install Core.

Electrum requires both `--electrum-server-url` and `--electrum-operator`
(`own` or `third_party`); there is no public server default. Select `own` only
for a server you control. See the ownership and transport limits below.

Public Esplora is an explicit `third_party` opt-in:

```sh
konsensus init --tier full --non-interactive --chain esplora --accept-third-party-tip
```

Without `--accept-third-party-tip`, Full Esplora init refuses to write state. The flag applies only to `--chain esplora`; with any other backend `init` refuses it.
With acceptance, the generated config names the public Esplora pair for the
chosen network (mempool.space and Blockstream on signet; Blockstream and
mempool.space on mainnet; a local Esplora on regtest) in both `[chain]` and
`[lightning]`, records `accept_third_party_tip = true` in `[chain]` (so start
does not warn about an explorer you chose; see
[existing nodes](#existing-nodes-on-a-public-explorer)), and owner status
reports `third_party`. This option
trusts those operators with chain responses and wallet queries; it does not
provide an owned tip. Chain selection does not add timechain phase or change
the money-readiness policy.

## Network check

The chain source must be on the network set in `[lightning] network`. Nothing
reads or syncs chain data from a source until it has answered on that network:
Bitcoin Core through `getblockchaininfo` (`chain`); Electrum and Esplora with
their height-0 header, hashed by the node (Esplora: `/block-height/0`, then
`/block/<hash>/header`). A hash string alone, or a Core reply without `chain`,
is not an answer.

- **Another network:** the node refuses to start and names both networks; it
  tries no other source. Every configured Esplora endpoint is checked, LDK's
  own `esplora_url` and fallback included, before any node file is written. A source
  found on another network later is refused for the rest of the run, and
  Lightning money stays not ready.
- **No answer yet:** the node starts, not ready. The embedded LDK node is not
  built and syncs nothing; it retries, and starts once the source answers on
  the configured network. With an Esplora fallback, LDK starts on the endpoints
  that have answered; without credentials it also uses the other one once that
  has answered. With `credentials_file`, a primary that has not answered
  (for example because its token request failed) is skipped for that start:
  LDK uses the verified fallback, which never receives credentials, and no
  token is requested. Each Esplora endpoint is checked on its own, within ten
  seconds (four per request), so a slow or silent endpoint never discards
  another endpoint's answer.
- **Asked again:** after a lost connection, a timeout or a reply cut short,
  before the next use; at least every 60 seconds otherwise. A cached Esplora
  height is served only while the check of the endpoint that served it holds,
  and never after a refusal; after a refusal neither Esplora nor Electrum
  counts as synced on an earlier height. Electrum opens a new connection per
  query and is asked on each one.
  Every `getblockchaininfo` reply from Core is also compared. The running LDK
  node asks the endpoints its client uses every 60 seconds and is not
  money-ready while none has answered for three minutes.
- **Recovery:** `konsensus recover` checks its chain source the same way.

All signets share one genesis block, and Bitcoin Core reports `signet` for each
of them, so a custom signet passes as `signet`.

Limit: `[chain]` has no network setting of its own. With LND, LNbits or mock
Lightning, which set no network, a real `[chain]` source is not checked; the
node logs a warning at start.

## Esplora fallbacks

`[chain] api_url` remains the primary chain/pricing source. Set
`api_url_fallback` to an optional second Esplora URL; the existing
`esplora_url_fallback` spelling is also accepted. With no explicit chain
fallback, the node appends the configured `[lightning]` LDK `esplora_url` and
`esplora_url_fallback`, removing duplicate endpoints. Old configurations retain
their primary and deserialization defaults; no new provider or key is added.

Chain reads and LDK share each endpoint's HTTP 429 cooldown, including the
bounded Retry-After policy. Height lookups try the fallback on errors, unusable
heights or a stalled primary. External Esplora sources remain `third_party` in
owner status. If no nonzero height is available, pricing returns `not_ready`
and the node does not publish a height-zero price table. A sender keeps a
cached peer offer only while its block and time validity still hold.

### While the node runs

With `esplora_url_fallback` set in `[lightning]`, the embedded LDK node uses both
sources for as long as it runs, not only at start:

- **Switch:** when the source in use answers 429, 401, 403 or 5xx, takes no
  connection, times out or sends data LDK cannot use, the same sync starts over
  on the other source. A 429 holds back requests to that source for as long as
  before (`Retry-After`, 10 to 300 seconds). After any failure a source is tried
  last for 10 seconds, doubling to 300 while it keeps failing. After its pause
  the primary is used again. A pause never leaves the node without a source to
  ask: if both have failed, they are still asked, so a computer that was offline
  is ready soon after its network returns.
- **One source per sync:** a wallet sync never mixes answers from two sources.
- **Right network, each time:** before a source serves a sync when the other one
  completed the last, it shows its network again, within five seconds. Attempts
  that failed in between do not count. One without an
  answer is not used that time. One on another network is not used again until
  the node restarts.
- **No step back:** before a source serves a sync that the other one served
  last, it must know the last synced block, or have a longer chain without it. A
  source that is a block behind waits until it has caught up. The node's
  readiness never rests on older chain data than before.
- **Payments just sent:** a transaction that the first sync on another source
  does not find is kept; a second sync there decides. A transaction counts as
  absent only when both configured sources say so. While one of them is down, not
  yet verified or on another network, nothing counts as absent: reserved coins
  stay reserved and a closed channel's balance is not dropped.
- **Broadcasts:** a transaction one source does not accept goes to the other at
  once. An answer that it is already known counts as accepted.
- **Both limited:** the node reports not ready and asks each source once per
  cooldown.

Only the two configured URLs are used, each only after it has shown the
configured network. One that did not answer at start is not used until the
60-second check sees it answer. That check now asks both. A source it finds on
another network still stops the node's money for the rest of the run, and is read
no more; the wallet goes on following the other source. With no source left, the
wallet reads nothing. The log
line about a switch names the source by its role; the existing 429 line names
its host.

This needs two different URLs without a login, query or fragment in them. With
one that has, LDK keeps the source it chose at start until a restart.

## Low-traffic Esplora profile

For `[lightning] backend = "ldk"`, three optional settings control background
Esplora polling. Each accepts an integer from **10 through 3600 seconds**.
Omitted settings retain LDK's defaults independently: on-chain wallet **80 s**,
Lightning wallet **30 s**, and fee-rate cache **600 s**. Unknown keys are rejected.
The intervals apply to plain and authenticated Esplora, including fallbacks;
they do not change Bitcoin Core, Electrum, or the separate `[chain]` polling.
Restart the node after editing its configuration.

To reduce requests to a quota-limited Esplora API, add these settings to your
existing `[lightning]` table (keep your network, URLs and credentials settings):

```toml
[lightning]
backend = "ldk"
onchain_wallet_sync_interval_secs = 600
lightning_wallet_sync_interval_secs = 60
fee_rate_cache_update_interval_secs = 1800
```

The on-chain wallet queries the chain tip and each revealed address on every
sync, so a longer interval substantially reduces traffic as addresses accumulate.
This profile is not a total request cap: startup, explicit wallet operations,
Lightning chain monitoring and the separate chain provider also make requests.

**Trade-off:** on-chain receives can show up to approximately **10 minutes later**
under normal connectivity. Lightning payments over existing channels are
unaffected; these settings control chain polling, not Lightning payment handling.
Channel confirmations and other on-chain events can take longer to be noticed,
and fee estimates refresh less often. Readiness still requires both wallets to
sync after startup and expires after two configured sync periods without a
successful update, so normal gaps between scheduled polls do not disable payments.

## Own Bitcoin Core

Run Bitcoin Core with RPC enabled (`server=1`). A pruned node can use
`prune=550` (MiB minimum); choose a larger retention window for time spent
offline. Keep RPC bound to loopback or a private, authenticated tunnel: the RPC
transport is HTTP. Do not expose it to the Internet. No `txindex` is required.

Replace the node's `[chain]` stanza (absolute paths recommended):

In the examples below, replace `<home>` with the absolute home directory of the
account running BitSov. They use Core's Linux data directory, `<home>/.bitcoin`;
on macOS it is `<home>/Library/Application Support/Bitcoin`, on Windows
`%LOCALAPPDATA%\Bitcoin` (or `%APPDATA%\Bitcoin` for an older install).

```toml
[chain]
backend = "bitcoind"
rpc_host = "127.0.0.1"
rpc_port = 8332
cookie_file = "<home>/.bitcoin/.cookie"
```

This also selects Core for `[lightning] backend = "ldk"`; its Esplora URLs and
fallback are ignored. Keep the Lightning `network` aligned with Core. The RPC
host is a bare hostname or IP, not a URL. Core's usual RPC ports are 8332
(mainnet), 18332 (testnet), 38332 (signet) and 18443 (regtest). Network-specific
cookies live in Core's corresponding data subdirectory.

Cookie authentication is preferred. Grant the BitSov process read access to
Core's cookie without making it world-readable. Alternatively, omit
`cookie_file` and set:

```toml
rpc_user = "bitsov"
rpc_password_file = "<home>/secrets/bitcoin-rpc-password"
```

The password file contains only the password, optionally followed by a newline.
Use restrictive file permissions (for example 0600); configure the matching
credentials in Core, preferably using Core's `rpcauth` facility. Inline
`rpc_password`, cookie values and credential-bearing URLs are rejected. Never
put passwords in command arguments. Specifying both authentication modes is an
error. The chain provider rereads credentials per request. Core writes a new
cookie each time it starts; when Core answers HTTP 401, both the chain provider
and the embedded Lightning wallet reread the cookie (or password) file and retry
that request once, so a clean Core restart needs no BitSov restart. A rotated
cookie means Core restarted, possibly on another network: before the retry,
both ask Core's `getblockchaininfo` and refuse the request if Core is now on
another network than `[lightning] network`; the Lightning wallet keeps refusing
until Core reports the right network again. Only an HTTP 401 counts as a
credential rejection: an empty answer with another status (for example 503
from a proxy) is a connection failure, not `auth_failed`. If Core
still rejects the credentials, owner status shows
`chain_sync.last_error_kind: "auth_failed"` and the log has one
`chain_auth_failed source=bitcoind` line: check that `cookie_file` points at the
running Core's cookie and that BitSov can read it, then restart BitSov if needed.

Both Core modes fully validate blocks. Headers survive pruning. LDK needs the
blocks since its last sync: retain enough history for outages and wallet recovery;
a node missing required pruned blocks needs that history restored before it can
sync. Pruning is not archival recovery. Core may have no fee estimate on a fresh
node or regtest; the provider reports that explicitly rather than inventing one.

Txid-only confirmation lookup first uses Core's mempool/transaction index. Without
`txindex`, it searches the last 288 retained blocks, so recent confirmations work
on pruned nodes too. A transaction outside that window or already pruned returns
**unavailable**, not “unconfirmed.” Archival arbitrary-txid lookup requires a full
node with `txindex=1`. There is no fallback to a public explorer.

## Electrum server

Owners running electrs or Fulcrum (for example on Umbrel or Start9) can select
that server for both chain queries and embedded LDK:

```toml
[chain]
backend = "electrum"
server_url = "tcp://192.168.1.20:50001"
operator = "own"
```

Use the Electrum port exposed by your server, not its Esplora HTTP port.
`server_url` is required; there is no default server or discovery. Only
`ssl://host:port` and `tcp://host:port` with an explicit nonzero port are accepted.
Credentials, paths, queries and fragments are rejected. Missing or invalid URLs
fail startup. An unreachable server fails startup or leaves sync stalled;
**there is no switch to Esplora**, including for post-broadcast verification.
The Lightning Esplora primary/fallback settings are ignored for this backend.
Keep Lightning's `network` aligned with the Electrum server's Bitcoin network.

Plain `tcp://` is permitted only for `localhost`, loopback IPs, RFC1918 private
IPv4 addresses, IPv6 unique-local addresses (including private/loopback IPv4
mapped into IPv6). LAN hostnames such as `umbrel.local` require
`ssl://`; use a private IP literal for plaintext LAN access. Public addresses and
other hostnames require `ssl://`, which verifies the server certificate and
hostname. A self-signed certificate is not automatically trusted. Plain LAN TCP
is not encrypted and can be observed or altered on that network. Tor/`.onion`
Electrum servers are unsupported until a proxy setting exists; `.onion` hosts
are rejected at configuration validation for both `ssl://` and `tcp://`.
For TLS to an IPv6 server, use a DNS hostname: the pinned Electrum client's TLS
parser does not support IPv6 literals, so `ssl://[IPv6]:port` is rejected at
startup. Private and loopback IPv6 literals remain supported with `tcp://`.

`operator` accepts `own` or `third_party`; omission defaults to `third_party`,
even for a loopback or private address. With `operator = "own"`, owner status is:

```json
{"chain_view":{"backend":"electrum","trust_level":"own_node","host":"192.168.1.20"}}
```

For Electrum, `own_node` means **you declared that you run this server**.
`third_party` means no such declaration was made (or you explicitly chose it).
Neither label proves ownership, full block validation, correct responses, the
server's network, connectivity, or synchronization. Electrum remains
server-trusting in both cases. It sees queried script hashes and transactions,
which let it link the addresses and outputs the wallets watch; TLS protects
transport, not this disclosure to the operator. Using your own server removes
that disclosure to a third-party chain server only if you actually control it.

Height, headers, fees and transaction lookups use this same Electrum endpoint.
Confirmation lookup fetches the transaction and its output script histories
(the standard protocol supported by electrs and Fulcrum); it does not require
the optional verbose-transaction extension. Missing history or unavailable
transactions return an error rather than an assertion that they are unconfirmed.
An available server tip is not proof that it is current. No keys are sent to the
server, and chain selection does not change custody.

## Existing nodes on a public explorer

A node can still read a public explorer it never chose explicitly: configs
generated by earlier Full `init`, configs that followed the earlier Esplora
signet recipe, and configs that omit the Esplora URLs (their frozen defaults
resolve to mempool.space). Upgrading never changes these configs, and the node
never writes to them for this.

The node treats a source as such an **explorer default** when the `[chain]`
Esplora source, or embedded LDK's Esplora source while `[chain]` is not
Bitcoin Core or Electrum, is on `mempool.space` or `blockstream.info` (any
network path), and `[chain]` does not set `accept_third_party_tip = true`.
A primary with a `credentials_file` is a paid source you chose and is not
counted. Your own Esplora on another host is not counted either.

### What the warning means

At start such a node logs one warning. It names the explorer hosts (never a
full URL) and the ways out below, then the node starts exactly as before: same
source, same readiness rules. The explorer tells your node which block is the
latest, and your node takes its word for it. A tip that is fresh and on the
right network is still someone else's view of the chain: it is not validated by
a Bitcoin node you run, and the explorer sees which wallet outputs you ask about.

Owner status labels the node:

```json
{"chain_view":{"backend":"esplora","trust_level":"third_party","host":"mempool.space","explorer_default":true}}
```

`explorer_default` is present only when true; status for every other node is
unchanged. When only embedded LDK reads the explorer (`[chain]` is `mock`), the
flag also sets `trust_level` to `third_party`.

To see the current source without changing anything:

```sh
konsensus chain-tip --config /path/to/konsensus.toml
```

This command only reads the config and prints. It has no option that writes.

### Move to your own Bitcoin Core

Stop the node and edit the config by hand. Keep a copy of the old file first.

1. Replace the whole `[chain]` table with your Core, as in
   [own Bitcoin Core](#own-bitcoin-core). With the cookie:

   ```toml
   [chain]
   backend = "bitcoind"
   rpc_host = "127.0.0.1"
   rpc_port = 38332
   cookie_file = "<home>/.bitcoin/signet/.cookie"
   ```

   Or with a user and a password file instead of `cookie_file`:

   ```toml
   rpc_user = "bitsov"
   rpc_password_file = "<home>/secrets/bitcoin-rpc-password"
   ```

   Use Core's RPC port and data subdirectory for your `[lightning] network`
   (signet is shown). A pruned Core works.
2. In `[lightning]`, remove `credentials_file` if it is there: it belongs to the
   Esplora you are leaving, and embedded LDK still reads it at start. LDK
   follows `[chain]` for Core, so `esplora_url` and `esplora_url_fallback` are
   ignored; you can set `esplora_url = ""` and remove the fallback, as a fresh
   owned-tip config has them.
3. Start the node. It checks that Core is on the `[lightning] network` and
   refuses to start if not. The warning is gone and owner status reports
   `own_node`. Embedded LDK syncs from Core and `money_ready` follows the usual
   wallet sync rules.

### Move to your own Electrum server

Stop the node, keep a copy of the config, and replace `[chain]` as in
[Electrum server](#electrum-server):

```toml
[chain]
backend = "electrum"
server_url = "tcp://10.0.0.20:50001"
operator = "own"
```

Then follow steps 2 and 3 above. An Electrum server is an owned tip only if it is
itself backed by a Bitcoin Core you control (for example electrs or Fulcrum on
your own node). BitSov does not check this: `operator = "own"` is your
declaration. Beyond the age limits in [tip readiness](#tip-readiness), the node
does not check whether the server's tip is current.

### Keep the explorer

Stop the node and add one line to the existing `[chain]` table:

```toml
[chain]
backend = "esplora"
# ...your existing keys stay as they are...
accept_third_party_tip = true
```

The node keeps the same explorer, still reports `third_party`, and no longer
warns. Accepting changes nothing about what the explorer can see or what your
node trusts: it records that you chose this. Delete the line to get the warning
back. The key needs `[chain] backend = "esplora"`: when `[chain]` is `mock` and
only embedded LDK reads the explorer, there is nowhere to record it, so moving
to a tip you own is the way to clear the warning. Releases before this key
reject configs that contain it: remove the line before running an older binary.

## Tip readiness

Prices, signed cards, admission quotes, peer price tables and paid sends are
checked against the chain tip. With Bitcoin Core, Electrum or Esplora, the node
reads the tip as the source's best block header (height and timestamp of the
same block), and treats it as not ready when:

- the read fails or times out;
- the best block is height 0;
- the best block is older than the limit for `[lightning] network`:

| Network | Oldest best block |
|---|---|
| `bitcoin` | 3 hours |
| `testnet`, `signet`, or no network named (LND, LNbits) | 24 hours |
| `regtest` | no limit |

A not-ready tip refuses rather than going on with height 0: paid sends, call
quotes, admission quotes and card publishing answer `503` with
`"code":"not_ready","reason":"chain_unavailable"` before anything is paid or
signed (a call quote also before its price query is sent); a stranger's
admission request gets the fixed `konsensus:not_ready:chain_unavailable`
refusal; no price answer, price table or web manifest is sent; peer price
tables are listed as `stale`. Positive send prices are checked against a real
tip. An established free conversation can still send when the chain source is
unavailable or the wallet is not money-ready; its zero-amount proof makes no
wallet payment and needs no tip. A published front door
card whose page price changed is re-signed
only against a usable tip (with that tip's epoch); an unchanged card is still
served without one. Chain-aware pricing refuses a positive price when a synced source's
tip cannot be read (also `not_ready`/`chain_unavailable` on these routes); its
existing static fallback when the source is not synced or has no fee estimate is
unchanged. Admission reuses a tip height for up to a minute, but not past the
tip's age limit.

Every payment of a peer's price (messages, rooms, porch pages, files,
calendar, call minutes, admission) needs a usable tip observation. A send
shares its observation between quoting and payment where possible, for at
most 30 seconds; a longer wait for an invoice or admission refreshes it before
dispatch. Without a usable observation, nothing is paid.

A live channel open (`POST /api/v1/payments/open-channel` without `dry_run`)
and an on-chain send (`POST /api/v1/payments/send-onchain`) also need a usable
tip. Without one they answer `503` `"code":"not_ready","reason":"chain_unavailable"`
before an operation is recorded, before any wallet input is reserved and
before anything is signed or broadcast; a retry with the same `operation_id`
or `request_id` may dispatch once the tip is usable again. A channel-open
preview (`dry_run`) does not need the tip, and a recorded operation still
answers from its record. The tip read can be up to 30 seconds old, so this
narrows, but does not close, the window in which an outage that starts just
before the request lets it through.

Direct invoice and keysend payments are outside this peer-price check, both
with the owner's credential and with a paired spend grant. Paired payments
still enforce the grant's payee, amount and routing-fee limits. Liquidity and
sponsor gifts are also outside this check, as are the dormant daily hosting
keysend and opt-in invite auto-channel opens. These payment classes are not
priced against this tip.

A wrapped source that has refused itself for good (another network) serves
no kept tip either.

Where the timestamp comes from: Bitcoin Core's `getblockheader` `time` for the
block at `getblockcount`; Electrum's raw 80-byte header for that height, read
and hashed by the node; Esplora's `/block/{hash}` `timestamp` for the hash at the
tip height, as the server reports it. A usable header is reused for at most 30
seconds and is judged by its own timestamp; a refused one is not kept. Block timestamps may lag real time
by up to about an hour, so the mainnet limit leaves about two hours without a
block. The mock chain (Light and Cloud tiers) is synthetic and has no limit.
The source's own sync check is unchanged. Which network the source is on is
checked separately.

## Privacy and status

Authenticated `GET /api/v1/status` includes:

```json
{"chain_view":{"backend":"bitcoind","trust_level":"own_node","host":"127.0.0.1"}}
```

`own_node` means you configured Bitcoin Core and is an assumption that you control
it. `explorer_default: true` appears only for a public explorer the node never
explicitly accepted (see [existing nodes](#existing-nodes-on-a-public-explorer)).
BitSov does not prove that Core validates blocks, that you own it, or that it
is connected or synchronized. If you point RPC at someone else's Core, you trust
that operator. The separate height/readiness fields report availability.

**Status compatibility:** `chain_view.trust_level` was renamed from `trustless`
to `own_node`. App clients matching this value must update; `third_party` is
unchanged.

LDK wallet sync failures for Esplora, Bitcoin Core and Electrum appear in owner
status, including during initial sync:

```json
{"chain_sync":{"state":"stalled","since":1790899200,"last_error_kind":"sync_failed"},"money_ready":false}
```

`since` is Unix seconds at the first failed attempt for the currently failing
wallet in this process. Retries preserve it, and a successful sync clears that
wallet's failure. A failure of either wallet keeps the diagnostic stalled. This
diagnostic does not gate money operations: `money_ready` retains its running,
post-startup wallet sync and timestamp freshness checks. `sync_failed` is a fixed,
non-secret kind: it does not diagnose pruning versus an unreachable RPC or Electrum server. No remote error text, credentials or paths
are returned. Restore required block history or chain-server access and let LDK retry.
With Bitcoin Core, `auth_failed` means Core rejected the RPC credentials even after
a reread of the configured cookie or password file; fix that file or its
permissions, or restart BitSov.
`chain_sync: null` means no observed wallet sync failure (or a backend without
this diagnostic), **not** proof of synchronization. Use `money_ready` for money
readiness. Diagnostics reset on restart; existing freshness checks still apply.

Esplora remains supported and reports `backend: "esplora"`,
`trust_level: "third_party"`, and the selected provider's hostname. A public
Esplora can link queried wallet outputs and private channel funding to your IP.
Your own Core removes that explorer query disclosure; it does not hide Bitcoin
P2P traffic or make Lightning anonymous. Chain host details appear only in
owner status, not public health. Chain selection changes no identities, contacts,
payment admission rules or custody arrangement.

## Optional authenticated Esplora (OAuth client credentials)

A paid or private Esplora API can be selected explicitly. It remains a
`third_party` chain source: paying for access does not provide local validation.
Status shows the active chain source's hostname only. No paid provider or
credentials are enabled by default, and configurations without `credentials_file`
keep their existing behavior.

Example for Blockstream Explorer API:

```toml
[chain]
backend = "esplora"
api_url = "https://enterprise.blockstream.info/api"
credentials_file = "<home>/secrets/chain-api.toml"
# Optional: use an Esplora endpoint you have chosen as the fallback.
api_url_fallback = "https://your-fallback.example/api"

[lightning]
backend = "ldk"
network = "bitcoin"
esplora_url = "https://enterprise.blockstream.info/api"
credentials_file = "<home>/secrets/chain-api.toml"
esplora_url_fallback = "https://your-fallback.example/api"
```

The credentials file is separate TOML (these are placeholders, not real keys):

```toml
token_url = "https://login.blockstream.com/realms/blockstream-public/protocol/openid-connect/token"
client_id = "YOUR_CLIENT_ID"
client_secret = "YOUR_CLIENT_SECRET"
```

Create it privately, owned by the account running BitSov, with **exactly mode
0600** (`chmod 600 "<home>/secrets/chain-api.toml"`). Startup refuses insecure
permissions, another owner's file, symlinks, directories, or malformed contents.
Use HTTPS URLs without userinfo, query parameters or fragments. Redirects are
not followed. Keep secrets out of the node config, URLs and command arguments.
Each stanza's credentials apply only to that stanza's primary endpoint; fallback
requests never receive those credentials. Restart after replacing the file.

The token request POSTs `client_id`, `client_secret`,
`grant_type=client_credentials`, and `scope=openid` as form fields. Tokens remain
in memory. A request refreshes the token when it enters its refresh window
(30 seconds before expiry for a 300-second token); an idle node fetches a fresh
token on its next request. A 401 forces one refresh and one retry. Concurrent
requests share the cache within each client and coalesce refreshes. The vendored
LDK transport applies live headers to wallet sync, fees, funding checks and
broadcasts, including client clones; it does not require a restart every five
minutes. Token POSTs have a four-second timeout; API requests retain the caller's
budget (ten seconds for LDK and the configured timeout for the chain provider,
with the existing shorter height/readiness deadline, and the configured timeout
for a recovery broadcast); a request without its own budget gets 30 seconds. Authentication errors and HTTP error bodies are
redacted. If all endpoints fail, LDK retains the primary's
HTTP status when available; rate-limit failures keep their existing 429 policy.

Chain requests use the existing ordered fallback list when token acquisition,
refresh, or API requests fail, and report the endpoint that actually supplied
the data. Authenticated LDK sources use the configured LDK fallback both during
startup and after startup (including a failed token refresh). The live transport
logs source changes with `third_party` and the host only, and retains each
endpoint's shared rate limiter. If every source fails, wallet synchronization
reports failure and readiness expires under the existing health policy. Neither
client sends an expired token after a refresh failure. Failed token fetches share
a randomized one-to-three-second cooldown within the client. Requests arriving
during that cooldown go directly to the fallback list without another token POST
or a cooldown sleep; successful token acquisition clears the cooldown.

The loopback mock-server test is intentionally ignored in the socket-restricted
build environment. Run it on a host allowing sockets:

```sh
cargo test -p konsensus-chain bearer_mock_server -- --ignored
```
