# BitSov stateless quote extension

Source: crates.io ldk-node 0.7.0, upstream https://github.com/lightningdevkit/ldk-node/tree/v0.7.0. Crates.io archive SHA-256: `d830ef2d6b00f089fb6e3ac845370ebf0f35f9d11ce81b3a097c1580d2dce358` (the pre-patch root lockfile checksum). Original licenses retained. Only production sources are vendored; standalone upstream integration test/bench targets and their unused dev dependencies are removed from the packaged Cargo manifest.

Local delta: expose Bolt11Payment::receive_stateless, delegating to ChannelManager::create_bolt11_invoice with payment_hash=None (which calls create_inbound_payment), without the payment-store insert or invoice log in receive_inner. On PaymentClaimed, insert an unknown stateless BOLT11 receipt as Succeeded before publishing PaymentReceived. Existing invoice APIs retain their behavior. No payment record is inserted on quote issuance or PaymentClaimable. LDK channel safety/HTLC persistence is unchanged.

Tests: konsensus-lightning/tests/stateless_quotes.rs checks an unstarted disposable regtest instance, including complete before/after disk snapshots. The shared mock and real loopback Noise regressions check no unpaid rows and settlement-only records.

Additional receive safety: reject fee skimming for unknown stateless BOLT11 payments, and retain Succeeded receipts on duplicate rejection. The upstream duplicate rejection changed Succeeded to Failed, which could reopen the single-use guard.

Production event regression (unstarted, fixed-seed regtest object with synthetic settlement events, no funds/network):

    cargo test --manifest-path vendor/ldk-node/Cargo.toml --locked --lib bitsov_stateless_tests

The vendor unit-test lock is separate; workspace dependencies remain pinned by the root Cargo.lock. The vendor manifest adds tempfile for these disposable storage tests. No upstream integration tests or real node daemons run.

## Fixed LSPS2 funding minimum

Before claiming a stored fixed-amount `Bolt11Jit` payment, `PaymentClaimable`
validates the aggregate net against the persisted gross minus the negotiated
maximum opening fee. An amount below that minimum, an excessive skim, or invalid
fixed-amount terms fails the whole payment backwards before the preimage is
released. Rejection preserves the original gross/fee terms for retries and
restart. Variable-amount JIT invoices retain their existing fee-only policy;
BitSov's pilot does not issue them.

The check runs after LDK has assembled MPP parts and before either automatic
claim or manual-claim notification. It never rejects an individual shard merely
because it is below the whole-payment minimum. Existing `Succeeded` duplicate
protection remains before this check because settled records contain net, not
the original gross.

    cargo test --manifest-path vendor/ldk-node/Cargo.toml --locked --lib bitsov_jit_tests

The regression invokes the production handler and uses LDK's existing in-memory
test channel managers to deliver multipart HTLCs. No node is started, no socket
is bound, and no real wallet or funds are used.

## Observed wallet sync health

`chain/sync_health.rs` records process-local success/failure observations in two
wallet slots. The first failure time survives retries; success clears only the
corresponding slot, and the oldest outstanding failure is exposed as
`NodeStatus.chain_sync_failure`. Bitcoind's combined listener synchronization and
polling use one slot; Esplora/Electrum record onchain and Lightning wallet results
separately. Remote error strings, credentials, URLs and paths are not retained.

The existing sync results are recorded and returned unchanged. Channel manager,
chain monitor, sweeper, broadcast and persistence behavior is unchanged. The
BitSov adapter exposes this only as the owner `/status` `chain_sync` diagnostic;
it does not change `money_ready`, payment dispatch or wallet freshness semantics.

    cargo test --offline --manifest-path vendor/ldk-node/Cargo.toml --locked --lib sync_health

The unit regression checks retry timestamps, independent wallet failures and
clearing on success. Workspace regressions cover owner-only status, unchanged
readiness/dispatch after failure, and failed Core synchronization with an isolated
process network guard permitting only the disposable RPC fixture.

## Serialized on-chain operations / local spend reservations (#189)

Baseline remains the crates.io **ldk-node 0.7.0** archive identified above
(SHA-256 `d830ef2d6b00f089fb6e3ac845370ebf0f35f9d11ce81b3a097c1580d2dce358`).
Every vendor delta in this branch is covered below:

- `wallet/local_spends.rs` (new): durable input ownership under the
  `bitsov_local_spends` KV namespace, keyed by txid. Version 2 adds creation and
  last-sighting Unix times; legacy rows migrate once. Malformed/unreadable rows
  are skipped, counted, and warned about by `Wallet::new`, with diagnostics
  exposed to the owner API. Confirmation/conflict removes reservations only
  after `ANTI_REORG_DELAY` confirmations, matching payment finality. Earlier
  confirmations release change but preserve durable input ownership through a
  shallow reorg, restart, and mempool eviction. Wallet-known confirmations
  (including conflicting spends) block owner/absence release below finality,
  even if the source reports not-found (such as Core without txindex). Successful
  chain-source absence after 24 hours since creation/last sighting or explicit owner abandonment
  after definitive source absence releases stranded inputs. Lookup errors do
  not count as absence. The adapter reconciles on startup and every minute, with
  a total 10-second pass budget and a rotating cursor to prevent starvation.
- `wallet/mod.rs`: shared operation gate, input/change exclusions in every
  ordinary transaction builder, reservation registration before a signed tx is
  handed to LDK or its broadcaster, BDK persistence, source visibility and
  confirmation reconciliation, abandonment and owner diagnostics. `Wallet::new`
  now returns `Result<Self, Error>` because loading/migrating the ledger can
  encounter a storage failure. Pre-broadcast persistence failures run the same
  abandonment helper, including KV cleanup when BDK persistence fails. This
  covers the funding-construction error branch before `event.rs` closes it.
  The upstream debug assertion that confirmed funds are always available for
  anchor spends was removed: reservations can legitimately exhaust those funds;
  selection returns insufficient funds instead of panicking.
- `error.rs`: adds a clear retained-reservation error when owner release would
  override the wallet's confirmation evidence below finality.
- `wallet/bump.rs` (new): local coin-selection wrapper reconstructs persisted
  bump claim ownership and delegates fee/weight selection to LDK's unchanged
  selector. Last-resort conflicts may involve other bumps, never ordinary
  payment/funding reservations. `types.rs` swaps the
  `BumpTransactionEventHandler` coin-selection source to this wrapper.
- `wallet/persist.rs`: makes the existing KV-store handle available to the
  sibling wallet modules; no storage backend is added.
- `builder.rs`: handles the fallible `Wallet::new` signature and constructs the
  local bump wrapper.
- `event.rs`: definitive funding rejection and `DiscardFunding` abandon the
  prepared spend; bump workers wait on the shared gate in runtime-tracked tasks
  so the funding event processor cannot deadlock. Funding construction errors
  already abandon before returning to this handler.
- `lib.rs`: exposes the shared operation gate, source-verification update,
  reservation metadata/unreadable-row diagnostics, source reconciliation, and
  specific abandonment. The embedding adapter authenticates owner releases
  and holds the gate across lookup and release; pairing tokens cannot release
  reservations. Owner release requires the same definitive source not-found as
  reconciliation. Visibility, lookup errors, missing source, and a 10-second
  lookup timeout refuse release with a clear error; there is no force flag.
- `wallet/money_tests.rs` (new) and its module registration: disposable,
  unstarted-node regressions for real BDK selection/signing/persistence,
  concurrency, restart, source absence, owner release, corrupt rows,
  persist-failure cleanup, shallow reorgs, and finality on both sync paths.
  `tests/bitsov_jit.rs` changes its wallet wrapper import to keep the existing JIT event regressions exercising production code.

Offline commands (deny networking at the OS level; exclude known socket fixtures
from the Lightning library suite):

    cargo test --offline --manifest-path vendor/ldk-node/Cargo.toml --locked --lib bitsov_money_tests
    cargo test --offline --manifest-path vendor/ldk-node/Cargo.toml --locked --lib bitsov_
    cargo test --offline --locked -p konsensus-lightning --lib
    cargo test --offline --locked -p konsensus-api --lib
    cargo test --offline --locked -p konsensus-api --test local_spend_tests
    cargo clippy --offline --locked -p konsensus-lightning -p konsensus-api --all-targets -- -D warnings

No recipient amount, fee calculation, admission policy, or settlement rule is
changed. Explicit abandonment and bounded absence cannot revoke an already
signed transaction: it may propagate later, and the release API says so.

## Closed-channel funding evidence

`Node::channel_funding_outpoint` exposes a monitor's funding outpoint even after
force-close. It is a local read, not proof of broadcast or confirmation. The
BitSov provider verifies removed-channel funding against the configured chain
source before counting the claim in either closing funds or its legacy total;
monitor persistence and recovery remain unchanged.

`LightningBalance::from_ldk_balance` selects the same on-close balance candidate
as LDK's `claimable_amount_satoshis`: the latest candidate when confirmed index
is zero, otherwise the confirmed candidate. Amount and transaction fee remain
paired. This keeps subtraction from the aggregate exact with pending splices.
The candidate remains an estimate, not proof of replacement funding confirmation.

    cargo test --offline --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_funding_tests

## Chain-sync retry resilience (2026-10-03)

Investigation of test #5 (review run 2 item 13, and the repeat around 04:14 on
3 October), against ldk-node 0.7.0, esplora-client 0.12.3 and
lightning-transaction-sync 0.2.1:

- Ordinary Esplora errors and the existing inner wallet timeouts already return
  through the sync-status cleanup and retry on later background ticks. The HTTP
  client already has a 10-second per-request deadline; this patch retains it.
- A cancelled outer Esplora sync leaves `WalletSyncStatus::InProgress` behind.
  Subsequent subscribers wait without a deadline, blocking the shared sequential
  wallet/fee loop. An offline regression reproduces the stranded waiter before
  the fix. A drop guard now notifies subscribers and releases ownership; both
  owner work and subscriber waits have the existing wallet deadline (onchain
  20 seconds, Lightning 10 seconds). Subscriber timeout does not steal ownership
  from a still-running sync. Losing the last subscriber during notification is
  normal, not an assertion failure.
- **The production trigger remains unconfirmed.** Normal request errors/timeouts
  do not cancel the outer owner. No incident `ldk_node.log`, task dump or live
  transport evidence was available under the no-network constraint. This is a
  demonstrated cancellation fix and resilience hardening, not proof that beta's
  hours-long incident is resolved. Restart also clears process-local sync health.
- LDK's detailed diagnostics use its default filesystem logger. Background
  failures additionally use the application's `log` facade. The node explicitly
  enables `tracing-subscriber`'s `tracing-log` feature; `logging::init()` calls
  `SubscriberInitExt::init()` once at startup, which installs `LogTracer` and sets
  the facade's maximum level. A `ldk_node::chain_sync=warn` output directive
  admits WARN/ERROR and suppresses INFO/DEBUG/TRACE for that target; other LDK
  targets retain their existing default/environment levels. The subprocess test
  exercises this same startup subscriber and captures the failure payload on
  stdout, including with `RUST_LOG=off`. Journald receives it when the service
  captures stdout; no live journal or beta incident was inspected.
  The earlier build already enabled the bridge through subscriber default
  features, so the claim that a missing bridge caused beta's absent journal
  line is not supported. The new explicit feature and test make the dependency
  and filtering contract visible. The line contains only fixed operation and
  error categories plus a numeric delay:
  `chain_sync_failed operation=onchain|lightning|fees kind=sync_failed|timeout retry_in_secs=N`.
  No remote error text, URLs, credentials, transaction IDs or wallet data enters
  this message. Existing detailed file logging is unchanged.

Esplora/Electrum background wallet and fee workers now wait independently and
retry after 10, 20, 40, 80, 160, then at most 300 seconds, indefinitely. Every
failed background attempt emits one fixed error line, bounded to one per worker
per 10 seconds. Success restores the configured interval, measured from completion;
missed ticks never cause a catch-up burst. Fees retain their delayed first tick.
Shutdown interrupts retry sleep and lets an active attempt finish under its source
limits. These workers isolate asynchronous waits, not blocking persistence, mutex
operations or arbitrary panics. Bitcoin Core polling is unchanged.

Electrum intentionally retains its existing owner cleanup on normal return.
Its wallet calls use `spawn_blocking`, and the Lightning worker holds confirmables
and can still apply chain updates after its join handle is dropped. Copying the
Esplora cancellation guard would release ownership while that worker can still
run, allowing a second caller to overlap it. A safe Electrum cancellation fix
needs worker lifetime/draining ownership, not just a drop guard around the async
wait. Existing Electrum timeouts can also detach blocking work; this patch does
not claim to solve that. Shutdown abort during an attempt can still strand its
async sync status, so restarting the process remains necessary in that case.

`money_ready`, sync-health slots, successful-sync timestamp updates, settlement,
channel safety and custody semantics are unchanged. Failure never fabricates a
successful sync or resets another wallet's failure. The Esplora HTTP builder is
extracted to permit injection of a never-resolving DNS implementation in the
request-timeout test. Names are explicitly ASCII-lowercased; invalid names or
values now return `BuildError::InvalidEsploraHeaders` through `Builder::build()`.
HTTP client construction failures return `BuildError::EsploraClientSetupFailed`.
Neither error includes header contents. Mixed-case names (including
`Authorization`) were already accepted by the locked `http` crate's normalizing
`HeaderName::from_bytes`; the actual regression was panicking on invalid input.
Tests cover mixed-case standard/custom names and invalid names/values. Valid
custom headers, the 10-second request deadline and default retry behavior are
preserved.

Offline verification for the fix round (2026-10-03): all Cargo commands used
`--offline --locked` and ran inside macOS `sandbox-exec` with
`(version 1)(allow default)(deny network*)`, including subprocess tests. No
network connections, including `127.0.0.1:3141`, were permitted.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib
    cargo test --offline --locked -p konsensus-lightning --lib
    cargo test --offline --locked -p konsensus-node --lib
    cargo test --offline --locked -p konsensus-node --bin konsensus
    cargo clippy --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib --tests
    cargo clippy --offline --locked -p konsensus-node -p konsensus-lightning --all-targets -- -D warnings

The full vendor library suite passes: **41 tests**. It includes settlement,
cancellation, source-error recovery, timeout, log, bounded-backoff,
worker-isolation, shutdown and header-construction regressions. Virtual time
drives retry tests; the HTTP timeout test never resolves an address.

The unrestricted test selections above were also attempted under network denial.
They are **not all green**: 77 Lightning tests (46 LNbits and 31 LND), 5 node
library STUN tests, and 79 node binary tests (message/peer/session/remote-access
and STUN) fail with socket permission errors. Every failure was inspected for
`PermissionDenied` / `Operation not permitted`; networking was not enabled.
Re-running with only those exact failing test names excluded via `--skip` passes
**148 Lightning**, **65 node library**, and **579 node binary** tests (one
pre-existing ignored binary test). No source tests were removed, ignored or
weakened. The binary passes include the subprocess log-capture regression for
default filters, global OFF, unrelated LDK DEBUG, and exact chain-sync OFF/TRACE
overrides. Before the fix, that regression caught unwanted chain-sync INFO, and
the invalid-header regressions reproduced both panics.

Node and Lightning Clippy pass with warnings denied. Vendor Clippy completes
with **281 pre-existing warnings**, unchanged from the prior retry commit; its
strict `-D warnings` run is not clean. These offline results do not verify a live
journal, network behavior or resolution of the production incident.

Doctrine: 1, 2, 5 and 6 hold: settlement/admission and custody remain unchanged;
Bitcoin remains chain evidence, never identity; diagnostics disclose no identifiers;
incident-resolution claims remain explicitly unverified. Lines 3 and 4 unchanged.

## Shared Esplora rate limiting and rebroadcast eligibility (2026-10-03)

Incident evidence: a test #5 sanity log, review run 4 step 1, and a supplied
redacted sync excerpt. The 1,385-line excerpt contains 252 broadcast
failures, 254 Lightning wallet sync timeouts, 96 on-chain failures, and 350 lines
mentioning 429. Broadcast errors recur about every 30 seconds. The excerpt does
**not** identify the transaction: the ghost commitment is a plausible driver,
not proven incident attribution. No live backend or node was contacted.

Production changes:

- `chain/rate_limit.rs`: one process-local Esplora HTTP admission state shared by
  the on-chain wallet, Lightning sync, fees, funding/visibility verification, and
  broadcasts, including their cloned clients and internal GET retries. A 429
  establishes a cooldown of 10, 20, 40, 80, 160, then at most 300 seconds without
  a usable Retry-After. Numeric and HTTP-date Retry-After are clamped to 300
  seconds; malformed headers fall back to exponential delay. GET calls during
  cooldown return a fixed rate-limit error without HTTP, with one GET recovery
  probe admitted. Each broadcast POST has its own bounded wait and bypasses GET
  admission after that wait, even if another request has extended the cooldown.
  A non-429 recovery probe clears the episode; a POST admitted during a newer
  cooldown does not clear that newer episode. Cancelled or failed probes release
  ownership with a short cooldown. Older concurrent
  responses cannot clear a newer 429. Huge numeric Retry-After cannot overflow
  an Instant. Journal output names only the parsed backend hostname, fixed kind,
  and numeric delay; response text, credentials, paths and query strings are
  excluded.
- `chain/esplora.rs`: installs that transport, classifies wallet/fee failures,
  queries funding with `get_tx_info` (`GET /tx/{txid}`), and retains a broadcast
  across 429 cooldowns. The existing request and wallet attempt deadlines remain;
  each POST waits at most one 300-second cooldown outside its HTTP attempt
  deadline, then attempts the POST as its own probe. A newer cooldown cannot
  extend that wait. Shutdown can cancel the wait. Actual HTTP response fixtures
  exercise fee, on-chain wallet, Lightning wallet, funding, and POST paths without
  sockets.
- `tx_broadcaster.rs`: repeated transactions back off 30, 60, 120, 240, then at
  most 300 seconds, across all supported chain sources. New transactions are
  immediately eligible. A package with a new/due child retains its parents for
  relay. Identical pending packages are coalesced so recovery cannot flush a
  backlog of duplicates. Idle history expires after 24 hours. Queue-full refusal
  does not advance a transaction's retry clock. Every in-flight package is retained
  before the first await and resumed if the same Node's worker is aborted and
  restarted; completing one package clears only its own pending ownership. This is
  process-local scheduling, not a new durable transaction store.
- `chain/broadcast.rs`, `chain/mod.rs`, `lib.rs`: before dispatch, inspect only
  spends of monitored **closed** channels' exact funding outpoints. Explicit
  `GET /tx/{txid}` 404 proves absence; a valid transaction response (confirmed
  or mempool) proves presence. `/tx/{txid}/status` is not presence evidence:
  incident backends return 200 `{"confirmed":false}` even for unknown txids.
  Core/Electrum use the adapter's existing #192 indexed/synced proof via a verifier
  callback. Missing verifier, malformed data, timeouts, 429, and
  every other error remain inconclusive. Suppress the absent-funding commitment
  and its descendants, retaining ordinary/open-channel transactions and packages
  supplying their own funding parent. One ten-second verification budget preserves
  earlier definitive results when a later lookup times out. Recheck on a later
  eligible broadcast: late funding propagation restores eligibility. A lagging
  Esplora index can report 404 temporarily; suppression is rechecked, never durable.
  Packages run independently under a cancellation-owned JoinSet: a parked package
  cannot hold later justice, HTLC-timeout/success, sweep or anchor packages behind
  its retries. Order within each package is preserved. No monitor,
  wallet reservation, channel, or settlement record is deleted or marked settled.
- No configured chain source: the builder's implicit upstream Esplora default
  cannot supply funding evidence. An error verifier is installed before the
  source is shared, so release, reconciliation, #192 balances, and ghost
  suppression all refuse to infer absence without issuing a request. Explicit
  Esplora clients validate their base URL before the `/tx/{txid}` transport runs.
  In-memory 404 transports count calls and prove that both missing-source paths
  make zero requests, independently of network availability. Only a configured
  endpoint's explicit 404 remains absence evidence.
- `chain/sync_health.rs`, `error.rs`, `chain/sync_retry.rs`: retain the oldest
  outstanding failure timestamp and expose rate-limited failure kind, including
  a 429 first observed by broadcast/fees. A successful other wallet cannot hide
  an outstanding wallet's rate-limit failure. The adapter maps it to owner status
  `chain_sync.last_error_kind = "rate_limited"`; other failures remain
  `"sync_failed"`. #196's background retry schedule, cancellation-safe wallet
  ownership, subscriber deadlines, and fee-barrier startup retries are retained.
  Startup's retry classification includes the new rate-limit error.
- The adapter's closed-funding queries and Esplora reservation reconciliation,
  send verification and owner release use this same Node transport. Core/Electrum
  transaction visibility semantics are unchanged. The existing bounded startup
  endpoint-selection probes run before Node construction; they are not continuous
  runtime failover. No new backend, directory, account or service endpoint is added.

The small Esplora-client transport hook is documented separately in
`../esplora-client/BITSOV-PATCH.md`; its baseline checksum remains the previously
locked 0.12.3 archive. Locks retain all unrelated dependency versions. `httpdate`
1.0.3 was already present in the workspace lock and is used to parse HTTP dates;
`http` is a vendor test-only dependency for socket-free responses.

Verification and the exact network-dependent fixture exclusions are recorded in
`../../docs/testing/rate-limit-rebroadcast-offline.md`. Existing HTTP-evidence
unit coverage moved from the adapter's private decoder to the actual shared
vendor-client fixture; adapter tests still check both aggregate balance views.
`money_ready`, paid admission, fee calculation and custody semantics are unchanged.

Doctrine: 1 and 5 hold (settlement and self-custody preserved); 2 holds (Bitcoin
remains chain/admission infrastructure); 3 and 4 unchanged; 6 holds (explicit
rate-limit diagnostics and no claim of live incident resolution).

## Owner-selected channel funding policy (#190)

Baseline/version/checksum remain the 0.7.0 archive above. Added `funding.rs`:
closed economy/normal/fast choices reuse existing unadjusted estimator targets
(144/12/6 blocks), with an opaque estimator-selected policy and optional absolute
fee cap. `fee_estimator.rs` tracks cache update age and refuses missing/stale
(older than twice the configured fee refresh interval, minimum 900 seconds)
estimates for this API. Legacy opens retain the original cached/fallback path. The three chain adapters track which targets have real, finite, positive source estimates; synthetic fallback rates remain available to LDK but cannot qualify as funding quotes. `lib.rs` exposes quote/open/failure methods;
policy is persisted before `create_channel`, keyed by a marked user-channel ID.
Missing/corrupt records for marked IDs fail closed, including after restart.
Policies/failures remain as small durable diagnostic records; automatic pruning
is deliberately absent so replay cannot lose an enforceable policy.

`event.rs` uses the policy-aware wallet builder and records construction failure
before closing an unfunded channel. The first recorded refusal is terminal at the wallet builder, survives restart, and cannot be replaced by a later retry reason (the pinned LDK does not persist FundingGenerationReady itself across restart). `wallet/mod.rs` checks the complete unsigned
PSBT fee before signing or reservation, and `error.rs` names cap refusal. Legacy
unmarked channels retain their existing estimator behavior. No upstream
confirmation/commitment/HTLC logic was changed, no new fee estimator requests
were added, and no CPFP operation or automatic funding fee escalation was added.
See `docs/ops/funding-fees.md` for owner API behavior and the precise CPFP gap.

Validation (disposable wallet; no socket/node start):

```sh
cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib funding
cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_money_tests
cargo test --offline --locked -p konsensus-api --test funding_fee_tests
```

## Opt-in private-channel forwarding (#225, 2026-10-05)

`Config::accept_forwards_to_priv_channels` defaults to false. When explicitly
true, `default_user_config` enables only the matching LDK flag, after the
`may_announce_channel` guard. With no node alias, `announce_for_forwarding`
stays false and `force_announced_channel_preference` stays true. Existing
announcement eligibility and LSPS2/async-server overrides are unchanged.
BitSov exposes this as `[lightning] forward_to_private_channels = true` and
passes it through `LdkConfig`; no alias is set.

The vendor policy unit test covers both flag values with and without listening
addresses. The `regtest-e2e` scenario
`private_forwarding::production_hub_private_forwarding_is_opt_in` builds the
hub through production `LdkProvider::new`, with no LSPS2 service: disabled
forwarding must produce `PrivateChannelForward` after dispatch; enabled
forwarding must settle A→hub→B over unannounced channels at the exact hop fee.
The scenario is compiled locally; execution requires the CI regtest daemons.

Forwarding exposure on a hub that opts in: peers can route payments through it, so
its channel balances shift (outbound on one side, inbound on the other) and may need
rebalancing; it can be probed, which reveals coarse capacity on its private channels to
the payer; forwarded HTLCs lock liquidity until they settle or time out (bounded by
LDK's CLTV limits and max-HTLC-in-flight settings); it earns LDK's default forwarding
fee (base 1000 msat, 0 ppm, unless configured otherwise). Forwarding signs the usual
new commitment transactions on both channels, but it gives the hub no new signing role
or custody, and it never sends its own funds without a matching incoming HTLC. Disk
admission does not gate forwarded HTLCs: monitor updates are still written; the only event
ldk-node raises for a forward (PaymentForwarded) arrives after settlement, and the gate
hooks only PaymentClaimable and OpenChannelRequest, so it never gates a forward.

Doctrine: 1 holds (every routed act is still a payment that settles end to end); 2
holds (no node or channel announcement; Bitcoin stays settlement infrastructure); 3 and
4 unchanged (no new server role; the hub is an ordinary peer the users already pay); 5
holds (self-custody unchanged; the hub never takes custody of forwarded value); 6 holds
(the exposure above is documented and default-off).

## Bounded owner-policy LSPS2 opens (2026-10-05)

`liquidity/jit.rs` replaces the three pre-open failure drops with a durable
`bitsov_lsps2` journal (`lsps2_open.rs`), five attempts and a 60-second deadline.
Buy assigns a distinct BSJI policy-bearing user ID; `funding.rs` fails closed
for missing/corrupt policies under this marker, just as for #190's BSFP IDs.
The wallet reuses #190's fresh estimator and pre-signing complete-fee cap.

Reservations include full channel capacity, anchor allowance and funding fee
ceiling. A persisted dispatch fence prevents duplicate opens after uncertainty.
Lifecycle events persist observations before acknowledgment. Ready channels
release a concurrent slot; closed channels retain capital through monitor
archival and sweep completion. Unknown pre-patch closed exposure blocks new
opens conservatively. Lowered owner caps stop waiting work after restart.

No upstream HTLC/admission or fee-authority rules change. Exhaustion calls
upstream `channel_open_failed` then `channel_open_abandoned`, only after definite
pre-dispatch failure. Pending retries retain their intercepted payments. The
4,096-record journal retains tombstones and fails closed on corruption/write
failure. The upstream event-delivery crash window is unchanged: durability
starts at the vendor handler, not at liquidity-manager enqueue.

`Node::lsps2_service_metrics` exposes durable counters and conservative gauges;
BitSov publishes these through its existing Prometheus recorder. Settled skim
accumulates across MPP forwards, bounded by the quote; LDK has no HTLC ID for
exact replay deduplication, so this is at-least-once telemetry, not a ledger.
See `docs/LSPS2-LIQUIDITY.md` for settings, units and conservative limitations.

Tests: vendor `bitsov_jit`, `funding`, `bitsov_money_tests`; application LSPS2
configuration/tariff tests; real `hub_jit_then_stateless_admission` regtest with
insufficient hub funds, retry recovery, fee-cap and restart telemetry checks.

## Issue #157: owner-console move-home

The root and this standalone crate patch `lightning` to the exact 0.2.2 source
in `../lightning`; see its BITSOV-PATCH.md for provenance and the narrow changes.
`Config::cooperative_close_only` defaults false and applies that runtime policy
before startup. Migration closes retain peer addresses across restarts.
`move_home_closing_channels` exposes live shutdown state so the job can avoid
reissuing cooperative requests, including after a restart. Explicitly authorized
force-closes work regardless of peer connection state.
`move_home_balances` reads monitor claims/events, then sweeper outputs, then
wallet balances; wallet errors fail closed. `prepare_move_home` signs without
reserving/broadcasting; `replay_move_home` validates the single destination,
owned inputs and fee, then durably reserves the exact approved transaction
before enqueueing. Replay permits inputs spent by that same canonical sweep,
but returns `MoveHomeSweepUnavailable` with operator guidance for missing inputs
or inputs spent by a conflict/replacement. Queueing is not confirmation. Real BDK
tests cover this boundary in wallet/money_tests.rs.

## Coins of a restored wallet

Upstream starts a new bitcoind-backed wallet at the current tip (builder.rs, its
TODO about a wallet birthday). That is right for a new seed and hides every coin
of a restored one. `Node::import_restored_coins` (`wallet/restored_coins.rs`)
adds confirmed transactions with their blocks to the BDK wallet: those that made
a coin, and those that spent one imported before. It counts receive and change
addresses up to a given index as given out, so the wallet watches them and hands
out later receive addresses only. It does not move the wallet's tip, so block
sync goes on unchanged; what is above the tip is left to it. It refuses a block
that contradicts one the wallet knows. Repeating it changes nothing, so a crash
is repaired by running it again. The builder is unchanged, and only `konsensus
recover` calls this: new wallets behave as before. The caller finds the coins
and checks the transactions (`recover/wallet.rs` in konsensus-lightning).

With Electrum and Esplora the wallet scans by itself, upstream with a gap of 20
unused addresses. `Config::restored_wallet_gap` widens that first scan only, and
its time limit from 20 seconds to 30 minutes for each 1,000. It defaults to `None`, which keeps
upstream's behaviour; BitSov sets 1,000 for a store that `recover` made, or more if
the coins it found lie further out. Later
syncs are unchanged. Upstream takes the time stamp of any earlier sync for a
finished first scan. A sync from bitcoind sets it as well, and so did releases
with the gap of 20. `NodeMetrics::restored_wallet_scan_gap` therefore keeps the gap
of the scan that was finished, in the same write; while it is missing or smaller
than the wanted one, the next sync is the wide scan.
`Node::scan_restored_wallet_again` forgets it, for a coin that came to an unwatched
address after the scan. `Node::first_onchain_address` names receive address 0 and watches
it, for a check of the words: `new_address` gives number 1 once a scan has seen
number 0 used. `Node::first_scan_position`
says how far that is.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib restored_coins

## Configurable `our_to_self_delay` (watchtower W0)

Upstream `default_user_config` leaves `ChannelHandshakeConfig::our_to_self_delay`
at LDK's `BREAKDOWN_TIMEOUT` (144 blocks) and offers no knob. `Config::our_to_self_delay:
Option<u16>` defaults to `None`, which keeps that value. When set,
`default_user_config` copies it into the handshake config after the existing
announcement and forwarding adjustments. Every channel-creation path starts
from that `UserConfig`: `Node::open_channel` (outbound), inbound acceptance in
`event.rs` (its `ChannelConfigOverrides` only override the in-flight percentage),
and the LSPS2 service open in `liquidity/jit.rs` (`get_current_config`).

The value is the delay a counterparty must wait before claiming its `to_local`
output after a unilateral close, so it is our window to punish a revoked state.
It is fixed per channel at open; existing channels keep their negotiated value.
The vendor does not range-check it: LDK refuses channels below 144, and a peer
refuses values above its `their_to_self_delay` limit (LDK default 2016). BitSov
exposes it as `[lightning] our_to_self_delay_blocks` and rejects values outside
144..=2016 at config validation and again before `LdkProvider` builds the node.
Our own force-close outputs wait on the peer's delay, which this setting does
not change.

No commitment, revocation, monitor or HTLC logic changes.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_our_to_self_delay

The unit test checks the unset default (144), applied values (144, 288, 2016),
and that anchors and the inbound `their_to_self_delay` limit are unchanged. Not
yet covered: a regtest scenario asserting the counterparty's
`ChannelDetails::force_close_spend_delay` equals the configured value for
inbound and outbound channels.

## Hub-only channels while lockable (2026-10-06)

`Config::channel_peer_allowlist` defaults to `None` (unchanged behavior). When
set, `event.rs` rejects an `OpenChannelRequest` from any unlisted counterparty
right after the disk admission check, using the same pre-acceptance rejection
(no funding transaction exists), and logs `HUB_ONLY_WHILE_LOCKABLE`.
`open_channel_inner` (plain, announced and funding-policy opens) returns
`ChannelCreationFailed` for an unlisted peer before connecting or reserving
funds. Existing channels, splices, forwards, closes and claims are unaffected.
The LSPS2 service open path (`liquidity/jit.rs`) is not gated here; BitSov
refuses to configure the service together with an allowlist.

BitSov sets the allowlist for `start --remote-unlock` from the configured
`[lightning.liquidity] providers`, because a locked node runs no ChainMonitor
(see `docs/operations/home-node.md`).

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_channel_peers

The regression exchanges real `open_channel` messages between unstarted,
unfunded in-memory nodes and feeds the resulting request to the production
handler: a listed hub is accepted, an unlisted peer is rejected (and cannot be
accepted later), and no allowlist accepts as before. Outbound opens to an
unlisted peer fail before the running check; listed peers reach it unchanged.

## W1/W1b: durable watchtower justice hook and queue hardening (2026-10-07)

Baseline remains ldk-node **0.7.0**, archive and license provenance above.
No lightning source, dependency, lockfile, wire protocol or monitor encoding changes.

- `tower_hook.rs` (new), exported from `lib.rs`: `TowerPersister<P>` decorates the
  existing monitor persister. `JusticeCandidate { channel_id, commitment_number,
  ladder, value }` holds signed justice transactions, lowest fee first. Only the
  revoked counterparty `to_local` output is covered; HTLC outputs are not.
- `builder.rs`: Rust `Builder::set_tower_client(Arc<TowerClient>)` explicitly opts
  in. `TowerClient::new(Arc<dyn KVStoreSync + Send + Sync>)` is the durable local
  staging endpoint for the later W2 client. Use one client per node, backed by
  durable local storage (normally the same store supplied to the node builder),
  and retain that store on restart. Nothing opens a socket or sends a candidate.
  A lazy wallet callback allocates and persists a fresh destination per channel.
- `types.rs`: ChainMonitor uses the decorator. Default is `None`: no tower reads,
  writes, fee queries or address allocation, and all original persistence inputs,
  bytes, return statuses, completion notifications and archive calls pass through.
- Pending unsigned ladders, values, commitment numbers, their observation monitor
  update IDs, funding outpoints, the destination and observed funding retirement are
  TLV-encoded at `tower/pending/<channel_id>`. This implements F9 using persisted
  unsigned transactions instead of persisting the entire CommitmentTransaction.
  New commitment data is durable **before** the wrapped monitor can advance.
  Signing retries on every update (including `None`) and on startup monitor
  registration. Whenever the pending record is missing (also after quarantine),
  the initial counterparty commitment is staged if LDK supplies it, including on
  `Some(update)` calls. Commitments carried by that update are also staged.
  Before signing, heads whose funding scope is in the LDK-observed
  `retired_funding` set (the same proof used by cap pruning) are copied to
  `tower_retired/<channel_id>/<revoked_txid>`, with their complete unsigned pending
  record and reason `funding retired by splice`, then dequeued. The archive write
  precedes the pending rewrite, so either write can be retried after a crash;
  storage failures stop monitor advancement. Retired heads are never signed.
  Restart and update redelivery consult the archive to avoid re-adding retired
  heads while their retirement proof remains valid. The archive itself is not
  retirement proof after rollback or a same-ID funding change. When proof is
  invalidated, recover eligible archived heads before rewriting the pending
  journal, excluding observations newer than the restored monitor and existing
  signed/pending entries. This also covers a crash after dequeue but before the
  newer monitor became durable. Ordinary persists do not scan the archive.
  A missing secret or signer error without retirement proof retains that entry
  for retry and continues through the queue. Funding outpoint mismatches are
  logged with the candidate, channel, old input and active input: a mismatch may
  be an unconfirmed splice. Same-funding failures and legacy entries without
  funding metadata also remain pending without blocking later states.
  On restart, unsigned entries newer than the restored monitor are discarded:
  they preceded a monitor write that never completed, and their commitment may
  never be sent. Funding-retirement proof is discarded on monitor rollback or an
  ambiguous same-update-ID funding change. Signed candidates are retained. Record shape, fee bounds, channel/txid identity and
  signed/unsigned witness state are validated on reads.
- Signed candidates are durably emitted at
  `tower_candidates/<channel_id>/<revoked_txid>`, before removing unsigned data.
  Replays replace the same key. `TowerClient::pending_candidates(channel_id)`
  returns valid records without acknowledgement or removal; archive retains them.
  New funding and observation metadata use optional odd TLVs, preserving W1 read
  compatibility and the public `JusticeCandidate` encoding. Redelivering
  an older `Some(update)` retains its original update ID for pruning order.
- Corrupt pending or signed records are copied to
  `tower_quarantine_pending/<channel_id>/<digest>` or
  `tower_quarantine_candidates/<channel_id>/<digest>`, then removed from the active
  queue and logged. Content-addressed copies preserve the corrupt bytes and make
  interrupted moves retryable. Startup checks signed records even when no pending
  entry references them; candidate reads quarantine corrupt entries too. Recovery
  continues, but cannot reconstruct arbitrary historical commitments from a corrupt
  journal. Real storage errors (including quarantine writes/removals) still return
  `UnrecoverableError` **before advancing the wrapped monitor**, never `Completed`.
- The signed-candidate target is 10,000 per channel. Above it, drop the oldest
  superseded alternatives first: a record is eligible only when another signed
  candidate for the same commitment number has a strictly newer observation update
  ID **and** the older candidate's funding scope was observed being retired by LDK.
  Active and still-pending splice alternatives remain protected even at the same
  commitment number. Retirement follows LDK's configured splice confirmation policy
  (which can allow zero confirmations), not an independent guarantee against reorgs.
  Persist the incoming candidate before pruning or dequeueing. Keep the newest per
  commitment, tied observations and legacy records without age/funding proof. If
  these exceed 10,000, retain them and log the excess: the target is soft, so distinct
  revoked commitments are never discarded merely to meet a size limit. Pruning is
  local to the channel and is not tower acknowledgement. Ordinary ordered writes
  remain retryable across crashes; disk write failures never report completion.
- `fee_estimator.rs`: a separate `tower_justice_rate` accessor recovers the
  unadjusted one-block estimate from the cached `MaximumFeeEstimate`. All three
  chain sources store `floor(raw * 11 / 10) + 2500`; the accessor exactly inverts
  that integer margin, uses 8000 sat/kWU when no estimate is cached, and clamps
  to the floor/u32 domain. This leaves LDK's protective maximum, chain-source
  queries and the disabled path unchanged. Fees use
  `max(253, estimate)`, 4x and 16x sat/kWU. Drop tiers exceeding half the protected
  value, producing a dust destination, or overflowing LDK's internal u32 rate.
  No revocable output (below dust), or no viable tier, yields no candidate.
- `tower_hook/tests.rs` (new): offline port of LDK's
  `do_test_forming_justice_tx_from_monitor_updates`, checking every signed tier
  with `check_spends!`. Covers initial/later commitments, below dust, anchor
  channels, fresh decorator/client restart before revocation, durable signed
  reload, repeated redelivery of the same `Some(update)` both before and after
  revocation (unchanged pending bytes and signed records), missing-record initial
  staging on `Some(update)`, injected failures at each queue write, fee limits/overflow,
  the production fee adapter and byte/status/completion/archive equivalence
  when disabled. A further crash regression restores serialized monitor AND
  channel-manager snapshots with a newer tower journal, then makes/revokes a
  different commitment. The reference test's simulated confirmation and recovered
  balance checks are also ported. W1b adds a real in-memory inbound splice with
  dead-head retirement, client restart/redelivery followed by further signing,
  retention of a not-yet-retired splice scope, a transient same-funding signing
  error retried after the revocation secret arrives, retirement-write failures
  and restart, rollback/same-ID recovery of already-dequeued heads against a
  serialized pre-splice monitor, corrupt-record quarantine and restart,
  failed quarantine writes, oldest-superseded cap pruning, replay at the cap,
  failed signed writes at the cap, retention of more than 10,000 distinct states,
  protection of both funding scopes during an unconfirmed splice under cap pressure,
  pruning after LDK scope retirement, and rollback of uncertain retirement evidence.

Validation commands (no node is started and no RPC, regtest daemon or e2e runs):

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib tower_hook
    cargo check --offline --locked --workspace --all-targets

W2a adds `TowerClient::new_bounded`: the configured client uses a hard maximum
of 10,000 signed candidates per channel and an in-memory key index rebuilt once
per channel after restart. Ordinary writes do not list/decode the signed store.
The legacy `new` constructor retains W1's pruning policy for existing users.
Capacity overflow stays in the unsigned recovery journal, with durable deferred
markers and warnings; known overflow is not re-signed/re-written while full.
This bounds the signed handoff, **not the recovery journal's total disk usage**.
Do not discard recovery data to satisfy the handoff quota. Rollback, retirement,
quarantine and delivery remove obsolete deferred markers. Destination-mismatched
retired records now warn and skip while preserving the archive.

The bounded handoff exposes pages, diagnostics and durable ack tombstones. The
W2a caller removes a signed source only after all its deliveries are durably acked.
An LDK monitor archive records a durable close marker for local pruning; a
`ChannelClosed` event alone is not closure proof. Failed archive-marker writes
warn and conservatively retain tower data. No remote delete is sent in W2a.
The new offline tests cover destination mismatch, hard-cap overflow, one index
rebuild instead of per-write listing, restart/ack cleanup, and deferred rollback.

This does **not** claim tower protection: W2a encryption, local outbox, opt-in
configuration and owner status exist, but transport, sessions and payments are
TODO(W2b). No production acknowledgements are generated in W2a.
Enabling after earlier channel use cannot recover historical commitments missed
while disabled. Quarantining corruption can leave historical states unguarded;
this recovery policy avoids a permanent startup loop and does not claim repair of
lost tower data. A passing review on the same SHA remains the money-path merge gate.

## Offline safety diagnostics (2026-10-07)

- `types.rs`: forward `ChannelDetails.counterparty_force_close_spend_delay`
  from the companion Lightning patch. It is backed by
  `holder_selected_contest_delay` (`our_to_self_delay`), the delay protecting us
  on the counterparty's commitment, rather than our `force_close_spend_delay`.
  Lightning serializes this optional diagnostic as backward-compatible odd
  TLV 65,541 (moved from 49 in PR #364 round 1): older readers skip it and
  records without it yield `None`. See the private allocation ledger in
  `../lightning/BITSOV-PATCH.md`; recheck upstream on upgrades/rebases.
- `lib.rs`: `NodeMetrics::record_lightning_sync` captures height and timestamp
  together in `latest_lightning_wallet_sync`, exposed through `NodeStatus`.
  The checkpoint is deliberately non-persisted and resets to `None` on load;
  restored manager state and the persisted legacy sync timestamp are not proof
  of a completed sync in this process.
- `chain/bitcoind.rs`, `chain/electrum.rs`, and `chain/esplora.rs`: call
  `record_lightning_sync` only after successful Lightning synchronization,
  including Bitcoind's initial listener sync and subsequent polling. This avoids
  pairing an in-progress manager height with an older successful timestamp.

These additions are read-only diagnostics. No LDK channel, commitment, sync,
broadcast, or safety behaviour changes; the existing sync results and persisted
metrics format remain unchanged.

## V1 safety 3: channel-capacity admission (2026-10-07)

A vendor change is necessary: inbound `OpenChannelRequest` acceptance and the
LSPS2 JIT `create_channel` path are internal to ldk-node; an application wrapper
cannot atomically cap them alongside outbound opens.

- `channel_limits.rs`, `config.rs`: optional finite per-channel/total full-capacity
  ceilings with a shared admission mutex. Upstream default `None` is unchanged;
  BitSov configures finite ceilings. Arithmetic overflow/poison refuses admission.
- `lib.rs`, `event.rs`, `liquidity/jit.rs`: serialize snapshot plus create/accept
  across manual outbound, inbound (including 0conf) and service JIT opens. Count
  every `ChannelManager::list_channels()` entry, including unfunded accepted and
  disconnected/restored channels. Unaccepted requests are not in that list.
  A refused request is rejected with the capacity code; outbound errors use the
  new `ChannelCapacityExceeded` / `TotalChannelCapacityExceeded` variants.
  Manual opens also check before connecting and recheck under lock at creation.
- `config.rs`, `lib.rs`: refuse inbound and outbound splices when caps are set,
  because this LDK version exposes no atomic splice-capacity admission hook.
  Current manager config is applied to restored managers. Already negotiated
  splices and existing over-cap/non-hub channels are not undone. Closing claims
  no longer manager-listed are outside capacity accounting.
- Tests exercise real open messages and the production acceptance handler,
  inclusive per-channel/total edges, pending reservations, outbound refusals,
  splicing refusal, hub admission, concurrent inbound requests, restored funded
  capacity after lowering caps, peer error codes, overflow and poisoned locks.

No wire protocol, persistence encoding, lockfile or Lightning source change.
BitSov now configures the existing peer allowlist on every non-service LDK start
unless explicitly opted out, including legacy configured LSP keys. The earlier
remote-unlock-only description above is superseded for BitSov startup. The caps
remain separate from the onboarding subsidy and LSPS2 service spend budgets.
These are admission limits, not deployed watchtower coverage or a maximum-loss
promise. See `docs/operations/home-node.md` for retained-state and trust limits.

Validation:

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib
    cargo clippy --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib --tests

Standalone Clippy emits 281 existing warnings on both the base commit and this
patch; none are introduced here. Workspace affected-crate Clippy passes with
`-D warnings` (dependency lints are not promoted by that workspace invocation).

## October 2026 LDK security dependencies

Production sources remain unchanged from node-repo base `9fdb1480`. The manifest
now requires Lightning, lightning-liquidity and lightning-transaction-sync 0.2.7,
plus background-processor 0.2.3 for its compatible liquidity persistence API.
Both workspace and standalone lockfiles also select lightning-types 0.3.5,
required by Lightning 0.2.7. Original `Cargo.toml.orig` remains the 0.7.0 archive
manifest. See `../../docs/security/ldk-0.2.7/README.md` for commit provenance,
local patch inventories and offline verification. Updating Lightning alone does
not fix the LSPS2 service or Electrum sync issue. Already-queued old-version JIT
HTLCs retain their unvalidated amounts under the upstream fix.

## Selected ldk-node 0.7.1 security backports (2026-10-14)

Baseline remains 0.7.0 with all prior local patches. `builder.rs` now creates a
fresh ChannelManager only on NotFound and returns ReadFailed for other store
errors (#1032). `event.rs` rejects nonzero skims on every unregistered receive
(#899), rejects unknown even custom TLVs before exposing claimability (#1157),
and omits preimages from successful-send logs (#1035). Receipt/event APIs still
retain preimages. The fixed JIT net minimum, retry/duplicate handling, stateless
quote authentication/expiry and work-admission patches are preserved.

Tests are in `src/tests/security_071_{builder,events}.rs`. CI now runs the full
vendored library test target as a separate job. Both standalone locks and the
workspace lock select possiblyrandom 0.2.1 (#4719); no other version changes.
See `../../docs/security/ldk-node-0.7.1/README.md` for exact upstream commits,
before/after inventories, preservation evidence and validation limits.

## Optional initial channel push

`Node::open_channel_with_funding_policy` now accepts optional
`push_to_counterparty_msat` and passes it to `open_channel_inner`, preserving the
pinned funding policy and its fee cap. Existing callers pass `None`. The node
owner API bounds the push; no auto-open policy is enabled by this extension.

The in-memory regtest-network admission test
`empty_wallet_accepts_anchor_only_from_reserve_trusted_opener` exchanges real
channel messages with the production event handler. It verifies an empty-wallet
acceptor refuses an anchor channel under the default 25,000-sat reserve and
accepts it when the opener is in `trusted_peers_no_reserve`. It does not require
bitcoind, fund wallets, or assert confirmation/spendability.

```sh
cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib empty_wallet_accepts_anchor
```

## Bounded inbound reserve waiver (N1)

`config::MAX_TRUSTED_NO_RESERVE_INBOUND_SATS = 200_000` caps the reserve
waiver. Membership in `trusted_peers_no_reserve` now exempts only inbound
channels whose full funding amount is at most that cap. Konsensus populates
this list only from the enabled, selected provider's `trust_no_reserve` opt-in.
`OpenChannelRequest` enforces the limit before either normal or 0conf
acceptance: larger channels require the normal reserve and an empty wallet
rejects them. Outbound funding checks always require the anchor reserve.
Reserve accounting uses the same peer/amount/direction predicate, including
for restored channels. Close fee-bumping skips only channels whose available
details prove eligibility; missing channel details fall back to local bumping.

The in-memory regtest above now covers 200,000-sat acceptance and 200,001-sat
refusal with an empty wallet, with and without 0conf trust.
`reserve_trust_is_scoped_to_small_inbound_channels` additionally checks the
reserve total for both boundary amounts and both directions. These tests use
real channel messages and production admission/accounting without bitcoind.

## Anchor-only inbound admission (2026-10-20)

- `event.rs`: reject every non-anchor `OpenChannelRequest` before reserve checks
  or normal/zero-conf acceptance, including requests from trusted peers and LDK's
  downgrade retry after an anchor-reserve refusal. This applies to clients and
  services, including the hub; external non-anchor-only openers are refused.
  Rejection removes the unaccepted request before any funding transaction exists.
- Anchor channels retain the normal 25,000-sat reserve requirement and the bounded
  selected-provider waiver above. With `anchor_channels_config = None`, every
  inbound channel is refused; konsensus always configures anchors. The redundant
  `if anchor_channel` is retained to minimize the upstream diff.
- `event::bitsov_channel_peers_tests::inbound_anchor_only_refuses_non_anchor_even_from_trusted_peer`
  exchanges real in-memory open messages with the production handler, checks
  refusal without an accept message or surviving pending channel, and preserves
  anchor acceptance with and without zero-conf trust. Legacy regtest fixtures
  fund acceptors on-chain; Phase 0 retains its empty-wallet controls.

Validation:

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib

## Inbound connection task lifecycle (2026-11-09)

- `runtime.rs`: cancellable tasks are tracked with `tokio_util::task::TaskTracker`
  and stopped through a `CancellationToken`, instead of a `JoinSet` that was only
  drained at shutdown. A finished task is released when it ends. This follows
  upstream ldk-node's "Release completed cancellable tasks" (lightningdevkit/ldk-node#997,
  on `main` after 0.7.1). Stop closes the tracker, cancels every task in it and
  waits until each has been dropped; dropping the runtime also cancels them.
  Also as upstream, a closed tracker refuses new cancellable tasks: a task
  spawned while a stop is in progress, or after it, is dropped without being
  polled. Before, such a task went into a fresh set and could outlive the stop.
  `Node::start` opens a fresh set, so restart still works. The debug assertion
  that the set is non-empty at stop is dropped: finished tasks no longer count.
  This covers tasks spawned through the runtime only; a task that one of them
  hands to Tokio directly (such as the socket task inside
  `lightning_net_tokio::setup_inbound`) is not tracked, as before, and ends when
  `Node::stop` disconnects all peers.
- `inbound.rs` (new): the inbound accept loop moved out of `Node::start`. At most
  `MAX_CONCURRENT_INBOUND_CONNECTIONS` (512, `config.rs`) accepted connections
  are handled at a time across all listening addresses; a socket accepted beyond
  that is closed at once. The limit only applies to newly accepted sockets:
  established connections and outbound connections (including reconnects to
  persisted peers) are unaffected. 512 is above LDK's 250 connected peers
  without a channel, but the extra slots are headroom, not reserved: the peer is
  not known when a socket is accepted, so while 512 accepted connections are
  open, a new inbound connection from a channel peer is refused too. A channel
  peer with a stored address is still reached by the outbound reconnect; one
  without has to retry until a slot frees. A failed `accept` is logged and retried after 100 ms
  instead of ending the listener; a failed socket conversion ends only that
  connection.
- `Cargo.toml`: adds `tokio-util` (`rt` feature), already in the root lock at
  0.7.18; the vendor lock pins the same version.

Tests: `inbound::tests` run 200 short loopback connections on an ephemeral port
and check that only the accept loop remains tracked, that sockets beyond the
limit are closed while held ones stay open and freed slots are reused, and that
stop closes open connections; the fixture stops its tasks before it drops the
runtime. `runtime::tests` cover release of finished tasks, cancellation on stop
and on drop, refusing tasks spawned after a stop and accepting them again after
a restart, and a task that spawns a child while a stop is in progress: the child
is never polled and nothing stays tracked after the stop.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib -- inbound:: runtime::

## Bitcoin Core RPC credential reload (2026-12-01)

Bitcoin Core writes a new `.cookie` every time it starts. Upstream's
`lightning-block-sync` `RpcClient` keeps the credentials it was built with, so
after a clean Core restart every request was rejected with HTTP 401 until the
node itself restarted, and owner status only showed a generic sync failure.

- `chain/bitcoind_rpc_auth.rs` (new): `ReloadingRpcClient` wraps the upstream
  `RpcClient` and implements the same `call_method`, `BlockSource` and
  `UtxoSource` calls. On HTTP 401 it asks an optional
  `BitcoindCredentialsReload` for fresh credentials; only if they differ from
  the ones in use does it install a new `RpcClient` and retry that one request
  once. Unchanged or unreadable credentials are not retried. Core answers 401
  with `Content-Length: 0`, which the upstream client reports as an empty
  response before reading the status; without that header it reports its
  crate-private HTTP error with status 401. The latter is recognized from its
  fixed display text. An empty response can also be any other status (for
  example a proxy's empty 503), and the upstream error carrying the status is
  crate-private and never reached for an empty body, so on an empty response
  the wrapper sends one minimal request of its own (a read-only
  `getblockcount` with the same credentials, `Connection: close`, 5 s timeout,
  an IPv6 literal host bracketed in its `Host` header) and reads only its
  status line. Only a 401 counts as a credential rejection; any other status
  or an unreadable probe does not, so no reload and no `auth_failed`. No
  response contents are inspected or kept.
- Network re-verification: changed credentials mean Core restarted, possibly
  on another network. A newly installed client starts unverified; before it
  serves any request (the retry included) it asks Core's `getblockchaininfo`
  and compares `chain` with the node's `Config::network`. On a mismatch or an
  unknown chain the request fails with the exported typed error
  `BitcoindNetworkMismatch` (an `io::Error` of kind `Other`), logs
  `chain_network_mismatch source=bitcoind`, and the client stays unverified,
  so every later request asks Core again and nothing from the wrong network is
  served until Core reports the node's network. The credentials configured at
  startup keep upstream behavior (no extra check before the first request).
  The
  client records whether Core's last answer was a 401 and logs one
  `chain_auth_failed source=bitcoind` line on entering that state (target
  `ldk_node::chain_sync`). The flag is cleared by any confirmed non-401
  answer: a success, a non-401 status (including one read by the status
  probe after an empty response), or Core accepting rotated credentials even
  when it then reports another network. A transport error or an unreadable
  probe leaves it unchanged. The wrapper always takes the node's network. Credentials never appear in logs, errors or `Debug`.
- `chain/bitcoind.rs`: both the RPC and REST variants hold the wrapper instead
  of `Arc<RpcClient>` and pass the node's network to it; the unused
  `rpc_credentials` helper is removed.
  `sync_failure` sets `ChainSyncFailure::auth_failed` from the wrapper while a
  sync failure is outstanding.
- `builder.rs`, `chain/mod.rs`, `lib.rs`: new
  `NodeBuilder::set_chain_source_bitcoind_rpc_with_reload` and exported
  `BitcoindCredentialsReload` and `BitcoindNetworkMismatch`. The existing
  bitcoind setters pass no reload and keep upstream behavior apart from the
  typed status and the status probe.
- `Cargo.toml`: the `tokio` dependency names the `net` and `io-util` features
  the status probe uses (already enabled through `lightning-block-sync`; no
  lockfile change).
- `ChainSyncFailure` (defined in the vendored esplora-client) gains
  `auth_failed`; `chain/sync_health.rs` sets it to `false`.

Only how requests authenticate, and the network check after a rotation,
change. Request content, the upstream HTTP client's own reconnect-and-resend,
polling intervals, sync results, channel manager, chain monitor, sweeper,
broadcast and persistence behavior are unchanged; a retried request is the
same idempotent read or the same `sendrawtransaction`, and it is sent only
after the network check passed.

Tests: `bitsov_cookie_rotation_tests` run a loopback fake Core on an ephemeral
port that accepts one cookie and answers a configurable rejection to any other.
They rotate a temporary cookie file and check the reread, the status probe and
the single retry, that later requests use the new cookie directly, that a Core
restarted on another network gets only `getblockchaininfo` (typed
`BitcoindNetworkMismatch`, also on the next request) until it reports the
node's network again, that an empty 503 is neither `auth_failed` nor a reason
to re-read, that an unchanged or missing cookie is not retried and marks the
typed failure without exposing the secret, that a later success clears it,
and that only HTTP 401 counts.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib -- bitsov_cookie_rotation_tests sync_health

## Spontaneous payments with recipient route hints

`SpontaneousPayment::send_with_route_hints` and
`send_with_custom_tlvs_and_route_hints` pass last-hop route hints to
`PaymentParameters::with_route_hints` before routing. Hints let a keysend reach
a recipient behind an unannounced channel, the same way a BOLT11 invoice's
hints do. Destination, amount, preimage, custom TLVs, the route parameter
overrides and the duplicate-payment guard are unchanged; the existing entry
points pass no hints and behave as before. The caller supplies only hints taken
from invoices the recipient signed.

    cargo test --offline --locked -p konsensus-lightning --lib keysend_reuses_private_last_hops

## Node-wide default channel config

`Config::default_channel_config` (default `None`, upstream behavior) seeds
`UserConfig::channel_config`, which LDK applies to accepted inbound channels,
and is used by `open_channel_inner` when the caller passes no channel config.
New channels therefore start on the node's chosen forwarding fee, so the first
channel_update a peer receives (and the route hints in the peer's invoices)
already carry it. Callers that pass an explicit config (for example the LSPS2
JIT open) are unchanged.

    cargo test --offline --manifest-path vendor/ldk-node/Cargo.toml --locked --lib config::tests

## Local spend broadcast permits: lifecycle fixes (2026-12-02)

Follow-ups to the in-memory broadcast permit that stops retries of a reserved
local spend before its release (`tx_broadcaster.rs`, `chain/mod.rs`,
`chain/esplora.rs`, `chain/electrum.rs`, `wallet/mod.rs`,
`wallet/local_spends.rs`, `config.rs`, `lib.rs`).

- **Submission guard.** `SpendSubmission::begin_submission` returns a
  `SubmissionGuard` instead of a bool, and `finish_submission` is gone. The
  guard ends the submission on `finish()` and also on drop, so a broadcast
  worker stopped mid-call (its `JoinSet` aborts the package task) no longer
  leaves the in-flight count raised. A dropped call's outcome is unknown: the
  next release is refused once and the one after it proceeds. The guard holds
  the permit it started on, so a renewed permit never receives an old call's
  finish.
- **Ambiguity is consumed, and only a release overlap sets it.** Ending a
  submission after the quiet window started stops further retries but is no
  longer ambiguous (the release comes a full quiet hour later). A submission
  that ends after a release cancelled it, or after a release gave up waiting
  for it, marks the permit ambiguous; the next release is refused once and
  clears the flag, so a later release (after a fresh lookup) can proceed.
- **Refusal reasons.** `stop_for_release` returns `ReleaseRefused::InFlight`
  or `ReleaseRefused::Ambiguous`. On `InFlight` the permit is reopened: the
  reservation stays, so retries continue. On `Ambiguous` retries stay stopped
  because a release was requested. Both are logged distinctly.
- **Fresh reservations reopen their permit.** `record_outgoing_transaction`
  calls `renew_local_spend` when it creates a new row. An identical
  transaction reserved again after a release (same input, address, fee and
  tip give the same txid) is broadcast, including a retry already queued.
  Re-arming an existing reservation still never reopens a cancelled permit.
- **Detached blocking calls keep the submission open.** The broadcast
  closure receives a `SubmissionHold`; Electrum moves it into its
  `spawn_blocking` closure. A stopped worker drops the guard, but the
  submission ends only when the blocking thread returns, so a release keeps
  waiting (and refusing) until then. Core RPC/REST calls are cancelled with
  the worker and take no hold.
- **Renewal waits for durability.** The permit of a re-reserved txid is
  reopened only after the reservation row, the BDK changeset and the
  broadcast-ready bit are all written. If a write fails, nothing of this
  attempt has reached the broadcaster. If the rollback's release is refused
  (an earlier broadcast of the txid is unresolved), the reservation is kept
  and the permit stays cancelled instead of the KV owner being removed.
  A refused release and a failed write are told apart by type
  (`AbandonFailure`), not by error value. When the rollback's own eviction
  write fails, the KV owner is removed and the permit is cancelled again, so
  no retry of the txid runs while its inputs are free.
- **Renewal clears an earlier overlap.** Reopening a permit for a new
  reservation also clears the overlap flag of a release that timed out
  earlier. The in-flight count is kept, so a call still running is waited for.
- **Release wait.** `LOCAL_SPEND_RELEASE_WAIT_SECS` (Esplora client timeout
  + 2 = 12 s) replaces `TX_BROADCAST_TIMEOUT_SECS + 2` (7 s); a compile-time
  check keeps it above the Electrum client timeout.
- **Finality prunes permits.** `LocalSpends::finalized` reports the rows it
  removed and the wallet drops their permits, also for rows removed before a
  later removal in the same pass failed. Released spends keep their
  cancelled permit so queued retries stay stopped.
- **Blocking callers.** `Node::reconcile_local_spend` documents that it can
  wait for an in-flight broadcast; the adapter's reconciliation pass now runs
  it in `spawn_blocking` with the operation gate moved into the closure. A
  row whose release fails, or has not returned when the pass budget ends, is
  tried first in the next pass, once.

Tests (`tx_broadcaster::bitsov_rebroadcast_tests`, `wallet::bitsov_money_tests`):
quiet-window crossing then release, release wait bound, timed-out release
then late submission, dropped guard, permit renewal and pruning, stopping the
worker mid-broadcast on Core RPC/Core REST stand-ins and mid-Esplora
POST, identical re-reservation after release on all three stand-ins,
finality dropping the permit, an Electrum blocking broadcast that outlives a
stopped worker, a queued retry held back while a re-reservation's
broadcast-ready write is paused and then fails, a failed re-reservation whose
rollback write also fails, a renewal after a timed-out release, and a
removal failure part-way through a finality pass.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_
    cargo test --offline --locked -p konsensus-lightning -p konsensus-api

## BOLT11 payments with added route hints

`Bolt11Payment::send_with_extra_route_hints` pays an invoice with extra route
hints appended after the invoice's own. It builds the parameters that
`ChannelManager::pay_for_bolt11_invoice` (lightning 0.2.7, vendored here, as
called by `Bolt11Payment::send` in ldk-node 0.7.0) builds from the invoice (payee,
features, final CLTV delta, expiry, payment secret and metadata, amount, the
route parameter overrides including the routing-fee ceiling) and calls
`ChannelManager::send_payment` with the payment hash as payment id; only the
hint list grows. The invoice's hints are never removed. The duplicate-payment
guard and payment-store records match `send`; empty extra hints call `send`
unchanged; zero-amount invoices are refused. This adds a parameter path only:
LDK's router, scorer and penalty logic are unchanged.

The caller adds hops its proven contacts shared, and only when the invoice's
payee is the contact being paid. Known limits, the same as for hinted keysend:
a sharer on the route learns the payment and can hold the HTLC until expiry; a
stale or false share can make the route fail, so the caller retries once with
the invoice's own hints when the hinted send fails before dispatch.

    cargo test --offline --locked -p konsensus-lightning --lib bolt11_chains_contact_hops

## Waits end when the machine wakes up

Timers run on the monotonic clock, which stands still while a computer sleeps.
The age of the last wallet and fee sync is judged by the wall clock. After a
night asleep the last sync is hours old, while the wait for the next one has up
to its whole period still to run (ten minutes for fees), and the node is not
ready for payments in the meantime.

`awake::AwakeClock::pause` waits by either clock. It looks every five seconds and
ends early when the wall clock got 30 seconds or more further than the monotonic
one since the last look. A wall clock set back only loses that one look: the wait
is then as long as before. One set ahead ends one wait early. No wait takes longer
than its delay in time awake.

- `chain/sync_retry.rs`: after a sleep the wallet or fee sync runs at once, and
  its retry delays start again from ten seconds. This is the loop of the Esplora
  and Electrum sources. The schedule of a machine that does not sleep is the same.
- `chain/bitcoind.rs`: the same for the two waits between failed attempts of the
  first sync. After a sleep the next try runs at once, and the waits after
  connection errors start again from two seconds. Other errors still wait 300
  seconds. Its poller runs every two seconds and is unchanged.
- `lib.rs`: the reconnect to saved Lightning peers runs at once after a sleep and
  every ten seconds for the next minute, then every 60 seconds again.

Readiness rules are unchanged. Not covered: the timers for gossip snapshots,
scores and node announcements, and LDK's own.

Files: `awake.rs` (new), `chain/{sync_retry,bitcoind}.rs`, `lib.rs`.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_retry_tests
    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_wake_tests

## Two Esplora sources in one running node

A transport given to `set_chain_source_esplora_with_transport` may have several
sources (`HttpTransport::sources`, see `../esplora-client/BITSOV-PATCH.md`). One
with a single source, and a node without such a transport, sync as before.

- `chain/esplora.rs`, `on_one_source`: an on-chain, Lightning or fee sync makes
  all its requests to one source. If it fails there, for any reason, the whole
  sync runs again on the next source, each at most once per attempt. The overall
  deadline is one attempt's per source.
- `shows_our_network`: on another source than last time, and after a start with
  more than one, the sync first reads block 0 there and checks its header against
  the configured network, within five seconds. A source on another network is
  reported with `HttpTransport::wrong_network` and not used again in this process.
  The start checks the network too, but a source can change later.
- `knows_our_tip`: on another source than last time, and after a start with more
  than one, the sync then asks whether the wallet's best block is in the best
  chain there. A source without it is refused unless its chain is longer. LDK
  would take a shorter chain for a reorganisation, and a funding transaction that
  loses its confirmations closes the channel.
- The first on-chain sync on another source ignores missing unconfirmed
  transactions (`evicted_ats`), which may not have reached it yet.
- The source of the last *completed* sync stays the last one. A first source that
  is tried again and fails does not make the other one new each time. If a failed
  attempt moved the wallet's best block, the next source has to know that block,
  also the last one.
- The first scan of a restored wallet on the owner's console
  (`cooperative_close_only`) with a single source waits out an HTTP 429 and asks the
  same again (`Patient`), for at most 30 minutes in a row and 12 hours in all. One
  refused request used to throw away the whole scan. A running node does not wait.
- `funding_present`: false only if every configured source answers 404. One that
  does not answer, or may not be asked, leaves the result unknown, and so does
  having none to ask. Its callers free reserved inputs, drop the balance of a
  closed channel or hold back a claim only on false.

    cargo test --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_two_source_tests

## Outbound record before send

Upstream (0.7.0, 0.7.1 and 0.8.0-rc.1) hands an outbound payment to LDK first and
writes its own record afterwards. A stop between the two loses the record of a
payment that is on its way, and a payment that ends before the record is written
stays `Pending` for good, because LDK's end events only update a record that
exists.

`payment::outbound::record_then_send` turns the order round. It refuses an id
that is pending or succeeded and writes the `Pending` record under one store lock
(`DataStore::claim`), and only then sends. If the record cannot be written,
nothing is sent. After a refusal the record changes only if it is still the one
written (`DataStore::replace_if_unchanged`), so an end event is never overwritten:
no route gives `Failed`, an invalid amount puts the earlier record back, and
`DuplicatePayment` stays `Pending` for LDK's own events to settle.

`DataStore::update` and `DataStore::insert_or_update` write the changed object
before they change it in memory. Upstream changes memory first: when the write of
a paid payment failed once, the replayed `PaymentSent` found nothing to do and was
dropped. The record then stayed `Pending` on disk only, and the start rule below
would have set a paid payment to `Failed`.

Such records carry `PaymentDetails::recorded_before_send` (TLV 9, odd, written
only when set; older readers skip it, older records do not have it). At start,
`Node::settle_payments_not_in_flight` sets a marked `Pending` payment to `Failed`
if LDK does not list it. It was then never sent, or it failed off chain just
before the stop. This rests on the vendored `lightning` crate: a payment in a
closed channel, or newer than the saved channel manager, is put back into
`list_recent_payments` from the channel monitor until its end event was handled,
and the monitor update that would drop a fulfilled payment waits for that event.
Payments stay `Pending` when the channel manager was not read from disk, or when
an event waiting from before the stop could not be handled. A start without such
a payment does nothing new.

Covered: `Bolt11Payment::{send, send_with_extra_route_hints, send_using_amount}`
and all `SpontaneousPayment` sends. Not covered: `Bolt12Payment` and the unified QR
calls that use it; BitSov does not call them.

Files: `payment/outbound.rs` (new), `payment/{bolt11,spontaneous,store,mod}.rs`,
`data_store.rs`, `builder.rs`, `lib.rs`, `tests/bitsov_record_first.rs`.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib bitsov_record_first
    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib data_store

## A console that empties the wallet of a node with a channel

`Config::locked_coins` (default empty): coins that the owner has promised to a
transaction made outside this store. `Wallet::list_confirmed_utxos_for_claim` leaves
them out, so no fee bump of a close takes one.

`Node::move_home_own_closes` (read only) returns `OwnCloses`: the height at which this
node closes an open channel by itself because of a payment in it, the outputs that it
must spend with a wallet coin for the fee (the funding of a channel without a close in a
block, and payments in its own commitment), the fee of all that at the current urgent
rate, the amount to keep for it (never below the anchor reserve), the confirmed coins
that could pay it, and what is on its way to the wallet, apart for a fee of at least the
urgent rate and for a lower or unknown one. Each `OwnWait` has the height at which the
partner can take a payment that depends on it, also while no close is in a block. The fee
follows `OnchainFeeEstimator::bump_rate` with the value that the bump itself uses, this
node's own part of the commitment and not the size of the channel, so an absurd estimate
does not ask for more than the bump would pay. Without such a coin a commitment goes out
with its own low fee only, and a payment in it is not claimed.

`Node::move_home_own_claims` (read only) returns `OwnClaims`: outputs that this node
collects itself, so that a console with the same keys leaves them alone.
`Node::move_home_overtaken` names another transaction in the wallet's view of the chain
that spends a coin of a given one, with its confirmations: `replay_move_home` still
refuses then, and the console decides. `Node::move_home_spends` says which transactions
of this wallet spend given coins, and
`Node::move_home_addresses` how many addresses it has given out.

Files: `config.rs`, `lib.rs`, `wallet/mod.rs`, `wallet/money_tests.rs`. It needs
`ChannelMonitor::{get_funding_value_satoshis, own_close}` in the vendored `lightning`
crate.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib a_promised_coin
    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib a_console_learns
    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib only_a_coin_with
    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib the_fee_kept_for

## Fee ceiling

Upstream uses any fee estimate the chain source returns. Here every estimate is
held to `Config::max_fee_rate_sat_per_vb` (default 300), in one place:
`fee_estimator.rs`.

- `funding_rate` (quotes, priced and JIT opens) and the new `wallet_rate` (sends,
  policy-less funding, splices) refuse a rate above the ceiling with
  `Error::FeeRateAboveCeiling`, and an old estimate. On mainnet they also refuse a
  missing one; a test network without estimates keeps the upstream fallback.
- `estimate_fee_rate`, which LDK calls, lowers the rate instead, because LDK
  cannot be refused. Fees agreed with a peer use the ceiling but never less than
  300. `UrgentOnChainSweep`, `OutputSpendingFee` and `MaximumFeeEstimate` are
  untouched: the channel monitor asks for the first two for penalties, HTLC claims
  and commitment bumps (`OutputSpendingFee` when no HTLC is pending).
- The output sweeper asks for `OutputSpendingFee` as well, and has no deadline. It
  gets its own view, `OnchainFeeEstimator::for_sweeper`, held to the ceiling.
  `WalletKeysManager` also refuses to build a sweep that costs more than a tenth of its
  outputs above 5 sat/vB (not while `cooperative_close_only` is set). The sweeper tries
  again every half minute, and logs `Error spending outputs` each time it is held;
  `Node::closed_channel_sweep_note` says why it waits.
- `wallet::bump::run` calls LDK's handler for a `BumpTransaction` event. It first limits
  the rate, because LDK never lowers a rate it once asked for and the on-chain wallet
  pays. When the wallet's coins cannot pay the rate, LDK's handler sends nothing, also
  not our own commitment, so `run` calls it again a fifth lower until they can, and at
  the end with a target that sends the commitment on its own. HTLC claims already sent
  are left out of the next call.
- `chain::bitcoind::keep_sweepers_place` saves the sweeper's best block after each poll.
  Upstream saves it only once a sweep is built, and a sweep can now wait for a long time.
- `tower_justice_rate` is held to the ceiling (never less than 300), and
  `form_candidate` keeps one penalty when every step costs too much.
- The bitcoind source reads the fees again when they reach half of the age at which
  they are refused, not only at a new block.
- `Node::open_channel` pins a checked policy before it dials the peer, as
  `open_channel_with_funding_policy` already did. Without a cap, both refuse a fee
  above a tenth of the amount and pin that as the cap. `Node::funding_fee_sats`
  names the fee: the PSBT is built and dropped, its change address freed. The
  check of the available funds includes it. Both builds pick the largest coins first
  and leave out unconfirmed coins that can still be replaced (`Wallet::stays_ours`): an
  unconfirmed coin is used only when it is change of a transaction whose inputs are all
  this wallet's own, each confirmed or such change too. That leaves out deposits, which
  `trusted_spendable` does not count either, and the change of LDK's fee children and
  sweeps, which it does count. A refused build frees its change address too.
- `Wallet::send_with_fee_limit` refuses a fee above the caller's limit, or above a
  tenth of the amount, before signing (`Error::OnchainFeeAboveLimit`). A named rate
  above the ceiling needs the caller's limit. It can preview in the same way.
- `Node::{channel_funding_policy, onchain_transaction_fee_sats}` report what an
  open or send paid.

Files: `fee_estimator.rs`, `wallet/{mod,bump,money_tests}.rs`, `error.rs`,
`config.rs`, `builder.rs`, `lib.rs`, `payment/onchain.rs`, `event.rs`,
`tower_hook.rs`, `chain/bitcoind.rs`.

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib -- fee_estimator bitsov_money_tests bitsov_fee_refresh tower_hook
