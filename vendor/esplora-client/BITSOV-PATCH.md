# BitSov shared Esplora transport

Baseline: crates.io `esplora-client` **0.12.3**, upstream
https://github.com/bitcoindevkit/rust-esplora-client, archive SHA-256
`f19e3ea99dbfbef0c1ec26d83e69de0c579f6aa6aaac4f44597805fcc27e97af`.
Copied from the already cached archive; no download. Original MIT license retained.

Production delta is restricted to `src/async.rs`: an optional `HttpTransport`
trait object, a builder-style setter, and one dispatch helper used at both HTTP
send sites (GET including retries, and POST). Clones share the transport. Without
an override, the upstream request and retry behavior is unchanged. An error from
the transport returns immediately rather than entering upstream's HTTP-status
retry loop. LDK installs its shared cooldown here so it can inspect the original
429 response and Retry-After header before Esplora discards response headers.
No error variants, Bitcoin parsing, blocking-client code, or endpoint semantics
are changed.

The async builder's timeout also travels on each request, including retries and
clones, so a transport that replaces the HTTP client keeps that budget. Clients
created with `from_client` can use `with_timeout` to supply the otherwise opaque
client default; LDK sets its existing ten-second budget here. Token POSTs use a
separate four-second request timeout in the chain bearer transport.

Packaging follows the existing LDK vendor: production sources and licenses only.
The upstream `lib.rs` daemon/socket test module and its unused electrsd/lazy_static
and Tokio dev dependencies are omitted. No upstream daemon is downloaded or run.
The new transport is exercised through the real client and LDK wallet/fee/funding/
broadcast methods by `bitsov_http_rate_tests` in the vendored LDK library. Those
fixtures construct HTTP responses in memory; they cannot open a socket.

Verification:

    cargo test --offline --locked --manifest-path vendor/ldk-node/Cargo.toml --lib
    cargo test --offline --locked -p esplora-client --lib
    cargo clippy --offline --locked -p esplora-client --all-targets -- -D warnings

The standalone client library target contains no unit tests; the LDK fixture
suite above is the behavioral verification. Run under OS network denial as
specified in the LDK patch notes. Optional standalone client feature combinations
are not claimed verified; its standalone dependency resolution requires uncached
native-tls. The workspace's locked, shipped async-rustls combination is verified.

## Credential failure flag (2026-12-01)

`rate_limit::ChainSyncFailure` gains `auth_failed: bool`, false for every
Esplora rate-limit failure. The vendored LDK sets it for a Bitcoin Core source
that rejects its RPC credentials. No request, retry or error behavior changes.

## Several sources (2026-12-22)

`HttpTransport` gains `sources` (the usable sources, best first; default one),
`configured` (how many there are, usable or not; default one), `finished` (work on a
source ended; default no-op) and `wrong_network` (never use a source again;
default no-op). `src/source.rs` (new) binds
every request made on a task to one source with a Tokio task-local, because the
wallet sync code of the crates above owns its client and cannot be handed another
one per sync. This uses Tokio's `rt` feature. Transports with one source and
clients without a transport behave as before.
