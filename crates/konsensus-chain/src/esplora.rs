//! Esplora HTTP ChainProvider — queries a block explorer REST API.
//!
//! Works with any Esplora-compatible API (mempool.space, self-hosted Esplora,
//! Blockstream.info). This is the simplest ChainProvider to deploy — just
//! point it at a URL.
//!
//! # Sovereignty tiers
//!
//! - **T1 Light**: Use a public Esplora instance (mempool.space)
//! - **T2 Standard**: Self-hosted Esplora behind Tor
//! - **T3+ Full**: Self-hosted Esplora connected to own Bitcoin Core
//!
//! # API endpoints used
//!
//! - `GET /api/blocks/tip/height` — current block height (plain text)
//! - `GET /api/block-height/{height}` — block hash at height (plain text)
//! - `GET /api/block/{hash}` — block metadata (JSON)
//! - `GET /api/fee-estimates` — fee rate estimates (JSON)
//! - `GET /api/tx/{txid}` — transaction details (JSON)

use async_trait::async_trait;
use esplora_client::{r#async::HttpTransport, rate_limit::RateLimitedTransport};
use futures::{stream::FuturesOrdered, StreamExt};
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::{sync::Mutex, time::Instant};
use tracing::{debug, instrument};

use konsensus_core::traits::chain::{
    BlockHeader, ChainError, ChainProvider, FeeEstimate, TrustLevel,
};

use crate::network::{NetworkCheck, NetworkGate, ReportedNetwork};

/// Maximum age of a cached tip height, shared by callers of one provider.
const TIP_HEIGHT_CACHE_TTL: Duration = Duration::from_secs(30);

/// Leave time inside the node's five-second readiness deadline.
const TIP_LOOKUP_TIMEOUT: Duration = Duration::from_millis(4800);

/// Configuration for the Esplora provider.
#[derive(Clone)]
pub struct EsploraConfig {
    /// Base URL of the Esplora API (e.g. `https://mempool.space`).
    pub api_url: String,
    /// Trust level — controls how much we trust this data source.
    /// Typically `ServerTrust` since we rely on the Esplora server.
    pub trust_level: TrustLevel,
    /// HTTP request timeout in seconds.
    pub timeout_secs: u64,
}

// Endpoint URLs may embed authentication credentials.
impl std::fmt::Debug for EsploraConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EsploraConfig")
            .field(
                "api_url",
                &konsensus_core::logging::redact_url_for_debug(&self.api_url),
            )
            .field("trust_level", &self.trust_level)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl EsploraConfig {
    /// Create config pointing at mempool.space (public, T1 default).
    pub fn mempool_space() -> Self {
        Self {
            api_url: "https://mempool.space".into(),
            trust_level: TrustLevel::ServerTrust,
            timeout_secs: 30,
        }
    }

    /// Create config for a self-hosted instance.
    pub fn custom(api_url: String, trust_level: TrustLevel) -> Self {
        Self {
            api_url,
            trust_level,
            timeout_secs: 30,
        }
    }
}

/// Esplora HTTP ChainProvider.
pub struct EsploraProvider {
    config: EsploraConfig,
    client: Client,
    endpoints: Vec<(String, Arc<RateLimitedTransport>)>,
    active: AtomicUsize,
    transport: Option<Arc<dyn HttpTransport>>,
    bearer: Option<Arc<dyn HttpTransport>>,
    /// Cached tip height, when it was fetched, and the endpoint it came from.
    tip_height: Mutex<Option<CachedHeight>>,
    network: Option<NetworkGate>,
}

#[derive(Clone, Copy)]
struct CachedHeight {
    height: u64,
    fetched_at: Instant,
    /// Index of the endpoint that served `height`.
    endpoint: usize,
}

/// An interrupted endpoint read must be verified again before reuse.
struct PendingTip<'a> {
    gate: Option<&'a NetworkGate>,
    endpoint: usize,
}

impl Drop for PendingTip<'_> {
    fn drop(&mut self) {
        if let Some(gate) = self.gate {
            gate.invalidate(self.endpoint);
        }
    }
}

/// JSON response from `/api/block/{hash}`.
#[derive(Debug, Deserialize)]
struct EsploraBlock {
    id: String,
    height: u64,
    timestamp: u64,
    bits: u64,
    #[allow(dead_code)]
    nonce: u64,
    #[allow(dead_code)]
    difficulty: f64,
}

impl EsploraBlock {
    fn into_header(self) -> Result<BlockHeader, ChainError> {
        Ok(BlockHeader {
            height: self.height,
            hash: self.id,
            timestamp: self.timestamp,
            bits: u32::try_from(self.bits).map_err(|_| {
                ChainError::Backend(format!("block bits overflows u32: {}", self.bits))
            })?,
        })
    }
}

fn parse_height(text: &str) -> Result<u64, ChainError> {
    let height = text
        .trim()
        .parse::<u64>()
        .map_err(|_| ChainError::Backend("invalid Esplora height".into()))?;
    if height == 0 {
        return Err(ChainError::NotAvailable("Esplora height is zero".into()));
    }
    Ok(height)
}

/// JSON response from `/api/tx/{txid}`.
#[derive(Debug, Deserialize)]
struct EsploraTx {
    status: EsploraTxStatus,
}

/// Transaction confirmation status.
#[derive(Debug, Deserialize)]
struct EsploraTxStatus {
    confirmed: bool,
    block_height: Option<u64>,
}

/// The answer to a broadcast that was not even looked at.
pub(crate) const TOO_MANY: &str = "the server has had too many requests";

impl EsploraProvider {
    /// Create a new Esplora provider with the given configuration.
    ///
    /// Returns an error if the HTTP client cannot be built (e.g. TLS
    /// backend unavailable).
    pub fn new(config: EsploraConfig) -> Result<Self, ChainError> {
        Self::with_fallbacks(config, Vec::new())
    }

    /// Try the primary followed by the operator's fallback endpoints.
    pub fn with_fallbacks(
        config: EsploraConfig,
        fallbacks: Vec<String>,
    ) -> Result<Self, ChainError> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()
            .map_err(|e| ChainError::Connection(format!("failed to build HTTP client: {e}")))?;

        Ok(Self::from_parts(config, client, fallbacks))
    }

    /// Create a provider with a custom reqwest Client (for testing).
    pub fn with_client(config: EsploraConfig, client: Client) -> Self {
        Self::from_parts(config, client, Vec::new())
    }

    fn from_parts(config: EsploraConfig, client: Client, fallbacks: Vec<String>) -> Self {
        let mut endpoints: Vec<(String, Arc<RateLimitedTransport>)> = Vec::new();
        for url in std::iter::once(&config.api_url).chain(fallbacks.iter()) {
            let base = url.trim_end_matches('/');
            let base = base.strip_suffix("/api").unwrap_or(base);
            let api = format!("{base}/api");
            if !endpoints.iter().any(|(url, _)| *url == api) {
                let limiter = RateLimitedTransport::shared(&api);
                endpoints.push((api, limiter));
            }
        }
        Self {
            config,
            client,
            endpoints,
            active: AtomicUsize::new(0),
            transport: None,
            bearer: None,
            tip_height: Mutex::new(None),
            network: None,
        }
    }

    /// Use no endpoint until its genesis block is this network's. One
    /// endpoint on another network refuses the provider for good, with no
    /// fallback to the others.
    ///
    /// Reconnect: a lost connection or timeout on an endpoint ends its check,
    /// and the endpoint is asked again before its next use, including a
    /// failover. HTTP answers such as "not found" do not.
    pub fn with_network(mut self, network: bitcoin::Network) -> Self {
        self.network = Some(NetworkGate::new(network, "esplora", self.endpoints.len()));
        self
    }

    /// Check every configured endpoint now. `Verified` needs all of them;
    /// an unreachable one leaves the result `Unavailable`.
    pub async fn verify_network(&self) -> NetworkCheck {
        let Some(gate) = &self.network else {
            return NetworkCheck::NotConfigured;
        };
        gate.invalidate_all();
        for index in 0..self.endpoints.len() {
            let timeout = std::time::Duration::from_secs(self.config.timeout_secs);
            if self.ensure_network(gate, index, timeout).await.is_err() && gate.refusal().is_err() {
                break;
            }
        }
        gate.check()
    }

    async fn ensure_network(
        &self,
        gate: &NetworkGate,
        index: usize,
        timeout: std::time::Duration,
    ) -> Result<(), ChainError> {
        gate.refusal()?;
        if gate.is_verified(index) {
            return Ok(());
        }
        let genesis = crate::network::esplora_genesis(|path| async move {
            self.fetch(
                index,
                &path,
                timeout,
                Some(crate::network::MAX_GENESIS_ANSWER_BYTES),
                &|text: &str| Ok(text.to_owned()),
            )
            .await
        })
        .await;
        match genesis {
            Ok(hash) => gate.record(index, ReportedNetwork::from_genesis_hash(hash)),
            Err(error) => {
                gate.invalidate(index);
                Err(error)
            }
        }
    }

    /// Authenticate only the primary; fallbacks retain their existing unauthenticated policy.
    pub fn with_bearer(mut self, auth: Arc<crate::bearer::BearerAuth>) -> Result<Self, ChainError> {
        self.bearer = Some(
            auth.transport(&self.endpoints[0].0)
                .map_err(|e| ChainError::Backend(e.to_string()))?,
        );
        Ok(self)
    }

    /// Fall through on transport, HTTP and unusable payload errors. All chain
    /// requests share the same limiter as LDK for each configured API endpoint.
    pub(crate) async fn recovery_broadcast(&self, raw: &str) -> Result<String, ChainError> {
        let index = self.active.load(Ordering::Relaxed);
        let timeout = std::time::Duration::from_secs(self.config.timeout_secs);
        if let Some(gate) = &self.network {
            self.ensure_network(gate, index, timeout).await?;
        }
        let (base, limiter) = &self.endpoints[index];
        // Set on the request, so the configured budget also holds through
        // the authenticated transport, whose client has none of its own.
        let request = self
            .client
            .post(format!("{base}/tx"))
            .timeout(timeout)
            .body(raw.to_owned());
        let response = limiter
            // Held back by no pause: only the server may say no to this.
            .run(true, || async {
                match if index == 0 {
                    self.bearer.as_ref().or(self.transport.as_ref())
                } else {
                    self.transport.as_ref()
                } {
                    Some(transport) => transport.execute(request).await,
                    None => Ok(request.send().await?),
                }
            })
            .await
            .map_err(|error| match error {
                esplora_client::Error::HttpResponse { status: 429, .. } => {
                    ChainError::NotAvailable(TOO_MANY.into())
                }
                _ => {
                    self.lost_connection(index);
                    ChainError::Connection("recovery broadcast unavailable".into())
                }
            })?;
        let status = response.status();
        if status.is_server_error() {
            // It did not say no. The transaction may have gone out.
            return Err(ChainError::Connection(
                "recovery broadcast without a clear answer".into(),
            ));
        }
        if !status.is_success() {
            // The text is read here and never kept or logged.
            let text = crate::network::read_limited_text(response, 1024).await;
            let text = text.unwrap_or_default();
            return if crate::bearer::says_known(&text) {
                Ok(crate::bearer::KNOWN.into())
            } else {
                Err(ChainError::Backend(format!(
                    "this Esplora server said no: {}",
                    crate::bearer::why_refused(&text)
                )))
            };
        }
        response.text().await.map_err(|_| {
            self.lost_connection(index);
            ChainError::Connection("recovery broadcast response unavailable".into())
        })
    }

    /// The connection to an endpoint failed: it must show its network again
    /// before its next use.
    fn lost_connection(&self, index: usize) {
        if let Some(gate) = &self.network {
            gate.invalidate(index);
        }
    }

    /// How long until the first server that has had too many requests may be asked
    /// again. `None`: that is not why a request failed.
    pub(crate) fn cooldown(&self) -> Option<std::time::Duration> {
        let delays = self.endpoints.iter().map(|(_, limiter)| limiter.retry_delay());
        delays.filter(|delay| !delay.is_zero()).min()
    }

    /// A server has had too many requests, also while another reader of this
    /// program asks whether that is over.
    pub(crate) fn limited(&self) -> bool {
        let mut limiters = self.endpoints.iter().map(|(_, limiter)| limiter);
        limiters.any(|limiter| limiter.failure().is_some())
    }

    async fn get_parsed<T>(
        &self,
        path: &str,
        parse: impl Fn(&str) -> Result<T, ChainError>,
    ) -> Result<T, ChainError> {
        self.get_parsed_from(path, parse)
            .await
            .map(|(value, _)| value)
    }

    /// Like `get_parsed`, also naming the endpoint that answered.
    async fn get_parsed_from<T>(
        &self,
        path: &str,
        parse: impl Fn(&str) -> Result<T, ChainError>,
    ) -> Result<(T, usize), ChainError> {
        let mut last_error = ChainError::NotAvailable("no usable Esplora endpoint".into());
        for index in 0..self.endpoints.len() {
            // Admission's outer readiness deadline is five seconds. Reserve
            // four for height requests, divided across endpoints,
            // so even a blackholed primary leaves time to try every fallback.
            let timeout = if path == "/blocks/tip/height" {
                std::time::Duration::from_secs(4) / self.endpoints.len() as u32
            } else if path.starts_with("/block") {
                // A header takes two of these. As for the newest one, a first
                // server that hangs must leave its caller time for the next.
                TIP_LOOKUP_TIMEOUT.min(std::time::Duration::from_secs(self.config.timeout_secs))
            } else {
                std::time::Duration::from_secs(self.config.timeout_secs)
            };
            if let Some(gate) = &self.network {
                match self.ensure_network(gate, index, timeout).await {
                    Ok(()) => {}
                    // A wrong network is never skipped in favour of a fallback.
                    Err(error) if gate.refusal().is_err() => return Err(error),
                    Err(error) => {
                        last_error = error;
                        continue;
                    }
                }
            }
            match self.fetch(index, path, timeout, None, &parse).await {
                Ok(value) => {
                    self.active.store(index, Ordering::Relaxed);
                    return Ok((value, index));
                }
                Err(error) => {
                    // A lost connection or timeout, not an HTTP answer such
                    // as "not found": ask the endpoint again before reuse.
                    if let (Some(gate), ChainError::Connection(_) | ChainError::NotAvailable(_)) =
                        (&self.network, &error)
                    {
                        gate.invalidate(index);
                    }
                    last_error = error
                }
            }
        }
        Err(last_error)
    }

    async fn fetch<T>(
        &self,
        index: usize,
        path: &str,
        timeout: std::time::Duration,
        // `Some` stops the body at that many bytes. Genesis checks pass the
        // small answer cap. Other reads stay uncapped, as they were.
        max_body: Option<usize>,
        parse: &impl Fn(&str) -> Result<T, ChainError>,
    ) -> Result<T, ChainError> {
        let (base, limiter) = &self.endpoints[index];
        tokio::time::timeout(timeout, async {
            let request = self.client.get(format!("{base}{path}")).timeout(timeout);
            let response = limiter
                .run(false, || async {
                    match if index == 0 {
                        self.bearer.as_ref().or(self.transport.as_ref())
                    } else {
                        self.transport.as_ref()
                    } {
                        Some(transport) => transport.execute(request).await,
                        None => Ok(request.send().await?),
                    }
                })
                .await
                .map_err(|error| match error {
                    esplora_client::Error::Reqwest(_) => {
                        ChainError::Connection("Esplora connection unavailable".into())
                    }
                    _ => ChainError::NotAvailable("Esplora request unavailable".into()),
                })?;
            if !response.status().is_success() {
                return Err(ChainError::Backend(format!(
                    "{path}: {}",
                    response.status()
                )));
            }
            let text = match max_body {
                Some(max) => crate::network::read_limited_text(response, max).await?,
                None => response
                    .text()
                    .await
                    // Headers arrived but the body did not: a lost connection.
                    .map_err(|_| ChainError::Connection("Esplora body unavailable".into()))?,
            };
            parse(&text)
        })
        .await
        .unwrap_or_else(|_| Err(ChainError::NotAvailable("Esplora request timed out".into())))
    }

    pub(crate) async fn get_text(&self, path: &str) -> Result<String, ChainError> {
        self.get_parsed(path, |text| Ok(text.to_owned())).await
    }

    pub(crate) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, ChainError> {
        self.get_parsed(path, |text| {
            serde_json::from_str(text)
                .map_err(|_| ChainError::Backend("invalid Esplora JSON".into()))
        })
        .await
    }
}

#[async_trait]
impl ChainProvider for EsploraProvider {
    fn refusal(&self) -> Result<(), ChainError> {
        self.network.as_ref().map_or(Ok(()), |gate| gate.refusal())
    }
    fn chain_view(&self) -> konsensus_core::traits::chain::ChainView {
        konsensus_core::traits::chain::ChainView {
            backend: "esplora",
            trust_level: "third_party",
            host: reqwest::Url::parse(&self.endpoints[self.active.load(Ordering::Relaxed)].0)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned)),
            explorer_default: false,
        }
    }

    fn trust_level(&self) -> TrustLevel {
        self.config.trust_level
    }

    #[instrument(skip(self))]
    async fn get_block_height(&self) -> Result<u64, ChainError> {
        // Hold the async lock through refresh so concurrent callers share its
        // result. Check freshness after locking; never fall back to stale data.
        let mut cached = self.tip_height.lock().await;
        if let Some(gate) = &self.network {
            // A refused source serves no height, cached or not.
            if let Err(error) = gate.refusal() {
                *cached = None;
                return Err(error);
            }
        }
        if let Some(entry) = *cached {
            // Serve the cache only while the endpoint it came from is still
            // verified. Another endpoint in use since then proves nothing
            // about this height.
            let verified = self
                .network
                .as_ref()
                .is_none_or(|gate| gate.is_verified(entry.endpoint));
            if verified && entry.fetched_at.elapsed() < TIP_HEIGHT_CACHE_TTL {
                return Ok(entry.height);
            }
        }

        let (height, endpoint) = self
            .get_parsed_from("/blocks/tip/height", parse_height)
            .await?;

        *cached = Some(CachedHeight {
            height,
            fetched_at: Instant::now(),
            endpoint,
        });
        debug!(height, "got block height");
        Ok(height)
    }

    #[instrument(skip(self))]
    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        // First get the block hash at this height
        let hash = self
            .get_text(&format!("/block-height/{height}"))
            .await
            .map_err(|e| ChainError::Backend(format!("block hash at height {height}: {e}")))?;
        let hash = hash.trim().to_string();
        if self.bearer.is_some() && hash.parse::<bitcoin::BlockHash>().is_err() {
            return Err(ChainError::Backend("invalid Esplora block hash".into()));
        }

        // Then get the full block info
        let block: EsploraBlock = self.get_json(&format!("/block/{hash}")).await?;

        block.into_header()
    }

    async fn get_best_block_header(&self) -> Result<BlockHeader, ChainError> {
        let started = Instant::now();
        let deadline = started + TIP_LOOKUP_TIMEOUT;
        let timeout = TIP_LOOKUP_TIMEOUT;
        let mut attempts = FuturesOrdered::new();
        for index in 0..self.endpoints.len() {
            attempts.push_back(async move {
                let mut pending = PendingTip {
                    gate: self.network.as_ref(),
                    endpoint: index,
                };
                // Every endpoint gets the full bounded window, including its
                // network check. Ordered results prefer the primary without
                // letting a stalled or slow primary starve a healthy fallback.
                let result = tokio::time::timeout_at(deadline, async {
                    if let Some(gate) = &self.network {
                        self.ensure_network(gate, index, timeout).await?;
                    }
                    let height = self
                        .fetch(index, "/blocks/tip/height", timeout, None, &parse_height)
                        .await?;
                    let hash = self
                        .fetch(
                            index,
                            &format!("/block-height/{height}"),
                            timeout,
                            None,
                            &|text: &str| Ok(text.trim().to_owned()),
                        )
                        .await?;
                    if self.bearer.is_some() && hash.parse::<bitcoin::BlockHash>().is_err() {
                        return Err(ChainError::Backend("invalid Esplora block hash".into()));
                    }
                    let block: EsploraBlock = self
                        .fetch(index, &format!("/block/{hash}"), timeout, None, &|text| {
                            serde_json::from_str(text)
                                .map_err(|_| ChainError::Backend("invalid Esplora JSON".into()))
                        })
                        .await?;
                    block.into_header()
                })
                .await
                .unwrap_or_else(|_| Err(ChainError::NotAvailable("Esplora tip timed out".into())));
                if matches!(
                    result,
                    Err(ChainError::Connection(_) | ChainError::NotAvailable(_))
                ) {
                    self.lost_connection(index);
                }
                pending.gate = None;
                (index, result)
            });
        }
        let mut last_error = ChainError::NotAvailable("no usable Esplora endpoint".into());
        while let Some((index, result)) = attempts.next().await {
            // A mismatch remains terminal, including one seen concurrently.
            self.refusal()?;
            match result {
                Ok(header) => {
                    self.active.store(index, Ordering::Relaxed);
                    return Ok(header);
                }
                Err(error) => {
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }

    #[instrument(skip(self))]
    async fn estimate_fee(&self, target_blocks: u32) -> Result<FeeEstimate, ChainError> {
        // Esplora returns a map of confirmation target -> fee rate (sat/vB)
        let estimates: HashMap<String, f64> = self.get_json("/fee-estimates").await?;

        let target_str = target_blocks.to_string();

        // Find exact match or closest higher target
        let sat_per_vbyte = if let Some(&rate) = estimates.get(&target_str) {
            rate
        } else {
            // Find the closest available target
            let mut closest: Option<(u32, f64)> = None;
            for (key, &rate) in &estimates {
                if let Ok(t) = key.parse::<u32>() {
                    match closest {
                        None => closest = Some((t, rate)),
                        Some((prev_t, _)) => {
                            // Prefer exact match > nearest higher > nearest lower
                            let prev_dist = prev_t.abs_diff(target_blocks);
                            let curr_dist = t.abs_diff(target_blocks);
                            if curr_dist < prev_dist {
                                closest = Some((t, rate));
                            }
                        }
                    }
                }
            }

            closest.map(|(_, rate)| rate).ok_or_else(|| {
                ChainError::FeeEstimationFailed("no fee estimates available".into())
            })?
        };

        debug!(target_blocks, sat_per_vbyte, "fee estimate");

        Ok(FeeEstimate {
            target_blocks,
            sat_per_vbyte,
        })
    }

    #[instrument(skip(self))]
    async fn is_tx_confirmed(
        &self,
        txid: &str,
        min_confirmations: u32,
    ) -> Result<bool, ChainError> {
        let tx: EsploraTx = self
            .get_json(&format!("/tx/{txid}"))
            .await
            .map_err(|e| ChainError::Backend(format!("tx lookup {txid}: {e}")))?;

        if !tx.status.confirmed {
            return Ok(false);
        }

        // If we need to check confirmations, compare block heights
        if min_confirmations > 1 {
            if let Some(block_height) = tx.status.block_height {
                let tip_height = self.get_block_height().await?;
                let confirmations = tip_height.saturating_sub(block_height) + 1;
                return Ok(confirmations >= min_confirmations as u64);
            }
            return Ok(false);
        }

        Ok(true)
    }

    async fn is_synced(&self) -> bool {
        self.get_block_height().await.is_ok()
    }

    async fn is_synced_with_height(&self, _height: u64) -> bool {
        // This backend defines sync as availability of a tip. The caller's
        // successful bounded-age height read already established that,
        // unless the source has since been refused.
        self.network
            .as_ref()
            .is_none_or(|gate| gate.refusal().is_ok())
    }
}

#[cfg(test)]
#[path = "tests/esplora.rs"]
mod tests;
