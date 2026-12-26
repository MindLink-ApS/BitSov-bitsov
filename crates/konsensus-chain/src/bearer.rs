//! File-backed OAuth client credentials. Secrets and responses never enter diagnostics.
use esplora_client::r#async::HttpTransport;
use rand::RngExt;
use reqwest::{
    header::{HeaderValue, AUTHORIZATION},
    Client, RequestBuilder, Response,
};
use serde::Deserialize;
use std::{fmt, io::Read, path::Path, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Credentials {
    token_url: String,
    client_id: String,
    client_secret: String,
}

/// Intentionally carries neither OS/parser errors nor credential file contents/paths.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CredentialsError(&'static str);

struct Token {
    header: HeaderValue,
    refresh_at: Instant,
    generation: u64,
}

const TOKEN_TIMEOUT: Duration = Duration::from_secs(4);

/// Bound on a request sent without its own timeout. The authentication
/// client sets none, so this keeps every request bounded.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct TokenCache {
    token: Option<Token>,
    retry_at: Option<Instant>,
    generation: u64,
}

/// Shared in-memory token cache; refresh is serialized across concurrent requests.
pub struct BearerAuth {
    credentials: Credentials,
    client: Client,
    token: Mutex<TokenCache>,
    #[cfg(test)]
    wire: Option<Arc<dyn HttpTransport>>,
}
impl fmt::Debug for BearerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerAuth([REDACTED])")
    }
}
fn unavailable() -> esplora_client::Error {
    esplora_client::Error::HttpResponse {
        status: 503,
        message: "chain source unavailable".into(),
    }
}

impl BearerAuth {
    /// Require a regular file owned by the current uid with exactly mode 0600.
    /// Inspect the opened descriptor, not a separate path stat; refuse symlinks.
    pub fn from_file(path: &Path) -> Result<Arc<Self>, CredentialsError> {
        #[cfg(unix)]
        let mut file = {
            use rustix::fs::{open, Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let fd = open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| {
                CredentialsError(
                    "cannot open chain credentials file (requires owner-only 0600 regular file)",
                )
            })?;
            let file = std::fs::File::from(fd);
            let metadata = file
                .metadata()
                .map_err(|_| CredentialsError("cannot inspect chain credentials file"))?;
            if !metadata.is_file()
                || metadata.mode() & 0o7777 != 0o600
                || metadata.uid() != rustix::process::geteuid().as_raw()
            {
                return Err(CredentialsError(
                    "chain credentials file must be owned by this user and have mode 0600",
                ));
            }
            file
        };
        #[cfg(not(unix))]
        return Err(CredentialsError(
            "owner-only 0600 credentials files require Unix",
        ));
        #[cfg(unix)]
        {
            let mut contents = Zeroizing::new(String::new());
            (&mut file)
                .take(65537)
                .read_to_string(&mut contents)
                .map_err(|_| CredentialsError("cannot read chain credentials file"))?;
            if contents.len() > 65536 {
                return Err(CredentialsError("chain credentials file too large"));
            }
            let credentials: Credentials = toml::from_str(&contents)
                .map_err(|_| CredentialsError("invalid chain credentials TOML"))?;
            validate_url(&credentials.token_url)?;
            if credentials.client_id.is_empty() || credentials.client_secret.is_empty() {
                return Err(CredentialsError("chain credentials must be nonempty"));
            }
            let client = Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|_| CredentialsError("cannot build chain authentication client"))?;
            Ok(Arc::new(Self {
                credentials,
                client,
                token: Mutex::new(TokenCache::default()),
                #[cfg(test)]
                wire: None,
            }))
        }
    }

    async fn send(&self, request: RequestBuilder) -> Result<Response, esplora_client::Error> {
        let mut request = request.build().map_err(|_| unavailable())?;
        request.timeout_mut().get_or_insert(DEFAULT_REQUEST_TIMEOUT);
        // Always use OUR no-redirect client, including requests built by LDK.
        #[cfg(test)]
        if let Some(wire) = &self.wire {
            return wire
                .execute(RequestBuilder::from_parts(self.client.clone(), request))
                .await;
        }
        self.client
            .execute(request)
            .await
            .map_err(|_| unavailable())
    }

    async fn header(
        &self,
        rejected_generation: Option<u64>,
    ) -> Result<(HeaderValue, u64), esplora_client::Error> {
        let mut cached = self.token.lock().await;
        if let Some(token) = cached.token.as_ref() {
            if Instant::now() < token.refresh_at && rejected_generation != Some(token.generation) {
                return Ok((token.header.clone(), token.generation));
            }
        }
        if cached.retry_at.is_some_and(|until| Instant::now() < until) {
            return Err(unavailable());
        }
        // A failed refresh must never cause reuse of a rejected/expiring token.
        cached.token = None;
        let backoff = Duration::from_millis(rand::rng().random_range(1_000..=3_000));
        // Also cover cancellation while the POST/body is in flight. Waiters never
        // sleep through a cooldown: they immediately take the caller's fallback.
        cached.retry_at = Some(Instant::now() + TOKEN_TIMEOUT + backoff);
        let generation = cached.generation + 1;
        match self.fetch_token(generation).await {
            Ok(token) => {
                let header = token.header.clone();
                cached.token = Some(token);
                cached.generation = generation;
                cached.retry_at = None;
                Ok((header, generation))
            }
            Err(error) => {
                cached.retry_at = Some(Instant::now() + backoff);
                Err(error)
            }
        }
    }

    async fn fetch_token(&self, generation: u64) -> Result<Token, esplora_client::Error> {
        let started = Instant::now();
        let response = self
            .send(
                self.client
                    .post(&self.credentials.token_url)
                    .timeout(TOKEN_TIMEOUT)
                    .form(&[
                        ("client_id", self.credentials.client_id.as_str()),
                        ("client_secret", self.credentials.client_secret.as_str()),
                        ("grant_type", "client_credentials"),
                        ("scope", "openid"),
                    ]),
            )
            .await
            .map_err(|_| unavailable())?;
        if !response.status().is_success() {
            return Err(unavailable());
        }
        #[derive(Deserialize)]
        struct Reply {
            access_token: String,
            expires_in: u64,
        }
        let body = Zeroizing::new(response.bytes().await.map_err(|_| unavailable())?.to_vec());
        let reply: Reply = serde_json::from_slice(&body).map_err(|_| unavailable())?;
        let secret = Zeroizing::new(reply.access_token);
        if secret.is_empty() || reply.expires_in == 0 {
            return Err(unavailable());
        }
        let value = Zeroizing::new(format!("Bearer {}", secret.as_str()));
        let mut header = HeaderValue::from_str(&value).map_err(|_| unavailable())?;
        header.set_sensitive(true);
        let lifetime = Duration::from_secs(reply.expires_in);
        // Refresh 30 seconds early for the provider's 300s tokens; handle short TTLs too.
        let margin = Duration::from_secs(30).min(lifetime / 10);
        let refresh_at = started
            .checked_add(lifetime - margin)
            .ok_or_else(unavailable)?;
        if refresh_at <= Instant::now() {
            return Err(unavailable());
        }
        Ok(Token {
            header,
            refresh_at,
            generation,
        })
    }

    /// Attach live credentials only to this explicit source. Redirects are never followed.
    pub fn transport(
        self: &Arc<Self>,
        endpoint: &str,
    ) -> Result<Arc<BearerTransport>, CredentialsError> {
        validate_url(endpoint)?;
        Ok(Arc::new(BearerTransport {
            auth: self.clone(),
            endpoint: reqwest::Url::parse(endpoint)
                .expect("validated URL")
                .as_str()
                .trim_end_matches('/')
                .into(),
        }))
    }
}

fn validate_url(value: &str) -> Result<(), CredentialsError> {
    let url = reqwest::Url::parse(value)
        .map_err(|_| CredentialsError("invalid authenticated chain URL"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(CredentialsError(
            "authenticated chain URLs require HTTPS without userinfo, query or fragment",
        ));
    }
    Ok(())
}

/// Redacted transport usable by both konsensus and every cloned LDK Esplora client.
pub struct BearerTransport {
    auth: Arc<BearerAuth>,
    endpoint: String,
}
impl fmt::Debug for BearerTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerTransport([REDACTED])")
    }
}
impl HttpTransport for BearerTransport {
    fn redact_errors(&self) -> bool {
        true
    }
    fn execute(
        &self,
        request: RequestBuilder,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Response, esplora_client::Error>> + Send + '_>,
    > {
        Box::pin(async move {
            let built = request.build().map_err(|_| unavailable())?;
            let url = built.url().as_str();
            if !url.starts_with(&format!("{}/", self.endpoint)) {
                return Err(unavailable());
            }
            let request = RequestBuilder::from_parts(self.auth.client.clone(), built);
            let (header, generation) = self.auth.header(None).await?;
            let retry = request.try_clone().ok_or_else(unavailable)?;
            let mut response = self
                .auth
                .send(request.header(AUTHORIZATION, header))
                .await?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                let (header, _) = self.auth.header(Some(generation)).await?;
                response = self.auth.send(retry.header(AUTHORIZATION, header)).await?;
            }
            if !response.status().is_success() {
                // Preserve 404 semantics without exposing an error body that could echo auth.
                let mut sanitized = http::Response::builder().status(response.status());
                if let Some(retry_after) = response.headers().get(reqwest::header::RETRY_AFTER) {
                    sanitized = sanitized.header(reqwest::header::RETRY_AFTER, retry_after);
                }
                return Ok(sanitized
                    .body(String::new())
                    .map_err(|_| unavailable())?
                    .into());
            }
            Ok(response)
        })
    }
}

#[cfg(all(test, unix))]
#[path = "tests/bearer.rs"]
pub(crate) mod tests;

/// Whether a source refused a broadcast only because it, or the chain, already
/// has the transaction. The text is read here and never kept or logged.
async fn already_known(response: Response) -> bool {
    match crate::network::read_limited_text(response, 1024).await {
        Ok(text) => says_known(&text),
        Err(_) => false,
    }
}
/// Core's own words for it, which Electrum and Esplora servers pass on.
pub(crate) fn says_known(text: &str) -> bool {
    [
        "txn-already-known",
        "txn-already-in-mempool",
        "already in utxo set",
        "already in block chain",
        "\"code\":-27",
    ]
    .iter()
    .any(|reason| text.contains(reason))
}
/// Why a source did not take a transaction, in words of this program. Its own text
/// is read here and never kept or logged.
pub(crate) fn why_refused(text: &str) -> &'static str {
    let says = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if says(&["fee not met", "insufficient fee", "insufficient priority"]) {
        "the fee is too low for this server now"
    } else if says(&["missingorspent", "missing-inputs", "Missing inputs"]) {
        "a coin of it is spent or not known there"
    } else {
        "it gave a reason that is not known here"
    }
}
/// What a broadcast answers here instead of such a refusal.
pub(crate) const KNOWN: &str = "txn-already-known";

/// How long a source that failed is tried last: doubled on each failure, from
/// the first value up to the second.
const FIRST_PAUSE: Duration = Duration::from_secs(10);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);
/// Without a failure for this long, the next pause is the first one again.
const PAUSE_MEMORY: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Pause {
    failures: u32,
    failed_at: Option<Instant>,
    until: Option<Instant>,
}

struct Endpoint {
    url: String,
    limiter: Arc<esplora_client::rate_limit::RateLimitedTransport>,
    /// Shown to be on the configured network. Never used before that.
    verified: std::sync::atomic::AtomicBool,
    /// Seen on another network. Never used again in this process.
    banned: std::sync::atomic::AtomicBool,
    pause: std::sync::Mutex<Pause>,
}

impl Endpoint {
    fn usable(&self) -> bool {
        use std::sync::atomic::Ordering::Acquire;
        self.verified.load(Acquire) && !self.banned.load(Acquire)
    }

    fn failed(&self) {
        let mut pause = self.pause.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        // Requests in flight together belong to one failure.
        if pause.until.is_some_and(|until| now < until) {
            return;
        }
        pause.failures = pause.failures.saturating_add(1);
        pause.failed_at = Some(now);
        let length = FIRST_PAUSE * (1 << (pause.failures - 1).min(5));
        pause.until = Some(now + length.min(LONGEST_PAUSE));
    }

    fn succeeded(&self) {
        let mut pause = self.pause.lock().unwrap_or_else(|p| p.into_inner());
        pause.until = None;
        if pause
            .failed_at
            .is_some_and(|failed| failed.elapsed() >= PAUSE_MEMORY)
        {
            *pause = Pause::default();
        }
    }

    fn paused_for(&self) -> Duration {
        let pause = self.pause.lock().unwrap_or_else(|p| p.into_inner());
        pause.until.map_or(Duration::ZERO, |until| {
            until.saturating_duration_since(Instant::now())
        })
    }
}

/// LDK's live primary + explicit fallback transport. Each endpoint keeps its own
/// shared 429 admission state; only an authenticated primary receives OAuth
/// credentials.
///
/// A source that fails is tried last for a while, whatever the reason. That
/// pause only orders the sources: with no better one left it is asked anyway,
/// so a computer that was offline is not kept waiting. An HTTP 429 cooldown is
/// different, it holds back every request to that source until it ends.
pub struct BearerFailover {
    /// Present when the primary needs credentials.
    primary: Option<Arc<BearerTransport>>,
    endpoints: Vec<Endpoint>,
    active: std::sync::atomic::AtomicUsize,
    failed: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    wire: Option<Arc<dyn HttpTransport>>,
}
impl fmt::Debug for BearerFailover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerFailover([REDACTED])")
    }
}
impl BearerFailover {
    /// Build from only the operator's existing LDK fallback list.
    pub fn new(
        auth: Arc<BearerAuth>,
        primary: &str,
        fallbacks: Vec<String>,
    ) -> Result<Arc<Self>, CredentialsError> {
        let primary = auth.transport(primary)?;
        let url = primary.endpoint.clone();
        Self::build(Some(primary), url, fallbacks, |_| true)
    }

    /// Requests keep the primary's URL as their routing prefix but go only to
    /// the fallbacks, without credentials. For a start where the primary has
    /// not shown its network and the fallbacks have.
    pub fn fallbacks_only(
        auth: Arc<BearerAuth>,
        primary: &str,
        fallbacks: Vec<String>,
    ) -> Result<Arc<Self>, CredentialsError> {
        let primary = auth.transport(primary)?;
        let url = primary.endpoint.clone();
        Self::build(Some(primary), url, fallbacks, |index| index > 0)
    }

    /// Two sources without credentials. `verified` says which of them has shown
    /// the configured network; [`Self::verified`] admits the other one later.
    /// Fails for a URL that carries a login, query or fragment and for two that
    /// are the same, which leaves nothing to switch between.
    pub fn without_credentials(
        primary: &str,
        fallback: &str,
        verified: [bool; 2],
    ) -> Result<Arc<Self>, CredentialsError> {
        let transport = Self::build(None, primary.to_owned(), vec![fallback.to_owned()], |i| {
            verified[i]
        })?;
        if transport.endpoints.len() != 2 {
            return Err(CredentialsError("no second chain source to switch to"));
        }
        Ok(transport)
    }

    fn build(
        primary: Option<Arc<BearerTransport>>,
        primary_url: String,
        fallbacks: Vec<String>,
        verified: impl Fn(usize) -> bool,
    ) -> Result<Arc<Self>, CredentialsError> {
        let mut endpoints: Vec<Endpoint> = Vec::new();
        for endpoint in std::iter::once(primary_url).chain(fallbacks) {
            let url = reqwest::Url::parse(&endpoint)
                .map_err(|_| CredentialsError("invalid chain fallback URL"))?;
            if !matches!(url.scheme(), "https" | "http")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(CredentialsError("invalid chain fallback URL"));
            }
            let url = url.as_str().trim_end_matches('/').to_owned();
            if !endpoints.iter().any(|endpoint| endpoint.url == url) {
                endpoints.push(Endpoint {
                    limiter: esplora_client::rate_limit::RateLimitedTransport::shared(&url),
                    verified: verified(endpoints.len()).into(),
                    banned: false.into(),
                    pause: Default::default(),
                    url,
                });
            }
        }
        let active = usize::from(endpoints.len() > 1 && !verified(0));
        Ok(Arc::new(Self {
            primary,
            active: active.into(),
            endpoints,
            failed: false.into(),
            #[cfg(test)]
            wire: None,
        }))
    }

    fn index_of(&self, url: &str) -> Option<usize> {
        let url = reqwest::Url::parse(url).ok()?;
        let url = url.as_str().trim_end_matches('/');
        self.endpoints.iter().position(|e| e.url == url)
    }

    /// The source at `url` has shown the configured network. With credentials
    /// the sources of a start stay as they are.
    pub fn verified(&self, url: &str) {
        if let (None, Some(index)) = (&self.primary, self.index_of(url)) {
            self.endpoints[index]
                .verified
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// The source at `url` has shown another network.
    pub fn mismatched(&self, url: &str) {
        if let Some(index) = self.index_of(url) {
            self.wrong_network(index);
        }
    }

    /// Whether both the primary and a fallback may be used now.
    pub fn can_switch(&self) -> bool {
        self.sources().len() > 1
    }

    /// The primary answered, but not with data LDK can use: try it last.
    pub fn primary_unusable(&self) {
        self.endpoints[0].failed();
    }

    /// Host only, for truthful diagnostics after a live fallback.
    pub fn active_host(&self) -> Option<String> {
        reqwest::Url::parse(
            &self.endpoints[self.active.load(std::sync::atomic::Ordering::Relaxed)].url,
        )
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
    }

    async fn send(
        &self,
        index: usize,
        client: Client,
        attempt: reqwest::Request,
    ) -> Result<Response, esplora_client::Error> {
        if let Some(primary) = &self.primary {
            let attempt = RequestBuilder::from_parts(primary.auth.client.clone(), attempt);
            return if index == 0 {
                primary.execute(attempt).await
            } else {
                primary.auth.send(attempt).await
            };
        }
        #[cfg(test)]
        if let Some(wire) = &self.wire {
            return wire
                .execute(RequestBuilder::from_parts(client, attempt))
                .await;
        }
        client.execute(attempt).await.map_err(|_| unavailable())
    }
}
impl HttpTransport for BearerFailover {
    fn redact_errors(&self) -> bool {
        true
    }
    fn rate_limit_failure(&self) -> Option<esplora_client::rate_limit::ChainSyncFailure> {
        if !self.failed.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        self.endpoints
            .iter()
            .filter_map(|endpoint| endpoint.limiter.failure())
            .min_by_key(|f| f.since)
    }
    fn retry_delay(&self) -> Duration {
        if !self.failed.load(std::sync::atomic::Ordering::Relaxed) {
            return Duration::ZERO;
        }
        // After complete failure, wait for the earliest cooling endpoint.
        // Zero-delay endpoints just failed for another reason (e.g. OAuth).
        self.endpoints
            .iter()
            .filter(|endpoint| endpoint.usable())
            .map(|endpoint| endpoint.limiter.retry_delay())
            .filter(|delay| !delay.is_zero())
            .min()
            .unwrap_or_default()
    }
    fn sources(&self) -> Vec<usize> {
        let mut sources: Vec<usize> = (0..self.endpoints.len())
            .filter(|index| self.endpoints[*index].usable())
            .collect();
        // Stable: the primary comes first among equals.
        sources.sort_by_key(|index| {
            let endpoint = &self.endpoints[*index];
            (endpoint.limiter.retry_delay(), endpoint.paused_for())
        });
        sources
    }
    fn configured(&self) -> usize {
        self.endpoints.len()
    }
    fn wrong_network(&self, source: usize) {
        let Some(endpoint) = self.endpoints.get(source) else {
            return;
        };
        if !endpoint
            .banned
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            tracing::error!(
                source = if source == 0 { "primary" } else { "fallback" },
                "an esplora source is on another network; not using it again"
            );
        }
    }
    fn finished(&self, source: usize, ok: bool) {
        match self.endpoints.get(source) {
            Some(endpoint) if ok => endpoint.succeeded(),
            Some(endpoint) => endpoint.failed(),
            None => {}
        }
    }
    fn execute(
        &self,
        request: RequestBuilder,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Response, esplora_client::Error>> + Send + '_>,
    > {
        // Read here: the caller's binding belongs to the task that asks.
        let bound = esplora_client::source::current();
        Box::pin(async move {
            let (client, request) = request.build_split();
            let request = request.map_err(|_| unavailable())?;
            let suffix = request
                .url()
                .as_str()
                .strip_prefix(&format!("{}/", self.endpoints[0].url))
                .ok_or_else(unavailable)?
                .trim_start_matches('/');
            let broadcast = request.method() == reqwest::Method::POST;
            let mut rate_limited = false;
            // Prefer the first source's HTTP status if all fail. Never retain
            // response bodies or transport errors, which may contain credentials.
            let mut upstream_status = None;
            let sources = bound.map_or_else(|| self.sources(), |source| vec![source]);
            for &index in &sources {
                // Work bound to a source ends with it: no answer after a ban.
                let Some(endpoint) = self.endpoints.get(index).filter(|e| e.usable()) else {
                    continue;
                };
                if broadcast
                    && !endpoint.limiter.retry_delay().is_zero()
                    && sources.iter().any(|&other| {
                        other != index && self.endpoints[other].limiter.retry_delay().is_zero()
                    })
                {
                    rate_limited = true;
                    continue;
                }
                let mut attempt = request.try_clone().ok_or_else(unavailable)?;
                *attempt.url_mut() = reqwest::Url::parse(&format!("{}/{suffix}", endpoint.url))
                    .map_err(|_| unavailable())?;
                attempt.headers_mut().remove(AUTHORIZATION);
                let response = endpoint
                    .limiter
                    .run(broadcast, || self.send(index, client.clone(), attempt))
                    .await;
                // Banned while it answered: the answer is not used either.
                if !endpoint.usable() {
                    continue;
                }
                // Bound work reports its own end through `finished`.
                let failed = || {
                    if bound.is_none() {
                        endpoint.failed();
                    }
                };
                match response {
                    Ok(response)
                        if response.status().is_success()
                            || response.status() == reqwest::StatusCode::NOT_FOUND =>
                    {
                        self.failed
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                        let previous = self
                            .active
                            .swap(index, std::sync::atomic::Ordering::Relaxed);
                        if previous != index {
                            tracing::warn!(
                                backend = "esplora",
                                trust_level = "third_party",
                                source = if index == 0 { "primary" } else { "fallback" },
                                // An unauthenticated source may be a private address.
                                host = self.primary.as_ref().and_then(|_| self.active_host()),
                                "LDK chain source changed"
                            );
                        }
                        if response.status() == reqwest::StatusCode::NOT_FOUND {
                            return Ok(http::Response::builder()
                                .status(404)
                                .body(String::new())
                                .map_err(|_| unavailable())?
                                .into());
                        }
                        return Ok(response);
                    }
                    Err(esplora_client::Error::HttpResponse { status: 429, .. }) => {
                        failed();
                        rate_limited = true
                    }
                    Ok(response) => {
                        let status = response.status();
                        // "Bad request" is an answer about the request.
                        if status != reqwest::StatusCode::BAD_REQUEST {
                            failed();
                        } else if broadcast && already_known(response).await {
                            self.failed
                                .store(false, std::sync::atomic::Ordering::Relaxed);
                            return Ok(http::Response::new(KNOWN.to_owned()).into());
                        }
                        upstream_status.get_or_insert(status.as_u16());
                    }
                    _ => failed(),
                }
            }
            self.failed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if rate_limited {
                Err(esplora_client::Error::HttpResponse {
                    status: 429,
                    message: "chain source rate limited".into(),
                })
            } else if let Some(status) = upstream_status {
                Err(esplora_client::Error::HttpResponse {
                    status,
                    message: "chain source request failed".into(),
                })
            } else {
                Err(unavailable())
            }
        })
    }
}
