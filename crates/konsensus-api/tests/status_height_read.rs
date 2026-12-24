//! The status screens' block height against a source that limits requests and
//! then answers slowly.

mod common;
use common::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use tower::ServiceExt;

use konsensus_api::state::AppState;
use konsensus_chain::{EsploraConfig, EsploraProvider, FreshTip};
use konsensus_core::traits::chain::{
    BlockHeader, ChainError, ChainProvider, FeeEstimate, TrustLevel,
};
use tokio::time::Instant;

const HASH: &str = "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72f8804bf";

/// Answers the first request with 429 and every later one after 1.5 s.
#[derive(Default)]
struct Source {
    height_requests: AtomicUsize,
}

async fn source() -> (String, Arc<Source>) {
    let source = Arc::new(Source::default());
    let seen = source.clone();
    let app = axum::Router::new().fallback(move |request: Request<Body>| {
        let seen = seen.clone();
        async move {
            let path = request.uri().path().to_owned();
            if path == "/api/blocks/tip/height"
                && seen.height_requests.fetch_add(1, Ordering::SeqCst) == 0
            {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            match path.as_str() {
                "/api/blocks/tip/height" => "850000".into_response(),
                "/api/block-height/850000" => HASH.into_response(),
                "/api/fee-estimates" => r#"{"1": 2.0}"#.into_response(),
                _ => format!(
                    r#"{{"id":"{HASH}","height":850000,"timestamp":1719500000,"bits":386089019,"nonce":1,"difficulty":1.0}}"#
                )
                .into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, source)
}

fn provider(url: &str) -> Arc<dyn ChainProvider> {
    Arc::new(
        EsploraProvider::new(EsploraConfig {
            api_url: url.into(),
            trust_level: TrustLevel::ServerTrust,
            timeout_secs: 20,
        })
        .unwrap(),
    )
}

fn state_on(chain: Arc<dyn ChainProvider>) -> Arc<AppState> {
    let mut state = (*test_state()).clone();
    state.chain = chain;
    Arc::new(state)
}

async fn polled(state: &Arc<AppState>, uri: &str) -> Option<u64> {
    let mut request = Request::builder().uri(uri);
    if uri.ends_with("status") {
        request = request.header("authorization", auth_header(state));
    }
    let request = request.body(Body::empty()).unwrap();
    let response = test_router(state.clone()).oneshot(request).await.unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["block_height"].as_u64()
}

/// The polls get the one request that the limiter admits after its pause. They
/// must let it end: cancelled, it closes the source for the wallet once more.
#[tokio::test(flavor = "multi_thread")]
async fn status_polls_do_not_hold_the_wallet_back_after_a_429() {
    let (url, source) = source().await;
    // The wallet shares the limiter of its endpoint with the height read.
    let wallet = provider(&url);
    let state = state_on(FreshTip::wrap(provider(&url), Some("regtest")));
    assert_eq!(polled(&state, "/api/v1/health").await, None);
    assert!(
        wallet.estimate_fee(1).await.is_err(),
        "paused for ten seconds"
    );

    let polls = tokio::spawn({
        let state = state.clone();
        async move {
            let mut last = None;
            for _ in 0..20 {
                let next = tokio::time::sleep(Duration::from_secs(1));
                last = polled(&state, "/api/v1/health").await;
                next.await;
            }
            last
        }
    });
    // The first admitted request started at ten seconds and took 1.5.
    tokio::time::sleep(Duration::from_secs(15)).await;
    wallet
        .estimate_fee(1)
        .await
        .expect("a status poll must not start a new pause");
    assert_eq!(polls.await.unwrap(), Some(850_000), "the read got its end");
    assert_eq!(
        source.height_requests.load(Ordering::SeqCst),
        2,
        "the one that was limited and one read for all the polls"
    );
}

/// A tip that takes `delay_ms` to read. Counts reads, and those not finished.
#[derive(Default)]
struct SlowTip {
    delay_ms: u64,
    reads: AtomicUsize,
    open: Arc<AtomicUsize>,
    most_open: AtomicUsize,
}

struct Open(Arc<AtomicUsize>);
impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl ChainProvider for SlowTip {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::ServerTrust
    }
    async fn get_block_height(&self) -> Result<u64, ChainError> {
        let read = self.reads.fetch_add(1, Ordering::SeqCst) as u64;
        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        let _open = Open(self.open.clone());
        self.most_open.fetch_max(open, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        Ok(850_000 + read)
    }
    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        Err(ChainError::BlockNotFound(height))
    }
    async fn estimate_fee(&self, _: u32) -> Result<FeeEstimate, ChainError> {
        Err(ChainError::NotAvailable("not asked".into()))
    }
    async fn is_tx_confirmed(&self, _: &str, _: u32) -> Result<bool, ChainError> {
        Ok(false)
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

fn slow_tip(delay_ms: u64) -> Arc<SlowTip> {
    Arc::new(SlowTip {
        delay_ms,
        ..Default::default()
    })
}

#[tokio::test(start_paused = true)]
async fn polls_share_one_read_and_wait_a_second_at_most() {
    let chain = slow_tip(2_500);
    let state = state_on(chain.clone());
    let started = Instant::now();
    let polls = (0..20).map(|i| {
        let uri = ["/api/v1/health", "/api/v1/status"][i % 2];
        polled(&state, uri)
    });
    let shown = futures::future::join_all(polls).await;
    assert!(shown.iter().all(Option::is_none));
    assert!(started.elapsed() < Duration::from_millis(1_200));
    assert_eq!(chain.reads.load(Ordering::SeqCst), 1);

    // Still running: these wait for the same read and get its answer.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(polled(&state, "/api/v1/health").await, Some(850_000));
    assert_eq!(chain.reads.load(Ordering::SeqCst), 1);

    // An ended read is not shown again. The provider is asked for a new one.
    assert_eq!(polled(&state, "/api/v1/status").await, None);
    assert_eq!(chain.reads.load(Ordering::SeqCst), 2);
    assert_eq!(chain.most_open.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_read_that_hangs_is_given_up_and_a_later_poll_starts_a_new_one() {
    let chain = slow_tip(3_600_000);
    let state = state_on(chain.clone());
    assert_eq!(polled(&state, "/api/v1/health").await, None);
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(chain.open.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(chain.open.load(Ordering::SeqCst), 0);
    assert_eq!(polled(&state, "/api/v1/health").await, None);
    assert_eq!(chain.reads.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn the_read_ends_with_the_api_state() {
    let chain = slow_tip(3_600_000);
    let state = state_on(chain.clone());
    assert_eq!(polled(&state, "/api/v1/health").await, None);
    assert_eq!(chain.open.load(Ordering::SeqCst), 1);
    drop(state);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(chain.open.load(Ordering::SeqCst), 0);
}
