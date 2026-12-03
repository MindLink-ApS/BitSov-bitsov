//! On-chain money needs a live chain tip. With the chain source down, a live
//! channel open and an on-chain send are refused as `not_ready` with reason
//! `chain_unavailable` before the wallet is called and before any operation
//! row is written. A channel-open preview does not need the tip.
mod common;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use konsensus_api::state::AppState;
use konsensus_core::traits::{chain::ChainProvider, lightning::*};
use konsensus_storage::{SqliteStorage, Storage};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tower::ServiceExt;

const PEER: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OP: &str = "0b7d3c1e-58a4-4f2e-9c6d-1a2b3c4d5e6f";
const SEND_ID: &str = "7e9f2a41-3b6c-4d8e-a1f0-5c2b9d8e7f61";
const ADDRESS: &str = "bcrt1qstubfundingaddress0000000000000000000000";

/// Counts every wallet call that could reserve or move on-chain funds.
#[derive(Default)]
struct Wallet {
    opens: AtomicUsize,
    sends: AtomicUsize,
    quotes: AtomicUsize,
}

impl Wallet {
    fn money_calls(&self) -> usize {
        self.opens.load(Ordering::SeqCst) + self.sends.load(Ordering::SeqCst)
    }
    fn opened(&self) -> Result<ChannelOpenResult, LightningError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(ChannelOpenResult {
            user_channel_id: Some("1".into()),
            funding_txo: None,
            channel_id: "01".repeat(32),
            funding_txid: Some("ab".repeat(32)),
            status: ChannelOpenStatus::Opening,
            funding_fee: None,
        })
    }
}

#[async_trait]
impl LightningProvider for Wallet {
    async fn create_invoice(&self, a: u64, d: &str, e: u32) -> Result<Invoice, LightningError> {
        StubLightning.create_invoice(a, d, e).await
    }
    async fn pay_invoice(&self, i: &str) -> Result<PaymentDetails, LightningError> {
        StubLightning.pay_invoice(i).await
    }
    async fn get_payment_status(&self, h: &str) -> Result<PaymentDetails, LightningError> {
        StubLightning.get_payment_status(h).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(0)
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn money_ready(&self) -> bool {
        true
    }
    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        Ok(Vec::new())
    }
    async fn funding_fee_quote(
        &self,
        options: FundingOptions,
    ) -> Result<FundingFeeEstimate, LightningError> {
        self.quotes.fetch_add(1, Ordering::SeqCst);
        Ok(FundingFeeEstimate {
            priority: options.priority,
            confirmation_target_blocks: 12,
            expected_confirmation_minutes: 120,
            estimated_fee_rate_sat_per_vb: 6.0,
            max_funding_fee_sats: options.max_funding_fee_sats,
        })
    }
    async fn open_channel_with_status(
        &self,
        _peer: &str,
        _addr: &str,
        _amount: u64,
        _announce: bool,
        _rate: Option<f32>,
    ) -> Result<ChannelOpenResult, LightningError> {
        self.opened()
    }
    async fn open_channel_with_funding(
        &self,
        _peer: &str,
        _addr: &str,
        _amount: u64,
        _announce: bool,
        _options: FundingOptions,
        _push_msat: Option<u64>,
    ) -> Result<ChannelOpenResult, LightningError> {
        self.opened()
    }
    async fn send_onchain(
        &self,
        _address: &str,
        _amount: u64,
        _rate: Option<f32>,
    ) -> Result<String, LightningError> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        Ok("cd".repeat(32))
    }
}

struct Node {
    wallet: Arc<Wallet>,
    storage: Arc<dyn Storage>,
    app: axum::Router,
    auth: String,
}

async fn node(chain: Arc<dyn ChainProvider>) -> Node {
    let wallet = Arc::new(Wallet::default());
    let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::in_memory().await.unwrap());
    let base = test_state_with_lightning_and_storage(wallet.clone(), storage.clone());
    let state = Arc::new(AppState {
        chain,
        ..(*base).clone()
    });
    let auth = auth_header(&state);
    Node {
        wallet,
        storage,
        app: test_router(state),
        auth,
    }
}

async fn post(node: &Node, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = node
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("authorization", &node.auth)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"text": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

fn open_body(extra: Value) -> Value {
    let mut body = json!({"peer_pubkey": PEER, "peer_addr": "127.0.0.1:9735", "amount_sats": 50000});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

fn send_body(request_id: Option<&str>) -> Value {
    let mut body = json!({"address": ADDRESS, "amount_sats": 10_000, "fee_rate_sat_per_vb": 5.0});
    if let Some(id) = request_id {
        body["request_id"] = json!(id);
    }
    body
}

const OPEN: &str = "/api/v1/payments/open-channel";
const SEND: &str = "/api/v1/payments/send-onchain";

fn down_chains() -> Vec<Arc<TipDownChain>> {
    vec![Arc::new(TipDownChain::down()), Arc::new(TipDownChain::zero())]
}

#[tokio::test]
async fn channel_open_without_a_live_tip_is_refused_before_the_wallet() {
    for chain in down_chains() {
        for extra in [
            json!({}),
            json!({"funding_priority": "fast"}),
            json!({"operation_id": OP}),
            json!({"operation_id": OP, "push_sats": 1000}),
        ] {
            let node = node(chain.clone()).await;
            let reads = chain.reads();
            let (status, body) = post(&node, OPEN, open_body(extra.clone())).await;
            assert_chain_not_ready(status.as_u16(), &body);
            assert!(chain.reads() > reads, "the tip was read: {extra}");
            assert_eq!(node.wallet.money_calls(), 0, "no open dispatched: {extra}");
            assert!(
                node.storage
                    .get_channel_open_operation(OP)
                    .await
                    .unwrap()
                    .is_none(),
                "no operation row: {extra}"
            );
        }
    }
}

#[tokio::test]
async fn refused_open_with_operation_id_can_retry_once_the_tip_returns() {
    // Down for the first open, up for the retry with the same operation id.
    let chain = Arc::new(TipDownChain::down());
    let node = node(chain.clone()).await;
    let (status, body) = post(&node, OPEN, open_body(json!({"operation_id": OP}))).await;
    assert_chain_not_ready(status.as_u16(), &body);
    chain.ok_reads.store(usize::MAX, Ordering::SeqCst);
    let (status, body) = post(&node, OPEN, open_body(json!({"operation_id": OP}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(node.wallet.opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn channel_open_preview_does_not_need_the_tip() {
    for chain in down_chains() {
        let node = node(chain).await;
        let (status, body) = post(&node, OPEN, open_body(json!({"dry_run": true}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "preview", "{body}");
        assert_eq!(node.wallet.quotes.load(Ordering::SeqCst), 1);
        assert_eq!(node.wallet.money_calls(), 0);
    }
}

#[tokio::test]
async fn onchain_send_without_a_live_tip_is_refused_before_the_wallet() {
    for chain in down_chains() {
        for request_id in [None, Some(SEND_ID)] {
            let node = node(chain.clone()).await;
            let reads = chain.reads();
            let (status, body) = post(&node, SEND, send_body(request_id)).await;
            assert_chain_not_ready(status.as_u16(), &body);
            assert!(chain.reads() > reads, "the tip was read");
            assert_eq!(node.wallet.money_calls(), 0, "no send dispatched");
            assert!(
                node.storage
                    .get_channel_open_operation(&format!("send-onchain:{SEND_ID}"))
                    .await
                    .unwrap()
                    .is_none(),
                "no operation row"
            );
        }
    }
}

#[tokio::test]
async fn refused_send_with_request_id_can_retry_once_the_tip_returns() {
    let chain = Arc::new(TipDownChain::down());
    let node = node(chain.clone()).await;
    let (status, body) = post(&node, SEND, send_body(Some(SEND_ID))).await;
    assert_chain_not_ready(status.as_u16(), &body);
    chain.ok_reads.store(usize::MAX, Ordering::SeqCst);
    let (status, body) = post(&node, SEND, send_body(Some(SEND_ID))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(node.wallet.sends.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn healthy_tip_still_opens_and_sends() {
    let node = node(Arc::new(StubChain)).await;
    for extra in [json!({}), json!({"operation_id": OP})] {
        let (status, body) = post(&node, OPEN, open_body(extra)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(node.wallet.opens.load(Ordering::SeqCst), 2);
    for request_id in [None, Some(SEND_ID)] {
        let (status, body) = post(&node, SEND, send_body(request_id)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(node.wallet.sends.load(Ordering::SeqCst), 2);
}
