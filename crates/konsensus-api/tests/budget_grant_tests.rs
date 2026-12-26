//! G1: budget-scoped, short-lived spend grants.
//!
//! Every paid path a paired client can reach is driven over the real router
//! with a paired token, and every assertion checks the **effect** — how many
//! payments the Lightning provider saw, and what the durable ledger says —
//! not only the status code. Each refusal has a positive control beside it, so
//! the suite cannot pass by refusing everything.
//!
//! No live node, wallet or data directory: temp directories, a counting
//! Lightning double, and loopback-free `oneshot` requests.

#![allow(dead_code)]

mod common;

#[path = "common/owner_console.rs"]
mod owner_console;
use owner_console::OwnerConsole;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use tower::ServiceExt;

use konsensus_api::auth::Scope;
use konsensus_api::control::{self, ControlContext, ControlRequest, ControlResponse};
use konsensus_api::pairing::{self, PairingService};
use konsensus_api::spend_budget::{BudgetRefusal, Charge, GrantTerms};
use konsensus_api::state::AppState;
use konsensus_core::traits::lightning::{
    Invoice, LightningError, LightningProvider, PaymentDetails, PaymentDirection, PaymentStatus,
};
use konsensus_core::types::NodeId;

use common::*;

/// The peer's Lightning pubkey, as the compose path keysends to it.
const PEER_LN: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_LN: &str = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

// ─── A Lightning double with selectable outcomes ───────────────────

const SETTLE: u8 = 0;
const UNKNOWN: u8 = 1;
const NOT_DISPATCHED: u8 = 2;
const FAILED: u8 = 3;

/// Counts every money-moving call and settles, loses, refuses or fails it.
#[derive(Default)]
struct Wallet {
    call_capacity: AtomicU64,
    other_channel_capacity: AtomicU64,
    /// Lightning key at the far end of the one channel; `PEER_LN` when unset.
    channel_peer: std::sync::Mutex<Option<String>>,
    pause_capacity: AtomicBool,
    capacity_entered: tokio::sync::Notify,
    capacity_resume: tokio::sync::Notify,
    fee: AtomicU64,
    /// Every routing-fee limit a payment was dispatched under, in order.
    fee_limits: std::sync::Mutex<Vec<u64>>,
    unknown_fee: AtomicBool,
    recover_preimage: AtomicBool,
    outgoing: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
    liquidity: std::sync::Mutex<Option<Arc<konsensus_lightning::liquidity::LiquidityClient>>>,
    mode: AtomicU8,
    pause_dispatch: AtomicBool,
    waiting: AtomicUsize,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    money: AtomicUsize,
    invoices: AtomicUsize,
    /// Principal that actually left (settled or unknown after dispatch).
    left_msat: AtomicU64,
    /// The wallet does not answer what became of a payment.
    status_fails: AtomicBool,
    /// Made when the wallet is asked for a payment.
    on_status: std::sync::Mutex<Option<std::path::PathBuf>>,
}

impl Wallet {
    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }
    fn money(&self) -> usize {
        self.money.load(Ordering::SeqCst)
    }
    fn left(&self) -> u64 {
        self.left_msat.load(Ordering::SeqCst)
    }
    async fn outcome(&self, amount_msat: u64) -> Result<PaymentDetails, LightningError> {
        if self.pause_dispatch.load(Ordering::SeqCst) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            self.resume.notified().await;
        }
        self.money.fetch_add(1, Ordering::SeqCst);
        // Yield so concurrent requests genuinely interleave around the debit.
        tokio::task::yield_now().await;
        let status = match self.mode.load(Ordering::SeqCst) {
            NOT_DISPATCHED => {
                return Err(LightningError::PaymentNotDispatched(
                    "local validation".into(),
                ))
            }
            UNKNOWN => {
                self.left_msat.fetch_add(amount_msat, Ordering::SeqCst);
                return Err(LightningError::Connection(
                    "response lost after dispatch".into(),
                ));
            }
            FAILED => PaymentStatus::Failed,
            _ => {
                self.left_msat.fetch_add(amount_msat, Ordering::SeqCst);
                PaymentStatus::Settled
            }
        };
        Ok(PaymentDetails {
            payment_hash: hex::encode(<sha2::Sha256 as sha2::Digest>::digest([0xcd; 32])),
            preimage: (status == PaymentStatus::Settled).then(|| "cd".repeat(32)),
            amount_msat,
            status,
            direction: PaymentDirection::Outgoing,
            timestamp: 1_700_000_000,
            memo: None,
            fee_msat: (!self.unknown_fee.load(Ordering::SeqCst))
                .then(|| self.fee.load(Ordering::SeqCst)),
        })
    }
}

#[async_trait]
impl LightningProvider for Wallet {
    async fn list_channels(&self) -> Result<Vec<konsensus_core::traits::lightning::ChannelInfo>, LightningError> {
        if self.pause_capacity.load(Ordering::SeqCst) {
            self.capacity_entered.notify_one();
            self.capacity_resume.notified().await;
        }
        let capacity = self.call_capacity.load(Ordering::SeqCst);
        let peer_pubkey = self.channel_peer.lock().unwrap().clone().unwrap_or_else(|| PEER_LN.into());
        let mut channels = vec![konsensus_core::traits::lightning::ChannelInfo {
            is_outbound: Some(true), is_announced: Some(false), is_channel_ready: Some(true),
            local_reserve_msat: Some(0), initial_push_msat: None, channel_id: "test-channel".into(),
            user_channel_id: None, funding_txo: None, peer_pubkey,
            capacity_msat: capacity, local_balance_msat: capacity, outbound_capacity_msat: Some(capacity),
            remote_balance_msat: 0, active: true, short_channel_id: None,
        }];
        let other_capacity = self.other_channel_capacity.load(Ordering::SeqCst);
        if other_capacity > 0 {
            let mut other = channels[0].clone();
            other.channel_id = "other-channel".into();
            other.peer_pubkey = OTHER_LN.into();
            other.capacity_msat = other_capacity;
            other.local_balance_msat = other_capacity;
            other.outbound_capacity_msat = Some(other_capacity);
            channels.push(other);
        }
        Ok(channels)
    }
    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.fee_limits.lock().unwrap().push(_cap);
        if self.fee.load(Ordering::SeqCst) > _cap {
            return Err(LightningError::PaymentNotDispatched(
                "route exceeds fee ceiling".into(),
            ));
        }
        self.keysend(dest, amount, memo).await
    }

    async fn quote_liquidity(
        &self,
        owner: &str,
        gross: u64,
        cap: u64,
    ) -> Result<konsensus_core::traits::liquidity::LiquidityQuote, LightningError> {
        let client = self.liquidity.lock().unwrap().clone().unwrap();
        client.quote(owner, gross, cap).await
    }
    fn liquidity_quote(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<konsensus_core::traits::liquidity::LiquidityQuote, LightningError> {
        self.liquidity
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .terms(owner, id)
    }
    async fn accept_liquidity(&self, owner: &str, id: &str) -> Result<Invoice, LightningError> {
        self.liquidity
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .accept(owner, id)
    }
    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        self.invoices.fetch_add(1, Ordering::SeqCst);
        StubLightning
            .create_invoice(amount_msat, description, expiry_secs)
            .await
    }
    async fn pay_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        _max_fee_msat: u64,
    ) -> Result<PaymentDetails, LightningError> {
        self.fee_limits.lock().unwrap().push(_max_fee_msat);
        if self.fee.load(Ordering::SeqCst) > _max_fee_msat {
            return Err(LightningError::PaymentNotDispatched(
                "route exceeds fee ceiling".into(),
            ));
        }
        let invoice = bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap();
        let mut paid = self.pay_invoice(bolt11).await?;
        paid.payment_hash = invoice.payment_hash().to_string();
        if paid.preimage.is_some() {
            // Keysend has its own proof.
            paid.preimage = preimage_of(&paid.payment_hash);
        }
        Ok(paid)
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        let amount = bolt11
            .parse::<lightning_invoice::Bolt11Invoice>()
            .ok()
            .and_then(|i| i.amount_milli_satoshis())
            .unwrap_or(0);
        let invoice = bolt11.parse::<lightning_invoice::Bolt11Invoice>().ok();
        // What it did not take on it does not know.
        if let Some(invoice) = invoice.as_ref().filter(|_| self.mode.load(Ordering::SeqCst) != NOT_DISPATCHED) {
            self.outgoing
                .lock()
                .unwrap()
                .insert(invoice.payment_hash().to_string(), amount);
        }
        self.outcome(amount).await
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        if self.status_fails.load(Ordering::SeqCst) {
            return Err(LightningError::Connection("no answer".into()));
        }
        if let Some(dir) = self.on_status.lock().unwrap().as_ref() {
            let _ = std::fs::create_dir(dir);
        }
        let amount = self.outgoing.lock().unwrap().get(hash).copied();
        if let Some(amount_msat) = amount {
            return Ok(PaymentDetails {
                payment_hash: hash.into(),
                preimage: self.recover_preimage.load(Ordering::SeqCst).then(|| preimage_of(hash)).flatten(),
                amount_msat,
                status: match self.mode.load(Ordering::SeqCst) {
                    FAILED => PaymentStatus::Failed,
                    UNKNOWN => PaymentStatus::InFlight,
                    _ => PaymentStatus::Settled,
                },
                direction: PaymentDirection::Outgoing,
                timestamp: 1_700_000_000,
                memo: None,
                fee_msat: Some(0),
            });
        }
        Err(LightningError::PaymentNotFound(hash.into()))
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        StubLightning.get_balance_msat().await
    }
    async fn keysend(
        &self,
        _dest: &str,
        amount_msat: u64,
        _memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        self.outcome(amount_msat).await
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn send_onchain(
        &self,
        _address: &str,
        _amount_sats: u64,
        _fee: Option<f32>,
    ) -> Result<String, LightningError> {
        if self.mode.load(Ordering::SeqCst) == NOT_DISPATCHED {
            return Err(LightningError::PaymentNotDispatched("local refusal".into()));
        }
        self.money.fetch_add(1, Ordering::SeqCst);
        if self.mode.load(Ordering::SeqCst) == UNKNOWN {
            return Err(LightningError::Backend(
                "not dispatched (untrusted backend text)".into(),
            ));
        }
        Ok("deadbeef".repeat(8))
    }
    async fn open_channel(
        &self,
        _peer: &str,
        _addr: &str,
        _amount_sats: u64,
        _announce: bool,
        _fee: Option<f32>,
    ) -> Result<String, LightningError> {
        if self.mode.load(Ordering::SeqCst) == NOT_DISPATCHED {
            return Err(LightningError::PaymentNotDispatched("local refusal".into()));
        }
        self.money.fetch_add(1, Ordering::SeqCst);
        if self.mode.load(Ordering::SeqCst) == UNKNOWN {
            return Err(LightningError::Connection(
                "response lost after dispatch".into(),
            ));
        }
        Ok("chan".into())
    }
    async fn close_channel(
        &self,
        _id: &str,
        _force: bool,
    ) -> Result<Option<String>, LightningError> {
        Err(LightningError::PaymentNotDispatched("local refusal".into()))
    }
}

// ─── Fixture: an owner-run node with one paired app ────────────────

struct Fx {
    state: Arc<AppState>,
    service: Arc<PairingService>,
    console: OwnerConsole,
    key: SigningKey,
    client_id: String,
    peer: NodeId,
    wallet: Arc<Wallet>,
    tmp: tempfile::TempDir,
}

fn open_owner_service(
    dir: &std::path::Path,
    fingerprint: &str,
    console: &OwnerConsole,
) -> Arc<PairingService> {
    Arc::new(
        PairingService::open(dir, fingerprint.to_string(), true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code(),
    )
}

async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let wallet = Arc::new(Wallet::default());
    let base = test_state_with_lightning(wallet.clone());
    let peer = setup_e2ee_session(&base.session_manager).await;
    let fingerprint = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let console = OwnerConsole::default();
    let service = open_owner_service(tmp.path(), &fingerprint, &console);
    let state = Arc::new(AppState {
        pairing: Some(Arc::clone(&service)),
        transport: Arc::new(ConnectedStubTransport::answering(vec![peer], &base)),
        data_dir: Some(tmp.path().to_path_buf()),
        ..(*base).clone()
    });
    state.peer_ln_pubkeys.lock().await.insert(
        peer,
        konsensus_api::state::PeerLightningKey::Verified(PEER_LN.into()),
    );
    // The contact's table, as sent on connect: tests below swap in transports
    // that answer no price query.
    contact_price_table(&state, peer).await;

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let outcome = service.request_pairing("desktop app", &pubkey).unwrap();
    let challenge =
        std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let sig = hex::encode(
        key.sign(&PairingService::proof_message(
            &outcome.pair_id,
            &pubkey,
            &challenge,
        ))
        .to_bytes(),
    );
    let client = service
        .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
        .unwrap();
    Fx {
        state,
        service,
        console,
        key,
        client_id: client.client_id,
        peer,
        wallet,
        tmp,
    }
}

impl Fx {
    /// Reopen the same data directory as a restarted node would.
    fn restart(&mut self) {
        let fingerprint = self.service.bound_fingerprint();
        self.service = open_owner_service(self.tmp.path(), &fingerprint, &self.console);
        self.state = Arc::new(AppState {
            pairing: Some(Arc::clone(&self.service)),
            ..(*self.state).clone()
        });
    }

    fn control(&self) -> ControlContext {
        ControlContext {
            service: Arc::clone(&self.service),
            identity_fingerprint: self.service.bound_fingerprint(),
            data_dir: self.tmp.path().to_path_buf(),
            mnemonic_path: self.tmp.path().join("mnemonic.txt"),
            replacement_guard: control::ReplacementGuard {
                layout: konsensus_api::bootstrap::DataDirLayout::new(self.tmp.path()),
                uses_identity_derived_keys: false,
                has_identity_passphrase: false,
            },
        }
    }

    async fn owner_confirm(&self, recipient: &str, max_total_msat: u64) -> (StatusCode, Value) {
        let owner = konsensus_api::auth::create_token(
            &self.state.identity.node_id().to_hex(),
            &self.state.jwt_secret,
            Scope::all(),
        )
        .unwrap();
        let op_id = self
            .service
            .grant_view_for(&self.client_id)
            .map(|g| g.op_id)
            .unwrap_or_default();
        self.call(
            "POST",
            "/api/v1/pair/first-contact-grant",
            Some(json!({
                "client_id": self.client_id, "grant_op_id": op_id,
                "recipient": recipient, "max_total_msat": max_total_msat,
            })),
            Some(&owner),
        )
        .await
    }

    /// Pair a second app with its own key; returns its client id and key.
    fn pair_another(&self, seed: u8) -> (String, SigningKey) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pubkey = hex::encode(key.verifying_key().to_bytes());
        // The window closed after the fixture's own pairing; the owner reopens it.
        self.service
            .open_pairing_window(std::time::Duration::from_secs(60));
        let outcome = self.service.request_pairing("second app", &pubkey).unwrap();
        let challenge = std::fs::read(
            self.service
                .dir()
                .join(format!("challenge-{}", outcome.pair_id)),
        )
        .unwrap();
        let sig = hex::encode(
            key.sign(&PairingService::proof_message(
                &outcome.pair_id,
                &pubkey,
                &challenge,
            ))
            .to_bytes(),
        );
        let client = self
            .service
            .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
            .unwrap();
        (client.client_id, key)
    }

    /// A paired token, freshly issued (so it carries whatever grant is live).
    async fn token(&self) -> String {
        self.token_as(&self.client_id, &self.key).await
    }

    async fn token_as(&self, client_id: &str, key: &SigningKey) -> String {
        let challenge = self.service.issue_token_challenge(client_id).unwrap();
        let sig = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
        let (status, body) = self
            .call(
                "POST",
                "/api/v1/pair/token",
                Some(json!({"client_id": client_id, "challenge": challenge, "signature": sig})),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().unwrap().to_string()
    }

    /// The app asks (optionally proposing a budget); the owner grants `terms`
    /// at the control socket with the console code. Returns a new token.
    async fn grant(&self, proposal: Option<Value>, terms: GrantTerms) -> String {
        self.grant_as(&self.client_id, &self.key, proposal, terms)
            .await
    }

    async fn grant_as(
        &self,
        client_id: &str,
        key: &SigningKey,
        proposal: Option<Value>,
        terms: GrantTerms,
    ) -> String {
        let read = self.token_as(client_id, key).await;
        let mut body = json!({"scopes": ["spend"]});
        if let Some(p) = proposal {
            body["budget"] = p;
        }
        let (status, op) = self
            .call(
                "POST",
                "/api/v1/pair/elevation-request",
                Some(body),
                Some(&read),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{op}");
        let op_id = op["op_id"].as_str().unwrap().to_string();
        let pending = self
            .service
            .snapshot()
            .pending_elevations
            .into_iter()
            .find(|e| e.op_id == op_id)
            .unwrap();
        let phrase = self
            .console
            .confirmation(&pairing::grant_confirmation_phrase(&pending));
        let resp = control::handle(
            &self.control(),
            ControlRequest::Grant {
                op_id,
                confirmation: phrase,
                terms,
            },
        );
        assert!(matches!(resp, ControlResponse::Ok { .. }), "{resp:?}");
        self.token_as(client_id, key).await
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        call(&self.state, method, uri, body, token).await
    }

    fn used(&self) -> u64 {
        self.service
            .reload_from_disk()
            .unwrap()
            .grants
            .first()
            .and_then(|g| g.budget.as_ref())
            .map(|b| b.used_msat)
            .unwrap_or(0)
    }

    async fn compose(&self, token: &str) -> (StatusCode, Value) {
        self.call(
            "POST",
            "/api/v1/messages/compose",
            Some(json!({"recipient": self.peer.to_hex(), "kind": 100, "plaintext": "hi"})),
            Some(token),
        )
        .await
    }

    async fn keysend(&self, token: &str, dest: &str, amount_msat: u64) -> (StatusCode, Value) {
        self.call(
            "POST",
            "/api/v1/payments/keysend",
            Some(json!({"request_id": rid(), "dest_pubkey": dest, "amount_msat": amount_msat})),
            Some(token),
        )
        .await
    }
}

async fn call(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut body = body;
    if uri == "/api/v1/messages/compose"
        || uri == "/api/v1/payments/pay"
        || uri == "/api/v1/payments/keysend"
        || (uri.starts_with("/api/v1/files/") && uri.ends_with("/send"))
    {
        if let Some(Value::Object(fields)) = &mut body {
            fields.entry("max_routing_fee_msat").or_insert(json!(0));
        }
    }
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let body = body
        .map(|b| Body::from(b.to_string()))
        .unwrap_or_else(Body::empty);
    let resp = test_router(state.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

fn rid() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn assert_budget_exceeded(status: StatusCode, body: &Value, reason: &str) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "budget_exceeded", "{body}");
    assert_eq!(body["reason"], reason, "{body}");
}

fn amountless_bolt11() -> String {
    use bitcoin::hashes::{sha256, Hash};
    use lightning_invoice::{Currency, InvoiceBuilder};
    InvoiceBuilder::new(Currency::BitcoinTestnet)
        .description("no amount".into())
        .payment_hash(sha256::Hash::from_slice(&[0u8; 32]).unwrap())
        .payment_secret(lightning_invoice::PaymentSecret([42u8; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(18)
        .build_signed(|hash| {
            let secp = secp256k1::Secp256k1::new();
            let key = secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
            secp.sign_ecdsa_recoverable(hash, &key)
        })
        .unwrap()
        .to_string()
}

fn payee_of(bolt11: &str) -> String {
    let inv = bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap();
    hex::encode(inv.recover_payee_pub_key().serialize())
}

// ─── Grant, advertise, owner terms ─────────────────────────────────

#[tokio::test]
async fn status_advertises_the_budget_grant_capability() {
    let fx = fixture().await;
    let (status, body) = fx
        .call(
            "GET",
            "/api/v1/status",
            None,
            Some(auth_header(&fx.state).trim_start_matches("Bearer ")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let caps = body["api_capabilities"].as_array().unwrap();
    assert!(caps.contains(&json!("spend_budget_grant_v1")), "{caps:?}");
    assert!(
        caps.contains(&json!("paid_send_caps_v1")),
        "#80 capability kept"
    );
}

#[tokio::test]
async fn owner_terms_win_over_the_proposal_and_the_window_is_capped_at_24h() {
    let fx = fixture().await;
    let read = fx.token().await;

    // A proposal beyond 24 h is refused at request time: nothing pending.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/pair/elevation-request",
            Some(json!({"scopes": ["spend"], "budget": {"budget_msat": 1_000_000, "ttl_secs": 90_000}})),
            Some(&read),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(fx.service.snapshot().pending_elevations.is_empty());

    // The proposal is shown to the owner through Describe…
    let (status, op) = fx
        .call(
            "POST",
            "/api/v1/pair/elevation-request",
            Some(json!({"scopes": ["spend"], "budget": {"budget_msat": 2_000_000}})),
            Some(&read),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let op_id = op["op_id"].as_str().unwrap().to_string();
    let described = control::handle(
        &fx.control(),
        ControlRequest::Describe {
            op_id: op_id.clone(),
        },
    );
    let ControlResponse::Describe {
        summary,
        proposed_terms,
        confirmation_label,
        ..
    } = described
    else {
        panic!("{described:?}")
    };
    assert_eq!(proposed_terms.unwrap().budget_msat, 2_000_000);
    assert!(summary.contains("2000 sats"), "{summary}");

    // …an owner window over 24 h writes nothing…
    let phrase = fx.console.confirmation(&confirmation_label);
    let refused = control::handle(
        &fx.control(),
        ControlRequest::Grant {
            op_id: op_id.clone(),
            confirmation: phrase.clone(),
            terms: GrantTerms::new(500_000).for_secs(24 * 3600 + 1),
        },
    );
    assert!(
        matches!(refused, ControlResponse::Error { .. }),
        "{refused:?}"
    );
    assert!(fx.service.reload_from_disk().unwrap().grants.is_empty());

    // …and the owner's narrower terms are what the node enforces.
    let ok = control::handle(
        &fx.control(),
        ControlRequest::Grant {
            op_id,
            confirmation: phrase,
            terms: GrantTerms::new(500_000).for_secs(3600).per_call(2_000),
        },
    );
    assert!(matches!(ok, ControlResponse::Ok { .. }), "{ok:?}");
    let spend = fx.token().await;
    let (_, view) = fx
        .call("GET", "/api/v1/pair/grant", None, Some(&spend))
        .await;
    let g = &view["grant"];
    assert_eq!(g["budget_msat"], 500_000);
    assert_eq!(g["per_call_max_msat"], 2_000);
    assert_eq!(g["remaining_msat"], 500_000);
    assert_eq!(
        g["expires_at"].as_i64().unwrap() - g["granted_at"].as_i64().unwrap(),
        3600
    );
}

// ─── Every paid path debits before it pays ─────────────────────────

#[tokio::test]
async fn compose_debits_each_message_and_refuses_before_any_invoice_or_payment() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(2_500)).await;

    for n in 1..=2u64 {
        let (status, body) = fx.compose(&token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.used(), n * 1_000);
    }
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "total");
    assert_eq!(body["remaining_msat"], 500);
    assert_eq!(fx.wallet.money(), 2, "the refused message paid nothing");
    assert!(fx.state.invoice_requests.lock().await.is_empty());
    assert_eq!(fx.used(), 2_000, "a refusal reserves nothing");
}

#[tokio::test]
async fn per_call_and_per_recipient_budgets_hold() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000).per_call(999)).await;
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(fx.wallet.money(), 0);

    let token = fx
        .grant(
            None,
            GrantTerms::new(10_000).recipient(&fx.peer.to_hex(), 1_000),
        )
        .await;
    assert_eq!(fx.compose(&token).await.0, StatusCode::OK);
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "recipient");
    assert_eq!(body["remaining_msat"], 0);
    // POSITIVE CONTROL: another recipient is still bounded only by the total.
    let (status, body) = fx.keysend(&token, OTHER_LN, 3_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 2);
    assert_eq!(fx.used(), 4_000);
}

#[tokio::test]
async fn file_send_is_debited_and_refused_when_spent() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(1_500)).await;
    let (status, file) = fx
        .call(
            "POST",
            "/api/v1/files",
            Some(json!({"filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk="})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{file}");
    let path = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
    let body = json!({"recipient": fx.peer.to_hex()});
    let (status, receipt) = fx
        .call("POST", &path, Some(body.clone()), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(fx.used(), 1_000);
    let path = lifecycle::upload_probe_file(&fx).await;
    let (status, err) = fx.call("POST", &path, Some(body), Some(&token)).await;
    assert_budget_exceeded(status, &err, "total");
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn pay_debits_the_payee_and_refuses_amountless_invoices() {
    let fx = fixture().await;
    let bolt11 = create_test_bolt11(1_500);
    let payee = payee_of(&bolt11);
    let token = fx
        .grant(None, GrantTerms::new(10_000).recipient(&payee, 2_000))
        .await;

    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11": amountless_bolt11()})),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &body, "unpriced");
    assert_eq!(fx.wallet.money(), 0);

    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11": bolt11})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.used(), 1_500);
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11": create_test_bolt11_with_hash(1_500, [0xdd; 32])})),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &body, "recipient");
    assert_eq!(body["remaining_msat"], 500);
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn keysend_outcomes_settle_release_or_stay_reserved() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000)).await;

    assert_eq!(fx.keysend(&token, OTHER_LN, 1_000).await.0, StatusCode::OK);
    assert_eq!(fx.used(), 1_000, "settled: debited");

    fx.wallet.set(NOT_DISPATCHED);
    assert!(!fx.keysend(&token, OTHER_LN, 2_000).await.0.is_success());
    assert_eq!(fx.used(), 1_000, "rejected before dispatch: released");

    fx.wallet.set(FAILED);
    let _ = fx.keysend(&token, OTHER_LN, 2_000).await;
    assert_eq!(fx.used(), 1_000, "confirmed failed: released");

    fx.wallet.set(UNKNOWN);
    assert!(!fx.keysend(&token, OTHER_LN, 3_000).await.0.is_success());
    assert_eq!(fx.used(), 4_000, "unknown: the whole amount stays reserved");
    assert!(
        fx.used() >= fx.wallet.left(),
        "the tally never under-counts"
    );
}

#[tokio::test]
async fn compose_unknown_stays_reserved_and_refusal_before_dispatch_is_released() {
    let mut fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000)).await;
    fx.wallet.set(UNKNOWN);
    let (status, _) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(fx.used(), 1_000, "unknown: the price stays reserved");

    // The recipient went offline: the payment is refused after the debit but
    // before any dispatch, so the reservation is released.
    fx.wallet.set(SETTLE);
    let transport = Arc::new(ConnectedStubTransport::answering(vec![], &fx.state));
    fx.state = Arc::new(AppState {
        transport,
        ..(*fx.state).clone()
    });
    let (status, body) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_000, "refused before dispatch: released");
}

/// A session handover refuses a paired compose before anything is paid
/// (`not_dispatched`, reason `session_handover`, "retry shortly"). An app that
/// retries must not pause its own grant: six refusals, one more than the
/// default pause threshold, leave the failure count at 0, and the next send
/// once the session is back is paid.
#[tokio::test]
async fn session_handover_refusals_never_pause_the_grant() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000)).await;
    fx.state
        .session_manager
        .mark_needs_renegotiation(&fx.peer)
        .await;
    for _ in 0..6 {
        let (status, body) = fx.compose(&token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reason"], "session_handover", "{body}");
    }
    assert_eq!(fx.wallet.money(), 0, "nothing was paid");
    assert_eq!(fx.used(), 0, "every refusal released its reservation");
    let breakers = &fx.service.grant_views()[0].breakers;
    assert_eq!(breakers.consecutive_failures, 0, "{breakers:?}");
    assert!(!breakers.paused, "{breakers:?}");

    // Positive control: the same grant pays once the session is back.
    fx.state.session_manager.remove_session(&fx.peer).await;
    setup_e2ee_session(&fx.state.session_manager).await;
    let (status, body) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn room_fanout_is_one_debited_call_and_refused_members_are_released() {
    let fx = fixture().await;
    let owner = auth_header(&fx.state);
    let owner = owner.trim_start_matches("Bearer ");
    let (_, room) = fx
        .call(
            "POST",
            "/api/v1/rooms",
            Some(json!({"name": "budget"})),
            Some(owner),
        )
        .await;
    let id = room["id"].as_str().unwrap().to_string();
    let other = "bb".repeat(32);
    for member in [fx.peer.to_hex(), other.clone()] {
        let (status, _) = fx
            .call(
                "POST",
                &format!("/api/v1/rooms/{id}/members"),
                Some(json!({"node_id": member})),
                Some(owner),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let body = json!({"recipient": id, "is_room": true, "kind": 100, "plaintext": "room"});

    // The whole fan-out is one call against the grant, checked before any
    // member is paid. The member without a session is certain to be refused,
    // so only the reachable member's 1,000 counts: a 999 per-call max
    // refuses the room and no member is paid.
    let token = fx
        .grant(None, GrantTerms::new(10_000).per_call(999))
        .await;
    let (status, err) = fx
        .call(
            "POST",
            "/api/v1/messages/compose",
            Some(body.clone()),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &err, "per_call");
    assert_eq!(fx.wallet.money(), 0);

    // POSITIVE CONTROL: a per-call max of exactly the reachable member's
    // price is enough; it settles, and the member without a session is
    // refused without being debited.
    let token = fx
        .grant(None, GrantTerms::new(10_000).per_call(1_000))
        .await;
    let (status, receipt) = fx
        .call("POST", "/api/v1/messages/compose", Some(body), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let rows = receipt["member_outcomes"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|r| r["recipient"] == other && r["status"] == "refused"));
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_000, "only the settled member stays debited");
}

#[tokio::test]
async fn first_contact_admission_is_not_paid_from_a_budget() {
    let mut fx = fixture().await;
    let stranger = NodeId::from_hex(&"cc".repeat(32)).unwrap();
    let transport = Arc::new(ConnectedStubTransport::answering(vec![stranger], &fx.state));
    fx.state = Arc::new(AppState {
        transport,
        ..(*fx.state).clone()
    });
    let token = fx.grant(None, GrantTerms::new(1_000_000)).await;
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/messages/compose",
            Some(json!({"recipient": stranger.to_hex(), "kind": 100, "plaintext": "hello"})),
            Some(&token),
        )
        .await;
    // #85: without the owner's one-time confirmation, before anything else.
    assert_budget_exceeded(status, &body, "first_contact");
    assert_eq!(fx.wallet.money(), 0);
    assert!(fx.state.invoice_requests.lock().await.is_empty());
}

#[tokio::test]
async fn preencrypted_send_moves_no_value_and_is_not_debited() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000)).await;
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/messages",
            Some(
                json!({"recipient": fx.peer.to_hex(), "kind": 100, "ciphertext": "aa",
                "payment_hash": "bb".repeat(32), "preimage": "cc".repeat(32), "amount_msat": 1000}),
            ),
            Some(&token),
        )
        .await;
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "a budget grant reaches the route: {body}"
    );
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
}

#[tokio::test]
async fn unmetered_money_routes_refuse_a_paired_grant() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000_000)).await;
    for (uri, body) in [
        (
            "/api/v1/payments/send-onchain",
            json!({"address": "bcrt1qx", "amount_sats": 1000}),
        ),
        (
            "/api/v1/payments/open-channel",
            json!({"peer_pubkey": OTHER_LN, "peer_addr": "127.0.0.1:9735", "amount_sats": 20000}),
        ),
        (
            "/api/v1/payments/open-channel",
            json!({"peer_pubkey": OTHER_LN, "peer_addr": "127.0.0.1:9735", "amount_sats": 20000, "push_sats": 10000}),
        ),
        (
            "/api/v1/payments/release-local-spend",
            json!({"txid": "ab".repeat(32)}),
        ),
    ] {
        let (status, err) = fx.call("POST", uri, Some(body), Some(&token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {err}");
    }
    assert_eq!(fx.wallet.money(), 0);
    // POSITIVE CONTROL: the owner's own key is not metered.
    let owner = auth_header(&fx.state);
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/payments/send-onchain",
            Some(json!({"address": "bcrt1qx", "amount_sats": 1000, "request_id": "6f1c9a52-6c8e-4c1e-9f3b-2d6a0e7b5c41"})),
            Some(owner.trim_start_matches("Bearer ")),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fx.used(), 0);
}

// ─── Revoke, rotate, expire, restart ───────────────────────────────

#[tokio::test]
async fn owner_revoke_stops_spend_on_the_next_request() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000)).await;
    assert_eq!(fx.compose(&token).await.0, StatusCode::OK);

    let resp = control::handle(
        &fx.control(),
        ControlRequest::RevokeGrant {
            client_id: Some(fx.client_id.clone()),
        },
    );
    assert!(matches!(resp, ControlResponse::Ok { .. }), "{resp:?}");
    assert!(fx.service.reload_from_disk().unwrap().grants.is_empty());

    // The outstanding token claims spend the pairing no longer holds.
    let (status, _) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(fx.wallet.money(), 1);
    // The pairing itself survives: a fresh token is read+receive.
    let fresh = fx.token().await;
    let claims = konsensus_api::auth::validate_token(&fresh, &fx.state.jwt_secret).unwrap();
    assert!(!claims.scp.contains(&Scope::Spend));
    let (status, view) = fx
        .call("GET", "/api/v1/pair/grant", None, Some(&fresh))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(view["grant"].is_null());
}

#[tokio::test]
async fn pairing_rotation_and_epoch_bump_revoke_the_grant() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000)).await;
    fx.service.bump_epoch(&fx.client_id).unwrap();
    assert!(fx.service.reload_from_disk().unwrap().grants.is_empty());
    assert_eq!(fx.compose(&token).await.0, StatusCode::UNAUTHORIZED);

    let _ = fx.grant(None, GrantTerms::new(10_000)).await;
    let new_key = SigningKey::from_bytes(&[9u8; 32]);
    let new_pub = hex::encode(new_key.verifying_key().to_bytes());
    let msg = format!("bitsov-pair-rotate-v1:{}:{new_pub}", fx.client_id);
    let sig = hex::encode(fx.key.sign(msg.as_bytes()).to_bytes());
    fx.service
        .rotate_client_key(&fx.client_id, &new_pub, &sig)
        .unwrap();
    assert!(
        fx.service.reload_from_disk().unwrap().grants.is_empty(),
        "a rotated key does not inherit a spend grant"
    );
    assert_eq!(fx.wallet.money(), 0);
}

#[tokio::test]
async fn expiry_stops_spend_and_the_grant_does_not_outlive_it_on_disk() {
    let mut fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000).for_secs(3600)).await;
    assert_eq!(fx.compose(&token).await.0, StatusCode::OK);

    // Age the grant on disk (the durable file is the source of truth), then
    // restart: the expired grant is dropped at open, not merely ignored.
    let path = fx.tmp.path().join("pairing").join("clients.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp();
    file["grants"][0]["granted_at"] = json!(now - 3601);
    file["grants"][0]["expires_at"] = json!(now - 1);
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    fx.restart();

    let on_disk: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(on_disk["grants"], json!([]), "expired grant left on disk");
    let (status, _) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(fx.wallet.money(), 1);

    // A hand-edited expiry past the 24 h cap is not an extension.
    let token = fx.grant(None, GrantTerms::new(10_000)).await;
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let granted = file["grants"][0]["granted_at"].as_i64().unwrap();
    file["grants"][0]["expires_at"] = json!(granted + 48 * 3600);
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    fx.restart();
    assert!(fx.service.reload_from_disk().unwrap().grants.is_empty());
    assert_eq!(fx.compose(&token).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn expired_grant_is_swept_without_any_other_write() {
    let fx = fixture().await;
    let _ = fx.grant(None, GrantTerms::new(10_000)).await;
    // Age the in-memory and on-disk state together by reopening, then let
    // the sweep run with no other writer.
    let path = fx.tmp.path().join("pairing").join("clients.json");
    assert_eq!(
        fx.service.prune_expired_grants().unwrap(),
        0,
        "a live grant is kept"
    );
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp();
    file["grants"][0]["granted_at"] = json!(now - 100);
    file["grants"][0]["expires_at"] = json!(now + 3);
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let service = open_owner_service(fx.tmp.path(), &fx.service.bound_fingerprint(), &fx.console);
    assert_eq!(service.reload_from_disk().unwrap().grants.len(), 1);
    while chrono::Utc::now().timestamp() < now + 3 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(service.prune_expired_grants().unwrap(), 1);
    assert!(service.reload_from_disk().unwrap().grants.is_empty());
}

#[tokio::test]
async fn restart_keeps_the_tally_and_never_extends_the_window() {
    let mut fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(3_000).for_secs(7_200)).await;
    assert_eq!(fx.compose(&token).await.0, StatusCode::OK);
    fx.wallet.set(UNKNOWN);
    assert!(!fx.keysend(&token, OTHER_LN, 1_000).await.0.is_success());
    let before = fx.service.grant_view_for(&fx.client_id).unwrap();
    assert_eq!(before.used_msat, 2_000);

    fx.restart();
    let after = fx.service.grant_view_for(&fx.client_id).unwrap();
    assert_eq!(
        after.used_msat, 2_000,
        "settled and unknown reservations survive"
    );
    assert_eq!(
        after.expires_at, before.expires_at,
        "a restart never extends the grant"
    );

    // The same token keeps working against the remaining 1000 msat only.
    fx.wallet.set(SETTLE);
    assert_eq!(fx.compose(&token).await.0, StatusCode::OK);
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "total");
    assert_eq!(fx.used(), 3_000);
    assert_eq!(fx.wallet.money(), 3);
}

#[tokio::test]
async fn a_pre_g1_unmetered_grant_is_never_honoured() {
    let fx = fixture().await;
    let _ = fx.grant(None, GrantTerms::new(10_000)).await;
    // Rewrite the store as a v1 node left it: a 30-day grant with no budget.
    let path = fx.tmp.path().join("pairing").join("clients.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp();
    file["version"] = json!(1);
    file["grants"][0].as_object_mut().unwrap().remove("budget");
    file["grants"][0]["granted_at"] = json!(now);
    file["grants"][0]["expires_at"] = json!(now + 30 * 24 * 3600);
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

    let service = open_owner_service(fx.tmp.path(), &fx.service.bound_fingerprint(), &fx.console);
    let durable = service.reload_from_disk().unwrap();
    assert!(durable.grants.is_empty());
    assert_eq!(durable.version, pairing::PAIRING_FILE_VERSION);
    let challenge = service.issue_token_challenge(&fx.client_id).unwrap();
    let sig = hex::encode(fx.key.sign(challenge.as_bytes()).to_bytes());
    let issued = service
        .issue_token(
            "node",
            &fx.state.jwt_secret,
            &fx.client_id,
            &challenge,
            &sig,
        )
        .unwrap();
    assert!(!issued.scopes.contains(&Scope::Spend));
}

#[tokio::test]
async fn a_sidecar_never_meters_or_honours_a_grant() {
    let fx = fixture().await;
    let _ = fx.grant(None, GrantTerms::new(10_000)).await;
    let epoch = fx.service.snapshot().clients[0].epoch;
    let sidecar = PairingService::open(fx.tmp.path(), fx.service.bound_fingerprint(), false)
        .unwrap()
        .without_stdout_code();
    let charge = Charge {
        recipient: fx.peer.to_hex(),
        amount_msat: 1_000,
    };
    assert_eq!(
        sidecar.reserve_spend(&fx.client_id, epoch, vec![charge]),
        Err(BudgetRefusal::NoGrant)
    );
    assert!(sidecar.grant_view_for(&fx.client_id).is_none());
}

// ─── Concurrency ───────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_paid_calls_never_overspend_the_budget() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(5_000)).await;
    let mut tasks = Vec::new();
    for i in 0..24 {
        let state = Arc::clone(&fx.state);
        let token = token.clone();
        let peer = fx.peer.to_hex();
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                call(
                    &state,
                    "POST",
                    "/api/v1/payments/keysend",
                    Some(
                        json!({"request_id": rid(), "dest_pubkey": OTHER_LN, "amount_msat": 1000}),
                    ),
                    Some(&token),
                )
                .await
                .0
            } else {
                call(
                    &state,
                    "POST",
                    "/api/v1/messages/compose",
                    Some(json!({"recipient": peer, "kind": 100, "plaintext": "race"})),
                    Some(&token),
                )
                .await
                .0
            }
        }));
    }
    let mut ok = 0;
    let mut refused = 0;
    for t in tasks {
        match t.await.unwrap() {
            StatusCode::OK => ok += 1,
            StatusCode::CONFLICT => refused += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 5, "exactly the budget's worth of calls succeed");
    assert_eq!(refused, 19);
    assert_eq!(fx.wallet.money(), 5, "no refused call reached the wallet");
    assert_eq!(fx.wallet.left(), 5_000);
    assert_eq!(fx.used(), 5_000);
}

#[test]
fn concurrent_reservations_on_the_ledger_are_atomic() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fx = rt.block_on(async {
        let fx = fixture().await;
        let mut terms = GrantTerms::new(10_000);
        terms.breakers.max_consecutive_failures = 64;
        let _ = fx.grant(None, terms).await;
        fx
    });
    let epoch = fx.service.snapshot().clients[0].epoch;
    let wins = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..64 {
            s.spawn(|| {
                let charge = Charge {
                    recipient: fx.peer.to_hex(),
                    amount_msat: 1_000,
                };
                if fx
                    .service
                    .reserve_spend(&fx.client_id, epoch, vec![charge])
                    .is_ok()
                {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 10);
    assert_eq!(fx.used(), 10_000);
}

#[path = "budget_grant/invoice_once.rs"]
mod invoice_once;
#[path = "budget_grant/lifecycle.rs"]
mod lifecycle;

#[path = "budget_grant/expiry.rs"]
mod expiry;

#[tokio::test]
async fn membrane_observes_budget_refusals_on_compose_and_file() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(10_000).per_call(999)).await;
    assert_eq!(fx.compose(&token).await.0, StatusCode::CONFLICT);
    let (_, file) = fx
        .call(
            "POST",
            "/api/v1/files",
            Some(json!({"filename":"hi.txt","mime_type":"text/plain","data_b64":"aGk="})),
            Some(&token),
        )
        .await;
    let path = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
    assert_eq!(
        fx.call(
            "POST",
            &path,
            Some(json!({"recipient":fx.peer.to_hex()})),
            Some(&token)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (events, totals) = fx.state.audit_log.membrane().read(None, 500);
    assert_eq!(events.len(), 2);
    assert!(events
        .iter()
        .all(|e| e.code == konsensus_api::membrane::Code::BudgetExceeded));
    assert_eq!(totals.outbound_refused, 2);
    assert_eq!(fx.wallet.money(), 0);
}

#[tokio::test]
async fn membrane_observes_direct_payment_budget_denials_without_invoice_data() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(1000)).await;
    assert_eq!(
        fx.keysend(&token, OTHER_LN, 2000).await.0,
        StatusCode::CONFLICT
    );
    let invoice = amountless_bolt11();
    assert_eq!(
        fx.call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11":invoice})),
            Some(&token)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (events, totals) = fx.state.audit_log.membrane().read(None, 500);
    assert_eq!(totals.outbound_refused, 2);
    assert!(events.iter().all(|e| e.counterparty.is_none()
        && e.kind.is_none()
        && e.code == konsensus_api::membrane::Code::BudgetExceeded));
    assert!(!serde_json::to_string(&events).unwrap().contains(&invoice));
    assert_eq!(fx.wallet.money(), 0);
}

#[tokio::test]
async fn liquidity_requires_separate_authority_and_uses_durable_g1_budget() {
    let mut fx = fixture().await;
    fx.grant(None, GrantTerms::new(10_000)).await;
    let epoch = fx
        .service
        .snapshot()
        .clients
        .iter()
        .find(|c| c.client_id == fx.client_id)
        .unwrap()
        .epoch;
    let charge = Charge {
        recipient: PEER_LN.into(),
        amount_msat: 2_000,
    };
    assert!(fx
        .service
        .reserve_liquidity_fee(&fx.client_id, epoch, vec![charge.clone()])
        .is_err());
    let mut terms = GrantTerms::new(10_000).recipient(PEER_LN, 3_000);
    terms.allow_liquidity_fees = true;
    fx.grant(None, terms).await;
    fx.service
        .reserve_liquidity_fee(&fx.client_id, epoch, vec![charge.clone()])
        .unwrap();
    fx.restart();
    assert!(
        fx.service
            .reserve_liquidity_fee(&fx.client_id, epoch, vec![charge])
            .is_err(),
        "restart must not reset fee reservation or recipient cap"
    );
}

#[path = "budget_grant/liquidity.rs"]
mod liquidity_tests;
#[tokio::test]
async fn reservation_resolution_is_idempotent_across_restart() {
    let mut fx = fixture().await;
    fx.grant(None, GrantTerms::new(10_000)).await;
    let epoch = fx
        .service
        .snapshot()
        .clients
        .iter()
        .find(|c| c.client_id == fx.client_id)
        .unwrap()
        .epoch;
    let charge = Charge {
        recipient: fx.peer.to_hex(),
        amount_msat: 4000,
    };
    let reservation = fx
        .service
        .reserve_spend(&fx.client_id, epoch, vec![charge])
        .unwrap();
    fx.service
        .resolve_spend(&reservation, &fx.peer.to_hex(), 2000);
    assert_eq!(fx.used(), 2000);
    fx.restart();
    fx.service
        .resolve_spend(&reservation, &fx.peer.to_hex(), 2000);
    assert_eq!(
        fx.used(),
        2000,
        "replayed resolution must not subtract twice"
    );
}

#[path = "budget_grant/first_contact.rs"]
mod first_contact;

#[path = "budget_grant/first_contact_grant.rs"]
mod first_contact_grant;
#[path = "budget_grant/sponsor.rs"]
mod sponsor;

#[tokio::test]
async fn zero_charge_resolution_consumes_its_durable_reservation() {
    let fx = fixture().await;
    fx.grant(None, GrantTerms::new(1000)).await;
    let epoch = fx
        .service
        .snapshot()
        .clients
        .iter()
        .find(|c| c.client_id == fx.client_id)
        .unwrap()
        .epoch;
    fx.service
        .reserve_spend(&fx.client_id, epoch, vec![])
        .unwrap();
    assert!(fx.service.snapshot().grants[0]
        .budget
        .as_ref()
        .unwrap()
        .pending
        .is_empty());
    let reservation = fx
        .service
        .reserve_spend(
            &fx.client_id,
            epoch,
            vec![Charge {
                recipient: fx.peer.to_hex(),
                amount_msat: 0,
            }],
        )
        .unwrap();
    fx.service.resolve_spend(&reservation, &fx.peer.to_hex(), 0);
    assert!(fx.service.snapshot().grants[0]
        .budget
        .as_ref()
        .unwrap()
        .pending
        .is_empty());
}

#[tokio::test]
async fn all_in_reservation_settles_actual_fee_and_holds_unknown_fee() {
    let fx = fixture().await;
    fx.wallet.fee.store(400, Ordering::SeqCst);
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let request = || json!({"request_id":rid(),"dest_pubkey":PEER_LN,"amount_msat":1000,"max_routing_fee_msat":1000});
    let (status, receipt) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(request()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["max_routing_fee_msat"], 1000);
    assert_eq!(fx.used(), 1400);
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(request()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(fx.wallet.money(), 1);

    fx.wallet.unknown_fee.store(true, Ordering::SeqCst);
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let (status, receipt) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(request()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        fx.used(),
        2000,
        "unknown fee retains full durable liability"
    );
}

/// A file send resolves its grant debit as a message does: the ceiling is held
/// until the payment settles, then the principal plus the actual fee stays
/// spent and the rest comes back. An unknown fee keeps the whole ceiling held.
#[tokio::test]
async fn file_send_settles_actual_fee_and_holds_unknown_fee() {
    let fx = fixture().await;
    fx.wallet.fee.store(400, Ordering::SeqCst);
    let body = json!({"recipient": fx.peer.to_hex(), "max_total_msat": 2000, "max_routing_fee_msat": 1000});
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let path = upload_file(&fx, &token).await;
    let (status, receipt) = fx.call("POST", &path, Some(body.clone()), Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["max_routing_fee_msat"], 1000, "{receipt}");
    assert_eq!(fx.used(), 1400, "principal plus the actual fee; the rest of the ceiling is released");

    fx.wallet.unknown_fee.store(true, Ordering::SeqCst);
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let path = upload_file(&fx, &token).await;
    let (status, receipt) = fx.call("POST", &path, Some(body), Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(fx.used(), 2000, "unknown fee retains full durable liability");
    assert!(receipt.get("fee_paid_msat").is_none(), "{receipt}");
}

async fn upload_file(fx: &Fx, token: &str) -> String {
    let (status, file) = fx
        .call(
            "POST",
            "/api/v1/files",
            Some(json!({"filename":"fee.txt","mime_type":"text/plain","data_b64":"aGk="})),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{file}");
    format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap())
}

#[tokio::test]
async fn all_in_invoice_reserves_fee_before_dispatch_and_settles_actual_fee() {
    let fx = fixture().await;
    fx.wallet.fee.store(400, Ordering::SeqCst);
    let invoice = create_test_bolt11(1000);
    let request =
        json!({"request_id":"all-in-invoice","bolt11":invoice,"max_routing_fee_msat":1000});
    let token = fx.grant(None, GrantTerms::new(1999)).await;
    assert_eq!(
        fx.call(
            "POST",
            "/api/v1/payments/pay",
            Some(request.clone()),
            Some(&token)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(fx.wallet.money(), 0);
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let (status, receipt) = fx
        .call("POST", "/api/v1/payments/pay", Some(request), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["max_routing_fee_msat"], 1000);
    assert_eq!(fx.used(), 1400);
}

/// An invoice without an answer, paid under one budget: not under the next one,
/// not with a message whose recipient names the same invoice. Nothing is reserved
/// for what is refused.
#[tokio::test]
async fn an_invoice_without_an_answer_is_paid_by_no_later_grant_and_no_message() {
    let mut fx = fixture().await;
    let peer = fx.peer;
    let requests = fx.state.invoice_requests.clone();
    Arc::get_mut(&mut fx.state).unwrap().transport = Arc::new(
        ConnectedStubTransport::new(vec![peer], requests).with_invoice_responder(move |_, amount| {
            let bolt11 = create_test_bolt11_with_hash(amount, [0xcc; 32]);
            let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                payment_hash: invoice.payment_hash().to_string(),
                recipient: peer,
                bolt11,
            })
        }),
    );
    fx.state.peer_ln_pubkeys.lock().await.clear();
    let pay = |id: &str| json!({"request_id": id, "bolt11": create_test_bolt11_with_hash(1_000, [0xcc; 32]), "max_routing_fee_msat": 0});
    let token = fx.grant(None, GrantTerms::new(20_000)).await;
    fx.wallet.set(UNKNOWN);
    fx.call("POST", "/api/v1/payments/pay", Some(pay("first")), Some(&token)).await;
    assert_eq!(fx.wallet.money(), 1);
    fx.wallet.set(SETTLE);
    fx.wallet.outgoing.lock().unwrap().clear();
    // The same budget says so as before, the next one for its own reason.
    let (_, body) = fx.call("POST", "/api/v1/payments/pay", Some(pay("again")), Some(&token)).await;
    assert_eq!(body["reason"], "duplicate_payment", "{body}");
    let token = fx.grant(None, GrantTerms::new(20_000)).await;
    let used = fx.service.grant_view_for(&fx.client_id).unwrap().used_msat;
    let (status, body) = fx.call("POST", "/api/v1/payments/pay", Some(pay("next")), Some(&token)).await;
    assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &json!("payment_invoice_used")), "{body}");
    let (status, body) = fx.compose(&token).await;
    assert!(!status.is_success(), "{body}");
    assert!(body.to_string().contains("may have been paid already"), "{body}");
    assert_eq!(fx.wallet.money(), 1, "sent once");
    assert_eq!(fx.service.grant_view_for(&fx.client_id).unwrap().used_msat, used);
}

#[tokio::test]
async fn invoice_fee_refusal_releases_message_reservation() {
    let mut fx = fixture().await;
    let peer = fx.peer;
    let requests = fx.state.invoice_requests.clone();
    Arc::get_mut(&mut fx.state).unwrap().transport = Arc::new(
        ConnectedStubTransport::new(vec![peer], requests).with_invoice_responder(
            move |_, amount| {
                let bolt11 = create_test_bolt11(amount);
                let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
                Some(konsensus_api::state::InvoiceResponseData {
                    payee_binding: None,
                    payment_hash: invoice.payment_hash().to_string(),
                    recipient: peer,
                    bolt11,
                })
            },
        ),
    );
    fx.wallet.fee.store(1, Ordering::SeqCst);
    fx.state.peer_ln_pubkeys.lock().await.clear();
    let token = fx.grant(None, GrantTerms::new(2000)).await;
    let (status, receipt) = fx.compose(&token).await; // explicitly requests a zero-fee route
    assert_eq!(status, StatusCode::BAD_REQUEST, "{receipt}");
    assert_eq!(receipt["code"], "not_dispatched");
    assert_eq!(receipt["max_routing_fee_msat"], 0);
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0, "positive non-dispatch releases all authority");
}

#[tokio::test]
async fn operation_journal_failure_after_dispatch_keeps_original_grant_reserved() {
    use konsensus_storage::SqliteStorage;
    let mut fx = fixture().await;
    let db = Arc::new(
        SqliteStorage::open(fx.tmp.path().join("outbox.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    fx.state = Arc::new(AppState {
        storage: db.clone(),
        ..(*fx.state).clone()
    });
    let token = fx.grant(None, GrantTerms::new(2500)).await;
    sqlx::raw_sql("CREATE TRIGGER crash BEFORE UPDATE ON outbox_operations WHEN NEW.payment_hash IS NOT NULL AND OLD.payment_hash IS NULL BEGIN SELECT RAISE(ABORT, 'lost settlement journal'); END").execute(db.pool()).await.unwrap();
    let (status, receipt) = fx.compose(&token).await;
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(
        fx.used(),
        1000,
        "a dispatched payment stays reserved when journaling fails"
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{receipt}");
}

#[tokio::test]
async fn operation_insert_failure_precedes_budget_debit_and_payment() {
    use konsensus_storage::SqliteStorage;
    let mut fx = fixture().await;
    let db = Arc::new(
        SqliteStorage::open(fx.tmp.path().join("outbox.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    fx.state = Arc::new(AppState {
        storage: db.clone(),
        ..(*fx.state).clone()
    });
    let token = fx.grant(None, GrantTerms::new(2500)).await;
    sqlx::raw_sql("CREATE TRIGGER crash BEFORE INSERT ON outbox_operations BEGIN SELECT RAISE(ABORT, 'cannot prepare'); END").execute(db.pool()).await.unwrap();
    let (status, _) = fx.compose(&token).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
}

/// Holds the request after the paid commit, before compose's debit-resolution tail.
struct HoldPaidSend(NodeId);
#[async_trait]
impl konsensus_core::traits::transport::MessageTransport for HoldPaidSend {
    async fn send(
        &self,
        _: &NodeId,
        _: &konsensus_core::UkmEnvelope,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        futures::future::pending().await
    }
    async fn recv(
        &self,
    ) -> Result<konsensus_core::UkmEnvelope, konsensus_core::traits::transport::TransportError>
    {
        futures::future::pending().await
    }
    async fn connect(
        &self,
        _: &NodeId,
        _: &str,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        Ok(())
    }
    async fn disconnect(
        &self,
        _: &NodeId,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        Ok(())
    }
    async fn is_connected(&self, peer: &NodeId) -> bool {
        peer == &self.0
    }
    /// The peer is connected on the link that delivered its Lightning key.
    fn peer_lightning_key_live(&self, peer: &NodeId, _key: &str) -> bool {
        peer == &self.0
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        vec![self.0]
    }
}

#[tokio::test]
async fn recovery_resolves_paid_commit_reservation_once_and_keeps_unknown_fees() {
    use konsensus_storage::{SqliteStorage, Storage};
    for (unknown_fee, delivered) in [
        (false, "paid"),
        (true, "paid"),
        (false, "sent"),
        (false, "acked"),
        (false, "rejected_retryable"),
        (false, "failed_paid"),
    ] {
        let mut fx = fixture().await;
        let path = fx.tmp.path().join("outbox.db");
        let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
        fx.wallet.fee.store(100, Ordering::SeqCst);
        fx.wallet.unknown_fee.store(unknown_fee, Ordering::SeqCst);
        fx.state = Arc::new(AppState {
            storage: db.clone(),
            transport: Arc::new(HoldPaidSend(fx.peer)),
            ..(*fx.state).clone()
        });
        let token = fx.grant(None, GrantTerms::new(3000)).await;
        let id = uuid::Uuid::new_v4().to_string();
        let body = json!({"operation_id":id, "recipient":fx.peer.to_hex(), "kind":100,
            "plaintext":"paid crash", "max_total_msat":1500, "max_routing_fee_msat":500, "wait_ack_ms":0});
        let state = fx.state.clone();
        let job = tokio::spawn(async move {
            call(
                &state,
                "POST",
                "/api/v1/messages/compose",
                Some(body),
                Some(&token),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if db
                    .get_outbox_operation(&id)
                    .await
                    .unwrap()
                    .is_some_and(|op| op.state == "paid")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert_eq!(fx.used(), 1500, "crash leaves the full ceiling reserved");
        assert_eq!(
            fx.service.reload_from_disk().unwrap().grants[0]
                .budget
                .as_ref()
                .unwrap()
                .pending
                .len(),
            1
        );
        // A pending-delivery worker can send/ACK/reject after the paid commit
        // even while the original compose request remains interrupted.
        let op = db.get_outbox_operation(&id).await.unwrap().unwrap();
        let message =
            konsensus_core::MessageId::from_hex(op.message_id.as_deref().unwrap()).unwrap();
        if delivered != "paid" {
            db.mark_pending_sent(&message, &fx.peer).await.unwrap();
            db.record_outbox_sent(&message, &fx.peer).await.unwrap();
            match delivered {
                "acked" => {
                    assert!(db
                        .acknowledge_pending(&message, &fx.peer, fx.state.identity.node_id())
                        .await
                        .unwrap());
                }
                "rejected_retryable" | "failed_paid" => {
                    assert!(db
                        .reject_pending(
                            &message,
                            &fx.peer,
                            fx.state.identity.node_id(),
                            "injected rejection",
                            delivered == "failed_paid"
                        )
                        .await
                        .unwrap());
                }
                _ => {}
            }
        }
        fx.restart(); // reopen durable pairing ledger
        fx.state = Arc::new(AppState {
            storage: Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap()),
            transport: Arc::new(StubTransport), // resolution cannot depend on delivery
            ..(*fx.state).clone()
        });
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state)
                .await
                .unwrap();
            assert_eq!(fx.used(), if unknown_fee { 1500 } else { 1100 });
            let ledger = fx.service.reload_from_disk().unwrap();
            assert_eq!(
                ledger.grants[0].budget.as_ref().unwrap().pending.len(),
                usize::from(unknown_fee)
            );
        }
        assert_eq!(fx.wallet.money(), 1);
        assert_eq!(
            db.get_outbox_operation(&id).await.unwrap().unwrap().state,
            delivered
        );
    }
}

#[tokio::test]
async fn recovery_free_message_resolves_recorded_admission_but_keeps_unknown_fee() {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};
    for admission_fee in [Some(100), None] {
        let mut fx = fixture().await;
        fx.grant(None, GrantTerms::new(3000)).await;
        let epoch = fx
            .service
            .snapshot()
            .clients
            .iter()
            .find(|c| c.client_id == fx.client_id)
            .unwrap()
            .epoch;
        let reservation = fx
            .service
            .reserve_spend(
                &fx.client_id,
                epoch,
                vec![Charge {
                    recipient: fx.peer.to_hex(),
                    amount_msat: 1500,
                }],
            )
            .unwrap();
        let db = Arc::new(
            SqliteStorage::open(fx.tmp.path().join("free.db").to_str().unwrap())
                .await
                .unwrap(),
        );
        let env = UkmEnvelopeBuilder::new(
            1,
            *fx.state.identity.node_id(),
            Recipient::Node(fx.peer),
            vec![42],
            PaymentProof::new([0; 32], [0; 32], 0),
        )
        .build();
        let mut op = OutboxOperation::prepared(
            uuid::Uuid::new_v4().to_string(),
            fx.peer.to_hex(),
            1,
            "free after admission".into(),
        );
        op.message_id = Some(env.id.to_hex());
        // Persist the crash snapshot: admission is settled, free message has no
        // Lightning dispatch or settlement record, and debit tail has not run.
        op.recovery = serde_json::to_vec(&json!({
            "caller":null, "draft":env, "envelope_ready":true, "dispatched":false,
            "expected_msat":0, "settlement":null, "reservation":reservation,
            "fee_ceiling_msat":500, "admission_msat":1000, "budget_admission_msat":1000,
            "admission_fee_msat":admission_fee
        }))
        .unwrap();
        assert!(db.insert_outbox_operation(&op).await.unwrap());
        op.state = "paid".into();
        assert!(db.commit_outbox_envelope(&op, &env).await.unwrap());
        fx.restart();
        fx.state = Arc::new(AppState {
            storage: db,
            transport: Arc::new(StubTransport),
            ..(*fx.state).clone()
        });
        for _ in 0..2 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state)
                .await
                .unwrap();
            assert_eq!(fx.used(), if admission_fee.is_some() { 1100 } else { 1500 });
            assert_eq!(
                fx.service.reload_from_disk().unwrap().grants[0]
                    .budget
                    .as_ref()
                    .unwrap()
                    .pending
                    .len(),
                usize::from(admission_fee.is_none())
            );
        }
        assert_eq!(
            fx.wallet.money(),
            0,
            "recovery must never pay the free message or admission"
        );
    }
}

// Cancellation before the asynchronous operation/debit attachment.
// Exhaust the SQLx pool only after the operation claim exists. This suspends
// attach_debit's first SELECT before any attachment query can be enqueued,
// avoiding SQLite worker cancellation races and wall-clock sleeps.
struct ReadyPauseBeforeDebit {
    inner: Arc<Wallet>,
    pause_once: AtomicBool,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}
#[async_trait]
impl LightningProvider for ReadyPauseBeforeDebit {
    async fn money_ready(&self) -> bool {
        if self.pause_once.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            self.resume.notified().await;
        }
        true
    }
    async fn create_invoice(&self, a: u64, d: &str, e: u32) -> Result<Invoice, LightningError> {
        self.inner.create_invoice(a, d, e).await
    }
    async fn pay_invoice(&self, b: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice(b).await
    }
    async fn pay_invoice_with_fee_limit(
        &self,
        b: &str,
        fee: u64,
    ) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice_with_fee_limit(b, fee).await
    }
    async fn keysend_with_fee_limit(
        &self,
        d: &str,
        a: u64,
        m: Option<&str>,
        fee: u64,
    ) -> Result<PaymentDetails, LightningError> {
        self.inner.keysend_with_fee_limit(d, a, m, fee).await
    }
    async fn get_payment_status(&self, h: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.get_payment_status(h).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn is_available(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn cancel_before_reservation_attachment_does_not_leak_grant() {
    for first_contact in [false, true] {
        cancel_before_reservation_attachment(first_contact, false).await;
    }
}

#[tokio::test]
async fn abandon_after_cancelled_debit_and_capped_retry_releases_linked_reservation() {
    cancel_before_reservation_attachment(false, true).await;
}

async fn cancel_before_reservation_attachment(first_contact: bool, abandon_after_retry: bool) {
    use konsensus_storage::{SqliteStorage, Storage};
    use std::time::Duration;
    let mut fx = fixture().await;
    let db = Arc::new(
        SqliteStorage::open(fx.tmp.path().join("review113-link.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    fx.state = Arc::new(AppState {
        storage: db.clone(),
        ..(*fx.state).clone()
    });
    let token = fx.grant(None, GrantTerms::new(2500)).await;
    if first_contact {
        fx.state = Arc::new(AppState {
            session_manager: Arc::new(konsensus_crypto::SessionManager::new(
                fx.state.identity.clone(),
            )),
            ..(*fx.state).clone()
        });
        assert_eq!(
            fx.owner_confirm(&fx.peer.to_hex(), 2500).await.0,
            StatusCode::OK
        );
    }
    let wallet = Arc::new(ReadyPauseBeforeDebit {
        inner: fx.wallet.clone(),
        pause_once: AtomicBool::new(true),
        entered: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    fx.state = Arc::new(AppState {
        lightning: wallet.clone(),
        ..(*fx.state).clone()
    });
    let operation_id = uuid::Uuid::new_v4().to_string();
    let mut body = json!({"operation_id": operation_id, "recipient":fx.peer.to_hex(), "kind":100, "plaintext":"hi", "wait_ack_ms":0});
    if first_contact {
        body["max_total_msat"] = 2500.into();
        body["kind"] = 0.into();
    }
    let state = fx.state.clone();
    let request_token = token.clone();
    let request_body = body.clone();
    let request = tokio::spawn(async move {
        call(
            &state,
            "POST",
            "/api/v1/messages/compose",
            Some(request_body),
            Some(&request_token),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), wallet.entered.notified())
        .await
        .expect("readiness checkpoint");
    let claimed = db
        .get_outbox_operation(&operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.state, "paying");
    assert_eq!(fx.used(), 0);

    // SqliteStorage::open sets max_connections(10). Hold all connections;
    // the next DB await in attach_debit cannot execute until we release them.
    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(
            tokio::time::timeout(Duration::from_secs(10), db.pool().acquire())
                .await
                .expect("pool checkpoint")
                .unwrap(),
        );
    }
    wallet.resume.notify_one();
    tokio::time::timeout(Duration::from_secs(10), async {
        while fx.used() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("grant debit checkpoint");
    assert_eq!(fx.used(), if first_contact { 2500 } else { 1000 });
    assert_eq!(fx.wallet.money(), 0);
    assert!(
        !request.is_finished(),
        "request must be suspended before reservation attachment"
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    drop(held);

    let cancelled = db
        .get_outbox_operation(&operation_id)
        .await
        .unwrap()
        .unwrap();
    let recovery: Value = serde_json::from_slice(&cancelled.recovery).unwrap();
    assert!(recovery["reservation"].is_null());
    assert_eq!(cancelled.state, "paying");
    if abandon_after_retry {
        // A lower cap refuses the same ID before a new debit attaches, leaving
        // the cancelled execution's 1,000 msat reservation only in the ledger.
        body["max_total_msat"] = 1.into();
        let (status, refusal) = fx
            .call(
                "POST",
                "/api/v1/messages/compose",
                Some(body.clone()),
                Some(&token),
            )
            .await;
        assert!(!status.is_success(), "{refusal}");
        assert_eq!(refusal["state"], "released");
        assert_eq!(fx.used(), 1000);
        let (status, abandoned) = fx
            .call(
                "POST",
                &format!("/api/v1/messages/operations/{operation_id}/abandon"),
                None,
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{abandoned}");
        assert_eq!(abandoned["state"], "abandoned");
        // Crash boundary: the ledger releases the debit, but SQL cannot clear
        // its durable resolution. Restart must find the queue without a link.
        sqlx::raw_sql("CREATE TRIGGER no_resolution_clear BEFORE UPDATE ON outbox_operations WHEN OLD.accounting_pending = 1 AND NEW.accounting_pending = 0 BEGIN SELECT RAISE(ABORT, 'resolution save failed'); END")
            .execute(db.pool()).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state)
            .await
            .unwrap();
        assert_eq!(fx.used(), 0);
        let pending = db
            .get_outbox_operation(&operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.state, "abandoned");
        assert!(pending.accounting_pending);
        let data: Value = serde_json::from_slice(&pending.recovery).unwrap();
        assert_eq!(data["budget_resolutions"][0]["actual_msat"], 0);
        let budget = fx.service.reload_from_disk().unwrap().grants[0]
            .budget
            .clone()
            .unwrap();
        assert!(budget.pending.is_empty());
        assert!(budget.operation_links.is_empty());
        sqlx::raw_sql("DROP TRIGGER no_resolution_clear")
            .execute(db.pool())
            .await
            .unwrap();
        fx.state = Arc::new(AppState {
            storage: Arc::new(
                SqliteStorage::open(fx.tmp.path().join("review113-link.db").to_str().unwrap())
                    .await
                    .unwrap(),
            ),
            ..(*fx.state).clone()
        });
    }
    fx.restart(); // Reopen the persisted paired budget as well as run startup recovery.
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    assert_eq!(
        db.get_outbox_operation(&operation_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        if abandon_after_retry {
            "abandoned"
        } else {
            "prepared"
        }
    );
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0, "no-dispatch cancellation must release the durable grant reservation before a same-operation retry");
    assert!(
        !db.get_outbox_operation(&operation_id)
            .await
            .unwrap()
            .unwrap()
            .accounting_pending
    );
    let budget = fx.service.reload_from_disk().unwrap().grants[0]
        .budget
        .clone()
        .unwrap();
    assert!(budget.pending.is_empty());
    assert!(budget.operation_links.is_empty());
    if abandon_after_retry {
        let (status, refusal) = fx
            .call("POST", "/api/v1/messages/compose", Some(body), Some(&token))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
        assert_eq!(refusal["code"], "operation_abandoned");
        assert_eq!(fx.wallet.money(), 0);
    }
}

#[tokio::test]
async fn accounting_intents_survive_prepared_released_and_ledger_write_failure() {
    use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};
    for terminal in ["prepared", "released", "acked"] {
        let mut fx = fixture().await;
        fx.grant(None, GrantTerms::new(5000)).await;
        let epoch = fx
            .service
            .snapshot()
            .clients
            .iter()
            .find(|c| c.client_id == fx.client_id)
            .unwrap()
            .epoch;
        let reserve = |amount_msat| {
            fx.service
                .reserve_spend(
                    &fx.client_id,
                    epoch,
                    vec![Charge {
                        recipient: fx.peer.to_hex(),
                        amount_msat,
                    }],
                )
                .unwrap()
        };
        let parent = reserve(1500);
        let child = reserve(1000);
        let path = fx.tmp.path().join("accounting.db");
        let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
        let mut op = OutboxOperation::prepared(
            uuid::Uuid::new_v4().to_string(),
            fx.peer.to_hex(),
            1,
            "accounting crash".into(),
        );
        op.state = terminal.into();
        // Crash snapshot after the terminal transition: both execution fields
        // are already gone; independent resolution intents must survive it.
        op.recovery = serde_json::to_vec(&json!({
            "caller":null, "draft":null, "dispatched":false, "expected_msat":0,
            "settlement":null, "reservation":null, "fee_ceiling_msat":0,
            "admission_msat":0, "admission_fee_msat":0,
            "budget_resolutions":[
                {"reservation":parent,"actual_msat":0},
                {"reservation":child,"actual_msat":800}
            ]
        }))
        .unwrap();
        assert!(db.insert_outbox_operation(&op).await.unwrap());
        fx.state = Arc::new(AppState {
            storage: db.clone(),
            ..(*fx.state).clone()
        });
        let blocker = fx.tmp.path().join("pairing/clients.json.tmp");
        std::fs::create_dir(&blocker).unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state)
            .await
            .unwrap();
        assert_eq!(
            fx.used(),
            2500,
            "failed persistence retains both liabilities"
        );
        let saved = db
            .get_outbox_operation(&op.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&saved.recovery).unwrap()["budget_resolutions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        std::fs::remove_dir(blocker).unwrap();
        fx.restart();
        fx.state = Arc::new(AppState {
            storage: Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap()),
            ..(*fx.state).clone()
        });
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state)
                .await
                .unwrap();
            assert_eq!(
                fx.used(),
                800,
                "release parent and charge child's actual principal plus fee once"
            );
            assert!(fx.service.reload_from_disk().unwrap().grants[0]
                .budget
                .as_ref()
                .unwrap()
                .pending
                .is_empty());
            let saved = db
                .get_outbox_operation(&op.operation_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.state, terminal, "accounting never changes delivery");
            assert!(serde_json::from_slice::<Value>(&saved.recovery).unwrap()
                ["budget_resolutions"]
                .as_array()
                .unwrap()
                .is_empty());
        }
        assert_eq!(fx.wallet.money(), 0);
    }
}

// These HTTP contract tests catch loss of the typed pre-dispatch refusal while
// exercising the real grant ledger and fee wrapper, for both caller classes.
#[tokio::test]
async fn direct_send_fee_refusal_is_not_dispatched_and_releases_budget() {
    use konsensus_storage::SqliteStorage;
    for metered in [false, true] {
        for cap in [0, 1000] {
            for route in ["pay", "keysend"] {
                let mut fx = fixture().await;
                let db = Arc::new(
                    SqliteStorage::open(fx.tmp.path().join("direct.db").to_str().unwrap())
                        .await
                        .unwrap(),
                );
                fx.state = Arc::new(AppState {
                    storage: db.clone(),
                    ..(*fx.state).clone()
                });
                let token = if metered {
                    fx.grant(None, GrantTerms::new(2000)).await
                } else {
                    konsensus_api::auth::create_token(
                        &fx.state.identity.node_id().to_hex(),
                        &fx.state.jwt_secret,
                        Scope::all(),
                    )
                    .unwrap()
                };
                let request = if route == "pay" {
                    json!({"request_id": rid(), "bolt11": create_test_bolt11(1000), "max_routing_fee_msat": cap})
                } else {
                    json!({"request_id": rid(), "dest_pubkey": PEER_LN, "amount_msat": 1000, "max_routing_fee_msat": cap})
                };
                let path = format!("/api/v1/payments/{route}");
                fx.wallet.fee.store(cap + 1, Ordering::SeqCst);
                let (status, body) = fx
                    .call("POST", &path, Some(request.clone()), Some(&token))
                    .await;
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{path} metered={metered}: {body}"
                );
                assert_eq!(body["code"], "not_dispatched");
                assert_eq!(body["error"], "route exceeds fee ceiling");
                assert_eq!(body["max_routing_fee_msat"], cap);
                fx.restart();
                assert_eq!(
                    fx.used(),
                    0,
                    "refusal must durably release principal plus fee"
                );
                for _ in 0..3 {
                    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
                        .await
                        .unwrap();
                    assert_eq!(fx.used(), 0);
                    if metered {
                        let ledger = fx.service.reload_from_disk().unwrap();
                        let budget = ledger.grants[0].budget.as_ref().unwrap();
                        assert!(
                            budget.pending.is_empty(),
                            "refusal must consume the reservation"
                        );
                        assert!(
                            budget.operation_links.is_empty(),
                            "refusal must leave no recovery liability"
                        );
                    }
                }
                let operations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox_operations")
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
                assert_eq!(
                    operations, 0,
                    "direct sends do not create compose operations"
                );
                assert_eq!(fx.wallet.left(), 0);

                // A fresh payment at the cap can spend immediately. Identified
                // retries remain consumed even when the budget was released.
                let mut request = request;
                if route == "pay" {
                    if metered {
                        let (status, body) = fx
                            .call("POST", &path, Some(request.clone()), Some(&token))
                            .await;
                        assert_budget_exceeded(status, &body, "duplicate_payment");
                    }
                    request["bolt11"] = json!(create_test_bolt11_with_hash(1000, [0xdd; 32]));
                }
                // A fresh payment is a fresh request_id: the refused id stays
                // consumed in the grant, as the retry above showed.
                request["request_id"] = json!(rid());
                fx.wallet.fee.store(cap, Ordering::SeqCst);
                let (status, body) = fx.call("POST", &path, Some(request), Some(&token)).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                for _ in 0..3 {
                    fx.restart();
                    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
                        .await
                        .unwrap();
                    assert_eq!(fx.used(), if metered { 1000 + cap } else { 0 }, "recovery must not repeat the refused debit's release against the next payment");
                    if metered {
                        assert!(fx.service.reload_from_disk().unwrap().grants[0]
                            .budget
                            .as_ref()
                            .unwrap()
                            .pending
                            .is_empty());
                    }
                }
                assert_eq!(
                    fx.wallet.left(),
                    1000,
                    "only the successful retry spends principal"
                );
            }
        }
    }
}

#[tokio::test]
async fn direct_send_unknown_keeps_502_and_full_reservation() {
    for route in ["pay", "keysend"] {
        let fx = fixture().await;
        let token = fx.grant(None, GrantTerms::new(2000)).await;
        fx.wallet.set(UNKNOWN);
        let request = if route == "pay" {
            json!({"request_id": rid(), "bolt11": create_test_bolt11(1000), "max_routing_fee_msat": 1000})
        } else {
            json!({"request_id": rid(), "dest_pubkey": PEER_LN, "amount_msat": 1000, "max_routing_fee_msat": 1000})
        };
        let (status, body) = fx
            .call(
                "POST",
                &format!("/api/v1/payments/{route}"),
                Some(request),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["code"], 502);
        assert_eq!(body["max_routing_fee_msat"], 1000);
        assert_eq!(
            fx.used(),
            2000,
            "ambiguous dispatch must keep principal plus fee reserved"
        );
    }
}

#[tokio::test]
async fn direct_send_onchain_and_channel_refusals_preserve_not_dispatched() {
    for (route, request) in [
        (
            "send-onchain",
            json!({"address": "bcrt1-test", "amount_sats": 1000, "request_id": "6f1c9a52-6c8e-4c1e-9f3b-2d6a0e7b5c41"}),
        ),
        (
            "open-channel",
            json!({"peer_pubkey": PEER_LN, "peer_addr": "127.0.0.1:9735", "amount_sats": 1000,
                "operation_id": "6f1c9a52-6c8e-4c1e-9f3b-2d6a0e7b5c41"}),
        ),
        ("close-channel", json!({"channel_id": "test-channel"})),
    ] {
        let fx = fixture().await;
        fx.wallet.set(NOT_DISPATCHED);
        let token = konsensus_api::auth::create_token(
            &fx.state.identity.node_id().to_hex(),
            &fx.state.jwt_secret,
            Scope::all(),
        )
        .unwrap();
        let (status, body) = fx
            .call(
                "POST",
                &format!("/api/v1/payments/{route}"),
                Some(request),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
        assert_eq!(body["code"], "not_dispatched", "{route}: {body}");
        assert_eq!(body["error"], "local refusal");
        assert!(body.get("max_routing_fee_msat").is_none());
    }
}

#[tokio::test]
async fn late_unattached_ledger_debits_recover_outside_sql_scan_even_after_retention() {
    use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};
    for phase in ["fenced", "superseded", "compacted"] {
        let mut fx = fixture().await;
        fx.grant(None, GrantTerms::new(5000)).await;
        let epoch = fx
            .service
            .snapshot()
            .clients
            .iter()
            .find(|c| c.client_id == fx.client_id)
            .unwrap()
            .epoch;
        let reservation = fx
            .service
            .reserve_spend(
                &fx.client_id,
                epoch,
                vec![Charge {
                    recipient: fx.peer.to_hex(),
                    amount_msat: 1500,
                }],
            )
            .unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        // Durable crash image of reserve_operation_spend, before SQL attachment.
        // The SQL execution was fenced by another process while this debit was
        // waiting to run, so its row already left the accounting index.
        let mut ledger = serde_json::to_value(fx.service.snapshot()).unwrap();
        ledger["grants"][0]["budget"]["operation_links"][&reservation.id] = json!({
            "operation_id":id, "execution_id":"old-execution", "readmission":false,
        });
        std::fs::write(
            fx.tmp.path().join("pairing/clients.json"),
            serde_json::to_vec(&ledger).unwrap(),
        )
        .unwrap();
        fx.restart();
        let db = Arc::new(SqliteStorage::in_memory().await.unwrap());
        let mut op = OutboxOperation::prepared(id.clone(), fx.peer.to_hex(), 1, "digest".into());
        op.state = if phase == "fenced" {
            "prepared"
        } else {
            "acked"
        }
        .into();
        op.accounting_pending = false;
        op.recovery_compacted = phase == "compacted";
        op.recovery = serde_json::to_vec(&json!({
            "caller":null, "draft":null, "dispatched":phase == "superseded", "expected_msat":0,
            "settlement":null, "reservation":null, "fee_ceiling_msat":0,
            "admission_msat":0, "admission_fee_msat":if phase == "compacted" { Value::Null } else { json!(0) },
            "execution_id":if phase == "superseded" { json!("new-execution") } else { Value::Null },
        })).unwrap();
        db.insert_outbox_operation(&op).await.unwrap();
        assert!(db.list_recoverable_operations().await.unwrap().is_empty());
        fx.state = Arc::new(AppState {
            storage: db.clone(),
            ..(*fx.state).clone()
        });
        konsensus_api::handlers::messages::reconcile_operations(&fx.state)
            .await
            .unwrap();
        assert_eq!(
            fx.used(),
            0,
            "{phase}: late fenced execution never dispatched"
        );
        let budget = fx.service.reload_from_disk().unwrap().grants[0]
            .budget
            .clone()
            .unwrap();
        assert!(budget.pending.is_empty(), "{phase}");
        assert!(budget.operation_links.is_empty(), "{phase}");
        assert!(
            db.list_recoverable_operations().await.unwrap().is_empty(),
            "{phase}"
        );
        assert_eq!(
            db.get_outbox_operation(&id).await.unwrap().unwrap().state,
            op.state
        );
        assert_eq!(fx.wallet.money(), 0);
    }
}

#[path = "budget_grant/not_dispatched.rs"]
mod not_dispatched;

#[path = "budget_grant/readmission_reprice.rs"]
mod readmission_reprice;

#[tokio::test]
async fn local_owner_http_intent_spends_and_restart_without_flag_stops_it() {
    use konsensus_api::pairing::device::{
        intent_message, owner_approval_message, registration_message,
    };
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let mut fx = fixture().await;
    let fp = fx.service.bound_fingerprint();
    let owner = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", &[9; 32],
    ).unwrap();
    let console = PairingService::open(fx.tmp.path(), fp.clone(), true)
        .unwrap()
        .with_owner_console(Box::new(fx.console.clone()))
        .with_owner_approval_key(owner.verifying_key())
        .without_stdout_code();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let device =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(device.public_key().as_ref());
    let sign = |message: &str| hex::encode(device.sign(&rng, message.as_bytes()).unwrap().as_ref());
    let op = console
        .request_device_key(
            &fx.client_id,
            &public,
            "local Mac",
            &sign(&registration_message(&fp, &fx.client_id, &public)),
        )
        .unwrap();
    let approval = hex::encode(
        owner
            .sign(owner_approval_message(&fp, &op.client_pubkey, op.epoch, &public).as_bytes())
            .to_bytes(),
    );
    let registered = console
        .approve_device_key(&op.op_id, &fx.console.owner_code(&op.op_id), &approval)
        .unwrap();
    drop(console);
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fp.clone(), false)
            .unwrap()
            .with_local_owner_device()
            .with_owner_approval_key(owner.verifying_key())
            .without_stdout_code(),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(fx.service.clone()),
        ..(*fx.state).clone()
    });
    let read = fx.token().await;
    let intent = pairing::RelationIntent {
        device_key_id: registered.key_id,
        peer: fx.peer.to_hex(),
        level: 1,
        budget_msat: 2_500,
        per_act_max_msat: 1_000,
        window_secs: 60,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: "ac".repeat(16),
    };
    let epoch = fx
        .service
        .list_clients()
        .iter()
        .find(|c| c.client_id == fx.client_id)
        .unwrap()
        .epoch;
    let body = json!({"intent": intent, "signature": sign(&intent_message(&fp, &fx.client_id, epoch, &intent))});
    let (status, response) = fx
        .call(
            "POST",
            "/api/v1/pair/relation-intent",
            Some(body.clone()),
            Some(&read),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let spend = fx.token().await;
    let (status, response) = fx.compose(&spend).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_000);

    // Use a fresh nonce so restart refusal cannot be explained by replay checks.
    let fresh = pairing::RelationIntent {
        nonce: "ad".repeat(16),
        ..intent
    };
    let body = json!({"intent": fresh, "signature": sign(&intent_message(&fp, &fx.client_id, epoch, &fresh))});

    // Restart retains grants and device records but loses both local opt-in and
    // the descriptor-derived owner verifier. Neither a fresh nor old token pays.
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fp, false)
            .unwrap()
            .with_device_authority_disabled(pairing::device::SEED_PASSWORD_NOT_TYPED)
            .without_stdout_code(),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(fx.service.clone()),
        ..(*fx.state).clone()
    });
    let read = fx.token().await;
    let (status, keys) = fx
        .call("GET", "/api/v1/pair/device-keys", None, Some(&read))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys["local_owner_device"], false);
    assert_eq!(keys["device_approvals"], "seed_password_not_typed");
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/pair/relation-intent",
            Some(body),
            Some(&read),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for token in [&read, &spend] {
        let (status, _) = fx.compose(token).await;
        assert!(!status.is_success());
    }
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_000);
}

#[tokio::test]
async fn invoice_retry_storm_dispatches_and_debits_once() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000)).await;
    let bolt11 = create_test_bolt11(1_500);
    let requests = (0..16).map(|_| {
        fx.call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": "storm", "bolt11": bolt11})),
            Some(&token),
        )
    });
    let results = futures::future::join_all(requests).await;
    // Every retry of one request_id is the same operation: answered settled
    // (200) once the backend reported it, or in flight (202) while the first
    // attempt was still being recorded. Never a second payment, never a refusal.
    let mut settled = 0;
    for (status, body) in &results {
        match *status {
            StatusCode::OK => {
                settled += 1;
                assert_eq!(body["status"], "settled", "{body}");
            }
            StatusCode::ACCEPTED => {
                assert_eq!(body["status"], "in_flight", "{body}");
                assert_eq!(body["preimage"], "", "{body}");
            }
            other => panic!("{other}: {body}"),
        }
    }
    assert!(settled >= 1, "{results:?}");
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": "storm", "bolt11": bolt11})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "settled");
    assert_eq!(body["replayed"], true);
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_500);
    // The same id with a different invoice is a different request: refused.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": "storm", "bolt11": create_test_bolt11_with_hash(1_500, [0xdd; 32])})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "operation_mismatch");
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn allowlist_enforces_pay_and_keysend_and_proposals_cannot_widen_it() {
    let fx = fixture().await;
    let bolt11 = create_test_bolt11(1_500);
    let payee = payee_of(&bolt11);
    let mut json = serde_json::to_value(GrantTerms::new(100_000).recipient(&payee, 2_000)).unwrap();
    json["payee_allowlist"] = json!([payee]);
    let terms: GrantTerms = serde_json::from_value(json).unwrap();
    let token = fx.grant(None, terms).await;
    let (status, body) = fx.keysend(&token, OTHER_LN, 1_000).await;
    assert_budget_exceeded(status, &body, "payee_not_allowed");
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/pair/elevation-request",
            Some(json!({"scopes":["spend"],"budget":{"budget_msat":100_000}})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = fx.keysend(&token, OTHER_LN, 1_000).await;
    assert_budget_exceeded(status, &body, "payee_not_allowed");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11":bolt11})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_500);
}

#[tokio::test]
async fn keysend_request_id_is_single_use_even_after_failure() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000)).await;
    fx.wallet.set(FAILED);
    let request = json!({"dest_pubkey":OTHER_LN,"amount_msat":1000,"request_id":"retry-1"});
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(request.clone()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "keysend payment failed before settlement");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 0);
    fx.wallet.set(SETTLE);
    // A positive failure is bound to its request_id: the retry repeats the
    // same error and never dispatches again, even now that the wallet would pay.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(request),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "keysend payment failed before settlement");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 0);
}

#[tokio::test]
async fn invoice_hash_and_request_id_remain_consumed_after_unknown_and_restart() {
    let mut fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000)).await;
    let bolt11 = create_test_bolt11(1_500);
    fx.wallet.set(UNKNOWN);
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"bolt11":bolt11,"request_id":"invoice-1"})),
            Some(&token),
        )
        .await;
    assert!(!status.is_success());
    assert_eq!(fx.wallet.money(), 1);
    fx.restart();
    fx.wallet.set(SETTLE);
    // A new id for the same invoice: the grant still knows the hash.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"bolt11":bolt11,"request_id":"different-id"})),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &body, "duplicate_payment");
    // The same id for another invoice: bound to the first request.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"bolt11":create_test_bolt11_with_hash(2000, [0xdd;32]),"request_id":"invoice-1"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "operation_mismatch");
    // No id at all: refused before anything is looked up.
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"bolt11":bolt11.to_uppercase()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("request_id is required"),
        "{body}"
    );
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.used(), 1_500);
}

#[tokio::test]
async fn invalid_request_ids_never_debit_or_dispatch() {
    let fx = fixture().await;
    let token = fx.grant(None, GrantTerms::new(100_000)).await;
    for id in [
        String::new(),
        "contains space".into(),
        "é".into(),
        "x".repeat(129),
    ] {
        let (status, _) = fx
            .call(
                "POST",
                "/api/v1/payments/keysend",
                Some(json!({"dest_pubkey":OTHER_LN,"amount_msat":1000,"request_id":id})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
}

#[tokio::test]
async fn breakers_refuse_before_backend_and_owner_reset_preserves_dedupe() {
    let mut fx = fixture().await;
    fx.state = Arc::new(AppState {
        audit_log: Arc::new(
            konsensus_api::audit::AuditLog::open(fx.tmp.path().join("audit.jsonl")).unwrap(),
        ),
        ..(*fx.state).clone()
    });
    let mut terms = GrantTerms::new(100_000);
    terms.breakers.max_payments_per_minute = 1;
    let token = fx.grant(None, terms).await;
    let body = json!({"dest_pubkey": PEER_LN, "amount_msat": 1000, "request_id": "once"});
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(body.clone()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, response) = fx.keysend(&token, PEER_LN, 1000).await;
    assert_budget_exceeded(status, &response, "rate_limit_minute");
    assert_eq!(fx.wallet.money(), 1);
    fx.restart();
    let (status, response) = fx.keysend(&token, PEER_LN, 1000).await;
    assert_budget_exceeded(status, &response, "rate_limit_minute");
    let (status, view) = fx
        .call("GET", "/api/v1/pair/grant", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["grant"]["breakers"]["payments_last_minute"], 1);
    let op = fx.service.grant_views()[0].op_id.clone();
    let used = fx.used();
    let (status, _) = fx
        .call(
            "POST",
            "/api/v1/pair/grant/reset-breakers",
            Some(json!({"client_id": fx.client_id, "grant_op_id": op})),
            Some(&token),
        )
        .await;
    assert!(!status.is_success());
    assert!(matches!(
        control::handle(
            &fx.control(),
            ControlRequest::ResetGrantBreakers {
                client_id: fx.client_id.clone(),
                grant_op_id: "wrong-grant".into()
            }
        ),
        ControlResponse::Error { .. }
    ));
    assert!(matches!(
        control::handle(
            &fx.control(),
            ControlRequest::ResetGrantBreakers {
                client_id: fx.client_id.clone(),
                grant_op_id: op
            }
        ),
        ControlResponse::Ok { .. }
    ));
    fx.restart();
    assert_eq!(fx.used(), used);
    // The reset restores the breaker, not the right to pay "once" again:
    // the repeat is answered from its record without a dispatch.
    let (status, response) = fx
        .call("POST", "/api/v1/payments/keysend", Some(body), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["replayed"], true);
    assert_eq!(response["status"], "settled");
    assert_eq!(fx.wallet.money(), 1);
    assert_eq!(fx.keysend(&token, PEER_LN, 1000).await.0, StatusCode::OK);
    assert_eq!(fx.wallet.money(), 2);
    let rows: Vec<Value> = std::fs::read_to_string(fx.state.audit_log.path())
        .unwrap()
        .lines()
        .filter_map(|r| serde_json::from_str(r).ok())
        .collect();
    assert!(rows.iter().any(|r| r["event"] == "spend.payment_result"
        && r["detail"]["client_id"] == fx.client_id
        && r["detail"]["reason"] == "rate_limit_minute"));
}

#[tokio::test]
async fn confirmed_payment_failures_pause_the_grant_at_the_http_boundary() {
    let mut fx = fixture().await;
    let mut terms = GrantTerms::new(100_000);
    terms.breakers.max_consecutive_failures = 2;
    let token = fx.grant(None, terms).await;
    fx.wallet.set(FAILED);
    for _ in 0..2 {
        fx.keysend(&token, PEER_LN, 1000).await;
    }
    assert_eq!(fx.wallet.money(), 2);
    assert_eq!(fx.used(), 0);
    fx.restart();
    fx.wallet.set(SETTLE);
    let (status, response) = fx.keysend(&token, PEER_LN, 1000).await;
    assert_budget_exceeded(status, &response, "grant_paused");
    assert_eq!(fx.wallet.money(), 2);
}

#[path = "budget_grant/messaging_cap.rs"]
mod messaging_cap;

#[path = "budget_grant/calls.rs"]
mod call_reservations;
#[path = "budget_grant/standing_allowance.rs"]
mod standing_allowance;
#[path = "budget_grant/spend_bounds.rs"]
mod spend_bounds;
#[path = "budget_grant/box_total.rs"]
mod box_total;
/// A `request_id` belongs to the caller that used it. Two paired apps, or an
/// app and the owner, reusing the same string with identical parameters are
/// two operations: each dispatches and is debited once, and neither can read
/// the other's receipt.
#[tokio::test]
async fn request_ids_are_scoped_per_caller_so_clients_never_share_a_receipt() {
    let fx = fixture().await;
    let first = fx.grant(None, GrantTerms::new(100_000)).await;
    let (second_id, second_key) = fx.pair_another(9);
    let second = fx
        .grant_as(&second_id, &second_key, None, GrantTerms::new(100_000))
        .await;
    let owner = konsensus_api::auth::create_token(
        &fx.state.identity.node_id().to_hex(),
        &fx.state.jwt_secret,
        Scope::all(),
    )
    .unwrap();
    let body = json!({"request_id": "1", "dest_pubkey": OTHER_LN, "amount_msat": 1000});
    let mut receipts = Vec::new();
    for (token, scope) in [
        (&first, format!("client:{}", fx.client_id)),
        (&second, format!("client:{second_id}")),
        (&owner, "owner".to_string()),
    ] {
        let (status, receipt) = fx
            .call(
                "POST",
                "/api/v1/payments/keysend",
                Some(body.clone()),
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        assert_eq!(receipt["status"], "settled", "{receipt}");
        assert!(receipt.get("replayed").is_none(), "{receipt}");
        assert_eq!(
            receipt["operation_id"],
            format!("keysend:{scope}:1"),
            "{receipt}"
        );
        receipts.push(receipt);
    }
    assert_eq!(
        fx.wallet.money(),
        3,
        "each caller's request is its own payment"
    );
    assert_eq!(
        fx.used(),
        1_000,
        "the first app is debited once, for its own payment"
    );
    assert_eq!(
        fx.service.grant_view_for(&second_id).unwrap().used_msat,
        1_000,
        "the second app is debited once, for its own payment"
    );
    // Each caller's retry replays only its own operation.
    for (token, receipt) in [
        (&first, &receipts[0]),
        (&second, &receipts[1]),
        (&owner, &receipts[2]),
    ] {
        let (status, again) = fx
            .call(
                "POST",
                "/api/v1/payments/keysend",
                Some(body.clone()),
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["replayed"], true, "{again}");
        assert_eq!(again["operation_id"], receipt["operation_id"]);
        assert_eq!(again["payment_hash"], receipt["payment_hash"]);
    }
    assert_eq!(fx.wallet.money(), 3);
    // A different app with the same id and other parameters is not a mismatch
    // of someone else's operation either: it is its own, fresh payment.
    let (third_id, third_key) = fx.pair_another(11);
    let third = fx
        .grant_as(&third_id, &third_key, None, GrantTerms::new(100_000))
        .await;
    let (status, receipt) = fx
        .call(
            "POST",
            "/api/v1/payments/keysend",
            Some(json!({"request_id": "1", "dest_pubkey": OTHER_LN, "amount_msat": 2000})),
            Some(&third),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["amount_msat"], 2000);
    assert_eq!(fx.wallet.money(), 4);
}


#[tokio::test]
async fn direct_payments_without_a_tip_still_enforce_the_grant() {
    for chain in [common::TipDownChain::down(), common::TipDownChain::zero()] {
        let mut fx = fixture().await;
        let chain = Arc::new(chain);
        fx.state = Arc::new(AppState { chain: chain.clone(), ..(*fx.state).clone() });
        let token = fx.grant(None, GrantTerms::new(2_500)).await;
        let (status, body) = fx.call(
            "POST", "/api/v1/payments/pay",
            Some(json!({"request_id": rid(), "bolt11": create_test_bolt11(1_500)})), Some(&token),
        ).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = fx.keysend(&token, OTHER_LN, 1_000).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.used(), 2_500);
        let (status, body) = fx.keysend(&token, OTHER_LN, 1_000).await;
        assert_budget_exceeded(status, &body, "total");
        assert_eq!(fx.wallet.money(), 2);
        assert_eq!(chain.reads(), 0);
    }
}


#[tokio::test(start_paused = true)]
async fn cancelled_tip_refresh_releases_the_grant_on_recovery() {
    let mut fx = fixture().await;
    let storage = Arc::new(common::MemStorage::new());
    let chain = Arc::new(common::TipDownChain::after(usize::MAX));
    fx.state = Arc::new(AppState { storage: storage.clone(), chain: chain.clone(), ..(*fx.state).clone() });
    let token = fx.grant(None, GrantTerms::new(2_500)).await;
    let fx = Arc::new(fx);
    let operation = uuid::Uuid::new_v4().to_string();
    let body = json!({"operation_id": operation, "recipient": fx.peer.to_hex(), "kind": 0,
        "plaintext": "cancelled preparation", "wait_ack_ms": 0, "max_routing_fee_msat": 0});
    let journal = Arc::new(common::PeerWriteGate::default());
    *storage.outbox_dispatch_gate.lock().unwrap() = Some(journal.clone());
    let sending = tokio::spawn({
        let fx = fx.clone();
        let token = token.clone();
        let body = body.clone();
        async move { fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&token)).await }
    });
    journal.entered.notified().await;
    assert_eq!(fx.used(), 1_000, "the grant is reserved before dispatch");
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let read = Arc::new(common::PeerWriteGate::default());
    *chain.read_gate.lock().unwrap() = Some(read.clone());
    journal.release.notify_one();
    read.entered.notified().await;
    sending.abort();
    assert!(sending.await.unwrap_err().is_cancelled());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let op = fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
            let data: Value = serde_json::from_slice(&op.recovery).unwrap();
            if data["dispatched"] == false { break; }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }).await.expect("cancelled preparation clears dispatch intent");
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    let (status, view) = fx.call("GET", &format!("/api/v1/messages/operations/{operation}"), None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["state"], "prepared", "{view}");
    assert_eq!(fx.used(), 0);
    assert_eq!(fx.wallet.money(), 0);
    let (status, view) = fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(fx.used(), 1_000);
    assert_eq!(fx.wallet.money(), 1);
}
