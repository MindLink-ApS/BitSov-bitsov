//! Node-level regression for BUG-PSI: a paid first contact settled, but no
//! session formed, because the payer's own P2 gate dropped the handshake
//! frames of the node it had just paid.
//!
//! Unlike `budgeted_reconnect_two_node`, nothing is pre-seeded: every node runs
//! the real session handler (X3DH, self-heal, invoices, acks) and the real
//! message handler (payment gate with settlement checks, promote-on-paid,
//! decrypt), over `price_open` Noise transports on loopback and F1's shared
//! mock Lightning ledger. The payer is driven through its real
//! `POST /api/v1/messages/compose` route.
//!
//! The fix (after review): a connection on which WE
//! settled the peer's admission (`Connection::admission_paid`, set before our
//! proof goes out, dying with the connection) accepts the frames that complete
//! the act we paid for: PrekeyOffer, SessionInit, SessionAck, RatchetInit,
//! MessageAck, MessageReject, PriceTable, PriceResponse. Everything else, and
//! everything from an unpaid stranger, is still dropped.
//!
//! The cases follow the review's matrix (numbers in the test names).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use tokio::sync::{broadcast, mpsc, watch};
use tower::ServiceExt;

use konsensus_api::membrane::PrePaymentReason;
use konsensus_core::traits::lightning::{LightningProvider, PaymentDirection};
use konsensus_core::traits::transport::MessageTransport;
use konsensus_core::{NodeId, NodeIdentity};
use konsensus_crypto::SessionManager;
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_message::{
    ControlEvent, Frame, NoiseTransport, PeerRegistry, ReachabilityMode, TransportConfig,
};

use super::{run as run_session_handler, SessionHandlerDeps};
use crate::msg_handler::{run as run_msg_handler, MsgHandlerDeps};

const JWT_SECRET: &str = "paid-first-contact-regression-jwt-secret";
const CHAT_MSAT: u64 = 2_000;
/// The owner's total cap on each compose: above every price used here.
const OWNER_TOTAL_CAP_MSAT: u64 = 1_000_000;

/// Longest a session may take to form: one self-heal tick (15 s) plus round
/// trips, inside compose's own 25 s session wait.
const SESSION_DEADLINE: Duration = Duration::from_secs(40);
/// Deadline for a wait on something that must happen (a connection, a drop,
/// a delivery, a hook reached). It returns as soon as the condition holds, so
/// a passing run is not slowed; it is long so a loaded runner does not fail
/// it. Windows that check something does NOT happen are separate and unchanged.
const LOAD_WAIT: Duration = Duration::from_secs(60);

// ── Log capture: what each node's P2 gate dropped ────────────────────────

/// Every log line of this test binary, from the first capture on. Lines name
/// the peer (`peer=<hex>`) and every test uses fresh identities, so each test
/// reads only its own lines.
fn captured() -> &'static Mutex<Vec<String>> {
    static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(|| Capture)
            .try_init();
    });
    LINES.get_or_init(|| Mutex::new(Vec::new()))
}

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(bytes);
        let mut lines = captured().lock().unwrap_or_else(|p| p.into_inner());
        lines.extend(text.lines().map(str::to_owned));
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A position in the capture, to read only what was logged after it.
fn log_mark() -> usize {
    captured().lock().unwrap_or_else(|p| p.into_inner()).len()
}

/// Lines logged after `from` that contain every needle.
fn logged_since(from: usize, needles: &[&str]) -> Vec<String> {
    let lines = captured().lock().unwrap_or_else(|p| p.into_inner());
    lines[from.min(lines.len())..]
        .iter()
        .filter(|l| needles.iter().all(|n| l.contains(n)))
        .cloned()
        .collect()
}

/// Our P2 gate's refusals so far, by reason. Since #96 a pre-payment refusal
/// is only counted, anonymously (no peer, no frame log line): tests compare
/// these counters before and after, on a node whose unpaid traffic they control.
type Refused = std::collections::BTreeMap<PrePaymentReason, u64>;

fn refused_delta(before: &Refused, after: &Refused, reason: PrePaymentReason) -> u64 {
    after.get(&reason).copied().unwrap_or(0) - before.get(&reason).copied().unwrap_or(0)
}

// ── Nodes ────────────────────────────────────────────────────────────────

/// Which side has the lower NodeId. The lower one initiates X3DH, so the
/// first-contact shapes run with the payer as initiator and as acceptor.
#[derive(Clone, Copy, Debug)]
enum Order {
    PayerLower,
    PayerHigher,
}

fn identities(order: Order) -> (Arc<NodeIdentity>, Arc<NodeIdentity>) {
    let (a, b) = (
        Arc::new(NodeIdentity::generate().unwrap().1),
        Arc::new(NodeIdentity::generate().unwrap().1),
    );
    let a_lower = a.node_id().as_bytes() < b.node_id().as_bytes();
    match (order, a_lower) {
        (Order::PayerLower, true) | (Order::PayerHigher, false) => (a, b),
        _ => (b, a),
    }
}

/// A node's wallet over the shared mock ledger.
#[derive(Clone, Copy)]
enum Wallet {
    Plain,
    /// Drops the connection to the payee right after its first payment
    /// settles, before the admission proof goes out (a flap).
    FlapAfterFirstPayment,
    /// Fails the invoice for the first message (not the admission's) once.
    FailFirstMessageInvoice,
    /// Drops the connection right after the SECOND payment (the first
    /// message's) settles, before the paid envelope goes out.
    FlapAfterMessagePayment,
    /// Drops the connection right after each payment (counted from 0) for
    /// which this returns true.
    FlapAfter(fn(usize) -> bool),
    /// As `FlapAfter(flap)`, and each payment for which `lose` returns true
    /// settles but its answer never reaches the payer (outcome unknown).
    LoseOutcome { flap: fn(usize) -> bool, lose: fn(usize) -> bool },
    /// Pays a keysend to the ledger account of this name, when `dest` is its
    /// key (the shared mock itself has no keysend).
    KeysendTo(&'static str),
}

struct Faulty {
    wallet: Arc<SharedMockProvider>,
    kind: Wallet,
    transport: Arc<NoiseTransport>,
    peer: Option<NodeId>,
    calls: std::sync::atomic::AtomicUsize,
    pause: Arc<PauseAfterMark>,
    ledger: PathBuf,
}

/// Whether the payment with this index triggers a fault.
type PaymentRule = fn(usize) -> bool;

impl Faulty {
    /// `FlapAfterFirstPayment`: drop the payee right after the first payment settles.
    /// Returns whether this payment's answer is lost (`LoseOutcome`).
    async fn after_payment(&self) -> bool {
        self.pause.hold(&self.pause.armed_payment).await;
        let (flap, lose): (PaymentRule, PaymentRule) = match self.kind {
            Wallet::FlapAfterFirstPayment => (|i| i == 0, |_| false),
            Wallet::FlapAfterMessagePayment => (|i| i == 1, |_| false),
            Wallet::FlapAfter(when) => (when, |_| false),
            Wallet::LoseOutcome { flap, lose } => (flap, lose),
            _ => return false,
        };
        let i = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if flap(i) {
            let _ = self
                .transport
                .disconnect(&self.peer.expect("the peer to flap"))
                .await;
        }
        lose(i)
    }
}

#[async_trait::async_trait]
impl LightningProvider for Faulty {
    async fn create_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        // Admissions are stateless quotes; this is the first message's invoice.
        if matches!(self.kind, Wallet::FailFirstMessageInvoice)
            && self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
        {
            return Err(
                konsensus_core::traits::lightning::LightningError::Connection(
                    "test: invoice failed".into(),
                ),
            );
        }
        self.wallet
            .create_invoice(amount, description, expiry)
            .await
    }
    async fn pay_invoice(
        &self,
        bolt11: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        let paid = self.wallet.pay_invoice(bolt11).await?;
        if self.after_payment().await {
            return Err(konsensus_core::traits::lightning::LightningError::Connection("test: the payment's answer was lost".into()));
        }
        Ok(paid)
    }
    /// Every payment is fee-limited since #99; the shared mock enforces it.
    async fn pay_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        max_fee_msat: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        let paid = self
            .wallet
            .pay_invoice_with_fee_limit(bolt11, max_fee_msat)
            .await?;
        if self.after_payment().await {
            return Err(konsensus_core::traits::lightning::LightningError::Connection("test: the payment's answer was lost".into()));
        }
        Ok(paid)
    }
    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        max_fee_msat: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        if let Wallet::KeysendTo(owner) = self.kind {
            let payee = SharedMockProvider::new(&self.ledger, owner, 0)?;
            if payee.get_node_pubkey().await.as_deref() == Some(dest) {
                let invoice = payee.create_invoice(amount, "keysend", 60).await?;
                return self.wallet.pay_invoice_with_fee_limit(&invoice.bolt11, max_fee_msat).await;
            }
        }
        let paid = self
            .wallet
            .keysend_with_fee_limit(dest, amount, memo, max_fee_msat)
            .await?;
        if self.after_payment().await {
            return Err(konsensus_core::traits::lightning::LightningError::Connection("test: the payment's answer was lost".into()));
        }
        Ok(paid)
    }
    fn routing_fee_policy(&self) -> konsensus_core::traits::lightning::RoutingFeePolicy {
        self.wallet.routing_fee_policy()
    }
    async fn get_payment_status(
        &self,
        hash: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        if self.pause.hide_payment_status.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(konsensus_core::traits::lightning::LightningError::Connection("test: the wallet does not answer".into()));
        }
        self.wallet.get_payment_status(hash).await
    }
    async fn create_stateless_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.wallet
            .create_stateless_invoice(amount, description, expiry)
            .await
    }
    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.wallet.get_balance_msat().await
    }
    async fn list_payments(
        &self,
        limit: u32,
    ) -> Result<
        Vec<konsensus_core::traits::lightning::PaymentDetails>,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.wallet.list_payments(limit).await
    }
    async fn get_node_pubkey(&self) -> Option<String> {
        self.wallet.get_node_pubkey().await
    }
    async fn is_available(&self) -> bool {
        true
    }

    async fn forget_pending_invoice(
        &self,
        payment_hash: &str,
    ) -> Result<bool, konsensus_core::traits::lightning::LightningError> {
        self.wallet.forget_pending_invoice(payment_hash).await
    }

    async fn purge_expired_pending_invoices(
        &self,
        now_unix: u64,
    ) -> Result<u32, konsensus_core::traits::lightning::LightningError> {
        self.wallet.purge_expired_pending_invoices(now_unix).await
    }

    async fn pending_invoice_expiries(
        &self,
    ) -> Result<Vec<(String, u64)>, konsensus_core::traits::lightning::LightningError> {
        self.wallet.pending_invoice_expiries().await
    }
}

/// The reviewers' scheduling hooks, without touching production code: the
/// payer's API sees its transport through [`Hooked`], which, when armed,
/// suspends the compose task until the test releases it, either right after
/// `mark_admission_paid` (before the proof is built and sent) or right after
/// `admission_paid_on_connection` (after the coverage of a settled proof was
/// read, before it is acted on). It changes no wallet, journal, transport or
/// privilege state.
#[derive(Default)]
struct PauseAfterMark {
    armed: std::sync::atomic::AtomicBool,
    armed_query: std::sync::atomic::AtomicBool,
    armed_eager: std::sync::atomic::AtomicBool,
    armed_page_send: std::sync::atomic::AtomicBool,
    proof_sent: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
    /// Raise this price by 1,000 msat right before the paid chat envelope
    /// send after the given number of further ones.
    raise_before_chat_send: std::sync::Mutex<Option<(u32, Arc<std::sync::atomic::AtomicU64>)>>,
    /// The payee drops the link right after admitting it, before the paid
    /// chat envelope is resent on it: this many times (negative: always).
    drop_after_admission: std::sync::atomic::AtomicI32,
    /// The paid chat envelope resent after an admission is lost in flight:
    /// the link stays up, the payee never sees it.
    lose_after_admission: std::sync::atomic::AtomicBool,
    /// Pause right after the wallet paid an invoice, before the payer hears
    /// of it (the payment is out; the call can be dropped there).
    armed_payment: std::sync::atomic::AtomicBool,
    /// Admission proofs never reach the payee (the payer thinks it sent
    /// them): the payee keeps refusing on the link the payer paid for.
    lose_admission_proof: std::sync::atomic::AtomicBool,
    /// This many admission quote requests never reach the payee (as when its
    /// refusal is suppressed): the payer hears nothing and times out.
    lose_admission_quotes: std::sync::atomic::AtomicI32,
    /// The wallet answers no payment-status query (outcome unknown).
    hide_payment_status: std::sync::atomic::AtomicBool,
    /// Before a price rise, wait until this payee has admitted this payer's
    /// link: the rise must hit the resent message, not the admission.
    raise_after_admitted_by: std::sync::Mutex<Option<(Arc<NoiseTransport>, NodeId)>>,
}

impl PauseAfterMark {
    fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    /// Pause after the next paid-flag read: the connection used to classify
    /// the proof has been read, nothing has been marked or sent.
    fn arm_after_classification(&self) {
        self.armed_query
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    /// Pause right before the first raw frame written after the admission
    /// proof went out: the payer's eager PrekeyOffer (PSI-SPEED), after its
    /// eligibility was decided and before it is written.
    fn arm_before_eager_offer(&self) {
        self.proof_sent
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.armed_eager
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    fn arm_before_page_send(&self) {
        self.armed_page_send
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    async fn hold_eager(&self) {
        if self
            .proof_sent
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.hold(&self.armed_eager).await;
        }
    }
    async fn hold(&self, armed: &std::sync::atomic::AtomicBool) {
        if armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.reached.notify_one();
            self.release.notified().await;
        }
    }
    async fn reached(&self) {
        tokio::time::timeout(LOAD_WAIT, self.reached.notified())
            .await
            .expect("compose reached mark_admission_paid");
    }
    fn release(&self) {
        self.release.notify_one();
    }
}

/// The node's transport as its API sees it: pure delegation, plus the hook.
struct Hooked {
    inner: Arc<NoiseTransport>,
    pause: Arc<PauseAfterMark>,
}

#[async_trait::async_trait]
impl MessageTransport for Hooked {
    async fn send(
        &self,
        peer: &NodeId,
        envelope: &konsensus_core::UkmEnvelope,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        if envelope.kind == konsensus_core::kind::KIND_PAGE_REQUEST {
            self.pause.hold(&self.pause.armed_page_send).await;
        }
        if envelope.is_admission_proof() && self.pause.lose_admission_proof.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        if envelope.kind == konsensus_core::kind::KIND_CHAT && !envelope.is_admission_proof() {
            let raise = {
                let mut armed = self.pause.raise_before_chat_send.lock().unwrap();
                match armed.take() {
                    Some((0, price)) => Some(price),
                    Some((skip, price)) => { *armed = Some((skip - 1, price)); None }
                    None => None,
                }
            };
            if let Some(price) = raise {
                let admitter = self.pause.raise_after_admitted_by.lock().unwrap().clone();
                if let Some((payee, payer)) = admitter {
                    for _ in 0..250 {
                        if payee.is_privileged_now(&payer).await { break; }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                price.store(1_000, std::sync::atomic::Ordering::SeqCst);
            }
            let drops = &self.pause.drop_after_admission;
            if drops.load(std::sync::atomic::Ordering::SeqCst) != 0 && self.inner.admission_paid_on_connection(peer).await {
                if drops.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                    drops.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = self.inner.disconnect(peer).await;
                return Err(konsensus_core::traits::transport::TransportError::NotConnected("test: the payee dropped the link after admitting it".into()));
            }
            if self.pause.lose_after_admission.load(std::sync::atomic::Ordering::SeqCst)
                && self.inner.admission_paid_on_connection(peer).await
            {
                return Ok(());
            }
        }
        self.inner.send(peer, envelope).await
    }
    async fn recv(
        &self,
    ) -> Result<konsensus_core::UkmEnvelope, konsensus_core::traits::transport::TransportError>
    {
        self.inner.recv().await
    }
    async fn connect(
        &self,
        peer: &NodeId,
        addr: &str,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        self.inner.connect(peer, addr).await
    }
    async fn disconnect(
        &self,
        peer: &NodeId,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        self.inner.disconnect(peer).await
    }
    async fn is_connected(&self, peer: &NodeId) -> bool {
        self.inner.is_connected(peer).await
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        self.inner.connected_peers().await
    }
    async fn request_peer_exchange(
        &self,
        peer: &NodeId,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        self.inner.request_peer_exchange(peer).await
    }
    async fn send_raw_frame(
        &self,
        peer: &NodeId,
        frame_bytes: &[u8],
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        self.pause.hold_eager().await;
        let quote = matches!(
            konsensus_message::wire::Frame::from_bytes(frame_bytes),
            Ok(konsensus_message::wire::Frame::RequestInvoice { ref purpose, .. })
                if purpose.as_str() == konsensus_core::admission_quote::PURPOSE
        );
        let lose = &self.pause.lose_admission_quotes;
        if quote && lose.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            lose.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(());
        }
        self.inner.send_raw_frame(peer, frame_bytes).await
    }
    async fn send_raw_frame_on_paid_connection(
        &self,
        peer: &NodeId,
        since: std::time::Instant,
        frame_bytes: &[u8],
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        self.pause.hold_eager().await;
        self.inner
            .send_raw_frame_on_paid_connection(peer, since, frame_bytes)
            .await
    }
    async fn peer_info(
        &self,
        peer: &NodeId,
    ) -> Option<konsensus_core::traits::transport::ConnectedPeerInfo> {
        self.inner.peer_info(peer).await
    }
    async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
        self.inner.connected_since(peer).await
    }
    async fn admission_paid_on_connection(&self, peer: &NodeId) -> bool {
        let paid = self.inner.admission_paid_on_connection(peer).await;
        self.pause.hold(&self.pause.armed_query).await;
        paid
    }
    async fn mark_admission_paid(&self, peer: &NodeId, since: std::time::Instant) {
        self.inner.mark_admission_paid(peer, since).await;
        self.pause.hold(&self.pause.armed).await;
    }
    async fn send_on_connection(
        &self,
        peer: &NodeId,
        since: Option<std::time::Instant>,
        envelope: &konsensus_core::UkmEnvelope,
    ) -> Result<(), konsensus_core::traits::transport::TransportError> {
        if envelope.is_admission_proof() && self.pause.lose_admission_proof.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let sent = self.inner.send_on_connection(peer, since, envelope).await;
        if sent.is_ok()
            && self
                .pause
                .armed_eager
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.pause
                .proof_sent
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        sent
    }
    async fn add_to_whitelist(&self, peer: &NodeId) {
        self.inner.add_to_whitelist(peer).await
    }
    async fn remove_from_whitelist(&self, peer: &NodeId) {
        self.inner.remove_from_whitelist(peer).await
    }
    async fn supervise_peer(&self, peer: &NodeId, addr: &str) {
        self.inner.supervise_peer(peer, addr).await
    }
}

/// One node: real session handler, real message handler, real API router.
struct Node {
    id: NodeId,
    pause: Arc<PauseAfterMark>,
    identity: Arc<NodeIdentity>,
    transport: Arc<NoiseTransport>,
    sessions: Arc<SessionManager>,
    storage: Arc<dyn konsensus_storage::Storage>,
    audit: Arc<konsensus_api::audit::AuditLog>,
    wallet: Arc<SharedMockProvider>,
    routing: Arc<konsensus_routing::RoutingTable>,
    peer_prices: Arc<konsensus_pricing::PeerPriceCache>,
    peer_ln_pubkeys: Arc<
        tokio::sync::Mutex<HashMap<NodeId, konsensus_core::lightning_binding::PeerLightningKey>>,
    >,
    router: axum::Router,
    auth: String,
    front_door: konsensus_api::handlers::front_door::FrontDoorStore,
    /// The app state's own registry and message runtime.
    registry: Arc<tokio::sync::RwLock<PeerRegistry>>,
    runtime: Arc<konsensus_api::state::MessageRuntime>,
    delivered: mpsc::UnboundedReceiver<String>,
    shutdown: watch::Sender<bool>,
    data_dir: PathBuf,
    _dir: Option<tempfile::TempDir>,
    /// Added to every price this node asks, msat (a price rise).
    price_rise: Arc<std::sync::atomic::AtomicU64>,
}

/// The app state states its network, as a real node does.
fn test_network() -> konsensus_api::handlers::introduction::IntroductionSettings {
    let mut settings = konsensus_api::handlers::introduction::IntroductionSettings::default();
    settings.network = Some("regtest".into());
    settings
}

/// A static price list whose every price can be raised while the node runs.
struct RaisablePricing {
    inner: konsensus_pricing::StaticPricingEngine,
    rise: Arc<std::sync::atomic::AtomicU64>,
}

#[async_trait::async_trait]
impl konsensus_core::traits::pricing::PricingEngine for RaisablePricing {
    async fn get_price_msat(&self, kind: u16) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        let rise = self.rise.load(std::sync::atomic::Ordering::SeqCst);
        self.inner.get_price_msat(kind).await.map(|price| price + rise)
    }
    async fn get_category_price_msat(
        &self,
        category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        let rise = self.rise.load(std::sync::atomic::Ordering::SeqCst);
        self.inner.get_category_price_msat(category).await.map(|price| price + rise)
    }
    fn category_price_overrides(&self) -> Option<Vec<u16>> {
        self.inner.category_price_overrides()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct NodeSpec<'a> {
    identity: Arc<NodeIdentity>,
    whitelist: Vec<NodeId>,
    ledger: &'a Path,
    name: &'a str,
    balance_msat: u64,
    wallet: Wallet,
    peer: Option<NodeId>,
    /// Reuse a data dir (a restart keeps the admission journal).
    data_dir: Option<PathBuf>,
    /// Keep E2EE sessions in this store.
    session_store: Option<Arc<dyn konsensus_crypto::SessionStore>>,
    /// This node's tariff, if not the shared one.
    pricing: Option<Arc<dyn konsensus_core::traits::pricing::PricingEngine>>,
    /// Serve as a relay with this engine.
    relay: Option<Arc<crate::relay::RelayEngine>>,
}

async fn start_node(spec: NodeSpec<'_>) -> Node {
    let (dir, data_dir) = match spec.data_dir {
        Some(path) => (None, path),
        None => {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().to_path_buf();
            (Some(dir), path)
        }
    };
    let identity = spec.identity;
    let id = *identity.node_id();
    let transport = Arc::new(NoiseTransport::new(
        Arc::clone(&identity),
        TransportConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admission_mode: ReachabilityMode::PriceOpen,
            whitelist: spec.whitelist,
            capabilities: crate::node::default_advertised_capabilities(spec.relay.is_some()),
            ..Default::default()
        },
    ));
    transport.start_listener().await.unwrap();

    let wallet =
        Arc::new(SharedMockProvider::new(spec.ledger, spec.name, spec.balance_msat).unwrap());
    let pause = Arc::new(PauseAfterMark::default());
    let lightning: Arc<dyn LightningProvider> = match spec.wallet {
        Wallet::Plain => Arc::clone(&wallet) as Arc<dyn LightningProvider>,
        kind => Arc::new(Faulty {
            wallet: Arc::clone(&wallet),
            kind,
            transport: Arc::clone(&transport),
            peer: spec.peer,
            calls: Default::default(),
            pause: Arc::clone(&pause),
            ledger: spec.ledger.to_path_buf(),
        }),
    };
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::sqlite::SqliteStorage::in_memory().await.unwrap());
    let sessions = Arc::new(match spec.session_store {
        Some(store) => SessionManager::with_store(Arc::clone(&identity), store),
        None => SessionManager::new(Arc::clone(&identity)),
    });
    let registry = Arc::new(tokio::sync::RwLock::new(PeerRegistry::new()));
    let audit = Arc::new(
        konsensus_api::audit::AuditLog::open(data_dir.join(format!("audit-{id}.log"))).unwrap(),
    );
    let price_rise = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine> = spec.pricing.clone().unwrap_or_else(|| Arc::new(RaisablePricing {
        inner: konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            chat_msat: CHAT_MSAT,
            ..Default::default()
        }),
        rise: Arc::clone(&price_rise),
    }));
    let chain: Arc<dyn konsensus_core::traits::chain::ChainProvider> =
        Arc::new(konsensus_chain::mock::MockChainProvider::new());
    let peer_prices = Arc::new(konsensus_pricing::PeerPriceCache::new());
    let routing = Arc::new(konsensus_routing::RoutingTable::with_defaults());
    let (ws_broadcast, mut ws_rx) = broadcast::channel(64);
    let (ws_delivery_tx, _) = broadcast::channel(64);
    let invoice_requests = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let peer_ln_pubkeys = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    // One map, shared by the app state and the session handler (as in main).
    let peer_ln_key_proofs: Arc<_> = Default::default();
    let (shutdown, shutdown_rx) = watch::channel(false);
    // Porch: the published card and `data_dir/pages` (browse_two_node).
    let front_door = konsensus_api::handlers::front_door::FrontDoorStore::default();
    let content_server = Arc::new(
        crate::content_server::ContentServer::new(crate::content_server::ContentServerConfig {
            content_dir: data_dir.join("pages"),
            ..Default::default()
        })
        .unwrap(),
    );
    // As a node on a real backend: the gate checks settlement with the wallet,
    // so an unpaid envelope (e.g. the peer's mock-priced profile) promotes nothing.
    let gate = Arc::new(konsensus_core::PaymentGate::with_config(
        konsensus_core::gate::GateConfig {
            verify_lightning_settlement: true,
            ..Default::default()
        },
    ));

    let state = Arc::new(konsensus_api::AppState {
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: false,
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage: Arc::clone(&storage),
        lightning: Arc::clone(&lightning),
        chain: Arc::clone(&chain),
        pricing: Arc::clone(&pricing),
        gate: Arc::clone(&gate),
        peer_registry: Arc::clone(&registry),
        transport: Arc::new(Hooked {
            inner: Arc::clone(&transport),
            pause: Arc::clone(&pause),
        }) as Arc<dyn MessageTransport>,
        session_manager: Arc::clone(&sessions),
        jwt_secret: JWT_SECRET.into(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: ws_broadcast.clone(),
        call_devices: Default::default(),
        ws_delivery_broadcast: ws_delivery_tx.clone(),
        rate_limiter: Arc::new(konsensus_api::rate_limit::RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(
            konsensus_api::rate_limit::RateLimiter::mnemonic_reveal_default(),
        ),
        audit_log: Arc::clone(&audit),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::clone(&peer_prices),
        routing: Arc::clone(&routing),
        plaintext_cipher: None,
        send_timestamps: Arc::clone(&send_timestamps),
        invoice_requests: Arc::clone(&invoice_requests),
        // The admission journal lives here, so a restart can recover it.
        data_dir: Some(data_dir.clone()),
        backup_dir: None,
        peer_ln_pubkeys: Arc::clone(&peer_ln_pubkeys),
        peer_ln_key_proofs: Arc::clone(&peer_ln_key_proofs),
        lightning_backend: "shared_mock".into(),
        chain_backend: "mock".into(),
        introduction: test_network(),
        front_door: front_door.clone(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
        message_runtime: Default::default(),
        file_staging: Default::default(),
    });

    tokio::spawn(run_msg_handler(MsgHandlerDeps {
        transport: Arc::clone(&transport),
        transport_ack: Arc::clone(&transport),
        storage: Arc::clone(&storage),
        gate,
        pricing: Arc::clone(&pricing),
        lightning: Arc::clone(&lightning),
        chain: Arc::clone(&chain),
        peer_registry: Arc::clone(&registry),
        session_manager: Arc::clone(&sessions),
        nonce_adapter: Arc::new(konsensus_storage::StorageNonceAdapter::new(Arc::clone(
            &storage,
        ))),
        content_server: Some(content_server.clone()),
        front_door: front_door.clone(),
        routing: Arc::clone(&routing),
        identity: Arc::clone(&identity),
        plaintext_cipher: Arc::new(konsensus_crypto::PlaintextCacheCipher::new(
            identity.aes_key(),
        )),
        call_devices: state.call_devices.clone(),
        call_reply_free: false,
        ws_tx: ws_broadcast.clone(),
        audit_log: Arc::clone(&audit),
        admission_mode: ReachabilityMode::PriceOpen,
        relay_engine: spec.relay.clone(),
        shutdown_rx: shutdown_rx.clone(),
    }));
    // Nothing drains these here: the pending flusher and auto-channel opener
    // are not under test. Leaked so their senders stay open.
    let (pending_tx, pending_rx) = mpsc::channel(64);
    let (auto_channel_tx, auto_rx) = mpsc::channel(64);
    std::mem::forget((pending_rx, auto_rx));
    tokio::spawn(run_session_handler(SessionHandlerDeps {
        call_hangup_invoice: false,
        content_server: Some(content_server.clone()),
        front_door: front_door.clone(),
        min_admission_cost_msat: 0,
        privacy: Default::default(),
        peer_exchange_floor: 0,
        transport: Arc::clone(&transport),
        session_manager: Arc::clone(&sessions),
        storage: Arc::clone(&storage),
        our_node_id: id,
        identity: Arc::clone(&identity),
        audit_log: Arc::clone(&audit),
        pricing: Arc::clone(&pricing),
        chain: Arc::clone(&chain),
        peer_prices: Arc::clone(&peer_prices),
        peer_registry: Arc::clone(&registry),
        routing: Arc::clone(&routing),
        gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(Default::default())),
        send_timestamps,
        lightning: Arc::clone(&lightning),
        lightning_addr: None,
        mock_lightning: true,
        invoice_requests,
        peer_ln_pubkeys: Arc::clone(&peer_ln_pubkeys),
        peer_ln_key_proofs: Arc::clone(&peer_ln_key_proofs),
        ws_broadcast,
        ws_delivery_tx,
        pending_tx,
        starter_hub_tx: None,
        starter_newcomer_tx: None,
        auto_channel_tx,
        shutdown_rx,
    }));

    // Each decrypted, delivered plaintext, in order.
    let (delivered_tx, delivered) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            match ws_rx.recv().await {
                Ok(msg) => {
                    if let Some(text) = msg.plaintext.clone() {
                        let _ = delivered_tx.send(text);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let token = konsensus_api::auth::create_token(
        &id.to_hex(),
        JWT_SECRET,
        konsensus_api::auth::Scope::all(),
    )
    .unwrap();
    let runtime = Arc::clone(&state.message_runtime);
    let router = konsensus_api::build_router(state)
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))));
    Node {
        id,
        pause,
        identity,
        transport,
        sessions,
        storage,
        audit,
        wallet,
        routing,
        peer_prices,
        peer_ln_pubkeys,
        router,
        auth: format!("Bearer {token}"),
        front_door,
        registry,
        runtime,
        delivered,
        shutdown,
        data_dir,
        _dir: dir,
        price_rise,
    }
}

impl Node {
    fn addr(&self) -> String {
        self.transport.listen_addr().unwrap().to_string()
    }

    async fn post(&self, uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// The owner's chat to `to`, through the real compose route, under a total
    /// cap above every price these tests use (a payment to a peer without an
    /// open session needs one), so the cap never decides an outcome here.
    async fn compose(&self, to: &NodeId, text: &str) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/messages/compose",
            serde_json::json!({
                "recipient": to.to_hex(),
                "kind": konsensus_core::kind::KIND_CHAT,
                "plaintext": text,
                "max_total_msat": OWNER_TOTAL_CAP_MSAT,
            }),
        )
        .await
    }

    /// The owner's message of `kind` to `to`, as [`Self::compose`].
    async fn compose_kind(&self, to: &NodeId, text: &str, kind: u16) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/messages/compose",
            serde_json::json!({
                "recipient": to.to_hex(),
                "kind": kind,
                "plaintext": text,
                "max_total_msat": OWNER_TOTAL_CAP_MSAT,
            }),
        )
        .await
    }

    /// Compose under a caller-chosen operation id (a retry reuses it).
    async fn compose_op(&self, to: &NodeId, text: &str, operation_id: &str) -> (StatusCode, serde_json::Value) {
        self.compose_op_with(to, text, operation_id, false).await
    }

    /// `readmit_after_cap`: the user's own click past the per-contact limit.
    async fn compose_op_with(&self, to: &NodeId, text: &str, operation_id: &str, readmit_after_cap: bool) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/messages/compose",
            serde_json::json!({
                "recipient": to.to_hex(),
                "kind": konsensus_core::kind::KIND_CHAT,
                "plaintext": text,
                "max_total_msat": OWNER_TOTAL_CAP_MSAT,
                "operation_id": operation_id,
                "readmit_after_cap": readmit_after_cap,
            }),
        )
        .await
    }

    /// Compose under caller-chosen caps: an all-in total and a routing-fee
    /// ceiling. A retry with other caps does not change them.
    async fn compose_op_capped(&self, to: &NodeId, text: &str, operation_id: &str, max_total_msat: u64, max_routing_fee_msat: u64) -> (StatusCode, serde_json::Value) {
        self.compose_kind_capped(to, text, operation_id, konsensus_core::kind::KIND_CHAT, max_total_msat, max_routing_fee_msat).await
    }

    /// [`Self::compose_op_capped`] for a message of `kind`.
    async fn compose_kind_capped(&self, to: &NodeId, text: &str, operation_id: &str, kind: u16, max_total_msat: u64, max_routing_fee_msat: u64) -> (StatusCode, serde_json::Value) {
        self.post(
            "/api/v1/messages/compose",
            serde_json::json!({
                "recipient": to.to_hex(),
                "kind": kind,
                "plaintext": text,
                "max_total_msat": max_total_msat,
                "max_routing_fee_msat": max_routing_fee_msat,
                "operation_id": operation_id,
            }),
        )
        .await
    }

    /// Each payment this node made, msat, oldest first.
    /// An operation's row as the logs need it: state, last error, counters.
    async fn operation_row(&self, operation_id: &str) -> String {
        match self.storage.get_outbox_operation(operation_id).await {
            Ok(Some(op)) => format!("state={} last_error={:?} recovery={}", op.state, op.last_error, String::from_utf8_lossy(&op.recovery)),
            other => format!("{other:?}"),
        }
    }

    async fn paid_out(&self) -> Vec<u64> {
        let mut paid: Vec<_> = self
            .wallet
            .list_payments(100)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.direction == PaymentDirection::Outgoing)
            .map(|p| (p.timestamp, p.amount_msat))
            .collect();
        paid.sort();
        paid.into_iter().map(|(_, msat)| msat).collect()
    }

    /// This node's P2 refusals so far, summed over the hourly buckets.
    fn refused(&self) -> Refused {
        let mut total = Refused::new();
        for bucket in self.audit.membrane().pre_payment_refusals().buckets {
            for (reason, n) in bucket.counts {
                *total.entry(reason).or_default() += n;
            }
        }
        total
    }

    /// Fully privileged (whitelisted or promoted by the peer's payment). An
    /// admission WE paid does not count: see `paid_on_connection`.
    async fn privileged(&self, peer: &NodeId) -> bool {
        self.transport
            .connected_privileged_peers()
            .await
            .contains(peer)
    }

    async fn paid_on_connection(&self, peer: &NodeId) -> bool {
        self.transport.admission_paid_on_connection(peer).await
    }

    async fn weight(&self, peer: &NodeId) -> f64 {
        self.routing.get_peer_weight(peer).await.unwrap_or(0.0)
    }

    /// The next plaintext this node delivers, and nothing else behind it.
    async fn delivered_once(&mut self, text: &str) {
        // Generous: a loaded runner can take seconds to hand a delivery to the feed.
        let got = tokio::time::timeout(LOAD_WAIT, self.delivered.recv()).await;
        assert_eq!(got.ok().flatten().as_deref(), Some(text));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            self.delivered.try_recv().is_err(),
            "{text:?} delivered more than once"
        );
    }

    fn stop(&self) {
        let _ = self.shutdown.send(true);
        self.transport.shutdown();
    }
}

async fn wait_until<F, Fut>(what: &str, within: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting until {what}");
}

/// Who holds whom in their whitelist, and who dials.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// The card path: nobody lists anybody; the payer dials.
    CardOnly,
    /// The launcher `reply` case: the payee listed the payer and dialled it;
    /// the payer did not list the payee.
    ReplyToDialler,
    /// The tester guide's order: the payer listed the payee and dialled it.
    WhitelistedDialler,
}

struct Pair {
    payer: Node,
    payee: Node,
    ledger: tempfile::TempDir,
}

async fn pair(shape: Shape, order: Order, payer_wallet: Wallet, payee_wallet: Wallet) -> Pair {
    pair_with_payer_store(shape, order, payer_wallet, payee_wallet, None).await
}

async fn pair_with_payer_store(
    shape: Shape,
    order: Order,
    payer_wallet: Wallet,
    payee_wallet: Wallet,
    payer_store: Option<Arc<dyn konsensus_crypto::SessionStore>>,
) -> Pair {
    pair_with_prices(shape, order, payer_wallet, payee_wallet, payer_store, true, None).await
}

/// `prices_known: false` starts with no price tables: each node learns the
/// other's prices only from the frames the paid first contact brings.
async fn pair_with_prices(
    shape: Shape,
    order: Order,
    payer_wallet: Wallet,
    payee_wallet: Wallet,
    payer_store: Option<Arc<dyn konsensus_crypto::SessionStore>>,
    prices_known: bool,
    payee_pricing: Option<Arc<dyn konsensus_core::traits::pricing::PricingEngine>>,
) -> Pair {
    let (payer_id, payee_id) = identities(order);
    let (payer_node, payee_node) = (*payer_id.node_id(), *payee_id.node_id());
    let (payer_list, payee_list) = match shape {
        Shape::CardOnly => (vec![], vec![]),
        Shape::ReplyToDialler => (vec![], vec![payer_node]),
        Shape::WhitelistedDialler => (vec![payee_node], vec![]),
    };
    let ledger = tempfile::tempdir().unwrap();
    let ledger_path = ledger.path().join("ledger.db");
    let payer = start_node(NodeSpec {
        identity: payer_id, whitelist: payer_list, ledger: &ledger_path, name: "payer",
        balance_msat: 1_000_000, wallet: payer_wallet, peer: Some(payee_node), data_dir: None, session_store: payer_store, pricing: None, relay: None,
    })
    .await;
    let payee = start_node(NodeSpec {
        identity: payee_id, whitelist: payee_list, ledger: &ledger_path, name: "payee",
        balance_msat: 0, wallet: payee_wallet, peer: None, data_dir: None, session_store: None, pricing: payee_pricing.clone(), relay: None,
    })
    .await;
    // The payee issues no admission quote in its first second (F1 quarantine).
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    // Both run the same tariff. Each holds the other's table as learned on a
    // privileged connection, so a reconnect re-admits at a known price rather
    // than being refused as peer_price_unknown.
    let pricing = konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        chat_msat: CHAT_MSAT,
        ..Default::default()
    });
    let height = konsensus_core::traits::chain::ChainProvider::get_block_height(
        &konsensus_chain::mock::MockChainProvider::new(),
    )
    .await
    .unwrap();
    if prices_known {
        // The payer holds the payee's table as the payee publishes it: from
        // its own engine when it runs one (an older contact's included).
        let payee_table: &dyn konsensus_core::traits::pricing::PricingEngine =
            payee_pricing.as_deref().unwrap_or(&pricing);
        crate::session_handler::seed_contact_prices(&payer.peer_prices, payee_node, payee_table, height).await;
        crate::session_handler::seed_contact_prices(&payee.peer_prices, payer_node, &pricing, height).await;
    }
    let pair = Pair {
        payer,
        payee,
        ledger,
    };
    pair.dial(shape).await;
    pair
}

impl Pair {
    fn ledger(&self) -> PathBuf {
        self.ledger.path().join("ledger.db")
    }

    /// Wait until the payee saw the link drop, then dial a card-only link again.
    ///
    /// The payer's supervisor redials within a second of a drop, so both ends
    /// may never be seen disconnected at the same poll (on a loaded runner the
    /// polls stretch and the gap falls between them). As `flap` does, wait for
    /// each end's connection to CHANGE: gone, or a newer one.
    async fn redial(&self) {
        let payee_before = self.payee.transport.connected_since(&self.payer.id).await;
        let payer_before = self.payer.transport.connected_since(&self.payee.id).await;
        // A link still up is dropped by the payee, as a draining payee would.
        let _ = self.payee.transport.disconnect(&self.payer.id).await;
        wait_until("both ends see the drop", LOAD_WAIT, || async {
            let payee_now = self.payee.transport.connected_since(&self.payer.id).await;
            let payer_now = self.payer.transport.connected_since(&self.payee.id).await;
            (payee_before.is_none() || payee_now != payee_before) && (payer_before.is_none() || payer_now != payer_before)
        }).await;
        self.dial(Shape::CardOnly).await;
    }

    async fn dial(&self, shape: Shape) {
        match shape {
            Shape::ReplyToDialler => self
                .payee
                .transport
                .connect(&self.payer.id, &self.payer.addr())
                .await
                .unwrap(),
            Shape::CardOnly | Shape::WhitelistedDialler => self
                .payer
                .transport
                .connect(&self.payee.id, &self.payee.addr())
                .await
                .unwrap(),
        }
        wait_until(
            "both sides see the connection",
            LOAD_WAIT,
            || async {
                self.payer.transport.is_connected(&self.payee.id).await
                    && self.payee.transport.is_connected(&self.payer.id).await
            },
        )
        .await;
    }

    /// The payee drops the connection; the payer dials again (card shape).
    ///
    /// The payer's own dial supervises the payee, and the supervisor redials
    /// within a second of the drop. A redial can land between two polls, so
    /// the payer may never be seen disconnected: wait for its connection to
    /// change instead (gone, or a newer one).
    async fn flap(&self) {
        let before = self.payer.transport.connected_since(&self.payee.id).await;
        assert!(before.is_some(), "flap needs a live connection");
        self.payee
            .transport
            .disconnect(&self.payer.id)
            .await
            .unwrap();
        let saw_gap = std::sync::atomic::AtomicBool::new(false);
        wait_until(
            "the payer drops its old connection",
            LOAD_WAIT,
            || async {
                let now = self.payer.transport.connected_since(&self.payee.id).await;
                if now.is_none() {
                    saw_gap.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                now != before
            },
        )
        .await;
        eprintln!(
            "flap: payer connection {before:?} -> {:?}, disconnected state seen: {}",
            self.payer.transport.connected_since(&self.payee.id).await,
            saw_gap.load(std::sync::atomic::Ordering::Relaxed)
        );
        self.dial(Shape::CardOnly).await;
    }

    fn stop(&self) {
        self.payer.stop();
        self.payee.stop();
    }
}

/// A bare transport: a stranger that only sends what the test tells it to,
/// and records everything the node sends back.
fn stranger() -> (Arc<NodeIdentity>, Arc<NoiseTransport>) {
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let transport = Arc::new(NoiseTransport::new(
        Arc::clone(&identity),
        TransportConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admission_mode: ReachabilityMode::PriceOpen,
            ..Default::default()
        },
    ));
    (identity, transport)
}

/// Control events a bare transport received within `window`.
async fn received(transport: &NoiseTransport, window: Duration) -> Vec<ControlEvent> {
    let mut events = Vec::new();
    let deadline = tokio::time::Instant::now() + window;
    while let Ok(Some(event)) = tokio::time::timeout_at(deadline, transport.recv_control()).await {
        events.push(event);
    }
    events
}

// ── 1–3: first contact delivers exactly once, for one admission ──────────

async fn first_contact_delivers_once(shape: Shape, order: Order) {
    first_contact_delivers_once_with(shape, order, true).await;
}

async fn first_contact_delivers_once_with(shape: Shape, order: Order, prices_known: bool) {
    let mark = log_mark();
    let mut net = pair_with_prices(shape, order, Wallet::Plain, Wallet::Plain, None, prices_known, None).await;
    let payee = net.payee.id;

    // Snapshot the payer's refusals the moment our admission is marked paid
    // (the after-mark hook, released at once): the reply-to-dialler payee may
    // offer its prekey before we paid, and that drop is expected.
    net.payer.pause.arm();
    let ((status, body), before) = tokio::join!(net.payer.compose(&payee, "hello"), async {
        net.payer.pause.reached().await;
        let before = net.payer.refused();
        net.payer.pause.release();
        before
    });
    assert_eq!(status, StatusCode::OK, "{shape:?}/{order:?}: {body}");
    assert_eq!(body["delivered"], true, "{body}");
    net.payee.delivered_once("hello").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "one admission + the message"
    );

    // After our admission settled, our gate dropped nothing the payee sent to
    // complete it (the payee is the only peer here).
    let settled = logged_since(
        mark,
        &["first-contact admission: settled", &format!("peer={payee}")],
    );
    assert_eq!(
        settled.len(),
        1,
        "{shape:?}/{order:?}: one admission settled"
    );
    let after = net.payer.refused();
    for reason in [
        PrePaymentReason::SessionBeforePayment,
        PrePaymentReason::DeliveryBeforePayment,
        PrePaymentReason::PriceBeforePayment,
    ] {
        assert_eq!(
            refused_delta(&before, &after, reason),
            0,
            "{shape:?}/{order:?}: dropped the paid payee's frame ({reason:?})"
        );
    }

    // The session holds: the next message pays the message only.
    let (status, body) = net.payer.compose(&payee, "again").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // With no table held, the payee answered our PriceQuery and we took the
    // answer on the connection we paid admission on (not peer_price_unknown).
    if !prices_known {
        assert!(
            net.payer.peer_prices.kind_answered_at(&payee, 0).await.is_some(),
            "{shape:?}/{order:?}: the second send was priced by the payee's answer"
        );
    }
    net.payee.delivered_once("again").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 3],
        "no second admission"
    );
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_card_only_first_contact_delivers_once_payer_initiates() {
    first_contact_delivers_once(Shape::CardOnly, Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_card_only_first_contact_delivers_once_payee_initiates() {
    first_contact_delivers_once(Shape::CardOnly, Order::PayerHigher).await;
}

/// No price table before the first contact: the paid first contact itself
/// must leave the payer able to price the next message (no 409
/// peer_price_unknown on the second send).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_card_only_no_prior_prices_second_message_is_priced_payer_initiates() {
    first_contact_delivers_once_with(Shape::CardOnly, Order::PayerLower, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_card_only_no_prior_prices_second_message_is_priced_payee_initiates() {
    first_contact_delivers_once_with(Shape::CardOnly, Order::PayerHigher, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_reply_to_dialler_first_contact_delivers_once_payer_initiates() {
    first_contact_delivers_once(Shape::ReplyToDialler, Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_reply_to_dialler_first_contact_delivers_once_payee_initiates() {
    first_contact_delivers_once(Shape::ReplyToDialler, Order::PayerHigher).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3_whitelisted_dialler_first_contact_delivers_once_payer_initiates() {
    first_contact_delivers_once(Shape::WhitelistedDialler, Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3_whitelisted_dialler_first_contact_delivers_once_payee_initiates() {
    first_contact_delivers_once(Shape::WhitelistedDialler, Order::PayerHigher).await;
}

// ── 4–6, 11: retries ─────────────────────────────────────────────────────

/// 4: the payee's message invoice fails once after the admission settled. A
/// retry on the same connection inside the window pays no second admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_retry_on_the_same_connection_does_not_repay() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerHigher,
        Wallet::Plain,
        Wallet::FailFirstMessageInvoice,
    )
    .await;
    let payee = net.payee.id;

    let (status, body) = net.payer.compose(&payee, "invoice fails").await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT],
        "the admission settled once"
    );
    assert!(net.payer.paid_on_connection(&payee).await);

    let (status, body) = net.payer.compose(&payee, "retry").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("retry").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "admission once, then the message"
    );
    net.stop();
}

/// 5: the connection flaps after the admission settled, before its proof went
/// out. The proof never reached the payee, so it is unspent: the retry
/// delivers it on the new connection and pays the message only (review
/// of b424ac5, P1: never pay again on settlement time vs connection time
/// alone). A proof that DID go out on an older connection is covered by m9
/// and the restart tests in `reconnect_recovery_tests.rs`.
async fn retry_after_flap_readmits_once(order: Order) {
    let mark = log_mark();
    let mut net = pair(
        Shape::CardOnly,
        order,
        Wallet::FlapAfterFirstPayment,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;

    let (status, body) = net.payer.compose(&payee, "lost in the flap").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(
        body["amount_msat"], CHAT_MSAT,
        "the settled admission is disclosed: {body}"
    );
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT]);

    wait_until(
        "the payee sees the drop",
        LOAD_WAIT,
        || async { !net.payee.transport.is_connected(&net.payer.id).await },
    )
    .await;
    net.dial(Shape::CardOnly).await;
    assert!(
        !net.payer.paid_on_connection(&payee).await,
        "a new connection starts unpaid"
    );

    let (status, body) = net.payer.compose(&payee, "retry").await;
    assert_eq!(status, StatusCode::OK, "{order:?}: {body}");
    net.payee.delivered_once("retry").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "the unsent admission proof admits the new connection; then the message"
    );
    assert_eq!(
        logged_since(
            mark,
            &[
                "re-sent already-paid admission envelope",
                &format!("peer={payee}")
            ]
        )
        .len(),
        1
    );
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_retry_after_flap_readmits_once_payer_initiates() {
    retry_after_flap_readmits_once(Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_retry_after_flap_readmits_once_payee_initiates() {
    retry_after_flap_readmits_once(Order::PayerHigher).await;
}

// 6 (retry after 15 min on a new connection) takes the same path as 5 — a
// settlement older than the connection — with the TTL lapse covered by the
// sender ledger's unit tests in `compose.rs` (`prior_admission` at the TTL,
// `settled_on_connection`); a 15-minute wall-clock wait is not run here.

/// 11: the payer restarts inside the window after a settled admission whose
/// proof never went out. The journal is recovered with the proof marked
/// unsent, so the new connection is admitted by that proof: nothing is paid
/// twice, and the new connection's first contact delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_payer_restart_inside_the_window_pays_once_per_connection() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerHigher,
        Wallet::FlapAfterFirstPayment,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;
    let (status, body) = net.payer.compose(&payee, "before the restart").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT]);
    let journal = net
        .payer
        .data_dir
        .join("admission-attempts")
        .join(payee.to_hex());
    assert!(journal.exists(), "the settled admission is journalled");

    // Restart the payer: same identity, same data dir, same wallet.
    net.payer.stop();
    let restarted = start_node(NodeSpec {
        identity: Arc::clone(&net.payer.identity), whitelist: vec![], ledger: &net.ledger(),
        name: "payer", balance_msat: 1_000_000, wallet: Wallet::Plain, peer: None,
        data_dir: Some(net.payer.data_dir.clone()), session_store: None, pricing: None, relay: None,
    })
    .await;
    let old = std::mem::replace(&mut net.payer, restarted);
    net.payer._dir = old._dir;
    wait_until(
        "the payee sees the old connection go",
        LOAD_WAIT,
        || async { !net.payee.transport.is_connected(&net.payer.id).await },
    )
    .await;
    net.dial(Shape::CardOnly).await;

    let (status, body) = net.payer.compose(&payee, "after the restart").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("after the restart").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "the one admission, then the message"
    );
    net.stop();
}

// ── 7, 8, 12: nothing for anyone who did not complete a paid act ─────────

/// 7: an unpaid stranger Z on the payer while it pays B. Z's prekey, prices
/// and peer-exchange request are dropped (each counted by the payer's gate,
/// and B's frames are not), Z gets nothing back, and no state is kept for Z.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7_unpaid_stranger_gets_nothing_while_the_payer_pays_someone_else() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let before = net.payer.refused();
    let (z_identity, z) = stranger();
    let z_id = *z_identity.node_id();
    z.connect(&payer, &net.payer.addr()).await.unwrap();

    let sessions = SessionManager::new(Arc::clone(&z_identity));
    let bundle = serde_json::to_value(sessions.prekey_bundle().await).unwrap();
    let compose = net.payer.compose(&payee, "to B");
    let pester = async {
        for _ in 0..2 {
            z.send_frame(
                &payer,
                &Frame::PrekeyOffer {
                    bundle: bundle.clone(),
                },
            )
            .await
            .unwrap();
            z.send_frame(
                &payer,
                &Frame::PriceTable {
                    prices: HashMap::from([("chat".into(), 1)]),
                    block_height: 1,
                    valid_blocks: 10,
                    trust_discount: 0.0,
                },
            )
            .await
            .unwrap();
            z.send_frame(&payer, &Frame::PeerExchangeRequest)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let ((status, body), ()) = tokio::join!(compose, pester);
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("to B").await;

    // Past one self-heal tick: Z still has nothing.
    let back = received(&z, Duration::from_secs(16)).await;
    assert!(
        !back.iter().any(|e| matches!(
            e,
            ControlEvent::PrekeyOffer { .. }
                | ControlEvent::SessionInit { .. }
                | ControlEvent::PriceTableReceived { .. }
                | ControlEvent::PeerExchangeReceived { .. }
        )),
        "the payer answered an unpaid stranger: {back:?}"
    );
    assert!(!net.payer.sessions.has_session(&z_id).await);
    assert!(!net.payer.privileged(&z_id).await && !net.payer.paid_on_connection(&z_id).await);
    assert!(
        net.payer
            .peer_prices
            .get_peer_price(&z_id, 0)
            .await
            .is_none(),
        "Z's prices were cached"
    );
    // Exactly Z's frames: two of each, nothing of B's paid exchange.
    let after = net.payer.refused();
    assert_eq!(
        refused_delta(&before, &after, PrePaymentReason::SessionBeforePayment),
        2,
        "{after:?}"
    );
    assert_eq!(
        refused_delta(&before, &after, PrePaymentReason::PriceBeforePayment),
        2,
        "{after:?}"
    );
    assert_eq!(
        refused_delta(&before, &after, PrePaymentReason::PeerExchangeBeforePayment),
        2,
        "{after:?}"
    );
    assert_eq!(
        refused_delta(&before, &after, PrePaymentReason::DeliveryBeforePayment),
        0,
        "{after:?}"
    );
    z.shutdown();
    net.stop();
}

/// 8: the payee we paid still gets no peer exchange, no Lightning onboarding
/// and no gossip relay out of our payment: those frames stay privileged-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8_paid_payee_gets_no_peer_exchange_lightning_or_gossip() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "hello").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("hello").await;
    assert!(net.payer.paid_on_connection(&payee).await);
    // The paid invoices carried the payee's signed binding, which the payer
    // recorded as invoice-bound (never keysent to). The unprivileged frames
    // below must leave it unchanged.
    let bound = net.payer.peer_ln_pubkeys.lock().await.get(&payee).cloned();
    assert!(
        matches!(&bound, Some(konsensus_core::lightning_binding::PeerLightningKey::InvoiceBound(_))),
        "{bound:?}"
    );

    let before = net.payer.refused();
    let gossip = {
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_CHAT,
            payee,
            konsensus_core::types::Recipient::Node(payer),
            b"gossip".to_vec(),
            konsensus_core::PaymentProof::new([1u8; 32], [2u8; 32], 1),
        )
        .build();
        let sig = net.payee.identity.sign(&envelope.signable_bytes());
        envelope.signature = konsensus_core::Signature::from_ed25519(&sig);
        envelope
    };
    net.payee
        .transport
        .send_frame(&payer, &Frame::PeerExchangeRequest)
        .await
        .unwrap();
    net.payee
        .transport
        .send_frame(
            &payer,
            &Frame::LightningInfo {
                ln_pubkey: "02".repeat(33),
                ln_addr: None,
                identity_sig: vec![],
                ln_key_sig: String::new(),
                route_hops: Vec::new(),
            },
        )
        .await
        .unwrap();
    net.payee
        .transport
        .send_frame(&payer, &Frame::Gossip(Box::new(gossip)))
        .await
        .unwrap();
    wait_until(
        "the payer dropped all three",
        LOAD_WAIT,
        || async {
            let after = net.payer.refused();
            refused_delta(&before, &after, PrePaymentReason::PeerExchangeBeforePayment) == 1
                && refused_delta(
                    &before,
                    &after,
                    PrePaymentReason::LightningInfoBeforePayment,
                ) == 1
                && refused_delta(&before, &after, PrePaymentReason::GossipBeforePayment) == 1
        },
    )
    .await;
    assert_eq!(
        net.payer.peer_ln_pubkeys.lock().await.get(&payee).cloned(),
        bound,
        "onboarding write from a payee"
    );
    net.stop();
}

/// 12: while the payer composes to X, a stranger Y answers with a forged
/// invoice response and a price table. Y is not promoted, not marked paid,
/// its prices are not cached, and X's first contact is unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m12_a_quote_from_someone_else_is_refused_and_promotes_nothing() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerHigher,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, x) = (net.payer.id, net.payee.id);
    let (y_identity, y) = stranger();
    let y_id = *y_identity.node_id();
    y.connect(&payer, &net.payer.addr()).await.unwrap();

    let compose = net.payer.compose(&x, "to X");
    let forge = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let invoice = net
            .payee
            .wallet
            .create_invoice(CHAT_MSAT, "forged", 600)
            .await
            .unwrap();
        for _ in 0..3 {
            y.send_frame(
                &payer,
                &Frame::InvoiceResponse {
                    request_id: format!("v1:{x}:{payer}:0:forged"),
                    bolt11: invoice.bolt11.clone(),
                    payment_hash: invoice.payment_hash.clone(),
                    payee_binding: None,
                },
            )
            .await
            .unwrap();
            y.send_frame(
                &payer,
                &Frame::PriceTable {
                    prices: HashMap::from([("chat".into(), 1)]),
                    block_height: 1,
                    valid_blocks: 10,
                    trust_discount: 0.0,
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    };
    let ((status, body), ()) = tokio::join!(compose, forge);
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("to X").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "X's admission + message only"
    );
    assert!(!net.payer.privileged(&y_id).await, "Y promoted");
    assert!(!net.payer.paid_on_connection(&y_id).await, "Y marked paid");
    assert!(
        net.payer
            .peer_prices
            .get_peer_price(&y_id, 0)
            .await
            .is_none(),
        "Y's prices were cached"
    );
    y.shutdown();
    net.stop();
}

// ── 9, 10: reconnect and re-admission ────────────────────────────────────

/// 9: after a reconnect the payee's frames are dropped again (no durable
/// admission object) until our re-admission settles on the new connection.
/// 10: then (as after the first admission) the payee's MessageAck reaches us
/// and strengthens its routing weight (`record_success`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9_m10_reconnect_needs_readmission_then_acks_count() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);

    let (status, body) = net.payer.compose(&payee, "first").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("first").await;
    wait_until(
        "the payee's ack strengthens its weight",
        LOAD_WAIT,
        || async { net.payer.weight(&payee).await > 0.0 },
    )
    .await;
    let weight = net.payer.weight(&payee).await;

    // 9. Reconnect: the new connection is unpaid on our side too.
    net.flap().await;
    assert!(!net.payer.paid_on_connection(&payee).await);
    assert!(!net.payer.privileged(&payee).await);
    let before = net.payer.refused();
    let bundle = serde_json::to_value(net.payee.sessions.prekey_bundle().await).unwrap();
    net.payee
        .transport
        .send_frame(&payer, &Frame::PrekeyOffer { bundle })
        .await
        .unwrap();
    net.payee
        .transport
        .send_frame(
            &payer,
            &Frame::MessageAck {
                id: konsensus_core::types::MessageId::from_bytes([3u8; 32]),
                duplicate: false,
                paid_until_ms: None,
            },
        )
        .await
        .unwrap();
    wait_until("the payer dropped both", LOAD_WAIT, || async {
        let after = net.payer.refused();
        refused_delta(&before, &after, PrePaymentReason::SessionBeforePayment) == 1
            && refused_delta(&before, &after, PrePaymentReason::DeliveryBeforePayment) == 1
    })
    .await;
    assert!(
        net.payer.sessions.can_send(&payee).await,
        "a dropped frame left the session alone"
    );

    // 10. Re-admission (#86) settles on the new connection; the message is
    //     delivered and its ack counts again.
    let (status, body) = net.payer.compose(&payee, "after the reconnect").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("after the reconnect").await;
    assert!(net.payer.paid_on_connection(&payee).await);
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 4],
        "admission + message, per connection"
    );
    wait_until(
        "the ack after re-admission strengthens its weight",
        LOAD_WAIT,
        || async { net.payer.weight(&payee).await > weight },
    )
    .await;
    net.stop();
}

// ── POST /peers on a live connection ─────────────────────────────────────

/// The launcher `reply` case, healed by the owner instead of a payment: the
/// payee (listing the payer) dialled, and the payer's owner now adds the payee
/// with `POST /peers`. The live connection is privileged at once, as after a
/// reconnect; the session forms with no payment; the reply pays the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_peers_whitelist_takes_effect_on_the_live_connection() {
    let mut net = pair(
        Shape::ReplyToDialler,
        Order::PayerHigher,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;
    assert!(
        !net.payer.privileged(&payee).await,
        "the payer did not list the payee at connect"
    );

    let (status, body) = net
        .payer
        .post(
            "/api/v1/peers",
            serde_json::json!({ "node_id": payee.to_hex(), "addr": net.payee.addr(), "auto_connect": false }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        net.payer.privileged(&payee).await,
        "the owner's whitelist add applies to the live connection"
    );

    wait_until(
        "the session forms with no payment",
        SESSION_DEADLINE,
        || async { net.payer.sessions.can_send(&payee).await },
    )
    .await;
    assert!(net.payer.paid_out().await.is_empty());

    let (status, body) = net.payer.compose(&payee, "reply").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("reply").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT],
        "the message only, no admission"
    );
    net.stop();
}

// ── Review of b424ac5 ────────────────────────────────────────────────────

/// P1: the connection is replaced between `mark_admission_paid` and the proof
/// send (the reviewer's pause-after-mark hook). The proof is bound to the
/// marked generation, so it is NOT sent on the replacement; the first compose
/// fails with the settled amount disclosed, the unspent proof is kept, and the
/// retry delivers it on the replacement. Outgoing: one admission, one message.
async fn replacement_between_mark_and_send_pays_admission_once(order: Order) {
    let mut net = pair(Shape::CardOnly, order, Wallet::Plain, Wallet::Plain).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let original = net.payer.transport.connected_since(&payee).await.unwrap();
    net.payer.pause.arm();
    let ((status, body), replacement) = tokio::join!(net.payer.compose(&payee, "first"), async {
        net.payer.pause.reached().await;
        assert!(
            net.payer.paid_on_connection(&payee).await,
            "marked before the pause"
        );
        net.flap().await;
        let replacement = net.payer.transport.connected_since(&payee).await.unwrap();
        assert_ne!(original, replacement, "a new generation");
        assert!(
            !net.payer.paid_on_connection(&payee).await,
            "the mark died with its connection"
        );
        net.payer.pause.release();
        replacement
    });
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{order:?}: {body}");
    assert_eq!(
        body["amount_msat"], CHAT_MSAT,
        "the settled admission is disclosed: {body}"
    );
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT]);
    // Nothing went out on the replacement: the payee has not been admitted on it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !net.payee.privileged(&payer).await,
        "{order:?}: the proof went out on the replacement"
    );

    let (status, body) = net.payer.compose(&payee, "retry").await;
    assert_eq!(status, StatusCode::OK, "{order:?}: {body}");
    assert_eq!(
        net.payer.transport.connected_since(&payee).await,
        Some(replacement),
        "no further reconnect"
    );
    net.payee.delivered_once("retry").await;
    assert!(net.payer.paid_on_connection(&payee).await);
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "{order:?}: exactly one admission plus one message"
    );
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_replacement_between_mark_and_send_pays_admission_once_payer_initiates() {
    replacement_between_mark_and_send_pays_admission_once(Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_replacement_between_mark_and_send_pays_admission_once_payee_initiates() {
    replacement_between_mark_and_send_pays_admission_once(Order::PayerHigher).await;
}

/// A self-signed envelope from `from` to `to` with a zero-amount proof over a
/// preimage it made up: it never paid anything.
fn unpaid_envelope(from: &Node, to: &NodeId, seed: u8) -> konsensus_core::UkmEnvelope {
    use sha2::{Digest, Sha256};
    let preimage = [seed; 32];
    let hash: [u8; 32] = Sha256::digest(preimage).into();
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_CHAT,
        from.id,
        konsensus_core::types::Recipient::Node(*to),
        b"underpaid".to_vec(),
        konsensus_core::PaymentProof::new(hash, preimage, 0),
    )
    .build();
    envelope.signature =
        konsensus_core::Signature::from_ed25519(&from.identity.sign(&envelope.signable_bytes()));
    envelope
}

/// P2: a payee we paid (bought frames only, never privileged) sends us an
/// unpaid envelope. It gets what any unpaid stranger gets: no rejection
/// record, no MessageReject and no corrective price table. Control: once the
/// owner privileges the payee, the same kind of envelope does get both, which
/// also proves the first one was processed (the handler is in order).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_paid_payee_gets_no_rejection_or_prices_for_an_unpaid_envelope() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "hello").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("hello").await;
    assert!(net.payer.paid_on_connection(&payee).await);
    assert!(
        !net.payer.privileged(&payee).await,
        "paying does not privilege the payee"
    );
    assert!(
        net.payee.paid_out().await.is_empty(),
        "the payee never paid the payer"
    );

    let mark = log_mark();
    let unpaid = unpaid_envelope(&net.payee, &payer, 57);
    net.payee.transport.send(&payer, &unpaid).await.unwrap();
    // The gate logs every rejection, privileged or not: wait until the payer
    // has refused it before privileging the payee for the control.
    let gate_refusals = || {
        logged_since(
            mark,
            &["rejected: insufficient payment", &format!("sender={payee}")],
        )
        .len()
    };
    wait_until(
        "the payer's gate refused the unpaid envelope",
        LOAD_WAIT,
        || async { gate_refusals() == 1 },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Control: the owner privileges the payee; its next unpaid envelope is answered.
    let (status, body) = net
        .payer
        .post(
            "/api/v1/peers",
            serde_json::json!({ "node_id": payee.to_hex(), "addr": net.payee.addr(), "auto_connect": false }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let control = unpaid_envelope(&net.payee, &payer, 58);
    net.payee.transport.send(&payer, &control).await.unwrap();
    wait_until(
        "the privileged control is answered",
        LOAD_WAIT,
        || async {
            !logged_since(
                mark,
                &[
                    "sent corrective price table after payment mismatch",
                    &format!("peer={payee}"),
                ],
            )
            .is_empty()
        },
    )
    .await;

    let rejected = logged_since(
        mark,
        &[
            "payment gate REJECTED incoming message",
            &format!("sender={payee}"),
        ],
    );
    assert_eq!(
        rejected.len(),
        1,
        "only the privileged control is recorded: {rejected:?}"
    );
    let tables = logged_since(
        mark,
        &[
            "sent corrective price table after payment mismatch",
            &format!("peer={payee}"),
        ],
    );
    assert_eq!(
        tables.len(),
        1,
        "only the privileged control gets prices: {tables:?}"
    );
    let rejects = |id: &konsensus_core::types::MessageId| {
        logged_since(
            mark,
            &[
                "message rejected by peer",
                &format!("peer={payer}"),
                &format!("msg_id={id}"),
            ],
        )
        .len()
    };
    wait_until(
        "the payee sees the control's MessageReject",
        LOAD_WAIT,
        || async { rejects(&control.id) > 0 },
    )
    .await;
    assert_eq!(
        rejects(&unpaid.id),
        0,
        "the unpaid envelope from the paid-for payee got a MessageReject"
    );
    net.stop();
}

/// Simulate durable state at reconnect after sixteen minutes, including the
/// generic outbox row written by the old #103. Run the real flusher alongside
/// compose, Noise, settlement gate and recipient storage: only the new
/// generation's admission may arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_minute_flap_with_legacy_outbox_accepts_only_one_new_admission() {
    use konsensus_core::{PaymentProof, Recipient, Signature, UkmEnvelopeBuilder};
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;
    let invoice = net
        .payee
        .wallet
        .create_invoice(CHAT_MSAT, "konsensus:admission", 3600)
        .await
        .unwrap();
    let paid = net.payer.wallet.pay_invoice(&invoice.bolt11).await.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let mut old = UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_CHAT,
        net.payer.id,
        Recipient::Node(payee),
        b"konsensus:admission:v1".to_vec(),
        PaymentProof::new(
            hex::decode(&paid.payment_hash).unwrap().try_into().unwrap(),
            hex::decode(paid.preimage.unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            CHAT_MSAT,
        ),
    )
    .timestamp(now.as_millis() as u64 - 960_000)
    .build();
    old.signature = Signature::from_ed25519(&net.payer.identity.sign(&old.signable_bytes()));
    let journal = net.payer.data_dir.join("admission-attempts");
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(
        journal.join(payee.to_hex()),
        serde_json::to_vec(&serde_json::json!({
            "payment_hash": paid.payment_hash, "amount_msat": CHAT_MSAT, "quote": [0, CHAT_MSAT],
            "envelope": old, "settled_at_unix": now.as_secs() - 960, "proof_delivered": true,
            "original_reservation": null, "message_may_have_dispatched": false
        }))
        .unwrap(),
    )
    .unwrap();
    // Model the write failing or recipient crashing before its commit.
    net.payer.storage.store_message(&old).await.unwrap();
    net.payer
        .storage
        .prepare_delivery(&old.id, &payee)
        .await
        .unwrap();
    net.flap().await;
    let (pending_tx, pending_rx) = mpsc::channel(4);
    let (stop, shutdown_rx) = watch::channel(false);
    let flusher = tokio::spawn(crate::pending_handler::run(
        crate::pending_handler::PendingHandlerDeps {
            identity: net.payer.identity.clone(),
            storage: net.payer.storage.clone(),
            transport: net.payer.transport.clone(),
            audit_log: Arc::new(
                konsensus_api::audit::AuditLog::open(net.payer.data_dir.join("flusher.log"))
                    .unwrap(),
            ),
            send_timestamps: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            pending_rx,
            shutdown_rx,
        },
    ));
    pending_tx.send(payee).await.unwrap();
    let (status, body) = net.payer.compose(&payee, "after sixteen minute flap").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("after sixteen minute flap").await;
    wait_until(
        "legacy admission is removed",
        LOAD_WAIT,
        || async {
            net.payer
                .storage
                .get_message(&old.id)
                .await
                .unwrap()
                .is_none()
        },
    )
    .await;
    assert!(
        net.payee
            .storage
            .get_message(&old.id)
            .await
            .unwrap()
            .is_none(),
        "old proof never reached recipient acceptance"
    );
    let received = net
        .payee
        .storage
        .get_messages_for_recipient(&Recipient::Node(payee), 100, None)
        .await
        .unwrap();
    assert_eq!(
        received
            .iter()
            .filter(|e| e.ciphertext == b"konsensus:admission:v1")
            .count(),
        1,
        "exactly one admission accepted on the replacement generation"
    );
    let outgoing = net
        .payer
        .storage
        .get_messages_for_recipient(&Recipient::Node(payee), 100, None)
        .await
        .unwrap();
    assert!(
        outgoing
            .iter()
            .all(|e| e.ciphertext != b"konsensus:admission:v1"),
        "no outgoing marker chats"
    );
    assert!(net.payer.paid_on_connection(&payee).await);
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 3],
        "old settlement, new admission, message"
    );
    stop.send(true).unwrap();
    flusher.await.unwrap();
    net.stop();
}

// ── PSI-SPEED: first contact without waiting for a self-heal tick ────────

/// First contact used to wait up to one 15 s self-heal tick (about 12 s
/// observed). Now the payee offers its prekey on promotion, the payer offers
/// right after its proof, and answers the payee's offer when the payee is the
/// X3DH initiator.
const FIRST_CONTACT_BUDGET: Duration = Duration::from_secs(2);

/// The paid first contact completes (compose returns delivered) well inside
/// [`FIRST_CONTACT_BUDGET`], paying one admission plus the message. A
/// stranger connected to the payee throughout gets nothing out of it.
async fn first_contact_is_fast(order: Order) {
    let mut net = pair(Shape::CardOnly, order, Wallet::Plain, Wallet::Plain).await;
    let payee = net.payee.id;
    let (z_identity, z) = stranger();
    let z_id = *z_identity.node_id();
    z.connect(&payee, &net.payee.addr()).await.unwrap();
    wait_until(
        "the payee sees the stranger",
        LOAD_WAIT,
        || async { net.payee.transport.is_connected(&z_id).await },
    )
    .await;

    let started = std::time::Instant::now();
    let (status, body) = net.payer.compose(&payee, "fast").await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::OK, "{order:?}: {body}");
    assert_eq!(body["delivered"], true, "{body}");
    println!("PSI-SPEED first contact {order:?}: {elapsed:?}");
    assert!(
        elapsed < FIRST_CONTACT_BUDGET,
        "{order:?}: first contact took {elapsed:?}"
    );
    net.payee.delivered_once("fast").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "one admission + the message"
    );

    // The stranger, unpaid, got no prekey, handshake or prices.
    let back = received(&z, Duration::from_secs(2)).await;
    assert!(
        !back.iter().any(|e| matches!(
            e,
            ControlEvent::PrekeyOffer { .. }
                | ControlEvent::SessionInit { .. }
                | ControlEvent::PriceTableReceived { .. }
                | ControlEvent::PeerExchangeReceived { .. }
        )),
        "the payee answered an unpaid stranger: {back:?}"
    );
    assert!(!net.payee.sessions.has_session(&z_id).await);
    z.shutdown();
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speed_first_contact_is_fast_payer_initiates() {
    first_contact_is_fast(Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speed_first_contact_is_fast_payee_initiates() {
    first_contact_is_fast(Order::PayerHigher).await;
}

/// A loopback TCP proxy to `upstream` that adds `delay` of latency to every
/// byte coming back from it (order kept) and none to the other direction.
/// Returns its address. Test-only: it sees only Noise ciphertext.
async fn slow_return_proxy(upstream: String, delay: Duration) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                continue;
            };
            let (mut client_rd, mut client_wr) = client.into_split();
            let (mut server_rd, mut server_wr) = server.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut client_rd, &mut server_wr).await;
            });
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = server_rd.read(&mut buf).await {
                    if n == 0
                        || tx
                            .send((tokio::time::Instant::now() + delay, buf[..n].to_vec()))
                            .is_err()
                    {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some((due, bytes)) = rx.recv().await {
                    tokio::time::sleep_until(due).await;
                    if client_wr.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Review of #102: in the payer-higher order the payer is the X3DH
/// acceptor. It holds a session (SessionInit received) before its sending
/// chain exists, which needs the payee's RatchetInit a round trip later.
/// Compose must wait until it can SEND, not only until a session exists, or
/// the first compose fails ("session not initialized") after a consumed
/// admission. The payee's bytes to the payer are delayed by 250 ms (a proxy)
/// so that window is always wider than the 50 ms poll: deterministic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speed_payer_higher_first_compose_delivers_while_ratchet_init_is_in_flight() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerHigher,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;
    // Reconnect through the proxy before anything was paid.
    net.payee.transport.disconnect(&net.payer.id).await.unwrap();
    wait_until(
        "the payer sees the drop",
        LOAD_WAIT,
        || async { !net.payer.transport.is_connected(&payee).await },
    )
    .await;
    let proxy = slow_return_proxy(net.payee.addr(), Duration::from_millis(250)).await;
    net.payer.transport.connect(&payee, &proxy).await.unwrap();
    wait_until(
        "both sides see the proxied connection",
        LOAD_WAIT,
        || async {
            net.payer.transport.is_connected(&payee).await
                && net.payee.transport.is_connected(&net.payer.id).await
        },
    )
    .await;

    let (status, body) = net.payer.compose(&payee, "first").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delivered"], true, "{body}");
    net.payee.delivered_once("first").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT],
        "one admission + the message"
    );
    net.stop();
}

/// D7 12 Dec (the payee side of #102): the payee's periodic self-heal lists
/// the payer's admitted connection, the connection is replaced before the
/// offer is written, and the replacement is unpaid. The offer goes to the
/// listed generation or nowhere: the payer's gate refuses nothing from the
/// payee. Deterministic: the loop is held between listing and writing. With
/// the unbound send (`send_frame(peer)`) the offer lands on the replacement
/// and the payer's gate refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payee_self_heal_never_writes_to_an_unpaid_replacement() {
    let mut net = pair(Shape::CardOnly, Order::PayerLower, Wallet::Plain, Wallet::Plain).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "first").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("first").await;
    let listed = net.payee.transport.connected_since(&payer).await.expect("the admitted connection");

    // The payee wants a new session with the payer, so its self-heal will offer.
    net.payee.sessions.mark_needs_renegotiation(&payer).await;
    *crate::session_handler::HOLD_LISTED_SESSION_SEND.lock().unwrap() = Some((payer, false));
    let heal = {
        let (sessions, transport) = (Arc::clone(&net.payee.sessions), Arc::clone(&net.payee.transport));
        tokio::spawn(async move { crate::session_handler::heal_connected_e2ee_sessions(&sessions, &transport).await })
    };
    wait_until("the self-heal listed the payer and is held before writing", Duration::from_secs(60), || async {
        matches!(*crate::session_handler::HOLD_LISTED_SESSION_SEND.lock().unwrap(), Some((_, true)))
    })
    .await;
    let before = net.payer.refused();
    net.flap().await;
    let replacement = net.payee.transport.connected_since(&payer).await.expect("a replacement");
    assert_ne!(listed, replacement, "a new generation");
    assert!(!net.payer.paid_on_connection(&payee).await, "the replacement is unpaid");
    *crate::session_handler::HOLD_LISTED_SESSION_SEND.lock().unwrap() = None;
    heal.await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        refused_delta(&before, &net.payer.refused(), PrePaymentReason::SessionBeforePayment),
        0,
        "the PAYER's gate refused the PAYEE's self-heal offer on the unpaid replacement"
    );
    net.stop();
}

/// Review of 7af1bc8 (#102 P1): the connection is replaced after the
/// payer's eager PrekeyOffer was found eligible (its proof went out on the
/// paid connection) and before it is written. The offer is bound to the paid
/// generation: it never reaches the unpaid replacement (whose P2 gate at the
/// payee would drop it), and the payee sends nothing there either. The paid
/// connection is gone, so this first contact fails with the settled amount
/// disclosed; the retry pays the replacement's own admission once and delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speed_eager_offer_never_reaches_an_unpaid_replacement() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let payee = net.payee.id;
    let original = net.payer.transport.connected_since(&payee).await.unwrap();
    net.payer.pause.arm_before_eager_offer();
    let mark = log_mark();
    let ((status, body), (payee_before, payer_before)) =
        tokio::join!(net.payer.compose(&payee, "first"), async {
            net.payer.pause.reached().await;
            // Each side's session refusals from here on: an eager offer on the
            // unpaid replacement is refused (and counted) by the other side's gate.
            let before = (net.payee.refused(), net.payer.refused());
            net.flap().await;
            let replacement = net.payer.transport.connected_since(&payee).await.unwrap();
            assert_ne!(original, replacement, "a new generation");
            assert!(
                !net.payer.paid_on_connection(&payee).await,
                "the replacement is unpaid"
            );
            net.payer.pause.release();
            before
        });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let session = PrePaymentReason::SessionBeforePayment;
    assert_eq!(
        refused_delta(&payee_before, &net.payee.refused(), session),
        0,
        "the payer's eager offer reached the unpaid replacement"
    );
    assert_eq!(
        refused_delta(&payer_before, &net.payer.refused(), session),
        0,
        "the PAYER's gate refused session frames the PAYEE sent on the unpaid replacement \
         (the payee wrote to a generation it had not admitted; the gate held, nothing was bought)"
    );
    assert!(
        logged_since(
            mark,
            &[
                "sent PrekeyOffer right after the admission proof",
                &format!("peer={payee}")
            ]
        )
        .is_empty(),
        "an eager offer was written after the paid connection was replaced"
    );
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(
        body["amount_msat"], CHAT_MSAT,
        "the settled admission is disclosed: {body}"
    );
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT]);

    let (status, body) = net.payer.compose(&payee, "retry").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("retry").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 3],
        "one admission per admitted connection, plus the message"
    );
    net.stop();
}

/// Review of e56d018 (P2): the connection is replaced after a settled,
/// already-delivered proof was classified against it and before the proof is
/// re-sent. The re-send must not mark the replacement paid for a proof that
/// was consumed on the old connection (that would block the admission the
/// replacement needs). It classifies again on the live connection: the proof
/// was consumed, so exactly one more admission is paid and the message goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_replacement_after_classification_readmits_once_and_delivers() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerHigher,
        Wallet::Plain,
        Wallet::FailFirstMessageInvoice,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "invoice fails").await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT],
        "the admission settled once"
    );
    assert!(
        net.payee.privileged(&payer).await,
        "the proof was delivered and consumed on the first connection"
    );
    let original = net.payer.transport.connected_since(&payee).await.unwrap();
    // No E2EE session: the retry takes the first-contact path and re-sends the proof.
    net.payer.sessions.remove_session(&payee).await;
    net.payee.sessions.remove_session(&payer).await;

    net.payer.pause.arm_after_classification();
    let ((status, body), replacement) =
        tokio::join!(net.payer.compose(&payee, "racing retry"), async {
            net.payer.pause.reached().await;
            net.flap().await;
            let replacement = net.payer.transport.connected_since(&payee).await.unwrap();
            assert_ne!(original, replacement, "a new generation");
            assert!(
                !net.payer.paid_on_connection(&payee).await,
                "a new connection starts unpaid"
            );
            net.payer.pause.release();
            replacement
        });
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        net.payer.transport.connected_since(&payee).await,
        Some(replacement),
        "no further reconnect"
    );
    net.payee.delivered_once("racing retry").await;
    assert!(
        net.payer.paid_on_connection(&payee).await,
        "the replacement was paid for on its own"
    );
    assert!(
        net.payee.privileged(&payer).await,
        "the replacement was admitted"
    );
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 3],
        "one admission per admitted connection, plus the message"
    );
    net.stop();
}

#[path = "browse_two_node.rs"]
mod browse_two_node;

/// #162: a settled chat promotes this connection, but buys no discovery act.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_exchange_payment_promoted_sender_still_requires_own_quote_and_payment() {
    let mut net = pair(
        Shape::CardOnly,
        Order::PayerLower,
        Wallet::Plain,
        Wallet::Plain,
    )
    .await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "promote only for chat").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("promote only for chat").await;
    assert!(net.payee.privileged(&payer).await);
    let before = net.payee.refused();
    let paid = net.payer.paid_out().await;
    net.payer
        .transport
        .send_frame(&payee, &Frame::PeerExchangeRequest)
        .await
        .unwrap();
    wait_until(
        "promoted sender's unpaid discovery refused",
        LOAD_WAIT,
        || async {
            refused_delta(
                &before,
                &net.payee.refused(),
                PrePaymentReason::PeerExchangeBeforePayment,
            ) == 1
        },
    )
    .await;
    assert_eq!(net.payer.paid_out().await, paid);
    net.stop();
}

/// First contact: the admission settles, the session forms, and the save of the first
/// send fails. The message does not leave and is not paid. The admission stays settled
/// and is reported as paid, and a retry once saves work pays only the message. Real
/// handlers, both id orders.
async fn failed_save_after_admission(order: Order) {
    use crate::flaky_session_store::FlakySessionStore;
    let store = Arc::new(FlakySessionStore::default());
    store.fail(true);
    let mut net = pair_with_payer_store(Shape::CardOnly, order, Wallet::Plain, Wallet::Plain, Some(store.clone())).await;
    let payee = net.payee.id;

    let (status, body) = net.payer.compose(&payee, "not saved").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{order:?}: {body}");
    assert_eq!(body["code"], "payment_settled_send_incomplete", "{body}");
    assert_eq!(body["amount_msat"], CHAT_MSAT, "the settled admission is reported: {body}");
    assert_eq!(body["reason"], "session_save_failed", "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT], "the admission alone was paid");
    assert!(net.payee.delivered.try_recv().is_err(), "the message did not leave");

    store.fail(false);
    let (status, body) = net.payer.compose(&payee, "saved").await;
    assert_eq!(status, StatusCode::OK, "{order:?}: {body}");
    net.payee.delivered_once("saved").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "no second admission");
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_save_after_admission_keeps_it_paid_payer_initiates() {
    failed_save_after_admission(Order::PayerLower).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_save_after_admission_keeps_it_paid_payee_initiates() {
    failed_save_after_admission(Order::PayerHigher).await;
}

// ── Prices between E2EE-session peers on an unpaid connection ────────────

/// After a reconnect the connection is unpaid at both ends, but the two nodes
/// still hold the E2EE session from the paid first contact. The payer has
/// lost B's price table. B answers the payer's PriceQuery, and the payer
/// accepts the answer, so the paid send goes out at B's price instead of
/// being refused as peer_price_unknown. No price frame is counted as a
/// pre-payment refusal at either end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_peer_answers_a_price_query_after_a_reconnect() {
    let mut net = pair(Shape::CardOnly, Order::PayerLower, Wallet::Plain, Wallet::Plain).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let (status, body) = net.payer.compose(&payee, "first").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("first").await;

    net.flap().await;
    assert!(!net.payer.privileged(&payee).await && !net.payee.privileged(&payer).await);
    assert!(net.payer.sessions.has_session(&payee).await && net.payee.sessions.has_session(&payer).await);
    net.payer.peer_prices.remove(&payee).await;
    let (payer_before, payee_before) = (net.payer.refused(), net.payee.refused());

    let (status, body) = net.payer.compose(&payee, "after the reconnect").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("after the reconnect").await;
    assert!(
        net.payer.peer_prices.kind_answered_at(&payee, 0).await.is_some(),
        "the payer took B's answer"
    );
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 4],
        "admission + message, per connection, at B's price"
    );
    for (before, after) in [(&payer_before, net.payer.refused()), (&payee_before, net.payee.refused())] {
        assert_eq!(refused_delta(before, &after, PrePaymentReason::PriceBeforePayment), 0, "{after:?}");
    }
    net.stop();
}

/// A node we hold no session with gets no price answer on an unpaid
/// connection, and its unsolicited price answer is not cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_a_session_gets_no_price_answer() {
    let net = pair(Shape::CardOnly, Order::PayerLower, Wallet::Plain, Wallet::Plain).await;
    let payer = net.payer.id;
    let (z_identity, z) = stranger();
    let z_id = *z_identity.node_id();
    z.connect(&payer, &net.payer.addr()).await.unwrap();
    wait_until("the payer sees Z", Duration::from_secs(5), || async {
        net.payer.transport.is_connected(&z_id).await
    })
    .await;
    assert!(!net.payer.sessions.has_session(&z_id).await);
    let before = net.payer.refused();

    z.send_frame(&payer, &Frame::PriceQuery { kind: 0 }).await.unwrap();
    z.send_frame(&payer, &Frame::PriceResponse { kind: 0, price_msat: 1, block_height: 1 })
        .await
        .unwrap();

    let back = received(&z, Duration::from_secs(3)).await;
    assert!(
        !back.iter().any(|e| matches!(
            e,
            ControlEvent::PriceResponseReceived { .. } | ControlEvent::PriceTableReceived { .. }
        )),
        "the payer told a stranger its price: {back:?}"
    );
    wait_until("both frames refused", Duration::from_secs(5), || async {
        refused_delta(&before, &net.payer.refused(), PrePaymentReason::PriceBeforePayment) == 2
    })
    .await;
    assert!(net.payer.peer_prices.get_peer_price(&z_id, 0).await.is_none());
    assert!(net.payer.peer_prices.kind_answered_at(&z_id, 0).await.is_none());
    net.stop();
}

#[path = "session_recovery_two_node.rs"]
mod session_recovery;

#[path = "relay_one_hop_three_node.rs"]
mod relay_one_hop;

// ── An older contact: categories only, long-form at its own tariff ──────

/// Long-form's tariff at the older contact, above its chat price.
const LEGACY_LONGFORM_MSAT: u64 = 3_000;
/// The same tariff after the contact raised it.
const RAISED_LONGFORM_MSAT: u64 = 4_000;

/// A contact on a release before every own-tariff kind was published: its
/// table names categories only (a call kind only when it differs, never
/// long-form), while its gate and its answers price long-form at its own
/// tariff, which can be raised.
struct LegacyPricing {
    inner: konsensus_pricing::StaticPricingEngine,
    longform: Arc<std::sync::atomic::AtomicU64>,
}

#[async_trait::async_trait]
impl konsensus_core::traits::pricing::PricingEngine for LegacyPricing {
    async fn get_price_msat(&self, kind: u16) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        if kind == konsensus_core::kind::KIND_LONGFORM {
            return Ok(self.longform.load(std::sync::atomic::Ordering::SeqCst));
        }
        self.inner.get_price_msat(kind).await
    }
    async fn get_category_price_msat(&self, category: konsensus_core::kind::KindCategory) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.inner.get_category_price_msat(category).await
    }
    fn category_price_overrides(&self) -> Option<Vec<u16>> {
        let mut kinds = self.inner.category_price_overrides()?;
        kinds.retain(|k| *k != konsensus_core::kind::KIND_LONGFORM);
        if self.longform.load(std::sync::atomic::Ordering::SeqCst) != CHAT_MSAT {
            kinds.push(konsensus_core::kind::KIND_LONGFORM);
        }
        Some(kinds)
    }
    fn publishes_every_own_tariff_key(&self) -> bool {
        false
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Deliver `table` to the sender's cache as the contact's next table frame
/// would: with the trust discount and admission floor its frames carry.
async fn as_table_frame(
    cache: &konsensus_pricing::PeerPriceCache,
    contact: NodeId,
    mut table: HashMap<String, u64>,
    height: u64,
) {
    let floor_key = konsensus_pricing::peer_prices::ADMISSION_FLOOR_KEY;
    let current = cache.get_peer_entry(&contact).await;
    let discount = current.as_ref().map_or(0.0, |entry| entry.trust_discount);
    if let Some(floor) = current.as_ref().and_then(|entry| entry.prices.get(floor_key)) {
        table.insert(floor_key.to_string(), *floor);
    }
    cache.update(contact, table, height, 0, discount).await;
}

/// Long-form to an older contact whose table has no long-form key, and whose
/// gate prices long-form above chat. The sender never pays the chat price
/// (paid, then refused as insufficient): it asks the contact, pays exactly
/// its answer and the message is delivered. The contact then raises the
/// tariff. A table crossing the answer on the wire keeps the seconds-old
/// answer, which the contact honours: paid and delivered. Once the answer is
/// older, the next table drops it: the sender asks again and pays the raised
/// tariff, delivered. What was paid is what the contact received, each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o1_long_form_to_an_older_contact_pays_its_own_tariff_and_is_delivered() {
    let longform = Arc::new(std::sync::atomic::AtomicU64::new(LEGACY_LONGFORM_MSAT));
    let legacy = Arc::new(LegacyPricing {
        inner: konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            chat_msat: CHAT_MSAT,
            ..Default::default()
        }),
        longform: Arc::clone(&longform),
    });
    let mut net = pair_with_prices(Shape::CardOnly, Order::PayerHigher, Wallet::Plain, Wallet::Plain, None, false, Some(legacy.clone())).await;
    let payee = net.payee.id;

    let (status, body) = net.payer.compose(&payee, "hello").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("hello").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "admission and the first message");
    // The contact's table reaches the sender as its table frame would: an
    // older release's, with no long-form key.
    let height = konsensus_core::traits::chain::ChainProvider::get_block_height(&konsensus_chain::mock::MockChainProvider::new()).await.unwrap();
    let table = konsensus_pricing::peer_prices::build_price_table(legacy.as_ref()).await;
    assert!(!table.contains_key("kind:1"), "an older contact's table has no long-form key: {table:?}");
    assert!(table["communication"] < LEGACY_LONGFORM_MSAT, "long-form costs more than chat there: {table:?}");
    as_table_frame(&net.payer.peer_prices, payee, table, height).await;

    let (status, body) = net.payer.compose_kind(&payee, "long form", konsensus_core::kind::KIND_LONGFORM).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["state"], "failed_paid", "{body}");
    net.payee.delivered_once("long form").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT, LEGACY_LONGFORM_MSAT], "its own tariff, never chat's");
    assert_eq!(net.payee.received_in().await, net.payer.paid_out().await, "paid is received");

    // The contact raises long-form. A table of its (still no long-form key)
    // that crosses the answer on the wire keeps that answer: the contact
    // quoted it seconds ago, and honours its own quotes (an hour), so it is
    // paid and delivered, never paid and refused.
    longform.store(RAISED_LONGFORM_MSAT, std::sync::atomic::Ordering::SeqCst);
    let next = konsensus_pricing::peer_prices::build_price_table(legacy.as_ref()).await;
    assert!(!next.contains_key("kind:1"));
    as_table_frame(&net.payer.peer_prices, payee, next.clone(), height).await;
    let (status, body) = net.payer.compose_kind(&payee, "long form at the quote", konsensus_core::kind::KIND_LONGFORM).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["state"], "failed_paid", "{body}");
    net.payee.delivered_once("long form at the quote").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT, LEGACY_LONGFORM_MSAT, LEGACY_LONGFORM_MSAT],
        "the answer the contact quoted, which it honours"
    );
    assert_eq!(net.payee.received_in().await, net.payer.paid_out().await, "paid is received");

    // Once that answer is no longer seconds old, the contact's next table
    // drops it: the sender asks again and pays the raised tariff.
    tokio::time::sleep(Duration::from_secs(11)).await;
    as_table_frame(&net.payer.peer_prices, payee, next, height).await;
    let (status, body) = net.payer.compose_kind(&payee, "long form again", konsensus_core::kind::KIND_LONGFORM).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["state"], "failed_paid", "{body}");
    net.payee.delivered_once("long form again").await;
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT, CHAT_MSAT, LEGACY_LONGFORM_MSAT, LEGACY_LONGFORM_MSAT, RAISED_LONGFORM_MSAT],
        "asked again and paid the raised tariff"
    );
    assert_eq!(net.payee.received_in().await, net.payer.paid_out().await, "paid is received");
    net.stop();
}

/// A pair that starts with the older contact's table already held (the
/// fixture fills it from the contact's own engine): that table has no
/// long-form key even though long-form has a tariff of its own there, so the
/// sender asks the contact before it pays, pays exactly its answer, and the
/// message is delivered once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn o2_a_held_older_contact_table_still_makes_the_sender_ask_for_long_form() {
    let legacy = Arc::new(LegacyPricing {
        inner: konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            chat_msat: CHAT_MSAT,
            ..Default::default()
        }),
        longform: Arc::new(std::sync::atomic::AtomicU64::new(LEGACY_LONGFORM_MSAT)),
    });
    // The case that matters: long-form IS one of the contact's overridden
    // kinds, and its table still names no long-form key.
    assert!(
        konsensus_core::traits::pricing::PricingEngine::category_price_overrides(legacy.as_ref())
            .unwrap()
            .contains(&konsensus_core::kind::KIND_LONGFORM),
        "long-form differs from chat at the older contact"
    );
    let mut net = pair_with_prices(Shape::CardOnly, Order::PayerHigher, Wallet::Plain, Wallet::Plain, None, true, Some(legacy.clone())).await;
    let payee = net.payee.id;
    let held = net.payer.peer_prices.get_peer_entry(&payee).await.expect("the payee's table is held");
    assert!(!held.prices.contains_key("kind:1"), "held as the older contact publishes it, no long-form key: {:?}", held.prices);
    let published = konsensus_pricing::peer_prices::build_price_table(legacy.as_ref()).await;
    for (key, price) in &published {
        assert_eq!(held.prices.get(key), Some(price), "held {key} as published");
    }
    assert!(net.payer.peer_prices.kind_answered_at(&payee, konsensus_core::kind::KIND_LONGFORM).await.is_none());

    let (status, body) = net.payer.compose(&payee, "hello").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("hello").await;
    let (status, body) = net.payer.compose_kind(&payee, "long form", konsensus_core::kind::KIND_LONGFORM).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["state"], "failed_paid", "{body}");
    net.payee.delivered_once("long form").await;
    assert!(
        net.payer.peer_prices.kind_answered_at(&payee, konsensus_core::kind::KIND_LONGFORM).await.is_some(),
        "the sender asked the older contact for long-form"
    );
    assert_eq!(net.payer.paid_out().await.last(), Some(&LEGACY_LONGFORM_MSAT), "its own tariff, never chat's");
    assert_eq!(net.payee.received_in().await, net.payer.paid_out().await, "paid is received");
    net.stop();
}

// ── D7 P2: a paid envelope on an unadmitted link ─────────────────────────

/// The message is paid, then the link flaps before its envelope goes out.
/// The retry resends it on a new, unadmitted link: the payee
/// refuses it with `admission_required` and redeems nothing. The payer's
/// retry buys admission only and resends the SAME envelope, which is stored
/// and delivered exactly once. Total = admission + message + re-admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13_paid_envelope_on_an_unadmitted_link_is_refused_then_readmitted_once() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let refused_before = net.payee.refused();

    let (_status, body) = net.payer.compose_op(&payee, "paid then flapped", &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "admission + message: {body}");
    wait_until("the payee sees the drop", LOAD_WAIT, || async {
        !net.payee.transport.is_connected(&net.payer.id).await
    }).await;
    net.dial(Shape::CardOnly).await;
    assert!(net.payee.delivered.try_recv().is_err(), "nothing delivered before admission");

    // The retry resends the paid envelope on the new link; the payee refuses
    // it before acceptance, and the same retry buys admission and resends it.
    let (status, body) = net.payer.compose_op(&payee, "paid then flapped", &op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("paid then flapped").await;
    assert!(
        refused_delta(&refused_before, &net.payee.refused(), PrePaymentReason::AdmissionRequired) >= 1,
        "the payee refused the envelope for admission first"
    );
    assert_eq!(
        net.payer.paid_out().await,
        vec![CHAT_MSAT; 3],
        "admission, the message, then admission again: never the message twice"
    );
    // A further retry is answered from the operation: nothing more is paid.
    let (status, body) = net.payer.compose_op(&payee, "paid then flapped", &op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3]);
    net.stop();
}

/// D7 (iii): the payee refuses the paid envelope for admission; its price
/// rises after the re-admission settled and before the SAME envelope reaches
/// it again. The payee refuses it at the gate (`insufficient payment`): the
/// payer never tops it up or pays for it a third time, and reports it paid
/// and not delivered. Total = first admission + message + re-admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14_a_price_rise_between_refusal_and_resend_leaves_it_paid_not_delivered() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let refused_before = net.payee.refused();

    let (_status, body) = net.payer.compose_op(&payee, "priced out", &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "admission + message: {body}");
    wait_until("the payee sees the drop", LOAD_WAIT, || async {
        !net.payee.transport.is_connected(&net.payer.id).await
    }).await;
    net.dial(Shape::CardOnly).await;
    // The retry's first resend is refused for admission; the price rises
    // right before its second, after the re-admission was paid and admitted.
    *net.payer.pause.raise_before_chat_send.lock().unwrap() = Some((1, Arc::clone(&net.payee.price_rise)));
    *net.payer.pause.raise_after_admitted_by.lock().unwrap() = Some((Arc::clone(&net.payee.transport), net.payer.id));

    let (_status, body) = net.payer.compose_op(&payee, "priced out", &op).await;
    assert!(refused_delta(&refused_before, &net.payee.refused(), PrePaymentReason::AdmissionRequired) >= 1, "{body}");
    assert!(body["paid_not_delivered"].as_str().is_some_and(|why| why.starts_with("price_changed")), "{body}");
    assert_eq!(body["state"], "failed_paid", "{body}");
    assert_eq!(body["retry_allowed"], false, "{body}");
    assert!(net.payee.delivered.try_recv().is_err(), "never delivered");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "no top-up and no further payment");
    // A further retry pays nothing either.
    let _ = net.payer.compose_op(&payee, "priced out", &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3]);
    net.stop();
}

/// A re-admission lost to a link drop is not unproductive: the payee drops
/// the link right after admitting it, twice, before the paid envelope is
/// resent. The third new link delivers the SAME envelope once.
/// Total = admission + message + three re-admissions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m16_three_reconnects_still_deliver_the_paid_envelope_once() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "three links";
    let _ = net.payer.compose_op(&payee, text, &op).await;
    net.payer.pause.drop_after_admission.store(2, std::sync::atomic::Ordering::SeqCst);
    for round in 0..3 {
        net.redial().await;
        let (_, body) = net.payer.compose_op(&payee, text, &op).await;
        assert_ne!(body["state"], "failed_paid", "round {round}: a drop is not unproductive: {body}");
    }
    net.payee.delivered_once(text).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 5], "admission, message, three re-admissions");
    net.stop();
}

/// The per-contact limit and the envelope ceiling. A payee that drops the
/// link after every admission gets three re-admissions in the hour; then
/// the send waits for admission and a retry (even the owner's) buys nothing.
/// Only the owner's session asking with `readmit_after_cap` buys the fourth,
/// the envelope's last: the next is paid, not delivered. (A metered caller
/// with the flag buys nothing: `only_the_owner_passes_the_contact_limit…`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m17_readmissions_stop_at_the_contact_limit_and_the_envelope_ceiling() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "always dropped";
    let (_, body) = net.payer.compose_op(&payee, text, &op).await;
    eprintln!("m17 first send: {} | paid {:?} | {}", body["state"], net.payer.paid_out().await, net.payer.operation_row(&op).await);
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    for round in 1..=3 {
        net.redial().await;
        let (status, body) = net.payer.compose_op(&payee, text, &op).await;
        // Kept on purpose: a failure here is read from these lines.
        eprintln!("m17 round {round}: {status} {} | paid {:?} | {}", body, net.payer.paid_out().await, net.payer.operation_row(&op).await);
    }
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 5], "admission, message, three re-admissions");
    net.redial().await;
    let (_, body) = net.payer.compose_op(&payee, text, &op).await;
    assert_eq!(body["state"], "waiting_for_admission", "past the contact limit: {body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 5], "a retry without the click buys nothing past the limit");
    let (_, body) = net.payer.compose_op_with(&payee, text, &op, true).await;
    assert_ne!(body["state"], "failed_paid", "the explicit click buys the fourth: {body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 6]);
    net.redial().await;
    let (_, body) = net.payer.compose_op_with(&payee, text, &op, true).await;
    assert_eq!(body["state"], "failed_paid", "four admissions is the envelope's ceiling: {body}");
    assert!(body["paid_not_delivered"].as_str().is_some_and(|why| why.contains(&CHAT_MSAT.to_string())), "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 6], "never a fifth");
    assert!(net.payee.delivered.try_recv().is_err(), "never delivered");
    // Paid, not delivered is final: its pending delivery went with it, so a
    // later link that would take the envelope never gets it.
    assert!(net.payer.storage.get_pending_for_peer(&payee).await.unwrap().is_empty(), "no pending delivery left");
    net.payer.pause.drop_after_admission.store(0, std::sync::atomic::Ordering::SeqCst);
    net.redial().await;
    // Another message admits the new link: a pending delivery left behind
    // would now be taken. Only the new message arrives.
    let (status, body) = net.payer.compose(&payee, "a new message").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("a new message").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(net.payee.delivered.try_recv().is_err(), "an admitted link never takes a failed_paid envelope");
    let (_, body) = net.payer.compose_op(&payee, text, &op).await;
    assert_eq!(body["state"], "failed_paid", "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 8], "then only the new message's admission and price");
    net.stop();
}

/// A re-admission round whose admission quote is never answered (the payee's
/// refusal suppressed) buys nothing: nothing is paid, the envelope stays
/// waiting to be re-admitted, and the round uses none of the contact's
/// re-admissions per hour: the three rounds after it each buy one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m27_an_unanswered_readmission_quote_pays_nothing_and_uses_no_readmission() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "always dropped";
    let _ = net.payer.compose_op(&payee, text, &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2], "admission and message");
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    net.payer.pause.lose_admission_quotes.store(1, std::sync::atomic::Ordering::SeqCst);
    net.redial().await;
    let (status, body) = net.payer.compose_op(&payee, text, &op).await;
    let row = net.payer.operation_row(&op).await;
    eprintln!("m27 unanswered round: {status} {body} | {row}");
    assert_eq!(net.payer.pause.lose_admission_quotes.load(std::sync::atomic::Ordering::SeqCst), 0, "the round asked for a quote");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2], "nothing paid: {body}");
    let stored = net.payer.storage.get_outbox_operation(&op).await.unwrap().unwrap();
    assert_eq!(stored.state, "rejected_retryable", "still waiting to be re-admitted: {row}");
    assert_eq!(stored.last_error.as_deref(), Some("konsensus:admission_required"), "{row}");
    for round in 1..=3 {
        net.redial().await;
        let (status, body) = net.payer.compose_op(&payee, text, &op).await;
        eprintln!("m27 round {round}: {status} {body} | {}", net.payer.operation_row(&op).await);
        assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2 + round], "round {round} buys exactly one: {body}");
    }
    assert!(net.payee.delivered.try_recv().is_err(), "never delivered");
    net.stop();
}

/// Every re-admission is held to the caps of the first send, never a
/// retry's. Fee ceiling 0 and a total of exactly admission + message: a
/// refusal after payment buys no admission again, before any quote, and the
/// envelope is paid, not delivered (its caps never grow). A total with room
/// for exactly one more admission buys that one, then it is paid, not
/// delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m19_readmission_stays_within_the_first_sends_caps() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "exact cap";
    let _ = net.payer.compose_op_capped(&payee, text, &op, 2 * CHAT_MSAT, 0).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2], "admission and message within the cap");
    net.redial().await;
    // A retry asking for more changes nothing: the first send's caps hold.
    let (_, body) = net.payer.compose_op_capped(&payee, text, &op, OWNER_TOTAL_CAP_MSAT, 1_000).await;
    assert_eq!(body["state"], "failed_paid", "the cap leaves nothing for admission: {body}");
    assert!(body["paid_not_delivered"].as_str().is_some_and(|why| why.contains("cap")), "{body}");
    net.redial().await;
    let _ = net.payer.compose_op_capped(&payee, text, &op, OWNER_TOTAL_CAP_MSAT, 1_000).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2], "no admission again beyond the cap");
    assert!(net.payee.delivered.try_recv().is_err());
    net.stop();

    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "room for one";
    let _ = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    let mut bodies = Vec::new();
    for _ in 0..3 {
        net.redial().await;
        bodies.push(net.payer.compose_op_capped(&payee, text, &op, OWNER_TOTAL_CAP_MSAT, 1_000).await.1);
    }
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "exactly the one admission the cap leaves room for: {bodies:?}");
    assert_eq!(bodies[1]["state"], "failed_paid", "then the cap is spent: {bodies:?}");
    net.stop();
}

/// A re-admission refused before any payment buys nothing, so it counts
/// against nothing: an envelope whose cap cannot cover admission again leaves
/// the contact's hourly limit whole for the others. Two paid envelopes are
/// refused after payment; the capped one is paid, not delivered without
/// buying anything, and the other still gets all three re-admissions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m20_a_readmission_refused_before_payment_counts_against_nothing() {
    // Payments 0..4: admission + message for each envelope, the link dropped
    // after each message.
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfter(|i| i < 4 && i % 2 == 1), Wallet::Plain).await;
    let payee = net.payee.id;
    let (capped, open) = (uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string());
    let _ = net.payer.compose_op_capped(&payee, "no room", &capped, 2 * CHAT_MSAT, 0).await;
    net.redial().await;
    let _ = net.payer.compose_op(&payee, "room", &open).await;
    assert_eq!(net.payer.paid_out().await.len(), 4, "admission + message, twice");
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    for round in 0..4 {
        net.redial().await;
        let (_, body) = net.payer.compose_op_capped(&payee, "no room", &capped, 2 * CHAT_MSAT, 0).await;
        assert_eq!(body["state"], "failed_paid", "round {round}: {body}");
        // Under load the payee may not have refused the resent envelope on
        // this link yet; a retry before that buys nothing, so retry until
        // this link's re-admission is bought (one per link at most).
        let paid = net.payer.paid_out().await.len();
        for _ in 0..50 {
            let _ = net.payer.compose_op(&payee, "room", &open).await;
            if net.payer.paid_out().await.len() > paid {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert_eq!(net.payer.paid_out().await.len(), 7, "the open envelope got all three re-admissions of the hour");
    net.stop();
}

/// One re-admission per link, however many retries: its admission proof
/// never reaches the payee, which keeps refusing the resent envelope on that
/// same link. Retrying on it buys nothing more and counts that refusal once;
/// the envelope is not made final.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m21_retries_on_the_same_link_buy_one_readmission() {
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "lost proof";
    let _ = net.payer.compose_op(&payee, text, &op).await;
    net.payer.pause.lose_admission_proof.store(true, std::sync::atomic::Ordering::SeqCst);
    net.redial().await;
    let _ = net.payer.compose_op(&payee, text, &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "admission, message, one re-admission");
    for round in 0..5 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (_, body) = net.payer.compose_op(&payee, text, &op).await;
        assert_ne!(body["state"], "failed_paid", "round {round}: the same link is counted once: {body}");
    }
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "the same link never buys again");
    // One link, one admission, its refusal counted once.
    let row = net.payer.storage.get_outbox_operation(&op).await.unwrap().unwrap();
    let recovery: serde_json::Value = serde_json::from_slice(&row.recovery).unwrap();
    assert_eq!(recovery["envelope_readmissions"], 1, "{recovery}");
    assert_eq!(recovery["envelope_unproductive_readmissions"], 1, "{recovery}");
    net.stop();
}

/// A paid envelope of another kind than chat re-admits the same way: its
/// message is paid, so its cap covers admission alone. Within the cap it is
/// re-admitted and delivered once; with no room it is paid, not delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m22_a_non_chat_paid_envelope_readmits_within_its_cap() {
    const LONGFORM_PAID_MSAT: u64 = 1_000; // 50 msat, paid as the invoice minimum
    // Payments: 0 admission, 1 the first chat, 2 the long-form message, after
    // which the link drops.
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfter(|i| i == 2), Wallet::Plain).await;
    let payee = net.payee.id;
    let _ = net.payer.compose(&payee, "hello").await;
    net.payee.delivered_once("hello").await;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "a long letter";
    let _ = net.payer.compose_kind_capped(&payee, text, &op, konsensus_core::kind::KIND_LONGFORM, OWNER_TOTAL_CAP_MSAT, 1_000).await;
    net.redial().await;
    let (_, body) = net.payer.compose_kind_capped(&payee, text, &op, konsensus_core::kind::KIND_LONGFORM, OWNER_TOTAL_CAP_MSAT, 1_000).await;
    assert_ne!(body["state"], "failed_paid", "{body}");
    net.payee.delivered_once(text).await;
    let mut paid = net.payer.paid_out().await;
    paid.sort();
    assert_eq!(paid, vec![LONGFORM_PAID_MSAT, CHAT_MSAT, CHAT_MSAT, CHAT_MSAT], "one re-admission, the message once");
    net.stop();

    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfter(|i| i == 2), Wallet::Plain).await;
    let payee = net.payee.id;
    let _ = net.payer.compose(&payee, "hello").await;
    net.payee.delivered_once("hello").await;
    let op = uuid::Uuid::new_v4().to_string();
    let _ = net.payer.compose_kind_capped(&payee, text, &op, konsensus_core::kind::KIND_LONGFORM, LONGFORM_PAID_MSAT, 0).await;
    net.redial().await;
    let (_, body) = net.payer.compose_kind_capped(&payee, text, &op, konsensus_core::kind::KIND_LONGFORM, OWNER_TOTAL_CAP_MSAT, 1_000).await;
    assert_eq!(body["state"], "failed_paid", "no room for admission: {body}");
    let mut paid = net.payer.paid_out().await;
    paid.sort();
    assert_eq!(paid, vec![LONGFORM_PAID_MSAT, CHAT_MSAT, CHAT_MSAT]);
    assert!(net.payee.delivered.try_recv().is_err(), "never delivered");
    net.stop();
}

/// D7 5(a): a re-admission settles but its answer never reaches the call that
/// paid it. It is recorded on the operation before anything else is decided,
/// and the rest of the first send's cap is worked out from it: with room for
/// exactly one re-admission, that one used it, and nothing more is ever paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m23_a_late_settled_readmission_counts_against_the_cap() {
    // Payments: 0 admission, 1 the message (then the link drops), 2 the
    // re-admission (settled, its answer lost).
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::LoseOutcome { flap: |i| i == 1, lose: |i| i == 2 }, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "late settled";
    let _ = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
    net.redial().await;
    let (status, body) = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
    assert!(!status.is_success(), "the re-admission's outcome is unknown to this call: {status} {body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "admission, message, the re-admission");
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    let mut bodies = Vec::new();
    for _ in 0..3 {
        net.redial().await;
        bodies.push(net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await.1);
    }
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "the late re-admission used the cap's room: {bodies:?}");
    assert!(bodies.iter().any(|b| b["readmission_msat"] == CHAT_MSAT), "its cost is on the operation: {bodies:?}");
    assert_eq!(bodies.last().unwrap()["state"], "failed_paid", "{bodies:?}");
    net.stop();
}

/// D7 5(d): the same lost answer, found by the admission journal when another
/// message to the same contact needs admission: its cost is recorded on the
/// operation that bought it, before its proof is reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m24_the_admission_journal_records_a_late_readmission_on_its_operation() {
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::LoseOutcome { flap: |i| i == 1, lose: |i| i == 2 }, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let _ = net.payer.compose_op(&payee, "bought again", &op).await;
    net.redial().await;
    let _ = net.payer.compose_op(&payee, "bought again", &op).await;
    let recorded = || async {
        net.payer.storage.get_outbox_operation(&op).await.unwrap().unwrap().readmission_msat
    };
    assert_eq!(recorded().await, 0, "the paying call never learned the outcome");
    net.redial().await;
    let _ = net.payer.compose(&payee, "another message").await;
    assert_eq!(recorded().await, CHAT_MSAT as i64, "recorded by the journal recovery");
    net.stop();
}

/// D7 5(b): the request is dropped after the re-admission was counted and
/// before admission was started. Nothing was bought, so the attempt is given
/// back: the next retry on the same link is not stuck, buys the one
/// re-admission and delivers the envelope once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m25_a_dropped_readmission_request_gives_its_attempt_back() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "dropped request";
    let _ = net.payer.compose_op(&payee, text, &op).await;
    net.redial().await;
    net.payer.pause.arm_after_classification();
    tokio::select! {
        (status, body) = net.payer.compose_op(&payee, text, &op) => panic!("finished before the hook: {status} {body}"),
        () = net.payer.pause.reached() => {}
    }
    net.payer.pause.release();
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 2], "nothing bought by the dropped request");
    let (status, body) = net.payer.compose_op(&payee, text, &op).await;
    assert_eq!(status, StatusCode::OK, "the next retry is not stuck: {body}");
    net.payee.delivered_once(text).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "one re-admission");
    net.stop();
}

/// D7 5(c): the request is dropped after the re-admission was paid, before
/// the payer heard of it. The guard does not give that attempt back. While
/// the wallet cannot say how the payment ended, nothing more is bought on any
/// link; once it can, the payment is recorded on the operation, and the first
/// send's cap (room for exactly that one) is spent: paid, not delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m26_a_readmission_dropped_after_payment_is_resolved_before_anything_more() {
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();
    let text = "dropped after payment";
    let _ = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
    net.redial().await;
    net.payer.pause.armed_payment.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::select! {
        (status, body) = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0) => panic!("finished before the hook: {status} {body}"),
        // The re-admission is paid after the resend's refusal and the quote.
        paid = tokio::time::timeout(Duration::from_secs(60), net.payer.pause.reached.notified()) => paid.expect("the re-admission reached the wallet"),
    }
    net.payer.pause.release();
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "the re-admission was paid");
    net.payer.pause.hide_payment_status.store(true, std::sync::atomic::Ordering::SeqCst);
    for round in 0..2 {
        net.redial().await;
        let (_, body) = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
        assert_ne!(body["state"], "failed_paid", "round {round}: unresolved, not decided: {body}");
    }
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "nothing bought while it is unresolved");
    net.payer.pause.hide_payment_status.store(false, std::sync::atomic::Ordering::SeqCst);
    net.redial().await;
    let (_, body) = net.payer.compose_op_capped(&payee, text, &op, 3 * CHAT_MSAT, 0).await;
    assert_eq!(body["readmission_msat"], CHAT_MSAT, "recorded on the operation: {body}");
    assert_eq!(body["state"], "failed_paid", "the cap's room was that re-admission: {body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3]);
    net.stop();
}

/// A payee that drops the link after every admission, with three paid
/// envelopes waiting for it: retrying all of them, round after round, buys
/// at most three re-admissions in the hour between them. None is delivered
/// twice; each is delivered, waiting for admission, or paid and not
/// delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18_a_draining_payee_gets_at_most_the_contact_limit_across_envelopes() {
    // Payments 0..6: admission + message for each envelope, the link dropped
    // after each message.
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfter(|i| i < 6 && i % 2 == 1), Wallet::Plain).await;
    let payee = net.payee.id;
    let ops: Vec<_> = (0..3).map(|n| (uuid::Uuid::new_v4().to_string(), format!("drained {n}"))).collect();
    for (n, (op, text)) in ops.iter().enumerate() {
        if n > 0 {
            net.redial().await;
        }
        let _ = net.payer.compose_op(&payee, text, op).await;
    }
    assert_eq!(net.payer.paid_out().await.len(), 6, "admission + message, three times");
    net.payer.pause.drop_after_admission.store(-1, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..5 {
        net.redial().await;
        for (op, text) in &ops {
            let _ = net.payer.compose_op(&payee, text, op).await;
        }
    }
    let readmissions = net.payer.paid_out().await.len() - 6;
    assert!(readmissions <= 3, "at most three re-admissions to this contact in the hour, got {readmissions}");
    for (op, text) in &ops {
        let (_, body) = net.payer.compose_op(&payee, text, op).await;
        let state = body["state"].as_str().unwrap_or_default().to_string();
        assert!(["waiting_for_admission", "failed_paid", "acked"].contains(&state.as_str()), "{text}: {body}");
    }
    let mut seen = std::collections::HashMap::<String, usize>::new();
    while let Ok(got) = net.payee.delivered.try_recv() {
        *seen.entry(got).or_default() += 1;
    }
    assert!(seen.values().all(|n| *n == 1), "never delivered twice: {seen:?}");
    net.stop();
}

/// A long gap between the refusal and the re-admission: the stored paid
/// envelope is 10 minutes old by the retry. Its wrapper is signed again on
/// resend (ciphertext, nonce and proof unchanged) and it is delivered
/// exactly once, with no second message payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m15_a_long_readmission_gap_still_delivers_the_same_paid_envelope_once() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::FlapAfterMessagePayment, Wallet::Plain).await;
    let payee = net.payee.id;
    let op = uuid::Uuid::new_v4().to_string();

    let (_status, body) = net.payer.compose_op(&payee, "after a long gap", &op).await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "{body}");
    let id = konsensus_core::types::MessageId::from_hex(body["message_id"].as_str().expect("message id")).unwrap();
    let mut stored = net.payer.storage.get_message(&id).await.unwrap().expect("paid envelope kept");
    let proof = stored.payment_proof.clone();
    stored.timestamp -= 600_000;
    stored.signature = konsensus_core::Signature::from_ed25519(&net.payer.identity.sign(&stored.signable_bytes()));
    net.payer.storage.update_message_wrapper(&stored).await.unwrap();

    wait_until("the payee sees the drop", LOAD_WAIT, || async {
        !net.payee.transport.is_connected(&net.payer.id).await
    }).await;
    net.dial(Shape::CardOnly).await;
    let (status, body) = net.payer.compose_op(&payee, "after a long gap", &op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("after a long gap").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT; 3], "admission, message, re-admission");
    let resent = net.payer.storage.get_message(&id).await.unwrap().expect("kept");
    assert!(resent.timestamp > stored.timestamp + 500_000, "wrapper renewed on resend");
    assert_eq!(resent.payment_proof, proof, "same proof");
    net.stop();
}

/// Two mutual contacts, reconnected through a proxy that delays every byte the
/// payee sends the payer by `delay`. The payer has the higher id, so the payee
/// starts the session and the payer can send only once the payee's RatchetInit
/// arrives.
async fn contacts_whose_session_is_started_by_the_payee(delay: Duration) -> Pair {
    let net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::Plain, Wallet::Plain).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    // Disconnected first: listing each other must not start a session on the
    // direct link.
    net.payee.transport.disconnect(&payer).await.unwrap();
    wait_until("the payer sees the drop", LOAD_WAIT, || async {
        !net.payer.transport.is_connected(&payee).await
    })
    .await;
    net.payer.transport.add_to_whitelist(&payee).await;
    net.payee.transport.add_to_whitelist(&payer).await;
    let proxy = slow_return_proxy(net.payee.addr(), delay).await;
    net.payer.transport.connect(&payee, &proxy).await.unwrap();
    net
}

/// A person opens the chat right after adding a contact and sends at once: the
/// session exists here, the payee's RatchetInit is still on its way. The send
/// waits for it and goes out, paid once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_to_a_new_contact_waits_until_its_session_can_send() {
    let mut net = contacts_whose_session_is_started_by_the_payee(Duration::from_millis(700)).await;
    let payee = net.payee.id;
    wait_until("the payer accepted the session", LOAD_WAIT, || async {
        net.payer.sessions.has_session(&payee).await
    })
    .await;
    assert!(!net.payer.sessions.can_send(&payee).await, "sent inside the gap");
    let (status, body) = net.payer.compose(&payee, "right after adding").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delivered"], true, "{body}");
    net.payee.delivered_once("right after adding").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT], "the message, once");
    net.stop();
}

/// Both halves of the session are dropped while the payee's SessionInit is on
/// its way. The payer then holds a session the payee knows nothing of, until a
/// self-heal tick. A send meanwhile is refused unpaid with the reason a client
/// may retry on, and the same operation delivers once the session is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_on_a_session_the_contact_lost_is_refused_unpaid_and_retried() {
    let mut net = contacts_whose_session_is_started_by_the_payee(Duration::from_millis(700)).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let deadline = tokio::time::Instant::now() + LOAD_WAIT;
    while !net.payee.sessions.has_session(&payer).await {
        assert!(tokio::time::Instant::now() < deadline, "the payee never started the session");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!net.payer.sessions.has_session(&payee).await, "the SessionInit is still on its way");
    net.payee.sessions.remove_session(&payer).await;
    wait_until("the late SessionInit is accepted", LOAD_WAIT, || async {
        net.payer.sessions.has_session(&payee).await
    })
    .await;

    let operation = uuid::Uuid::new_v4().to_string();
    let (status, body) = net.payer.compose_op(&payee, "kept for the retry", &operation).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(body["reason"], "session_handover", "{body}");
    assert_eq!(body["state"], "released", "{body}");
    assert_eq!(body["paid"], false, "{body}");
    assert_eq!(body["retry_allowed"], true, "{body}");
    assert_eq!(net.payer.paid_out().await, Vec::<u64>::new(), "nothing was paid");

    wait_until("self-heal completed the session", LOAD_WAIT, || async {
        net.payer.sessions.can_send(&payee).await
    })
    .await;
    let (status, body) = net.payer.compose_op(&payee, "kept for the retry", &operation).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("kept for the retry").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT], "the message, once");
    net.stop();
}

/// The first try paid admission and could not pay the message. Then the
/// contact starts a new session whose first message is still on its way. The
/// retry says the admission is paid, never that nothing was, and pays nothing.
/// Once the session can send, the same operation pays the message only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paid_admission_is_reported_and_not_paid_again_after_a_pending_session() {
    let mut net = pair(Shape::CardOnly, Order::PayerHigher, Wallet::Plain, Wallet::FailFirstMessageInvoice).await;
    let (payer, payee) = (net.payer.id, net.payee.id);
    let operation = uuid::Uuid::new_v4().to_string();
    let (status, body) = net.payer.compose_op(&payee, "paid in two steps", &operation).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT], "the admission only: {body}");

    // Self-heal does not end this early: both sides negotiated a session a
    // moment ago, inside the negotiation cooldown.
    net.payee.sessions.remove_session(&payer).await;
    net.payer.sessions.remove_session(&payee).await;
    let init = net.payee.sessions.initiate_session(&payer, &net.payer.sessions.prekey_bundle().await).await.unwrap();
    net.payer.sessions.accept_session(&payee, &init).await.unwrap();
    assert!(!net.payer.sessions.can_send(&payee).await);

    let (status, body) = net.payer.compose_op(&payee, "paid in two steps", &operation).await;
    let row = net.payer.operation_row(&operation).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body} {row}");
    assert_eq!(body["code"], "payment_settled_send_incomplete", "{body}");
    assert_ne!(body["paid"], false, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains(&format!("prior admission: {CHAT_MSAT} msat; current call: 0 msat")),
        "{body}"
    );
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT], "the refused retry paid nothing");

    net.payee.sessions.confirm_session(&payer).await;
    let first = net.payee.sessions.encrypt(&payer, b"ratchet-init").await.unwrap();
    net.payer.sessions.decrypt(&payee, &first).await.unwrap();
    let (status, body) = net.payer.compose_op(&payee, "paid in two steps", &operation).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    net.payee.delivered_once("paid in two steps").await;
    assert_eq!(net.payer.paid_out().await, vec![CHAT_MSAT, CHAT_MSAT], "no second admission: only the message");
    net.stop();
}
