//! #127 review finding 1: when re-admission resolves through a recovery branch
//! (an admission paid by an earlier call whose proof never landed, or whose
//! dispatch outcome was lost), no quote is fetched in this call. The message
//! price it carries forward (the contact's earlier signed quote) must still fit
//! this call's cap and, for a paired caller, this call's reservation.
use super::*;
use konsensus_api::invoice_refusal;
use konsensus_api::state::{InvoiceRequestOutcome, InvoiceResponseData, InvoiceResponseError};
use konsensus_core::traits::transport::{MessageTransport, TransportError};
use konsensus_core::{NodeIdentity, UkmEnvelope};
use konsensus_lightning::shared_mock::SharedMockProvider;
use std::time::Instant;

type Requests = Arc<tokio::sync::Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>>>;

/// A contact with a live E2EE session. Its connection starts unpaid; it prices
/// admission at 2000 and, in its signed quote, the message at 2000 while the
/// sender's table announces 1000. `flap_on_proof` reconnects as the admission
/// proof is sent, so that proof never lands.
struct Contact {
    peer: NodeId,
    requests: Requests,
    payee: Arc<SharedMockProvider>,
    generation: std::sync::Mutex<Instant>,
    paid: AtomicBool,
    flap_on_proof: AtomicBool,
    /// An admission proof got here.
    proof_landed: AtomicBool,
    /// Admission price and quoted message price, msat.
    price: AtomicU64,
}

impl Contact {
    fn reconnect(&self) {
        *self.generation.lock().unwrap() = Instant::now();
        self.paid.store(false, Ordering::SeqCst);
    }
}

#[async_trait]
impl MessageTransport for Contact {
    async fn send(&self, _: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if envelope.ciphertext == b"konsensus:admission:v1" {
            self.paid.store(true, Ordering::SeqCst);
            self.proof_landed.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
    async fn send_on_connection(&self, peer: &NodeId, since: Option<Instant>, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if since != Some(*self.generation.lock().unwrap()) {
            return Err(TransportError::NotConnected("generation changed".into()));
        }
        if envelope.ciphertext == b"konsensus:admission:v1" && self.flap_on_proof.swap(false, Ordering::SeqCst) {
            self.reconnect();
            return Err(TransportError::NotConnected("reconnected while the proof was sent".into()));
        }
        self.send(peer, envelope).await
    }
    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        std::future::pending().await
    }
    async fn connect(&self, _: &NodeId, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn disconnect(&self, _: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }
    async fn is_connected(&self, _: &NodeId) -> bool {
        true
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        vec![self.peer]
    }
    async fn connected_since(&self, _: &NodeId) -> Option<Instant> {
        Some(*self.generation.lock().unwrap())
    }
    async fn admission_paid_on_connection(&self, _: &NodeId) -> bool {
        self.paid.load(Ordering::SeqCst)
    }
    async fn mark_admission_paid(&self, _: &NodeId, since: Instant) {
        if since == *self.generation.lock().unwrap() {
            self.paid.store(true, Ordering::SeqCst);
        }
    }
    async fn send_raw_frame(&self, _: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        let konsensus_message::wire::Frame::RequestInvoice { request_id, purpose, amount_msat } =
            konsensus_message::wire::Frame::from_bytes(bytes).unwrap()
        else {
            return Ok(());
        };
        let admission = purpose.starts_with("konsensus:admission");
        let outcome = if !admission && !self.paid.load(Ordering::SeqCst) {
            assert!(invoice_refusal::record(&request_id, &self.peer, invoice_refusal::ADMISSION_REQUIRED));
            Err(InvoiceResponseError { recipient: self.peer, reason: invoice_refusal::ADMISSION_REQUIRED.into() })
        } else {
            let price = self.price.load(Ordering::SeqCst);
            let description = if admission { format!("konsensus:{request_id}:message={price}") } else { "konsensus message".into() };
            let invoice = self.payee.create_invoice(if admission { price } else { amount_msat }, &description, 55).await.unwrap();
            Ok(InvoiceResponseData { payee_binding: None, recipient: self.peer, bolt11: invoice.bolt11, payment_hash: invoice.payment_hash })
        };
        self.requests.lock().await.remove(&request_id).unwrap().send(outcome).unwrap();
        Ok(())
    }
}

/// Pays for real, but loses the response to the next dispatch it is asked
/// for: that payment's outcome is unknown to the caller.
struct LosingWallet {
    inner: Arc<SharedMockProvider>,
    lose_next: AtomicBool,
    /// Lightning key of a peer with a usable direct channel, if any.
    direct_to: std::sync::Mutex<Option<String>>,
    /// Outbound capacity of that channel, msat; zero means the whole balance.
    direct_capacity: AtomicU64,
    /// Every routing-fee limit an invoice was paid under, in order.
    fee_limits: std::sync::Mutex<Vec<u64>>,
}

#[async_trait]
impl LightningProvider for LosingWallet {
    async fn create_invoice(&self, amount: u64, description: &str, expiry: u32)
        -> Result<konsensus_core::traits::lightning::Invoice, LightningError> {
        self.inner.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice(bolt11).await
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, cap: u64) -> Result<PaymentDetails, LightningError> {
        self.fee_limits.lock().unwrap().push(cap);
        let paid = self.inner.pay_invoice_with_fee_limit(bolt11, cap).await;
        if self.lose_next.swap(false, Ordering::SeqCst) {
            return Err(LightningError::Connection("response lost".into()));
        }
        paid
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.get_payment_status(hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn list_channels(&self) -> Result<Vec<konsensus_core::traits::lightning::ChannelInfo>, LightningError> {
        let peer = self.direct_to.lock().unwrap().clone();
        let capacity = match self.direct_capacity.load(Ordering::SeqCst) { 0 => START_MSAT, c => c };
        Ok(peer.into_iter().map(|peer_pubkey| konsensus_core::traits::lightning::ChannelInfo {
            is_outbound: Some(true), is_announced: Some(false), is_channel_ready: Some(true),
            local_reserve_msat: Some(0), initial_push_msat: None, channel_id: "direct".into(),
            user_channel_id: None, funding_txo: None, peer_pubkey, capacity_msat: capacity,
            local_balance_msat: capacity, outbound_capacity_msat: Some(capacity),
            remote_balance_msat: 0, active: true, short_channel_id: None,
        }).collect())
    }
    async fn is_available(&self) -> bool {
        true
    }
}

const START_MSAT: u64 = 100_000;

struct Probe {
    fx: Fx,
    contact: Arc<Contact>,
    payer: Arc<SharedMockProvider>,
    wallet: Arc<LosingWallet>,
    token: String,
}

impl Probe {
    async fn new(paired: bool) -> Self {
        Self::with_terms(if paired {
            Some(GrantTerms::new(100_000))
        } else {
            None
        })
        .await
    }

    async fn with_terms(grant: Option<GrantTerms>) -> Self {
        Self::build(grant, true, true).await
    }

    /// A contact whose price this node does not know: it answers no price
    /// query (it has not admitted this link).
    async fn unpriced(grant: Option<GrantTerms>) -> Self {
        Self::build(grant, false, true).await
    }

    /// A stranger: no session yet, so the first send is a first contact. It
    /// opens the session once the admission proof got there, as a target does.
    async fn stranger(grant: GrantTerms) -> Self {
        Self::build(Some(grant), false, false).await
    }

    async fn build(grant: Option<GrantTerms>, price_known: bool, existing_contact: bool) -> Self {
        let mut fx = fixture().await;
        let path = fx.tmp.path().join("readmit-lightning.db");
        let payer = Arc::new(SharedMockProvider::new(&path, "payer", START_MSAT).unwrap());
        let payee = Arc::new(SharedMockProvider::new(&path, "payee", 0).unwrap());
        let (_, identity) = NodeIdentity::generate().unwrap();
        let peer = *identity.node_id();
        // An existing contact: the E2EE session survives every reconnect.
        let theirs = konsensus_crypto::SessionManager::new(Arc::new(identity));
        let contact = Arc::new(Contact {
            peer,
            requests: fx.state.invoice_requests.clone(),
            payee,
            generation: std::sync::Mutex::new(Instant::now()),
            paid: AtomicBool::new(false),
            flap_on_proof: AtomicBool::new(false),
            proof_landed: AtomicBool::new(false),
            price: AtomicU64::new(2_000),
        });
        if existing_contact {
            let init = fx.state.session_manager.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
            theirs.accept_session(fx.state.identity.node_id(), &init).await.unwrap();
        } else {
            let (sessions, target) = (fx.state.session_manager.clone(), contact.clone());
            tokio::spawn(async move {
                while !target.proof_landed.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                sessions.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
            });
        }
        let wallet = Arc::new(LosingWallet {
            inner: payer.clone(), lose_next: AtomicBool::new(false),
            direct_to: Default::default(), direct_capacity: AtomicU64::new(0),
            fee_limits: Default::default(),
        });
        fx.state = Arc::new(AppState { transport: contact.clone(), lightning: wallet.clone(), ..(*fx.state).clone() });
        // The contact's price is known from before the reconnect; re-admission
        // reprices chat from its quote.
        if price_known {
            common::contact_price_table(&fx.state, peer).await;
        }
        fx.peer = peer;
        let token = if let Some(terms) = grant {
            let terms = if terms.per_recipient_msat.is_empty() {
                terms.recipient(&peer.to_hex(), 50_000)
            } else {
                terms
            };
            fx.grant(None, terms).await
        } else {
            konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap()
        };
        Probe { fx, contact, payer, wallet, token }
    }

    /// The node's own SQLite store instead of the in-memory one, so an
    /// operation's whole outbox path (pending delivery, its refusal and the
    /// resend) runs as on a node.
    async fn on_disk(mut self) -> Self {
        let path = self.fx.tmp.path().join("node.db");
        let storage = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        self.fx.state = Arc::new(AppState { storage: Arc::new(storage), ..(*self.fx.state).clone() });
        self
    }

    async fn compose(&self, text: &str, cap: u64) -> (StatusCode, Value) {
        self.compose_with_fee(text, cap, None).await
    }

    async fn compose_with_fee(&self, text: &str, cap: u64, fee: Option<u64>) -> (StatusCode, Value) {
        let mut body = json!({
            "recipient": self.contact.peer.to_hex(), "kind": 0, "plaintext": text,
            "max_total_msat": cap, "operation_id": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(fee) = fee {
            body["max_routing_fee_msat"] = json!(fee);
        }
        self.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&self.token)).await
    }

    /// A chat sent with no cap of its own.
    async fn compose_uncapped(&self, text: &str) -> (StatusCode, Value) {
        let body = json!({
            "recipient": self.contact.peer.to_hex(), "kind": 0, "plaintext": text,
            "operation_id": uuid::Uuid::new_v4().to_string(),
        });
        self.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&self.token)).await
    }

    async fn spent(&self) -> u64 {
        START_MSAT - self.payer.get_balance_msat().await.unwrap()
    }
}

/// The earlier call paid admission (2000) and its proof never landed.
async fn admission_paid_proof_lost(p: &Probe) {
    p.contact.flap_on_proof.store(true, Ordering::SeqCst);
    let (status, body) = p.compose("proof lost on a reconnect", 4_000).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert_eq!(p.spent().await, 2_000, "admission only: {body}");
}

#[tokio::test]
async fn recovered_admission_never_pays_the_quoted_message_above_the_owner_cap() {
    let p = Probe::new(false).await;
    admission_paid_proof_lost(&p).await;
    // The announced price (1000) fits 1500; the contact's quote (2000) does not.
    let (status, body) = p.compose("recovered admission", 1_500).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!((body["code"].as_str(), body["reason"].as_str()), (Some("price_cap_exceeded"), Some("readmission_required")), "{body}");
    assert_eq!(p.spent().await, 2_000, "nothing more paid under a 1500 cap");
    // The refused call still re-delivered the paid proof: the connection is
    // admitted, and the next message pays its price only, never admission again.
    let (status, body) = p.compose("after the recovered admission", 2_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(p.spent().await, 3_000, "the message once, no second admission");
}

#[tokio::test]
async fn recovered_admission_never_pays_the_quoted_message_above_a_paired_reservation() {
    let p = Probe::new(true).await;
    admission_paid_proof_lost(&p).await;
    let used = p.fx.used();
    // The call reserved the announced 1000; the recovery reserved no increase.
    let (status, body) = p.compose("recovered admission", 4_000).await;
    assert_budget_exceeded(status, &body, "unpriced");
    assert_eq!(p.spent().await, 2_000, "nothing more paid beyond the reservation");
    assert_eq!(p.fx.used(), used, "the grant is not charged for the refusal");
}

#[tokio::test]
async fn resumed_in_flight_admission_never_pays_the_quoted_message_above_the_cap() {
    let p = Probe::new(false).await;
    // The earlier call's admission dispatch outcome was lost: it is resumed,
    // not paid again, by the next call.
    p.wallet.lose_next.store(true, Ordering::SeqCst);
    let (status, body) = p.compose("admission outcome lost", 4_000).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert_eq!(p.spent().await, 2_000);
    let (status, body) = p.compose("resumed admission", 1_500).await;
    assert!(status.is_client_error(), "refused before the message: {status} {body}");
    assert_eq!(p.spent().await, 2_000, "nothing more paid under a 1500 cap");
}

#[tokio::test]
async fn grant_reservation_refusal_reports_no_admission_fee_ceiling() {
    // Cap fits (admission+message+fees), but the grant's per-call max does not.
    // Nothing is dispatched, so the error must not include the admission ceiling.
    const FEE: u64 = 100;
    let p = Probe::with_terms(Some(GrantTerms::new(100_000).per_call(3_000))).await;
    let (status, body) = p.compose_with_fee("grant cannot reserve", 10_000, Some(FEE)).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(p.spent().await, 0, "grant refusal pays nothing: {body}");
    assert_eq!(
        body["max_routing_fee_msat"].as_u64(),
        Some(FEE),
        "admission ceiling was never given to the wallet: {body}"
    );
}

/// The contact's Lightning key: the payee of the invoices it issues.
async fn contact_ln(p: &Probe) -> String {
    let invoice = p.contact.payee.create_invoice(1_000, "key", 60).await.unwrap();
    invoice.bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap().recover_payee_pub_key().to_string()
}

async fn readmission_quote(p: &Probe) -> Value {
    let (status, quote) = p.fx.call("POST", "/api/v1/messages/first-contact/quote",
        Some(json!({"recipient": p.contact.peer.to_hex()})), Some(&p.token)).await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(
        quote["total_msat"].as_u64().unwrap(),
        quote["admission_msat"].as_u64().unwrap() + quote["message_msat"].as_u64().unwrap()
            + quote["max_routing_fee_msat"].as_u64().unwrap(),
        "{quote}"
    );
    quote
}

/// Send under the quoted total with the node's ordinary routing ceiling.
async fn send_quoted(p: &Probe, quote: &Value) -> (StatusCode, Value) {
    let body = json!({
        "recipient": p.contact.peer.to_hex(), "kind": 0, "plaintext": "admitted again",
        "max_total_msat": quote["total_msat"], "max_routing_fee_msat": null,
        "operation_id": uuid::Uuid::new_v4().to_string(),
    });
    p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await
}

#[tokio::test]
async fn direct_channel_readmission_quotes_no_routing_fee_and_pays_under_the_messaging_cap() {
    let p = Probe::with_terms(Some(GrantTerms::new(100_000).per_call(6_000))).await;
    p.contact.price.store(1_000, Ordering::SeqCst);
    p.fx.state.peer_prices.update_kind_price(p.contact.peer, 0, 1_000, 850_000).await;
    let key = contact_ln(&p).await;
    p.fx.state.peer_ln_pubkeys.lock().await.insert(
        p.contact.peer,
        konsensus_api::state::PeerLightningKey::Verified(key.clone()),
    );
    *p.wallet.direct_to.lock().unwrap() = Some(key);
    let quote = readmission_quote(&p).await;
    assert_eq!((quote["admission_msat"].as_u64(), quote["message_msat"].as_u64()), (Some(1_000), Some(1_000)));
    assert_eq!((quote["max_routing_fee_msat"].as_u64(), quote["total_msat"].as_u64()), (Some(0), Some(2_000)));
    let (status, body) = send_quoted(&p, &quote).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(p.spent().await, 2_000, "admission and message, no routing fee: {body}");
    assert_eq!(body["readmission_msat"], 1_000, "{body}");
    assert_eq!(*p.wallet.fee_limits.lock().unwrap(), vec![0, 0], "both paid with a zero fee limit");
}

#[tokio::test]
async fn readmission_without_a_direct_channel_keeps_the_routing_ceiling() {
    let p = Probe::with_terms(Some(GrantTerms::new(100_000).per_call(6_000))).await;
    p.contact.price.store(1_000, Ordering::SeqCst);
    p.fx.state.peer_prices.update_kind_price(p.contact.peer, 0, 1_000, 850_000).await;
    let key = contact_ln(&p).await;
    p.fx.state.peer_ln_pubkeys.lock().await.insert(
        p.contact.peer,
        konsensus_api::state::PeerLightningKey::Verified(key),
    );
    // A channel exists, but to another node.
    *p.wallet.direct_to.lock().unwrap() = Some(OTHER_LN.into());
    let quote = readmission_quote(&p).await;
    assert_eq!((quote["max_routing_fee_msat"].as_u64(), quote["total_msat"].as_u64()), (Some(10_000), Some(12_000)));
    let (status, body) = send_quoted(&p, &quote).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(p.spent().await, 0, "{body}");
}

#[tokio::test]
async fn direct_readmission_needs_the_channel_to_carry_admission_and_message() {
    // The owner's own key: a routed re-admission is not held to a messaging cap.
    let p = Probe::new(false).await;
    p.contact.price.store(1_000, Ordering::SeqCst);
    p.fx.state.peer_prices.update_kind_price(p.contact.peer, 0, 1_000, 850_000).await;
    let key = contact_ln(&p).await;
    p.fx.state.peer_ln_pubkeys.lock().await.insert(
        p.contact.peer,
        konsensus_api::state::PeerLightningKey::Verified(key.clone()),
    );
    *p.wallet.direct_to.lock().unwrap() = Some(key);
    // The channel carries the 1 sat message alone, not admission before it.
    p.wallet.direct_capacity.store(1_500, Ordering::SeqCst);
    let (status, body) = p.compose_with_fee("admitted again", 12_000, None).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "direct_channel_insufficient", "{body}");
    assert_eq!(p.spent().await, 0, "nothing paid: {body}");
    assert!(p.wallet.fee_limits.lock().unwrap().is_empty());
    // The refused quote is kept: the quote and the send under it are routed.
    let quote = readmission_quote(&p).await;
    assert_eq!((quote["max_routing_fee_msat"].as_u64(), quote["total_msat"].as_u64()), (Some(10_000), Some(12_000)));
    let (status, body) = send_quoted(&p, &quote).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(p.spent().await, 2_000, "{body}");
    assert_eq!(*p.wallet.fee_limits.lock().unwrap(), vec![5_000, 5_000]);
}

/// A paired caller's uncapped chat to a contact that answers no price query:
/// paid at the contact's quoted price, reserved against the grant first, by
/// invoice. Admission and the message once each.
#[tokio::test]
async fn an_unknown_price_is_paid_at_the_quote_within_a_paired_grant() {
    let p = Probe::unpriced(Some(GrantTerms::new(100_000))).await;
    let (status, body) = p.compose_uncapped("priced by the quote").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(p.spent().await, 4_000, "admission 2,000 and the quoted 2,000, once each: {body}");
    assert_eq!(p.wallet.fee_limits.lock().unwrap().len(), 2, "two invoices paid, no keysend");
}

/// The quoted message is above the grant's per-call limit: refused when the
/// grant reserves the quote, before anything is paid.
#[tokio::test]
async fn an_unknown_price_quoted_above_the_per_call_limit_pays_nothing() {
    let p = Probe::unpriced(Some(GrantTerms::new(100_000).per_call(6_000))).await;
    p.contact.price.store(6_001, Ordering::SeqCst);
    let used = p.fx.used();
    let (status, body) = p.compose_uncapped("quoted above the per-call limit").await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(p.spent().await, 0, "nothing paid: {body}");
    assert_eq!(p.fx.used(), used, "the grant is not charged for the refusal");
}

/// The owner's own uncapped chat has no bound to check a quote against: an
/// unknown price stays `409 peer_price_unknown`, no quote asked, nothing paid.
#[tokio::test]
async fn the_owners_uncapped_send_at_an_unknown_price_is_refused() {
    let p = Probe::unpriced(None).await;
    let (status, body) = p.compose_uncapped("no cap, no price").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert_eq!(p.spent().await, 0);
    assert!(p.wallet.fee_limits.lock().unwrap().is_empty(), "no invoice paid");
}

// D7 ruling (11 Dec): re-admission for an already-paid envelope is authorized
// by the operation's own record, never by an open first-contact approval,
// which authorizes only the owner's next new send to that contact.

/// Sends `body` on an admitted connection, then the contact reconnects and
/// refuses the delivered envelope with `admission_required`. Returns what the
/// message settled at, msat.
async fn paid_then_refused_for_admission(p: &Probe, body: &Value) -> i64 {
    let (status, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&p.token)).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    p.contact.reconnect();
    // What the contact's refusal receipt records.
    let message = konsensus_core::MessageId::from_hex(sent["message_id"].as_str().unwrap()).unwrap();
    let refused = p.fx.state.storage
        .reject_pending(&message, &p.contact.peer, p.fx.state.identity.node_id(), invoice_refusal::ADMISSION_REQUIRED, false)
        .await
        .unwrap();
    assert!(refused, "the paid envelope is refused for admission: {sent}");
    let id = body["operation_id"].as_str().unwrap();
    p.fx.state.storage.get_outbox_operation(id).await.unwrap().unwrap().settled_msat
}

fn chat(p: &Probe, cap: Option<u64>) -> Value {
    let mut body = json!({
        "recipient": p.contact.peer.to_hex(), "kind": 0, "plaintext": "paid once",
        "operation_id": uuid::Uuid::new_v4().to_string(),
    });
    if let Some(cap) = cap {
        body["max_total_msat"] = json!(cap);
    }
    body
}

fn approval_open(p: &Probe) -> bool {
    p.fx.service.take_first_contact(&p.fx.client_id, 1, &p.contact.peer.to_hex()).is_some()
}

fn someone_else() -> String {
    "cd".repeat(32)
}

#[tokio::test]
async fn a_recovery_never_uses_or_consumes_an_open_first_contact_approval() {
    // A budgeted contact: the grant pays its re-admission.
    let p = Probe::new(true).await.on_disk().await;
    p.contact.paid.store(true, Ordering::SeqCst);
    let body = chat(&p, Some(10_000));
    assert_eq!(paid_then_refused_for_admission(&p, &body).await, 1_000, "the announced price");
    assert_eq!(p.spent().await, 1_000);
    // The owner approves a new first contact to them meanwhile.
    let (status, approval) = p.fx.owner_confirm(&p.contact.peer.to_hex(), 6_000).await;
    assert_eq!(status, StatusCode::OK, "{approval}");
    let (status, body) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["readmission_msat"], 2_000, "{body}");
    assert_eq!(p.spent().await, 3_000, "the message once, one re-admission");
    assert!(approval_open(&p), "the owner's approval is still there for the send it names");
}

#[tokio::test]
async fn a_confirmed_first_contacts_recovery_is_readmitted_within_its_confirmed_total() {
    // Not budgeted in the grant: only the consumed approval let the first send pay.
    let p = Probe::stranger(GrantTerms::new(100_000).recipient(&someone_else(), 50_000)).await.on_disk().await;
    let (status, approval) = p.fx.owner_confirm(&p.contact.peer.to_hex(), 6_000).await;
    assert_eq!(status, StatusCode::OK, "{approval}");
    // No cap of its own: the approval's total is the operation's cap. No
    // routing fee, so what is left (2,000) fits exactly one re-admission.
    let mut body = chat(&p, None);
    body["max_routing_fee_msat"] = json!(0);
    assert_eq!(paid_then_refused_for_admission(&p, &body).await, 2_000, "the quoted price");
    assert_eq!(p.spent().await, 4_000, "admission and message");
    assert!(!approval_open(&p), "consumed by the first send");
    let (status, body) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["readmission_msat"], 2_000, "{body}");
    assert_eq!(p.spent().await, 6_000, "within the 6,000 the owner approved for this act");
}

#[tokio::test]
async fn an_unbudgeted_recovery_that_was_not_a_first_contact_is_refused() {
    let p = Probe::with_terms(Some(GrantTerms::new(100_000).recipient(&someone_else(), 50_000))).await.on_disk().await;
    p.contact.paid.store(true, Ordering::SeqCst);
    let body = chat(&p, Some(10_000));
    paid_then_refused_for_admission(&p, &body).await;
    assert_eq!(p.spent().await, 1_000);
    let (status, approval) = p.fx.owner_confirm(&p.contact.peer.to_hex(), 6_000).await;
    assert_eq!(status, StatusCode::OK, "{approval}");
    let used = p.fx.used();
    let (_, body) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
    assert_ne!(body["delivered"], true, "{body}");
    assert_eq!(p.spent().await, 1_000, "nothing more paid: {body}");
    assert_eq!(p.fx.used(), used, "the grant is not charged");
    assert!(approval_open(&p), "the approval is untouched");
}

/// A paired app that named no cap buys no admission for a message it paid. On a
/// connection that is admitted already the message is sent again for free.
#[tokio::test]
async fn a_paid_message_of_a_paired_app_without_a_cap_is_sent_again_only_for_free() {
    for (admitted, state) in [(true, "sent"), (false, "failed_paid")] {
        let p = Probe::new(true).await.on_disk().await;
        p.contact.paid.store(true, Ordering::SeqCst);
        let body = chat(&p, None);
        assert_eq!(paid_then_refused_for_admission(&p, &body).await, 1_000);
        p.contact.paid.store(admitted, Ordering::SeqCst);
        let used = p.fx.used();
        let (status, body) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
        assert_eq!((status, &body["state"]), (StatusCode::OK, &json!(state)), "admitted {admitted}: {body}");
        assert_eq!((p.spent().await, p.fx.used()), (1_000, used), "nothing more paid: {body}");
    }
}

/// A cap a paired app names on a retry covers the admission paid before it.
#[tokio::test]
async fn a_cap_named_on_a_paired_retry_covers_what_is_already_paid() {
    for (cap, status, spent) in [(1_999, StatusCode::CONFLICT, 1_000), (2_000, StatusCode::OK, 2_000)] {
        let p = Probe::new(true).await.on_disk().await;
        p.contact.price.store(1_000, Ordering::SeqCst);
        p.contact.flap_on_proof.store(true, Ordering::SeqCst);
        let mut body = chat(&p, Some(10_000));
        body["max_routing_fee_msat"] = json!(0);
        let (_, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&p.token)).await;
        assert_eq!(p.spent().await, 1_000, "admission only: {sent}");
        body["max_total_msat"] = json!(cap);
        let (code, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
        assert_eq!((code, p.spent().await), (status, spent), "{cap}: {sent}");
        if status == StatusCode::CONFLICT {
            assert_eq!((&sent["already_paid_msat"], &sent["required_msat"]), (&json!(1_000), &json!(2_000)), "{sent}");
        }
    }
}

/// The total the owner confirms for a first contact covers the admission an earlier
/// try paid, also when the app names no cap of its own on the retry.
#[tokio::test]
async fn a_first_contact_confirmed_again_covers_what_is_already_paid() {
    for (confirmed, status, spent) in [(3_999, StatusCode::CONFLICT, 2_000), (4_000, StatusCode::OK, 4_000)] {
        let p = Probe::stranger(GrantTerms::new(100_000).recipient(&someone_else(), 50_000)).await.on_disk().await;
        let peer = p.contact.peer.to_hex();
        let confirm = |total| p.fx.owner_confirm(&peer, total);
        assert_eq!(confirm(4_000).await.0, StatusCode::OK);
        p.contact.flap_on_proof.store(true, Ordering::SeqCst);
        let mut body = chat(&p, None);
        body["max_routing_fee_msat"] = json!(0);
        let (_, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&p.token)).await;
        assert_eq!(p.spent().await, 2_000, "admission only: {sent}");

        assert_eq!(confirm(confirmed).await.0, StatusCode::OK);
        let (code, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
        assert_eq!((code, p.spent().await), (status, spent), "{confirmed}: {sent}");
    }
}

/// The recovery of a message paid under a second confirmation is held to that one,
/// not to a smaller one an earlier try used.
#[tokio::test]
async fn a_recovery_is_held_to_the_confirmation_that_paid() {
    for (confirmed, spent) in [(6_000, 6_000), (5_999, 4_000)] {
        let p = Probe::stranger(GrantTerms::new(100_000).recipient(&someone_else(), 50_000)).await.on_disk().await;
        let peer = p.contact.peer.to_hex();
        assert_eq!(p.fx.owner_confirm(&peer, 4_000).await.0, StatusCode::OK);
        p.contact.flap_on_proof.store(true, Ordering::SeqCst);
        let mut body = chat(&p, None);
        body["max_routing_fee_msat"] = json!(0);
        let (_, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&p.token)).await;
        assert_eq!(p.spent().await, 2_000, "admission only: {sent}");

        assert_eq!(p.fx.owner_confirm(&peer, confirmed).await.0, StatusCode::OK);
        assert_eq!(paid_then_refused_for_admission(&p, &body).await, 2_000);
        let (_, sent) = p.fx.call("POST", "/api/v1/messages/compose", Some(body), Some(&p.token)).await;
        assert_eq!(p.spent().await, spent, "{confirmed}: {sent}");
    }
}
