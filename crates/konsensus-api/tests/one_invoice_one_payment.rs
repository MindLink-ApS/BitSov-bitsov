//! One invoice, one payment: every way the box pays an invoice, against every
//! other, whatever became of the first payment and with the wallet's own record
//! of it gone. A new way to pay belongs in [`Payer`].
#![allow(dead_code)]
mod common;
#[path = "common/local_owner.rs"]
mod local_owner;
use axum::http::StatusCode;
use common::*;
use konsensus_api::handlers::introduction::IntroductionSettings;
use konsensus_api::handlers::sponsor::SponsorPolicy;
use konsensus_api::state::{AppState, InvoiceResponseData, PeerLightningKey};
use konsensus_core::traits::lightning::{
    ChannelInfo, Invoice, LightningError, LightningProvider, PaymentDetails, PaymentDirection, PaymentStatus,
};
use konsensus_core::{NodeId, NodeIdentity};
use local_owner::Mac;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const PRICE: u64 = 1_000;

/// Every way the box pays an invoice.
macro_rules! payers {
    ($($name:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Payer { $($name),+ }
        const PAYERS: &[Payer] = &[$(Payer::$name),+];
    };
}
payers!(Direct, Approved, Message, Admission, Sponsor, File, Room, Calendar, CallSignal);

/// What becomes of the first payment.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Settled,
    /// On its way; the payee holds it.
    Open,
    /// The wallet's answer is lost.
    Unknown,
}
const ENDS: [End; 3] = [End::Settled, End::Open, End::Unknown];

/// Pays whatever it is asked to, also twice: only the box stands in the way.
struct Wallet {
    end: Mutex<End>,
    sent: AtomicUsize,
    known: Mutex<HashMap<String, (u64, End)>>,
}

impl Wallet {
    fn details(hash: &str, amount_msat: u64, end: End) -> PaymentDetails {
        PaymentDetails {
            payment_hash: hash.into(),
            preimage: (end == End::Settled).then(|| preimage_of(hash)).flatten(),
            amount_msat,
            status: if end == End::Settled { PaymentStatus::Settled } else { PaymentStatus::InFlight },
            direction: PaymentDirection::Outgoing,
            timestamp: 1,
            memo: None,
            fee_msat: Some(0),
        }
    }
}

#[async_trait::async_trait]
impl LightningProvider for Wallet {
    async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
        unreachable!()
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!("always with a fee ceiling")
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, _: u64) -> Result<PaymentDetails, LightningError> {
        let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
        let (hash, amount) = (invoice.payment_hash().to_string(), invoice.amount_milli_satoshis().unwrap());
        self.sent.fetch_add(1, Ordering::SeqCst);
        // Everybody who is let through is here before the first is over.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let end = *self.end.lock().unwrap();
        self.known.lock().unwrap().insert(hash.clone(), (amount, end));
        match end {
            End::Unknown => Err(LightningError::Connection("answer lost".into())),
            end => Ok(Self::details(&hash, amount, end)),
        }
    }
    async fn keysend(&self, _: &str, _: u64, _: Option<&str>) -> Result<PaymentDetails, LightningError> {
        Err(LightningError::PaymentNotDispatched("no route".into()))
    }
    async fn keysend_with_fee_limit(&self, _: &str, _: u64, _: Option<&str>, _: u64) -> Result<PaymentDetails, LightningError> {
        Err(LightningError::PaymentNotDispatched("no route".into()))
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        let known = self.known.lock().unwrap().get(hash).copied();
        known.map(|(amount, end)| Self::details(hash, amount, end)).ok_or_else(|| LightningError::PaymentNotFound(hash.into()))
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(1_000_000_000)
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        Ok(vec![ChannelInfo {
            is_outbound: Some(true), is_announced: Some(false), is_channel_ready: Some(true),
            local_reserve_msat: Some(0), initial_push_msat: None, channel_id: "channel".into(),
            user_channel_id: None, funding_txo: None, peer_pubkey: payee(),
            capacity_msat: 1_000_000_000, local_balance_msat: 1_000_000_000, outbound_capacity_msat: Some(1_000_000_000),
            remote_balance_msat: 0, active: true, short_channel_id: None,
        }])
    }
}

/// The key every invoice here is payable to.
fn payee() -> String {
    create_test_bolt11(PRICE).parse::<lightning_invoice::Bolt11Invoice>().unwrap().recover_payee_pub_key().to_string()
}

/// The newcomer's wallet: its invoice is for the one payment hash.
struct Issuer([u8; 32]);
#[async_trait::async_trait]
impl LightningProvider for Issuer {
    async fn create_invoice(&self, amount_msat: u64, description: &str, expiry_secs: u32) -> Result<Invoice, LightningError> {
        let bolt11 = create_test_bolt11_for(amount_msat, self.0, description, u64::from(expiry_secs));
        let payment_hash = bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap().payment_hash().to_string();
        Ok(Invoice { bolt11, payment_hash, amount_msat, description: description.into(), expiry_secs, created_at: 1 })
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        Err(LightningError::PaymentNotFound(hash.into()))
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(0)
    }
    async fn keysend(&self, _: &str, _: u64, _: Option<&str>) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn is_available(&self) -> bool {
        true
    }
}

/// A request that pays when it is let through, or what refused it before.
enum Ready {
    /// Whom a call rings, too: that contact says its call prices meanwhile.
    Go(Arc<AppState>, String, String, Value, Option<NodeId>),
    Refused(Value),
}

impl Ready {
    async fn go(self) -> Value {
        match self {
            Self::Go(state, token, path, body, rings) => {
                let prices = state.peer_prices.clone();
                let answers = async move {
                    let Some(peer) = rings else { return std::future::pending().await };
                    loop {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        for kind in [400, 403, 404] {
                            prices.update_kind_price(peer, kind, PRICE, 850_000).await;
                        }
                    }
                };
                let (status, mut said) = tokio::select! {
                    said = local_owner::send(test_router(state), &token, "POST", &path, body) => said,
                    () = answers => unreachable!(),
                };
                said["http"] = json!(status.as_u16());
                said
            }
            Self::Refused(said) => said,
        }
    }
}

struct Pay {
    mac: Mac,
    wallet: Arc<Wallet>,
    /// Behind the one payment hash of every invoice named here.
    preimage: [u8; 32],
}

fn introduction(port: u16) -> IntroductionSettings {
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
    IntroductionSettings::fixed(Some("testnet"), Some(&format!("127.0.0.1:{port}"))).with_test_clock(move || Ok(now))
}

impl Pay {
    async fn new(end: End) -> Self {
        let mut mac = Mac::new().await;
        let wallet = Arc::new(Wallet { end: Mutex::new(end), sent: Default::default(), known: Default::default() });
        mac.state = Arc::new(AppState {
            lightning: wallet.clone(),
            storage: Arc::new(MemStorage::new()),
            sponsor: SponsorPolicy::new(true, PRICE, 0, 1_000_000, 2).unwrap(),
            introduction: introduction(9001),
            ..(*mac.state).clone()
        });
        Self { mac, wallet, preimage: rand::random() }
    }

    fn sent(&self) -> usize {
        self.wallet.sent.load(Ordering::SeqCst)
    }

    fn owner(&self) -> String {
        let state = &self.mac.state;
        konsensus_api::auth::create_token(&state.identity.node_id().to_hex(), &state.jwt_secret, konsensus_api::auth::Scope::all()).unwrap()
    }

    /// A contact of its own, connected, that names the one payment hash.
    async fn contact(&self, session: bool, callable: bool) -> (Arc<AppState>, NodeId) {
        let (state, identity) = (&self.mac.state, NodeIdentity::generate().unwrap().1);
        let (peer, preimage) = (*identity.node_id(), self.preimage);
        if session {
            let theirs = konsensus_crypto::SessionManager::new(Arc::new(identity));
            state.session_manager.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
        }
        if callable {
            state.peer_ln_pubkeys.lock().await.insert(peer, PeerLightningKey::Verified(payee()));
        }
        contact_price_table(state, peer).await;
        let transport = ConnectedStubTransport::answering(vec![peer], state).with_invoice_responder(move |id, amount| {
            let bolt11 = create_test_bolt11_for(amount, preimage, &format!("konsensus:{id}:message={PRICE}"), 55);
            let payment_hash = bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap().payment_hash().to_string();
            Some(InvoiceResponseData { payee_binding: None, recipient: peer, bolt11, payment_hash })
        });
        (Arc::new(AppState { transport: Arc::new(transport), ..(**state).clone() }), peer)
    }

    /// One owner request of a kind that is not the payment.
    async fn setup(&self, state: &Arc<AppState>, path: &str, body: Value) -> Result<Value, Value> {
        let (status, said) = local_owner::send(test_router(state.clone()), &self.owner(), "POST", path, body).await;
        if status.is_success() { Ok(said) } else { Err(said) }
    }

    fn message(to: &str, more: Value) -> Value {
        let mut body = json!({"recipient": to, "kind": 0, "plaintext": "hello", "max_total_msat": 9_000, "max_routing_fee_msat": 0});
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        body
    }

    /// Everything up to the request that pays.
    async fn ready(&self, payer: Payer) -> Ready {
        match self.prepare(payer).await {
            Ok(ready) => ready,
            Err(said) => Ready::Refused(said),
        }
    }

    async fn prepare(&self, payer: Payer) -> Result<Ready, Value> {
        let state = self.mac.state.clone();
        let invoice = || create_test_bolt11_for(PRICE, self.preimage, "by hand", 3_600);
        let id = || uuid::Uuid::new_v4().to_string();
        let compose = || "/api/v1/messages/compose".to_owned();
        let mut rings = None;
        let (state, path, body) = match payer {
            Payer::Direct => (state, "/api/v1/payments/pay".into(), json!({"request_id": id(), "bolt11": invoice()})),
            Payer::Approved => {
                let token = self.mac.token().await;
                let (status, op) = self.mac.ask(&token, json!({"kind": "pay_invoice", "terms": {"invoice": invoice()}})).await;
                if status != StatusCode::OK {
                    return Err(op);
                }
                let signature = local_owner::sign(&self.mac.device, op["approval_message"].as_str().unwrap());
                let path = format!("/api/v1/pair/approval/{}/approve", op["op_id"].as_str().unwrap());
                let body = json!({"approver_key_id": self.mac.key_id, "signature": signature});
                return Ok(Ready::Go(state, token, path, body, None));
            }
            Payer::Message => {
                let (state, peer) = self.contact(true, false).await;
                (state, compose(), Self::message(&peer.to_hex(), json!({"operation_id": id()})))
            }
            Payer::Admission => {
                let (state, peer) = self.contact(false, false).await;
                (state, compose(), Self::message(&peer.to_hex(), json!({"operation_id": id()})))
            }
            Payer::CallSignal => {
                let (state, peer) = self.contact(true, true).await;
                rings = Some(peer);
                let call = uuid::Uuid::new_v4().simple().to_string();
                let offer = json!({"v": 1, "call_id": call, "sdp": "offer", "media": "audio"}).to_string();
                (state, compose(), Self::message(&peer.to_hex(), json!({"operation_id": id(), "kind": 400, "plaintext": offer})))
            }
            Payer::File => {
                let (state, peer) = self.contact(true, false).await;
                let file = json!({"filename": "a.txt", "mime_type": "text/plain", "data_b64": "aGk="});
                let file = self.setup(&state, "/api/v1/files", file).await?;
                (state, format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap()), json!({"recipient": peer.to_hex(), "max_routing_fee_msat": 0}))
            }
            Payer::Room => {
                let (state, peer) = self.contact(true, false).await;
                let room = self.setup(&state, "/api/v1/rooms", json!({"name": "all"})).await?["id"].as_str().unwrap().to_owned();
                self.setup(&state, &format!("/api/v1/rooms/{room}/members"), json!({"node_id": peer.to_hex()})).await?;
                (state, compose(), Self::message(&room, json!({"is_room": true, "kind": 100})))
            }
            Payer::Calendar => {
                let (state, peer) = self.contact(true, false).await;
                (state, "/api/v1/calendar/events".into(), json!({
                    "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64, "tz": "UTC", "attendees": [peer.to_hex()],
                }))
            }
            Payer::Sponsor => {
                let base = test_state_with_lightning(Arc::new(Issuer(self.preimage)));
                let newcomer = Arc::new(AppState {
                    identity: Arc::new(NodeIdentity::generate().unwrap().1),
                    introduction: introduction(9002),
                    front_door: Default::default(),
                    ..(*base).clone()
                });
                let theirs = konsensus_api::auth::create_token(
                    &newcomer.identity.node_id().to_hex(), &newcomer.jwt_secret, konsensus_api::auth::Scope::all()).unwrap();
                let offer = self.setup(&state, "/api/v1/sponsor/offer", json!({})).await?;
                let ask = local_owner::send(test_router(newcomer), &theirs, "POST", "/api/v1/sponsor/request", json!({"link": offer["link"]})).await.1;
                let kit = self.setup(&state, "/api/v1/sponsor/candidate", json!({"request": ask["request"]})).await?;
                (state, "/api/v1/sponsor/approve".into(), json!({
                    "intro_id": kit["intro_id"], "code": kit["code"], "newcomer": kit["newcomer"],
                    "payment_hash": kit["payment_hash"], "gift_msat": kit["gift_msat"], "fee_max_msat": kit["fee_max_msat"],
                }))
            }
        };
        Ok(Ready::Go(state, self.owner(), path, body, rings))
    }
}

/// Every way to pay, then every way again for the same payment hash.
#[tokio::test(start_paused = true)]
async fn what_one_way_has_paid_no_way_pays_again() {
    let mut wrong = Vec::new();
    for &first in PAYERS {
        for &then in PAYERS {
            for end in ENDS {
                let box_ = Pay::new(end).await;
                let one = box_.ready(first).await.go().await;
                if box_.sent() != 1 {
                    wrong.push(format!("{first:?} alone, {end:?}: sent {}: {one}", box_.sent()));
                    continue;
                }
                box_.wallet.known.lock().unwrap().clear();
                *box_.wallet.end.lock().unwrap() = End::Settled;
                let two = box_.ready(then).await.go().await;
                if box_.sent() != 1 {
                    wrong.push(format!("{first:?} ({end:?}), then {then:?}: sent {}: {two}", box_.sent()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), PAYERS.len().pow(2) * ENDS.len(), wrong.join("\n"));
}

/// Both at the same instant: exactly one goes on.
#[tokio::test(start_paused = true)]
async fn two_ways_at_the_same_instant_pay_once() {
    let mut wrong = Vec::new();
    for &one in PAYERS {
        for &other in PAYERS {
            let box_ = Pay::new(End::Settled).await;
            let (a, b) = (box_.ready(one).await, box_.ready(other).await);
            let said = tokio::join!(a.go(), b.go());
            if box_.sent() != 1 {
                wrong.push(format!("{one:?} and {other:?}: sent {}: {said:?}", box_.sent()));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), PAYERS.len().pow(2), wrong.join("\n"));
}
