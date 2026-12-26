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

/// The gift ledger has one lock for the whole process, and each test here has a
/// clock of its own that jumps ahead whenever the test waits. So they take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    /// The wallet's answer is lost, and it knows nothing newer.
    Unknown,
    Failed,
}
const ENDS: [End; 3] = [End::Settled, End::Open, End::Unknown];

/// Pays whatever it is asked to, also twice: only the box stands in the way.
struct Wallet {
    end: Mutex<End>,
    sent: AtomicUsize,
    known: Mutex<HashMap<String, (u64, End)>>,
    /// Refuse what it is paying at this moment, as a real wallet does, and what
    /// it refused.
    guards_itself: std::sync::atomic::AtomicBool,
    paying: Mutex<Vec<String>>,
    refused: AtomicUsize,
    /// Says nothing of any payment.
    mute: std::sync::atomic::AtomicBool,
    /// Takes a payment on and says so, and fails it by the next time it is asked.
    fails_later: std::sync::atomic::AtomicBool,
    /// Done when the box gets ready to hand a payment over.
    just_before: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl Wallet {
    fn details(hash: &str, amount_msat: u64, end: End) -> PaymentDetails {
        PaymentDetails {
            payment_hash: hash.into(),
            preimage: (end == End::Settled).then(|| preimage_of(hash)).flatten(),
            amount_msat,
            status: match end {
                End::Settled => PaymentStatus::Settled,
                End::Failed => PaymentStatus::Failed,
                End::Open | End::Unknown => PaymentStatus::InFlight,
            },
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
        // Exactly as it is given, as the real wallets do.
        let invoice: lightning_invoice::Bolt11Invoice =
            bolt11.parse().map_err(|e| LightningError::InvalidBolt11(format!("{e}")))?;
        let (hash, amount) = (invoice.payment_hash().to_string(), invoice.amount_milli_satoshis().unwrap());
        if self.guards_itself.load(Ordering::SeqCst) {
            if self.paying.lock().unwrap().contains(&hash) {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return Err(LightningError::PaymentNotDispatched("on its way already".into()));
            }
            self.paying.lock().unwrap().push(hash.clone());
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        // Everybody who is let through is here before the first is over.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let end = *self.end.lock().unwrap();
        // Until here it still speaks of the payment before this one.
        let mut known = self.known.lock().unwrap();
        if end != End::Unknown || !known.contains_key(&hash) {
            known.insert(hash.clone(), (amount, end));
        }
        drop(known);
        if self.fails_later.load(Ordering::SeqCst) {
            self.known.lock().unwrap().insert(hash.clone(), (amount, End::Failed));
            return Ok(Self::details(&hash, amount, End::Open));
        }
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
        if self.mute.load(Ordering::SeqCst) {
            return Err(LightningError::Connection("no answer".into()));
        }
        // A wallet takes a moment, and others go on meanwhile.
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        let hash = &hash.to_ascii_lowercase();
        let known = self.known.lock().unwrap().get(hash).copied();
        known.map(|(amount, end)| Self::details(hash, amount, end)).ok_or_else(|| LightningError::PaymentNotFound(hash.into()))
    }
    fn outgoing_payment_updates(&self) -> Option<futures::stream::BoxStream<'static, String>> {
        if let Some(just_before) = &*self.just_before.lock().unwrap() {
            just_before();
        }
        None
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
                let sent = async {
                    tokio::select! {
                        said = local_owner::send(test_router(state), &token, "POST", &path, body) => said,
                        () = answers => unreachable!(),
                    }
                };
                // The clock runs on when everybody waits: a day of that is a
                // payment that waits for itself.
                let day = std::time::Duration::from_secs(86_400);
                let (status, mut said) = tokio::time::timeout(day, sent).await.expect("stuck");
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
    /// The contacts that have named an invoice.
    named: Arc<Mutex<Vec<NodeId>>>,
}

fn introduction(port: u16) -> IntroductionSettings {
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
    IntroductionSettings::fixed(Some("testnet"), Some(&format!("127.0.0.1:{port}"))).with_test_clock(move || Ok(now))
}

impl Pay {
    async fn new(end: End) -> Self {
        let mut mac = Mac::new().await;
        let wallet = Arc::new(Wallet { end: Mutex::new(end), sent: Default::default(), known: Default::default(), guards_itself: Default::default(), paying: Default::default(), refused: Default::default(), mute: Default::default(), fails_later: Default::default(), just_before: Default::default() });
        mac.state = Arc::new(AppState {
            lightning: wallet.clone(),
            storage: Arc::new(MemStorage::new()),
            sponsor: SponsorPolicy::new(true, PRICE, 0, 1_000_000, 2).unwrap(),
            introduction: introduction(9001),
            ..(*mac.state).clone()
        });
        Self { mac, wallet, preimage: rand::random(), named: Default::default() }
    }

    /// The next payment is refused after its invoice is claimed and before the
    /// wallet is asked: the contact's key has changed, or, for a gift, the wallet
    /// does not say whether it knows the invoice.
    fn refuse_early(&self, payer: Payer) {
        let (keys, named) = (self.mac.state.peer_ln_pubkeys.clone(), self.named.clone());
        self.wallet.mute.store(payer == Payer::Sponsor, Ordering::SeqCst);
        *self.wallet.just_before.lock().unwrap() = Some(Box::new(move || {
            for peer in named.lock().unwrap().iter() {
                keys.try_lock().unwrap().insert(*peer, PeerLightningKey::Verified(format!("02{}", "11".repeat(32))));
            }
        }));
    }

    fn refuse_early_no_more(&self) {
        self.wallet.mute.store(false, Ordering::SeqCst);
        *self.wallet.just_before.lock().unwrap() = None;
    }

    /// The invoice's status, as anybody who asks for it by its hash is told.
    async fn shown(&self, hash: &str) -> Value {
        let path = format!("/api/v1/payments/{hash}");
        local_owner::send(test_router(self.mac.state.clone()), &self.owner(), "GET", &path, json!(null)).await.1["status"].clone()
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
        let (peer, preimage, named) = (*identity.node_id(), self.preimage, self.named.clone());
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
            named.lock().unwrap().push(peer);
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
    let _turn = TURN.lock().await;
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

/// Whether this way pays an invoice the wallet knows a failure of: an approval
/// and a gift ask for a new one.
fn tries_again(payer: Payer) -> bool {
    !matches!(payer, Payer::Approved | Payer::Sponsor)
}

/// The first payment failed, and the wallet goes on saying so: about the second,
/// whose answer was lost, nobody knows. So there is no third, also after a start.
#[tokio::test(start_paused = true)]
async fn after_a_failure_an_invoice_is_tried_once_more_and_not_twice() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &first in PAYERS {
        for &then in PAYERS {
            let mut box_ = Pay::new(End::Failed).await;
            box_.ready(first).await.go().await;
            *box_.wallet.end.lock().unwrap() = End::Unknown;
            let two = box_.ready(then).await.go().await;
            if box_.sent() != 1 + usize::from(tries_again(then)) {
                wrong.push(format!("{first:?} failed, then {then:?}: sent {}: {two}", box_.sent()));
                continue;
            }
            if !tries_again(then) {
                box_.ready(Payer::Direct).await.go().await;
            }
            // Nobody is told that it failed, or they would pay once more.
            let hash = box_.wallet.known.lock().unwrap().keys().next().unwrap().clone();
            let path = format!("/api/v1/payments/{}", hash.to_ascii_uppercase());
            let (_, shown) = local_owner::send(test_router(box_.mac.state.clone()), &box_.owner(), "GET", &path, json!(null)).await;
            if shown["status"] != "InFlight" {
                wrong.push(format!("{first:?} failed, {then:?} unknown: shown as {shown}"));
            }
            for started_again in [false, true] {
                if started_again {
                    let state = AppState { message_runtime: Default::default(), ..(*box_.mac.state).clone() };
                    box_.mac.state = Arc::new(state);
                }
                let three = box_.ready(then).await.go().await;
                let four = box_.ready(Payer::Message).await.go().await;
                if box_.sent() != 2 {
                    wrong.push(format!(
                        "{first:?} failed, {then:?} unknown, a third (started again: {started_again}): sent {}: {three} {four}",
                        box_.sent()
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), PAYERS.len().pow(2), wrong.join("\n"));
}

/// Refused before the wallet was asked: that try leaves no trace. What the wallet
/// says of the next one is of that one, so its failure is believed and the invoice
/// can be paid. That an earlier payment failed stays known all the same.
///
/// A direct and an approved payment have no such refusal: the wallet is the first
/// thing they ask, and a budget that is gone lets go of the claim already.
#[tokio::test(start_paused = true)]
async fn a_refusal_before_the_wallet_was_asked_uses_nothing_up() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &first in PAYERS.iter().filter(|payer| !matches!(payer, Payer::Direct | Payer::Approved)) {
        for &then in PAYERS {
            for failed_before in [false, true] {
                // The wallet's failure stops a gift, and it has not been asked to
                // pay: but it knows the invoice, which is no early refusal.
                if failed_before && (first == Payer::Sponsor || !tries_again(then)) {
                    continue;
                }
                let box_ = Pay::new(End::Failed).await;
                if failed_before {
                    box_.ready(Payer::Direct).await.go().await;
                }
                let before = box_.sent();
                let ready = box_.ready(first).await;
                box_.refuse_early(first);
                let one = ready.go().await;
                box_.refuse_early_no_more();
                let said = format!("{first:?} refused early, then {then:?}, failed before: {failed_before}");
                if box_.sent() != before || one["http"] == 200 && !matches!(first, Payer::Room | Payer::Calendar) {
                    wrong.push(format!("{said}: not refused: {one}"));
                    continue;
                }
                // The answer to the next one is lost; the wallet says it failed.
                *box_.wallet.end.lock().unwrap() = End::Unknown;
                let two = box_.ready(then).await.go().await;
                if box_.sent() != before + 1 {
                    wrong.push(format!("{said}: sent {}: {one} {two}", box_.sent()));
                    continue;
                }
                let hash = box_.wallet.known.lock().unwrap().keys().next().unwrap().clone();
                box_.wallet.known.lock().unwrap().insert(hash.clone(), (PRICE, End::Failed));
                let shown = box_.shown(&hash).await;
                *box_.wallet.end.lock().unwrap() = End::Settled;
                let three = box_.ready(Payer::Message).await.go().await;
                let (says, sent) = if failed_before { ("InFlight", before + 1) } else { ("Failed", before + 2) };
                if shown != says || box_.sent() != sent {
                    wrong.push(format!("{said}: shown as {shown}, then sent {}: {three}", box_.sent()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// Two at the same instant after a failure, while the wallet still says "failed".
#[tokio::test(start_paused = true)]
async fn two_ways_at_the_same_instant_after_a_failure_pay_once() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &one in PAYERS {
        for &other in PAYERS {
            let box_ = Pay::new(End::Failed).await;
            box_.ready(Payer::Direct).await.go().await;
            assert_eq!(box_.sent(), 1);
            *box_.wallet.end.lock().unwrap() = End::Settled;
            let (a, b) = (box_.ready(one).await, box_.ready(other).await);
            let said = tokio::join!(a.go(), b.go());
            // A gift that comes first claims the invoice, hears of the failure and
            // lets go: whoever came in that moment was refused, and can ask again.
            let mut fits = vec![1 + usize::from(tries_again(one) || tries_again(other))];
            if one == Payer::Sponsor || other == Payer::Sponsor {
                fits.push(1);
                if box_.sent() == 1 && tries_again(one) != tries_again(other) {
                    box_.ready(if tries_again(one) { one } else { other }).await.go().await;
                    fits = vec![2];
                }
            }
            if !fits.contains(&box_.sent()) {
                wrong.push(format!("{one:?} and {other:?}: sent {}: {said:?}", box_.sent()));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), PAYERS.len().pow(2), wrong.join("\n"));
}

/// After a failure one is on its way when a second comes and does not get through.
/// The first one's claim still stands: nobody else pays, whether the wallet still
/// knows the payment or has lost it.
#[tokio::test(start_paused = true)]
async fn whoever_is_refused_leaves_the_claim_of_the_one_on_its_way() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &one in PAYERS.iter().filter(|payer| tries_again(**payer)) {
        for &other in PAYERS {
            let box_ = Pay::new(End::Failed).await;
            box_.ready(Payer::Direct).await.go().await;
            let hash = box_.wallet.known.lock().unwrap().keys().next().unwrap().clone();
            *box_.wallet.end.lock().unwrap() = End::Open;
            box_.wallet.guards_itself.store(true, Ordering::SeqCst);
            let (a, b) = (box_.ready(one).await, box_.ready(other).await);
            tokio::join!(a.go(), b.go());
            let claim = box_.mac.state.storage.get_channel_open_operation(&format!("invoice:{hash}")).await.unwrap();
            if claim.is_none() || box_.wallet.refused.load(Ordering::SeqCst) != 0 {
                wrong.push(format!("{one:?} on its way, {other:?} beside it: claim {}, asked the wallet too", claim.is_some()));
            }
            // By now the wallet would take it: only the box stands in the way.
            box_.wallet.paying.lock().unwrap().clear();
            for forgotten in [false, true] {
                if forgotten {
                    box_.wallet.known.lock().unwrap().clear();
                }
                for third in [Payer::Direct, Payer::Message, Payer::File] {
                    let said = box_.ready(third).await.go().await;
                    if box_.sent() != 2 {
                        wrong.push(format!("{one:?} on its way, {other:?} refused, then {third:?} (forgotten: {forgotten}): sent {}: {said}", box_.sent()));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// A second try the wallet has answered about: what it says then is of that one.
/// On its way, there is no third; failed too, there is one.
#[tokio::test(start_paused = true)]
async fn a_second_try_the_wallet_answered_is_believed() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &second in PAYERS.iter().filter(|payer| tries_again(**payer)) {
        for (end, sent, shown_as) in [(End::Open, 2, "InFlight"), (End::Failed, 3, "Failed")] {
            for started_again in [false, true] {
                let mut box_ = Pay::new(End::Failed).await;
                box_.ready(Payer::Direct).await.go().await;
                let hash = box_.wallet.known.lock().unwrap().keys().next().unwrap().clone();
                *box_.wallet.end.lock().unwrap() = end;
                box_.ready(second).await.go().await;
                let path = format!("/api/v1/payments/{hash}");
                let (_, shown) = local_owner::send(test_router(box_.mac.state.clone()), &box_.owner(), "GET", &path, json!(null)).await;
                if shown["status"] != shown_as {
                    wrong.push(format!("{second:?} {end:?}: shown as {shown}"));
                }
                if started_again {
                    box_.mac.state = Arc::new(AppState { message_runtime: Default::default(), ..(*box_.mac.state).clone() });
                }
                *box_.wallet.end.lock().unwrap() = End::Settled;
                let said = box_.ready(Payer::File).await.go().await;
                if box_.sent() != sent {
                    wrong.push(format!("{second:?} {end:?}, started again: {started_again}: sent {}: {said}", box_.sent()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// The wallet has a payment of the invoice that no record of the box names, and
/// refuses to make another. When it has lost that one too, the box still knows.
#[tokio::test(start_paused = true)]
async fn a_payment_only_the_wallet_knew_is_not_made_again_when_it_forgets() {
    let _turn = TURN.lock().await;
    let mut wrong = Vec::new();
    for &first in PAYERS {
        for &then in PAYERS {
            let box_ = Pay::new(End::Settled).await;
            let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(box_.preimage));
            // Asked for before the wallet knows it, as a gift and an approval have to be.
            let one = box_.ready(first).await;
            box_.wallet.guards_itself.store(true, Ordering::SeqCst);
            box_.wallet.paying.lock().unwrap().push(hash.clone());
            box_.wallet.known.lock().unwrap().insert(hash, (PRICE, End::Settled));
            let one = one.go().await;
            box_.wallet.paying.lock().unwrap().clear();
            box_.wallet.known.lock().unwrap().clear();
            let two = box_.ready(then).await.go().await;
            if box_.sent() != 0 {
                wrong.push(format!("{first:?}, then {then:?}: sent {}: {one} {two}", box_.sent()));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), PAYERS.len().pow(2), wrong.join("\n"));
}

/// A second try whose answer is lost ends by the blocks for a gift and an admission
/// too: neither holds anything back for good, and the invoice stays used.
#[tokio::test(start_paused = true)]
async fn a_gift_and_an_admission_nobody_can_tell_the_end_of_end_as_unknown() {
    let _turn = TURN.lock().await;
    // A first try, too, if the wallet has no record of it, also one that was sent by a
    // version that did not claim invoices.
    for (first, names_failure, unclaimed) in [(false, true, false), (false, false, false), (true, false, false), (true, false, true)] {
        let sent = if first { 1 } else { 2 };
        // An admission is found out by the sweep, or by the next send to that contact.
        for (payer, swept) in [(Payer::Sponsor, false), (Payer::Admission, true), (Payer::Admission, false), (Payer::Message, true)] {
            let case = format!("{payer:?}, first try: {first}, without a claim: {unclaimed}, the wallet names the first failure: {names_failure}, swept: {swept}");
            let mut box_ = Pay::new(End::Failed).await;
            let blocks = Arc::new(Blocks::default());
            box_.mac.state = Arc::new(AppState { chain: blocks.clone(), ..(*box_.mac.state).clone() });
            if !first {
                box_.ready(Payer::Direct).await.go().await;
            }
            // A gift is not tried while the wallet names a failure.
            let failure = std::mem::take(&mut *box_.wallet.known.lock().unwrap());
            *box_.wallet.end.lock().unwrap() = End::Unknown;
            let Ready::Go(state, token, path, body, _) = box_.ready(payer).await else { panic!("{case}") };
            local_owner::send(test_router(state.clone()), &token, "POST", &path, body.clone()).await;
            assert_eq!(box_.sent(), sent, "{case}");
            *box_.wallet.known.lock().unwrap() = if names_failure { failure } else { Default::default() };
            *box_.wallet.end.lock().unwrap() = End::Settled;
            let state = if unclaimed {
                let hash = create_test_bolt11_for(PRICE, box_.preimage, "", 60).parse::<lightning_invoice::Bolt11Invoice>().unwrap().payment_hash().to_string();
                assert!(state.storage.delete_pending_channel_open_operation(&format!("invoice:{hash}")).await.unwrap(), "{case}");
                let state = Arc::new(AppState { message_runtime: Default::default(), ..(*state).clone() });
                box_.mac.state = state.clone();
                state
            } else {
                state
            };
            let ask = |state: Arc<AppState>| {
                let (token, body) = (token.clone(), body.clone());
                async move {
                    if payer == Payer::Sponsor {
                        let path = format!("/api/v1/sponsor/kits/{}/reconcile", body["intro_id"].as_str().unwrap());
                        let kit = local_owner::send(test_router(state.clone()), &token, "POST", &path, json!({})).await.1;
                        let purse = local_owner::send(test_router(state), &token, "GET", "/api/v1/sponsor", json!(null)).await.1;
                        return json!([kit, purse]);
                    }
                    if swept {
                        konsensus_api::handlers::messages::reconcile_operations(&state).await.unwrap();
                        let op = state.storage.get_outbox_operation(body["operation_id"].as_str().unwrap()).await.unwrap().unwrap();
                        return json!({"error": op.last_error, "state": op.state});
                    }
                    let mut next = body;
                    next["operation_id"] = json!(uuid::Uuid::new_v4().to_string());
                    let said = local_owner::send(test_router(state), &token, "POST", "/api/v1/messages/compose", next).await.1;
                    // The first one is not forgotten: that would buy another admission.
                    assert_ne!(said["reason"], "payment_invoice_used", "{said}");
                    said
                }
            };
            for (passed, over) in [(0, false), (2_015, false), (2_016, true)] {
                blocks.0.store(passed, Ordering::SeqCst);
                // A read of the height is good for a while.
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                let said = ask(state.clone()).await;
                let told = if payer == Payer::Sponsor {
                    assert_eq!(said[0]["state"], "unknown", "{case}, {passed} blocks: {said}");
                    said[0]["reserved_msat"] == 0
                } else {
                    said["error"].as_str().unwrap_or("").contains("counts as spent")
                };
                assert_eq!(told, over, "{case}, {passed} blocks: {said}");
                assert_eq!(box_.sent(), sent, "{case}, {passed} blocks: {said}");
            }
            let used = box_.ready(Payer::Direct).await.go().await;
            assert_eq!(used["reason"], "payment_invoice_used", "{case}: {used}");
            if payer == Payer::Sponsor {
                // Counted for the day, and told if it arrived after all.
                let hash = body["payment_hash"].as_str().unwrap().to_owned();
                box_.wallet.known.lock().unwrap().insert(hash, (PRICE, End::Settled));
                let said = ask(state.clone()).await;
                assert_eq!(said[0]["state"], "funded", "{case}: {said}");
            }
            assert_eq!(box_.sent(), sent, "{case}");
        }
    }
}

/// A real wallet takes an admission on first and fails it later. The first send says so
/// at once and holds nothing back, and the next one pays a new admission.
#[tokio::test(start_paused = true)]
async fn an_admission_that_fails_after_it_was_sent_ends_at_once() {
    let _turn = TURN.lock().await;
    for second_try in [false, true] {
        let box_ = Pay::new(End::Failed).await;
        if second_try {
            box_.ready(Payer::Direct).await.go().await;
        }
        let before = box_.sent();
        box_.wallet.fails_later.store(true, Ordering::SeqCst);
        let Ready::Go(state, token, path, mut body, _) = box_.ready(Payer::Admission).await else { panic!() };
        let begun = tokio::time::Instant::now();
        let said = local_owner::send(test_router(state.clone()), &token, "POST", &path, body.clone()).await.1;
        let error = said["error"].as_str().unwrap();
        assert!(begun.elapsed() < std::time::Duration::from_secs(20), "{:?}: {said}", begun.elapsed());
        assert!(error.contains("failed") && !error.contains("reserved") && !error.contains("in flight"), "{said}");
        assert_eq!(box_.sent(), before + 1);
        body["operation_id"] = json!(uuid::Uuid::new_v4().to_string());
        let said = local_owner::send(test_router(state), &token, "POST", &path, body).await.1;
        assert_eq!(box_.sent(), before + 2, "the next send pays a new one: {said}");
    }
}

/// The box could not read its records when a gift was approved. That says nothing of
/// the gift: once they can be read it is approved again.
#[tokio::test(start_paused = true)]
async fn a_gift_refused_for_an_unreadable_record_can_be_approved_again() {
    let _turn = TURN.lock().await;
    let box_ = Pay::new(End::Settled).await;
    let Ready::Go(state, token, path, body, _) = box_.ready(Payer::Sponsor).await else { panic!() };
    let attempts = state.data_dir.as_ref().unwrap().join("admission-attempts");
    std::fs::create_dir_all(&attempts).unwrap();
    let file = attempts.join("ab".repeat(32));
    std::fs::write(&file, b"half").unwrap();
    let approve = || local_owner::send(test_router(state.clone()), &token, "POST", &path, body.clone());
    let (_, said) = approve().await;
    assert_eq!(said["reason"], "payment_records_unreadable", "{said}");
    assert_eq!(box_.sent(), 0);
    std::fs::remove_file(&file).unwrap();
    let (status, said) = approve().await;
    assert_eq!((status, box_.sent()), (StatusCode::OK, 1), "{said}");
}

/// Many at once after a failure, on the store a box has and on several threads,
/// while the wallet takes a moment to say that it failed: one more payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_at_once_after_a_failure_pay_once_on_the_real_store() {
    let _turn = TURN.lock().await;
    for round in 0..6 {
        let dir = tempfile::tempdir().unwrap();
        let mut box_ = Pay::new(End::Failed).await;
        let db = konsensus_storage::SqliteStorage::open(dir.path().join("box.db").to_str().unwrap()).await.unwrap();
        box_.mac.state = Arc::new(AppState { storage: Arc::new(db), ..(*box_.mac.state).clone() });
        box_.ready(Payer::File).await.go().await;
        assert_eq!(box_.sent(), 1);
        *box_.wallet.end.lock().unwrap() = End::Settled;
        let start = Arc::new(tokio::sync::Barrier::new(6));
        let mut payers = Vec::new();
        for payer in [Payer::Direct, Payer::Message, Payer::File, Payer::Direct, Payer::Message, Payer::File] {
            let (ready, start) = (box_.ready(payer).await, start.clone());
            payers.push(tokio::spawn(async move {
                start.wait().await;
                ready.go().await
            }));
        }
        let mut said = Vec::new();
        for payer in payers {
            said.push(payer.await.unwrap());
        }
        assert_eq!(box_.sent(), 2, "round {round}: {said:?}");
    }
}

/// Pasted text: the wallet is given what was read, so the invoice is paid, once.
#[tokio::test(start_paused = true)]
async fn a_line_break_around_an_invoice_does_not_use_it_up() {
    let _turn = TURN.lock().await;
    for (before, after) in [("", "\n"), (" ", ""), ("\t", " \r\n")] {
        let box_ = Pay::new(End::Settled).await;
        let Ready::Go(state, token, path, mut body, _) = box_.ready(Payer::Direct).await else { unreachable!() };
        let clean = body.clone();
        body["bolt11"] = json!(format!("{before}{}{after}", body["bolt11"].as_str().unwrap()));
        let said = Ready::Go(state.clone(), token.clone(), path.clone(), body, None).go().await;
        assert_eq!((&said["http"], &said["status"]), (&json!(200), &json!("settled")), "{before:?} {after:?}: {said}");
        // The clean one is the same request, and under a new id the same invoice.
        let said = Ready::Go(state, token, path, clean, None).go().await;
        assert_eq!((&said["http"], &said["replayed"]), (&json!(200), &json!(true)), "{said}");
        assert_eq!(box_.ready(Payer::Direct).await.go().await["reason"], "payment_already_made");
        assert_eq!(box_.sent(), 1);
    }
}

/// The same request twice at the same moment, as a client does whose answer got
/// lost: both are told what becomes of the one payment, also when the invoice
/// failed before and the wallet still says so.
#[tokio::test(start_paused = true)]
async fn the_same_request_twice_at_once_is_told_of_one_payment() {
    let _turn = TURN.lock().await;
    for failed_before in [false, true] {
        let box_ = Pay::new(End::Failed).await;
        if failed_before {
            box_.ready(Payer::Direct).await.go().await;
        }
        *box_.wallet.end.lock().unwrap() = End::Settled;
        let Ready::Go(state, token, path, body, _) = box_.ready(Payer::Direct).await else { unreachable!() };
        let again = || Ready::Go(state.clone(), token.clone(), path.clone(), body.clone(), None).go();
        let (a, b, c) = tokio::join!(again(), again(), again());
        assert_eq!(box_.sent(), 1 + usize::from(failed_before));
        for said in [a, b, c, again().await] {
            assert!(said["reason"].is_null() && [json!(200), json!(202)].contains(&said["http"]), "failed before: {failed_before}: {said}");
        }
        assert_eq!(again().await["status"], "settled");
        assert_eq!(box_.sent(), 1 + usize::from(failed_before));
    }
}

/// The box stopped after a second payment had claimed the invoice and before it
/// was handed over: nothing was sent, and the invoice is not lost.
#[tokio::test(start_paused = true)]
async fn a_second_payment_that_was_never_handed_over_blocks_nobody_after_a_start() {
    let _turn = TURN.lock().await;
    for (phase, sent) in [("again", 2), ("again_sent", 1), ("over", 2), ("answered", 2)] {
        let mut box_ = Pay::new(End::Failed).await;
        box_.ready(Payer::Direct).await.go().await;
        let hash = box_.wallet.known.lock().unwrap().keys().next().unwrap().clone();
        let storage = box_.mac.state.storage.clone();
        let claim = storage.get_channel_open_operation(&format!("invoice:{hash}")).await.unwrap().unwrap();
        let holder = json!({"attempt": "stopped", "by": "message", "phase": phase}).to_string();
        assert!(storage.record_channel_open_outcome(&claim, "pending", Some(holder.as_bytes()), None).await.unwrap());
        box_.mac.state = Arc::new(AppState { message_runtime: Default::default(), ..(*box_.mac.state).clone() });
        *box_.wallet.end.lock().unwrap() = End::Settled;
        let said = box_.ready(Payer::Message).await.go().await;
        assert_eq!(box_.sent(), sent, "{phase}: {said}");
    }
}

/// Both at the same instant: exactly one goes on.
#[tokio::test(start_paused = true)]
async fn two_ways_at_the_same_instant_pay_once() {
    let _turn = TURN.lock().await;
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
