//! `pay_invoice`: one invoice, approved once by the owner device of the app on
//! the box's own machine, paid once, inside the box's one total.
#![allow(dead_code)]
mod common;
#[path = "common/local_owner.rs"]
mod local_owner;
use axum::http::StatusCode;
use konsensus_api::pairing::approved_payment::PaymentState;
use konsensus_api::spend_budget::{Charge, Reservation};
use konsensus_api::pairing;
use konsensus_core::traits::chain::{BlockHeader, ChainError, ChainProvider, FeeEstimate, TrustLevel};
use konsensus_core::traits::lightning::{
    Invoice, LightningError, LightningProvider, PaymentDetails, PaymentDirection, PaymentStatus,
};
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_storage::{ChannelOpenOperation, Storage};
use local_owner::*;
use ring::signature::{EcdsaKeyPair, KeyPair};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const START: u64 = 10_000_000;
const PRICE: u64 = 400_000;
/// The block height the box sees at first.
const TIP: u64 = 800_000;
/// Pairing key of a second owner device (test value).
const SECOND: [u8; 32] = [55; 32];

/// A chain source whose height the test sets; 0 is no height.
#[derive(Clone, Default)]
struct Tip {
    height: Arc<AtomicU64>,
    /// How far apart the blocks are, and when block [`TIP`] was made; 0 seconds
    /// is no time for any.
    block_secs: Arc<AtomicU64>,
    tip_made: Arc<AtomicU64>,
    /// What is said of one block instead: height, time, and another hash.
    odd: Arc<Mutex<Option<(u64, u64)>>>,
    /// That is answered once only.
    odd_once: Arc<std::sync::atomic::AtomicBool>,
    /// How long each read takes.
    slow_ms: Arc<AtomicU64>,
    /// Reads that began, and those that came to their end.
    begun: Arc<AtomicU64>,
    ended: Arc<AtomicU64>,
}

impl Tip {
    fn store(&self, height: u64, order: Ordering) {
        self.height.store(height, order);
    }
}

#[async_trait::async_trait]
impl ChainProvider for Tip {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, ChainError> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        let slow = self.slow_ms.load(Ordering::SeqCst);
        if slow > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
        }
        self.ended.fetch_add(1, Ordering::SeqCst);
        Ok(self.height.load(Ordering::SeqCst))
    }
    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        let (secs, tip) = (self.block_secs.load(Ordering::SeqCst), self.height.load(Ordering::SeqCst));
        if secs == 0 || height > tip {
            return Err(ChainError::Connection("not here".into()));
        }
        let odd = self.odd.lock().unwrap().filter(|(odd, _)| *odd == height);
        if let Some((_, timestamp)) = odd {
            if self.odd_once.load(Ordering::SeqCst) {
                *self.odd.lock().unwrap() = None;
            }
            return Ok(BlockHeader { height, hash: "0dd".into(), timestamp, bits: 0 });
        }
        let timestamp = self.tip_made.load(Ordering::SeqCst) + (height - TIP) * secs;
        Ok(BlockHeader { height, hash: format!("{height:064x}"), timestamp, bits: 0 })
    }
    async fn estimate_fee(&self, _: u32) -> Result<FeeEstimate, ChainError> {
        Err(ChainError::Connection("not here".into()))
    }
    async fn is_tx_confirmed(&self, _: &str, _: u32) -> Result<bool, ChainError> {
        Err(ChainError::Connection("not here".into()))
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// Enroll a second owner device, on a pairing of its own, and keep its key.
async fn second_owner(mac: &Mac) -> (String, u64, EcdsaKeyPair, String) {
    mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let other = pair_locally(&mac.svc, "Second", SECOND, pairing::default_pairing_scopes());
    let key = p256();
    let public = hex::encode(key.public_key().as_ref());
    let node = mac.svc.bound_fingerprint();
    let proof = sign(&key, &pairing::device::registration_message(&node, &other, &public));
    let (token, _) = mac.token_for(&other, SECOND).await;
    let body = json!({"public_key": public, "name": "Second", "proof": proof});
    let (status, op) = mac.call(&token, "POST", "/api/v1/pair/device-key", body).await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let signature = sign(&mac.device, op["delegation_message"].as_str().unwrap());
    let path = format!("/api/v1/pair/device-key/{}/delegate", op["op_id"].as_str().unwrap());
    let body = json!({"approver_key_id": mac.key_id, "signature": signature});
    let (status, body) = mac.call(&mac.token().await, "POST", &path, body).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let epoch = mac.svc.device_keys_for(&other)[0].epoch;
    (other, epoch, key, body["key_id"].as_str().unwrap().into())
}

/// What the wallet does with a payment.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Settles,
    /// On its way; the payee holds it.
    Held,
    Fails,
    /// The wallet's answer is lost after it may have sent.
    AnswerLost,
    /// Refused before anything left.
    NotSent,
}

struct Wallet {
    own: SharedMockProvider,
    mode: Mutex<Mode>,
    /// Every dispatch: payment hash and fee ceiling.
    sent: Mutex<Vec<(String, u64)>>,
    known: Mutex<HashMap<String, (u64, PaymentStatus)>>,
    /// What the box had on disk when it asked this wallet to pay.
    seen: Mutex<Option<OnDisk>>,
    /// The box's store and payment ledger, to look at while it pays.
    watch: Mutex<Option<(std::path::PathBuf, Arc<dyn Storage>)>>,
    /// Hold the box between recording an approval and its ledger entry.
    hold: AtomicBool,
    /// The wallet is not ready, or cannot answer about a payment.
    down: AtomicBool,
    mute: AtomicBool,
    /// How long the next answer about a payment takes.
    slow_ms: AtomicU64,
    /// Every payment asked about while each answer takes this long, how many
    /// were asked about at the same time, and at most.
    every_ms: AtomicU64,
    asked: Mutex<Vec<String>>,
    asking: AtomicU64,
    asking_at_most: AtomicU64,
    held: tokio::sync::Notify,
    go_on: tokio::sync::Notify,
}

/// The pairing store and the ledger entry of the approved payment.
#[derive(Clone)]
struct OnDisk {
    store: Vec<u8>,
    row: Option<ChannelOpenOperation>,
}

impl OnDisk {
    async fn read(store: &std::path::Path, ledger: &Arc<dyn Storage>) -> Self {
        let bytes = std::fs::read(store).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        let op = &file["approved_payments"][0]["approval"]["operation"];
        let key = format!("pay_approved:client:{}:{}", op["client_id"].as_str().unwrap(), op["op_id"].as_str().unwrap());
        Self { store: bytes, row: ledger.get_channel_open_operation(&key).await.unwrap() }
    }
}

impl Wallet {
    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn sent(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    /// The payee settles, or lets go of, everything it holds.
    fn finish(&self, status: PaymentStatus) {
        for (_, known) in self.known.lock().unwrap().values_mut() {
            if *known == PaymentStatus::InFlight {
                *known = status;
            }
        }
    }

    fn details(hash: &str, amount_msat: u64, status: PaymentStatus) -> PaymentDetails {
        PaymentDetails {
            payment_hash: hash.into(),
            preimage: (status == PaymentStatus::Settled).then(|| "cc".repeat(32)),
            amount_msat,
            status,
            direction: PaymentDirection::Outgoing,
            timestamp: 1,
            memo: None,
            fee_msat: Some(0),
        }
    }
}

#[async_trait::async_trait]
impl LightningProvider for Wallet {
    async fn create_invoice(&self, amount: u64, memo: &str, expiry: u32) -> Result<Invoice, LightningError> {
        self.own.create_invoice(amount, memo, expiry).await
    }
    async fn get_node_pubkey(&self) -> Option<String> {
        self.own.get_node_pubkey().await
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!("always with a fee ceiling")
    }
    async fn keysend(&self, _: &str, _: u64, _: Option<&str>) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, fee: u64) -> Result<PaymentDetails, LightningError> {
        let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
        let hash = invoice.payment_hash().to_string();
        let amount = invoice.amount_milli_satoshis().unwrap();
        self.sent.lock().unwrap().push((hash.clone(), fee));
        let watch = self.watch.lock().unwrap().clone();
        if let Some((store, ledger)) = watch {
            let seen = OnDisk::read(&store, &ledger).await;
            *self.seen.lock().unwrap() = Some(seen);
        }
        // Long enough for a second request to arrive meanwhile.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mode = *self.mode.lock().unwrap();
        let status = match mode {
            Mode::NotSent => return Err(LightningError::PaymentNotDispatched("no route".into())),
            Mode::Settles => PaymentStatus::Settled,
            Mode::Held | Mode::AnswerLost => PaymentStatus::InFlight,
            Mode::Fails => PaymentStatus::Failed,
        };
        self.known.lock().unwrap().insert(hash.clone(), (amount, status));
        if mode == Mode::AnswerLost {
            return Err(LightningError::Connection("answer lost".into()));
        }
        Ok(Self::details(&hash, amount, status))
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        let slow = self.slow_ms.swap(0, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
        let every = self.every_ms.load(Ordering::SeqCst);
        if every > 0 {
            struct Asking<'a>(&'a AtomicU64);
            impl Drop for Asking<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            self.asked.lock().unwrap().push(hash.into());
            let now = self.asking.fetch_add(1, Ordering::SeqCst) + 1;
            let _asking = Asking(&self.asking);
            self.asking_at_most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(every)).await;
        }
        if self.mute.load(Ordering::SeqCst) {
            return Err(LightningError::Connection("no answer".into()));
        }
        let known = self.known.lock().unwrap().get(hash).copied();
        known
            .map(|(amount, status)| Self::details(hash, amount, status))
            .ok_or_else(|| LightningError::PaymentNotFound(hash.into()))
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(START)
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn money_ready(&self) -> bool {
        // The box asks this again after it recorded the approval, before it
        // writes the ledger entry.
        let recorded = self.watch.lock().unwrap().as_ref().is_some_and(|(store, _)| {
            std::fs::read_to_string(store).unwrap().contains("approved_payments")
        });
        if recorded && self.hold.swap(false, Ordering::SeqCst) {
            self.held.notify_one();
            self.go_on.notified().await;
        }
        !self.down.load(Ordering::SeqCst)
    }
}

fn seconds_now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap()
}

struct Home {
    mac: Mac,
    wallet: Arc<Wallet>,
    payee: SharedMockProvider,
    tip: Tip,
}

impl Home {
    async fn new() -> Self {
        Self::of(Mac::new().await)
    }

    async fn with_window() -> Self {
        Self::of(Mac::new().await.with_window().await)
    }

    fn of(mac: Mac) -> Self {
        let dir = mac.dir.path().to_owned();
        let mock = |name: &str| SharedMockProvider::new(&dir.join(format!("{name}.db")), name, START).unwrap();
        let wallet = Arc::new(Wallet {
            own: mock("own"),
            mode: Mutex::new(Mode::Settles),
            sent: Default::default(),
            known: Default::default(),
            seen: Default::default(),
            watch: Default::default(),
            hold: Default::default(),
            down: Default::default(),
            mute: Default::default(),
            slow_ms: Default::default(),
            every_ms: Default::default(),
            asked: Default::default(),
            asking: Default::default(),
            asking_at_most: Default::default(),
            held: Default::default(),
            go_on: Default::default(),
        });
        let payee = mock("payee");
        let mut this = Self { mac, wallet, payee, tip: Tip::default() };
        this.tip.store(TIP, Ordering::SeqCst);
        // Slow enough that the number of blocks decides.
        this.tip.block_secs.store(700, Ordering::SeqCst);
        this.tip.tip_made.store(seconds_now() - 500 * 86_400, Ordering::SeqCst);
        this.connect(None);
        this
    }

    /// Give the box its wallet, and `storage` if it is not the one it has.
    fn connect(&mut self, storage: Option<Arc<dyn konsensus_storage::Storage>>) {
        let mut state = (*self.mac.state).clone();
        state.lightning = self.wallet.clone();
        state.chain = Arc::new(self.tip.clone());
        // The backend whose fees are believed.
        state.lightning_backend = "ldk".into();
        if let Some(storage) = storage {
            state.storage = storage;
        }
        self.mac.state = Arc::new(state);
    }

    /// Nothing remembered from before, as after a start.
    fn fresh_runtime(&mut self) {
        let mut state = (*self.mac.state).clone();
        state.message_runtime = Default::default();
        self.mac.state = Arc::new(state);
    }

    /// Stop and start the node: same files, same wallet, same database.
    fn restart(&mut self) {
        let storage = self.mac.state.storage.clone();
        self.mac.start(true);
        self.connect(Some(storage));
    }

    async fn still_open(&self, op: &Value, said: &str) {
        assert_eq!(self.read(op).await["status"], "in_flight", "{said}");
    }

    /// The box owner's own key, as at the terminal.
    fn owner(&self) -> String {
        let node = self.mac.state.identity.node_id().to_hex();
        konsensus_api::auth::create_token(&node, &self.mac.state.jwt_secret, konsensus_api::auth::Scope::all()).unwrap()
    }

    async fn owner_pays(&self, invoice: &str, request_id: &str) -> (StatusCode, Value) {
        let body = json!({"bolt11": invoice, "request_id": request_id});
        self.mac.call(&self.owner(), "POST", "/api/v1/payments/pay", body).await
    }

    /// The owner is refused this invoice; what is said to them.
    async fn owner_refused(&self, invoice: &str, request_id: &str, reason: &str) -> String {
        let (status, body) = self.owner_pays(invoice, request_id).await;
        assert_eq!((status, body["reason"].as_str()), (StatusCode::CONFLICT, Some(reason)), "{request_id}: {body}");
        body["error"].as_str().unwrap().to_owned()
    }

    fn store(&self) -> std::path::PathBuf {
        self.mac.svc.dir().join("clients.json")
    }

    /// Start again from what was on disk when the box stopped.
    async fn start_from(&mut self, disk: &OnDisk) {
        std::fs::write(self.store(), &disk.store).unwrap();
        self.mac.start(true);
        self.connect(None);
        if let Some(row) = &disk.row {
            assert!(self.mac.state.storage.insert_channel_open_operation(row).await.unwrap());
        }
    }

    fn watch(&self) {
        *self.wallet.watch.lock().unwrap() = Some((self.store(), self.mac.state.storage.clone()));
    }

    /// Change the pairing store while the node is stopped, as time would.
    fn edit_store(&mut self, edit: impl FnOnce(&mut Value)) {
        let path = self.store();
        let mut store: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        edit(&mut store);
        std::fs::write(&path, store.to_string()).unwrap();
        self.restart();
    }

    /// The one settled payment cost `msat`, `ago` seconds ago.
    fn settled(&mut self, msat: u64, ago: i64) {
        let at = chrono::Utc::now().timestamp() - ago;
        self.edit_store(|store| {
            let payment = &mut store["approved_payments"][0];
            assert_eq!(payment["outcome"]["state"], "settled", "{payment}");
            payment["approved_at"] = json!(at);
            payment["outcome"] = json!({"state":"settled","spent_msat":msat,"at":at});
        });
    }

    async fn invoice(&self, amount_msat: u64) -> String {
        self.payee.create_invoice(amount_msat, "please", 600).await.unwrap().bolt11
    }

    async fn ask(&self, invoice: &str, max_fee_msat: Option<u64>) -> (StatusCode, Value) {
        let mut request = json!({"kind":"pay_invoice","terms":{"invoice":invoice}});
        if let Some(fee) = max_fee_msat {
            request["terms"]["max_fee_msat"] = json!(fee);
        }
        self.mac.ask(&self.mac.token().await, request).await
    }

    /// Ask for a fresh invoice, approve it, and return the operation with the answer.
    async fn pay(&self, amount_msat: u64, max_fee_msat: u64) -> (Value, StatusCode, Value) {
        let (status, op) = self.ask(&self.invoice(amount_msat).await, Some(max_fee_msat)).await;
        assert_eq!(status, StatusCode::OK, "{op}");
        let (status, body) = self.mac.approve(&op).await;
        (op, status, body)
    }

    async fn read(&self, op: &Value) -> Value {
        let path = format!("/api/v1/pair/approval/{}", op["op_id"].as_str().unwrap());
        let (status, body) = self.mac.call(&self.mac.token().await, "GET", &path, json!(null)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["result"].clone()
    }

    async fn refused(&self, amount_msat: u64, max_fee_msat: u64, reason: &str) {
        let (status, body) = self.ask(&self.invoice(amount_msat).await, Some(max_fee_msat)).await;
        assert_eq!((status, body["reason"].as_str()), (StatusCode::CONFLICT, Some(reason)), "{body}");
    }

    /// A message reserves what it may cost, as every send does.
    fn message(&self, msat: u64) -> Result<Reservation, &'static str> {
        let epoch = self.mac.svc.device_keys_for(&self.mac.client)[0].epoch;
        let charge = Charge { recipient: PEER.into(), amount_msat: msat };
        self.mac.svc.reserve_spend(&self.mac.client, epoch, vec![charge]).map_err(|e| e.reason())
    }

    fn outcome(&self, op: &Value) -> PaymentState {
        self.mac.svc.approved_payment(op["op_id"].as_str().unwrap()).unwrap().outcome
    }
}

fn reason(answer: &(StatusCode, Value)) -> (StatusCode, &str) {
    (answer.0, answer.1["reason"].as_str().unwrap_or(""))
}

#[tokio::test]
async fn one_signature_pays_one_invoice_once() {
    let home = Home::with_window().await;
    let window = home.mac.svc.snapshot().grants;
    let invoice = home.invoice(PRICE).await;
    let (status, op) = home.ask(&invoice, None).await;
    assert_eq!(status, StatusCode::OK, "{op}");
    assert_eq!(home.wallet.sent(), 0, "asking pays nothing");
    let parsed: lightning_invoice::Bolt11Invoice = invoice.parse().unwrap();
    let hash = parsed.payment_hash().to_string();
    let payee = home.payee.get_node_pubkey().await.unwrap();
    let expires = parsed.expires_at().unwrap().as_secs();
    assert_eq!(
        op["payment"],
        json!({"payment_hash":hash,"payee":payee,"amount_msat":PRICE,"max_fee_msat":5000,
            "max_total_msat":PRICE + 5000,"invoice_expires_at":expires})
    );
    let message = op["approval_message"].as_str().unwrap();
    for line in [
        "\nkind:pay_invoice\n",
        "\ngrant_op:-\n",
        "\nmax_total_msat:405000\n",
        &format!("\nrecipient:{payee}\n"),
    ] {
        assert!(message.contains(line), "{line:?} in {message}");
    }
    let tail = format!(
        "\npayment_amount_msat:400000\npayment_max_fee_msat:5000\npayment_hash:{hash}\
         \npayment_expires_at:{expires}\nself_approval:true"
    );
    assert!(message.ends_with(&tail), "{message}");

    let (status, paid) = home.mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid["status"], "consumed", "{paid}");
    assert_eq!(paid["result"]["status"], "settled", "{paid}");
    assert_eq!(paid["result"]["payment_hash"], json!(hash));
    assert_eq!(*home.wallet.sent.lock().unwrap(), [(hash.clone(), 5000)], "that hash, under the signed ceiling");

    // Approved again, or asked for again: it is paid already.
    let (status, again) = home.mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["result"]["preimage"], paid["result"]["preimage"]);
    let answer = home.ask(&invoice, None).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_already_made"));
    assert_eq!(home.read(&op).await["status"], "settled");
    assert_eq!(home.wallet.sent(), 1);

    // The messaging window is as it was, and still pays no invoice.
    assert_eq!(home.mac.svc.snapshot().grants, window);
    let body = json!({"bolt11": home.invoice(1_000).await, "request_id": "again"});
    let answer = home.mac.call(&home.mac.token().await, "POST", "/api/v1/payments/pay", body).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "messaging_grant"));
    let audit = home.mac.audit();
    assert!(audit.contains("pair.owner_approved") && audit.contains("pay_approved"));
    assert!(!audit.contains(&invoice), "no invoice in the audit log");
}

#[tokio::test]
async fn two_approvals_at_once_pay_once() {
    let home = Home::new().await;
    let (_, op) = home.ask(&home.invoice(PRICE).await, None).await;
    let answers = tokio::join!(home.mac.approve(&op), home.mac.approve(&op), home.mac.approve(&op));
    for (status, body) in [answers.0, answers.1, answers.2] {
        assert!(status == StatusCode::OK || status == StatusCode::ACCEPTED, "{status} {body}");
    }
    assert_eq!(home.wallet.sent(), 1);
    assert_eq!(home.read(&op).await["status"], "settled");
}

/// Every number is signed, by the enrolled key and no other.
#[tokio::test]
async fn only_the_exact_signed_text_pays() {
    let home = Home::new().await;
    let (_, op) = home.ask(&home.invoice(PRICE).await, None).await;
    let (_, other) = home.ask(&home.invoice(PRICE).await, None).await;
    let token = home.mac.token().await;
    let text = op["approval_message"].as_str().unwrap().to_owned();
    let field = |name: &str| op["payment"][name].as_str().unwrap().to_owned();
    let expires = format!("payment_expires_at:{}", op["payment"]["invoice_expires_at"]);
    let mut forged = vec![
        text.replace("payment_amount_msat:400000", "payment_amount_msat:1000"),
        text.replace("payment_max_fee_msat:5000", "payment_max_fee_msat:1"),
        text.replace("max_total_msat:405000", "max_total_msat:1000"),
        text.replace(&field("payment_hash"), &"ab".repeat(32)),
        text.replace(&field("payee"), &format!("02{}", "ab".repeat(32))),
        text.replace(&expires, "payment_expires_at:9999999999"),
        text.replace("\nself_approval:true", ""),
    ];
    assert!(forged.iter().all(|f| *f != text));
    forged.push(other["approval_message"].as_str().unwrap().into());
    for forged in &forged {
        let signature = sign(&home.mac.device, forged);
        let (status, body) = home.mac.approve_as(&token, &op, &home.mac.key_id, &signature).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, _) = home.mac.approve_as(&token, &op, &home.mac.key_id, &sign(&p256(), &text)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(home.wallet.sent(), 0);
    assert!(home.mac.svc.snapshot().approved_payments.is_empty());
    assert_eq!(home.mac.approve(&op).await.0, StatusCode::OK, "still good for the real signature");
}

#[tokio::test]
async fn what_cannot_be_paid_is_refused_before_anything_is_signed() {
    let mut home = Home::new().await;
    let own = home.wallet.create_invoice(PRICE, "me", 600).await.unwrap().bolt11;
    let expired = home.payee.create_invoice(PRICE, "old", 1).await.unwrap().bolt11;
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    for (invoice, why) in [
        ("lnbcrt-nonsense".to_owned(), "payment_invoice_invalid"),
        ("x".repeat(5_000), "payment_invoice_invalid"),
        (amountless_invoice(), "payment_no_amount"),
        (expired, "payment_invoice_expired"),
        (own, "payment_own_invoice"),
    ] {
        let answer = home.ask(&invoice, None).await;
        assert_eq!(reason(&answer), (StatusCode::BAD_REQUEST, why), "{}", answer.1);
    }
    // More than one payment may cost, and more than ten minutes may.
    home.refused(2_500_001, 0, "payment_limit_per_payment").await;
    home.refused(1_000_001, 0, "payment_limit_10_minutes").await;
    home.refused(995_001, 5_000, "payment_limit_10_minutes").await;
    // The caller never raises the ceiling. The box lowers it only while an
    // ordinary route still fits; then only the ten minutes object here.
    let (_, op) = home.ask(&home.invoice(PRICE).await, Some(1_000_000)).await;
    assert_eq!(op["payment"]["max_fee_msat"], 5_000);
    home.refused(2_495_001, 1_000_000, "payment_limit_per_payment").await;
    home.refused(2_494_000, 1_000_000, "payment_limit_10_minutes").await;

    let mut state = (*home.mac.state).clone();
    state.introduction = konsensus_api::handlers::introduction::IntroductionSettings::fixed(Some("signet"), None);
    home.mac.state = Arc::new(state);
    let answer = home.ask(&home.invoice(PRICE).await, None).await;
    assert_eq!(reason(&answer), (StatusCode::BAD_REQUEST, "payment_wrong_network"));
    assert_eq!(home.wallet.sent(), 0);
}

/// The same checks run again when the signature arrives, on the box's own
/// record, whatever the wallet remembers.
#[tokio::test]
async fn what_changed_since_asking_is_checked_at_the_signature() {
    use konsensus_api::pairing::{approval::ApprovalRequest, approved_payment::PaymentTerms, PairingError};
    let home = Home::new().await;
    // The invoice runs out while the person thinks about it.
    let short = home.payee.create_invoice(PRICE, "quick", 2).await.unwrap().bolt11;
    let (status, op) = home.ask(&short, None).await;
    assert_eq!(status, StatusCode::OK, "{op}");
    tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
    let answer = home.mac.approve(&op).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_expired"), "{}", answer.1);
    assert_eq!(home.wallet.sent(), 0);

    // Asked for twice, paid once, and the wallet has forgotten it.
    let invoice = home.invoice(1_000).await;
    let (_, first) = home.ask(&invoice, Some(0)).await;
    let (_, second) = home.ask(&invoice, Some(0)).await;
    assert_eq!(home.mac.approve(&first).await.0, StatusCode::OK);
    home.wallet.known.lock().unwrap().clear();
    let answer = home.mac.approve(&second).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_already_made"), "{}", answer.1);
    let answer = home.ask(&invoice, Some(0)).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_already_made"), "{}", answer.1);
    assert_eq!(home.wallet.sent(), 1);

    // The limit for one payment holds in the box's own rules too.
    let epoch = home.mac.svc.device_keys_for(&home.mac.client)[0].epoch;
    let terms = PaymentTerms {
        payment_hash: "ab".repeat(32),
        payee: format!("02{}", "ab".repeat(32)),
        amount_msat: 2_500_001,
        max_fee_msat: 0,
        max_total_msat: 2_500_001,
        invoice_expires_at: chrono::Utc::now().timestamp() + 600,
    };
    let request = ApprovalRequest::PayInvoice { invoice, max_fee_msat: Some(0) };
    let refused = home.mac.svc.request_payment_approval(&home.mac.client, epoch, request, terms).unwrap_err();
    assert!(matches!(refused, PairingError::PaymentRefused("payment_limit_per_payment")), "{refused:?}");
}

/// Only the app on the box's own machine, on a start with its owner device.
#[tokio::test]
async fn nobody_else_can_ask() {
    let mut home = Home::new().await;
    let key = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
    let public = hex::encode(key.verifying_key().to_bytes());
    let phone = home.mac.svc.create_ticket_remote_pairing("Phone", &public, &[4; 32]).unwrap();
    let refused = home.mac.svc.may_ask_for_payment(&phone.client_id, phone.epoch).unwrap_err();
    assert!(
        matches!(refused, pairing::PairingError::LocalApprovalRefused("local_app_required")),
        "{refused:?}"
    );
    let invoice = home.invoice(PRICE).await;
    let storage = home.mac.state.storage.clone();
    home.mac.start(false);
    home.connect(Some(storage));
    let (status, body) = home.ask(&invoice, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// A second local pairing can ask, but its request is never one this Mac's key
/// approves, and it cannot use the Mac's own request either.
#[tokio::test]
async fn another_program_on_the_machine_gains_nothing() {
    let home = Home::new().await;
    home.mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let seed = [61; 32];
    let other = pair_locally(&home.mac.svc, "Other", seed, pairing::default_pairing_scopes());
    let (token, _) = home.mac.token_for(&other, seed).await;
    let invoice = home.invoice(PRICE).await;
    let (_, theirs) = home.mac.ask(&token, json!({"kind":"pay_invoice","terms":{"invoice":invoice}})).await;
    let (_, op) = home.ask(&invoice, None).await;
    let signed = sign(&home.mac.device, op["approval_message"].as_str().unwrap());
    let (status, body) = home.mac.approve_as(&token, &op, &home.mac.key_id, &signed).await;
    assert_ne!(status, StatusCode::OK, "a signature is good from its own pairing only: {body}");
    if theirs["op_id"].is_string() {
        assert!(theirs["self_approval"].is_null(), "{theirs}");
        assert_ne!(home.mac.approve(&theirs).await.0, StatusCode::OK);
    }
    assert_eq!(home.wallet.sent(), 0);
}

/// Many payments with an unknown end and a wallet that takes its time for each:
/// a pass over them ends soon, two at once do not ask twice as much, and every
/// payment gets its turn, so that a late settlement is found.
#[tokio::test]
async fn slow_look_ups_take_turns_and_hold_nothing_up() {
    let mut home = Home::new().await;
    let mut ops = Vec::new();
    for n in 0..4 {
        home.wallet.set(Mode::Held);
        let (op, ..) = home.pay(1_000 + n, 0).await;
        ops.push(op);
        let at = chrono::Utc::now().timestamp() - 60;
        home.edit_store(|store| {
            store["approved_payments"][n as usize]["outcome"] = json!({"state":"unknown","at":at});
        });
    }
    let hash = |n: usize| ops[n]["payment"]["payment_hash"].as_str().unwrap().to_owned();
    // The last one settled after all. Each answer takes a second less than the
    // box waits for one.
    home.wallet.known.lock().unwrap().insert(hash(3), (1_003, PaymentStatus::Settled));
    home.wallet.every_ms.store(14_000, Ordering::SeqCst);
    let state = home.mac.state.clone();
    let sweep = || async {
        let begun = tokio::time::Instant::now();
        konsensus_api::handlers::messages::reconcile_operations(&state).await.unwrap();
        begun.elapsed()
    };
    tokio::time::pause();
    let (one, two) = tokio::join!(sweep(), sweep());
    for took in [one, two, sweep().await, sweep().await, sweep().await, sweep().await] {
        assert!(took <= std::time::Duration::from_secs(21), "{took:?}");
    }
    assert_eq!(home.wallet.asking_at_most.load(Ordering::SeqCst), 1, "one question at a time");
    let asked = home.wallet.asked.lock().unwrap().clone();
    for n in 0..4 {
        assert!(asked.contains(&hash(n)), "payment {n} was never looked up");
    }
    let outcome = |n: usize| home.outcome(&ops[n]);
    assert!(matches!(outcome(3), PaymentState::Settled { spent_msat: 1_003, .. }), "{:?}", outcome(3));
    // Whoever asks for a payment does not wait longer either.
    home.wallet.asked.lock().unwrap().clear();
    let begun = tokio::time::Instant::now();
    let invoice = home.invoice(1_000).await;
    home.ask(&invoice, Some(0)).await;
    // The look-ups, and the wallet's word on the new invoice.
    assert!(begun.elapsed() <= std::time::Duration::from_secs(35), "{:?}", begun.elapsed());
}

/// The payee holds the payment. It blocks other payments, and counts for
/// messages with the amount it holds and no more, however long, across a
/// restart. It is never sent again.
#[tokio::test]
async fn a_held_payment_blocks_payments_and_counts_for_messages() {
    let mut home = Home::with_window().await;
    // Asked for before the first one is held.
    let (_, later) = home.ask(&home.invoice(1_000).await, None).await;
    home.wallet.set(Mode::Held);
    let (op, status, body) = home.pay(990_000, 5_000).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["result"]["status"], "in_flight", "{body}");
    home.wallet.set(Mode::Settles);
    // The refusal names the open payment and from when it could be given up.
    let (status, body) = home.ask(&home.invoice(1_000).await, Some(0)).await;
    assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &json!("payment_unresolved")), "{body}");
    assert_eq!(body["open_op_id"], op["op_id"], "{body}");
    // An estimate, ten minutes a block: 1,008 blocks, then eight days.
    for from in [&body["unknown_from"], &home.read(&op).await["unknown_from"]] {
        let left = from.as_i64().unwrap() - chrono::Utc::now().timestamp();
        assert!((15 * 86_400 - 30..=15 * 86_400).contains(&left), "{left}");
    }
    let answer = home.mac.approve(&later).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_unresolved"));

    // 995 sats are held and can leave at any time, so they count for messages
    // too: 5 of the 1,000 are left.
    assert_eq!(home.message(5_001).unwrap_err(), "box_limit_10_minutes");
    home.message(4_000).unwrap();

    home.restart();
    assert_eq!(home.mac.svc.snapshot().version, 10);
    // That it was long ago changes nothing.
    home.edit_store(|store| {
        store["approved_payments"][0]["approved_at"] = json!(1);
        store["box_spend"]["recent"] = json!([]);
    });
    // The ten minutes are over: messages go on. The day keeps the amount.
    home.message(6_000).unwrap();
    home.edit_store(|store| store["box_spend"]["spent"] = json!({(chrono::Utc::now().timestamp() + 60).to_string(): 1_490_000}));
    assert_eq!(home.message(5_001).unwrap_err(), "box_limit_daily", "995 held, 1,490 spent, 10 in two messages");
    home.message(5_000).unwrap();
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.refused(1_000, 0, "payment_unresolved").await;
    assert_eq!(home.mac.approve(&op).await.0, StatusCode::ACCEPTED, "approving again only looks");
    assert_eq!(home.wallet.sent(), 1);

    // It settles, and counts for the ten minutes from then: 990 beside the
    // messages just sent leave nothing of 1,000.
    home.wallet.finish(PaymentStatus::Settled);
    assert_eq!(home.read(&op).await["status"], "settled");
    assert!(matches!(home.outcome(&op), PaymentState::Settled { spent_msat: 990_000, .. }));
    assert_eq!(home.message(1).unwrap_err(), "box_limit_10_minutes");
    home.refused(1_000, 0, "payment_limit_10_minutes").await;
    assert_eq!(home.wallet.sent(), 1);
}

#[tokio::test]
async fn a_lost_answer_stays_unknown_until_the_wallet_says() {
    let home = Home::new().await;
    home.wallet.set(Mode::AnswerLost);
    let (op, status, body) = home.pay(PRICE, 5_000).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["result"]["status"], "in_flight", "{body}");
    assert_eq!(home.outcome(&op), PaymentState::Unresolved);
    home.refused(1_000, 0, "payment_unresolved").await;
    home.wallet.finish(PaymentStatus::Failed);
    home.wallet.set(Mode::Settles);
    // Asking for the next payment looks the last one up first.
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(home.outcome(&op), PaymentState::Failed);
    assert_eq!(home.read(&op).await["status"], "failed");
}

/// Proven failures cost nothing, use the approval up, and pause nothing.
#[tokio::test]
async fn a_failed_payment_needs_a_new_signature() {
    let home = Home::with_window().await;
    let window = home.mac.svc.snapshot().grants;
    for mode in [Mode::Fails, Mode::NotSent] {
        for _ in 0..3 {
            home.wallet.set(mode);
            let before = home.wallet.sent();
            let (op, status, body) = home.pay(PRICE, 5_000).await;
            assert_eq!(reason(&(status, body)), (StatusCode::CONFLICT, "approval_used"));
            assert_eq!(home.outcome(&op), PaymentState::Failed);
            assert_eq!(home.read(&op).await["status"], "failed");
            home.wallet.set(Mode::Settles);
            let answer = home.mac.approve(&op).await;
            assert_eq!(reason(&answer), (StatusCode::CONFLICT, "approval_used"));
            assert_eq!(home.wallet.sent(), before + 1);
        }
    }
    assert_eq!(home.mac.svc.snapshot().grants, window, "no breaker of the messaging window moved");
    home.message(6_000).unwrap();
    // The wallet takes an invoice once: tried and failed, it needs a new one,
    // and that is said before anybody signs again.
    let invoice = home.invoice(PRICE).await;
    home.wallet.set(Mode::Fails);
    let (_, op) = home.ask(&invoice, None).await;
    assert_eq!(home.mac.approve(&op).await.0, StatusCode::CONFLICT);
    home.wallet.set(Mode::Settles);
    let answer = home.ask(&invoice, None).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
    // One the wallet never took on is paid after a new signature.
    let invoice = home.invoice(PRICE).await;
    home.wallet.set(Mode::NotSent);
    let (_, op) = home.ask(&invoice, None).await;
    assert_eq!(home.mac.approve(&op).await.0, StatusCode::CONFLICT);
    home.wallet.set(Mode::Settles);
    let (status, op) = home.ask(&invoice, None).await;
    assert_eq!(status, StatusCode::OK, "{op}");
    assert_eq!(home.mac.approve(&op).await.0, StatusCode::OK);
}

/// Between the record of the approval and the ledger entry nothing was sent
/// yet, but it is about to be: a reader is told so, and never "failed".
#[tokio::test]
async fn a_payment_about_to_be_sent_never_reads_as_failed() {
    let home = Home::new().await;
    home.watch();
    let (_, op) = home.ask(&home.invoice(PRICE).await, None).await;
    home.wallet.hold.store(true, Ordering::SeqCst);
    let look = async {
        home.wallet.held.notified().await;
        let disk = OnDisk::read(&home.store(), &home.mac.state.storage).await;
        assert!(disk.row.is_none());
        assert_eq!(home.read(&op).await["status"], "in_flight");
        assert_eq!(home.outcome(&op), PaymentState::Unresolved);
        let (status, again) = home.mac.approve(&op).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{again}");
        assert_eq!(home.wallet.sent(), 0);
        home.wallet.go_on.notify_one();
    };
    let ((status, body), ()) = tokio::join!(home.mac.approve(&op), look);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(home.wallet.sent(), 1);
}

fn on_record(store: &[u8]) -> Value {
    serde_json::from_slice::<Value>(store).unwrap()["approved_payments"][0].clone()
}

/// Stop the box after each step of a payment, start it from exactly what was
/// on disk then, and ask what became of the payment. It never says failed or
/// expired about one the wallet paid, and never pays again.
#[tokio::test]
async fn a_stop_at_any_step_neither_loses_nor_repeats_a_payment() {
    use PaymentStatus::{InFlight, Settled};
    // (step, ledger entry, started, outcome on record, what the wallet knows, answer)
    let steps = [
        ("approval recorded", 0, false, false, None, "failed"),
        ("ledger entry written", 1, false, false, None, "failed"),
        ("marked as started", 1, true, false, None, "in_flight"),
        ("wallet asked", 1, true, false, Some(InFlight), "in_flight"),
        ("wallet paid, answer not seen", 1, true, false, Some(Settled), "settled"),
        ("result in the ledger", 2, true, false, Some(Settled), "settled"),
        ("wallet forgot it since", 2, true, false, None, "settled"),
        ("outcome on the record", 2, true, true, Some(Settled), "settled"),
        // A ledger that lost its entry. The wallet may have sent and stopped
        // before it wrote that down, so its silence proves nothing.
        ("entry lost, wallet silent", 0, true, false, None, "in_flight"),
        ("entry lost, on its way", 0, true, false, Some(InFlight), "in_flight"),
        ("entry lost, paid", 0, true, false, Some(Settled), "settled"),
        // A mark that is wrong is overruled by a wallet that knows.
        ("not marked, on its way", 1, false, false, Some(InFlight), "in_flight"),
        ("not marked, no entry, on its way", 0, false, false, Some(InFlight), "in_flight"),
        ("not marked, paid", 0, false, false, Some(Settled), "settled"),
    ];
    for (step, entry, started, recorded, wallet, expected) in steps {
        let mut home = Home::new().await;
        home.watch();
        let ledger = home.mac.state.storage.clone();
        let (op, status, body) = home.pay(PRICE, 5_000).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let asking = home.wallet.seen.lock().unwrap().clone().unwrap();
        assert!(asking.row.is_some(), "the ledger entry is there before the wallet is asked");
        assert!(String::from_utf8_lossy(&asking.store).contains(r#""unresolved""#));
        assert!(on_record(&asking.store)["started"] == true, "and so is the mark");
        let done = OnDisk::read(&home.store(), &ledger).await;
        let state = |disk: &OnDisk| disk.row.as_ref().map(|row| row.state.clone());
        assert_ne!(state(&done), state(&asking), "the result is written down");
        *home.wallet.watch.lock().unwrap() = None;

        let mut store: Value = serde_json::from_slice(if recorded { &done.store } else { &asking.store }).unwrap();
        store["approved_payments"][0]["started"] = json!(started);
        let disk = OnDisk {
            store: store.to_string().into_bytes(),
            row: match entry {
                0 => None,
                1 => asking.row,
                _ => done.row,
            },
        };
        let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
        {
            let mut known = home.wallet.known.lock().unwrap();
            known.clear();
            if let Some(status) = wallet {
                known.insert(hash, (PRICE, status));
            }
        }
        home.start_from(&disk).await;
        assert_eq!(home.read(&op).await["status"], expected, "{step}");
        // Approved again with the very same signature: a look, not a payment.
        let (status, body) = home.mac.approve(&op).await;
        let answer = match expected {
            "failed" => StatusCode::CONFLICT,
            "in_flight" => StatusCode::ACCEPTED,
            _ => StatusCode::OK,
        };
        assert_eq!(status, answer, "{step}: {body}");
        if wallet == Some(InFlight) {
            // It arrives after all, and the box finds out.
            home.wallet.finish(Settled);
            assert_eq!(home.read(&op).await["status"], "settled", "{step}");
        }
        assert_eq!(home.wallet.sent(), 1, "{step}: only the first run ever sent");
        if expected == "settled" {
            home.refused(999_000, 0, "payment_limit_10_minutes").await;
        }
    }
}

/// The box stopped around the moment it handed a payment to the wallet, and
/// the wallet has no record of it. It waits until so many blocks have passed
/// that nothing could be left of the payment, whatever the clock says, then
/// says that it does not know; it never claims that it failed.
#[tokio::test]
async fn a_payment_nobody_knows_stops_blocking_only_when_it_cannot_matter() {
    const HELD_AT_MOST: u64 = 2_016;
    const DAY: i64 = 86_400;
    let mut home = Home::new().await;
    home.watch();
    let (op, ..) = home.pay(PRICE, 5_000).await;
    let asking = home.wallet.seen.lock().unwrap().clone().unwrap();
    *home.wallet.watch.lock().unwrap() = None;
    assert_eq!(on_record(&asking.store)["sent_height"], json!(TIP), "saved before the wallet is asked");
    let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
    // The invoice expired so long ago by the clock; the wallet knows nothing.
    let stopped = |home: &Home, expired_ago: i64| {
        home.wallet.known.lock().unwrap().clear();
        let mut store: Value = serde_json::from_slice(&asking.store).unwrap();
        let expired = chrono::Utc::now().timestamp() - expired_ago;
        store["approved_payments"][0]["approval"]["operation"]["payment"]["invoice_expires_at"] = json!(expired);
        OnDisk { store: store.to_string().into_bytes(), row: asking.row.clone() }
    };

    // The clock jumped a year ahead, but too few blocks have passed.
    let disk = stopped(&home, 365 * DAY);
    home.start_from(&disk).await;
    for blocks in [0, 1, HELD_AT_MOST - 1] {
        home.tip.store(TIP + blocks, Ordering::SeqCst);
        assert_eq!(home.read(&op).await["status"], "in_flight", "{blocks} blocks");
    }
    home.refused(1_000, 0, "payment_unresolved").await;
    // No height to go by: it waits.
    home.tip.store(0, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "in_flight");

    // Enough blocks, but the wallet cannot say, is not ready, or knows it.
    home.tip.store(TIP + HELD_AT_MOST, Ordering::SeqCst);
    let disk = stopped(&home, 365 * DAY);
    home.start_from(&disk).await;
    home.wallet.mute.store(true, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.wallet.mute.store(false, Ordering::SeqCst);
    home.wallet.down.store(true, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.wallet.down.store(false, Ordering::SeqCst);
    home.wallet.known.lock().unwrap().insert(hash.clone(), (PRICE, PaymentStatus::InFlight));
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.restart();
    assert_eq!(home.read(&op).await["status"], "in_flight");
    assert_eq!(home.outcome(&op), PaymentState::Unresolved);

    // All of it, and the clock set back a month: it ends, as unknown, and the
    // next payment works.
    let disk = stopped(&home, -30 * DAY);
    home.start_from(&disk).await;
    assert_eq!(home.read(&op).await["status"], "unknown");
    home.restart();
    let (status, body) = home.mac.approve(&op).await;
    assert_eq!((status, &body["result"]["status"]), (StatusCode::OK, &json!("unknown")), "{body}");
    assert_eq!(home.wallet.sent(), 1, "and it is not sent again");
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The wallet learns of it after all.
    home.wallet.known.lock().unwrap().insert(hash, (PRICE, PaymentStatus::Settled));
    assert_eq!(home.read(&op).await["status"], "settled");
    assert!(matches!(home.outcome(&op), PaymentState::Settled { .. }));
}

/// Blocks can come fast. A payment that settled in the last block of its route
/// counts for a week after that, so it waits for that week too, however many
/// blocks have passed; and without the times of the blocks it waits.
#[tokio::test]
async fn a_payment_nobody_knows_waits_a_full_week_after_it_could_settle() {
    const ROUTE: u64 = 1_008;
    const EIGHT_DAYS: u64 = 8 * 86_400;
    let mut home = Home::new().await;
    // Five minutes a block: 2,016 of them are one week in all.
    home.tip.block_secs.store(300, Ordering::SeqCst);
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 5_000).await;
    home.wallet.known.lock().unwrap().clear();
    home.wallet.set(Mode::Settles);
    let last = TIP + ROUTE + EIGHT_DAYS / 300;
    let tip_made = seconds_now() - (last - TIP) * 300;
    home.tip.tip_made.store(tip_made, Ordering::SeqCst);
    for height in [TIP + 2 * ROUTE, last - 1] {
        home.tip.store(height, Ordering::SeqCst);
        // Years by the clock change nothing.
        home.edit_store(|store| store["approved_payments"][0]["approved_at"] = json!(1));
        let result = home.read(&op).await;
        assert_eq!(result["status"], "in_flight", "{} blocks: {result}", height - TIP);
        home.refused(1_000, 0, "payment_unresolved").await;
        // It is told until when: eight days after block 1,008.
        let until = tip_made + ROUTE * 300 + EIGHT_DAYS;
        let said = result["unknown_from"].as_u64().unwrap();
        assert!((until..=until.max(seconds_now())).contains(&said), "{result}");
    }
    home.tip.store(last, Ordering::SeqCst);
    home.tip.block_secs.store(0, Ordering::SeqCst);
    home.restart();
    let result = home.read(&op).await;
    assert_eq!((&result["status"], &result["unknown_from"]), (&json!("in_flight"), &json!(null)), "{result}");
    home.tip.block_secs.store(300, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A record from before the height was kept counts from the first height the
/// box sees, never from an earlier one it does not know.
#[tokio::test]
async fn a_record_without_a_height_counts_from_now() {
    let mut home = Home::new().await;
    home.watch();
    let (op, ..) = home.pay(PRICE, 5_000).await;
    let asking = home.wallet.seen.lock().unwrap().clone().unwrap();
    *home.wallet.watch.lock().unwrap() = None;
    home.wallet.known.lock().unwrap().clear();
    let mut store: Value = serde_json::from_slice(&asking.store).unwrap();
    store["approved_payments"][0].as_object_mut().unwrap().remove("sent_height");
    let start = TIP + 50_000;
    home.tip.store(start, Ordering::SeqCst);
    home.start_from(&OnDisk { store: store.to_string().into_bytes(), row: asking.row }).await;
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.tip.store(start + 2_015, Ordering::SeqCst);
    home.restart();
    assert_eq!(home.read(&op).await["status"], "in_flight");
    home.tip.store(start + 2_016, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
}

/// A chain source that answers slowly does not hold up what the app is told of
/// an open payment, and an app that stops waiting does not cancel the read: a
/// cancelled one can close the source for the wallet too.
#[tokio::test]
async fn a_slow_height_holds_up_no_answer_and_is_not_cancelled() {
    const SLOW: std::time::Duration = std::time::Duration::from_secs(8);
    let home = Home::new().await;
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 5_000).await;
    home.tip.slow_ms.store(8_000, Ordering::SeqCst);
    let begun = home.tip.begun.load(Ordering::SeqCst);
    let gone = tokio::time::timeout(std::time::Duration::from_millis(500), home.read(&op)).await;
    assert!(gone.is_err(), "the app went away while the height was read");
    assert_eq!(home.tip.begun.load(Ordering::SeqCst), begun + 1);

    let asked = tokio::time::Instant::now();
    let result = home.read(&op).await;
    assert!(asked.elapsed() < SLOW / 2, "answered after {:?}", asked.elapsed());
    assert_eq!((&result["status"], &result["unknown_from"]), (&json!("in_flight"), &json!(null)), "{result}");
    tokio::time::sleep(SLOW).await;
    assert_eq!(home.tip.begun.load(Ordering::SeqCst), begun + 1, "one read for both");
    assert_eq!(home.tip.ended.load(Ordering::SeqCst), begun + 1, "it came to its end");
}

/// A payment that ended as unknown and settled after all counts for the limits
/// as soon as the wallet knows, without anybody asking about it.
#[tokio::test]
async fn a_late_settlement_of_an_unknown_payment_counts() {
    let mut home = Home::new().await;
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 5_000).await;
    home.wallet.set(Mode::Settles);
    let now = chrono::Utc::now().timestamp();
    home.edit_store(|store| {
        store["approved_payments"][0]["outcome"] = json!({"state":"unknown","at":now - 60});
    });
    // On its way: still unknown, and room for the whole ten minutes.
    let (status, body) = home.ask(&home.invoice(999_000).await, Some(0)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(home.outcome(&op), PaymentState::Unknown { at: now - 60 });
    home.wallet.finish(PaymentStatus::Settled);
    // Another payment is asked for; nobody reads the old one.
    home.refused(600_001, 0, "payment_limit_10_minutes").await;
    assert!(matches!(home.outcome(&op), PaymentState::Settled { spent_msat: PRICE, .. }));
    let (status, body) = home.ask(&home.invoice(600_000).await, Some(0)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The eight days hang on one block. A time that cannot be true ends nothing, and
/// neither does a block that was replaced after it was read.
#[tokio::test]
async fn an_odd_or_replaced_block_does_not_end_the_wait() {
    const ROUTE: u64 = 1_008;
    let mut home = Home::new().await;
    home.tip.block_secs.store(300, Ordering::SeqCst);
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 5_000).await;
    home.wallet.known.lock().unwrap().clear();
    let made = seconds_now() - 30 * 86_400;
    home.tip.tip_made.store(made, Ordering::SeqCst);
    // Three and a half days after block 1,008.
    let height = TIP + 2 * ROUTE;
    home.tip.store(height, Ordering::SeqCst);
    *home.tip.odd.lock().unwrap() = Some((TIP + ROUTE, 0));
    home.still_open(&op, "no time").await;
    *home.tip.odd.lock().unwrap() = Some((TIP + ROUTE, 1_000));
    home.still_open(&op, "before the first block").await;
    // The newest one, from the future.
    *home.tip.odd.lock().unwrap() = Some((height, seconds_now() + 90 * 86_400));
    home.still_open(&op, "a block to come").await;
    // Block 1,008 was read when it was new, and another one stands there since.
    home.restart();
    *home.tip.odd.lock().unwrap() = Some((TIP + ROUTE, made - 20 * 86_400));
    home.tip.store(TIP + ROUTE, Ordering::SeqCst);
    home.still_open(&op, "read once").await;
    *home.tip.odd.lock().unwrap() = None;
    home.tip.store(height + 1, Ordering::SeqCst);
    home.still_open(&op, "replaced").await;
    home.still_open(&op, "and read again").await;
    // Eight days after the block that stands there.
    home.tip.store(TIP + ROUTE + 8 * 86_400 / 300, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
}

/// The newest block counts only once it was read a second time, like block 1,008: one odd
/// answer ends nothing.
#[tokio::test]
async fn a_newest_block_that_was_replaced_does_not_end_the_wait() {
    const ROUTE: u64 = 1_008;
    let home = Home::new().await;
    home.tip.block_secs.store(300, Ordering::SeqCst);
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 5_000).await;
    home.wallet.known.lock().unwrap().clear();
    let made = seconds_now() - 30 * 86_400;
    home.tip.tip_made.store(made, Ordering::SeqCst);
    let height = TIP + 2 * ROUTE;
    home.tip.store(height, Ordering::SeqCst);
    // Read once with a time that lets the eight days be over.
    *home.tip.odd.lock().unwrap() = Some((height, seconds_now()));
    home.tip.odd_once.store(true, Ordering::SeqCst);
    home.still_open(&op, "read once").await;
    home.still_open(&op, "and as it is").await;
}

/// One invoice, one payment, by whatever route: what ended as unknown after an
/// approval is not paid through `/payments/pay` either, also not by the owner's
/// own key, and also when the record of the approval is gone. Told why.
#[tokio::test]
async fn an_approved_invoice_with_an_unknown_end_is_paid_by_no_other_route() {
    let mut home = Home::new().await;
    home.wallet.set(Mode::Held);
    let invoice = home.invoice(PRICE).await;
    let (_, op) = home.ask(&invoice, None).await;
    home.mac.approve(&op).await;
    home.wallet.set(Mode::Settles);
    home.owner_refused(&invoice, "on-its-way", "payment_unresolved").await;
    home.wallet.known.lock().unwrap().clear();
    home.owner_refused(&invoice, "forgotten", "payment_invoice_used").await;
    home.tip.store(TIP + 2_016, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
    let text = home.owner_refused(&invoice, "unknown", "payment_invoice_used").await;
    assert!(text.contains("Ask the recipient") && text.contains("a new invoice"), "{text}");
    // Either record is enough: a box whose payment ledger is new.
    let ledger = home.mac.state.storage.clone();
    home.connect(Some(Arc::new(common::MemStorage::new())));
    home.fresh_runtime();
    home.owner_refused(&invoice, "no-ledger", "payment_invoice_used").await;
    home.connect(Some(ledger));
    home.fresh_runtime();
    // The clock jumped a month and the approval is off the store: the ledger of
    // what was sent is never pruned.
    home.edit_store(|store| store["approved_payments"] = json!([]));
    home.owner_refused(&invoice, "no-approval", "payment_invoice_used").await;
    let answer = home.ask(&invoice, None).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
    assert_eq!(home.wallet.sent(), 1);
    // Another invoice is paid, once: and then this one is told to be paid.
    let (status, body) = home.owner_pays(&home.invoice(1_000).await, "other").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(home.wallet.sent(), 2);
}

/// Nobody can tell how it ended when the wallet names an earlier payment of the
/// invoice and the answer about this one is lost. Then it ends as unknown by the
/// blocks, and does not hold back every later approval for good.
#[tokio::test]
async fn an_approved_payment_nobody_can_tell_the_end_of_ends_as_unknown() {
    let home = Home::new().await;
    home.wallet.set(Mode::Held);
    let (op, ..) = home.pay(PRICE, 0).await;
    let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
    let storage = home.mac.state.storage.clone();
    let claim = storage.get_channel_open_operation(&format!("invoice:{hash}")).await.unwrap().unwrap();
    let by = String::from_utf8(claim.request.clone()).unwrap();
    let holder = json!({"attempt": "stopped", "by": by, "phase": "again_sent"}).to_string();
    assert!(storage.record_channel_open_outcome(&claim, "pending", Some(holder.as_bytes()), None).await.unwrap());
    home.wallet.known.lock().unwrap().insert(hash, (PRICE, PaymentStatus::Failed));
    home.wallet.set(Mode::Settles);
    home.still_open(&op, "not said to have failed").await;
    home.tip.store(TIP + 2_016, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The box's own note of an invoice is damaged. The wallet is asked all the same: a
/// payment that settled is told as settled, and one that is said to have failed, which
/// may be an earlier one, ends as unknown by the blocks instead of holding back every
/// approval for good. No other invoice waits for it.
#[tokio::test]
async fn a_damaged_note_of_an_invoice_holds_back_that_invoice_only() {
    for (end, told) in [(PaymentStatus::Settled, "settled"), (PaymentStatus::Failed, "unknown")] {
        let mut home = Home::new().await;
        home.wallet.set(Mode::Held);
        let (op, ..) = home.pay(PRICE, 0).await;
        let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
        let storage = home.mac.state.storage.clone();
        let claim = storage.get_channel_open_operation(&format!("invoice:{hash}")).await.unwrap().unwrap();
        assert!(storage.record_channel_open_outcome(&claim, "pending", Some(b"half"), None).await.unwrap());
        home.restart();
        home.still_open(&op, "on its way").await;
        home.wallet.finish(end);
        home.wallet.set(Mode::Settles);
        if told == "unknown" {
            home.still_open(&op, "not said to have failed").await;
            home.tip.store(TIP + 2_016, Ordering::SeqCst);
        }
        assert_eq!(home.read(&op).await["status"], told);
        let (_, status, body) = home.pay(1_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{told}: another invoice: {body}");
        assert_eq!(home.wallet.sent(), 2);
    }
}

/// The same for `/payments/pay`: a second try of a failed invoice whose answer is
/// lost ends as unknown by the blocks, for whoever repeats the request or asks by
/// the hash. The invoice stays used, and a late settlement is still told.
#[tokio::test]
async fn a_second_try_nobody_can_tell_the_end_of_ends_as_unknown() {
    // Whether the wallet still names the earlier failure or has lost both, and
    // whether the box wrote down at what height it asked.
    for (names_failure, height_kept) in [(true, true), (true, false), (false, true)] {
        let mut home = Home::new().await;
        let invoice = home.invoice(PRICE).await;
        home.wallet.set(Mode::Fails);
        home.owner_pays(&invoice, "first").await;
        home.wallet.set(Mode::AnswerLost);
        home.owner_pays(&invoice, "second").await;
        home.wallet.set(Mode::Settles);
        assert_eq!(home.wallet.sent(), 2);
        let hash = home.wallet.known.lock().unwrap().keys().next().unwrap().clone();
        let wallet_says = |status| home.wallet.known.lock().unwrap().insert(hash.clone(), (PRICE, status));
        wallet_says(PaymentStatus::Failed);
        if !names_failure {
            home.wallet.known.lock().unwrap().clear();
        }
        let path = format!("/api/v1/payments/{hash}");
        let shown = |state: &Arc<konsensus_api::state::AppState>, owner: String| {
            let (router, path) = (common::test_router(state.clone()), path.clone());
            async move { local_owner::send(router, &owner, "GET", &path, json!(null)).await.1["status"].clone() }
        };
        if !height_kept {
            let storage = home.mac.state.storage.clone();
            let claim = storage.get_channel_open_operation(&format!("invoice:{hash}")).await.unwrap().unwrap();
            let mut holder: Value = serde_json::from_slice(claim.result.as_deref().unwrap()).unwrap();
            assert_eq!(holder["height"], json!(TIP), "{holder}");
            holder.as_object_mut().unwrap().remove("height");
            assert!(storage.record_channel_open_outcome(&claim, "pending", Some(holder.to_string().as_bytes()), None).await.unwrap());
        }
        for blocks in [0, 1, 2_015] {
            home.tip.store(TIP + blocks, Ordering::SeqCst);
            let (status, body) = home.owner_pays(&invoice, "second").await;
            assert_eq!((status, &body["status"]), (StatusCode::ACCEPTED, &json!("in_flight")), "{blocks} blocks: {body}");
            assert_eq!(shown(&home.mac.state, home.owner()).await, json!("InFlight"), "{blocks} blocks");
        }
        // Enough blocks, but the wallet cannot answer.
        home.tip.store(TIP + 2_016, Ordering::SeqCst);
        home.wallet.mute.store(true, Ordering::SeqCst);
        assert_eq!(home.owner_pays(&invoice, "second").await.1["status"], "in_flight");
        home.wallet.mute.store(false, Ordering::SeqCst);
        home.wallet.down.store(true, Ordering::SeqCst);
        assert_eq!(home.owner_pays(&invoice, "second").await.1["status"], "in_flight");
        home.wallet.down.store(false, Ordering::SeqCst);
        assert_eq!(shown(&home.mac.state, home.owner()).await, json!("Unknown"));
        // Written down: from then on no height is needed.
        let (status, body) = home.owner_pays(&invoice, "second").await;
        assert_eq!((status, &body["status"]), (StatusCode::ACCEPTED, &json!("unknown")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("Ask the recipient"), "{body}");
        home.restart();
        home.tip.store(0, Ordering::SeqCst);
        assert_eq!(home.owner_pays(&invoice, "second").await.1["status"], "unknown");
        assert_eq!(shown(&home.mac.state, home.owner()).await, json!("Unknown"), "whoever asks by the hash too");
        home.owner_refused(&invoice, "third", "payment_invoice_used").await;
        assert_eq!(home.wallet.sent(), 2);
        // The first one failed, and still says so.
        assert_eq!(home.owner_pays(&invoice, "first").await.0, StatusCode::BAD_GATEWAY);
        home.wallet.known.lock().unwrap().insert(hash.clone(), (PRICE, PaymentStatus::Settled));
        let (status, body) = home.owner_pays(&invoice, "second").await;
        assert_eq!((status, &body["status"]), (StatusCode::OK, &json!("settled")), "{body}");
    }
}

/// The other way round: paid through `/payments/pay` without an answer, then
/// asked for on the owner device. The same request still answers from its record,
/// and a proven failure may be tried again.
#[tokio::test]
async fn an_invoice_paid_without_an_answer_is_not_approved() {
    let mut home = Home::new().await;
    let invoice = home.invoice(PRICE).await;
    // Asked for on the device before.
    let (_, early) = home.ask(&invoice, None).await;
    home.wallet.set(Mode::AnswerLost);
    home.owner_pays(&invoice, "first").await;
    let hash = early["payment"]["payment_hash"].as_str().unwrap().to_owned();
    home.wallet.known.lock().unwrap().clear();
    home.wallet.set(Mode::Settles);
    for restarted in [false, true] {
        if restarted {
            home.restart();
        } else {
            let answer = home.mac.approve(&early).await;
            assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
        }
        let answer = home.ask(&invoice, None).await;
        assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
        let (status, body) = home.owner_pays(&invoice, "first").await;
        assert_eq!((status, &body["status"]), (StatusCode::ACCEPTED, &json!("in_flight")), "{body}");
        let (status, body) = home.owner_pays(&invoice, "second").await;
        assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &json!("payment_invoice_used")), "{body}");
    }
    assert_eq!(home.wallet.sent(), 1);
    home.wallet.known.lock().unwrap().insert(hash, (PRICE, PaymentStatus::Failed));
    let (status, body) = home.owner_pays(&invoice, "third").await;
    assert_eq!((status, &body["status"]), (StatusCode::OK, &json!("settled")), "{body}");
    let (_, body) = home.owner_pays(&invoice, "fourth").await;
    assert_eq!(body["reason"], "payment_already_made", "{body}");
    assert_eq!(home.wallet.sent(), 2);
}

/// A payment that failed is told so also when another one of the same invoice came
/// after it: never the end of that one, however it ended.
#[tokio::test]
async fn a_failed_payment_is_not_told_the_end_of_the_next_one() {
    for next in [Mode::Settles, Mode::Held, Mode::AnswerLost] {
        let mut home = Home::new().await;
        let invoice = home.invoice(PRICE).await;
        // Three tries. The first two are still open for the box when they fail.
        let (_, op) = home.ask(&invoice, None).await;
        home.wallet.set(Mode::Held);
        home.owner_pays(&invoice, "first").await;
        home.wallet.finish(PaymentStatus::Failed);
        let (status, body) = home.mac.approve(&op).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        home.wallet.finish(PaymentStatus::Failed);
        home.wallet.set(next);
        home.owner_pays(&invoice, "third").await;
        assert_eq!(home.wallet.sent(), 3);
        if next == Mode::AnswerLost {
            // It ends as unknown, which is not the end of the others.
            home.wallet.known.lock().unwrap().values_mut().for_each(|known| known.1 = PaymentStatus::Failed);
            home.tip.store(TIP + 2_016, Ordering::SeqCst);
            assert_eq!(home.owner_pays(&invoice, "third").await.1["status"], "unknown");
        }
        home.restart();
        let (status, body) = home.owner_pays(&invoice, "first").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(home.read(&op).await["status"], "failed");
        assert_eq!(home.outcome(&op), PaymentState::Failed);
        let third = if next == Mode::Settles { "settled" } else if next == Mode::Held { "in_flight" } else { "unknown" };
        assert_eq!(home.owner_pays(&invoice, "third").await.1["status"], third);
        assert_eq!(home.wallet.sent(), 3);
    }
}

/// An approval that was refused because another payment of its invoice came first
/// never asked the wallet: it has failed, whatever becomes of the other one.
#[tokio::test]
async fn an_approval_that_came_second_is_not_told_the_end_of_the_first() {
    let home = Home::new().await;
    home.watch();
    let invoice = home.invoice(PRICE).await;
    let (_, op) = home.ask(&invoice, None).await;
    let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
    home.wallet.hold.store(true, Ordering::SeqCst);
    home.wallet.set(Mode::Held);
    let between = async {
        home.wallet.held.notified().await;
        // Stands in for one that looked just before the approval was on record.
        home.wallet.known.lock().unwrap().insert(hash.clone(), (PRICE, PaymentStatus::Failed));
        *home.wallet.watch.lock().unwrap() = None;
        assert_eq!(home.owner_pays(&invoice, "first").await.0, StatusCode::ACCEPTED);
        home.wallet.go_on.notify_one();
    };
    let ((status, body), ()) = tokio::join!(home.mac.approve(&op), between);
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(home.wallet.sent(), 1);
    assert_eq!(home.outcome(&op), PaymentState::Failed);
    home.wallet.finish(PaymentStatus::Settled);
    assert_eq!(home.read(&op).await["status"], "failed");
    assert_eq!(home.owner_pays(&invoice, "first").await.1["status"], "settled");
}

/// Two requests for one invoice at the same moment, by two routes: one payment.
#[tokio::test]
async fn one_invoice_asked_for_twice_at_once_is_sent_once() {
    let home = Home::new().await;
    let invoice = home.invoice(PRICE).await;
    let (_, op) = home.ask(&invoice, None).await;
    let answers = tokio::join!(home.owner_pays(&invoice, "a"), home.mac.approve(&op), home.owner_pays(&invoice, "b"));
    assert_eq!(home.wallet.sent(), 1, "{answers:?}");
}

/// What the wallet answers is written down also when whoever started the look-up
/// has stopped waiting.
#[tokio::test]
async fn an_answer_that_comes_after_the_wait_is_written_down() {
    let mut home = Home::new().await;
    let mut ops = Vec::new();
    for n in 0..2 {
        home.wallet.set(Mode::Held);
        let (op, ..) = home.pay(1_000 + n, 0).await;
        ops.push(op);
        let at = chrono::Utc::now().timestamp() - 60;
        home.edit_store(|store| {
            store["approved_payments"][n as usize]["outcome"] = json!({"state":"unknown","at":at});
        });
    }
    home.wallet.finish(PaymentStatus::Settled);
    home.wallet.every_ms.store(14_000, Ordering::SeqCst);
    tokio::time::pause();
    let begun = tokio::time::Instant::now();
    konsensus_api::handlers::messages::reconcile_operations(&home.mac.state).await.unwrap();
    assert!(begun.elapsed() <= std::time::Duration::from_secs(21), "{:?}", begun.elapsed());
    // The second one is answered well after the wait ended.
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    for (n, op) in ops.iter().enumerate() {
        assert!(matches!(home.outcome(op), PaymentState::Settled { .. }), "payment {n}: {:?}", home.outcome(op));
    }
}

/// An invoice whose payment ended as unknown may have been paid. It is not paid
/// again while it can still be paid, also when the wallet knows nothing of it;
/// another invoice is.
#[tokio::test]
async fn an_invoice_with_an_unknown_end_is_not_paid_again() {
    let mut home = Home::new().await;
    home.wallet.set(Mode::Held);
    let invoice = home.invoice(PRICE).await;
    // Asked for twice before the first one is signed.
    let (_, op) = home.ask(&invoice, None).await;
    let (_, again) = home.ask(&invoice, None).await;
    home.mac.approve(&op).await;
    home.wallet.set(Mode::Settles);
    home.wallet.known.lock().unwrap().clear();
    let now = chrono::Utc::now().timestamp();
    // It ends as unknown: the blocks have passed, and the wallet lost it.
    home.tip.store(TIP + 2_016, Ordering::SeqCst);
    assert_eq!(home.read(&op).await["status"], "unknown");
    let answer = home.mac.approve(&again).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
    for at in [now - 60, now - 40 * 86_400] {
        home.edit_store(|store| store["approved_payments"][0]["outcome"] = json!({"state":"unknown","at":at}));
        let answer = home.ask(&invoice, None).await;
        assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
        assert!(answer.1["error"].as_str().unwrap().contains("Ask the recipient"), "{}", answer.1);
    }
    assert_eq!(home.wallet.sent(), 1);
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The payment before it is still on record, 40 days on: its invoice lives.
    let answer = home.ask(&invoice, None).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_invoice_used"), "{}", answer.1);
    assert_eq!(home.wallet.sent(), 2);
}

/// A wallet that answers slowly that a payment is over has answered: that is
/// its outcome, not a payment still held.
#[tokio::test]
async fn a_slow_answer_that_it_is_over_is_the_outcome() {
    for entry in [false, true] {
        for (known, expected) in [(PaymentStatus::Settled, "settled"), (PaymentStatus::Failed, "failed")] {
            let mut home = Home::new().await;
            home.watch();
            let (op, ..) = home.pay(PRICE, 5_000).await;
            let asking = home.wallet.seen.lock().unwrap().clone().unwrap();
            *home.wallet.watch.lock().unwrap() = None;
            let hash = op["payment"]["payment_hash"].as_str().unwrap().to_owned();
            home.wallet.known.lock().unwrap().insert(hash, (PRICE, known));
            home.start_from(&OnDisk { store: asking.store, row: asking.row.filter(|_| entry) }).await;
            home.wallet.slow_ms.store(5_300, Ordering::SeqCst);
            assert_eq!(home.read(&op).await["status"], expected, "ledger entry: {entry}");
            let (status, body) = home.ask(&home.invoice(1_000).await, Some(0)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }
}

/// The device that approved a payment another one asked for can follow it, also
/// after a restart. No other device can.
#[tokio::test]
async fn the_approving_device_can_follow_the_payment() {
    let mut home = Home::new().await;
    let (other, epoch, key, key_id) = second_owner(&home.mac).await;
    // Both devices are on record; the owner confirms them at the console, so
    // that no pause runs.
    home.edit_store(|store| {
        store.as_object_mut().unwrap().remove("owner_keys");
        store["version"] = json!(8);
    });
    let storage = home.mac.state.storage.clone();
    home.mac.start(false);
    let list = home.mac.svc.console_confirm_owner_devices(None).unwrap();
    home.mac.svc.console_confirm_owner_devices(Some(&list.confirmation)).unwrap();
    home.mac.start(true);
    home.connect(Some(storage));
    home.mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let third = pair_locally(&home.mac.svc, "Third", [62; 32], pairing::default_pairing_scopes());

    let (status, op) = home.ask(&home.invoice(PRICE).await, None).await;
    assert_eq!(status, StatusCode::OK, "{op}");
    assert!(op["self_approval"].is_null(), "two owner devices: {op}");
    let path = format!("/api/v1/pair/approval/{}", op["op_id"].as_str().unwrap());
    let poll = |mac: &Mac, token: String| {
        let (state, path) = (mac.state.clone(), path.clone());
        async move { send(common::test_router(state), &token, "GET", &path, json!(null)).await }
    };
    let token = home.mac.token_for(&other, SECOND).await.0;
    assert_eq!(poll(&home.mac, token).await.0, StatusCode::NOT_FOUND, "nothing approved yet");
    let signature = sign(&key, op["approval_message"].as_str().unwrap());
    home.mac.svc
        .approve_owner_request(&other, epoch, op["op_id"].as_str().unwrap(), &key_id, &signature)
        .unwrap();
    for restarted in [false, true] {
        if restarted {
            home.restart();
        }
        for (client, seed, expected) in [
            (&other, SECOND, StatusCode::OK),
            (&home.mac.client, MAC, StatusCode::OK),
            (&third, [62; 32], StatusCode::NOT_FOUND),
        ] {
            let token = home.mac.token_for(client, seed).await.0;
            let (status, body) = poll(&home.mac, token).await;
            assert_eq!(status, expected, "restarted: {restarted}: {body}");
            if status == StatusCode::OK {
                assert!(body["result"]["status"].is_string(), "{body}");
            }
        }
    }
}

/// The first start of this build on a store from before the box kept its own
/// record: what was reserved in the last ten minutes still counts, once.
#[tokio::test]
async fn an_older_stores_recent_messages_still_brake_a_payment() {
    let mut home = Home::with_window().await;
    let sent = home.message(6_000).unwrap();
    home.mac.svc.resolve_spend(&sent, PEER, 6_000);
    home.message(4_000).unwrap();
    home.edit_store(|store| {
        assert_eq!(store["version"], 9);
        store.as_object_mut().unwrap().remove("box_spend").unwrap();
    });
    for _ in 0..2 {
        home.refused(990_001, 0, "payment_limit_10_minutes").await;
        let (status, body) = home.ask(&home.invoice(990_000).await, Some(0)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        home.restart();
    }
}

/// Payments leave room for messages and messages for payments, to the msat.
#[tokio::test]
async fn payments_and_messages_share_the_ten_minutes() {
    let mut home = Home::with_window().await;
    let sent = home.message(6_000).unwrap();
    home.mac.svc.resolve_spend(&sent, PEER, 6_000);
    home.refused(993_001, 1_000, "payment_limit_10_minutes").await;
    // Room for each when asked for; not for both when the second is signed.
    let (_, second) = home.ask(&home.invoice(500_000).await, Some(0)).await;
    let (_, status, body) = home.pay(990_000, 4_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer = home.mac.approve(&second).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "payment_limit_10_minutes"));
    home.restart();
    home.message(4_000).unwrap();
    assert_eq!(home.message(1).unwrap_err(), "box_limit_10_minutes");
    assert_eq!(home.wallet.sent(), 1);
}

#[tokio::test]
async fn payments_and_messages_share_the_day_and_the_week() {
    for (ago, limit, asked, sending) in [
        (3_600, 2_500_000, "payment_limit_daily", "box_limit_daily"),
        (3 * 86_400, 17_500_000, "payment_limit_weekly", "box_limit_weekly"),
    ] {
        let mut home = Home::with_window().await;
        let (_, status, body) = home.pay(1_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        home.settled(limit - 20_000, ago);
        let sent = home.message(6_000).unwrap();
        home.mac.svc.resolve_spend(&sent, PEER, 5_000);
        // Still held, so it counts in full: 8,000 in all.
        home.message(3_000).unwrap();
        home.restart();
        home.refused(11_001, 1_000, asked).await;
        let (status, body) = home.ask(&home.invoice(11_000).await, Some(1_000)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        home.message(6_000).unwrap();
        home.message(6_000).unwrap();
        assert_eq!(home.message(1).unwrap_err(), sending);
        // The budget ends. What it cost is not forgotten, nor counted twice.
        home.mac.svc.revoke_grants(Some(&home.mac.client)).unwrap();
        home.settled(limit - 24_000, ago);
        home.refused(3_001, 1_000, asked).await;
        let (status, body) = home.ask(&home.invoice(3_000).await, Some(1_000)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // Out of its period, it is out of the total.
        home.settled(limit, 8 * 86_400);
        let (status, body) = home.ask(&home.invoice(PRICE).await, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// Without a payment nothing about messages changes.
#[tokio::test]
async fn a_box_without_a_payment_is_as_it_was() {
    let home = Home::with_window().await;
    home.message(6_000).unwrap();
    let file = home.mac.svc.snapshot();
    assert_eq!((file.version, file.approved_payments.len()), (9, 0));
    assert!(!std::fs::read_to_string(home.store()).unwrap().contains("approved_payments"));
}

/// The key a box is set up with is no change: whoever set up today pays today,
/// also after a restart.
#[tokio::test]
async fn a_box_set_up_today_pays_today() {
    let mut home = Home::new().await;
    let set_up = &home.mac.svc.device_keys()[0];
    assert_eq!(set_up.enrolled_by, "local_first_run");
    assert!(chrono::Utc::now().timestamp() - set_up.registered_at < 60);
    assert_eq!(home.mac.svc.self_approval_cooldown_until(), None);
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    home.restart();
    let (_, status, body) = home.pay(1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// One owner device again, but another key than before: it waits, and the app
/// can say why and until when, before anybody signs.
#[tokio::test]
async fn a_replaced_key_waits_and_says_until_when() {
    let mut home = Home::new().await;
    let (other, other_key) = home.mac.second_owner_device().await;
    // Its owner takes the first key off the box, at the console.
    home.mac.start(false);
    let options = pairing::console::RevokeOptions {
        root: home.mac.key_id.clone(),
        cascade: true,
        with_pairing: false,
        keep: vec![other_key],
        allow_zero_owner: false,
    };
    let plan = home.mac.svc.console_revoke_devices(&options, None).unwrap();
    home.mac.svc.console_revoke_devices(&options, Some(&plan.confirmation)).unwrap();
    assert_eq!(home.mac.svc.owner_device_count(), 1);
    home.restart();
    let (token, _) = home.mac.token_for(&other, [33; 32]).await;
    let invoice = home.invoice(PRICE).await;
    let answer = home.mac.ask(&token, json!({"kind":"pay_invoice","terms":{"invoice":invoice}})).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "approval_key_cooldown"), "{}", answer.1);
    let (status, keys) = home.mac.call(&token, "GET", "/api/v1/pair/device-keys", json!(null)).await;
    assert_eq!(status, StatusCode::OK, "{keys}");
    let until = keys["self_approval_cooldown_until"].as_i64().unwrap();
    let left = until - chrono::Utc::now().timestamp();
    assert!((3 * 86_400 - 120..=3 * 86_400).contains(&left), "{left}");
    assert_eq!(home.wallet.sent(), 0);
}

/// After a new owner key nobody pays for three days: not the first device, and
/// not the new one. It is said when asking, before anything is signed.
#[tokio::test]
async fn a_key_change_pauses_payments_too() {
    let home = Home::new().await;
    let (_, op) = home.ask(&home.invoice(PRICE).await, None).await;
    home.mac.second_owner_device().await;
    let (status, body) = home.mac.approve(&op).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    let answer = home.ask(&home.invoice(PRICE).await, None).await;
    assert_eq!(reason(&answer), (StatusCode::CONFLICT, "approval_key_cooldown"), "{}", answer.1);
    assert_eq!(home.wallet.sent(), 0);
}

/// A signed regtest invoice that names no amount. Generated with a fixed
/// throwaway key; nobody can be paid with it.
fn amountless_invoice() -> String {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    let key = SecretKey::from_slice(&[42; 32]).unwrap();
    lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
        .description("any amount".into())
        .payment_hash(sha256::Hash::hash(&[1; 32]))
        .payment_secret(lightning_invoice::PaymentSecret([2; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(144)
        .build_signed(|hash| Secp256k1::new().sign_ecdsa_recoverable(hash, &key))
        .unwrap()
        .to_string()
}
