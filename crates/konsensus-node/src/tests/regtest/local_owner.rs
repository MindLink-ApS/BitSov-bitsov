//! Two people, each with an app that runs its own box on the same computer:
//! no second device, no terminal, no owner console. Each credential is the one
//! the production first run leaves (an encrypted seed, the app paired over the
//! local API, its device key the box's only owner device), and each box is
//! wired as a `--local-owner-device` start wires it. Every step below goes
//! through the box's local API with that app's own token; what needs the owner
//! carries that device key's signature. Channels are funded by the fixture.
use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ed25519_dalek::Signer;
use konsensus_api::bootstrap::{build_bootstrap_router, BootstrapState, DataDirLayout};
use konsensus_api::pairing::{self, device, PairingService};
use konsensus_core::NodeId;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::path::Path;
use tower::ServiceExt;

/// The app's pairing key (test value).
const APP: [u8; 32] = [7; 32];
/// Unlocks each disposable box's seed (test value).
const UNLOCK: &str = "disposable regtest unlock words";
pub(super) const CHAT: u64 = 1_000;
pub(super) const CALL_PRICE: u64 = 10_000;
/// The production routing-fee floor each payment may owe.
const FEE: u64 = 5_000;
pub(super) const MINUTES: u16 = 3;

/// What one first run left behind.
pub(super) struct Own {
    pub service: Arc<PairingService>,
    pub client: String,
    pub phrase: String,
    device: EcdsaKeyPair,
    key_id: String,
}

impl Own {
    fn sign(&self, message: &str) -> String {
        let rng = ring::rand::SystemRandom::new();
        hex::encode(self.device.sign(&rng, message.as_bytes()).unwrap())
    }
}

/// The production first run on an empty directory, then the live pairing
/// service of a `--local-owner-device` start.
pub(super) async fn set_up(dir: &Path) -> Own {
    let service = Arc::new(
        PairingService::open(dir, String::new(), false)
            .unwrap()
            .without_stdout_code(),
    );
    let key = ed25519_dalek::SigningKey::from_bytes(&APP);
    let public = hex::encode(key.verifying_key().to_bytes());
    let request = service.request_pairing("This Mac", &public).unwrap();
    let challenge =
        std::fs::read(service.dir().join(format!("challenge-{}", request.pair_id))).unwrap();
    let proof = PairingService::proof_message(&request.pair_id, &public, &challenge);
    let client = service
        .confirm_pairing(
            &request.pair_id,
            &hex::encode(key.sign(&proof).to_bytes()),
            pairing::bootstrap_pairing_scopes(),
        )
        .unwrap()
        .client_id;
    let hooks = crate::owner_cmd::LocalOwnerBootstrap {
        password: zeroize::Zeroizing::new(UNLOCK.to_owned()),
        enroll_device: true,
    }
    .into_hooks()
    .unwrap();
    let boot = Arc::new(BootstrapState::new(DataDirLayout::new(dir), service).with_local_owner(hooks));
    let challenge = boot.pairing.issue_token_challenge(&client).unwrap();
    let signature = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let token = boot
        .pairing
        .issue_bootstrap_token(&boot.jwt_secret, &client, &challenge, &signature)
        .unwrap()
        .token;
    let call = |path: &'static str, body: Value| {
        let router = build_bootstrap_router(boot.clone());
        let token = token.clone();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 16).await.unwrap();
            assert_eq!(status, StatusCode::OK, "first run {path}");
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };
    let pending = call("/api/v1/identity/create-pending", json!({})).await;
    let phrase = pending["mnemonic"].as_str().unwrap().to_owned();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let backup: Vec<&str> = pending["backup_check"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| words[i.as_u64().unwrap() as usize])
        .collect();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let device =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let device_public = hex::encode(device.public_key().as_ref());
    let node_id = pending["node_id"].as_str().unwrap().to_owned();
    let fingerprint = pairing::identity_fingerprint(&node_id);
    let registration = device::registration_message(&fingerprint, &client, &device_public);
    let possession = hex::encode(device.sign(&rng, registration.as_bytes()).unwrap());
    let done = call(
        "/api/v1/identity/finalize",
        json!({
            "ceremony_id": pending["ceremony_id"], "backup_words": backup,
            "device": {"public_key": device_public, "name": "This Mac", "proof": possession},
        }),
    )
    .await;
    let key_id = done["device_key_id"].as_str().unwrap().to_owned();

    let root = crate::owner_cmd::setup_owner_key(UNLOCK, &phrase, &node_id)
        .unwrap_or_else(|_| panic!("the owner key of the new identity"));
    let service = PairingService::open_sealed(dir, fingerprint, false, Some(root.state_seal_key()))
        .unwrap()
        .without_stdout_code()
        .with_local_owner_device()
        .with_owner_signing_key(root);
    assert_eq!(service.owner_device_count(), 1);
    assert_eq!(service.self_approval_cooldown_until(), None);
    Own {
        service: Arc::new(service),
        client,
        phrase,
        device,
        key_id,
    }
}

/// A running box and the app that owns it.
pub(super) struct Side {
    pub app: app::App,
    pub own: Own,
    pub wallet: Arc<LdkProvider>,
}

impl Side {
    pub fn id(&self) -> NodeId {
        *self.app.state.identity.node_id()
    }

    /// Redeem a new paired token, which carries the scopes held now.
    pub async fn refresh(&mut self) -> Value {
        let challenge = self.own.service.issue_token_challenge(&self.own.client).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&APP);
        let (status, body) = self
            .app
            .post(
                "/api/v1/pair/token",
                json!({
                    "client_id": self.own.client, "challenge": challenge,
                    "signature": hex::encode(key.sign(challenge.as_bytes()).to_bytes()),
                }),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "paired token: {body}");
        self.app.token = body["token"].as_str().unwrap().to_owned();
        body["scopes"].clone()
    }

    /// Ask, sign on this device, approve: all on the box's local API.
    pub async fn signed(&self, request: Value) -> Value {
        let (status, op) = self
            .app
            .post("/api/v1/pair/approval-request", request.clone(), false)
            .await;
        assert_eq!(status, StatusCode::OK, "request {request}: {op}");
        assert_eq!(op["self_approval"], true, "{op}");
        let signature = self.own.sign(op["approval_message"].as_str().unwrap());
        let (status, body) = self
            .app
            .post(
                &format!("/api/v1/pair/approval/{}/approve", op["op_id"].as_str().unwrap()),
                json!({"approver_key_id": self.own.key_id, "signature": signature}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "approve {request}: {body}");
        assert_eq!(body["status"], "consumed", "{body}");
        body
    }

    /// The one approval at setup: a weekly budget. Windows then open inside it.
    pub async fn budget(&mut self) {
        self.signed(json!({"kind":"weekly_budget","terms":{"weekly_msat":10_000_000}}))
            .await;
        let (status, body) = self
            .app
            .post(
                "/api/v1/pair/elevation-request",
                json!({"scopes":["spend"],"budget":{
                    "budget_msat":1_000_000,"per_call_max_msat":100_000,"ttl_secs":3600}}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "budget window: {body}");
        let scopes = self.refresh().await;
        assert!(scopes.as_array().unwrap().contains(&json!("spend")), "{scopes}");
        assert!(!scopes.as_array().unwrap().contains(&json!("admin")), "{scopes}");
    }

    /// Quote and ask the person once (this device signs), for a message whose
    /// recipient charges this box admission. Without the signature it is
    /// refused unpaid. Returns the approved total and the message to send.
    async fn approve_first_contact(&self, to: &NodeId, text: &str) -> (u64, Value) {
        // A new connection is quoted only after a moment, and at a limited rate.
        let quote = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let (status, quote) = self
                    .app
                    .post(
                        "/api/v1/messages/first-contact/quote",
                        json!({"recipient": to.to_hex()}),
                        false,
                    )
                    .await;
                if status == StatusCode::OK {
                    break quote;
                }
                println!("first-contact quote not ready: {status} {quote}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
        .await
        .expect("first-contact quote");
        let total = quote["total_msat"].as_u64().unwrap();
        assert!(total <= 100_000, "{quote}");
        let message = json!({"recipient": to.to_hex(), "kind": 0, "plaintext": text, "max_total_msat": total});
        let (used, paid) = (self.app.used(), outgoing_hashes(&self.wallet).await.len());
        let (status, body) = self
            .app
            .post("/api/v1/messages/compose", message.clone(), false)
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["reason"], "first_contact", "{body}");
        assert_eq!(self.app.used(), used, "a refusal spends nothing");
        assert_eq!(outgoing_hashes(&self.wallet).await.len(), paid, "a refusal pays nothing");
        self.signed(json!({"kind":"first_contact","terms":{
            "recipient": to.to_hex(), "max_total_msat": total}}))
            .await;
        (total, message)
    }

    /// The first message to a stranger. Returns what it spent.
    async fn first_paid_message(&self, to: &NodeId, text: &str) -> u64 {
        let used = self.app.used();
        let (total, message) = self.approve_first_contact(to, text).await;
        let (status, body) = self.app.post("/api/v1/messages/compose", message, false).await;
        assert_eq!(status, StatusCode::OK, "{text}: {body}");
        assert_eq!(body["delivered"], true, "{body}");
        let spent = self.app.used() - used;
        assert!(spent > 0 && spent <= total, "spent {spent} of {total}");
        spent
    }

    async fn signal(&self, to: &NodeId, kind: u16, body: Value) -> Value {
        let media = matches!(kind, 400 | 404);
        let mut request = json!({
            "operation_id": uuid::Uuid::new_v4().to_string(),
            "recipient": to.to_hex(), "kind": kind, "plaintext": body.to_string(),
            "max_total_msat": if media { CALL_PRICE + FEE } else { CHAT + FEE },
        });
        if kind == 400 {
            request["max_block_msat"] = json!(CALL_PRICE);
            request["max_hold_msat"] = json!(u64::from(MINUTES) * (CALL_PRICE + FEE));
        }
        let (status, body) = self.app.post("/api/v1/messages/compose", request, false).await;
        assert_eq!(status, StatusCode::OK, "call signal {kind}: {body}");
        body
    }
}

/// Wait until `app` has decrypted `text` from `from`.
async fn hears(app: &mut app::App, from: &NodeId, text: &str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let message = app.received.recv().await.unwrap();
            if message.envelope.sender == *from && message.plaintext.as_deref() == Some(text) {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never heard {text:?}"));
}

/// One settled call minute, offered by A: ring, answer, pay, hang up.
pub(super) async fn call(a: &mut Side, b: &mut Side, call_id: &str) {
    let (aid, bid) = (a.id(), b.id());
    let used = a.app.used();
    a.signal(&bid, 400, json!({"v":1,"call_id":call_id,"media":"audio","sdp":paid_call::SDP}))
        .await;
    device_rings(&mut b.app, &aid, call_id).await;
    b.signal(&aid, 401, json!({"v":1,"call_id":call_id,"sdp":paid_call::SDP}))
        .await;
    recv_kind(&mut a.app, &bid, 401).await;
    let block = a.signal(&bid, 404, json!({"call_id":call_id,"seq":0})).await;
    recv_kind(&mut b.app, &aid, 404).await;
    settle(&b.wallet, block["payment_hash"].as_str().unwrap()).await;
    a.signal(&bid, 403, json!({"v":1,"call_id":call_id,"reason":"hangup"}))
        .await;
    recv_kind(&mut b.app, &aid, 403).await;
    wait("the unused hold is released", || async {
        a.own
            .service
            .call_spend_status(&bid.to_hex(), call_id)
            .is_some_and(|hold| hold.closed)
    })
    .await;
    assert!(a.app.used() > used, "the call was paid from A's budget");
}

/// Start the box `own` set up. `starter` makes it a starter-hub newcomer, on
/// the Lightning wrappers and settlement check a shipped node runs.
pub(super) async fn side(
    dir: &Path,
    chain: &infra::Chain,
    own: Own,
    wallet: Arc<LdkProvider>,
    starter: Option<app::StarterRole>,
) -> Side {
    let app = app::App::start_local_owner(
        dir,
        chain,
        wallet.clone(),
        app::Options {
            identity: Arc::new(NodeIdentity::from_mnemonic(&own.phrase, "").unwrap()),
            chain_url: chain.api_url.clone(),
            calls: Some(app::CallOptions {
                block_msat: CALL_PRICE,
                max_minutes: MINUTES,
                offer_msat: CALL_PRICE,
                chat_msat: CHAT,
            }),
            readiness_gated: starter.is_some(),
            owner_approval_key: None,
            chain: None,
        },
        (own.service.clone(), own.client.clone()),
        starter,
    )
    .await;
    let mut side = Side { app, own, wallet };
    // Exactly what setup left: no spend, no admin.
    assert_eq!(
        side.refresh().await,
        json!(["read", "wallet_read", "messages_read", "receive"])
    );
    side
}

struct Boxes {
    a: Side,
    b: Side,
    _dirs: [tempfile::TempDir; 2],
    _chain: infra::Chain,
}

impl Boxes {
    async fn start() -> Self {
        let chain = infra::Chain::start().await;
        let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
        let mut sides = Vec::new();
        let mut addresses = Vec::new();
        for dir in &dirs {
            let own = set_up(dir.path()).await;
            let mut config = infra::lightning_config(dir.path(), &chain.url);
            config.mnemonic = own.phrase.clone();
            addresses.push(config.listening_address.clone().unwrap());
            // The production fee policy: every cap below includes its floor.
            let wallet = Arc::new(LdkProvider::new(config).await.unwrap());
            chain.fund(wallet.node()).await;
            sides.push((own, wallet));
        }
        let [(own_a, wallet_a), (own_b, wallet_b)]: [(Own, Arc<LdkProvider>); 2] =
            sides.try_into().unwrap_or_else(|_| unreachable!());
        wallet_a
            .open_channel(
                &wallet_b.node().node_id().to_string(),
                &addresses[1],
                1_000_000,
                false,
                None,
            )
            .await
            .unwrap();
        chain.confirm_channel(wallet_a.node(), wallet_b.node(), &[]).await;
        // B pays too: move real liquidity, including its reserve, to its side.
        let liquidity = wallet_b
            .create_invoice(50_000_000, "regtest liquidity", 600)
            .await
            .unwrap();
        wallet_a.pay_invoice_with_fee_limit(&liquidity.bolt11, 0).await.unwrap();
        settle(&wallet_a, &liquidity.payment_hash).await;
        settle(&wallet_b, &liquidity.payment_hash).await;
        wait("both wallets ready with outbound liquidity", || async {
            capacity(wallet_b.node()) > 10_000_000
                && wallet_a.money_ready().await
                && wallet_b.money_ready().await
        })
        .await;
        let a = side(dirs[0].path(), &chain, own_a, wallet_a, None).await;
        let b = side(dirs[1].path(), &chain, own_b, wallet_b, None).await;
        Self { a, b, _dirs: dirs, _chain: chain }
    }

    async fn call(&mut self, call_id: &str) {
        call(&mut self.a, &mut self.b, call_id).await;
    }

    async fn stop(self) {
        // Keep the chain and directories alive through wallet shutdown.
        self.a.app.stop().await;
        self.b.app.stop().await;
        self.a.wallet.shutdown().await.unwrap();
        self.b.wallet.shutdown().await.unwrap();
    }
}

/// Add a friend by invite and talk: invite, accept, a first paid message each
/// way, a first call. Nobody holds admin, and nothing needs a second device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_local_owner_e2e.sh"]
async fn invite_accept_message_each_way_and_call() {
    let mut boxes = Boxes::start().await;
    let (aid, bid) = (boxes.a.id(), boxes.b.id());
    let address = boxes.a.app.transport.listen_addr().unwrap().to_string();
    let expiry = u64::try_from(chrono::Utc::now().timestamp()).unwrap() + 3_600;

    // The app's token alone still creates and accepts nothing.
    for (path, body) in [
        ("/api/v1/invites", json!({"invitee_pubkey": bid.to_hex(), "expiry_unix": expiry, "addr": address})),
        ("/api/v1/invites/accept", json!({"token": "x"})),
        ("/api/v1/peers", json!({"node_id": bid.to_hex(), "addr": address})),
    ] {
        let (status, body) = boxes.a.app.post(path, body, false).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
    }

    let created = boxes
        .a
        .signed(json!({"kind":"invite_create","terms":{
            "invitee_pubkey": bid.to_hex(), "addr": address, "expiry_unix": expiry}}))
        .await;
    let token = created["result"]["invite_token_b64"].as_str().unwrap().to_owned();
    let (status, list) = boxes.a.app.get("/api/v1/invites", false).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list[0]["state"], "pending", "{list}");
    assert_eq!(list[0]["invite_token_b64"], token, "{list}");

    let accepted = boxes
        .b
        .signed(json!({"kind":"invite_accept","terms":{"token": token}}))
        .await;
    assert_eq!(accepted["invite"]["peer"], aid.to_hex(), "{accepted}");
    assert_eq!(accepted["result"]["inviter_pubkey"], aid.to_hex(), "{accepted}");
    // The accept dials; both boxes then hold a session, with nothing paid.
    wait("the invite connects both boxes", || async {
        let [a, b] = [&boxes.a.app.state, &boxes.b.app.state].map(|s| s.session_manager.clone());
        a.can_send(&bid).await
            && !a.awaiting_confirmation(&bid).await
            && b.can_send(&aid).await
            && !b.awaiting_confirmation(&aid).await
    })
    .await;
    println!("LOCAL OWNER PASS invite_accept admin=0 second_device=0");

    boxes.a.budget().await;
    boxes.b.budget().await;
    let Boxes { a, b, .. } = &mut boxes;
    a.app.compose(&mut b.app, "hello from the inviter").await;
    b.app.compose(&mut a.app, "hello back").await;
    assert!(a.app.used() >= CHAT && b.app.used() >= CHAT);
    println!("LOCAL OWNER PASS messages_each_way first_contact_approvals=0");
    boxes.call("112233445566778899aabbccddeeff01").await;
    println!("LOCAL OWNER PASS invited_call paid_blocks=1");
    boxes.stop().await;
}

/// Write to somebody by their card, with no invite: the first message is a paid
/// first contact this device approves itself, once. A call before it is refused
/// unpaid. The writer then lists the other node, by signing an invite for it:
/// from there an answer and a call go through with no further approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_local_owner_e2e.sh"]
async fn first_contact_by_card_then_reply_and_call() {
    let mut boxes = Boxes::start().await;
    let bid = boxes.b.id();
    boxes.a.budget().await;
    boxes.b.budget().await;
    let (status, card) = boxes.b.app.get("/api/v1/introduction", false).await;
    assert_eq!(status, StatusCode::OK, "{card}");
    let (status, opened) = boxes
        .a
        .app
        .post(
            "/api/v1/introduction/open",
            json!({"card": card["link"], "allow_local": true}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(opened["node_id"], bid.to_hex());
    let before = outgoing_hashes(&boxes.a.wallet).await.len();

    // A new contact cannot be called yet, and nothing is paid for trying.
    let (status, body) = boxes
        .a
        .app
        .post(
            "/api/v1/messages/compose",
            json!({"recipient": bid.to_hex(), "kind": 400, "max_total_msat": CALL_PRICE + FEE,
                "plaintext": json!({"v":1,"call_id":"112233445566778899aabbccddeeff02","media":"audio","sdp":paid_call::SDP}).to_string()}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_needs_contact", "{body}");
    assert_eq!(outgoing_hashes(&boxes.a.wallet).await.len(), before);

    let spent = boxes.a.first_paid_message(&bid, "hello from a stranger").await;
    hears(&mut boxes.b.app, &boxes.a.id(), "hello from a stranger").await;
    println!("LOCAL OWNER PASS first_contact spent_msat={spent}");

    // Admission is one-way: A paid B's door, and A's own door still charges B,
    // which A never listed. Known limit, pinned here: B is asked to approve,
    // approves, and is still refused. The approval raises the messaging limit
    // for a contact without a session only, and admission plus message do not
    // fit it under the default routing ceilings. Nothing is paid.
    let aid = boxes.a.id();
    let paid = outgoing_hashes(&boxes.b.wallet).await.len();
    let (total, answer) = boxes.b.approve_first_contact(&aid, "nice to meet you").await;
    let (status, body) = boxes.b.app.post("/api/v1/messages/compose", answer, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "per_call", "{body}");
    assert_eq!(body["paid"], false, "{body}");
    assert_eq!(outgoing_hashes(&boxes.b.wallet).await.len(), paid);
    assert_eq!(boxes.b.app.used(), 0);
    println!("LOCAL OWNER KNOWN LIMIT approved_answer_refused reason=per_call approved_msat={total} paid_msat=0");

    // A lets B in: creating B's invite lists B at once, also on the connection
    // they already have. B need not accept it to answer.
    let address = boxes.a.app.transport.listen_addr().unwrap().to_string();
    let expiry = u64::try_from(chrono::Utc::now().timestamp()).unwrap() + 3_600;
    boxes
        .a
        .signed(json!({"kind":"invite_create","terms":{
            "invitee_pubkey": bid.to_hex(), "addr": address, "expiry_unix": expiry}}))
        .await;
    let Boxes { a, b, .. } = &mut boxes;
    b.app.compose(&mut a.app, "nice to meet you").await;
    println!("LOCAL OWNER PASS reply_to_first_contact approvals_by_replier=0 spent_msat={}", b.app.used());
    boxes.call("112233445566778899aabbccddeeff03").await;
    println!("LOCAL OWNER PASS call_after_first_contact paid_blocks=1");
    boxes.stop().await;
}
