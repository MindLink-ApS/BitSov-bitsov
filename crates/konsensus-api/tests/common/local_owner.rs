//! The credential an app leaves setup with when it runs its own box on the
//! same machine: paired over the local API, no spend scope, and its device key
//! the box's only owner device.
use super::common::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ed25519_dalek::{Signer, SigningKey};
use konsensus_api::{
    auth::Scope,
    bootstrap::{self, BootstrapState, DataDirLayout, LocalOwnerHooks},
    pairing::{self, PairingService},
    state::AppState,
};
use konsensus_core::{NodeIdentity, OwnerApprovalKey};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

pub const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The app's pairing key (test value).
pub const MAC: [u8; 32] = [9; 32];

pub fn owner_root(phrase: &str) -> OwnerApprovalKey {
    OwnerApprovalKey::from_mnemonic(phrase, "", &[8; 32]).unwrap()
}

pub fn hooks() -> LocalOwnerHooks {
    LocalOwnerHooks {
        encrypt_seed: Box::new(|_, staging| {
            // Nothing in these tests reads the seed back.
            let path = staging.join("mnemonic.enc");
            std::fs::write(&path, b"sealed")?;
            Ok(path)
        }),
        sign_owner_approval: Box::new(|phrase, _, msg| {
            Ok(hex::encode(owner_root(phrase).sign(msg.as_bytes()).to_bytes()))
        }),
        state_seal_key: Box::new(|phrase, _| Ok(owner_root(phrase).state_seal_key())),
        enroll_device: true,
    }
}

pub fn p256() -> EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

pub fn sign(key: &EcdsaKeyPair, message: &str) -> String {
    let rng = ring::rand::SystemRandom::new();
    hex::encode(key.sign(&rng, message.as_bytes()).unwrap().as_ref())
}

/// Pair over the local file-challenge ceremony, as an app on this machine does.
pub fn pair_locally(svc: &PairingService, name: &str, seed: [u8; 32], scopes: Vec<Scope>) -> String {
    let key = SigningKey::from_bytes(&seed);
    let public = hex::encode(key.verifying_key().to_bytes());
    let req = svc.request_pairing(name, &public).unwrap();
    let challenge = std::fs::read(svc.dir().join(format!("challenge-{}", req.pair_id))).unwrap();
    let proof = PairingService::proof_message(&req.pair_id, &public, &challenge);
    svc.confirm_pairing(&req.pair_id, &hex::encode(key.sign(&proof).to_bytes()), scopes)
        .unwrap()
        .client_id
}

pub async fn send(router: axum::Router, token: &str, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// The box after its own app set it up: exactly that app's credential.
pub struct Mac {
    pub dir: tempfile::TempDir,
    pub state: Arc<AppState>,
    pub svc: Arc<PairingService>,
    pub client: String,
    pub device: EcdsaKeyPair,
    pub key_id: String,
    pub phrase: String,
}

impl Mac {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // First run: pair, create the identity, enroll the device key with it.
        let svc = Arc::new(
            PairingService::open(dir.path(), String::new(), false)
                .unwrap()
                .without_stdout_code(),
        );
        let client = pair_locally(&svc, "This Mac", MAC, pairing::bootstrap_pairing_scopes());
        let boot = Arc::new(
            BootstrapState::new(DataDirLayout::new(dir.path()), svc).with_local_owner(hooks()),
        );
        let challenge = boot.pairing.issue_token_challenge(&client).unwrap();
        let proof = hex::encode(SigningKey::from_bytes(&MAC).sign(challenge.as_bytes()).to_bytes());
        let token = boot
            .pairing
            .issue_bootstrap_token(&boot.jwt_secret, &client, &challenge, &proof)
            .unwrap()
            .token;
        let router = || bootstrap::build_bootstrap_router(boot.clone());
        let (_, p) = send(router(), &token, "POST", "/api/v1/identity/create-pending", json!({})).await;
        let phrase = p["mnemonic"].as_str().unwrap().to_owned();
        let words: Vec<_> = phrase.split_whitespace().collect();
        let backup: Vec<_> = p["backup_check"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| words[i.as_u64().unwrap() as usize])
            .collect();
        let device = p256();
        let public = hex::encode(device.public_key().as_ref());
        let node = pairing::identity_fingerprint(p["node_id"].as_str().unwrap());
        let proof = sign(&device, &pairing::device::registration_message(&node, &client, &public));
        let (status, done) = send(
            router(),
            &token,
            "POST",
            "/api/v1/identity/finalize",
            json!({"ceremony_id": p["ceremony_id"], "backup_words": backup,
                "device": {"public_key": public, "name": "This Mac", "proof": proof}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{done}");
        let key_id = done["device_key_id"].as_str().unwrap().to_owned();
        drop(boot);
        let mut mac = Self {
            svc: Arc::new(Self::open(dir.path(), &phrase, &node, true)),
            state: test_state(),
            dir,
            client,
            device,
            key_id,
            phrase,
        };
        mac.start(true);
        mac
    }

    /// The live start: `--local-owner-device`, or an owner-run start without it.
    pub fn open(dir: &std::path::Path, phrase: &str, node: &str, local_owner: bool) -> PairingService {
        let root = owner_root(phrase);
        let svc = PairingService::open_sealed(dir, node.into(), !local_owner, Some(root.state_seal_key()))
            .unwrap()
            .without_stdout_code();
        if local_owner {
            svc.with_local_owner_device().with_owner_signing_key(root)
        } else {
            svc.with_owner_approval_key(root.verifying_key())
        }
    }

    pub fn start(&mut self, local_owner: bool) {
        let identity = || Arc::new(NodeIdentity::from_mnemonic(&self.phrase, "").unwrap());
        let node = pairing::identity_fingerprint(&identity().node_id().to_hex());
        let svc = Arc::new(Self::open(self.dir.path(), &self.phrase, &node, local_owner));
        self.state = Arc::new(AppState {
            identity: identity(),
            session_manager: Arc::new(konsensus_crypto::SessionManager::new(identity())),
            pairing: Some(svc.clone()),
            data_dir: Some(self.dir.path().into()),
            audit_log: Arc::new(
                konsensus_api::audit::AuditLog::open(self.dir.path().join("audit.jsonl")).unwrap(),
            ),
            ..(*test_state()).clone()
        });
        self.svc = svc;
    }

    /// One request to the box's local API.
    pub async fn call(&self, token: &str, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        send(test_router(self.state.clone()), token, method, path, body).await
    }

    /// A fresh token for a paired client, with the scopes it holds now.
    pub async fn token_for(&self, client: &str, seed: [u8; 32]) -> (String, Vec<String>) {
        let challenge = self.svc.issue_token_challenge(client).unwrap();
        let signature = hex::encode(SigningKey::from_bytes(&seed).sign(challenge.as_bytes()).to_bytes());
        let (status, body) = self
            .call(
                "",
                "POST",
                "/api/v1/pair/token",
                json!({"client_id": client, "challenge": challenge, "signature": signature}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (
            body["token"].as_str().unwrap().into(),
            serde_json::from_value(body["scopes"].clone()).unwrap(),
        )
    }

    pub async fn token(&self) -> String {
        self.token_for(&self.client, MAC).await.0
    }

    pub async fn ask(&self, token: &str, request: Value) -> (StatusCode, Value) {
        self.call(token, "POST", "/api/v1/pair/approval-request", request).await
    }

    pub async fn ask_ok(&self, request: Value) -> Value {
        let (status, op) = self.ask(&self.token().await, request).await;
        assert_eq!(status, StatusCode::OK, "{op}");
        op
    }

    pub async fn approve_as(&self, token: &str, op: &Value, key_id: &str, signature: &str) -> (StatusCode, Value) {
        self.call(
            token,
            "POST",
            &format!("/api/v1/pair/approval/{}/approve", op["op_id"].as_str().unwrap()),
            json!({"approver_key_id": key_id, "signature": signature}),
        )
        .await
    }

    pub async fn approve(&self, op: &Value) -> (StatusCode, Value) {
        let signature = sign(&self.device, op["approval_message"].as_str().unwrap());
        self.approve_as(&self.token().await, op, &self.key_id, &signature).await
    }

    /// One signature: a weekly budget. Then a window opens inside it.
    pub async fn with_window(self) -> Self {
        let op = self.ask_ok(weekly()).await;
        assert_eq!(op["self_approval"], true);
        let (status, body) = self.approve(&op).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = self
            .call(
                &self.token().await,
                "POST",
                "/api/v1/pair/elevation-request",
                json!({"scopes":["spend"],"budget":{"budget_msat":1000000,"per_call_max_msat":100000,"ttl_secs":3600}}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        self
    }

    /// Enroll a second owner device on another pairing, approved by this one.
    pub async fn second_owner_device(&self) -> (String, String) {
        let seed = [33; 32];
        self.svc.open_pairing_window(std::time::Duration::from_secs(60));
        let other = pair_locally(&self.svc, "Second", seed, pairing::default_pairing_scopes());
        let key = p256();
        let public = hex::encode(key.public_key().as_ref());
        let node = self.svc.bound_fingerprint();
        let proof = sign(&key, &pairing::device::registration_message(&node, &other, &public));
        let (token, _) = self.token_for(&other, seed).await;
        let (status, op) = self
            .call(
                &token,
                "POST",
                "/api/v1/pair/device-key",
                json!({"public_key": public, "name": "Second", "proof": proof}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{op}");
        let signature = sign(&self.device, op["delegation_message"].as_str().unwrap());
        let (status, body) = self
            .call(
                &self.token().await,
                "POST",
                &format!("/api/v1/pair/device-key/{}/delegate", op["op_id"].as_str().unwrap()),
                json!({"approver_key_id": self.key_id, "signature": signature}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(self.svc.owner_device_count(), 2);
        (other, body["key_id"].as_str().unwrap().into())
    }

    /// Whether a first contact to `recipient` is approved now. Uses it up.
    pub fn armed(&self, recipient: &str) -> bool {
        let epoch = self.svc.device_keys_for(&self.client)[0].epoch;
        self.svc.take_first_contact(&self.client, epoch, recipient).is_some()
    }

    pub fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap()
    }
}

pub fn weekly() -> Value {
    json!({"kind":"weekly_budget","terms":{"weekly_msat":10000000}})
}

pub fn first_contact(recipient: &str, max_total_msat: u64) -> Value {
    json!({"kind":"first_contact","terms":{"recipient":recipient,"max_total_msat":max_total_msat}})
}

