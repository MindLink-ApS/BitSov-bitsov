//! Who sees which rows of the device list (`GET /api/v1/pair`).
//!
//! The owner at the box and a pairing holding a verified owner device key see
//! every pairing; any other pairing sees only its own. A box with no owner
//! device key at all keeps the whole list for every pairing.

mod common;

#[path = "common/owner_console.rs"]
mod owner_console;
use owner_console::OwnerConsole;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use tower::ServiceExt;

use konsensus_api::auth::Scope;
use konsensus_api::pairing::device::{owner_approval_message, registration_message};
use konsensus_api::pairing::{self, PairedClient, PairingService};
use konsensus_api::state::AppState;
use konsensus_core::OwnerApprovalKey;

use common::{auth_header, test_router, test_state};

/// What `/auth/local` mints: unbound, read + receive.
fn loopback_token(state: &AppState) -> String {
    konsensus_api::auth::create_token(
        &state.identity.node_id().to_hex(),
        &state.jwt_secret,
        konsensus_api::auth::Scope::loopback_only(),
    )
    .unwrap()
}

fn owner_key() -> OwnerApprovalKey {
    OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
        &[9u8; 32],
    )
    .unwrap()
}

struct Box_ {
    _tmp: tempfile::TempDir,
    state: Arc<AppState>,
    service: Arc<PairingService>,
    console: OwnerConsole,
    fp: String,
}

fn a_box() -> Box_ {
    let tmp = tempfile::tempdir().unwrap();
    let base = test_state();
    let fp = pairing::identity_fingerprint(&base.identity.node_id().to_hex());
    let console = OwnerConsole::default();
    let service = Arc::new(
        PairingService::open(tmp.path(), fp.clone(), true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code()
            .with_owner_approval_key(owner_key().verifying_key()),
    );
    let state = Arc::new(AppState {
        pairing: Some(Arc::clone(&service)),
        data_dir: Some(tmp.path().to_path_buf()),
        ..(*base).clone()
    });
    Box_ { _tmp: tmp, state, service, console, fp }
}

impl Box_ {
    fn pair(&self, name: &str, seed: u8, scopes: Vec<Scope>) -> (PairedClient, SigningKey) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pubkey = hex::encode(key.verifying_key().to_bytes());
        self.service.open_pairing_window(std::time::Duration::from_secs(60));
        let outcome = self.service.request_pairing(name, &pubkey).unwrap();
        let challenge = std::fs::read(
            self.service.dir().join(format!("challenge-{}", outcome.pair_id)),
        )
        .unwrap();
        let sig = hex::encode(
            key.sign(&PairingService::proof_message(&outcome.pair_id, &pubkey, &challenge))
                .to_bytes(),
        );
        let client = self.service.confirm_pairing(&outcome.pair_id, &sig, scopes).unwrap();
        (client, key)
    }

    /// The owner approves a device key for `client` at the console.
    fn enroll_owner_device(&self, client: &PairedClient) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let device =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let public = hex::encode(device.public_key().as_ref());
        let proof = hex::encode(
            device
                .sign(
                    &rng,
                    registration_message(&self.fp, &client.client_id, &public).as_bytes(),
                )
                .unwrap()
                .as_ref(),
        );
        let op = self
            .service
            .request_device_key(&client.client_id, &public, "owner mac", &proof)
            .unwrap();
        let msg = owner_approval_message(&self.fp, &op.client_pubkey, op.epoch, &op.public_key);
        let sig = hex::encode(owner_key().sign(msg.as_bytes()).to_bytes());
        self.service
            .approve_device_key(&op.op_id, &self.console.owner_code(&op.op_id), &sig)
            .unwrap();
    }

    async fn token(&self, client: &PairedClient, key: &SigningKey) -> String {
        let challenge = self.service.issue_token_challenge(&client.client_id).unwrap();
        let sig = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
        let (status, body) = self
            .call(
                "POST",
                "/api/v1/pair/token",
                Some(json!({"client_id": client.client_id, "challenge": challenge, "signature": sig})),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["token"].as_str().unwrap().to_string()
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty);
        let response = test_router(self.state.clone())
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// The client ids `token` is shown, sorted.
    async fn listed(&self, token: &str) -> Vec<String> {
        let (status, body) = self.call("GET", "/api/v1/pair", None, Some(token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut ids: Vec<String> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["client_id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    }

    /// The client ids whose row carries a `spend` field (even `null`) for
    /// `token`, sorted.
    async fn with_spend(&self, token: &str) -> Vec<String> {
        let (status, body) = self.call("GET", "/api/v1/pair", None, Some(token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut ids: Vec<String> = body
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row.get("spend").is_some())
            .map(|row| row["client_id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    }
}

fn sorted(clients: &[&PairedClient]) -> Vec<String> {
    let mut ids: Vec<String> = clients.iter().map(|c| c.client_id.clone()).collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn with_an_owner_device_only_the_owner_sees_every_pairing() {
    let b = a_box();
    let (owner, owner_key) = b.pair("owner mac", 1, pairing::default_pairing_scopes());
    let (phone, phone_key) = b.pair("phone", 2, pairing::default_pairing_scopes());
    let (agent, agent_key) = b.pair("agent", 3, vec![Scope::Read]);
    b.enroll_owner_device(&owner);
    let all = sorted(&[&owner, &phone, &agent]);

    // The owner at the box (no pairing binding).
    assert_eq!(b.listed(&auth_header(&b.state).replace("Bearer ", "")).await, all);
    // The pairing holding the owner device key.
    assert_eq!(b.listed(&b.token(&owner, &owner_key).await).await, all);
    // A read/receive pairing and a read-only agent: their own row only.
    assert_eq!(b.listed(&b.token(&phone, &phone_key).await).await, vec![phone.client_id.clone()]);
    assert_eq!(b.listed(&b.token(&agent, &agent_key).await).await, vec![agent.client_id.clone()]);
    // A loopback token bound to no pairing is not the owner.
    assert!(b.listed(&loopback_token(&b.state)).await.is_empty());

    // What each row can still pay: every row for the owner and the owner-key
    // pairing, a pairing's own row otherwise.
    assert_eq!(b.with_spend(&auth_header(&b.state).replace("Bearer ", "")).await, all);
    assert_eq!(b.with_spend(&b.token(&owner, &owner_key).await).await, all);
    assert_eq!(b.with_spend(&b.token(&phone, &phone_key).await).await, vec![phone.client_id.clone()]);
    assert_eq!(b.with_spend(&b.token(&agent, &agent_key).await).await, vec![agent.client_id.clone()]);
}

#[tokio::test]
async fn without_any_owner_device_every_pairing_keeps_the_whole_list() {
    let b = a_box();
    let (owner, owner_key) = b.pair("owner mac", 1, pairing::default_pairing_scopes());
    let (phone, phone_key) = b.pair("phone", 2, pairing::default_pairing_scopes());
    let (agent, agent_key) = b.pair("agent", 3, vec![Scope::Read]);
    let all = sorted(&[&owner, &phone, &agent]);

    assert_eq!(b.listed(&auth_header(&b.state).replace("Bearer ", "")).await, all);
    assert_eq!(b.listed(&b.token(&owner, &owner_key).await).await, all);
    assert_eq!(b.listed(&b.token(&phone, &phone_key).await).await, all);
    assert_eq!(b.listed(&b.token(&agent, &agent_key).await).await, all);
    assert_eq!(b.listed(&loopback_token(&b.state)).await, all);

    // The open list does not open the spend: with no owner device key only the
    // owner at the box sees every row's, a pairing only its own.
    assert_eq!(b.with_spend(&auth_header(&b.state).replace("Bearer ", "")).await, all);
    assert_eq!(b.with_spend(&b.token(&owner, &owner_key).await).await, vec![owner.client_id.clone()]);
    assert_eq!(b.with_spend(&b.token(&phone, &phone_key).await).await, vec![phone.client_id.clone()]);
    assert_eq!(b.with_spend(&b.token(&agent, &agent_key).await).await, vec![agent.client_id.clone()]);
    assert!(b.with_spend(&loopback_token(&b.state)).await.is_empty());
}
