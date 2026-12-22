//! ONB2: Inviter-side BitSov invite issuance endpoint tests.
//!
//! Covers the AI-review-mandated cases from PR #78 v1:
//! - Happy path (issue → storage round-trip → signature verifies)
//! - Bad hex pubkey → 400
//! - Wrong-length pubkey → 400
//! - Expired expiry_unix → 400
//! - Future-too-far expiry_unix → 400

mod common;
use common::*;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use ed25519_dalek::{Verifier, VerifyingKey};
use tower::ServiceExt;

use common::test_router as build_router;
use konsensus_core::invite::{BitSovInvite, UnsignedBitSovInvite};
use konsensus_core::NodeId;
use konsensus_storage::{
    InviteIssuedRecord, InviteState, OnboardingStateRecord, SqliteStorage, Storage,
};

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after UNIX_EPOCH")
        .as_secs()
}

const TEST_INVITER_ADDR: &str = "node.example.com:9735";

/// 32-byte test invitee pubkey, well-formed for hex parsing.
fn test_invitee_pubkey_hex() -> String {
    hex::encode([0xABu8; 32])
}

fn signed_invite_token_for_with_nonce(invitee_pubkey: [u8; 32], nonce: [u8; 16]) -> String {
    let unsigned = UnsignedBitSovInvite {
        version: 1,
        inviter_pubkey: [0x11; 32],
        invitee_pubkey,
        expiry_unix: now_unix() + 3600,
        channel_size_hint_sats: Some(42_000),
        addr: String::new(),
        max_fee_rate_sat_per_vb: None,
        channel_open_intent_expiry_unix: None,
        nonce,
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    let signed = BitSovInvite::sign(
        UnsignedBitSovInvite {
            inviter_pubkey: signer.verifying_key().to_bytes(),
            ..unsigned
        },
        &signer,
    )
    .expect("sign invite");
    let bytes = serde_json::to_vec(&signed).expect("serialize invite");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn signed_invite_token_for(invitee_pubkey: [u8; 32]) -> String {
    signed_invite_token_for_with_nonce(invitee_pubkey, [0x22; 16])
}

/// Legacy `/api/v1/invite/redeem` is gone (410). Canonical BitSovInvite accept is `/invites/accept`.
#[tokio::test]
async fn legacy_redeem_is_gone_even_for_canonical_bitsov_invite() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));

    let bitsov_token = signed_invite_token_for([0xAB; 32]);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invite/redeem")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "invite": bitsov_token }).to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::GONE);
    let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "legacy_invite_removed");
}

#[tokio::test]
async fn issue_invite_happy_path() {
    let state = test_state();
    let auth = auth_header(&state);
    let storage = Arc::clone(&state.storage);
    let inviter_pubkey = state.identity.ed25519_verifying_key().to_bytes();
    let app = build_router(Arc::clone(&state));

    let expiry = now_unix() + 3600; // 1 hour from now
    let invitee_hex = test_invitee_pubkey_hex();

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": invitee_hex,
                "expiry_unix": expiry,
                "channel_size_hint_sats": 50_000u32,
                "addr": TEST_INVITER_ADDR,
                "max_fee_rate_sat_per_vb": 42u32,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    let invite_id = json["invite_id"].as_str().expect("invite_id present");
    let token_b64 = json["invite_token_b64"]
        .as_str()
        .expect("invite_token_b64 present");
    let invite_link = json["invite_link"].as_str().expect("invite_link present");
    assert!(invite_link.starts_with("bitsov://invite/"));
    assert!(invite_link.ends_with(token_b64));

    // Decode the token and verify the signature with the inviter's pubkey.
    let invite_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token_b64)
        .expect("base64 decode");
    let invite: BitSovInvite = serde_json::from_slice(&invite_json).expect("parse invite");

    assert_eq!(invite.version, 2);
    assert_eq!(invite.inviter_pubkey, inviter_pubkey);
    assert_eq!(invite.expiry_unix, expiry);
    assert_eq!(invite.channel_size_hint_sats, Some(50_000));
    assert_eq!(invite.addr, TEST_INVITER_ADDR);
    assert_eq!(invite.max_fee_rate_sat_per_vb, Some(42));
    assert_eq!(invite.channel_open_intent_expiry_unix, Some(expiry));

    // Signature verifies against the inviter's pubkey.
    let vkey = VerifyingKey::from_bytes(&inviter_pubkey).unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&invite.signature);
    let canonical = invite.canonical_bytes().expect("canonical_bytes ok");
    vkey.verify(&canonical, &signature)
        .expect("signature valid");

    // verify() against now must succeed (expiry > now, signature valid, version supported)
    invite.verify(now_unix()).expect("invite verifies");

    // Storage round-trip: find_invite_issued returns the row we just persisted.
    let id = uuid::Uuid::parse_str(invite_id).expect("uuid parse");
    let stored = storage
        .find_invite_issued(&id)
        .await
        .expect("storage query ok")
        .expect("row present");
    assert_eq!(stored.invitee_pubkey, [0xABu8; 32]);
    assert_eq!(stored.expiry_unix, expiry);
    assert_eq!(stored.state, InviteState::Pending);
    assert_eq!(stored.channel_size_hint_sats, Some(50_000));
    assert_eq!(stored.addr, TEST_INVITER_ADDR);
    assert_eq!(stored.max_fee_rate_sat_per_vb, Some(42));
    assert_eq!(stored.channel_open_intent_expiry_unix, Some(expiry));
}

#[tokio::test]
async fn invite_capabilities_reports_v2_ready() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));

    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/invites/capabilities")
        .header("authorization", &auth)
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["default_version"], 2);
    assert_eq!(json["invite_v2_runtime_ready"], true);
    assert_eq!(json["invite_v2_storage_ready"], true);
    assert_eq!(json["invite_v2_ready"], true);
    assert_eq!(json["addr_column"], true);
    assert_eq!(json["max_fee_rate_sat_per_vb_column"], true);
    assert_eq!(json["channel_open_intent_expiry_unix_column"], true);
}

#[tokio::test]
async fn issue_invite_rejects_when_v2_storage_not_ready() {
    let base = test_state();
    let state = Arc::new(konsensus_api::state::AppState {
        storage: Arc::new(MemStorage::new_v1_only()),
        ..(*base).clone()
    });
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": test_invitee_pubkey_hex(),
                "expiry_unix": now_unix() + 3600,
                "channel_size_hint_sats": 50_000u32,
                "addr": TEST_INVITER_ADDR,
                "max_fee_rate_sat_per_vb": 42u32,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["error"]
        .as_str()
        .unwrap()
        .contains("invite v2 unavailable"));
}

#[tokio::test]
async fn issue_invite_rejects_self_invite_pubkey() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));
    let self_pubkey_hex = hex::encode(state.identity.ed25519_verifying_key().to_bytes());

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": self_pubkey_hex,
                "expiry_unix": now_unix() + 3600,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue_invite_rate_limited_per_auth_user() {
    let state = test_state();
    let auth = format!(
        "Bearer {}",
        konsensus_api::auth::create_token(
            &format!("rate-limit-user-{}", uuid::Uuid::new_v4()),
            &state.jwt_secret,
            konsensus_api::auth::Scope::all(),
        )
        .expect("token")
    );
    let app = build_router(Arc::clone(&state));
    let expiry = now_unix() + 3600;

    for i in 0..10u8 {
        let invitee_hex = hex::encode([i; 32]);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/invites")
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "invitee_pubkey": invitee_hex,
                    "expiry_unix": expiry,
                    "addr": TEST_INVITER_ADDR,
                })
                .to_string(),
            ))
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": hex::encode([0xFEu8; 32]),
                "expiry_unix": expiry,
                "addr": TEST_INVITER_ADDR,
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn issue_invite_rejects_invalid_hex_pubkey() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(state);

    let expiry = now_unix() + 3600;

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": "not-valid-hex-XYZ",
                "expiry_unix": expiry,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue_invite_rejects_wrong_length_pubkey() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(state);

    let expiry = now_unix() + 3600;
    // Valid hex but only 16 bytes (32 chars), not 32 bytes (64 chars).
    let short_hex = hex::encode([0xCDu8; 16]);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": short_hex,
                "expiry_unix": expiry,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue_invite_rejects_expired_expiry() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(state);

    let past_expiry = now_unix().saturating_sub(60); // 1 minute ago

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": test_invitee_pubkey_hex(),
                "expiry_unix": past_expiry,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue_invite_rejects_expiry_too_far_in_future() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(state);

    // Beyond MAX_INVITE_LIFETIME_SECS (30 days).
    let too_far_expiry = now_unix() + 31 * 24 * 3600;

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": test_invitee_pubkey_hex(),
                "expiry_unix": too_far_expiry,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issue_invite_requires_auth() {
    let state = test_state();
    let app = build_router(state);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": test_invitee_pubkey_hex(),
                "expiry_unix": now_unix() + 3600,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    // No bearer header → auth rejects.
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invites_auto_whitelist() {
    let state = test_state();
    let auth = auth_header(&state);
    let storage = Arc::clone(&state.storage);
    let app = build_router(Arc::clone(&state));

    let expiry = now_unix() + 3600;
    let invitee_bytes = [0xABu8; 32];
    let invitee_hex = hex::encode(invitee_bytes);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": invitee_hex,
                "expiry_unix": expiry,
                "addr": TEST_INVITER_ADDR,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let invite_id = uuid::Uuid::parse_str(json["invite_id"].as_str().unwrap()).unwrap();

    let invitee_node_id = NodeId::from_bytes(invitee_bytes);
    let whitelisted = storage
        .get_peer(&invitee_node_id)
        .await
        .unwrap()
        .expect("invitee should be pre-whitelisted on invite issuance");
    assert_eq!(whitelisted.metadata["invite_ref"], invite_id.to_string());
    assert_eq!(whitelisted.metadata["whitelist_source"], "invite");
}

#[tokio::test]
async fn invites_auto_whitelist_atomic() {
    let storage = Arc::new(MemStorage::new());
    storage.fail_next_whitelist_write();
    let state = test_state_with_storage(Arc::clone(&storage) as Arc<dyn Storage>);
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));

    let expiry = now_unix() + 3600;
    let invitee_bytes = [0xCDu8; 32];
    let invitee_hex = hex::encode(invitee_bytes);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": invitee_hex,
                "expiry_unix": expiry,
                "addr": TEST_INVITER_ADDR,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let invites = storage.list_invites_issued().await.expect("list invites");
    assert!(
        invites.is_empty(),
        "invite row must be rolled back when whitelist write fails"
    );
}

#[tokio::test]
async fn invites_reissue_rejected_while_pending() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));

    let expiry = now_unix() + 3600;
    let invitee_hex = test_invitee_pubkey_hex();
    let mk_req = || {
        Request::builder()
            .method("POST")
            .uri("/api/v1/invites")
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "invitee_pubkey": invitee_hex,
                    "expiry_unix": expiry,
                    "addr": TEST_INVITER_ADDR,
                })
                .to_string(),
            ))
            .unwrap()
    };

    let first = app.clone().oneshot(mk_req()).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let second = app.oneshot(mk_req()).await.unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(second.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["error"]
        .as_str()
        .unwrap()
        .contains("pending invite already exists"));
}

#[tokio::test]
async fn invites_accept_happy_path() {
    let state = test_state();
    let auth = auth_header(&state);
    let storage = Arc::clone(&state.storage);
    let app = build_router(Arc::clone(&state));
    let token = signed_invite_token_for(state.identity.ed25519_verifying_key().to_bytes());

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites/accept")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let inviter_hex = json["inviter_pubkey"].as_str().expect("inviter_pubkey");
    assert_eq!(json["channel_size_hint"], 42_000);

    let inviter = NodeId::from_hex(inviter_hex).expect("valid inviter hex");
    let peer = storage.get_peer(&inviter).await.expect("storage ok");
    assert!(
        peer.is_some(),
        "inviter should be persisted as whitelisted peer"
    );
}

#[tokio::test]
async fn invites_accept_adds_inviter_to_gate_whitelist() {
    // P3-2 regression: the PaymentGate reads its whitelist from the in-memory
    // PeerRegistry. Accepting an invite must place the inviter there, or the
    // invited peer connects but every message is rejected NotWhitelisted.
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));
    let token = signed_invite_token_for(state.identity.ed25519_verifying_key().to_bytes());

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites/accept")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "token": token }).to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let inviter = NodeId::from_hex(json["inviter_pubkey"].as_str().expect("inviter_pubkey"))
        .expect("valid inviter hex");

    let registry = state.peer_registry.read().await;
    assert!(
        registry.whitelist().contains(&inviter),
        "inviter must be in the PeerRegistry the PaymentGate reads (P3-2)"
    );
}

#[tokio::test]
async fn invites_accept_rejects_wrong_invitee() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));
    let token = signed_invite_token_for([0x99; 32]);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites/accept")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token,
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "wrong invitee");
}

#[tokio::test]
async fn invites_accept_replay_is_convergent_and_restores_derived_state() {
    let state = test_state();
    let auth = auth_header(&state);
    let app = build_router(Arc::clone(&state));
    let token = signed_invite_token_for(state.identity.ed25519_verifying_key().to_bytes());

    let mk_req = || {
        Request::builder()
            .method("POST")
            .uri("/api/v1/invites/accept")
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token,
                })
                .to_string(),
            ))
            .unwrap()
    };

    let resp1 = app.clone().oneshot(mk_req()).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(resp1.into_body(), 65536)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let inviter = NodeId::from_hex(json["inviter_pubkey"].as_str().expect("inviter_pubkey"))
        .expect("valid inviter hex");

    // Simulate a crash/lost response after the authority row committed but
    // before all derived runtime state was finalized.
    state.storage.delete_peer(&inviter).await.expect("delete peer");
    {
        let mut registry = state.peer_registry.write().await;
        registry.remove(&inviter);
    }
    state
        .storage
        .upsert_onboarding_state(&OnboardingStateRecord {
            invite_id: None,
            inviter_pubkey: None,
            inviter_ln_pubkey: None,
            current_step: "connecting".into(),
            tier: None,
            funding_address: None,
            funding_amount_sats_required: None,
            funding_amount_sats_received: 0,
            last_poll_at: None,
            funding_evidence: None,
        })
        .await
        .expect("overwrite onboarding state");
    assert!(state
        .storage
        .get_peer(&inviter)
        .await
        .expect("get peer")
        .is_none());
    assert!(!state
        .peer_registry
        .read()
        .await
        .whitelist()
        .contains(&inviter));

    let resp2 = app.clone().oneshot(mk_req()).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::ACCEPTED);
    let body = axum::body::to_bytes(resp2.into_body(), 65536)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["inviter_pubkey"].as_str().expect("inviter_pubkey"),
        inviter.to_hex()
    );
    assert!(state
        .storage
        .get_peer(&inviter)
        .await
        .expect("get peer")
        .is_some());
    assert!(state
        .peer_registry
        .read()
        .await
        .whitelist()
        .contains(&inviter));
    assert_eq!(
        state
            .storage
            .get_onboarding_state()
            .await
            .expect("get onboarding")
            .expect("onboarding state")
            .inviter_pubkey,
        Some(*inviter.as_bytes())
    );

    let advanced_onboarding = OnboardingStateRecord {
        invite_id: None,
        inviter_pubkey: Some(*inviter.as_bytes()),
        inviter_ln_pubkey: Some("ln-node".into()),
        current_step: "funding".into(),
        tier: Some("full".into()),
        funding_address: Some("bcrt1testfundingaddress".into()),
        funding_amount_sats_required: Some(25_000),
        funding_amount_sats_received: 12_345,
        last_poll_at: Some(123),
        funding_evidence: Some("operator-observed".into()),
    };
    state
        .storage
        .upsert_onboarding_state(&advanced_onboarding)
        .await
        .expect("advance onboarding state");

    let resp3 = app.oneshot(mk_req()).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::ACCEPTED);
    assert_eq!(
        state
            .storage
            .get_onboarding_state()
            .await
            .expect("get onboarding")
            .expect("onboarding state"),
        advanced_onboarding
    );
}

#[tokio::test]
async fn invites_accept_rate_limit() {
    let state = test_state();
    let auth = format!(
        "Bearer {}",
        konsensus_api::auth::create_token(
            &format!("accept-rate-limit-user-{}", uuid::Uuid::new_v4()),
            &state.jwt_secret,
            konsensus_api::auth::Scope::all(),
        )
        .expect("token")
    );
    let app = build_router(Arc::clone(&state));
    let invitee = state.identity.ed25519_verifying_key().to_bytes();

    for i in 0..10u8 {
        let mut nonce = [0u8; 16];
        nonce[0] = i;
        let token = signed_invite_token_for_with_nonce(invitee, nonce);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/invites/accept")
            .header("authorization", &auth)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token,
                })
                .to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    let mut nonce = [0u8; 16];
    nonce[0] = 0xFE;
    let token = signed_invite_token_for_with_nonce(invitee, nonce);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/invites/accept")
        .header("authorization", &auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token,
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers().get("retry-after").unwrap(), "60");
}

#[tokio::test]
async fn sqlite_invites_round_trip_preserves_numeric_and_state_fields() {
    let storage = SqliteStorage::in_memory().await.expect("sqlite in-memory");
    let id = uuid::Uuid::new_v4();
    let record = InviteIssuedRecord {
        id,
        invitee_pubkey: [0x42u8; 32],
        expiry_unix: 1_893_456_789,
        channel_size_hint_sats: Some(21_000_000),
        addr: TEST_INVITER_ADDR.to_string(),
        max_fee_rate_sat_per_vb: Some(50),
        channel_open_intent_expiry_unix: Some(1_893_456_000),
        nonce: [0x99u8; 16],
        state: InviteState::Pending,
        created_at: 1_893_400_000,
        accepted_at: Some(1_893_400_100),
        revoked_at: None,
    };

    storage
        .add_invite_issued(&record)
        .await
        .expect("insert invite record");
    let loaded = storage
        .find_invite_issued(&id)
        .await
        .expect("query invite record")
        .expect("row exists");

    assert_eq!(loaded, record);
}

#[tokio::test]
async fn issued_invite_promotes_live_handshake_whitelist_without_restart() {
    use konsensus_core::{identity::NodeIdentity, traits::transport::MessageTransport};
    use konsensus_message::transport::ControlEvent;
    use konsensus_message::wire::Frame;
    use konsensus_message::{NoiseTransport, ReachabilityMode, TransportConfig};
    let mut state = (*test_state()).clone();
    let config = TransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admission_mode: ReachabilityMode::PriceOpen,
        ..Default::default()
    };
    let hub = Arc::new(NoiseTransport::new(state.identity.clone(), config.clone()));
    hub.start_listener().await.unwrap();
    let (_, identity) = NodeIdentity::generate().unwrap();
    let newcomer_id = *identity.node_id();
    let newcomer = NoiseTransport::new(Arc::new(identity), config);
    newcomer
        .connect(
            state.identity.node_id(),
            &hub.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    async fn privileged(hub: &NoiseTransport, newcomer: &NoiseTransport, id: &NodeId) -> bool {
        newcomer
            .send_frame(
                id,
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
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(ControlEvent::LightningInfoReceived { privileged, .. }) =
                    hub.recv_control().await
                {
                    return privileged;
                }
            }
        })
        .await
        .unwrap()
    }
    assert!(!privileged(&hub, &newcomer, state.identity.node_id()).await);
    state.transport = hub.clone();
    let state = Arc::new(state);
    let auth = auth_header(&state);
    let response=build_router(state.clone()).oneshot(Request::builder().method("POST").uri("/api/v1/invites")
        .header("authorization",auth).header("content-type","application/json")
        .body(Body::from(serde_json::json!({"invitee_pubkey":newcomer_id.to_hex(),"expiry_unix":now_unix()+3600,"addr":TEST_INVITER_ADDR}).to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(privileged(&hub, &newcomer, state.identity.node_id()).await);
    newcomer.disconnect(state.identity.node_id()).await.unwrap();
}

/// A version 2 invite from `inviter`, reachable at `addr`, for `invitee`.
fn invite_token_from(
    inviter: &konsensus_core::identity::NodeIdentity,
    addr: String,
    invitee_pubkey: [u8; 32],
    nonce: [u8; 16],
) -> String {
    let signed = BitSovInvite::sign(
        UnsignedBitSovInvite {
            version: 2,
            inviter_pubkey: inviter.ed25519_verifying_key().to_bytes(),
            invitee_pubkey,
            expiry_unix: now_unix() + 3600,
            channel_size_hint_sats: None,
            addr,
            max_fee_rate_sat_per_vb: Some(10),
            channel_open_intent_expiry_unix: Some(now_unix() + 3600),
            nonce,
        },
        inviter.ed25519_signing_key(),
    )
    .expect("sign invite");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&signed).expect("serialize invite"))
}

async fn accept(state: &Arc<konsensus_api::AppState>, token: String) -> StatusCode {
    // Its own caller: the accept limit is per caller and shared by this file.
    let auth = format!(
        "Bearer {}",
        konsensus_api::auth::create_token(
            &format!("accept-dial-user-{}", uuid::Uuid::new_v4()),
            &state.jwt_secret,
            konsensus_api::auth::Scope::all(),
        )
        .expect("token")
    );
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/invites/accept")
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::json!({ "token": token }).to_string()))
        .unwrap();
    build_router(state.clone()).oneshot(request).await.unwrap().status()
}

/// Accepting an invite is the owner's decision to connect: the invitee dials
/// the inviter itself. Both ends are real transports in the default
/// (whitelist) admission mode; nobody calls `peers/{id}/connect`.
#[tokio::test]
async fn accepting_an_invite_dials_the_inviter_at_once() {
    use konsensus_core::{identity::NodeIdentity, traits::transport::MessageTransport};
    use konsensus_message::{NoiseTransport, TransportConfig};
    let config = TransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let mut state = (*test_state()).clone();
    let invitee_id = *state.identity.node_id();
    let (_, inviter_identity) = NodeIdentity::generate().unwrap();
    let inviter_identity = Arc::new(inviter_identity);
    let inviter_id = *inviter_identity.node_id();
    let inviter = Arc::new(NoiseTransport::new(inviter_identity.clone(), config.clone()));
    inviter.start_listener().await.unwrap();
    // What issuing the invite does on the inviter.
    inviter.add_to_whitelist(&invitee_id).await;
    let invitee = Arc::new(NoiseTransport::new(state.identity.clone(), config));
    state.transport = invitee.clone();
    let state = Arc::new(state);
    let token = invite_token_from(
        &inviter_identity,
        inviter.listen_addr().unwrap().to_string(),
        state.identity.ed25519_verifying_key().to_bytes(),
        [0x51; 16],
    );

    assert_eq!(accept(&state, token.clone()).await, StatusCode::ACCEPTED);
    let both_connected = || async {
        invitee.is_connected(&inviter_id).await && inviter.is_connected(&invitee_id).await
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !both_connected().await {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the invitee dialed the inviter after the accept");

    // A replayed accept converges on the one live connection.
    assert_eq!(accept(&state, token).await, StatusCode::ACCEPTED);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(both_connected().await);
    assert_eq!(invitee.connected_peers().await, vec![inviter_id]);
    assert_eq!(inviter.connected_peers().await, vec![invitee_id]);
    invitee.disconnect(&inviter_id).await.unwrap();
}

/// The accept is committed before the dial and does not wait for it: an
/// inviter that is not reachable right now still has its invite accepted.
#[tokio::test]
async fn accepting_an_invite_does_not_wait_for_an_unreachable_inviter() {
    use konsensus_core::identity::NodeIdentity;
    use konsensus_message::{NoiseTransport, TransportConfig};
    let mut state = (*test_state()).clone();
    let (_, inviter_identity) = NodeIdentity::generate().unwrap();
    let inviter_id = *inviter_identity.node_id();
    // A port that was free a moment ago: nothing listens on it.
    let closed = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().to_string()
    };
    state.transport = Arc::new(NoiseTransport::new(
        state.identity.clone(),
        TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    ));
    let state = Arc::new(state);
    let token = invite_token_from(
        &inviter_identity,
        closed.clone(),
        state.identity.ed25519_verifying_key().to_bytes(),
        [0x52; 16],
    );
    let started = std::time::Instant::now();
    assert_eq!(accept(&state, token).await, StatusCode::ACCEPTED);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let peer = state.storage.get_peer(&inviter_id).await.unwrap().expect("inviter kept");
    assert_eq!(peer.address.as_deref(), Some(closed.as_str()));
    assert!(state.peer_registry.read().await.get(&inviter_id).is_some());
}

/// Its own caller, so the per-caller issue limit this file shares never trips.
fn own_auth(state: &konsensus_api::AppState) -> String {
    let user = format!("invite-cancel-user-{}", uuid::Uuid::new_v4());
    let token = konsensus_api::auth::create_token(
        &user,
        &state.jwt_secret,
        konsensus_api::auth::Scope::all(),
    )
    .expect("token");
    format!("Bearer {token}")
}

fn issue_request(auth: &str, invitee: [u8; 32]) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/invites")
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "invitee_pubkey": hex::encode(invitee),
                "expiry_unix": now_unix() + 3600,
                "addr": TEST_INVITER_ADDR,
            })
            .to_string(),
        ))
        .unwrap()
}

fn cancel_request(auth: &str, id: uuid::Uuid) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/invites/{id}"))
        .header("authorization", auth)
        .body(Body::empty())
        .unwrap()
}

async fn json_of(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// A cancel that arrives while the invite is still being issued waits for it,
/// then takes the admission back: a revoked invite never leaves its node admitted.
#[tokio::test]
async fn a_cancel_while_issuing_leaves_the_node_out() {
    let storage = Arc::new(MemStorage::new());
    let gate = Arc::new(PeerWriteGate::default());
    *storage.invite_store_gate.lock().unwrap() = Some(gate.clone());
    let state = test_state_with_storage(Arc::clone(&storage) as Arc<dyn Storage>);
    let auth = own_auth(&state);
    let invitee = [0xC1u8; 32];
    let node = NodeId::from_bytes(invitee);

    let issuing =
        tokio::spawn(build_router(Arc::clone(&state)).oneshot(issue_request(&auth, invitee)));
    // The invite and its contact are stored; the issue has not finished.
    gate.entered.notified().await;
    let id = storage.list_invites_issued().await.unwrap()[0].id;
    let mut cancelling =
        tokio::spawn(build_router(Arc::clone(&state)).oneshot(cancel_request(&auth, id)));
    // Unordered, the cancel finishes in here and the issue then re-admits.
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut cancelling).await;
    gate.release.notify_one();
    assert_eq!(issuing.await.unwrap().unwrap().status(), StatusCode::OK);
    let cancelled = match early {
        Ok(done) => done,
        Err(_) => cancelling.await,
    };
    let (status, body) = json_of(cancelled.unwrap().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"revoked": true, "contact_removed": true})
    );

    assert!(
        !state.peer_registry.read().await.whitelist().contains(&node),
        "revoked but admitted"
    );
    assert!(
        storage.get_peer(&node).await.unwrap().is_none(),
        "nor after a restart"
    );
    assert_eq!(
        storage.list_invites_issued().await.unwrap()[0].state,
        InviteState::Revoked
    );
}

/// A node this one accepted an invite from, stored without an address because
/// that invite named none, is a contact the invite back did not make:
/// cancelling the invite back keeps it, now and after a restart.
#[tokio::test]
async fn cancelling_an_invite_back_keeps_the_contact_from_an_accepted_invite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.db");
    let storage = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let state = test_state_with_storage(Arc::clone(&storage) as Arc<dyn Storage>);
    let auth = own_auth(&state);

    let token = signed_invite_token_for(state.identity.ed25519_verifying_key().to_bytes());
    assert_eq!(accept(&state, token).await, StatusCode::ACCEPTED);
    let inviter = NodeId::from_bytes(
        ed25519_dalek::SigningKey::from_bytes(&[0x33; 32])
            .verifying_key()
            .to_bytes(),
    );
    let contact = storage
        .get_peer(&inviter)
        .await
        .unwrap()
        .expect("accepted contact");
    assert!(contact.address.is_none());

    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(issue_request(&auth, *inviter.as_bytes()))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = uuid::Uuid::parse_str(body["invite_id"].as_str().unwrap()).unwrap();
    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(cancel_request(&auth, id))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"revoked": true, "contact_removed": false})
    );
    assert!(state
        .peer_registry
        .read()
        .await
        .whitelist()
        .contains(&inviter));

    storage.pool().close().await;
    let reopened = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    assert!(
        reopened.get_peer(&inviter).await.unwrap().is_some(),
        "kept after a restart"
    );
    let issued = reopened.find_invite_issued(&id).await.unwrap().unwrap();
    assert_eq!(issued.state, InviteState::Revoked);
}

/// A node that has completed a handshake once keeps its place when the invite
/// that admitted it is cancelled, also while it is offline.
#[tokio::test]
async fn cancelling_keeps_a_node_that_has_connected_once() {
    let state = test_state();
    let auth = own_auth(&state);
    let invitee = [0xC2u8; 32];
    let node = NodeId::from_bytes(invitee);
    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(issue_request(&auth, invitee))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = uuid::Uuid::parse_str(body["invite_id"].as_str().unwrap()).unwrap();
    // As the node records the first handshake; the link is down again now.
    let mut contact = state.storage.get_peer(&node).await.unwrap().unwrap();
    contact.last_seen = Some("2026-12-22T06:00:00.000000Z".into());
    state.storage.upsert_peer(&contact).await.unwrap();

    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(cancel_request(&auth, id))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"revoked": true, "contact_removed": false})
    );
    assert!(state.peer_registry.read().await.whitelist().contains(&node));
    assert!(state.storage.get_peer(&node).await.unwrap().is_some());
}

/// Two issues for one node at once: only one stores a pending invite.
#[tokio::test]
async fn two_issues_for_one_node_at_once_store_one_invite() {
    let storage = Arc::new(MemStorage::new());
    let gate = Arc::new(PeerWriteGate::default());
    *storage.invite_caps_gate.lock().unwrap() = Some(gate.clone());
    let state = test_state_with_storage(Arc::clone(&storage) as Arc<dyn Storage>);
    let auth = own_auth(&state);
    let invitee = [0xC3u8; 32];

    // The first is past its early check, parked before it stores.
    let first =
        tokio::spawn(build_router(Arc::clone(&state)).oneshot(issue_request(&auth, invitee)));
    gate.entered.notified().await;
    let second = build_router(Arc::clone(&state))
        .oneshot(issue_request(&auth, invitee))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    gate.release.notify_one();
    let first = first.await.unwrap().unwrap();
    assert_eq!(first.status(), StatusCode::CONFLICT);
    let pending = storage
        .list_invites_issued()
        .await
        .unwrap()
        .into_iter()
        .filter(|invite| invite.state == InviteState::Pending)
        .count();
    assert_eq!(pending, 1);
}

/// A stranger already connected when it is invited is promoted without a new
/// handshake. It has connected, so a cancel after it went offline keeps it.
#[tokio::test]
async fn cancelling_keeps_a_stranger_that_was_connected_when_invited() {
    let invitee = [0xC4u8; 32];
    let node = NodeId::from_bytes(invitee);
    let mut state = test_state();
    let transport = Arc::new(ConnectedStubTransport::answering(vec![node], &state));
    Arc::get_mut(&mut state).unwrap().transport = transport.clone();
    let auth = own_auth(&state);
    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(issue_request(&auth, invitee))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = uuid::Uuid::parse_str(body["invite_id"].as_str().unwrap()).unwrap();
    transport.connected.lock().unwrap().remove(&node);

    let (status, body) = json_of(
        build_router(Arc::clone(&state))
            .oneshot(cancel_request(&auth, id))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"revoked": true, "contact_removed": false})
    );
    assert!(state.peer_registry.read().await.whitelist().contains(&node));
    let contact = state.storage.get_peer(&node).await.unwrap().unwrap();
    assert!(contact.last_seen.is_some());
}
