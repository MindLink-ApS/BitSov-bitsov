//! `proven_ln_pubkey` on `GET /api/v1/peers` and `GET /api/v1/peers/{id}`:
//! present only while the contact's identity-signed key (`peer_ln_pubkeys`,
//! verified) and the key's own proof naming that contact
//! (`peer_ln_key_proofs`) are both held and are the same key.
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_api::state::{AppState, PeerLightningKey};
use konsensus_core::types::NodeId;
use konsensus_message::PeerEntry;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

const ANNA: &str = "ab";
const BO: &str = "cd";

fn id(byte: &str) -> NodeId {
    NodeId::from_hex(&byte.repeat(32)).unwrap()
}

fn ln_key(byte: &str) -> String {
    format!("02{}", byte.repeat(32))
}

async fn add_contact(state: &AppState, byte: &str) {
    state.peer_registry.write().await.add(PeerEntry {
        node_id: id(byte),
        addr: "203.0.113.5:9735".parse().unwrap(),
        label: Some("Contact".into()),
        auto_connect: true,
    });
}

/// What a `LightningInfo` announcement leaves behind: the key map entry and,
/// when given, the proof map entry.
async fn announce(state: &AppState, byte: &str, key: PeerLightningKey, proof: Option<String>) {
    let mut keys = state.peer_ln_pubkeys.lock().await;
    let mut proofs = state.peer_ln_key_proofs.lock().await;
    keys.insert(id(byte), key);
    match proof {
        Some(proof) => {
            proofs.insert(id(byte), proof);
        }
        None => {
            proofs.remove(&id(byte));
        }
    }
}

async fn get(state: &Arc<AppState>, uri: &str) -> Value {
    let resp = common::test_router(Arc::clone(state))
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", common::auth_header(state))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// The contact's `proven_ln_pubkey` as both the list and the single-peer read
/// report it; they must agree. `None` when the field is absent.
async fn proven(state: &Arc<AppState>, byte: &str) -> Option<String> {
    let list = get(state, "/api/v1/peers").await;
    let in_list = list
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["node_id"] == byte.repeat(32))
        .expect("listed")
        .clone();
    let single = get(state, &format!("/api/v1/peers/{}", byte.repeat(32))).await;
    for peer in [&in_list, &single] {
        if let Some(value) = peer.get("proven_ln_pubkey") {
            assert!(value.is_string(), "present only as a key: {peer}");
        }
    }
    assert_eq!(
        in_list.get("proven_ln_pubkey"),
        single.get("proven_ln_pubkey")
    );
    in_list
        .get("proven_ln_pubkey")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[tokio::test]
async fn a_contact_with_no_announcement_has_no_proven_key() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    assert_eq!(proven(&state, ANNA).await, None);
}

#[tokio::test]
async fn a_claimed_key_alone_is_not_proven() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    // Announced without an identity signature.
    announce(&state, ANNA, PeerLightningKey::Unsigned, None).await;
    assert_eq!(proven(&state, ANNA).await, None);
    // A proof left from before cannot stand beside an unsigned key.
    announce(&state, ANNA, PeerLightningKey::Unsigned, Some(ln_key("11"))).await;
    assert_eq!(proven(&state, ANNA).await, None);
}

#[tokio::test]
async fn a_bound_key_without_its_proof_is_not_proven() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    announce(&state, ANNA, PeerLightningKey::Verified(ln_key("11")), None).await;
    assert_eq!(proven(&state, ANNA).await, None);
    // Bound only by an invoice's payee binding: not proven either.
    announce(
        &state,
        ANNA,
        PeerLightningKey::InvoiceBound(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, None);
}

#[tokio::test]
async fn a_bound_and_proven_key_is_reported() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, Some(ln_key("11")));
}

#[tokio::test]
async fn a_binding_and_a_proof_of_different_keys_are_not_proven() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("22")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, None);
}

/// Bo binds Anna's proven key to his own identity: Anna's key stays hers and
/// Bo gets nothing, because the proof he cannot make is what proves a key.
#[tokio::test]
async fn another_contacts_key_is_not_proven_for_this_contact() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    add_contact(&state, BO).await;
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    announce(&state, BO, PeerLightningKey::Verified(ln_key("11")), None).await;
    assert_eq!(proven(&state, ANNA).await, Some(ln_key("11")));
    assert_eq!(proven(&state, BO).await, None);
    // Nor a key proven for someone who is not a contact.
    let stranger = "ef";
    announce(
        &state,
        stranger,
        PeerLightningKey::Verified(ln_key("33")),
        Some(ln_key("33")),
    )
    .await;
    let list = get(&state, "/api/v1/peers").await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|p| p["proven_ln_pubkey"] != ln_key("33")),
        "{list}"
    );
}

#[tokio::test]
async fn a_new_key_is_reported_only_once_it_is_proven_too() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, Some(ln_key("11")));
    // Anna's box announces a new key with its binding but no proof yet: the
    // old key is no longer hers to name, and the new one is not proven.
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("22")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, None);
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("22")),
        Some(ln_key("22")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, Some(ln_key("22")));
    // A signed invoice that names yet another key replaces the bound key.
    state
        .peer_ln_pubkeys
        .lock()
        .await
        .insert(id(ANNA), PeerLightningKey::InvoiceBound(ln_key("44")));
    assert_eq!(proven(&state, ANNA).await, None);
}

/// Both maps live only in memory: after a restart the contact is listed again
/// from storage but nothing is proven until it announces itself again.
#[tokio::test]
async fn after_a_restart_nothing_is_proven_until_the_next_announcement() {
    let state = common::test_state();
    add_contact(&state, ANNA).await;
    announce(
        &state,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&state, ANNA).await, Some(ln_key("11")));

    let restarted = common::test_state_with_storage(Arc::clone(&state.storage));
    add_contact(&restarted, ANNA).await;
    assert_eq!(proven(&restarted, ANNA).await, None);
    announce(
        &restarted,
        ANNA,
        PeerLightningKey::Verified(ln_key("11")),
        Some(ln_key("11")),
    )
    .await;
    assert_eq!(proven(&restarted, ANNA).await, Some(ln_key("11")));
}
