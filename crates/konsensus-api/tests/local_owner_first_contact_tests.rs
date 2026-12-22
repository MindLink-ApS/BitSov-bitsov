//! An app on the same machine as its own box (`--local-owner-device`): paired
//! over loopback, metered, no spend scope of its own, and its device key the
//! box's only owner device, enrolled at setup. It approves its own marked
//! operations on the local API with that key, and nobody else can.
#![allow(dead_code)]
mod common;
#[path = "common/local_owner.rs"]
mod local_owner;
use axum::http::StatusCode;
use common::*;
use ed25519_dalek::SigningKey;
use konsensus_api::{pairing, state::AppState};
use konsensus_core::NodeIdentity;
use local_owner::*;
use ring::signature::KeyPair;
use serde_json::{json, Value};
use std::sync::Arc;

/// A stranger that quotes 2,000 msat admission and 2,000 msat message, and
/// opens a session once it was paid.
struct Stranger {
    id: String,
    wallet: Arc<konsensus_lightning::shared_mock::SharedMockProvider>,
    handshake: tokio::task::JoinHandle<()>,
}

fn meet_a_stranger(mac: &mut Mac) -> Stranger {
    use konsensus_core::traits::lightning::LightningProvider;
    use konsensus_lightning::shared_mock::SharedMockProvider;
    let path = mac.dir.path().join("lightning.db");
    let wallet = Arc::new(SharedMockProvider::new(&path, "sender", 100_000).unwrap());
    let receiver = Arc::new(SharedMockProvider::new(&path, "receiver", 0).unwrap());
    let (_, identity) = NodeIdentity::generate().unwrap();
    let peer = *identity.node_id();
    let target = receiver.clone();
    let transport = ConnectedStubTransport::answering(vec![peer], &mac.state).with_invoice_responder(
        move |request_id, _hint| {
            let invoice = futures::executor::block_on(target.create_invoice(
                2000,
                &format!("konsensus:{request_id}:message=2000"),
                55,
            ))
            .unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                recipient: peer,
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
            })
        },
    );
    mac.state = Arc::new(AppState {
        lightning: wallet.clone(),
        transport: Arc::new(transport),
        ..(*mac.state).clone()
    });
    let sessions = mac.state.session_manager.clone();
    let handshake = tokio::spawn(async move {
        loop {
            if receiver.get_balance_msat().await.unwrap() > 0 {
                let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
                sessions
                    .initiate_session(&peer, &target.prekey_bundle().await)
                    .await
                    .unwrap();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });
    Stranger { id: peer.to_hex(), wallet, handshake }
}

fn hello(recipient: &str) -> Value {
    json!({"recipient":recipient,"kind":0,"plaintext":"hello","max_total_msat":4000,"max_routing_fee_msat":0})
}

/// The credential setup leaves: read and receive scopes, one owner device.
#[tokio::test]
async fn setup_leaves_a_paired_app_without_spend_or_admin() {
    let mac = Mac::new().await;
    let (token, scopes) = mac.token_for(&mac.client, MAC).await;
    assert_eq!(scopes, ["read", "wallet_read", "messages_read", "receive"]);
    assert_eq!(mac.svc.owner_device_count(), 1);
    assert_eq!(mac.svc.device_keys()[0].enrolled_by, "local_first_run");
    let (_, keys) = mac.call(&token, "GET", "/api/v1/pair/device-keys", json!(null)).await;
    assert_eq!(keys["local_owner_device"], true);
    assert_eq!(keys["device_approvals"], "enabled");
    assert!(keys["self_approval_cooldown_until"].is_null(), "{keys}");
    // Invites and peers stay with the owner's own credential.
    for (path, body) in [
        ("/api/v1/invites", json!({"invitee_pubkey":PEER,"expiry_unix":1,"channel_size_hint_sats":1,"addr":"a:1"})),
        ("/api/v1/invites/accept", json!({"token":"x"})),
        ("/api/v1/peers", json!({"node_id":PEER,"addr":"a:1"})),
    ] {
        let (status, body) = mac.call(&token, "POST", path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
    }
    let (_, status) = mac.call(&token, "GET", "/api/v1/status", json!(null)).await;
    assert!(status["api_capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("owner_device_approval_local_self_v1")));
}

/// Budget once, then one signature for a new contact, all on the local API.
#[tokio::test(start_paused = true)]
async fn one_signed_approval_sends_the_first_message() {
    use konsensus_core::traits::lightning::LightningProvider;
    let mut mac = Mac::new().await.with_window().await;
    let friend = meet_a_stranger(&mut mac);
    let token = mac.token().await;
    let compose = |body| mac.call(&token, "POST", "/api/v1/messages/compose", body);

    let (status, body) = compose(hello(&friend.id)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact", "{body}");
    let op = mac.ask_ok(first_contact(&friend.id, 4000)).await;
    assert_eq!(op["self_approval"], true);
    assert!(op["approval_message"].as_str().unwrap().ends_with("\nself_approval:true"));
    let (status, _) = compose(hello(&friend.id)).await;
    assert_eq!(status, StatusCode::CONFLICT, "a request alone pays nothing");
    assert_eq!(friend.wallet.get_balance_msat().await.unwrap(), 100_000);

    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "consumed");
    // Another contact gets nothing from it.
    let (status, body) = compose(hello(PEER)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(friend.wallet.get_balance_msat().await.unwrap(), 100_000);

    let (status, body) = compose(hello(&friend.id)).await;
    friend.handshake.abort();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 4000);
    assert_eq!(friend.wallet.get_balance_msat().await.unwrap(), 96_000);
    assert_eq!(mac.svc.grant_view_for(&mac.client).unwrap().used_msat, 4000);
    assert!(!mac.armed(&friend.id), "used once");
    let log = mac.audit();
    assert!(log.contains("pair.owner_approved") && log.contains("first_contact"), "{log}");
}

/// The same under a signed contact envelope instead of a weekly budget.
#[tokio::test]
async fn a_contact_envelope_carries_a_first_contact_too() {
    let mac = Mac::new().await;
    // No live grant yet: nothing to approve a contact under.
    let (status, body) = mac.ask(&mac.token().await, first_contact(PEER, 12_000)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let intent = pairing::RelationIntent {
        device_key_id: mac.key_id.clone(),
        peer: PEER.into(),
        level: 1,
        budget_msat: 200_000,
        per_act_max_msat: 12_000,
        window_secs: 86_400,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: "ab".repeat(16),
    };
    let epoch = mac.svc.device_keys_for(&mac.client)[0].epoch;
    let message = pairing::device::intent_message(&mac.svc.bound_fingerprint(), &mac.client, epoch, &intent);
    let (status, body) = mac
        .call(
            &mac.token().await,
            "POST",
            "/api/v1/pair/relation-intent",
            json!({"intent": intent, "signature": sign(&mac.device, &message)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Above the envelope's signed per-act maximum: refused, nothing armed.
    let above = mac.ask_ok(first_contact(PEER, 12_001)).await;
    let (status, body) = mac.approve(&above).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "per_call", "{body}");
    assert!(!mac.armed(PEER));
    let op = mac.ask_ok(first_contact(PEER, 12_000)).await;
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(mac.armed(PEER));
    assert!(!mac.armed(PEER), "one use");
}

/// The signature is the authority: the app's own token without it, or with
/// anything but the enrolled key over these exact bytes, arms nothing.
#[tokio::test]
async fn only_the_enrolled_keys_signature_over_these_bytes_approves() {
    let mac = Mac::new().await.with_window().await;
    let token = mac.token().await;
    let op = mac.ask_ok(first_contact(PEER, 4000)).await;
    let path = format!("/api/v1/pair/approval/{}/approve", op["op_id"].as_str().unwrap());
    let message = op["approval_message"].as_str().unwrap();

    let (status, _) = mac.call(&token, "POST", &path, json!({"approver_key_id": mac.key_id})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "a body without a signature");
    let (status, _) = mac.approve_as("", &op, &mac.key_id, &sign(&mac.device, message)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no paired token");
    let stranger = p256();
    let stranger_id = pairing::device::key_id_for(stranger.public_key().as_ref());
    let own = mac.key_id.as_str();
    for (what, key_id, signature) in [
        ("empty signature", own, String::new()),
        ("another key", own, sign(&stranger, message)),
        ("another key under its own id", stranger_id.as_str(), sign(&stranger, message)),
        ("another recipient", own, sign(&mac.device, &message.replace(PEER, &"bb".repeat(32)))),
        ("another amount", own, sign(&mac.device, &message.replace("max_total_msat:4000", "max_total_msat:9000"))),
        ("no self marker", own, sign(&mac.device, message.trim_end_matches("\nself_approval:true"))),
    ] {
        let (status, body) = mac.approve_as(&token, &op, key_id, &signature).await;
        assert!(
            matches!(status, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
            "{what}: {status} {body}"
        );
        assert!(!mac.armed(PEER), "{what}");
    }

    // The right one approves once; sent again it re-arms nothing, on this
    // operation or on a new one for the same contact.
    let signature = sign(&mac.device, message);
    let (status, body) = mac.approve_as(&token, &op, own, &signature).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(mac.armed(PEER));
    let next = mac.ask_ok(first_contact(PEER, 4000)).await;
    for op in [&op, &next] {
        let (status, body) = mac.approve_as(&token, op, own, &signature).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(!mac.armed(PEER));
    }
    assert!(!mac.audit().contains(&signature), "signatures are never logged");
}

/// Bad attempts never use up the owner's: a program holding the app's token
/// runs into its own limit, and the owner's signature still gets through.
#[tokio::test]
async fn failed_attempts_do_not_lock_the_owner_out() {
    let mac = Mac::new().await.with_window().await;
    let token = mac.token().await;
    let op = mac.ask_ok(first_contact(PEER, 4000)).await;
    let stranger = p256();
    let wrong = sign(&stranger, op["approval_message"].as_str().unwrap());
    let mut limited = false;
    for _ in 0..40 {
        let (status, body) = mac.approve_as(&token, &op, &mac.key_id, &wrong).await;
        match status {
            StatusCode::FORBIDDEN => assert!(!limited, "the limit holds once reached"),
            StatusCode::TOO_MANY_REQUESTS => limited = true,
            other => panic!("{other}: {body}"),
        }
        assert!(!mac.armed(PEER));
    }
    assert!(limited, "failed attempts are limited too");
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(mac.armed(PEER));
    assert_eq!(
        mac.approve_as(&token, &op, &mac.key_id, &wrong).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "a good signature does not reset the others' limit"
    );
}

/// 100 sats is the most a first contact may cover, whatever is signed.
#[tokio::test]
async fn a_first_contact_above_100_sats_is_not_even_a_request() {
    let mac = Mac::new().await.with_window().await;
    let (status, body) = mac.ask(&mac.token().await, first_contact(PEER, 100_001)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let op = mac.ask_ok(first_contact(PEER, 100_000)).await;
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(mac.armed(PEER));
}

/// Another program paired on the same machine: its requests are not marked,
/// and it can approve neither its own nor the owner app's.
#[tokio::test]
async fn another_locally_paired_client_gets_nothing() {
    let mac = Mac::new().await.with_window().await;
    mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let seed = [44; 32];
    let other = pair_locally(&mac.svc, "Other", seed, pairing::default_pairing_scopes());
    let (token, scopes) = mac.token_for(&other, seed).await;
    assert!(!scopes.iter().any(|s| s == "spend"));
    let (status, own) = mac.ask(&token, weekly()).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert!(own["self_approval"].is_null(), "{own}");
    let owners = mac.ask_ok(first_contact(PEER, 4000)).await;
    let key = p256();
    let key_id = pairing::device::key_id_for(key.public_key().as_ref());
    for op in [&own, &owners] {
        let message = op["approval_message"].as_str().unwrap();
        for (id, signature) in [
            (&key_id, sign(&key, message)),
            (&mac.key_id, sign(&key, message)),
            // Even holding a real owner signature, it is not that pairing.
            (&mac.key_id, sign(&mac.device, message)),
        ] {
            let (status, body) = mac.approve_as(&token, op, id, &signature).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        }
    }
    assert!(mac.svc.allowance_view(&other).is_none());
    assert!(mac.svc.grant_view_for(&other).is_none());
    assert!(!mac.armed(PEER));
    // Nor does the owner app approve the other's request here: that takes the
    // tunnel route, as before.
    let (status, body) = mac.approve(&own).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "self_approval_required", "{body}");
    assert!(mac.svc.allowance_view(&other).is_none());
}

/// With a second owner device nothing is self-approved, also when it was
/// enrolled after the request; and the pause after a key change holds here.
#[tokio::test]
async fn two_owner_devices_or_a_key_change_pause_refuse() {
    let mac = Mac::new().await.with_window().await;
    let contact = mac.ask_ok(first_contact(PEER, 4000)).await;
    let budget = mac.ask_ok(weekly()).await;
    let (other, other_key) = mac.second_owner_device().await;
    for op in [&contact, &budget] {
        assert_eq!(op["self_approval"], true);
        let (status, body) = mac.approve(op).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let unmarked = mac.ask_ok(weekly()).await;
    assert!(unmarked["self_approval"].is_null(), "{unmarked}");
    let (status, body) = mac.approve(&unmarked).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "self_approval_required", "{body}");
    assert!(!mac.armed(PEER));

    // One owner device again, inside the pause that change started.
    mac.svc.revoke_device_key(&other_key, Some(&other)).unwrap();
    assert_eq!(mac.svc.owner_device_count(), 1);
    let (status, body) = mac.approve(&budget).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "approval_key_cooldown", "{body}");
    assert!(!mac.armed(PEER));
}

/// Without `--local-owner-device` the local route approves nothing, also on
/// an owner-run start whose device approvals are on.
#[tokio::test]
async fn a_start_without_local_owner_device_refuses() {
    let mut mac = Mac::new().await;
    mac.start(false);
    let op = mac.ask_ok(weekly()).await;
    assert_eq!(op["self_approval"], true);
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "local_owner_device_required", "{body}");
    assert!(mac.svc.allowance_view(&mac.client).is_none());
}

/// A pairing that has a tunnel key keeps the tunnel rule: its approvals come
/// over its own Noise session, not over the local API.
#[tokio::test]
async fn a_pairing_with_a_tunnel_key_approves_only_over_its_tunnel() {
    let mac = Mac::new().await;
    mac.svc
        .create_ticket_remote_pairing(
            "This Mac",
            &hex::encode(SigningKey::from_bytes(&MAC).verifying_key().to_bytes()),
            &[7; 32],
        )
        .unwrap();
    let op = mac.ask_ok(weekly()).await;
    assert_eq!(op["self_approval"], true);
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "noise_required", "{body}");
    assert!(mac.svc.allowance_view(&mac.client).is_none());
}
