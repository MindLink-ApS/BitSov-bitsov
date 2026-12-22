//! An app on the same machine as its own box creates, accepts and cancels
//! invites with the box's one owner device key: one signature, one act.
#![allow(dead_code)]
mod common;
#[path = "common/local_owner.rs"]
mod local_owner;
use axum::http::StatusCode;
use base64::Engine;
use common::*;
use ed25519_dalek::SigningKey;
use konsensus_api::pairing;
use konsensus_core::invite::{BitSovInvite, UnsignedBitSovInvite};
use konsensus_core::NodeId;
use local_owner::*;
use ring::signature::KeyPair;
use serde_json::{json, Value};

const ADDR: &str = "203.0.113.5:9735";

fn in_an_hour() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap() + 3_600
}

fn create(peer: &str, addr: &str, expiry_unix: u64) -> Value {
    json!({"kind":"invite_create","terms":{"invitee_pubkey":peer,"addr":addr,"expiry_unix":expiry_unix}})
}

fn accept(token: &str) -> Value {
    json!({"kind":"invite_accept","terms":{"token":token}})
}

fn cancel(id: &str) -> Value {
    json!({"kind":"invite_cancel","terms":{"invite_id":id}})
}

fn id_of(mac: &Mac) -> String {
    mac.state.identity.node_id().to_hex()
}

async fn invites(mac: &Mac) -> Vec<Value> {
    let (status, body) = mac.call(&mac.token().await, "GET", "/api/v1/invites", json!(null)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body.as_array().unwrap().clone()
}

async fn admits(mac: &Mac, peer: &str) -> bool {
    let peer = NodeId::from_hex(peer).unwrap();
    mac.state.peer_registry.read().await.whitelist().contains(&peer)
}

/// Create on one box, list it, accept on the other: no admin on either.
#[tokio::test]
async fn two_apps_with_their_own_boxes_invite_and_accept() {
    let (a, b) = (Mac::new().await, Mac::new().await);
    let (aid, bid) = (id_of(&a), id_of(&b));
    let expiry = in_an_hour();
    let op = a.ask_ok(create(&bid, ADDR, expiry)).await;
    assert_eq!(op["self_approval"], true);
    let message = op["approval_message"].as_str().unwrap();
    assert!(message.contains("\nkind:invite_create\n"), "{message}");
    assert!(message.contains(&format!("\nrecipient:{bid}\n")), "{message}");
    assert!(
        message.ends_with(&format!(
            "\ninvite_address:{ADDR}\ninvite_expiry_unix:{expiry}\ninvite:-\nself_approval:true"
        )),
        "{message}"
    );
    assert!(invites(&a).await.is_empty(), "asking creates nothing");
    let (status, body) = a.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "consumed");
    let token = body["result"]["invite_token_b64"].as_str().unwrap().to_owned();
    let listed = invites(&a).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["invitee_pubkey"], bid);
    assert_eq!(listed[0]["state"], "pending");
    assert_eq!(listed[0]["invite_token_b64"], token);

    let op = b.ask_ok(accept(&token)).await;
    let message = op["approval_message"].as_str().unwrap();
    assert!(message.contains(&format!("\nrecipient:{aid}\n")), "{message}");
    assert!(message.contains(&format!("\ninvite_address:{ADDR}\n")), "{message}");
    assert!(
        message.contains(&format!("\ninvite:{}\n", blake3::hash(token.as_bytes()).to_hex())),
        "{message}"
    );
    assert!(!admits(&b, &aid).await, "asking accepts nothing");
    let (status, body) = b.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["inviter_pubkey"], aid);
    assert!(admits(&b, &aid).await);

    // Neither app gained a scope, a grant or the owner's own invite routes.
    for (mac, seed) in [(&a, MAC), (&b, MAC)] {
        let (token, scopes) = mac.token_for(&mac.client, seed).await;
        assert_eq!(scopes, ["read", "wallet_read", "messages_read", "receive"]);
        assert!(mac.svc.grant_view_for(&mac.client).is_none());
        for (method, path) in [("POST", "/api/v1/invites"), ("POST", "/api/v1/invites/accept"), ("POST", "/api/v1/peers")] {
            let (status, _) = mac.call(&token, method, path, json!({})).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        }
    }
    assert!(a.audit().contains("invite_create") && b.audit().contains("invite_accept"));
}

/// Cancelling names the invite and is signed too; a cancelled one is gone.
#[tokio::test]
async fn cancelling_needs_its_own_signature() {
    let mac = Mac::new().await;
    let expiry = in_an_hour();
    let (status, body) = mac.approve(&mac.ask_ok(create(PEER, ADDR, expiry)).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["result"]["invite_id"].as_str().unwrap().to_owned();
    let (status, body) = mac
        .call(&mac.token().await, "DELETE", &format!("/api/v1/invites/{id}"), json!(null))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let op = mac.ask_ok(cancel(&id)).await;
    let message = op["approval_message"].as_str().unwrap();
    assert!(message.contains(&format!("\nrecipient:{PEER}\n")), "{message}");
    assert!(message.contains(&format!("\ninvite:{id}\n")), "{message}");
    assert_eq!(invites(&mac).await[0]["state"], "pending");
    assert!(admits(&mac, PEER).await, "the gate knows the invited node at once");
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"], json!({"revoked": true, "contact_removed": true}));
    // The token still verifies for whoever holds it, but its node is kept out.
    assert!(!admits(&mac, PEER).await);
    let node = NodeId::from_hex(PEER).unwrap();
    assert!(mac.state.storage.get_peer(&node).await.unwrap().is_none(), "nor after a restart");
    assert_eq!(invites(&mac).await[0]["state"], "revoked");
    // Nothing left to cancel, and no such invite.
    let token = mac.token().await;
    for id in [id.as_str(), "7f0c1f0e-0000-4000-8000-000000000000"] {
        assert_eq!(mac.ask(&token, cancel(id)).await.0, StatusCode::NOT_FOUND);
    }
}

/// Cancelling takes back only what the invite gave: a contact added another way,
/// or one that already connected, stays.
#[tokio::test]
async fn cancelling_keeps_a_contact_the_invite_did_not_make() {
    let mac = Mac::new().await;
    let expiry = in_an_hour();
    let known = NodeId::from_hex(PEER).unwrap();
    let mut contact = konsensus_storage::Peer::new(known);
    contact.address = Some(ADDR.into());
    mac.state.storage.upsert_peer(&contact).await.unwrap();
    let joined = setup_e2ee_session(&mac.state.session_manager).await;
    for node in [known, joined] {
        let node = node.to_hex();
        let (status, body) = mac.approve(&mac.ask_ok(create(&node, ADDR, expiry)).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = body["result"]["invite_id"].as_str().unwrap().to_owned();
        let (status, body) = mac.approve(&mac.ask_ok(cancel(&id)).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"], json!({"revoked": true, "contact_removed": false}));
        assert!(admits(&mac, &node).await);
    }
}

/// One signature, one act: nothing else signed, by nobody else, and not twice.
#[tokio::test]
async fn only_this_devices_signature_over_these_bytes_acts_and_once() {
    let mac = Mac::new().await;
    let token = mac.token().await;
    let expiry = in_an_hour();
    let op = mac.ask_ok(create(PEER, ADDR, expiry)).await;
    let message = op["approval_message"].as_str().unwrap();
    let stranger = p256();
    let stranger_id = pairing::device::key_id_for(stranger.public_key().as_ref());
    let own = mac.key_id.as_str();
    assert_eq!(
        mac.approve_as("", &op, own, &sign(&mac.device, message)).await.0,
        StatusCode::UNAUTHORIZED
    );
    for (what, key, signature) in [
        ("no signature", own, String::new()),
        ("another key", own, sign(&stranger, message)),
        ("another key as itself", stranger_id.as_str(), sign(&stranger, message)),
        ("another node", own, sign(&mac.device, &message.replace(PEER, &"bb".repeat(32)))),
        ("another address", own, sign(&mac.device, &message.replace(ADDR, "203.0.113.6:9735"))),
        ("another end", own, sign(&mac.device, &message.replace(&expiry.to_string(), &(expiry + 1).to_string()))),
        ("another act", own, sign(&mac.device, &message.replace("invite_create", "invite_accept"))),
    ] {
        let (status, body) = mac.approve_as(&token, &op, key, &signature).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(invites(&mac).await.is_empty(), "{what}");
    }
    let signature = sign(&mac.device, message);
    let (status, body) = mac.approve_as(&token, &op, own, &signature).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(invites(&mac).await.len(), 1);
    let (status, body) = mac.approve_as(&token, &op, own, &signature).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(invites(&mac).await.len(), 1);
}

/// The operation is used up before the act. An act that then fails says so, so
/// the app asks again instead of sending the same signature.
#[tokio::test]
async fn a_failed_act_says_its_approval_is_used() {
    let mac = Mac::new().await;
    let expiry = in_an_hour();
    let first = mac.ask_ok(create(PEER, ADDR, expiry)).await;
    let second = mac.ask_ok(create(PEER, ADDR, expiry)).await;
    let (status, body) = mac.approve(&first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Asked before there was one, signed after: only one pending per node.
    let (status, body) = mac.approve(&second).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "approval_used", "{body}");
    assert_eq!(mac.approve(&second).await.0, StatusCode::FORBIDDEN);
    assert_eq!(invites(&mac).await.len(), 1);
    // Asked now, it is refused before there is anything to sign.
    let (status, body) = mac.ask(&mac.token().await, create(PEER, ADDR, expiry)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // Cancelling and asking again works.
    let id = invites(&mac).await[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(mac.approve(&mac.ask_ok(cancel(&id)).await).await.0, StatusCode::OK);
    let (status, body) = mac.approve(&mac.ask_ok(create(PEER, ADDR, expiry)).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Terms the owner's own route refuses are refused before anyone signs, and
/// an address can't smuggle lines into what is signed.
#[tokio::test]
async fn terms_are_checked_before_there_is_anything_to_sign() {
    let mac = Mac::new().await;
    let token = mac.token().await;
    let (own, expiry) = (id_of(&mac), in_an_hour());
    let bad = StatusCode::BAD_REQUEST;
    for (what, request) in [
        ("not a key", create("zz", ADDR, expiry)),
        ("ourselves", create(&own, ADDR, expiry)),
        ("no port", create(PEER, "203.0.113.5", expiry)),
        ("over", create(PEER, ADDR, 1)),
        ("too long", create(PEER, ADDR, expiry + 40 * 86_400)),
        ("a line in the address", create(PEER, "h\nself_approval:true\nx:9735", expiry)),
        ("a space in the address", create(PEER, "h h:9735", expiry)),
        ("not a token", accept("x")),
        ("not an id", cancel("x")),
    ] {
        let (status, body) = mac.ask(&token, request).await;
        assert_eq!(status, bad, "{what}: {body}");
    }
    // An invite for somebody else, and one whose inviter put lines in its address.
    let inviter = SigningKey::from_bytes(&[0x33; 32]);
    let invite = |invitee: [u8; 32], addr: &str| {
        let signed = BitSovInvite::sign(
            UnsignedBitSovInvite {
                version: 2,
                inviter_pubkey: inviter.verifying_key().to_bytes(),
                invitee_pubkey: invitee,
                expiry_unix: expiry,
                channel_size_hint_sats: None,
                addr: addr.into(),
                max_fee_rate_sat_per_vb: Some(1),
                channel_open_intent_expiry_unix: None,
                nonce: [5; 16],
            },
            &inviter,
        )
        .unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signed).unwrap())
    };
    let us = *mac.state.identity.node_id().as_bytes();
    for token_b64 in [invite([1; 32], ADDR), invite(us, "h\ninvite:-:9735")] {
        let (status, body) = mac.ask(&token, accept(&token_b64)).await;
        assert_eq!(status, bad, "{body}");
    }
    assert_eq!(mac.ask(&token, accept(&invite(us, ADDR))).await.0, StatusCode::OK);
}

/// Nobody but the app on this machine that holds the one owner device key gets
/// an invite operation at all.
#[tokio::test]
async fn others_get_no_invite_operation() {
    let refused = |answer: (StatusCode, Value)| {
        assert_eq!(answer.0, StatusCode::FORBIDDEN, "{}", answer.1);
        assert_eq!(answer.1["reason"], "local_app_required", "{}", answer.1);
    };
    let expiry = in_an_hour();
    // Another program paired on the same machine.
    let mac = Mac::new().await;
    mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let other = pair_locally(&mac.svc, "Other", [44; 32], pairing::default_pairing_scopes());
    let (token, _) = mac.token_for(&other, [44; 32]).await;
    refused(mac.ask(&token, create(PEER, ADDR, expiry)).await);

    // Two owner devices: asked before is refused at the signature, asked after
    // is refused at once. One again: the pause after the change holds.
    let op = mac.ask_ok(create(PEER, ADDR, expiry)).await;
    let (second, second_key) = mac.second_owner_device().await;
    assert_eq!(mac.approve(&op).await.0, StatusCode::FORBIDDEN);
    refused(mac.ask(&mac.token().await, create(PEER, ADDR, expiry)).await);
    mac.svc.revoke_device_key(&second_key, Some(&second)).unwrap();
    let (status, body) = mac.approve(&op).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "approval_key_cooldown", "{body}");
    assert!(invites(&mac).await.is_empty());

    // A start without --local-owner-device.
    let mut mac = Mac::new().await;
    mac.start(false);
    refused(mac.ask(&mac.token().await, create(PEER, ADDR, expiry)).await);

    // A pairing with a tunnel key, also when it got one after asking.
    let mac = Mac::new().await;
    let op = mac.ask_ok(create(PEER, ADDR, expiry)).await;
    mac.svc
        .create_ticket_remote_pairing(
            "This Mac",
            &hex::encode(SigningKey::from_bytes(&MAC).verifying_key().to_bytes()),
            &[7; 32],
        )
        .unwrap();
    refused(mac.ask(&mac.token().await, create(PEER, ADDR, expiry)).await);
    let epoch = mac.svc.device_keys_for(&mac.client)[0].epoch;
    let signature = sign(&mac.device, op["approval_message"].as_str().unwrap());
    let op_id = op["op_id"].as_str().unwrap();
    assert!(mac
        .svc
        .approve_owner_request(&mac.client, epoch, op_id, &mac.key_id, &signature)
        .is_err());
    assert!(mac
        .svc
        .approve_own_request_locally(&mac.client, epoch, op_id, &mac.key_id, &signature)
        .is_err());
    assert!(invites(&mac).await.is_empty());
}
