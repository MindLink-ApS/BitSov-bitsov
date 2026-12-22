//! Paying an invoice from an app on the same machine as its own box
//! (`--local-owner-device`, no owner console).
#![allow(dead_code)]
mod common;
#[path = "common/local_owner.rs"]
mod local_owner;
use axum::http::StatusCode;
use konsensus_api::{pairing, state::AppState};
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_lightning::shared_mock::SharedMockProvider;
use local_owner::*;
use ring::signature::{EcdsaKeyPair, KeyPair};
use serde_json::{json, Value};
use std::sync::Arc;

const START: u64 = 10_000_000;
const PRICE: u64 = 400_000;

/// A box with a funded wallet, and somebody who asks for money.
struct Shop {
    payer: Arc<SharedMockProvider>,
    payee: Arc<SharedMockProvider>,
}

fn shop(mac: &mut Mac) -> Shop {
    let path = mac.dir.path().join("lightning.db");
    let payer = Arc::new(SharedMockProvider::new(&path, "payer", START).unwrap());
    let payee = Arc::new(SharedMockProvider::new(&path, "payee", 0).unwrap());
    mac.state = Arc::new(AppState { lightning: payer.clone(), ..(*mac.state).clone() });
    Shop { payer, payee }
}

impl Shop {
    async fn invoice(&self, amount_msat: u64) -> String {
        self.payee.create_invoice(amount_msat, "400 sats please", 600).await.unwrap().bolt11
    }

    async fn spent(&self) -> u64 {
        START - self.payer.get_balance_msat().await.unwrap()
    }
}

async fn pay(mac: &Mac, invoice: &str) -> (StatusCode, Value) {
    mac.call(
        &mac.token().await,
        "POST",
        "/api/v1/payments/pay",
        json!({"bolt11": invoice, "request_id": uuid::Uuid::new_v4().to_string()}),
    )
    .await
}

/// Enroll a second owner device, on a pairing of its own, and keep its key.
async fn second_owner(mac: &Mac) -> (String, u64, EcdsaKeyPair, String) {
    let seed = [55; 32];
    mac.svc.open_pairing_window(std::time::Duration::from_secs(60));
    let other = pair_locally(&mac.svc, "Second", seed, pairing::default_pairing_scopes());
    let key = p256();
    let public = hex::encode(key.public_key().as_ref());
    let proof = sign(
        &key,
        &pairing::device::registration_message(&mac.svc.bound_fingerprint(), &other, &public),
    );
    let (token, _) = mac.token_for(&other, seed).await;
    let (status, op) = mac
        .call(
            &token,
            "POST",
            "/api/v1/pair/device-key",
            json!({"public_key": public, "name": "Second", "proof": proof}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{op}");
    let signature = sign(&mac.device, op["delegation_message"].as_str().unwrap());
    let (status, body) = mac
        .call(
            &mac.token().await,
            "POST",
            &format!("/api/v1/pair/device-key/{}/delegate", op["op_id"].as_str().unwrap()),
            json!({"approver_key_id": mac.key_id, "signature": signature}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let epoch = mac.svc.device_keys_for(&other)[0].epoch;
    (other, epoch, key, body["key_id"].as_str().unwrap().into())
}

/// What an owner device can approve for this app without a console, each on a
/// fresh box, and what each of them says to paying a 400-sat invoice.
#[tokio::test]
async fn no_standing_approval_pays_an_invoice() {
    // Nothing approved: the token has no `spend` at all.
    let mut mac = Mac::new().await;
    let shop_ = shop(&mut mac);
    let invoice = shop_.invoice(PRICE).await;
    let (status, body) = pay(&mac, &invoice).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Nor can it ask the console: there is none.
    let ask = json!({"scopes":["spend"],"budget":{"budget_msat":1_000_000}});
    let (status, body) = mac.call(&mac.token().await, "POST", "/api/v1/pair/elevation-request", ask).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(shop_.spent().await, 0);

    let refused = |kind: &'static str, answer: (StatusCode, Value)| {
        assert_eq!(answer.0, StatusCode::CONFLICT, "{kind}: {}", answer.1);
        assert_eq!(answer.1["reason"], "messaging_grant", "{kind}: {}", answer.1);
    };

    // A weekly budget and a window inside it, with room for the amount; and a
    // first contact approved under it.
    let mut mac = Mac::new().await.with_window().await;
    let shop_ = shop(&mut mac);
    let invoice = shop_.invoice(50_000).await;
    refused("weekly_budget", pay(&mac, &invoice).await);
    let contact = mac.ask_ok(first_contact(PEER, 50_000)).await;
    assert_eq!(mac.approve(&contact).await.0, StatusCode::OK);
    refused("first_contact", pay(&mac, &invoice).await);
    assert_eq!(shop_.spent().await, 0);

    // A signed contact envelope.
    let mut mac = Mac::new().await;
    let shop_ = shop(&mut mac);
    let intent = pairing::RelationIntent {
        device_key_id: mac.key_id.clone(),
        peer: PEER.into(),
        level: 1,
        budget_msat: 1_000_000,
        per_act_max_msat: 1_000_000,
        window_secs: 3_600,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: "ab".repeat(16),
    };
    let epoch = mac.svc.device_keys_for(&mac.client)[0].epoch;
    let message = pairing::device::intent_message(&mac.svc.bound_fingerprint(), &mac.client, epoch, &intent);
    let body = json!({"intent": intent, "signature": sign(&mac.device, &message)});
    let (status, body) = mac.call(&mac.token().await, "POST", "/api/v1/pair/relation-intent", body).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    refused("relation_intent", pay(&mac, &shop_.invoice(PRICE).await).await);
    assert_eq!(shop_.spent().await, 0);

    // A spend grant another owner device approved, for enough.
    let mut mac = Mac::new().await;
    let shop_ = shop(&mut mac);
    let (other, epoch, key, key_id) = second_owner(&mac).await;
    let op = mac
        .ask_ok(json!({"kind":"spend_grant","terms":{
            "budget_msat":1_000_000,"per_call_max_msat":1_000_000,"window_secs":600}}))
        .await;
    let signature = sign(&key, op["approval_message"].as_str().unwrap());
    mac.svc
        .approve_owner_request(&other, epoch, op["op_id"].as_str().unwrap(), &key_id, &signature)
        .unwrap();
    refused("spend_grant", pay(&mac, &shop_.invoice(PRICE).await).await);
    assert_eq!(shop_.spent().await, 0);
}
