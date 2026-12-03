//! The box's own app approves today's amount with its owner device key, then
//! pays its first message over a real regtest channel. No console, no code.
use super::*;
use axum::http::StatusCode;
use konsensus_api::pairing::device;
use konsensus_core::{MessageTransport, OwnerApprovalKey};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const PRICE: u64 = 10_000;

fn root() -> OwnerApprovalKey {
    let mut seed = [0; 64];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
    OwnerApprovalKey::from_seed(&seed, &[9; 32]).unwrap()
}

/// What the bootstrap commit does when the app sets the box up: the app's
/// device key (standing in for this computer's biometric key) is enrolled with
/// the new identity, signed by the identity's owner key.
fn enroll_at_setup(app: &app::App, root: &OwnerApprovalKey) -> (EcdsaKeyPair, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let key_id = device::key_id_for(key.public_key().as_ref());
    let service = &app.service;
    let client = service
        .list_clients()
        .into_iter()
        .find(|c| c.client_id == app.client)
        .unwrap();
    service
        .install_first_run_device_key(device::DeviceKey {
            key_id: key_id.clone(),
            client_id: client.client_id.clone(),
            public_key: public.clone(),
            name: "This computer".into(),
            registered_at: chrono::Utc::now().timestamp(),
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            owner_approval: hex::encode(
                root.sign(
                    device::owner_approval_message(
                        &service.bound_fingerprint(),
                        &client.client_pubkey,
                        client.epoch,
                        &public,
                    )
                    .as_bytes(),
                )
                .to_bytes(),
            ),
            enrolled_by: "local_first_run".into(),
        })
        .unwrap();
    (key, key_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_self_grant_e2e.sh"]
async fn first_paid_message_after_one_in_app_approval() {
    let roots = [root(), root()];
    let calls = |block_msat| app::CallOptions {
        block_msat,
        max_minutes: 3,
        offer_msat: PRICE,
        chat_msat: 1_000,
    };
    let mut pair = paid_call::Pair::start_local_owner(
        calls(7_000),
        calls(PRICE),
        roots.each_ref().map(|root| Some(root.verifying_key())),
        Default::default(),
    )
    .await;
    let (key, key_id) = enroll_at_setup(&pair.caller, &roots[0]);
    let mut decisions = 0;

    // The app reads what it may approve, and asks: nothing is granted yet.
    let (status, offer) = pair.caller.get_local("/api/v1/pair/self-grant").await;
    assert_eq!(status, StatusCode::OK, "{offer}");
    assert_eq!(offer["available"], true, "{offer}");
    let (status, view) = pair
        .caller
        .post_local(
            "/api/v1/pair/self-grant-request",
            json!({"budget_msat": offer["available_msat"], "per_call_max_msat": offer["per_payment_max_msat"], "window_secs": 86_400}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert!(pair
        .caller
        .service
        .grant_view_for(&pair.caller.client)
        .is_none());
    // Decision: the owner approves the shown terms (the biometric prompt).
    decisions += 1;
    let rng = ring::rand::SystemRandom::new();
    let signature = hex::encode(
        key.sign(&rng, view["approval_message"].as_str().unwrap().as_bytes())
            .unwrap()
            .as_ref(),
    );
    let (status, done) = pair
        .caller
        .post_local(
            &format!(
                "/api/v1/pair/self-grant/{}/approve",
                view["op_id"].as_str().unwrap()
            ),
            json!({"approver_key_id": key_id, "signature": signature}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(
        pair.caller.refresh_token().await,
        json!(["read", "receive", "spend"])
    );
    let (_, grant) = pair.caller.get_local("/api/v1/pair/grant").await;
    assert_eq!(grant["grant"]["budget_msat"], 2_500_000, "{grant}");
    assert_eq!(grant["grant"]["per_call_max_msat"], 50_000);

    // The one-time Lightning info exchange can race the first listing:
    // reconnect once both are listed, then wait for the direct channel.
    let aid = *pair.caller.state.identity.node_id();
    let bid = *pair.callee.state.identity.node_id();
    pair.caller.transport.disconnect(&bid).await.unwrap();
    three_node::connect(&pair.caller, &pair.callee, "self-grant reconnect").await;
    wait("self-grant peers verified", || async {
        matches!(
            pair.caller.state.peer_ln_pubkeys.lock().await.get(&bid),
            Some(konsensus_api::state::PeerLightningKey::Verified(_))
        ) && pair.callee.transport.connected_since(&aid).await.is_some()
    })
    .await;

    // Decision: Send. The first paid message goes under the approved amount.
    decisions += 1;
    let message = pair
        .caller
        .compose(&mut pair.callee, "first paid message, approved in the app")
        .await;
    assert_eq!(message["delivered"], true, "{message}");
    assert_eq!(message["amount_msat"], 1_000, "{message}");
    let hash = message["payment_hash"].as_str().unwrap();
    settle(&pair.a, hash).await;
    settle(&pair.b, hash).await;
    let paid = pair.a.get_payment_status(hash).await.unwrap();
    assert_eq!(paid.amount_msat, 1_000);
    assert!(pair.caller.used() >= 1_000);
    println!("SELF GRANT PASS first_paid_message amount_msat=1000 decisions_after_setup={decisions} terminal_steps=0");
    pair.caller.stop().await;
    pair.callee.stop().await;
    pair.a.shutdown().await.unwrap();
    pair.b.shutdown().await.unwrap();
}
