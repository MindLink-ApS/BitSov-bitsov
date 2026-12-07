use super::*;
use konsensus_api::pairing::approval::ApprovalRequest;
use konsensus_api::pairing::device;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

pub(super) async fn messaging_fixture(relation: bool, requested_cap: u64) -> (Fx, String) {
    messaging_grant(fixture().await, relation, requested_cap).await
}

/// An owner-approved grant (or, with `relation`, a relation envelope for
/// `fx.peer`) on an existing fixture; returns a token that carries it.
pub(super) async fn messaging_grant(fx: Fx, relation: bool, requested_cap: u64) -> (Fx, String) {
    let (fx, token, _) = approved_grant(fx, relation, 200_000, Some(requested_cap)).await;
    (fx, token)
}

/// [`messaging_grant`] with its budget and optional per-payment maximum;
/// also returns the exact text the owner's device signed (empty for a
/// relation envelope, whose per-act maximum is `per_call` or the budget).
pub(super) async fn approved_grant(fx: Fx, relation: bool, budget_msat: u64, per_call: Option<u64>) -> (Fx, String, String) {
    let (fx, token, signed, _) = approved_grant_renewable(fx, relation, budget_msat, per_call).await;
    (fx, token, signed)
}

/// The owner's enrolled device, able to sign a fresh relation envelope for
/// the fixture's peer, as a renewal does.
pub(super) struct Renewal {
    service: Arc<PairingService>,
    fingerprint: String,
    client_id: String,
    key_id: String,
    peer: String,
    budget_msat: u64,
    key: EcdsaKeyPair,
}

fn device_sign(key: &EcdsaKeyPair, msg: &str) -> String {
    hex::encode(key.sign(&ring::rand::SystemRandom::new(), msg.as_bytes()).unwrap().as_ref())
}

impl Renewal {
    /// Sign and apply a new envelope for the peer at `per_act_max_msat`.
    pub(super) fn renew(&self, per_act_max_msat: u64) {
        let mut nonce = [0u8; 16];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce);
        let intent = pairing::RelationIntent {
            device_key_id: self.key_id.clone(),
            peer: self.peer.clone(),
            level: 1,
            budget_msat: self.budget_msat,
            per_act_max_msat,
            window_secs: 3600,
            issued_at: chrono::Utc::now().timestamp(),
            nonce: hex::encode(nonce),
        };
        let epoch = 1;
        let signature = device_sign(&self.key, &device::intent_message(&self.fingerprint, &self.client_id, epoch, &intent));
        self.service.apply_relation_intent(&self.client_id, epoch, &intent, &signature).unwrap();
    }
}

/// [`approved_grant`], also returning the device that can renew a relation
/// envelope.
pub(super) async fn approved_grant_renewable(mut fx: Fx, relation: bool, budget_msat: u64, per_call: Option<u64>) -> (Fx, String, String, Renewal) {
    let mut signed = String::new();
    let root = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "", &[9; 32],
    ).unwrap();
    let fingerprint = pairing::identity_fingerprint(&fx.state.identity.node_id().to_hex());
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fingerprint.clone(), true)
            .unwrap()
            .with_owner_approval_key(root.verifying_key())
            .with_owner_console(Box::new(fx.console.clone()))
            .without_stdout_code(),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(fx.service.clone()),
        ..(*fx.state).clone()
    });
    let owner = if relation {
        fx.service.snapshot().clients[0].clone()
    } else {
        fx.service
            .create_ticket_remote_pairing(
                "owner",
                &hex::encode(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes()),
                &[2; 32],
            )
            .unwrap()
    };
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let sign = |msg: &str| device_sign(&key, msg);
    let op = fx
        .service
        .request_device_key(
            &owner.client_id,
            &public,
            "device",
            &sign(&device::registration_message(
                &fingerprint,
                &owner.client_id,
                &public,
            )),
        )
        .unwrap();
    let attestation = root.sign(
        device::owner_approval_message(&fingerprint, &owner.client_pubkey, owner.epoch, &public)
            .as_bytes(),
    );
    fx.service
        .approve_device_key(
            &op.op_id,
            &fx.console.owner_code(&op.op_id),
            &hex::encode(attestation.to_bytes()),
        )
        .unwrap();
    if relation {
        let intent = pairing::RelationIntent {
            device_key_id: op.key_id.clone(),
            peer: fx.peer.to_hex(),
            level: 1,
            budget_msat,
            per_act_max_msat: per_call.unwrap_or(budget_msat),
            window_secs: 3600,
            issued_at: chrono::Utc::now().timestamp(),
            nonce: "ab".repeat(16),
        };
        fx.service
            .apply_relation_intent(
                &fx.client_id,
                1,
                &intent,
                &sign(&device::intent_message(
                    &fingerprint,
                    &fx.client_id,
                    1,
                    &intent,
                )),
            )
            .unwrap();
    } else {
        let approval = fx
            .service
            .request_owner_approval(
                &fx.client_id,
                1,
                ApprovalRequest::SpendGrant {
                    budget_msat,
                    per_call_max_msat: per_call,
                    window_secs: 3600,
                    recipient: None,
                },
            )
            .unwrap();
        fx.service
            .approve_owner_request(
                &owner.client_id,
                owner.epoch,
                &approval.operation.op_id,
                &op.key_id,
                &sign(&approval.approval_message),
            )
            .unwrap();
        signed = approval.approval_message;
    }
    let token = fx.token().await;
    let renewal = Renewal {
        service: fx.service.clone(),
        fingerprint,
        client_id: fx.client_id.clone(),
        key_id: op.key_id.clone(),
        peer: fx.peer.to_hex(),
        budget_msat,
        key,
    };
    (fx, token, signed, renewal)
}

#[tokio::test]
async fn messaging_quotes_above_six_sats_never_pay_and_six_sats_pays() {
    // Isolate tracing's callsite cache from the parallel integration tests.
    const CHILD: &str = "BITSOV_MESSAGING_CAP_LOG_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "messaging_cap::messaging_quotes_above_six_sats_never_pay_and_six_sats_pays",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use tracing::instrument::WithSubscriber;
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    async {
    for relation in [true, false] {
        let (fx, token) = messaging_fixture(relation, 20_000).await;
        fx.state.peer_prices.update_kind_price(fx.peer, 100, 7_000, 850_000).await;
        let (status, body) = fx.compose(&token).await;
        assert_budget_exceeded(status, &body, "per_call");
        assert_eq!(body["error"], "This call exceeds the per-call spending limit. Nothing was paid.");
        assert_eq!(fx.wallet.money(), 0);
        assert_eq!(fx.used(), 0);
        fx.state.peer_prices.update_kind_price(fx.peer, 100, 6_000, 850_000).await;
        let (status, body) = fx.compose(&token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.wallet.left(), 6_000);
        assert_eq!(fx.used(), 6_000);
        let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        // The view shows what the owner approved and what messages may pay.
        assert_eq!(body["grant"]["per_call_max_msat"], if relation { 6_000 } else { 20_000 });
        assert_eq!(body["grant"]["message_per_payment_max_msat"], 6_000);
        assert_eq!(body["grant"]["budget_msat"], 200_000);
        // Reopening verifies the signed receipt and preserves the stored cap.
        let restarted = PairingService::open(fx.tmp.path(),
            pairing::identity_fingerprint(&fx.state.identity.node_id().to_hex()), true).unwrap()
            .with_owner_approval_key(konsensus_core::OwnerApprovalKey::from_mnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                "", &[9;32]).unwrap().verifying_key());
        let view = restarted.grant_view_for(&fx.client_id).unwrap();
        assert_eq!(view.per_call_max_msat, if relation { 6_000 } else { 20_000 });
        assert_eq!(view.message_per_payment_max_msat, 6_000);
        assert_eq!(view.budget_msat, 200_000);
    }
    }.with_subscriber(subscriber).await;
    let captured = std::fs::read_to_string(log.path()).unwrap();
    assert!(
        captured.lines().any(|line| line.contains("INFO")
            && line.contains("grant spend refused")
            && line.contains("reason=\"per_call\"")),
        "{captured}"
    );
}

#[tokio::test]
async fn messaging_grants_cannot_pay_invoices_or_keysend() {
    for relation in [true, false] {
        let (fx, token) = messaging_fixture(relation, 20_000).await;
        let (status, body) = fx.keysend(&token, PEER_LN, 1_000).await;
        assert_budget_exceeded(status, &body, "messaging_grant");
        let (status, body) = fx
            .call(
                "POST",
                "/api/v1/payments/pay",
                Some(json!({"request_id": uuid::Uuid::new_v4().to_string(), "bolt11": create_test_bolt11(1_000)})),
                Some(&token),
            )
            .await;
        assert_budget_exceeded(status, &body, "messaging_grant");
        assert_eq!(fx.wallet.money(), 0);
        assert_eq!(fx.used(), 0);
    }
}

#[tokio::test]
async fn console_grant_caps_messages_but_allows_twenty_sat_payments() {
    let fx = fixture().await;
    let token = fx
        .grant(None, GrantTerms::new(200_000).per_call(20_000))
        .await;
    fx.state
        .peer_prices
        .update_kind_price(fx.peer, 100, 7_000, 850_000)
        .await;
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
    let (status, body) = fx
        .call("GET", "/api/v1/pair/grant", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["grant"]["per_call_max_msat"], 20_000);
    assert_eq!(body["grant"]["message_per_payment_max_msat"], 6_000);
    let (status, body) = fx.keysend(&token, PEER_LN, 20_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": uuid::Uuid::new_v4().to_string(), "bolt11": create_test_bolt11(20_000)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.left(), 40_000);
    assert_eq!(fx.used(), 40_000);
}

#[tokio::test]
async fn messaging_grants_preserve_tighter_approved_limits() {
    for relation in [true, false] {
        let (fx, token) = messaging_fixture(relation, 1_000).await;
        fx.state
            .peer_prices
            .update_kind_price(fx.peer, 100, 2_000, 850_000)
            .await;
        let (status, body) = fx.compose(&token).await;
        assert_budget_exceeded(status, &body, "per_call");
        assert_eq!(fx.wallet.money(), 0);
        fx.state
            .peer_prices
            .update_kind_price(fx.peer, 100, 1_000, 850_000)
            .await;
        let (status, body) = fx.compose(&token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.wallet.left(), 1_000);
    }
}

#[tokio::test]
async fn console_room_fanout_is_capped_as_one_call() {
    let mut fx = fixture().await;
    let mut members = Vec::new();
    for n in 0..2 {
        let identity = konsensus_core::NodeIdentity::from_mnemonic(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            &format!("room-peer-{n}"),
        )
        .unwrap();
        let peer = *identity.node_id();
        let peer_sm = konsensus_crypto::SessionManager::new(Arc::new(identity));
        fx.state
            .session_manager
            .initiate_session(&peer, &peer_sm.prekey_bundle().await)
            .await
            .unwrap();
        fx.state.peer_ln_pubkeys.lock().await.insert(
            peer,
            konsensus_api::state::PeerLightningKey::Verified(PEER_LN.into()),
        );
        members.push(peer);
    }
    fx.state = Arc::new(AppState {
        transport: Arc::new(ConnectedStubTransport::new(
            members.clone(),
            fx.state.invoice_requests.clone(),
        )),
        ..(*fx.state).clone()
    });
    let owner = auth_header(&fx.state);
    let owner = owner.trim_start_matches("Bearer ");
    let (status, room) = fx
        .call(
            "POST",
            "/api/v1/rooms",
            Some(json!({"name":"capped fanout"})),
            Some(owner),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let id = room["id"].as_str().unwrap();
    for peer in &members {
        assert_eq!(
            fx.call(
                "POST",
                &format!("/api/v1/rooms/{id}/members"),
                Some(json!({"node_id":peer.to_hex()})),
                Some(owner)
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let token = fx
        .grant(None, GrantTerms::new(200_000).per_call(20_000))
        .await;
    for peer in &members {
        fx.state
            .peer_prices
            .update_kind_price(*peer, 100, 3_500, 850_000)
            .await;
    }
    let body = json!({"recipient": id, "is_room": true, "kind": 100, "plaintext": "capped", "max_total_msat": 20_000});
    let (status, result) = fx
        .call(
            "POST",
            "/api/v1/messages/compose",
            Some(body.clone()),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &result, "per_call");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
    for peer in &members {
        fx.state
            .peer_prices
            .update_kind_price(*peer, 100, 3_000, 850_000)
            .await;
    }
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(fx.wallet.left(), 6_000);
    assert_eq!(fx.used(), 6_000);
}

#[tokio::test]
async fn direct_channel_contact_needs_no_routing_fee_under_the_messaging_cap() {
    let (fx, token) = messaging_fixture(false, 20_000).await;
    fx.state
        .peer_prices
        .update_kind_price(fx.peer, 100, 2_000, 850_000)
        .await;
    // The node's ordinary routing ceiling applies: no explicit fee limit.
    let body = json!({"recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "hi",
        "max_routing_fee_msat": null});
    // No usable direct channel: 2 sat plus the 5 sat routing ceiling exceeds 6 sat.
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&token))
        .await;
    assert_budget_exceeded(status, &result, "per_call");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
    // A direct channel too small for the payment keeps the ordinary ceiling.
    fx.wallet.call_capacity.store(1_999, Ordering::SeqCst);
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&token))
        .await;
    assert_budget_exceeded(status, &result, "per_call");
    assert_eq!(fx.wallet.money(), 0);
    // A direct channel that carries it: one hop, no routing fee, within 6 sat.
    fx.wallet.call_capacity.store(2_000, Ordering::SeqCst);
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["max_routing_fee_msat"], 0);
    assert_eq!(fx.wallet.left(), 2_000);
    assert_eq!(fx.used(), 2_000);
    // The payment itself was bounded to a zero routing fee.
    assert_eq!(*fx.wallet.fee_limits.lock().unwrap(), vec![0]);
}

#[tokio::test]
async fn direct_channel_payment_never_falls_back_to_a_fee_paying_route() {
    let (mut fx, token) = messaging_fixture(false, 20_000).await;
    // The contact answers invoice requests, so the invoice fallback is tried too.
    let peer = fx.peer;
    fx.state = Arc::new(AppState {
        transport: Arc::new(
            ConnectedStubTransport::new(vec![peer], fx.state.invoice_requests.clone())
                .with_invoice_responder(move |_, amount| {
                    let bolt11 = create_test_bolt11(amount);
                    let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
                    Some(konsensus_api::state::InvoiceResponseData {
                        payment_hash: invoice.payment_hash().to_string(),
                        recipient: peer,
                        bolt11,
                    })
                }),
        ),
        ..(*fx.state).clone()
    });
    fx.state
        .peer_prices
        .update_kind_price(fx.peer, 100, 2_000, 850_000)
        .await;
    fx.wallet.call_capacity.store(2_000, Ordering::SeqCst);
    // Only a route that charges a fee is available.
    fx.wallet.fee.store(1, Ordering::SeqCst);
    let body = json!({"recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "hi",
        "max_routing_fee_msat": null, "wait_ack_ms": 0});
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body), Some(&token))
        .await;
    assert_ne!(status, StatusCode::OK, "{result}");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.wallet.left(), 0);
    let limits = fx.wallet.fee_limits.lock().unwrap().clone();
    assert!(!limits.is_empty() && limits.iter().all(|limit| *limit == 0), "{limits:?}");
}

#[tokio::test]
async fn direct_channel_is_judged_by_the_payment_not_the_cap() {
    let (fx, token) = messaging_fixture(false, 20_000).await;
    fx.state
        .peer_prices
        .update_kind_price(fx.peer, 100, 2_000, 850_000)
        .await;
    // The 2 sat payment fits the 5 sat channel; the 6 sat cap would not.
    fx.wallet.call_capacity.store(5_000, Ordering::SeqCst);
    let body = json!({"recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "hi",
        "max_total_msat": 6_000, "max_routing_fee_msat": null});
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(body.clone()), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["max_routing_fee_msat"], 0);
    assert_eq!((fx.wallet.left(), fx.used()), (2_000, 2_000));
    assert_eq!(*fx.wallet.fee_limits.lock().unwrap(), vec![0]);
    // The cap is still enforced on its own.
    let mut capped = body;
    capped["max_total_msat"] = json!(1_999);
    let (status, result) = fx
        .call("POST", "/api/v1/messages/compose", Some(capped), Some(&token))
        .await;
    assert_ne!(status, StatusCode::OK, "{result}");
    assert_eq!((fx.wallet.left(), fx.used()), (2_000, 2_000));
}

/// The box's own app approved today's amount itself (owner-present self
/// grant): its key was enrolled with the identity, the node runs with local
/// owner authority. Returns a token that carries the grant.
async fn self_granted(mut fx: Fx) -> (Fx, String) {
    use konsensus_api::pairing::self_grant::SelfGrantTerms;
    let root = konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "", &[9; 32],
    ).unwrap();
    let fingerprint = pairing::identity_fingerprint(&fx.state.identity.node_id().to_hex());
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fingerprint.clone(), true)
            .unwrap()
            .with_owner_approval_key(root.verifying_key())
            .with_owner_console(Box::new(fx.console.clone()))
            .without_stdout_code()
            .with_local_owner_device(),
    );
    fx.state = Arc::new(AppState {
        pairing: Some(fx.service.clone()),
        ..(*fx.state).clone()
    });
    let client = fx.service.snapshot().clients[0].clone();
    assert_eq!(client.client_id, fx.client_id);
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let key_id = device::key_id_for(key.public_key().as_ref());
    fx.service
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
                    device::owner_approval_message(&fingerprint, &client.client_pubkey, client.epoch, &public)
                        .as_bytes(),
                )
                .to_bytes(),
            ),
            enrolled_by: "local_first_run".into(),
        })
        .unwrap();
    let view = fx
        .service
        .request_self_grant(
            &client.client_id,
            client.epoch,
            SelfGrantTerms { budget_msat: 200_000, per_call_max_msat: 50_000, window_secs: 86_400 },
        )
        .unwrap();
    fx.service
        .approve_self_grant(
            &client.client_id,
            client.epoch,
            &view.operation.op_id,
            &key_id,
            &device_sign(&key, &view.approval_message),
        )
        .unwrap();
    let token = fx.token().await;
    (fx, token)
}

#[tokio::test]
async fn self_grants_are_messaging_authority_and_cannot_pay_invoices_or_keysend() {
    let (fx, token) = self_granted(fixture().await).await;
    assert!(fx.service.grant_view_for(&fx.client_id).is_some());
    let (status, body) = fx.keysend(&token, PEER_LN, 1_000).await;
    assert_budget_exceeded(status, &body, "messaging_grant");
    let (status, body) = fx
        .call(
            "POST",
            "/api/v1/payments/pay",
            Some(json!({"request_id": uuid::Uuid::new_v4().to_string(), "bolt11": create_test_bolt11(1_000)})),
            Some(&token),
        )
        .await;
    assert_budget_exceeded(status, &body, "messaging_grant");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!(fx.used(), 0);
}
