//! An automated paired client pays an unlisted stranger under its owner's allowance.
//! All compose requests use the paired token, including retries and refusals.
use super::*;
use axum::http::StatusCode;
use konsensus_api::control::{self, ControlRequest, ControlResponse};
use konsensus_core::{NodeId, OwnerApprovalKey};
use std::collections::BTreeMap;

const TASK_ID: &str = "ai-peer:answer-stranger-task";
const PRICE: u64 = 2_001;
const FIRST_CONTACT: u64 = 4_002;
const BUDGET: u64 = 500_000;

fn request(step: u32, recipient: &NodeId, text: &str, max_total_msat: u64) -> Value {
    // The API accepts UUIDv4 identifiers. Set its version/variant bits on a
    // deterministic task/step digest: restarting the task derives the same id.
    let digest = blake3::hash(format!("{TASK_ID}:{step}").as_bytes());
    let bytes = digest.as_bytes()[..16].try_into().unwrap();
    let operation = uuid::Builder::from_random_bytes(bytes).into_uuid();
    json!({
        "operation_id": operation.to_string(), "recipient": recipient.to_hex(),
        "kind": 0, "plaintext": text, "max_total_msat": max_total_msat,
        "max_routing_fee_msat": 0,
    })
}

type Ledger = BTreeMap<String, (u64, PaymentDirection)>;

async fn ledger(wallet: &LdkProvider) -> Ledger {
    let payments = wallet.list_payments(100).await.unwrap();
    let mut entries = BTreeMap::new();
    // Real LDK also lists the on-chain channel funding as a hashless record.
    for payment in payments.into_iter().filter(|p| !p.payment_hash.is_empty()) {
        assert_eq!(payment.status, PaymentStatus::Settled, "{payment:?}");
        if payment.direction == PaymentDirection::Outgoing {
            assert_eq!(payment.fee_msat, Some(0), "direct-channel payment");
        }
        assert!(
            entries
                .insert(
                    payment.payment_hash,
                    (payment.amount_msat, payment.direction)
                )
                .is_none(),
            "one record per settled hash"
        );
    }
    entries
}

/// Independent channel and payment snapshots exclude setup liquidity. Compare
/// every record, so a refusal/retry cannot hide a new payment or pending invoice.
struct Books {
    capacity: [u64; 2],
    ledgers: [Ledger; 2],
}

impl Books {
    async fn snapshot(pair: &paid_call::Pair) -> Self {
        Self {
            capacity: [capacity(pair.a.node()), capacity(pair.b.node())],
            ledgers: [ledger(&pair.a).await, ledger(&pair.b).await],
        }
    }

    async fn reconcile(&self, pair: &paid_call::Pair, sent: &BTreeMap<String, u64>) {
        let total = sent.values().sum::<u64>();
        wait("exact AI peer channel deltas", || async {
            [capacity(pair.a.node()), capacity(pair.b.node())]
                == [self.capacity[0] - total, self.capacity[1] + total]
        })
        .await;
        for (index, (wallet, direction)) in [
            (&pair.a, PaymentDirection::Outgoing),
            (&pair.b, PaymentDirection::Incoming),
        ]
        .into_iter()
        .enumerate()
        {
            let mut expected = self.ledgers[index].clone();
            for (hash, amount) in sent {
                assert!(expected
                    .insert(hash.clone(), (*amount, direction))
                    .is_none());
            }
            assert_eq!(
                ledger(wallet).await,
                expected,
                "A outgoing / H incoming match 1:1"
            );
        }
        if let Some(grant) = pair.caller.service.grant_view_for(&pair.caller.client) {
            assert_eq!(grant.used_msat, total);
        }
        for grant in pair.caller.service.reload_from_disk().unwrap().grants {
            if let Some(budget) = grant.budget {
                assert!(budget.pending.is_empty(), "no stranded debit");
            }
        }
        // Paid admission grants a session, without adding either contact.
        for app in [&pair.caller, &pair.callee] {
            let (status, peers) = app.get("/api/v1/peers", false).await;
            assert_eq!(status, StatusCode::OK, "{peers}");
            assert_eq!(
                peers,
                json!([]),
                "contacts stay empty, including H's GET /peers"
            );
        }
    }
}

async fn delivered(pair: &mut paid_call::Pair, body: &Value, text: &str) {
    assert_eq!(body["delivered"], true, "{body}");
    assert_eq!(body["accepted"], true, "{body}");
    let aid = *pair.caller.state.identity.node_id();
    loop {
        let message = recv_kind(&mut pair.callee, &aid, 0).await;
        if message.envelope.ciphertext == b"konsensus:admission:v1" {
            assert!(message.plaintext.is_none());
            continue;
        }
        assert_eq!(message.plaintext.as_deref(), Some(text));
        assert_ne!(message.envelope.ciphertext, text.as_bytes());
        assert_eq!(
            hex::encode(message.envelope.payment_proof.payment_hash),
            body["payment_hash"]
        );
        break;
    }
    for wallet in [&pair.a, &pair.b] {
        settle(wallet, body["payment_hash"].as_str().unwrap()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/ai_peer_e2e.sh"]
async fn automated_client_pays_stranger_under_owner_allowance() {
    let mut steps = Steps::new();
    let root = OwnerApprovalKey::from_seed(&[42; 64], &[9; 32]).unwrap();
    let calls = |chat_msat| app::CallOptions {
        block_msat: 10_000,
        max_minutes: 3,
        offer_msat: 1_000,
        chat_msat,
    };
    let mut pair = paid_call::Pair::start_unlisted(
        // Same tariff on both nodes: a follow-up without a fresh peer price
        // table is quoted at the sender's own price.
        calls(PRICE),
        calls(PRICE),
        [Some(root.verifying_key()), None],
        three_node::direct_channel_fee_policy(),
    )
    .await;
    let aid = *pair.caller.state.identity.node_id();
    let hid = *pair.callee.state.identity.node_id();
    assert_eq!(
        pair.caller.refresh_token().await,
        json!(["read", "receive"])
    );
    assert!(pair
        .caller
        .service
        .grant_view_for(&pair.caller.client)
        .is_none());
    assert!(pair
        .caller
        .service
        .device_keys_for(&pair.caller.client)
        .is_empty());
    assert!(!pair.caller.state.session_manager.has_session(&hid).await);
    assert!(!pair.callee.state.session_manager.has_session(&aid).await);
    three_node::connect(
        &pair.caller,
        &pair.callee,
        "unlisted A -> H Noise connection",
    )
    .await;
    assert!(pair
        .callee
        .transport
        .connected_privileged_peers()
        .await
        .is_empty());
    let books = Books::snapshot(&pair).await;
    let mut sent = BTreeMap::new();
    books.reconcile(&pair, &sent).await;

    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            request(1, &hid, "before allowance", FIRST_CONTACT),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    books.reconcile(&pair, &sent).await;
    steps.pass("read+receive client refused before grant, paid_msat=0");

    app_grant::approve(&mut pair.caller, &root, BUDGET).await;
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            request(2, &hid, "before first-contact OK", FIRST_CONTACT),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "budget_exceeded");
    assert_eq!(body["reason"], "first_contact");
    books.reconcile(&pair, &sent).await;
    steps.pass("owner allowance alone cannot pay a stranger, paid_msat=0");

    // As in real_ldk_regtest_e2e, approve exactly this quote once, without
    // listing H. The connection helper already waited out quote quarantine.
    let (status, quote) = pair
        .caller
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": hid.to_hex()}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["admission_msat"], PRICE);
    assert_eq!(quote["message_msat"], PRICE);
    assert_eq!(quote["total_msat"], FIRST_CONTACT);
    let grant = pair
        .caller
        .service
        .grant_view_for(&pair.caller.client)
        .unwrap();
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": pair.caller.client, "grant_op_id": grant.op_id,
                "recipient": hid.to_hex(), "max_total_msat": FIRST_CONTACT,
                "contact_budget_msat": null,
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    books.reconcile(&pair, &sent).await;

    let first = request(3, &hid, "task step 3: hello stranger", FIRST_CONTACT);
    let (status, receipt) = pair
        .caller
        .post("/api/v1/messages/compose", first.clone(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["operation_id"], first["operation_id"]);
    assert_eq!(receipt["amount_msat"], FIRST_CONTACT);
    delivered(&mut pair, &receipt, first["plaintext"].as_str().unwrap()).await;
    let hash = receipt["payment_hash"].as_str().unwrap().to_owned();
    let outgoing = ledger(&pair.a).await;
    for (hash, (amount, direction)) in outgoing {
        if !books.ledgers[0].contains_key(&hash) {
            assert_eq!(direction, PaymentDirection::Outgoing);
            assert_eq!(amount, PRICE);
            settle(&pair.b, &hash).await;
            sent.insert(hash, amount);
        }
    }
    assert_eq!(sent.len(), 2, "one admission and one message");
    assert_eq!(sent.get(&hash), Some(&PRICE));
    assert!(pair.caller.state.session_manager.has_session(&hid).await);
    assert!(pair.callee.state.session_manager.has_session(&aid).await);
    books.reconcile(&pair, &sent).await;
    steps.pass("one-time owner OK: admission + message settled, paid_msat=4002");

    let (status, retry) = pair
        .caller
        .post("/api/v1/messages/compose", first, false)
        .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(retry["payment_hash"], hash);
    assert_eq!(
        retry["operation_id"],
        request(3, &hid, "task step 3: hello stranger", FIRST_CONTACT)["operation_id"]
    );
    books.reconcile(&pair, &sent).await;
    steps.pass("same task/step operation replays same hash, paid_msat=0");

    let second = request(4, &hid, "task step 4: follow-up", PRICE);
    let (status, body) = pair
        .caller
        .post("/api/v1/messages/compose", second.clone(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], PRICE);
    delivered(&mut pair, &body, second["plaintext"].as_str().unwrap()).await;
    assert!(sent
        .insert(body["payment_hash"].as_str().unwrap().to_owned(), PRICE)
        .is_none());
    books.reconcile(&pair, &sent).await;
    steps.pass("second message pays only H's message price, paid_msat=2001");

    let (_, fresh) = NodeIdentity::generate().unwrap();
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            request(5, fresh.node_id(), "unapproved fresh key", FIRST_CONTACT),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact");
    books.reconcile(&pair, &sent).await;
    steps.pass("unapproved fresh key refused, paid_msat=0");

    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            request(6, &hid, "below H's price", PRICE - 1),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "price_cap_exceeded");
    books.reconcile(&pair, &sent).await;
    steps.pass("max_total_msat below H's price refused, paid_msat=0");

    let socket = pair
        .caller
        .state
        .data_dir
        .as_ref()
        .unwrap()
        .join(control::SOCKET_FILE);
    let revoked = tokio::time::timeout(
        Duration::from_secs(5),
        control::send(
            &socket,
            &ControlRequest::RevokeGrant {
                client_id: Some(pair.caller.client.clone()),
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(revoked, ControlResponse::Ok { .. }), "{revoked:?}");
    assert!(pair
        .caller
        .service
        .grant_view_for(&pair.caller.client)
        .is_none());
    // The old token claims spend, so live binding validation invalidates it.
    // Refreshing can recover only read+receive, which still cannot compose.
    let revoked_send = request(7, &hid, "after owner revocation", PRICE);
    let (status, body) = pair
        .caller
        .post("/api/v1/messages/compose", revoked_send.clone(), false)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        pair.caller.refresh_token().await,
        json!(["read", "receive"])
    );
    books.reconcile(&pair, &sent).await;
    let (status, body) = pair
        .caller
        .post("/api/v1/messages/compose", revoked_send, false)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    books.reconcile(&pair, &sent).await;
    steps.pass("owner revoked allowance; cached and refreshed tokens refused, paid_msat=0");
    println!("AI PEER PASS settled_hashes=3 paid_msat=6003 contacts=0");
    app_grant::stop(pair).await;
}
