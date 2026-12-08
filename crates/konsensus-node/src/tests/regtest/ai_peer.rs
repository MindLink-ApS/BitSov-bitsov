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
    let aid = *pair.caller.state.identity.node_id();
    received(&mut pair.callee, &aid, body, text).await;
    for wallet in [&pair.a, &pair.b] {
        settle(wallet, body["payment_hash"].as_str().unwrap()).await;
    }
}

async fn received(receiver: &mut app::App, sender: &NodeId, body: &Value, text: &str) {
    assert_eq!(body["delivered"], true, "{body}");
    assert_eq!(body["accepted"], true, "{body}");
    loop {
        let message = recv_kind(receiver, sender, 0).await;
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

// Keep actual fees in these books: a ceiling is consent, not money spent.
type RoutedLedger = BTreeMap<String, (u64, PaymentDirection, u64)>;
type RoutedPayments = BTreeMap<String, (u64, u64)>;

async fn routed_ledger(wallet: &LdkProvider) -> RoutedLedger {
    let mut entries = BTreeMap::new();
    for payment in wallet.list_payments(100).await.unwrap() {
        if payment.payment_hash.is_empty() {
            continue; // on-chain channel funding
        }
        // A private route can reject keysend before dispatch, then use an
        // invoice's route hints. Failed attempts spend nothing; pending or
        // in-flight records must still fail the settled-books assertion.
        if payment.status == PaymentStatus::Failed {
            assert_eq!(payment.fee_msat.unwrap_or(0), 0, "{payment:?}");
            continue;
        }
        assert_eq!(payment.status, PaymentStatus::Settled, "{payment:?}");
        let fee = if payment.direction == PaymentDirection::Outgoing {
            payment
                .fee_msat
                .expect("LDK reports the actual routing fee")
        } else {
            assert_eq!(payment.fee_msat.unwrap_or(0), 0);
            0
        };
        assert!(
            entries
                .insert(
                    payment.payment_hash,
                    (payment.amount_msat, payment.direction, fee),
                )
                .is_none(),
            "one record per settled hash"
        );
    }
    entries
}

/// The expected count and tariff are independent of the compose receipt. An
/// extra admission/message, pending invoice or fee-ceiling debit must fail.
async fn routed_outgoing(
    sender: &LdkProvider,
    receiver: &LdkProvider,
    before: &RoutedLedger,
    count: usize,
    fee: u64,
) -> RoutedPayments {
    let mut sent = BTreeMap::new();
    for (hash, (amount, direction, actual_fee)) in routed_ledger(sender).await {
        if before.contains_key(&hash) || direction != PaymentDirection::Outgoing {
            continue;
        }
        assert_eq!(amount, PRICE);
        assert_eq!(actual_fee, fee, "C's actual forwarding tariff");
        settle(receiver, &hash).await;
        assert!(sent.insert(hash, (amount, actual_fee)).is_none());
    }
    assert_eq!(sent.len(), count, "exactly the intended paid legs");
    sent
}

struct RoutedBooks {
    capacity: [u64; 3],
    ledgers: [RoutedLedger; 2],
    router_payments: std::collections::BTreeSet<String>,
}

impl RoutedBooks {
    async fn snapshot(a: &LdkProvider, h: &LdkProvider, c: &ldk_node::Node) -> Self {
        Self {
            capacity: [capacity(a.node()), capacity(h.node()), capacity(c)],
            ledgers: [routed_ledger(a).await, routed_ledger(h).await],
            router_payments: c
                .list_payments()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect(),
        }
    }

    async fn reconcile(
        &self,
        wallets: [&LdkProvider; 2],
        c: &ldk_node::Node,
        apps: [&app::App; 2],
        sent: [&RoutedPayments; 2],
    ) {
        let principal =
            sent.map(|payments| payments.values().map(|(amount, _)| amount).sum::<u64>());
        let fees = sent.map(|payments| payments.values().map(|(_, fee)| fee).sum::<u64>());
        let expected = [
            self.capacity[0] - principal[0] - fees[0] + principal[1],
            self.capacity[1] - principal[1] - fees[1] + principal[0],
            self.capacity[2] + fees[0] + fees[1],
        ];
        wait(
            "exact routed AI peer channel deltas, including C's earnings",
            || async {
                [
                    capacity(wallets[0].node()),
                    capacity(wallets[1].node()),
                    capacity(c),
                ] == expected
            },
        )
        .await;
        assert_eq!(
            c.list_payments()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect::<std::collections::BTreeSet<_>>(),
            self.router_payments,
            "C only forwards; no endpoint payments",
        );
        for index in 0..2 {
            let mut expected = self.ledgers[index].clone();
            for (payments, direction) in [
                (sent[index], PaymentDirection::Outgoing),
                (sent[1 - index], PaymentDirection::Incoming),
            ] {
                for (hash, (amount, fee)) in payments {
                    let fee = if direction == PaymentDirection::Outgoing {
                        *fee
                    } else {
                        0
                    };
                    assert!(expected
                        .insert(hash.clone(), (*amount, direction, fee))
                        .is_none());
                }
            }
            assert_eq!(
                routed_ledger(wallets[index]).await,
                expected,
                "A-out = H-in and H-out = A-in, one record per hash"
            );
            let app = apps[index];
            let used = principal[index] + fees[index];
            let grant = app.service.grant_view_for(&app.client);
            assert_eq!(
                grant.map_or(0, |grant| grant.used_msat),
                used,
                "owner allowance debits principal plus actual fees"
            );
            for grant in app.service.reload_from_disk().unwrap().grants {
                if let Some(budget) = grant.budget {
                    assert!(budget.pending.is_empty(), "no stranded debit");
                }
            }
            let (status, peers) = app.get("/api/v1/peers", false).await;
            assert_eq!(status, StatusCode::OK, "{peers}");
            assert_eq!(peers, json!([]), "A and H never list any contacts");
        }
    }
}

fn routed_request(step: u32, recipient: &NodeId, text: &str, max_total_msat: u64) -> Value {
    let mut body = request(step, recipient, text, max_total_msat);
    body["max_routing_fee_msat"] = json!(ROUTED_FEE_FLOOR_MSAT);
    body
}

async fn approve_routed_first_contact(app: &app::App, recipient: &NodeId) {
    let (status, quote) = app
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": recipient.to_hex()}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["admission_msat"], PRICE);
    assert_eq!(quote["message_msat"], PRICE);
    assert_eq!(quote["total_msat"], ROUTED_FIRST_CONTACT_MSAT);
    let grant = app.service.grant_view_for(&app.client).unwrap();
    let (status, body) = app
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": app.client, "grant_op_id": grant.op_id,
                "recipient": recipient.to_hex(), "max_total_msat": quote["total_msat"],
                "contact_budget_msat": null,
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// C charges on every paid leg in both directions. Losing the first HTTP
/// response must not cancel the server compose or make its retry pay again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/ai_peer_e2e.sh"]
async fn automated_clients_pay_unlisted_strangers_through_router_after_timeout() {
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (h, addr_h) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = infra::router(dirs[2].path(), &chain).await;
    for node in [a.node(), h.node(), &c] {
        chain.fund(node).await;
    }
    a.open_channel(&c.node_id().to_string(), &addr_c, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(a.node(), &c, &[h.node()]).await;
    c.open_channel(
        h.node().node_id(),
        addr_h.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    chain.confirm_channel(&c, h.node(), &[a.node()]).await;
    for (endpoint, other) in [(a.node(), h.node()), (h.node(), a.node())] {
        let channels = endpoint.list_channels();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].counterparty_node_id, c.node_id());
        assert_ne!(
            channels[0].counterparty_node_id,
            other.node_id(),
            "no direct A-H channel"
        );
    }
    router_tariff(&c);
    wait("C's tariff reaches A and H", || async {
        hop_policy(a.node(), &c).is_some() && hop_policy(h.node(), &c).is_some()
    })
    .await;
    let to_h = hop_policy(h.node(), &c).unwrap();
    let to_a = hop_policy(a.node(), &c).unwrap();
    let fee_h = hop_fee(to_h, PRICE);
    let fee_a = hop_fee(to_a, PRICE);
    assert!(fee_h > 0 && fee_a > 0, "C charges a positive fee both ways");
    assert_fee_fits(fee_h);
    assert_fee_fits(fee_a);

    // Real routed liquidity lets H reply; snapshot only after it commits so
    // setup principal/fees cannot be mistaken for app spending or C's earnings.
    let liquidity = 50_000_000;
    let invoice = h
        .create_invoice(liquidity, "AI peer reply liquidity", 600)
        .await
        .unwrap();
    a.pay_invoice_with_fee_limit(&invoice.bolt11, hop_fee(to_h, liquidity))
        .await
        .unwrap();
    settle(&a, &invoice.payment_hash).await;
    settle(&h, &invoice.payment_hash).await;
    assert_eq!(
        a.get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .fee_msat,
        Some(hop_fee(to_h, liquidity))
    );
    wait("routed reply liquidity committed", || async {
        capacity(h.node()) > 10_000_000 && a.money_ready().await && h.money_ready().await
    })
    .await;

    let roots = [42, 43].map(|seed| OwnerApprovalKey::from_seed(&[seed; 64], &[9; 32]).unwrap());
    let mut apps = Vec::new();
    for (index, wallet) in [a.clone(), h.clone()].into_iter().enumerate() {
        apps.push(
            app::App::start_with_options(
                dirs[index].path(),
                &chain,
                wallet,
                Some(app::Options {
                    identity: Arc::new(NodeIdentity::generate().unwrap().1),
                    chain_url: chain.api_url.clone(),
                    calls: Some(app::CallOptions {
                        block_msat: 10_000,
                        max_minutes: 3,
                        offer_msat: 1_000,
                        chat_msat: PRICE,
                    }),
                    readiness_gated: false,
                    owner_approval_key: Some(roots[index].verifying_key()),
                    chain: None,
                }),
            )
            .await,
        );
    }
    let mut hannah = apps.pop().unwrap();
    let mut alice = apps.pop().unwrap();
    let aid = *alice.state.identity.node_id();
    let hid = *hannah.state.identity.node_id();
    for app in [&mut alice, &mut hannah] {
        assert_eq!(app.refresh_token().await, json!(["read", "receive"]));
        assert!(app.service.grant_view_for(&app.client).is_none());
        assert!(app.service.device_keys_for(&app.client).is_empty());
    }
    assert!(!alice.state.session_manager.has_session(&hid).await);
    assert!(!hannah.state.session_manager.has_session(&aid).await);
    three_node::connect(&alice, &hannah, "unlisted routed A -> H Noise connection").await;
    for app in [&alice, &hannah] {
        assert!(app.transport.connected_privileged_peers().await.is_empty());
    }
    let books = RoutedBooks::snapshot(&a, &h, &c).await;
    let mut sent_a = BTreeMap::new();
    let mut sent_h = BTreeMap::new();
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    steps.pass("A-C-H ready, option-based read+receive apps and no contacts");

    // Both paired clients need their own signed allowance. An allowance alone
    // still cannot pay a stranger in either direction.
    for (app, peer, root) in [
        (&mut alice, &hid, &roots[0]),
        (&mut hannah, &aid, &roots[1]),
    ] {
        let (status, body) = app
            .post(
                "/api/v1/messages/compose",
                routed_request(
                    20,
                    peer,
                    "before owner allowance",
                    ROUTED_FIRST_CONTACT_MSAT,
                ),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        app_grant::approve(app, root, BUDGET).await;
    }
    let (status, body) = alice
        .post(
            "/api/v1/messages/compose",
            routed_request(21, &hid, "before one-time OK", ROUTED_FIRST_CONTACT_MSAT),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact");
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    approve_routed_first_contact(&alice, &hid).await;
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;

    let first = routed_request(
        22,
        &hid,
        "task step 22: hello through C",
        ROUTED_FIRST_CONTACT_MSAT,
    );
    let alice = Arc::new(alice);
    let server = alice.clone();
    let original_request = first.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let mut compose = tokio::spawn(async move {
        started_tx.send(()).unwrap();
        server
            .post("/api/v1/messages/compose", original_request, false)
            .await
    });
    started_rx.await.unwrap();
    // Timeout the client's wait on a borrowed JoinHandle, NEVER the server
    // future itself. Like an HTTP disconnect, this leaves compose running.
    assert!(
        tokio::time::timeout(Duration::from_millis(1), &mut compose)
            .await
            .is_err(),
        "client stops waiting before routed admission and message settle"
    );
    let (status, retry) = alice
        .post("/api/v1/messages/compose", first.clone(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    let (status, original) = tokio::time::timeout(Duration::from_secs(60), compose)
        .await
        .expect("server finishes despite client timeout")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{original}");
    assert_eq!(retry["operation_id"], first["operation_id"]);
    assert_eq!(original["operation_id"], first["operation_id"]);
    assert_eq!(retry["payment_hash"], original["payment_hash"]);
    assert_eq!(retry["message_id"], original["message_id"]);
    assert_eq!(retry["amount_msat"], FIRST_CONTACT);
    assert_eq!(original["amount_msat"], FIRST_CONTACT);
    assert_eq!(original["fee_paid_msat"], 2 * fee_h);
    assert_eq!(retry["fee_paid_msat"], original["fee_paid_msat"]);
    received(
        &mut hannah,
        &aid,
        &original,
        first["plaintext"].as_str().unwrap(),
    )
    .await;
    sent_a = routed_outgoing(&a, &h, &books.ledgers[0], 2, fee_h).await;
    assert_eq!(
        sent_a.get(original["payment_hash"].as_str().unwrap()),
        Some(&(PRICE, fee_h))
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    steps.pass(
        "HTTP-style timeout retry returns same hash; admission + message paid once at C's fee",
    );

    let second = routed_request(
        23,
        &hid,
        "task step 23: routed follow-up",
        PRICE + ROUTED_FEE_FLOOR_MSAT,
    );
    let (status, receipt) = alice
        .post("/api/v1/messages/compose", second.clone(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["amount_msat"], PRICE);
    assert_eq!(receipt["fee_paid_msat"], fee_h);
    received(
        &mut hannah,
        &aid,
        &receipt,
        second["plaintext"].as_str().unwrap(),
    )
    .await;
    let first_hashes = sent_a.clone();
    sent_a = routed_outgoing(&a, &h, &books.ledgers[0], 3, fee_h).await;
    assert!(first_hashes
        .iter()
        .all(|(hash, payment)| sent_a.get(hash) == Some(payment)));
    assert!(!first_hashes.contains_key(receipt["payment_hash"].as_str().unwrap()));
    assert_eq!(
        sent_a.get(receipt["payment_hash"].as_str().unwrap()),
        Some(&(PRICE, fee_h))
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    steps.pass("A's follow-up pays message plus C's actual fee only");

    let mut alice = match Arc::try_unwrap(alice) {
        Ok(app) => app,
        Err(_) => panic!("server task must release A"),
    };
    let reply = routed_request(
        24,
        &aid,
        "H's own automated client replies through C",
        ROUTED_FIRST_CONTACT_MSAT,
    );
    let (status, body) = hannah
        .post("/api/v1/messages/compose", reply.clone(), false)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["reason"], "first_contact",
        "H is still a stranger to A"
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    approve_routed_first_contact(&hannah, &aid).await;
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    // The failed operation is durable; the approved send is a new task step.
    let reply = routed_request(
        25,
        &aid,
        reply["plaintext"].as_str().unwrap(),
        ROUTED_FIRST_CONTACT_MSAT,
    );
    let (status, receipt) = hannah
        .post("/api/v1/messages/compose", reply.clone(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["operation_id"], reply["operation_id"]);
    assert_eq!(receipt["amount_msat"], PRICE);
    assert_eq!(
        receipt["readmission_msat"], PRICE,
        "H pays its own admission to A"
    );
    assert_eq!(receipt["fee_paid_msat"], 2 * fee_a);
    received(
        &mut alice,
        &hid,
        &receipt,
        reply["plaintext"].as_str().unwrap(),
    )
    .await;
    sent_h = routed_outgoing(&h, &a, &books.ledgers[1], 2, fee_a).await;
    assert_eq!(
        sent_h.get(receipt["payment_hash"].as_str().unwrap()),
        Some(&(PRICE, fee_a))
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
        .await;
    steps.pass("H's own owner-approved first contact pays admission + reply; A decrypts plaintext");
    assert_eq!(alice.used(), 3 * (PRICE + fee_h));
    assert_eq!(hannah.used(), 2 * (PRICE + fee_a));
    println!("AI PEER ROUTED PASS A-out=H-in=3 H-out=A-in=2 principal_msat={} C_fee_msat={} contacts=0 pending_debits=0",
        5 * PRICE, 3 * fee_h + 2 * fee_a);
    alice.stop().await;
    hannah.stop().await;
    a.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
    c.stop().unwrap();
}
