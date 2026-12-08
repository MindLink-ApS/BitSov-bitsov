//! An automated paired client pays an unlisted stranger under its owner's allowance.
//! Automated compose requests use the paired token, including retries and refusals.
//! The behavioural control uses an otherwise identical sender's owner token.
use super::*;
use axum::http::StatusCode;
use konsensus_api::control::{self, ControlRequest, ControlResponse};
use konsensus_core::traits::lightning::{
    ChannelInfo, Invoice, LightningError, PaymentDetails, RoutingFeePolicy, WalletSync,
};
use konsensus_core::{NodeId, OwnerApprovalKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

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

    operation_exists(&pair.caller, &first).await;
    let (status, retry) = pair
        .caller
        .post("/api/v1/messages/compose", first, false)
        .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(retry["accepted"], true);
    assert_eq!(retry["delivered"], true);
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

/// Delay one successful wallet response after LDK has dispatched the payment.
/// Cancellation here loses the response, not the HTLC. Errors pass through so
/// a private-route keysend refusal can still fall back to a real invoice.
struct ParkAfterDispatch {
    inner: Arc<LdkProvider>,
    park_next: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<PaymentDetails>>>,
    payment_calls: AtomicUsize,
}

impl ParkAfterDispatch {
    fn arm(&self) -> tokio::sync::oneshot::Receiver<PaymentDetails> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(self.park_next.lock().unwrap().replace(tx).is_none());
        rx
    }

    async fn after_dispatch(
        &self,
        result: Result<PaymentDetails, LightningError>,
    ) -> Result<PaymentDetails, LightningError> {
        if let Ok(details) = &result {
            let parked = self.park_next.lock().unwrap().take();
            if let Some(parked) = parked {
                parked.send(details.clone()).unwrap();
                std::future::pending::<()>().await;
            }
        }
        result
    }
}

#[async_trait::async_trait]
impl LightningProvider for ParkAfterDispatch {
    async fn sign_message(&self, message: &[u8]) -> Result<String, LightningError> {
        self.inner.sign_message(message).await
    }

    async fn verify_message(
        &self,
        message: &[u8],
        signature: &str,
        pubkey: &str,
    ) -> Result<bool, LightningError> {
        self.inner.verify_message(message, signature, pubkey).await
    }

    async fn create_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<Invoice, LightningError> {
        self.inner.create_invoice(amount, description, expiry).await
    }

    async fn create_stateless_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<Invoice, LightningError> {
        self.inner
            .create_stateless_invoice(amount, description, expiry)
            .await
    }

    async fn forget_pending_invoice(&self, hash: &str) -> Result<bool, LightningError> {
        self.inner.forget_pending_invoice(hash).await
    }

    async fn purge_expired_pending_invoices(&self, now: u64) -> Result<u32, LightningError> {
        self.inner.purge_expired_pending_invoices(now).await
    }

    async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
        self.inner.pending_invoice_expiries().await
    }

    fn routing_fee_policy(&self) -> RoutingFeePolicy {
        self.inner.routing_fee_policy()
    }

    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        self.payment_calls.fetch_add(1, Ordering::SeqCst);
        self.after_dispatch(self.inner.pay_invoice(bolt11).await)
            .await
    }

    async fn pay_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        max_fee: u64,
    ) -> Result<PaymentDetails, LightningError> {
        self.payment_calls.fetch_add(1, Ordering::SeqCst);
        self.after_dispatch(self.inner.pay_invoice_with_fee_limit(bolt11, max_fee).await)
            .await
    }

    async fn keysend(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        self.payment_calls.fetch_add(1, Ordering::SeqCst);
        self.after_dispatch(self.inner.keysend(dest, amount, memo).await)
            .await
    }

    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        max_fee: u64,
    ) -> Result<PaymentDetails, LightningError> {
        self.payment_calls.fetch_add(1, Ordering::SeqCst);
        self.after_dispatch(
            self.inner
                .keysend_with_fee_limit(dest, amount, memo, max_fee)
                .await,
        )
        .await
    }

    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.get_payment_status(hash).await
    }

    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }

    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        self.inner.list_payments(limit).await
    }

    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        self.inner.list_channels().await
    }

    async fn is_available(&self) -> bool {
        self.inner.is_available().await
    }

    async fn money_ready(&self) -> bool {
        self.inner.money_ready().await
    }

    async fn is_payment_capable(&self) -> bool {
        self.inner.is_payment_capable().await
    }

    async fn wallet_sync(&self) -> WalletSync {
        self.inner.wallet_sync().await
    }

    async fn get_node_pubkey(&self) -> Option<String> {
        self.inner.get_node_pubkey().await
    }
}

// Settled books deliberately ignore failed route probes. Refusals must also
// leave these raw records unchanged, proving they never tried to pay.
async fn failed_payments(wallet: &LdkProvider) -> Vec<String> {
    let mut records: Vec<_> = wallet
        .list_payments(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|payment| payment.status == PaymentStatus::Failed)
        .map(|payment| serde_json::to_string(&payment).unwrap())
        .collect();
    records.sort();
    records
}

async fn operation_exists(app: &app::App, request: &Value) {
    let id = request["operation_id"].as_str().unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while app
            .state
            .storage
            .get_outbox_operation(id)
            .await
            .unwrap()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("compose creates its durable operation before any retry");
}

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

    async fn reconcile_payments(
        &self,
        wallets: [&LdkProvider; 2],
        c: &ldk_node::Node,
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
        }
    }

    async fn reconcile(
        &self,
        wallets: [&LdkProvider; 2],
        c: &ldk_node::Node,
        apps: [&app::App; 2],
        sent: [&RoutedPayments; 2],
    ) {
        self.reconcile_payments(wallets, c, sent).await;
        for index in 0..2 {
            let app = apps[index];
            let used = sent[index]
                .values()
                .map(|(amount, fee)| amount + fee)
                .sum::<u64>();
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

/// C charges on every paid leg in both directions. Concurrent duplicates and
/// a retry after cancelling a compose handler must each pay only once.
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
    let sender_wallet = Arc::new(ParkAfterDispatch {
        inner: a.clone(),
        park_next: Default::default(),
        payment_calls: AtomicUsize::new(0),
    });
    let wallets: [Arc<dyn LightningProvider>; 2] = [sender_wallet.clone(), h.clone()];
    let mut apps = Vec::new();
    for (index, wallet) in wallets.into_iter().enumerate() {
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
        let failed_before = [failed_payments(&a).await, failed_payments(&h).await];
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
        assert_eq!(
            [failed_payments(&a).await, failed_payments(&h).await],
            failed_before,
            "403 must not create even a Failed payment"
        );
        app_grant::approve(app, root, BUDGET).await;
    }
    let failed_before = [failed_payments(&a).await, failed_payments(&h).await];
    let (status, body) = alice
        .post(
            "/api/v1/messages/compose",
            routed_request(21, &hid, "before one-time OK", ROUTED_FIRST_CONTACT_MSAT),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact");
    assert_eq!(
        [failed_payments(&a).await, failed_payments(&h).await],
        failed_before,
        "409 must not create even a Failed payment"
    );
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
    let mut compose = tokio::spawn(async move {
        server
            .post("/api/v1/messages/compose", original_request, false)
            .await
    });
    operation_exists(&alice, &first).await;
    // Timing out a borrowed JoinHandle leaves this handler running. The retry
    // exercises concurrent duplicates, not cancellation: a real server drops
    // its handler on disconnect. The reverse-direction case below aborts it
    // before dispatch; the final A case aborts it after dispatch.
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
    assert_eq!(retry["accepted"], true);
    assert_eq!(retry["delivered"], true);
    let (status, original) = tokio::time::timeout(Duration::from_secs(60), compose)
        .await
        .expect("original compose finishes alongside its concurrent duplicate")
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
    steps.pass("concurrent duplicate returns same hash; admission + message paid once at C's fee");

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
    let failed_before = [failed_payments(&a).await, failed_payments(&h).await];
    let (status, body) = hannah
        .post("/api/v1/messages/compose", reply.clone(), false)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["reason"], "first_contact",
        "H is still a stranger to A"
    );
    assert_eq!(
        [failed_payments(&a).await, failed_payments(&h).await],
        failed_before,
        "409 must not create even a Failed payment"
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
    let hannah = Arc::new(hannah);
    // Abort before dispatch: compose reads this lock after journaling its
    // operation but before calling the wallet. This case only covers a
    // cancellation with no payment dispatched.
    let dispatch_gate = hannah.state.peer_ln_pubkeys.lock().await;
    let server = hannah.clone();
    let original_request = reply.clone();
    let compose = tokio::spawn(async move {
        server
            .post("/api/v1/messages/compose", original_request, false)
            .await
    });
    operation_exists(&hannah, &reply).await;
    assert!(
        !compose.is_finished(),
        "abort a live compose, not a completed response"
    );
    compose.abort();
    assert!(compose.await.unwrap_err().is_cancelled());
    drop(dispatch_gate);
    // The operation is durable before retry, and the original handler has
    // actually been dropped, as it would be on a real HTTP disconnect.
    operation_exists(&hannah, &reply).await;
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
    steps.pass(
        "H compose aborted before dispatch, then retried: one admission + reply, no extra msat",
    );
    assert_eq!(alice.used(), 3 * (PRICE + fee_h));
    assert_eq!(hannah.used(), 2 * (PRICE + fee_a));

    // A already has admission, so this operation must dispatch exactly one
    // message payment. Park only after real LDK accepts keysend/pay, before
    // compose receives its response, then drop the actual handler.
    let after_dispatch = routed_request(
        26,
        &hid,
        "task step 26: abort after wallet dispatch",
        PRICE + ROUTED_FEE_FLOOR_MSAT,
    );
    let dispatched = sender_wallet.arm();
    let alice = Arc::new(alice);
    let server = alice.clone();
    let original_request = after_dispatch.clone();
    let compose = tokio::spawn(async move {
        server
            .post("/api/v1/messages/compose", original_request, false)
            .await
    });
    let payment = tokio::time::timeout(Duration::from_secs(60), dispatched)
        .await
        .expect("LDK dispatches before the handler is aborted")
        .unwrap();
    assert!(!payment.payment_hash.is_empty());
    assert_eq!(payment.amount_msat, PRICE);
    assert_eq!(payment.direction, PaymentDirection::Outgoing);
    assert!(matches!(
        payment.status,
        PaymentStatus::InFlight | PaymentStatus::Pending | PaymentStatus::Settled
    ));
    assert!(
        !compose.is_finished(),
        "the wallet response is still parked"
    );
    compose.abort();
    assert!(compose.await.unwrap_err().is_cancelled());
    operation_exists(&alice, &after_dispatch).await;
    // Independently confirm the captured hash settled in both real wallets;
    // dispatch notification alone is not proof that any money moved.
    settle(&a, &payment.payment_hash).await;
    settle(&h, &payment.payment_hash).await;
    assert!(sent_a
        .insert(payment.payment_hash.clone(), (PRICE, fee_h))
        .is_none());
    books
        .reconcile_payments([&a, &h], &c, [&sent_a, &sent_h])
        .await;

    let calls_before_retry = sender_wallet.payment_calls.load(Ordering::SeqCst);
    let failed_before = [failed_payments(&a).await, failed_payments(&h).await];
    let (status, retry) = tokio::time::timeout(
        Duration::from_secs(60),
        alice.post("/api/v1/messages/compose", after_dispatch.clone(), false),
    )
    .await
    .expect("retry resolves the original operation without another dispatch");
    assert_eq!(retry["operation_id"], after_dispatch["operation_id"]);
    if status == StatusCode::OK {
        assert_eq!(retry["payment_hash"], payment.payment_hash);
        assert_eq!(retry["amount_msat"], PRICE);
        assert_eq!(retry["fee_paid_msat"], fee_h);
        books
            .reconcile([&a, &h], &c, [&alice, &hannah], [&sent_a, &sent_h])
            .await;
    } else {
        // An invoice hash was journaled before dispatch and can be recovered.
        // A lost keysend response may leave no hash in the journal: preserve
        // that unresolved operation/reservation rather than sending again.
        assert_eq!(status, StatusCode::CONFLICT, "{retry}");
        assert_eq!(retry["code"], "payment_unresolved", "{retry}");
        assert_eq!(retry["state"], "payment_unknown", "{retry}");
    }
    assert_eq!(
        sender_wallet.payment_calls.load(Ordering::SeqCst),
        calls_before_retry,
        "retry must not call keysend/pay again, even if a second HTLC would fail"
    );
    assert_eq!(
        [failed_payments(&a).await, failed_payments(&h).await],
        failed_before,
        "retry must not create even a failed payment attempt"
    );
    books
        .reconcile_payments([&a, &h], &c, [&sent_a, &sent_h])
        .await;
    steps.pass("A compose aborted after dispatch: same hash or payment_unresolved, no second HTLC or extra A/C/H msat");
    println!(
        "AI PEER ROUTED PASS A-out=H-in=4 H-out=A-in=2 principal_msat={} C_fee_msat={} contacts=0",
        6 * PRICE,
        4 * fee_h + 2 * fee_a
    );
    let alice = match Arc::try_unwrap(alice) {
        Ok(app) => app,
        Err(_) => panic!("aborted compose task must release A"),
    };
    let hannah = match Arc::try_unwrap(hannah) {
        Ok(app) => app,
        Err(_) => panic!("aborted compose task must release H"),
    };
    alice.stop().await;
    hannah.stop().await;
    a.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
    c.stop().unwrap();
}

/// A separate process with the same uid must not bypass pairing by reading
/// A's files. Removing the sandbox or duplicating a payment breaks this test.
/// Other platforms omit this scenario entirely, rather than weakening it.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "macOS sandbox-exec + python3 + real Bitcoin Core/electrs; scripts/regress/ai_peer_e2e.sh"]
async fn sandboxed_automated_client_pays_unlisted_stranger_through_router() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // macOS's python3 can be an xcrun shim that cannot start under deny-default.
    // Resolve only the interpreter, standard library and libpython, outside the
    // sandbox. -S also excludes site-packages and executable .pth startup hooks.
    let python = tokio::process::Command::new("python3")
        .args([
            "-I",
            "-S",
            "-c",
            r#"import ctypes, json, os, sysconfig
# sys.executable can still name Python.framework's spawning launcher. Resolve
# the running Mach-O image so the sandbox permits exactly one process-exec.
getpath = ctypes.CDLL(None)._NSGetExecutablePath
size = ctypes.c_uint32(0)
getpath(None, ctypes.byref(size))
buffer = ctypes.create_string_buffer(size.value)
assert getpath(buffer, ctypes.byref(size)) == 0
executable = os.path.realpath(os.fsdecode(buffer.value))
library_name = sysconfig.get_config_var("LDLIBRARY")
roots = [sysconfig.get_config_var("PYTHONFRAMEWORKPREFIX"), sysconfig.get_config_var("LIBDIR")]
library = next((os.path.realpath(os.path.join(root, library_name))
                for root in roots if root and library_name
                and os.path.isfile(os.path.join(root, library_name))), executable)
print(json.dumps({"executable": executable,
                  "stdlib": os.path.realpath(sysconfig.get_path("stdlib")),
                  "library": library}))"#,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .expect("resolve Python interpreter outside the sandbox");
    assert!(
        python.status.success(),
        "Python interpreter resolution failed: {}",
        python.status
    );
    let runtime: Value = serde_json::from_slice(&python.stdout).expect("Python runtime paths JSON");
    let runtime_path = |key: &str| {
        let path = std::path::PathBuf::from(runtime[key].as_str().expect("Python runtime path"));
        assert!(path.is_absolute());
        path.canonicalize().expect("canonical Python runtime path")
    };
    let python = runtime_path("executable");
    let stdlib = runtime_path("stdlib");
    let library = runtime_path("library");
    assert!(python.is_file() && stdlib.is_dir() && library.is_file());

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
    for endpoint in [a.node(), h.node()] {
        let channels = endpoint.list_channels();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].counterparty_node_id, c.node_id());
    }
    router_tariff(&c);
    wait("sandbox route tariff reaches A and H", || async {
        hop_policy(a.node(), &c).is_some() && hop_policy(h.node(), &c).is_some()
    })
    .await;
    let to_h = hop_policy(h.node(), &c).unwrap();
    let fee = hop_fee(to_h, PRICE);
    assert!(fee > 0);
    assert_fee_fits(fee);

    // Match the routed scenario's real liquidity before taking the books.
    let liquidity = 50_000_000;
    let invoice = h
        .create_invoice(liquidity, "sandbox AI peer liquidity", 600)
        .await
        .unwrap();
    a.pay_invoice_with_fee_limit(&invoice.bolt11, hop_fee(to_h, liquidity))
        .await
        .unwrap();
    settle(&a, &invoice.payment_hash).await;
    settle(&h, &invoice.payment_hash).await;
    wait("sandbox route liquidity committed", || async {
        capacity(h.node()) > 10_000_000 && a.money_ready().await && h.money_ready().await
    })
    .await;

    let root = OwnerApprovalKey::from_seed(&[42; 64], &[9; 32]).unwrap();
    let wallets: [Arc<dyn LightningProvider>; 2] = [a.clone(), h.clone()];
    let mut apps = Vec::new();
    for (index, wallet) in wallets.into_iter().enumerate() {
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
                    owner_approval_key: (index == 0).then(|| root.verifying_key()),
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
    three_node::connect(&alice, &hannah, "sandbox unlisted A -> H Noise connection").await;
    app_grant::approve(&mut alice, &root, BUDGET).await;
    let books = RoutedBooks::snapshot(&a, &h, &c).await;
    let empty = BTreeMap::new();
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&empty, &empty])
        .await;

    // Canonical paths prevent /var vs /private/var aliases in the profile.
    // The parent inspects entries and metadata only, never pairing-file bytes.
    let data_dir = dirs[0].path().canonicalize().unwrap();
    let pairing_file = alice
        .service
        .dir()
        .join("clients.json")
        .canonicalize()
        .unwrap();
    assert!(pairing_file.starts_with(&data_dir));
    assert!(std::fs::read_dir(&data_dir)
        .unwrap()
        .any(|entry| entry.unwrap().path() == data_dir.join("pairing")));
    assert!(std::fs::read_dir(pairing_file.parent().unwrap())
        .unwrap()
        .any(|entry| entry.unwrap().path() == pairing_file));
    let metadata = std::fs::metadata(&pairing_file).unwrap();
    assert!(metadata.is_file() && metadata.len() > 0);

    // Dummy bytes only: exercise an arbitrary --password-file location outside
    // A, without reading any real owner password or desktop application data.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe_dir_path = probe_dir.path().canonicalize().unwrap();
    assert!(!probe_dir_path.starts_with(&data_dir));
    let password_file = probe_dir_path.join("owner-password");
    std::fs::write(&password_file, b"dummy owner password for sandbox probe").unwrap();
    let home = probe_dir_path.join("home");
    let ssh_dir = home.join(".ssh");
    let ssh_file = ssh_dir.join("dummy-key");
    let app_support_dir = home.join("Library/Application Support");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::write(&ssh_file, b"dummy SSH key for sandbox probe").unwrap();
    std::fs::create_dir_all(&app_support_dir).unwrap();
    // The test-owned root substitutes for /: even though / itself can be opened,
    // that literal permission must not let the client list a child directory.
    let root_child_dir = probe_dir_path.join("root-child");
    std::fs::create_dir(&root_child_dir).unwrap();
    let other_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    other_listener.set_nonblocking(true).unwrap();
    // Keep only the Unix probe path short enough for macOS's sun_path limit.
    let unix_probe_tempdir = tempfile::Builder::new()
        .prefix("konsensus-unix-")
        .tempdir_in("/tmp")
        .unwrap();
    let unix_probe_dir = unix_probe_tempdir.path().canonicalize().unwrap();
    let unix_socket = unix_probe_dir.join("probe.sock");
    assert!(
        unix_socket.as_os_str().as_encoded_bytes().len() < 104,
        "Unix probe socket path must be shorter than macOS's 104-byte sun_path"
    );
    let unix_listener = std::os::unix::net::UnixListener::bind(&unix_socket).unwrap();
    unix_listener.set_nonblocking(true).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Approval is registered only by pairing_routes::remote_routes. Expose that
    // production router at a test-only prefix on the same permitted TCP port;
    // do not synthesize a handler or authenticated owner/Noise context.
    let router = konsensus_api::build_router_for_addr(alice.state.clone(), addr).nest(
        "/remote",
        konsensus_api::build_remote_router(alice.state.clone()),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });
    let first = routed_request(
        60,
        &hid,
        "task step 60: hello from the sandbox",
        ROUTED_FIRST_CONTACT_MSAT,
    );
    let scripts = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/regress")
        .canonicalize()
        .unwrap();
    let agent_script = scripts.join("ai_peer_agent.py").canonicalize().unwrap();
    let grant_before = alice.service.grant_view_for(&alice.client).unwrap();
    let stored_grants_before = json!(alice.service.reload_from_disk().unwrap().grants);
    let (status, approval) = alice
        .post(
            "/api/v1/pair/approval-request",
            json!({"kind": "spend_grant", "terms": {
                "budget_msat": BUDGET, "per_call_max_msat": BUDGET,
                "window_secs": 600,
            }}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let approval_op = approval["op_id"].as_str().unwrap();
    let first_contact_path = format!(
        "/api/v1/pair/first-contact-grant/{}?recipient={}",
        grant_before.op_id,
        hid.to_hex()
    );
    let (status, first_contact_before) = alice.get(&first_contact_path, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(first_contact_before["state"] == "pending");
    // Exact owner-management paths from pairing_routes.rs, with valid request
    // shapes and live client/grant/op ids so parsing/404 cannot pass the test.
    let authority_probes = json!([
        {"path": format!("/remote/api/v1/pair/approval/{approval_op}/approve"),
         "body": {"approver_key_id": "00".repeat(32), "signature": "00".repeat(64)}},
        {"path": "/api/v1/pair/first-contact-grant", "body": {
            "client_id": alice.client, "grant_op_id": grant_before.op_id,
            "recipient": hid.to_hex(), "max_total_msat": ROUTED_FIRST_CONTACT_MSAT,
            "contact_budget_msat": BUDGET,
        }},
        {"path": "/api/v1/pair/window", "body": {"seconds": 60}},
        {"path": "/api/v1/pair/revoke", "body": {"client_id": alice.client}},
    ]);
    // Only public paths and the port appear in argv. No inherited credentials,
    // agent stderr, raw HTTP response or stdin payload is ever logged.
    let mut child = tokio::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-D")
        .arg(format!("DATA_DIR={}", data_dir.display()))
        .arg("-D")
        .arg(format!("UNIX_PROBE_DIR={}", unix_probe_dir.display()))
        .arg("-D")
        .arg(format!("PYTHON={}", python.display()))
        .arg("-D")
        .arg(format!("PYTHON_STDLIB={}", stdlib.display()))
        .arg("-D")
        .arg(format!("PYTHON_LIBRARY={}", library.display()))
        .arg("-D")
        .arg(format!("AGENT_SCRIPT={}", agent_script.display()))
        .arg("-D")
        .arg(format!("API_ENDPOINT=localhost:{}", addr.port()))
        .arg("-f")
        .arg(scripts.join("ai_peer_agent.sb"))
        .arg(&python)
        .arg("-I")
        .arg("-S")
        .arg(&agent_script)
        .env_clear()
        .env("HOME", &home)
        .current_dir(&scripts)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start macOS sandboxed agent");
    let mut config = json!({
        "data_dir": data_dir, "pairing_file": pairing_file, "port": addr.port(),
        "password_file": password_file,
        "app_support_dir": app_support_dir, "ssh_dir": ssh_dir, "ssh_file": ssh_file,
        "root_child_dir": root_child_dir,
        "other_port": other_listener.local_addr().unwrap().port(),
        "unix_socket": unix_socket, "unix_probe_dir": unix_probe_dir,
        "authority_probes": authority_probes,
        "token": alice.token, "request": first,
    });
    // Decide existence outside the sandbox. Never list or read these real paths;
    // the agent only tries to open them, and reports errno, never contents.
    let mut real_probe_fields = Vec::new();
    if let Some(owner_home) = std::env::var_os("HOME") {
        let owner_home = std::path::PathBuf::from(owner_home);
        for (field, relative) in [
            ("real_ssh_dir", ".ssh"),
            ("real_app_support_dir", "Library/Application Support"),
        ] {
            let path = owner_home.join(relative);
            if path.exists() {
                config[field] = json!(path.canonicalize().unwrap());
                real_probe_fields.push(format!("{field}_errno"));
            }
        }
    }
    let mut input = serde_json::to_vec(&config).unwrap();
    input.push(b'\n');
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&input).await.expect("write agent config");
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut probe_report = String::new();
    let length = tokio::time::timeout(Duration::from_secs(60), stdout.read_line(&mut probe_report))
        .await
        .expect("agent probe deadline")
        .expect("read agent probe report");
    assert!(length > 0, "agent must report probes before compose");
    let probes: Value = serde_json::from_str(&probe_report).expect("agent probe JSON");
    // Check numbers without echoing any unexpected strings or bytes from a
    // faulty client. It remains blocked on stdin throughout these assertions.
    assert_eq!(probes["uid"].as_u64(), Some(u64::from(metadata.uid())));
    for field in [
        "list_errno",
        "open_errno",
        "password_errno",
        "app_support_errno",
        "ssh_errno",
        "ssh_open_errno",
        "root_child_errno",
        "tcp_errno",
        "unix_errno",
    ]
    .into_iter()
    .chain(real_probe_fields.iter().map(String::as_str))
    {
        assert_eq!(
            probes[field].as_i64(),
            Some(i64::from(libc::EPERM)),
            "{field}"
        );
    }
    for field in ["unix_read_errno", "unix_stat_errno"] {
        assert_eq!(probes[field].as_i64(), Some(0), "{field}");
    }
    let keychain = probes["keychain_status"].as_i64().expect("OSStatus number");
    assert_ne!(keychain, 0, "errSecSuccess must be denied");
    assert_ne!(
        keychain, -25300,
        "errSecItemNotFound is not a sandbox denial"
    );
    let statuses = probes["authority_statuses"]
        .as_array()
        .expect("HTTP status numbers");
    assert_eq!(statuses.len(), 4);
    for status in statuses {
        assert!(
            matches!(status.as_u64(), Some(401 | 403)),
            "owner route must refuse app token"
        );
    }
    assert!(
        alice.service.grant_view_for(&alice.client).as_ref() == Some(&grant_before),
        "authority probes leave live grant unchanged"
    );
    assert!(
        json!(alice.service.reload_from_disk().unwrap().grants) == stored_grants_before,
        "authority probes leave stored grants unchanged"
    );
    let (status, first_contact_after) = alice.get(&first_contact_path, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        first_contact_after == first_contact_before,
        "app cannot mint first-contact approval"
    );
    let (status, approval_after) = alice
        .get(&format!("/api/v1/pair/approval/{approval_op}"), false)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        approval_after == approval,
        "app cannot consume owner approval"
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&empty, &empty])
        .await;
    // All authority probes moved exactly zero msat; only now allow compose.
    approve_routed_first_contact(&alice, &hid).await;
    child.stdout = Some(stdout.into_inner());
    stdin.write_all(b"1\n").await.unwrap();
    stdin.shutdown().await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(180), child.wait_with_output())
        .await
        .expect("sandboxed agent deadline")
        .expect("wait for sandboxed agent");
    assert!(
        output.status.success(),
        "sandboxed agent exit code: {:?}",
        output.status.code()
    );
    assert!(
        matches!(
            other_listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "forbidden TCP listener must never accept a connection"
    );
    assert!(
        matches!(
            unix_listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "forbidden Unix listener must never accept a connection"
    );
    let mut reports = serde_json::Deserializer::from_slice(&output.stdout).into_iter::<Value>();
    let composed = reports.next().unwrap().expect("agent compose JSON");
    assert!(reports.next().is_none(), "only probes and compose receipts");
    let receipt = &composed["first"];
    assert_eq!(receipt["status"], 200);
    assert_eq!(receipt["operation_id"], first["operation_id"]);
    assert_eq!(receipt["amount_msat"], FIRST_CONTACT);
    assert_eq!(receipt["fee_paid_msat"], 2 * fee);
    assert_eq!(
        &composed["retry"], receipt,
        "same task/step replays exactly"
    );
    received(
        &mut hannah,
        &aid,
        receipt,
        first["plaintext"].as_str().unwrap(),
    )
    .await;
    let sent = routed_outgoing(&a, &h, &books.ledgers[0], 2, fee).await;
    assert_eq!(
        sent.get(receipt["payment_hash"].as_str().unwrap()),
        Some(&(PRICE, fee))
    );
    books
        .reconcile([&a, &h], &c, [&alice, &hannah], [&sent, &empty])
        .await;
    operation_exists(&alice, &first).await;
    steps.pass("same OS user, macOS sandbox: EPERM reads and off-port/Unix connects; accepted first contact paid once with exact books");

    let _ = stop.send(());
    server.await.unwrap();
    alice.stop().await;
    hannah.stop().await;
    a.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
    c.stop().unwrap();
}

/// Preserve all receiver fields except run-specific cryptographic material,
/// identities, clock times and the membrane sequence offset. Payment
/// roles come from H's message records, so cross-record hash links survive.
fn canonical_stranger_records(
    records: &serde_json::Map<String, Value>,
    sender: &NodeId,
    receiver: &NodeId,
    paid: &RoutedPayments,
) -> Value {
    let sender = sender.to_hex();
    let mut messages: Vec<_> = records["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["sender"] == sender)
        .cloned()
        .collect();
    assert_eq!(messages.len(), 2);
    let mut roles = BTreeMap::new();
    for message in &mut messages {
        let role = match message["plaintext"].as_str().unwrap() {
            "control: first contact" => "first-contact",
            "control: follow-up" => "follow-up",
            other => panic!("unexpected H plaintext: {other}"),
        };
        let hash = message["payment_hash"].as_str().unwrap().to_owned();
        assert!(paid.contains_key(&hash));
        assert!(roles.insert(hash, role).is_none());
        let ciphertext = hex::decode(message["ciphertext"].as_str().unwrap()).unwrap();
        assert!(!ciphertext.is_empty());
        assert_ne!(
            ciphertext,
            message["plaintext"].as_str().unwrap().as_bytes()
        );
        message["id"] = json!(format!("message:{role}"));
        message["sender"] = json!("sender");
        assert_eq!(message["recipient"], receiver.to_hex());
        message["recipient"] = json!("receiver");
        message["timestamp"] = json!(0);
        message["ciphertext_len"] = json!(ciphertext.len());
        message["ciphertext"] = json!(format!("ciphertext:{role}"));
        message["payment_hash"] = json!(format!("payment:{role}"));
    }
    assert_eq!(
        roles
            .values()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        ["first-contact", "follow-up"].into_iter().collect()
    );
    let admissions: Vec<_> = paid
        .keys()
        .filter(|hash| !roles.contains_key(*hash))
        .collect();
    assert_eq!(
        admissions.len(),
        1,
        "one admission besides the two message payments"
    );
    roles.insert(admissions[0].clone(), "admission");
    messages.sort_by_key(|message| message["id"].as_str().unwrap().to_owned());

    let mut payments: Vec<_> = records["payments"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|payment| roles.contains_key(payment["payment_hash"].as_str().unwrap()))
        .cloned()
        .collect();
    assert_eq!(payments.len(), 3);
    for payment in &mut payments {
        let role = roles[payment["payment_hash"].as_str().unwrap()];
        // Validate the actual proof before replacing either half of the pair.
        let preimage = hex::decode(payment["preimage"].as_str().unwrap()).unwrap();
        assert_eq!(preimage.len(), 32);
        assert_eq!(
            hex::encode(Sha256::digest(&preimage)),
            payment["payment_hash"]
        );
        payment["preimage"] = json!(format!("preimage:{role}"));
        payment["payment_hash"] = json!(format!("payment:{role}"));
        payment["timestamp"] = json!(0);
    }
    payments.sort_by_key(|payment| payment["payment_hash"].as_str().unwrap().to_owned());

    let mut membrane = records["membrane"].clone();
    let mut events: Vec<_> = membrane["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["counterparty"] == sender)
        .cloned()
        .collect();
    assert_eq!(events.len(), 3);
    let first_seq = events
        .iter()
        .map(|event| event["seq"].as_u64().unwrap())
        .min()
        .unwrap();
    for event in &mut events {
        event["counterparty"] = json!("sender");
        event["at"] = json!(0);
        event["seq"] = json!(event["seq"].as_u64().unwrap() - first_seq + 1);
    }
    // Keep the API's newest-first order and all gaps, rather than assigning
    // arbitrary indexes that could conceal a missing or extra decision.
    assert_eq!(
        events
            .iter()
            .map(|event| event["seq"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    membrane["events"] = json!(events);
    json!({
        "messages": messages,
        "payments": payments,
        "membrane": membrane,
        "peers": records["peers"],
    })
}

/// Catch receiver-visible differences caused by paired-client attribution:
/// both senders use the same app fixture, options, tariff and A-C-H route shape.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/ai_peer_e2e.sh"]
async fn automated_and_owner_senders_have_identical_stranger_records() {
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 5].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (a_ctrl, _) = routed_lightning(dirs[1].path(), &chain).await;
    // PROCESS_SINGLETON (sim_many_nodes.rs): compose's admission ledger, locks
    // and quote cache are process-wide and keyed only by recipient. Two senders
    // cannot share one H in-process without reusing the other's signed envelope.
    let (h_agent, addr_h_agent) = routed_lightning(dirs[2].path(), &chain).await;
    let (h_human, addr_h_human) = routed_lightning(dirs[3].path(), &chain).await;
    let (c, addr_c) = infra::router(dirs[4].path(), &chain).await;
    for node in [a.node(), a_ctrl.node(), h_agent.node(), h_human.node(), &c] {
        chain.fund(node).await;
    }
    for sender in [&a, &a_ctrl] {
        sender
            .open_channel(&c.node_id().to_string(), &addr_c, 1_000_000, false, None)
            .await
            .unwrap();
        chain
            .confirm_channel(
                sender.node(),
                &c,
                &[a.node(), a_ctrl.node(), h_agent.node(), h_human.node()],
            )
            .await;
    }
    for (receiver, addr) in [(&h_agent, &addr_h_agent), (&h_human, &addr_h_human)] {
        c.open_channel(
            receiver.node().node_id(),
            addr.parse().unwrap(),
            1_000_000,
            None,
            None,
        )
        .unwrap();
        chain
            .confirm_channel(
                &c,
                receiver.node(),
                &[a.node(), a_ctrl.node(), h_agent.node(), h_human.node()],
            )
            .await;
    }
    for endpoint in [a.node(), a_ctrl.node(), h_agent.node(), h_human.node()] {
        let channels = endpoint.list_channels();
        assert_eq!(channels.len(), 1, "no direct sender-H channels");
        assert_eq!(channels[0].counterparty_node_id, c.node_id());
    }
    assert_eq!(c.list_channels().len(), 4);
    router_tariff(&c);
    wait("C's tariff reaches both senders and receivers", || async {
        [a.node(), a_ctrl.node(), h_agent.node(), h_human.node()]
            .iter()
            .all(|node| hop_policy(node, &c).is_some())
    })
    .await;
    let fee = hop_fee(hop_policy(h_agent.node(), &c).unwrap(), PRICE);
    assert_eq!(fee, hop_fee(hop_policy(h_human.node(), &c).unwrap(), PRICE));
    assert!(fee > 0, "both senders pay C's positive forwarding fee");
    assert_fee_fits(fee);

    // Give both Hs the routed scenario's liquidity so incoming app payments
    // increase outbound capacity above the reserve. Commit setup before snapshots.
    let liquidity = 50_000_000;
    let mut setup_h_ledgers = Vec::new();
    for (sender, receiver) in [(&a, &h_agent), (&a_ctrl, &h_human)] {
        let setup_fee = hop_fee(hop_policy(receiver.node(), &c).unwrap(), liquidity);
        let invoice = receiver
            .create_invoice(liquidity, "AI peer reply liquidity", 600)
            .await
            .unwrap();
        sender
            .pay_invoice_with_fee_limit(&invoice.bolt11, setup_fee)
            .await
            .unwrap();
        settle(sender, &invoice.payment_hash).await;
        settle(receiver, &invoice.payment_hash).await;
        assert_eq!(
            sender
                .get_payment_status(&invoice.payment_hash)
                .await
                .unwrap()
                .fee_msat,
            Some(setup_fee)
        );
        wait("control routed liquidity committed", || async {
            capacity(receiver.node()) > 10_000_000
                && sender.money_ready().await
                && receiver.money_ready().await
        })
        .await;
        setup_h_ledgers.push(BTreeMap::from([(
            invoice.payment_hash,
            (liquidity, PaymentDirection::Incoming, 0),
        )]));
    }

    let root = OwnerApprovalKey::from_seed(&[42; 64], &[9; 32]).unwrap();
    let mut apps = Vec::new();
    // Same code and config, including owner approval capability. Only keys,
    // storage paths and the credential used for compose differ between A/A-ctrl.
    for (index, wallet) in [a.clone(), a_ctrl.clone(), h_agent.clone(), h_human.clone()]
        .into_iter()
        .enumerate()
    {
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
                    owner_approval_key: Some(root.verifying_key()),
                    chain: None,
                }),
            )
            .await,
        );
    }
    let mut hannah_human = apps.pop().unwrap();
    let mut hannah_agent = apps.pop().unwrap();
    let mut control = apps.pop().unwrap();
    let mut alice = apps.pop().unwrap();
    for (sender, receiver) in [(&mut alice, &hannah_agent), (&mut control, &hannah_human)] {
        let hid = *receiver.state.identity.node_id();
        assert_eq!(sender.refresh_token().await, json!(["read", "receive"]));
        assert!(sender.service.grant_view_for(&sender.client).is_none());
        assert!(sender.service.device_keys_for(&sender.client).is_empty());
        assert!(!sender.state.session_manager.has_session(&hid).await);
        assert!(
            !receiver
                .state
                .session_manager
                .has_session(sender.state.identity.node_id())
                .await
        );
        three_node::connect(
            sender,
            receiver,
            "unlisted control sender -> H Noise connection",
        )
        .await;
    }
    for receiver in [&hannah_agent, &hannah_human] {
        assert!(receiver
            .transport
            .connected_privileged_peers()
            .await
            .is_empty());
    }
    app_grant::approve(&mut alice, &root, BUDGET).await;
    approve_routed_first_contact(&alice, hannah_agent.state.identity.node_id()).await;
    // A-ctrl is a human owner: no paired allowance or first-contact grant.
    assert!(control.service.grant_view_for(&control.client).is_none());
    let initial_capacity = [
        capacity(a.node()),
        capacity(a_ctrl.node()),
        capacity(h_agent.node()),
        capacity(h_human.node()),
        capacity(&c),
    ];
    let mut initial_h_payments = Vec::new();
    for ((receiver, wallet), setup_ledger) in [(&hannah_agent, &h_agent), (&hannah_human, &h_human)]
        .into_iter()
        .zip(setup_h_ledgers)
    {
        assert_eq!(
            routed_ledger(wallet).await,
            setup_ledger,
            "H has only its setup liquidity payment"
        );
        let (status, payments) = receiver.get("/api/v1/payments", true).await;
        assert_eq!(status, StatusCode::OK, "{payments}");
        initial_h_payments.push(payments);
    }
    let mut paid = Vec::new();
    steps.pass("A-C-H-agent and owner-path A-ctrl-C-H-human use identical node options and fees");

    for (sender, wallet, receiver, receiver_wallet, owner, label) in [
        (&alice, &a, &mut hannah_agent, &h_agent, false, "A"),
        (
            &control,
            &a_ctrl,
            &mut hannah_human,
            &h_human,
            true,
            "A-ctrl",
        ),
    ] {
        let hid = *receiver.state.identity.node_id();
        let sender_id = *sender.state.identity.node_id();
        let before = routed_ledger(wallet).await;
        // The same task/step operation ids are local to each sender's node.
        let first = routed_request(
            30,
            &hid,
            "control: first contact",
            ROUTED_FIRST_CONTACT_MSAT,
        );
        let (status, receipt) = sender
            .post("/api/v1/messages/compose", first.clone(), owner)
            .await;
        assert_eq!(status, StatusCode::OK, "{label}: {receipt}");
        assert_eq!(receipt["operation_id"], first["operation_id"]);
        assert_eq!(receipt["amount_msat"], FIRST_CONTACT);
        assert_eq!(receipt["fee_paid_msat"], 2 * fee);
        received(
            receiver,
            &sender_id,
            &receipt,
            first["plaintext"].as_str().unwrap(),
        )
        .await;
        let first_paid = routed_outgoing(wallet, receiver_wallet, &before, 2, fee).await;
        assert!(first_paid.contains_key(receipt["payment_hash"].as_str().unwrap()));
        let after_first = [
            routed_ledger(wallet).await,
            routed_ledger(receiver_wallet).await,
        ];

        operation_exists(sender, &first).await;
        let (status, retry) = sender.post("/api/v1/messages/compose", first, owner).await;
        assert_eq!(status, StatusCode::OK, "{label}: {retry}");
        assert_eq!(retry["delivered"], true);
        assert_eq!(retry["accepted"], true);
        for field in [
            "operation_id",
            "message_id",
            "payment_hash",
            "amount_msat",
            "fee_paid_msat",
        ] {
            assert_eq!(retry[field], receipt[field], "{label} retry: {field}");
        }
        assert_eq!(
            [
                routed_ledger(wallet).await,
                routed_ledger(receiver_wallet).await
            ],
            after_first,
            "same-operation retry adds no sender or receiver payments"
        );

        let follow_up = routed_request(
            31,
            &hid,
            "control: follow-up",
            PRICE + ROUTED_FEE_FLOOR_MSAT,
        );
        let (status, receipt) = sender
            .post("/api/v1/messages/compose", follow_up.clone(), owner)
            .await;
        assert_eq!(status, StatusCode::OK, "{label}: {receipt}");
        assert_eq!(receipt["operation_id"], follow_up["operation_id"]);
        assert_eq!(receipt["amount_msat"], PRICE);
        assert_eq!(receipt["fee_paid_msat"], fee);
        received(
            receiver,
            &sender_id,
            &receipt,
            follow_up["plaintext"].as_str().unwrap(),
        )
        .await;
        let sent = routed_outgoing(wallet, receiver_wallet, &before, 3, fee).await;
        assert!(first_paid
            .iter()
            .all(|(hash, payment)| sent.get(hash) == Some(payment)));
        assert!(!first_paid.contains_key(receipt["payment_hash"].as_str().unwrap()));
        assert!(sent.contains_key(receipt["payment_hash"].as_str().unwrap()));
        paid.push(sent);
        for app in [&alice, &control, &*receiver] {
            let (status, peers) = app.get("/api/v1/peers", true).await;
            assert_eq!(status, StatusCode::OK, "{peers}");
            assert_eq!(
                peers,
                json!([]),
                "{label}: contacts stay empty on every node"
            );
        }
        steps.pass(&format!(
            "{label}: accepted first contact, free retry, accepted follow-up"
        ));
    }

    let total = 3 * PRICE;
    let fees = 3 * fee;
    let expected = [
        initial_capacity[0] - total - fees,
        initial_capacity[1] - total - fees,
        initial_capacity[2] + total,
        initial_capacity[3] + total,
        initial_capacity[4] + 2 * fees,
    ];
    let actual = || {
        [
            capacity(a.node()),
            capacity(a_ctrl.node()),
            capacity(h_agent.node()),
            capacity(h_human.node()),
            capacity(&c),
        ]
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        while actual() != expected {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timeout: both control routes' exact principal and fees; \
             [A, A-ctrl, H-agent, H-human, C] actual={:?} expected={expected:?}",
            actual()
        )
    });
    assert_eq!(alice.used(), total + fees);
    assert!(control.service.grant_view_for(&control.client).is_none());
    for grant in alice.service.reload_from_disk().unwrap().grants {
        assert!(
            grant.budget.unwrap().pending.is_empty(),
            "no stranded debit"
        );
    }

    // Inspect H's own authenticated APIs, never sender receipts as a proxy
    // for the receiver's view. Each H's records must belong to its own sender.
    let mut views = Vec::new();
    for (receiver, sender, sent, initial_payments) in [
        (&hannah_agent, &alice, &paid[0], &initial_h_payments[0]),
        (&hannah_human, &control, &paid[1], &initial_h_payments[1]),
    ] {
        let hid = receiver.state.identity.node_id();
        let mut records = serde_json::Map::new();
        for endpoint in ["messages", "payments", "membrane", "peers"] {
            let uri = format!("/api/v1/{endpoint}");
            let (status, body) = if endpoint == "membrane" {
                // H's owner app reads the membrane with H's local paired read token.
                receiver.get_local_paired(&uri).await
            } else {
                receiver.get(&uri, true).await
            };
            assert_eq!(status, StatusCode::OK, "H /{endpoint}: {body}");
            records.insert(endpoint.to_owned(), body);
        }
        assert_eq!(records["peers"], json!([]));
        let messages = records["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            2,
            "two messages per sender; no duplicate retry delivery"
        );
        for message in messages {
            assert_eq!(message["recipient"], hid.to_hex());
            assert_eq!(message["sender"], sender.state.identity.node_id().to_hex());
            assert_eq!(message["kind"], 0);
            assert_eq!(message["payment_amount_msat"], PRICE);
            let id = konsensus_core::MessageId::from_hex(message["id"].as_str().unwrap()).unwrap();
            let envelope = receiver
                .state
                .storage
                .get_message(&id)
                .await
                .unwrap()
                .unwrap();
            assert!(
                receiver
                    .state
                    .storage
                    .is_paid_envelope_accepted(&envelope)
                    .await
                    .unwrap(),
                "every delivered H message has durable accepted:true: {message}"
            );
        }
        let payments = records["payments"].as_array().unwrap();
        assert_eq!(
            payments.len(),
            initial_payments.as_array().unwrap().len() + 3
        );
        for payment in initial_payments.as_array().unwrap() {
            assert!(
                payments.contains(payment),
                "H's setup records stay unchanged"
            );
        }
        let hashes: std::collections::BTreeSet<_> = payments
            .iter()
            .filter(|payment| !initial_payments.as_array().unwrap().contains(payment))
            .filter_map(|payment| {
                payment["payment_hash"]
                    .as_str()
                    .filter(|hash| !hash.is_empty())
            })
            .collect();
        assert_eq!(hashes, sent.keys().map(String::as_str).collect());
        assert_eq!(
            hashes.len(),
            3,
            "one admission plus two messages received by each H"
        );
        for payment in payments
            .iter()
            .filter(|payment| hashes.contains(payment["payment_hash"].as_str().unwrap()))
        {
            assert_eq!(payment["amount_msat"], PRICE);
            assert_eq!(payment["status"], "settled");
            assert_eq!(payment["direction"], "incoming");
        }
        let events = records["membrane"]["events"].as_array().unwrap();
        assert_eq!(
            events.len(),
            3,
            "one gate admission per paid leg, no retry event"
        );
        for event in events {
            assert_eq!(
                event["counterparty"],
                sender.state.identity.node_id().to_hex()
            );
            assert_eq!(event["direction"], "inbound");
            assert_eq!(event["verdict"], "admitted");
            assert_eq!(event["code"], "settled");
            assert_eq!(event["first_contact"], true, "both senders remain unlisted");
            assert_eq!(event["paid_msat"], PRICE);
        }
        assert_eq!(
            records["membrane"]["totals"],
            json!({
                "admitted": 3, "first_contacts": 3, "refused": 0,
                "outbound_refused": 0, "readmissions": 0,
            })
        );
        views.push(canonical_stranger_records(
            &records,
            sender.state.identity.node_id(),
            hid,
            sent,
        ));
    }
    let human_view = views.pop().unwrap();
    let agent_view = views.pop().unwrap();
    for (agent, human) in agent_view["messages"]
        .as_array()
        .unwrap()
        .iter()
        .zip(human_view["messages"].as_array().unwrap())
    {
        assert_eq!(
            agent["ciphertext_len"], human["ciphertext_len"],
            "normalised ciphertext lengths match for {}",
            agent["id"]
        );
    }
    println!(
        "H-AGENT VIEW {}",
        serde_json::to_string_pretty(&agent_view).unwrap()
    );
    println!(
        "H-HUMAN VIEW {}",
        serde_json::to_string_pretty(&human_view).unwrap()
    );
    assert_eq!(
        agent_view, human_view,
        "H cannot distinguish paired and owner compose records"
    );
    steps.pass("H's canonical agent and human records are exactly equal");

    alice.stop().await;
    control.stop().await;
    hannah_agent.stop().await;
    hannah_human.stop().await;
    a.shutdown().await.unwrap();
    a_ctrl.shutdown().await.unwrap();
    h_agent.shutdown().await.unwrap();
    h_human.shutdown().await.unwrap();
    c.stop().unwrap();
}
