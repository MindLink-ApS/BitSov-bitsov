//! A paired client buys a service within its owner's ordinary spend grant.
use super::*;
use axum::http::StatusCode;
use konsensus_api::control::{self, ControlRequest, ControlResponse};
use konsensus_core::traits::lightning::PaymentDetails;
use std::collections::{BTreeMap, HashMap};

const PRICE: u64 = 2_001;
const PER_CALL: u64 = 2 * PRICE;
const DAILY: u64 = 5 * PRICE;
const TASK: &str = "summarize-service";
const COMPOSE: &str = "/api/v1/messages/compose";

// Keep the last observation outside the timed future so a deadline includes
// actual values, even if the next observation itself stalls.
async fn wait<F, Fut>(label: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = (bool, String)>,
{
    let mut observation = "observed=no completed poll; expected=one completed poll".to_owned();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let (ready, details) = check().await;
            observation = details;
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timeout: {label}: {observation}"));
}

async fn settle(wallet: &LdkProvider, hash: &str) {
    wait("payment settlement", || async {
        let payment = wallet.get_payment_status(hash).await.unwrap();
        assert_ne!(payment.status, PaymentStatus::Failed, "{hash}: {payment:?}");
        (
            payment.status == PaymentStatus::Settled,
            format!("hash={hash} observed={payment:?}; expected=status Settled"),
        )
    })
    .await;
}

// Main accepts UUIDv4 syntax. Keep it while deriving stable test ids from
// an unambiguous (task, step) encoding, so retries never invent another id.
fn operation_id(task: &str, step: u32) -> String {
    let digest = blake3::hash(&serde_json::to_vec(&(task, step)).unwrap());
    let mut bytes: [u8; 16] = digest.as_bytes()[..16].try_into().unwrap();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn request(peer: &app::App, step: u32, text: &str) -> Value {
    json!({
        "operation_id": operation_id(TASK, step),
        "recipient": peer.state.identity.node_id().to_hex(),
        "kind": 0, "plaintext": text, "wait_ack_ms": 30_000,
        // Tighten fee consent for both admission and act; never widen a grant.
        "max_routing_fee_msat": 0, "max_total_msat": PER_CALL,
    })
}

async fn owner(app: &app::App, request: ControlRequest) {
    let socket = app
        .state
        .data_dir
        .as_ref()
        .unwrap()
        .join(control::SOCKET_FILE);
    let reply = tokio::time::timeout(Duration::from_secs(5), control::send(&socket, &request))
        .await
        .expect("owner socket deadline")
        .expect("owner socket response");
    assert!(matches!(reply, ControlResponse::Ok { .. }), "{reply:?}");
}

async fn grant(app: &mut app::App) {
    let (status, pending) = app
        .post(
            "/api/v1/pair/elevation-request",
            json!({
                "scopes": ["spend"], "budget": {"budget_msat": DAILY},
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    assert!(app.service.grant_view_for(&app.client).is_none());
    let op_id = pending["op_id"].as_str().unwrap();
    // The owner reads the protected console file, as in three_node::elevate;
    // this confirmation is never returned to the paired client over HTTP.
    let console =
        std::fs::read_to_string(app.service.dir().join(format!("owner-approval-{op_id}"))).unwrap();
    let confirmation = console
        .lines()
        .find(|line| line.starts_with("GRANT ") && line.contains(" CODE "))
        .unwrap()
        .to_owned();
    owner(
        app,
        ControlRequest::Grant {
            op_id: op_id.to_owned(),
            confirmation,
            terms: konsensus_api::spend_budget::GrantTerms::new(DAILY)
                .per_call(PER_CALL)
                .for_secs(86_400),
        },
    )
    .await;
    assert_eq!(
        app.refresh_token().await,
        json!(["read", "wallet_read", "messages_read", "receive", "spend"])
    );
    let (status, body) = app.get("/api/v1/pair/grant", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (field, expected) in [
        ("budget_msat", DAILY),
        ("per_call_max_msat", PER_CALL),
        ("message_per_payment_max_msat", PER_CALL),
        ("used_msat", 0),
    ] {
        assert_eq!(body["grant"][field], expected, "{field}: {body}");
    }
    assert_eq!(
        body["grant"]["expires_at"].as_i64().unwrap()
            - body["grant"]["granted_at"].as_i64().unwrap(),
        86_400,
        "owner granted exactly one daily window"
    );
    let stored = app.service.reload_from_disk().unwrap();
    let budget = stored
        .grants
        .iter()
        .find(|g| g.client_id == app.client)
        .unwrap()
        .budget
        .as_ref()
        .unwrap();
    assert_eq!(budget.budget_msat, DAILY);
    assert_eq!(budget.per_call_max_msat, PER_CALL);
    assert!(app.service.device_keys_for(&app.client).is_empty());
}

// Unlike paid_call::Pair, this pair keeps both contact lists empty and opens
// a channel from each node's own funded wallet. No setup payment seeds replies.
struct Pair {
    a: app::App,
    h: app::App,
    wallets: [Arc<LdkProvider>; 2],
    _dirs: [tempfile::TempDir; 2],
    _chain: infra::Chain,
}

impl Pair {
    async fn start() -> Self {
        let chain = infra::Chain::start().await;
        let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
        let configs = dirs
            .each_ref()
            .map(|dir| infra::lightning_config(dir.path(), &chain.url));
        assert_ne!(configs[0].mnemonic, configs[1].mnemonic);
        let mut wallets = Vec::new();
        let mut apps = Vec::new();
        for (dir, config) in dirs.iter().zip(&configs) {
            let wallet = Arc::new(LdkProvider::new(config.clone()).await.unwrap());
            chain.fund(wallet.node()).await;
            apps.push(
                app::App::start_with_options(
                    dir.path(),
                    &chain,
                    wallet.clone(),
                    Some(app::Options {
                        identity: Arc::new(
                            NodeIdentity::from_mnemonic(&config.mnemonic, "").unwrap(),
                        ),
                        chain_url: chain.api_url.clone(),
                        calls: Some(app::CallOptions {
                            block_msat: 10_000,
                            max_minutes: 60,
                            offer_msat: 10_000,
                            chat_msat: PRICE,
                        }),
                        readiness_gated: true,
                        owner_approval_key: None,
                        chain: None,
                    }),
                )
                .await,
            );
            wallets.push(wallet);
        }
        let wallets: [Arc<LdkProvider>; 2] = wallets.try_into().ok().unwrap();
        let [a, h]: [app::App; 2] = apps.try_into().ok().unwrap();
        assert_ne!(a.state.identity.node_id(), h.state.identity.node_id());
        assert_ne!(wallets[0].node().node_id(), wallets[1].node().node_id());
        for (index, app) in [&a, &h].into_iter().enumerate() {
            let other = 1 - index;
            let (status, body) = app
                .post(
                    "/api/v1/payments/open-channel",
                    json!({
                        "operation_id": uuid::Uuid::new_v4().to_string(), "peer_pubkey": wallets[other].node().node_id().to_string(),
                        "peer_addr": configs[other].listening_address,
                        "amount_sats": 1_000_000, "announce": false,
                    }),
                    true,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            chain
                .confirm_channel(wallets[index].node(), wallets[other].node(), &[])
                .await;
            assert_eq!(
                wallets[index]
                    .node()
                    .list_channels()
                    .iter()
                    .filter(|c| c.is_outbound)
                    .count(),
                1
            );
        }
        // confirm_channel can see the first channel while the second is still
        // opening. Both must be usable before taking the monetary baseline.
        wait("both independently funded channels usable", || async {
            let observed = wallets.each_ref().map(|wallet| {
                let channels = wallet.node().list_channels();
                (
                    channels.len(),
                    channels.iter().filter(|c| c.is_usable).count(),
                )
            });
            let expected = [(2, 2); 2];
            (
                observed == expected,
                format!("observed={observed:?}; expected={expected:?} (total, usable)"),
            )
        })
        .await;
        wait("both wallets ready for service", || async {
            let observed = [
                wallets[0].money_ready().await,
                wallets[1].money_ready().await,
            ];
            (
                observed == [true; 2],
                format!("observed={observed:?}; expected=[true, true]"),
            )
        })
        .await;
        three_node::connect(&a, &h, "service stranger connection").await;
        for app in [&a, &h] {
            assert!(app.state.peer_registry.read().await.whitelist().is_empty());
            assert!(app.service.grant_view_for(&app.client).is_none());
        }
        assert!(
            !a.state
                .session_manager
                .has_session(h.state.identity.node_id())
                .await
        );
        Self {
            a,
            h,
            wallets,
            _dirs: dirs,
            _chain: chain,
        }
    }

    async fn stop(self) {
        // Unlike app_grant's ungated wallets, these RecoveringLightning
        // wrappers own backend shutdown. Retain them so App::stop cannot
        // trigger shutdown via Drop, then join their workers and check errors.
        // Keep the chain and directories alive until wallet persistence ends.
        let lightning = [
            self.a.state.lightning.clone(),
            self.h.state.lightning.clone(),
        ];
        self.a.stop().await;
        self.h.stop().await;
        for provider in lightning {
            provider.shutdown().await.unwrap();
        }
    }
}

type PaymentRow = (u64, PaymentDirection, PaymentStatus, Option<u64>);

#[derive(Debug, Default, PartialEq, Eq)]
struct Ledger {
    // This pair never pays itself: every nonempty hash must identify exactly
    // one row per node, with opposite directions on A and H. Do not deduplicate
    // hashed rows or allow a second row merely because its direction differs.
    lightning: BTreeMap<String, PaymentRow>,
    // LdkProvider converts on-chain rows (and BOLT12 rows without a hash)
    // to PaymentDetails with an empty payment_hash. Keep their multiplicity:
    // neither funding rows nor unexpected hashless payments may disappear.
    unhashed: HashMap<PaymentRow, usize>,
}

impl Ledger {
    fn from_rows(rows: Vec<PaymentDetails>) -> Self {
        let mut book = Self::default();
        for row in rows {
            let details = (row.amount_msat, row.direction, row.status, row.fee_msat);
            if row.payment_hash.is_empty() {
                *book.unhashed.entry(details).or_default() += 1;
            } else {
                assert!(
                    book.lightning.insert(row.payment_hash, details).is_none(),
                    "duplicate Lightning payment hash"
                );
            }
        }
        book
    }
}

#[test]
fn ledger_preserves_hashless_rows_and_their_multiplicity() {
    let funding = PaymentDetails {
        payment_hash: String::new(),
        preimage: None,
        amount_msat: 1_000_000_000,
        status: PaymentStatus::Settled,
        direction: PaymentDirection::Outgoing,
        timestamp: 0,
        memo: None,
        fee_msat: Some(156_000),
    };
    let incoming = PaymentDetails {
        amount_msat: 2_000_000_000,
        direction: PaymentDirection::Incoming,
        fee_msat: None,
        ..funding.clone()
    };
    let lightning = PaymentDetails {
        payment_hash: "01".repeat(32),
        amount_msat: PRICE,
        fee_msat: Some(0),
        ..funding.clone()
    };
    let rows = vec![funding.clone(), incoming, funding.clone(), lightning];
    let book = Ledger::from_rows(rows.clone());
    assert_eq!(
        book.lightning,
        BTreeMap::from([(
            "01".repeat(32),
            (
                PRICE,
                PaymentDirection::Outgoing,
                PaymentStatus::Settled,
                Some(0)
            )
        )])
    );
    assert_eq!(
        book.unhashed,
        HashMap::from([
            (
                (
                    1_000_000_000,
                    PaymentDirection::Outgoing,
                    PaymentStatus::Settled,
                    Some(156_000)
                ),
                2
            ),
            (
                (
                    2_000_000_000,
                    PaymentDirection::Incoming,
                    PaymentStatus::Settled,
                    None
                ),
                1
            ),
        ])
    );
    let mut reordered = rows.clone();
    reordered.reverse();
    assert_eq!(book, Ledger::from_rows(reordered));
    let mut extra = rows.clone();
    extra.push(funding);
    assert_ne!(book, Ledger::from_rows(extra), "extra hashless row");
    let mut missing = rows.clone();
    missing.remove(0);
    assert_ne!(book, Ledger::from_rows(missing), "missing hashless row");
    // Each monetary field remains significant even without a payment hash.
    for field in 0..4 {
        let mut changed = rows.clone();
        match field {
            0 => changed[0].amount_msat += 1,
            1 => changed[0].direction = PaymentDirection::Incoming,
            2 => changed[0].status = PaymentStatus::Failed,
            3 => changed[0].fee_msat = Some(1),
            _ => unreachable!(),
        }
        assert_ne!(book, Ledger::from_rows(changed));
    }
}

#[test]
#[should_panic(expected = "duplicate Lightning payment hash")]
fn ledger_rejects_duplicate_lightning_hash() {
    let row = PaymentDetails {
        payment_hash: "01".repeat(32),
        preimage: None,
        amount_msat: PRICE,
        status: PaymentStatus::Settled,
        direction: PaymentDirection::Outgoing,
        timestamp: 0,
        memo: None,
        fee_msat: Some(0),
    };
    Ledger::from_rows(vec![row.clone(), row]);
}

#[test]
#[should_panic(expected = "duplicate Lightning payment hash")]
fn ledger_rejects_duplicate_lightning_hash_in_opposite_direction() {
    let outgoing = PaymentDetails {
        payment_hash: "01".repeat(32),
        preimage: None,
        amount_msat: PRICE,
        status: PaymentStatus::Settled,
        direction: PaymentDirection::Outgoing,
        timestamp: 0,
        memo: None,
        fee_msat: Some(0),
    };
    let incoming = PaymentDetails {
        direction: PaymentDirection::Incoming,
        ..outgoing.clone()
    };
    Ledger::from_rows(vec![outgoing, incoming]);
}

async fn payments(wallet: &LdkProvider) -> Vec<PaymentDetails> {
    let rows = wallet.list_payments(100).await.unwrap();
    assert!(rows.len() < 100, "ledger snapshot must not be truncated");
    rows
}

#[derive(Debug, PartialEq, Eq)]
struct Books {
    capacity: [u64; 2],
    commitment_fees_msat: [u64; 2],
    onchain: [u64; 2],
    ledger: [Ledger; 2],
}

impl Books {
    async fn snapshot(pair: &Pair) -> Self {
        let mut ledger = [Ledger::default(), Ledger::default()];
        for (wallet, book) in pair.wallets.iter().zip(&mut ledger) {
            *book = Ledger::from_rows(payments(wallet).await);
        }
        let balances = pair.wallets.each_ref().map(|w| w.node().list_balances());
        Self {
            capacity: pair.wallets.each_ref().map(|w| capacity(w.node())),
            commitment_fees_msat: balances.each_ref().map(|balance| {
                balance
                    .lightning_balances
                    .iter()
                    .map(|balance| match balance {
                        ldk_node::LightningBalance::ClaimableOnChannelClose {
                            transaction_fee_satoshis,
                            ..
                        } => transaction_fee_satoshis * 1000,
                        _ => 0,
                    })
                    .sum()
            }),
            onchain: balances
                .each_ref()
                .map(|balance| balance.total_onchain_balance_sats),
            ledger,
        }
    }

    async fn unchanged(&self, pair: &Pair) {
        assert_eq!(
            &Self::snapshot(pair).await,
            self,
            "refusal/replay moved money or created a payment row"
        );
    }

    async fn reconcile(&self, pair: &Pair, sent: &[BTreeMap<String, u64>; 2]) {
        // ChannelDetails exposes no raw msat balance. Both capacities subtract
        // reserves and clamp at zero; their sum and channel value cannot recover
        // balances below those reserves. Closure balances are rounded to sats.
        // The two complete payment ledgers are the exact monetary authority.
        let mut expected = [Ledger::default(), Ledger::default()];
        for (index, ledger) in expected.iter_mut().enumerate() {
            ledger.unhashed = self.ledger[index].unhashed.clone();
            for (sender, rows) in sent.iter().enumerate() {
                for (hash, amount) in rows {
                    let (direction, fee) = if sender == index {
                        (PaymentDirection::Outgoing, Some(0))
                    } else {
                        (PaymentDirection::Incoming, None)
                    };
                    assert!(
                        ledger
                            .lightning
                            .insert(
                                hash.clone(),
                                (*amount, direction, PaymentStatus::Settled, fee)
                            )
                            .is_none(),
                        "one sender per payment hash: {hash}"
                    );
                }
            }
        }
        wait("exact service payment ledgers", || async {
            let now = Self::snapshot(pair).await;
            (
                now.ledger == expected,
                format!("observed={:?}; expected={expected:?}", now.ledger),
            )
        })
        .await;
        let now = Self::snapshot(pair).await;
        assert_eq!(now.onchain, self.onchain, "service never spends on-chain");
        for (index, ledger) in now.ledger.iter().enumerate() {
            assert_eq!(
                ledger.unhashed, self.ledger[index].unhashed,
                "service never creates or changes a hashless payment row"
            );
            assert_eq!(
                ledger.lightning.len(),
                sent[0].len() + sent[1].len(),
                "no failed, pending, or extra payments"
            );
            for (sender, rows) in sent.iter().enumerate() {
                for (hash, amount) in rows {
                    let row = ledger
                        .lightning
                        .get(hash)
                        .expect("matching payment hash at both nodes");
                    assert_eq!((row.0, row.2), (*amount, PaymentStatus::Settled));
                    assert_eq!(
                        row.1,
                        if sender == index {
                            PaymentDirection::Outgoing
                        } else {
                            PaymentDirection::Incoming
                        }
                    );
                    if sender == index {
                        assert_eq!(row.3, Some(0), "direct-channel routing fee");
                    } else {
                        assert_eq!(row.3, None, "receiver pays no routing fee");
                    }
                }
            }
        }
    }

    async fn check_capacity_drop(&self, pair: &Pair, sender: usize, amount_msat: u64) {
        // Check each send before traffic reverses. A receiver may remain below
        // reserve, so its capacity credit cannot be added back to a later net
        // balance. Routing fees are independently exactly zero in reconcile.
        // Bound any additional capacity loss by the larger observed commitment
        // fee budget, in msat, rather than inventing a fixed tolerance.
        let previous = std::cell::Cell::new(None);
        let stable_polls = std::cell::Cell::new(0);
        wait(
            "bounded sender capacity drop, stable for ten polls",
            || async {
                let now = Self::snapshot(pair).await;
                let state = (now.capacity, now.commitment_fees_msat);
                let stable = if previous.get() == Some(state) {
                    stable_polls.get() + 1
                } else {
                    1
                };
                previous.set(Some(state));
                stable_polls.set(stable);
                let fees = self.commitment_fees_msat[sender].max(now.commitment_fees_msat[sender]);
                let drop = i128::from(self.capacity[sender]) - i128::from(now.capacity[sender]);
                let maximum = amount_msat + fees;
                (
                    (i128::from(amount_msat)..=i128::from(maximum)).contains(&drop) && stable >= 10,
                    format!(
                        "sender={sender} before_msat={:?} observed_msat={:?} drop_msat={drop} \
                     commitment_fees_msat={:?}->{:?} stable_polls={stable}; \
                     expected=drop_msat in {amount_msat}..={maximum}, stable_polls>=10",
                        self.capacity,
                        now.capacity,
                        self.commitment_fees_msat,
                        now.commitment_fees_msat,
                    ),
                )
            },
        )
        .await;
    }
}

async fn receipt(
    pair: &Pair,
    body: &Value,
    sender: usize,
    total: u64,
    sent: &mut [BTreeMap<String, u64>; 2],
) {
    assert_eq!(body["delivered"], true, "{body}");
    assert_eq!(body["accepted"], true, "{body}");
    assert_eq!(body["state"], "acked", "{body}");
    assert_eq!(body["amount_msat"], total, "{body}");
    assert_eq!(body["fee_paid_msat"], 0, "{body}");
    let hash = body["payment_hash"].as_str().unwrap();
    assert!(
        !hash.is_empty(),
        "service receipt must have a Lightning hash"
    );
    for wallet in &pair.wallets {
        settle(wallet, hash).await;
        assert_eq!(
            wallet.get_payment_status(hash).await.unwrap().amount_msat,
            PRICE
        );
    }
    let rows = payments(&pair.wallets[sender]).await;
    // Funding debits also appear here; only hashed Lightning rows can be
    // matched to a service receipt. Reconciliation checks hashless rows too.
    let new: Vec<_> = rows
        .iter()
        .filter(|p| {
            !p.payment_hash.is_empty()
                && p.direction == PaymentDirection::Outgoing
                && !sent[sender].contains_key(&p.payment_hash)
        })
        .collect();
    let readmission = body["readmission_msat"].as_u64().unwrap_or(0);
    assert_eq!(
        new.iter().map(|p| p.amount_msat).sum::<u64>(),
        total + readmission
    );
    assert_eq!(new.len() as u64 * PRICE, total + readmission);
    assert!(new.iter().any(|p| p.payment_hash == hash));
    for row in new {
        for wallet in &pair.wallets {
            settle(wallet, &row.payment_hash).await;
        }
        assert_eq!(
            row.amount_msat, PRICE,
            "separate admission and act principals"
        );
        assert!(sent[sender]
            .insert(row.payment_hash.clone(), row.amount_msat)
            .is_none());
    }
}

async fn read_message(reader: &app::App, body: &Value, sender: &app::App, text: &str) {
    let id = body["message_id"].as_str().unwrap();
    let uri = format!("/api/v1/messages/{id}");
    let mut observed = None;
    let message = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (status, message) = reader.get(&uri, false).await;
            observed = Some((status, message.clone()));
            if status == StatusCode::OK && message["plaintext"].as_str() == Some(text) {
                break message;
            }
            assert!(
                matches!(status, StatusCode::OK | StatusCode::NOT_FOUND),
                "{message}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("paired HTTP message read deadline: observed={observed:?}; expected=status 200, plaintext={text:?}"));
    assert_eq!(message["sender"], sender.state.identity.node_id().to_hex());
    assert_eq!(message["payment_hash"], body["payment_hash"]);
    assert_eq!(message["payment_amount_msat"], PRICE);
    assert_ne!(message["ciphertext"], hex::encode(text));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/ai_peer_service_e2e.sh"]
async fn owner_limited_service() {
    let mut pair = Pair::start().await;
    assert_eq!(pair.a.refresh_token().await, json!(["read", "wallet_read", "messages_read", "receive"]));
    let claims =
        konsensus_api::auth::validate_token(&pair.a.token, &pair.a.state.jwt_secret).unwrap();
    assert_eq!(claims.cid.as_deref(), Some(pair.a.client.as_str()));
    assert!(claims.epc.is_some() && claims.idf.is_some());
    assert!(pair.a.service.device_keys_for(&pair.a.client).is_empty());
    let initial = Books::snapshot(&pair).await;
    assert!(initial.ledger.iter().all(|book| book.lightning.is_empty()));
    let mut sent = [BTreeMap::new(), BTreeMap::new()];
    let service = request(&pair.h, 1, "Summarize the supplied service document.");

    // 1. Read/receive pairing has no authority to spend.
    let (status, body) = pair.a.post(COMPOSE, service.clone(), false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body, "token lacks required scope: spend");
    initial.unchanged(&pair).await;

    // 2. A budget alone cannot buy a stranger's admission.
    grant(&mut pair.a).await;
    let (status, body) = pair.a.post(COMPOSE, service.clone(), false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "budget_exceeded");
    assert_eq!(body["reason"], "first_contact");
    assert_eq!(pair.a.used(), 0);
    initial.unchanged(&pair).await;

    // 3. Present-owner consent covers admission plus this paid request.
    owner(
        &pair.a,
        ControlRequest::ApproveFirstContact {
            client_id: pair.a.client.clone(),
            grant_op_id: pair.a.service.grant_view_for(&pair.a.client).unwrap().op_id,
            recipient: pair.h.state.identity.node_id().to_hex(),
            max_total_msat: PER_CALL,
            contact_budget_msat: None,
        },
    )
    .await;
    let (status, paid) = pair.a.post(COMPOSE, service.clone(), false).await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid["operation_id"], operation_id(TASK, 1));
    receipt(&pair, &paid, 0, PER_CALL, &mut sent).await;
    assert_eq!(sent[0].len(), 2, "admission and act each settle once");
    read_message(
        &pair.h,
        &paid,
        &pair.a,
        service["plaintext"].as_str().unwrap(),
    )
    .await;
    initial.reconcile(&pair, &sent).await;
    initial.check_capacity_drop(&pair, 0, PER_CALL).await;
    assert_eq!(pair.a.used(), PER_CALL);

    // 4. Retry the identical task step, including its payload and caps.
    let before = Books::snapshot(&pair).await;
    let (status, replay) = pair.a.post(COMPOSE, service.clone(), false).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, paid, "same durable receipt");
    before.unchanged(&pair).await;
    assert_eq!(pair.a.used(), PER_CALL);

    // 5. The existing call tariff quotes a larger service than this grant
    // permits. Neither its offer nor its hold may dispatch any payment.
    let before = Books::snapshot(&pair).await;
    let quoted = pair.h.state.pricing.get_price_msat(400).await.unwrap();
    assert_eq!(quoted, 10_000);
    assert!(
        quoted > PER_CALL,
        "zero-fee all-in quote exceeds the owner cap"
    );
    let mut expensive = request(&pair.h, 2, "");
    expensive["kind"] = json!(400);
    expensive["plaintext"] = json!(json!({"v":1, "call_id":"102030405060708090a0b0c0d0e0f000", "media":"audio", "sdp":paid_call::SDP}).to_string());
    expensive["max_total_msat"] = json!(quoted);
    let (status, body) = pair.a.post(COMPOSE, expensive, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "budget_exceeded");
    assert_eq!(body["reason"], "per_call");
    before.unchanged(&pair).await;
    assert_eq!(pair.a.used(), PER_CALL);

    // 6. Fill the same daily grant exactly; the next distinct step is unpaid.
    for step in 3..6 {
        let before = Books::snapshot(&pair).await;
        let req = request(&pair.h, step, "Continue the same service task.");
        let (status, body) = pair.a.post(COMPOSE, req, false).await;
        assert_eq!(status, StatusCode::OK, "step {step}: {body}");
        receipt(&pair, &body, 0, PRICE, &mut sent).await;
        initial.reconcile(&pair, &sent).await;
        before.check_capacity_drop(&pair, 0, PRICE).await;
        assert_eq!(pair.a.used(), sent[0].values().sum::<u64>());
        assert!(pair.a.used() <= DAILY);
    }
    assert_eq!(pair.a.used(), DAILY);
    let before = Books::snapshot(&pair).await;
    let next = request(&pair.h, 6, "One request beyond the daily allowance.");
    let (status, body) = pair.a.post(COMPOSE, next.clone(), false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "budget_exceeded");
    assert_eq!(body["reason"], "total");
    before.unchanged(&pair).await;
    assert_eq!(pair.a.used(), DAILY);
    let settled_outgoing = before.ledger[0]
        .lightning
        .values()
        .filter(|row| row.1 == PaymentDirection::Outgoing && row.2 == PaymentStatus::Settled)
        .map(|row| row.0 + row.3.expect("settled outgoing payment has a fee"))
        .sum::<u64>();
    assert_eq!(
        settled_outgoing, DAILY,
        "daily cap matches exact settled debits including fees"
    );

    // 7. The human pays for a reply from its own channel. If A's door needs
    // reverse admission, the normal capped chat flow pays that separately.
    let before_reply = Books::snapshot(&pair).await;
    let reply = request(&pair.a, 7, "The requested service result is ready.");
    let (status, body) = pair.h.post(COMPOSE, reply.clone(), true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    receipt(&pair, &body, 1, PRICE, &mut sent).await;
    // Main reads messages with Read; the ordinary client token retains both
    // Read and Receive throughout. It never uses an owner token or socket.
    assert_eq!(
        pair.a.refresh_token().await,
        json!(["read", "wallet_read", "messages_read", "receive", "spend"])
    );
    read_message(
        &pair.a,
        &body,
        &pair.h,
        reply["plaintext"].as_str().unwrap(),
    )
    .await;
    initial.reconcile(&pair, &sent).await;
    before_reply
        .check_capacity_drop(
            &pair,
            1,
            PRICE + body["readmission_msat"].as_u64().unwrap_or(0),
        )
        .await;
    assert_eq!(
        pair.a.used(),
        DAILY,
        "receiving never replenishes spend authority"
    );

    // 8. Revocation is enforced on the next HTTP request with the old token.
    owner(
        &pair.a,
        ControlRequest::RevokeGrant {
            client_id: Some(pair.a.client.clone()),
        },
    )
    .await;
    let before = Books::snapshot(&pair).await;
    let (status, body) = pair.a.post(COMPOSE, next, false).await;
    assert!(
        matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "{status}: {body}"
    );
    assert!(pair.a.service.grant_view_for(&pair.a.client).is_none());
    before.unchanged(&pair).await;

    // 9. Complete ledgers pair every hash, direction and msat, with no extras.
    initial.reconcile(&pair, &sent).await;
    assert_eq!(sent[0].values().sum::<u64>(), DAILY);
    assert!(
        pair.h
            .state
            .peer_registry
            .read()
            .await
            .whitelist()
            .is_empty(),
        "A remains a stranger in H's contacts"
    );
    println!(
        "SERVICE PASS checks=9 spend_msat={DAILY} per_call_msat={PER_CALL} routing_fee_msat=0"
    );
    pair.stop().await;
}
