//! Paid messaging and calls with ordinary, signed app spend approvals.
use super::*;
use axum::http::StatusCode;
use konsensus_api::pairing::device;
use konsensus_core::payloads::call::Phase;
use konsensus_core::{MessageTransport, NodeId, OwnerApprovalKey};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const BUDGET: u64 = 500_000;
const PRICE: u64 = 10_000;
const CALL: &str = "112233445566778899aabbccddeeff00";

/// Enroll a separate approver, then approve the app's exact grant request.
/// The paying pairing never receives an owner device key or console elevation.
async fn approve(app: &mut app::App, root: &OwnerApprovalKey, requested_max: u64) {
    let service = &app.service;
    let owner_key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let owner = service
        .create_ticket_remote_pairing(
            "regtest approver",
            &hex::encode(owner_key.verifying_key().to_bytes()),
            &[9; 32],
        )
        .unwrap();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let proof = key
        .sign(
            &rng,
            device::registration_message(&service.bound_fingerprint(), &owner.client_id, &public)
                .as_bytes(),
        )
        .unwrap();
    let registration = service
        .request_device_key(
            &owner.client_id,
            &public,
            "regtest approver",
            &hex::encode(proof),
        )
        .unwrap();
    let console = std::fs::read_to_string(
        service
            .dir()
            .join(format!("owner-approval-{}", registration.op_id)),
    )
    .unwrap();
    let confirmation = console
        .lines()
        .find(|line| line.contains(" CODE "))
        .unwrap();
    let signature = root.sign(
        device::owner_approval_message(
            &service.bound_fingerprint(),
            &owner.client_pubkey,
            owner.epoch,
            &public,
        )
        .as_bytes(),
    );
    let device = service
        .approve_device_key(
            &registration.op_id,
            confirmation,
            &hex::encode(signature.to_bytes()),
        )
        .unwrap();

    let (status, pending) = app
        .post(
            "/api/v1/pair/approval-request",
            json!({"kind":"spend_grant", "terms": {
                "budget_msat": BUDGET, "per_call_max_msat": requested_max,
                "window_secs": 3600, "recipient": null,
            }}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "grant request: {pending}");
    assert!(service.grant_view_for(&app.client).is_none());
    // Approval signs and stores the owner's own per-payment value; messages
    // are capped at 6 sats only when they are paid.
    let cap = requested_max;
    assert_eq!(pending["request"]["terms"]["per_call_max_msat"], cap);
    let signature = key
        .sign(
            &rng,
            pending["approval_message"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
    service
        .approve_owner_request(
            &owner.client_id,
            owner.epoch,
            pending["op_id"].as_str().unwrap(),
            &device.key_id,
            &hex::encode(signature),
        )
        .unwrap();
    // Read the stored terms, not just the effective cap reported by the view.
    let stored = service.reload_from_disk().unwrap();
    let grant = stored
        .grants
        .iter()
        .find(|g| g.client_id == app.client)
        .unwrap();
    assert!(grant.owner_approval.is_some());
    assert_eq!(grant.granted_by, format!("device:{}", device.key_id));
    let budget = grant.budget.as_ref().unwrap();
    assert_eq!(budget.budget_msat, BUDGET);
    assert_eq!(budget.per_call_max_msat, cap);
    assert!(service.device_keys_for(&app.client).is_empty());
    assert_eq!(
        app.refresh_token().await,
        json!(["read", "receive", "spend"])
    );
    let (status, view) = app.get("/api/v1/pair/grant", false).await;
    assert_eq!(status, StatusCode::OK, "grant view: {view}");
    assert_eq!(view["grant"]["budget_msat"], BUDGET);
    assert_eq!(view["grant"]["per_call_max_msat"], cap);
    assert_eq!(
        view["grant"]["message_per_payment_max_msat"],
        cap.min(6_000)
    );
    assert_eq!(view["grant"]["call_per_payment_max_msat"], cap);
    assert_eq!(view["grant"]["used_msat"], 0);
}

async fn pair(minutes: u16, caller_max: u64) -> paid_call::Pair {
    pair_with_roots(minutes, caller_max, None).await.0
}

/// [`pair`], also returning each side's owner approval key (caller, callee).
/// `caller_higher` pins the NodeId order (see [`paid_call::Pair::start_ordered`]).
async fn pair_with_roots(minutes: u16, caller_max: u64, caller_higher: Option<bool>) -> (paid_call::Pair, [OwnerApprovalKey; 2]) {
    let roots = [(); 2].map(|_| {
        let mut seed = [0; 64];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
        OwnerApprovalKey::from_seed(&seed, &[9; 32]).unwrap()
    });
    let calls = |block_msat| app::CallOptions {
        block_msat,
        max_minutes: minutes,
        offer_msat: PRICE,
        chat_msat: 1_000,
    };
    let mut pair = paid_call::Pair::start_ordered(
        calls(7_000),
        calls(PRICE),
        roots.each_ref().map(|root| Some(root.verifying_key())),
        // Keep the production fee policy: direct-channel detection must remove
        // its usual 5,000 msat allowance without an explicit zero-fee request.
        Default::default(),
        caller_higher,
    )
    .await;
    approve(&mut pair.caller, &roots[0], caller_max).await;
    approve(&mut pair.callee, &roots[1], BUDGET).await;
    // The first contact listing can dial before the reciprocal listing, losing
    // the one-time Lightning info exchange. Reconnect once both are listed.
    let aid = pair.caller.state.identity.node_id();
    let bid = pair.callee.state.identity.node_id();
    let old_caller = pair.caller.transport.connected_since(bid).await.unwrap();
    let old_callee = pair.callee.transport.connected_since(aid).await.unwrap();
    pair.caller.transport.disconnect(bid).await.unwrap();
    three_node::connect(
        &pair.caller,
        &pair.callee,
        "app-grant listed peers reconnect",
    )
    .await;
    // Supervision may reconnect first; require a fresh socket at both ends
    // rather than waiting to observe a transient disconnected state.
    wait("app-grant replacement connections established", || async {
        pair.caller
            .transport
            .connected_since(bid)
            .await
            .is_some_and(|generation| generation != old_caller)
            && pair
                .callee
                .transport
                .connected_since(aid)
                .await
                .is_some_and(|generation| generation != old_callee)
    })
    .await;
    wait_direct_channel(&pair.caller, bid).await;
    wait_direct_channel(&pair.callee, aid).await;
    (pair, roots)
}

/// Match the API's direct-channel check for an offer followed by one block.
/// Repeat after reconnecting, before any further paid step.
async fn wait_direct_channel(app: &app::App, peer: &NodeId) {
    wait(
        &format!(
            "app-grant direct channel usable for offer plus one block {} -> {peer}",
            app.state.identity.node_id()
        ),
        || async {
            let Some(konsensus_api::state::PeerLightningKey::Verified(key)) =
                app.state.peer_ln_pubkeys.lock().await.get(peer).cloned()
            else {
                return false;
            };
            app.state
                .lightning
                .list_channels()
                .await
                .is_ok_and(|channels| {
                    channels.iter().any(|channel| {
                        channel.active
                            && channel.is_channel_ready != Some(false)
                            && channel.peer_pubkey.eq_ignore_ascii_case(&key)
                            && channel
                                .outbound_capacity_msat
                                .is_some_and(|cap| cap >= 2 * PRICE)
                    })
                })
        },
    )
    .await;
}

async fn signal(app: &app::App, peer: &NodeId, kind: u16, body: Value) -> (StatusCode, Value) {
    let amount = if matches!(kind, 400 | 404) {
        PRICE
    } else {
        1_000
    };
    signal_with_hold(
        app,
        peer,
        kind,
        body,
        amount,
        u64::from(app.state.max_call_minutes) * PRICE,
    )
    .await
}

/// `signal` with explicit payment and hold consent for a call offer.
async fn signal_with_hold(
    app: &app::App,
    peer: &NodeId,
    kind: u16,
    body: Value,
    max_total_msat: u64,
    max_hold_msat: u64,
) -> (StatusCode, Value) {
    let mut request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "recipient": peer.to_hex(), "kind":kind, "plaintext":body.to_string(),
        "max_total_msat":max_total_msat,
    });
    if kind == 400 {
        request["max_block_msat"] = json!(PRICE);
        request["max_hold_msat"] = json!(max_hold_msat);
    }
    app.post("/api/v1/messages/compose", request, false).await
}

fn offer() -> Value {
    json!({"v":1, "call_id":CALL, "media":"audio", "sdp":paid_call::SDP})
}

/// Independent settled ledger and channel snapshots, excluding setup liquidity.
struct Books {
    capacity: [u64; 2],
    used: [u64; 2],
    payments: [usize; 2],
}

impl Books {
    async fn snapshot(pair: &paid_call::Pair) -> Self {
        Self {
            capacity: [capacity(pair.a.node()), capacity(pair.b.node())],
            used: [pair.caller.used(), pair.callee.used()],
            payments: [
                pair.a.list_payments(100).await.unwrap().len(),
                pair.b.list_payments(100).await.unwrap().len(),
            ],
        }
    }

    async fn reconcile(&self, pair: &paid_call::Pair, sent_a: &[u64], sent_b: &[u64]) {
        let totals = [sent_a.iter().sum::<u64>(), sent_b.iter().sum::<u64>()];
        let expected = [
            self.capacity[0] - totals[0] + totals[1],
            self.capacity[1] - totals[1] + totals[0],
        ];
        wait("exact app-grant channel deltas", || async {
            [capacity(pair.a.node()), capacity(pair.b.node())] == expected
        })
        .await;
        for (index, (wallet, app, sent, received)) in [
            (&pair.a, &pair.caller, sent_a, sent_b),
            (&pair.b, &pair.callee, sent_b, sent_a),
        ]
        .into_iter()
        .enumerate()
        {
            let payments = wallet.list_payments(100).await.unwrap();
            assert_eq!(
                payments.len(),
                self.payments[index] + sent.len() + received.len()
            );
            let (status, grant) = app.get("/api/v1/pair/grant", false).await;
            assert_eq!(status, StatusCode::OK, "{grant}");
            assert_eq!(
                grant["grant"]["used_msat"],
                self.used[index] + totals[index]
            );
            assert_eq!(app.used(), self.used[index] + totals[index]);
        }
    }

    async fn unchanged(&self, pair: &paid_call::Pair) {
        self.reconcile(pair, &[], &[]).await;
        for (app, peer) in [(&pair.caller, &pair.callee), (&pair.callee, &pair.caller)] {
            assert!(app
                .service
                .call_spend_status(&peer.state.identity.node_id().to_hex(), CALL)
                .is_none());
            for grant in app.service.reload_from_disk().unwrap().grants {
                if let Some(budget) = grant.budget {
                    assert!(budget.pending.is_empty(), "refusal left a pending debit");
                    assert!(
                        budget.call_reservations.is_empty(),
                        "refusal left a call hold"
                    );
                }
            }
        }
    }
}

async fn receipt(pair: &paid_call::Pair, body: &Value, amount: u64, from_a: bool) {
    assert_eq!(body["delivered"], true, "{body}");
    assert_eq!(body["amount_msat"], amount, "{body}");
    let hash = body["payment_hash"].as_str().unwrap();
    for (wallet, outgoing) in [(&pair.a, from_a), (&pair.b, !from_a)] {
        settle(wallet, hash).await;
        let payment = wallet.get_payment_status(hash).await.unwrap();
        assert_eq!(payment.amount_msat, amount);
        assert_eq!(
            payment.direction,
            if outgoing {
                PaymentDirection::Outgoing
            } else {
                PaymentDirection::Incoming
            }
        );
        if outgoing {
            assert_eq!(payment.fee_msat, Some(0), "direct-channel payment");
        }
    }
}

async fn stop(pair: paid_call::Pair) {
    // Keep the chain and directories alive through handler and wallet shutdown.
    pair.caller.stop().await;
    pair.callee.stop().await;
    pair.a.shutdown().await.unwrap();
    pair.b.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn paid_message_and_reply() {
    let mut pair = pair(3, BUDGET).await;
    let before = Books::snapshot(&pair).await;
    // Both owners listed their peer during setup, so no admission is owed.
    let message = pair
        .caller
        .compose(&mut pair.callee, "app grant message")
        .await;
    receipt(&pair, &message, 1_000, true).await;
    let reply = pair
        .callee
        .compose(&mut pair.caller, "app grant reply")
        .await;
    receipt(&pair, &reply, 1_000, false).await;
    before.reconcile(&pair, &[1_000], &[1_000]).await;
    println!("APP GRANT PASS message_reply amount_msat=1000 routing_fee_msat=0");
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn paid_call_and_unused_hold_release() {
    let mut pair = pair(3, BUDGET).await;
    let before = Books::snapshot(&pair).await;
    let aid = *pair.caller.state.identity.node_id();
    let bid = *pair.callee.state.identity.node_id();
    let (status, body) = signal(&pair.caller, &bid, 400, offer()).await;
    assert_eq!(status, StatusCode::OK, "offer: {body}");
    receipt(&pair, &body, 10_000, true).await;
    device_rings(&mut pair.callee, &aid, CALL).await;
    let hold = pair
        .caller
        .service
        .call_spend_status(&bid.to_hex(), CALL)
        .unwrap();
    // Main reserves the one-sat closing signal with the three media blocks.
    assert_eq!(hold.reserved_msat, 31_000);
    assert_eq!(hold.remaining_msat, 31_000);
    assert_eq!(hold.spent_msat, 0);
    assert_eq!(hold.per_block_msat, 10_000);
    assert_eq!(hold.per_block_fee_msat, 0);
    assert_eq!(hold.max_call_minutes, 3);
    assert!(!hold.closed);
    assert_eq!(pair.caller.used(), before.used[0] + 41_000);
    let (status, body) = signal(
        &pair.callee,
        &aid,
        401,
        json!({"v":1, "call_id":CALL, "sdp":paid_call::SDP}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "answer: {body}");
    receipt(&pair, &body, 1_000, false).await;
    recv_kind(&mut pair.caller, &bid, 401).await;
    let mut hashes = std::collections::BTreeSet::new();
    let mut anchors = [0; 2];
    for ((app, peer), anchor) in [(&pair.caller, &bid), (&pair.callee, &aid)]
        .into_iter()
        .zip(&mut anchors)
    {
        let entry = app
            .state
            .storage
            .call_get(peer, CALL)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.phase, Phase::Live);
        assert_eq!(entry.paid_until_ms, None, "answer alone buys no block");
        *anchor = entry.deadline_ms - 30_000;
    }
    for seq in 0..2 {
        if seq > 0 {
            let due = pair
                .caller
                .state
                .storage
                .call_get(&bid, CALL)
                .await
                .unwrap()
                .unwrap()
                .next_block_due_ms()
                .unwrap();
            tokio::time::sleep(Duration::from_millis(
                due.saturating_sub(paid_call::now_ms()) + 20,
            ))
            .await;
        }
        let (status, body) =
            signal(&pair.caller, &bid, 404, json!({"call_id":CALL, "seq":seq})).await;
        assert_eq!(status, StatusCode::OK, "block {seq}: {body}");
        receipt(&pair, &body, 10_000, true).await;
        let received = recv_kind(&mut pair.callee, &aid, 404).await;
        assert_eq!(
            hex::encode(received.envelope.payment_proof.payment_hash),
            body["payment_hash"]
        );
        assert!(hashes.insert(body["payment_hash"].as_str().unwrap().to_owned()));
        for ((app, peer), anchor) in [(&pair.caller, &bid), (&pair.callee, &aid)]
            .into_iter()
            .zip(anchors)
        {
            let entry = app
                .state
                .storage
                .call_get(peer, CALL)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(entry.phase, Phase::Live);
            assert_eq!(entry.next_block_seq, seq + 1);
            assert_eq!(
                entry.paid_until_ms,
                Some(anchor + u64::from(seq + 1) * 60_000)
            );
        }
        let hold = pair
            .caller
            .service
            .call_spend_status(&bid.to_hex(), CALL)
            .unwrap();
        assert_eq!(hold.spent_msat, u64::from(seq + 1) * 10_000);
        assert_eq!(hold.remaining_msat, 31_000 - hold.spent_msat);
        assert_eq!(hold.released_msat, 0);
        assert_eq!(pair.caller.used(), before.used[0] + 41_000);
    }
    let (status, body) = signal(
        &pair.caller,
        &bid,
        403,
        json!({"v":1, "call_id":CALL, "reason":"hangup"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "hangup: {body}");
    receipt(&pair, &body, 1_000, true).await;
    let hangup = recv_kind(&mut pair.callee, &aid, 403).await;
    let hangup: Value = serde_json::from_str(hangup.plaintext.as_deref().unwrap()).unwrap();
    assert_eq!(hangup["reason"], "hangup");
    wait("app call hold released", || async {
        pair.caller
            .service
            .call_spend_status(&bid.to_hex(), CALL)
            .unwrap()
            .closed
    })
    .await;
    let hold = pair
        .caller
        .service
        .call_spend_status(&bid.to_hex(), CALL)
        .unwrap();
    assert_eq!(hold.spent_msat, 20_000);
    assert_eq!(hold.remaining_msat, 0);
    // The explicit app hangup is paid separately; its unused closing reserve releases.
    assert_eq!(hold.released_msat, 11_000);
    for (app, peer) in [(&pair.caller, &bid), (&pair.callee, &aid)] {
        let entry = app
            .state
            .storage
            .call_get(peer, CALL)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.phase, Phase::Ended);
    }
    before
        .reconcile(&pair, &[10_000, 10_000, 10_000, 1_000], &[1_000])
        .await;
    println!("APP GRANT PASS paid_call paid_blocks=2 block_seconds=60 spent_msat=31000 released_msat=11000 routing_fee_msat=0");
    stop(pair).await;
}

/// `call_hold_renew_v1` on real LDK: a two-minute hold is renewed by two
/// more minutes once at most two of its minutes are unpaid, so the call runs
/// past its first hold. Every one of the four minutes is paid once (four
/// distinct settled payments), the minute past the renewed hold is refused
/// unpaid, and the node ends the call at its paid boundary (`duration_cap`)
/// with its paid closing notice. Channels and the grant reconcile exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn renewed_hold_runs_the_call_past_its_first_hold() {
    let mut pair = pair(2, BUDGET).await;
    let before = Books::snapshot(&pair).await;
    let aid = *pair.caller.state.identity.node_id();
    let bid = *pair.callee.state.identity.node_id();
    let (status, body) = signal(&pair.caller, &bid, 400, offer()).await;
    assert_eq!(status, StatusCode::OK, "offer: {body}");
    receipt(&pair, &body, 10_000, true).await;
    device_rings(&mut pair.callee, &aid, CALL).await;
    let first = pair.caller.service.call_spend_status(&bid.to_hex(), CALL).unwrap();
    assert_eq!((first.max_call_minutes, first.reserved_msat), (2, 21_000));
    assert_eq!(pair.caller.used(), before.used[0] + 31_000);
    let (status, body) = signal(&pair.callee, &aid, 401, json!({"v":1, "call_id":CALL, "sdp":paid_call::SDP})).await;
    assert_eq!(status, StatusCode::OK, "answer: {body}");
    receipt(&pair, &body, 1_000, false).await;
    recv_kind(&mut pair.caller, &bid, 401).await;
    let renew = |from: u16, add: u16, max_hold_msat: u64| {
        let caller = &pair.caller;
        async move {
            caller.post("/api/v1/calls/renew", json!({
                "peer": bid.to_hex(), "call_id": CALL, "from_minutes": from, "add_minutes": add,
                "max_hold_msat": max_hold_msat,
            }), false).await
        }
    };
    let mut hashes = std::collections::BTreeSet::new();
    for seq in 0..4u32 {
        if seq > 0 {
            // Each end counts the minute from its own answer time: wait until both say it is due.
            let due = entry_of(&pair.caller, &bid).await.next_block_due_ms().unwrap()
                .max(entry_of(&pair.callee, &aid).await.next_block_due_ms().unwrap());
            tokio::time::sleep(Duration::from_millis(due.saturating_sub(paid_call::now_ms()) + 200)).await;
        }
        let (status, body) = signal(&pair.caller, &bid, 404, json!({"call_id":CALL, "seq":seq})).await;
        assert_eq!(status, StatusCode::OK, "block {seq}: {body}");
        receipt(&pair, &body, 10_000, true).await;
        let received = recv_kind(&mut pair.callee, &aid, 404).await;
        assert_eq!(hex::encode(received.envelope.payment_proof.payment_hash), body["payment_hash"]);
        assert!(hashes.insert(body["payment_hash"].as_str().unwrap().to_owned()), "minute {seq} paid once");
        if seq == 0 {
            // One minute of the first hold is unpaid: renew it by two more.
            let used = pair.caller.used();
            let (status, renewed) = renew(2, 2, 41_000).await;
            assert_eq!(status, StatusCode::OK, "renewal: {renewed}");
            assert_eq!((renewed["max_call_minutes"].as_u64(), renewed["reserved_msat"].as_u64()), (Some(4), Some(41_000)));
            assert_eq!(pair.caller.used(), used + 20_000, "the renewal reserves exactly two minutes");
            // Three unpaid minutes now: no further renewal ahead of the call.
            let (status, early) = renew(4, 2, 61_000).await;
            assert_eq!((status, early["reason"].as_str()), (StatusCode::CONFLICT, Some("call_renew_not_due")), "{early}");
            assert_eq!(pair.caller.used(), used + 20_000);
        }
        let hold = pair.caller.service.call_spend_status(&bid.to_hex(), CALL).unwrap();
        assert_eq!(hold.spent_msat, u64::from(seq + 1) * 10_000);
        assert_eq!(entry_of(&pair.callee, &aid).await.next_block_seq, seq + 1);
    }
    // The minute past the renewed hold is refused before anything is paid.
    let payments = pair.a.list_payments(100).await.unwrap().len();
    let (status, body) = signal(&pair.caller, &bid, 404, json!({"call_id":CALL, "seq":4})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "past the hold: {body}");
    assert_eq!(body["reason"], "call_duration_cap");
    assert_eq!(pair.a.list_payments(100).await.unwrap().len(), payments);
    // The caller's node ends the call at the paid boundary, past the first hold.
    let until = entry_of(&pair.caller, &bid).await.paid_until_ms.unwrap();
    tokio::time::sleep(Duration::from_millis(until.saturating_sub(paid_call::now_ms()))).await;
    wait("caller ends the call at its renewed cap", || async {
        entry_of(&pair.caller, &bid).await.phase == Phase::Ended
    })
    .await;
    let notice = recv_kind(&mut pair.callee, &aid, 403).await;
    let notice: Value = serde_json::from_str(notice.plaintext.as_deref().unwrap()).unwrap();
    assert_eq!(notice["reason"], "duration_cap");
    for (app, peer) in [(&pair.caller, &bid), (&pair.callee, &aid)] {
        wait("both ends ended", || async { entry_of(app, peer).await.phase == Phase::Ended }).await;
        assert_eq!(entry_of(app, peer).await.end_reason.map(|r| r.as_str()), Some("duration_cap"));
    }
    wait("renewed hold closed", || async {
        pair.caller.service.call_spend_status(&bid.to_hex(), CALL).unwrap().closed
    })
    .await;
    let hold = pair.caller.service.call_spend_status(&bid.to_hex(), CALL).unwrap();
    // Four minutes and the paid closing notice; nothing left to release.
    assert_eq!((hold.spent_msat, hold.remaining_msat, hold.released_msat), (41_000, 0, 0));
    before
        .reconcile(&pair, &[10_000, 10_000, 10_000, 10_000, 10_000, 1_000], &[1_000])
        .await;
    println!("APP GRANT PASS renewed_call first_hold_minutes=2 renewed_minutes=4 paid_blocks=4 reserved_msat=41000 spent_msat=41000 released_msat=0 end=duration_cap routing_fee_msat=0");
    stop(pair).await;
}

async fn entry_of(app: &app::App, peer: &NodeId) -> konsensus_core::payloads::call::CallEntry {
    app.state.storage.call_get(peer, CALL).await.unwrap().unwrap()
}

async fn refused(minutes: u16, cap: u64, reason: &str) {
    let pair = pair(minutes, cap).await;
    let before = Books::snapshot(&pair).await;
    let bid = pair.callee.state.identity.node_id();
    // Generous offer and hold consent leave the grant as the refusal boundary.
    let (status, body) =
        signal_with_hold(&pair.caller, bid, 400, offer(), 10 * BUDGET, 10 * BUDGET).await;
    assert_eq!(status, StatusCode::CONFLICT, "offer refusal: {body}");
    assert_eq!(body["code"], "budget_exceeded");
    assert_eq!(body["reason"], reason);
    if reason == "total" {
        assert_eq!(body["remaining_msat"], 500_000);
    }
    before.unchanged(&pair).await;
    println!("APP GRANT PASS refusal_{reason} paid_msat=0 open_holds=0");
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn sixty_minute_hold_exceeds_total_budget() {
    refused(60, BUDGET, "total").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn tighter_owner_limit_refuses_call() {
    refused(3, 1_000, "per_call").await;
}

/// One paid chat from the caller and what each side's books say about it.
struct Sent {
    label: String,
    op: String,
    hash: Option<String>,
    status: StatusCode,
    body: Value,
}

async fn settled(wallet: &LdkProvider, direction: PaymentDirection) -> Vec<(String, u64)> {
    wallet
        .list_payments(500)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == direction && p.status == PaymentStatus::Settled && !p.payment_hash.is_empty())
        .map(|p| (p.payment_hash, p.amount_msat))
        .collect()
}

/// Payment hashes of the caller's envelopes the callee holds.
async fn stored_at_callee(pair: &paid_call::Pair) -> Vec<String> {
    let bid = *pair.callee.state.identity.node_id();
    let aid = *pair.caller.state.identity.node_id();
    pair.callee
        .state
        .storage
        .get_messages_for_recipient(&konsensus_core::Recipient::Node(bid), 200, None)
        .await
        .unwrap()
        .into_iter()
        .filter(|m| m.sender == aid)
        .map(|m| hex::encode(m.payment_proof.payment_hash))
        .collect()
}

async fn send(pair: &paid_call::Pair, label: &str) -> Sent {
    send_op(pair, label, uuid::Uuid::new_v4().to_string()).await
}

/// Send `label` under operation `op`: a retry of a released operation reuses
/// its id, so it can never pay twice.
async fn send_op(pair: &paid_call::Pair, label: &str, op: String) -> Sent {
    let bid = pair.callee.state.identity.node_id();
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            json!({"operation_id": op, "recipient": bid.to_hex(), "kind": 0, "plaintext": label}),
            false,
        )
        .await;
    let hash = body["payment_hash"].as_str().map(str::to_owned);
    println!("RESTART send {label}: {status} {body}");
    Sent { label: label.into(), op, hash, status, body }
}

async fn sessions(pair: &paid_call::Pair, label: &str) {
    let aid = pair.caller.state.identity.node_id();
    let bid = pair.callee.state.identity.node_id();
    println!(
        "RESTART sessions {label}: A can_send={} A needs_renegotiation={} B has_session={} B can_send={}",
        pair.caller.state.session_manager.can_send(bid).await,
        pair.caller.state.session_manager.needs_renegotiation(bid).await,
        pair.callee.state.session_manager.has_session(aid).await,
        pair.callee.state.session_manager.can_send(aid).await,
    );
}

/// Refused before any payment while A's session recovery hands over: retry it.
fn released_for_handover(sent: &Sent) -> bool {
    sent.body["reason"] == "session_handover" && sent.body["state"] == "released" && sent.hash.is_none()
}

/// Per message: what A paid, what B settled, whether B holds the envelope
/// under its original proof, and A's operation state.
async fn books(pair: &paid_call::Pair, sent: &[Sent], label: &str) -> usize {
    let paid = settled(&pair.a, PaymentDirection::Outgoing).await;
    let received = settled(&pair.b, PaymentDirection::Incoming).await;
    let stored = stored_at_callee(pair).await;
    let mut delivered = 0;
    for s in sent {
        let Some(hash) = &s.hash else {
            println!("RESTART books {label} {}: {} no payment hash; body {}", s.label, s.status, s.body);
            continue;
        };
        let a = paid.iter().filter(|(h, _)| h == hash).map(|(_, m)| *m).sum::<u64>();
        let b = received.iter().filter(|(h, _)| h == hash).map(|(_, m)| *m).sum::<u64>();
        let at_b = stored.iter().filter(|h| *h == hash).count();
        let (_, op) = pair.caller.get(&format!("/api/v1/messages/operations/{}", s.op), false).await;
        delivered += usize::from(at_b > 0);
        println!(
            "RESTART books {label} {}: hash={} A_paid={a} B_settled={b} B_stored_with_original_proof={at_b} op_state={} op_delivered={}",
            s.label, &hash[..16], op["state"], op["delivered"]
        );
    }
    delivered
}

/// N5: a payee that restarts normally, then one restored from its recovery
/// words (same identity, no stored sessions), each receiving paid chats from a
/// payer that still holds its session. Prints the books for every message;
/// asserts that money follows delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn payee_restart_and_restore_books() {
    let calls = || app::CallOptions { block_msat: PRICE, max_minutes: 3, offer_msat: PRICE, chat_msat: 1_000 };
    let mut pair = pair(3, BUDGET).await;
    let mut sent = vec![send(&pair, "baseline").await];
    books(&pair, &sent, "baseline").await;

    // A normal restart: same data directory, sessions restored from its store.
    pair = pair.restart_callee(calls(), None, None).await;
    three_node::connect(&pair.caller, &pair.callee, "restart reconnect").await;
    sessions(&pair, "after normal restart").await;
    sent.push(send(&pair, "after normal restart").await);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(books(&pair, &sent, "after normal restart").await, 2, "a normal restart keeps both halves");

    // A restore: same identity, an empty data directory.
    let paid_before: std::collections::HashSet<String> =
        settled(&pair.a, PaymentDirection::Outgoing).await.into_iter().map(|(h, _)| h).collect();
    let restored = tempfile::tempdir().unwrap();
    pair = pair.restart_callee(calls(), None, Some(restored.path())).await;
    three_node::connect(&pair.caller, &pair.callee, "restore reconnect").await;
    sessions(&pair, "after restore").await;
    let first = sent.len();
    let mut handover_since = None;
    for n in 1..=3 {
        let s = send(&pair, &format!("after restore {n}")).await;
        if released_for_handover(&s) {
            handover_since.get_or_insert_with(std::time::Instant::now);
        }
        sent.push(s);
        sessions(&pair, &format!("after restore send {n}")).await;
    }
    // A send refused while the session recovery hands over paid nothing and is
    // retryable. Each refusal also counts against the grant's consecutive-
    // failure pause, so wait for the handover without sending (polling both
    // halves, at most 60 s), then retry each refused send once under its own
    // operation id: a released operation is attempted again, never replayed.
    let retry_deadline = std::time::Instant::now() + Duration::from_secs(60);
    let aid = *pair.caller.state.identity.node_id();
    let bid = *pair.callee.state.identity.node_id();
    while handover_since.is_some() && std::time::Instant::now() < retry_deadline {
        let repaired = !pair.caller.state.session_manager.needs_renegotiation(&bid).await
            && pair.callee.state.session_manager.has_session(&aid).await;
        if repaired {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let handover_ms = handover_since.map_or(0, |t| t.elapsed().as_millis());
    let mut retries = 0;
    for s in sent.iter_mut().skip(first) {
        if released_for_handover(s) {
            retries += 1;
            let (label, op) = (s.label.clone(), s.op.clone());
            *s = send_op(&pair, &label, op).await;
        }
    }
    let still_released = sent[first..].iter().filter(|s| released_for_handover(s)).count();
    println!(
        "RESTART HANDOVER took_ms={handover_ms} retries={retries} still_released={still_released}",
    );
    for tick in 0..18 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        sessions(&pair, &format!("restore +{}s", (tick + 1) * 10)).await;
        let delivered = books(&pair, &sent[first..], &format!("restore +{}s", (tick + 1) * 10)).await;
        if delivered == sent.len() - first {
            break;
        }
    }
    let paid: u64 = settled(&pair.a, PaymentDirection::Outgoing).await.iter()
        .filter(|(h, _)| sent[first..].iter().any(|s| s.hash.as_deref() == Some(h.as_str())))
        .map(|(_, m)| m).sum();
    let delivered = books(&pair, &sent[first..], "final").await;
    println!("RESTART SUMMARY restore: sends={} delivered={delivered} A_paid_total={paid}", sent.len() - first);
    assert_eq!(delivered, 3, "every message after the restore arrives once the handover is done");
    assert_eq!(paid, 3_000, "A pays exactly for what was delivered");
    let new_hashes: Vec<String> = settled(&pair.a, PaymentDirection::Outgoing).await.into_iter()
        .map(|(h, _)| h).filter(|h| !paid_before.contains(h)).collect();
    assert_eq!(new_hashes.len(), 3, "one payment per message, no extra payment hash: {new_hashes:?}");
    assert!(new_hashes.iter().all(|h| sent[first..].iter().any(|s| s.hash.as_deref() == Some(h.as_str()))),
        "every payment after the restore belongs to one of its sends: {new_hashes:?}");
    stop(pair).await;
    drop(restored);
}

/// A paid first contact after the payer lost its session while the payee kept
/// its (now stale) half: dropped in place, or the payer restored from its
/// recovery words. The payee offers a fresh prekey on the admission proof, so
/// the message arrives within the admission window and admission is paid once.
/// `payee_initiates`: the payee holds the lower NodeId, so it runs X3DH and its
/// stale half meets the payer's offers; otherwise the payer runs it. Both
/// orders are tested: the outcome must not depend on who holds the lower id.
async fn payer_lost_session(restore: bool, payee_initiates: bool) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let label = match (restore, payee_initiates) {
        (true, true) => "payer restore (payee initiates)",
        (true, false) => "payer restore (payer initiates)",
        (false, true) => "payer drop (payee initiates)",
        (false, false) => "payer drop (payer initiates)",
    };
    let calls = || app::CallOptions { block_msat: 7_000, max_minutes: 3, offer_msat: PRICE, chat_msat: 1_000 };
    let (mut pair, roots) = pair_with_roots(3, BUDGET, Some(payee_initiates)).await;
    let (aid, bid) = (*pair.caller.state.identity.node_id(), *pair.callee.state.identity.node_id());
    assert_eq!(bid.as_bytes() < aid.as_bytes(), payee_initiates, "NodeId order pinned");
    let mut sent = vec![send(&pair, "baseline").await];
    assert_eq!(books(&pair, &sent, "baseline").await, 1);
    let restored = tempfile::tempdir().unwrap();
    if restore {
        pair = pair.restart_caller(calls(), Some(roots[0].verifying_key()), Some(restored.path())).await;
        // A restored node has no pairing: the owner approves the app again.
        approve(&mut pair.caller, &roots[0], BUDGET).await;
        three_node::connect(&pair.caller, &pair.callee, "payer restore reconnect").await;
    } else {
        assert!(pair.caller.state.session_manager.remove_session(&bid).await);
    }
    sessions(&pair, label).await;
    assert!(!pair.caller.state.session_manager.has_session(&bid).await, "the payer has no session");
    assert!(pair.callee.state.session_manager.can_send(&aid).await, "the payee still holds its half");
    // With no session the payer's app sees a first contact: the owner confirms
    // it once (quote, then grant). Neither pays anything.
    let (status, quote) = pair
        .caller
        .post("/api/v1/messages/first-contact/quote", json!({"recipient": bid.to_hex()}), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    println!("RESTART {label}: first-contact quote {quote}");
    // The channel to the payee is direct (no routing fee). A restored node has
    // not yet relearned that, and quotes the routed ceiling: confirm the
    // admission and message alone.
    let total = quote["admission_msat"].as_u64().unwrap() + quote["message_msat"].as_u64().unwrap();
    let grant = pair.caller.service.grant_view_for(&pair.caller.client).unwrap();
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({"client_id": pair.caller.client, "grant_op_id": grant.op_id, "recipient": bid.to_hex(),
                   "max_total_msat": total, "contact_budget_msat": 200_000}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before: Vec<_> = settled(&pair.a, PaymentDirection::Outgoing).await;
    let op = uuid::Uuid::new_v4().to_string();
    let started = std::time::Instant::now();
    let (status, body) = pair
        .caller
        .post(
            "/api/v1/messages/compose",
            json!({"operation_id": op, "recipient": bid.to_hex(), "kind": 0, "plaintext": label, "max_total_msat": total, "max_routing_fee_msat": 0}),
            false,
        )
        .await;
    let took = started.elapsed();
    println!("RESTART {label}: {status} in {took:?} {body}");
    let new: Vec<_> = settled(&pair.a, PaymentDirection::Outgoing).await.into_iter().filter(|p| !before.contains(p)).collect();
    println!("RESTART {label}: new outgoing payments {:?}", new.iter().map(|(h, m)| (&h[..16], *m)).collect::<Vec<_>>());
    let record = |tag: &'static str| {
        let (pair, op) = (&pair, op.clone());
        async move {
            let (_, rec) = pair.caller.get(&format!("/api/v1/messages/operations/{op}"), false).await;
            println!(
                "RESTART {label} {tag}: op state={} accepted={} retry_allowed={} delivered={} last_error={}",
                rec["state"], rec["accepted"], rec["retry_allowed"], rec["delivered"], rec["last_error"]
            );
        }
    };
    record("after send").await;
    let accepted = body["accepted"] == true;
    if !accepted {
        // Observe: retry the same operation every 15 s for up to 5 minutes, with
        // no restart of either node. Does it ever deliver, and at what cost?
        let mut healed = None;
        for attempt in 1..=20u32 {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let (rstatus, rbody) = pair
                .caller
                .post(
                    "/api/v1/messages/compose",
                    json!({"operation_id": op, "recipient": bid.to_hex(), "kind": 0, "plaintext": label, "max_total_msat": total, "max_routing_fee_msat": 0}),
                    false,
                )
                .await;
            let paid_now: u64 = settled(&pair.a, PaymentDirection::Outgoing).await.into_iter()
                .filter(|p| !before.contains(p)).map(|(_, m)| m).sum();
            println!(
                "RESTART {label} OBSERVE retry {attempt} at +{:?}: {rstatus} accepted={} state={} paid_total_since_send={paid_now}",
                started.elapsed(), rbody["accepted"], rbody["state"]
            );
            record("observe").await;
            if rbody["accepted"] == true {
                healed = Some((attempt, started.elapsed(), paid_now));
                break;
            }
        }
        let stored = books(&pair, &[Sent { label: label.into(), op: op.clone(), hash: body["payment_hash"].as_str().map(str::to_owned), status, body: body.clone() }], "observe").await;
        println!("RESTART {label} OBSERVE result: healed={healed:?} stored={stored}");
    }
    let hash = body["payment_hash"].as_str().map(str::to_owned);
    sent.push(Sent { label: label.into(), op: op.clone(), hash, status, body: body.clone() });
    let delivered = books(&pair, &sent[1..], label).await;
    assert!(accepted, "accepted on the first send: {status} {body}");
    assert!(took < Duration::from_secs(25), "delivered within the admission window: {took:?}");
    assert_eq!(new.len(), 2, "exactly one admission and one message: {new:?}");
    assert_eq!(delivered, 1);
    stop(pair).await;
    drop(restored);
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn payer_drop_first_contact_heals_with_one_admission_payee_initiates() {
    payer_lost_session(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn payer_drop_first_contact_heals_with_one_admission_payer_initiates() {
    payer_lost_session(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn payer_restore_first_contact_heals_with_one_admission_payee_initiates() {
    payer_lost_session(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Bitcoin Core + electrs; scripts/regress/two_node_app_grant_e2e.sh"]
async fn payer_restore_first_contact_heals_with_one_admission_payer_initiates() {
    payer_lost_session(true, false).await;
}
