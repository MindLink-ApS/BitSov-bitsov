//! Sending side of free call replies (`[calls] call_reply_free_v1`): the
//! callee's answer and its decline go out at no charge, with no grant debit,
//! no reservation and no invoice, only to a caller that advertised the switch
//! and only for a call this node is ringing for. Everything else, and the
//! same fixtures with the switch off, keep the paid path.
use super::*;

pub(super) const FREE: &str = "Custom(\"call_reply_free_v1\")";

/// A paired app on a node with free replies `on`, ringing for an incoming
/// call `call_id` from the contact, which advertises `peer_caps`.
pub(super) async fn ringing(on: bool, peer_caps: &[&str], call_id: &str) -> (Fx, String, Arc<ConnectedStubTransport>) {
    let (fx, token, transport) = awaiting_device(on, peer_caps, call_id).await;
    let fetched = fx.state.storage.call_get(&fx.peer, call_id).await.unwrap().unwrap()
        .device_fetched(konsensus_api::calls::now_ms()).unwrap();
    fx.state.storage.call_put(&fx.peer, call_id, &fetched).await.unwrap();
    (fx, token, transport)
}

/// As [`ringing`], before any device fetched the offer: the call waits for one.
pub(super) async fn awaiting_device(on: bool, peer_caps: &[&str], call_id: &str) -> (Fx, String, Arc<ConnectedStubTransport>) {
    let (mut fx, token) = prepared().await;
    let peer = fx.peer;
    let transport = Arc::new(ConnectedStubTransport::answering(vec![peer], &fx.state)
        .with_invoice_responder(move |_, amount| {
            let bolt11 = create_test_bolt11(amount);
            let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                payment_hash: invoice.payment_hash().to_string(), recipient: peer, bolt11,
            })
        }));
    transport.advertise(peer, peer_caps);
    fx.state = Arc::new(AppState { transport: transport.clone(), call_reply_free: on, ..(*fx.state).clone() });
    konsensus_api::calls::admit_incoming(fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, 400,
        Some(&json!({"v": 1, "call_id": call_id, "sdp": "offer", "media": "audio"}).to_string())).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&fx.peer, call_id).await.unwrap().unwrap().phase, Phase::AwaitingDevice);
    (fx, token, transport)
}

pub(super) fn reply(fx: &Fx, kind: u16, call_id: &str, operation_id: &str) -> Value {
    let plaintext = if kind == 401 {
        json!({"v": 1, "call_id": call_id, "sdp": "answer"})
    } else {
        json!({"v": 1, "call_id": call_id, "reason": "declined"})
    };
    json!({
        "operation_id": operation_id, "recipient": fx.peer.to_hex(), "kind": kind,
        "plaintext": plaintext.to_string(), "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })
}

/// Everything that could show a charge: payments dispatched, invoices asked
/// for, the grant's spending and its open reservations.
pub(super) fn ledger(fx: &Fx, transport: &ConnectedStubTransport) -> (usize, usize, u64, u64, usize) {
    let grant = fx.service.grant_view_for(&fx.client_id).unwrap();
    let pending = fx.service.snapshot().grants.iter()
        .filter_map(|g| g.budget.as_ref()).map(|b| b.pending.len()).sum();
    (fx.wallet.money(), transport.raw_frames.lock().unwrap().len(), grant.used_msat, fx.wallet.left(), pending)
}

pub(super) fn sent(transport: &ConnectedStubTransport, kind: u16) -> Vec<konsensus_core::UkmEnvelope> {
    transport.sent_envelopes.lock().unwrap().iter().filter(|(_, e)| e.kind == kind).map(|(_, e)| e.clone()).collect()
}

#[tokio::test]
async fn offer_bound_answer_and_decline_cost_zero_without_grant() {
    for (kind, call_id) in [(401u16, CALL), (403, "22222222333344445555666666666666")] {
        let (fx, token, transport) = ringing(true, &[FREE], call_id).await;
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, call_id, &operation)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(body["amount_msat"], 0, "{kind}: {body}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}: a free reply moved money, asked an invoice or touched the grant");
        let out = sent(&transport, kind);
        assert_eq!(out.len(), 1, "{kind}");
        assert_eq!(out[0].payment_proof.amount_msat, 0);
        assert_eq!(out[0].references, vec![konsensus_core::payloads::call::free_reply_reference(call_id)]);
        let entry = fx.state.storage.call_get(&fx.peer, call_id).await.unwrap().unwrap();
        assert_eq!(entry.phase, if kind == 401 { Phase::Live } else { Phase::Ended }, "{kind}");

        // Reconciling the journal later never turns the free reply into a
        // payment or undoes it.
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        assert_eq!(ledger(&fx, &transport), before, "{kind}: reconciliation charged a free reply");
        assert_eq!(fx.state.storage.call_get(&fx.peer, call_id).await.unwrap().unwrap().phase, entry.phase);
        // A double tap is the same operation: still one reply, still free.
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, call_id, &operation)).await;
        assert!(status == StatusCode::OK || status.is_client_error(), "{kind}: {status} {body}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}: a repeated tap charged");
        let ids: std::collections::HashSet<_> = sent(&transport, kind).iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 1, "{kind}: a repeated tap made a second reply");
        // A new tap after the call left ringing is refused, not paid.
        let (status, _) = send_request(&fx, &token, 7_000, reply(&fx, kind, call_id, &uuid::Uuid::new_v4().to_string())).await;
        assert_ne!(status, StatusCode::OK);
        assert_eq!(ledger(&fx, &transport), before);
    }
}

#[tokio::test]
async fn a_free_reply_that_cannot_be_sent_is_never_retried_as_paid() {
    let (fx, token, transport) = ringing(true, &[FREE], CALL).await;
    let before = ledger(&fx, &transport);
    // The caller went offline after advertising: nothing is paid instead.
    transport.connected.lock().unwrap().clear();
    let operation = uuid::Uuid::new_v4().to_string();
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &operation)).await;
    assert_ne!(body["amount_msat"].as_u64().unwrap_or(0), 7_000, "{status} {body}");
    assert_eq!(ledger(&fx, &transport), before, "{status} {body}");
    let (_, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &operation)).await;
    assert_eq!(ledger(&fx, &transport), before, "a retry of a free reply paid: {body}");
}

#[tokio::test]
async fn without_both_switches_replies_are_paid_as_before() {
    // Switch off here (peer advertises), peer without it (switch on here):
    // the legacy paid answer, same fixture, same price, same invoice.
    for (on, caps) in [(false, &[FREE][..]), (true, &[][..]), (false, &[][..])] {
        let (fx, token, transport) = ringing(on, caps, CALL).await;
        let money = fx.wallet.money();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &uuid::Uuid::new_v4().to_string())).await;
        assert_eq!(status, StatusCode::OK, "on={on} caps={caps:?}: {body}");
        assert_eq!(fx.wallet.money(), money + 1, "on={on} caps={caps:?}: the answer must be paid");
        let out = sent(&transport, 401);
        assert_eq!(out.len(), 1);
        assert!(out[0].payment_proof.amount_msat > 0);
        assert!(out[0].references.is_empty());
    }
    // A hangup that is not a decline is never free, even with both switches.
    let (fx, token, transport) = ringing(true, &[FREE], CALL).await;
    let money = fx.wallet.money();
    let request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(), "kind": 403,
        "plaintext": json!({"v": 1, "call_id": CALL, "reason": "busy"}).to_string(),
        "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    });
    let (status, body) = send_request(&fx, &token, 7_000, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), money + 1);
    assert!(sent(&transport, 403)[0].payment_proof.amount_msat > 0);
}

#[tokio::test]
async fn status_advertises_free_call_replies_only_when_on() {
    for on in [false, true] {
        let (mut fx, _token) = prepared().await;
        fx.state = Arc::new(AppState { call_reply_free: on, ..(*fx.state).clone() });
        let owner = auth_header(&fx.state);
        let (status, body) = fx.call("GET", "/api/v1/status", None, Some(owner.trim_start_matches("Bearer "))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let listed = body["api_capabilities"].as_array().unwrap().contains(&json!("call_reply_free_v1"));
        assert_eq!(listed, on);
    }
}

#[tokio::test]
async fn a_decline_while_the_call_waits_for_a_device_is_free_too() {
    let (fx, token, transport) = awaiting_device(true, &[FREE], CALL).await;
    let before = ledger(&fx, &transport);
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 403, CALL, &uuid::Uuid::new_v4().to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 0, "{body}");
    assert_eq!(ledger(&fx, &transport), before, "a decline before any device fetched the call charged");
    let out = sent(&transport, 403);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payment_proof.amount_msat, 0);
    assert_eq!(out[0].references, vec![konsensus_core::payloads::call::free_reply_reference(CALL)]);
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Ended);
    // With the switch off the same decline is paid, as before.
    let (fx, token, transport) = awaiting_device(false, &[FREE], CALL).await;
    let money = fx.wallet.money();
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 403, CALL, &uuid::Uuid::new_v4().to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), money + 1);
    assert!(sent(&transport, 403)[0].payment_proof.amount_msat > 0);
}

#[tokio::test]
async fn an_answer_after_the_ring_window_is_refused_not_paid() {
    let (fx, token, transport) = ringing(true, &[FREE], CALL).await;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.deadline_ms = konsensus_api::calls::now_ms().saturating_sub(1);
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let before = ledger(&fx, &transport);
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &uuid::Uuid::new_v4().to_string())).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(ledger(&fx, &transport), before, "a late answer was paid: {body}");
    assert!(sent(&transport, 401).is_empty());
}

#[tokio::test]
async fn an_unreadable_call_state_refuses_the_reply_instead_of_paying_it() {
    let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
    // Move the ringing call into storage whose second read of it fails: the
    // first read reserves the reply, the second decides whether it is free.
    let store = Arc::new(common::MemStorage::new());
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    konsensus_storage::Storage::call_put(store.as_ref(), &fx.peer, CALL, &entry).await.unwrap();
    let failing = Arc::clone(&store);
    *store.call_get_hook.lock().unwrap() = Some(Box::new(move || {
        let failing2 = Arc::clone(&failing);
        *failing.call_get_hook.lock().unwrap() = Some(Box::new(move || {
            *failing2.fail_call_get_for.lock().unwrap() = Some(CALL.into());
        }));
    }));
    fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
    let before = ledger(&fx, &transport);
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &uuid::Uuid::new_v4().to_string())).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_reply_unavailable", "{body}");
    assert_eq!(ledger(&fx, &transport), before, "an unreadable call state paid the reply: {body}");
    assert!(sent(&transport, 401).is_empty());
}

#[tokio::test]
async fn a_ring_window_closing_after_reservation_refuses_the_reply_unsent_not_paid() {
    for kind in [401u16, 403] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        // Move the ringing call into storage where the ring window closes
        // right after the reply is reserved, before it is judged free.
        let store = Arc::new(common::MemStorage::new());
        let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
        konsensus_storage::Storage::call_put(store.as_ref(), &fx.peer, CALL, &entry).await.unwrap();
        let (outer, peer) = (Arc::clone(&store), fx.peer);
        *store.call_get_hook.lock().unwrap() = Some(Box::new(move || {
            let inner = Arc::clone(&outer);
            *outer.call_get_hook.lock().unwrap() = Some(Box::new(move || {
                inner.set_call_deadline(&peer, CALL, konsensus_api::calls::now_ms().saturating_sub(1));
            }));
        }));
        fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
        let before = ledger(&fx, &transport);
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &uuid::Uuid::new_v4().to_string())).await;
        assert_ne!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}: a reply whose ring window closed was paid: {body}");
        assert_eq!(body["reason"], "call_reply_expired", "{kind}: {body}");
        assert!(sent(&transport, kind).is_empty(), "{kind}");
    }
}

#[tokio::test]
async fn a_ring_window_closing_after_the_reply_was_judged_free_still_sends_nothing_paid() {
    let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
    // The window closes after the reply was judged free, before it goes out.
    let store = Arc::new(common::MemStorage::new());
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    konsensus_storage::Storage::call_put(store.as_ref(), &fx.peer, CALL, &entry).await.unwrap();
    let (first, peer) = (Arc::clone(&store), fx.peer);
    *store.call_get_hook.lock().unwrap() = Some(Box::new(move || {
        let second = Arc::clone(&first);
        *first.call_get_hook.lock().unwrap() = Some(Box::new(move || {
            let third = Arc::clone(&second);
            *second.call_get_hook.lock().unwrap() = Some(Box::new(move || {
                third.set_call_deadline(&peer, CALL, konsensus_api::calls::now_ms().saturating_sub(1));
            }));
        }));
    }));
    fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
    let before = ledger(&fx, &transport);
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &uuid::Uuid::new_v4().to_string())).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_reply_expired", "{body}");
    assert_eq!(ledger(&fx, &transport), before, "{body}");
    assert!(sent(&transport, 401).is_empty());
}

/// Where a free reply is interrupted: the write that records its signed
/// envelope, or the write that queues it for delivery.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step { Record, Queue }

/// Move the ringing call into storage where the first outbox write at `step`
/// fails (`stop`: the node stops there instead, with no error handling).
async fn interrupt(fx: &mut Fx, step: Step, stop: bool) -> Arc<common::MemStorage> {
    let store = Arc::new(common::MemStorage::new());
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    konsensus_storage::Storage::call_put(store.as_ref(), &fx.peer, CALL, &entry).await.unwrap();
    let mut armed = true;
    *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
        let data: Value = serde_json::from_slice(&op.recovery).unwrap_or_default();
        let hit = match step {
            Step::Record => op.state == "paying" && data["envelope_ready"] == true,
            Step::Queue => op.state == "paid",
        };
        if !(armed && hit) {
            return Ok(());
        }
        armed = false;
        assert!(!stop, "node stopped at {step:?}");
        Err(konsensus_storage::StorageError::Serialization("injected journal failure".into()))
    }));
    fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
    store
}

async fn phase(fx: &Fx) -> Phase {
    fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase
}

/// The node stops in the middle of `request`; then it restarts its recovery.
async fn stop_and_restart(fx: &Fx, token: &str, request: Value) {
    let (state, token) = (fx.state.clone(), token.to_string());
    let stopped = tokio::spawn(async move {
        call(&state, "POST", "/api/v1/messages/compose", Some(request), Some(&token)).await
    }).await;
    assert!(stopped.is_err_and(|e| e.is_panic()), "the request was meant to stop mid-way");
    konsensus_api::calls::recover(fx.state.storage.as_ref()).await.unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
}

#[tokio::test]
async fn a_journal_failure_before_the_transition_keeps_the_call_ringing_and_the_reply_retryable() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        interrupt(&mut fx, Step::Record, false).await;
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_ne!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(phase(&fx).await, Phase::Ringing, "{kind}: the call moved on with no recorded reply: {body}");
        assert!(sent(&transport, kind).is_empty(), "{kind}");
        // The same tap again: sent once, free, and the call moves on.
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(body["amount_msat"], 0, "{kind}: {body}");
        assert_eq!(sent(&transport, kind).len(), 1, "{kind}");
        assert_eq!(phase(&fx).await, after, "{kind}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}: a retried free reply charged");
    }
}

#[tokio::test]
async fn a_stop_mid_reply_is_recovered_never_lost() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        // Before the transition: the call is still ringing and the same tap
        // goes out. After it: recovery queues and sends the recorded reply.
        for step in [Step::Record, Step::Queue] {
            let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
            interrupt(&mut fx, step, true).await;
            let before = ledger(&fx, &transport);
            let operation = uuid::Uuid::new_v4().to_string();
            stop_and_restart(&fx, &token, reply(&fx, kind, CALL, &operation)).await;
            if step == Step::Record {
                assert_eq!(phase(&fx).await, Phase::Ringing, "{kind} {step:?}: the call moved on with no recorded reply");
                assert!(sent(&transport, kind).is_empty(), "{kind} {step:?}");
                let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
                assert_eq!(status, StatusCode::OK, "{kind} {step:?}: {body}");
            }
            let out = sent(&transport, kind);
            assert_eq!(out.len(), 1, "{kind} {step:?}: the reply was lost or doubled");
            assert_eq!(out[0].payment_proof.amount_msat, 0);
            assert_eq!(phase(&fx).await, after, "{kind} {step:?}");
            assert_eq!(ledger(&fx, &transport), before, "{kind} {step:?}: recovery charged a free reply");
        }
    }
}

#[tokio::test]
async fn a_retry_after_a_stop_past_the_transition_sends_the_recorded_reply() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        interrupt(&mut fx, Step::Queue, true).await;
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (state, owned) = (fx.state.clone(), token.clone());
        let request = reply(&fx, kind, CALL, &operation);
        let stopped = tokio::spawn(async move {
            call(&state, "POST", "/api/v1/messages/compose", Some(request), Some(&owned)).await
        }).await;
        assert!(stopped.is_err_and(|e| e.is_panic()));
        assert_eq!(phase(&fx).await, after, "{kind}");
        // No sweep ran: the app's retry of the same tap completes it.
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(body["amount_msat"], 0, "{kind}: {body}");
        let out = sent(&transport, kind);
        assert_eq!(out.len(), 1, "{kind}");
        assert_eq!(out[0].references, vec![konsensus_core::payloads::call::free_reply_reference(CALL)]);
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
    }
}

#[tokio::test]
async fn a_failed_call_transition_takes_the_recorded_reply_back() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        let store = interrupt(&mut fx, Step::Queue, false).await;
        // The reply is recorded, then the call write that would move it on fails.
        let failing = Arc::clone(&store);
        let mut armed = true;
        *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
            let data: Value = serde_json::from_slice(&op.recovery).unwrap_or_default();
            if armed && op.state == "paying" && data["envelope_ready"] == true {
                armed = false;
                *failing.fail_call_put_for.lock().unwrap() = Some(CALL.into());
            }
            Ok(())
        }));
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_ne!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(body["reason"], "call_reply_unavailable", "{kind}: {body}");
        *store.fail_call_put_for.lock().unwrap() = None;
        // Nothing went out, and a sweep does not send it behind the app's back.
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        assert!(sent(&transport, kind).is_empty(), "{kind}");
        assert_eq!(phase(&fx).await, Phase::Ringing, "{kind}");
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        assert_eq!(sent(&transport, kind).len(), 1, "{kind}");
        assert_eq!(phase(&fx).await, after, "{kind}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
    }
}

/// From now on, record the call's phase each time a reply is queued (the
/// moment it becomes visible to the outbox flusher).
fn watch_queueing(fx: &Fx, store: &Arc<common::MemStorage>) -> Arc<std::sync::Mutex<Vec<Option<Phase>>>> {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (log, calls, peer) = (Arc::clone(&seen), Arc::clone(store), fx.peer);
    *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
        if op.state == "paid" {
            log.lock().unwrap().push(calls.call_phase(&peer, CALL));
        }
        Ok(())
    }));
    seen
}

#[tokio::test]
async fn recovery_publishes_a_missing_transition_before_queueing_the_saved_reply() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        let store = interrupt(&mut fx, Step::Queue, false).await;
        // The node stops after the reply is saved, before the call moves on.
        let (stopper, mut armed) = (Arc::clone(&store), true);
        *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
            let data: Value = serde_json::from_slice(&op.recovery).unwrap_or_default();
            if armed && op.state == "paying" && data["envelope_ready"] == true {
                armed = false;
                *stopper.call_get_hook.lock().unwrap() = Some(Box::new(|| panic!("node stopped before the transition")));
            }
            Ok(())
        }));
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (state, owned) = (fx.state.clone(), token.clone());
        let request = reply(&fx, kind, CALL, &operation);
        let stopped = tokio::spawn(async move {
            call(&state, "POST", "/api/v1/messages/compose", Some(request), Some(&owned)).await
        }).await;
        assert!(stopped.is_err_and(|e| e.is_panic()));
        assert_eq!(phase(&fx).await, Phase::Ringing, "{kind}: the stop came before the transition");
        assert!(sent(&transport, kind).is_empty(), "{kind}");
        let queued = watch_queueing(&fx, &store);
        konsensus_api::calls::recover(fx.state.storage.as_ref()).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        assert_eq!(*queued.lock().unwrap(), vec![Some(after)], "{kind}: the reply was queued before its call moved on");
        let out = sent(&transport, kind);
        assert_eq!(out.len(), 1, "{kind}: the reply was lost or doubled");
        assert_eq!(phase(&fx).await, after, "{kind}");
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        // Unacknowledged, a later sweep may resend it: the same reply, never a second one.
        let ids: std::collections::HashSet<_> = sent(&transport, kind).iter().map(|e| e.id).collect();
        assert_eq!(ids, std::collections::HashSet::from([out[0].id]), "{kind}: a later sweep made a second reply");
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
    }
}

#[tokio::test]
async fn a_reply_left_saved_by_a_failed_take_back_moves_the_call_before_it_is_sent() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        let store = interrupt(&mut fx, Step::Queue, false).await;
        // The call write fails, and so does the write that would take the
        // saved reply back: the reply stays saved with the call still ringing.
        let (failing, mut saved) = (Arc::clone(&store), false);
        *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
            let data: Value = serde_json::from_slice(&op.recovery).unwrap_or_default();
            if !saved && op.state == "paying" && data["envelope_ready"] == true {
                saved = true;
                *failing.fail_call_put_for.lock().unwrap() = Some(CALL.into());
            } else if saved && op.state == "paying" && data["envelope_ready"] == false {
                return Err(konsensus_storage::StorageError::Serialization("injected journal failure".into()));
            }
            Ok(())
        }));
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_ne!(status, StatusCode::OK, "{kind}: {body}");
        *store.fail_call_put_for.lock().unwrap() = None;
        assert_eq!(phase(&fx).await, Phase::Ringing, "{kind}");
        assert!(sent(&transport, kind).is_empty(), "{kind}");
        let queued = watch_queueing(&fx, &store);
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        assert_eq!(*queued.lock().unwrap(), vec![Some(after)], "{kind}: the reply was queued before its call moved on");
        assert_eq!(sent(&transport, kind).len(), 1, "{kind}");
        assert_eq!(phase(&fx).await, after, "{kind}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
    }
}

#[tokio::test]
async fn a_reply_that_cannot_be_taken_back_is_reported_unresolved_not_unsent() {
    for (kind, after) in [(401u16, Phase::Live), (403, Phase::Ended)] {
        let (mut fx, token, transport) = ringing(true, &[FREE], CALL).await;
        let store = interrupt(&mut fx, Step::Queue, false).await;
        // The call write fails, then so does the write taking the saved reply back.
        let (failing, mut saved) = (Arc::clone(&store), false);
        *store.outbox_write_hook.lock().unwrap() = Some(Box::new(move |op| {
            let data: Value = serde_json::from_slice(&op.recovery).unwrap_or_default();
            if !saved && op.state == "paying" && data["free_reply"] == true && data["envelope_ready"] == true {
                saved = true;
                *failing.fail_call_put_for.lock().unwrap() = Some(CALL.into());
            } else if saved && op.state == "paying" && data["envelope_ready"] == false {
                return Err(konsensus_storage::StorageError::Serialization("injected journal failure".into()));
            }
            Ok(())
        }));
        let before = ledger(&fx, &transport);
        let operation = uuid::Uuid::new_v4().to_string();
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_ne!(status, StatusCode::OK, "{kind}: {body}");
        // The reply is still saved and recovery will send it: not "unsent".
        assert_ne!(body["code"], "not_dispatched", "{kind}: a reply that may still go out was reported unsent: {body}");
        assert_eq!(body["reason"], "call_reply_unresolved", "{kind}: {body}");
        assert_eq!(body["state"], "payment_unknown", "{kind}: {body}");
        assert_eq!(body["retry_allowed"], false, "{kind}: {body}");
        assert_eq!(phase(&fx).await, Phase::Ringing, "{kind}");
        assert!(sent(&transport, kind).is_empty(), "{kind}");
        // Writes work again: the sweep moves the call, then sends the reply once.
        *store.fail_call_put_for.lock().unwrap() = None;
        *store.outbox_write_hook.lock().unwrap() = None;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let ids: std::collections::HashSet<_> = sent(&transport, kind).iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 1, "{kind}: the saved reply was lost or doubled");
        assert_eq!(phase(&fx).await, after, "{kind}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
        // The same tap now reads the sent reply back; it does not pay or send another.
        let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, kind, CALL, &operation)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        let ids: std::collections::HashSet<_> = sent(&transport, kind).iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 1, "{kind}");
        assert_eq!(ledger(&fx, &transport), before, "{kind}");
    }
}

/// A call signal that settled nothing books nothing: a free answer commits
/// the call (it goes Live) at 0 settled, its reply leaves `paid` unknown, and
/// no money, invoice or grant debit moves.
#[tokio::test]
async fn a_committed_call_signal_that_settled_nothing_books_no_spend() {
    use konsensus_core::payloads::call as rules;
    let (fx, token, transport) = ringing(true, &[FREE], CALL).await;
    let before = ledger(&fx, &transport);
    let operation = uuid::Uuid::new_v4().to_string();
    let (status, body) = send_request(&fx, &token, 7_000, reply(&fx, 401, CALL, &operation)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 0, "{body}");
    assert!(body["paid"].is_null(), "a free signal proves nothing about money: {body}");
    let op = fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
    assert_eq!(op.settled_msat, 0);
    // `Settlement::Paid` names the call-signal commit (the send went out and
    // its call transition applies), not money: this one settled 0.
    assert_eq!(rules::settlement(Some(&op.state)), rules::Settlement::Paid, "the answer was committed: {}", op.state);
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    assert_eq!(ledger(&fx, &transport), before, "nothing booked for a signal that settled nothing");
}
