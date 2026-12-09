//! A paid message to a contact whose price table this node does not hold.
//!
//! A's own chat tariff (1,000 msat) is below H's (2,001 msat). H's gate
//! refuses anything under its own price, and a keysend to H's verified
//! Lightning key settles before H's gate sees the envelope. So A must learn
//! H's price before it pays: never quote its own tariff for a peer.
use super::*;
use axum::http::StatusCode;
use konsensus_core::traits::lightning::PaymentDetails;
use std::collections::HashSet;

const A_CHAT_MSAT: u64 = 1_000;
const H_CHAT_MSAT: u64 = 2_001;

async fn payments(node: &LdkProvider, direction: PaymentDirection) -> Vec<PaymentDetails> {
    node.list_payments(1_000)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == direction)
        .collect()
}

fn new_since(before: &[PaymentDetails], after: Vec<PaymentDetails>) -> Vec<PaymentDetails> {
    let seen: HashSet<&str> = before.iter().map(|p| p.payment_hash.as_str()).collect();
    after
        .into_iter()
        .filter(|p| !seen.contains(p.payment_hash.as_str()))
        .collect()
}

/// A and H, each priced at its own tariff, with channels both ways, A having
/// first-contacted H, both listing each other, and A holding H's verified
/// Lightning key.
struct Pair {
    alice: app::App,
    harry: app::App,
    a: Arc<LdkProvider>,
    h: Arc<LdkProvider>,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    _chain: infra::Chain,
}

async fn listed_pair() -> Pair {
    let chain = infra::Chain::start().await;
    let (dir_a, dir_h) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, addr_a) = routed_lightning(dir_a.path(), &chain).await;
    let (h, addr_h) = routed_lightning(dir_h.path(), &chain).await;
    chain.fund(a.node()).await;
    chain.fund(h.node()).await;
    a.open_channel(&h.node().node_id().to_string(), &addr_h, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(a.node(), h.node(), &[]).await;
    h.open_channel(&a.node().node_id().to_string(), &addr_a, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(h.node(), a.node(), &[]).await;
    let alice = app::App::start_priced(dir_a.path(), &chain, a.clone(), A_CHAT_MSAT).await;
    let mut harry = app::App::start_priced(dir_h.path(), &chain, h.clone(), H_CHAT_MSAT).await;
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // A first-contacts H and lists H as a contact. (No reply from H: that is
    // the other direction, priced by A.)
    let h_id = *harry.state.identity.node_id();
    {
        use konsensus_core::traits::transport::MessageTransport;
        let h_hex = h_id.to_hex();
        let h_addr = harry.transport.listen_addr().unwrap().to_string();
        alice.transport.connect(&h_id, &h_addr).await.unwrap();
        wait("Noise connected", || harry.transport.is_connected(alice.state.identity.node_id())).await;
        let (status, quote) = alice
            .post("/api/v1/messages/first-contact/quote", json!({"recipient": h_hex}), false)
            .await;
        assert_eq!(status, StatusCode::OK, "{quote}");
        let grant = alice.service.grant_view_for(&alice.client).unwrap();
        let (status, body) = alice
            .post(
                "/api/v1/pair/first-contact-grant",
                json!({"client_id": alice.client, "grant_op_id": grant.op_id, "recipient": h_hex,
                       "max_total_msat": quote["total_msat"], "contact_budget_msat": 200_000}),
                true,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        alice.compose(&mut harry, "hello").await;
        let (status, body) = alice
            .post("/api/v1/peers", json!({"node_id": h_hex, "addr": h_addr, "auto_connect": false}), true)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let a_id = *alice.state.identity.node_id();
        let a_addr = alice.transport.listen_addr().unwrap().to_string();
        let (status, body) = harry
            .post("/api/v1/peers", json!({"node_id": a_id.to_hex(), "addr": a_addr, "auto_connect": false}), true)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The first contact dialled before either listing, losing the one-time
        // Lightning info exchange. Reconnect once both are listed.
        let old = alice.transport.connected_since(&h_id).await.unwrap();
        alice.transport.disconnect(&h_id).await.unwrap();
        alice.transport.connect(&h_id, &h_addr).await.unwrap();
        wait("a fresh connection at both ends", || async {
            alice.transport.connected_since(&h_id).await.is_some_and(|since| since != old)
                && harry.transport.is_connected(&a_id).await
        })
        .await;
    }
    wait("A holds H's verified Lightning key", || async {
        matches!(
            alice.state.peer_ln_pubkeys.lock().await.get(&h_id),
            Some(konsensus_core::lightning_binding::PeerLightningKey::Verified(_))
        )
    })
    .await;

    Pair { alice, harry, a, h, _dirs: (dir_a, dir_h), _chain: chain }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_peer_price_unknown_pays_the_peer_price() {
    let Pair { alice, mut harry, a, h, _dirs, _chain } = listed_pair().await;
    let h_id = *harry.state.identity.node_id();
    // A holds no fresh price table from H.
    alice.state.peer_prices.remove(&h_id).await;
    let (a_out, h_in) = (
        payments(&a, PaymentDirection::Outgoing).await,
        payments(&h, PaymentDirection::Incoming).await,
    );
    let text = "priced by the recipient";
    let (status, body) = alice
        .post(
            "/api/v1/messages/compose",
            json!({"recipient": h_id.to_hex(), "kind": 0, "plaintext": text}),
            false,
        )
        .await;
    // Let any dispatched payment reach a final state on both ends.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent = new_since(&a_out, payments(&a, PaymentDirection::Outgoing).await);
    let received = new_since(&h_in, payments(&h, PaymentDirection::Incoming).await);
    let delivered = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let m = harry.received.recv().await.unwrap();
            if m.envelope.sender == *alice.state.identity.node_id()
                && m.plaintext.as_deref() == Some(text)
            {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false);
    let line = |p: &PaymentDetails| format!("{}:{}msat:{:?}", &p.payment_hash[..16], p.amount_msat, p.status);
    println!(
        "PEER-PRICE-EVIDENCE compose={status} body={body} \
         a_outbound=[{}] h_inbound=[{}] h_store_has_plaintext={delivered}",
        sent.iter().map(line).collect::<Vec<_>>().join(", "),
        received.iter().map(line).collect::<Vec<_>>().join(", "),
    );

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delivered"], true, "{body}");
    assert_eq!(body["accepted"], true, "{body}");
    assert!(delivered, "H's feed has the message");
    assert_eq!(sent.len(), 1, "one payment left A: {sent:?}");
    assert_eq!(sent[0].amount_msat, H_CHAT_MSAT, "A paid H's price, not its own");
    assert_eq!(sent[0].status, PaymentStatus::Settled);
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(received[0].payment_hash, sent[0].payment_hash);
    assert_eq!(received[0].amount_msat, H_CHAT_MSAT);
    drop(alice);
    drop(harry);
    a.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
}

/// One paid send from A whose price A must learn from H: exactly one
/// settled payment of H's price, never A's own.
async fn pays_h_price(pair: &Pair, what: &str, uri: &str, body: Value, owner: bool) -> Value {
    let h_id = *pair.harry.state.identity.node_id();
    pair.alice.state.peer_prices.remove(&h_id).await;
    let (a_out, h_in) = (
        payments(&pair.a, PaymentDirection::Outgoing).await,
        payments(&pair.h, PaymentDirection::Incoming).await,
    );
    let (status, response) = pair.alice.post(uri, body, owner).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent = new_since(&a_out, payments(&pair.a, PaymentDirection::Outgoing).await);
    let received = new_since(&h_in, payments(&pair.h, PaymentDirection::Incoming).await);
    let line = |p: &PaymentDetails| format!("{}:{}msat:{:?}", &p.payment_hash[..16], p.amount_msat, p.status);
    println!(
        "PEER-PRICE-EVIDENCE {what}={status} body={response} a_outbound=[{}] h_inbound=[{}]",
        sent.iter().map(line).collect::<Vec<_>>().join(", "),
        received.iter().map(line).collect::<Vec<_>>().join(", "),
    );
    assert_eq!(status, StatusCode::OK, "{what}: {response}");
    assert_eq!(sent.len(), 1, "{what}: one payment left A: {sent:?}");
    assert_eq!(sent[0].amount_msat, H_CHAT_MSAT, "{what}: A paid H's price, not its own");
    assert_eq!(sent[0].status, PaymentStatus::Settled);
    assert_eq!(received.len(), 1, "{what}: {received:?}");
    assert_eq!(received[0].payment_hash, sent[0].payment_hash);
    response
}

/// Files and calendar items go over the session only, and are priced by H the
/// same way: A asks, and pays H's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_files_and_calendar_pay_the_peer_price() {
    let pair = listed_pair().await;
    let h_hex = pair.harry.state.identity.node_id().to_hex();
    let (status, file) = pair
        .alice
        .post("/api/v1/files", json!({"filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk="}), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{file}");
    let id = file["file_id"].as_str().unwrap().to_string();
    pays_h_price(&pair, "file", &format!("/api/v1/files/{id}/send"), json!({"recipient": h_hex}), false).await;
    let invite = pays_h_price(
        &pair,
        "invite",
        "/api/v1/calendar/events",
        json!({"title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
               "tz": "UTC", "attendees": [h_hex]}),
        true,
    )
    .await;
    assert_eq!(invite["failed_for"], json!([]), "{invite}");
    pays_h_price(
        &pair,
        "rsvp",
        "/api/v1/calendar/events/evt-from-h/rsvp",
        json!({"response": "accepted", "organizer": h_hex}),
        true,
    )
    .await;
    let Pair { alice, harry, a, h, .. } = pair;
    drop(alice);
    drop(harry);
    a.shutdown().await.unwrap();
    h.shutdown().await.unwrap();
}
