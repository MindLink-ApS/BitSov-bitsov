//! A Lightning info frame a peer sends before its connection is privileged on
//! our side is held, and delivered once, as privileged, when that same
//! connection is promoted: by listing the peer or by its settled payment.
use super::tests::{make_identity, TEST_MNEMONIC_A, TEST_MNEMONIC_B};
use super::*;

fn transport(mnemonic: &str, whitelist: Vec<NodeId>) -> Arc<NoiseTransport> {
    Arc::new(NoiseTransport::new(
        make_identity(mnemonic),
        TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            whitelist,
            ..Default::default()
        },
    ))
}

/// A Lightning info frame told apart by `n` (carried in the key proof field;
/// the transport verifies nothing, the session handler does).
fn info(n: usize) -> Frame {
    Frame::LightningInfo {
        ln_pubkey: "02".repeat(33),
        ln_addr: None,
        identity_sig: vec![],
        ln_key_sig: format!("proof-{n}"),
        route_hops: Vec::new(),
    }
}

/// A listed B and an unlisted A: B holds a privileged link, A an unprivileged one.
async fn pair() -> (Arc<NoiseTransport>, Arc<NoiseTransport>, NodeId, NodeId) {
    let aid = *make_identity(TEST_MNEMONIC_A).node_id();
    let bid = *make_identity(TEST_MNEMONIC_B).node_id();
    let a = transport(TEST_MNEMONIC_A, vec![]);
    let b = transport(TEST_MNEMONIC_B, vec![aid]);
    a.start_listener().await.unwrap();
    b.connect(&aid, &a.listen_addr().unwrap().to_string()).await.unwrap();
    wait_connected(&a, &bid).await;
    (a, b, aid, bid)
}

async fn wait_connected(t: &NoiseTransport, peer: &NodeId) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !t.is_connected(peer).await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("peer registered");
}

/// The next Lightning info event on `t`: (proof, privileged).
async fn next_info(t: &NoiseTransport) -> (String, bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match t.recv_control().await.expect("control channel open") {
                ControlEvent::LightningInfoReceived { ln_key_sig, privileged, .. } => return (ln_key_sig, privileged),
                _ => continue,
            }
        }
    })
    .await
    .expect("a Lightning info event")
}

/// No Lightning info event on `t` for a while.
async fn no_info(t: &NoiseTransport) {
    let got = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let Some(ControlEvent::LightningInfoReceived { ln_key_sig, privileged, .. }) = t.recv_control().await {
                return (ln_key_sig, privileged);
            }
        }
    })
    .await;
    assert!(got.is_err(), "unexpected Lightning info event: {got:?}");
}

/// B sends `frames` before A lists it; A reads every one as unprivileged.
async fn sent_unprivileged(a: &NoiseTransport, b: &Arc<NoiseTransport>, aid: NodeId, frames: usize) {
    let sender = Arc::clone(b);
    let send = tokio::spawn(async move {
        for n in 0..frames {
            sender.send_frame(&aid, &info(n)).await.unwrap();
        }
    });
    for n in 0..frames {
        assert_eq!(next_info(a).await, (format!("proof-{n}"), false), "read before promotion");
    }
    send.await.unwrap();
}

#[tokio::test]
async fn of_many_frames_before_listing_only_the_last_is_delivered_once() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1000).await;
    a.add_to_whitelist(&bid).await;
    assert_eq!(next_info(&a).await, ("proof-999".to_string(), true));
    no_info(&a).await;
    // Listing again promotes nothing and delivers nothing.
    a.add_to_whitelist(&bid).await;
    no_info(&a).await;
}

#[tokio::test]
async fn a_frame_before_a_paid_promotion_is_delivered_at_it() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 2).await;
    assert!(a.promote_to_privileged(&bid).await);
    assert_eq!(next_info(&a).await, ("proof-1".to_string(), true));
    no_info(&a).await;
}

#[tokio::test]
async fn a_frame_from_an_earlier_connection_is_not_delivered() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1).await;
    let first = a.connected_since(&bid).await.unwrap();
    b.disconnect(&aid).await.unwrap();
    b.connect(&aid, &a.listen_addr().unwrap().to_string()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while a.connected_since(&bid).await.is_none_or(|since| since == first) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("A registered B's new connection");
    a.add_to_whitelist(&bid).await;
    no_info(&a).await;
}

#[tokio::test]
async fn a_frame_after_the_promotion_is_delivered_after_the_held_one() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1).await;
    a.add_to_whitelist(&bid).await;
    b.send_frame(&aid, &info(7)).await.unwrap();
    assert_eq!(next_info(&a).await, ("proof-0".to_string(), true));
    assert_eq!(next_info(&a).await, ("proof-7".to_string(), true), "the newer frame is the end state");
    no_info(&a).await;
}

#[tokio::test]
async fn unlisting_a_peer_drops_its_held_frame() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1).await;
    a.remove_from_whitelist(&bid).await;
    assert!(a.promote_to_privileged(&bid).await);
    no_info(&a).await;
}

/// Every field of a Lightning info frame is bounded when it is decoded, but
/// the frame as read may be larger (JSON allows any amount of whitespace).
/// A frame over the cap is delivered as unprivileged as usual, and not held.
#[tokio::test]
async fn an_oversized_frame_is_not_held() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1).await;
    let mut padded = info(9).to_bytes().unwrap();
    padded.splice(1..1, std::iter::repeat_n(b' ', super::control_reply::MAX_HELD_LIGHTNING_INFO_BYTES));
    b.send_raw_bytes(&aid, &padded).await.unwrap();
    assert_eq!(next_info(&a).await, ("proof-9".to_string(), false));
    a.add_to_whitelist(&bid).await;
    no_info(&a).await;
}

/// Waits until A has registered a connection from B other than `first`.
async fn wait_new_connection(a: &NoiseTransport, bid: &NodeId, first: Instant) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while a.connected_since(bid).await.is_none_or(|since| since == first) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("A registered B's new connection");
}

/// The next Lightning info event on `t`: (proof, privileged, generation).
async fn next_info_from(t: &NoiseTransport) -> (String, bool, Instant) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(ControlEvent::LightningInfoReceived { ln_key_sig, privileged, generation, .. }) = t.recv_control().await {
                return (ln_key_sig, privileged, generation);
            }
        }
    })
    .await
    .expect("a Lightning info event")
}

const OLD_KEY: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW_KEY: &str = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[tokio::test]
async fn a_key_is_live_only_once_verified_and_only_on_the_connection_that_delivered_it() {
    let (a, b, aid, bid) = pair().await;
    a.add_to_whitelist(&bid).await;
    b.send_frame(&aid, &info(0)).await.unwrap();
    let (proof, privileged, first) = next_info_from(&a).await;
    assert_eq!((proof.as_str(), privileged), ("proof-0", true));
    assert_eq!(a.live_lightning_key(&bid), None, "delivered but not yet verified");
    assert!(a.confirm_lightning_key(&bid, first, Some(OLD_KEY)).await);
    assert_eq!(a.live_lightning_key(&bid).as_deref(), Some(OLD_KEY));

    b.disconnect(&aid).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while a.is_connected(&bid).await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("A saw B go");
    assert_eq!(a.live_lightning_key(&bid), None, "no connection, no live key");

    b.connect(&aid, &a.listen_addr().unwrap().to_string()).await.unwrap();
    wait_new_connection(&a, &bid, first).await;
    assert_eq!(a.live_lightning_key(&bid), None, "the key from the earlier connection is not live on the new one");
    assert!(
        !a.confirm_lightning_key(&bid, first, Some(OLD_KEY)).await,
        "a verification of the earlier connection's frame confirms nothing on the new one"
    );
    assert_eq!(a.live_lightning_key(&bid), None);

    // B announces a rotated key on the new connection. Until it is verified,
    // neither key is live; then only the new one is.
    b.send_frame(&aid, &info(1)).await.unwrap();
    let (proof, privileged, second) = next_info_from(&a).await;
    assert_eq!((proof.as_str(), privileged), ("proof-1", true));
    assert_ne!(second, first);
    assert_eq!(a.live_lightning_key(&bid), None, "the old key is not payable while the new one is pending");
    assert!(a.confirm_lightning_key(&bid, second, Some(NEW_KEY)).await);
    assert_eq!(a.live_lightning_key(&bid).as_deref(), Some(NEW_KEY));

    // A later frame whose key does not verify clears it.
    assert!(a.confirm_lightning_key(&bid, second, None).await);
    assert_eq!(a.live_lightning_key(&bid), None);
}

#[tokio::test]
async fn a_key_read_unprivileged_is_live_once_its_connection_is_promoted_and_it_is_verified() {
    let (a, b, aid, bid) = pair().await;
    sent_unprivileged(&a, &b, aid, 1).await;
    a.add_to_whitelist(&bid).await;
    let (proof, privileged, generation) = next_info_from(&a).await;
    assert_eq!((proof.as_str(), privileged), ("proof-0", true));
    assert_eq!(a.live_lightning_key(&bid), None, "delivered at promotion, not yet verified");
    assert!(a.confirm_lightning_key(&bid, generation, Some(OLD_KEY)).await);
    assert_eq!(a.live_lightning_key(&bid).as_deref(), Some(OLD_KEY));
}
