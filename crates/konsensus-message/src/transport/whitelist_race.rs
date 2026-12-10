//! Whitelisting a peer while its handshake sits between the privilege decision
//! and registration. The handshake reads the whitelist, then registers; an owner
//! who whitelists the peer in that gap found no connection to promote, so the
//! link registered unprivileged for good while the other side saw a privileged,
//! live connection and never redialed (a half-open contact).
use super::tests::{make_identity, TEST_MNEMONIC_A, TEST_MNEMONIC_B, TEST_MNEMONIC_C};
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

fn ids() -> (NodeId, NodeId, NodeId) {
    (
        *make_identity(TEST_MNEMONIC_A).node_id(),
        *make_identity(TEST_MNEMONIC_B).node_id(),
        *make_identity(TEST_MNEMONIC_C).node_id(),
    )
}

async fn connected_event(t: &NoiseTransport, peer: NodeId) -> bool {
    let mut rx = t.control_rx.lock().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(ControlEvent::PeerConnected { peer_id, privileged }) if peer_id == peer => {
                    return privileged
                }
                Some(_) => continue,
                None => panic!("control channel closed"),
            }
        }
    })
    .await
    .expect("PeerConnected for the whitelisted peer")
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

/// Inbound: B decides A is a stranger, A is whitelisted, then B registers.
/// B's handshake is held deterministically at the PeerConnected reservation,
/// which sits after the privilege decision and before registration.
#[tokio::test]
async fn whitelisting_during_inbound_handshake_registers_privileged() {
    let (aid, bid, cid) = ids();
    let a = transport(TEST_MNEMONIC_A, vec![bid]);
    let b = transport(TEST_MNEMONIC_B, vec![cid]);
    b.start_listener().await.unwrap();
    let mut held = Vec::new();
    while let Ok(permit) = b.control_tx.try_reserve() {
        held.push(permit);
    }

    a.connect(&bid, &b.listen_addr().unwrap().to_string()).await.unwrap();
    assert!(!b.is_connected(&aid).await, "B's registration is held");
    b.add_to_whitelist(&aid).await;
    drop(held);

    assert!(connected_event(&b, aid).await, "B announced A as a stranger");
    wait_connected(&b, &aid).await;
    assert!(b.connected_privileged_peers().await.contains(&aid), "B holds A unprivileged");
    a.shutdown();
    b.shutdown();
}

/// Outbound: A reads its whitelist for B, A whitelists B, then A registers.
/// Not deterministic: it relies on tokio's RwLock being fair and on two sleeps.
/// A's whitelist read is meant to be queued behind a held write guard (the
/// 200 ms sleep after B registers A), so it runs before the whitelisting write
/// queued after it (the 50 ms sleep). If A's read were not queued yet, A would
/// see B whitelisted: a timing slip can only make a broken build pass, never
/// fail a fixed one.
#[tokio::test]
async fn whitelisting_during_outbound_handshake_registers_privileged() {
    let (aid, bid, cid) = ids();
    let a = transport(TEST_MNEMONIC_A, vec![cid]);
    let b = transport(TEST_MNEMONIC_B, vec![aid]);
    b.start_listener().await.unwrap();
    let addr = b.listen_addr().unwrap().to_string();

    let gate = Arc::clone(&a.whitelist).write_owned().await;
    let dial = {
        let a = Arc::clone(&a);
        tokio::spawn(async move { a.connect(&bid, &addr).await })
    };
    // B registers A once A's Hello is in; A then reads HelloAck and queues on
    // its whitelist read.
    wait_connected(&b, &aid).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let whitelist = {
        let a = Arc::clone(&a);
        tokio::spawn(async move { a.add_to_whitelist(&bid).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(gate);
    dial.await.unwrap().unwrap();
    whitelist.await.unwrap();

    assert!(connected_event(&a, bid).await, "A announced B as a stranger");
    assert!(a.connected_privileged_peers().await.contains(&bid), "A holds B unprivileged");
    a.shutdown();
    b.shutdown();
}

/// Inbound with a contact removal: B decides A is privileged, the owner removes
/// A (whitelist, then disconnect, as the DELETE handler does), then B
/// registers. The disconnect found nothing to close; B must not keep or
/// announce a privileged link to a removed contact. Held at the same point as above.
#[tokio::test]
async fn removal_during_inbound_handshake_closes_the_connection() {
    let (aid, bid, cid) = ids();
    let a = transport(TEST_MNEMONIC_A, vec![bid]);
    let b = transport(TEST_MNEMONIC_B, vec![aid, cid]);
    b.start_listener().await.unwrap();
    let mut held = Vec::new();
    while let Ok(permit) = b.control_tx.try_reserve() {
        held.push(permit);
    }

    a.connect(&bid, &b.listen_addr().unwrap().to_string()).await.unwrap();
    assert!(!b.is_connected(&aid).await, "B's registration is held");
    b.remove_from_whitelist(&aid).await;
    let _ = b.disconnect(&aid).await;
    drop(held);

    // The held handshake now either closes (fixed) or registers A privileged
    // and announces it. After a close, A's supervisor may redial; B then admits
    // A as a stranger, which PriceOpen allows. Only a privileged link is wrong.
    let mut rx = b.control_rx.lock().await;
    let announced = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rx.recv().await {
                Some(ControlEvent::PeerConnected { peer_id, privileged: true }) if peer_id == aid => return,
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await;
    assert!(announced.is_err(), "B announced a removed contact as privileged");
    assert!(
        !b.connected_privileged_peers().await.contains(&aid),
        "B kept a privileged link to a removed contact"
    );
    a.shutdown();
    b.shutdown();
}
