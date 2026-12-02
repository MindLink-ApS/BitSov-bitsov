//! #225: exercise the production hub constructor, without the LSPS2 override.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn production_hub_private_forwarding_is_opt_in() {
    let chain = infra::Chain::start().await;
    // Fresh nodes per case: failed routes must not poison the positive control's scorer.
    for enabled in [false, true] {
        let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
        let (a, _) = infra::lightning(dirs[0].path(), &chain).await;
        let (b, b_addr) = infra::lightning(dirs[1].path(), &chain).await;
        let mut config = infra::lightning_config(dirs[2].path(), &chain.url);
        config.forward_to_private_channels = enabled;
        let hub_addr = config.listening_address.clone().unwrap();
        let hub = LdkProvider::new(config).await.unwrap();
        let hub_id = hub.node().node_id().to_string();
        for node in [a.node(), b.node(), hub.node()] {
            assert!(node.config().node_alias.is_none());
        }
        // Every inbound anchor acceptor needs its on-chain reserve.
        chain.fund(b.node()).await;
        chain.fund(a.node()).await;
        chain.fund(hub.node()).await;
        a.open_channel(&hub_id, &hub_addr, 1_000_000, false, None)
            .await
            .unwrap();
        chain
            .confirm_channel(a.node(), hub.node(), &[b.node()])
            .await;
        hub.open_channel(
            &b.node().node_id().to_string(),
            &b_addr,
            1_000_000,
            false,
            None,
        )
        .await
        .unwrap();
        chain
            .confirm_channel(hub.node(), b.node(), &[a.node()])
            .await;
        for node in [a.node(), b.node(), hub.node()] {
            assert!(node
                .list_channels()
                .iter()
                .all(|c| c.is_usable && !c.is_announced));
        }
        assert_eq!(a.node().list_channels().len(), 1);
        assert_eq!(b.node().list_channels().len(), 1);
        assert_eq!(hub.node().list_channels().len(), 2);
        wait("hub forwarding policy received", || async {
            hop_policy(b.node(), hub.node()).is_some()
        })
        .await;
        let amount = 100_000;
        let fee = hop_fee(hop_policy(b.node(), hub.node()).unwrap(), amount);
        assert!(fee > 0);
        let invoice = b
            .create_invoice(amount, "private hub forwarding", 600)
            .await
            .unwrap();
        let parsed: lightning_invoice::Bolt11Invoice = invoice.bolt11.parse().unwrap();
        assert!(
            parsed.route_hints().iter().any(|hint| hint
                .0
                .iter()
                .any(|hop| { hop.src_node_id == hub.node().node_id() })),
            "the invoice must supply the private hub route"
        );
        // Dispatch must succeed in BOTH cases: a pre-dispatch routing failure
        // does not reproduce PrivateChannelForward at the hub.
        a.pay_invoice_with_fee_limit(&invoice.bolt11, fee)
            .await
            .unwrap();
        if enabled {
            settle(&a, &invoice.payment_hash).await;
            settle(&b, &invoice.payment_hash).await;
            let sent = a.get_payment_status(&invoice.payment_hash).await.unwrap();
            let received = b.get_payment_status(&invoice.payment_hash).await.unwrap();
            assert_eq!(sent.fee_msat, Some(fee));
            assert_eq!(received.amount_msat, amount);
            assert!(sent.preimage.is_some());
        } else {
            wait("private forward rejected", || async {
                a.get_payment_status(&invoice.payment_hash)
                    .await
                    .unwrap()
                    .status
                    == PaymentStatus::Failed
            })
            .await;
            let log = std::fs::read_to_string(dirs[2].path().join("ldk/ldk_node.log")).unwrap();
            assert!(
                log.contains("PrivateChannelForward"),
                "hub must reject the private forward"
            );
            assert_ne!(
                b.get_payment_status(&invoice.payment_hash)
                    .await
                    .unwrap()
                    .status,
                PaymentStatus::Settled
            );
        }
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        hub.shutdown().await.unwrap();
    }
}

/// Mesh: keysend reaches a payee behind a private hub channel once one of the
/// payee's invoices was paid, and the hub's private channels charge the small
/// default forwarding fee instead of LDK's flat 1,000 msat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn keysend_reaches_private_payee_with_learned_route_hints() {
    use konsensus_core::traits::lightning::LightningError;
    use konsensus_lightning::forwarding_fees::{
        default_fee_msat, DEFAULT_FORWARDING_FEE_BASE_MSAT, DEFAULT_FORWARDING_FEE_PPM,
    };
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = infra::lightning(dirs[0].path(), &chain).await;
    let (b, b_addr) = infra::lightning(dirs[1].path(), &chain).await;
    let mut config = infra::lightning_config(dirs[2].path(), &chain.url);
    config.forward_to_private_channels = true;
    let hub_addr = config.listening_address.clone().unwrap();
    let hub = LdkProvider::new(config).await.unwrap();
    let hub_id = hub.node().node_id().to_string();
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    chain.fund(hub.node()).await;
    a.open_channel(&hub_id, &hub_addr, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(a.node(), hub.node(), &[b.node()]).await;
    hub.open_channel(&b.node().node_id().to_string(), &b_addr, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(hub.node(), b.node(), &[a.node()]).await;
    let small = (
        u64::from(DEFAULT_FORWARDING_FEE_BASE_MSAT),
        u64::from(DEFAULT_FORWARDING_FEE_PPM),
    );
    // Both ends agree: the hub's own config and what B learned from it.
    let tariff = |node: &ldk_node::Node, peer: &ldk_node::Node| {
        let peer_id = peer.node_id();
        node.list_channels().into_iter().find(|c| c.counterparty_node_id == peer_id).map(|c| {
            (
                (u64::from(c.config.forwarding_fee_base_msat), u64::from(c.config.forwarding_fee_proportional_millionths)),
                c.counterparty_forwarding_info_fee_base_msat.map(u64::from)
                    .zip(c.counterparty_forwarding_info_fee_proportional_millionths.map(u64::from)),
            )
        })
    };
    wait("hub's private channel carries the small default tariff", || async {
        tariff(hub.node(), b.node()).map(|(own, _)| own) == Some(small)
            && tariff(b.node(), hub.node()).and_then(|(_, seen)| seen) == Some(small)
    })
    .await;
    assert_eq!(hop_policy(b.node(), hub.node()), Some(small));
    let b_key = b.node().node_id().to_string();
    let amount = 1_000;
    let fee = default_fee_msat(amount);
    assert_eq!(fee, hop_fee(small, amount));

    // Before any invoice, A cannot see the private last hop.
    match a.keysend_with_fee_limit(&b_key, amount, None, 5_000).await {
        Err(LightningError::PaymentNotDispatched(_)) => {}
        other => panic!("keysend without hints must refuse before dispatch: {other:?}"),
    }
    // One paid invoice teaches A the payee's private last hop.
    let invoice = b.create_invoice(amount, "first message", 600).await.unwrap();
    a.pay_invoice_with_fee_limit(&invoice.bolt11, 5_000).await.unwrap();
    settle(&a, &invoice.payment_hash).await;
    assert_eq!(
        a.get_payment_status(&invoice.payment_hash).await.unwrap().fee_msat,
        Some(fee)
    );
    // Later sends keysend through the hub, paying the hub's small fee once.
    for _ in 0..3 {
        let sent = a
            .keysend_with_fee_limit(&b_key, amount, None, 5_000)
            .await
            .expect("keysend over the private last hop dispatches");
        settle(&a, &sent.payment_hash).await;
        settle(&b, &sent.payment_hash).await;
        let paid = a.get_payment_status(&sent.payment_hash).await.unwrap();
        assert_eq!(paid.fee_msat, Some(fee));
        assert!(paid.preimage.is_some());
        let received = b.get_payment_status(&sent.payment_hash).await.unwrap();
        assert_eq!(received.amount_msat, amount);
        let rows = a
            .list_payments(200)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.payment_hash == sent.payment_hash)
            .count();
        assert_eq!(rows, 1, "exactly one payment row per hash");
    }
    // A fee ceiling below the hub's fee still refuses before dispatch.
    match a.keysend_with_fee_limit(&b_key, amount, None, fee - 1).await {
        Err(LightningError::PaymentNotDispatched(_)) => {}
        other => panic!("fee ceiling must bind hinted keysend: {other:?}"),
    }
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    hub.shutdown().await.unwrap();
}

/// A new private channel starts on the small default fee, so the peer's very
/// first view of the router's policy (and every route hint in its invoices)
/// already carries it: no window with LDK's stock 1,000 msat fee.
///
/// The router builds its first channel_update for a private channel from the
/// channel's config when the channel becomes ready, before the application
/// sees ChannelReady and runs the fee reconciliation. So the deterministic
/// check is the config both ends hold while the channel is still pending (no
/// block mined yet, so no ChannelReady and no reconciliation can have run):
/// that config is what the first update carries. Sampling the peer's view
/// below is supporting evidence only, since a poll can miss an update that a
/// later one overwrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn peer_never_sees_the_stock_fee_on_a_new_private_channel() {
    use konsensus_lightning::forwarding_fees::{
        DEFAULT_FORWARDING_FEE_BASE_MSAT, DEFAULT_FORWARDING_FEE_PPM,
    };
    let chain = infra::Chain::start().await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (b, b_addr) = infra::lightning(dirs[0].path(), &chain).await;
    let mut config = infra::lightning_config(dirs[1].path(), &chain.url);
    config.forward_to_private_channels = true;
    let hub = Arc::new(LdkProvider::new(config).await.unwrap());
    chain.fund(b.node()).await;
    chain.fund(hub.node()).await;
    hub.open_channel(&b.node().node_id().to_string(), &b_addr, 1_000_000, false, None)
        .await
        .unwrap();
    let small = (DEFAULT_FORWARDING_FEE_BASE_MSAT, DEFAULT_FORWARDING_FEE_PPM);
    let (router_id, peer_id) = (hub.node().node_id(), b.node().node_id());
    let pending_config = |node: &ldk_node::Node, other| {
        node.list_channels()
            .into_iter()
            .find(|c| c.counterparty_node_id == other)
            .map(|c| {
                assert!(!c.is_channel_ready, "checked before any block is mined");
                (
                    c.config.forwarding_fee_base_msat,
                    c.config.forwarding_fee_proportional_millionths,
                )
            })
    };
    wait("pending channel at both ends", || async {
        pending_config(hub.node(), peer_id).is_some()
            && pending_config(b.node(), router_id).is_some()
    })
    .await;
    assert_eq!(
        pending_config(hub.node(), peer_id),
        Some(small),
        "the router's first channel_update is built from this config: it must already be the small fee"
    );
    assert_eq!(
        pending_config(b.node(), router_id),
        Some(small),
        "an accepted inbound channel starts on the small fee too"
    );
    // Sample the peer's view every few ms from before confirmation until the
    // channel is usable, then for a short settle window after that. The probe
    // stops on that signal, not on a fixed budget, so a slow confirmation
    // cannot end sampling early (hard cap only as a hang guard).
    let usable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (peer, router, usable_flag) = (b.clone(), hub.clone(), usable.clone());
    let probe = tokio::spawn(async move {
        let router_id = router.node().node_id();
        let mut seen = Vec::new();
        let start = std::time::Instant::now();
        let mut usable_at: Option<std::time::Instant> = None;
        loop {
            if usable_at.is_none() && usable_flag.load(std::sync::atomic::Ordering::SeqCst) {
                usable_at = Some(std::time::Instant::now());
            }
            if usable_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
                || start.elapsed() >= Duration::from_secs(180)
            {
                break;
            }
            if let Some(policy) = peer
                .node()
                .list_channels()
                .into_iter()
                .find(|c| c.counterparty_node_id == router_id)
                .and_then(|c| {
                    c.counterparty_forwarding_info_fee_base_msat
                        .zip(c.counterparty_forwarding_info_fee_proportional_millionths)
                })
            {
                if seen.last() != Some(&policy) {
                    seen.push(policy);
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        seen
    });
    chain.confirm_channel(hub.node(), b.node(), &[]).await;
    usable.store(true, std::sync::atomic::Ordering::SeqCst);
    let seen = probe.await.unwrap();
    println!("peer's view of the router's policy over time: {seen:?}");
    assert_eq!(seen, vec![small], "the peer must only ever see the small fee");
    let own = hub.node().list_channels()[0].config;
    assert_eq!(
        (own.forwarding_fee_base_msat, own.forwarding_fee_proportional_millionths),
        small
    );
    b.shutdown().await.unwrap();
    hub.shutdown().await.unwrap();
}
