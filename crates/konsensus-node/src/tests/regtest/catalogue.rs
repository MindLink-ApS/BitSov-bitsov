//! One catalogue offer read over a real direct channel, with bilateral receipts.
use super::*;
use axum::http::StatusCode;
use ed25519_dalek::Signer;
use konsensus_core::catalogue_offer::{CatalogueOffer, DOMAIN_V1};
use konsensus_core::traits::lightning::PaymentDetails;
use konsensus_core::{MessageTransport, NodeId};
use sha2::{Digest, Sha256};

const PRICE: u64 = 1_000;

struct Books {
    payments: [usize; 2],
    hashes: [std::collections::BTreeSet<String>; 2],
    capacity: [u64; 2],
    used: [u64; 2],
}

impl Books {
    async fn snapshot(wallets: [&LdkProvider; 2], apps: [&app::App; 2]) -> Self {
        let mut hashes = [
            std::collections::BTreeSet::new(),
            std::collections::BTreeSet::new(),
        ];
        let mut payments = [0; 2];
        for (index, wallet) in wallets.iter().enumerate() {
            let records = wallet.list_payments(100).await.unwrap();
            payments[index] = records.len();
            hashes[index] = records.into_iter().map(|p| p.payment_hash).collect();
        }
        Self {
            payments,
            hashes,
            capacity: wallets.map(|w| capacity(w.node())),
            used: apps.map(|a| a.used()),
        }
    }

    async fn reconcile(&self, wallets: [&LdkProvider; 2], apps: [&app::App; 2], amount: u64) {
        let expected = [self.capacity[0] - amount, self.capacity[1] + amount];
        wait("exact catalogue channel deltas", || async {
            wallets.map(|w| capacity(w.node())) == expected
        })
        .await;
        assert_eq!(
            apps.map(|a| a.used()),
            [self.used[0] + amount, self.used[1]]
        );
        for (index, wallet) in wallets.iter().enumerate() {
            let payments = wallet.list_payments(100).await.unwrap();
            assert_eq!(
                payments.len(),
                self.payments[index] + usize::from(amount > 0)
            );
            if amount == 0 {
                assert_eq!(
                    payments
                        .iter()
                        .map(|p| p.payment_hash.clone())
                        .collect::<std::collections::BTreeSet<_>>(),
                    self.hashes[index]
                );
            }
            let (status, grant) = apps[index].get("/api/v1/pair/grant", false).await;
            assert_eq!(status, StatusCode::OK, "{grant}");
            assert_eq!(
                grant["grant"]["used_msat"],
                self.used[index] + if index == 0 { amount } else { 0 }
            );
        }
    }
}

async fn receipt(wallet: &LdkProvider, hash: &str, direction: PaymentDirection) -> PaymentDetails {
    settle(wallet, hash).await;
    let payment = wallet.get_payment_status(hash).await.unwrap();
    assert_eq!(payment.payment_hash, hash);
    assert_eq!(payment.status, PaymentStatus::Settled);
    assert_eq!(payment.direction, direction);
    assert_eq!(payment.amount_msat, PRICE);
    let preimage =
        hex::decode(payment.preimage.as_ref().expect("settled receipt preimage")).unwrap();
    assert_eq!(hex::encode(Sha256::digest(preimage)), hash);
    payment
}

/// Reconcile the one paid request against both wallets and the free bound reply.
async fn paid_read_receipts(
    buyer: &mut app::App,
    seller: &mut app::App,
    a: &LdkProvider,
    b: &LdkProvider,
    before: &Books,
    fetched: &serde_json::Value,
) -> String {
    let buyer_id = *buyer.state.identity.node_id();
    let seller_id = *seller.state.identity.node_id();
    let request = recv_from(seller, &buyer_id, 500).await;
    let reply = recv_from(buyer, &seller_id, 501).await;
    assert_eq!(request.envelope.id.to_hex(), fetched["message_id"]);
    assert_eq!(request.envelope.payment_proof.amount_msat, PRICE);
    assert!(reply.envelope.references.contains(&request.envelope.id));
    assert_eq!(reply.envelope.payment_proof.amount_msat, 0);
    assert_eq!(
        reply.envelope.payment_proof.payment_hash,
        request.envelope.payment_proof.payment_hash
    );
    let hash = hex::encode(request.envelope.payment_proof.payment_hash);
    let outgoing = receipt(a, &hash, PaymentDirection::Outgoing).await;
    let incoming = receipt(b, &hash, PaymentDirection::Incoming).await;
    assert_eq!(outgoing.preimage, incoming.preimage);
    assert_eq!(
        outgoing.preimage.as_deref(),
        Some(hex::encode(reply.envelope.payment_proof.preimage).as_str())
    );
    assert_eq!(outgoing.fee_msat, Some(0));
    for (index, wallet) in [a, b].into_iter().enumerate() {
        let payments = wallet.list_payments(100).await.unwrap();
        let new: Vec<_> = payments
            .iter()
            .filter(|p| !before.hashes[index].contains(&p.payment_hash))
            .collect();
        assert_eq!(new.len(), 1, "{new:?}");
        assert_eq!(new[0].payment_hash, hash);
    }
    before.reconcile([a, b], [&*buyer, &*seller], PRICE).await;
    hash
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires regtest fixtures; scripts/regress/two_node_catalogue_e2e.sh"]
async fn offer_paid_once() {
    catalogue_scenario(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires regtest fixtures; scripts/regress/two_node_catalogue_e2e.sh"]
async fn tariff_above_signed_price_refused() {
    catalogue_scenario(Some(PRICE + 1_000)).await;
}

async fn catalogue_scenario(web_content_msat: Option<u64>) {
    let chain = infra::Chain::start().await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let configs = dirs
        .each_ref()
        .map(|d| infra::lightning_config(d.path(), &chain.url));
    // Only a direct channel exists. Authorize no routing fees, including
    // first contact before the peer's payment key has been learned.
    let a = Arc::new(
        LdkProvider::new(configs[0].clone())
            .await
            .unwrap()
            .with_routing_fee_policy(konsensus_core::traits::lightning::RoutingFeePolicy {
                minimum_msat: 0,
                proportional_millionths: 0,
                maximum_msat: 0,
            }),
    );
    let b = Arc::new(LdkProvider::new(configs[1].clone()).await.unwrap());
    chain.fund(a.node()).await;
    chain.fund(b.node()).await;
    a.open_channel(
        &b.node().node_id().to_string(),
        configs[1].listening_address.as_ref().unwrap(),
        1_000_000,
        false,
        None,
    )
    .await
    .unwrap();
    chain.confirm_channel(a.node(), b.node(), &[]).await;
    // Clear the receiver's channel reserve before measuring exact deltas.
    let liquidity = b
        .create_invoice(50_000_000, "catalogue channel liquidity", 600)
        .await
        .unwrap();
    a.pay_invoice_with_fee_limit(&liquidity.bolt11, 0)
        .await
        .unwrap();
    settle(&a, &liquidity.payment_hash).await;
    settle(&b, &liquidity.payment_hash).await;
    wait("catalogue wallets ready", || async {
        a.money_ready().await && b.money_ready().await && capacity(b.node()) > 10_000_000
    })
    .await;

    let contact_capacity = [capacity(a.node()), capacity(b.node())];
    let contact_payments = [
        a.list_payments(100).await.unwrap().len(),
        b.list_payments(100).await.unwrap().len(),
    ];
    let mut buyer = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut seller = app::App::start_with_content(
        dirs[1].path(),
        &chain,
        b.clone(),
        dirs[1].path().join("pages"),
        web_content_msat,
    )
    .await;
    assert!(buyer.state.content_dir.is_none());
    let buyer_id = *buyer.state.identity.node_id();
    let seller_id = *seller.state.identity.node_id();
    let peer = seller_id.to_hex();
    let artifact_hash = hex::encode(Sha256::digest(b"demo artifact v1\n"));
    let offer = format!("# Demo offer\n\nname: demo\nversion: 1.0.0\nsource: https://example.org/demo\nSPDX licence: MIT\nartifact sha256: {artifact_hash}\nseller node id: {peer}\nprice_msat: {PRICE}\n");
    let (status, written) = seller
        .put(
            "/api/v1/content/pages/offer-demo.md",
            json!({"content": offer}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    let (status, listed) = seller.get("/api/v1/content/pages", true).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(
        listed["pages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["path"] == "/offer-demo.md"),
        "{listed}"
    );
    let (status, page) = seller
        .get("/api/v1/content/pages/offer-demo.md", true)
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["content"], offer);

    buyer
        .transport
        .connect(
            &seller_id,
            &seller.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("catalogue unprivileged connection", || {
        seller.transport.is_connected(&buyer_id)
    })
    .await;
    assert!(seller
        .transport
        .connected_privileged_peers()
        .await
        .is_empty());
    assert!(!buyer.state.session_manager.has_session(&seller_id).await);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, contact_quote) = buyer
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": peer}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{contact_quote}");
    assert_eq!(contact_quote["admission_msat"], 2_001);
    assert_eq!(contact_quote["total_msat"], 4_002);
    let grant = buyer.service.grant_view_for(&buyer.client).unwrap();
    let (status, granted) = buyer
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": buyer.client, "grant_op_id": grant.op_id, "recipient": peer,
                "max_total_msat": contact_quote["total_msat"], "contact_budget_msat": 100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let (status, contact) = buyer
        .post(
            "/api/v1/messages/compose",
            json!({
                "recipient": peer, "kind": 0, "plaintext": "hello catalogue seller",
                "max_routing_fee_msat": 0, "max_total_msat": contact_quote["total_msat"]
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{contact}");
    assert_eq!(contact["delivered"], true, "{contact}");
    recv_from(&mut seller, &buyer_id, 0).await;
    // Admission and the first message are separate settled payments, excluded
    // from the offer receipt and channel snapshots below.
    for (index, wallet) in [&a, &b].into_iter().enumerate() {
        let payments = wallet.list_payments(100).await.unwrap();
        assert_eq!(
            payments.len(),
            contact_payments[index] + 2,
            "two new first-contact payments: {payments:?}"
        );
        for payment in payments.iter().filter(|p| !p.payment_hash.is_empty()) {
            settle(wallet, &payment.payment_hash).await;
        }
    }
    assert_eq!(buyer.used(), 4_002);
    wait("catalogue first contact committed", || async {
        [capacity(a.node()), capacity(b.node())]
            == [contact_capacity[0] - 4_002, contact_capacity[1] + 4_002]
    })
    .await;
    println!("CATALOGUE PASS paid_first_contact admission_msat=2001 message_msat=2001");

    if let Some(tariff) = web_content_msat {
        // A cached signed offer may predate a tariff increase. Publishing it
        // at today's higher tariff is now refused, so seed the old signed page.
        let signed = signed_page(&seller, PRICE, "/offer-tariff.txt").await;
        signed.verify_signature().unwrap();
        assert_eq!(signed.price_msat, PRICE);

        let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
        let grants = [&buyer, &seller].map(|app| app.service.grant_view_for(&app.client).unwrap());
        let (status, quote) = buyer
            .post(
                "/api/v1/browse/quote",
                json!({
                    "node_id": peer, "path": signed.path, "max_routing_fee_msat": 0
                }),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{quote}");
        assert_eq!(quote["status"], "Ok", "{quote}");
        assert_eq!(quote["amount_msat"], tariff);
        assert_eq!(quote["max_total_msat"], tariff);
        assert!(tariff > signed.price_msat);

        // The signed offer and node policy must bound every read without a total cap.
        for (case, request) in [
            (
                "zero_routing_cap",
                json!({"offer": signed, "max_routing_fee_msat": 0}),
            ),
            (
                "routing_cap_above_policy",
                json!({"offer": signed, "max_routing_fee_msat": 50000}),
            ),
            ("no_caller_caps", json!({"offer": signed})),
        ] {
            let (status, refused) = buyer.post("/api/v1/catalogue/buy", request, false).await;
            assert_eq!(status, StatusCode::CONFLICT, "{case}: {refused}");
            assert_eq!(refused["code"], "price_cap_exceeded", "{case}: {refused}");
            before.reconcile([&a, &b], [&buyer, &seller], 0).await;
            assert_eq!(
                [&buyer, &seller].map(|app| app.service.grant_view_for(&app.client).unwrap()),
                grants,
                "{case}"
            );
            println!("CATALOGUE PASS tariff_above_signed_price_refused case={case} signed_price_msat={PRICE} tariff_msat={tariff} buyer_payments=0 seller_payments=0 grant_used_msat=0 channel_delta_msat=0");
        }

        buyer.stop().await;
        seller.stop().await;
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        return;
    }

    let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
    let (status, quote) = buyer
        .post(
            "/api/v1/browse/quote",
            json!({
                "node_id": peer, "path": "/offer-demo.md", "max_routing_fee_msat": 0
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["status"], "Ok", "{quote}");
    assert_eq!(quote["amount_msat"], PRICE);
    assert_eq!(quote["max_total_msat"], PRICE);
    assert!(quote.get("body").is_none());
    before.reconcile([&a, &b], [&buyer, &seller], 0).await;

    let (status, fetched) = buyer
        .post(
            "/api/v1/browse/fetch",
            json!({
                "node_id": peer, "path": "/offer-demo.md", "max_routing_fee_msat": 0,
                "max_total_msat": quote["max_total_msat"]
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "paid offer read: {fetched}");
    assert_eq!(fetched["status"], "Ok");
    assert_eq!(fetched["body"], offer);
    assert_eq!(fetched["amount_msat"], quote["amount_msat"]);
    let hash = paid_read_receipts(&mut buyer, &mut seller, &a, &b, &before, &fetched).await;
    println!("CATALOGUE PASS offer_paid_once amount_msat={PRICE} buyer_payments=1 seller_payments=1 routing_fee_msat=0");
    println!("CATALOGUE PASS receipts_verified payment_hash={hash}");
    println!("CATALOGUE PASS exact_deltas buyer_msat=-1000 seller_msat=1000 grant_used_msat=1000");

    let after = Books::snapshot([&a, &b], [&buyer, &seller]).await;
    let (status, missing) = buyer.post("/api/v1/browse/fetch", json!({
        "node_id": peer, "path": "/missing.md", "max_routing_fee_msat": 0, "max_total_msat": PRICE
    }), false).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["reason"], "porch_not_found");
    after.reconcile([&a, &b], [&buyer, &seller], 0).await;
    println!(
        "CATALOGUE PASS missing_page_refused new_payments=0 grant_used_msat=0 channel_delta_msat=0"
    );
    let published_fields = json!({
        "name": "demo", "version": "1.0.0", "source": "https://example.org/demo",
        "licence": "MIT", "artifact_sha256": artifact_hash, "path": "/offer-demo.txt",
        "price_msat": PRICE
    });
    let (status, published) = seller
        .post("/api/v1/catalogue/offers", published_fields.clone(), true)
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");
    let signed: CatalogueOffer = serde_json::from_value(published["offer"].clone()).unwrap();
    signed.verify_signature().unwrap();
    assert_eq!(signed.seller, peer);
    assert_eq!(published["offer_id"], signed.offer_id().unwrap());
    let (status, saved) = seller
        .get("/api/v1/content/pages/offer-demo.txt", true)
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        CatalogueOffer::parse(saved["content"].as_str().unwrap()).unwrap(),
        signed
    );
    println!("CATALOGUE PASS signed_offer_published");

    let mut invalid_copies = Vec::new();
    for (field, value) in [
        ("price_msat", json!(PRICE + 1_000)),
        ("artifact_sha256", json!("cd".repeat(32))),
        ("licence", json!("ISC")),
    ] {
        let mut copy = published["offer"].clone();
        copy[field] = value;
        invalid_copies.push((field, copy));
    }
    let third_key = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
    let mut forged = signed.clone();
    let mut bytes = DOMAIN_V1.to_vec();
    bytes.extend_from_slice(&forged.canonical_json().unwrap());
    // Keep the victim seller while signing the canonical body with a third key.
    forged.sig = hex::encode(third_key.sign(blake3::hash(&bytes).as_bytes()).to_bytes());
    invalid_copies.push(("third_key", serde_json::to_value(forged).unwrap()));
    for (case, copy) in invalid_copies {
        let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
        let (status, refused) = buyer
            .post(
                "/api/v1/catalogue/buy",
                json!({
                    "offer": copy, "max_total_msat": PRICE + 1_000, "max_routing_fee_msat": 0
                }),
                false,
            )
            .await;
        assert!(status.is_client_error(), "{case}: {status} {refused}");
        assert_eq!(refused["reason"], "offer_invalid", "{case}: {refused}");
        before.reconcile([&a, &b], [&buyer, &seller], 0).await;
        println!("CATALOGUE PASS signed_offer_refused case={case} new_payments=0 grant_used_msat=0 channel_delta_msat=0");
    }

    let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
    let (status, bought) = buyer
        .post("/api/v1/catalogue/buy", json!({"offer": signed}), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{bought}");
    assert_eq!(bought["offer_id"], published["offer_id"]);
    assert_eq!(bought["seller"], peer);
    assert_eq!(bought["path"], "/offer-demo.txt");
    assert_eq!(bought["amount_msat"], PRICE);
    assert_eq!(bought["offer_valid"], true);
    assert!(bought.get("offer_mismatch_reason").is_none());
    let hash = paid_read_receipts(&mut buyer, &mut seller, &a, &b, &before, &bought).await;
    println!("CATALOGUE PASS signed_offer_paid_once amount_msat={PRICE} offer_valid=true buyer_payments=1 seller_payments=1 payment_hash={hash}");
    println!("CATALOGUE PASS signed_offer_exact_deltas buyer_msat=-1000 seller_msat=1000 grant_used_msat=1000 routing_fee_msat=0");

    let mut updated_fields = published_fields;
    updated_fields["price_msat"] = json!(PRICE + 1_000);
    let (status, updated) = seller
        .post("/api/v1/catalogue/offers", updated_fields, true)
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_ne!(updated["offer_id"], published["offer_id"]);
    assert_eq!(updated["offer"]["price_msat"], PRICE + 1_000);
    // This is the post-read case: the cached offer remains valid, but the
    // changed signed page can only be discovered after paying one porch read.
    // Republishing offer metadata does not change the live porch tariff.
    let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
    let (status, stale) = buyer
        .post(
            "/api/v1/catalogue/buy",
            json!({
                "offer": signed, "max_total_msat": PRICE, "max_routing_fee_msat": 0
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{stale}");
    assert_eq!(stale["offer_id"], published["offer_id"]);
    assert_eq!(stale["seller"], peer);
    assert_eq!(stale["path"], "/offer-demo.txt");
    assert_eq!(stale["amount_msat"], PRICE);
    assert_eq!(stale["offer_valid"], false);
    assert!(
        stale["offer_mismatch_reason"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{stale}"
    );
    let hash = paid_read_receipts(&mut buyer, &mut seller, &a, &b, &before, &stale).await;
    println!("CATALOGUE PASS post_read_mismatch amount_msat={PRICE} offer_valid=false buyer_payments=1 seller_payments=1 payment_hash={hash}");
    println!("CATALOGUE PASS post_read_exact_deltas buyer_msat=-1000 seller_msat=1000 grant_used_msat=1000 routing_fee_msat=0");

    buyer.stop().await;
    seller.stop().await;
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

/// Seed an authentic cached offer, including one issued before a tariff rise.
/// The owner publish route intentionally refuses such an offer at today's tariff.
async fn signed_page(seller: &app::App, price: u64, path: &str) -> CatalogueOffer {
    let signed = CatalogueOffer::issue(
        &seller.state.identity,
        konsensus_core::catalogue_offer::CatalogueOfferFields {
            network: "regtest".into(),
            name: "demo".into(),
            version: "1.0.0".into(),
            source: "https://example.org/demo".into(),
            licence: "MIT".into(),
            artifact_sha256: hex::encode(Sha256::digest(b"demo artifact v1\n")),
            path: path.into(),
            price_msat: price,
            issued_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        },
    )
    .unwrap();
    let content = String::from_utf8(signed.signed_canonical_bytes().unwrap()).unwrap();
    let (status, written) = seller
        .put(
            &format!("/api/v1/content/pages{path}"),
            json!({"content": content}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    signed
}

/// The same key/capacity condition used by compose's caps::direct_channel.
async fn has_direct_read_channel(buyer: &app::App, seller: &NodeId, tariff: u64) -> bool {
    let Some(konsensus_api::state::PeerLightningKey::Verified(key)) = buyer
        .state
        .peer_ln_pubkeys
        .lock()
        .await
        .get(seller)
        .cloned()
    else {
        return false;
    };
    buyer
        .state
        .lightning
        .list_channels()
        .await
        .unwrap()
        .iter()
        .any(|channel| {
            channel.active
                && channel.is_channel_ready != Some(false)
                && channel.peer_pubkey.eq_ignore_ascii_case(&key)
                && channel
                    .outbound_capacity_msat
                    .is_some_and(|capacity| capacity >= tariff.max(1_000))
        })
}

/// Tighten only first contact's caller allowance; keep the wallet policy default.
async fn contact_with_default_policy(
    buyer: &mut app::App,
    seller: &mut app::App,
    a: &LdkProvider,
    b: &LdkProvider,
    router: Option<&ldk_node::Node>,
) {
    let buyer_id = *buyer.state.identity.node_id();
    let seller_id = *seller.state.identity.node_id();
    let peer = seller_id.to_hex();
    three_node::connect(buyer, seller, "catalogue default-policy first contact").await;
    assert!(!buyer.state.session_manager.has_session(&seller_id).await);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // The quote itself creates the admission invoice on the seller.
    let before = Books::snapshot([a, b], [&*buyer, &*seller]).await;
    let (status, quote) = buyer
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": peer}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    let admission = quote["admission_msat"].as_u64().unwrap();
    let message = quote["message_msat"].as_u64().unwrap();
    let quoted_total = quote["total_msat"].as_u64().unwrap();
    let policy = konsensus_core::traits::lightning::RoutingFeePolicy::default();
    // The quote and grant endpoints reject a max_routing_fee_msat field.
    // Quote the signed principals, then approve their total with the smallest
    // caller allowance that carries both payments. Only compose takes that
    // allowance; the subsequent buy must use the unchanged default policy.
    assert_eq!(
        quoted_total,
        admission + policy.ceiling(admission, None) + message + policy.ceiling(message, None)
    );
    assert_eq!(
        quoted_total,
        admission + message + quote["max_routing_fee_msat"].as_u64().unwrap()
    );
    let route_fee = |amount| {
        router.map_or(0, |router| {
            hop_fee(hop_policy(b.node(), router).unwrap(), amount)
        })
    };
    let max_routing_fee_msat = route_fee(admission).max(route_fee(message));
    let total = admission
        + policy.ceiling(admission, Some(max_routing_fee_msat))
        + message
        + policy.ceiling(message, Some(max_routing_fee_msat));
    assert_eq!(total, admission + message + 2 * max_routing_fee_msat);
    let grant = buyer.service.grant_view_for(&buyer.client).unwrap();
    assert!(total <= grant.message_per_payment_max_msat);
    assert!(total <= grant.remaining_msat);
    let (status, granted) = buyer
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": buyer.client, "grant_op_id": grant.op_id, "recipient": peer,
                "max_total_msat": total, "contact_budget_msat": 100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    assert_eq!(granted["max_total_msat"], total);
    let (status, contact) = buyer
        .post(
            "/api/v1/messages/compose",
            json!({
                "recipient": peer, "kind": 0, "plaintext": "hello catalogue seller",
                "max_total_msat": total, "max_routing_fee_msat": max_routing_fee_msat
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{contact}");
    assert_eq!(contact["delivered"], true, "{contact}");
    recv_from(seller, &buyer_id, 0).await;
    let mut paid = [0; 2];
    let mut fees = 0;
    for (index, wallet) in [a, b].into_iter().enumerate() {
        let payments = wallet.list_payments(100).await.unwrap();
        let new: Vec<_> = payments
            .iter()
            .filter(|p| !before.hashes[index].contains(&p.payment_hash))
            .collect();
        assert_eq!(new.len(), 2, "two first-contact payments: {new:?}");
        for payment in new {
            settle(wallet, &payment.payment_hash).await;
            let settled = wallet
                .get_payment_status(&payment.payment_hash)
                .await
                .unwrap();
            paid[index] += settled.amount_msat;
            if index == 0 {
                fees += settled.fee_msat.expect("settled outgoing fee");
            }
        }
    }
    assert_eq!(paid, [admission + message; 2]);
    assert_eq!(fees, route_fee(admission) + route_fee(message));
    assert!(paid[0] + fees <= total);
    wait(
        "catalogue default-policy first contact committed",
        || async {
            [capacity(a.node()), capacity(b.node())]
                == [
                    before.capacity[0] - paid[0] - fees,
                    before.capacity[1] + paid[1],
                ]
                && buyer.used() == before.used[0] + paid[0] + fees
        },
    )
    .await;

    // List both owners as contacts, then reconnect for the signed
    // Lightning-info exchange on a privileged connection, as app_grant::pair does.
    three_node::list_contact(buyer, seller, "catalogue buyer lists seller").await;
    three_node::list_contact(seller, buyer, "catalogue seller lists buyer").await;
    let old_buyer = buyer.transport.connected_since(&seller_id).await.unwrap();
    let old_seller = seller.transport.connected_since(&buyer_id).await.unwrap();
    buyer.transport.disconnect(&seller_id).await.unwrap();
    three_node::connect(buyer, seller, "catalogue listed peers reconnect").await;
    wait("catalogue fresh listed connections", || async {
        buyer
            .transport
            .connected_since(&seller_id)
            .await
            .is_some_and(|generation| generation != old_buyer)
            && seller
                .transport
                .connected_since(&buyer_id)
                .await
                .is_some_and(|generation| generation != old_seller)
    })
    .await;
    wait("catalogue verified seller Lightning key", || async {
        matches!(buyer.state.peer_ln_pubkeys.lock().await.get(&seller_id),
            Some(konsensus_api::state::PeerLightningKey::Verified(key)) if key == &b.node().node_id().to_string())
    }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires regtest fixtures; scripts/regress/two_node_catalogue_e2e.sh"]
async fn direct_tariff_above_signed_refused() {
    principal_scenarios(
        false,
        &[(1_000, 1_001, "direct_tariff_above_signed_refused")],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires regtest fixtures; scripts/regress/two_node_catalogue_e2e.sh"]
async fn direct_tariff_below_signed_paid() {
    principal_scenarios(false, &[(2_000, 1_000, "direct_tariff_below_signed_paid")]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires regtest fixtures; scripts/regress/two_node_catalogue_e2e.sh"]
async fn routed_tariff_equal_signed_paid_and_above_signed_refused() {
    // Reuse the same buyer -> router -> seller channels for both cases; each
    // case starts fresh app identities with the required seller page tariff.
    principal_scenarios(
        true,
        &[
            (1_000, 1_000, "routed_tariff_equal_signed_paid"),
            (1_000, 1_001, "routed_tariff_above_signed_refused"),
        ],
    )
    .await;
}

async fn principal_scenarios(routed: bool, cases: &[(u64, u64, &str)]) {
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let configs = dirs
        .each_ref()
        .map(|dir| infra::lightning_config(dir.path(), &chain.url));
    // routed_lightning uses a reduced test fee floor. Keep the same channel
    // topology here, but use the production default policy on the buyer.
    let policy = konsensus_core::traits::lightning::RoutingFeePolicy::default();
    let a = Arc::new(
        LdkProvider::new(configs[0].clone())
            .await
            .unwrap()
            .with_routing_fee_policy(policy),
    );
    let b = Arc::new(LdkProvider::new(configs[1].clone()).await.unwrap());
    assert_eq!(a.routing_fee_policy().minimum_msat, 5_000);
    assert_eq!(a.routing_fee_policy().proportional_millionths, 10_000);
    assert_eq!(a.routing_fee_policy().maximum_msat, 10_000);
    chain.fund(a.node()).await;
    chain.fund(b.node()).await;
    let router = if routed {
        let (router, addr) = infra::router(dirs[2].path(), &chain).await;
        chain.fund(&router).await;
        a.open_channel(&router.node_id().to_string(), &addr, 1_000_000, false, None)
            .await
            .unwrap();
        chain.confirm_channel(a.node(), &router, &[b.node()]).await;
        router
            .open_channel(
                b.node().node_id(),
                configs[1]
                    .listening_address
                    .as_ref()
                    .unwrap()
                    .parse()
                    .unwrap(),
                1_000_000,
                None,
                None,
            )
            .unwrap();
        chain.confirm_channel(&router, b.node(), &[a.node()]).await;
        router_tariff(&router);
        wait("catalogue router tariff propagated", || async {
            hop_policy(a.node(), &router).is_some() && hop_policy(b.node(), &router).is_some()
        })
        .await;
        assert!(a
            .node()
            .list_channels()
            .iter()
            .all(|channel| channel.counterparty_node_id != b.node().node_id()));
        Some(router)
    } else {
        a.open_channel(
            &b.node().node_id().to_string(),
            configs[1].listening_address.as_ref().unwrap(),
            1_000_000,
            false,
            None,
        )
        .await
        .unwrap();
        chain.confirm_channel(a.node(), b.node(), &[]).await;
        None
    };
    let liquidity = b
        .create_invoice(50_000_000, "catalogue liquidity", 600)
        .await
        .unwrap();
    let liquidity_fee = router.as_ref().map_or(0, |router| {
        hop_fee(hop_policy(b.node(), router).unwrap(), 50_000_000)
    });
    a.pay_invoice_with_fee_limit(&liquidity.bolt11, liquidity_fee)
        .await
        .unwrap();
    settle(&a, &liquidity.payment_hash).await;
    settle(&b, &liquidity.payment_hash).await;
    wait("catalogue default-policy wallets ready", || async {
        a.money_ready().await && b.money_ready().await && capacity(b.node()) > 10_000_000
    })
    .await;

    for (index, &(signed_price, tariff, label)) in cases.iter().enumerate() {
        let app_dirs = [0, 1].map(|i| dirs[i].path().join(format!("case-{index}")));
        for dir in &app_dirs {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut buyer = app::App::start(&app_dirs[0], &chain, a.clone()).await;
        let mut seller = app::App::start_with_content(
            &app_dirs[1],
            &chain,
            b.clone(),
            app_dirs[1].join("pages"),
            Some(tariff),
        )
        .await;
        contact_with_default_policy(&mut buyer, &mut seller, &a, &b, router.as_deref()).await;
        let seller_id = *seller.state.identity.node_id();
        let buyer_id = *buyer.state.identity.node_id();
        if !routed {
            wait("catalogue usable direct read channel", || {
                has_direct_read_channel(&buyer, &seller_id, tariff)
            })
            .await;
        }
        assert_eq!(
            has_direct_read_channel(&buyer, &seller_id, tariff).await,
            !routed,
            "must exercise the intended fee path"
        );
        if routed {
            assert!(a
                .node()
                .list_channels()
                .iter()
                .all(|channel| channel.counterparty_node_id != b.node().node_id()));
        }
        let signed = if tariff > signed_price {
            signed_page(&seller, signed_price, "/offer-principal.txt").await
        } else {
            let (status, published) = seller.post("/api/v1/catalogue/offers", json!({
                "name": "demo", "version": "1.0.0", "source": "https://example.org/demo", "licence": "MIT",
                "artifact_sha256": "ab".repeat(32), "path": "/offer-principal.txt", "price_msat": signed_price
            }), true).await;
            assert_eq!(status, StatusCode::OK, "{published}");
            serde_json::from_value(published["offer"].clone()).unwrap()
        };
        signed.verify_signature().unwrap();
        let before = Books::snapshot([&a, &b], [&buyer, &seller]).await;
        let grants = [&buyer, &seller].map(|app| app.service.grant_view_for(&app.client).unwrap());
        let router_before = router.as_ref().map(|router| capacity(router));
        let signed_cap = signed_price + policy.ceiling(signed_price, None);
        let buy_all_in = tariff
            + if routed {
                policy.ceiling(tariff, None)
            } else {
                0
            };
        let buyer_grant = &grants[0];
        assert!(buy_all_in <= buyer_grant.remaining_msat);
        assert!(
            buy_all_in
                <= buyer_grant.per_recipient_msat[&seller_id.to_hex()]
                    - buyer_grant.used_by_recipient[&seller_id.to_hex()]
        );
        if tariff > signed_price {
            assert!(
                tariff <= signed_cap,
                "the routing allowance could hide the excess principal"
            );
            assert!(signed_cap <= buyer_grant.message_per_payment_max_msat);
            // The routed 1,001 + 5,000 also exceeds the 6,000 messaging cap.
            // The refusal below must still name the signed principal: that
            // check precedes any budget reservation (including on this path).
        } else {
            // A direct buy reserves the live tariff with zero routing fee,
            // not the signed 2,000 + 5,000 authorization cap. The routed
            // equal-price buy reserves 1,000 + 5,000, exactly the message cap.
            assert!(buy_all_in <= buyer_grant.message_per_payment_max_msat);
        }
        // Deliberately no caller caps: the signed principal and production
        // policy must enforce the contract independently of direct fee-zeroing.
        let (status, result) = buyer
            .post("/api/v1/catalogue/buy", json!({"offer": signed}), false)
            .await;
        if tariff > signed_price {
            assert_eq!(status, StatusCode::CONFLICT, "{result}");
            assert_eq!(result["code"], "price_cap_exceeded", "{result}");
            assert!(
                result["error"].as_str().unwrap().contains("signed price"),
                "{result}"
            );
            before.reconcile([&a, &b], [&buyer, &seller], 0).await;
            assert_eq!(
                [&buyer, &seller].map(|app| app.service.grant_view_for(&app.client).unwrap()),
                grants
            );
            assert_eq!(
                router.as_ref().map(|router| capacity(router)),
                router_before
            );
            println!("CATALOGUE PASS {label} signed_price_msat={signed_price} tariff_msat={tariff} buyer_payments=0 seller_payments=0 grant_used_msat=0 channel_delta_msat=0");
        } else {
            assert_eq!(status, StatusCode::OK, "{result}");
            assert_eq!(result["offer_valid"], true, "{result}");
            assert_eq!(result["amount_msat"], tariff);
            let request = recv_from(&mut seller, &buyer_id, 500).await;
            let reply = recv_from(&mut buyer, &seller_id, 501).await;
            assert_eq!(request.envelope.id.to_hex(), result["message_id"]);
            assert_eq!(request.envelope.payment_proof.amount_msat, tariff);
            assert!(reply.envelope.references.contains(&request.envelope.id));
            assert_eq!(reply.envelope.payment_proof.amount_msat, 0);
            assert_eq!(
                reply.envelope.payment_proof.payment_hash,
                request.envelope.payment_proof.payment_hash
            );
            let hash = hex::encode(request.envelope.payment_proof.payment_hash);
            // All paid scenarios use a 1,000 msat live tariff, even when the
            // signed price is higher; receipt() checks that exact principal.
            let outgoing = receipt(&a, &hash, PaymentDirection::Outgoing).await;
            let incoming = receipt(&b, &hash, PaymentDirection::Incoming).await;
            assert_eq!(outgoing.preimage, incoming.preimage);
            assert_eq!(
                outgoing.preimage.as_deref(),
                Some(hex::encode(reply.envelope.payment_proof.preimage).as_str())
            );
            let fee = outgoing.fee_msat.expect("settled routing fee");
            if let Some(router) = &router {
                assert!(fee > 0 && fee <= policy.ceiling(signed_price, None));
                assert_eq!(fee, hop_fee(hop_policy(b.node(), router).unwrap(), tariff));
            } else {
                assert_eq!(fee, 0);
            }
            for (index, wallet) in [&a, &b].into_iter().enumerate() {
                let payments = wallet.list_payments(100).await.unwrap();
                let new: Vec<_> = payments
                    .iter()
                    .filter(|p| !before.hashes[index].contains(&p.payment_hash))
                    .collect();
                assert_eq!(new.len(), 1, "{new:?}");
                assert_eq!(new[0].payment_hash, hash);
                assert_eq!(new[0].status, PaymentStatus::Settled);
            }
            wait("catalogue principal exact deltas", || async {
                [capacity(a.node()), capacity(b.node())]
                    == [
                        before.capacity[0] - tariff - fee,
                        before.capacity[1] + tariff,
                    ]
                    && router.as_ref().map(|router| capacity(router))
                        == router_before.map(|before| before + fee)
                    && buyer.used() == before.used[0] + tariff + fee
            })
            .await;
            assert_eq!(seller.used(), before.used[1]);
            for (app, used) in [
                (&buyer, before.used[0] + tariff + fee),
                (&seller, before.used[1]),
            ] {
                let (status, grant) = app.get("/api/v1/pair/grant", false).await;
                assert_eq!(status, StatusCode::OK, "{grant}");
                assert_eq!(grant["grant"]["used_msat"], used);
            }
            println!("CATALOGUE PASS {label} signed_price_msat={signed_price} tariff_msat={tariff} buyer_payments=1 seller_payments=1 routing_fee_msat={fee} offer_valid=true payment_hash={hash} buyer_delta_msat=-{} seller_delta_msat={tariff} grant_used_msat={}", tariff + fee, tariff + fee);
        }
        buyer.stop().await;
        seller.stop().await;
    }
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    if let Some(router) = router {
        router.stop().unwrap();
    }
}
