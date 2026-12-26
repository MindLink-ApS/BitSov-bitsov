use std::sync::Arc;
use konsensus_core::traits::lightning::{LightningError, LightningProvider};
use konsensus_lightning::LdkProvider;

#[tokio::test(flavor = "multi_thread")]
async fn real_ldk_route_refusals_are_not_dispatched_and_preserve_capability() {
    let mut server = mockito::Server::new_async().await;
    let fees = server.mock("GET", "/fee-estimates").with_status(200).with_body("{}").create_async().await;
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_entropy_seed_bytes([42; 64]);
    builder.set_listening_addresses(vec![]).unwrap();
    builder.set_gossip_source_p2p();
    builder.set_chain_source_esplora(server.url(), Some(ldk_node::config::EsploraSyncConfig {
        background_sync_config: None,
    }));
    let node = Arc::new(builder.build().unwrap());
    node.start().unwrap();
    let provider = LdkProvider::from_node(node.clone());
    let invoice = provider.create_stateless_invoice(1000, "no channels", 3600).await.unwrap();
    for result in [
        provider.pay_invoice_with_fee_limit(&invoice.bolt11, 0).await,
        provider.keysend_with_fee_limit(&node.node_id().to_string(), 1000, None, 0).await,
        provider.keysend_with_binding(&node.node_id().to_string(), 1000, b"binding").await,
    ] {
        assert!(matches!(result, Err(LightningError::PaymentNotDispatched(_))), "{result:?}");
        assert!(provider.is_payment_capable().await);
    }
    assert!(node.list_payments().iter().all(|p| p.status == ldk_node::payment::PaymentStatus::Failed));
    // Text it cannot read was not sent either.
    assert!(matches!(provider.pay_invoice_with_fee_limit(&format!("{}\n", invoice.bolt11), 0).await,
        Err(LightningError::PaymentNotDispatched(reason)) if reason.contains("invalid bolt11")));
    // Existing failed hash is still single-use. Callers request a fresh invoice.
    assert!(matches!(provider.pay_invoice_with_fee_limit(&invoice.bolt11, 5000).await,
        Err(LightningError::PaymentNotDispatched(reason)) if reason.contains("fresh invoice hash")));
    node.stop().unwrap();
    fees.assert_async().await;
}

#[tokio::test]
async fn onchain_preflight_refusals_are_typed_before_the_wallet_call() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_entropy_seed_bytes([43; 64]);
    builder.set_listening_addresses(vec![]).unwrap();
    let node = Arc::new(builder.build().unwrap());
    let address = node.onchain_payment().new_address().unwrap().to_string();
    let provider = LdkProvider::from_node(node);
    assert!(matches!(provider.send_onchain("invalid address", 1000, None).await,
        Err(LightningError::PaymentNotDispatched(_))));
    for rate in [0.0, 0.5, f32::NAN, f32::INFINITY, 10001.0] {
        assert!(matches!(provider.send_onchain(&address, 1000, Some(rate)).await,
            Err(LightningError::PaymentNotDispatched(_))), "rate={rate}");
    }
}

#[tokio::test]
async fn onchain_send_on_a_stopped_node_is_not_dispatched() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_entropy_seed_bytes([44; 64]);
    builder.set_listening_addresses(vec![]).unwrap();
    let node = Arc::new(builder.build().unwrap());
    let address = node.onchain_payment().new_address().unwrap().to_string();
    let provider = LdkProvider::from_node(node);
    let result = provider.send_onchain(&address, 1000, None).await;
    assert!(matches!(result, Err(LightningError::PaymentNotDispatched(_))), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn onchain_send_without_spendable_coins_is_not_dispatched() {
    let mut server = mockito::Server::new_async().await;
    let _fees = server.mock("GET", "/fee-estimates").with_status(200).with_body("{}").create_async().await;
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_entropy_seed_bytes([45; 64]);
    builder.set_listening_addresses(vec![]).unwrap();
    builder.set_chain_source_esplora(server.url(), Some(ldk_node::config::EsploraSyncConfig {
        background_sync_config: None,
    }));
    let node = Arc::new(builder.build().unwrap());
    node.start().unwrap();
    let address = node.onchain_payment().new_address().unwrap().to_string();
    let provider = LdkProvider::from_node(node.clone());
    // Coin selection finds nothing spendable: the same refusal a fully
    // reserved wallet gives, raised before any transaction is signed.
    for rate in [None, Some(2.0)] {
        let result = provider.send_onchain(&address, 10_000, rate).await;
        assert!(matches!(&result, Err(LightningError::PaymentNotDispatched(reason))
            if reason.contains("nsufficient")), "{result:?}");
    }
    assert!(node.list_payments().is_empty());
    node.stop().unwrap();
}

/// The chain server says 5,000 sat/vB. The running node signs nothing at that
/// rate, and tells the owner the rate, the fee and what to do.
#[tokio::test(flavor = "multi_thread")]
async fn an_absurd_estimate_from_the_server_is_refused_in_words_the_owner_can_use() {
    let mut server = mockito::Server::new_async().await;
    let _fees = server
        .mock("GET", "/fee-estimates")
        .with_status(200)
        .with_body(r#"{"1":5000.0,"6":5000.0,"12":5000.0,"144":5000.0,"1008":5000.0}"#)
        .create_async()
        .await;
    for (ceiling, refused) in [(300, true), (6_000, false)] {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = ldk_node::Builder::from_config(ldk_node::config::Config {
            network: bitcoin::Network::Regtest,
            max_fee_rate_sat_per_vb: ceiling,
            ..Default::default()
        });
        builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
        builder.set_entropy_seed_bytes([46; 64]);
        builder.set_listening_addresses(vec![]).unwrap();
        builder.set_chain_source_esplora(
            server.url(),
            Some(ldk_node::config::EsploraSyncConfig {
                background_sync_config: None,
            }),
        );
        let node = Arc::new(builder.build().unwrap());
        node.start().unwrap();
        let address = node.onchain_payment().new_address().unwrap().to_string();
        let peer = node.node_id().to_string();
        let provider = LdkProvider::from_node(node.clone());
        let send = provider
            .send_onchain(&address, 50_000, None)
            .await
            .map(|_| ())
            .unwrap_err();
        let open = provider
            .open_channel_with_status(&peer, "127.0.0.1:9", 100_000, false, None)
            .await
            .map(|_| ())
            .unwrap_err();
        let quote = provider
            .funding_fee_quote(Default::default())
            .await
            .map(|_| ());
        assert_eq!(quote.is_err(), refused, "{quote:?}");
        if !refused {
            // A preview for an amount names the limit an open would hold. This wallet is
            // empty, so there is no fee to name.
            let options = konsensus_core::traits::lightning::FundingOptions {
                preview_amount_sats: Some(100_000),
                ..Default::default()
            };
            let quote = provider.funding_fee_quote(options).await.unwrap();
            assert_eq!(quote.max_funding_fee_sats, Some(10_000));
            assert_eq!(quote.fee_sats, None);
        }
        let refusals = [Some(send), Some(open), quote.err()];
        for (what, error) in ["send", "open", "quote"].iter().zip(refusals) {
            let Some(error) = error else { continue };
            assert!(
                matches!(error, LightningError::PaymentNotDispatched(_)),
                "{what}: {error:?}"
            );
            let words = error.to_string();
            for part in [
                "5000 sat/vB",
                "705000 sats",
                "ceiling of 300 sat/vB",
                "max_onchain_fee_rate_sat_per_vb",
            ] {
                assert_eq!(
                    words.contains(part),
                    refused,
                    "{what} with a ceiling of {ceiling}: {words}"
                );
            }
        }
        assert!(node.list_payments().is_empty());
        node.stop().unwrap();
    }
}
