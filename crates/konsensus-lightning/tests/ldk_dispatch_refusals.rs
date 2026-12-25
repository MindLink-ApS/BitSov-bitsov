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

/// Someone else's address of every kind on `network`.
fn addresses(network: bitcoin::Network) -> Vec<(&'static str, String)> {
    use bitcoin::{key::Secp256k1, secp256k1::SecretKey, Address, CompressedPublicKey, PublicKey};
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[7; 32]).unwrap().public_key(&secp);
    let compressed = CompressedPublicKey(key);
    vec![
        ("segwit", Address::p2wpkh(&compressed, network).to_string()),
        ("taproot", Address::p2tr(&secp, key.x_only_public_key().0, None, network).to_string()),
        ("base58 p2pkh", Address::p2pkh(PublicKey::new(key), network).to_string()),
        ("base58 p2sh", Address::p2shwpkh(&compressed, network).to_string()),
    ]
}

/// Not started, so an address that passes every check is refused last, as
/// "not running": nothing here can reach a wallet send.
async fn refusal_on(network: bitcoin::Network, address: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(network);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_entropy_seed_bytes([46; 64]);
    let provider = LdkProvider::from_node(Arc::new(builder.build().unwrap()));
    match provider.send_onchain(address, 1000, None).await {
        Err(LightningError::PaymentNotDispatched(reason)) => reason,
        other => panic!("{address} on {network}: {other:?}"),
    }
}

#[tokio::test]
async fn an_address_of_another_network_is_refused_with_its_reason() {
    use bitcoin::Network::{Bitcoin, Regtest, Signet, Testnet};
    for (from, on) in [(Bitcoin, Signet), (Bitcoin, Regtest), (Signet, Bitcoin), (Regtest, Bitcoin)] {
        for (kind, address) in addresses(from) {
            let reason = refusal_on(on, &address).await;
            assert!(reason.contains("another Bitcoin network") && reason.contains(&format!("on {on}")), "{kind} {from} on {on}: {reason}");
        }
    }
    // Every kind on its own network passes the address checks.
    for network in [Bitcoin, Signet, Regtest] {
        for (kind, address) in addresses(network) {
            let reason = refusal_on(network, &address).await;
            assert!(reason.contains("not running"), "{kind} on {network}: {reason}");
        }
    }
    // Between test networks only `bcrt1` differs from `tb1`. Testnet and signet
    // share it, and base58 is the same on all of them: those cannot be told apart.
    for (kind, address) in addresses(Regtest) {
        let reason = refusal_on(Signet, &address).await;
        let told_apart = !kind.starts_with("base58");
        assert_eq!(reason.contains("another Bitcoin network"), told_apart, "{kind} regtest on signet: {reason}");
    }
    for (kind, address) in addresses(Testnet) {
        let reason = refusal_on(Signet, &address).await;
        assert!(reason.contains("not running"), "{kind} testnet on signet: {reason}");
    }
}

#[tokio::test]
async fn a_misspelt_address_is_refused_and_an_upper_case_one_is_read() {
    let [segwit, taproot, base58, _] = addresses(bitcoin::Network::Signet).try_into().unwrap();
    let last_changed = |address: &str| {
        let last = if address.ends_with('q') { 'p' } else { 'q' };
        format!("{}{last}", &address[..address.len() - 1])
    };
    let mixed_case = format!("{}{}", &segwit.1[..10], segwit.1[10..].to_uppercase());
    for wrong in [mixed_case, last_changed(&segwit.1), last_changed(&taproot.1), last_changed(&base58.1)] {
        let reason = refusal_on(bitcoin::Network::Signet, &wrong).await;
        assert!(reason.contains("invalid address"), "{wrong}: {reason}");
    }
    let reason = refusal_on(bitcoin::Network::Signet, &segwit.1.to_uppercase()).await;
    assert!(reason.contains("not running"), "all upper case, as in a QR code: {reason}");
}
