use konsensus_core::{
    gate::{GateRejection, PaymentGate},
    relay_client::{ClientState, RelayPointer},
    MessageId, NodeIdentity, PaymentProof, Recipient, Signature, UkmEnvelope, UkmEnvelopeBuilder,
};
use konsensus_storage::{SqliteStorage, Storage, StorageNonceAdapter};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn old_envelope(
    sender: &NodeIdentity,
    recipient: &NodeIdentity,
    age_secs: u64,
    nonce: u8,
) -> UkmEnvelope {
    let preimage = [nonce; 32];
    let mut envelope = UkmEnvelopeBuilder::new(
        0,
        *sender.node_id(),
        Recipient::Node(*recipient.node_id()),
        vec![nonce; 40],
        PaymentProof::new(Sha256::digest(preimage).into(), preimage, 10_000),
    )
    .timestamp(konsensus_api::calls::now_ms().saturating_sub(age_secs * 1000))
    .build();
    envelope.signature = Signature::from_ed25519(&sender.sign(&envelope.signable_bytes()));
    envelope
}

#[tokio::test]
async fn relay_window_delivers_long_queue_but_not_unsolicited_or_old_direct_messages() {
    let sender = NodeIdentity::from_seed(&[21; 64]).unwrap();
    let recipient = NodeIdentity::from_seed(&[22; 64]).unwrap();
    let relay = NodeIdentity::from_seed(&[23; 64]).unwrap();
    let db = Arc::new(SqliteStorage::in_memory().await.unwrap());
    let nonces = StorageNonceAdapter::new(db);
    let prices = konsensus_pricing::StaticPricingEngine::new(Default::default());
    let gate = PaymentGate::new();
    let mut client = ClientState::default();
    client.open_binding(
        RelayPointer::sign(&recipient, *relay.node_id(), [1; 16]),
        3600,
    );
    client.enabled = true;
    let drain = MessageId::from_bytes([31; 32]);
    let generation = std::time::Instant::now();
    client.begin_drain(drain, generation, 0);
    client.drain_manifest(relay.node_id(), &drain, 3, 0);
    for (n, now_ms) in [(1, 50_000), (2, 100_000), (3, 150_000)] {
        let envelope = old_envelope(&sender, &recipient, 600, n);
        let age = client
            .receive_age(relay.node_id(), generation, envelope.id, now_ms)
            .expect("queue activity extends the pull past sixty seconds");
        gate.with_message_age(age)
            .verify(
                &envelope,
                &nonces,
                &prices,
                None,
                None,
                0.0,
                Some(recipient.node_id()),
            )
            .await
            .unwrap();
    }
    let unsolicited = old_envelope(&sender, &recipient, 600, 4);
    assert_eq!(
        client.receive_age(relay.node_id(), generation, unsolicited.id, 150_001),
        None
    );
    assert!(matches!(
        gate.verify(
            &unsolicited,
            &nonces,
            &prices,
            None,
            None,
            0.0,
            Some(recipient.node_id())
        )
        .await,
        Err(GateRejection::MessageTooOld { .. })
    ));
    let direct = old_envelope(&sender, &recipient, 301, 5);
    assert!(matches!(
        gate.verify(
            &direct,
            &nonces,
            &prices,
            None,
            None,
            0.0,
            Some(recipient.node_id())
        )
        .await,
        Err(GateRejection::MessageTooOld { .. })
    ));
}

#[tokio::test]
async fn relay_payment_receipt_refuses_replay_at_ttl_minus_one_minute_after_nonce_cleanup() {
    let sender = NodeIdentity::from_seed(&[24; 64]).unwrap();
    let recipient = NodeIdentity::from_seed(&[25; 64]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let nonces = StorageNonceAdapter::new(db.clone());
    let prices = konsensus_pricing::StaticPricingEngine::new(Default::default());
    let gate = PaymentGate::new().with_message_age(86_400_000);
    let envelope = old_envelope(&sender, &recipient, 86_400 - 60, 6);
    gate.verify(
        &envelope,
        &nonces,
        &prices,
        None,
        None,
        0.0,
        Some(recipient.node_id()),
    )
    .await
    .unwrap();
    // Receipts have no expiry. Even reclaiming every nonce cannot reclaim a payment.
    sqlx::query("UPDATE payment_receipts SET received_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-86340 seconds')")
        .execute(db.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM nonces")
        .execute(db.pool())
        .await
        .unwrap();
    db.cleanup_expired_nonces(3600).await.unwrap();
    db.pool().close().await;
    drop(nonces);
    drop(db);
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let nonces = StorageNonceAdapter::new(db);
    assert!(matches!(
        gate.verify(
            &envelope,
            &nonces,
            &prices,
            None,
            None,
            0.0,
            Some(recipient.node_id())
        )
        .await,
        Err(GateRejection::PaymentProofReused { .. })
    ));
}
