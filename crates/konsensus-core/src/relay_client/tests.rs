use super::*;

fn fixture() -> (NodeIdentity, RelayPointer, BindingStatus) {
    let owner = NodeIdentity::from_seed(&[7; 64]).unwrap();
    let pointer = RelayPointer::sign(&owner, NodeId::from_bytes([9; 32]), [3; 16]);
    let status = BindingStatus::sign(&owner, &pointer, 3600, 100_000, 500, 10_000);
    (owner, pointer, status)
}

#[test]
fn relay_status_checks_every_signed_constraint() {
    let (owner, pointer, status) = fixture();
    assert_eq!(status.validate(&pointer, 99_500, 10_000), Ok(()));
    assert!(status.validate(&pointer, 99_501, 10_000).is_err());
    assert!(status.validate(&pointer, 1, 11_801).is_err());
    assert!(status.validate(&pointer, 1, 9_699).is_err());
    let mut bad = status.clone();
    bad.signature[0] ^= 1;
    assert!(bad.validate(&pointer, 1, 10_000).is_err());
    let wrong = RelayPointer::sign(&owner, NodeId::from_bytes([8; 32]), [3; 16]);
    assert!(status.validate(&wrong, 1, 10_000).is_err());
    let wrong = RelayPointer::sign(&owner, pointer.relay, [4; 16]);
    assert!(status.validate(&wrong, 1, 10_000).is_err());
    let short = BindingStatus::sign(&owner, &pointer, 1799, 100_000, 0, 10_000);
    assert!(short.validate(&pointer, 1, 10_000).is_err());
    let long = BindingStatus::sign(&owner, &pointer, 86_401, 100_000, 0, 10_000);
    assert!(long.validate(&pointer, 1, 10_000).is_err());
    let over = BindingStatus::sign(&owner, &pointer, 3600, 100, 101, 10_000);
    assert!(over.validate(&pointer, 0, 10_000).is_err());
}

#[test]
fn relay_drain_extends_with_activity_and_closes_at_count() {
    let (_, pointer, _) = fixture();
    let mut client = ClientState {
        enabled: true,
        ..Default::default()
    };
    client.open_binding(pointer.clone(), 7200);
    let id = MessageId::from_bytes([1; 32]);
    let generation = std::time::Instant::now();
    client.begin_drain(id, generation, 0);
    client.drain_manifest(&pointer.relay, &id, 3, 0);
    for (n, now) in [(1, 50_000), (2, 100_000), (3, 150_000)] {
        assert_eq!(
            client.receive_age(
                &pointer.relay,
                generation,
                MessageId::from_bytes([n; 32]),
                now
            ),
            Some(7_200_000)
        );
    }
    assert_eq!(
        client.receive_age(
            &pointer.relay,
            generation,
            MessageId::from_bytes([4; 32]),
            150_001
        ),
        None
    );
    client.begin_drain(id, generation + std::time::Duration::from_secs(1), 200_000);
    assert_eq!(
        client.receive_age(&pointer.relay, generation, id, 200_001),
        None
    );
    client.drain_manifest(&pointer.relay, &id, 0, 200_002);
    assert_eq!(
        client.receive_age(
            &pointer.relay,
            generation + std::time::Duration::from_secs(1),
            id,
            200_003
        ),
        None
    );
}

#[test]
fn relay_nonce_retention_survives_binding_close() {
    let (_, pointer, _) = fixture();
    let mut client = ClientState::default();
    assert_eq!(client.nonce_retention(0), 3600);
    client.open_binding(pointer, 86_400);
    assert_eq!(client.nonce_retention(0), 86_700);
    client.close_binding(1_000);
    assert_eq!(client.nonce_retention(87_399), 86_700);
    assert_eq!(client.nonce_retention(87_400), 3600);
}

#[test]
fn relay_status_golden_vector() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[42; 32]);
    let status = BindingStatus {
        recipient: NodeId::from_bytes(key.verifying_key().to_bytes()),
        relay: NodeId::from_bytes([9; 32]),
        binding_id: [3; 16],
        ttl_max_secs: 3600,
        quota_bytes: 100_000,
        held_bytes: 500,
        issued_at: 10_000,
        signature: Vec::new(),
    };
    assert_eq!(hex::encode(status.signing_bytes()), "626974736f762d72656c61792d62696e64696e672d7374617475732f7631197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d6109090909090909090909090909090909090909090909090909090909090909090303030303030303030303030303030300000e1000000000000186a000000000000001f40000000000002710");
    assert_eq!(hex::encode(key.sign(&status.signing_bytes()).to_bytes()), "3ec730c0edd6f783549ced915f826c725ffe7d4d253026ebfa0255deec9c39fbcb4158dbcf92f4fc33189baafd2785cbb497e4d944f3c555a59c06f71c0f5407");
}
