use super::*;

fn record(id: &str, scopes: Vec<Scope>) -> PairedClient {
    PairedClient {
        client_id: id.into(),
        name: "Phone".into(),
        client_pubkey: format!("pub-{id}"),
        remote_transport_pubkey: None,
        scopes,
        epoch: 3,
        identity_fingerprint: "identity".into(),
        created_at: 1,
        last_seen: None,
        kind: ClientKind::Legacy,
    }
}

fn device_key(client: &PairedClient) -> DeviceKey {
    DeviceKey {
        key_id: format!("key-{}", client.client_id),
        client_id: client.client_id.clone(),
        public_key: "04".into(),
        name: "Phone".into(),
        registered_at: 1,
        epoch: client.epoch,
        client_pubkey: client.client_pubkey.clone(),
        owner_approval: "00".repeat(64),
        enrolled_by: "console".into(),
    }
}

#[test]
fn a_v9_record_loads_as_legacy() {
    let mut value = serde_json::to_value(record("a", vec![Scope::Read])).unwrap();
    value.as_object_mut().unwrap().remove("kind");
    let loaded: PairedClient = serde_json::from_value(value).unwrap();
    assert_eq!(loaded.kind, ClientKind::Legacy);
    for (kind, wire) in [
        (ClientKind::OwnerDevice, "owner_device"),
        (ClientKind::App, "app"),
        (ClientKind::Agent, "agent"),
        (ClientKind::Legacy, "legacy"),
    ] {
        assert_eq!(serde_json::to_value(kind).unwrap(), serde_json::json!(wire));
        assert_eq!(kind.as_str(), wire);
    }
}

#[test]
fn the_upgrade_splits_read_in_place_and_keeps_everything_else() {
    let mut file = PairingFile {
        clients: vec![
            record("a", vec![Scope::Read, Scope::Receive]),
            record("b", vec![Scope::Read, Scope::Receive, Scope::Spend]),
            record("c", vec![Scope::Receive]),
            record("d", vec![]),
        ],
        ..PairingFile::default()
    };
    assert_eq!(upgrade_to_v10(&mut file), 4);
    let scopes: Vec<_> = file.clients.iter().map(|c| c.scopes.clone()).collect();
    assert_eq!(
        scopes,
        vec![
            vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead, Scope::Receive],
            vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead, Scope::Receive, Scope::Spend],
            vec![Scope::Receive],
            vec![],
        ]
    );
    assert!(file.clients.iter().all(|c| c.kind == ClientKind::Legacy));
    // A second pass changes nothing.
    let once = file.clone();
    upgrade_to_v10(&mut file);
    assert_eq!(file, once);
}

#[test]
fn owner_device_needs_a_device_key_bound_to_this_exact_pairing() {
    let bound = record("bound", vec![Scope::Read]);
    let other = record("other", vec![Scope::Read]);
    let stale = record("stale", vec![Scope::Read]);
    let unsigned = record("unsigned", vec![Scope::Read]);
    let mut stale_key = device_key(&stale);
    stale_key.epoch -= 1;
    let mut unsigned_key = device_key(&unsigned);
    unsigned_key.owner_approval.clear();
    // A key approved for another client id proves nothing about `other`,
    // even when it carries `other`'s public key and epoch.
    let mut foreign_key = device_key(&other);
    foreign_key.client_id = bound.client_id.clone();
    let mut file = PairingFile {
        clients: vec![bound.clone(), other, stale, unsigned],
        device_keys: vec![device_key(&bound), foreign_key, stale_key, unsigned_key],
        ..PairingFile::default()
    };
    upgrade_to_v10(&mut file);
    let kinds: Vec<_> = file.clients.iter().map(|c| (c.client_id.as_str(), c.kind)).collect();
    assert_eq!(
        kinds,
        vec![
            ("bound", ClientKind::OwnerDevice),
            ("other", ClientKind::Legacy),
            ("stale", ClientKind::Legacy),
            ("unsigned", ClientKind::Legacy),
        ]
    );

    // The device-key approval paths apply the same rule.
    let mut file = PairingFile {
        clients: vec![record("x", vec![Scope::Read]), record("y", vec![Scope::Read])],
        ..PairingFile::default()
    };
    let key = device_key(&file.clients[0]);
    file.mark_owner_device(&key);
    assert_eq!(file.clients[0].kind, ClientKind::OwnerDevice);
    assert_eq!(file.clients[1].kind, ClientKind::Legacy);
}

#[test]
fn new_pairings_are_apps_unless_they_are_the_first_run_pairing() {
    assert_eq!(ClientKind::for_new_pairing(&default_pairing_scopes()), ClientKind::App);
    assert_eq!(
        ClientKind::for_new_pairing(&bootstrap_pairing_scopes()),
        ClientKind::OwnerDevice
    );
}
