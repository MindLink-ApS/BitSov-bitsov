use super::*;

fn key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn node_of(key: &SigningKey) -> NodeId {
    NodeId::from_bytes(key.verifying_key().to_bytes())
}

fn fields(id: &str) -> EntryFields {
    EntryFields {
        id: id.into(),
        name: "Voice notes".into(),
        summary: "Leave a voice note on my node.".into(),
        source_url: "https://example.org/voice-notes".into(),
        licence: "MIT".into(),
        service: "messages".into(),
        price: Price { unit: PriceUnit::Message, msat: 2_000 },
    }
}

fn signed(key: &SigningKey, id: &str) -> CatalogueEntry {
    CatalogueEntry::issue_with_key(key, "signet", fields(id)).expect("issue")
}

/// Sign an entry without the shape checks, to build entries a correct
/// seller could never issue (for example a closed licence).
fn force_signed(key: &SigningKey, mut entry: CatalogueEntry) -> CatalogueEntry {
    entry.seller = hex::encode(key.verifying_key().to_bytes());
    entry.sig = hex::encode(key.sign(&entry.digest().unwrap()).to_bytes());
    entry
}

fn store(network: &str) -> CatalogueStore {
    let store = CatalogueStore::default();
    store.configure(CatalogueSettings { network: Some(network.into()), ..Default::default() });
    store
}

// ── signature ─────────────────────────────────────────────────────────────

#[test]
fn issued_entry_verifies_and_names_its_seller() {
    let seller = key(1);
    let entry = signed(&seller, "voice");
    assert_eq!(entry.verify("signet").unwrap(), node_of(&seller));
}

#[test]
fn entry_round_trips_through_json() {
    let entry = signed(&key(1), "voice");
    let parsed = CatalogueEntry::parse(&entry.to_json().unwrap()).unwrap();
    assert_eq!(parsed, entry);
    assert!(parsed.verify("signet").is_ok());
}

#[test]
fn unsigned_entry_is_refused() {
    let mut entry = signed(&key(1), "voice");
    entry.sig = String::new();
    assert_eq!(entry.verify("signet"), Err(CatalogueError::Unsigned));
}

#[test]
fn changed_field_breaks_the_signature() {
    for change in [
        (|e: &mut CatalogueEntry| e.price.msat = 1) as fn(&mut CatalogueEntry),
        |e| e.name = "Something else".into(),
        |e| e.source_url = "https://example.org/other".into(),
        |e| e.licence = "Apache-2.0".into(),
        |e| e.service = "calls".into(),
        |e| e.price.unit = PriceUnit::Minute,
        |e| e.network = "regtest".into(),
    ] {
        let mut entry = signed(&key(1), "voice");
        change(&mut entry);
        assert_eq!(entry.verify_signature(), Err(CatalogueError::InvalidSignature));
    }
}

#[test]
fn tampered_signature_is_refused() {
    let mut entry = signed(&key(1), "voice");
    let mut sig = hex::decode(&entry.sig).unwrap();
    sig[3] ^= 1;
    entry.sig = hex::encode(sig);
    assert_eq!(entry.verify("signet"), Err(CatalogueError::InvalidSignature));
}

#[test]
fn entry_claiming_another_seller_is_refused() {
    let mut entry = signed(&key(1), "voice");
    entry.seller = hex::encode(key(2).verifying_key().to_bytes());
    assert_eq!(entry.verify("signet"), Err(CatalogueError::InvalidSignature));
}

#[test]
fn malformed_signature_and_key_are_refused() {
    let mut entry = signed(&key(1), "voice");
    entry.sig = "zz".repeat(64);
    assert_eq!(entry.verify("signet"), Err(CatalogueError::InvalidSignature));
    let mut entry = signed(&key(1), "voice");
    entry.seller = "ab".into();
    assert_eq!(entry.verify("signet"), Err(CatalogueError::InvalidKey));
}

#[test]
fn front_door_style_signature_does_not_verify_as_an_entry() {
    // Same construction, other domain: never interchangeable.
    let seller = key(1);
    let mut entry = signed(&seller, "voice");
    let mut buf = b"bitsov-front-door/v1\0".to_vec();
    buf.extend_from_slice(&entry.canonical_json().unwrap());
    entry.sig = hex::encode(seller.sign(blake3::hash(&buf).as_bytes()).to_bytes());
    assert_eq!(entry.verify("signet"), Err(CatalogueError::InvalidSignature));
}

#[test]
fn wrong_network_is_refused_after_the_signature() {
    let entry = signed(&key(1), "voice");
    assert!(matches!(entry.verify("regtest"), Err(CatalogueError::WrongNetwork { .. })));
}

#[test]
fn mainnet_entries_cannot_be_issued_or_verified() {
    assert!(matches!(
        CatalogueEntry::issue_with_key(&key(1), "bitcoin", fields("voice")),
        Err(CatalogueError::UnsupportedNetwork(_))
    ));
    let mut entry = signed(&key(1), "voice");
    entry.network = "bitcoin".into();
    let entry = force_signed(&key(1), entry);
    assert!(matches!(entry.verify("bitcoin"), Err(CatalogueError::UnsupportedNetwork(_))));
}

// ── licence ───────────────────────────────────────────────────────────────

#[test]
fn open_source_licences_are_accepted() {
    for licence in ["MIT", "Apache-2.0", "GPL-3.0-or-later", "AGPL-3.0-only", "MPL-2.0", "MIT OR Apache-2.0"] {
        assert!(licence_is_open_source(licence), "{licence}");
    }
}

#[test]
fn closed_and_source_available_licences_are_refused() {
    for licence in [
        "",
        "Proprietary",
        "BUSL-1.1",
        "SSPL-1.0",
        "Elastic-2.0",
        "MIT WITH Commons-Clause",
        "MIT AND BUSL-1.1",
        "MIT OR BUSL-1.1",
        "(MIT OR Apache-2.0)",
        "GPL-2.0+",
        "mit",
        "MIT ",
        "MIT  OR Apache-2.0",
        "CC-BY-NC-4.0",
        "LicenseRef-custom",
    ] {
        assert!(!licence_is_open_source(licence), "{licence:?}");
    }
}

#[test]
fn closed_licence_cannot_be_issued() {
    let mut f = fields("voice");
    f.licence = "BUSL-1.1".into();
    assert_eq!(
        CatalogueEntry::issue_with_key(&key(1), "signet", f),
        Err(CatalogueError::NotOpenSource("BUSL-1.1".into()))
    );
}

#[test]
fn signed_entry_with_a_closed_licence_is_still_refused() {
    // A seller running other code can sign anything; the receiver checks.
    let mut entry = signed(&key(1), "voice");
    entry.licence = "SSPL-1.0".into();
    let entry = force_signed(&key(1), entry);
    assert_eq!(entry.verify("signet"), Err(CatalogueError::NotOpenSource("SSPL-1.0".into())));
}

// ── shape and size ────────────────────────────────────────────────────────

#[test]
fn oversize_text_is_refused_before_parsing() {
    let text = format!("{{\"v\":1,\"pad\":\"{}\"}}", "a".repeat(MAX_ENTRY_BYTES));
    assert!(matches!(CatalogueEntry::parse(&text), Err(CatalogueError::TooLarge(_))));
}

#[test]
fn unknown_fields_are_refused() {
    let entry = signed(&key(1), "voice");
    let mut value: serde_json::Value = serde_json::from_str(&entry.to_json().unwrap()).unwrap();
    value["extra"] = serde_json::json!(1);
    assert_eq!(CatalogueEntry::parse(&value.to_string()), Err(CatalogueError::Malformed));
}

type FieldChange = fn(&mut EntryFields);

#[test]
fn field_limits_are_enforced() {
    let cases: [(FieldChange, CatalogueError); 8] = [
        (|f| f.name = "n".repeat(MAX_NAME + 1), CatalogueError::FieldTooLong("name")),
        (|f| f.summary = "s".repeat(MAX_SUMMARY + 1), CatalogueError::FieldTooLong("summary")),
        (|f| f.name = "  ".into(), CatalogueError::InvalidField("name")),
        (|f| f.id = "Has Space".into(), CatalogueError::InvalidField("id")),
        (|f| f.service = String::new(), CatalogueError::InvalidField("service")),
        (|f| f.source_url = "http://example.org/x".into(), CatalogueError::InvalidField("source_url")),
        (|f| f.source_url = "https://user@example.org/x".into(), CatalogueError::InvalidField("source_url")),
        (|f| f.source_url = format!("https://example.org/{}", "a".repeat(MAX_SOURCE_URL)), CatalogueError::FieldTooLong("source_url")),
    ];
    for (change, want) in cases {
        let mut f = fields("voice");
        change(&mut f);
        assert_eq!(CatalogueEntry::issue_with_key(&key(1), "signet", f), Err(want));
    }
}

#[test]
fn price_rules() {
    let mut f = fields("voice");
    f.price = Price { unit: PriceUnit::Free, msat: 0 };
    assert!(CatalogueEntry::issue_with_key(&key(1), "signet", f.clone()).is_ok());
    f.price = Price { unit: PriceUnit::Free, msat: 5 };
    assert!(matches!(CatalogueEntry::issue_with_key(&key(1), "signet", f.clone()), Err(CatalogueError::InvalidPrice(_))));
    f.price = Price { unit: PriceUnit::Minute, msat: 0 };
    assert!(matches!(CatalogueEntry::issue_with_key(&key(1), "signet", f.clone()), Err(CatalogueError::InvalidPrice(_))));
    f.price = Price { unit: PriceUnit::Call, msat: MAX_PRICE_MSAT + 1 };
    assert!(matches!(CatalogueEntry::issue_with_key(&key(1), "signet", f), Err(CatalogueError::InvalidPrice(_))));
}

// ── store ─────────────────────────────────────────────────────────────────

fn wire(entries: &[CatalogueEntry]) -> Vec<String> {
    entries.iter().map(|e| e.to_json().unwrap()).collect()
}

#[test]
fn contact_entries_are_listed_as_outside() {
    let store = store("signet");
    let seller = key(1);
    let update = store.accept_from_contact(&node_of(&seller), &wire(&[signed(&seller, "a"), signed(&seller, "b")]));
    assert_eq!((update.accepted, update.refused), (2, 0));
    let listed = store.list();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|l| l.outside && !l.own));
}

#[test]
fn first_party_nodes_are_not_outside() {
    let seller = key(1);
    let store = CatalogueStore::default();
    store.configure(CatalogueSettings {
        network: Some("signet".into()),
        first_party: [node_of(&seller)].into_iter().collect(),
        ..Default::default()
    });
    store.accept_from_contact(&node_of(&seller), &wire(&[signed(&seller, "a")]));
    assert!(!store.list()[0].outside);
}

#[test]
fn a_contact_cannot_pass_on_another_sellers_entry() {
    let store = store("signet");
    let other = signed(&key(2), "theirs");
    let update = store.accept_from_contact(&node_of(&key(1)), &wire(&[other]));
    assert_eq!(update.accepted, 0);
    assert_eq!(update.first_refusal, Some(CatalogueError::NotFromSeller));
    assert!(store.list().is_empty());
}

#[test]
fn unsigned_and_closed_entries_are_dropped_and_signed_ones_kept() {
    let store = store("signet");
    let seller = key(1);
    let mut unsigned = signed(&seller, "unsigned");
    unsigned.sig.clear();
    let mut closed = signed(&seller, "closed");
    closed.licence = "BUSL-1.1".into();
    let closed = force_signed(&seller, closed);
    let good = signed(&seller, "good");
    let update = store.accept_from_contact(&node_of(&seller), &wire(&[unsigned, closed, good]));
    assert_eq!((update.accepted, update.refused), (1, 2));
    assert_eq!(update.first_refusal, Some(CatalogueError::Unsigned));
    assert_eq!(store.list()[0].entry.id, "good");
}

#[test]
fn garbage_and_oversize_lines_are_refused() {
    let store = store("signet");
    let update = store.accept_from_contact(
        &node_of(&key(1)),
        &["not json".to_string(), "x".repeat(MAX_ENTRY_BYTES + 1)],
    );
    assert_eq!((update.accepted, update.refused), (0, 2));
}

#[test]
fn a_list_replaces_the_previous_one_and_empty_withdraws() {
    let store = store("signet");
    let seller = key(1);
    let id = node_of(&seller);
    let t0 = Instant::now();
    store.accept_from_contact_at(&id, &wire(&[signed(&seller, "a"), signed(&seller, "b")]), t0);
    store.accept_from_contact_at(&id, &wire(&[signed(&seller, "c")]), t0 + MIN_UPDATE_INTERVAL);
    let ids: Vec<String> = store.list().into_iter().map(|l| l.entry.id).collect();
    assert_eq!(ids, ["c"]);
    store.accept_from_contact_at(&id, &[], t0 + MIN_UPDATE_INTERVAL * 2);
    assert!(store.list().is_empty());
    assert_eq!(store.seller_count(), 0);
}

#[test]
fn updates_faster_than_the_interval_are_ignored() {
    let store = store("signet");
    let seller = key(1);
    let id = node_of(&seller);
    let t0 = Instant::now();
    store.accept_from_contact_at(&id, &wire(&[signed(&seller, "a")]), t0);
    let update = store.accept_from_contact_at(&id, &wire(&[signed(&seller, "b")]), t0 + Duration::from_secs(1));
    assert!(update.too_soon);
    assert_eq!(store.list()[0].entry.id, "a");
}

#[test]
fn entries_per_seller_are_capped_and_ids_deduplicated() {
    let store = store("signet");
    let seller = key(1);
    let mut entries: Vec<CatalogueEntry> = (0..MAX_ENTRIES_PER_SELLER + 4).map(|i| signed(&seller, &format!("e{i}"))).collect();
    entries.insert(0, signed(&seller, "e1"));
    let update = store.accept_from_contact(&node_of(&seller), &wire(&entries));
    assert!(update.accepted < MAX_ENTRIES_PER_SELLER);
    assert!(update.refused >= 4);
    assert!(store.list().len() <= MAX_ENTRIES_PER_SELLER);
}

#[test]
fn sellers_are_bounded_and_the_oldest_is_evicted() {
    let store = store("signet");
    let keys: Vec<SigningKey> = (0..=MAX_SELLERS)
        .map(|i| {
            let mut b = [9u8; 32];
            b[..4].copy_from_slice(&(i as u32).to_be_bytes());
            SigningKey::from_bytes(&b)
        })
        .collect();
    let first = signed(&keys[0], "a");
    store.accept_from_contact(&node_of(&keys[0]), &wire(&[first]));
    for k in &keys[1..] {
        store.accept_from_contact(&node_of(k), &wire(&[signed(k, "a")]));
    }
    assert_eq!(store.seller_count(), MAX_SELLERS);
    assert!(store.list().iter().all(|l| l.entry.seller != hex::encode(keys[0].verifying_key().to_bytes())));
}

#[test]
fn nothing_is_accepted_without_a_catalogue_network() {
    for network in [None, Some("bitcoin".to_string())] {
        let store = CatalogueStore::default();
        store.configure(CatalogueSettings { network, ..Default::default() });
        let seller = key(1);
        let update = store.accept_from_contact(&node_of(&seller), &wire(&[signed(&seller, "a")]));
        assert_eq!(update.accepted, 0);
        assert!(store.list().is_empty());
    }
}

#[test]
fn our_own_id_is_never_held_as_a_contact() {
    let seller = key(1);
    let store = CatalogueStore::default();
    store.configure(CatalogueSettings {
        network: Some("signet".into()),
        own_id: Some(node_of(&seller)),
        ..Default::default()
    });
    store.accept_from_contact(&node_of(&seller), &wire(&[signed(&seller, "a")]));
    assert_eq!(store.seller_count(), 0);
}

#[test]
fn publishing_is_off_by_default_and_on_only_when_asked() {
    let seller = key(1);
    let own = vec![signed(&seller, "a")];
    let store = CatalogueStore::default();
    store.configure(CatalogueSettings { network: Some("signet".into()), own: own.clone(), ..Default::default() });
    assert!(store.publishable().is_empty());
    let listed = store.list();
    assert!(listed[0].own && !listed[0].outside);
    store.configure(CatalogueSettings { network: Some("signet".into()), own, publish: true, ..Default::default() });
    assert_eq!(store.publishable().len(), 1);
}
