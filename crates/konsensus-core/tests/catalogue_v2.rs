use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use konsensus_core::catalogue::{
    verify_entry_v2_bytes, CatalogueEntry, CatalogueEntryV2, CatalogueError, EntryFields,
    EntryFieldsV2, Price, PriceUnit, Reachability, DOMAIN_V1, DOMAIN_V2, MAX_ENTRY_BYTES,
    MAX_ENTRY_LIFETIME_SECS,
};

const ISSUED_AT: u64 = 1_800_000_000;
const NOW: u64 = ISSUED_AT + 100;
const EXPIRES_AT: u64 = ISSUED_AT + 86_400;

// Public test material only. Never use this seed for a real publisher.
fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn fields() -> EntryFields {
    EntryFields {
        id: "voice".into(),
        name: "Voice notes".into(),
        summary: "Leave a voice note on my node.".into(),
        source_url: "https://example.org/voice-notes".into(),
        licence: "MIT".into(),
        service: "messages".into(),
        price: Price {
            unit: PriceUnit::Message,
            msat: 2_000,
        },
    }
}

fn fields_v2() -> EntryFieldsV2 {
    EntryFieldsV2 {
        base: fields(),
        seq: 7,
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        reachability: Reachability::ContactsOnly,
        release_tag: "v1.2.3".into(),
        publisher_key_fingerprint: "0123456789abcdef".repeat(4),
    }
}

// Build the golden wire independently of the production serializer. Field
// order, spelling, integer encoding, domain and signature bytes are pinned.
fn body_v1() -> String {
    format!(
        concat!(
            "{{\"v\":1,\"network\":\"signet\",\"seller\":\"{}\",",
            "\"id\":\"voice\",\"name\":\"Voice notes\",",
            "\"summary\":\"Leave a voice note on my node.\",",
            "\"source_url\":\"https://example.org/voice-notes\",",
            "\"licence\":\"MIT\",\"service\":\"messages\",",
            "\"price\":{{\"unit\":\"message\",\"msat\":2000}}}}"
        ),
        hex::encode(key().verifying_key().to_bytes())
    )
}

fn body_v2() -> String {
    let body = body_v1().replacen("\"v\":1", "\"v\":2", 1);
    format!(
        "{},\"seq\":7,\"issued_at\":{ISSUED_AT},\"expires_at\":{EXPIRES_AT},\"reachability\":\"contacts_only\",\"release_tag\":\"v1.2.3\",\"publisher_key_fingerprint\":\"{}\"}}",
        body.strip_suffix('}').unwrap(),
        "0123456789abcdef".repeat(4)
    )
}

fn signature(body: &str, domain: &[u8]) -> String {
    let mut preimage = domain.to_vec();
    preimage.extend_from_slice(body.as_bytes());
    hex::encode(key().sign(blake3::hash(&preimage).as_bytes()).to_bytes())
}

fn wire_with_signature(body: &str, sig: &str) -> Vec<u8> {
    format!("{},\"sig\":\"{sig}\"}}", body.strip_suffix('}').unwrap()).into_bytes()
}

fn sign_body(body: &str, domain: &[u8]) -> Vec<u8> {
    wire_with_signature(body, &signature(body, domain))
}

fn signed(body: &str) -> Vec<u8> {
    sign_body(body, b"bitsov-catalogue-entry/v2\0")
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/catalogue-v2")
}

struct Vector {
    name: &'static str,
    bytes: Vec<u8>,
    error: Option<CatalogueError>,
}

fn vectors() -> Vec<Vector> {
    let body = body_v2();
    let mut bad_signature = signed(&body);
    let index = bad_signature.len() - 3;
    bad_signature[index] = if bad_signature[index] == b'0' {
        b'1'
    } else {
        b'0'
    };
    vec![
        Vector {
            name: "valid",
            bytes: signed(&body),
            error: None,
        },
        Vector {
            name: "bad-signature",
            bytes: bad_signature,
            error: Some(CatalogueError::InvalidSignature),
        },
        Vector {
            name: "busl-licence",
            bytes: signed(&body.replace("\"MIT\"", "\"BUSL-1.1\"")),
            error: Some(CatalogueError::NotOpenSource("BUSL-1.1".into())),
        },
        Vector {
            name: "mainnet",
            bytes: signed(&body.replace("\"signet\"", "\"bitcoin\"")),
            error: Some(CatalogueError::UnsupportedNetwork("bitcoin".into())),
        },
        Vector {
            name: "expired",
            bytes: signed(&body.replace(&EXPIRES_AT.to_string(), &NOW.to_string())),
            error: Some(CatalogueError::Expired),
        },
        Vector {
            name: "over-30-days",
            bytes: signed(&body.replace(
                &EXPIRES_AT.to_string(),
                &(ISSUED_AT + 2_592_001).to_string(),
            )),
            error: Some(CatalogueError::InvalidLifetime),
        },
        Vector {
            name: "free-price",
            bytes: signed(&body.replace("\"message\",\"msat\":2000", "\"free\",\"msat\":0")),
            error: Some(CatalogueError::FreePriceDisallowed),
        },
        Vector {
            name: "unknown-field",
            bytes: signed(&format!(
                "{},\"extra\":true}}",
                body.strip_suffix('}').unwrap()
            )),
            error: Some(CatalogueError::Malformed),
        },
        Vector {
            // A v1 entry upgraded with v2 fields/version, retaining its v1 signature.
            name: "version-1-as-v2",
            bytes: wire_with_signature(
                &body,
                &signature(&body_v1(), b"bitsov-catalogue-entry/v1\0"),
            ),
            error: Some(CatalogueError::InvalidSignature),
        },
    ]
}

#[test]
fn golden_vectors_have_exact_outcomes() {
    for vector in vectors() {
        let bytes = std::fs::read(fixture_dir().join(format!("{}.json", vector.name))).unwrap();
        let outcome = verify_entry_v2_bytes(&bytes, "signet", NOW);
        assert_eq!(
            outcome.as_ref().err(),
            vector.error.as_ref(),
            "{}",
            vector.name
        );
        if vector.error.is_none() {
            assert_eq!(
                outcome.unwrap(),
                CatalogueEntryV2::issue_with_key(&key(), "signet", fields_v2()).unwrap()
            );
        }
    }
}

#[test]
fn golden_vectors_regenerate_byte_for_byte() {
    // Explicit maintenance command:
    // UPDATE_CATALOGUE_V2_FIXTURES=1 cargo test --offline --locked -p konsensus-core \
    //   --test catalogue_v2 golden_vectors_regenerate_byte_for_byte
    let update = std::env::var_os("UPDATE_CATALOGUE_V2_FIXTURES").is_some();
    if update {
        std::fs::create_dir_all(fixture_dir()).unwrap();
    }
    for vector in vectors() {
        let path = fixture_dir().join(format!("{}.json", vector.name));
        if update {
            std::fs::write(&path, &vector.bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(path).unwrap(),
            vector.bytes,
            "{}",
            vector.name
        );
    }
}

#[test]
fn v1_wire_and_free_price_behavior_are_unchanged() {
    let entry = CatalogueEntry::issue_with_key(&key(), "signet", fields()).unwrap();
    assert_eq!(
        entry.to_json().unwrap().as_bytes(),
        sign_body(&body_v1(), DOMAIN_V1)
    );
    assert!(entry.verify("signet").is_ok());
    let mut free = fields();
    free.price = Price {
        unit: PriceUnit::Free,
        msat: 0,
    };
    assert!(CatalogueEntry::issue_with_key(&key(), "signet", free)
        .unwrap()
        .verify("signet")
        .is_ok());
}

#[test]
fn signatures_are_separated_in_both_directions() {
    assert_eq!(DOMAIN_V2, b"bitsov-catalogue-entry/v2\0");
    let wrong_domain = sign_body(&body_v2(), DOMAIN_V1);
    assert_eq!(
        verify_entry_v2_bytes(&wrong_domain, "signet", NOW),
        Err(CatalogueError::InvalidSignature)
    );
    let v1_wrong_domain = sign_body(&body_v1(), DOMAIN_V2);
    let entry = CatalogueEntry::parse(std::str::from_utf8(&v1_wrong_domain).unwrap()).unwrap();
    assert_eq!(
        entry.verify("signet"),
        Err(CatalogueError::InvalidSignature)
    );
    let v2 = signed(&body_v2());
    assert_eq!(
        CatalogueEntry::parse(std::str::from_utf8(&v2).unwrap()),
        Err(CatalogueError::Malformed)
    );
    let v1 = sign_body(&body_v1(), DOMAIN_V1);
    assert_eq!(
        verify_entry_v2_bytes(&v1, "signet", NOW),
        Err(CatalogueError::Malformed)
    );
}

#[test]
fn size_is_checked_before_json_and_invalid_utf8_is_refused() {
    assert_eq!(
        verify_entry_v2_bytes(&vec![0xff; MAX_ENTRY_BYTES + 1], "signet", NOW),
        Err(CatalogueError::TooLarge(MAX_ENTRY_BYTES + 1))
    );
    assert_eq!(
        verify_entry_v2_bytes(&vec![b' '; MAX_ENTRY_BYTES], "signet", NOW),
        Err(CatalogueError::Malformed)
    );
    assert_eq!(
        verify_entry_v2_bytes(&[0xff], "signet", NOW),
        Err(CatalogueError::Malformed)
    );
}

#[test]
fn noncanonical_json_is_refused() {
    let bytes = signed(&body_v2());
    let text = std::str::from_utf8(&bytes).unwrap();
    for noncanonical in [
        format!("{text}\n"),
        format!(" {text}"),
        text.replace(
            "\"v\":2,\"network\":\"signet\"",
            "\"network\":\"signet\",\"v\":2",
        ),
        text.replace("\"msat\":2000}", "\"msat\":2000.0}"),
        text.replace("Voice notes", "Voice \\u006eotes"),
        text.replace("https://", "https:\\/\\/"),
        text.replace(
            "{\"unit\":\"message\",\"msat\":2000}",
            "{\"msat\":2000,\"unit\":\"message\"}",
        ),
        text.replace("\"seq\":7", "\"seq\": 7"),
    ] {
        assert!(
            verify_entry_v2_bytes(noncanonical.as_bytes(), "signet", NOW).is_err(),
            "{noncanonical}"
        );
    }
    // Same decoded JSON, different encoding: signature would otherwise pass.
    assert_eq!(
        verify_entry_v2_bytes(format!("{text}\n").as_bytes(), "signet", NOW),
        Err(CatalogueError::NonCanonical)
    );
}

#[test]
fn duplicate_unknown_missing_and_invalid_fields_are_refused() {
    let body = body_v2();
    for malformed in [
        body.replace("\"seq\":7", "\"seq\":7,\"seq\":7"),
        body.replace("\"seq\":7", "\"seq\":-1"),
        body.replace("\"seq\":7", "\"seq\":18446744073709551616"),
        body.replace("\"seq\":7,", ""),
        body.replace("\"contacts_only\"", "\"public\""),
        body.replace("\"msat\":2000", "\"msat\":2000,\"extra\":0"),
    ] {
        assert_eq!(
            verify_entry_v2_bytes(&signed(&malformed), "signet", NOW),
            Err(CatalogueError::Malformed)
        );
    }
    let wrong_version = signed(&body.replace("\"v\":2", "\"v\":1"));
    assert_eq!(
        verify_entry_v2_bytes(&wrong_version, "signet", NOW),
        Err(CatalogueError::UnsupportedVersion(1))
    );
}

#[test]
fn network_must_match_even_when_both_are_test_networks() {
    assert_eq!(
        verify_entry_v2_bytes(&signed(&body_v2()), "regtest", NOW),
        Err(CatalogueError::WrongNetwork {
            entry: "signet".into(),
            ours: "regtest".into()
        })
    );
    let mainnet = signed(&body_v2().replace("signet", "bitcoin"));
    assert_eq!(
        verify_entry_v2_bytes(&mainnet, "bitcoin", NOW),
        Err(CatalogueError::UnsupportedNetwork("bitcoin".into()))
    );
}

#[test]
fn lifetime_boundaries_and_u64_arithmetic() {
    assert_eq!(MAX_ENTRY_LIFETIME_SECS, 30 * 24 * 60 * 60);
    for (issued_at, expires_at, now, error) in [
        (0, MAX_ENTRY_LIFETIME_SECS, 0, None),
        (ISSUED_AT, ISSUED_AT + MAX_ENTRY_LIFETIME_SECS, NOW, None),
        (
            ISSUED_AT,
            ISSUED_AT + MAX_ENTRY_LIFETIME_SECS + 1,
            NOW,
            Some(CatalogueError::InvalidLifetime),
        ),
        (
            ISSUED_AT,
            ISSUED_AT,
            NOW,
            Some(CatalogueError::InvalidLifetime),
        ),
        (
            ISSUED_AT,
            ISSUED_AT - 1,
            NOW,
            Some(CatalogueError::InvalidLifetime),
        ),
        (ISSUED_AT, EXPIRES_AT, EXPIRES_AT - 1, None),
        (
            ISSUED_AT,
            EXPIRES_AT,
            EXPIRES_AT,
            Some(CatalogueError::Expired),
        ),
        (
            ISSUED_AT,
            EXPIRES_AT,
            EXPIRES_AT + 1,
            Some(CatalogueError::Expired),
        ),
        (u64::MAX - 1, u64::MAX, u64::MAX - 1, None),
        (u64::MAX, 1, 0, Some(CatalogueError::InvalidLifetime)),
    ] {
        let body = body_v2()
            .replace(&ISSUED_AT.to_string(), &issued_at.to_string())
            .replace(&EXPIRES_AT.to_string(), &expires_at.to_string());
        assert_eq!(
            verify_entry_v2_bytes(&signed(&body), "signet", now).err(),
            error,
            "{issued_at}/{expires_at}/{now}"
        );
    }
}

#[test]
fn added_fields_are_signed_and_all_reachability_values_round_trip() {
    for reachability in [
        Reachability::PublicPort,
        Reachability::Tailscale,
        Reachability::ContactsOnly,
    ] {
        let mut fields = fields_v2();
        fields.reachability = reachability;
        let entry = CatalogueEntryV2::issue_with_key(&key(), "signet", fields).unwrap();
        assert_eq!(
            verify_entry_v2_bytes(entry.to_json().unwrap().as_bytes(), "signet", NOW).unwrap(),
            entry
        );
    }
    for change in [
        (|e: &mut CatalogueEntryV2| e.seq += 1) as fn(&mut CatalogueEntryV2),
        |e| e.network = "regtest".into(),
        |e| e.seller = hex::encode(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
        |e| e.id = "another".into(),
        |e| e.name = "Another name".into(),
        |e| e.summary = "Another summary".into(),
        |e| e.source_url = "https://example.org/other".into(),
        |e| e.licence = "Apache-2.0".into(),
        |e| e.service = "calls".into(),
        |e| e.price.msat += 1,
        |e| e.price.unit = PriceUnit::Minute,
        |e| e.issued_at += 1,
        |e| e.expires_at += 1,
        |e| e.reachability = Reachability::Tailscale,
        |e| e.release_tag = "v1.2.4".into(),
        |e| e.publisher_key_fingerprint = "ab".repeat(32),
    ] {
        let mut entry = CatalogueEntryV2::issue_with_key(&key(), "signet", fields_v2()).unwrap();
        change(&mut entry);
        assert_eq!(
            verify_entry_v2_bytes(entry.to_json().unwrap().as_bytes(), "signet", NOW),
            Err(CatalogueError::InvalidSignature)
        );
    }
}

#[test]
fn key_and_signature_encodings_are_strict() {
    for (field, value, error) in [
        ("seller", "ab".into(), CatalogueError::InvalidKey),
        (
            "seller",
            hex::encode(key().verifying_key().to_bytes()).to_uppercase(),
            CatalogueError::InvalidKey,
        ),
        ("sig", String::new(), CatalogueError::Unsigned),
        ("sig", "ab".into(), CatalogueError::InvalidSignature),
        ("sig", "zz".repeat(64), CatalogueError::InvalidSignature),
        (
            "sig",
            signature(&body_v2(), DOMAIN_V2).to_uppercase(),
            CatalogueError::InvalidSignature,
        ),
    ] {
        let mut entry = CatalogueEntryV2::issue_with_key(&key(), "signet", fields_v2()).unwrap();
        if field == "seller" {
            entry.seller = value;
        } else {
            entry.sig = value;
        }
        assert_eq!(
            verify_entry_v2_bytes(entry.to_json().unwrap().as_bytes(), "signet", NOW),
            Err(error)
        );
    }
}

#[test]
fn metadata_is_bounded_and_existing_price_rules_apply() {
    type Change = fn(&mut CatalogueEntryV2);
    let cases: [(Change, CatalogueError); 8] = [
        (
            |e| e.release_tag.clear(),
            CatalogueError::InvalidField("release_tag"),
        ),
        (
            |e| e.release_tag = "a".repeat(129),
            CatalogueError::FieldTooLong("release_tag"),
        ),
        (
            |e| e.publisher_key_fingerprint = " ".into(),
            CatalogueError::InvalidField("publisher_key_fingerprint"),
        ),
        (
            |e| e.publisher_key_fingerprint = "ab\ncd".into(),
            CatalogueError::InvalidField("publisher_key_fingerprint"),
        ),
        (
            |e| e.publisher_key_fingerprint = "a".repeat(129),
            CatalogueError::FieldTooLong("publisher_key_fingerprint"),
        ),
        (
            |e| e.price.msat = 0,
            CatalogueError::InvalidPrice("a paid unit needs a price above 0"),
        ),
        (
            |e| e.price.msat = 100_000_000_001,
            CatalogueError::InvalidPrice("above the largest price"),
        ),
        (
            |e| {
                e.price = Price {
                    unit: PriceUnit::Free,
                    msat: 5,
                }
            },
            CatalogueError::FreePriceDisallowed,
        ),
    ];
    for (change, error) in cases {
        let mut entry = CatalogueEntryV2::issue_with_key(&key(), "signet", fields_v2()).unwrap();
        change(&mut entry);
        let bytes = signed(std::str::from_utf8(&entry.canonical_json().unwrap()).unwrap());
        assert_eq!(verify_entry_v2_bytes(&bytes, "signet", NOW), Err(error));
    }
}

#[test]
fn issuing_enforces_v2_policies() {
    let mut free = fields_v2();
    free.base.price = Price {
        unit: PriceUnit::Free,
        msat: 0,
    };
    assert_eq!(
        CatalogueEntryV2::issue_with_key(&key(), "signet", free),
        Err(CatalogueError::FreePriceDisallowed)
    );
    let mut too_long = fields_v2();
    too_long.expires_at = ISSUED_AT + MAX_ENTRY_LIFETIME_SECS + 1;
    assert_eq!(
        CatalogueEntryV2::issue_with_key(&key(), "signet", too_long),
        Err(CatalogueError::InvalidLifetime)
    );
}
