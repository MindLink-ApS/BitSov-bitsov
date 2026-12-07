//! `Frame::CatalogueEntries` is bounded at decode: entry count and entry size.
use konsensus_message::wire::{Frame, MAX_CATALOGUE_ENTRIES, MAX_CATALOGUE_ENTRY_BYTES};
use serde_json::json;

fn decode(entries: Vec<String>) -> Result<Frame, konsensus_message::WireError> {
    Frame::from_bytes(&serde_json::to_vec(&json!({"CatalogueEntries": {"entries": entries}})).unwrap())
}

#[test]
fn catalogue_frame_round_trips() {
    let frame = Frame::CatalogueEntries { entries: vec!["{}".into(), "x".into()] };
    match Frame::from_bytes(&frame.to_bytes().unwrap()).unwrap() {
        Frame::CatalogueEntries { entries } => assert_eq!(entries, ["{}", "x"]),
        other => panic!("unexpected frame {other:?}"),
    }
}

#[test]
fn empty_list_decodes_as_a_withdrawal() {
    assert!(matches!(decode(vec![]), Ok(Frame::CatalogueEntries { entries }) if entries.is_empty()));
}

#[test]
fn entry_count_is_capped_at_decode() {
    assert!(decode(vec!["e".into(); MAX_CATALOGUE_ENTRIES]).is_ok());
    assert!(decode(vec!["e".into(); MAX_CATALOGUE_ENTRIES + 1]).is_err());
}

#[test]
fn entry_size_is_capped_at_decode() {
    assert!(decode(vec!["a".repeat(MAX_CATALOGUE_ENTRY_BYTES)]).is_ok());
    assert!(decode(vec!["a".repeat(MAX_CATALOGUE_ENTRY_BYTES + 1)]).is_err());
    assert!(decode(vec!["é".repeat(MAX_CATALOGUE_ENTRY_BYTES / 2) + "a"]).is_err());
}

#[test]
fn entries_must_be_strings() {
    let bytes = serde_json::to_vec(&json!({"CatalogueEntries": {"entries": [{"v": 1}]}})).unwrap();
    assert!(Frame::from_bytes(&bytes).is_err());
    let bytes = serde_json::to_vec(&json!({"CatalogueEntries": {}})).unwrap();
    assert!(Frame::from_bytes(&bytes).is_err());
}
