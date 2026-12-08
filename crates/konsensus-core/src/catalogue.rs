//! Catalogue v0: signed entries for open-source software that runs on a node.
//!
//! A seller node describes one thing it offers: a name, where its source code
//! lives, its open-source licence, the node service it runs as and its price.
//! The seller's identity key signs the entry, so a contact who receives it can
//! check who offers it without asking anyone else. Entries travel only to the
//! seller's own settled contacts (see `docs/design/CATALOGUE-V0.md`); there is
//! no global list, server or search.
//!
//! The first catalogue shows **only open source that runs on a node**. An
//! entry whose licence is not on the open-source list below is refused, both
//! when it is signed and when it is received.
//!
//! # Signature
//!
//! Ed25519 over `BLAKE3(DOMAIN_V1 || canonical JSON without sig)`, the same
//! construction as the front-door card but under its own domain tag, so a
//! signature made for one can never verify as the other.
//!
//! Wire version 2 adds sequence, lifetime, reachability and release metadata.
//! Its separate domain is [`DOMAIN_V2`]; [`verify_entry_v2_bytes`] accepts only
//! canonical bytes and needs only the expected network and caller-supplied time.
//! The version-1 entry and contact store retain their original wire behavior.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::NodeIdentity;
use crate::types::NodeId;

/// Domain-separation tag for catalogue entry signatures.
pub const DOMAIN_V1: &[u8] = b"bitsov-catalogue-entry/v1\0";
/// Entry format version.
pub const VERSION: u8 = 1;
/// Domain-separation tag for version-2 entry signatures.
pub const DOMAIN_V2: &[u8] = b"bitsov-catalogue-entry/v2\0";
/// Extended entry format version. [`VERSION`] remains version 1.
pub const VERSION_V2: u8 = 2;
/// Maximum version-2 lifetime: 30 days, in Unix seconds.
pub const MAX_ENTRY_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
/// Maximum allowance for a version-2 `issued_at` ahead of the caller's clock: 5 minutes.
pub const MAX_ENTRY_CLOCK_SKEW_SECS: u64 = 5 * 60;
/// Maximum UTF-8 byte length of a version-2 release tag.
pub const MAX_RELEASE_TAG: usize = 128;
/// Maximum UTF-8 byte length of a version-2 publisher key fingerprint.
pub const MAX_PUBLISHER_KEY_FINGERPRINT: usize = 128;
/// One whole entry as JSON, signature included.
pub const MAX_ENTRY_BYTES: usize = 2048;
/// Entries one seller may publish at once.
pub const MAX_ENTRIES_PER_SELLER: usize = 16;
/// Sellers a node remembers at once; the least recently updated is evicted.
pub const MAX_SELLERS: usize = 256;
/// A contact's list is replaced at most this often; faster updates are dropped.
pub const MIN_UPDATE_INTERVAL: Duration = Duration::from_secs(5);
/// Largest price an entry may state: one bitcoin, in millisatoshi.
pub const MAX_PRICE_MSAT: u64 = 100_000_000_000;

pub const MAX_ID: usize = 48;
pub const MAX_NAME: usize = 64;
pub const MAX_SUMMARY: usize = 280;
pub const MAX_SOURCE_URL: usize = 256;
pub const MAX_LICENCE: usize = 96;
pub const MAX_SERVICE: usize = 32;

/// Networks a catalogue entry may name. Mainnet is not on the list: the
/// catalogue stays on test networks until mainnet has its own decision.
pub const NETWORKS: [&str; 3] = ["testnet", "signet", "regtest"];

/// Licences the catalogue accepts, as SPDX identifiers. Every one is approved
/// by the Open Source Initiative. Source-available licences (for example
/// BUSL-1.1, SSPL-1.0, Elastic-2.0, or anything with a Commons Clause) are not
/// open source and are refused. A licence may also be a choice between listed
/// licences, written `A OR B`.
pub const OPEN_SOURCE_LICENCES: [&str; 28] = [
    "0BSD",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Apache-2.0",
    "Artistic-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CDDL-1.0",
    "EPL-2.0",
    "EUPL-1.2",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "ISC",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "MS-PL",
    "OSL-3.0",
    "UPL-1.0",
    "Unlicense",
    "Zlib",
];

/// Errors from building, decoding or checking a catalogue entry.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum CatalogueError {
    #[error("catalogue entry is too large ({0} bytes, max {MAX_ENTRY_BYTES})")]
    TooLarge(usize),
    #[error("not a catalogue entry")]
    Malformed,
    #[error("unsupported catalogue entry version {0}")]
    UnsupportedVersion(u8),
    #[error("catalogue entries are not accepted on network {0:?}")]
    UnsupportedNetwork(String),
    #[error("entry is for {entry}, this node runs {ours}")]
    WrongNetwork { entry: String, ours: String },
    #[error("licence {0:?} is not an open-source licence the catalogue accepts")]
    NotOpenSource(String),
    #[error("field too long: {0}")]
    FieldTooLong(&'static str),
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    #[error("invalid price: {0}")]
    InvalidPrice(&'static str),
    #[error("invalid seller key")]
    InvalidKey,
    #[error("entry is not signed")]
    Unsigned,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("entry is signed by another node than the one that sent it")]
    NotFromSeller,
    #[error("version-2 entry JSON is not canonical")]
    NonCanonical,
    #[error("entry lifetime must be positive and at most 30 days")]
    InvalidLifetime,
    #[error("entry has expired")]
    Expired,
    #[error("entry is not yet valid")]
    NotYetValid,
    #[error("free prices are not currently accepted for version-2 entries")]
    FreePriceDisallowed,
}

/// What a buyer pays for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PriceUnit {
    /// Nothing above the node's normal per-act admission price.
    Free,
    /// Per message sent to the service.
    Message,
    /// Per minute of use.
    Minute,
    /// Per call to the service.
    Call,
}

/// The seller's stated price. Display only: a later buy step binds the real
/// price through the node's normal quote and payment path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    pub unit: PriceUnit,
    pub msat: u64,
}

/// What the seller fills in; the rest is added when the entry is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryFields {
    /// Short stable name for this entry, unique per seller (`[a-z0-9-]`).
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub summary: String,
    /// Public `https://` address of the source code.
    pub source_url: String,
    /// SPDX licence identifier, or `A OR B` of identifiers.
    pub licence: String,
    /// The node service it runs as (`[a-z0-9-_]`), for example `messages`.
    pub service: String,
    pub price: Price,
}

/// One signed catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntry {
    pub v: u8,
    pub network: String,
    /// Seller node id (Ed25519 public key, lowercase hex).
    pub seller: String,
    pub id: String,
    pub name: String,
    pub summary: String,
    pub source_url: String,
    pub licence: String,
    pub service: String,
    pub price: Price,
    /// Ed25519 signature over `BLAKE3(DOMAIN_V1 || canonical JSON without sig)`, hex.
    pub sig: String,
}

impl CatalogueEntry {
    /// Sign `fields` with the node identity.
    pub fn issue(
        identity: &NodeIdentity,
        network: &str,
        fields: EntryFields,
    ) -> Result<Self, CatalogueError> {
        Self::issue_with_key(identity.ed25519_signing_key(), network, fields)
    }

    pub fn issue_with_key(
        key: &SigningKey,
        network: &str,
        fields: EntryFields,
    ) -> Result<Self, CatalogueError> {
        let mut entry = Self {
            v: VERSION,
            network: network.to_string(),
            seller: hex::encode(key.verifying_key().to_bytes()),
            id: fields.id,
            name: fields.name,
            summary: fields.summary,
            source_url: fields.source_url,
            licence: fields.licence,
            service: fields.service,
            price: fields.price,
            sig: String::new(),
        };
        entry.check_shape()?;
        entry.sig = hex::encode(key.sign(&entry.digest()?).to_bytes());
        entry.ensure_size()?;
        Ok(entry)
    }

    /// Check `fields` as [`Self::issue`] would, without signing. For
    /// validating an owner's configuration before the identity is loaded.
    pub fn check_fields(network: &str, fields: &EntryFields) -> Result<(), CatalogueError> {
        let entry = Self {
            v: VERSION,
            network: network.to_string(),
            seller: String::new(),
            id: fields.id.clone(),
            name: fields.name.clone(),
            summary: fields.summary.clone(),
            source_url: fields.source_url.clone(),
            licence: fields.licence.clone(),
            service: fields.service.clone(),
            price: fields.price,
            sig: String::new(),
        };
        entry.check_shape()
    }

    /// The seller's node id.
    pub fn seller_id(&self) -> Result<NodeId, CatalogueError> {
        NodeId::from_hex(&self.seller).map_err(|_| CatalogueError::InvalidKey)
    }

    /// Canonical JSON of every field except `sig`, for signing.
    pub fn canonical_json(&self) -> Result<Vec<u8>, CatalogueError> {
        #[derive(Serialize)]
        struct Body<'a> {
            v: u8,
            network: &'a str,
            seller: &'a str,
            id: &'a str,
            name: &'a str,
            summary: &'a str,
            source_url: &'a str,
            licence: &'a str,
            service: &'a str,
            price: &'a Price,
        }
        serde_json::to_vec(&Body {
            v: self.v,
            network: &self.network,
            seller: &self.seller,
            id: &self.id,
            name: &self.name,
            summary: &self.summary,
            source_url: &self.source_url,
            licence: &self.licence,
            service: &self.service,
            price: &self.price,
        })
        .map_err(|_| CatalogueError::Malformed)
    }

    fn digest(&self) -> Result<[u8; 32], CatalogueError> {
        let mut buf = Vec::with_capacity(DOMAIN_V1.len() + 512);
        buf.extend_from_slice(DOMAIN_V1);
        buf.extend_from_slice(&self.canonical_json()?);
        Ok(*blake3::hash(&buf).as_bytes())
    }

    fn ensure_size(&self) -> Result<(), CatalogueError> {
        let len = self.to_json()?.len();
        if len > MAX_ENTRY_BYTES {
            return Err(CatalogueError::TooLarge(len));
        }
        Ok(())
    }

    fn check_shape(&self) -> Result<(), CatalogueError> {
        if self.v != VERSION {
            return Err(CatalogueError::UnsupportedVersion(self.v));
        }
        if !NETWORKS.contains(&self.network.as_str()) {
            return Err(CatalogueError::UnsupportedNetwork(self.network.clone()));
        }
        check_slug(&self.id, MAX_ID, "id", false)?;
        check_text(&self.name, MAX_NAME, "name", true)?;
        check_text(&self.summary, MAX_SUMMARY, "summary", false)?;
        check_source_url(&self.source_url)?;
        if self.licence.len() > MAX_LICENCE {
            return Err(CatalogueError::FieldTooLong("licence"));
        }
        if !licence_is_open_source(&self.licence) {
            return Err(CatalogueError::NotOpenSource(self.licence.clone()));
        }
        check_slug(&self.service, MAX_SERVICE, "service", true)?;
        match (self.price.unit, self.price.msat) {
            (PriceUnit::Free, 0) => {}
            (PriceUnit::Free, _) => return Err(CatalogueError::InvalidPrice("free must be 0 msat")),
            (_, 0) => return Err(CatalogueError::InvalidPrice("a paid unit needs a price above 0")),
            (_, msat) if msat > MAX_PRICE_MSAT => {
                return Err(CatalogueError::InvalidPrice("above the largest price"))
            }
            _ => {}
        }
        Ok(())
    }

    /// Shape, size, licence and signature. No network check.
    pub fn verify_signature(&self) -> Result<NodeId, CatalogueError> {
        self.check_shape()?;
        self.ensure_size()?;
        if self.sig.is_empty() {
            return Err(CatalogueError::Unsigned);
        }
        let seller = self.seller_id()?;
        let key = decode_fixed::<32>(&self.seller).ok_or(CatalogueError::InvalidKey)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| CatalogueError::InvalidKey)?;
        let sig = decode_fixed::<64>(&self.sig).ok_or(CatalogueError::InvalidSignature)?;
        key.verify_strict(&self.digest()?, &Signature::from_bytes(&sig))
            .map_err(|_| CatalogueError::InvalidSignature)?;
        Ok(seller)
    }

    /// Everything in [`Self::verify_signature`], then the network.
    pub fn verify(&self, network: &str) -> Result<NodeId, CatalogueError> {
        let seller = self.verify_signature()?;
        if self.network != network {
            return Err(CatalogueError::WrongNetwork {
                entry: self.network.clone(),
                ours: network.to_string(),
            });
        }
        Ok(seller)
    }

    /// The entry as one line of JSON, the form it travels in.
    pub fn to_json(&self) -> Result<String, CatalogueError> {
        serde_json::to_string(self).map_err(|_| CatalogueError::Malformed)
    }

    /// Parse an entry received from a peer. The size is checked before
    /// parsing; the result is not yet verified.
    pub fn parse(text: &str) -> Result<Self, CatalogueError> {
        if text.len() > MAX_ENTRY_BYTES {
            return Err(CatalogueError::TooLarge(text.len()));
        }
        serde_json::from_str(text).map_err(|_| CatalogueError::Malformed)
    }
}

/// How a seller says its service can be reached. This is signed metadata;
/// verification does not attempt a connection or resolve any address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    PublicPort,
    Tailscale,
    ContactsOnly,
}

/// Seller-supplied fields for a version-2 entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFieldsV2 {
    pub base: EntryFields,
    /// Publisher's sequence number; replay ordering is the caller's concern.
    pub seq: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub reachability: Reachability,
    pub release_tag: String,
    pub publisher_key_fingerprint: String,
}

/// Extended signed entry, separate from [`CatalogueEntry`] and its wire format.
///
/// Canonical JSON uses declaration order below, compact serde_json encoding,
/// UTF-8, no extra whitespace and no trailing newline. The signing body is the
/// same object with `sig` omitted. Release metadata is a seller assertion: this
/// format does not authenticate a source release or a publisher's external key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntryV2 {
    pub v: u8,
    pub network: String,
    /// Seller node's Ed25519 public key, lowercase hex.
    pub seller: String,
    pub id: String,
    pub name: String,
    pub summary: String,
    pub source_url: String,
    pub licence: String,
    pub service: String,
    pub price: Price,
    pub seq: u64,
    /// Unix seconds, at most [`MAX_ENTRY_CLOCK_SKEW_SECS`] ahead of the
    /// verifier's caller-supplied time. The verifier does not read the system clock.
    pub issued_at: u64,
    /// Exclusive expiry, greater than `issued_at` and at most 30 days later.
    pub expires_at: u64,
    pub reachability: Reachability,
    /// Nonblank text, no Unicode control or format characters, at most
    /// [`MAX_RELEASE_TAG`] bytes.
    pub release_tag: String,
    /// Opaque nonblank text, no Unicode control or format characters, at most
    /// [`MAX_PUBLISHER_KEY_FINGERPRINT`] bytes; no key lookup is performed.
    pub publisher_key_fingerprint: String,
    /// Ed25519 over `BLAKE3(DOMAIN_V2 || canonical JSON without sig)`, lowercase hex.
    pub sig: String,
}

impl CatalogueEntryV2 {
    pub fn issue(
        identity: &NodeIdentity,
        network: &str,
        fields: EntryFieldsV2,
    ) -> Result<Self, CatalogueError> {
        Self::issue_with_key(identity.ed25519_signing_key(), network, fields)
    }

    pub fn issue_with_key(
        key: &SigningKey,
        network: &str,
        fields: EntryFieldsV2,
    ) -> Result<Self, CatalogueError> {
        let mut entry = Self {
            v: VERSION_V2,
            network: network.to_string(),
            seller: hex::encode(key.verifying_key().to_bytes()),
            id: fields.base.id,
            name: fields.base.name,
            summary: fields.base.summary,
            source_url: fields.base.source_url,
            licence: fields.base.licence,
            service: fields.base.service,
            price: fields.base.price,
            seq: fields.seq,
            issued_at: fields.issued_at,
            expires_at: fields.expires_at,
            reachability: fields.reachability,
            release_tag: fields.release_tag,
            publisher_key_fingerprint: fields.publisher_key_fingerprint,
            sig: String::new(),
        };
        entry.check_shape()?;
        entry.sig = hex::encode(key.sign(&entry.digest()?).to_bytes());
        let len = entry.to_json()?.len();
        if len > MAX_ENTRY_BYTES {
            return Err(CatalogueError::TooLarge(len));
        }
        Ok(entry)
    }

    /// Canonical signing body, excluding only `sig`.
    pub fn canonical_json(&self) -> Result<Vec<u8>, CatalogueError> {
        #[derive(Serialize)]
        struct Body<'a> {
            v: u8,
            network: &'a str,
            seller: &'a str,
            id: &'a str,
            name: &'a str,
            summary: &'a str,
            source_url: &'a str,
            licence: &'a str,
            service: &'a str,
            price: &'a Price,
            seq: u64,
            issued_at: u64,
            expires_at: u64,
            reachability: Reachability,
            release_tag: &'a str,
            publisher_key_fingerprint: &'a str,
        }
        serde_json::to_vec(&Body {
            v: self.v,
            network: &self.network,
            seller: &self.seller,
            id: &self.id,
            name: &self.name,
            summary: &self.summary,
            source_url: &self.source_url,
            licence: &self.licence,
            service: &self.service,
            price: &self.price,
            seq: self.seq,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            reachability: self.reachability,
            release_tag: &self.release_tag,
            publisher_key_fingerprint: &self.publisher_key_fingerprint,
        })
        .map_err(|_| CatalogueError::Malformed)
    }

    fn digest(&self) -> Result<[u8; 32], CatalogueError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_V2);
        hasher.update(&self.canonical_json()?);
        Ok(*hasher.finalize().as_bytes())
    }

    fn check_shape(&self) -> Result<(), CatalogueError> {
        if self.v != VERSION_V2 {
            return Err(CatalogueError::UnsupportedVersion(self.v));
        }
        check_v2_free_price_policy(&self.price)?;
        // Reuse the existing field and licence rules without changing v1.
        CatalogueEntry::check_fields(
            &self.network,
            &EntryFields {
                id: self.id.clone(),
                name: self.name.clone(),
                summary: self.summary.clone(),
                source_url: self.source_url.clone(),
                licence: self.licence.clone(),
                service: self.service.clone(),
                price: self.price,
            },
        )?;
        match self.expires_at.checked_sub(self.issued_at) {
            Some(1..=MAX_ENTRY_LIFETIME_SECS) => {}
            _ => return Err(CatalogueError::InvalidLifetime),
        }
        check_v2_text(&self.name, MAX_NAME, "name", true)?;
        check_v2_text(&self.summary, MAX_SUMMARY, "summary", false)?;
        check_v2_text(&self.release_tag, MAX_RELEASE_TAG, "release_tag", true)?;
        check_v2_text(
            &self.publisher_key_fingerprint,
            MAX_PUBLISHER_KEY_FINGERPRINT,
            "publisher_key_fingerprint",
            true,
        )
    }

    /// Canonical wire JSON, including the signature. This does not verify it.
    pub fn to_json(&self) -> Result<String, CatalogueError> {
        serde_json::to_string(self).map_err(|_| CatalogueError::Malformed)
    }
}

/// Owner policy pending a decision on free offerings. Keep this refusal
/// separate from price syntax and from version-1's acceptance of free entries.
fn check_v2_free_price_policy(price: &Price) -> Result<(), CatalogueError> {
    if price.unit == PriceUnit::Free {
        return Err(CatalogueError::FreePriceDisallowed);
    }
    Ok(())
}

/// Verify untrusted version-2 bytes without I/O, network access or a clock read.
///
/// Size is checked before decoding. Unknown, duplicate or missing fields and
/// invalid UTF-8 are malformed; valid JSON with any other encoding or ordering
/// is noncanonical. After field/policy checks, strict Ed25519 verifies the v2
/// domain, then the expected network, issuance time and expiry are checked.
/// `name`, `summary`, `release_tag` and `publisher_key_fingerprint` refuse
/// Unicode control and format (Cf) characters. Version-1 text rules are unchanged.
/// `issued_at` may be at most [`MAX_ENTRY_CLOCK_SKEW_SECS`] (5 minutes) ahead
/// of `now`, and `now < expires_at` is required. Together with the 30-day
/// lifetime cap, this bounds the acceptance window to 30 days plus that skew.
/// `now` is caller-supplied Unix seconds. Sequence ordering and the truth of
/// release/reachability metadata are outside this stateless verifier's scope.
pub fn verify_entry_v2_bytes(
    bytes: &[u8],
    expected_network: &str,
    now: u64,
) -> Result<CatalogueEntryV2, CatalogueError> {
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(CatalogueError::TooLarge(bytes.len()));
    }
    let entry: CatalogueEntryV2 =
        serde_json::from_slice(bytes).map_err(|_| CatalogueError::Malformed)?;
    if entry.to_json()?.as_bytes() != bytes {
        return Err(CatalogueError::NonCanonical);
    }
    entry.check_shape()?;
    if entry.sig.is_empty() {
        return Err(CatalogueError::Unsigned);
    }
    let key = decode_fixed::<32>(&entry.seller).ok_or(CatalogueError::InvalidKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| CatalogueError::InvalidKey)?;
    let sig = decode_fixed::<64>(&entry.sig).ok_or(CatalogueError::InvalidSignature)?;
    key.verify_strict(&entry.digest()?, &Signature::from_bytes(&sig))
        .map_err(|_| CatalogueError::InvalidSignature)?;
    if entry.network != expected_network {
        return Err(CatalogueError::WrongNetwork {
            entry: entry.network,
            ours: expected_network.to_string(),
        });
    }
    if entry.issued_at > now.saturating_add(MAX_ENTRY_CLOCK_SKEW_SECS) {
        return Err(CatalogueError::NotYetValid);
    }
    if now >= entry.expires_at {
        return Err(CatalogueError::Expired);
    }
    Ok(entry)
}

/// True when `licence` is one listed open-source licence, or a choice
/// (`A OR B`) between listed licences. `AND`, `WITH` (exceptions such as a
/// Commons Clause), `+`, brackets and unknown identifiers are refused.
pub fn licence_is_open_source(licence: &str) -> bool {
    if licence.is_empty() || licence.len() > MAX_LICENCE {
        return false;
    }
    licence
        .split(" OR ")
        .all(|id| OPEN_SOURCE_LICENCES.contains(&id))
}

fn decode_fixed<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    if hex_str.len() != N * 2 || !hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(hex_str).ok()?.try_into().ok()
}

fn check_slug(value: &str, max: usize, field: &'static str, underscore: bool) -> Result<(), CatalogueError> {
    if value.len() > max {
        return Err(CatalogueError::FieldTooLong(field));
    }
    let ok = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || (underscore && b == b'_'));
    if !ok {
        return Err(CatalogueError::InvalidField(field));
    }
    Ok(())
}

fn check_text(value: &str, max: usize, field: &'static str, required: bool) -> Result<(), CatalogueError> {
    if value.len() > max {
        return Err(CatalogueError::FieldTooLong(field));
    }
    if (required && value.trim().is_empty()) || value.chars().any(|c| c.is_control()) {
        return Err(CatalogueError::InvalidField(field));
    }
    Ok(())
}

// Keep the stricter v2 text rules separate from v1, including optional summaries.
fn check_v2_text(
    value: &str,
    max: usize,
    field: &'static str,
    required: bool,
) -> Result<(), CatalogueError> {
    check_text(value, max, field, required)?;
    // Unicode 17.0 General_Category=Format (Cf), including bidi and zero-width
    // controls: https://www.unicode.org/Public/17.0.0/ucd/extracted/DerivedGeneralCategory.txt
    if value.chars().any(|c| {
        matches!(c,
            '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
        )
    }) {
        return Err(CatalogueError::InvalidField(field));
    }
    Ok(())
}

fn check_source_url(url: &str) -> Result<(), CatalogueError> {
    if url.len() > MAX_SOURCE_URL {
        return Err(CatalogueError::FieldTooLong("source_url"));
    }
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("");
    if host.is_empty()
        || host.contains('@')
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CatalogueError::InvalidField("source_url"));
    }
    Ok(())
}

/// One entry as the owner's API lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedEntry {
    #[serde(flatten)]
    pub entry: CatalogueEntry,
    /// Signed by this node.
    pub own: bool,
    /// Signed by a node that is neither this node nor one the owner listed
    /// as run by the same operator (`[catalogue] first_party_nodes`).
    pub outside: bool,
}

/// What happened to one contact's list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactUpdate {
    /// Entries now held for this contact.
    pub accepted: usize,
    /// Entries refused, with the first reason.
    pub refused: usize,
    pub first_refusal: Option<CatalogueError>,
    /// The whole list was ignored because it came too soon after the last one.
    pub too_soon: bool,
}

struct Held {
    entries: Vec<CatalogueEntry>,
    updated: Instant,
    seq: u64,
}

#[derive(Default)]
struct Inner {
    network: Option<String>,
    publish: bool,
    own: Vec<CatalogueEntry>,
    first_party: HashSet<NodeId>,
    own_id: Option<NodeId>,
    contacts: HashMap<NodeId, Held>,
    seq: u64,
}

/// Bounded, in-memory catalogue: the entries this node publishes and the
/// entries its contacts sent it. Nothing is written to disk; after a restart
/// contacts send their lists again when they reconnect.
#[derive(Clone, Default)]
pub struct CatalogueStore {
    inner: Arc<Mutex<Inner>>,
}

/// Owner settings for [`CatalogueStore::configure`].
#[derive(Debug, Clone, Default)]
pub struct CatalogueSettings {
    /// This node's network; `None` (or mainnet) refuses every entry.
    pub network: Option<String>,
    /// Send our own entries to settled contacts.
    pub publish: bool,
    /// Our own signed entries.
    pub own: Vec<CatalogueEntry>,
    /// Our node id, so our own entries are never listed as a contact's.
    pub own_id: Option<NodeId>,
    /// Nodes run by the same operator as this one: never "outside".
    pub first_party: HashSet<NodeId>,
}

impl CatalogueStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn configure(&self, settings: CatalogueSettings) {
        let mut inner = self.lock();
        inner.network = settings
            .network
            .filter(|n| NETWORKS.contains(&n.as_str()));
        inner.publish = settings.publish;
        inner.own = settings.own;
        inner.own_id = settings.own_id;
        inner.first_party = settings.first_party;
    }

    /// The entries to send to a settled contact, as JSON lines. Empty when
    /// publishing is off, nothing is configured or the network is not one
    /// the catalogue accepts.
    pub fn publishable(&self) -> Vec<String> {
        let inner = self.lock();
        if !inner.publish || inner.network.is_none() {
            return Vec::new();
        }
        inner
            .own
            .iter()
            .take(MAX_ENTRIES_PER_SELLER)
            .filter_map(|e| e.to_json().ok())
            .collect()
    }

    /// Replace everything held for `sender` with the entries in `raw`.
    ///
    /// Every entry must parse, carry an open-source licence, be signed by
    /// `sender` itself (a contact cannot pass on someone else's entries) and
    /// name this node's network. Refused entries are dropped; the rest are
    /// kept, one per `id`. An empty list withdraws the contact's entries.
    pub fn accept_from_contact(&self, sender: &NodeId, raw: &[String]) -> ContactUpdate {
        self.accept_from_contact_at(sender, raw, Instant::now())
    }

    pub fn accept_from_contact_at(&self, sender: &NodeId, raw: &[String], now: Instant) -> ContactUpdate {
        let mut inner = self.lock();
        let mut update = ContactUpdate::default();
        if inner.own_id.as_ref() == Some(sender) {
            return update;
        }
        if let Some(held) = inner.contacts.get(sender) {
            if now.saturating_duration_since(held.updated) < MIN_UPDATE_INTERVAL {
                update.too_soon = true;
                return update;
            }
        }
        let Some(network) = inner.network.clone() else {
            update.refused = raw.len();
            update.first_refusal = Some(CatalogueError::UnsupportedNetwork(String::new()));
            return update;
        };
        let mut kept: Vec<CatalogueEntry> = Vec::new();
        for text in raw.iter().take(MAX_ENTRIES_PER_SELLER) {
            let checked = CatalogueEntry::parse(text).and_then(|entry| {
                let seller = entry.verify(&network)?;
                if &seller != sender {
                    return Err(CatalogueError::NotFromSeller);
                }
                Ok(entry)
            });
            match checked {
                Ok(entry) => {
                    kept.retain(|e| e.id != entry.id);
                    kept.push(entry);
                }
                Err(e) => {
                    update.refused += 1;
                    update.first_refusal.get_or_insert(e);
                }
            }
        }
        update.refused += raw.len().saturating_sub(MAX_ENTRIES_PER_SELLER);
        if raw.len() > MAX_ENTRIES_PER_SELLER {
            update.first_refusal.get_or_insert(CatalogueError::FieldTooLong("entries"));
        }
        update.accepted = kept.len();
        if kept.is_empty() {
            if raw.is_empty() {
                inner.contacts.remove(sender);
            }
            return update;
        }
        if !inner.contacts.contains_key(sender) && inner.contacts.len() >= MAX_SELLERS {
            if let Some(oldest) = inner
                .contacts
                .iter()
                .min_by_key(|(_, held)| held.seq)
                .map(|(k, _)| *k)
            {
                inner.contacts.remove(&oldest);
            }
        }
        inner.seq += 1;
        let seq = inner.seq;
        inner.contacts.insert(*sender, Held { entries: kept, updated: now, seq });
        update
    }

    /// Our own entries first, then contacts' entries, newest seller first.
    pub fn list(&self) -> Vec<ListedEntry> {
        let inner = self.lock();
        let mut out: Vec<ListedEntry> = inner
            .own
            .iter()
            .map(|e| ListedEntry { entry: e.clone(), own: true, outside: false })
            .collect();
        let mut sellers: Vec<(&NodeId, &Held)> = inner.contacts.iter().collect();
        sellers.sort_by_key(|(_, held)| std::cmp::Reverse(held.seq));
        for (seller, held) in sellers {
            let outside = !inner.first_party.contains(seller);
            out.extend(held.entries.iter().map(|e| ListedEntry {
                entry: e.clone(),
                own: false,
                outside,
            }));
        }
        out
    }

    /// The owner turned the catalogue on, on a test network.
    pub fn enabled(&self) -> bool {
        self.lock().network.is_some()
    }

    /// Own entries are sent to settled contacts.
    pub fn publishing(&self) -> bool {
        let inner = self.lock();
        inner.publish && inner.network.is_some()
    }

    /// Sellers currently held (own entries not counted).
    pub fn seller_count(&self) -> usize {
        self.lock().contacts.len()
    }
}

#[cfg(test)]
#[path = "tests/catalogue.rs"]
mod tests;
