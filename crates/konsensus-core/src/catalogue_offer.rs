//! Signed catalogue offers carried out of band and checked against a paid porch read.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::NodeIdentity;
use crate::introduction::NETWORKS;
use crate::payloads::content::is_site_page;

pub const DOMAIN_V1: &[u8] = b"bitsov-catalogue-offer/v1\0";
pub const VERSION: u8 = 1;
pub const LIFETIME_SECS: u64 = 7 * 24 * 3600;
pub const MAX_SKEW_SECS: u64 = 60;
pub const MAX_OFFER_BYTES: usize = 16 * 1024;

pub const OSS_LICENCES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Unlicense",
    "0BSD",
    "Zlib",
];

/// The supported SPDX subset: allowed identifiers separated by ` OR ` or ` AND `.
pub fn licence_is_oss(expression: &str) -> bool {
    let mut tokens = expression.split(' ');
    if !tokens.next().is_some_and(|id| OSS_LICENCES.contains(&id)) {
        return false;
    }
    while let Some(operator) = tokens.next() {
        if !matches!(operator, "OR" | "AND")
            || !tokens.next().is_some_and(|id| OSS_LICENCES.contains(&id))
        {
            return false;
        }
    }
    true
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CatalogueOfferError {
    #[error("catalogue offer is too large ({0} bytes, max {MAX_OFFER_BYTES})")]
    TooLarge(usize),
    #[error("not a catalogue offer: {0}")]
    Malformed(String),
    #[error("unsupported catalogue offer version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown network {0:?}")]
    UnknownNetwork(String),
    #[error("offer is for {offer}, this node runs {ours}")]
    WrongNetwork { offer: String, ours: String },
    #[error("offer expired at {0}")]
    Expired(u64),
    #[error("offer is issued in the future")]
    NotYetValid,
    #[error("invalid offer lifetime (maximum {LIFETIME_SECS} s)")]
    InvalidLifetime,
    #[error("invalid seller key")]
    InvalidKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    #[error("offer licence is not an allowed open-source expression")]
    LicenceNotOss,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueOffer {
    pub v: u8,
    pub network: String,
    pub seller: String,
    pub name: String,
    pub version: String,
    pub source: String,
    pub licence: String,
    pub artifact_sha256: String,
    pub path: String,
    pub price_msat: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sig: String,
}

/// Issuance supplies the seller key, format version and seven-day expiry.
#[derive(Debug, Clone)]
pub struct CatalogueOfferFields {
    pub network: String,
    pub name: String,
    pub version: String,
    pub source: String,
    pub licence: String,
    pub artifact_sha256: String,
    pub path: String,
    pub price_msat: u64,
    pub issued_at: u64,
}

impl CatalogueOffer {
    pub fn issue(
        identity: &NodeIdentity,
        fields: CatalogueOfferFields,
    ) -> Result<Self, CatalogueOfferError> {
        Self::issue_with_key(identity.ed25519_signing_key(), fields)
    }

    pub fn issue_with_key(
        key: &SigningKey,
        fields: CatalogueOfferFields,
    ) -> Result<Self, CatalogueOfferError> {
        let mut offer = Self {
            v: VERSION,
            network: fields.network,
            seller: hex::encode(key.verifying_key().to_bytes()),
            name: fields.name,
            version: fields.version,
            source: fields.source,
            licence: fields.licence,
            artifact_sha256: fields.artifact_sha256,
            path: fields.path,
            price_msat: fields.price_msat,
            issued_at: fields.issued_at,
            expires_at: fields.issued_at.saturating_add(LIFETIME_SECS),
            sig: String::new(),
        };
        offer.ensure_size()?;
        offer.check_shape()?;
        offer.sig = hex::encode(key.sign(&offer.digest()?).to_bytes());
        offer.ensure_size()?;
        Ok(offer)
    }

    /// Fixed field order, as in the front-door card; never signs `sig` itself.
    pub fn canonical_json(&self) -> Result<Vec<u8>, CatalogueOfferError> {
        #[derive(Serialize)]
        struct Body<'a> {
            v: u8,
            network: &'a str,
            seller: &'a str,
            name: &'a str,
            version: &'a str,
            source: &'a str,
            licence: &'a str,
            artifact_sha256: &'a str,
            path: &'a str,
            price_msat: u64,
            issued_at: u64,
            expires_at: u64,
        }
        serde_json::to_vec(&Body {
            v: self.v,
            network: &self.network,
            seller: &self.seller,
            name: &self.name,
            version: &self.version,
            source: &self.source,
            licence: &self.licence,
            artifact_sha256: &self.artifact_sha256,
            path: &self.path,
            price_msat: self.price_msat,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
        .map_err(|e| CatalogueOfferError::Malformed(e.to_string()))
    }

    fn digest(&self) -> Result<[u8; 32], CatalogueOfferError> {
        let mut bytes = DOMAIN_V1.to_vec();
        bytes.extend_from_slice(&self.canonical_json()?);
        Ok(*blake3::hash(&bytes).as_bytes())
    }

    /// The signed document as published and served (JSON including `sig`).
    pub fn signed_canonical_bytes(&self) -> Result<Vec<u8>, CatalogueOfferError> {
        serde_json::to_vec(self).map_err(|e| CatalogueOfferError::Malformed(e.to_string()))
    }

    /// Identity of a signed offer: the canonical body followed by the decoded
    /// signature bytes. Never the raw `sig` string, so no spelling of the
    /// signature can give one signed offer two identities.
    pub fn identity_bytes(&self) -> Result<Vec<u8>, CatalogueOfferError> {
        let sig = decode_fixed::<64>(&self.sig).ok_or(CatalogueOfferError::InvalidSignature)?;
        let mut bytes = self.canonical_json()?;
        bytes.extend_from_slice(&sig);
        Ok(bytes)
    }

    pub fn offer_id(&self) -> Result<String, CatalogueOfferError> {
        Ok(hex::encode(
            blake3::hash(&self.identity_bytes()?).as_bytes(),
        ))
    }

    fn ensure_size(&self) -> Result<(), CatalogueOfferError> {
        let size = self.signed_canonical_bytes()?.len();
        if size > MAX_OFFER_BYTES {
            return Err(CatalogueOfferError::TooLarge(size));
        }
        Ok(())
    }

    fn check_shape(&self) -> Result<(), CatalogueOfferError> {
        if self.v != VERSION {
            return Err(CatalogueOfferError::UnsupportedVersion(self.v));
        }
        if !NETWORKS.contains(&self.network.as_str()) {
            return Err(CatalogueOfferError::UnknownNetwork(self.network.clone()));
        }
        if !licence_is_oss(&self.licence) {
            return Err(CatalogueOfferError::LicenceNotOss);
        }
        if self.expires_at <= self.issued_at || self.expires_at - self.issued_at > LIFETIME_SECS {
            return Err(CatalogueOfferError::InvalidLifetime);
        }
        for (field, value) in [("name", &self.name), ("version", &self.version)] {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err(CatalogueOfferError::InvalidField(field));
            }
        }
        if !is_https_url(&self.source) {
            return Err(CatalogueOfferError::InvalidField("source"));
        }
        if decode_fixed::<32>(&self.seller).is_none() {
            return Err(CatalogueOfferError::InvalidKey);
        }
        if decode_fixed::<32>(&self.artifact_sha256).is_none() {
            return Err(CatalogueOfferError::InvalidField("artifact_sha256"));
        }
        if !is_site_page(&self.path) || !self.path.ends_with(".txt") {
            return Err(CatalogueOfferError::InvalidField("path"));
        }
        if self.price_msat < 1_000 {
            return Err(CatalogueOfferError::InvalidField("price_msat"));
        }
        Ok(())
    }

    /// Shape, size, licence and signature, independent of clock and local network.
    pub fn verify_signature(&self) -> Result<(), CatalogueOfferError> {
        self.ensure_size()?;
        self.check_shape()?;
        let key = decode_fixed::<32>(&self.seller).ok_or(CatalogueOfferError::InvalidKey)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| CatalogueOfferError::InvalidKey)?;
        let sig = decode_fixed::<64>(&self.sig).ok_or(CatalogueOfferError::InvalidSignature)?;
        key.verify_strict(&self.digest()?, &Signature::from_bytes(&sig))
            .map_err(|_| CatalogueOfferError::InvalidSignature)
    }

    pub fn verify(&self, now: u64, network: &str) -> Result<(), CatalogueOfferError> {
        self.verify_signature()?;
        if self.network != network {
            return Err(CatalogueOfferError::WrongNetwork {
                offer: self.network.clone(),
                ours: network.into(),
            });
        }
        if self.issued_at > now.saturating_add(MAX_SKEW_SECS) {
            return Err(CatalogueOfferError::NotYetValid);
        }
        if self.expires_at <= now {
            return Err(CatalogueOfferError::Expired(self.expires_at));
        }
        Ok(())
    }

    /// Bound raw input before decoding; unknown and duplicate fields are rejected.
    pub fn parse(text: &str) -> Result<Self, CatalogueOfferError> {
        if text.len() > MAX_OFFER_BYTES {
            return Err(CatalogueOfferError::TooLarge(text.len()));
        }
        let offer: Self = crate::wire_json::from_str(text)
            .map_err(|e| CatalogueOfferError::Malformed(e.to_string()))?;
        offer.ensure_size()?;
        offer.check_shape()?;
        decode_fixed::<64>(&offer.sig).ok_or(CatalogueOfferError::InvalidSignature)?;
        Ok(offer)
    }
}

/// Lowercase hex only: one byte string has exactly one accepted spelling.
fn decode_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

/// Require an absolute HTTPS URL with a host and an optional numeric port.
/// Source URLs are metadata only; issuance and verification never fetch them.
fn is_https_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    if value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (
            host,
            if tail.is_empty() {
                None
            } else if let Some(port) = tail.strip_prefix(':') {
                Some(port)
            } else {
                return false;
            },
        )
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        if !host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }) {
            return false;
        }
        (host, port)
    };
    !host.is_empty()
        && port.is_none_or(|p| {
            !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn fields() -> CatalogueOfferFields {
        CatalogueOfferFields {
            network: "regtest".into(),
            name: "demo".into(),
            version: "1.0.0".into(),
            source: "https://example.org/demo".into(),
            licence: "MIT OR Apache-2.0".into(),
            artifact_sha256: "ab".repeat(32),
            path: "/offer-demo.txt".into(),
            price_msat: 1_000,
            issued_at: NOW,
        }
    }

    fn offer() -> CatalogueOffer {
        CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), fields()).unwrap()
    }

    fn resign(offer: &mut CatalogueOffer, key: &SigningKey) {
        offer.sig = hex::encode(key.sign(&offer.digest().unwrap()).to_bytes());
    }

    #[test]
    fn round_trip_and_stable_signed_id() {
        let identity = NodeIdentity::generate().unwrap().1;
        let offer = CatalogueOffer::issue(&identity, fields()).unwrap();
        offer.verify(NOW + 1, "regtest").unwrap();
        let json = serde_json::to_string_pretty(&offer).unwrap();
        let parsed = CatalogueOffer::parse(&json).unwrap();
        assert_eq!(parsed, offer);
        assert_eq!(parsed.offer_id().unwrap(), offer.offer_id().unwrap());
        assert_eq!(offer.seller, identity.node_id().to_hex());
        let mut identity_bytes = offer.canonical_json().unwrap();
        identity_bytes.extend_from_slice(&hex::decode(&offer.sig).unwrap());
        assert_eq!(offer.identity_bytes().unwrap(), identity_bytes);
        assert_eq!(
            offer.offer_id().unwrap(),
            hex::encode(blake3::hash(&identity_bytes).as_bytes())
        );
        // Compact and pretty documents carry one identity.
        let compact = CatalogueOffer::parse(&serde_json::to_string(&offer).unwrap()).unwrap();
        assert_eq!(compact.offer_id().unwrap(), offer.offer_id().unwrap());
        let mut changed = offer.clone();
        changed.sig = "00".repeat(64);
        assert_ne!(changed.offer_id().unwrap(), offer.offer_id().unwrap());
    }

    #[test]
    fn every_signed_field_is_bound() {
        let original = offer();
        let changes = [
            ("v", serde_json::json!(2)),
            ("network", serde_json::json!("bitcoin")),
            (
                "seller",
                serde_json::json!(hex::encode(
                    SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes()
                )),
            ),
            ("name", serde_json::json!("other")),
            ("version", serde_json::json!("2.0.0")),
            ("source", serde_json::json!("https://example.org/other")),
            ("licence", serde_json::json!("ISC")),
            ("artifact_sha256", serde_json::json!("cd".repeat(32))),
            ("path", serde_json::json!("/other.txt")),
            ("price_msat", serde_json::json!(2_000)),
            ("issued_at", serde_json::json!(NOW - 1)),
            ("expires_at", serde_json::json!(NOW + 100)),
            ("sig", serde_json::json!("00".repeat(64))),
        ];
        for (field, value) in changes {
            let mut json = serde_json::to_value(&original).unwrap();
            json[field] = value;
            let tampered: CatalogueOffer = serde_json::from_value(json).unwrap();
            assert!(tampered.verify(NOW, "regtest").is_err(), "{field}");
        }
    }

    #[test]
    fn another_key_cannot_sign_for_seller() {
        let mut forged = offer();
        resign(&mut forged, &SigningKey::from_bytes(&[9; 32]));
        assert_eq!(
            forged.verify_signature(),
            Err(CatalogueOfferError::InvalidSignature)
        );
    }

    #[test]
    fn licence_gate_runs_at_issue_and_verification() {
        let key = SigningKey::from_bytes(&[7; 32]);
        for licence in [
            "",
            "proprietary",
            "LicenseRef-demo",
            "MIT OR proprietary",
            "(MIT)",
            "MIT AND (ISC)",
            "MIT WITH exception",
            "MIT or ISC",
            "MIT  OR ISC",
            "MIT OR",
            " MIT",
            "MIT\nOR ISC",
        ] {
            let mut f = fields();
            f.licence = licence.into();
            assert_eq!(
                CatalogueOffer::issue_with_key(&key, f),
                Err(CatalogueOfferError::LicenceNotOss),
                "{licence}"
            );
            // Sign directly to exercise verification independently of issuance.
            let mut forged = offer();
            forged.licence = licence.into();
            resign(&mut forged, &key);
            assert_eq!(
                forged.verify(NOW, "regtest"),
                Err(CatalogueOfferError::LicenceNotOss),
                "{licence}"
            );
        }
        for licence in OSS_LICENCES
            .iter()
            .copied()
            .chain(["MIT OR Apache-2.0", "MIT AND ISC OR Zlib"])
        {
            let mut f = fields();
            f.licence = licence.into();
            CatalogueOffer::issue_with_key(&key, f)
                .unwrap()
                .verify(NOW, "regtest")
                .unwrap();
        }
    }

    #[test]
    fn clock_and_network_checks() {
        let offer = offer();
        assert_eq!(
            offer.verify(offer.expires_at, "regtest"),
            Err(CatalogueOfferError::Expired(offer.expires_at))
        );
        assert_eq!(
            offer.verify(NOW - MAX_SKEW_SECS - 1, "regtest"),
            Err(CatalogueOfferError::NotYetValid)
        );
        assert!(matches!(
            offer.verify(NOW, "bitcoin"),
            Err(CatalogueOfferError::WrongNetwork { .. })
        ));
        offer.verify_signature().unwrap();
    }

    #[test]
    fn size_and_unknown_fields_are_refused() {
        let original = offer();
        let mut json = serde_json::to_value(&original).unwrap();
        json["extra"] = serde_json::json!(true);
        assert!(CatalogueOffer::parse(&json.to_string()).is_err());
        assert!(matches!(
            CatalogueOffer::parse(&" ".repeat(MAX_OFFER_BYTES + 1)),
            Err(CatalogueOfferError::TooLarge(_))
        ));
        let mut oversized = original;
        oversized.name = "x".repeat(MAX_OFFER_BYTES);
        assert!(matches!(
            oversized.verify_signature(),
            Err(CatalogueOfferError::TooLarge(_))
        ));
        let mut f = fields();
        f.name = "x".repeat(MAX_OFFER_BYTES);
        assert!(matches!(
            CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), f),
            Err(CatalogueOfferError::TooLarge(_))
        ));
    }

    #[test]
    fn invalid_fields_are_refused() {
        for path in [
            "offer.txt",
            "/offer.md",
            "/.offer.txt",
            "/nested/offer.txt",
            "/../offer.txt",
            "/offer%2e.txt",
        ] {
            let mut f = fields();
            f.path = path.into();
            assert!(
                CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), f).is_err(),
                "{path}"
            );
        }
        for source in [
            "http://example.org/demo",
            "https://",
            "https:///demo",
            "https://example.org/ bad",
            "https://example.org:bad/demo",
        ] {
            let mut f = fields();
            f.source = source.into();
            assert!(
                CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), f).is_err(),
                "{source}"
            );
        }
        let mut f = fields();
        f.price_msat = 999;
        assert!(CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), f).is_err());
        let mut f = fields();
        f.artifact_sha256 = "zz".repeat(32);
        assert!(CatalogueOffer::issue_with_key(&SigningKey::from_bytes(&[7; 32]), f).is_err());
    }

    #[test]
    fn uppercase_hex_in_sig_seller_or_artifact_is_refused_at_parse() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut sig = offer();
        sig.sig = sig.sig.to_ascii_uppercase();
        let mut seller = offer();
        seller.seller = seller.seller.to_ascii_uppercase();
        resign(&mut seller, &key);
        let mut sha = offer();
        sha.artifact_sha256 = sha.artifact_sha256.to_ascii_uppercase();
        resign(&mut sha, &key);
        for (flipped, error) in [
            (sig, CatalogueOfferError::InvalidSignature),
            (seller, CatalogueOfferError::InvalidKey),
            (sha, CatalogueOfferError::InvalidField("artifact_sha256")),
        ] {
            let text = serde_json::to_string(&flipped).unwrap();
            assert_eq!(CatalogueOffer::parse(&text).unwrap_err(), error);
            assert_eq!(flipped.verify(NOW + 1, "regtest").unwrap_err(), error);
        }
        // One flipped letter is enough.
        let mut one = offer();
        let at = one.sig.find(|c: char| c.is_ascii_alphabetic()).unwrap();
        let upper = one.sig[at..=at].to_ascii_uppercase();
        one.sig.replace_range(at..=at, &upper);
        assert_eq!(one.offer_id(), Err(CatalogueOfferError::InvalidSignature));
        assert_eq!(
            CatalogueOffer::parse(&serde_json::to_string(&one).unwrap()),
            Err(CatalogueOfferError::InvalidSignature)
        );
        let mut f = fields();
        f.artifact_sha256 = "AB".repeat(32);
        assert_eq!(
            CatalogueOffer::issue_with_key(&key, f).unwrap_err(),
            CatalogueOfferError::InvalidField("artifact_sha256")
        );
    }
}
