//! Seals on the records in the pairing store that hold device approvals
//! back: the owner key history (its pause) and the ledger of each budget an
//! owner device approved.
//!
//! Those records live in an ordinary file, and the controls they carry would
//! mean nothing if an edit to that file could take them out. Each record
//! carries a keyed hash made with a key derived from the owner key (see
//! `OwnerApprovalKey::state_seal_key`), which the node holds only on a start
//! that unlocked the seed. A start with that key checks every seal before it
//! changes anything in the store, and seals what it writes. A record whose
//! seal does not hold fails closed: the owner key pause runs in full again,
//! and a device-approved budget is dropped (its windows authorize nothing
//! more; the owner approves a new one).
//!
//! A start without the key writes the records unsealed or with the seal they
//! had: if it changed them, the next start with the key treats them as
//! edited. Whoever holds the disk and the password can make the key, as they
//! can open the wallet; the seals stop edits by anyone else.
use serde::Serialize;

/// The sealing key a start holds.
pub type StateSealKey = zeroize::Zeroizing<[u8; 32]>;

fn digest(key: &[u8; 32], domain: &str, value: &impl Serialize) -> blake3::Hash {
    // A canonical form: `serde_json::Value` keeps object keys sorted, so a
    // map written in one order and read back in another seals the same.
    let canonical = serde_json::to_value(value)
        .and_then(|v| serde_json::to_vec(&v))
        .unwrap_or_default();
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(domain.as_bytes());
    hasher.update(&[0]);
    hasher.update(&canonical);
    hasher.finalize()
}

/// The seal of `value` in `domain`, as hex.
pub(super) fn seal(key: &[u8; 32], domain: &str, value: &impl Serialize) -> String {
    digest(key, domain, value).to_hex().to_string()
}

/// Whether `seal` is the seal of `value` in `domain`. Compared in constant
/// time; a missing or malformed seal never holds.
pub(super) fn holds(key: &[u8; 32], domain: &str, value: &impl Serialize, seal: Option<&str>) -> bool {
    seal.and_then(|s| blake3::Hash::from_hex(s).ok())
        .is_some_and(|given| given == digest(key, domain, value))
}
