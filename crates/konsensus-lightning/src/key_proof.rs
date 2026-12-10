//! Lightning key proofs: the Lightning node key names its identity.
//!
//! The identity binding (`konsensus_core::lightning_binding`) is the identity
//! key's signature over a Lightning key. It says "this identity claims that
//! key", and any identity can claim any key, including a key someone else
//! holds. A key proof is the other direction: the Lightning node key's own
//! signature over a domain-separated statement naming one identity. Only the
//! holder of the Lightning key can make it, and it names exactly one identity,
//! so it cannot be replayed by another identity that claims the same key.
//!
//! A node records a peer's key as proven only when both hold for the same key:
//! the identity binding verifies and the key proof verifies for that identity.
//! The proof changes nothing about paying a contact; it is recorded for rules
//! that must know the key's holder agrees, such as accepting route hints a
//! contact describes into its own node.
//!
//! The signature uses the Lightning signed-message format (zbase32 of a
//! recoverable ECDSA signature over a double SHA-256 of
//! `"Lightning Signed Message:" || message`), which the embedded node's
//! `sign_message` produces. The signed message is [`signable_bytes`].
//!
//! Like the binding, v1 carries no freshness. It relies on arriving only over
//! the peer's own authenticated session and is kept in memory only.

use std::str::FromStr;

use bitcoin::secp256k1::PublicKey;
use konsensus_core::lightning_binding::{canonical_ln_pubkey, BindingError, LN_PUBKEY_HEX_LEN};
use konsensus_core::types::NodeId;

/// Domain-separation tag prefixed to the signed bytes. Distinct from the
/// binding's tag, so neither statement can stand for the other.
pub const DOMAIN_V1: &[u8] = b"bitsov-lightning-key-proof/v1\0";

/// Length of the signed bytes: tag, 32-byte node id, 66-byte hex key.
pub const SIGNED_LEN: usize = DOMAIN_V1.len() + 32 + LN_PUBKEY_HEX_LEN;

/// The bytes the Lightning node key signs: tag, identity node id, canonical
/// (lowercase) hex Lightning key.
pub fn signable_bytes(node_id: &NodeId, ln_pubkey: &str) -> Result<Vec<u8>, BindingError> {
    let key = canonical_ln_pubkey(ln_pubkey)?;
    let mut out = Vec::with_capacity(SIGNED_LEN);
    out.extend_from_slice(DOMAIN_V1);
    out.extend_from_slice(node_id.as_bytes());
    out.extend_from_slice(key.as_bytes());
    debug_assert_eq!(out.len(), SIGNED_LEN);
    Ok(out)
}

/// `secret`'s proof naming `node_id`, for the Lightning key `ln_pubkey`
/// that `secret` is the key of. A node's backend signs through
/// `LightningProvider::sign_message` instead; this is for keys held here.
pub fn sign(secret: &bitcoin::secp256k1::SecretKey, node_id: &NodeId, ln_pubkey: &str) -> Result<String, BindingError> {
    Ok(lightning::util::message_signing::sign(&signable_bytes(node_id, ln_pubkey)?, secret))
}

/// Whether `proof` is `ln_pubkey`'s signature naming `node_id`.
///
/// False for an empty, malformed or non-verifying proof, a malformed key, or
/// a proof made for any other identity or key.
pub fn verify(node_id: &NodeId, ln_pubkey: &str, proof: &str) -> bool {
    if proof.is_empty() {
        return false;
    }
    let Ok(message) = signable_bytes(node_id, ln_pubkey) else { return false };
    let Ok(key) = canonical_ln_pubkey(ln_pubkey) else { return false };
    let Ok(public_key) = PublicKey::from_str(&key) else { return false };
    lightning::util::message_signing::verify(&message, proof, &public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use konsensus_core::identity::NodeIdentity;

    fn ln_key(secret: u8) -> (SecretKey, String) {
        let sk = SecretKey::from_slice(&[secret; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&Secp256k1::new(), &sk);
        (sk, pk.to_string())
    }

    fn identity() -> NodeId {
        *NodeIdentity::generate().unwrap().1.node_id()
    }

    fn prove(sk: &SecretKey, node_id: &NodeId, ln_pubkey: &str) -> String {
        sign(sk, node_id, ln_pubkey).unwrap()
    }

    /// The exact bytes a Lightning node key signs, pinned so an independent
    /// implementation can produce the same statement.
    #[test]
    fn golden_vector_of_the_signed_bytes() {
        let node_id = NodeId::from_bytes([0x11; 32]);
        let ln_pubkey = format!("02{}", "AB".repeat(32));
        let bytes = signable_bytes(&node_id, &ln_pubkey).unwrap();
        assert_eq!(bytes.len(), SIGNED_LEN);
        assert_eq!(
            hex::encode(&bytes),
            concat!(
                // "bitsov-lightning-key-proof/v1\0"
                "626974736f762d6c696768746e696e672d6b65792d70726f6f662f763100",
                // identity node id
                "1111111111111111111111111111111111111111111111111111111111111111",
                // lowercase hex of the Lightning key, as ASCII
                "3032",
                "6162616261626162616261626162616261626162616261626162616261626162",
                "6162616261626162616261626162616261626162616261626162616261626162",
            )
        );
        // Not the binding's statement: the tags differ.
        assert_ne!(DOMAIN_V1, konsensus_core::lightning_binding::DOMAIN_V1);
    }

    /// The signature format is the Lightning signed-message one: a fixed key
    /// signing the golden bytes gives this exact zbase32 string (RFC 6979).
    #[test]
    fn golden_vector_of_a_proof() {
        let (sk, ln_pubkey) = ln_key(0x01);
        let node_id = NodeId::from_bytes([0x11; 32]);
        let proof = prove(&sk, &node_id, &ln_pubkey);
        assert_eq!(proof, GOLDEN_PROOF);
        assert!(verify(&node_id, &ln_pubkey, GOLDEN_PROOF));
    }

    const GOLDEN_PROOF: &str = "rbx5kobs9oafsesipsftn1usksaxci4sfmj8q9eqfiaco1qwngbwk1ghr35h4jr75g75mjb5xpdtmgz8ikfarbaijkdrfc8n4sjys8m3";

    #[test]
    fn a_proof_by_the_key_for_this_identity_verifies() {
        let (sk, ln_pubkey) = ln_key(0x02);
        let node_id = identity();
        let proof = prove(&sk, &node_id, &ln_pubkey);
        assert!(verify(&node_id, &ln_pubkey, &proof));
        // Case of the advertised key is not part of the statement.
        assert!(verify(&node_id, &ln_pubkey.to_ascii_uppercase(), &proof));
    }

    #[test]
    fn a_missing_proof_does_not_verify() {
        let (_, ln_pubkey) = ln_key(0x03);
        assert!(!verify(&identity(), &ln_pubkey, ""));
        assert!(!verify(&identity(), &ln_pubkey, "not zbase32 at all!"));
    }

    /// A proof names one identity: shown by another identity, it fails, so an
    /// identity that claims a victim's key cannot replay the victim's proof.
    #[test]
    fn a_proof_replayed_by_another_identity_does_not_verify() {
        let (sk, ln_pubkey) = ln_key(0x04);
        let (victim, attacker) = (identity(), identity());
        let proof = prove(&sk, &victim, &ln_pubkey);
        assert!(verify(&victim, &ln_pubkey, &proof));
        assert!(!verify(&attacker, &ln_pubkey, &proof));
    }

    /// Signed by another Lightning key, for this identity: not this key's proof.
    #[test]
    fn a_proof_by_another_key_does_not_verify() {
        let (other_sk, _) = ln_key(0x05);
        let (_, ln_pubkey) = ln_key(0x06);
        let node_id = identity();
        let proof = prove(&other_sk, &node_id, &ln_pubkey);
        assert!(!verify(&node_id, &ln_pubkey, &proof));
    }

    /// The identity binding's signature, or a proof over the binding's bytes,
    /// is never a key proof.
    #[test]
    fn a_signature_over_other_bytes_does_not_verify() {
        let (sk, ln_pubkey) = ln_key(0x07);
        let node_id = identity();
        let binding_bytes = konsensus_core::lightning_binding::signable_bytes(&node_id, &ln_pubkey).unwrap();
        let over_binding = lightning::util::message_signing::sign(&binding_bytes, &sk);
        assert!(!verify(&node_id, &ln_pubkey, &over_binding));
        let mut tampered = prove(&sk, &node_id, &ln_pubkey).into_bytes();
        tampered[20] = if tampered[20] == b'y' { b'b' } else { b'y' };
        assert!(!verify(&node_id, &ln_pubkey, std::str::from_utf8(&tampered).unwrap()));
    }

    #[test]
    fn a_malformed_key_does_not_verify() {
        let (sk, ln_pubkey) = ln_key(0x08);
        let node_id = identity();
        let proof = prove(&sk, &node_id, &ln_pubkey);
        assert!(!verify(&node_id, &ln_pubkey[..64], &proof));
        assert!(!verify(&node_id, &format!("04{}", &ln_pubkey[2..]), &proof));
    }
}
