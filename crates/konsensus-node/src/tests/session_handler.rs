use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use konsensus_storage::{OnboardingStateRecord, Storage};
use sha2::Digest;
use std::time::Duration;
use tracing_subscriber::layer::SubscriberExt;

fn test_peer_id() -> NodeId {
    NodeId::from_bytes([1u8; 32])
}

fn valid_ln_pubkey() -> String {
    "02abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab".into()
}

fn identity_from_mnemonic(mnemonic: &str) -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::from_mnemonic(mnemonic, "").expect("valid mnemonic"))
}

fn onboarding_state_for(peer_id: NodeId, step: &str) -> OnboardingStateRecord {
    OnboardingStateRecord {
        invite_id: None,
        inviter_pubkey: Some(*peer_id.as_bytes()),
        inviter_ln_pubkey: None,
        current_step: step.into(),
        tier: Some("light".into()),
        funding_address: None,
        funding_amount_sats_required: None,
        funding_amount_sats_received: 0,
        last_poll_at: None,
        funding_evidence: None,
    }
}

#[tokio::test]
async fn e2ee_self_heal_targets_missing_or_receiver_only_sessions() {
    let alice = identity_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    );
    let bob = identity_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
    let alice_mgr = SessionManager::new(Arc::clone(&alice));
    let bob_mgr = SessionManager::new(Arc::clone(&bob));

    assert!(
        e2ee_needs_self_heal(&alice_mgr, bob.node_id()).await,
        "missing peer session must be self-heal eligible"
    );

    let bob_bundle = bob_mgr.prekey_bundle().await;
    let init = alice_mgr
        .initiate_session(bob.node_id(), &bob_bundle)
        .await
        .unwrap();
    bob_mgr
        .accept_session(alice.node_id(), &init)
        .await
        .unwrap();

    assert!(
        e2ee_needs_self_heal(&alice_mgr, bob.node_id()).await,
        "an initiator the peer has not confirmed keeps asking"
    );
    assert!(alice_mgr.confirm_session(bob.node_id()).await);
    assert!(
        !e2ee_needs_self_heal(&alice_mgr, bob.node_id()).await,
        "initiator with a confirmed sending chain should not churn"
    );
    assert!(
        e2ee_needs_self_heal(&bob_mgr, alice.node_id()).await,
        "responder without RatchetInit still needs self-heal"
    );
}

#[tokio::test]
async fn onboarding_progress_events() {
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(8);
    let peer_id = test_peer_id();
    storage
        .upsert_onboarding_state(&onboarding_state_for(peer_id, "connecting"))
        .await
        .unwrap();
    funding_poll::emit_progress_step(
        &storage,
        &ws_tx,
        &peer_id,
        "noise_connected",
        "Secure transport connected",
    )
    .await
    .unwrap();
    let evt = ws_rx.recv().await.unwrap();
    assert_eq!(evt.event_type, "onboarding_progress");
    assert_eq!(evt.status, "noise_connected");
}

#[tokio::test]
async fn progress_event_persisted_and_replayable() {
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let (ws_tx, _ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(8);
    let peer_id = test_peer_id();
    storage
        .upsert_onboarding_state(&onboarding_state_for(peer_id, "connecting"))
        .await
        .unwrap();
    funding_poll::emit_progress_step(
        &storage,
        &ws_tx,
        &peer_id,
        "waiting_for_inviter_channel",
        "Waiting for inviter channel",
    )
    .await
    .unwrap();
    let state = storage.get_onboarding_state().await.unwrap().unwrap();
    assert_eq!(state.current_step, "waiting_for_inviter_channel");
}

type PeerLnKeys = Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>>;

fn empty_peer_ln_keys() -> PeerLnKeys {
    Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

fn signing_peer() -> (NodeIdentity, NodeId) {
    let (_, identity) = NodeIdentity::generate().unwrap();
    let id = *identity.node_id();
    (identity, id)
}

#[tokio::test]
async fn lightning_info_stores_identity_signed_pubkey() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();

    let verified =
        handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    assert_eq!(verified.as_deref(), Some(valid_ln_pubkey().as_str()));
    let map = pubkeys.lock().await;
    assert_eq!(map[&peer_id], PeerLightningKey::Verified(valid_ln_pubkey()));
}

/// A Lightning key pair for key proofs: (secret, compressed hex pubkey).
fn proving_ln_key(secret: u8) -> (bitcoin::secp256k1::SecretKey, String) {
    let sk = bitcoin::secp256k1::SecretKey::from_slice(&[secret; 32]).unwrap();
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk);
    (sk, pk.to_string())
}

/// `key`'s proof that it names `named`.
fn key_proof_for(sk: &bitcoin::secp256k1::SecretKey, named: &NodeId, key: &str) -> String {
    key_proof::sign(sk, named, key).unwrap()
}

type PeerLnProofs = Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>>;

/// Announce `key` from `identity` with `proof`; the key recorded as proven, if any.
async fn announce_proven(identity: &NodeIdentity, key: &str, proof: &str, pubkeys: &PeerLnKeys, proofs: &PeerLnProofs) -> Option<String> {
    let sig = lightning_binding::sign(identity, key).unwrap();
    let verified = handle_lightning_info_received(identity.node_id(), key, &sig, proof, pubkeys, proofs).await;
    assert_eq!(verified.as_deref(), Some(key), "the identity binding is accepted whatever the proof");
    proofs.lock().await.get(identity.node_id()).cloned()
}

#[tokio::test]
async fn lightning_info_with_a_key_proof_for_this_identity_is_recorded_as_proven() {
    let (identity, peer_id) = signing_peer();
    let (sk, key) = proving_ln_key(0x21);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let proof = key_proof_for(&sk, &peer_id, &key);
    assert_eq!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await, Some(key.clone()));
    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Verified(key));
}

#[tokio::test]
async fn lightning_info_without_a_key_proof_is_bound_but_not_proven() {
    let (identity, _) = signing_peer();
    let (_, key) = proving_ln_key(0x22);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    assert_eq!(announce_proven(&identity, &key, "", &pubkeys, &proofs).await, None);
}

/// The key's holder named another identity: the announcing identity may claim
/// the key (its binding verifies) but is not recorded as its proven holder.
#[tokio::test]
async fn lightning_info_with_a_key_proof_naming_another_identity_is_not_proven() {
    let (identity, _) = signing_peer();
    let (_, other) = signing_peer();
    let (sk, key) = proving_ln_key(0x23);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let proof = key_proof_for(&sk, &other, &key);
    assert_eq!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await, None);
}

/// An identity that claims a victim's Lightning key and replays the victim's
/// own proof gets no proof; the victim's proof stands for the victim only.
#[tokio::test]
async fn lightning_info_replaying_another_identitys_key_proof_is_not_proven() {
    let (victim, victim_id) = signing_peer();
    let (attacker, attacker_id) = signing_peer();
    let (sk, key) = proving_ln_key(0x24);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let victims_proof = key_proof_for(&sk, &victim_id, &key);
    assert_eq!(announce_proven(&victim, &key, &victims_proof, &pubkeys, &proofs).await, Some(key.clone()));
    assert_eq!(announce_proven(&attacker, &key, &victims_proof, &pubkeys, &proofs).await, None);
    let proofs = proofs.lock().await;
    assert_eq!(proofs.get(&victim_id), Some(&key), "the victim's proof is untouched");
    assert!(!proofs.contains_key(&attacker_id));
}

/// A proof by another Lightning key, or a proof of another key, is not this
/// key's proof.
#[tokio::test]
async fn lightning_info_with_a_proof_by_or_for_another_key_is_not_proven() {
    let (identity, peer_id) = signing_peer();
    let (other_sk, other_key) = proving_ln_key(0x25);
    let (_, key) = proving_ln_key(0x26);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let by_other_key = key_proof_for(&other_sk, &peer_id, &key);
    assert_eq!(announce_proven(&identity, &key, &by_other_key, &pubkeys, &proofs).await, None);
    let of_other_key = key_proof_for(&other_sk, &peer_id, &other_key);
    assert_eq!(announce_proven(&identity, &key, &of_other_key, &pubkeys, &proofs).await, None);
}

/// A later announcement of another key without that key's proof drops the
/// earlier proof, and an unpayable one (unsigned, bad binding, malformed key)
/// drops it too.
#[tokio::test]
async fn a_key_change_or_an_unpayable_announcement_drops_the_earlier_proof() {
    let (identity, peer_id) = signing_peer();
    let (sk, key) = proving_ln_key(0x27);
    let (_, rotated) = proving_ln_key(0x28);
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let proof = key_proof_for(&sk, &peer_id, &key);
    assert!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await.is_some());
    // Rotated to another key with the old key's proof: not proven.
    assert_eq!(announce_proven(&identity, &rotated, &proof, &pubkeys, &proofs).await, None);
    for unpayable in [(key.as_str(), Vec::new()), (key.as_str(), vec![0u8; 64]), ("02abcdef", lightning_binding::sign(&identity, &key).unwrap())] {
        assert!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await.is_some());
        handle_lightning_info_received(&peer_id, unpayable.0, &unpayable.1, &proof, &pubkeys, &proofs).await;
        assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Unsigned);
        assert!(!proofs.lock().await.contains_key(&peer_id), "an unpayable announcement leaves no proof");
    }
    // A key change with no proof at all drops it too.
    assert!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await.is_some());
    assert_eq!(announce_proven(&identity, &rotated, "", &pubkeys, &proofs).await, None);
}

/// The same proven key announced again without a proof, or with one that does
/// not verify, keeps the proof: one failed signature on the holder's side
/// (its 1 s route hop refresh) must not unprove the key.
#[tokio::test]
async fn an_unproven_announcement_of_the_same_proven_key_keeps_the_proof() {
    let (identity, peer_id) = signing_peer();
    let (sk, key) = proving_ln_key(0x2b);
    let (_, other) = signing_peer();
    let (pubkeys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let proof = key_proof_for(&sk, &peer_id, &key);
    assert_eq!(announce_proven(&identity, &key, &proof, &pubkeys, &proofs).await, Some(key.clone()));
    assert_eq!(announce_proven(&identity, &key, "", &pubkeys, &proofs).await, Some(key.clone()), "no proof");
    let naming_other = key_proof_for(&sk, &other, &key);
    assert_eq!(announce_proven(&identity, &key, &naming_other, &pubkeys, &proofs).await, Some(key.clone()), "a proof that does not verify");
    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Verified(key));
}

/// We send our backend's signature as our proof only when it verifies for
/// the key we advertise.
#[test]
fn our_key_proof_is_sent_only_when_it_verifies_for_our_key() {
    let (_, node_id) = signing_peer();
    let (sk, key) = proving_ln_key(0x29);
    let (other_sk, _) = proving_ln_key(0x2a);
    let good = key_proof_for(&sk, &node_id, &key);
    assert_eq!(checked_key_proof(&node_id, &key, Some(good.clone())), good);
    assert_eq!(checked_key_proof(&node_id, &key, Some(key_proof_for(&other_sk, &node_id, &key))), "");
    assert_eq!(checked_key_proof(&node_id, &key, None), "");
}

#[tokio::test]
async fn lightning_info_unsigned_is_recorded_but_never_verified() {
    // An older peer advertises its key without a signature: the entry says so
    // and the key is not handed to the inviter record or auto-channel opener.
    let peer_id = test_peer_id();
    let pubkeys = empty_peer_ln_keys();

    let verified =
        handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &[], "", &pubkeys, &Default::default()).await;

    assert!(verified.is_none());
    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Unsigned);
}

#[tokio::test]
async fn lightning_info_unsigned_replaces_earlier_verified_binding() {
    // A peer that stops signing (downgrade) is no longer paid at the old key.
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &[], "", &pubkeys, &Default::default()).await;

    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Unsigned);
}

#[tokio::test]
async fn lightning_info_rejects_tampered_signature() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let mut sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    sig[3] ^= 0x80;

    let verified =
        handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    assert!(verified.is_none());
    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_rejects_signature_for_a_different_key() {
    // A valid signature over one key does not vouch for another (mismatch).
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let other = "03abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab";
    let sig = lightning_binding::sign(&identity, other).unwrap();

    let verified =
        handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    assert!(verified.is_none());
    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_rejects_signature_by_another_identity() {
    // Signed by someone who is not the connected peer.
    let (other_identity, _) = signing_peer();
    let peer_id = test_peer_id();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&other_identity, &valid_ln_pubkey()).unwrap();

    let verified =
        handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    assert!(verified.is_none());
    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_bad_signature_replaces_previous_binding_with_unsigned() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &sig, "", &pubkeys, &Default::default()).await;

    let other = "03abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab";
    let mut bad = lightning_binding::sign(&identity, other).unwrap();
    bad[0] ^= 0x01;
    handle_lightning_info_received(&peer_id, other, &bad, "", &pubkeys, &Default::default()).await;

    // The peer's own session announced a key we cannot accept: it no longer
    // stands behind the verified one, so neither key is paid.
    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Unsigned);
}

#[tokio::test]
async fn lightning_info_rejects_short_pubkey() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();

    handle_lightning_info_received(&peer_id, "02abcdef", &sig, "", &pubkeys, &Default::default()).await;

    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_rejects_wrong_prefix() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();

    // Starts with 04 (uncompressed) — invalid.
    let bad_pk = "04abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab";
    handle_lightning_info_received(&peer_id, bad_pk, &sig, "", &pubkeys, &Default::default()).await;

    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_rejects_invalid_hex() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let sig = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();

    // Correct length but contains non-hex character 'zz'.
    let bad_pk = "02abcdef1234567890abcdef1234567890abcdef1234567890abcdef123456zzab";
    handle_lightning_info_received(&peer_id, bad_pk, &sig, "", &pubkeys, &Default::default()).await;

    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_malformed_unsigned_key_is_recorded_unpayable() {
    // A malformed key, signed or not, is recorded as unpayable rather than absent.
    let peer_id = test_peer_id();
    let pubkeys = empty_peer_ln_keys();

    handle_lightning_info_received(&peer_id, "02abcdef", &[], "", &pubkeys, &Default::default()).await;

    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Unsigned),
        "a key we could not accept is recorded as unpayable, never left absent (absent means the unbound invoice path)"
    );
}

#[tokio::test]
async fn lightning_info_rotation_with_new_signature_updates_binding() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();

    let pk1 = "02abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab";
    let pk2 = "03abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678ab";

    let sig1 = lightning_binding::sign(&identity, pk1).unwrap();
    handle_lightning_info_received(&peer_id, pk1, &sig1, "", &pubkeys, &Default::default()).await;
    assert_eq!(
        pubkeys.lock().await[&peer_id],
        PeerLightningKey::Verified(pk1.into())
    );

    // Peer moves to a new Lightning node and signs the new key: binding follows.
    let sig2 = lightning_binding::sign(&identity, pk2).unwrap();
    handle_lightning_info_received(&peer_id, pk2, &sig2, "", &pubkeys, &Default::default()).await;
    assert_eq!(
        pubkeys.lock().await[&peer_id],
        PeerLightningKey::Verified(pk2.into())
    );

    // The old signature does not vouch for the new key (mismatch): the peer's
    // latest announcement is not accepted, so it is not paid at either key.
    handle_lightning_info_received(&peer_id, pk2, &sig1, "", &pubkeys, &Default::default()).await;
    assert_eq!(pubkeys.lock().await[&peer_id], PeerLightningKey::Unsigned);

    // Policy: the latest announcement that verifies wins. A complete earlier
    // announcement (old key with its own signature) is still a key this
    // identity signed, so it is accepted again. Announcements only travel
    // over the peer's own authenticated session, so this is the peer moving
    // back, not a third party rolling it back; the binding carries no
    // freshness and claims none.
    handle_lightning_info_received(&peer_id, pk1, &sig1, "", &pubkeys, &Default::default()).await;
    assert_eq!(
        pubkeys.lock().await[&peer_id],
        PeerLightningKey::Verified(pk1.into())
    );
}

#[tokio::test]
async fn lightning_info_stores_canonical_lowercase_key() {
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let upper = valid_ln_pubkey().to_ascii_uppercase();
    let sig = lightning_binding::sign(&identity, &upper).unwrap();

    let verified = handle_lightning_info_received(&peer_id, &upper, &sig, "", &pubkeys, &Default::default()).await;

    assert_eq!(verified.as_deref(), Some(valid_ln_pubkey().as_str()));
}

// ── Invoice response handler tests ──────────────────────────

#[tokio::test]
async fn invoice_response_delivers_to_waiting_sender() {
    let peer_id = test_peer_id();
    let request_id = "req-001".to_string();

    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    map.lock().await.insert(request_id.clone(), tx);

    handle_invoice_response(
        &peer_id,
        &request_id,
        "lnbc100n1...".to_string(),
        "abc123hash".to_string(),
        None,
        &map,
    )
    .await;

    let data = rx.await.unwrap().unwrap();
    assert_eq!(data.bolt11, "lnbc100n1...");
    assert_eq!(data.payment_hash, "abc123hash");
    // Request should be removed from map
    assert!(map.lock().await.is_empty());
}

#[tokio::test]
async fn invoice_response_unknown_request_id_is_noop() {
    let peer_id = test_peer_id();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));

    // No request registered — should log warning but not panic
    handle_invoice_response(
        &peer_id,
        "nonexistent",
        "lnbc100n1...".to_string(),
        "hash".to_string(),
        None,
        &map,
    )
    .await;

    assert!(map.lock().await.is_empty());
}

#[tokio::test]
async fn invoice_response_dropped_receiver_is_handled() {
    let peer_id = test_peer_id();
    let request_id = "req-dropped".to_string();

    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    map.lock().await.insert(request_id.clone(), tx);

    // Drop the receiver to simulate timeout on compose side
    drop(rx);

    // Should not panic — sender.send() returns Err but is handled
    handle_invoice_response(
        &peer_id,
        &request_id,
        "lnbc100n1...".to_string(),
        "hash".to_string(),
        None,
        &map,
    )
    .await;

    // Request should still be removed from map
    assert!(map.lock().await.is_empty());
}

#[tokio::test]
async fn invoice_error_drops_sender_channel() {
    let request_id = "req-error".to_string();
    let peer_id = test_peer_id();

    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    map.lock().await.insert(request_id.clone(), tx);

    handle_invoice_error_received(&peer_id, &request_id, "invoice failed", true, &map).await;

    // Receiver should get Err (channel closed)
    assert!(rx.await.unwrap().is_err());
    assert!(map.lock().await.is_empty());
}

#[tokio::test]
async fn unprivileged_invoice_error_does_not_drop_sender_channel() {
    let request_id = "req-error-unprivileged".to_string();
    let peer_id = test_peer_id();

    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    map.lock().await.insert(request_id.clone(), tx);

    assert!(
        handle_invoice_error_received(&peer_id, &request_id, "attacker-forged error", false, &map)
            .await
    );

    let sender = map
        .lock()
        .await
        .remove(&request_id)
        .expect("unprivileged invoice error must not remove pending request");
    assert!(
        sender
            .send(Ok(InvoiceResponseData {
                payee_binding: None,
                recipient: peer_id,
                bolt11: "lnbc100n1...".to_string(),
                payment_hash: "hash".to_string(),
            }))
            .is_ok(),
        "receiver should still be open after unprivileged invoice error"
    );
    assert!(rx.await.is_ok());
}

#[tokio::test]
async fn unprivileged_refusal_of_a_request_sent_to_that_peer_ends_it() {
    // The sender learns "admission required" from a recipient that never paid
    // us — but only for a request it actually sent to that recipient.
    let request_id = uuid::Uuid::new_v4().to_string();
    let peer_id = test_peer_id();
    let binding = konsensus_api::invoice_refusal::bind(&request_id, peer_id);

    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    map.lock().await.insert(request_id.clone(), tx);

    handle_invoice_error_received(
        &peer_id,
        &request_id,
        konsensus_api::invoice_refusal::ADMISSION_REQUIRED,
        false,
        &map,
    )
    .await;

    assert!(
        rx.await.unwrap().is_err(),
        "the pending request ends at once"
    );
    assert!(map.lock().await.is_empty());
    assert_eq!(
        binding.finish().as_deref(),
        Some(konsensus_api::invoice_refusal::ADMISSION_REQUIRED),
        "the compose that asked reads the reason"
    );
}

#[tokio::test]
async fn invoice_response_concurrent_requests_isolated() {
    let peer_id = test_peer_id();
    let map: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));

    let (tx1, rx1) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    let (tx2, rx2) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    map.lock().await.insert("req-1".to_string(), tx1);
    map.lock().await.insert("req-2".to_string(), tx2);

    // Deliver response to req-2 first
    handle_invoice_response(
        &peer_id,
        "req-2",
        "bolt11-for-2".to_string(),
        "hash-2".to_string(),
        None,
        &map,
    )
    .await;

    // Deliver response to req-1 second
    handle_invoice_response(
        &peer_id,
        "req-1",
        "bolt11-for-1".to_string(),
        "hash-1".to_string(),
        None,
        &map,
    )
    .await;

    let data1 = rx1.await.unwrap().unwrap();
    let data2 = rx2.await.unwrap().unwrap();
    assert_eq!(data1.bolt11, "bolt11-for-1");
    assert_eq!(data2.bolt11, "bolt11-for-2");
    assert!(map.lock().await.is_empty());
}

// ── Message ack/reject handler tests ────────────────────────

#[tokio::test]
async fn message_acked_records_routing_success() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([42u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws_tx, _ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    // Record send timestamp
    send_timestamps
        .lock()
        .await
        .insert(msg_id, std::time::Instant::now());

    handle_message_acked(
        &peer_id,
        &msg_id,
        &send_timestamps,
        &storage,
        &routing,
        &ws_tx,
        true,
    )
    .await;

    // Routing weight should be updated (> 0)
    let weight = routing.get_peer_weight(&peer_id).await;
    assert!(weight.is_some());
    assert!(
        weight.unwrap() > 0.0,
        "routing weight should increase after ack"
    );

    // Send timestamp should be removed
    assert!(!send_timestamps.lock().await.contains_key(&msg_id));
}

#[tokio::test]
async fn message_acked_without_timestamp_uses_zero_latency() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([43u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::<
        konsensus_core::types::MessageId,
        std::time::Instant,
    >::new()));
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws_tx, _ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    // No timestamp registered — should still succeed with 0 latency
    handle_message_acked(
        &peer_id,
        &msg_id,
        &send_timestamps,
        &storage,
        &routing,
        &ws_tx,
        true,
    )
    .await;

    let weight = routing.get_peer_weight(&peer_id).await;
    assert!(weight.is_some());
}

#[tokio::test]
async fn message_acked_broadcasts_delivery_status() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([44u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    handle_message_acked(
        &peer_id,
        &msg_id,
        &send_timestamps,
        &storage,
        &routing,
        &ws_tx,
        true,
    )
    .await;

    let status = ws_rx.recv().await.unwrap();
    assert_eq!(status.status, "delivered");
    assert_eq!(status.message_id, msg_id.to_hex());
    assert!(status.reason.is_none());
}

#[tokio::test]
async fn message_acked_prunes_stale_timestamps() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([45u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws_tx, _ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    // Insert >1000 stale entries to trigger pruning
    {
        let mut ts = send_timestamps.lock().await;
        let old_instant = std::time::Instant::now() - std::time::Duration::from_secs(600);
        for i in 0..1010u32 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            ts.insert(
                konsensus_core::types::MessageId::from_bytes(bytes),
                old_instant,
            );
        }
        // Add the target message with current timestamp
        ts.insert(msg_id, std::time::Instant::now());
    }

    handle_message_acked(
        &peer_id,
        &msg_id,
        &send_timestamps,
        &storage,
        &routing,
        &ws_tx,
        true,
    )
    .await;

    // Stale entries (>5 min old) should be pruned; only fresh ones remain
    let remaining = send_timestamps.lock().await.len();
    assert!(
        remaining < 100,
        "stale timestamps should be pruned, got {remaining}"
    );
}

#[tokio::test]
async fn message_rejected_records_routing_failure() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([50u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let (ws_tx, _ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    // First record a success so we have a baseline weight
    routing.record_success(&peer_id, 100.0, 1000).await;
    let weight_before = routing.get_peer_weight(&peer_id).await.unwrap();

    handle_message_rejected(
        &peer_id,
        &msg_id,
        "InsufficientPayment",
        &routing,
        &ws_tx,
        true,
    )
    .await;

    let weight_after = routing.get_peer_weight(&peer_id).await.unwrap();
    assert!(
        weight_after < weight_before,
        "weight should decrease after rejection: {weight_before} -> {weight_after}"
    );
}

#[tokio::test]
async fn message_rejected_broadcasts_status_with_reason() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([51u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);

    handle_message_rejected(
        &peer_id,
        &msg_id,
        "InsufficientPayment",
        &routing,
        &ws_tx,
        true,
    )
    .await;

    let status = ws_rx.recv().await.unwrap();
    assert_eq!(status.status, "rejected");
    assert_eq!(status.message_id, msg_id.to_hex());
    assert_eq!(status.reason.as_deref(), Some("InsufficientPayment"));
}

#[tokio::test]
async fn message_acked_no_ws_subscribers_is_handled() {
    let peer_id = test_peer_id();
    let msg_id = konsensus_core::types::MessageId::from_bytes([52u8; 32]);
    let routing = Arc::new(konsensus_routing::RoutingTable::new(
        konsensus_routing::RoutingConfig::default(),
    ));
    let send_timestamps = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let storage: Arc<dyn konsensus_storage::Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws_tx, ws_rx) = broadcast::channel::<Arc<WsDeliveryStatus>>(16);
    // Drop all receivers — send will return Err but should not panic
    drop(ws_rx);

    handle_message_acked(
        &peer_id,
        &msg_id,
        &send_timestamps,
        &storage,
        &routing,
        &ws_tx,
        true,
    )
    .await;

    // No panic = success
    let weight = routing.get_peer_weight(&peer_id).await;
    assert!(weight.is_some());
}

// ── Gossip signature verification tests ────────────────────────

fn make_gossip_identity() -> konsensus_core::NodeIdentity {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    konsensus_core::NodeIdentity::from_mnemonic(mnemonic, "").unwrap()
}

fn make_gossip_identity_2() -> konsensus_core::NodeIdentity {
    let mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    konsensus_core::NodeIdentity::from_mnemonic(mnemonic, "").unwrap()
}

fn make_signed_gossip_envelope(
    identity: &konsensus_core::NodeIdentity,
) -> konsensus_core::UkmEnvelope {
    use konsensus_core::types::{Recipient, Signature};
    use konsensus_core::{PaymentProof, UkmEnvelopeBuilder};

    let preimage = [42u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let proof = PaymentProof::new(hash, preimage, 0);
    let mut env = UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_WEB_MANIFEST,
        *identity.node_id(),
        Recipient::Broadcast,
        b"test gossip payload".to_vec(),
        proof,
    )
    .build();
    let sig = identity.sign(&env.signable_bytes());
    env.signature = Signature::from_ed25519(&sig);
    env
}

fn make_gossip_test_transport() -> Arc<NoiseTransport> {
    use std::net::SocketAddr;
    // Use a separate identity for the transport (the node receiving gossip)
    let mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let id = konsensus_core::NodeIdentity::from_mnemonic(mnemonic, "").unwrap();
    let cfg = konsensus_message::TransportConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ..Default::default()
    };
    Arc::new(NoiseTransport::new(Arc::new(id), cfg))
}

fn make_gossip_audit_log() -> Arc<AuditLog> {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    Arc::new(AuditLog::open(tmp.path()).unwrap())
}

fn make_gossip_ws_tx() -> broadcast::Sender<Arc<konsensus_api::state::WsMessage>> {
    let (tx, _rx) = broadcast::channel(16);
    tx
}

#[tokio::test]
async fn gossip_legacy_free_kind_rejected() {
    let identity = make_gossip_identity();
    let envelope = make_signed_gossip_envelope(&identity);
    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    // Legacy free gossip is fail-closed until paid broadcast lands.
    handle_gossip_received(
        test_peer_id(),
        envelope,
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;
    assert_eq!(
        validator.store().len(),
        0,
        "legacy free gossip must not be stored"
    );
}

#[tokio::test]
async fn gossip_forged_signature_rejected() {
    let real_sender = make_gossip_identity();
    let mut envelope = make_signed_gossip_envelope(&real_sender);

    // Forge the signature by signing with a different key
    let attacker = make_gossip_identity_2();
    let forged_sig = attacker.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::types::Signature::from_ed25519(&forged_sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    // This should be rejected by signature verification (function returns early)
    // We can't directly observe the return, but we verify it doesn't panic
    // and the audit log does NOT record "gossip_received"
    handle_gossip_received(
        test_peer_id(),
        envelope,
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;
    // No audit entry for accepted gossip — the forged message was rejected
}

#[tokio::test]
async fn gossip_tampered_payload_rejected() {
    let identity = make_gossip_identity();
    let mut envelope = make_signed_gossip_envelope(&identity);

    // Tamper with ciphertext after signing — signature should fail
    envelope.ciphertext = b"tampered payload".to_vec();
    // Note: message ID is now wrong too, but we test that signature
    // verification catches tampering even if envelope.validate() passes
    // (it won't pass because ID is wrong, but signature check is defense-in-depth)

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    handle_gossip_received(
        test_peer_id(),
        envelope,
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;
    // No panic = rejected by validation (either ID mismatch or signature failure)
}

#[tokio::test]
async fn gossip_wrong_kind_rejected() {
    let identity = make_gossip_identity();
    use konsensus_core::types::{Recipient, Signature};
    use konsensus_core::{PaymentProof, UkmEnvelopeBuilder};

    let preimage = [42u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let proof = PaymentProof::new(hash, preimage, 0);
    // Use KIND_CHAT (100) which is NOT in GOSSIP_ALLOWED_KINDS
    let mut env = UkmEnvelopeBuilder::new(
        100, // KIND_CHAT
        *identity.node_id(),
        Recipient::Broadcast,
        b"not gossip".to_vec(),
        proof,
    )
    .build();
    let sig = identity.sign(&env.signable_bytes());
    env.signature = Signature::from_ed25519(&sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    handle_gossip_received(
        test_peer_id(),
        env,
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;
    // Rejected by kind check — no panic
}

#[tokio::test]
async fn gossip_non_broadcast_recipient_rejected() {
    let identity = make_gossip_identity();
    use konsensus_core::types::{Recipient, Signature};
    use konsensus_core::{PaymentProof, UkmEnvelopeBuilder};

    let preimage = [42u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let proof = PaymentProof::new(hash, preimage, 0);
    // Use Node recipient instead of Broadcast
    let mut env = UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_WEB_MANIFEST,
        *identity.node_id(),
        Recipient::Node(test_peer_id()),
        b"not broadcast".to_vec(),
        proof,
    )
    .build();
    let sig = identity.sign(&env.signable_bytes());
    env.signature = Signature::from_ed25519(&sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    handle_gossip_received(
        test_peer_id(),
        env,
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;
    // Rejected by recipient check — no panic
}

#[tokio::test]
async fn gossip_legacy_free_message_not_broadcast_to_ws() {
    let identity = make_gossip_identity();
    let envelope = make_signed_gossip_envelope(&identity);
    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<konsensus_api::state::WsMessage>>(16);

    handle_gossip_received(
        test_peer_id(),
        envelope.clone(),
        &validator,
        &transport,
        &audit,
        &ws_tx,
    )
    .await;

    assert!(
        ws_rx.try_recv().is_err(),
        "legacy free gossip must not reach WebSocket clients"
    );
    assert_eq!(
        validator.store().len(),
        0,
        "legacy free gossip must not be stored"
    );
}

#[tokio::test]
async fn gossip_rejected_message_not_broadcast_to_ws() {
    let real_sender = make_gossip_identity();
    let mut envelope = make_signed_gossip_envelope(&real_sender);

    // Forge signature — should be rejected
    let attacker = make_gossip_identity_2();
    let forged_sig = attacker.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::types::Signature::from_ed25519(&forged_sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<konsensus_api::state::WsMessage>>(16);

    handle_gossip_received(
        test_peer_id(),
        envelope,
        &validator,
        &transport,
        &audit,
        &ws_tx,
    )
    .await;

    // Should NOT receive anything on WS — message was rejected
    assert!(ws_rx.try_recv().is_err());
}

#[tokio::test]
async fn gossip_oversized_payload_rejected() {
    let identity = make_gossip_identity();

    // Build an envelope with a payload exceeding MAX_GOSSIP_RELAY_PAYLOAD (64 KB)
    let oversized_payload = vec![b'A'; 65_537]; // 64 KB + 1 byte
    let preimage = [42u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let proof = konsensus_core::PaymentProof::new(hash, preimage, 0);
    let mut env = konsensus_core::UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_WEB_MANIFEST,
        *identity.node_id(),
        konsensus_core::types::Recipient::Broadcast,
        oversized_payload,
        proof,
    )
    .build();
    let sig = identity.sign(&env.signable_bytes());
    env.signature = konsensus_core::types::Signature::from_ed25519(&sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<konsensus_api::state::WsMessage>>(16);

    handle_gossip_received(test_peer_id(), env, &validator, &transport, &audit, &ws_tx).await;

    // Oversized payload should be rejected — not broadcast to WS
    assert!(
        ws_rx.try_recv().is_err(),
        "oversized gossip should not reach WebSocket clients"
    );
    // Message should NOT be in the dedup store (rejected before validation)
    assert_eq!(
        validator.store().len(),
        0,
        "oversized gossip should not be stored"
    );
}

#[tokio::test]
async fn gossip_exactly_at_size_limit_rejected_while_legacy_free_gossip_disabled() {
    let identity = make_gossip_identity();

    // Build an envelope with payload at exactly MAX_GOSSIP_RELAY_PAYLOAD (64 KB)
    let payload = vec![b'B'; 65_536]; // exactly 64 KB
    let preimage = [42u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let proof = konsensus_core::PaymentProof::new(hash, preimage, 0);
    let mut env = konsensus_core::UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_WEB_MANIFEST,
        *identity.node_id(),
        konsensus_core::types::Recipient::Broadcast,
        payload,
        proof,
    )
    .build();
    let sig = identity.sign(&env.signable_bytes());
    env.signature = konsensus_core::types::Signature::from_ed25519(&sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<konsensus_api::state::WsMessage>>(16);

    handle_gossip_received(test_peer_id(), env, &validator, &transport, &audit, &ws_tx).await;

    assert!(
        ws_rx.try_recv().is_err(),
        "legacy free gossip must not reach WebSocket clients"
    );
    assert_eq!(
        validator.store().len(),
        0,
        "legacy free gossip must not be stored"
    );
}

/// Verify that a forged-signature gossip message does NOT consume dedup
/// store space or rate-limit budget.  The signature check runs before
/// the dedup/rate-limit validation to prevent an attacker from poisoning
/// the dedup store with invalid messages.
#[tokio::test]
async fn gossip_forged_signature_does_not_consume_dedup_store() {
    let real_sender = make_gossip_identity();
    let mut envelope = make_signed_gossip_envelope(&real_sender);

    // Forge the signature
    let attacker = make_gossip_identity_2();
    let forged_sig = attacker.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::types::Signature::from_ed25519(&forged_sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    // Send the forged message
    handle_gossip_received(
        test_peer_id(),
        envelope.clone(),
        &validator,
        &transport,
        &audit,
        &make_gossip_ws_tx(),
    )
    .await;

    // The dedup store must be empty — forged messages should not occupy
    // dedup slots, preventing an attacker from exhausting the legitimate
    // sender's rate-limit quota.
    assert_eq!(
        validator.store().len(),
        0,
        "forged-signature gossip must NOT consume dedup store space"
    );
}

/// Verify that after a forged message is rejected, the same message ID
/// from the real sender is still rejected while legacy free gossip is disabled.
#[tokio::test]
async fn gossip_valid_message_still_rejected_after_forged_attempt() {
    let real_sender = make_gossip_identity();
    let envelope = make_signed_gossip_envelope(&real_sender);

    // First: forged version
    let mut forged = envelope.clone();
    let attacker = make_gossip_identity_2();
    let forged_sig = attacker.sign(&forged.signable_bytes());
    forged.signature = konsensus_core::types::Signature::from_ed25519(&forged_sig);

    let validator = konsensus_gossip::GossipValidator::new(Default::default());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let (ws_tx, mut ws_rx) = broadcast::channel::<Arc<konsensus_api::state::WsMessage>>(16);

    // Send forged — rejected
    handle_gossip_received(
        test_peer_id(),
        forged,
        &validator,
        &transport,
        &audit,
        &ws_tx,
    )
    .await;
    assert!(
        ws_rx.try_recv().is_err(),
        "forged message should not reach WS"
    );
    assert_eq!(validator.store().len(), 0);

    // Send real — still rejected because free gossip is disabled.
    handle_gossip_received(
        test_peer_id(),
        envelope,
        &validator,
        &transport,
        &audit,
        &ws_tx,
    )
    .await;
    assert!(
        ws_rx.try_recv().is_err(),
        "legacy free gossip must not reach WS"
    );
    assert_eq!(
        validator.store().len(),
        0,
        "legacy free gossip must not be stored"
    );
}

// ── Peer exchange handler tests ───────────────────────────

fn make_peer_id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn make_peer_registry_with_entries(entries: Vec<(u8, &str)>) -> tokio::sync::RwLock<PeerRegistry> {
    let mut registry = PeerRegistry::new();
    for (byte, addr_str) in entries {
        registry.add(konsensus_message::peer::PeerEntry {
            node_id: make_peer_id(byte),
            addr: addr_str.parse().unwrap(),
            label: Some(format!("peer-{byte}")),
            auto_connect: false,
        });
    }
    tokio::sync::RwLock::new(registry)
}

#[tokio::test]
async fn peer_exchange_received_adds_new_peers() {
    let sender = make_peer_id(1);
    let our_node_id = make_peer_id(99);
    let registry = tokio::sync::RwLock::new(PeerRegistry::new());
    let mut cooldown = std::collections::HashMap::new();

    let peers = vec![
        konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(2),
            addr: "5.6.7.8:9002".parse().unwrap(),
            label: Some("peer-2".to_string()),
            tier: konsensus_message::wire::SovereigntyTier::T1,
        },
        konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(3),
            addr: "5.6.7.8:9003".parse().unwrap(),
            label: None,
            tier: konsensus_message::wire::SovereigntyTier::T2,
        },
    ];

    handle_peer_exchange_received(&sender, peers, our_node_id, &registry, &mut cooldown).await;

    let reg = registry.read().await;
    // B2: PEX is discovery, not admission — suggested peers land in the
    // discovered set with NO gate authority, never in the whitelist.
    assert!(reg.is_discovered(&make_peer_id(2)));
    assert!(reg.is_discovered(&make_peer_id(3)));
    assert!(
        !reg.contains(&make_peer_id(2)),
        "PEX peer must NOT be admitted/whitelisted"
    );
    assert!(
        !reg.contains(&make_peer_id(3)),
        "PEX peer must NOT be admitted/whitelisted"
    );
    assert!(!reg.whitelist_set().contains(&make_peer_id(2)));
    assert!(
        !reg.is_known(&sender),
        "sender itself should not be discovered from its own exchange"
    );
}

#[tokio::test]
async fn peer_exchange_received_skips_self() {
    let sender = make_peer_id(1);
    let our_node_id = make_peer_id(99);
    let registry = tokio::sync::RwLock::new(PeerRegistry::new());
    let mut cooldown = std::collections::HashMap::new();

    // Include ourselves in the exchange — should be skipped
    let peers = vec![
        konsensus_message::wire::PeerExchangeEntry {
            node_id: our_node_id, // our own ID
            addr: "5.6.7.8:9099".parse().unwrap(),
            label: None,
            tier: konsensus_message::wire::SovereigntyTier::T1,
        },
        konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(5),
            addr: "5.6.7.8:9005".parse().unwrap(),
            label: None,
            tier: konsensus_message::wire::SovereigntyTier::T1,
        },
    ];

    handle_peer_exchange_received(&sender, peers, our_node_id, &registry, &mut cooldown).await;

    let reg = registry.read().await;
    assert!(!reg.is_known(&our_node_id), "should not add ourselves");
    assert!(reg.is_discovered(&make_peer_id(5)));
    assert!(
        !reg.contains(&make_peer_id(5)),
        "discovered via PEX, not admitted"
    );
}

#[tokio::test]
async fn peer_exchange_received_skips_duplicates() {
    let sender = make_peer_id(1);
    let our_node_id = make_peer_id(99);
    let registry = make_peer_registry_with_entries(vec![
        (2, "5.6.7.8:9002"), // already known
    ]);
    let mut cooldown = std::collections::HashMap::new();

    let peers = vec![
        konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(2),              // already in registry
            addr: "5.6.7.8:9999".parse().unwrap(), // different addr
            label: Some("renamed".to_string()),
            tier: konsensus_message::wire::SovereigntyTier::T1,
        },
        konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(4), // new
            addr: "5.6.7.8:9004".parse().unwrap(),
            label: None,
            tier: konsensus_message::wire::SovereigntyTier::T1,
        },
    ];

    handle_peer_exchange_received(&sender, peers, our_node_id, &registry, &mut cooldown).await;

    let reg = registry.read().await;
    // Peer 2 was already ADMITTED — a PEX suggestion must neither overwrite its
    // address nor demote it to discovered.
    let all = reg.all();
    let peer2 = all.iter().find(|p| p.node_id == make_peer_id(2)).unwrap();
    assert_eq!(
        peer2.addr,
        "5.6.7.8:9002".parse::<std::net::SocketAddr>().unwrap()
    );
    assert!(reg.contains(&make_peer_id(2)), "still admitted");
    assert!(!reg.is_discovered(&make_peer_id(2)));
    // Peer 4 is newly DISCOVERED — known but not admitted.
    assert!(reg.is_discovered(&make_peer_id(4)));
    assert!(
        !reg.contains(&make_peer_id(4)),
        "PEX peer is discovered, not admitted"
    );
}

#[tokio::test]
async fn peer_exchange_received_truncates_oversized_list() {
    let sender = make_peer_id(1);
    let our_node_id = make_peer_id(99);
    let registry = tokio::sync::RwLock::new(PeerRegistry::new());
    let mut cooldown = std::collections::HashMap::new();

    // Send 60 entries — should be truncated to MAX_PEER_EXCHANGE_ENTRIES (50)
    let peers: Vec<_> = (10..70u8)
        .map(|i| konsensus_message::wire::PeerExchangeEntry {
            node_id: make_peer_id(i),
            addr: format!("5.6.7.8:{}", 9000 + i as u16).parse().unwrap(),
            label: None,
            tier: konsensus_message::wire::SovereigntyTier::T1,
        })
        .collect();
    assert_eq!(peers.len(), 60);

    handle_peer_exchange_received(&sender, peers, our_node_id, &registry, &mut cooldown).await;

    let reg = registry.read().await;
    let count = reg.discovered_len();
    assert_eq!(
        count, 50,
        "should truncate to MAX_PEER_EXCHANGE_ENTRIES, got {count}"
    );
    assert!(reg.is_empty(), "PEX peers are discovered, never admitted");
}

#[tokio::test]
async fn peer_exchange_received_throttled_by_cooldown() {
    let sender = make_peer_id(1);
    let our_node_id = make_peer_id(99);
    let registry = tokio::sync::RwLock::new(PeerRegistry::new());
    let mut cooldown = std::collections::HashMap::new();

    let peers = vec![konsensus_message::wire::PeerExchangeEntry {
        node_id: make_peer_id(2),
        addr: "5.6.7.8:9002".parse().unwrap(),
        label: None,
        tier: konsensus_message::wire::SovereigntyTier::T1,
    }];

    // First call — should succeed
    handle_peer_exchange_received(
        &sender,
        peers.clone(),
        our_node_id,
        &registry,
        &mut cooldown,
    )
    .await;
    assert!(registry.read().await.is_discovered(&make_peer_id(2)));

    // Second call within cooldown — should be throttled, peer 3 NOT added
    let peers2 = vec![konsensus_message::wire::PeerExchangeEntry {
        node_id: make_peer_id(3),
        addr: "5.6.7.8:9003".parse().unwrap(),
        label: None,
        tier: konsensus_message::wire::SovereigntyTier::T1,
    }];
    handle_peer_exchange_received(&sender, peers2, our_node_id, &registry, &mut cooldown).await;
    assert!(
        !registry.read().await.is_known(&make_peer_id(3)),
        "peer 3 should NOT be discovered — exchange was throttled"
    );
}

// ── Invoice requested handler tests ────────────────────────

#[tokio::test]
async fn invoice_requested_creates_invoice_on_local_wallet() {
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());

    // Should create invoice without panicking
    handle_invoice_requested(
        &peer_id,
        "req-inv-1",
        1_000,
        "konsensus message",
        &admission_pricing(),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &lightning,
        &transport,
        "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        &mut ready_invoice_book().await,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;

    // Verify the invoice was actually created on the mock
    let payments = lightning.list_payments(10).await.unwrap();
    assert!(
        !payments.is_empty(),
        "invoice should be created on local wallet"
    );
}

/// A peer whose earlier sends failed has four stale unpaid invoices and one
/// rate slot left. Making room spends that slot; the replacement must be
/// issued on the same reservation, not refused as rate limited after an
/// unpaid invoice was already deleted.
#[tokio::test]
async fn invoice_replacement_with_the_last_rate_slot_issues_the_new_invoice() {
    use crate::peer_invoices::{INVOICE_EXPIRY_SECS, PEER_OUTSTANDING_CAP, PEER_RATE_BURST};
    let peer = test_peer_id();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let mut invoices = ready_invoice_book().await;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let started = std::time::Instant::now();
    let mut stale = Vec::new();
    for n in 0..PEER_RATE_BURST - 1 {
        invoices.try_issue(&peer, started, unix).unwrap();
        // The first attempts were refused after the rate check and left nothing.
        if n < PEER_RATE_BURST - 1 - PEER_OUTSTANDING_CAP {
            continue;
        }
        let invoice = lightning
            .create_invoice(1_000, &format!("konsensus:old{n}"), INVOICE_EXPIRY_SECS)
            .await
            .unwrap();
        // Issued a minute ago and never paid: the payer's route had failed.
        invoices.commit_message(peer, invoice.payment_hash.clone(), unix - 60, unix + 60);
        stale.push(invoice.payment_hash);
    }
    assert_eq!(lightning.list_payments(10).await.unwrap().len(), PEER_OUTSTANDING_CAP);

    handle_invoice_requested(
        &peer, "last-slot", 1_000, "konsensus message", &admission_pricing(),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(), &lightning,
        &make_gossip_test_transport(), "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(), 0, &mut invoices,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;

    let payments = lightning.list_payments(10).await.unwrap();
    assert!(
        lightning.get_payment_status(&stale[0]).await.is_err(),
        "the oldest stale invoice was replaced"
    );
    assert_eq!(
        payments.len(),
        PEER_OUTSTANDING_CAP,
        "the replacement was issued, not refused as rate limited"
    );
    assert!(payments.iter().any(|p| p.memo.as_deref() == Some("konsensus:last-slot")));
}

#[tokio::test]
async fn generic_invoice_handler_cannot_issue_block_purpose_invoices() {
    let lightning: Arc<dyn LightningProvider> = Arc::new(konsensus_lightning::MockLightningProvider::new());
    handle_invoice_requested(&test_peer_id(), "generic-block", 23_000,
        "konsensus:call_block:0123456789abcdef0123456789abcdef:0", &admission_pricing(),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(), &lightning,
        &make_gossip_test_transport(), "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(), 0,
        &mut ready_invoice_book().await,
        &session_with(&test_peer_id()).await,
        &NodeIdentity::generate().unwrap().1,
    ).await;
    assert!(lightning.list_payments(10).await.unwrap().is_empty());
}

#[tokio::test]
async fn invoice_requested_sends_error_on_lightning_failure() {
    use konsensus_core::traits::lightning::{
        Invoice, LightningError, LightningProvider as LP, PaymentDetails,
    };

    /// A lightning provider that always fails invoice creation.
    struct FailingLightning;

    #[async_trait::async_trait]
    impl LP for FailingLightning {
        async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
            Err(LightningError::Backend("wallet locked".into()))
        }
        async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            Err(LightningError::Backend("wallet locked".into()))
        }
        async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            Err(LightningError::Backend("wallet locked".into()))
        }
        async fn get_balance_msat(&self) -> Result<u64, LightningError> {
            Err(LightningError::Backend("wallet locked".into()))
        }
        async fn is_available(&self) -> bool {
            false
        }
    }

    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> = Arc::new(FailingLightning);

    // Should not panic — sends InvoiceError frame (which fails silently since no peer connected)
    handle_invoice_requested(
        &peer_id,
        "req-inv-fail",
        1_000,
        "konsensus message",
        &admission_pricing(),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &lightning,
        &transport,
        "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        &mut ready_invoice_book().await,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    // No panic = success
}

// ── M1b: privilege-gated invoice carve-out ─────────────────

fn admission_pricing() -> Arc<dyn konsensus_core::traits::pricing::PricingEngine> {
    Arc::new(konsensus_pricing::StaticPricingEngine::new(
        konsensus_pricing::StaticPricingConfig::default(),
    ))
}

/// A request naming its service (#403) is priced locally for that kind: an
/// amount above this node's price for the kind is refused even when it is
/// under the node's highest price, which a legacy request is still held to.
#[tokio::test]
async fn service_invoice_is_priced_for_its_own_kind() {
    use konsensus_core::gate::{price_with_floor_msat, service_invoice_purpose};
    use konsensus_core::kind::KIND_CHAT;
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let ceiling = configured_price_ceiling(pricing.as_ref()).await.unwrap();
    let chat = price_with_floor_msat(pricing.get_price_msat(KIND_CHAT).await.unwrap(), 0);
    assert!(chat < ceiling, "fixture needs a kind priced below the node's highest price");
    let mut invoices = ready_invoice_book().await;
    let service = service_invoice_purpose(KIND_CHAT);
    for (request_id, amount, purpose) in [
        ("svc-over", chat + 1, service.as_str()),
        ("svc-exact", chat, service.as_str()),
        ("legacy-over-kind", chat + 1, "konsensus message"),
        ("svc-unknown-kind", chat, "konsensus:service:"),
    ] {
        handle_invoice_requested_gated(
            &peer_id,
            request_id,
            amount,
            purpose,
            true,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &crate::session_handler::ConfiguredPriceCeilingCache::new(),
            &lightning,
            &transport,
            &test_peer_id(),
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            0,
            &mut invoices,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }
    let mut amounts: Vec<u64> = lightning
        .list_payments(10)
        .await
        .unwrap()
        .into_iter()
        .map(|payment| payment.amount_msat)
        .collect();
    amounts.sort_unstable();
    // svc-over refused; svc-exact issued; the legacy request keeps the node-wide
    // ceiling; a malformed service purpose is a legacy request.
    assert_eq!(amounts, vec![chat, chat, chat + 1]);
}

#[tokio::test]
async fn privileged_invoice_above_configured_price_is_refused_not_clamped() {
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let ceiling = configured_price_ceiling(pricing.as_ref()).await.unwrap();
    let mut invoices = ready_invoice_book().await;

    handle_invoice_requested_gated(
        &peer_id,
        "req-under",
        ceiling - 1,
        "konsensus message",
        true,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &lightning,
        &transport,
        &test_peer_id(),
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        &mut invoices,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    handle_invoice_requested_gated(
        &peer_id,
        "req-over",
        ceiling.saturating_mul(50),
        "konsensus message",
        true,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &lightning,
        &transport,
        &test_peer_id(),
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        &mut invoices,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;

    let mut amounts: Vec<u64> = lightning
        .list_payments(10)
        .await
        .unwrap()
        .into_iter()
        .map(|payment| payment.amount_msat)
        .collect();
    amounts.sort_unstable();
    // Over the ceiling: refused (PRICE_CHANGED), never a reduced invoice the
    // sender would reject anyway.
    assert_eq!(amounts, vec![ceiling - 1]);
}

#[allow(clippy::too_many_arguments)]
async fn issue_privileged_invoice(
    peer: &NodeId,
    request_id: &str,
    amount_msat: u64,
    purpose: &str,
    lightning: &Arc<dyn LightningProvider>,
    transport: &Arc<NoiseTransport>,
    pricing: &Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
) {
    handle_invoice_requested_gated(
        peer,
        request_id,
        amount_msat,
        purpose,
        true,
        pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        lightning,
        transport,
        &test_peer_id(),
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        invoices,
        &session_with(peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
}

async fn pending_incoming_count(lightning: &Arc<dyn LightningProvider>) -> usize {
    use konsensus_core::traits::lightning::{PaymentDirection, PaymentStatus};
    lightning
        .list_payments(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|payment| {
            payment.status == PaymentStatus::Pending
                && payment.direction == PaymentDirection::Incoming
        })
        .count()
}

#[tokio::test]
async fn privileged_invoice_flood_holds_peer_and_global_caps() {
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    let peer_cap = crate::peer_invoices::PEER_OUTSTANDING_CAP;
    let global_cap = crate::peer_invoices::GLOBAL_OUTSTANDING_CAP;

    for peer_byte in 1..=global_cap / peer_cap {
        let peer_id = NodeId::from_bytes([u8::try_from(peer_byte).unwrap(); 32]);
        for n in 0..(peer_cap + 2) {
            issue_privileged_invoice(
                &peer_id,
                &format!("flood-{peer_byte}-{n}"),
                1_000,
                "konsensus message",
                &lightning,
                &transport,
                &pricing,
                &mut invoices,
            )
            .await;
        }
    }
    assert_eq!(pending_incoming_count(&lightning).await, global_cap);

    issue_privileged_invoice(
        &NodeId::from_bytes([255u8; 32]),
        "flood-extra",
        1_000,
        "konsensus message",
        &lightning,
        &transport,
        &pricing,
        &mut invoices,
    )
    .await;
    assert_eq!(pending_incoming_count(&lightning).await, global_cap);
}

#[tokio::test]
async fn expired_unpaid_peer_invoice_is_removed() {
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    issue_privileged_invoice(
        &test_peer_id(),
        "cleanup",
        1_000,
        "konsensus message",
        &lightning,
        &transport,
        &pricing,
        &mut invoices,
    )
    .await;
    let created = lightning.list_payments(10).await.unwrap()[0].timestamp;
    crate::peer_invoices::purge_expired_peer_invoices(
        &mut invoices,
        lightning.as_ref(),
        created.saturating_add(30),
    )
    .await;
    assert_eq!(pending_incoming_count(&lightning).await, 1);
    crate::peer_invoices::purge_expired_peer_invoices(
        &mut invoices,
        lightning.as_ref(),
        created.saturating_add(u64::from(crate::peer_invoices::INVOICE_EXPIRY_SECS)),
    )
    .await;
    assert_eq!(pending_incoming_count(&lightning).await, 0);
}

#[tokio::test]
async fn settled_peer_invoice_frees_its_slot_and_remains_in_the_wallet() {
    use konsensus_core::traits::lightning::{PaymentDirection, PaymentStatus};
    let transport = make_gossip_test_transport();
    let mock = konsensus_lightning::MockLightningProvider::new();
    let paid = mock
        .create_invoice(
            1_000,
            "konsensus:paid",
            crate::peer_invoices::INVOICE_EXPIRY_SECS,
        )
        .await
        .unwrap();
    let lightning: Arc<dyn LightningProvider> = Arc::new(mock);
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    let peer_id = test_peer_id();
    invoices.commit(
        peer_id,
        paid.payment_hash.clone(),
        paid.created_at
            .saturating_add(u64::from(crate::peer_invoices::INVOICE_EXPIRY_SECS)),
    );
    for n in 0..crate::peer_invoices::PEER_OUTSTANDING_CAP {
        issue_privileged_invoice(
            &peer_id,
            &format!("slot-{n}"),
            1_000,
            "konsensus message",
            &lightning,
            &transport,
            &pricing,
            &mut invoices,
        )
        .await;
    }
    assert_eq!(
        pending_incoming_count(&lightning).await,
        crate::peer_invoices::PEER_OUTSTANDING_CAP
    );
    lightning.pay_invoice(&paid.bolt11).await.unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let result = crate::peer_invoices::reconcile(invoices.clone(), lightning.clone(), now).await;
    invoices.apply_reconciliation(result);
    issue_privileged_invoice(
        &peer_id,
        "after-payment",
        1_000,
        "konsensus message",
        &lightning,
        &transport,
        &pricing,
        &mut invoices,
    )
    .await;
    assert_eq!(
        pending_incoming_count(&lightning).await,
        crate::peer_invoices::PEER_OUTSTANDING_CAP
    );
    let settled = lightning
        .get_payment_status(&paid.payment_hash)
        .await
        .unwrap();
    assert_eq!(settled.status, PaymentStatus::Settled);
    assert_eq!(settled.direction, PaymentDirection::Incoming);
}

#[tokio::test]
async fn zero_amount_service_invoice_is_refused_without_wallet_work() {
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    issue_privileged_invoice(
        &test_peer_id(),
        "zero",
        0,
        "konsensus message",
        &lightning,
        &transport,
        &pricing,
        &mut invoices,
    )
    .await;
    assert!(lightning.list_payments(10).await.unwrap().is_empty());
}

struct SwitchPricing {
    fail: std::sync::atomic::AtomicBool,
    price: u64,
}

#[async_trait::async_trait]
impl konsensus_core::traits::pricing::PricingEngine for SwitchPricing {
    async fn get_price_msat(
        &self,
        _: u16,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.quote()
    }

    async fn get_category_price_msat(
        &self,
        _: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.quote()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl SwitchPricing {
    fn quote(&self) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(konsensus_core::traits::pricing::PricingError::Other(
                "unavailable".into(),
            ))
        } else {
            Ok(self.price)
        }
    }
}

struct VariablePricing {
    price: std::sync::atomic::AtomicU64,
}

#[async_trait::async_trait]
impl konsensus_core::traits::pricing::PricingEngine for VariablePricing {
    async fn get_price_msat(
        &self,
        _: u16,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(self.price.load(std::sync::atomic::Ordering::SeqCst))
    }

    async fn get_category_price_msat(
        &self,
        _: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(self.price.load(std::sync::atomic::Ordering::SeqCst))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[tokio::test]
async fn failed_price_ceiling_lookups_release_their_in_flight_slot() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let pricing = Arc::new(SwitchPricing {
        fail: AtomicBool::new(true),
        price: 4_000,
    });
    let cache = ConfiguredPriceCeilingCache::new();
    let engine: Arc<dyn konsensus_core::traits::pricing::PricingEngine> = pricing.clone();
    for _ in 0..super::MAX_CONCURRENT_PRICE_CEILING_LOOKUPS {
        assert_eq!(
            cache.get(engine.clone()).await,
            Err("konsensus:price_unavailable")
        );
    }
    pricing.fail.store(false, Ordering::SeqCst);
    assert_eq!(cache.get(engine).await, Ok(4_000));
}

#[tokio::test(start_paused = true)]
async fn configured_price_ceiling_refreshes_after_price_changes() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let pricing = Arc::new(VariablePricing {
        price: AtomicU64::new(2_000),
    });
    let cache = ConfiguredPriceCeilingCache::new();
    let engine: Arc<dyn konsensus_core::traits::pricing::PricingEngine> = pricing.clone();
    assert_eq!(cache.get(engine.clone()).await.unwrap(), 2_000);
    pricing.price.store(7_000, Ordering::SeqCst);
    assert_eq!(
        cache.get(engine.clone()).await.unwrap(),
        7_000,
        "a changed tariff must not be truncated by a previously successful ceiling"
    );
    pricing.price.store(9_000, Ordering::SeqCst);
    assert_eq!(cache.get(engine).await.unwrap(), 9_000);
}

#[tokio::test]
async fn below_admission_floor_service_invoice_is_refused_and_releases_its_rate_slot() {
    use konsensus_message::{ReachabilityMode, TransportConfig};
    let (_, requester_id) = NodeIdentity::generate().unwrap();
    let (_, recipient_id) = NodeIdentity::generate().unwrap();
    let peer = *requester_id.node_id();
    let recipient = *recipient_id.node_id();
    let make = |id: NodeIdentity| {
        Arc::new(NoiseTransport::new(
            Arc::new(id),
            TransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                admission_mode: ReachabilityMode::PriceOpen,
                whitelist: vec![],
                ..Default::default()
            },
        ))
    };
    let source = make(requester_id);
    let target = make(recipient_id);
    target.start_listener().await.unwrap();
    source
        .connect(&recipient, &target.listen_addr().unwrap().to_string())
        .await
        .unwrap();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let ceiling = configured_price_ceiling(pricing.as_ref()).await.unwrap();
    let floor = 8_000u64;
    assert!(floor > 1_000 && floor < ceiling);
    let mut invoices = ready_invoice_book().await;
    handle_invoice_requested_gated(
        &peer,
        "below-floor",
        floor - 1,
        "konsensus message",
        true,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &ConfiguredPriceCeilingCache::new(),
        &lightning,
        &target,
        &recipient,
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        floor,
        &mut invoices,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    let refusal = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match source.recv_control().await {
                Some(ControlEvent::PeerConnected { .. }) => {}
                Some(event) => break event,
                None => panic!("control channel closed before the floor refusal"),
            }
        }
    })
    .await
    .unwrap();
    match refusal {
        ControlEvent::InvoiceErrorReceived {
            request_id, reason, ..
        } => {
            assert_eq!(request_id, "below-floor");
            assert_eq!(
                reason,
                konsensus_api::invoice_refusal::BELOW_ADMISSION_FLOOR
            );
        }
        other => panic!("expected an admission-floor refusal, got {other:?}"),
    }
    assert!(lightning.list_payments(10).await.unwrap().is_empty());

    let mut refusals = crate::invoice_refusals::RefusalLimits::default();
    for n in 1..crate::peer_invoices::PEER_RATE_BURST {
        handle_invoice_requested_gated(
            &peer,
            &format!("below-{n}"),
            floor - 1,
            "konsensus message",
            true,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &ConfiguredPriceCeilingCache::new(),
            &lightning,
            &target,
            &recipient,
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut refusals,
            floor,
            &mut invoices,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }
    assert!(
        lightning.list_payments(10).await.unwrap().is_empty(),
        "a burst of below-floor requests must not mint invoices"
    );

    handle_invoice_requested_gated(
        &peer,
        "at-raised-floor",
        ceiling.saturating_add(1),
        "konsensus message",
        true,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &ConfiguredPriceCeilingCache::new(),
        &lightning,
        &target,
        &recipient,
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut refusals,
        ceiling.saturating_add(1),
        &mut invoices,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    let payments = lightning.list_payments(10).await.unwrap();
    assert_eq!(payments.len(), 1);
    assert_eq!(payments[0].amount_msat, ceiling.saturating_add(1));

    handle_invoice_requested_gated(
        &peer,
        "at-floor",
        floor,
        "konsensus message",
        true,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &ConfiguredPriceCeilingCache::new(),
        &lightning,
        &target,
        &recipient,
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut refusals,
        floor,
        &mut invoices,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    let payments = lightning.list_payments(10).await.unwrap();
    let mut amounts: Vec<_> = payments
        .into_iter()
        .map(|payment| payment.amount_msat)
        .collect();
    amounts.sort_unstable();
    assert_eq!(amounts, vec![floor, ceiling.saturating_add(1)]);
}

#[tokio::test]
async fn privileged_legacy_admission_requests_create_no_invoice() {
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    for purpose in ["konsensus:admission", "konsensus:admission:200"] {
        issue_privileged_invoice(
            &test_peer_id(),
            "legacy",
            50_000,
            purpose,
            &lightning,
            &transport,
            &pricing,
            &mut invoices,
        )
        .await;
    }
    assert!(
        lightning.list_payments(10).await.unwrap().is_empty(),
        "legacy admission purposes must not mint a stored invoice"
    );
}

#[tokio::test]
async fn unprivileged_non_admission_invoice_request_is_refused_not_issued() {
    // P2: an unprivileged peer asking for an ordinary message invoice gets no
    // invoice on our wallet. Every refusal is counted without per-peer telemetry.
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing = admission_pricing();
    let membrane = konsensus_api::membrane::Membrane::with_capacity(8);
    let mut last_refusal = crate::invoice_refusals::RefusalLimits::default();
    let mut invoices = ready_invoice_book().await;

    handle_invoice_requested_gated(
        &peer_id,
        "req-strange",
        1_000_000,
        "konsensus message",
        false,
        &pricing,
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &lightning,
        &transport,
        &test_peer_id(),
        "127.0.0.1".parse().unwrap(),
        &mut crate::admission_quotes::AdmissionQuotes::default(),
        &membrane,
        &mut last_refusal,
        0,
        &mut invoices,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;

    let payments = lightning.list_payments(10).await.unwrap();
    assert!(
        payments.is_empty(),
        "no invoice may be created for an unprivileged non-admission request"
    );
    let (events, totals) = membrane.read(None, 10);
    assert!(
        events.is_empty(),
        "unpaid requests must not create per-event state"
    );
    assert_eq!(
        totals.refused, 0,
        "event totals exclude aggregate-only refusals"
    );
    assert_eq!(
        membrane.pre_payment_refusals().buckets[0].counts
            [&konsensus_api::membrane::PrePaymentReason::AdmissionRequired],
        1
    );
    for _ in 0..100 {
        handle_invoice_requested_gated(
            &peer_id,
            "req-strange",
            1_000_000,
            "konsensus message",
            false,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &crate::session_handler::ConfiguredPriceCeilingCache::new(),
            &lightning,
            &transport,
            &test_peer_id(),
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &membrane,
            &mut last_refusal,
            0,
            &mut invoices,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }
    assert_eq!(
        membrane
            .pre_payment_refusals()
            .buckets
            .iter()
            .map(|b| b.counts[&konsensus_api::membrane::PrePaymentReason::AdmissionRequired])
            .sum::<u64>(),
        101,
        "count even when refusal replies are throttled"
    );
    assert!(membrane.read(None, 500).0.is_empty());
}

// ── Price query handler tests ──────────────────────────────

#[tokio::test]
async fn unprivileged_price_table_does_not_update_peer_price_cache() {
    let peer_id = test_peer_id();
    let cache = konsensus_pricing::PeerPriceCache::new();
    let mut prices = std::collections::HashMap::new();
    prices.insert("chat".to_string(), 42);

    handle_price_table_received(peer_id, prices, 850_000, 144, 0.0, false, &cache).await;

    assert!(
        cache.get_peer_entry(&peer_id).await.is_none(),
        "unprivileged PriceTableReceived must not create a peer price entry"
    );
}

#[tokio::test]
async fn unprivileged_price_response_does_not_update_peer_price_cache() {
    let peer_id = test_peer_id();
    let cache = konsensus_pricing::PeerPriceCache::new();
    let kind = 100;

    handle_price_response_received(peer_id, kind, 50, 850_001, false, &cache).await;

    assert!(
        cache.get_peer_price(&peer_id, kind).await.is_none(),
        "unprivileged PriceResponseReceived must not create a per-kind peer price"
    );
}

#[tokio::test]
async fn price_query_responds_with_price() {
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine> =
        Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig::default(),
        ));
    let chain: Arc<dyn ChainProvider> = Arc::new(konsensus_chain::MockChainProvider::new());

    // Should not panic — sends PriceResponse (fails silently since no peer connected)
    handle_price_query(
        &peer_id,
        100,
        &pricing,
        &chain,
        &transport,
        &konsensus_storage::SqliteStorage::in_memory().await.unwrap(),
        0,
    )
    .await;
    // No panic = success
}

#[tokio::test]
async fn price_query_skips_response_when_chain_unavailable() {
    use konsensus_core::traits::chain::{BlockHeader, ChainError, FeeEstimate, TrustLevel};

    struct FailingChain;

    #[async_trait::async_trait]
    impl ChainProvider for FailingChain {
        fn trust_level(&self) -> TrustLevel {
            TrustLevel::ServerTrust
        }
        async fn get_block_height(&self) -> Result<u64, ChainError> {
            Err(ChainError::Backend("down".into()))
        }
        async fn get_block_header(&self, _h: u64) -> Result<BlockHeader, ChainError> {
            Err(ChainError::Backend("down".into()))
        }
        async fn estimate_fee(&self, _t: u32) -> Result<FeeEstimate, ChainError> {
            Err(ChainError::Backend("down".into()))
        }
        async fn is_tx_confirmed(&self, _tx: &str, _min: u32) -> Result<bool, ChainError> {
            Err(ChainError::Backend("down".into()))
        }
        async fn is_synced(&self) -> bool {
            false
        }
    }

    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine> =
        Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig::default(),
        ));
    let chain: Arc<dyn ChainProvider> = Arc::new(FailingChain);

    // Should not panic — skips response due to chain failure
    handle_price_query(
        &peer_id,
        100,
        &pricing,
        &chain,
        &transport,
        &konsensus_storage::SqliteStorage::in_memory().await.unwrap(),
        0,
    )
    .await;
    // No panic = success (handler returns early with warning)
}

#[test]
fn routable_peer_addr_filter() {
    use std::net::SocketAddr;
    let parse = |s: &str| s.parse::<SocketAddr>().expect("valid socketaddr");

    // Publicly-routable addresses are accepted.
    assert!(is_routable_peer_addr(&parse("1.2.3.4:9735")));
    assert!(is_routable_peer_addr(&parse("[2606:4700:4700::1111]:9735")));

    // Non-routable IPv4 are rejected (poison-resistance).
    for a in [
        "127.0.0.1:9735",   // loopback
        "0.0.0.0:9735",     // unspecified
        "10.1.2.3:9735",    // RFC1918
        "192.168.1.1:9735", // RFC1918
        "172.16.0.1:9735",  // RFC1918
        "169.254.1.1:9735", // link-local
        "224.0.0.1:9735",   // multicast
        "192.0.2.1:9735",   // documentation
        "1.2.3.4:0",        // zero port
    ] {
        assert!(!is_routable_peer_addr(&parse(a)), "{a} must be rejected");
    }

    // Non-routable IPv6 are rejected.
    for a in [
        "[::1]:9735",          // loopback
        "[::]:9735",           // unspecified
        "[fc00::1]:9735",      // ULA
        "[fd12:3456::1]:9735", // ULA
        "[fe80::1]:9735",      // link-local
        "[ff02::1]:9735",      // multicast
    ] {
        assert!(!is_routable_peer_addr(&parse(a)), "{a} must be rejected");
    }
}

#[tokio::test]
async fn stranger_cannot_quote_file_or_other_service_kinds() {
    // No connected/running node, wallet, or paid contact: the handler receives
    // only an unprivileged request. Its mock provider retains created invoices.
    let peer_id = test_peer_id();
    let transport = make_gossip_test_transport();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine> = Arc::new(
        konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            chat_msat: 2000,
            file_ref_msat: 123_456,
            ..Default::default()
        }),
    );

    let mut quotes = crate::admission_quotes::AdmissionQuotes::default();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let id = konsensus_core::admission_quote::request_id(
        &test_peer_id(),
        &peer_id,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    // Otherwise-valid, bound, live attempts still cannot request another kind.
    for purpose in [
        "konsensus:admission:200",
        "konsensus:admission:100",
        "konsensus:admission",
        "arbitrary invoice",
    ] {
        handle_invoice_requested_gated(
            &peer_id,
            &id,
            1,
            purpose,
            false,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &crate::session_handler::ConfiguredPriceCeilingCache::new(),
            &lightning,
            &transport,
            &test_peer_id(),
            "127.0.0.1".parse().unwrap(),
            &mut quotes,
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            0,
            &mut ready_invoice_book().await,
        &session_with(&peer_id).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }
    assert!(
        lightning.list_payments(10).await.unwrap().is_empty(),
        "unpaid stranger minted a non-chat invoice"
    );
}

#[tokio::test]
async fn stranger_quote_over_noise_creates_no_application_state() {
    use konsensus_core::admission_quote;
    use konsensus_message::{ReachabilityMode, TransportConfig};
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let (_, a) = NodeIdentity::generate().unwrap();
    let (_, b) = NodeIdentity::generate().unwrap();
    let a = Arc::new(a);
    let b = Arc::new(b);
    let peer = *a.node_id();
    let recipient = *b.node_id();
    let transport = |id: Arc<NodeIdentity>| {
        Arc::new(NoiseTransport::new(
            id,
            TransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                admission_mode: ReachabilityMode::PriceOpen,
                whitelist: vec![],
                ..Default::default()
            },
        ))
    };
    let source = transport(a);
    let target = transport(b.clone());
    target.start_listener().await.unwrap();
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let initial_onboarding = storage.get_onboarding_state().await.unwrap();
    let sessions = Arc::new(SessionManager::new(b.clone()));
    let registry = Arc::new(tokio::sync::RwLock::new(PeerRegistry::new()));
    let prices = Arc::new(PeerPriceCache::new());
    let provider = Arc::new(
        konsensus_lightning::shared_mock::SharedMockProvider::new(
            &dir.path().join("mock.sqlite"),
            "b",
            0,
        )
        .unwrap(),
    );
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ws, _ws_rx) = broadcast::channel(8);
    let (delivery, _delivery_rx) = broadcast::channel(8);
    let (pending, _pending_rx) = mpsc::channel(8);
    let (auto, _auto_rx) = mpsc::channel(8);
    let worker = tokio::spawn(run(SessionHandlerDeps {
        call_hangup_invoice: false,
        content_server: None,
        front_door: Default::default(),
        min_admission_cost_msat: 0,
        privacy: Default::default(),
        peer_exchange_floor: 0,
        transport: target.clone(),
        session_manager: sessions.clone(),
        storage: storage.clone(),
        our_node_id: recipient,
        identity: b,
        audit_log: Arc::new(AuditLog::open(dir.path().join("audit.jsonl")).unwrap()),
        pricing: Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig {
                chat_msat: 2000,
                ..Default::default()
            },
        )),
        chain: Arc::new(konsensus_chain::MockChainProvider::new()),
        peer_prices: prices.clone(),
        peer_registry: registry.clone(),
        routing: Arc::new(konsensus_routing::RoutingTable::new(Default::default())),
        gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(Default::default())),
        send_timestamps: Default::default(),
        lightning: provider.clone(),
        lightning_addr: None,
        mock_lightning: true,
        invoice_requests: Default::default(),
        peer_ln_pubkeys: Default::default(),
        peer_ln_key_proofs: Default::default(),
        ws_broadcast: ws,
        ws_delivery_tx: delivery,
        pending_tx: pending,
        starter_hub_tx: None,
        starter_newcomer_tx: None,
        auto_channel_tx: auto,
        shutdown_rx,
    }));
    source
        .connect(&recipient, &target.listen_addr().unwrap().to_string())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let id = admission_quote::request_id(&recipient, &peer, unix);
    let request = Frame::RequestInvoice {
        request_id: id.clone(),
        amount_msat: 1,
        purpose: admission_quote::PURPOSE.into(),
    };
    source.send_frame(&recipient, &request).await.unwrap();
    let bolt11 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match source.recv_control().await.unwrap() {
                ControlEvent::PeerConnected { privileged, .. } => assert!(!privileged),
                ControlEvent::InvoiceResponseReceived {
                    peer_id,
                    request_id,
                    bolt11,
                    payee_binding,
                    ..
                } => {
                    assert_eq!(peer_id, recipient);
                    assert_eq!(request_id, id);
                    break (bolt11, payee_binding);
                }
                event => panic!("unexpected pre-settlement disclosure: {event:?}"),
            }
        }
    })
    .await
    .unwrap();
    let (bolt11, payee_binding) = bolt11;
    let invoice = bolt11.parse::<lightning_invoice::Bolt11Invoice>().unwrap();
    // The quote carries the recipient identity's binding of the payee key.
    let payee_binding = payee_binding.expect("admission quote carries a payee binding");
    assert_eq!(payee_binding.ln_pubkey, invoice.recover_payee_pub_key().to_string());
    assert_eq!(
        konsensus_core::lightning_binding::verify_hex(&recipient, &payee_binding.ln_pubkey, &payee_binding.sig_hex),
        Ok(payee_binding.ln_pubkey.clone())
    );
    assert!(konsensus_core::lightning_binding::verify_hex(&peer, &payee_binding.ln_pubkey, &payee_binding.sig_hex).is_err());
    assert_eq!(invoice.amount_milli_satoshis(), Some(2000));
    assert!(invoice.expiry_time().as_secs() <= 300);
    assert!(invoice.expiry_time().as_secs() > 290);
    assert_eq!(
        invoice.description().to_string(),
        format!("konsensus:{id}:message=2000")
    );
    assert_eq!(
        invoice.recover_payee_pub_key().to_string(),
        provider.get_node_pubkey().await.unwrap()
    );
    source.send_frame(&recipient, &request).await.unwrap();
    let refusal = tokio::time::timeout(Duration::from_secs(2), source.recv_control())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(refusal, ControlEvent::InvoiceErrorReceived { request_id, reason, .. }
        if request_id == id && reason == konsensus_api::invoice_refusal::ADMISSION_RATE_LIMITED),
        "a repeated attempt receives a bounded refusal, never a second quote or service"
    );
    let invoices = provider.list_payments(10).await.unwrap();
    assert!(
        invoices.is_empty(),
        "stranger quote wrote pending backend state"
    );
    assert_eq!(provider.get_balance_msat().await.unwrap(), 0);
    assert!(registry.read().await.is_empty());
    assert!(storage.list_peers().await.unwrap().is_empty());
    assert!(storage.list_sessions().await.unwrap().is_empty());
    assert!(storage.list_files(10).await.unwrap().is_empty());
    assert_eq!(
        storage.get_onboarding_state().await.unwrap(),
        initial_onboarding
    );
    assert!(storage
        .get_messages_for_recipient(&konsensus_core::Recipient::Node(recipient), 10, None)
        .await
        .unwrap()
        .is_empty());
    assert!(!sessions.has_session(&peer).await);
    assert!(prices.get_peer_entry(&peer).await.is_none());
    assert!(target.connected_privileged_peers().await.is_empty());
    shutdown.send(true).unwrap();
    worker.await.unwrap();
    source.shutdown();
    target.shutdown();
}

#[tokio::test]
async fn bound_unsupported_quote_error_preserves_provenance() {
    let recipient = NodeId::from_bytes([1; 32]);
    let sender = NodeId::from_bytes([2; 32]);
    let wrong = NodeId::from_bytes([3; 32]);
    let id = konsensus_core::admission_quote::request_id(&recipient, &sender, 100);
    let map = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (tx, rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
    map.lock().await.insert(id.clone(), tx);
    for privileged in [false, true] {
        handle_invoice_error_received(&wrong, &id, "stateless_quote_unsupported", privileged, &map)
            .await;
        assert_eq!(map.lock().await.len(), 1, "wrong recipient cancelled quote");
    }
    handle_invoice_error_received(&recipient, &id, "stateless_quote_unsupported", false, &map)
        .await;
    let error = rx.await.unwrap().unwrap_err();
    assert_eq!(error.recipient, recipient);
    assert_eq!(error.reason, "stateless_quote_unsupported");
    assert!(map.lock().await.is_empty());
}

#[tokio::test]
async fn lnd_stranger_quote_returns_stable_refusal_over_noise() {
    use konsensus_lightning::lnd::{LndConfig, LndProvider};
    use konsensus_message::{ReachabilityMode, TransportConfig};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let (_, a) = NodeIdentity::generate().unwrap();
    let (_, b) = NodeIdentity::generate().unwrap();
    let peer = *a.node_id();
    let recipient = *b.node_id();
    let make = |id| {
        Arc::new(NoiseTransport::new(
            Arc::new(id),
            TransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                admission_mode: ReachabilityMode::PriceOpen,
                whitelist: vec![],
                ..Default::default()
            },
        ))
    };
    let source = make(a);
    let target = make(b);
    target.start_listener().await.unwrap();
    source
        .connect(&recipient, &target.listen_addr().unwrap().to_string())
        .await
        .unwrap();
    assert!(matches!(
        source.recv_control().await,
        Some(ControlEvent::PeerConnected { .. })
    ));
    // An accidental create_invoice fallback would hit this unreachable endpoint,
    // return a different error and fail the expected stateless refusal assertion.
    let provider: Arc<dyn LightningProvider> = Arc::new(
        LndProvider::new(LndConfig {
            api_url: "http://127.0.0.1:1".into(),
            macaroon_hex: "00".into(),
            tls_cert_path: None,
        })
        .unwrap(),
    );
    let mut quotes = crate::admission_quotes::AdmissionQuotes::default();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let request_id = konsensus_core::admission_quote::request_id(
        &recipient,
        &peer,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    handle_invoice_requested_gated(
        &peer,
        &request_id,
        1,
        konsensus_core::admission_quote::PURPOSE,
        false,
        &admission_pricing(),
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
        &provider,
        &target,
        &recipient,
        "127.0.0.1".parse().unwrap(),
        &mut quotes,
        &konsensus_api::membrane::Membrane::with_capacity(8),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        0,
        &mut ready_invoice_book().await,
        &session_with(&peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
    let event = tokio::time::timeout(Duration::from_secs(2), source.recv_control())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(event, ControlEvent::InvoiceErrorReceived { peer_id, request_id: id, reason, .. }
        if peer_id == recipient && id == request_id && reason == "stateless_quote_unsupported")
    );
    assert!(target.connected_privileged_peers().await.is_empty());
    source.shutdown();
    target.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaid_request_flood_does_not_stall_other_peers() {
    use konsensus_message::{ReachabilityMode, TransportConfig};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };
    const FLOOD_REQUESTS: usize = 5000;
    const MAX_HANDLING_TIME: Duration = Duration::from_secs(5);
    let make = || {
        let (_, identity) = NodeIdentity::generate().unwrap();
        let id = *identity.node_id();
        (
            id,
            Arc::new(NoiseTransport::new(
                Arc::new(identity),
                TransportConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    admission_mode: ReachabilityMode::PriceOpen,
                    ..Default::default()
                },
            )),
        )
    };
    let (recipient, target) = make();
    let (_, attacker) = make();
    let (healthy_id, healthy) = make();
    // Prepare the healthy peer once, as in the real handler. The attacker has
    // no session: refusing it must not perform X3DH or inspect session state.
    let sessions = session_with(&healthy_id).await;
    target.add_to_whitelist(&healthy_id).await;
    target.start_listener().await.unwrap();
    let addr = target.listen_addr().unwrap().to_string();
    attacker.connect(&recipient, &addr).await.unwrap();
    healthy.connect(&recipient, &addr).await.unwrap();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let handled = Arc::new(AtomicUsize::new(0));
    let membrane = Arc::new(konsensus_api::membrane::Membrane::with_capacity(64));
    let handler = {
        let target = Arc::clone(&target);
        let lightning = Arc::clone(&lightning);
        let handled = Arc::clone(&handled);
        let membrane = Arc::clone(&membrane);
        tokio::spawn(async move {
            let mut quotes = crate::admission_quotes::AdmissionQuotes::default();
            let mut limits = crate::invoice_refusals::RefusalLimits::default();
            let mut peer_invoices = ready_invoice_book().await;
            let mut max_handling_time = Duration::ZERO;
            while let Some(event) = target.recv_control().await {
                if let ControlEvent::InvoiceRequested {
                    peer_id,
                    request_id,
                    amount_msat,
                    purpose,
                    privileged,
                    source_ip,
                } = event
                {
                    let started = Instant::now();
                    handle_invoice_requested_gated(
                        &peer_id,
                        &request_id,
                        amount_msat,
                        &purpose,
                        privileged,
                        &admission_pricing(),
                        &ReadinessHeightCache::new(Arc::new(
                            konsensus_chain::MockChainProvider::new(),
                        )),
                        &crate::session_handler::ConfiguredPriceCeilingCache::new(),
                        &lightning,
                        &target,
                        &recipient,
                        source_ip,
                        &mut quotes,
                        &membrane,
                        &mut limits,
                        0,
                        &mut peer_invoices,
                        &sessions,
                        &NodeIdentity::generate().unwrap().1,
                    )
                    .await;
                    max_handling_time = max_handling_time.max(started.elapsed());
                    if handled.fetch_add(1, Ordering::Release) + 1 == FLOOD_REQUESTS + 1 {
                        break;
                    }
                }
            }
            max_handling_time
        })
    };
    // The attacker never drains its control receiver. Unbounded replies would
    // eventually stop its reader and fill the recipient's TCP send buffer.
    // Completion requires all requests to be handled and the healthy peer's
    // reply. The outer hang guard tolerates low throughput on slow runners
    // (the flood alone takes ~50 s; on a loaded 2-core runner in the full
    // suite, ~120 s); the separate per-call bound catches finite socket-write
    // stalls (e.g. an inline send_frame waiting for its 30 s timeout instead
    // of queueing).
    let started = Instant::now();
    let healthy_sent = std::sync::atomic::AtomicBool::new(false);
    let max_handling_time = tokio::time::timeout(Duration::from_secs(300), async {
        for i in 0..FLOOD_REQUESTS {
            attacker
                .send_frame(
                    &recipient,
                    &Frame::RequestInvoice {
                        // Stay at the wire cap so this exercises handler/reply
                        // backpressure, rather than the invalid-frame ban.
                        request_id: format!(
                            "{i:04}{}",
                            "x".repeat(konsensus_message::wire::MAX_CONTROL_ID_BYTES - 4)
                        ),
                        amount_msat: 1000,
                        purpose: "konsensus message".into(),
                    },
                )
                .await
                .unwrap();
        }
        while handled.load(Ordering::Acquire) < FLOOD_REQUESTS {
            tokio::task::yield_now().await;
        }
        assert!(
            lightning.list_payments(100).await.unwrap().is_empty(),
            "unpaid flood must issue no invoices"
        );
        healthy_sent.store(true, Ordering::Release);
        healthy
            .send_frame(
                &recipient,
                &Frame::RequestInvoice {
                    request_id: "healthy".into(),
                    amount_msat: 1000,
                    purpose: "konsensus message".into(),
                },
            )
            .await
            .unwrap();
        loop {
            if let Some(ControlEvent::InvoiceResponseReceived { request_id, .. }) =
                healthy.recv_control().await
            {
                assert_eq!(request_id, "healthy");
                break;
            }
        }
        // Join after the healthy reply so its handling time is included too,
        // and a handler panic cannot silently pass the latency assertion.
        handler.await.expect("invoice request handler panicked")
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "unpaid flood stalled the global control loop or another peer: \
             handled {} of {FLOOD_REQUESTS} flood requests in {:?}; healthy request sent: {}",
            handled.load(Ordering::Acquire),
            started.elapsed(),
            healthy_sent.load(Ordering::Acquire),
        )
    });
    assert!(
        max_handling_time < MAX_HANDLING_TIME,
        "single invoice request stalled the global control loop: {max_handling_time:?} (limit {MAX_HANDLING_TIME:?})"
    );
    let (events, totals) = membrane.read(None, 100);
    assert!(events.len() <= 1);
    assert!(totals.refused <= 1);
    attacker.shutdown();
    healthy.shutdown();
    target.shutdown();
}

#[test]
fn demo_pre_payment_frames_count_without_retaining_strangers() {
    use konsensus_api::membrane::{Membrane, PrePaymentReason};
    let membrane = Membrane::default();
    let mut rx = membrane.subscribe();
    for n in 0..100u8 {
        let peer_id = NodeId::from_bytes([n; 32]);
        for privileged in [false, true] {
            let message_id = konsensus_core::MessageId::from_bytes([n; 32]);
            let envelope = konsensus_core::UkmEnvelopeBuilder::new(
                1,
                peer_id,
                konsensus_core::Recipient::Node(test_peer_id()),
                b"do not retain".to_vec(),
                konsensus_core::PaymentProof::new([0; 32], [0; 32], 0),
            )
            .build();
            let events = [
                ControlEvent::SessionInit {
                    peer_id,
                    init_data: serde_json::json!({"secret": "do not retain"}),
                    privileged,
                    connection: Arc::new(no_hello_connection()),
                },
                ControlEvent::SessionAck {
                    peer_id,
                    privileged,
                    connection: Arc::new(no_hello_connection()),
                },
                ControlEvent::RatchetInit {
                    peer_id,
                    payload: b"do not retain".to_vec(),
                    privileged,
                    connection: Arc::new(no_hello_connection()),
                },
                ControlEvent::MessageAcked {
                    paid_until_ms: None,
                    duplicate: false,
                    peer_id,
                    message_id,
                    privileged,
                },
                ControlEvent::MessageRejected {
                    peer_id,
                    message_id,
                    reason: "do not retain".into(),
                    privileged,
                },
                ControlEvent::PriceQueryReceived {
                    peer_id,
                    kind: 1,
                    privileged,
                },
                ControlEvent::PriceResponseReceived {
                    peer_id,
                    kind: 1,
                    price_msat: 1,
                    block_height: 1,
                    privileged,
                },
                ControlEvent::PeerExchangeReceived {
                    peer_id,
                    peers: vec![],
                    privileged,
                },
                ControlEvent::GossipReceived {
                    from_peer: peer_id,
                    envelope: Box::new(envelope),
                    privileged,
                },
                ControlEvent::PrekeyOffer {
                    peer_id,
                    bundle: serde_json::json!({"secret": "do not retain"}),
                    privileged,
                    connection: Arc::new(no_hello_connection()),
                    received_at: std::time::Instant::now(),
                },
                ControlEvent::PriceTableReceived {
                    peer_id,
                    prices: Default::default(),
                    block_height: 1,
                    valid_blocks: 1,
                    trust_discount: 0.0,
                    privileged,
                },
                ControlEvent::LightningInfoReceived {
                    peer_id,
                    ln_pubkey: "private-ln-key".into(),
                    ln_addr: Some("192.0.2.123:9735".into()),
                    identity_sig: vec![],
                    ln_key_sig: String::new(),
                    route_hops: Vec::new(),
                    privileged,
                    generation: std::time::Instant::now(),
                },
                ControlEvent::PeerExchangeRequested {
                    peer_id,
                    privileged,
                },
            ];
            for event in events {
                let delivery = matches!(
                    event,
                    ControlEvent::MessageAcked { .. }
                        | ControlEvent::MessageRejected { .. }
                        | ControlEvent::PeerExchangeRequested { .. }
                );
                assert_eq!(
                    refuse_unpaid_control(&event, &membrane),
                    !privileged && !delivery
                );
            }
        }
    }
    let snapshot = membrane.pre_payment_refusals();
    for (reason, expected) in [
        (PrePaymentReason::SessionBeforePayment, 400),
        (PrePaymentReason::DeliveryBeforePayment, 0),
        (PrePaymentReason::PriceBeforePayment, 300),
        (PrePaymentReason::LightningInfoBeforePayment, 100),
        (PrePaymentReason::PeerExchangeBeforePayment, 100),
        (PrePaymentReason::GossipBeforePayment, 100),
    ] {
        assert_eq!(
            snapshot
                .buckets
                .iter()
                .map(|b| b.counts.get(&reason).copied().unwrap_or(0))
                .sum::<u64>(),
            expected
        );
    }
    let serialized = serde_json::to_string(&snapshot).unwrap();
    for secret in [
        "do not retain",
        "private-ln-key",
        "192.0.2.123",
        &test_peer_id().to_hex(),
        "peer_id",
        "counterparty",
        "source_ip",
        "request_id",
    ] {
        assert!(!serialized.contains(secret), "aggregate leaked {secret}");
    }
    assert!(membrane.read(None, 500).0.is_empty());
    assert!(rx.try_recv().is_err());
    assert!(
        !refuse_unpaid_control(
            &ControlEvent::PeerConnected {
                peer_id: test_peer_id(),
                privileged: false
            },
            &membrane
        ),
        "connecting is not a refused frame"
    );
}

#[tokio::test]
async fn delivery_receipts_only_advance_matching_sent_rows_and_never_unpaid_weights() {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    let mut limits = DeliveryConfirmationBudget::default();
    let own = make_peer_id(61);
    let peer = make_peer_id(62);
    let impostor = make_peer_id(63);
    let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let storage: Arc<dyn Storage> = db.clone();
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(16);
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let env = UkmEnvelopeBuilder::new(
        100,
        own,
        Recipient::Node(peer),
        vec![1],
        PaymentProof::new(sha2::Sha256::digest([4; 32]).into(), [4; 32], 1000),
    )
    .build();
    db.store_message(&env).await.unwrap();
    db.queue_pending_delivery(&env.id, &peer).await.unwrap();
    for rejection in [
        None,
        Some("storage error"),
        Some("replay detected: nonce already used"),
    ] {
        handle_delivery_confirmation(
            &peer,
            &env.id,
            rejection,
            false,
            &own,
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut limits, None)
        .await;
    }
    assert!(
        updates.try_recv().is_err(),
        "unsent ids are not delivery receipts"
    );
    db.mark_pending_sent(&env.id, &peer).await.unwrap();
    handle_delivery_confirmation(
        &impostor,
        &env.id,
        None,
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    handle_delivery_confirmation(
        &peer,
        &konsensus_core::MessageId::from_bytes([9; 32]),
        None,
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert!(updates.try_recv().is_err());
    handle_delivery_confirmation(
        &peer,
        &env.id,
        Some("storage error"),
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert_eq!(updates.try_recv().unwrap().status, "rejected");
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 1);
    handle_delivery_confirmation(
        &peer,
        &env.id,
        None,
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert_eq!(updates.try_recv().unwrap().status, "delivered");
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 0);
    handle_delivery_confirmation(
        &peer,
        &env.id,
        None,
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert!(
        updates.try_recv().is_err(),
        "duplicate ACK cannot update weights or emit twice"
    );
    assert!(routing.get_peer_weight(&peer).await.is_none());
    // Explicit compatibility mapping consumes only an own, dispatched row.
    db.prepare_delivery(&env.id, &peer).await.unwrap();
    handle_delivery_confirmation(
        &peer,
        &env.id,
        Some("replay detected: nonce already used"),
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert_eq!(updates.try_recv().unwrap().status, "delivered");
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 0);
    assert!(routing.get_peer_weight(&peer).await.is_none());
    assert!(std::fs::read_to_string(dir.path().join("audit.jsonl"))
        .unwrap()
        .contains("acked_legacy"));
}

#[tokio::test]
async fn definitive_paid_rejects_are_terminal_and_transient_rejects_back_off() {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    for reason in [
        "payment proof already used: hash",
        "insufficient payment: required 2000 msat, got 1000 msat",
        "recipient mismatch: envelope addressed to a, this node is b",
        "invalid signature: bad signature",
        "call_not_reachable", // A refused device wait is final; resends only repeat it.
        "storage error",
        "lightning verification failed: offline",
        "session_handover: retry the existing operation",
        "undecryptable: recovery pending",
    ] {
        let mut limits = DeliveryConfirmationBudget::default();
        let own = make_peer_id(61);
        let peer = make_peer_id(62);
        let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
        let storage: Arc<dyn Storage> = db.clone();
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, mut updates) = broadcast::channel(16);
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let env = UkmEnvelopeBuilder::new(
            0,
            own,
            Recipient::Node(peer),
            vec![1],
            PaymentProof::new(sha2::Sha256::digest([4; 32]).into(), [4; 32], 1000),
        )
        .build();
        db.store_message(&env).await.unwrap();
        db.prepare_delivery(&env.id, &peer).await.unwrap();
        let recover = handle_delivery_confirmation(
            &peer,
            &env.id,
            Some(reason),
            false,
            &own,
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut limits, None)
        .await;
        assert_eq!(recover, reason.starts_with("session_handover:"));
        let terminal = !matches!(
            reason,
            "storage error" | "lightning verification failed: offline" | "session_handover: retry the existing operation" | "undecryptable: recovery pending"
        );
        assert_eq!(
            updates.try_recv().unwrap().status,
            if terminal { "failed_paid" } else { "rejected" }
        );
        assert!(
            db.get_pending_for_peer(&peer).await.unwrap().is_empty(),
            "no immediate resend: {reason}"
        );
        let (state, attempts): (String, i64) =
            sqlx::query_as("SELECT state, attempts FROM pending_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(state, if terminal { "failed_paid" } else { "pending" });
        assert_eq!(attempts, 1);
        assert!(
            db.mark_pending_sent(&env.id, &peer).await.is_err(),
            "stale flusher snapshot cannot bypass rejection"
        );
        handle_delivery_confirmation(
            &peer,
            &env.id,
            Some(reason),
            false,
            &own,
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut limits, None)
        .await;
        assert!(updates.try_recv().is_err(), "one rejection per dispatch");
        if terminal {
            db.cleanup_stale_pending(1).await.unwrap();
            assert!(db.get_pending_for_peer(&peer).await.unwrap().is_empty());
            assert!(
                !db.acknowledge_pending(&env.id, &peer, &own).await.unwrap(),
                "terminal state cannot regress"
            );
        } else {
            let retry: i64 = sqlx::query_scalar("SELECT retry_after_ms FROM pending_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            assert!(retry > now + 50_000);
            sqlx::query("UPDATE pending_deliveries SET retry_after_ms = 1")
                .execute(db.pool())
                .await
                .unwrap();
            assert_eq!(db.get_pending_for_peer(&peer).await.unwrap().len(), 1);
            db.mark_pending_sent(&env.id, &peer).await.unwrap();
            handle_delivery_confirmation(
                &peer,
                &env.id,
                Some(reason),
                false,
                &own,
                &storage,
                &timestamps,
                &routing,
                &ws,
                &audit,
                &mut limits,
             None)
            .await;
            let retry: i64 = sqlx::query_scalar("SELECT retry_after_ms FROM pending_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert!(
                retry > now + 110_000,
                "successive transient rejects increase the delay"
            );
        }
        assert!(db.get_message(&env.id).await.unwrap().is_some());
        assert!(routing.get_peer_weight(&peer).await.is_none());
    }
}

#[tokio::test]
async fn unpaid_confirmation_flood_is_bounded_before_storage_even_across_peer_churn() {
    let mut limits = DeliveryConfirmationBudget::default();
    let own = make_peer_id(61);
    let peer = make_peer_id(62);
    let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let storage: Arc<dyn Storage> = db.clone();
    let env = konsensus_core::UkmEnvelopeBuilder::new(
        0,
        own,
        konsensus_core::Recipient::Node(peer),
        vec![1],
        konsensus_core::PaymentProof::new(sha2::Sha256::digest([4; 32]).into(), [4; 32], 1000),
    )
    .build();
    db.store_message(&env).await.unwrap();
    db.prepare_delivery(&env.id, &peer).await.unwrap();
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(16);
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    // Both unknown ACKs and rejects consume the shared per-peer allowance.
    for n in 0..32 {
        handle_delivery_confirmation(
            &peer,
            &konsensus_core::MessageId::from_bytes([9; 32]),
            if n % 2 == 0 {
                None
            } else {
                Some("storage error")
            },
            false,
            &own,
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut limits, None)
        .await;
    }
    handle_delivery_confirmation(
        &peer,
        &env.id,
        None,
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert_eq!(
        db.count_pending_deliveries().await.unwrap(),
        1,
        "exhausted peer cannot reach the ACK DELETE"
    );
    assert!(updates.try_recv().is_err());
    let now = tokio::time::Instant::now();
    let allowed = (0..1000)
        .filter(|n| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&(*n as u32).to_le_bytes());
            limits.allow(&NodeId::from_bytes(bytes), false, now)
        })
        .count();
    assert_eq!(
        allowed, 96,
        "peer churn cannot exceed the global 128/s budget"
    );
    assert!(
        limits.peers.len() <= 128,
        "attacker identities cannot grow memory without bound"
    );
    assert!(
        limits.allow(&peer, true, now),
        "privileged confirmations remain available"
    );
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    handle_delivery_confirmation(
        &peer,
        &env.id,
        None,
        false,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
     None)
    .await;
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 0);
    assert_eq!(updates.try_recv().unwrap().status, "delivered");
}

#[tokio::test]
async fn legacy_lost_ack_recovers_after_nonce_expiry_and_sender_restart() {
    use konsensus_core::gate::{GateConfig, PaymentGate};
    use konsensus_core::{PaymentProof, Recipient, Signature, UkmEnvelopeBuilder};
    let dir = tempfile::tempdir().unwrap();
    let (_, alice) = konsensus_core::NodeIdentity::generate().unwrap();
    let own = *alice.node_id();
    let peer = make_peer_id(62);
    let mut env = UkmEnvelopeBuilder::new(
        0,
        own,
        Recipient::Node(peer),
        vec![1],
        PaymentProof::new(sha2::Sha256::digest([4; 32]).into(), [4; 32], 1000),
    )
    .build();
    env.signature = Signature::from_ed25519(&alice.sign(&env.signable_bytes()));
    let recipient = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let gate = PaymentGate::with_config(GateConfig {
        verify_lightning_settlement: false,
        ..Default::default()
    });
    let pricing = konsensus_pricing::StaticPricingEngine::new(Default::default());
    gate.verify(&env, &recipient, &pricing, None, None, 0.0, Some(&peer))
        .await
        .unwrap();
    recipient.store_message(&env).await.unwrap();
    let before = gate
        .verify(&env, &recipient, &pricing, None, None, 0.0, Some(&peer))
        .await
        .unwrap_err();
    assert_eq!(before.to_string(), "replay detected: nonce already used");
    sqlx::query("UPDATE nonces SET received_at = '2000-01-01T00:00:00.000Z'")
        .execute(recipient.pool())
        .await
        .unwrap();
    assert_eq!(recipient.cleanup_expired_nonces(3600).await.unwrap(), 1);
    let reason = gate
        .verify(&env, &recipient, &pricing, None, None, 0.0, Some(&peer))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        reason,
        format!(
            "payment proof already used: {}",
            hex::encode(env.payment_proof.payment_hash)
        )
    );
    for case in ["exact", "peer", "id", "sender", "unsent", "hash", "suffix"] {
        let path = dir.path().join(format!("{case}.sqlite"));
        let db = konsensus_storage::SqliteStorage::open(path.to_str().unwrap())
            .await
            .unwrap();
        db.store_message(&env).await.unwrap();
        db.queue_pending_delivery(&env.id, &peer).await.unwrap();
        if case != "unsent" {
            db.mark_pending_sent(&env.id, &peer).await.unwrap();
        }
        db.pool().close().await;
        let db = Arc::new(
            konsensus_storage::SqliteStorage::open(path.to_str().unwrap())
                .await
                .unwrap(),
        );
        let storage: Arc<dyn Storage> = db.clone();
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, mut updates) = broadcast::channel(16);
        let audit = AuditLog::open(dir.path().join(format!("{case}.jsonl"))).unwrap();
        let mut budget = DeliveryConfirmationBudget::default();
        let other = make_peer_id(63);
        let other_id = konsensus_core::MessageId::from_bytes([9; 32]);
        let response = match case {
            "hash" => format!("payment proof already used: {}", "ab".repeat(32)),
            "suffix" => format!("{reason} extra"),
            _ => reason.clone(),
        };
        handle_delivery_confirmation(
            if case == "peer" { &other } else { &peer },
            if case == "id" { &other_id } else { &env.id },
            Some(&response),
            case == "exact",
            if case == "sender" { &other } else { &own },
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut budget, None)
        .await;
        if case == "exact" {
            assert_eq!(db.count_pending_deliveries().await.unwrap(), 0);
            assert_eq!(updates.try_recv().unwrap().status, "delivered");
            assert!(
                std::fs::read_to_string(dir.path().join(format!("{case}.jsonl")))
                    .unwrap()
                    .contains("acked_legacy")
            );
        } else {
            assert_eq!(db.count_pending_deliveries().await.unwrap(), 1, "{case}");
            if let Ok(update) = updates.try_recv() {
                assert_eq!(update.status, "failed_paid");
            }
        }
        assert!(routing.get_peer_weight(&peer).await.is_none());
    }
}

#[tokio::test]
async fn accepted_chain_price_rise_and_delayed_ack_never_fail_paid() {
    use konsensus_core::gate::{GateConfig, PaymentGate};
    use konsensus_core::kind::KIND_CHAT;
    use konsensus_core::traits::chain::{BlockHeader, ChainError, FeeEstimate, TrustLevel};
    use konsensus_core::traits::pricing::PricingEngine;
    use konsensus_core::{PaymentProof, Recipient, Signature, UkmEnvelopeBuilder};
    use konsensus_storage::PaidAcceptance;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Exercise the production chain-aware pricing engine, default EMA and cap.
    // Only the external fee data changes; zero cache TTL compresses the normal
    // one-minute refresh interval so this bounded probe needs no wall-clock wait.
    struct FeeSpikeChain {
        inner: konsensus_chain::MockChainProvider,
        sat_per_vb: AtomicU64,
    }
    #[async_trait::async_trait]
    impl ChainProvider for FeeSpikeChain {
        fn trust_level(&self) -> TrustLevel {
            self.inner.trust_level()
        }
        async fn get_block_height(&self) -> Result<u64, ChainError> {
            self.inner.get_block_height().await
        }
        async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
            self.inner.get_block_header(height).await
        }
        async fn estimate_fee(&self, target_blocks: u32) -> Result<FeeEstimate, ChainError> {
            Ok(FeeEstimate {
                target_blocks,
                sat_per_vbyte: self.sat_per_vb.load(Ordering::SeqCst) as f64,
            })
        }
        async fn is_tx_confirmed(
            &self,
            txid: &str,
            confirmations: u32,
        ) -> Result<bool, ChainError> {
            self.inner.is_tx_confirmed(txid, confirmations).await
        }
        async fn is_synced(&self) -> bool {
            self.inner.is_synced().await
        }
    }
    let chain = Arc::new(FeeSpikeChain {
        inner: konsensus_chain::MockChainProvider::new(),
        sat_per_vb: AtomicU64::new(1),
    });
    let pricing = konsensus_pricing::ChainAwarePricingEngine::new(
        konsensus_pricing::ChainAwarePricingConfig {
            base: konsensus_pricing::StaticPricingConfig {
                chat_msat: 1_000,
                ..Default::default()
            },
            cache_ttl: std::time::Duration::ZERO,
            ..Default::default()
        },
        chain.clone(),
    );
    let paid_msat = pricing.get_price_msat(KIND_CHAT).await.unwrap();
    assert_eq!(paid_msat, 1_018);

    let alice = identity_from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    let bob = identity_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
    let own = *alice.node_id();
    let peer = *bob.node_id();
    let whitelist = std::collections::HashSet::from([own]);
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let hash = wallet.inject_inbound_keysend(paid_msat, None).await;
    let settled = wallet.get_payment_status(&hash).await.unwrap();
    let proof = PaymentProof::new(
        hex::decode(&hash).unwrap().try_into().unwrap(),
        hex::decode(settled.preimage.unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        paid_msat,
    );
    let mut envelope =
        UkmEnvelopeBuilder::new(KIND_CHAT, own, Recipient::Node(peer), vec![1, 2, 3], proof)
            .build();
    envelope.signature = Signature::from_ed25519(&alice.sign(&envelope.signable_bytes()));
    let gate = PaymentGate::with_config(GateConfig {
        verify_lightning_settlement: true,
        ..Default::default()
    });
    let recipient = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());

    // Production receive ordering: validate first, then atomic acceptance.
    gate.validate_paid_envelope(
        &envelope,
        &pricing,
        Some(&whitelist),
        Some(&wallet),
        0.0,
        Some(&peer),
    )
    .await
    .unwrap();
    assert_eq!(
        recipient.accept_paid_envelope(&envelope).await.unwrap(),
        PaidAcceptance::Accepted
    );
    // Lose the ACK. While the price remains unchanged, the same validated
    // signed envelope correctly reaches AlreadyAccepted (duplicate ACK).
    gate.validate_paid_envelope(
        &envelope,
        &pricing,
        Some(&whitelist),
        Some(&wallet),
        0.0,
        Some(&peer),
    )
    .await
    .unwrap();
    assert_eq!(
        recipient.accept_paid_envelope(&envelope).await.unwrap(),
        PaidAcceptance::AlreadyAccepted
    );

    // Price refresh after congestion. Even granting the maximum 50% routing
    // discount cannot save this already-accepted proof from re-pricing.
    chain.sat_per_vb.store(1000, Ordering::SeqCst);
    let new_price = pricing.get_price_msat(KIND_CHAT).await.unwrap();
    assert_eq!(
        new_price, 5_000,
        "production default 5x cap remains enforced"
    );
    let receipts = konsensus_storage::StorageNonceAdapter::new(recipient.clone());
    assert!(
        gate.validate_received_paid_envelope(
            &envelope,
            &receipts,
            &pricing,
            Some(&whitelist),
            Some(&wallet),
            0.5,
            Some(&peer)
        )
        .await
        .unwrap(),
        "already-accepted evidence precedes current pricing"
    );
    assert!(recipient.get_message(&envelope.id).await.unwrap().is_some());

    let sender = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    sender.store_message(&envelope).await.unwrap();
    sender.prepare_delivery(&envelope.id, &peer).await.unwrap();
    let storage: Arc<dyn Storage> = sender.clone();
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(16);
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let mut budget = DeliveryConfirmationBudget::default();
    // Model an authenticated, whitelisted/privileged counterparty: the
    // PriceOpen unpaid-stranger suppression does not apply to this case.
    handle_delivery_confirmation(
        &peer,
        &envelope.id,
        None,
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut budget,
     None)
    .await;
    assert_eq!(updates.try_recv().unwrap().status, "delivered");
    assert_eq!(sender.count_pending_deliveries().await.unwrap(), 0);
    // A delayed original ACK is harmless after duplicate-ACK completion.
    handle_delivery_confirmation(
        &peer,
        &envelope.id,
        None,
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut budget,
     None)
    .await;
    assert!(updates.try_recv().is_err());
    assert_eq!(sender.count_pending_deliveries().await.unwrap(), 0);
}

#[tokio::test]
async fn recovery_announces_lightning_once_only_to_privileged_connected_peers() {
    use konsensus_message::{ReachabilityMode, TransportConfig};
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let (_, a) = NodeIdentity::generate().unwrap();
    let (_, b) = NodeIdentity::generate().unwrap();
    let (_, c) = NodeIdentity::generate().unwrap();
    let a = Arc::new(a);
    let b = Arc::new(b);
    let c = Arc::new(c);
    let build = |id: Arc<NodeIdentity>, whitelist| {
        Arc::new(NoiseTransport::new(
            id,
            TransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                admission_mode: ReachabilityMode::PriceOpen,
                whitelist,
                ..Default::default()
            },
        ))
    };
    let source = build(a.clone(), vec![*b.node_id()]);
    let stranger = build(c, vec![*b.node_id()]);
    let target = build(b.clone(), vec![*a.node_id()]);
    target.start_listener().await.unwrap();
    let addr = target.listen_addr().unwrap().to_string();
    source.connect(b.node_id(), &addr).await.unwrap();
    stranger.connect(b.node_id(), &addr).await.unwrap();
    // Drain connection events; no session handler has sent LightningInfo yet.
    assert!(matches!(
        source.recv_control().await,
        Some(ControlEvent::PeerConnected { .. })
    ));
    assert!(matches!(
        stranger.recv_control().await,
        Some(ControlEvent::PeerConnected { .. })
    ));
    // A wallet with private inbound channels that cannot prove its key: the
    // announcement still goes out, without any route hops.
    struct HopsWithoutProof(Arc<dyn LightningProvider>);
    #[async_trait::async_trait]
    impl LightningProvider for HopsWithoutProof {
        async fn create_invoice(&self, a: u64, d: &str, e: u32) -> Result<konsensus_core::traits::lightning::Invoice, konsensus_core::traits::lightning::LightningError> {
            self.0.create_invoice(a, d, e).await
        }
        async fn pay_invoice(&self, b: &str) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
            self.0.pay_invoice(b).await
        }
        async fn get_payment_status(&self, h: &str) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
            self.0.get_payment_status(h).await
        }
        async fn get_balance_msat(&self) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
            self.0.get_balance_msat().await
        }
        async fn is_available(&self) -> bool {
            self.0.is_available().await
        }
        async fn get_node_pubkey(&self) -> Option<String> {
            self.0.get_node_pubkey().await
        }
        async fn inbound_route_hops(&self) -> Vec<konsensus_core::traits::lightning::RouteHop> {
            vec![konsensus_core::traits::lightning::RouteHop {
                src: self.0.get_node_pubkey().await.unwrap(),
                scid: 42,
                fee_base_msat: 1,
                fee_ppm: 1,
                cltv_expiry_delta: 40,
                htlc_minimum_msat: None,
                htlc_maximum_msat: None,
            }]
        }
    }
    let lightning: Arc<dyn LightningProvider> = Arc::new(HopsWithoutProof(Arc::new(
        konsensus_lightning::shared_mock::SharedMockProvider::new(
            &dir.path().join("ledger.sqlite"),
            "recovered",
            0,
        )
        .unwrap(),
    )));
    assert!(!lightning.inbound_route_hops().await.is_empty());
    let sent = route_hop_share::SentElsewhere::default();
    let expected = lightning.get_node_pubkey().await.unwrap();
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let (ws, _) = broadcast::channel(8);
    let mut was_ready = false;
    refresh_recovered_lightning(
        &mut was_ready,
        b.as_ref(),
        &target,
        &lightning,
        &None,
        &storage,
        &ws,
        *b.node_id(),
        &sent,
    )
    .await;
    let event = tokio::time::timeout(Duration::from_secs(2), source.recv_control())
        .await
        .unwrap()
        .unwrap();
    match event {
        ControlEvent::LightningInfoReceived {
            ln_pubkey,
            identity_sig,
            ln_key_sig,
            route_hops,
            ..
        } => {
            assert_eq!(ln_pubkey, expected);
            assert!(ln_key_sig.is_empty(), "this wallet cannot prove its key");
            assert!(route_hops.is_empty(), "no route hops without the key proof");
            let generation = target
                .privileged_connections()
                .await
                .into_iter()
                .find(|(peer, _)| peer == a.node_id())
                .unwrap()
                .1;
            assert_eq!(
                sent.take(),
                vec![((*a.node_id(), generation), vec![])],
                "the hop watcher learns the peer now holds none"
            );
            // The announcement is bound to our identity so the peer can pay it.
            lightning_binding::verify(b.node_id(), &ln_pubkey, &identity_sig).unwrap();
        }
        other => panic!("expected LightningInfoReceived, got {other:?}"),
    }
    refresh_recovered_lightning(
        &mut was_ready,
        b.as_ref(),
        &target,
        &lightning,
        &None,
        &storage,
        &ws,
        *b.node_id(),
        &sent,
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), source.recv_control())
            .await
            .is_err(),
        "duplicate announcement"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stranger.recv_control())
            .await
            .is_err(),
        "unpaid stranger received identity"
    );
    source.shutdown();
    stranger.shutdown();
    target.shutdown();
}

struct NoInvoiceWallet;
#[async_trait::async_trait]
impl LightningProvider for NoInvoiceWallet {
    async fn create_stateless_invoice(
        &self,
        _: u64,
        _: &str,
        _: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        panic!("unready chain must not issue an invoice")
    }
    async fn create_invoice(
        &self,
        _: u64,
        _: &str,
        _: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        panic!("no stateful fallback")
    }
    async fn pay_invoice(
        &self,
        _: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        panic!("no payment")
    }
    async fn get_payment_status(
        &self,
        _: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        panic!("no payment state")
    }
    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        Ok(0)
    }
    async fn is_available(&self) -> bool {
        true
    }
}

// No sockets: exercise the same preparation path used by the inbound handler.
#[tokio::test(start_paused = true)]
async fn unavailable_admission_quote_is_prompt_and_creates_no_payment() {
    use konsensus_core::traits::chain::{BlockHeader, ChainError, FeeEstimate, TrustLevel};
    struct Chain {
        mode: u8,
    }
    #[async_trait::async_trait]
    impl ChainProvider for Chain {
        fn trust_level(&self) -> TrustLevel {
            TrustLevel::ServerTrust
        }
        async fn get_block_height(&self) -> Result<u64, ChainError> {
            match self.mode {
                0 => Err(ChainError::Backend("private backend detail".into())),
                2 => std::future::pending().await,
                _ => Ok(900_000),
            }
        }
        async fn is_synced(&self) -> bool {
            false
        }
        async fn get_block_header(&self, _: u64) -> Result<BlockHeader, ChainError> {
            unreachable!()
        }
        async fn estimate_fee(&self, _: u32) -> Result<FeeEstimate, ChainError> {
            unreachable!()
        }
        async fn is_tx_confirmed(&self, _: &str, _: u32) -> Result<bool, ChainError> {
            unreachable!()
        }
    }
    for (mode, reason) in [
        (0, "konsensus:not_ready:chain_unavailable"),
        (1, "konsensus:not_ready:not_synced"),
        (2, "konsensus:not_ready:chain_unavailable"),
    ] {
        let lightning = NoInvoiceWallet;
        let start = tokio::time::Instant::now();
        let result = prepare_admission_invoice(
            admission_pricing().as_ref(),
            &ReadinessHeightCache::new(Arc::new(Chain { mode })),
            &lightning,
            "test-request",
            u64::MAX,
            0,
        )
        .await;
        assert_eq!(result.unwrap_err(), reason);
        assert!(start.elapsed() <= std::time::Duration::from_secs(5));
    }
}

#[tokio::test]
async fn not_ready_refusal_only_finishes_the_bound_recipients_request() {
    let recipient = NodeId::from_bytes([41; 32]);
    let requester = NodeId::from_bytes([42; 32]);
    let wrong = NodeId::from_bytes([43; 32]);
    for reason in [
        "konsensus:not_ready:chain_unavailable",
        "konsensus:not_ready:not_synced",
    ] {
        let id = konsensus_core::admission_quote::request_id(&recipient, &requester, 100);
        let binding = konsensus_api::invoice_refusal::bind(&id, recipient);
        let map = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (tx, mut rx) = tokio::sync::oneshot::channel::<InvoiceRequestOutcome>();
        map.lock().await.insert(id.clone(), tx);
        for privileged in [false, true] {
            handle_invoice_error_received(&wrong, &id, reason, privileged, &map).await;
            assert!(matches!(
                rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
        }
        handle_invoice_error_received(&recipient, &id, reason, false, &map).await;
        let error = rx.try_recv().unwrap().unwrap_err();
        assert_eq!(error.reason, reason);
        assert_eq!(error.recipient, recipient);
        assert!(map.lock().await.is_empty());
        drop(binding);
    }
}

#[tokio::test(start_paused = true)]
async fn admission_backend_readiness_race_and_timeout_return_fixed_refusals() {
    use konsensus_core::traits::lightning::{Invoice, LightningError, PaymentDetails};
    struct Wallet(bool);
    #[async_trait::async_trait]
    impl LightningProvider for Wallet {
        async fn create_stateless_invoice(
            &self,
            _: u64,
            _: &str,
            _: u32,
        ) -> Result<Invoice, LightningError> {
            if self.0 {
                std::future::pending().await
            } else {
                Err(LightningError::NotReady)
            }
        }
        async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
            panic!("no stateful fallback")
        }
        async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            panic!("no payment")
        }
        async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            panic!("no payment state")
        }
        async fn get_balance_msat(&self) -> Result<u64, LightningError> {
            Ok(0)
        }
        async fn is_available(&self) -> bool {
            true
        }
    }
    for (hang, reason) in [
        (false, "konsensus:not_ready:not_synced"),
        (true, "konsensus:invoice_unavailable"),
    ] {
        let start = tokio::time::Instant::now();
        let result = prepare_admission_invoice(
            admission_pricing().as_ref(),
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &Wallet(hang),
            "test-request",
            u64::MAX,
            0,
        )
        .await;
        assert_eq!(result.unwrap_err(), reason);
        assert!(start.elapsed() <= std::time::Duration::from_secs(5));
    }
}

#[tokio::test]
async fn ready_admission_preparation_preserves_signed_stateless_quote() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (invoice, amount, description) = prepare_admission_invoice(
        admission_pricing().as_ref(),
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &wallet,
        "test-request",
        now + u64::from(konsensus_core::admission_quote::FIRST_CONTACT_QUOTE_VALIDITY_SECS),
        0,
    )
    .await
    .unwrap();
    let signed = invoice
        .bolt11
        .parse::<lightning_invoice::Bolt11Invoice>()
        .unwrap();
    assert_eq!(signed.amount_milli_satoshis(), Some(amount));
    assert_eq!(signed.description().to_string(), description);
    assert_eq!(signed.payment_hash().to_string(), invoice.payment_hash);
    assert!(signed.expires_at().unwrap().as_secs() > now + 290);
    assert!(signed.expires_at().unwrap().as_secs() <= now + 300);
    assert_eq!(
        signed.recover_payee_pub_key().to_string(),
        wallet.get_node_pubkey().await.unwrap()
    );
    assert!(wallet.list_payments(10).await.unwrap().is_empty());
    assert_eq!(wallet.get_balance_msat().await.unwrap(), 0);
}

#[tokio::test]
async fn stateless_quote_carries_admission_cost_floor_above_chat_price() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    let (_, amount, description) = prepare_admission_invoice(
        admission_pricing().as_ref(),
        &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
        &wallet,
        "request",
        u64::MAX,
        25_000,
    )
    .await
    .unwrap();
    assert_eq!(amount, 25_000);
    assert_eq!(description, "konsensus:request:message=25000");
}

#[test]
fn privileged_invoice_error_frames_never_contain_backend_details() {
    use konsensus_core::traits::lightning::LightningError;
    const PRIVATE: &str = "https://user:secret@private-backend.invalid/private-wallet";
    let cases = [
        (
            LightningError::Backend(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (
            LightningError::InvoiceCreation(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (
            LightningError::Connection(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (
            LightningError::Auth(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (
            LightningError::InvalidStartupConfig(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (
            LightningError::PaymentNotDispatched(PRIVATE.into()),
            "konsensus:invoice_unavailable",
        ),
        (LightningError::NotReady, "konsensus:not_ready:not_synced"),
        (
            LightningError::StatelessQuoteUnsupported,
            "stateless_quote_unsupported",
        ),
        (
            LightningError::PaymentNotDispatched("disk_low".into()),
            "disk_low",
        ),
        (
            LightningError::ChainSourceUnavailable {
                network: PRIVATE.into(),
                service: PRIVATE.into(),
                attempts: 1,
                elapsed_ms: 1,
                cause: PRIVATE.into(),
            },
            "konsensus:not_ready:chain_unavailable",
        ),
    ];
    for (error, expected) in cases {
        let frame = invoice_error_frame("request-199", error);
        let bytes = frame.to_bytes().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(PRIVATE));
        match Frame::from_bytes(&bytes).unwrap() {
            Frame::InvoiceError { request_id, reason } => {
                assert_eq!(request_id, "request-199");
                assert_eq!(reason, expected);
            }
            frame => panic!("unexpected frame: {frame:?}"),
        }
    }
}

// Count the external height reads made by real admission preparation, without sockets.
#[derive(Default)]
struct AdmissionHeightChain {
    calls: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
    unsynced: std::sync::atomic::AtomicBool,
    hang: std::sync::atomic::AtomicBool,
    height_only_sync: Option<konsensus_chain::EsploraProvider>,
}
#[async_trait::async_trait]
impl ChainProvider for AdmissionHeightChain {
    fn trust_level(&self) -> konsensus_core::traits::chain::TrustLevel {
        konsensus_core::traits::chain::TrustLevel::ServerTrust
    }
    async fn get_block_height(&self) -> Result<u64, konsensus_core::traits::chain::ChainError> {
        use std::sync::atomic::Ordering;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        if self.fail.load(Ordering::SeqCst) {
            Err(konsensus_core::traits::chain::ChainError::Backend(
                "private detail".into(),
            ))
        } else {
            Ok(900_000)
        }
    }
    async fn is_synced(&self) -> bool {
        if self.height_only_sync.is_some() {
            self.get_block_height().await.is_ok()
        } else {
            !self.unsynced.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    async fn is_synced_with_height(&self, height: u64) -> bool {
        match &self.height_only_sync {
            Some(provider) => provider.is_synced_with_height(height).await,
            None => self.is_synced().await,
        }
    }
    async fn get_block_header(
        &self,
        _: u64,
    ) -> Result<konsensus_core::traits::chain::BlockHeader, konsensus_core::traits::chain::ChainError>
    {
        unreachable!()
    }
    async fn estimate_fee(
        &self,
        target_blocks: u32,
    ) -> Result<konsensus_core::traits::chain::FeeEstimate, konsensus_core::traits::chain::ChainError>
    {
        Ok(konsensus_core::traits::chain::FeeEstimate {
            target_blocks,
            sat_per_vbyte: 1.0,
        })
    }
    async fn is_tx_confirmed(
        &self,
        _: &str,
        _: u32,
    ) -> Result<bool, konsensus_core::traits::chain::ChainError> {
        unreachable!()
    }
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_coalesces_and_expires_in_static_mode() {
    assert_admission_height_cache(false).await;
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_coalesces_and_expires_in_chain_aware_mode() {
    assert_admission_height_cache(true).await;
}

async fn assert_admission_height_cache(dynamic: bool) {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain {
        height_only_sync: Some(
            konsensus_chain::EsploraProvider::new(konsensus_chain::EsploraConfig::custom(
                "unsupported://no-network".into(),
                konsensus_core::traits::chain::TrustLevel::ServerTrust,
            ))
            .unwrap(),
        ),
        ..Default::default()
    });
    let cache = ReadinessHeightCache::new(chain.clone());
    let pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine> = if dynamic {
        Arc::new(konsensus_pricing::ChainAwarePricingEngine::new(
            Default::default(),
            chain.clone(),
        ))
    } else {
        admission_pricing()
    };
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    let results = futures::future::join_all((0..16).map(|_| {
        prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
    }))
    .await;
    assert!(
        results.iter().all(Result::is_ok),
        "admission remains available in both pricing modes"
    );
    for _ in 0..16 {
        prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
            .await
            .unwrap();
    }
    assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
        .await
        .unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
        .await
        .unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_failure_is_shared_and_later_success_recovers() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    let pricing = admission_pricing();
    chain.fail.store(true, Ordering::SeqCst);
    let results = futures::future::join_all((0..16).map(|_| {
        prepare_admission_invoice(
            pricing.as_ref(),
            &cache,
            &NoInvoiceWallet,
            "request",
            u64::MAX,
            0,
        )
    }))
    .await;
    for result in results {
        assert_eq!(result.unwrap_err(), "konsensus:not_ready:chain_unavailable");
    }
    assert_eq!(chain.calls.load(Ordering::SeqCst), 1);

    chain.fail.store(false, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    for _ in 0..16 {
        prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
            .await
            .unwrap();
    }
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);

    // An expired success cannot mask a new failure, and failure does not renew it.
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    chain.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        prepare_admission_invoice(
            pricing.as_ref(),
            &cache,
            &NoInvoiceWallet,
            "request",
            u64::MAX,
            0
        )
        .await
        .unwrap_err(),
        "konsensus:not_ready:chain_unavailable"
    );
    chain.fail.store(false, Ordering::SeqCst);
    prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
        .await
        .unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 4);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_timeout_recovers_and_does_not_cache_sync_state() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    let pricing = admission_pricing();
    chain.hang.store(true, Ordering::SeqCst);
    let start = tokio::time::Instant::now();
    assert_eq!(
        prepare_admission_invoice(
            pricing.as_ref(),
            &cache,
            &NoInvoiceWallet,
            "request",
            u64::MAX,
            0
        )
        .await
        .unwrap_err(),
        "konsensus:not_ready:chain_unavailable"
    );
    assert!(start.elapsed() <= std::time::Duration::from_secs(5));
    chain.hang.store(false, Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
        .await
        .unwrap();
    chain.unsynced.store(true, Ordering::SeqCst);
    assert_eq!(
        prepare_admission_invoice(
            pricing.as_ref(),
            &cache,
            &NoInvoiceWallet,
            "request",
            u64::MAX,
            0
        )
        .await
        .unwrap_err(),
        "konsensus:not_ready:not_synced"
    );
    chain.unsynced.store(false, Ordering::SeqCst);
    prepare_admission_invoice(pricing.as_ref(), &cache, &wallet, "request", u64::MAX, 0)
        .await
        .unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_discards_overdue_cancelled_lookups() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    // Leave a read pending with no waiter. Its delayed response must not become
    // a new observation when the next admission arrives much later.
    assert!(tokio::time::timeout(std::time::Duration::ZERO, cache.get())
        .await
        .is_err());
    assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    cache.get().await.unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_discards_cancelled_lookups_before_deadline() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    let mut lookup = Box::pin(cache.get());
    assert!(futures::poll!(&mut lookup).is_pending());
    drop(lookup);
    cache.get().await.unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
    cache.get().await.unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_cancelling_one_waiter_preserves_shared_lookup() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    let mut first = Box::pin(cache.get());
    let mut second = Box::pin(cache.get());
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    drop(first);
    cache.get().await.unwrap();
    second.await.unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn admission_height_cache_rejects_overdue_ready_response() {
    use std::sync::atomic::Ordering;
    let chain = Arc::new(AdmissionHeightChain::default());
    let cache = ReadinessHeightCache::new(chain.clone());
    let mut lookup = Box::pin(cache.get());
    assert!(futures::poll!(&mut lookup).is_pending());
    // Both the response and timeout are ready when the lookup is polled again.
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    assert_eq!(
        lookup.await.unwrap_err(),
        "konsensus:not_ready:chain_unavailable"
    );
    cache.get().await.unwrap();
    assert_eq!(chain.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn issue204_zero_height_refuses_admission_with_typed_not_ready() {
    let chain = Arc::new(konsensus_chain::MockChainProvider::with_config(
        konsensus_chain::MockChainConfig {
            initial_height: 0,
            ..Default::default()
        },
    ));
    let cache = ReadinessHeightCache::new(chain);
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    assert_eq!(
        prepare_admission_invoice(
            admission_pricing().as_ref(),
            &cache,
            &wallet,
            "request",
            u64::MAX,
            0
        )
        .await
        .unwrap_err(),
        konsensus_api::invoice_refusal::CHAIN_UNAVAILABLE
    );
}

#[test]
fn starter_control_requires_privileged_session_and_counts_refusal() {
    let membrane = konsensus_api::membrane::Membrane::default();
    let frame = Frame::StarterRequest {
        v: 1,
        request_id: uuid::Uuid::new_v4(),
        network: "regtest".into(),
        ln_pubkey: "02".repeat(33),
        ln_sig: "signature".into(),
    };
    let peer_id = NodeId::from_bytes([5; 32]);
    assert!(refuse_unpaid_control(
        &ControlEvent::StarterRequestReceived {
            peer_id,
            frame: frame.clone(),
            privileged: false
        },
        &membrane
    ));
    assert!(!refuse_unpaid_control(
        &ControlEvent::StarterRequestReceived {
            peer_id,
            frame,
            privileged: true
        },
        &membrane
    ));
}

#[tokio::test]
async fn peer_rejection_logs_strip_controls_at_downstream_handlers() {
    use tracing_subscriber::layer::SubscriberExt;
    struct Reasons(Arc<std::sync::Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Reasons {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Fields<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for Fields<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "reason" {
                        self.0.push(format!("{value:?}"));
                    }
                }
            }
            event.record(&mut Fields(&mut self.0.lock().unwrap()));
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Reasons(captured.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let (ws_tx, mut ws_rx) = broadcast::channel(4);
    let reason = "peer\n\r\x1b\u{85}\u{2028}\u{2029}reason";
    handle_message_rejected(
        &test_peer_id(),
        &konsensus_core::MessageId::from_bytes([0; 32]),
        reason,
        &routing,
        &ws_tx,
        false,
    )
    .await;
    handle_invoice_error_received(
        &test_peer_id(),
        "log-test",
        reason,
        true,
        &tokio::sync::Mutex::new(std::collections::HashMap::new()),
    )
    .await;
    assert_eq!(ws_rx.recv().await.unwrap().reason.as_deref(), Some(reason));
    let captured = captured.lock().unwrap();
    assert_eq!(captured.len(), 2);
    for logged in captured.iter() {
        assert_eq!(logged, "peerreason");
    }
}

// A local recorder keeps this assertion isolated from concurrently running tests.
#[derive(Default)]
struct StarterQueueRecorder(
    std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
);
impl metrics::Recorder for StarterQueueRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        if key.name() == "konsensus_starter_refusals_total" {
            if let Some(reason) = key.labels().find(|l| l.key() == "reason") {
                return metrics::Counter::from_arc(
                    self.0
                        .lock()
                        .unwrap()
                        .entry(reason.value().into())
                        .or_default()
                        .clone(),
                );
            }
        }
        metrics::Counter::noop()
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

#[tokio::test]
async fn starter_full_or_closed_queue_disconnects_noise_peer_with_counted_reason() {
    // A stranger's request is dropped with its connection, unless the hub's operator
    // serves boxes without an invite: then it reaches the worker and stays connected.
    for (closed, stranger, uninvited) in
        [(false, false, false), (true, false, false), (false, true, false), (false, true, true)]
    {
        let recorder = StarterQueueRecorder::default();
        let _guard = metrics::set_default_local_recorder(&recorder);
        use konsensus_message::{ReachabilityMode, TransportConfig};
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let (_, a) = NodeIdentity::generate().unwrap();
        let (_, b) = NodeIdentity::generate().unwrap();
        let a = Arc::new(a);
        let b = Arc::new(b);
        let peer = *a.node_id();
        let recipient = *b.node_id();
        let transport = |id: Arc<NodeIdentity>, whitelist: Vec<NodeId>| {
            Arc::new(NoiseTransport::new(
                id,
                TransportConfig {
                    listen_addr: "127.0.0.1:0".parse().unwrap(),
                    admission_mode: ReachabilityMode::PriceOpen,
                    whitelist,
                    ..Default::default()
                },
            ))
        };
        let source = transport(a, vec![recipient]);
        let target = transport(b.clone(), if stranger { vec![] } else { vec![peer] });
        target.start_listener().await.unwrap();
        let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
        let sessions = Arc::new(SessionManager::new(b.clone()));
        let registry = Arc::new(tokio::sync::RwLock::new(PeerRegistry::new()));
        let prices = Arc::new(PeerPriceCache::new());
        let provider = Arc::new(
            konsensus_lightning::shared_mock::SharedMockProvider::new(
                &dir.path().join("mock.sqlite"),
                "b",
                0,
            )
            .unwrap(),
        );
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (ws, _ws_rx) = broadcast::channel(8);
        let (delivery, _delivery_rx) = broadcast::channel(8);
        let (pending, _pending_rx) = mpsc::channel(8);
        let (auto, _auto_rx) = mpsc::channel(8);
        let (starter_tx, mut starter_rx) = mpsc::channel(if stranger { 4 } else { 1 });
        let queued = Frame::StarterRequest {
            v: 1,
            request_id: uuid::Uuid::new_v4(),
            network: "regtest".into(),
            ln_pubkey: "02".repeat(33),
            ln_sig: "signature".into(),
        };
        if !stranger {
            starter_tx.try_send((peer, queued.clone())).unwrap();
        }
        if closed {
            starter_rx.close();
        }
        let worker = tokio::spawn(run(SessionHandlerDeps {
            call_hangup_invoice: false,
            content_server: None,
            front_door: Default::default(),
            min_admission_cost_msat: 0,
            privacy: Default::default(),
            peer_exchange_floor: 0,
            transport: target.clone(),
            session_manager: sessions.clone(),
            storage: storage.clone(),
            our_node_id: recipient,
            identity: b,
            audit_log: Arc::new(AuditLog::open(dir.path().join("audit.jsonl")).unwrap()),
            pricing: Arc::new(konsensus_pricing::StaticPricingEngine::new(
                konsensus_pricing::StaticPricingConfig {
                    chat_msat: 2000,
                    ..Default::default()
                },
            )),
            chain: Arc::new(konsensus_chain::MockChainProvider::new()),
            peer_prices: prices.clone(),
            peer_registry: registry.clone(),
            routing: Arc::new(konsensus_routing::RoutingTable::new(Default::default())),
            gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(Default::default())),
            send_timestamps: Default::default(),
            lightning: provider.clone(),
            lightning_addr: None,
            mock_lightning: true,
            invoice_requests: Default::default(),
            peer_ln_pubkeys: Default::default(),
            peer_ln_key_proofs: Default::default(),
            ws_broadcast: ws,
            ws_delivery_tx: delivery,
            pending_tx: pending,
            starter_hub_tx: Some(crate::onboarding::starter_hub::StarterDoor { tx: starter_tx, uninvited }),
            starter_newcomer_tx: None,
            auto_channel_tx: auto,
            shutdown_rx,
        }));
        source
            .connect(&recipient, &target.listen_addr().unwrap().to_string())
            .await
            .unwrap();

        assert!(target.is_connected(&peer).await);
        source.send_frame(&recipient, &queued).await.unwrap();
        if uninvited {
            let got = tokio::time::timeout(Duration::from_secs(5), starter_rx.recv()).await;
            assert!(matches!(got, Ok(Some((id, _))) if id == peer), "the request did not reach the hub");
            assert!(target.is_connected(&peer).await);
            // Only the request passes: the connection has gained no standing.
            assert!(target.connected_privileged_peers().await.is_empty());
            shutdown.send(true).unwrap();
            worker.await.unwrap();
            source.shutdown();
            target.shutdown();
            continue;
        }
        let disconnected = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !target.is_connected(&peer).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        shutdown.send(true).unwrap();
        worker.await.unwrap();
        source.shutdown();
        target.shutdown();
        assert!(
            disconnected.is_ok(),
            "overloaded starter queue silently dropped request"
        );
        if stranger {
            assert!(starter_rx.try_recv().is_err(), "a stranger reached the hub");
            continue;
        }
        let reason = if closed {
            "worker_unavailable"
        } else {
            "queue_full"
        };
        assert_eq!(
            recorder
                .0
                .lock()
                .unwrap()
                .get(reason)
                .map(|c| c.load(std::sync::atomic::Ordering::SeqCst)),
            Some(1)
        );
        assert!(matches!(starter_rx.try_recv(), Ok((id, _)) if id == peer));
        assert!(starter_rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn session_decode_logs_do_not_echo_peer_json() {
    use tracing_subscriber::layer::SubscriberExt;
    struct Errors(Arc<std::sync::Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Errors {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Fields<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for Fields<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "error" {
                        self.0.push(format!("{value:?}"));
                    }
                }
            }
            event.record(&mut Fields(&mut self.0.lock().unwrap()));
        }
    }
    let identity = identity_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    );
    let manager = SessionManager::new(Arc::clone(&identity));
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut negotiations = std::collections::HashMap::new();
    let peer = NodeId::from_bytes([255; 32]);
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::registry().with(Errors(captured.clone())),
    );
    // Valid, bounded Frame values with the wrong typed shape. Raw serde errors
    // include this string, while the peer-facing adapter must discard it.
    let hostile = serde_json::json!("peer-controlled-secret");
    handle_prekey_offer(
        &peer, hostile.clone(), *identity.node_id(), &manager, &storage,
        &transport, &audit, &mut negotiations, &mut OfferWitness::default(), &connection_of(&identity), std::time::Instant::now(),
    ).await;
    handle_session_init(
        &peer, hostile, &manager, &storage, &transport, &audit, &mut negotiations, &connection_of(&identity),
    ).await;
    assert!(!manager.has_session(&peer).await);
    assert!(negotiations.is_empty());
    assert_eq!(
        *captured.lock().unwrap(),
        vec!["invalid wire JSON", "invalid wire JSON"],
    );
}

struct SlowInvoiceStatus(konsensus_lightning::MockLightningProvider, bool);
#[async_trait::async_trait]
impl LightningProvider for SlowInvoiceStatus {
    async fn create_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.0.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(
        &self,
        invoice: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.0.pay_invoice(invoice).await
    }
    async fn get_payment_status(
        &self,
        hash: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        if hash == "closed" {
            return Ok(konsensus_core::traits::lightning::PaymentDetails {
                payment_hash: hash.to_string(),
                preimage: Some("00".repeat(32)),
                amount_msat: 1,
                status: konsensus_core::traits::lightning::PaymentStatus::Settled,
                direction: konsensus_core::traits::lightning::PaymentDirection::Incoming,
                timestamp: 0,
                memo: None,
                fee_msat: None,
            });
        }
        std::future::pending().await
    }

    async fn pending_invoice_expiries(
        &self,
    ) -> Result<Vec<(String, u64)>, konsensus_core::traits::lightning::LightningError> {
        if self.1 {
            std::future::pending().await
        } else {
            self.0.pending_invoice_expiries().await
        }
    }
    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.0.get_balance_msat().await
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn list_payments(
        &self,
        limit: u32,
    ) -> Result<
        Vec<konsensus_core::traits::lightning::PaymentDetails>,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.0.list_payments(limit).await
    }
}

#[tokio::test(start_paused = true)]
async fn slow_invoice_status_cannot_delay_refusal_or_unrelated_peer() {
    let lightning: Arc<dyn LightningProvider> = Arc::new(SlowInvoiceStatus(
        konsensus_lightning::MockLightningProvider::new(),
        false,
    ));
    let transport = make_gossip_test_transport();
    let pricing = admission_pricing();
    let mut invoices = ready_invoice_book().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let peer = test_peer_id();
    for i in 0..4 {
        invoices.commit(peer, format!("slow-{i}"), now + 120);
    }
    let started = tokio::time::Instant::now();
    let worker = tokio::spawn(crate::peer_invoices::reconcile(
        invoices.clone(),
        lightning.clone(),
        now,
    ));
    tokio::time::timeout(Duration::from_millis(100), async {
        issue_privileged_invoice(
            &peer,
            "refused",
            1000,
            "service",
            &lightning,
            &transport,
            &pricing,
            &mut invoices,
        )
        .await;
        issue_privileged_invoice(
            &NodeId::from_bytes([99; 32]),
            "other-peer",
            1000,
            "service",
            &lightning,
            &transport,
            &pricing,
            &mut invoices,
        )
        .await;
    })
    .await
    .expect("status reconciliation blocked shared request handler");
    assert_eq!(pending_incoming_count(&lightning).await, 1);
    invoices.apply_reconciliation(worker.await.unwrap());
    assert!(started.elapsed() <= crate::peer_invoices::RECONCILIATION_BUDGET);
    // Applying an old snapshot must retain the new peer's invoice and its cap.
    for n in 0..5 {
        issue_privileged_invoice(
            &NodeId::from_bytes([99; 32]),
            &format!("concurrent-{n}"),
            1000,
            "service",
            &lightning,
            &transport,
            &pricing,
            &mut invoices,
        )
        .await;
    }
    assert_eq!(pending_incoming_count(&lightning).await, 4);
}

#[tokio::test(start_paused = true)]
async fn delayed_lightning_recovery_imports_invoices_before_issuance() {
    use konsensus_core::traits::lightning::LightningError;
    let backend: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    for _ in 0..32 {
        backend
            .create_invoice(1000, "before restart", 120)
            .await
            .unwrap();
    }
    let recovered = backend.clone();
    let mut first = true;
    let recovering = konsensus_lightning::RecoveringLightning::new(
        move || {
            let fail = std::mem::replace(&mut first, false);
            let backend = recovered.clone();
            async move {
                if fail {
                    Err(LightningError::ChainSourceUnavailable {
                        network: "regtest".into(),
                        service: "test".into(),
                        attempts: 1,
                        elapsed_ms: 0,
                        cause: "offline".into(),
                    })
                } else {
                    Ok(backend)
                }
            }
        },
        Default::default(),
    )
    .await
    .unwrap();
    let lightning: Arc<dyn LightningProvider> = Arc::new(recovering);
    let mut book = crate::peer_invoices::PeerInvoiceBook::default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let result = crate::peer_invoices::reconcile(book.clone(), lightning.clone(), now).await;
    book.apply_reconciliation(result);
    assert!(book
        .try_issue(&test_peer_id(), std::time::Instant::now(), now)
        .is_err());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(lightning.money_ready().await);
    // Recovery alone must not open the gate before the pending list is imported.
    assert!(book
        .try_issue(&test_peer_id(), std::time::Instant::now(), now)
        .is_err());
    let result = crate::peer_invoices::reconcile(book.clone(), lightning.clone(), now).await;
    book.apply_reconciliation(result);
    assert_eq!(
        book.try_issue(&test_peer_id(), std::time::Instant::now(), now),
        Err(crate::peer_invoices::InvoiceLimit::Global)
    );
    assert_eq!(pending_incoming_count(&backend).await, 32);
    lightning.shutdown().await.unwrap();
}

async fn ready_invoice_book() -> crate::peer_invoices::PeerInvoiceBook {
    let mut book = crate::peer_invoices::PeerInvoiceBook::default();
    let result = crate::peer_invoices::reconcile(
        book.clone(),
        Arc::new(konsensus_lightning::MockLightningProvider::new()),
        0,
    )
    .await;
    book.apply_reconciliation(result);
    book
}

#[tokio::test(start_paused = true)]
async fn stalled_invoice_inventory_has_a_total_budget_and_keeps_issuance_closed() {
    let lightning: Arc<dyn LightningProvider> = Arc::new(SlowInvoiceStatus(
        konsensus_lightning::MockLightningProvider::new(),
        true,
    ));
    let mut book = crate::peer_invoices::PeerInvoiceBook::default();
    let started = tokio::time::Instant::now();
    let result = crate::peer_invoices::reconcile(book.clone(), lightning, 0).await;
    assert!(started.elapsed() <= Duration::from_secs(2));
    book.apply_reconciliation(result);
    assert!(book
        .try_issue(&test_peer_id(), std::time::Instant::now(), 0)
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn invoice_reconciliation_timeout_retains_completed_observations() {
    let lightning: Arc<dyn LightningProvider> = Arc::new(SlowInvoiceStatus(
        konsensus_lightning::MockLightningProvider::new(),
        false,
    ));
    let mut book = ready_invoice_book().await;
    let peer = test_peer_id();
    book.commit(peer, "closed".into(), 120);
    for n in 0..3 {
        book.commit(peer, format!("pending-{n}"), 120);
    }
    // A recovered backlog exceeds the worker budget. The already-observed
    // closed invoice must still release its peer slot when the worker times out.
    for n in 0..200 {
        book.commit(NodeId::from_bytes([99; 32]), format!("expired-{n}"), 0);
    }
    assert_eq!(
        book.try_issue(&peer, std::time::Instant::now(), 0),
        Err(crate::peer_invoices::InvoiceLimit::PeerOutstanding)
    );
    let result = crate::peer_invoices::reconcile(book.clone(), lightning, 0).await;
    book.apply_reconciliation(result);
    // The closed invoice released the peer slot; the unswept backlog (over
    // MAX_RETAINED_ROWS) still stops node-wide issuance until it drains.
    assert_eq!(
        book.try_issue(&peer, std::time::Instant::now(), 0),
        Err(crate::peer_invoices::InvoiceLimit::Global)
    );
}

/// Pricing failures and cancellation are external inputs; the cache and invoice
/// handler stay real so these tests catch leaked lookup slots and stale caps.
struct ReviewPricing {
    price: std::sync::atomic::AtomicU64,
    stalled: std::sync::atomic::AtomicBool,
}

impl ReviewPricing {
    fn new(price: u64, stalled: bool) -> Self {
        Self {
            price: std::sync::atomic::AtomicU64::new(price),
            stalled: std::sync::atomic::AtomicBool::new(stalled),
        }
    }

    async fn read(&self) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        use std::sync::atomic::Ordering;
        if self.stalled.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        match self.price.load(Ordering::SeqCst) {
            u64::MAX => Err(
                konsensus_core::traits::pricing::PricingError::ChainUnavailable("offline".into()),
            ),
            price => Ok(price),
        }
    }
}

#[async_trait::async_trait]
impl PricingEngine for ReviewPricing {
    async fn get_price_msat(
        &self,
        _: u16,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.read().await
    }

    async fn get_category_price_msat(
        &self,
        _: KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        self.read().await
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[tokio::test]
async fn review_regression_price_errors_release_lookup_capacity() {
    use std::sync::atomic::Ordering;
    let pricing = Arc::new(ReviewPricing::new(u64::MAX, false));
    let cache = ConfiguredPriceCeilingCache::new();
    for _ in 0..16 {
        assert_eq!(
            cache.get(pricing.clone()).await,
            Err("konsensus:price_unavailable")
        );
    }
    pricing.price.store(20_000, Ordering::SeqCst);
    assert_eq!(cache.get(pricing).await, Ok(20_000));
}

#[tokio::test(start_paused = true)]
async fn review_regression_price_timeouts_release_lookup_capacity() {
    use std::sync::atomic::Ordering;
    let pricing = Arc::new(ReviewPricing::new(20_000, true));
    let cache = ConfiguredPriceCeilingCache::new();
    for _ in 0..16 {
        assert_eq!(
            cache.get(pricing.clone()).await,
            Err("konsensus:price_unavailable")
        );
    }
    pricing.stalled.store(false, Ordering::SeqCst);
    assert_eq!(cache.get(pricing).await, Ok(20_000));
}

#[tokio::test(start_paused = true)]
async fn review_regression_cancelled_price_reads_release_lookup_capacity() {
    use std::sync::atomic::Ordering;
    let pricing = Arc::new(ReviewPricing::new(20_000, true));
    let cache = ConfiguredPriceCeilingCache::new();
    for _ in 0..16 {
        assert!(
            tokio::time::timeout(Duration::from_millis(1), cache.get(pricing.clone()))
                .await
                .is_err()
        );
    }
    pricing.stalled.store(false, Ordering::SeqCst);
    assert_eq!(cache.get(pricing).await, Ok(20_000));
}

#[tokio::test]
async fn review_regression_service_invoice_respects_advertised_admission_floors() {
    for (pricing, floor, amount) in [
        (admission_pricing(), 20_000, 20_000),
        (
            Arc::new(ReviewPricing::new(0, false)) as Arc<dyn PricingEngine>,
            0,
            1_000,
        ),
    ] {
        let lightning: Arc<dyn LightningProvider> =
            Arc::new(konsensus_lightning::MockLightningProvider::new());
        handle_invoice_requested_gated(
            &test_peer_id(),
            "floor",
            amount,
            "service",
            true,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &ConfiguredPriceCeilingCache::new(),
            &lightning,
            &make_gossip_test_transport(),
            &test_peer_id(),
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            floor,
            &mut ready_invoice_book().await,
        &session_with(&test_peer_id()).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
        let payments = lightning.list_payments(10).await.unwrap();
        assert_eq!(payments.len(), 1);
        assert_eq!(payments[0].amount_msat, amount);
    }
}

#[tokio::test]
async fn review_regression_service_invoice_tracks_price_changes_with_one_cache() {
    use std::sync::atomic::Ordering;
    let changing = Arc::new(ReviewPricing::new(10_000, false));
    let pricing: Arc<dyn PricingEngine> = changing.clone();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let cache = ConfiguredPriceCeilingCache::new();
    let mut book = ready_invoice_book().await;
    for amount in [10_000, 50_000, 5_000] {
        changing.price.store(amount, Ordering::SeqCst);
        handle_invoice_requested_gated(
            &test_peer_id(),
            &format!("price-{amount}"),
            amount,
            "service",
            true,
            &pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &cache,
            &lightning,
            &make_gossip_test_transport(),
            &test_peer_id(),
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            0,
            &mut book,
        &session_with(&test_peer_id()).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }
    let mut amounts: Vec<_> = lightning
        .list_payments(10)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.amount_msat)
        .collect();
    amounts.sort_unstable();
    assert_eq!(amounts, [5_000, 10_000, 50_000]);
}

#[tokio::test]
async fn unknown_deadline_wallet_invoices_neither_hold_the_cap_nor_are_deleted() {
    use std::sync::Mutex;

    struct LegacyPending {
        inner: konsensus_lightning::MockLightningProvider,
        pending: Mutex<Vec<(String, u64)>>,
    }

    #[async_trait::async_trait]
    impl LightningProvider for LegacyPending {
        async fn create_invoice(
            &self,
            amount: u64,
            description: &str,
            expiry: u32,
        ) -> Result<
            konsensus_core::traits::lightning::Invoice,
            konsensus_core::traits::lightning::LightningError,
        > {
            self.inner.create_invoice(amount, description, expiry).await
        }
        async fn pay_invoice(
            &self,
            invoice: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            self.inner.pay_invoice(invoice).await
        }
        async fn get_payment_status(
            &self,
            hash: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            self.inner.get_payment_status(hash).await
        }
        async fn get_balance_msat(
            &self,
        ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
            self.inner.get_balance_msat().await
        }
        async fn is_available(&self) -> bool {
            true
        }
        async fn list_payments(
            &self,
            limit: u32,
        ) -> Result<
            Vec<konsensus_core::traits::lightning::PaymentDetails>,
            konsensus_core::traits::lightning::LightningError,
        > {
            self.inner.list_payments(limit).await
        }
        async fn pending_invoice_expiries(
            &self,
        ) -> Result<Vec<(String, u64)>, konsensus_core::traits::lightning::LightningError> {
            Ok(self.pending.lock().expect("pending invoices").clone())
        }
        async fn forget_pending_invoice(
            &self,
            hash: &str,
        ) -> Result<bool, konsensus_core::traits::lightning::LightningError> {
            let mut pending = self.pending.lock().expect("pending invoices");
            let before = pending.len();
            pending.retain(|(existing, _)| existing != hash);
            Ok(pending.len() != before)
        }
    }

    let pending = (0..crate::peer_invoices::GLOBAL_OUTSTANDING_CAP + 1)
        .map(|index| (format!("{index:064x}"), u64::MAX))
        .collect();
    let wallet = Arc::new(LegacyPending {
        inner: konsensus_lightning::MockLightningProvider::new(),
        pending: Mutex::new(pending),
    });
    let lightning: Arc<dyn LightningProvider> = wallet.clone();
    let mut book = crate::peer_invoices::PeerInvoiceBook::default();
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pricing = admission_pricing();
    let transport = make_gossip_test_transport();
    let peer = test_peer_id();
    async fn issue(
        book: &mut crate::peer_invoices::PeerInvoiceBook,
        request_id: &str,
        pricing: &Arc<dyn PricingEngine>,
        lightning: &Arc<dyn LightningProvider>,
        transport: &Arc<NoiseTransport>,
        peer: &NodeId,
    ) {
        handle_invoice_requested_gated(
            peer,
            request_id,
            1_000,
            "konsensus message",
            true,
            pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            &ConfiguredPriceCeilingCache::new(),
            lightning,
            transport,
            peer,
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            0,
            book,
        &session_with(peer).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }

    book.apply_reconciliation(
        crate::peer_invoices::reconcile(book.clone(), lightning.clone(), started).await,
    );
    issue(
        &mut book,
        "while-full",
        &pricing,
        &lightning,
        &transport,
        &peer,
    )
    .await;
    // Invoices with an unknown deadline may be owner
    // invoices. They neither hold the service cap nor get deleted.
    assert_eq!(
        lightning.list_payments(10).await.unwrap().len(),
        1,
        "unknown-deadline wallet invoices must not hold the node-wide service cap"
    );
    let unknown = crate::peer_invoices::GLOBAL_OUTSTANDING_CAP + 1;
    book.apply_reconciliation(
        crate::peer_invoices::reconcile(
            book.clone(),
            lightning.clone(),
            started + 30 * 24 * 3600,
        )
        .await,
    );
    assert_eq!(
        wallet.pending.lock().expect("pending invoices").len(),
        unknown,
        "an unknown-deadline invoice was deleted"
    );
}

#[tokio::test]
async fn failed_price_lookup_and_invoice_creation_count_toward_the_rate_limit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailPricing {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl PricingEngine for FailPricing {
        async fn get_price_msat(
            &self,
            _: u16,
        ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(konsensus_core::traits::pricing::PricingError::ChainUnavailable("offline".into()))
        }

        async fn get_category_price_msat(
            &self,
            _: KindCategory,
        ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(konsensus_core::traits::pricing::PricingError::ChainUnavailable("offline".into()))
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct FailCreate {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LightningProvider for FailCreate {
        async fn create_invoice(
            &self,
            _: u64,
            _: &str,
            _: u32,
        ) -> Result<
            konsensus_core::traits::lightning::Invoice,
            konsensus_core::traits::lightning::LightningError,
        > {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(konsensus_core::traits::lightning::LightningError::Backend(
                "unavailable".into(),
            ))
        }
        async fn pay_invoice(
            &self,
            _: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            Err(konsensus_core::traits::lightning::LightningError::Backend(
                "unused".into(),
            ))
        }
        async fn get_payment_status(
            &self,
            hash: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            Err(
                konsensus_core::traits::lightning::LightningError::PaymentNotFound(
                    hash.to_string(),
                ),
            )
        }
        async fn get_balance_msat(
            &self,
        ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
            Ok(0)
        }
        async fn is_available(&self) -> bool {
            true
        }
    }

    let pricing_calls = Arc::new(FailPricing {
        calls: AtomicUsize::new(0),
    });
    let pricing: Arc<dyn PricingEngine> = pricing_calls.clone();
    let cache = ConfiguredPriceCeilingCache::new();
    let lightning: Arc<dyn LightningProvider> =
        Arc::new(konsensus_lightning::MockLightningProvider::new());
    let mut book = ready_invoice_book().await;
    let peer = test_peer_id();
    let other = NodeId::from_bytes([8; 32]);
    let transport = make_gossip_test_transport();
    async fn request(
        book: &mut crate::peer_invoices::PeerInvoiceBook,
        who: &NodeId,
        request_id: &str,
        pricing: &Arc<dyn PricingEngine>,
        cache: &ConfiguredPriceCeilingCache,
        lightning: &Arc<dyn LightningProvider>,
        transport: &Arc<NoiseTransport>,
    ) {
        handle_invoice_requested_gated(
            who,
            request_id,
            1_000,
            "konsensus message",
            true,
            pricing,
            &ReadinessHeightCache::new(Arc::new(konsensus_chain::MockChainProvider::new())),
            cache,
            lightning,
            transport,
            who,
            "127.0.0.1".parse().unwrap(),
            &mut crate::admission_quotes::AdmissionQuotes::default(),
            &konsensus_api::membrane::Membrane::with_capacity(8),
            &mut crate::invoice_refusals::RefusalLimits::default(),
            0,
            book,
        &session_with(who).await,
        &NodeIdentity::generate().unwrap().1,
    )
        .await;
    }

    for n in 0..crate::peer_invoices::PEER_RATE_BURST {
        request(
            &mut book,
            &peer,
            &format!("price-{n}"),
            &pricing,
            &cache,
            &lightning,
            &transport,
        )
        .await;
    }
    let counted = pricing_calls.calls.load(Ordering::SeqCst);
    assert!(counted > 0);
    request(
        &mut book,
        &peer,
        "price-over",
        &pricing,
        &cache,
        &lightning,
        &transport,
    )
    .await;
    assert_eq!(pricing_calls.calls.load(Ordering::SeqCst), counted);
    request(
        &mut book,
        &other,
        "price-other",
        &pricing,
        &cache,
        &lightning,
        &transport,
    )
    .await;
    assert!(pricing_calls.calls.load(Ordering::SeqCst) > counted);

    let creates = Arc::new(FailCreate {
        calls: AtomicUsize::new(0),
    });
    let failing: Arc<dyn LightningProvider> = creates.clone();
    let mut book = ready_invoice_book().await;
    let pricing = admission_pricing();
    let cache = ConfiguredPriceCeilingCache::new();
    for n in 0..crate::peer_invoices::PEER_RATE_BURST {
        request(
            &mut book,
            &peer,
            &format!("create-{n}"),
            &pricing,
            &cache,
            &failing,
            &transport,
        )
        .await;
    }
    // An ambiguous (non-InvoiceCreation) failure may have left an invoice, so
    // it holds the peer's slot: creation stops at the outstanding cap.
    assert_eq!(
        creates.calls.load(Ordering::SeqCst),
        crate::peer_invoices::PEER_OUTSTANDING_CAP
    );
    request(
        &mut book,
        &peer,
        "create-over",
        &pricing,
        &cache,
        &failing,
        &transport,
    )
    .await;
    assert_eq!(
        creates.calls.load(Ordering::SeqCst),
        crate::peer_invoices::PEER_OUTSTANDING_CAP
    );
    request(
        &mut book,
        &other,
        "create-other",
        &pricing,
        &cache,
        &failing,
        &transport,
    )
    .await;
    assert_eq!(
        creates.calls.load(Ordering::SeqCst),
        crate::peer_invoices::PEER_OUTSTANDING_CAP + 1
    );
}

struct RetryInvoiceDeletion {
    inner: konsensus_lightning::MockLightningProvider,
    fail: std::sync::atomic::AtomicBool,
    slow_status: bool,
}

#[async_trait::async_trait]
impl LightningProvider for RetryInvoiceDeletion {
    async fn create_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(
        &self,
        invoice: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.pay_invoice(invoice).await
    }
    async fn get_payment_status(
        &self,
        hash: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        if self.slow_status {
            std::future::pending::<()>().await;
        }
        self.inner.get_payment_status(hash).await
    }
    async fn pending_invoice_expiries(
        &self,
    ) -> Result<Vec<(String, u64)>, konsensus_core::traits::lightning::LightningError> {
        self.inner.pending_invoice_expiries().await
    }
    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn forget_pending_invoice(
        &self,
        hash: &str,
    ) -> Result<bool, konsensus_core::traits::lightning::LightningError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(konsensus_core::traits::lightning::LightningError::Backend(
                "retry later".into(),
            ))
        } else {
            self.inner.forget_pending_invoice(hash).await
        }
    }
}

#[tokio::test]
async fn review_regression_every_failed_invoice_delete_is_retried() {
    let wallet = RetryInvoiceDeletion {
        inner: konsensus_lightning::MockLightningProvider::new(),
        fail: std::sync::atomic::AtomicBool::new(true),
        slow_status: false,
    };
    let mut book = ready_invoice_book().await;
    for _ in 0..70 {
        let invoice = wallet
            .create_invoice(1_000, "konsensus:retry", 0)
            .await
            .unwrap();
        book.commit(test_peer_id(), invoice.payment_hash, invoice.created_at);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    crate::peer_invoices::purge_expired_peer_invoices(&mut book, &wallet, now).await;
    wallet
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    crate::peer_invoices::purge_expired_peer_invoices(&mut book, &wallet, now).await;
    assert!(wallet.inner.list_payments(100).await.unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn review_regression_expiry_retries_run_before_slow_status_scan() {
    let wallet = Arc::new(RetryInvoiceDeletion {
        inner: konsensus_lightning::MockLightningProvider::new(),
        fail: std::sync::atomic::AtomicBool::new(false),
        slow_status: true,
    });
    let mut book = ready_invoice_book().await;
    for _ in 0..256 {
        let invoice = wallet
            .create_invoice(1_000, "konsensus:backlog", 0)
            .await
            .unwrap();
        book.commit(test_peer_id(), invoice.payment_hash, invoice.created_at);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let result = crate::peer_invoices::reconcile(book.clone(), wallet.clone(), now).await;
    book.apply_reconciliation(result);
    assert!(wallet.inner.list_payments(500).await.unwrap().is_empty());
}

/// A peer's calendar refusal consumed the payment proof and withdrew the
/// envelope, so the sender must treat it as terminal: `failed_paid`, no resend,
/// and no later ACK or reused-proof compatibility path may report delivery.
/// The reasons are built by the receive side's own formatter.
#[tokio::test]
async fn calendar_refusals_are_terminal_and_never_deliver_later() {
    use konsensus_core::payloads::calendar::CalendarPayloadError;
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    let refusals = [
        CalendarPayloadError::TooLarge {
            actual: 70_000,
            max: 65_536,
        },
        CalendarPayloadError::FieldTooLong {
            field: "title",
            max: 512,
        },
        CalendarPayloadError::TooManyEntries {
            field: "attendees",
            max: 100,
        },
        CalendarPayloadError::RecurrenceTooLarge {
            estimated: 5_001,
            max: 5_000,
        },
        CalendarPayloadError::RecurrenceInvalid("interval must be at least 1"),
        CalendarPayloadError::TimestampOutOfRange { field: "until" },
        CalendarPayloadError::Malformed,
        CalendarPayloadError::NotOrganizer,
    ];
    assert_eq!(refusals.len(), CalendarPayloadError::CODES.len());
    let mut reasons: Vec<String> = refusals
        .iter()
        .map(|refusal| {
            // The bare code without the separator is not a refusal line.
            assert!(!terminal_paid_rejection(refusal.code()));
            assert!(!terminal_paid_rejection(&format!("{}x: y", refusal.code())));
            crate::msg_handler::calendar_reject_reason(refusal)
        })
        .collect();
    // The reject frame was lost and the sender retried: the recipient answers
    // the replay of a withdrawn envelope with this reason instead of a
    // payment-reuse one, which the compatibility path below would take as an
    // acknowledgement.
    reasons.push(crate::msg_handler::application_rejected_reason());
    assert!(!terminal_paid_rejection("application_rejected"));
    for reason in reasons {
        assert!(terminal_paid_rejection(&reason), "{reason}");

        let mut limits = DeliveryConfirmationBudget::default();
        let own = make_peer_id(71);
        let peer = make_peer_id(72);
        let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
        let storage: Arc<dyn Storage> = db.clone();
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, mut updates) = broadcast::channel(16);
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let env = UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_CALENDAR_EVENT,
            own,
            Recipient::Node(peer),
            vec![1],
            PaymentProof::new(sha2::Sha256::digest([5; 32]).into(), [5; 32], 1000),
        )
        .build();
        db.store_message(&env).await.unwrap();
        db.prepare_delivery(&env.id, &peer).await.unwrap();

        handle_delivery_confirmation(
            &peer,
            &env.id,
            Some(&reason),
            false,
            &own,
            &storage,
            &timestamps,
            &routing,
            &ws,
            &audit,
            &mut limits, None,
        )
        .await;
        let update = updates.try_recv().unwrap();
        assert_eq!(update.status, "failed_paid", "{reason}");
        assert_eq!(update.reason.as_deref(), Some(reason.as_str()));
        let (state, attempts): (String, i64) =
            sqlx::query_as("SELECT state, attempts FROM pending_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!((state.as_str(), attempts), ("failed_paid", 1));
        assert!(
            db.get_pending_for_peer(&peer).await.unwrap().is_empty(),
            "no resend after a calendar refusal: {reason}"
        );
        db.cleanup_stale_pending(1).await.unwrap();
        assert!(db.get_pending_for_peer(&peer).await.unwrap().is_empty());
        assert!(
            db.mark_pending_sent(&env.id, &peer).await.is_err(),
            "a stale flusher snapshot cannot resend a refused calendar payload"
        );

        // A later plain ACK and a later reused-proof compatibility reply for
        // the same id must not turn the withdrawn message into a delivery.
        for later in [None, Some("replay detected: nonce already used")] {
            handle_delivery_confirmation(
                &peer,
                &env.id,
                later,
                false,
                &own,
                &storage,
                &timestamps,
                &routing,
                &ws,
                &audit,
                &mut limits, None,
            )
            .await;
            assert!(
                updates.try_recv().is_err(),
                "late {later:?} after a calendar refusal must emit nothing"
            );
            let state: String = sqlx::query_scalar("SELECT state FROM pending_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(state, "failed_paid");
        }
        assert!(!db.acknowledge_pending(&env.id, &peer, &own).await.unwrap());
        assert!(routing.get_peer_weight(&peer).await.is_none());
    }
}

// ── Validate before replace ─────────────────────────────────────────

/// Two identities with an established, bidirectional E2EE session, returned
/// as (initiator, its manager, responder, its manager): the initiator has the
/// lower NodeId, so it is the side `handle_prekey_offer` acts on.
async fn established_pair() -> (
    Arc<NodeIdentity>,
    SessionManager,
    Arc<NodeIdentity>,
    SessionManager,
) {
    let a = identity_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    );
    let b = identity_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
    let (low, high) = if a.node_id().as_bytes() < b.node_id().as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let low_mgr = SessionManager::new(Arc::clone(&low));
    let high_mgr = SessionManager::new(Arc::clone(&high));
    let init = low_mgr
        .initiate_session(high.node_id(), &high_mgr.prekey_bundle().await)
        .await
        .unwrap();
    high_mgr.accept_session(low.node_id(), &init).await.unwrap();
    // The responder's sending chain needs the initiator's first message.
    let first = low_mgr
        .encrypt(high.node_id(), b"ratchet-init")
        .await
        .unwrap();
    high_mgr.decrypt(low.node_id(), &first).await.unwrap();
    (low, low_mgr, high, high_mgr)
}

/// A send and a receive in each direction still succeed.
async fn assert_session_works(
    low: &NodeIdentity,
    low_mgr: &SessionManager,
    high: &NodeIdentity,
    high_mgr: &SessionManager,
    label: &str,
) {
    let msg = low_mgr
        .encrypt(high.node_id(), label.as_bytes())
        .await
        .expect(label);
    assert_eq!(
        high_mgr.decrypt(low.node_id(), &msg).await.expect(label),
        label.as_bytes()
    );
    let reply = high_mgr
        .encrypt(low.node_id(), b"reply")
        .await
        .expect(label);
    assert_eq!(
        low_mgr.decrypt(high.node_id(), &reply).await.expect(label),
        b"reply"
    );
}

/// A malformed, forged or misattributed PrekeyOffer leaves the working
/// session untouched (a send and a receive still succeed afterwards); a
/// genuine re-offer still re-keys.
#[tokio::test]
async fn malformed_prekey_offer_leaves_the_working_session_alone() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut negotiations = std::collections::HashMap::new();

    let genuine = high_mgr.prekey_bundle().await;
    let mut forged = genuine.clone();
    forged.signed_prekey_sig = hex::encode([0u8; 64]);
    let mut malformed = genuine.clone();
    malformed.signed_prekey = hex::encode([7u8; 31]);
    let mut no_prekey_id = genuine.clone();
    no_prekey_id.one_time_prekey = Some("zz".into());
    let stranger = identity_from_mnemonic(
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    );
    let strangers = SessionManager::new(Arc::clone(&stranger))
        .prekey_bundle()
        .await;
    let offers = [
        ("not a bundle", serde_json::json!("not a bundle")),
        ("forged signature", serde_json::to_value(&forged).unwrap()),
        ("malformed key", serde_json::to_value(&malformed).unwrap()),
        (
            "malformed one-time prekey",
            serde_json::to_value(&no_prekey_id).unwrap(),
        ),
        (
            "a valid bundle of another node",
            serde_json::to_value(&strangers).unwrap(),
        ),
    ];
    for (label, offer) in offers {
        handle_prekey_offer(
            high.node_id(),
            offer,
            *low.node_id(),
            &low_mgr,
            &storage,
            &transport,
            &audit,
            &mut negotiations,
            &mut OfferWitness::default(),
            &connection_of(&high), std::time::Instant::now(),
        )
        .await;
        assert!(
            negotiations.is_empty(),
            "{label}: a refused offer is no negotiation"
        );
        assert_session_works(&low, &low_mgr, &high, &high_mgr, label).await;
    }

    // A genuine re-offer (the peer restarted with fresh keys) still re-keys once
    // the session is marked for it.
    let old_to_high = low_mgr.encrypt(high.node_id(), b"before the re-key").await.unwrap();
    let old_to_low = high_mgr.encrypt(low.node_id(), b"old reply").await.unwrap();
    low_mgr.mark_needs_renegotiation(high.node_id()).await;
    let restarted = SessionManager::new(Arc::clone(&high));
    let offer = serde_json::to_value(restarted.prekey_bundle().await).unwrap();
    handle_prekey_offer(
        high.node_id(),
        offer,
        *low.node_id(),
        &low_mgr,
        &storage,
        &transport,
        &audit,
        &mut negotiations,
        &mut OfferWitness::default(),
        &connection_of(&high), std::time::Instant::now(),
    )
    .await;
    assert!(
        negotiations.contains_key(high.node_id()),
        "a valid offer is a negotiation"
    );
    assert!(matches!(low_mgr.encrypt(high.node_id(), b"application").await,
        Err(konsensus_crypto::SessionError::HandoverPending)));
    assert_eq!(high_mgr.decrypt(low.node_id(), &old_to_high).await.unwrap(), b"before the re-key");
    assert_eq!(low_mgr.decrypt(high.node_id(), &old_to_low).await.unwrap(), b"old reply");
    assert!(low_mgr.confirm_session(high.node_id()).await);
    let msg = low_mgr
        .encrypt(high.node_id(), b"after the re-key")
        .await
        .unwrap();
    assert!(
        high_mgr.decrypt(low.node_id(), &msg).await.is_err(),
        "the confirmation retired the previous session"
    );
}

/// A valid but stale offer reaching a session marked for renegotiation is acted on,
/// and its one-time pre-key is gone, so the peer refuses the init and sends no
/// SessionAck. Nothing confirms the new session, so the initiator keeps the current
/// one and both sides still talk.
#[tokio::test]
async fn a_stale_offer_the_peer_refuses_leaves_the_working_session_alone() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut high_negotiations = std::collections::HashMap::new();

    // The bundle as first offered, then its one-time pre-key spent on a real re-key.
    let stale = high_mgr.prekey_bundle().await;
    let init = low_mgr.reinitiate_session(high.node_id(), &stale).await.unwrap();
    high_mgr.reaccept_session(low.node_id(), &init).await.unwrap();
    assert!(low_mgr.confirm_session(high.node_id()).await);
    let first = low_mgr.encrypt(high.node_id(), b"ratchet-init").await.unwrap();
    high_mgr.decrypt(low.node_id(), &first).await.unwrap();
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after the real re-key").await;

    let replay = low_mgr.reinitiate_session(high.node_id(), &stale).await.unwrap();
    handle_session_init(
        low.node_id(), serde_json::to_value(&replay).unwrap(), &high_mgr,
        &storage, &transport, &audit, &mut high_negotiations, &connection_of(&low),
    ).await;
    assert!(high_negotiations.is_empty(), "the peer refuses the init, so nothing confirms it");
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after the stale offer").await;
}

/// One stale offer does not touch a healthy session on the lower id: no negotiation
/// starts, and the session still works.
#[tokio::test]
async fn a_single_stale_offer_does_not_touch_a_healthy_session() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut negotiations = std::collections::HashMap::new();
    assert!(low_mgr.confirm_session(high.node_id()).await);
    handle_prekey_offer(
        high.node_id(), serde_json::to_value(high_mgr.prekey_bundle().await).unwrap(), *low.node_id(), &low_mgr,
        &storage, &transport, &audit, &mut negotiations, &mut OfferWitness::default(), &connection_of(&high), std::time::Instant::now(),
    ).await;
    assert!(negotiations.is_empty(), "no negotiation for one offer");
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after one offer").await;
}

/// The same with the responder restarted: restored from storage it holds the working
/// session and new prekeys, so an offer from before the restart could only derive
/// different keys. The lower id does not act on it, and the restored session works.
#[tokio::test]
async fn a_stale_offer_across_a_responder_restart_does_not_touch_the_session() {
    #[derive(Default)]
    struct Memory(std::sync::Mutex<std::collections::HashMap<NodeId, Vec<u8>>>);
    #[async_trait::async_trait]
    impl konsensus_crypto::SessionStore for Memory {
        async fn save_session(&self, peer: &NodeId, state: &[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.0.lock().unwrap().insert(*peer, state.to_vec());
            Ok(())
        }
        async fn load_session(&self, peer: &NodeId) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(self.0.lock().unwrap().get(peer).cloned())
        }
        async fn delete_session(&self, peer: &NodeId) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.0.lock().unwrap().remove(peer);
            Ok(())
        }
        async fn list_sessions(&self) -> Result<Vec<NodeId>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(self.0.lock().unwrap().keys().copied().collect())
        }
    }
    let (first, second) = (Arc::new(NodeIdentity::generate().unwrap().1), Arc::new(NodeIdentity::generate().unwrap().1));
    let (low, high) = if first.node_id().as_bytes() < second.node_id().as_bytes() { (first, second) } else { (second, first) };
    let store = Arc::new(Memory::default());
    let low_mgr = SessionManager::new(Arc::clone(&low));
    let high_mgr = SessionManager::with_store(Arc::clone(&high), store.clone());
    let init = low_mgr.initiate_session(high.node_id(), &high_mgr.prekey_bundle().await).await.unwrap();
    high_mgr.accept_session(low.node_id(), &init).await.unwrap();
    assert!(low_mgr.confirm_session(high.node_id()).await);
    let ratchet_init = low_mgr.encrypt(high.node_id(), b"ratchet-init").await.unwrap();
    high_mgr.decrypt(low.node_id(), &ratchet_init).await.unwrap();
    let stale = high_mgr.prekey_bundle().await;

    let restored = SessionManager::with_store(Arc::clone(&high), store);
    assert_eq!(restored.restore_sessions().await, 1);
    assert_ne!(
        restored.prekey_bundle().await.signed_prekey, stale.signed_prekey,
        "the restart generated new prekeys"
    );

    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let mut negotiations = std::collections::HashMap::new();
    handle_prekey_offer(
        high.node_id(), serde_json::to_value(&stale).unwrap(), *low.node_id(), &low_mgr,
        &storage, &make_gossip_test_transport(), &make_gossip_audit_log(), &mut negotiations,
        &mut OfferWitness::default(), &connection_of(&high), std::time::Instant::now(),
    ).await;
    assert!(negotiations.is_empty(), "no negotiation from a stale offer");
    assert_session_works(&low, &low_mgr, &high, &restored, "after a responder restart").await;
}

/// The rule for replacing a healthy session: a second offer on the same connection,
/// a tick or more after the first and not long after it. Connect offers don't count.
#[test]
fn offer_witness_needs_two_spaced_offers_on_one_connection() {
    use std::time::Duration;
    let peer = test_peer_id();
    let connection = std::time::Instant::now();
    let at = |secs: u64| connection + Duration::from_secs(secs);
    let mut witness = OfferWitness::default();

    assert!(!witness.second_spaced_offer(&peer, connection, at(1)), "a connect offer");
    assert!(!witness.second_spaced_offer(&peer, connection, at(9)), "still a connect offer");
    assert!(!witness.second_spaced_offer(&peer, connection, at(10)), "the first that counts");
    assert!(!witness.second_spaced_offer(&peer, connection, at(24)), "under a tick apart");
    assert!(witness.second_spaced_offer(&peer, connection, at(25)), "a tick apart");
    assert!(!witness.second_spaced_offer(&peer, connection, at(26)), "counting starts over");

    // Too far apart: the old one has expired and this one counts as the first.
    let mut witness = OfferWitness::default();
    assert!(!witness.second_spaced_offer(&peer, connection, at(100)));
    assert!(!witness.second_spaced_offer(&peer, connection, at(146)), "expired");
    assert!(witness.second_spaced_offer(&peer, connection, at(161)));

    // A new connection starts over.
    let mut witness = OfferWitness::default();
    assert!(!witness.second_spaced_offer(&peer, connection, at(100)));
    let next = at(110);
    assert!(!witness.second_spaced_offer(&peer, next, next + Duration::from_secs(10)));
    assert!(!witness.second_spaced_offer(&peer, connection, at(125)), "not the old connection's second");
}

/// A burst of distinct peers cannot grow the witness past the cooldown-map cap.
/// A peer that already has a slot can still complete the pair.
#[test]
fn offer_witness_stops_at_the_cap() {
    use std::time::Duration;
    let connection = std::time::Instant::now() - Duration::from_secs(30);
    let now = std::time::Instant::now();
    let mut witness = OfferWitness::default();
    for n in 0..MAX_COOLDOWN_ENTRIES {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&(n as u32).to_be_bytes());
        let peer = NodeId::from_bytes(bytes);
        assert!(!witness.second_spaced_offer(&peer, connection, now), "first offer is recorded");
    }
    assert_eq!(witness.len(), MAX_COOLDOWN_ENTRIES);
    let extra = NodeId::from_bytes([0xff; 32]);
    assert!(!witness.second_spaced_offer(&extra, connection, now), "no new slot past the cap");
    assert_eq!(witness.len(), MAX_COOLDOWN_ENTRIES, "the map does not grow");
    let first = NodeId::from_bytes({
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&0u32.to_be_bytes());
        bytes
    });
    assert!(
        witness.second_spaced_offer(&first, connection, now + SESSION_SELF_HEAL_INTERVAL),
        "a recorded peer still completes the pair"
    );
    assert_eq!(witness.len(), MAX_COOLDOWN_ENTRIES - 1);
}

/// An offer counts on the connection it came on, whatever the transport holds by now:
/// a frame read from a connection already replaced is not credited to its replacement.
#[tokio::test]
async fn an_offer_counts_on_the_connection_it_came_on() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    assert!(low_mgr.confirm_session(high.node_id()).await);
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let mut witness = OfferWitness::default();
    let mut connection = connection_of(&high);
    connection.generation -= std::time::Duration::from_secs(20);
    handle_prekey_offer(
        high.node_id(), serde_json::to_value(high_mgr.prekey_bundle().await).unwrap(), *low.node_id(), &low_mgr,
        &storage, &make_gossip_test_transport(), &make_gossip_audit_log(), &mut std::collections::HashMap::new(),
        &mut witness, &connection, std::time::Instant::now(),
    ).await;
    assert_eq!(witness.first.get(high.node_id()).map(|(seen_on, _)| *seen_on), Some(connection.generation));
}

/// A well-formed SessionInit whose keys the initiator does not share costs nothing:
/// the working session stays until a message decrypts under the new one.
#[tokio::test]
async fn a_well_formed_session_init_alone_does_not_replace_the_session() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let old_to_high = low_mgr.encrypt(high.node_id(), b"before the init").await.unwrap();
    let old_to_low = high_mgr.encrypt(low.node_id(), b"old reply").await.unwrap();
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut negotiations = std::collections::HashMap::new();
    let other_identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let other = SessionManager::new(Arc::clone(&other_identity));
    let init = other.initiate_session(high.node_id(), &high_mgr.prekey_bundle().await).await.unwrap();
    // The Hello key matches the init's, so this passes the key check and reaches the
    // rule under test.
    handle_session_init(
        low.node_id(), serde_json::to_value(&init).unwrap(), &high_mgr,
        &storage, &transport, &audit, &mut negotiations, &connection_of(&other_identity),
    ).await;
    assert!(negotiations.contains_key(low.node_id()), "the init was accepted");
    assert!(matches!(high_mgr.encrypt(low.node_id(), b"application").await,
        Err(konsensus_crypto::SessionError::HandoverPending)));
    assert_eq!(high_mgr.decrypt(low.node_id(), &old_to_high).await.unwrap(), b"before the init");
    assert_eq!(low_mgr.decrypt(high.node_id(), &old_to_low).await.unwrap(), b"old reply");
}

/// A SessionAck nobody asked for changes nothing: no session is promoted and no
/// ratchet message is spent, so nothing is written.
#[tokio::test]
async fn an_unexpected_session_ack_changes_nothing() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    // The first session's own acknowledgement: after it nothing awaits one.
    assert!(low_mgr.confirm_session(high.node_id()).await);
    let before = low_mgr.encrypt(high.node_id(), b"before the stray ack").await.unwrap();
    assert_eq!(high_mgr.decrypt(low.node_id(), &before).await.unwrap(), b"before the stray ack");

    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    handle_session_ack(high.node_id(), &low_mgr, &transport, &audit).await;

    // A RatchetInit would have taken the next position, written or not.
    let after = low_mgr.encrypt(high.node_id(), b"after the stray ack").await.unwrap();
    assert_eq!(after.header.dh_public, before.header.dh_public, "same sending chain");
    assert_eq!(after.header.message_number, before.header.message_number + 1, "no position spent");
    assert_eq!(high_mgr.decrypt(low.node_id(), &after).await.unwrap(), b"after the stray ack");
    assert!(!low_mgr.needs_renegotiation(high.node_id()).await);
    assert!(!low_mgr.replacement_pending(high.node_id()).await);
}

/// A RatchetInit the session cannot read does not cost the session: it stays, and
/// the node asks for a replacement.
#[tokio::test]
async fn an_unreadable_ratchet_init_keeps_the_session_and_asks_to_renegotiate() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = Arc::new(make_gossip_test_transport());
    let foreign = SessionManager::new(Arc::clone(&low));
    let init = foreign.initiate_session(high.node_id(), &high_mgr.prekey_bundle().await).await.unwrap();
    drop(init);
    let unreadable = foreign.encrypt(high.node_id(), b"ratchet-init").await.unwrap();
    handle_ratchet_init(
        low.node_id(), &konsensus_crypto::ratchet_message_to_bytes(&unreadable), &high_mgr, &storage, &transport,
    ).await;
    assert!(high_mgr.needs_renegotiation(low.node_id()).await);
    assert!(e2ee_needs_self_heal(&high_mgr, low.node_id()).await, "the tick keeps asking");
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after an unreadable ratchet init").await;
}

/// Further unreadable inits do not each ask again. One that does decrypt still
/// retires the request.
#[tokio::test(flavor = "current_thread")]
async fn a_second_unreadable_ratchet_init_asks_only_once() {
    struct Asks(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Asks {
        fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            let mut message = String::new();
            struct Take<'a>(&'a mut String);
            impl tracing::field::Visit for Take<'_> {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    if field.name() == "message" {
                        self.0.push_str(&format!("{value:?}"));
                    }
                }
            }
            event.record(&mut Take(&mut message));
            if message.contains("re-negotiating") {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = Arc::new(make_gossip_test_transport());
    let foreign = SessionManager::new(Arc::clone(&low));
    let init = foreign.initiate_session(high.node_id(), &high_mgr.prekey_bundle().await).await.unwrap();
    drop(init);
    let unreadable = konsensus_crypto::ratchet_message_to_bytes(
        &foreign.encrypt(high.node_id(), b"ratchet-init").await.unwrap(),
    );
    let asks = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(Asks(Arc::clone(&asks)));
    let _guard = tracing::subscriber::set_default(subscriber);

    handle_ratchet_init(low.node_id(), &unreadable, &high_mgr, &storage, &transport).await;
    handle_ratchet_init(low.node_id(), &unreadable, &high_mgr, &storage, &transport).await;
    assert_eq!(asks.load(Ordering::SeqCst), 1, "the second failure does not ask again");
    assert!(high_mgr.needs_renegotiation(low.node_id()).await);

    let readable = konsensus_crypto::ratchet_message_to_bytes(
        &low_mgr.encrypt(high.node_id(), b"ratchet-init").await.unwrap(),
    );
    handle_ratchet_init(low.node_id(), &readable, &high_mgr, &storage, &transport).await;
    assert!(!high_mgr.needs_renegotiation(low.node_id()).await, "a readable init clears the request");
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after the readable ratchet init").await;
}

/// A malformed SessionInit, or one naming a one-time pre-key this node does
/// not hold, leaves the working session untouched (a send and a receive still
/// succeed afterwards) and consumes no pre-key; a genuine re-initiation still
/// re-keys.
#[tokio::test]
async fn malformed_session_init_leaves_the_working_session_alone() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();
    let mut negotiations = std::collections::HashMap::new();

    let held = high_mgr.prekey_bundle().await.one_time_prekey_id.unwrap();
    let pool = high_mgr.one_time_prekey_count().await;
    let key = hex::encode([2u8; 32]);
    let inits = [
        ("not an init", serde_json::json!("not an init")),
        (
            "malformed key",
            serde_json::json!({
                "identity_key": "zz", "ephemeral_key": key, "one_time_prekey_id": held, "ratchet_key": key,
            }),
        ),
        (
            "unknown one-time prekey",
            serde_json::json!({
                "identity_key": key, "ephemeral_key": key, "one_time_prekey_id": u32::MAX, "ratchet_key": key,
            }),
        ),
    ];
    for (label, init) in inits {
        handle_session_init(
            low.node_id(),
            init,
            &high_mgr,
            &storage,
            &transport,
            &audit,
            &mut negotiations,
            &connection_of(&low),
        )
        .await;
        assert!(
            negotiations.is_empty(),
            "{label}: a refused init is no negotiation"
        );
        assert_session_works(&low, &low_mgr, &high, &high_mgr, label).await;
    }
    assert!(
        high_mgr.holds_one_time_prekey(held).await && high_mgr.one_time_prekey_count().await == pool,
        "a refused init consumes no one-time pre-key"
    );

    // A genuine re-initiation (the peer restarted) still re-keys.
    let restarted = SessionManager::new(Arc::clone(&low));
    let init = restarted
        .initiate_session(high.node_id(), &high_mgr.prekey_bundle().await)
        .await
        .unwrap();
    handle_session_init(
        low.node_id(),
        serde_json::to_value(&init).unwrap(),
        &high_mgr,
        &storage,
        &transport,
        &audit,
        &mut negotiations,
        &connection_of(&low),
    )
    .await;
    assert!(
        negotiations.contains_key(low.node_id()),
        "a valid init is a negotiation"
    );
    let msg = restarted
        .encrypt(high.node_id(), b"after the re-key")
        .await
        .unwrap();
    assert_eq!(
        high_mgr.decrypt(low.node_id(), &msg).await.unwrap(),
        b"after the re-key"
    );
}

/// The receipt refusals are terminal for the sender: a resend of the same
/// bytes could never be read, so nothing is resent.
#[test]
fn receipt_refusals_are_terminal_for_the_sender() {
    use crate::msg_handler::ReceiptRefusal;
    for refusal in [
        ReceiptRefusal::NotPersisted("x"),
        ReceiptRefusal::FileCorrupted("x"),
    ] {
        assert!(terminal_paid_rejection(&refusal.to_string()), "{refusal}");
    }
    // The recipient's answer to a resend of a withdrawn envelope.
    assert!(terminal_paid_rejection("message withdrawn"));
    assert!(terminal_paid_rejection("call signal withdrawn"));
    assert!(!terminal_paid_rejection("storage error"));
}

/// The legacy refusal of an unreadable block also covered the skip-limit failure a
/// later delivery can cure, and older recipients still send it. It stays retryable;
/// a recipient that knows the block is final says so with `undecryptable:`.
#[test]
fn legacy_unreadable_block_refusal_stays_retryable() {
    assert!(!terminal_paid_rejection("undecryptable: recovery handover"));
    let legacy = konsensus_core::payloads::call::CallRefusal::Invalid("undecryptable").to_string();
    assert_eq!(legacy, "invalid call signal: undecryptable");
    assert!(!terminal_paid_rejection(&legacy));
}

/// The refusal was lost and the flusher resent the same bytes: the recipient
/// answers `message withdrawn`, which is terminal here (`failed_paid`), and a
/// stray reused-proof reply afterwards cannot turn it into a delivery.
#[tokio::test]
async fn withdrawn_reply_after_a_lost_refusal_is_terminal_not_delivery() {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    let mut limits = DeliveryConfirmationBudget::default();
    let own = make_peer_id(71);
    let peer = make_peer_id(72);
    let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let storage: Arc<dyn Storage> = db.clone();
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(16);
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let preimage = [7u8; 32];
    let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
    let env = UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_CHAT,
        own,
        Recipient::Node(peer),
        vec![1],
        PaymentProof::new(hash, preimage, 1000),
    )
    .build();
    db.store_message(&env).await.unwrap();
    db.prepare_delivery(&env.id, &peer).await.unwrap();

    handle_delivery_confirmation(
        &peer,
        &env.id,
        Some("message withdrawn"),
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
        None,
    )
    .await;
    let status = updates.try_recv().unwrap();
    assert_eq!(status.status, "failed_paid");
    assert_eq!(status.reason.as_deref(), Some("message withdrawn"));
    let state: String = sqlx::query_as::<_, (String,)>("SELECT state FROM pending_deliveries")
        .fetch_one(db.pool())
        .await
        .unwrap()
        .0;
    assert_eq!(state, "failed_paid");
    assert!(
        db.get_pending_for_peer(&peer).await.unwrap().is_empty(),
        "nothing is resent"
    );

    // A reused-proof reply with the exact payment hash is the legacy delivery
    // receipt for a live row; a failed row never becomes delivered.
    handle_delivery_confirmation(
        &peer,
        &env.id,
        Some(&format!(
            "payment proof already used: {}",
            hex::encode(hash)
        )),
        true,
        &own,
        &storage,
        &timestamps,
        &routing,
        &ws,
        &audit,
        &mut limits,
        None,
    )
    .await;
    assert!(
        updates.try_recv().is_err(),
        "no delivery status after a terminal refusal"
    );
    let state: String = sqlx::query_as::<_, (String,)>("SELECT state FROM pending_deliveries")
        .fetch_one(db.pool())
        .await
        .unwrap()
        .0;
    assert_eq!(state, "failed_paid");
}

#[tokio::test]
async fn call_block_invoice_near_deadline_is_refused_without_payment() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let ringing = calls::receive(None, 400, None, now - 16_000).unwrap().device_fetched(now - 16_000).unwrap();
    let pending = calls::reserve(Some(ringing), 401, "answer", "hash", now - 16_000).unwrap();
    let live = calls::commit(pending, "answer", now - 16_000).unwrap();
    storage.call_put(&peer, id, &live).await.unwrap();
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let sessions = session_with(&peer).await;
    let balance = wallet.get_balance_msat().await.unwrap();
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
    let mut invoices = ready_invoice_book().await;
    let refused = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "block", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert!(wallet.list_payments(10).await.unwrap().is_empty(), "no invoice or payment should be created");
    assert_eq!(wallet.get_balance_msat().await.unwrap(), balance);
    storage.call_put(&peer, id, &calls::CallEntry { deadline_ms: now + 30_000, ..live }).await.unwrap();
    let issued = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "block-ok", &wallet, 0, &mut invoices).await.unwrap();
    assert_eq!(issued.expiry_secs, 5);
    let hash = hex::decode(&issued.payment_hash).unwrap().try_into().unwrap();
    assert!(storage.has_call_block_invoice(&peer, id, 0, &hash).await.unwrap());
    assert!(!storage.has_call_block_invoice(&peer, id, 1, &hash).await.unwrap());
    // An unavailable provenance store withholds the invoice before any payment.
    sqlx::query("CREATE TRIGGER fail_block_invoice BEFORE INSERT ON call_block_invoices BEGIN SELECT RAISE(FAIL, 'test'); END")
        .execute(storage.pool()).await.unwrap();
    assert_eq!(prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "write-fails", &wallet, 0, &mut invoices).await.unwrap_err(),
        konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert_eq!(wallet.get_balance_msat().await.unwrap(), balance);
}

/// A session manager holding a session with `peer`.
async fn session_with(peer: &NodeId) -> SessionManager {
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let our_id = *identity.node_id();
    let ours = SessionManager::new(identity);
    let theirs = SessionManager::new(Arc::new(NodeIdentity::generate().unwrap().1));
    let init = theirs.initiate_session(&our_id, &ours.prekey_bundle().await).await.unwrap();
    ours.accept_session(peer, &init).await.unwrap();
    ours
}

/// A blocked prekey write must neither block the caller nor renew an outgoing
/// repair grant when another connection wakes the reconnect worker.
#[tokio::test]
async fn recovery_reconnect_blocked_offer_does_not_renew_standing() {
    use konsensus_message::{ReachabilityMode, TransportConfig};
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let other = Arc::new(NodeIdentity::generate().unwrap().1);
    let own = *identity.node_id();
    let peer = *other.node_id();
    let make = |identity| Arc::new(NoiseTransport::new(identity, TransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(), admission_mode: ReachabilityMode::PriceOpen,
        ..Default::default()
    }));
    let source = make(identity.clone());
    let target = make(other);
    target.start_listener().await.unwrap();
    source.connect(&peer, &target.listen_addr().unwrap().to_string()).await.unwrap();
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let env = konsensus_core::UkmEnvelopeBuilder::new(0, own, konsensus_core::Recipient::Node(peer),
        b"paid ciphertext".to_vec(), konsensus_core::PaymentProof::new([7; 32], [8; 32], 1000)).build();
    let mut op = konsensus_storage::OutboxOperation::prepared(uuid::Uuid::new_v4().to_string(), peer.to_hex(), 0, "request".into());
    op.state = "paid".into();
    op.message_id = Some(env.id.to_hex());
    op.payment_hash = Some(hex::encode(env.payment_proof.payment_hash));
    op.settled_msat = 1000;
    op.accounting_pending = false;
    assert!(storage.insert_outbox_operation(&op).await.unwrap());
    assert!(storage.commit_outbox_envelope(&op, &env).await.unwrap());
    storage.mark_pending_sent(&env.id, &peer).await.unwrap();
    assert!(storage.reject_pending(&env.id, &peer, &own, "session_handover: retry", false).await.unwrap());
    let locked = Arc::new(tokio::sync::Notify::new());
    let blocked = {
        let (source, locked) = (source.clone(), locked.clone());
        tokio::spawn(async move {
            let frame = Frame::PriceTable { prices: Default::default(), block_height: 0, valid_blocks: 1, trust_discount: 0.0 };
            source.send_price_frame_with(&peer, &frame, &frame, |_, _| async {
                locked.notify_one();
                std::future::pending().await
            }).await
        })
    };
    locked.notified().await;
    let wake = Arc::new(tokio::sync::Notify::new());
    let worker = tokio::spawn(restore_paid_session_repairs(storage, own,
        Arc::new(SessionManager::new(identity)), source.clone(), wake.clone()));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !source.session_repair_on_connection(&peer).await { tokio::task::yield_now().await; }
    }).await.expect("lookup grants repair even while the connection write is blocked");
    let since = source.connected_since(&peer).await.unwrap();
    assert!(source.allow_session_repair(&peer, since, std::time::Instant::now() + Duration::from_millis(10)).await);
    // Let the offer deadline elapse with the connection lock still held.
    tokio::time::sleep(Duration::from_secs(6)).await;
    wake.notify_one();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let renewed = source.session_repair_on_connection(&peer).await;
    blocked.abort();
    let _ = blocked.await;
    assert!(!worker.is_finished(), "repair worker stopped unexpectedly");
    source.disconnect(&peer).await.unwrap();
    source.connect(&peer, &target.listen_addr().unwrap().to_string()).await.unwrap();
    assert_ne!(source.connected_since(&peer).await, Some(since));
    wake.notify_one();
    let reconnected = tokio::time::timeout(Duration::from_secs(2), async {
        while !source.session_repair_on_connection(&peer).await { tokio::task::yield_now().await; }
    }).await;
    worker.abort();
    let _ = worker.await;
    source.shutdown();
    target.shutdown();
    assert!(!renewed, "a timed-out offer must not refresh the same connection's repair lifetime");
    reconnected.expect("a replacement connection revalidates the paid obligation");
}

/// A callee with no session refuses the invoice before any wallet call, so the
/// caller pays nothing for a minute this node could not read. The refusal is
/// not final: the same block is invoiced once the session is back.
#[tokio::test]
async fn call_block_invoice_is_refused_without_a_session() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let ringing = calls::receive(None, 400, None, now - 16_000).unwrap().device_fetched(now - 16_000).unwrap();
    let pending = calls::reserve(Some(ringing), 401, "answer", "hash", now - 16_000).unwrap();
    let live = calls::commit(pending, "answer", now - 16_000).unwrap();
    storage.call_put(&peer, id, &calls::CallEntry { deadline_ms: now + 30_000, ..live }).await.unwrap();
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
    let sessions = session_with(&peer).await;
    let mut invoices = ready_invoice_book().await;

    assert!(sessions.remove_session(&peer).await);
    let refused = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "no-session", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert!(wallet.list_payments(10).await.unwrap().is_empty(), "the wallet was not asked for an invoice");

    let sessions = session_with(&peer).await;
    sessions.mark_needs_renegotiation(&peer).await;
    let refused = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "disputed", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert!(wallet.list_payments(10).await.unwrap().is_empty(), "nor for a session being renegotiated");

    let sessions = session_with(&peer).await;
    let issued = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "session-back", &wallet, 0, &mut invoices).await.unwrap();
    let hash = hex::decode(&issued.payment_hash).unwrap().try_into().unwrap();
    assert!(storage.has_call_block_invoice(&peer, id, 0, &hash).await.unwrap());
}

const CALL_WALLET_ISSUE: usize = 0;
const CALL_WALLET_DEFINITE: usize = 1;
const CALL_WALLET_AMBIGUOUS: usize = 2;
const CALL_WALLET_ZERO_EXPIRY: usize = 3;

struct CallBlockWallet {
    remove_session: Option<(Arc<SessionManager>, NodeId)>,
    inner: konsensus_lightning::MockLightningProvider,
    creates: AtomicUsize,
    asked_expiry: AtomicUsize,
    mode: AtomicUsize,
}

impl CallBlockWallet {
    fn new(mode: usize) -> Self {
        Self {
            remove_session: None,
            inner: konsensus_lightning::MockLightningProvider::new(),
            creates: AtomicUsize::new(0),
            asked_expiry: AtomicUsize::new(0),
            mode: AtomicUsize::new(mode),
        }
    }

    fn creates(&self) -> usize {
        self.creates.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl LightningProvider for CallBlockWallet {
    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        if let Some((sessions, peer)) = &self.remove_session {
            sessions.remove_session(peer).await;
        }
        self.creates.fetch_add(1, Ordering::SeqCst);
        self.asked_expiry
            .store(expiry_secs as usize, Ordering::SeqCst);
        match self.mode.load(Ordering::SeqCst) {
            CALL_WALLET_DEFINITE => Err(
                konsensus_core::traits::lightning::LightningError::InvoiceCreation(
                    "rejected".into(),
                ),
            ),
            CALL_WALLET_AMBIGUOUS => Err(
                konsensus_core::traits::lightning::LightningError::Backend("timeout".into()),
            ),
            CALL_WALLET_ZERO_EXPIRY => {
                let mut invoice = self
                    .inner
                    .create_invoice(amount_msat, description, expiry_secs)
                    .await?;
                invoice.expiry_secs = 0;
                Ok(invoice)
            }
            CALL_WALLET_ISSUE => {
                self.inner
                    .create_invoice(amount_msat, description, expiry_secs)
                    .await
            }
            _ => Err(
                konsensus_core::traits::lightning::LightningError::InvoiceCreation(
                    "unknown test mode".into(),
                ),
            ),
        }
    }

    async fn pay_invoice(
        &self,
        bolt11: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.pay_invoice(bolt11).await
    }

    async fn get_payment_status(
        &self,
        hash: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.get_payment_status(hash).await
    }

    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.inner.get_balance_msat().await
    }

    async fn list_payments(
        &self,
        limit: u32,
    ) -> Result<
        Vec<konsensus_core::traits::lightning::PaymentDetails>,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.list_payments(limit).await
    }

    async fn is_available(&self) -> bool {
        true
    }
}

struct DueCallBlock {
    storage: konsensus_storage::SqliteStorage,
    peer: NodeId,
    call_id: String,
    purpose: String,
    sessions: SessionManager,
}

impl DueCallBlock {
    async fn open() -> Self {
        use konsensus_core::payloads::call as calls;
        let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
        let peer = test_peer_id();
        let call_id = "0123456789abcdef0123456789abcdef".to_string();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ringing = calls::receive(None, 400, None, now - 16_000).unwrap().device_fetched(now - 16_000).unwrap();
        let pending = calls::reserve(Some(ringing), 401, "answer", "hash", now - 16_000).unwrap();
        let live = calls::commit(pending, "answer", now - 16_000).unwrap();
        storage
            .call_put(
                &peer,
                &call_id,
                &calls::CallEntry {
                    deadline_ms: now + 30_000,
                    ..live
                },
            )
            .await
            .unwrap();
        let sessions = session_with(&peer).await;
        let purpose = format!("{}{call_id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
        Self {
            storage,
            peer,
            call_id,
            purpose,
            sessions,
        }
    }
}

async fn dispatch_call_block(
    due: &DueCallBlock,
    request_id: &str,
    wallet: &CallBlockWallet,
    transport: &Arc<NoiseTransport>,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
) {
    handle_call_block_invoice_requested(
        &due.peer,
        request_id,
        23_000,
        &due.purpose,
        true,
        &due.storage,
        &call_block_pricing(23_000),
        &due.sessions,
        wallet,
        0,
        transport,
        "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(),
        invoices,
        &NodeIdentity::generate().unwrap().1,
    )
    .await;
}

async fn repeat_call_dispatch(
    count: usize,
    prefix: &str,
    due: &DueCallBlock,
    wallet: &CallBlockWallet,
    transport: &Arc<NoiseTransport>,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
) {
    for n in 0..count {
        dispatch_call_block(due, &format!("{prefix}-{n}"), wallet, transport, invoices).await;
    }
}

#[tokio::test]
async fn call_block_fifth_unpaid_invoice_is_refused_before_wallet_creation() {
    let due = DueCallBlock::open().await;
    let wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    let cap = crate::peer_invoices::PEER_OUTSTANDING_CAP;
    repeat_call_dispatch(cap, "unpaid", &due, &wallet, &transport, &mut invoices).await;
    assert_eq!(wallet.creates(), cap);
    assert_eq!(
        wallet.asked_expiry.load(Ordering::SeqCst),
        konsensus_core::payloads::call::CALL_BLOCK_INVOICE_EXPIRY_SECS as usize
    );
    dispatch_call_block(&due, "unpaid-over", &wallet, &transport, &mut invoices).await;
    assert_eq!(
        wallet.creates(),
        cap,
        "the fifth unpaid call invoice must be refused before wallet creation"
    );
    let payments = wallet.list_payments(10).await.unwrap();
    assert_eq!(payments.len(), cap);
    for payment in &payments {
        let hash = hex::decode(&payment.payment_hash)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(due
            .storage
            .has_call_block_invoice(&due.peer, &due.call_id, 0, &hash)
            .await
            .unwrap());
    }
}

#[tokio::test]
async fn call_block_attempt_rate_limit_is_refused_before_wallet_creation() {
    let due = DueCallBlock::open().await;
    let wallet = CallBlockWallet::new(CALL_WALLET_DEFINITE);
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    let burst = crate::peer_invoices::PEER_RATE_BURST;
    // A definite creation failure consumes a rate slot and leaves no outstanding
    // row, so this stops on the attempt limit rather than the unpaid cap.
    repeat_call_dispatch(burst, "rate", &due, &wallet, &transport, &mut invoices).await;
    assert_eq!(wallet.creates(), burst);
    dispatch_call_block(&due, "rate-over", &wallet, &transport, &mut invoices).await;
    assert_eq!(
        wallet.creates(),
        burst,
        "an excessive call attempt must be refused before wallet creation"
    );
    assert!(wallet.list_payments(10).await.unwrap().is_empty());
}

#[tokio::test]
async fn call_block_invoice_before_reconciliation_is_refused_before_wallet_creation() {
    let due = DueCallBlock::open().await;
    let wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    let transport = make_gossip_test_transport();
    let mut cold = crate::peer_invoices::PeerInvoiceBook::default();
    dispatch_call_block(&due, "before-reconcile", &wallet, &transport, &mut cold).await;
    assert_eq!(
        wallet.creates(),
        0,
        "call issuance before reconciliation must be refused before wallet creation"
    );
    assert!(wallet.list_payments(10).await.unwrap().is_empty());

    let mut ready = ready_invoice_book().await;
    dispatch_call_block(&due, "after-reconcile", &wallet, &transport, &mut ready).await;
    assert_eq!(wallet.creates(), 1);
    assert_eq!(wallet.list_payments(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn call_block_bind_failure_still_occupies_an_invoice_slot() {
    let due = DueCallBlock::open().await;
    sqlx::query(
        "CREATE TRIGGER fail_block_invoice BEFORE INSERT ON call_block_invoices BEGIN SELECT RAISE(FAIL, 'test'); END",
    )
    .execute(due.storage.pool())
    .await
    .unwrap();
    let wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    let cap = crate::peer_invoices::PEER_OUTSTANDING_CAP;
    repeat_call_dispatch(cap, "unbindable", &due, &wallet, &transport, &mut invoices).await;
    assert_eq!(wallet.creates(), cap);
    let bound: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_block_invoices")
        .fetch_one(due.storage.pool())
        .await
        .unwrap();
    assert_eq!(bound, 0);
    dispatch_call_block(&due, "unbindable-over", &wallet, &transport, &mut invoices).await;
    assert_eq!(
        wallet.creates(),
        cap,
        "a stored wallet invoice must count even when call binding fails"
    );
    assert_eq!(wallet.list_payments(10).await.unwrap().len(), cap);
}

fn call_block_pricing(amount_msat: u64) -> konsensus_pricing::StaticPricingEngine {
    konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        call_block_msat: amount_msat,
        ..Default::default()
    })
}

#[tokio::test]
async fn call_block_invoice_at_exact_price_is_minted_without_granting_a_minute() {
    let mut invoices = ready_invoice_book().await;
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let sessions = session_with(&peer).await;
    let id = "0123456789abcdef0123456789abcdef";
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let ringing = calls::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap();
    let live = calls::commit(calls::reserve(Some(ringing), 401, "answer", "hash", now).unwrap(), "answer", now).unwrap();
    storage.call_put(&peer, id, &live).await.unwrap();
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let balance = wallet.get_balance_msat().await.unwrap();
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);

    let invoice = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "exact", &wallet, 0, &mut invoices).await.unwrap();

    assert_eq!(invoice.amount_msat, 23_000);
    let payments = wallet.list_payments(10).await.unwrap();
    assert_eq!(payments.len(), 1);
    assert_eq!(payments[0].amount_msat, 23_000);
    assert_eq!(payments[0].status, konsensus_core::traits::lightning::PaymentStatus::Pending);
    let hash = hex::decode(&invoice.payment_hash).unwrap().try_into().unwrap();
    assert!(storage.has_call_block_invoice(&peer, id, 0, &hash).await.unwrap());
    assert_eq!(storage.call_get(&peer, id).await.unwrap(), Some(live));
    assert_eq!(wallet.get_balance_msat().await.unwrap(), balance);
}

#[tokio::test]
async fn call_block_invoice_refuses_lower_and_higher_amounts_without_an_invoice() {
    let mut invoices = ready_invoice_book().await;
    use konsensus_core::payloads::call as calls;
    for amount in [22_000, 24_000] {
        let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
        let peer = test_peer_id();
        let sessions = session_with(&peer).await;
        let id = "0123456789abcdef0123456789abcdef";
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let ringing = calls::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap();
        let live = calls::commit(calls::reserve(Some(ringing), 401, "answer", "hash", now).unwrap(), "answer", now).unwrap();
        storage.call_put(&peer, id, &live).await.unwrap();
        // A still-valid lower delivery quote must not authorize a new invoice.
        let unix = now / 1000;
        storage.record_delivery_prices(&peer, &[("kind:404".into(), 22_000)], &[], unix, unix + 3600).await.unwrap();
        let wallet = konsensus_lightning::MockLightningProvider::new();
        let balance = wallet.get_balance_msat().await.unwrap();
        let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);

        let result = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, amount, "mismatch", &wallet, 0, &mut invoices).await;

        assert_eq!(result.unwrap_err(), "konsensus:call_price_changed", "requested {amount}");
        assert!(wallet.list_payments(10).await.unwrap().is_empty(), "no invoice created");
        let invoices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_block_invoices")
            .fetch_one(storage.pool()).await.unwrap();
        assert_eq!(invoices, 0);
        let receipts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts")
            .fetch_one(storage.pool()).await.unwrap();
        assert_eq!(receipts, 0);
        assert_eq!(storage.call_get(&peer, id).await.unwrap(), Some(live));
        assert_eq!(wallet.get_balance_msat().await.unwrap(), balance);
    }
}

#[tokio::test]
async fn call_block_invoice_after_price_raise_refuses_the_next_block_at_the_old_price() {
    let mut invoices = ready_invoice_book().await;
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let sessions = session_with(&peer).await;
    let id = "0123456789abcdef0123456789abcdef";
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let ringing = calls::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap();
    let live = calls::commit(calls::reserve(Some(ringing), 401, "answer", "hash", now).unwrap(), "answer", now).unwrap();
    storage.call_put(&peer, id, &live).await.unwrap();
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
    let first = prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "first", &wallet, 0, &mut invoices).await.unwrap();
    wallet.pay_invoice(&first.bolt11).await.unwrap();
    let paid = calls::receive_block(Some(live), 0, now).unwrap();
    // Move the paid interval into its renewal window without sleeping a minute.
    let paid = calls::CallEntry { paid_until_ms: Some(now + 10_000), deadline_ms: now + 20_000, ..paid };
    storage.call_put(&peer, id, &paid).await.unwrap();
    let balance = wallet.get_balance_msat().await.unwrap();
    let payment_count = wallet.list_payments(10).await.unwrap().len();
    let purpose = format!("{}{id}:1", calls::CALL_BLOCK_INVOICE_PREFIX);

    let result = prepare_call_block_invoice(&storage, &call_block_pricing(31_000), &sessions, &peer, &purpose, 23_000, "stale-next", &wallet, 0, &mut invoices).await;

    assert_eq!(result.unwrap_err(), "konsensus:call_price_changed");
    assert_eq!(wallet.list_payments(10).await.unwrap().len(), payment_count);
    let invoices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_block_invoices")
        .fetch_one(storage.pool()).await.unwrap();
    assert_eq!(invoices, 1, "only the first block invoice exists");
    assert_eq!(storage.call_get(&peer, id).await.unwrap(), Some(paid));
    assert_eq!(wallet.get_balance_msat().await.unwrap(), balance);
}

#[tokio::test]
async fn call_block_ambiguous_creation_occupies_an_invoice_slot() {
    let due = DueCallBlock::open().await;
    let wallet = CallBlockWallet::new(CALL_WALLET_AMBIGUOUS);
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    let cap = crate::peer_invoices::PEER_OUTSTANDING_CAP;
    repeat_call_dispatch(cap, "ambiguous", &due, &wallet, &transport, &mut invoices).await;
    assert_eq!(wallet.creates(), cap);
    dispatch_call_block(&due, "ambiguous-over", &wallet, &transport, &mut invoices).await;
    assert_eq!(
        wallet.creates(),
        cap,
        "an ambiguous call create must hold a slot before another wallet attempt"
    );
    assert!(wallet.list_payments(10).await.unwrap().is_empty());
}

#[tokio::test]
async fn call_block_book_commits_the_invoice_expiry() {
    let due = DueCallBlock::open().await;
    let wallet = CallBlockWallet::new(CALL_WALLET_ZERO_EXPIRY);
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    let past_cap = crate::peer_invoices::PEER_OUTSTANDING_CAP + 1;
    repeat_call_dispatch(
        past_cap,
        "expired",
        &due,
        &wallet,
        &transport,
        &mut invoices,
    )
    .await;
    assert_eq!(
        wallet.creates(),
        past_cap,
        "a call invoice occupies the book only until its own expiry"
    );
}

#[tokio::test]
async fn call_block_invoice_stops_at_the_cap_before_the_wallet() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let ringing = calls::receive(None, 400, None, now - 16_000).unwrap().device_fetched(now - 16_000).unwrap();
    let pending = calls::reserve(Some(ringing), 401, "answer", "hash", now - 16_000).unwrap();
    let live = calls::commit(pending, "answer", now - 16_000).unwrap();
    storage.call_put(&peer, id, &calls::CallEntry { deadline_ms: now + 30_000, ..live }).await.unwrap();
    // Expiry zero keeps these invoices out of the shared outstanding cap, so
    // this reaches the stored binding cap rather than stopping at four open invoices.
    let wallet = CallBlockWallet::new(CALL_WALLET_ZERO_EXPIRY);
    let sessions = session_with(&peer).await;
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
    let mut invoices = ready_invoice_book().await;
    assert_eq!(
        prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 0, "zero", &wallet, 0, &mut invoices)
        .await
        .unwrap_err(),
        konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE,
    );
    assert_eq!(
        prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, calls::MAX_CALL_BLOCK_INVOICE_MSAT + 1, "huge", &wallet, 0, &mut invoices)
        .await
        .unwrap_err(),
        konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE,
    );
    assert!(wallet.list_payments(20).await.unwrap().is_empty());
    for n in 0..calls::MAX_CALL_BLOCK_INVOICES {
        prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, &format!("block-{n}"), &wallet, 0, &mut invoices)
        .await
        .unwrap();
    }
    assert_eq!(wallet.list_payments(20).await.unwrap().len(), calls::MAX_CALL_BLOCK_INVOICES as usize);
    assert_eq!(
        prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "one-past", &wallet, 0, &mut invoices)
        .await
        .unwrap_err(),
        konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE,
    );
    assert_eq!(
        wallet.list_payments(20).await.unwrap().len(),
        calls::MAX_CALL_BLOCK_INVOICES as usize,
        "a request past the cap must not mint another invoice",
    );
    assert_eq!(storage.call_block_invoice_count(&peer, id, 0).await.unwrap(), calls::MAX_CALL_BLOCK_INVOICES);
}

#[tokio::test]
async fn call_block_ack_storage_failure_retains_delivery_until_grant_is_durable() {
    use konsensus_core::{payloads::call as calls, PaymentProof, Recipient, UkmEnvelopeBuilder};
    let own = make_peer_id(71);
    let peer = make_peer_id(72);
    let id = "0123456789abcdef0123456789abcdef";
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let storage: Arc<dyn Storage> = db.clone();
    let ended = calls::CallEntry { side: calls::Side::Caller, phase: calls::Phase::Ended,
        deadline_ms: now + calls::TOMBSTONE_MS, pending: None, paid_until_ms: None,
        next_block_seq: 0, end_reason: Some(calls::HangupReason::Unpaid), unpaid_notice_used: true, free_reply_receipts: Vec::new() };
    db.call_put(&peer, id, &ended).await.unwrap();
    let envelope = UkmEnvelopeBuilder::new(404, own, Recipient::Node(peer), vec![1],
        PaymentProof::new([2; 32], [3; 32], 23_000)).build();
    db.store_message(&envelope).await.unwrap();
    let mut op = konsensus_storage::OutboxOperation::prepared("grant-ack".into(), peer.to_hex(), 404, "request".into());
    op.state = "sent".into();
    op.message_id = Some(envelope.id.to_hex());
    op.recovery = serde_json::to_vec(&serde_json::json!({"call_block": [id, 0], "dispatched": true,
        "expected_msat": 23_000, "fee_ceiling_msat": 0, "admission_msat": 0})).unwrap();
    db.insert_outbox_operation(&op).await.unwrap();
    db.queue_pending_delivery(&envelope.id, &peer).await.unwrap();
    db.mark_pending_sent(&envelope.id, &peer).await.unwrap();
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(16);
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let mut limits = DeliveryConfirmationBudget::default();
    sqlx::query("CREATE TRIGGER fail_grant BEFORE UPDATE ON call_state BEGIN SELECT RAISE(ABORT, 'injected grant failure'); END")
        .execute(db.pool()).await.unwrap();
    handle_delivery_confirmation(&peer, &envelope.id, None, true, &own, &storage,
        &timestamps, &routing, &ws, &audit, &mut limits, Some((now + 60_000, &konsensus_crypto::PlaintextCacheCipher::new(&[1; 32])))).await;
    assert!(db.is_pending_dispatched(&envelope.id, &peer, &own).await.unwrap());
    assert_eq!(db.call_get(&peer, id).await.unwrap(), Some(ended));
    assert!(updates.try_recv().is_err());
    sqlx::query("DROP TRIGGER fail_grant").execute(db.pool()).await.unwrap();
    handle_delivery_confirmation(&peer, &envelope.id, None, true, &own, &storage,
        &timestamps, &routing, &ws, &audit, &mut limits, Some((now + 60_000, &konsensus_crypto::PlaintextCacheCipher::new(&[1; 32])))).await;
    assert!(!db.is_pending_dispatched(&envelope.id, &peer, &own).await.unwrap());
    let paid = db.call_get(&peer, id).await.unwrap().unwrap();
    assert_eq!(paid.phase, calls::Phase::Live);
    assert_eq!(paid.paid_until_ms, Some(now + 60_000));
    assert!(updates.try_recv().is_ok());
}

/// A disk failure while sending the ratchet init costs no session: it is kept with
/// its chain put back, and the same acknowledgement works once saves do.
#[tokio::test]
async fn failed_save_of_the_ratchet_init_keeps_the_session() {
    use crate::flaky_session_store::FlakySessionStore;
    let (_, identity) = NodeIdentity::generate().unwrap();
    let (_, responder) = NodeIdentity::generate().unwrap();
    let (our_id, peer) = (*identity.node_id(), *responder.node_id());
    let store = Arc::new(FlakySessionStore::default());
    let manager = SessionManager::with_store(Arc::new(identity), store.clone());
    let responder = SessionManager::new(Arc::new(responder));
    let init = manager.initiate_session(&peer, &responder.prekey_bundle().await).await.unwrap();
    responder.accept_session(&our_id, &init).await.unwrap();
    let transport = make_gossip_test_transport();
    let audit = make_gossip_audit_log();

    store.fail(true);
    handle_session_ack(&peer, &manager, &transport, &audit).await;
    assert!(manager.has_session(&peer).await, "a failed save does not remove the session");

    store.fail(false);
    let message = manager.encrypt(&peer, b"after the failure").await.unwrap();
    assert_eq!(message.header.message_number, 0, "the withheld init left no gap");
    assert_eq!(responder.decrypt(&our_id, &message).await.unwrap(), b"after the failure");
}

// ── Bundle and init against the connection's Hello ──────────────────

/// A connection whose Hello presented this identity's key.
fn connection_of(identity: &NodeIdentity) -> konsensus_message::ConnectionContext {
    konsensus_message::ConnectionContext {
        generation: std::time::Instant::now(),
        hello_key: Some(*identity.x25519_public().as_bytes()),
        capabilities: Vec::new(),
    }
}

/// A connection with no Hello key available, which every check must treat as failed.
fn no_hello_connection() -> konsensus_message::ConnectionContext {
    konsensus_message::ConnectionContext {
        generation: std::time::Instant::now(),
        hello_key: None,
        capabilities: Vec::new(),
    }
}

/// `handle_prekey_offer` on the lower id, with empty negotiations, for this bundle and
/// connection. Returns whether it started a negotiation.
async fn offer_starts_negotiation(
    low: &NodeIdentity,
    low_mgr: &SessionManager,
    high: &NodeIdentity,
    bundle: serde_json::Value,
    connection: &konsensus_message::ConnectionContext,
) -> bool {
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let mut negotiations = std::collections::HashMap::new();
    handle_prekey_offer(
        high.node_id(), bundle, *low.node_id(), low_mgr, &storage,
        &make_gossip_test_transport(), &make_gossip_audit_log(), &mut negotiations, &mut OfferWitness::default(), connection, std::time::Instant::now(),
    ).await;
    negotiations.contains_key(high.node_id())
}

/// `handle_session_init` on the higher id. Returns whether it accepted the init.
async fn init_accepted(
    low: &NodeIdentity,
    high_mgr: &SessionManager,
    init: serde_json::Value,
    connection: &konsensus_message::ConnectionContext,
) -> bool {
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let mut negotiations = std::collections::HashMap::new();
    handle_session_init(
        low.node_id(), init, high_mgr, &storage,
        &make_gossip_test_transport(), &make_gossip_audit_log(), &mut negotiations, connection,
    ).await;
    negotiations.contains_key(low.node_id())
}

/// A bundle whose identity key is not the key of the connection it came on changes
/// nothing, and neither does any bundle when the connection has no Hello key.
#[tokio::test]
async fn offer_with_an_identity_key_other_than_the_hello_key_changes_nothing() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let bundle = serde_json::to_value(high_mgr.prekey_bundle().await).unwrap();
    let other = NodeIdentity::generate().unwrap().1;
    for (label, connection) in [("another key", connection_of(&other)), ("no key", no_hello_connection())] {
        assert!(!offer_starts_negotiation(&low, &low_mgr, &high, bundle.clone(), &connection).await, "{label}");
        assert_session_works(&low, &low_mgr, &high, &high_mgr, label).await;
    }
    assert!(offer_starts_negotiation(&low, &low_mgr, &high, bundle, &connection_of(&high)).await, "the honest case");
}

/// A correctly signed bundle that uses its identity key as the signed prekey changes
/// nothing.
#[tokio::test]
async fn offer_with_the_identity_key_as_signed_prekey_changes_nothing() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let mut bundle = high_mgr.prekey_bundle().await;
    bundle.signed_prekey = bundle.identity_key.clone();
    let signature = ed25519_dalek::Signer::sign(high.ed25519_signing_key(), high.x25519_public().as_bytes());
    bundle.signed_prekey_sig = hex::encode(signature.to_bytes());
    let offer = serde_json::to_value(&bundle).unwrap();
    assert!(!offer_starts_negotiation(&low, &low_mgr, &high, offer, &connection_of(&high)).await);
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after the offer").await;
}

/// The same when only the top bit differs: X25519 ignores that bit, so these different
/// bytes are the identity key's own point.
#[tokio::test]
async fn offer_with_the_identity_key_point_in_other_bytes_changes_nothing() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let mut bundle = high_mgr.prekey_bundle().await;
    let mut point = *high.x25519_public().as_bytes();
    point[31] ^= 0x80;
    assert_ne!(point, *high.x25519_public().as_bytes());
    bundle.signed_prekey = hex::encode(point);
    let signature = ed25519_dalek::Signer::sign(high.ed25519_signing_key(), &point);
    bundle.signed_prekey_sig = hex::encode(signature.to_bytes());
    let offer = serde_json::to_value(&bundle).unwrap();
    assert!(!offer_starts_negotiation(&low, &low_mgr, &high, offer, &connection_of(&high)).await);
    assert_session_works(&low, &low_mgr, &high, &high_mgr, "after the offer").await;
}

/// An init whose identity key is not the connection's Hello key is refused before
/// anything changes: the session stays and no one-time pre-key is consumed.
#[tokio::test]
async fn init_with_an_identity_key_other_than_the_hello_key_changes_nothing() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let offer = high_mgr.prekey_bundle().await;
    let held = offer.one_time_prekey_id.unwrap();
    let pool = high_mgr.one_time_prekey_count().await;
    let other = Arc::new(NodeIdentity::generate().unwrap().1);
    let init = SessionManager::new(Arc::clone(&other))
        .initiate_session(high.node_id(), &offer)
        .await
        .unwrap();
    let init = serde_json::to_value(&init).unwrap();
    for (label, connection) in [("the sender's key", connection_of(&low)), ("no key", no_hello_connection())] {
        assert!(!init_accepted(&low, &high_mgr, init.clone(), &connection).await, "{label}");
        assert!(
            high_mgr.holds_one_time_prekey(held).await && high_mgr.one_time_prekey_count().await == pool,
            "{label}: no pre-key consumed"
        );
        assert_session_works(&low, &low_mgr, &high, &high_mgr, label).await;
    }
    assert!(init_accepted(&low, &high_mgr, init, &connection_of(&other)).await, "the same init from its own key");
}

/// Bundles and inits as nodes without these checks already send them pass, with and
/// without a one-time pre-key. The field list pins the shape on the wire.
#[tokio::test]
async fn honest_bundles_and_inits_pass_the_checks() {
    let (low, low_mgr, high, high_mgr) = established_pair().await;
    let bundle = serde_json::to_value(high_mgr.prekey_bundle().await).unwrap();
    let mut fields: Vec<&str> = bundle.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort();
    assert_eq!(fields, ["identity_key", "node_id", "one_time_prekey", "one_time_prekey_id", "signed_prekey", "signed_prekey_sig"]);
    let mut without_prekey = bundle.clone();
    without_prekey["one_time_prekey"] = serde_json::Value::Null;
    without_prekey["one_time_prekey_id"] = serde_json::Value::Null;
    assert!(offer_starts_negotiation(&low, &low_mgr, &high, without_prekey, &connection_of(&high)).await);
    assert!(offer_starts_negotiation(&low, &low_mgr, &high, bundle.clone(), &connection_of(&high)).await);

    let init = SessionManager::new(Arc::clone(&low))
        .initiate_session(high.node_id(), &serde_json::from_value(bundle).unwrap())
        .await
        .unwrap();
    assert!(init_accepted(&low, &high_mgr, serde_json::to_value(&init).unwrap(), &connection_of(&low)).await);
}

/// A responder restored from storage has new prekeys under new ids. An init built on
/// its earlier bundle names an id it does not hold, so it is refused and the restored
/// session stays. With ids restarting from the same point, it would have been accepted
/// on keys the initiator does not share.
#[tokio::test]
async fn restored_responder_refuses_an_init_from_an_older_boot() {
    use crate::flaky_session_store::FlakySessionStore;
    let (a, b) = (Arc::new(NodeIdentity::generate().unwrap().1), Arc::new(NodeIdentity::generate().unwrap().1));
    let (low, high) = if a.node_id().as_bytes() < b.node_id().as_bytes() { (a, b) } else { (b, a) };
    let store = Arc::new(FlakySessionStore::default());
    let low_mgr = SessionManager::new(Arc::clone(&low));
    let high_mgr = SessionManager::with_store(Arc::clone(&high), store.clone());
    let init = low_mgr.initiate_session(high.node_id(), &high_mgr.prekey_bundle().await).await.unwrap();
    high_mgr.accept_session(low.node_id(), &init).await.unwrap();
    let first = low_mgr.encrypt(high.node_id(), b"ratchet-init").await.unwrap();
    high_mgr.decrypt(low.node_id(), &first).await.unwrap();
    let older_boot = high_mgr.prekey_bundle().await;
    assert!(older_boot.one_time_prekey_id.is_some());

    let restored = SessionManager::with_store(Arc::clone(&high), store);
    assert_eq!(restored.restore_sessions().await, 1);
    let init = SessionManager::new(Arc::clone(&low)).initiate_session(high.node_id(), &older_boot).await.unwrap();
    assert!(!init_accepted(&low, &restored, serde_json::to_value(&init).unwrap(), &connection_of(&low)).await);
    assert_session_works(&low, &low_mgr, &high, &restored, "after the older init").await;
}


// Regression: the mint must use the same payable floor as quote and admission.
#[tokio::test]
async fn call_block_invoice_payable_floors_settle_and_pass_the_receiving_gate() {
    let mut invoices = ready_invoice_book().await;
    use konsensus_core::{gate::{GateConfig, PaymentGate}, payloads::call as calls,
        PaymentProof, Recipient, Signature, UkmEnvelopeBuilder};
    for (tariff, floor, payable) in [(23_000, 30_000, 30_000), (500, 0, 1_000)] {
        let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
        let (_, caller) = NodeIdentity::generate().unwrap();
        let peer = *caller.node_id();
        let sessions = session_with(&peer).await;
        let id = "0123456789abcdef0123456789abcdef";
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let live = calls::commit(calls::reserve(Some(calls::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap()),
            401, "answer", "hash", now).unwrap(), "answer", now).unwrap();
        storage.call_put(&peer, id, &live).await.unwrap();
        let wallet = konsensus_lightning::MockLightningProvider::new();
        let payer = konsensus_lightning::MockLightningProvider::new();
        let pricing = call_block_pricing(tariff);
        let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
        assert_eq!(prepare_call_block_invoice(&storage, &pricing, &sessions, &peer, &purpose, tariff, "raw", &wallet, floor, &mut invoices).await.unwrap_err(),
            konsensus_api::invoice_refusal::CALL_PRICE_CHANGED);
        assert!(wallet.list_payments(10).await.unwrap().is_empty());
        let invoice = prepare_call_block_invoice(&storage, &pricing, &sessions, &peer, &purpose, payable, "payable", &wallet, floor, &mut invoices).await.unwrap();
        assert_eq!(invoice.amount_msat, payable);
        let payment = payer.pay_invoice(&invoice.bolt11).await.unwrap();
        let hash = hex::decode(&payment.payment_hash).unwrap().try_into().unwrap();
        let preimage = hex::decode(payment.preimage.unwrap()).unwrap().try_into().unwrap();
        let mut envelope = UkmEnvelopeBuilder::new(404, peer, Recipient::Node(NodeId::from_bytes([7; 32])),
            vec![1], PaymentProof::new(hash, preimage, payable)).build();
        envelope.signature = Signature::from_ed25519(&caller.sign(&envelope.signable_bytes()));
        PaymentGate::with_config(GateConfig { min_admission_cost_msat: floor, ..Default::default() })
            .validate_paid_envelope(&envelope, &pricing, None, Some(&wallet), 0.5, None).await.unwrap();
        assert!(storage.has_call_block_invoice(&peer, id, 0, &hash).await.unwrap());
        assert_eq!(storage.call_get(&peer, id).await.unwrap(), Some(live));
        let plaintext = serde_json::json!({"call_id": id, "seq": 0}).to_string();
        konsensus_api::calls::prepare_incoming_block(&storage, &peer, Some(&plaintext), &hash)
            .await.unwrap().commit(&konsensus_core::MessageId::from_bytes([1; 32])).await.unwrap();
        assert!(konsensus_api::calls::call_media_admitted(&storage, &peer, id, now + 1).await);
    }
}

#[tokio::test]
async fn call_block_invoice_admission_does_not_discount_the_minute_tariff() {
    use konsensus_core::{gate::{GateRejection, PaymentGate}, PaymentProof, Recipient, Signature, UkmEnvelopeBuilder};
    let (_, sender) = NodeIdentity::generate().unwrap();
    let preimage = [42; 32];
    let mut envelope = UkmEnvelopeBuilder::new(404, *sender.node_id(), Recipient::Node(NodeId::from_bytes([7; 32])),
        vec![1], PaymentProof::new(sha2::Sha256::digest(preimage).into(), preimage, 11_500)).build();
    envelope.signature = Signature::from_ed25519(&sender.sign(&envelope.signable_bytes()));
    assert!(matches!(PaymentGate::new().validate_paid_envelope(&envelope, &call_block_pricing(23_000),
        None, None, 0.5, None).await,
        Err(GateRejection::InsufficientPayment { required_msat: 23_000, paid_msat: 11_500 })));
}

/// T2: admission is ready only on a recent tip. Through the node's tip bound
/// (mainnet: three hours), a source four hours behind refuses the stranger
/// with a fixed not-ready code before any invoice; a recent one quotes.
#[tokio::test]
async fn admission_needs_a_recent_chain_tip() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = konsensus_lightning::shared_mock::SharedMockProvider::new(
        &dir.path().join("wallet.sqlite"),
        "recipient",
        0,
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Mock headers are ten minutes apart from the genesis time, so this
    // height's block is under ten minutes old, and 24 blocks less is four hours.
    let recent = (now - 1_231_006_505) / 600;
    let bounded = |height| {
        konsensus_chain::FreshTip::wrap(
            Arc::new(konsensus_chain::MockChainProvider::with_config(
                konsensus_chain::MockChainConfig {
                    initial_height: height,
                    ..Default::default()
                },
            )),
            Some("bitcoin"),
        )
    };
    let quote = |chain: Arc<dyn ChainProvider>, request: &'static str| {
        let wallet = &wallet;
        async move {
            prepare_admission_invoice(
                admission_pricing().as_ref(),
                &ReadinessHeightCache::new(chain),
                wallet,
                request,
                now + u64::from(konsensus_core::admission_quote::FIRST_CONTACT_QUOTE_VALIDITY_SECS),
                0,
            )
            .await
        }
    };
    assert_eq!(
        quote(bounded(recent - 24), "stale").await.unwrap_err(),
        "konsensus:not_ready:chain_unavailable"
    );
    let (invoice, amount, _) = quote(bounded(recent), "recent").await.unwrap();
    assert!(amount > 0 && !invoice.bolt11.is_empty());
    assert!(wallet.list_payments(10).await.unwrap().is_empty());
}

/// A source whose best block is `age` seconds old when it is read.
struct AgingTip {
    age: u64,
    header_reads: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl ChainProvider for AgingTip {
    fn trust_level(&self) -> konsensus_core::traits::chain::TrustLevel {
        konsensus_core::traits::chain::TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, konsensus_core::traits::chain::ChainError> {
        Ok(900_000)
    }
    async fn get_block_header(
        &self,
        height: u64,
    ) -> Result<konsensus_core::traits::chain::BlockHeader, konsensus_core::traits::chain::ChainError>
    {
        self.header_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Ok(konsensus_core::traits::chain::BlockHeader {
            height,
            hash: "22".repeat(32),
            timestamp: now - self.age,
            bits: 0x1703_2e3b,
        })
    }
    async fn estimate_fee(
        &self,
        target_blocks: u32,
    ) -> Result<konsensus_core::traits::chain::FeeEstimate, konsensus_core::traits::chain::ChainError>
    {
        Ok(konsensus_core::traits::chain::FeeEstimate { target_blocks, sat_per_vbyte: 1.0 })
    }
    async fn is_tx_confirmed(
        &self,
        _: &str,
        _: u32,
    ) -> Result<bool, konsensus_core::traits::chain::ChainError> {
        Ok(true)
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// T2: admission keeps a tip height for up to a minute, but never past the
/// tip's age bound: a height read just inside the bound is refused once the
/// bound has passed, without waiting for the minute, and the next request
/// reads the source again.
#[tokio::test]
async fn admission_height_is_not_reused_past_the_tip_bound() {
    use std::sync::atomic::Ordering;
    let source = Arc::new(AgingTip { age: 2, header_reads: Default::default() });
    let chain: Arc<dyn ChainProvider> = Arc::new(konsensus_chain::FreshTip::new(
        source.clone(),
        Some(std::time::Duration::from_secs(4)),
    ));
    let cache = ReadinessHeightCache::new(chain);
    assert_eq!(cache.get().await.unwrap().0, 900_000);
    assert_eq!(cache.get().await.unwrap().0, 900_000, "reused inside the bound");
    assert_eq!(source.header_reads.load(Ordering::SeqCst), 1);
    tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
    // The same block is now 5 s old: refused, though the minute has not passed.
    assert_eq!(cache.get().await.unwrap_err(), "konsensus:not_ready:chain_unavailable");
    assert_eq!(source.header_reads.load(Ordering::SeqCst), 1, "judged the kept block");
    // The next request asks the source; its current block is recent again.
    assert_eq!(cache.get().await.unwrap().0, 900_000);
    assert_eq!(source.header_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn recovery_handover_refuses_block_invoice_until_ack() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let ours = SessionManager::new(identity);
    let theirs = SessionManager::new(Arc::new(NodeIdentity::generate().unwrap().1));
    let peer = NodeId::from_bytes([7; 32]);
    let init = ours.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
    theirs.accept_session(&NodeId::from_bytes([8; 32]), &init).await.unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let ringing = calls::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap();
    let live = calls::commit(calls::reserve(Some(ringing), 401, "answer", "hash", now).unwrap(), "answer", now).unwrap();
    storage.call_put(&peer, id, &live).await.unwrap();
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let mut invoices = ready_invoice_book().await;
    let purpose = format!("{}{id}:0", calls::CALL_BLOCK_INVOICE_PREFIX);
    for _ in 0..2 {
        assert!(prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &ours, &peer, &purpose, 23_000, "handover", &wallet, 0, &mut invoices).await.is_err());
        assert!(wallet.list_payments(10).await.unwrap().is_empty());
    }
    assert!(ours.confirm_session(&peer).await);
    assert!(prepare_call_block_invoice(&storage, &call_block_pricing(23_000), &ours, &peer, &purpose, 23_000, "ready", &wallet, 0, &mut invoices).await.is_ok());
}

#[tokio::test]
async fn recovery_handover_refuses_chat_invoices_before_wallet() {
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let ours = SessionManager::new(identity);
    let theirs = SessionManager::new(Arc::new(NodeIdentity::generate().unwrap().1));
    let peer = test_peer_id();
    let wallet: Arc<dyn LightningProvider> = Arc::new(konsensus_lightning::MockLightningProvider::new());
    let transport = make_gossip_test_transport();
    let mut invoices = ready_invoice_book().await;
    for stage in ["missing", "ack-lost", "confirmed"] {
        if stage == "ack-lost" {
            ours.initiate_session(&peer, &theirs.prekey_bundle().await).await.unwrap();
        }
        if stage == "confirmed" { assert!(ours.confirm_session(&peer).await); }
        handle_invoice_requested(&peer, stage, 1000, "konsensus message", &admission_pricing(),
            &ConfiguredPriceCeilingCache::new(), &wallet, &transport, "127.0.0.1".parse().unwrap(),
            &mut crate::invoice_refusals::RefusalLimits::default(), 0, &mut invoices, &ours, &NodeIdentity::generate().unwrap().1).await;
        let count = wallet.list_payments(10).await.unwrap().len();
        assert_eq!(count, usize::from(stage == "confirmed"), "{stage}");
    }
    ours.mark_needs_renegotiation(&peer).await;
    handle_invoice_requested(&peer, "renegotiating", 1000, "konsensus message", &admission_pricing(),
        &ConfiguredPriceCeilingCache::new(), &wallet, &transport, "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(), 0, &mut invoices, &ours, &NodeIdentity::generate().unwrap().1).await;
    assert_eq!(wallet.list_payments(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn recovery_handover_rechecks_block_session_after_wallet_await() {
    let due = DueCallBlock::open().await;
    let sessions = Arc::new(due.sessions);
    let mut wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    wallet.remove_session = Some((sessions.clone(), due.peer));
    let result = prepare_call_block_invoice(&due.storage, &call_block_pricing(23_000), &sessions, &due.peer, &due.purpose, 23_000, "session-changed", &wallet, 0, &mut ready_invoice_book().await).await;
    assert!(result.is_err(), "a session change withholds the invoice");
    assert_eq!(wallet.creates(), 1);
    assert_eq!(due.storage.call_block_invoice_count(&due.peer, &due.call_id, 0).await.unwrap(), 0);
}

#[tokio::test]
async fn recovery_handover_rechecks_chat_session_after_wallet_await() {
    let source_identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let target_identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let peer = *source_identity.node_id();
    let target_id = *target_identity.node_id();
    let sessions = Arc::new(session_with(&peer).await);
    let make = |identity: Arc<NodeIdentity>, other| Arc::new(NoiseTransport::new(identity, konsensus_message::TransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(), whitelist: vec![other], ..Default::default()
    }));
    let source = make(source_identity, target_id);
    let target = make(target_identity, peer);
    target.start_listener().await.unwrap();
    source.connect(&target_id, &target.listen_addr().unwrap().to_string()).await.unwrap();
    let mut wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    wallet.remove_session = Some((sessions.clone(), peer));
    let wallet: Arc<dyn LightningProvider> = Arc::new(wallet);
    handle_invoice_requested(&peer, "session-changed", 1000, "konsensus message", &admission_pricing(),
        &ConfiguredPriceCeilingCache::new(), &wallet, &target, "127.0.0.1".parse().unwrap(),
        &mut crate::invoice_refusals::RefusalLimits::default(), 0, &mut ready_invoice_book().await, &sessions, &NodeIdentity::generate().unwrap().1).await;
    let event = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = source.recv_control().await.unwrap();
            if matches!(event, ControlEvent::InvoiceErrorReceived { .. } | ControlEvent::InvoiceResponseReceived { .. }) { break event; }
        }
    }).await.unwrap();
    assert!(matches!(&event, ControlEvent::InvoiceErrorReceived { reason, .. } if reason == konsensus_api::invoice_refusal::SESSION_HANDOVER), "{event:?}");
    source.shutdown();
    target.shutdown();
}


async fn legacy_unreadable_recovery_fixture(
    db: konsensus_storage::SqliteStorage,
    encrypted: bool,
) -> (Arc<dyn Storage>, sqlx::SqlitePool, konsensus_core::UkmEnvelope, String) {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    let pool = db.pool().clone();
    let storage: Arc<dyn Storage> = if encrypted {
        Arc::new(konsensus_storage::EncryptedStorage::new(db, &[7; 32]))
    } else { Arc::new(db) };
    let env = UkmEnvelopeBuilder::new(0, make_peer_id(91), Recipient::Node(make_peer_id(92)),
        b"original paid ciphertext".to_vec(),
        PaymentProof::new(sha2::Sha256::digest([8u8; 32]).into(), [8; 32], 1000)).build();
    let id = uuid::Uuid::new_v4().to_string();
    let mut op = konsensus_storage::OutboxOperation::prepared(id.clone(), make_peer_id(92).to_hex(), 0, "request".into());
    op.state = "paid".into();
    op.message_id = Some(env.id.to_hex());
    op.payment_hash = Some(hex::encode(env.payment_proof.payment_hash));
    op.settled_msat = 1000;
    op.accounting_pending = false;
    assert!(storage.insert_outbox_operation(&op).await.unwrap());
    assert!(storage.commit_outbox_envelope(&op, &env).await.unwrap());
    storage.mark_pending_sent(&env.id, &make_peer_id(92)).await.unwrap();
    (storage, pool, env, id)
}

async fn legacy_unreadable_recovery_redispatch(store: &dyn Storage, pool: &sqlx::SqlitePool, env: &konsensus_core::UkmEnvelope) {
    // Advance the existing retry, without sleeping or making another payment.
    sqlx::query("UPDATE pending_deliveries SET retry_after_ms = 0 WHERE message_id = ?")
        .bind(env.id.to_hex()).execute(pool).await.unwrap();
    store.mark_pending_sent(&env.id, &make_peer_id(92)).await.unwrap();
}

#[tokio::test]
async fn legacy_unreadable_paid_rejections_never_terminalize_or_become_compatibility_acks() {
    for encrypted in [false, true] {
        let (storage, pool, env, operation) = legacy_unreadable_recovery_fixture(
            konsensus_storage::SqliteStorage::in_memory().await.unwrap(), encrypted).await;
        let own = env.sender;
        let peer = make_peer_id(92);
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, mut updates) = broadcast::channel(16);
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let mut budget = DeliveryConfirmationBudget::default();
        let initial = "undecryptable: recipient could not read this paid envelope";
        assert!(!handle_delivery_confirmation(&peer, &env.id, Some(initial), false, &own,
            &storage, &timestamps, &routing, &ws, &audit, &mut budget, None).await);
        assert_eq!(updates.try_recv().unwrap().status, "rejected");
        let hash_replay = format!("payment proof already used: {}", hex::encode(env.payment_proof.payment_hash));
        for reason in ["storage error", "message withdrawn", "call signal withdrawn", hash_replay.as_str(),
            "replay detected: nonce already used", "session_handover: retry with new ciphertext", "invalid signature: refused"] {
            legacy_unreadable_recovery_redispatch(storage.as_ref(), &pool, &env).await;
            let recover = handle_delivery_confirmation(&peer, &env.id, Some(reason), false, &own,
                &storage, &timestamps, &routing, &ws, &audit, &mut budget, None).await;
            assert!(!recover, "legacy provenance never grants modern session repair: {reason}");
            let update = updates.try_recv().unwrap();
            assert_eq!(update.status, "rejected", "{reason}");
            let reported = update.reason.as_deref().unwrap();
            assert!(reported.starts_with("undecryptable:"), "provenance lost: {reported}");
            assert!(reported.contains(reason), "latest recipient reason remains visible: {reported}");
            let op = storage.get_outbox_operation(&operation).await.unwrap().unwrap();
            assert_eq!(op.state, "rejected_retryable", "{reason}");
            assert_eq!(op.settled_msat, 1000);
            assert_eq!(op.payment_hash, Some(hex::encode(env.payment_proof.payment_hash)));
            assert_eq!(op.message_id, Some(env.id.to_hex()));
            assert_eq!(storage.count_pending_deliveries().await.unwrap(), 1);
            assert_eq!(storage.get_message(&env.id).await.unwrap().unwrap().ciphertext, env.ciphertext);
            assert!(storage.pending_was_undecryptable(&env.id, &peer, &own).await.unwrap());
            assert!(!storage.pending_was_undecryptable(&env.id, &make_peer_id(93), &own).await.unwrap());
            assert!(!storage.pending_was_undecryptable(&env.id, &peer, &make_peer_id(93)).await.unwrap());
            assert!(!storage.session_repair_pending(&own, &peer).await.unwrap());
        }
        // Genuine acknowledgement is stronger evidence than any earlier reject.
        legacy_unreadable_recovery_redispatch(storage.as_ref(), &pool, &env).await;
        assert!(!handle_delivery_confirmation(&peer, &env.id, None, false, &own,
            &storage, &timestamps, &routing, &ws, &audit, &mut budget, None).await);
        assert_eq!(updates.try_recv().unwrap().status, "delivered");
        assert_eq!(storage.get_outbox_operation(&operation).await.unwrap().unwrap().state, "acked");
        assert_eq!(storage.count_pending_deliveries().await.unwrap(), 0);
    }
}

#[tokio::test]
async fn legacy_unreadable_lookup_does_not_change_an_ordinary_terminal_withdrawal() {
    for encrypted in [false, true] {
        let (storage, _, env, operation) = legacy_unreadable_recovery_fixture(
            konsensus_storage::SqliteStorage::in_memory().await.unwrap(), encrypted).await;
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, mut updates) = broadcast::channel(8);
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        assert!(!handle_delivery_confirmation(&make_peer_id(92), &env.id, Some("message withdrawn"), false, &env.sender,
            &storage, &timestamps, &routing, &ws, &audit, &mut DeliveryConfirmationBudget::default(), None).await);
        assert_eq!(updates.try_recv().unwrap().status, "failed_paid");
        assert_eq!(storage.get_outbox_operation(&operation).await.unwrap().unwrap().state, "failed_paid");
        assert!(!storage.pending_was_undecryptable(&env.id, &make_peer_id(92), &env.sender).await.unwrap());
    }
}

#[tokio::test]
async fn legacy_unreadable_lookup_failure_retains_paid_state_and_withholds_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outbox.sqlite");
    let (storage, pool, env, operation) = legacy_unreadable_recovery_fixture(
        konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap(), false).await;
    let routing = konsensus_routing::RoutingTable::new(Default::default());
    let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
    let (ws, mut updates) = broadcast::channel(8);
    let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
    let mut budget = DeliveryConfirmationBudget::default();
    let initial = "undecryptable: recipient could not read this paid envelope";
    handle_delivery_confirmation(&make_peer_id(92), &env.id, Some(initial), false, &env.sender,
        &storage, &timestamps, &routing, &ws, &audit, &mut budget, None).await;
    assert_eq!(updates.try_recv().unwrap().status, "rejected");
    pool.close().await;
    assert!(!handle_delivery_confirmation(&make_peer_id(92), &env.id, Some("message withdrawn"), false, &env.sender,
        &storage, &timestamps, &routing, &ws, &audit, &mut budget, None).await);
    assert!(updates.try_recv().is_err(), "no false delivery or terminal update on lookup failure");
    let reopened = konsensus_storage::SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let op = reopened.get_outbox_operation(&operation).await.unwrap().unwrap();
    assert_eq!(op.state, "rejected_retryable");
    assert_eq!(op.settled_msat, 1000);
    assert_eq!(op.last_error.as_deref(), Some(initial));
    assert_eq!(reopened.count_pending_deliveries().await.unwrap(), 1);
}

#[test]
fn not_reachable_invite_is_a_terminal_paid_rejection() {
    // A refused device wait is final: resending the paid invite only repeats it.
    assert!(terminal_paid_rejection(konsensus_api::calls::devices::NOT_REACHABLE));
    assert!(terminal_paid_rejection("call_block_overpayment"));
    assert!(!terminal_paid_rejection("storage error"));
}

#[tokio::test]
async fn a_rejected_key_replaces_a_verified_binding_and_never_leaves_it_absent() {
    // First contact with a bad binding: recorded as unpayable (fail closed).
    let (identity, peer_id) = signing_peer();
    let pubkeys = empty_peer_ln_keys();
    let mut bad = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    bad[0] ^= 0x01;
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &bad, "", &pubkeys, &Default::default()).await;
    assert_eq!(pubkeys.lock().await.get(&peer_id), Some(&PeerLightningKey::Unsigned));
    // A valid binding afterwards is accepted and verified.
    let good = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    let verified = handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &good, "", &pubkeys, &Default::default()).await;
    assert!(verified.is_some());
    assert!(matches!(pubkeys.lock().await.get(&peer_id), Some(PeerLightningKey::Verified(_))));
    // A later bad binding replaces the verified key with an unpayable entry.
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &bad, "", &pubkeys, &Default::default()).await;
    assert_eq!(pubkeys.lock().await.get(&peer_id), Some(&PeerLightningKey::Unsigned));
    // So does a malformed key after a fresh verified binding.
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &good, "", &pubkeys, &Default::default()).await;
    assert!(matches!(pubkeys.lock().await.get(&peer_id), Some(PeerLightningKey::Verified(_))));
    handle_lightning_info_received(&peer_id, "02abcdef", &good, "", &pubkeys, &Default::default()).await;
    assert_eq!(pubkeys.lock().await.get(&peer_id), Some(&PeerLightningKey::Unsigned));
}

#[tokio::test]
async fn a_peer_announcing_its_own_malformed_key_unsigned_is_no_longer_paid_at_its_verified_key() {
    // The sending side: a backend key the node cannot vouch for goes out unsigned.
    let (identity, peer_id) = signing_peer();
    let malformed = "02abcdef";
    let sig = sign_lightning_info(&identity, malformed);
    assert!(sig.is_empty(), "a key that cannot be bound is advertised without a signature");

    // The receiving side held a verified key for this peer.
    let pubkeys = empty_peer_ln_keys();
    let good = lightning_binding::sign(&identity, &valid_ln_pubkey()).unwrap();
    handle_lightning_info_received(&peer_id, &valid_ln_pubkey(), &good, "", &pubkeys, &Default::default()).await;
    assert_eq!(
        pubkeys.lock().await.get(&peer_id),
        Some(&PeerLightningKey::Verified(valid_ln_pubkey()))
    );

    // The unsigned announcement of the malformed key ends payment at the old key.
    assert!(handle_lightning_info_received(&peer_id, malformed, &sig, "", &pubkeys, &Default::default()).await.is_none());
    assert_eq!(pubkeys.lock().await.get(&peer_id), Some(&PeerLightningKey::Unsigned));
}

#[tokio::test]
async fn pending_media_invoice_refuses_stopped_media_until_replacement() {
    use konsensus_core::payloads::call as rules;
    use konsensus_api::calls::{publish_media_attachment, stop_media_attachment, MediaDetach};
    let storage: Arc<dyn konsensus_storage::Storage> = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let paid = rules::CallEntry {
        side: rules::Side::Callee, phase: rules::Phase::Live, deadline_ms: now + 30_000,
        pending: None, paid_until_ms: Some(now + 20_000), next_block_seq: 1,
        end_reason: None, unpaid_notice_used: false, free_reply_receipts: Vec::new(),
    };
    rules::validate_block_invoice(&paid, 1, now).unwrap();
    storage.call_put(&peer, id, &paid).await.unwrap();
    let generation = publish_media_attachment(&storage, &peer, id).await.unwrap();
    let wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    let sessions = session_with(&peer).await;
    let purpose = format!("{}{id}:1", rules::CALL_BLOCK_INVOICE_PREFIX);
    let mut invoices = ready_invoice_book().await;
    prepare_call_block_invoice(storage.as_ref(), &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "active", &wallet, 0, &mut invoices).await.unwrap();
    assert_eq!(wallet.creates.load(Ordering::SeqCst), 1);
    let stopped = MediaDetach {
        generation: Arc::new(tokio::sync::Mutex::new(generation)), expected_generation: generation,
        only_unpaid: true, may_hangup_live: false,
    };
    stop_media_attachment(storage.as_ref(), &peer, id, &stopped);
    let refused = prepare_call_block_invoice(storage.as_ref(), &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "stopped", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert_eq!(wallet.creates.load(Ordering::SeqCst), 1, "no payable invoice for an attachment known to have stopped");
    assert_eq!(storage.call_get(&peer, id).await.unwrap().unwrap(), paid);
    publish_media_attachment(&storage, &peer, id).await.unwrap();
    prepare_call_block_invoice(storage.as_ref(), &call_block_pricing(23_000), &sessions, &peer, &purpose, 23_000, "replacement", &wallet, 0, &mut invoices).await.unwrap();
    assert_eq!(wallet.creates.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pending_media_invoice_serializes_lifecycle_and_head_reads() {
    use konsensus_core::payloads::call as rules;
    use konsensus_api::calls::{self as api_calls, MediaDetach};
    let storage: Arc<dyn konsensus_storage::Storage> = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let paid = rules::CallEntry {
        side: rules::Side::Callee, phase: rules::Phase::Live, deadline_ms: now + 30_000,
        pending: None, paid_until_ms: Some(now + 20_000), next_block_seq: 1,
        end_reason: None, unpaid_notice_used: false, free_reply_receipts: Vec::new(),
    };
    rules::validate_block_invoice(&paid, 1, now).unwrap();
    storage.call_put(&peer, id, &paid).await.unwrap();
    let generation = api_calls::publish_media_attachment(&storage, &peer, id).await.unwrap();
    let wallet = CallBlockWallet::new(CALL_WALLET_ISSUE);
    let sessions = session_with(&peer).await;
    let purpose = format!("{}{id}:1", rules::CALL_BLOCK_INVOICE_PREFIX);
    let mut invoices = ready_invoice_book().await;
    let body = format!(r#"{{"call_id":"{id}","seq":1}}"#);
    let transition = api_calls::prepare_incoming_block(storage.as_ref(), &peer, Some(&body), &[15;32]).await.unwrap();
    let pricing = call_block_pricing(23_000);
    let mut quote = Box::pin(prepare_call_block_invoice(storage.as_ref(), &pricing, &sessions, &peer, &purpose, 23_000, "during-transition", &wallet, 0, &mut invoices));
    let early = tokio::time::timeout(Duration::from_millis(50), &mut quote).await;
    let blocked = early.is_err();
    let stopped = MediaDetach {
        generation: Arc::new(tokio::sync::Mutex::new(generation)), expected_generation: generation,
        only_unpaid: false, may_hangup_live: true,
    };
    api_calls::stop_media_attachment(storage.as_ref(), &peer, id, &stopped);
    let ended = rules::CallEntry { phase: rules::Phase::Ended, end_reason: Some(rules::HangupReason::Hangup), ..paid };
    storage.call_put(&peer, id, &ended).await.unwrap();
    let intent = konsensus_storage::call_media::PendingMediaDetach {
        peer, call_id: id.into(), generation, only_unpaid: false, may_hangup_live: true, has_stop_policy: true,
    };
    storage.call_media_record_detach(&intent, false).await.unwrap();
    storage.call_media_record_detach(&intent, true).await.unwrap();
    drop(transition);
    let result = match early {
        Ok(result) => result,
        Err(_) => tokio::time::timeout(Duration::from_secs(2), quote).await.unwrap(),
    };
    assert!(blocked, "invoice validation must wait for the lifecycle transition's call lock");
    assert_eq!(result.unwrap_err(), konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE);
    assert_eq!(wallet.creates.load(Ordering::SeqCst), 0);
}

fn hangup_pricing(amount_msat: u64) -> konsensus_pricing::StaticPricingEngine {
    konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        realtime_signal_msat: amount_msat,
        ..Default::default()
    })
}

/// A live call on this (callee) node from `peer`.
async fn live_callee_call(storage: &konsensus_storage::SqliteStorage, peer: &NodeId, id: &str) -> konsensus_core::payloads::call::CallEntry {
    use konsensus_core::payloads::call as calls;
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let ringing = calls::receive(None, 400, None, now - 1_000).unwrap().device_fetched(now - 1_000).unwrap();
    let pending = calls::reserve(Some(ringing), 401, "answer", "hash", now - 1_000).unwrap();
    let live = calls::CallEntry { deadline_ms: now + 60_000, ..calls::commit(pending, "answer", now - 1_000).unwrap() };
    storage.call_put(peer, id, &live).await.unwrap();
    live
}

#[tokio::test]
async fn call_hangup_invoice_is_issued_and_bound_only_for_a_live_call() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    let live = live_callee_call(&storage, &peer, id).await;
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let sessions = session_with(&peer).await;
    let mut invoices = ready_invoice_book().await;
    let purpose = calls::hangup_invoice_purpose(id, calls::Side::Caller);

    let issued = prepare_call_hangup_invoice(&storage, &hangup_pricing(3_000), &sessions, &peer, &purpose, 3_000, "hangup", &wallet, 0, &mut invoices)
        .await.unwrap();
    assert_eq!(issued.amount_msat, 3_000);
    assert_eq!(issued.expiry_secs, calls::CALL_BLOCK_INVOICE_EXPIRY_SECS);
    let hash: [u8; 32] = hex::decode(&issued.payment_hash).unwrap().try_into().unwrap();
    assert!(storage.has_call_block_invoice(&peer, id, calls::HANGUP_INVOICE_SEQ, &hash).await.unwrap());
    // A hangup binding never names a block.
    assert!(!storage.has_call_block_invoice(&peer, id, 0, &hash).await.unwrap());

    // The call ended here (media detach): nothing is issued, so nothing is paid.
    let created = wallet.list_payments(100).await.unwrap().len();
    storage.call_put(&peer, id, &calls::CallEntry { phase: calls::Phase::Ended, end_reason: Some(calls::HangupReason::Hangup),
        deadline_ms: live.deadline_ms + calls::TOMBSTONE_MS, ..live.clone() }).await.unwrap();
    let refused = prepare_call_hangup_invoice(&storage, &hangup_pricing(3_000), &sessions, &peer, &purpose, 3_000, "ended", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_HANGUP_ENDED);
    assert_eq!(wallet.list_payments(100).await.unwrap().len(), created, "no invoice was created");

    // So is a call this pair never had, a hangup naming our own side, or a malformed purpose.
    storage.call_put(&peer, id, &live).await.unwrap();
    let other = calls::hangup_invoice_purpose("fedcba9876543210fedcba9876543210", calls::Side::Caller);
    let refused = prepare_call_hangup_invoice(&storage, &hangup_pricing(3_000), &sessions, &peer, &other, 3_000, "other", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_HANGUP_ENDED);
    let own_side = calls::hangup_invoice_purpose(id, calls::Side::Callee);
    let refused = prepare_call_hangup_invoice(&storage, &hangup_pricing(3_000), &sessions, &peer, &own_side, 3_000, "side", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::CALL_HANGUP_ENDED);
    let refused = prepare_call_hangup_invoice(&storage, &hangup_pricing(3_000), &sessions, &peer, "konsensus:call_hangup:nope", 3_000, "bad", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE);
    assert_eq!(wallet.list_payments(100).await.unwrap().len(), created);
}

#[tokio::test]
async fn call_hangup_invoice_keeps_the_hangup_price_bounds_and_needs_a_session() {
    use konsensus_core::payloads::call as calls;
    let storage = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
    let peer = test_peer_id();
    let id = "0123456789abcdef0123456789abcdef";
    live_callee_call(&storage, &peer, id).await;
    let wallet = konsensus_lightning::MockLightningProvider::new();
    let sessions = session_with(&peer).await;
    let mut invoices = ready_invoice_book().await;
    let purpose = calls::hangup_invoice_purpose(id, calls::Side::Caller);
    let pricing = hangup_pricing(3_000);

    // Above or below this node's hangup price, at zero, or below the admission floor: refused.
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 3_001, "high", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::PRICE_CHANGED);
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 2_999, "low", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::PRICE_CHANGED);
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 0, "zero", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::BELOW_ADMISSION_FLOOR);
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 2_000, "floor", &wallet, 2_500, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::BELOW_ADMISSION_FLOOR);
    assert!(wallet.list_payments(10).await.unwrap().is_empty());

    // Without a readable session the hangup could not be read: refused, retryable.
    assert!(sessions.remove_session(&peer).await);
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 3_000, "session", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::SESSION_HANDOVER);
    assert!(wallet.list_payments(10).await.unwrap().is_empty());

    // The binding cap bounds repeats for one call.
    let sessions = session_with(&peer).await;
    for n in 0..calls::MAX_CALL_BLOCK_INVOICES {
        storage.record_call_block_invoice(&peer, id, calls::HANGUP_INVOICE_SEQ, &[n as u8; 32], u64::MAX / 2).await.unwrap();
    }
    let refused = prepare_call_hangup_invoice(&storage, &pricing, &sessions, &peer, &purpose, 3_000, "cap", &wallet, 0, &mut invoices).await;
    assert_eq!(refused.unwrap_err(), konsensus_api::invoice_refusal::INVOICE_LIMITED);
    assert!(wallet.list_payments(10).await.unwrap().is_empty());
    // The cap holds at the binding itself, not only at the early count: a
    // request that passed the count before the slot filled cannot bind a
    // further invoice, so it is never returned to the peer.
    assert!(storage.record_call_block_invoice(&peer, id, calls::HANGUP_INVOICE_SEQ, &[0xee; 32], u64::MAX / 2).await.is_err());
    assert_eq!(
        storage.call_block_invoice_count(&peer, id, calls::HANGUP_INVOICE_SEQ).await.unwrap(),
        calls::MAX_CALL_BLOCK_INVOICES,
    );
}

#[tokio::test]
async fn contact_hops_require_the_lightning_keys_proof_and_clear_on_key_change() {
    use konsensus_core::traits::lightning::{Invoice, PaymentDetails, RouteHop};
    #[derive(Default)]
    struct Hops(std::sync::Mutex<std::collections::HashMap<NodeId, Vec<RouteHop>>>);
    #[async_trait::async_trait]
    impl LightningProvider for Hops {
        async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
            unreachable!()
        }
        async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            unreachable!()
        }
        async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
            unreachable!()
        }
        async fn get_balance_msat(&self) -> Result<u64, LightningError> {
            Ok(0)
        }
        async fn is_available(&self) -> bool {
            true
        }
        async fn learn_contact_route_hops(
            &self,
            peer: &NodeId,
            proven: Option<&str>,
            hops: &[RouteHop],
        ) {
            let mut store = self.0.lock().unwrap();
            if proven.is_some() && !hops.is_empty() {
                store.insert(*peer, hops.to_vec());
            } else {
                store.remove(peer);
            }
        }
    }
    let owner = NodeIdentity::generate().unwrap().1;
    let x = NodeIdentity::generate().unwrap().1;
    let other = NodeIdentity::generate().unwrap().1;
    let (sk, key) = proving_ln_key(41);
    let (wrong_sk, _) = proving_ln_key(42);
    let owner_proof = key_proof::sign(&sk, owner.node_id(), &key).unwrap();
    let (keys, proofs) = (empty_peer_ln_keys(), PeerLnProofs::default());
    let store = Arc::new(Hops::default());
    let lightning: Arc<dyn LightningProvider> = store.clone();
    let hops = vec![RouteHop {
        src: proving_ln_key(43).1,
        scid: 42,
        fee_base_msat: 0,
        fee_ppm: 0,
        cltv_expiry_delta: 72,
        htlc_minimum_msat: None,
        htlc_maximum_msat: None,
    }];
    let sig = lightning_binding::sign(&owner, &key).unwrap();
    handle_lightning_info_received(owner.node_id(), &key, &sig, &owner_proof, &keys, &proofs).await;
    learn_contact_route_hops(owner.node_id(), &hops, &keys, &proofs, &lightning).await;
    assert_eq!(store.0.lock().unwrap().get(owner.node_id()), Some(&hops));
    // X signs the victim's key with X's identity: this is a binding, never proof.
    let sig = lightning_binding::sign(&x, &key).unwrap();
    for proof in [
        String::new(),
        owner_proof.clone(),
        key_proof::sign(&wrong_sk, x.node_id(), &key).unwrap(),
        key_proof::sign(&sk, other.node_id(), &key).unwrap(),
    ] {
        handle_lightning_info_received(x.node_id(), &key, &sig, &proof, &keys, &proofs).await;
        learn_contact_route_hops(x.node_id(), &hops, &keys, &proofs, &lightning).await;
        assert_eq!(store.0.lock().unwrap().len(), 1);
        assert_eq!(store.0.lock().unwrap().get(owner.node_id()), Some(&hops));
    }
    for _ in 0..50 {
        learn_contact_route_hops(x.node_id(), &[], &keys, &proofs, &lightning).await;
        assert_eq!(store.0.lock().unwrap().len(), 1);
    }
    // The proven owner withdraws its list; X still cannot add one for the key.
    learn_contact_route_hops(owner.node_id(), &[], &keys, &proofs, &lightning).await;
    learn_contact_route_hops(x.node_id(), &hops, &keys, &proofs, &lightning).await;
    assert!(store.0.lock().unwrap().is_empty());
    learn_contact_route_hops(owner.node_id(), &hops, &keys, &proofs, &lightning).await;
    // The same key again without a proof (one failed signature on the owner's
    // side) keeps the proof, but that frame's hops withdraw and never add.
    let sig = lightning_binding::sign(&owner, &key).unwrap();
    let verified = handle_lightning_info_received(owner.node_id(), &key, &sig, "", &keys, &proofs).await;
    learn_announced_route_hops(owner.node_id(), verified.as_deref(), "", &hops, &keys, &proofs, &lightning).await;
    assert!(store.0.lock().unwrap().is_empty(), "an unproven frame's hops withdraw");
    assert_eq!(proofs.lock().await.get(owner.node_id()), Some(&key), "same key: proof kept");
    // The next proven frame shares again.
    let verified = handle_lightning_info_received(owner.node_id(), &key, &sig, &owner_proof, &keys, &proofs).await;
    learn_announced_route_hops(owner.node_id(), verified.as_deref(), &owner_proof, &hops, &keys, &proofs, &lightning).await;
    assert_eq!(store.0.lock().unwrap().get(owner.node_id()), Some(&hops), "proven frame adds hops");
    // A rotated key without its proof is unproven: old and new hops are cleared.
    learn_contact_route_hops(owner.node_id(), &hops, &keys, &proofs, &lightning).await;
    let (_, rotated) = proving_ln_key(44);
    let sig = lightning_binding::sign(&owner, &rotated).unwrap();
    handle_lightning_info_received(owner.node_id(), &rotated, &sig, "", &keys, &proofs).await;
    learn_contact_route_hops(owner.node_id(), &hops, &keys, &proofs, &lightning).await;
    assert!(
        store.0.lock().unwrap().is_empty(),
        "a key change without its proof withdraws old hops"
    );
}

/// An unpaid send refused with a final code is stored as `failed_paid` (no
/// migration yet for a separate unpaid state) and, like a paid one, is never
/// selected for another send: amount 0 is not re-sent and not re-charged.
#[tokio::test]
async fn an_unpaid_final_refusal_is_never_reselected() {
    use konsensus_core::{PaymentProof, Recipient, UkmEnvelopeBuilder};
    for amount_msat in [0u64, 1000] {
        let own = NodeId::from_bytes([41; 32]);
        let peer = NodeId::from_bytes([42; 32]);
        let db = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
        let storage: Arc<dyn Storage> = db.clone();
        let routing = konsensus_routing::RoutingTable::new(Default::default());
        let timestamps = tokio::sync::Mutex::new(std::collections::HashMap::new());
        let (ws, _updates) = broadcast::channel(16);
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let mut limits = DeliveryConfirmationBudget::default();
        let env = UkmEnvelopeBuilder::new(
            0,
            own,
            Recipient::Node(peer),
            vec![1],
            PaymentProof::new(sha2::Sha256::digest([8; 32]).into(), [8; 32], amount_msat),
        )
        .build();
        db.store_message(&env).await.unwrap();
        db.prepare_delivery(&env.id, &peer).await.unwrap();
        handle_delivery_confirmation(&peer, &env.id, Some("invalid signature: refused"), false, &own, &storage, &timestamps, &routing, &ws, &audit, &mut limits, None).await;
        let state: String = sqlx::query_scalar("SELECT state FROM pending_deliveries").fetch_one(db.pool()).await.unwrap();
        assert_eq!(state, "failed_paid", "amount {amount_msat}");
        sqlx::query("UPDATE pending_deliveries SET retry_after_ms = 1").execute(db.pool()).await.unwrap();
        assert!(db.get_pending_for_peer(&peer).await.unwrap().is_empty(), "amount {amount_msat} re-selected");
        assert!(db.get_pending_peers().await.unwrap().is_empty(), "amount {amount_msat} keeps its peer pending");
        assert!(db.mark_pending_sent(&env.id, &peer).await.is_err(), "amount {amount_msat} could be re-sent");
    }
}

/// A contact's first handshake is kept with it, written once, and never
/// writes back a contact that is gone.
#[tokio::test]
async fn a_first_handshake_is_kept_and_never_restores_a_removed_contact() {
    let storage: Arc<dyn Storage> =
        Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    let registry = Arc::new(tokio::sync::RwLock::new(PeerRegistry::new()));
    let (invited, removed) = (NodeId::from_bytes([7; 32]), NodeId::from_bytes([8; 32]));
    let mut contact = konsensus_storage::Peer::new(invited);
    contact.metadata = serde_json::json!({"whitelist_source": "invite", "invite_ref": "first"});
    storage.upsert_peer(&contact).await.unwrap();

    record_first_handshake(storage.clone(), registry.clone(), invited).await;
    let seen = storage.get_peer(&invited).await.unwrap().unwrap();
    let first = seen.last_seen.clone().expect("first handshake recorded");
    assert_eq!(seen.metadata["invite_ref"], "first");
    record_first_handshake(storage.clone(), registry.clone(), invited).await;
    let again = storage.get_peer(&invited).await.unwrap().unwrap();
    assert_eq!(again.last_seen, Some(first));

    record_first_handshake(storage.clone(), registry, removed).await;
    assert!(storage.get_peer(&removed).await.unwrap().is_none());
}
