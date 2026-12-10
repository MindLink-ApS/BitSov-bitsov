//! A contact's invoice is paid only to a Lightning key the contact's identity
//! signed: either the binding sent with the invoice, or a verified key already
//! on record. Every refusal here pays nothing, checked on a shared ledger.
//!
//! `[payments] allow_unbound_invoice_payee` (off by default) lets a missing
//! binding through and counts it; it never lets an invalid binding, another
//! connection's answer or a different payee through.

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_api::{
    auth,
    error::ApiError,
    handlers::messages::create_payment_proof,
    membrane::InvoicePayeeCounts,
    state::{AppState, InvoiceResponseData, PeerLightningKey},
};
use konsensus_core::{
    identity::NodeIdentity, lightning_binding, lightning_binding::REASON_CONTACT_MUST_UPDATE,
    traits::lightning::LightningProvider, NodeId,
};
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_message::wire::InvoicePayeeBinding;
use std::sync::Arc;
use tower::ServiceExt;

const PAYER_MSAT: u64 = 100_000;
const PRICE_MSAT: u64 = 1_000;

fn payee_key(bolt11: &str) -> String {
    bolt11
        .parse::<lightning_invoice::Bolt11Invoice>()
        .unwrap()
        .recover_payee_pub_key()
        .to_string()
}

/// `signer`'s binding of the key `bolt11` pays.
fn binding(signer: &NodeIdentity, bolt11: &str) -> InvoicePayeeBinding {
    let ln_pubkey = payee_key(bolt11);
    let sig = lightning_binding::sign(signer, &ln_pubkey).unwrap();
    InvoicePayeeBinding { ln_pubkey, sig_hex: hex::encode(sig) }
}

/// How the contact (or someone else) answers the invoice request.
#[derive(Clone, Copy)]
enum Answer {
    /// The contact's own invoice, no binding.
    OwnUnbound,
    /// A third party's invoice, no binding.
    ThirdPartyUnbound,
    /// The contact's own invoice with the contact's valid binding.
    OwnBound,
    /// The contact's own invoice with a tampered signature.
    OwnTampered,
    /// The contact's own key, signed by another identity.
    OwnSignedByOther,
    /// A third party's invoice with the contact's binding of its own key.
    ThirdPartyWithOwnBinding,
    /// Answered by connection C with C's own invoice and C's valid binding.
    CarrierBound,
}

struct Fixture {
    state: Arc<AppState>,
    payer: Arc<SharedMockProvider>,
    contact_wallet: Arc<SharedMockProvider>,
    third_wallet: Arc<SharedMockProvider>,
    contact: NodeId,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn paid(&self) -> (u64, u64, u64) {
        (
            PAYER_MSAT - self.payer.get_balance_msat().await.unwrap(),
            self.contact_wallet.get_balance_msat().await.unwrap(),
            self.third_wallet.get_balance_msat().await.unwrap(),
        )
    }

    async fn stored(&self) -> Option<PeerLightningKey> {
        self.state.peer_ln_pubkeys.lock().await.get(&self.contact).cloned()
    }

    fn counts(&self) -> InvoicePayeeCounts {
        self.state.audit_log.membrane().invoice_payee_counts()
    }
}

/// A payer with `allow_unbound` set and one connected contact answering every
/// invoice request as `answer`. `contact_wallet_owner` names the contact's
/// wallet on the ledger (its key differs per name).
fn fixture(answer: Answer, allow_unbound: bool, contact_wallet_owner: &str) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", PAYER_MSAT).unwrap());
    let contact_wallet = Arc::new(SharedMockProvider::new(&ledger, contact_wallet_owner, 0).unwrap());
    let third_wallet = Arc::new(SharedMockProvider::new(&ledger, "third", 0).unwrap());
    let contact_id = Arc::new(NodeIdentity::generate().unwrap().1);
    let carrier_id = Arc::new(NodeIdentity::generate().unwrap().1);
    let other_id = Arc::new(NodeIdentity::generate().unwrap().1);
    let contact = *contact_id.node_id();
    let carrier = *carrier_id.node_id();

    let mut state = common::test_state_with_lightning(payer.clone());
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.allow_unbound_invoice_payee = allow_unbound;
        let (own, third) = (contact_wallet.clone(), third_wallet.clone());
        state.transport = Arc::new(
            common::ConnectedStubTransport::new(vec![contact, carrier], state.invoice_requests.clone())
                .with_invoice_responder(move |request_id, amount| {
                    let invoice = |wallet: &SharedMockProvider| {
                        futures::executor::block_on(wallet.create_invoice(
                            amount,
                            &format!("konsensus:{request_id}:message=2000"),
                            55,
                        ))
                        .unwrap()
                    };
                    let (recipient, invoice, payee_binding) = match answer {
                        Answer::OwnUnbound => (contact, invoice(&own), None),
                        Answer::ThirdPartyUnbound => (contact, invoice(&third), None),
                        Answer::OwnBound => {
                            let inv = invoice(&own);
                            let b = binding(&contact_id, &inv.bolt11);
                            (contact, inv, Some(b))
                        }
                        Answer::OwnTampered => {
                            let inv = invoice(&own);
                            let mut b = binding(&contact_id, &inv.bolt11);
                            let flipped = if b.sig_hex.starts_with('0') { "1" } else { "0" };
                            b.sig_hex.replace_range(0..1, flipped);
                            (contact, inv, Some(b))
                        }
                        Answer::OwnSignedByOther => {
                            let inv = invoice(&own);
                            let b = binding(&other_id, &inv.bolt11);
                            (contact, inv, Some(b))
                        }
                        Answer::ThirdPartyWithOwnBinding => {
                            let own_key = invoice(&own);
                            let b = binding(&contact_id, &own_key.bolt11);
                            (contact, invoice(&third), Some(b))
                        }
                        Answer::CarrierBound => {
                            let inv = invoice(&third);
                            let b = binding(&carrier_id, &inv.bolt11);
                            (carrier, inv, Some(b))
                        }
                    };
                    Some(InvoiceResponseData {
                        payee_binding,
                        recipient,
                        bolt11: invoice.bolt11,
                        payment_hash: invoice.payment_hash,
                    })
                }),
        );
    }
    Fixture { state, payer, contact_wallet, third_wallet, contact, _dir: dir }
}

type Proof = Result<([u8; 32], [u8; 32], u64), ApiError>;

/// The refusal under the routing-fee report every payment error carries.
fn refusal(result: &Proof) -> &ApiError {
    match result {
        Err(ApiError::RoutingFee { source, .. }) => source,
        Err(other) => other,
        Ok(_) => panic!("expected a refusal, got {result:?}"),
    }
}

fn assert_must_update(result: &Proof) {
    assert!(
        matches!(refusal(result), ApiError::PeerNotReady { reason } if *reason == REASON_CONTACT_MUST_UPDATE),
        "{result:?}"
    );
}

fn assert_refused_lightning(result: &Proof, says: &str) {
    assert!(matches!(refusal(result), ApiError::Lightning(m) if m.contains(says)), "{result:?}");
}

/// Test 1: a third party's invoice with no binding is refused; nobody is paid.
#[tokio::test]
async fn third_party_invoice_without_binding_is_refused_and_nothing_paid() {
    let fx = fixture(Answer::ThirdPartyUnbound, false, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_must_update(&result);
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert_eq!(fx.stored().await, None);
    assert_eq!(fx.counts(), InvoicePayeeCounts { missing: 1, ..Default::default() });
}

/// Test 4: the contact's own invoice with no binding is refused by default.
#[tokio::test]
async fn missing_binding_with_switch_off_is_refused_contact_must_update() {
    let fx = fixture(Answer::OwnUnbound, false, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_must_update(&result);
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert_eq!(fx.counts(), InvoicePayeeCounts { missing: 1, ..Default::default() });
}

/// Test 5: with the switch on, a missing binding is paid and counted, and no
/// binding is recorded from it.
#[tokio::test]
async fn missing_binding_with_switch_on_is_paid_and_counted() {
    let fx = fixture(Answer::OwnUnbound, true, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fx.paid().await, (PRICE_MSAT, PRICE_MSAT, 0));
    assert_eq!(fx.stored().await, None);
    assert_eq!(fx.counts(), InvoicePayeeCounts { unbound_paid: 1, ..Default::default() });
}

/// The switch does not let a third-party payee through once the contact's
/// key is on record.
#[tokio::test]
async fn switch_on_still_refuses_a_payee_other_than_the_recorded_key() {
    let fx = fixture(Answer::ThirdPartyUnbound, true, "contact");
    let own = fx.contact_wallet.create_invoice(1_000, "key", 60).await.unwrap();
    let key = payee_key(&own.bolt11);
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.contact, PeerLightningKey::Verified(key.clone()));
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_refused_lightning(&result, "payee does not match");
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert_eq!(fx.stored().await, Some(PeerLightningKey::Verified(key)));
    assert_eq!(fx.counts(), InvoicePayeeCounts { mismatch: 1, ..Default::default() });
}

/// Test 6: a tampered signature is refused even with the switch on.
#[tokio::test]
async fn invalid_signature_with_switch_on_is_still_refused() {
    let fx = fixture(Answer::OwnTampered, true, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_refused_lightning(&result, "does not verify");
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert_eq!(fx.stored().await, None);
    assert_eq!(fx.counts(), InvoicePayeeCounts { invalid: 1, ..Default::default() });
}

/// Test 8: the contact's key signed by another identity (a binding replayed
/// from someone else) is refused, with the switch off and on.
#[tokio::test]
async fn binding_signed_by_another_identity_is_refused() {
    for allow_unbound in [false, true] {
        let fx = fixture(Answer::OwnSignedByOther, allow_unbound, "contact");
        let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
        assert_refused_lightning(&result, "does not verify");
        assert_eq!(fx.paid().await, (0, 0, 0));
        assert_eq!(fx.stored().await, None);
        assert_eq!(fx.counts(), InvoicePayeeCounts { invalid: 1, ..Default::default() });
    }
}

/// A valid binding of the contact's key does not authorise an invoice that
/// pays someone else.
#[tokio::test]
async fn valid_binding_for_another_key_than_the_payee_is_refused() {
    let fx = fixture(Answer::ThirdPartyWithOwnBinding, true, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_refused_lightning(&result, "payee does not match");
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert_eq!(fx.stored().await, None);
    assert_eq!(fx.counts(), InvoicePayeeCounts { mismatch: 1, ..Default::default() });
}

/// Test 7: an answer carried by connection C, with C's own valid binding and
/// C's invoice, to a request made to the contact is refused before its
/// binding is looked at.
#[tokio::test]
async fn answer_from_another_carrier_with_its_own_valid_binding_is_refused() {
    let fx = fixture(Answer::CarrierBound, true, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_refused_lightning(&result, "provenance");
    assert_eq!(fx.paid().await, (0, 0, 0));
    assert!(fx.state.peer_ln_pubkeys.lock().await.is_empty(), "no binding recorded for anyone");
    assert_eq!(fx.counts(), InvoicePayeeCounts { carrier: 1, ..Default::default() });
}

/// A contact's own invoice with its valid binding is paid by default and the
/// key is recorded as invoice-bound.
#[tokio::test]
async fn bound_invoice_is_paid_and_recorded_with_switch_off() {
    let fx = fixture(Answer::OwnBound, false, "contact");
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fx.paid().await, (PRICE_MSAT, PRICE_MSAT, 0));
    let key = payee_key(&fx.contact_wallet.create_invoice(1_000, "key", 60).await.unwrap().bolt11);
    assert_eq!(fx.stored().await, Some(PeerLightningKey::InvoiceBound(key)));
    assert_eq!(fx.counts(), InvoicePayeeCounts::default());
}

/// A key learned only from invoice bindings is never keysent to: keysend
/// would skip the admission and re-admission checks the contact makes before
/// issuing an invoice. Every later payment asks for an invoice again.
#[tokio::test]
async fn an_invoice_learned_key_is_paid_by_invoice_never_by_keysend() {
    let fx = fixture(Answer::OwnBound, false, "contact");
    let key = payee_key(&fx.contact_wallet.create_invoice(1_000, "key", 60).await.unwrap().bolt11);
    for round in 1..=3u64 {
        let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
        assert!(result.is_ok(), "round {round}: {result:?}");
        assert_eq!(fx.paid().await, (round * PRICE_MSAT, round * PRICE_MSAT, 0));
        assert_eq!(fx.stored().await, Some(PeerLightningKey::InvoiceBound(key.clone())));
    }
    assert_eq!(fx.payer.keysend_attempts(), 0, "keysend must never target an invoice-learned key");
}

/// Control for the test above: a key from `LightningInfo` is still tried by
/// keysend first, and a matching invoice binding keeps it keysend-eligible.
#[tokio::test]
async fn a_lightning_info_key_is_still_tried_by_keysend_first() {
    let fx = fixture(Answer::OwnBound, false, "contact");
    let key = payee_key(&fx.contact_wallet.create_invoice(1_000, "key", 60).await.unwrap().bolt11);
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.contact, PeerLightningKey::Verified(key.clone()));
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fx.payer.keysend_attempts(), 1);
    assert_eq!(fx.paid().await, (PRICE_MSAT, PRICE_MSAT, 0));
    assert_eq!(fx.stored().await, Some(PeerLightningKey::Verified(key)));
}

/// Test 3: stored Verified(k1); an invoice paying k2 with the contact's valid
/// binding of k2 is paid to k2, and k2 replaces k1 (invoice-bound: keysend
/// waits for the contact's next `LightningInfo`).
#[tokio::test]
async fn valid_binding_rotates_a_stored_key() {
    let fx = fixture(Answer::OwnBound, false, "contact-k2");
    let dir = tempfile::tempdir().unwrap();
    let old_wallet = SharedMockProvider::new(&dir.path().join("old.db"), "contact-k1", 0).unwrap();
    let k1 = payee_key(&old_wallet.create_invoice(1_000, "k1", 60).await.unwrap().bolt11);
    let k2 = payee_key(&fx.contact_wallet.create_invoice(1_000, "k2", 60).await.unwrap().bolt11);
    assert_ne!(k1, k2);
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.contact, PeerLightningKey::Verified(k1));
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(fx.paid().await, (PRICE_MSAT, PRICE_MSAT, 0));
    assert_eq!(fx.stored().await, Some(PeerLightningKey::InvoiceBound(k2)));
}

/// A contact recorded `Unsigned` (an older `LightningInfo`) is still refused
/// before any invoice is asked for, whatever the switch says.
#[tokio::test]
async fn an_unsigned_record_is_refused_before_any_invoice() {
    let fx = fixture(Answer::OwnBound, true, "contact");
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.contact, PeerLightningKey::Unsigned);
    let result = create_payment_proof(&fx.state, PRICE_MSAT, &fx.contact).await;
    assert_must_update(&result);
    assert_eq!(fx.paid().await, (0, 0, 0));
}

/// Test 2: first contact. The admission invoice and the first message invoice
/// both carry the contact's binding; both are paid with the switch off, and
/// the contact's key is recorded as verified.
#[tokio::test(start_paused = true)]
async fn first_contact_with_bound_invoices_is_paid_and_records_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "a", PAYER_MSAT).unwrap());
    let contact_wallet = Arc::new(SharedMockProvider::new(&ledger, "b", 0).unwrap());
    let contact_id = Arc::new(NodeIdentity::generate().unwrap().1);
    let peer = *contact_id.node_id();
    let mut state = common::test_state_with_lightning(payer.clone());
    // The contact's session appears once its admission is paid.
    let handshake = {
        let recipient = contact_wallet.clone();
        let sender = state.session_manager.clone();
        let identity = contact_id.clone();
        tokio::spawn(async move {
            loop {
                if recipient.get_balance_msat().await.unwrap() > 0 {
                    let target = konsensus_crypto::SessionManager::new(identity);
                    sender.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
    };
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.allow_unbound_invoice_payee = false;
        let (wallet, signer) = (contact_wallet.clone(), contact_id.clone());
        state.transport = Arc::new(
            common::ConnectedStubTransport::new(vec![peer], state.invoice_requests.clone())
                .with_invoice_responder(move |request_id, _hint| {
                    let invoice = futures::executor::block_on(wallet.create_invoice(
                        2000,
                        &format!("konsensus:{request_id}:message=2000"),
                        55,
                    ))
                    .unwrap();
                    Some(InvoiceResponseData {
                        payee_binding: Some(binding(&signer, &invoice.bolt11)),
                        recipient: peer,
                        bolt11: invoice.bolt11,
                        payment_hash: invoice.payment_hash,
                    })
                }),
        );
    }
    let token =
        auth::create_token(&state.identity.node_id().to_hex(), &state.jwt_secret, auth::Scope::all()).unwrap();
    let response = common::test_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/messages/compose")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"recipient": peer.to_hex(), "kind": 0, "plaintext": "hello stranger", "max_total_msat": 14_000})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    handshake.abort();
    let status = response.status();
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 16_384).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 4000, "{body}");
    assert_eq!(PAYER_MSAT - payer.get_balance_msat().await.unwrap(), 4000);
    assert_eq!(contact_wallet.get_balance_msat().await.unwrap(), 4000);
    let key = payee_key(&contact_wallet.create_invoice(1_000, "key", 60).await.unwrap().bolt11);
    assert_eq!(state.peer_ln_pubkeys.lock().await.get(&peer), Some(&PeerLightningKey::InvoiceBound(key)));
    assert_eq!(state.audit_log.membrane().invoice_payee_counts(), InvoicePayeeCounts::default());
}

/// First contact to a contact that sends no binding is refused by default
/// before the admission is paid.
#[tokio::test]
async fn first_contact_without_binding_pays_no_admission() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "a", PAYER_MSAT).unwrap());
    let contact_wallet = Arc::new(SharedMockProvider::new(&ledger, "b", 0).unwrap());
    let peer = *NodeIdentity::generate().unwrap().1.node_id();
    let mut state = common::test_state_with_lightning(payer.clone());
    {
        let state = Arc::get_mut(&mut state).unwrap();
        state.allow_unbound_invoice_payee = false;
        let wallet = contact_wallet.clone();
        state.transport = Arc::new(
            common::ConnectedStubTransport::new(vec![peer], state.invoice_requests.clone())
                .with_invoice_responder(move |request_id, _hint| {
                    let invoice = futures::executor::block_on(wallet.create_invoice(
                        2000,
                        &format!("konsensus:{request_id}:message=2000"),
                        55,
                    ))
                    .unwrap();
                    Some(InvoiceResponseData {
                        payee_binding: None,
                        recipient: peer,
                        bolt11: invoice.bolt11,
                        payment_hash: invoice.payment_hash,
                    })
                }),
        );
    }
    let token =
        auth::create_token(&state.identity.node_id().to_hex(), &state.jwt_secret, auth::Scope::all()).unwrap();
    let response = common::test_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/messages/compose")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"recipient": peer.to_hex(), "kind": 0, "plaintext": "hello stranger", "max_total_msat": 14_000})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 16_384).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reason"], REASON_CONTACT_MUST_UPDATE, "{body}");
    assert_eq!(payer.get_balance_msat().await.unwrap(), PAYER_MSAT);
    assert_eq!(contact_wallet.get_balance_msat().await.unwrap(), 0);
    assert!(state.audit_log.membrane().invoice_payee_counts().missing >= 1);
}
