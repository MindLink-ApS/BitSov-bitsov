//! A signed principal must not borrow the default routing allowance.
use super::*;

#[path = "../tests/common/mod.rs"]
mod common;

use crate::owner_console;
use async_trait::async_trait;
use axum::extract::FromRequestParts;
use axum::response::IntoResponse;
use common::{ConnectedStubTransport, CountingLightning, StubLightning};
use ed25519_dalek::{Signer, SigningKey};
use konsensus_core::traits::lightning::{ChannelInfo, Invoice, LightningError, PaymentDetails};
use konsensus_core::traits::transport::{MessageTransport, TransportError};
use konsensus_core::UkmEnvelope;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

const PEER_LN: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
struct Wallet {
    direct: bool,
    count: CountingLightning,
}
#[async_trait]
impl LightningProvider for Wallet {
    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        Ok(if self.direct {
            vec![ChannelInfo {
                is_outbound: Some(true),
                is_announced: Some(false),
                is_channel_ready: Some(true),
                local_reserve_msat: Some(0),
                initial_push_msat: None,
                channel_id: "direct".into(),
                user_channel_id: None,
                funding_txo: None,
                peer_pubkey: PEER_LN.into(),
                capacity_msat: 100_000,
                local_balance_msat: 100_000,
                outbound_capacity_msat: Some(100_000),
                remote_balance_msat: 0,
                active: true,
                short_channel_id: None,
            }]
        } else {
            vec![]
        })
    }

    async fn pay_invoice_with_fee_limit(
        &self,
        invoice: &str,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.pay_invoice(invoice).await
    }

    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.keysend(dest, amount, memo).await
    }

    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        self.count.invoice_calls.fetch_add(1, Ordering::SeqCst);
        StubLightning
            .create_invoice(amount_msat, description, expiry_secs)
            .await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        self.count.money_calls.fetch_add(1, Ordering::SeqCst);
        StubLightning.pay_invoice(bolt11).await
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        StubLightning.get_payment_status(hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        StubLightning.get_balance_msat().await
    }
    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        StubLightning.list_payments(limit).await
    }
    async fn keysend(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        self.count.money_calls.fetch_add(1, Ordering::SeqCst);
        StubLightning.keysend(dest_pubkey, amount_msat, memo).await
    }
    async fn is_available(&self) -> bool {
        StubLightning.is_available().await
    }
    async fn get_funding_address(&self) -> Option<String> {
        StubLightning.get_funding_address().await
    }
    async fn send_onchain(
        &self,
        address: &str,
        amount_sats: u64,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        self.count.money_calls.fetch_add(1, Ordering::SeqCst);
        StubLightning
            .send_onchain(address, amount_sats, fee_rate_sat_per_vb)
            .await
    }
    async fn open_channel(
        &self,
        peer_pubkey: &str,
        peer_addr: &str,
        amount_sats: u64,
        announce: bool,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        self.count.money_calls.fetch_add(1, Ordering::SeqCst);
        StubLightning
            .open_channel(
                peer_pubkey,
                peer_addr,
                amount_sats,
                announce,
                fee_rate_sat_per_vb,
            )
            .await
    }
    async fn close_channel(
        &self,
        channel_id: &str,
        force: bool,
    ) -> Result<Option<String>, LightningError> {
        StubLightning.close_channel(channel_id, force).await
    }
}

struct PorchTransport {
    inner: Arc<ConnectedStubTransport>,
    ours: NodeId,
    tariff: AtomicU64,
}

#[async_trait]
impl MessageTransport for PorchTransport {
    async fn send(&self, peer: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        self.inner.send(peer, envelope).await
    }
    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        self.inner.recv().await
    }
    async fn connect(&self, peer: &NodeId, addr: &str) -> Result<(), TransportError> {
        self.inner.connect(peer, addr).await
    }
    async fn disconnect(&self, peer: &NodeId) -> Result<(), TransportError> {
        self.inner.disconnect(peer).await
    }
    async fn is_connected(&self, peer: &NodeId) -> bool {
        self.inner.is_connected(peer).await
    }
    async fn connected_since(&self, peer: &NodeId) -> Option<Instant> {
        self.inner.connected_since(peer).await
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        self.inner.connected_peers().await
    }
    async fn peer_info(&self, peer: &NodeId) -> Option<konsensus_core::traits::ConnectedPeerInfo> {
        self.inner.peer_info(peer).await
    }
    async fn send_raw_frame(&self, peer: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        if let Ok(konsensus_message::Frame::PorchQuoteRequest { request_id, path }) =
            konsensus_message::Frame::from_bytes(bytes)
        {
            crate::handlers::browse::receive_quote(
                self.ours,
                *peer,
                request_id,
                path,
                konsensus_core::payloads::content::PageStatus::Ok,
                Some(self.tariff.load(Ordering::SeqCst)),
                false,
            );
        }
        self.inner.send_raw_frame(peer, bytes).await
    }
}

#[tokio::test]
async fn page_principal_ceiling_refuses_before_direct_channel_reservation_or_debit() {
    for direct in [true, false] {
        let wallet = Arc::new(Wallet {
            direct,
            count: CountingLightning::default(),
        });
        let store = Arc::new(common::MemStorage::new());
        // Observe every durable operation write, so even a reservation later
        // refunded before return fails this test.
        *store.outbox_write_hook.lock().unwrap() = Some(Box::new(|op| {
            let recovery: serde_json::Value = serde_json::from_slice(&op.recovery).unwrap();
            assert!(
                recovery["reservation"].is_null(),
                "reserved before principal check"
            );
            assert!(
                recovery["admission_reservation"].is_null(),
                "admission reserved for page"
            );
            assert_eq!(op.settled_msat, 0);
            Ok(())
        }));
        let base = common::test_state_with_lightning_and_storage(wallet.clone(), store);
        let peer = common::setup_e2ee_session(&base.session_manager).await;
        let stub = Arc::new(ConnectedStubTransport::new(
            vec![peer],
            base.invoice_requests.clone(),
        ));
        stub.advertise(peer, &["Custom(\"porch_quote_v1\")"]);
        let transport = Arc::new(PorchTransport {
            inner: stub.clone(),
            ours: *base.identity.node_id(),
            tariff: AtomicU64::new(1_001),
        });
        let dir = tempfile::tempdir().unwrap();
        let console = owner_console::OwnerConsole::default();
        let service = Arc::new(
            crate::pairing::PairingService::open(
                dir.path(),
                crate::pairing::identity_fingerprint(&base.identity.node_id().to_hex()),
                true,
            )
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code(),
        );
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let pending = service.request_pairing("principal test", &public).unwrap();
        let challenge =
            std::fs::read(service.dir().join(format!("challenge-{}", pending.pair_id))).unwrap();
        let proof = key.sign(&crate::pairing::PairingService::proof_message(
            &pending.pair_id,
            &public,
            &challenge,
        ));
        let client = service
            .confirm_pairing(
                &pending.pair_id,
                &hex::encode(proof.to_bytes()),
                crate::pairing::default_pairing_scopes(),
            )
            .unwrap();
        let pending = service
            .create_budget_elevation_request(
                &client.client_id,
                vec![crate::auth::Scope::Spend],
                None,
            )
            .unwrap();
        service
            .grant_elevation(
                &pending.op_id,
                &console.confirmation(&crate::pairing::grant_confirmation_phrase(&pending)),
                crate::spend_budget::GrantTerms::new(100_000)
                    .per_call(20_000)
                    .for_secs(3600),
            )
            .unwrap();
        let state = Arc::new(AppState {
            pairing: Some(service.clone()),
            transport: transport.clone(),
            data_dir: Some(dir.path().into()),
            ..(*base).clone()
        });
        state
            .peer_ln_pubkeys
            .lock()
            .await
            .insert(peer, PeerLightningKey::Verified(PEER_LN.into()));
        assert_eq!(
            super::super::caps::direct_channel(&state, &peer, &[1_001]).await,
            direct
        );
        assert_eq!(wallet.routing_fee_policy().ceiling(1_000, None), 5_000);
        let token = crate::auth::create_paired_token(
            &state.identity.node_id().to_hex(),
            &state.jwt_secret,
            vec![crate::auth::Scope::Spend],
            &client.client_id,
            client.epoch,
            &service.bound_fingerprint(),
        )
        .unwrap();
        let before = service.grant_view_for(&client.client_id).unwrap();
        let operation_id = uuid::Uuid::new_v4().to_string();
        // Retry the same unpaid operation against a changed live quote. Every
        // attempt must recheck the principal, including the direct fee-zero path.
        for tariff in [1_001, 6_000] {
            transport.tariff.store(tariff, Ordering::SeqCst);
            let (mut parts, _) = axum::http::Request::builder()
                .header("authorization", format!("Bearer {token}"))
                .body(())
                .unwrap()
                .into_parts();
            let auth = MeteredSpend::from_request_parts(&mut parts, &state)
                .await
                .unwrap();
            let mut req: ComposeRequest = serde_json::from_value(json!({
                "operation_id": operation_id, "recipient": peer.to_hex(), "kind": 500,
                "plaintext": json!({"request_id": "page", "path": "/offer.txt", "method": "GET", "accept": []}).to_string(),
                "max_total_msat": if direct { 6_000 } else { 11_000 }, "wait_ack_ms": 0
            })).unwrap();
            assert_eq!(req.principal_ceiling_msat, None);
            req.principal_ceiling_msat = Some(1_000);
            let error =
                compose_message_with_policy(auth, state.clone(), req, ComposePolicy::default())
                    .await
                    .err()
                    .expect("principal refused");
            let response = error.into_response();
            assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
            let bytes = axum::body::to_bytes(response.into_body(), 65_536)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], "price_cap_exceeded", "{body}");
            assert!(
                body["error"].as_str().unwrap().contains("signed price"),
                "{body}"
            );
            assert!(
                body["error"].as_str().unwrap().contains("nothing was paid"),
                "{body}"
            );
            assert_eq!(service.grant_view_for(&client.client_id).unwrap(), before);
            assert!(service.pending_operation_reservations().is_empty());
            assert_eq!((wallet.count.money(), wallet.count.invoices()), (0, 0));
            assert!(state.invoice_requests.lock().await.is_empty());
            assert!(stub.sent_envelopes.lock().unwrap().is_empty());
            assert!(
                !stub.raw_frames.lock().unwrap().iter().any(|frame| matches!(
                    konsensus_message::Frame::from_bytes(frame),
                    Ok(konsensus_message::Frame::RequestInvoice { .. })
                ))
            );
        }
        assert_eq!(
            stub.raw_frames
                .lock()
                .unwrap()
                .iter()
                .filter(|frame| matches!(
                    konsensus_message::Frame::from_bytes(frame),
                    Ok(konsensus_message::Frame::PorchQuoteRequest { .. })
                ))
                .count(),
            2
        );
    }
}
