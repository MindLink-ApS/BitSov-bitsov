//! Mock Lightning provider — realistic behavior for testing.
//!
//! This provider operates entirely in-memory with no external dependencies.
//! It produces cryptographically valid payment proofs (SHA256(preimage) == hash)
//! and maintains a simulated balance.
//!
//! # Behavioral fidelity (matches real Lightning)
//!
//! - `create_invoice` returns `Pending` status (not auto-settled)
//! - `pay_invoice` returns the **original preimage** from the invoice
//!   (not a new random one) — this is how real Lightning works
//! - Insufficient balance causes `PaymentFailed`
//!
//! The preimage is embedded in the mock BOLT11 string so that
//! `pay_invoice` on a different mock instance can extract it.
//!
//! # When to use
//!
//! - Local testnet deployment (no LNbits infrastructure needed)
//! - Integration testing
//! - Development without Lightning backend
//!
//! The payment gate still enforces structure (signatures, nonces, whitelist,
//! preimage verification) — only the Lightning settlement is simulated.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures::stream::BoxStream;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, Mutex};
use tracing::{debug, instrument};

use konsensus_core::traits::lightning::{
    InboundPayment, Invoice, LightningError, LightningProvider, PaymentDetails, PaymentDirection,
    PaymentStatus,
};

/// Configuration for the mock provider.
#[derive(Debug, Clone)]
pub struct MockLightningConfig {
    /// Initial simulated balance in millisatoshis.
    pub initial_balance_msat: u64,
}

impl Default for MockLightningConfig {
    fn default() -> Self {
        Self {
            // 1 BTC in msat — generous testnet balance
            initial_balance_msat: 100_000_000_000,
        }
    }
}

/// A `(payment_hash, binding_tlv)` pair recorded by the mock's
/// `keysend_with_binding` send-half (test/inspection only).
type SentBinding = (String, Vec<u8>);

/// In-memory Lightning provider for testnet and development.
///
/// Invoices start as `Pending` until explicitly paid. Payment proofs are
/// cryptographically valid (the payment gate's preimage verification passes).
pub struct MockLightningProvider {
    invoice_attempts: Mutex<std::collections::HashSet<String>>,
    routing_fee_msat: u64,
    /// Current simulated balance in millisatoshis.
    balance_msat: Arc<Mutex<u64>>,
    /// Stored invoices/payments by payment hash.
    payments: Arc<Mutex<HashMap<String, PaymentDetails>>>,
    /// Unix expiry of invoices created here, keyed by payment hash.
    invoice_expiry: Arc<Mutex<HashMap<String, u64>>>,
    /// Broadcast sender for settled INBOUND payments surfaced by
    /// `watch_inbound_keysend`. Test code drives it via `inject_inbound_keysend`.
    inbound_tx: broadcast::Sender<InboundPayment>,
    /// Record of `(payment_hash, binding_tlv)` pairs pushed via
    /// `keysend_with_binding`, so a test can assert the send-half threaded the
    /// ADR-037 binding verbatim. Test/inspection only.
    sent_bindings: Arc<Mutex<Vec<SentBinding>>>,
    /// Test knob: when `Some(n)`, the next `keysend` returns `InFlight` (carrying
    /// a payment hash but no preimage) instead of settling synchronously, and
    /// `get_payment_status` reports `InFlight` for `n` polls before flipping to
    /// `Settled`. Lets a test exercise the in-flight → settled poll path that
    /// real Lightning takes. `None` (default) = synchronous settle.
    keysend_defer_polls: Arc<Mutex<Option<u32>>>,
    /// Per-hash remaining `InFlight` polls for the deferred-settlement knob.
    pending_settle: Arc<Mutex<HashMap<String, u32>>>,
    /// Outgoing-payment wake-up hints; test code sends them via `hint_outgoing`.
    outgoing_tx: broadcast::Sender<String>,
    /// Test knob: the next deferred keysend emits its terminal hint *during*
    /// dispatch, before returning its earlier `InFlight` snapshot.
    hint_during_deferred_keysend: std::sync::atomic::AtomicBool,
}

impl MockLightningProvider {
    /// Model a route with a fixed fee, enforced against the approved ceiling before debit.
    pub fn with_routing_fee_msat(mut self, fee: u64) -> Self {
        self.routing_fee_msat = fee;
        self
    }
    fn capped_debit(&self, amount: u64, cap: u64) -> Result<u64, LightningError> {
        if self.routing_fee_msat > cap {
            return Err(LightningError::PaymentNotDispatched(format!("routing fee exceeds max_routing_fee_msat={cap}")));
        }
        amount.checked_add(self.routing_fee_msat).ok_or_else(|| LightningError::PaymentNotDispatched("payment debit overflow".into()))
    }

    /// Create a new mock provider with default config (1 BTC balance).
    pub fn new() -> Self {
        Self::with_config(MockLightningConfig::default())
    }

    /// Create a new mock provider with custom config.
    pub fn with_config(config: MockLightningConfig) -> Self {
        let (inbound_tx, _) = broadcast::channel(256);
        Self {
            invoice_attempts: Default::default(),
            routing_fee_msat: 0,
            balance_msat: Arc::new(Mutex::new(config.initial_balance_msat)),
            payments: Arc::new(Mutex::new(HashMap::new())),
            invoice_expiry: Arc::new(Mutex::new(HashMap::new())),
            inbound_tx,
            sent_bindings: Arc::new(Mutex::new(Vec::new())),
            keysend_defer_polls: Arc::new(Mutex::new(None)),
            pending_settle: Arc::new(Mutex::new(HashMap::new())),
            outgoing_tx: broadcast::channel(256).0,
            hint_during_deferred_keysend: Default::default(),
        }
    }

    /// Test-only: emit an [`LightningProvider::outgoing_payment_updates`] hint.
    /// It changes nothing the mock reports, as a real hint is never proof.
    pub fn hint_outgoing(&self, payment_hash: &str) {
        let _ = self.outgoing_tx.send(payment_hash.to_owned());
    }

    /// Test-only: arm the next [`LightningProvider::keysend`] to return
    /// `InFlight` and only report `Settled` after `polls`
    /// [`LightningProvider::get_payment_status`] calls — simulating a real HTLC
    /// that settles asynchronously a moment after dispatch.
    pub async fn defer_next_keysend_settlement(&self, polls: u32) {
        *self.keysend_defer_polls.lock().await = Some(polls);
    }

    /// Test-only: make the next deferred keysend (see
    /// [`Self::defer_next_keysend_settlement`]) send its update hint before it
    /// returns `InFlight`, as a backend whose HTLC settles while the dispatch
    /// call is still returning would.
    pub fn hint_during_next_deferred_keysend(&self) {
        self.hint_during_deferred_keysend
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test/inspection-only: the `(payment_hash, binding_tlv)` pairs pushed via
    /// [`LightningProvider::keysend_with_binding`], in send order. Lets a test
    /// assert the send-half threaded the ADR-037 binding bytes verbatim onto the
    /// keysend without a real network.
    pub async fn sent_bindings(&self) -> Vec<SentBinding> {
        self.sent_bindings.lock().await.clone()
    }

    /// Generate a random preimage and its SHA256 hash.
    fn generate_proof() -> ([u8; 32], [u8; 32]) {
        use rand::Rng;
        let mut preimage = [0u8; 32];
        rand::rng().fill_bytes(&mut preimage);
        let hash: [u8; 32] = Sha256::digest(preimage).into();
        (preimage, hash)
    }

    /// Test/simulation-only: inject a settled, INBOUND keysend as if a
    /// counterparty pushed a spontaneous payment to us. Mirrors [`Self::keysend`]
    /// but flips `direction` to `Incoming`, records the settled record in the
    /// payments map so the gate's `get_payment_status` poll finds it, and emits it
    /// on the `watch_inbound_keysend` stream. Returns the `payment_hash` (hex).
    ///
    /// This is the keystone of the mock-first R2 proof: the mock is the only
    /// backend that can deterministically drive an unsolicited inbound keysend in
    /// a unit test, so it proves the receive→verify→admit wiring with no network.
    /// The preimage hashes to the returned `payment_hash` (a cryptographically
    /// valid proof the payment gate accepts).
    pub async fn inject_inbound_keysend(
        &self,
        amount_msat: u64,
        binding_tlv: Option<Vec<u8>>,
    ) -> String {
        let (preimage, hash) = Self::generate_proof();
        let payment_hash = hex::encode(hash);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let details = PaymentDetails {
            payment_hash: payment_hash.clone(),
            preimage: Some(hex::encode(preimage)),
            amount_msat,
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Incoming,
            timestamp: now,
            memo: None,
            fee_msat: Some(0),
        };
        // Poll-consistency: the gate's verify_settlement poll
        // (`get_payment_status`) must find this exact settled record.
        self.payments
            .lock()
            .await
            .insert(payment_hash.clone(), details.clone());
        // Emit on the inbound stream. A send error only means no subscriber is
        // currently listening; the record is still persisted for the poll path.
        let _ = self.inbound_tx.send(InboundPayment {
            details,
            binding_tlv,
        });
        payment_hash
    }

    /// Signed regtest BOLT11. Mock-only metadata reveals the preimage to other
    /// mock instances; real settlement remains simulated and never uses funds.
    fn encode_bolt11(amount_msat: u64, hash: &[u8; 32], preimage: &[u8; 32], description: &str, expiry_secs: u32) -> Result<String, LightningError> {
        use bitcoin::hashes::Hash;
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[42; 32]).expect("fixed mock signing key");
        let mut metadata = b"bitsov-mock-v1:".to_vec();
        metadata.extend_from_slice(preimage);
        lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
            .amount_milli_satoshis(amount_msat)
            .description(description.to_owned())
            .payment_hash(bitcoin::hashes::sha256::Hash::from_byte_array(*hash))
            .payment_secret(lightning_invoice::PaymentSecret([42; 32]))
            .payment_metadata(metadata)
            .current_timestamp()
            .expiry_time(std::time::Duration::from_secs(u64::from(expiry_secs)))
            .min_final_cltv_expiry_delta(18)
            .build_signed(|message| bitcoin::secp256k1::Secp256k1::new().sign_ecdsa_recoverable(message, &key))
            .map(|invoice| invoice.to_string())
            .map_err(|e| LightningError::InvoiceCreation(e.to_string()))
    }

    fn decode_bolt11(bolt11: &str) -> Option<(String, u64)> {
        let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().ok()?;
        if invoice.currency() != lightning_invoice::Currency::Regtest { return None; }
        let metadata = invoice.payment_metadata()?;
        let preimage = metadata.strip_prefix(b"bitsov-mock-v1:")?;
        if preimage.len() != 32 || hex::encode(Sha256::digest(preimage)) != invoice.payment_hash().to_string() { return None; }
        Some((hex::encode(preimage), invoice.amount_milli_satoshis()?))
    }

    /// Settle an invoice (called internally when `pay_invoice` targets a local invoice).
    ///
    /// Updates the payment status from `Pending` to `Settled`, sets the preimage,
    /// and credits the balance.
    async fn settle_local_invoice(&self, payment_hash: &str, preimage: &str) {
        let mut payments = self.payments.lock().await;
        if let Some(details) = payments.get_mut(payment_hash) {
            if details.status == PaymentStatus::Pending {
                details.status = PaymentStatus::Settled;
                details.preimage = Some(preimage.to_string());
                let amount = details.amount_msat;
                drop(payments);
                *self.balance_msat.lock().await += amount;
            }
        }
    }
}

impl Default for MockLightningProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl LightningProvider for MockLightningProvider {
    #[instrument(skip(self), fields(amount_msat, description))]
    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        let (preimage, hash) = Self::generate_proof();
        let payment_hash = hex::encode(hash);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Invoice starts as Pending — not settled until paid.
        // Preimage is NOT exposed in PaymentDetails (only the invoice creator
        // knows it, and it's revealed upon settlement).
        let details = PaymentDetails {
            payment_hash: payment_hash.clone(),
            preimage: None,
            amount_msat,
            status: PaymentStatus::Pending,
            direction: PaymentDirection::Incoming,
            timestamp: now,
            memo: Some(description.to_string()),
            fee_msat: Some(0),
        };

        self.payments
            .lock()
            .await
            .insert(payment_hash.clone(), details);
        self.invoice_expiry.lock().await.insert(
            payment_hash.clone(),
            now.saturating_add(u64::from(expiry_secs)),
        );

        // Balance is NOT credited yet — only credited when settled.

        // Encode preimage in BOLT11 so pay_invoice can extract it
        let bolt11 = Self::encode_bolt11(amount_msat, &hash, &preimage, description, expiry_secs)?;

        debug!(payment_hash = %payment_hash, amount_msat, "mock invoice created (pending)");

        Ok(Invoice {
            bolt11,
            payment_hash,
            amount_msat,
            description: description.to_string(),
            expiry_secs,
            created_at: now,
        })
    }

    async fn forget_pending_invoice(&self, payment_hash: &str) -> Result<bool, LightningError> {
        let removed = {
            let mut payments = self.payments.lock().await;
            match payments.get(payment_hash) {
                Some(details)
                    if details.status == PaymentStatus::Pending
                        && details.direction == PaymentDirection::Incoming =>
                {
                    payments.remove(payment_hash);
                    true
                }
                _ => false,
            }
        };
        if removed {
            self.invoice_expiry.lock().await.remove(payment_hash);
        }
        Ok(removed)
    }

    async fn purge_expired_pending_invoices(&self, now_unix: u64) -> Result<u32, LightningError> {
        let expired: Vec<String> = self
            .invoice_expiry
            .lock()
            .await
            .iter()
            .filter(|(_, expires_at)| **expires_at <= now_unix)
            .map(|(hash, _)| hash.clone())
            .collect();
        let mut removed = 0u32;
        for hash in expired {
            if self.forget_pending_invoice(&hash).await? {
                removed += 1;
            } else {
                self.invoice_expiry.lock().await.remove(&hash);
            }
        }
        Ok(removed)
    }

    async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
        Ok(self.invoice_expiry.lock().await.iter().map(|(hash, expires_at)| (hash.clone(), *expires_at)).collect())
    }

    #[instrument(skip(self, bolt11))]
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        let (_, amount) = Self::decode_bolt11(bolt11).unwrap_or_default();
        self.pay_invoice_with_fee_limit(bolt11, self.routing_fee_policy().ceiling(amount.max(1000), None)).await
    }

    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, max_fee_msat: u64) -> Result<PaymentDetails, LightningError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Extract preimage and amount from the mock BOLT11 string.
        // In real Lightning, the preimage is revealed by the recipient upon
        // HTLC settlement — here we simulate this by embedding it in BOLT11.
        let (preimage_hex, amount_msat) = Self::decode_bolt11(bolt11)
            .ok_or_else(|| LightningError::PaymentNotDispatched("expected a signed regtest invoice issued by the stock mock".into()))?;

        // Compute the payment hash from the preimage
        let preimage_bytes = hex::decode(&preimage_hex).map_err(|e| {
            LightningError::PaymentFailed(format!("invalid preimage in bolt11: {e}"))
        })?;
        let hash: [u8; 32] = Sha256::digest(&preimage_bytes).into();
        let payment_hash = hex::encode(hash);

        // Enforce before any wallet or recipient mutation.
        let debit_msat = self.capped_debit(amount_msat, max_fee_msat)?;
        let mut attempts = self.invoice_attempts.lock().await;
        if !attempts.insert(payment_hash.clone()) {
            return Err(LightningError::PaymentNotDispatched("capped payments require a fresh invoice hash".into()));
        }
        let mut balance = self.balance_msat.lock().await;
        if *balance < debit_msat {
            return Err(LightningError::PaymentFailed(
                "insufficient mock balance".into(),
            ));
        }
        *balance -= debit_msat;
        drop(balance);

        // If this invoice exists locally (self-pay scenario), settle it
        self.settle_local_invoice(&payment_hash, &preimage_hex).await;

        let details = PaymentDetails {
            payment_hash: payment_hash.clone(),
            preimage: Some(preimage_hex),
            amount_msat,
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Outgoing,
            timestamp: now,
            memo: None,
            fee_msat: Some(self.routing_fee_msat),
        };

        self.payments
            .lock()
            .await
            .insert(format!("out-{payment_hash}"), details.clone());

        debug!(payment_hash = %payment_hash, amount_msat, "mock payment settled");

        Ok(details)
    }

    #[instrument(skip(self))]
    async fn get_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        // Deferred-settlement test knob: report InFlight (masking the preimage)
        // until the per-hash poll counter drains, then fall through to the
        // stored Settled record.
        {
            let mut pending = self.pending_settle.lock().await;
            if let Some(remaining) = pending.get_mut(payment_hash) {
                if *remaining > 0 {
                    *remaining -= 1;
                    let mut d = self
                        .payments
                        .lock()
                        .await
                        .get(payment_hash)
                        .cloned()
                        .ok_or_else(|| LightningError::PaymentNotFound(payment_hash.to_string()))?;
                    d.status = PaymentStatus::InFlight;
                    d.preimage = None;
                    return Ok(d);
                }
                pending.remove(payment_hash);
            }
        }
        let payments = self.payments.lock().await;
        payments.get(payment_hash)
            .or_else(|| payments.get(&format!("out-{payment_hash}")))
            // A settled keysend is filed under its own prefix; a real wallet
            // finds an outgoing keysend by its hash, so the mock must too.
            .or_else(|| payments.get(&format!("keysend-{payment_hash}")))
            .cloned()
            .ok_or_else(|| LightningError::PaymentNotFound(payment_hash.to_string()))
    }

    #[instrument(skip(self))]
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(*self.balance_msat.lock().await)
    }

    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        let payments = self.payments.lock().await;
        let mut list: Vec<PaymentDetails> = payments.values().cloned().collect();
        // Sort by timestamp descending (most recent first)
        list.sort_by_key(|p| std::cmp::Reverse(p.timestamp));
        list.truncate(limit as usize);
        Ok(list)
    }

    async fn is_available(&self) -> bool {
        true
    }

    fn outgoing_payment_updates(&self) -> Option<BoxStream<'static, String>> {
        let rx = self.outgoing_tx.subscribe();
        Some(
            futures::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.ok().map(|hash| (hash, rx))
            })
            .boxed(),
        )
    }

    async fn watch_inbound_keysend(
        &self,
    ) -> Result<BoxStream<'static, InboundPayment>, LightningError> {
        let rx = self.inbound_tx.subscribe();
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(item) => return Some((item, rx)),
                    // A lagged consumer skips missed items rather than ending the
                    // stream. (The LDK backend's authoritative admission path will
                    // use mpsc backpressure so a settled payment is never dropped;
                    // the mock keeps the stream alive for test ergonomics.)
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        });
        Ok(stream.boxed())
    }

    #[instrument(skip(self))]
    async fn keysend(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        self.keysend_with_fee_limit(dest_pubkey, amount_msat, memo, self.routing_fee_policy().ceiling(amount_msat, None)).await
    }

    async fn keysend_with_fee_limit(
        &self, dest_pubkey: &str, amount_msat: u64, memo: Option<&str>, max_fee_msat: u64,
    ) -> Result<PaymentDetails, LightningError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Validate destination pubkey format (66 hex chars for compressed pubkey)
        if dest_pubkey.len() != 66 || hex::decode(dest_pubkey).is_err() {
            return Err(LightningError::PaymentFailed(
                "invalid destination pubkey".into(),
            ));
        }

        // Sender generates preimage and pushes it with the payment
        let (preimage, hash) = Self::generate_proof();
        let preimage_hex = hex::encode(preimage);
        let payment_hash = hex::encode(hash);

        // Enforce before any wallet or recipient mutation.
        let debit_msat = self.capped_debit(amount_msat, max_fee_msat)?;
        let mut balance = self.balance_msat.lock().await;
        if *balance < debit_msat {
            return Err(LightningError::PaymentFailed(
                "insufficient mock balance".into(),
            ));
        }
        *balance -= debit_msat;
        drop(balance);

        let details = PaymentDetails {
            payment_hash: payment_hash.clone(),
            preimage: Some(preimage_hex),
            amount_msat,
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Outgoing,
            timestamp: now,
            memo: memo.map(String::from),
            fee_msat: Some(self.routing_fee_msat),
        };

        // Test knob: optionally return in-flight and only settle on later polls,
        // keyed by the raw hash so `get_payment_status` can find and settle it.
        if let Some(n) = self.keysend_defer_polls.lock().await.take() {
            self.payments
                .lock()
                .await
                .insert(payment_hash.clone(), details.clone());
            self.pending_settle.lock().await.insert(payment_hash.clone(), n);
            debug!(payment_hash = %payment_hash, polls = n, "mock keysend in-flight (deferred settle)");
            if self
                .hint_during_deferred_keysend
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                self.hint_outgoing(&payment_hash);
            }
            return Ok(PaymentDetails {
                status: PaymentStatus::InFlight,
                preimage: None,
                ..details
            });
        }

        self.payments
            .lock()
            .await
            .insert(format!("keysend-{payment_hash}"), details.clone());

        debug!(
            payment_hash = %payment_hash,
            dest = %dest_pubkey,
            amount_msat,
            "mock keysend settled"
        );

        Ok(details)
    }

    #[instrument(skip(self, binding_tlv))]
    async fn keysend_with_binding(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        binding_tlv: &[u8],
    ) -> Result<PaymentDetails, LightningError> {
        if binding_tlv.is_empty() {
            return Err(LightningError::Backend(
                "binding-TLV keysend requires a non-empty binding".into(),
            ));
        }

        // Reuse the bare-keysend settlement path (balance debit, proof, record).
        let details = self.keysend(dest_pubkey, amount_msat, None).await?;

        // Record the ADR-037 binding the send-half threaded onto this keysend so
        // a test can assert it round-trips verbatim. The mock models a single
        // node, so this does NOT loop back to our own `watch_inbound_keysend`
        // (that would conflate send and receive on one node); the true on-wire
        // join is exercised by the LDK regtest round-trip test.
        self.sent_bindings
            .lock()
            .await
            .push((details.payment_hash.clone(), binding_tlv.to_vec()));

        debug!(
            payment_hash = %details.payment_hash,
            dest = %dest_pubkey,
            amount_msat,
            binding_len = binding_tlv.len(),
            "mock keysend_with_binding settled"
        );

        Ok(details)
    }

    #[instrument(skip(self))]
    async fn create_hodl_invoice(
        &self,
        payment_hash: &str,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        // Validate the payment hash format
        if payment_hash.len() != 64 || hex::decode(payment_hash).is_err() {
            return Err(LightningError::InvoiceCreation(
                "invalid payment hash (expected 64 hex chars)".into(),
            ));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // HODL invoice: Pending until settle_hodl_invoice or cancel_hodl_invoice
        let details = PaymentDetails {
            payment_hash: payment_hash.to_string(),
            preimage: None,
            amount_msat,
            status: PaymentStatus::Pending,
            direction: PaymentDirection::Incoming,
            timestamp: now,
            memo: Some(description.to_string()),
            fee_msat: Some(0),
        };

        self.payments
            .lock()
            .await
            .insert(format!("hodl-{payment_hash}"), details);

        let bolt11 = format!("lnbcrt{}m1hodl{}", amount_msat / 1000, &payment_hash[..32]);

        debug!(
            payment_hash = %payment_hash,
            amount_msat,
            "mock HODL invoice created (pending)"
        );

        Ok(Invoice {
            bolt11,
            payment_hash: payment_hash.to_string(),
            amount_msat,
            description: description.to_string(),
            expiry_secs,
            created_at: now,
        })
    }

    #[instrument(skip(self))]
    async fn settle_hodl_invoice(&self, preimage: &str) -> Result<(), LightningError> {
        // Validate and compute payment hash
        let preimage_bytes = hex::decode(preimage).map_err(|e| {
            LightningError::PaymentFailed(format!("invalid preimage hex: {e}"))
        })?;
        if preimage_bytes.len() != 32 {
            return Err(LightningError::PaymentFailed(
                "preimage must be 32 bytes".into(),
            ));
        }
        let hash: [u8; 32] = Sha256::digest(&preimage_bytes).into();
        let payment_hash = hex::encode(hash);
        let hodl_key = format!("hodl-{payment_hash}");

        let mut payments = self.payments.lock().await;
        let details = payments.get_mut(&hodl_key).ok_or_else(|| {
            LightningError::PaymentNotFound(format!("no HODL invoice for hash {payment_hash}"))
        })?;

        if details.status != PaymentStatus::Pending {
            return Err(LightningError::PaymentFailed(format!(
                "HODL invoice not pending, status: {:?}",
                details.status
            )));
        }

        let amount = details.amount_msat;
        details.status = PaymentStatus::Settled;
        details.preimage = Some(preimage.to_string());
        drop(payments);

        // Credit balance on settlement
        *self.balance_msat.lock().await += amount;

        debug!(payment_hash = %payment_hash, "mock HODL invoice settled");
        Ok(())
    }

    #[instrument(skip(self))]
    async fn cancel_hodl_invoice(&self, payment_hash: &str) -> Result<(), LightningError> {
        let hodl_key = format!("hodl-{payment_hash}");

        let mut payments = self.payments.lock().await;
        let details = payments.get_mut(&hodl_key).ok_or_else(|| {
            LightningError::PaymentNotFound(format!("no HODL invoice for hash {payment_hash}"))
        })?;

        if details.status != PaymentStatus::Pending {
            return Err(LightningError::PaymentFailed(format!(
                "HODL invoice not pending, status: {:?}",
                details.status
            )));
        }

        details.status = PaymentStatus::Failed;

        debug!(payment_hash = %payment_hash, "mock HODL invoice cancelled");
        Ok(())
    }

    async fn get_node_pubkey(&self) -> Option<String> {
        // Return a deterministic mock pubkey for testing keysend flows.
        Some("02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into())
    }

    async fn close_channel(
        &self,
        _channel_id: &str,
        _force: bool,
    ) -> Result<Option<String>, LightningError> {
        Err(LightningError::Backend("close_channel is LDK-only".into()))
    }
}

#[cfg(test)]
#[path = "tests/mock.rs"]
mod tests;
