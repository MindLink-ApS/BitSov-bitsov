//! Circuit-breaking, timeout-bounded decorator for the settlement-verification
//! path (doorway hardening #3).
//!
//! The inbound message handler verifies every paid message by asking the
//! Lightning backend for the payment's settlement status
//! ([`LightningProvider::get_payment_status`]). That call is the only backend
//! round-trip on the admission path, and the handler awaits it inline — so a
//! slow or unhealthy backend head-of-line-stalls the whole node, and a cheap
//! paid-but-unsettleable flood amplifies the stall.
//!
//! This decorator wraps **only** `get_payment_status` and the gate's
//! `gate_payment_status` with four protections,
//! every one **fail-closed** (a backend that is slow, down, at-capacity, or
//! unhealthy yields an *error*, which the payment gate maps to a rejection — it
//! never admits an unverified message):
//!
//! 1. **Per-call timeout** — a verification that does not return within
//!    `call_timeout` fails fast instead of pinning the handler.
//! 2. **Circuit breaker** — after `failure_threshold` consecutive failures the
//!    circuit opens and subsequent calls fast-fail for `open_cooldown` (no
//!    backend hit), capping the damage of a slow/unhealthy backend; after the
//!    cooldown a single probe is allowed (half-open) and closes the circuit on
//!    success. Calls already admitted may finish, but their results cannot
//!    change a newer open/probe cycle.
//! 3. **Bounded verification concurrency** — a semaphore caps how many backend
//!    verifications run at once, so verification work cannot grow without bound
//!    under pressure.
//! 4. **Short negative cache** — a *non-settled* result is cached for
//!    `negative_ttl` so a same-hash retry-flood does not re-hammer the backend.
//!    The cache is **never permanent** and holds **only non-settled** results: a
//!    `Settled` (admission-bearing) result is **never** cached, so the gate's
//!    single-use / replay rules remain the sole authority over admission.
//!
//! It changes **no admission semantics**: a `Settled` result is passed through
//! verbatim, so the gate's recipient-binding, amount, replay, and preimage
//! checks all still run exactly as before. This decorator can only cause *more*
//! rejections (fail-closed), never an admission.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;
// Share the timeout clock so tests can freeze/advance every breaker deadline.
use tokio::time::Instant;

use konsensus_core::traits::lightning::{
    Invoice, LightningError, LightningProvider, PaymentDetails, PaymentStatus, WalletBalanceBreakdown,
    WalletSync,
};

/// Tunables for [`CircuitBreakerLightning`]. Conservative defaults; an operator
/// override is a mechanical follow-up.
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    /// Maximum time a single `get_payment_status` (including waiting for a
    /// concurrency slot) may take before it fails fast.
    pub call_timeout: Duration,
    /// Consecutive failures (timeout or backend error) that open the circuit.
    pub failure_threshold: u32,
    /// How long the circuit stays open (fast-failing) before a half-open probe.
    pub open_cooldown: Duration,
    /// TTL for a cached *non-settled* lookup.
    pub negative_ttl: Duration,
    /// Maximum concurrent backend verifications.
    pub max_concurrent: usize,
    /// Hard cap on negative-cache entries.
    pub negative_cache_cap: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            call_timeout: Duration::from_secs(2),
            failure_threshold: 5,
            open_cooldown: Duration::from_secs(20),
            negative_ttl: Duration::from_secs(3),
            max_concurrent: 16,
            negative_cache_cap: 4096,
        }
    }
}

struct BreakerState {
    consecutive_failures: u32,
    /// `Some(t)` while the circuit is open; fast-fail until `now >= t`.
    open_until: Option<Instant>,
    /// Invalidate results from calls admitted before the latest transition.
    generation: u64,
    probe_in_flight: bool,
}

impl BreakerState {
    fn check_available(&self, now: Instant) -> Result<u64, LightningError> {
        if self.probe_in_flight || matches!(self.open_until, Some(until) if now < until) {
            Err(LightningError::Backend(
                "settlement-verification circuit open (backend unhealthy) — fail-closed".into(),
            ))
        } else {
            Ok(self.generation)
        }
    }
}

/// Own a half-open probe reservation across the backend await. Cancellation
/// releases it too, so a dropped caller cannot strand the circuit half-open.
struct CallGuard<'a> {
    breaker: &'a CircuitBreakerLightning,
    generation: u64,
    probe: bool,
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if self.probe {
            let mut st = self.breaker.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.generation == self.generation {
                st.probe_in_flight = false;
            }
        }
    }
}

struct NegEntry {
    details: PaymentDetails,
    cached_at: Instant,
}

/// A [`LightningProvider`] decorator that hardens the settlement-verification
/// call. Only `get_payment_status` is instrumented; the other required methods
/// delegate straight to the inner provider. Intended to wrap the provider handed
/// to the payment gate on the inbound path.
pub struct CircuitBreakerLightning {
    inner: Arc<dyn LightningProvider>,
    cfg: CircuitBreakerConfig,
    sem: Arc<Semaphore>,
    state: Mutex<BreakerState>,
    neg_cache: Mutex<HashMap<String, NegEntry>>,
}

impl CircuitBreakerLightning {
    /// Wrap `inner` with the given config.
    pub fn new(inner: Arc<dyn LightningProvider>, cfg: CircuitBreakerConfig) -> Self {
        let sem = Arc::new(Semaphore::new(cfg.max_concurrent.max(1)));
        Self {
            inner,
            cfg,
            sem,
            state: Mutex::new(BreakerState {
                consecutive_failures: 0,
                open_until: None,
                generation: 0,
                probe_in_flight: false,
            }),
            neg_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Wrap `inner` with conservative defaults.
    pub fn with_defaults(inner: Arc<dyn LightningProvider>) -> Self {
        Self::new(inner, CircuitBreakerConfig::default())
    }

    fn available_generation(&self) -> Result<u64, LightningError> {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.check_available(Instant::now())
    }

    fn admit_call(&self) -> Result<CallGuard<'_>, LightningError> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let generation = st.check_available(Instant::now())?;
        let probe = st.open_until.is_some();
        st.probe_in_flight = probe;
        Ok(CallGuard {
            breaker: self,
            generation,
            probe,
        })
    }

    fn record_failure(&self, generation: u64, probe: bool) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // Old in-flight calls and slot-acquisition timeouts cannot change an
        // open circuit. Only the reserved probe may restart its cooldown.
        if st.generation != generation || (st.open_until.is_some() && !probe) {
            return;
        }
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= self.cfg.failure_threshold {
            st.open_until = Some(Instant::now() + self.cfg.open_cooldown);
            st.generation = st.generation.wrapping_add(1);
            st.probe_in_flight = false;
        }
    }

    fn record_success(&self, generation: u64) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.generation != generation {
            return;
        }
        st.consecutive_failures = 0;
        if st.open_until.take().is_some() {
            st.generation = st.generation.wrapping_add(1);
        }
        st.probe_in_flight = false;
    }

    fn neg_cache_get(&self, hash: &str, now: Instant) -> Option<PaymentDetails> {
        let mut cache = self.neg_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = cache.get(hash) {
            if now.saturating_duration_since(entry.cached_at) < self.cfg.negative_ttl {
                return Some(entry.details.clone());
            }
            cache.remove(hash);
        }
        None
    }

    fn neg_cache_put(&self, hash: &str, details: &PaymentDetails, now: Instant) {
        // Defensive: only non-settled results are ever cached (admission-bearing
        // `Settled` results must always re-verify against the live backend so the
        // gate's single-use / replay store stays the sole admission authority).
        if details.status == PaymentStatus::Settled {
            return;
        }
        let mut cache = self.neg_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= self.cfg.negative_cache_cap {
            // Drop expired entries first; if still full, skip caching (best-effort).
            cache.retain(|_, e| now.saturating_duration_since(e.cached_at) < self.cfg.negative_ttl);
            if cache.len() >= self.cfg.negative_cache_cap {
                return;
            }
        }
        cache.insert(
            hash.to_string(),
            NegEntry {
                details: details.clone(),
                cached_at: now,
            },
        );
    }

    /// Every protection in this decorator, around one settlement read.
    async fn bounded_read(
        &self,
        payment_hash: &str,
        read: impl std::future::Future<Output = Result<PaymentDetails, LightningError>> + Send,
    ) -> Result<PaymentDetails, LightningError> {
        // 1. Circuit open → fast-fail (fail-closed), no backend hit.
        let generation = self.available_generation()?;
        let now = Instant::now();

        // 2. Recent non-settled result → return it without a backend hit. Gate
        //    sees a non-settled status and rejects (fail-closed). Never serves a
        //    `Settled` result (those are never cached).
        if let Some(details) = self.neg_cache_get(payment_hash, now) {
            return Ok(details);
        }

        // 3. Bounded concurrency: take a slot, but never wait longer than the
        //    call budget (at-capacity for too long is itself a fail-closed error).
        let _permit = match tokio::time::timeout(
            self.cfg.call_timeout,
            Arc::clone(&self.sem).acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => {
                self.record_failure(generation, false);
                return Err(LightningError::Backend(
                    "settlement verification at capacity / timed out acquiring a slot — fail-closed"
                        .into(),
                ));
            }
        };

        // Recheck after waiting: a previous call may have opened the circuit.
        // Admission and the single half-open probe reservation are atomic.
        let call = self.admit_call()?;

        // 4. The actual backend call, bounded by the timeout. Keep the slot until
        // its outcome is recorded, before waking the next queued caller.
        let result = tokio::time::timeout(self.cfg.call_timeout, read).await;

        match result {
            Err(_elapsed) => {
                self.record_failure(call.generation, call.probe);
                Err(LightningError::Backend(
                    "settlement verification timed out — fail-closed".into(),
                ))
            }
            // A refusal from above the backend (it is not ready) says nothing
            // about the backend's health either way: leave the state as it is.
            // Dropping `call` releases a half-open probe reservation.
            Ok(Err(e @ LightningError::NotReady)) => Err(e),
            // The backend answered in time that it has no such payment: a
            // healthy answer, which must not lock out other payments.
            Ok(Err(e @ LightningError::PaymentNotFound(_))) => {
                self.record_success(call.generation);
                Err(e)
            }
            Ok(Err(e)) => {
                self.record_failure(call.generation, call.probe);
                Err(e)
            }
            Ok(Ok(details)) => {
                self.record_success(call.generation);
                if details.status != PaymentStatus::Settled {
                    self.neg_cache_put(payment_hash, &details, Instant::now());
                }
                Ok(details)
            }
        }
    }
}

#[async_trait]
impl LightningProvider for CircuitBreakerLightning {
    fn tower_status(&self) -> konsensus_core::tower::TowerStatus {
        self.inner.tower_status()
    }

    fn offline_safety(&self) -> Option<konsensus_core::offline_safety::SharedOfflineSafety> {
        self.inner.offline_safety()
    }

    fn offline_chain_state(&self) -> Option<konsensus_core::offline_safety::OfflineChainState> {
        self.inner.offline_chain_state()
    }

    fn chain_sync_status(&self) -> Option<konsensus_core::traits::lightning::ChainSyncStatus> {
        self.inner.chain_sync_status()
    }

    fn routing_fee_policy(&self) -> konsensus_core::traits::lightning::RoutingFeePolicy { self.inner.routing_fee_policy() }
    async fn keysend_with_fee_limit(&self, dest: &str, amount: u64, memo: Option<&str>, cap: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.keysend_with_fee_limit(dest, amount, memo, cap).await
    }

    fn liquidity_info(&self) -> konsensus_core::traits::liquidity::LiquidityInfo {
        self.inner.liquidity_info()
    }
    async fn quote_liquidity(&self, owner: &str, gross: u64, cap: u64) -> Result<konsensus_core::traits::liquidity::LiquidityQuote, LightningError> {
        self.inner.quote_liquidity(owner, gross, cap).await
    }
    fn liquidity_quote(&self, owner: &str, id: &str) -> Result<konsensus_core::traits::liquidity::LiquidityQuote, LightningError> {
        self.inner.liquidity_quote(owner, id)
    }
    async fn accept_liquidity(&self, owner: &str, id: &str) -> Result<Invoice, LightningError> {
        self.inner.accept_liquidity(owner, id).await
    }
    async fn is_funding_payment(&self, hash: &str) -> Result<bool, LightningError> {
        // The gate asks this first: an open circuit fails closed here too.
        self.available_generation()?;
        tokio::time::timeout(self.cfg.call_timeout, self.inner.is_funding_payment(hash)).await
            .map_err(|_| LightningError::Backend("funding-purpose lookup timeout".into()))?
    }
    async fn liquidity_receipt(&self, hash: &str) -> Result<Option<konsensus_core::traits::liquidity::LiquidityReceipt>, LightningError> {
        self.inner.liquidity_receipt(hash).await
    }

    async fn get_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        self.bounded_read(payment_hash, self.inner.get_payment_status(payment_hash))
            .await
    }

    async fn gate_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        self.bounded_read(payment_hash, self.inner.gate_payment_status(payment_hash))
            .await
    }

    // ── Pass-through for the rest of the trait (not instrumented) ────────────
    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        self.inner
            .create_invoice(amount_msat, description, expiry_secs)
            .await
    }

    async fn forget_pending_invoice(&self, payment_hash: &str) -> Result<bool, LightningError> {
        self.inner.forget_pending_invoice(payment_hash).await
    }

    async fn purge_expired_pending_invoices(&self, now_unix: u64) -> Result<u32, LightningError> {
        self.inner.purge_expired_pending_invoices(now_unix).await
    }

    async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
        self.inner.pending_invoice_expiries().await
    }

    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice(bolt11).await
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, max_fee_msat: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice_with_fee_limit(bolt11, max_fee_msat).await
    }
    async fn pay_contact_invoice_with_fee_limit(&self, bolt11: &str, max_fee_msat: u64, contact_ln_pubkey: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_contact_invoice_with_fee_limit(bolt11, max_fee_msat, contact_ln_pubkey).await
    }
    async fn pay_anchored_invoice_with_fee_limit(&self, bolt11: &str, max_fee_msat: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_anchored_invoice_with_fee_limit(bolt11, max_fee_msat).await
    }

    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }

    async fn get_balance_breakdown(&self) -> Result<WalletBalanceBreakdown, LightningError> {
        self.inner.get_balance_breakdown().await
    }

    async fn is_available(&self) -> bool {
        self.inner.is_available().await
    }

    async fn wallet_sync(&self) -> WalletSync {
        self.inner.wallet_sync().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use konsensus_core::traits::lightning::PaymentDirection;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Behavior knobs for the fake backend.
    #[derive(Clone, Copy)]
    enum Behavior {
        Settled,
        Pending,
        Error,
        NotReady,
        NotFound,
        BlockedError,
        BlockedSettled,
        /// Sleep this long, then return `Settled` (simulates a slow backend).
        SlowSettled(Duration),
    }

    struct FakeProvider {
        behavior: Mutex<Behavior>,
        release: tokio::sync::Notify,
        /// Total `get_payment_status` calls that reached the backend.
        calls: AtomicU32,
        /// Concurrently in-flight backend calls.
        in_flight: AtomicU32,
        /// High-water mark of concurrent in-flight calls.
        max_in_flight: AtomicU32,
        /// Total `is_funding_payment` calls that reached the backend.
        funding_calls: AtomicU32,
    }

    impl FakeProvider {
        fn new(behavior: Behavior) -> Arc<Self> {
            Arc::new(Self {
                behavior: Mutex::new(behavior),
                release: tokio::sync::Notify::new(),
                calls: AtomicU32::new(0),
                in_flight: AtomicU32::new(0),
                max_in_flight: AtomicU32::new(0),
                funding_calls: AtomicU32::new(0),
            })
        }
        fn set(&self, b: Behavior) {
            *self.behavior.lock().unwrap() = b;
        }
    }

    fn settled_details() -> PaymentDetails {
        PaymentDetails {
            payment_hash: "ab".repeat(32),
            preimage: Some("cd".repeat(32)),
            amount_msat: 1000,
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Incoming,
            timestamp: 1_700_000_000,
            memo: None,
            fee_msat: None,
        }
    }

    fn pending_details() -> PaymentDetails {
        PaymentDetails {
            status: PaymentStatus::Pending,
            preimage: None,
            ..settled_details()
        }
    }

    #[async_trait]
    impl LightningProvider for FakeProvider {
        async fn is_funding_payment(&self, _hash: &str) -> Result<bool, LightningError> {
            self.funding_calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
        async fn get_payment_status(
            &self,
            _payment_hash: &str,
        ) -> Result<PaymentDetails, LightningError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            // RAII guard so in_flight is decremented even when the decorator's
            // timeout CANCELS this future mid-sleep (otherwise the counter leaks
            // and the concurrency high-water mark is meaningless).
            struct InFlight<'a>(&'a AtomicU32);
            impl Drop for InFlight<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _guard = InFlight(&self.in_flight);
            let behavior = *self.behavior.lock().unwrap();
            match behavior {
                Behavior::Settled => Ok(settled_details()),
                Behavior::Pending => Ok(pending_details()),
                Behavior::Error => Err(LightningError::Backend("boom".into())),
                Behavior::NotReady => Err(LightningError::NotReady),
                Behavior::NotFound => Err(LightningError::PaymentNotFound("hash".into())),
                Behavior::BlockedError => {
                    self.release.notified().await;
                    Err(LightningError::Backend("boom".into()))
                }
                Behavior::BlockedSettled => {
                    self.release.notified().await;
                    Ok(settled_details())
                }
                Behavior::SlowSettled(d) => {
                    tokio::time::sleep(d).await;
                    Ok(settled_details())
                }
            }
        }
        async fn create_invoice(
            &self,
            _a: u64,
            _d: &str,
            _e: u32,
        ) -> Result<Invoice, LightningError> {
            Err(LightningError::Backend("n/a".into()))
        }
        async fn pay_invoice_with_fee_limit(&self, bolt11: &str, cap: u64) -> Result<PaymentDetails, LightningError> {
            assert_eq!(bolt11, "capped-test-invoice");
            let mut paid = settled_details();
            paid.fee_msat = Some(cap);
            Ok(paid)
        }
        async fn pay_invoice(&self, _b: &str) -> Result<PaymentDetails, LightningError> {
            Err(LightningError::Backend("n/a".into()))
        }
        async fn get_balance_msat(&self) -> Result<u64, LightningError> {
            Ok(0)
        }
        async fn is_available(&self) -> bool {
            true
        }
        async fn wallet_sync(&self) -> WalletSync {
            WalletSync::SyncedAt(1_700_000_000)
        }
    }

    #[tokio::test]
    async fn capped_payments_forward_the_exact_limit() {
        let inner = FakeProvider::new(Behavior::Settled);
        let wrapper = CircuitBreakerLightning::new(inner, fast_cfg());
        let paid = wrapper.pay_invoice_with_fee_limit("capped-test-invoice", 123).await.unwrap();
        assert_eq!(paid.fee_msat, Some(123));
    }

    fn fast_cfg() -> CircuitBreakerConfig {
        CircuitBreakerConfig {
            call_timeout: Duration::from_millis(80),
            failure_threshold: 3,
            open_cooldown: Duration::from_millis(120),
            negative_ttl: Duration::from_millis(150),
            max_concurrent: 4,
            negative_cache_cap: 1024,
        }
    }

    // 1 — a slow backend fails closed within the timeout (never admits).
    #[tokio::test]
    async fn slow_backend_fails_closed_within_timeout() {
        let fake = FakeProvider::new(Behavior::SlowSettled(Duration::from_secs(5)));
        let cb = CircuitBreakerLightning::new(fake, fast_cfg());
        let start = Instant::now();
        let r = cb.get_payment_status("deadbeef").await;
        assert!(r.is_err(), "a slow backend must fail closed, never hang/admit");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "must time out fast, not wait for the slow backend"
        );
    }

    // 2 — a backend outage opens the circuit, then calls fast-fail without hitting it.
    #[tokio::test(start_paused = true)]
    async fn outage_opens_circuit_and_subsequent_calls_fast_fail() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(Arc::clone(&fake) as Arc<_>, fast_cfg());
        // Drive `failure_threshold` failures to open the circuit.
        for _ in 0..3 {
            assert!(cb.get_payment_status("h").await.is_err());
        }
        let calls_after_open = fake.calls.load(Ordering::SeqCst);
        assert_eq!(calls_after_open, 3);
        // Stay just inside the cooldown, regardless of host scheduling delays.
        tokio::time::advance(cb.cfg.open_cooldown - Duration::from_nanos(1)).await;
        let before = Instant::now();
        // Further calls fast-fail WITHOUT reaching the backend.
        for _ in 0..10 {
            assert!(cb.get_payment_status("h").await.is_err());
        }
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            calls_after_open,
            "an open circuit must not hit the backend"
        );
        assert_eq!(
            Instant::now(),
            before,
            "fast-failing must not wait for a slot or timeout"
        );
    }

    // 3 — after the cooldown the circuit recovers (half-open probe closes it).
    #[tokio::test(start_paused = true)]
    async fn circuit_recovers_after_cooldown() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(Arc::clone(&fake) as Arc<_>, fast_cfg());
        for _ in 0..3 {
            let _ = cb.get_payment_status("h").await;
        }
        // Backend heals; advance exactly to the cooldown boundary.
        fake.set(Behavior::Settled);
        tokio::time::advance(cb.cfg.open_cooldown).await;
        let r = cb.get_payment_status("h").await;
        assert!(
            r.is_ok(),
            "after cooldown + healthy backend, verification must succeed"
        );
        assert_eq!(r.unwrap().status, PaymentStatus::Settled);
    }

    // Poll explicitly to establish ordering; no scheduler delays or sleeps.
    #[tokio::test(start_paused = true)]
    async fn queued_call_rechecks_circuit_after_acquiring_slot() {
        let fake = FakeProvider::new(Behavior::BlockedError);
        let cb = CircuitBreakerLightning::new(
            Arc::clone(&fake) as Arc<_>,
            CircuitBreakerConfig {
                failure_threshold: 1,
                max_concurrent: 1,
                ..fast_cfg()
            },
        );
        let mut first = Box::pin(cb.get_payment_status("first"));
        assert!(futures::poll!(&mut first).is_pending());
        let mut queued = Box::pin(cb.get_payment_status("queued"));
        assert!(futures::poll!(&mut queued).is_pending());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

        fake.set(Behavior::Error);
        fake.release.notify_one();
        assert!(first.await.is_err());
        assert!(queued.await.is_err());
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "a queued call must not hit the backend after the circuit opens"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_success_does_not_close_newly_opened_circuit() {
        let fake = FakeProvider::new(Behavior::BlockedSettled);
        let cb = CircuitBreakerLightning::new(
            Arc::clone(&fake) as Arc<_>,
            CircuitBreakerConfig {
                failure_threshold: 1,
                ..fast_cfg()
            },
        );
        let mut old = Box::pin(cb.get_payment_status("old"));
        assert!(futures::poll!(&mut old).is_pending());
        fake.set(Behavior::Error);
        assert!(cb.get_payment_status("failure").await.is_err());
        fake.release.notify_one();
        assert_eq!(old.await.unwrap().status, PaymentStatus::Settled);
        assert!(cb.get_payment_status("after-open").await.is_err());
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            2,
            "an older success must not reopen admission during the cooldown"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_allows_only_one_probe_and_cancellation_releases_it() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(
            Arc::clone(&fake) as Arc<_>,
            CircuitBreakerConfig {
                failure_threshold: 1,
                ..fast_cfg()
            },
        );
        assert!(cb.get_payment_status("failure").await.is_err());
        tokio::time::advance(cb.cfg.open_cooldown).await;
        fake.set(Behavior::BlockedSettled);
        let mut probe = Box::pin(cb.get_payment_status("probe"));
        assert!(futures::poll!(&mut probe).is_pending());
        fake.set(Behavior::Settled);
        assert!(cb.get_payment_status("other").await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        drop(probe);
        assert_eq!(
            cb.get_payment_status("replacement").await.unwrap().status,
            PaymentStatus::Settled
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn old_failure_does_not_extend_cooldown_and_failed_probe_restarts_it() {
        let fake = FakeProvider::new(Behavior::BlockedError);
        let cb = CircuitBreakerLightning::new(
            Arc::clone(&fake) as Arc<_>,
            CircuitBreakerConfig {
                failure_threshold: 1,
                ..fast_cfg()
            },
        );
        let mut old = Box::pin(cb.get_payment_status("old"));
        assert!(futures::poll!(&mut old).is_pending());
        fake.set(Behavior::Error);
        assert!(cb.get_payment_status("failure").await.is_err());
        tokio::time::advance(cb.cfg.open_cooldown / 2).await;
        fake.release.notify_one();
        assert!(old.await.is_err());
        tokio::time::advance(cb.cfg.open_cooldown / 2).await;
        assert!(cb.get_payment_status("failed-probe").await.is_err());
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            3,
            "an older failure must not extend the original cooldown"
        );
        fake.set(Behavior::Settled);
        tokio::time::advance(cb.cfg.open_cooldown - Duration::from_nanos(1)).await;
        assert!(cb.get_payment_status("too-soon").await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert_eq!(
            cb.get_payment_status("recovered").await.unwrap().status,
            PaymentStatus::Settled
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_probe_restarts_cooldown() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(
            Arc::clone(&fake) as Arc<_>,
            CircuitBreakerConfig {
                failure_threshold: 1,
                ..fast_cfg()
            },
        );
        assert!(cb.get_payment_status("failure").await.is_err());
        tokio::time::advance(cb.cfg.open_cooldown).await;
        fake.set(Behavior::BlockedSettled);
        let mut probe = Box::pin(cb.get_payment_status("probe"));
        assert!(futures::poll!(&mut probe).is_pending());
        tokio::time::advance(cb.cfg.call_timeout).await;
        assert!(probe.await.is_err());
        assert_eq!(fake.in_flight.load(Ordering::SeqCst), 0);
        fake.set(Behavior::Settled);
        tokio::time::advance(cb.cfg.open_cooldown - Duration::from_nanos(1)).await;
        assert!(cb.get_payment_status("too-soon").await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert_eq!(
            cb.get_payment_status("recovered").await.unwrap().status,
            PaymentStatus::Settled
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
    }

    // 4 — replay/admission safety: a Settled result is NEVER cached, so every
    //     settled lookup re-hits the backend (the gate's replay store stays the
    //     sole admission authority).
    #[tokio::test]
    async fn settled_results_are_never_cached() {
        let fake = FakeProvider::new(Behavior::Settled);
        let cb = CircuitBreakerLightning::new(Arc::clone(&fake) as Arc<_>, fast_cfg());
        for _ in 0..4 {
            assert_eq!(
                cb.get_payment_status("same-hash").await.unwrap().status,
                PaymentStatus::Settled
            );
        }
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            4,
            "every settled verification must reach the backend — positive results are never cached"
        );
    }

    // 4b — a non-settled result IS briefly cached (cuts same-hash retry load).
    #[tokio::test]
    async fn pending_results_are_briefly_negative_cached() {
        let fake = FakeProvider::new(Behavior::Pending);
        let cb = CircuitBreakerLightning::new(Arc::clone(&fake) as Arc<_>, fast_cfg());
        for _ in 0..5 {
            assert_eq!(
                cb.get_payment_status("h").await.unwrap().status,
                PaymentStatus::Pending
            );
        }
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            1,
            "a non-settled result is negative-cached, so the backend is hit once within the TTL"
        );
    }

    // 5 — underpaid-proof safety: the decorator passes a settled result through
    //     verbatim (amount unchanged), so the gate's amount check still fires.
    #[tokio::test]
    async fn settled_details_pass_through_unchanged() {
        let fake = FakeProvider::new(Behavior::Settled);
        let cb = CircuitBreakerLightning::new(fake, fast_cfg());
        let d = cb.get_payment_status("h").await.unwrap();
        let original = settled_details();
        assert_eq!(d.amount_msat, original.amount_msat);
        assert_eq!(d.status, original.status);
        assert_eq!(d.direction, original.direction);
        assert_eq!(d.payment_hash, original.payment_hash);
    }

    // 6 — concurrent paid-flood pressure: many concurrent verifications stay
    //     bounded (≤ max_concurrent in flight), return promptly (fail-closed,
    //     never hang), and the breaker trips under the slow flood.
    #[tokio::test]
    async fn concurrent_flood_stays_bounded_and_fails_closed() {
        let fake = FakeProvider::new(Behavior::SlowSettled(Duration::from_millis(200)));
        let cb = Arc::new(CircuitBreakerLightning::new(Arc::clone(&fake) as Arc<_>, fast_cfg()));
        let start = Instant::now();
        let mut handles = Vec::new();
        for i in 0..64 {
            let cb = Arc::clone(&cb);
            handles.push(tokio::spawn(async move {
                cb.get_payment_status(&format!("hash-{i}")).await
            }));
        }
        let mut errs = 0;
        for h in handles {
            if h.await.unwrap().is_err() {
                errs += 1;
            }
        }
        // Every call returned (no hang) and all fail closed (slow backend).
        assert_eq!(errs, 64, "a slow flood must fail closed for every request");
        // Concurrency was bounded to the configured cap.
        assert!(
            fake.max_in_flight.load(Ordering::SeqCst) <= 4,
            "concurrent backend verifications must be bounded by max_concurrent"
        );
        // The flood resolved quickly relative to 64 × 200ms serial.
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the flood must not pin the node for the full serial duration"
        );
    }

    // The gate's read gets the same protections as `get_payment_status`.
    #[tokio::test]
    async fn gate_read_is_bounded_and_opens_the_circuit() {
        let fake = FakeProvider::new(Behavior::SlowSettled(Duration::from_secs(5)));
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..3 {
            assert!(cb.gate_payment_status("hash").await.is_err());
        }
        let calls = fake.calls.load(Ordering::SeqCst);
        assert!(matches!(
            cb.gate_payment_status("hash").await,
            Err(LightningError::Backend(_))
        ));
        assert_eq!(fake.calls.load(Ordering::SeqCst), calls, "open circuit makes no backend hit");
    }

    #[tokio::test]
    async fn gate_read_caches_only_non_settled_answers() {
        let fake = FakeProvider::new(Behavior::Pending);
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..2 {
            assert_eq!(cb.gate_payment_status("hash").await.unwrap().status, PaymentStatus::Pending);
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "a repeat is served from the short cache");

        let fake = FakeProvider::new(Behavior::Settled);
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..2 {
            assert_eq!(cb.gate_payment_status("hash").await.unwrap().status, PaymentStatus::Settled);
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2, "a settled answer is never cached");
    }

    // A refusal the gate expects is an answer, not a sick backend.
    #[tokio::test]
    async fn expected_refusals_do_not_open_the_circuit() {
        for refusal in [Behavior::NotReady, Behavior::NotFound] {
            let fake = FakeProvider::new(refusal);
            let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
            for _ in 0..20 {
                assert!(cb.gate_payment_status("hash").await.is_err());
            }
            assert_eq!(fake.calls.load(Ordering::SeqCst), 20, "every call reached the backend");
            *fake.behavior.lock().unwrap() = Behavior::Settled;
            assert_eq!(cb.gate_payment_status("hash").await.unwrap().status, PaymentStatus::Settled);
        }
    }

    // A half-open probe the backend answers with "not found" closes the circuit.
    #[tokio::test]
    async fn expected_refusal_closes_a_half_open_circuit() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..3 {
            assert!(cb.gate_payment_status("hash").await.is_err());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        *fake.behavior.lock().unwrap() = Behavior::NotFound;
        assert!(matches!(cb.gate_payment_status("hash").await, Err(LightningError::PaymentNotFound(_))));
        *fake.behavior.lock().unwrap() = Behavior::Settled;
        assert!(cb.gate_payment_status("hash").await.is_ok(), "the probe answered, the circuit is closed");
    }

    // A refusal from the stack above the backend says nothing about its
    // health: a half-open probe answered that way leaves the circuit half-open.
    #[tokio::test]
    async fn not_ready_answer_does_not_close_a_half_open_circuit() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..3 {
            assert!(cb.gate_payment_status("hash").await.is_err());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        fake.set(Behavior::NotReady);
        assert!(matches!(cb.gate_payment_status("hash").await, Err(LightningError::NotReady)));
        // The next probe fails, so the circuit opens again at once.
        fake.set(Behavior::Error);
        assert!(matches!(cb.gate_payment_status("hash").await, Err(LightningError::Backend(_))));
        let calls = fake.calls.load(Ordering::SeqCst);
        assert!(cb.gate_payment_status("hash").await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), calls, "open circuit makes no backend hit");
    }

    // The gate's funding lookup comes first; an open circuit must stop it too.
    #[tokio::test]
    async fn open_circuit_fast_fails_the_funding_lookup() {
        let fake = FakeProvider::new(Behavior::Error);
        let cb = CircuitBreakerLightning::new(fake.clone(), fast_cfg());
        for _ in 0..3 {
            assert!(cb.gate_payment_status("hash").await.is_err());
        }
        assert!(matches!(cb.is_funding_payment("hash").await, Err(LightningError::Backend(_))));
        assert_eq!(fake.funding_calls.load(Ordering::SeqCst), 0, "open circuit makes no backend hit");
        // Closed again, the lookup reaches the backend.
        tokio::time::sleep(Duration::from_millis(150)).await;
        fake.set(Behavior::Settled);
        assert!(cb.gate_payment_status("hash").await.is_ok());
        assert!(!cb.is_funding_payment("hash").await.unwrap());
        assert_eq!(fake.funding_calls.load(Ordering::SeqCst), 1);
    }

    // Freshness headers: the wrapper must report the inner wallet's sync
    // status, not the trait's `Live` default.
    #[tokio::test]
    async fn wallet_sync_passes_through_to_inner_provider() {
        let cb = CircuitBreakerLightning::new(FakeProvider::new(Behavior::Settled), fast_cfg());
        assert_eq!(cb.wallet_sync().await, WalletSync::SyncedAt(1_700_000_000));
    }
}
