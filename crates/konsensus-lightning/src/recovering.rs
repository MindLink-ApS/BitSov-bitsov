//! Offline startup boundary. One owner retries only pre-task chain-source failures.
//! Readers never start tasks; a successfully constructed backend is never rebuilt.
use async_trait::async_trait;
use futures::stream::BoxStream;
use konsensus_core::traits::{
    lightning::*,
    liquidity::{LiquidityInfo, LiquidityQuote, LiquidityReceipt},
};
use std::{
    collections::VecDeque,
    future::Future,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{watch, Mutex},
    task::JoinHandle,
};

type ContactShares = VecDeque<(konsensus_core::types::NodeId, String, Vec<RouteHop>)>;

struct State {
    backend: Option<Arc<dyn LightningProvider>>,
    readiness: LightningReadiness,
}

pub struct RecoveringLightning {
    offline_safety: konsensus_core::offline_safety::SharedOfflineSafety,
    state: Arc<RwLock<State>>,
    stop: watch::Sender<bool>,
    worker: Mutex<Option<JoinHandle<Result<(), LightningError>>>>,
    policy: RoutingFeePolicy,
    contact_shares: Arc<Mutex<ContactShares>>,
}

fn transition(state: &mut State, phase: &str, ready: bool) {
    if state.readiness.state == phase && state.readiness.money_ready == ready {
        return;
    }
    let sequence = state.readiness.events.last().map_or(1, |e| e.sequence + 1);
    state.readiness.state = phase.into();
    state.readiness.money_ready = ready;
    state.readiness.events.push(ReadinessEvent {
        sequence,
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        state: phase.into(),
        money_ready: ready,
    });
    if state.readiness.events.len() > 32 {
        state.readiness.events.remove(0);
    }
    tracing::info!(
        state = phase,
        money_ready = ready,
        sequence,
        "Lightning readiness changed"
    );
}

impl RecoveringLightning {
    /// Runs the bounded initial startup, then owns exactly one retry/monitor task.
    /// Permanent local errors propagate initially; after offline boot they stop
    /// retries in `failed` state. Factory cancellation drops any unstarted LDK.
    pub async fn new<F, Fut>(
        mut factory: F,
        policy: RoutingFeePolicy,
    ) -> Result<Self, LightningError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Arc<dyn LightningProvider>, LightningError>> + Send,
    {
        let backend = match factory().await {
            Ok(p) => Some(p),
            Err(LightningError::ChainSourceUnavailable { .. }) => None,
            Err(e) => return Err(e),
        };
        let offline_safety = backend
            .as_ref()
            .and_then(|p| p.offline_safety())
            .unwrap_or_default();
        let state = Arc::new(RwLock::new(State {
            backend,
            readiness: LightningReadiness {
                money_ready: false,
                state: String::new(),
                retry_attempt: 0,
                retry_after_secs: None,
                events: Vec::new(),
            },
        }));
        {
            let mut s = state.write().unwrap();
            let phase = if s.backend.is_some() {
                "synchronizing"
            } else {
                "offline"
            };
            transition(&mut s, phase, false);
        }
        let (stop, mut stop_rx) = watch::channel(false);
        let shared = state.clone();
        let contact_shares: Arc<Mutex<ContactShares>> = Default::default();
        let recovering_shares = contact_shares.clone();
        let worker = tokio::spawn(async move {
            let mut factory = Some(factory);
            let mut delay = Duration::from_secs(5);
            loop {
                let backend = shared.read().unwrap().backend.clone();
                if let Some(backend) = backend {
                    drop(factory.take());
                    let ready = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        ready = backend.money_ready() => ready,
                    };
                    let mut s = shared.write().unwrap();
                    if *stop_rx.borrow() {
                        break;
                    }
                    transition(&mut s, if ready { "ready" } else { "synchronizing" }, ready);
                    s.readiness.retry_after_secs = None;
                } else {
                    shared.write().unwrap().readiness.retry_after_secs = Some(delay.as_secs());
                    tokio::select! { biased;
                        _ = stop_rx.changed() => break,
                        _ = tokio::time::sleep(delay) => {},
                    }
                    {
                        let mut s = shared.write().unwrap();
                        s.readiness.retry_attempt += 1;
                        s.readiness.retry_after_secs = None;
                        transition(&mut s, "retrying", false);
                    }
                    let result = tokio::select! { biased;
                        _ = stop_rx.changed() => break,
                        result = (factory.as_mut().expect("factory exists until startup succeeds"))() => result,
                    };
                    match result {
                        Ok(backend) => {
                            // Serialize replay with updates/withdrawals. Publish
                            // only after replay, so an offline-received share is
                            // usable without requiring a peer topology change.
                            let cached = recovering_shares.lock().await;
                            for (peer, key, hops) in cached.iter() {
                                backend
                                    .learn_contact_route_hops(peer, Some(key), hops)
                                    .await;
                            }
                            let mut s = shared.write().unwrap();
                            s.backend = Some(backend);
                            transition(&mut s, "synchronizing", false);
                        }
                        Err(LightningError::ChainSourceUnavailable { .. }) => {
                            transition(&mut shared.write().unwrap(), "offline", false);
                            delay = (delay * 2).min(Duration::from_secs(60));
                        }
                        Err(_) => {
                            // Never expose arbitrary backend text (URLs/credentials).
                            transition(&mut shared.write().unwrap(), "failed", false);
                            break;
                        }
                    }
                    continue;
                }
                tokio::select! { biased;
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                }
            }
            // Cleanup belongs to the worker even if its caller cancels shutdown.
            // Never leave ChannelMonitor persistence to runtime teardown/Drop.
            let backend = shared.write().unwrap().backend.take();
            let result = if let Some(p) = backend {
                p.shutdown().await
            } else {
                Ok(())
            };
            let mut s = shared.write().unwrap();
            if *stop_rx.borrow() || stop_rx.has_changed().is_err() {
                transition(&mut s, "stopped", false);
                s.readiness.retry_after_secs = None;
            }
            result
        });
        Ok(Self {
            offline_safety,
            state,
            stop,
            worker: Mutex::new(Some(worker)),
            policy,
            contact_shares,
        })
    }

    fn backend(&self) -> Result<Arc<dyn LightningProvider>, LightningError> {
        let state = self.state.read().unwrap();
        if *self.stop.borrow() || !state.readiness.money_ready {
            return Err(LightningError::NotReady);
        }
        state.backend.clone().ok_or(LightningError::NotReady)
    }

    /// The backend for the gate's local store reads, plus whether money work is
    /// allowed. Sync state does not close these; stopping or no backend does.
    fn store_reader(&self) -> Result<(Arc<dyn LightningProvider>, bool), LightningError> {
        let state = self.state.read().unwrap();
        if *self.stop.borrow() {
            return Err(LightningError::NotReady);
        }
        let backend = state.backend.clone().ok_or(LightningError::NotReady)?;
        Ok((backend, state.readiness.money_ready))
    }
}

impl Drop for RecoveringLightning {
    fn drop(&mut self) {
        // Sender drop also cancels the worker. It owns state, never this wrapper.
        let _ = self.stop.send(true);
    }
}

#[async_trait]
impl LightningProvider for RecoveringLightning {
    fn channel_safety(&self) -> Option<konsensus_core::traits::lightning::ChannelSafetyStatus> {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .and_then(|p| p.channel_safety())
    }

    fn tower_status(&self) -> konsensus_core::tower::TowerStatus {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .map(|p| p.tower_status())
            .unwrap_or_else(|| konsensus_core::tower::TowerStatus {
                error: Some("Lightning backend unavailable; tower coverage unknown".into()),
                ..Default::default()
            })
    }

    fn offline_safety(&self) -> Option<konsensus_core::offline_safety::SharedOfflineSafety> {
        Some(self.offline_safety.clone())
    }

    fn offline_chain_state(&self) -> Option<konsensus_core::offline_safety::OfflineChainState> {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .and_then(|p| p.offline_chain_state())
    }

    fn chain_sync_status(&self) -> Option<konsensus_core::traits::lightning::ChainSyncStatus> {
        // Diagnostics must bypass backend(), which deliberately gates money work.
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .and_then(|p| p.chain_sync_status())
    }

    async fn readiness(&self) -> LightningReadiness {
        self.state.read().unwrap().readiness.clone()
    }
    async fn money_ready(&self) -> bool {
        !*self.stop.borrow() && self.state.read().unwrap().readiness.money_ready
    }
    async fn receive_invoice_capable(&self) -> bool {
        match self.backend() {
            Ok(p) => p.receive_invoice_capable().await,
            Err(_) => false,
        }
    }
    async fn is_available(&self) -> bool {
        self.money_ready().await
    }
    async fn is_payment_capable(&self) -> bool {
        match self.backend() {
            Ok(p) => p.is_payment_capable().await,
            Err(_) => false,
        }
    }
    async fn wallet_sync(&self) -> WalletSync {
        match self.backend() {
            Ok(p) => p.wallet_sync().await,
            Err(_) => WalletSync::NeverSynced,
        }
    }
    fn routing_fee_policy(&self) -> RoutingFeePolicy {
        self.policy
    }
    fn outgoing_payment_updates(&self) -> Option<BoxStream<'static, String>> {
        // Subscribe synchronously to the current ready backend, including after
        // offline startup recovery, so hints during dispatch are not lost. Keep
        // the backend's stream lifetime: when it closes, callers use their timer.
        self.backend().ok()?.outgoing_payment_updates()
    }
    fn liquidity_info(&self) -> LiquidityInfo {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .map(|p| p.liquidity_info())
            .unwrap_or_default()
    }
    fn inbound_keysend_stream_requires_reconciliation(&self) -> bool {
        true
    }
    async fn shutdown(&self) -> Result<(), LightningError> {
        // Serialize shutdown callers through completion, including persistence.
        let mut worker = self.worker.lock().await;
        self.stop.send_replace(true);
        {
            let mut s = self.state.write().unwrap();
            transition(&mut s, "stopped", false);
            s.readiness.retry_after_secs = None;
        }
        if let Some(task) = worker.as_mut() {
            let result = task
                .await
                .map_err(|_| LightningError::Backend("readiness worker failed".into()))?;
            worker.take();
            result?;
        }
        let mut s = self.state.write().unwrap();
        transition(&mut s, "stopped", false);
        s.readiness.retry_after_secs = None;
        Ok(())
    }
    async fn quote_liquidity(
        &self,
        owner: &str,
        gross_msat: u64,
        max_fee_msat: u64,
    ) -> Result<LiquidityQuote, LightningError> {
        let p = self.backend()?;
        p.quote_liquidity(owner, gross_msat, max_fee_msat).await
    }
    fn liquidity_quote(&self, owner: &str, id: &str) -> Result<LiquidityQuote, LightningError> {
        let p = self.backend()?;
        p.liquidity_quote(owner, id)
    }
    async fn accept_liquidity(&self, owner: &str, id: &str) -> Result<Invoice, LightningError> {
        let p = self.backend()?;
        p.accept_liquidity(owner, id).await
    }
    /// Only the payment gate calls this. It reads the local store, so a known
    /// record answers while not ready. An unknown hash stays `NotReady` there.
    async fn is_funding_payment(&self, hash: &str) -> Result<bool, LightningError> {
        let (p, ready) = self.store_reader()?;
        // With no cutoff the gate's read can confirm nothing; do not ask.
        if !ready && p.gate_settlement_cutoff().is_none() {
            return Err(LightningError::NotReady);
        }
        match p.is_funding_payment(hash).await {
            Err(LightningError::PaymentNotFound(_)) if !ready => Err(LightningError::NotReady),
            result => result,
        }
    }
    async fn liquidity_receipt(
        &self,
        hash: &str,
    ) -> Result<Option<LiquidityReceipt>, LightningError> {
        let p = self.backend()?;
        p.liquidity_receipt(hash).await
    }
    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        let p = self.backend()?;
        p.create_invoice(amount_msat, description, expiry_secs)
            .await
    }
    async fn forget_pending_invoice(&self, payment_hash: &str) -> Result<bool, LightningError> {
        let p = self.backend()?;
        p.forget_pending_invoice(payment_hash).await
    }
    async fn purge_expired_pending_invoices(&self, now_unix: u64) -> Result<u32, LightningError> {
        let p = self.backend()?;
        p.purge_expired_pending_invoices(now_unix).await
    }
    async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
        // Listing recorded expiries does not spend. Do it even while the
        // backend is still synchronizing, so a restart still counts them.
        let backend = self.state.read().unwrap().backend.clone();
        match backend {
            Some(backend) => backend.pending_invoice_expiries().await,
            None => Err(LightningError::NotReady),
        }
    }
    async fn create_stateless_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        let p = self.backend()?;
        p.create_stateless_invoice(amount_msat, description, expiry_secs)
            .await
    }
    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        max_fee_msat: u64,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.keysend_with_fee_limit(dest, amount, memo, max_fee_msat)
            .await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.pay_invoice(bolt11).await
    }
    async fn pay_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        max_fee_msat: u64,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.pay_invoice_with_fee_limit(bolt11, max_fee_msat).await
    }
    async fn pay_contact_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        max_fee_msat: u64,
        contact_ln_pubkey: &str,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.pay_contact_invoice_with_fee_limit(bolt11, max_fee_msat, contact_ln_pubkey)
            .await
    }
    async fn pay_anchored_invoice_with_fee_limit(
        &self,
        bolt11: &str,
        max_fee_msat: u64,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.pay_anchored_invoice_with_fee_limit(bolt11, max_fee_msat).await
    }
    async fn get_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.get_payment_status(payment_hash).await
    }
    async fn gate_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        let (p, ready) = self.store_reader()?;
        if ready {
            return p.gate_payment_status(payment_hash).await;
        }
        // While not ready this can only confirm an inbound settlement recorded
        // while the chain view was recent. With no such time on record there is
        // nothing to confirm, so the backend is not asked at all.
        let Some(cutoff) = p.gate_settlement_cutoff() else {
            return Err(LightningError::NotReady);
        };
        match p.gate_payment_status(payment_hash).await {
            Ok(details)
                if details.status == PaymentStatus::Settled
                    && details.direction == PaymentDirection::Incoming
                    && details.timestamp <= cutoff =>
            {
                Ok(details)
            }
            // Any other answer keeps the refusal it has always had.
            Ok(_) | Err(LightningError::PaymentNotFound(_) | LightningError::NotReady) => {
                Err(LightningError::NotReady)
            }
            // A failing backend is a failure, not a sync lapse.
            Err(e) => Err(e),
        }
    }
    async fn verify_payment(&self, payment_hash: &str) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.verify_payment(payment_hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        let p = self.backend()?;
        p.get_balance_msat().await
    }
    async fn get_balance_breakdown(&self) -> Result<WalletBalanceBreakdown, LightningError> {
        let p = self.backend()?;
        p.get_balance_breakdown().await
    }
    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        let p = self.backend()?;
        p.list_payments(limit).await
    }
    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        let p = self.backend()?;
        p.list_channels().await
    }
    async fn keysend(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.keysend(dest_pubkey, amount_msat, memo).await
    }
    async fn keysend_with_binding(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        binding_tlv: &[u8],
    ) -> Result<PaymentDetails, LightningError> {
        let p = self.backend()?;
        p.keysend_with_binding(dest_pubkey, amount_msat, binding_tlv)
            .await
    }
    async fn watch_inbound_keysend(
        &self,
    ) -> Result<BoxStream<'static, InboundPayment>, LightningError> {
        let p = self.backend()?;
        p.watch_inbound_keysend().await
    }
    async fn create_hodl_invoice(
        &self,
        payment_hash: &str,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        let p = self.backend()?;
        p.create_hodl_invoice(payment_hash, amount_msat, description, expiry_secs)
            .await
    }
    async fn settle_hodl_invoice(&self, preimage: &str) -> Result<(), LightningError> {
        let p = self.backend()?;
        p.settle_hodl_invoice(preimage).await
    }
    async fn cancel_hodl_invoice(&self, payment_hash: &str) -> Result<(), LightningError> {
        let p = self.backend()?;
        p.cancel_hodl_invoice(payment_hash).await
    }
    async fn inbound_route_hops(&self) -> Vec<konsensus_core::traits::lightning::RouteHop> {
        let backend = self.state.read().unwrap().backend.clone();
        match backend {
            Some(p) => p.inbound_route_hops().await,
            None => Vec::new(),
        }
    }
    async fn learn_contact_route_hops(
        &self,
        identity: &konsensus_core::types::NodeId,
        proven: Option<&str>,
        hops: &[konsensus_core::traits::lightning::RouteHop],
    ) {
        let mut cached = self.contact_shares.lock().await;
        if let Some(i) = cached.iter().position(|(id, _, _)| id == identity) {
            cached.remove(i);
        }
        if let Some(key) = proven.filter(|_| !hops.is_empty()) {
            if cached.len() == crate::contact_hops::MAX_CONTACTS {
                cached.pop_front();
            }
            cached.push_back((
                *identity,
                key.to_owned(),
                hops.iter()
                    .take(crate::contact_hops::MAX_HOPS_PER_CONTACT)
                    .cloned()
                    .collect(),
            ));
        }
        let backend = self.state.read().unwrap().backend.clone();
        if let Some(p) = backend {
            p.learn_contact_route_hops(identity, proven, hops).await;
        }
    }

    async fn get_node_pubkey(&self) -> Option<String> {
        let backend = self.state.read().unwrap().backend.clone();
        match backend {
            Some(p) => p.get_node_pubkey().await,
            None => None,
        }
    }
    // The starter capability, for test networks only: any other network reads
    // as "no starter" here, whatever the layers above were configured with.
    // None while no backend exists yet. The backend is never rebuilt once
    // constructed, so a starter open always meets the node that claimed it.
    fn starter_network(&self) -> Option<String> {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .and_then(|p| p.starter_network())
            .filter(|network| matches!(network.as_str(), "signet" | "regtest"))
    }
    // Checking a signature moves no money, so like signing it needs a backend
    // but not money readiness: a hub that is still syncing must not call a good
    // starter signature invalid.
    async fn verify_message(
        &self,
        message: &[u8],
        signature: &str,
        pubkey: &str,
    ) -> Result<bool, LightningError> {
        let backend = self.state.read().unwrap().backend.clone();
        match backend {
            Some(p) => p.verify_message(message, signature, pubkey).await,
            None => Err(LightningError::NotReady),
        }
    }
    // The rest of the starter surface is peer and channel work, gated on money
    // readiness like every channel open. Without these the trait defaults would
    // answer for the backend: no peers, no suppression, never ready.
    async fn connect_peer(
        &self,
        pubkey: &str,
        address: &str,
        persist: bool,
    ) -> Result<(), LightningError> {
        self.backend()?.connect_peer(pubkey, address, persist).await
    }
    async fn list_peers(&self) -> Result<Vec<LightningPeer>, LightningError> {
        self.backend()?.list_peers().await
    }
    async fn suppress_peer_address(&self, pubkey: &str) -> Result<(), LightningError> {
        self.backend()?.suppress_peer_address(pubkey).await
    }
    async fn channel_is_ready(&self, id: &str) -> Result<bool, LightningError> {
        self.backend()?.channel_is_ready(id).await
    }
    // Signs with the recovered backend's node key, the key `get_node_pubkey`
    // reports.
    async fn sign_message(&self, message: &[u8]) -> Result<String, LightningError> {
        let backend = self.state.read().unwrap().backend.clone();
        match backend {
            Some(p) => p.sign_message(message).await,
            None => Err(LightningError::PaymentNotDispatched("message signing unavailable while recovering".into())),
        }
    }
    async fn get_funding_address(&self) -> Option<String> {
        match self.backend() {
            Ok(p) => p.get_funding_address().await,
            Err(_) => None,
        }
    }
    async fn send_onchain(
        &self,
        address: &str,
        amount_sats: u64,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        let p = self.backend()?;
        p.send_onchain(address, amount_sats, fee_rate_sat_per_vb)
            .await
    }
    async fn send_onchain_with_options(
        &self,
        address: &str,
        amount_sats: u64,
        options: konsensus_core::traits::lightning::OnchainSendOptions,
    ) -> Result<konsensus_core::traits::lightning::OnchainSend, LightningError> {
        self.backend()?
            .send_onchain_with_options(address, amount_sats, options)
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
        let p = self.backend()?;
        p.open_channel(
            peer_pubkey,
            peer_addr,
            amount_sats,
            announce,
            fee_rate_sat_per_vb,
        )
        .await
    }
    async fn open_channel_with_status(
        &self,
        peer_pubkey: &str,
        peer_addr: &str,
        amount_sats: u64,
        announce: bool,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<konsensus_core::traits::lightning::ChannelOpenResult, LightningError> {
        self.backend()?
            .open_channel_with_status(
                peer_pubkey,
                peer_addr,
                amount_sats,
                announce,
                fee_rate_sat_per_vb,
            )
            .await
    }

    async fn funding_fee_quote(
        &self,
        options: konsensus_core::traits::lightning::FundingOptions,
    ) -> Result<konsensus_core::traits::lightning::FundingFeeEstimate, LightningError> {
        self.backend()?.funding_fee_quote(options).await
    }

    async fn open_channel_with_funding(
        &self,
        peer_pubkey: &str,
        peer_addr: &str,
        amount_sats: u64,
        announce: bool,
        options: konsensus_core::traits::lightning::FundingOptions,
        push_msat: Option<u64>,
    ) -> Result<konsensus_core::traits::lightning::ChannelOpenResult, LightningError> {
        self.backend()?
            .open_channel_with_funding(
                peer_pubkey,
                peer_addr,
                amount_sats,
                announce,
                options,
                push_msat,
            )
            .await
    }

    fn local_spend_diagnostics(&self) -> konsensus_core::traits::lightning::LocalSpendDiagnostics {
        self.state
            .read()
            .unwrap()
            .backend
            .as_ref()
            .map(|p| p.local_spend_diagnostics())
            .unwrap_or_default()
    }

    async fn release_local_spend(&self, txid: &str) -> Result<(), LightningError> {
        // Owner recovery remains available even when money readiness is false.
        let backend = self
            .state
            .read()
            .unwrap()
            .backend
            .clone()
            .ok_or_else(|| LightningError::Backend("wallet backend unavailable".into()))?;
        backend.release_local_spend(txid).await
    }

    async fn close_channel(
        &self,
        channel_id: &str,
        force: bool,
    ) -> Result<Option<String>, LightningError> {
        let p = self.backend()?;
        p.close_channel(channel_id, force).await
    }
}

#[cfg(test)]
#[path = "tests/recovering.rs"]
mod tests;
