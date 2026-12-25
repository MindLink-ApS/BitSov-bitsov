//! Explicitly requested starter grants, for invited boxes and, when the operator
//! says so on a test network, for others within limits of their own. The database
//! claim is the dispatch boundary; a timeout or missing channel never authorizes a retry.
use konsensus_core::{
    traits::lightning::{
        is_funding_fee_cap_refusal, unique_channel_match, FundingOptions, FundingPriority,
        LightningError, LightningProvider,
    },
    NodeId,
};
use konsensus_message::{wire::Frame, NoiseTransport};
use konsensus_storage::{starter::*, ChannelOpenOperation, Storage};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StarterHubConfig {
    pub enabled: bool,
    pub capacity_sats: u64,
    pub push_sats: u64,
    pub funding_priority: FundingPriority,
    pub max_funding_fee_sats: u64,
    pub max_opens_per_day: u32,
    pub max_concurrent_opens: u32,
    pub lifetime_budget_sats: u64,
    pub allow_mainnet: bool,
    /// Also serve a box the hub holds no invite for. Signet and regtest only, and
    /// only behind `admission_mode = "price_open"`, or such a box cannot connect.
    pub admit_without_invite: bool,
    /// How many boxes without an invite are admitted in any 60 minutes.
    pub max_uninvited_opens_per_hour: u32,
    /// After this long a box without an invite no longer holds a concurrency slot.
    pub uninvited_slot_minutes: u32,
}
impl Default for StarterHubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            capacity_sats: 100_000,
            push_sats: 10_000,
            funding_priority: FundingPriority::Economy,
            max_funding_fee_sats: 2_000,
            max_opens_per_day: 20,
            max_concurrent_opens: 8,
            lifetime_budget_sats: 2_000_000,
            allow_mainnet: false,
            admit_without_invite: false,
            max_uninvited_opens_per_hour: 10,
            uninvited_slot_minutes: 10,
        }
    }
}
impl StarterHubConfig {
    pub fn validate(
        &self,
        network: Option<&str>,
        capacity_limit: Option<u64>,
        lockable: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!self.allow_mainnet, "starter_mainnet_not_approved");
        anyhow::ensure!(
            !self.admit_without_invite || matches!(network, Some("signet" | "regtest")),
            "starter_uninvited_network_not_allowed"
        );
        if !self.enabled {
            return Ok(());
        }
        anyhow::ensure!(
            matches!(network, Some("signet" | "regtest")) && capacity_limit.is_some(),
            "starter_network_not_allowed"
        );
        anyhow::ensure!(!lockable, "starter_hub_requires_non_lockable_node");
        anyhow::ensure!(
            self.capacity_sats > 0
                && self.capacity_sats <= 200_000
                && self.capacity_sats <= capacity_limit.unwrap_or(0)
                && self.push_sats <= self.capacity_sats / 2,
            "starter_invalid_sizes"
        );
        anyhow::ensure!(
            self.max_funding_fee_sats > 0
                && self.max_funding_fee_sats <= 2_100_000_000_000_000
                && self.lifetime_budget_sats <= i64::MAX as u64
                && self.max_opens_per_day > 0
                && self.max_concurrent_opens > 0,
            "starter_invalid_caps"
        );
        // An open takes at most two minutes, so five cannot cut off a live one.
        anyhow::ensure!(
            !self.admit_without_invite
                || ((1..=100).contains(&self.max_uninvited_opens_per_hour)
                    && (5..=1440).contains(&self.uninvited_slot_minutes)),
            "starter_invalid_uninvited_limits"
        );
        Ok(())
    }
    fn limits(&self) -> StarterLimits {
        StarterLimits {
            max_opens_per_day: i64::from(self.max_opens_per_day),
            max_concurrent_opens: i64::from(self.max_concurrent_opens),
            lifetime_budget_sats: self.lifetime_budget_sats as i64,
            max_uninvited_opens_per_hour: if self.admit_without_invite {
                i64::from(self.max_uninvited_opens_per_hour)
            } else {
                0
            },
        }
    }
}
pub fn canonical(network: &str, hub: &NodeId, peer: &NodeId, id: Uuid, key: &str) -> String {
    format!("bitsov-starter-v1\n{network}\n{hub}\n{peer}\n{id}\n{key}")
}
/// The way from the session handler to the hub worker.
#[derive(Clone)]
pub struct StarterDoor {
    pub tx: mpsc::Sender<(NodeId, Frame)>,
    /// Pass on requests from connections that are neither invited nor paid.
    pub uninvited: bool,
}
impl StarterDoor {
    /// Boxes without standing never take the second half of the queue, so they
    /// cannot crowd out an invited one.
    pub fn offer(&self, peer: NodeId, frame: Frame, privileged: bool) -> Result<(), &'static str> {
        if !privileged && self.tx.capacity() <= self.tx.max_capacity() / 2 {
            return Err("queue_full");
        }
        self.tx
            .try_send((peer, frame))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => "queue_full",
                mpsc::error::TrySendError::Closed(_) => "worker_unavailable",
            })
    }
}
/// Attempt windows kept for boxes without an invite; ids are free to make.
const MAX_UNINVITED_WINDOWS: usize = 10_000;
pub struct StarterHub {
    pub config: StarterHubConfig,
    pub storage: Arc<dyn Storage>,
    pub lightning: Arc<dyn LightningProvider>,
    pub hub_id: NodeId,
    pub network: String,
    /// Attempt windows survive reconnects and cover failures without a grant row.
    /// Only authenticated Noise peer IDs may be used as keys.
    pub request_windows: Mutex<HashMap<NodeId, i64>>,
}
fn refusal(id: Uuid, reason: &str, retry: Option<i64>, original: Option<String>) -> Frame {
    Frame::StarterStatus {
        request_id: id,
        state: "refused".into(),
        reason: Some(reason.into()),
        retry_after_unix: retry.and_then(|v| v.try_into().ok()),
        original_request_id: original.and_then(|id| id.parse().ok()),
        capacity_sats: None,
        push_sats: None,
        channel_id: None,
        funding_txid: None,
    }
}
fn status(g: &StarterGrant) -> Frame {
    Frame::StarterStatus {
        request_id: g.request_id.parse().expect("validated request UUID"),
        state: match g.state.as_str() {
            "admitted" => "received",
            "resolved" => "opening",
            s => s,
        }
        .into(),
        reason: g.reason.clone(),
        retry_after_unix: g.retry_after_unix.and_then(|v| v.try_into().ok()),
        original_request_id: None,
        capacity_sats: Some(g.capacity_sats as u64),
        push_sats: Some(g.push_sats as u64),
        channel_id: g.channel_id.clone(),
        funding_txid: g.funding_txid.clone(),
    }
}
impl StarterHub {
    fn network_allowed(&self) -> bool {
        self.config.enabled
            && !self.config.allow_mainnet
            && matches!(self.network.as_str(), "signet" | "regtest")
            && self.lightning.starter_network().as_deref() == Some(self.network.as_str())
    }
    /// Reserve before any signature or Lightning work. The lock also prevents
    /// concurrent requests from passing before the first grant is persisted.
    async fn throttle(&self, peer: NodeId, now: i64) -> anyhow::Result<Option<i64>> {
        let mut windows = self.request_windows.lock().await;
        if let Some(last) = windows
            .get(&peer)
            .filter(|last| now < last.saturating_add(600))
        {
            return Ok(Some(last.saturating_add(600)));
        }
        windows.retain(|_, last| now < last.saturating_add(600));
        // Preserve the existing durable window across hub restarts without a
        // migration. Failed signatures have only the process-local window.
        let last = self
            .storage
            .starter_query(StarterQuery::LatestRequester(peer.to_hex()))
            .await?
            .first()
            .map(|g| g.created_at)
            .filter(|last| now < last.saturating_add(600));
        windows.insert(peer, last.unwrap_or(now));
        Ok(last.map(|last| last.saturating_add(600)))
    }
    /// Cheap answer before any signature, Lightning call or new window: when a box
    /// without an invite may ask again, if the hour or the window table is full.
    /// Admission checks the hour again, in one transaction.
    async fn uninvited_wait(&self, peer: NodeId, now: i64) -> anyhow::Result<Option<i64>> {
        let admitted: Vec<i64> = self
            .storage
            .starter_query(StarterQuery::Uninvited {
                since: now - UNINVITED_WINDOW_SECS,
            })
            .await?
            .iter()
            .map(|g| g.created_at)
            .collect();
        if let Some(at) = uninvited_retry(
            &admitted,
            i64::from(self.config.max_uninvited_opens_per_hour),
        ) {
            metrics::counter!("konsensus_starter_uninvited_hour_full_total").increment(1);
            return Ok(Some(at.max(now + 600)));
        }
        let mut windows = self.request_windows.lock().await;
        if windows.len() >= MAX_UNINVITED_WINDOWS && !windows.contains_key(&peer) {
            windows.retain(|_, last| now < last.saturating_add(600));
            if windows.len() >= MAX_UNINVITED_WINDOWS {
                return Ok(Some(now + 600));
            }
        }
        Ok(None)
    }
    /// Lightning stopped being ready after this request opened its window.
    /// Nothing was stored for it, so give the window back and ask for a retry.
    async fn busy(&self, peer: NodeId, id: Uuid, now: i64) -> anyhow::Result<Frame> {
        self.request_windows.lock().await.remove(&peer);
        Ok(refusal(id, "hub_busy", Some(now + 60), None))
    }
    /// `peer` comes from the privileged, authenticated Noise control event,
    /// never from a request field or the claimed Lightning key.
    pub async fn handle(
        &self,
        peer: NodeId,
        frame: Frame,
        time: Option<i64>,
    ) -> anyhow::Result<Frame> {
        let now = time.unwrap_or_else(|| chrono::Utc::now().timestamp());
        let Frame::StarterRequest {
            v,
            request_id,
            network,
            ln_pubkey,
            ln_sig,
        } = frame
        else {
            anyhow::bail!("not a starter request");
        };
        if !self.config.enabled {
            return Ok(refusal(request_id, "starter_disabled", None, None));
        }
        let key = ln_pubkey.to_ascii_lowercase();
        // A replay of a stored grant is a storage read and needs no Lightning,
        // so it is answered before any readiness refusal and before the
        // throttle. A transient refusal here would make the newcomer give up a
        // request the hub may still open. Only an exact match on this Noise
        // identity, its LN key and the hub's network is answered; anything else
        // falls through to the checks below, as if no grant existed.
        if v == 1 && request_id.get_version_num() == 4 && network == self.network {
            if let Some(g) = self
                .storage
                .starter_query(StarterQuery::Request(request_id.to_string()))
                .await?
                .first()
                .filter(|g| {
                    g.requester_node_id == peer.to_hex()
                        && g.ln_pubkey == key
                        && g.network == network
                })
            {
                return Ok(status(g));
            }
        }
        if self.lightning.starter_network().is_none() {
            // A started hub runs embedded Lightning on a test network (startup
            // validation), so no starter network means its backend is not up
            // yet. That is not the newcomer's mistake: ask it to come back.
            // Nothing is stored and no attempt window is opened.
            return Ok(refusal(request_id, "hub_busy", Some(now + 60), None));
        }
        if !self.network_allowed() || network != self.network {
            return Ok(refusal(request_id, "network_mismatch", None, None));
        }
        if v != 1 || request_id.get_version_num() != 4 {
            return Ok(refusal(request_id, "invalid_request", None, None));
        }
        if ln_pubkey.len() != 66 || ln_sig.len() > 1024 {
            return Ok(refusal(request_id, "ln_signature_invalid", None, None));
        }
        if !self.lightning.money_ready().await {
            // The backend exists but is still synchronizing, so channel and peer
            // reads would fail after the window opened. Same answer as no backend.
            return Ok(refusal(request_id, "hub_busy", Some(now + 60), None));
        }
        let invite = self
            .storage
            .find_pending_invite_for_invitee(peer.as_bytes())
            .await?
            .filter(|i| i.expiry_unix > now as u64);
        let wait = if invite.is_none() && self.config.admit_without_invite {
            self.uninvited_wait(peer, now).await?
        } else {
            None
        };
        let retry = match wait {
            Some(wait) => Some(wait),
            None => self.throttle(peer, now).await?,
        };
        if let Some(g) = self
            .storage
            .starter_query(StarterQuery::Request(request_id.to_string()))
            .await?
            .first()
        {
            if g.requester_node_id != peer.to_hex() || g.ln_pubkey != key || g.network != network {
                return Ok(refusal(request_id, "operation_mismatch", None, None));
            }
            // A grant stored after the read above (a concurrent request with
            // the same UUID). Same rule: a read, never another open.
            return Ok(status(g));
        }
        if let Some(retry) = retry {
            // A delayed ancestor may have been admitted just before the final
            // newcomer retry. Permit read-only adoption without spending another
            // successor or repeating crypto/Lightning work. Identity queries
            // match peer OR key, so require BOTH plus the network before reply.
            let original = self
                .storage
                .starter_query(StarterQuery::Identity {
                    requester: peer.to_hex(),
                    ln_pubkey: key.clone(),
                })
                .await?
                .first()
                .filter(|g| {
                    g.requester_node_id == peer.to_hex()
                        && g.ln_pubkey == key
                        && g.network == network
                })
                .map(|g| g.request_id.clone());
            let (reason, retry) = if original.is_some() {
                ("already_served", None)
            } else {
                ("rate_limited", Some(retry))
            };
            // Never persist these replies or slide the attempt window.
            metrics::counter!("konsensus_starter_requests_total", "result"=>"refused").increment(1);
            metrics::counter!("konsensus_starter_refusals_total", "reason"=>reason).increment(1);
            return Ok(refusal(request_id, reason, retry, original));
        }
        if !self
            .lightning
            .verify_message(
                canonical(&network, &self.hub_id, &peer, request_id, &ln_pubkey).as_bytes(),
                &ln_sig,
                &ln_pubkey,
            )
            .await
            .unwrap_or(false)
        {
            return Ok(refusal(request_id, "ln_signature_invalid", None, None));
        }
        if let Some(g) = self
            .storage
            .starter_query(StarterQuery::Identity {
                requester: peer.to_hex(),
                ln_pubkey: key.clone(),
            })
            .await?
            .first()
        {
            return Ok(refusal(
                request_id,
                "already_served",
                None,
                Some(g.request_id.clone()),
            ));
        }
        let invite_id = match &invite {
            Some(invite) => invite.id.to_string(),
            None if self.config.admit_without_invite => UNINVITED.into(),
            None => return Ok(refusal(request_id, "not_invited", None, None)),
        };
        let mut grant = StarterGrant::new(
            request_id.to_string(),
            peer.to_hex(),
            key.clone(),
            network,
            invite_id,
            self.config.capacity_sats as i64,
            self.config.push_sats as i64,
            now,
        );
        let channels = match self.lightning.list_channels().await {
            Err(LightningError::NotReady) => return self.busy(peer, request_id, now).await,
            channels => channels?,
        };
        let onb5 = self
            .storage
            .starter_has_served_invite(peer.as_bytes())
            .await?;
        let mut deny = if onb5
            || channels
                .iter()
                .any(|c| c.peer_pubkey.eq_ignore_ascii_case(&key))
        {
            Some(("already_served", None))
        } else {
            None
        };
        if deny.is_none() {
            let peers = match self.lightning.list_peers().await {
                Err(LightningError::NotReady) => return self.busy(peer, request_id, now).await,
                peers => peers?,
            };
            if !peers
                .iter()
                .any(|p| p.connected && p.pubkey.eq_ignore_ascii_case(&key))
            {
                deny = Some(("ln_peer_not_connected", Some(now + 600)));
            }
        }
        let required = self.config.capacity_sats + self.config.max_funding_fee_sats + 25_000;
        if deny.is_none() {
            if !self.lightning.money_ready().await {
                return self.busy(peer, request_id, now).await;
            }
            let balance = match self.lightning.get_balance_breakdown().await {
                Err(LightningError::NotReady) => return self.busy(peer, request_id, now).await,
                balance => balance?,
            };
            if balance.onchain_spendable_sats.is_none_or(|v| v < required) {
                deny = Some(("hub_insufficient_funds", Some(now + 3600)));
            }
        }
        if deny.is_none() {
            if let Some(safety) = self.lightning.channel_safety() {
                let total = channels
                    .iter()
                    .try_fold(0u64, |n, c| n.checked_add(c.capacity_msat / 1000));
                if grant.capacity_sats as u64 > safety.limits.max_channel_capacity_sats
                    || total
                        .and_then(|n| n.checked_add(grant.capacity_sats as u64))
                        .is_none_or(|n| n > safety.limits.max_total_channel_capacity_sats)
                {
                    deny = Some(("hub_capacity", None));
                }
            }
        }
        if let Some((reason, retry)) = deny {
            grant.state = "refused".into();
            grant.reason = Some(reason.into());
            grant.retry_after_unix = retry;
        }
        let out = self
            .storage
            .starter_update(
                StarterUpdate::Admit {
                    grant,
                    limits: self.config.limits(),
                },
                time,
            )
            .await?;
        metrics::counter!("konsensus_starter_requests_total","result"=>if out.reason.is_some(){"refused"}else{"admitted"}).increment(1);
        if let Some(ref reason) = out.reason {
            metrics::counter!("konsensus_starter_refusals_total","reason"=>reason.clone())
                .increment(1);
        }
        Ok(match out.grant {
            Some(g) => status(&g),
            None => refusal(
                request_id,
                out.reason.as_deref().unwrap_or("already_served"),
                out.retry_after_unix,
                out.original_request_id,
            ),
        })
    }
    pub async fn tick(&self, time: Option<i64>) -> anyhow::Result<()> {
        let now = time.unwrap_or_else(|| chrono::Utc::now().timestamp());
        self.storage
            .starter_update(StarterUpdate::Rebuild, time)
            .await?;
        // Dispatch runs in this same task, so no open is in progress here.
        self.storage
            .starter_update(
                StarterUpdate::ExpireUninvited {
                    max_age_secs: i64::from(self.config.uninvited_slot_minutes.max(5)) * 60,
                    allowed: self.config.admit_without_invite,
                },
                time,
            )
            .await?;
        let mut after = String::new();
        loop {
            let grants = self
                .storage
                .starter_query(StarterQuery::Work { after })
                .await?;
            if grants.is_empty() {
                break;
            }
            after = grants.last().expect("nonempty page").request_id.clone();
            for g in grants {
                let result: anyhow::Result<()> = async {
                    if matches!(g.state.as_str(), "opening" | "resolved") {
                        self.reconcile(&g, time).await?;
                    } else if g.state == "admitted" {
                        self.dispatch(&g, time).await?;
                    }
                    // Repair invite bookkeeping if ready committed before a crash.
                    if g.state == "ready" && !g.uninvited() {
                        self.storage
                            .mark_invite_accepted(&g.invite_id.parse()?, now as u64)
                            .await?;
                    }
                    Ok(())
                }
                .await;
                if result.is_err() {
                    // An individual failure must not starve recovery of other grants.
                    // Backend errors may contain peer addresses: log fixed text only.
                    tracing::warn!(request_id=%g.request_id, "starter grant reconciliation unavailable; reservation retained");
                }
            }
        }
        let c = self.storage.starter_counters().await?;
        metrics::gauge!("konsensus_starter_capital_committed_sats").set(c.committed_sats as f64);
        Ok(())
    }
    async fn dispatch(&self, g: &StarterGrant, time: Option<i64>) -> anyhow::Result<()> {
        // Validate even while offline: an expired admission must not reserve
        // capital forever. Storage proves no operation exists before releasing it.
        let checked = self
            .storage
            .starter_update(
                StarterUpdate::CancelInvalidInvite {
                    id: g.request_id.clone(),
                },
                time,
            )
            .await?;
        if checked.grant.is_none_or(|grant| grant.state != "admitted") {
            return Ok(());
        }
        if !self.network_allowed()
            || g.network != self.network
            || !self.lightning.money_ready().await
        {
            return Ok(());
        }
        let peers = self.lightning.list_peers().await?;
        let Some(peer) = peers
            .iter()
            .find(|p| p.connected && p.pubkey.eq_ignore_ascii_case(&g.ln_pubkey))
        else {
            return Ok(());
        };
        // Removing an old stored address and pinning its suppression precedes any
        // open. Failure here cannot leak the observed address through PeerInfo.
        self.lightning.suppress_peer_address(&g.ln_pubkey).await?;
        let request = serde_json::to_vec(
            &serde_json::json!({"peer_pubkey":g.ln_pubkey,"amount_sats":g.capacity_sats,"push_sats":g.push_sats,"announce":false}),
        )?;
        let operation = ChannelOpenOperation::pending(
            g.request_id.clone(),
            blake3::hash(&request).to_hex().to_string(),
            request,
        );
        let out = self
            .storage
            .starter_update(
                StarterUpdate::Claim {
                    id: g.request_id.clone(),
                    operation,
                },
                time,
            )
            .await?;
        if !out.claimed {
            return Ok(());
        }
        let claimed = out.grant.expect("successful claim returns grant");
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            self.lightning.open_channel_with_funding(
                &claimed.ln_pubkey,
                &peer.address,
                claimed.capacity_sats as u64,
                false,
                FundingOptions {
                    priority: self.config.funding_priority,
                    max_funding_fee_sats: Some(self.config.max_funding_fee_sats),
                    ..Default::default()
                },
                Some(claimed.push_sats as u64 * 1000),
            ),
        )
        .await;
        match result {
            Ok(Ok(opened)) => {
                let result = serde_json::to_vec(&opened)?;
                self.storage
                    .resolve_channel_open_operation(&g.request_id, "opened", Some(&result), None)
                    .await?;
                self.storage
                    .starter_update(
                        StarterUpdate::Observe {
                            id: g.request_id.clone(),
                            channel_id: opened.channel_id,
                            user_channel_id: opened.user_channel_id,
                            funding_txid: opened.funding_txid,
                            ready: false,
                        },
                        time,
                    )
                    .await?;
                metrics::counter!("konsensus_starter_opens_total").increment(1);
            }
            Ok(Err(LightningError::PaymentNotDispatched(reason))) => {
                let fee = is_funding_fee_cap_refusal(&reason);
                self.storage
                    .starter_update(
                        StarterUpdate::NonDispatch {
                            id: g.request_id.clone(),
                            reason: if fee { "fee_too_high" } else { "open_failed" }.into(),
                            terminal: fee || claimed.attempts >= 3,
                        },
                        time,
                    )
                    .await?;
            }
            _ => { /* Uncertain: retain pending operation and every reservation. */ }
        }
        Ok(())
    }
    async fn reconcile(&self, g: &StarterGrant, time: Option<i64>) -> anyhow::Result<()> {
        let now = time.unwrap_or_else(|| chrono::Utc::now().timestamp());
        let channels = self.lightning.list_channels().await?;
        let matched = if g.channel_id.is_some() || g.user_channel_id.is_some() {
            channels.iter().find(|c| {
                c.peer_pubkey.eq_ignore_ascii_case(&g.ln_pubkey)
                    && c.capacity_msat == g.capacity_sats as u64 * 1000
                    && (g.channel_id.as_ref() == Some(&c.channel_id)
                        || g.user_channel_id
                            .as_ref()
                            .is_some_and(|id| c.user_channel_id.as_ref() == Some(id)))
            })
        } else {
            unique_channel_match(&channels, &g.ln_pubkey, g.capacity_sats as u64)
        };
        let op = self
            .storage
            .get_channel_open_operation(&g.open_operation_id)
            .await?;
        if let Some(c) = matched {
            // Read persisted readiness even for an opened/uncertain operation.
            // The LDK event may already have been acknowledged before a crash.
            let ready = self.lightning.channel_is_ready(&c.channel_id).await?;
            let txid = c
                .funding_txo
                .as_deref()
                .and_then(|v| v.split_once(':'))
                .map(|(v, _)| v.to_owned());
            self.storage
                .starter_update(
                    StarterUpdate::Observe {
                        id: g.request_id.clone(),
                        channel_id: c.channel_id.clone(),
                        user_channel_id: c.user_channel_id.clone(),
                        funding_txid: txid,
                        ready,
                    },
                    time,
                )
                .await?;
            if let Some(op) = op {
                if op.state == "pending" {
                    self.storage
                        .resolve_channel_open_operation(
                            &g.request_id,
                            "opened",
                            Some(&serde_json::to_vec(c)?),
                            None,
                        )
                        .await?;
                }
            }
            if ready {
                if !g.uninvited() {
                    self.storage
                        .mark_invite_accepted(&g.invite_id.parse()?, now as u64)
                        .await?;
                }
                metrics::counter!("konsensus_starter_gift_sats_total")
                    .increment(g.push_sats as u64);
            }
        } else if let Some(op) = op {
            if now.saturating_mul(1000) - op.created_at >= 600_000
                && matches!(op.state.as_str(), "pending" | "opened")
            {
                self.storage
                    .starter_update(
                        StarterUpdate::MarkUncertain {
                            id: g.request_id.clone(),
                        },
                        time,
                    )
                    .await?;
                metrics::counter!("konsensus_starter_uncertain_opens").increment(1);
                tracing::warn!(request_id=%g.request_id,node_id=%g.requester_node_id,"starter open uncertain; operator resolution required");
            }
        }
        Ok(())
    }
}
pub async fn run(
    hub: StarterHub,
    transport: Arc<NoiseTransport>,
    mut rx: mpsc::Receiver<(NodeId, Frame)>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            _=shutdown.changed()=>break,
            Some((peer,frame))=rx.recv()=>{
                match hub.handle(peer,frame,None).await {
                    Ok(frame)=>{let _=transport.enqueue_control_frame(&peer,&frame).await;},
                    Err(_)=>tracing::warn!("starter admission unavailable; request may be replayed"),
                }
            }
            _=interval.tick()=>{
                let now=chrono::Utc::now().timestamp();
                if hub.tick(None).await.is_err(){tracing::warn!("starter reconciliation unavailable; reservations retained");}
                let mut after=(i64::MIN,String::new());
                while let Ok(grants)=hub.storage.starter_query(StarterQuery::Recent { since: now-15, after }).await {
                    let Some(last)=grants.last() else {break;};
                    after=(last.updated_at,last.request_id.clone());
                    for g in &grants {
                        if let Ok(peer)=NodeId::from_hex(&g.requester_node_id) {let _=transport.enqueue_control_frame(&peer,&status(g)).await;}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "starter_hub_tests.rs"]
mod tests;
