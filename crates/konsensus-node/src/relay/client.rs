//! Recipient registration, periodic pull, deletion acknowledgments and restart state.
use crate::config::RelayConfig;
use konsensus_api::{handlers::messages::relay_control, AppState};
use konsensus_core::{
    kind,
    relay_client::{BindingStatus, ClientSnapshot, RelayPointer},
    NodeId,
};
use konsensus_message::wire::Frame;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

fn now_ms() -> u64 {
    konsensus_api::calls::now_ms()
}

pub(crate) async fn configure(
    state: &AppState,
    config: &RelayConfig,
    directory: &Path,
) -> anyhow::Result<()> {
    let client = &state.session_manager.relay_client;
    if !config.client_enabled {
        return Ok(());
    }
    state.storage.init_relay_client().await?;
    let path = directory.join("relay-client.json");
    if path.exists() {
        let bytes = std::fs::read(&path)?;
        anyhow::ensure!(
            bytes.len() <= 2 * 1024 * 1024,
            "relay client state is oversized"
        );
        let snapshot: ClientSnapshot = serde_json::from_slice(&bytes)?;
        client.with_state(|s| s.restore(snapshot));
    }
    let relay = config
        .client_relay
        .as_deref()
        .map(NodeId::from_hex)
        .transpose()?;
    client.with_state(|s| {
        s.enabled = true;
        if s.own
            .as_ref()
            .is_some_and(|b| Some(b.pointer.relay) != relay)
        {
            s.close_binding(now_ms() / 1000);
        }
        if let Some(relay) = relay {
            if s.own.is_none() {
                let pointer = RelayPointer::sign(&state.identity, relay, rand::random());
                s.open_binding(pointer, 3600);
            }
        }
    });
    let valid = client.with_state(|s| {
        s.own.as_ref().is_none_or(|b| {
            b.pointer.verify(state.identity.node_id())
                && (1800..=86_400).contains(&b.ttl_max_secs)
                && b.quota_bytes <= 16 * 1024 * 1024
        })
    });
    anyhow::ensure!(valid, "relay client binding state is invalid");
    persist(state, &path)?;
    Ok(())
}

fn persist(state: &AppState, path: &Path) -> anyhow::Result<()> {
    let bytes = state
        .session_manager
        .relay_client
        .with_state(|s| serde_json::to_vec(&s.snapshot()))?;
    if std::fs::read(path).ok().as_deref() == Some(&bytes) {
        return Ok(());
    }
    let pending = path.with_extension("json.pending");
    std::fs::write(&pending, bytes)?;
    std::fs::rename(pending, path)?;
    Ok(())
}

async fn price(state: &AppState, relay: &NodeId, kind: u16) -> anyhow::Result<u64> {
    if let Some(price) = state
        .peer_prices
        .get_discounted_peer_price(relay, kind)
        .await
    {
        return Ok(price.max(1000));
    }
    Ok(state.pricing.get_price_msat(kind).await?.max(1000))
}

async fn send(
    state: &Arc<AppState>,
    relay: NodeId,
    kind: u16,
    body: serde_json::Value,
) -> Result<konsensus_core::relay_client::RelayReply, String> {
    let price = price(state, &relay, kind)
        .await
        .map_err(|e| e.to_string())?;
    relay_control(
        state,
        relay,
        kind,
        serde_json::to_vec(&body).map_err(|e| e.to_string())?,
        price,
        None,
        format!("relay-control:{}", uuid::Uuid::new_v4()),
    )
    .await
    .map_err(|e| e.to_string())
}

pub(crate) async fn run(
    state: Arc<AppState>,
    directory: PathBuf,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if !state.session_manager.relay_client.enabled() {
        return;
    }
    let path = directory.join("relay-client.json");
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut generation = None;
    let mut next_drain = tokio::time::Instant::now();
    let mut full_batch = false;
    let mut next_refresh = tokio::time::Instant::now();
    let mut next_register = tokio::time::Instant::now();
    let mut next_ack = tokio::time::Instant::now();
    loop {
        tokio::select! { _ = shutdown.changed() => break, _ = tick.tick() => {} }
        let result = async {
            let client = &state.session_manager.relay_client;
            let contacts: std::collections::HashSet<_> = state.peer_registry.read().await.all().iter().map(|p| p.node_id).collect();
            client.with_state(|s| s.pointers.retain(|peer, _| contacts.contains(peer)));
            let acknowledgments = client.with_state(|s| s.pending_acks.clone());
            for (peer, id) in acknowledgments {
                if !state.transport.is_connected(&peer).await { continue; }
                let frame = Frame::MessageAck { id, duplicate: false, paid_until_ms: None, relay: None };
                if state.transport.send_raw_frame(&peer, &frame.to_bytes()?).await.is_ok() {
                    client.with_state(|s| s.pending_acks.retain(|entry| *entry != (peer, id)));
                }
            }
            let Some(mut binding) = client.with_state(|s| s.own.clone()) else { return Ok::<(), anyhow::Error>(()); };
            let relay = binding.pointer.relay;
            let current = state.transport.connected_since(&relay).await;
            if current.is_none() { generation = None; return Ok(()); }
            if current != generation {
                generation = current;
                next_drain = tokio::time::Instant::now();
                next_register = next_drain;
                next_ack = next_drain;
                client.with_state(|s| s.retain_connection(&relay, current.expect("connected relay")));
            }
            if !state.transport.peer_info(&relay).await.is_some_and(|info| konsensus_core::relay_client::supports_status(&info.capabilities)) { return Ok(()); }
            // Register only with a settled contact whose session and key are known.
            if !state.session_manager.can_send(&relay).await { return Ok(()); }
            let accepted = client.with_state(|s| s.accepted.clone());
            if !accepted.is_empty() && tokio::time::Instant::now() >= next_ack {
                next_ack = tokio::time::Instant::now() + Duration::from_secs(600);
                let batch: Vec<_> = accepted.into_iter().take(64).collect();
                match send(&state, relay, kind::KIND_RELAY_ACK, serde_json::json!({"message_ids": batch})).await {
                    Ok(_) => {
                        client.with_state(|s| s.accepted.retain(|id| !batch.contains(id)));
                        next_ack = tokio::time::Instant::now();
                        if full_batch { next_drain = tokio::time::Instant::now(); }
                    },
                    Err(error) => {
                        if error.contains("BindingNotFound") {
                            client.with_state(|s| { if let Some(b) = &mut s.own { b.registered = false; } });
                            binding.registered = false;
                        }
                        tracing::warn!(%error, "relay deletion acknowledgment deferred");
                    }
                }
            }
            if !binding.registered {
                if tokio::time::Instant::now() < next_register { return Ok(()); }
                next_register = tokio::time::Instant::now() + Duration::from_secs(600);
                let status = BindingStatus::sign(&state.identity, &binding.pointer, binding.ttl_max_secs, binding.quota_bytes, 0, now_ms()/1000);
                let body = serde_json::json!({"binding_id":binding.pointer.binding_id, "quota_bytes":binding.quota_bytes,
                    "ttl_max_secs":binding.ttl_max_secs, "depositor_whitelist_root":vec![0u8;32], "created_at":now_ms()/1000,"status":status});
                send(&state, relay, kind::KIND_RELAY_REGISTER, body).await.map_err(anyhow::Error::msg)?;
                client.with_state(|s| { if let Some(b) = &mut s.own { b.registered = true; } });
                binding.registered = true;
                persist(&state, &path)?;
            }
            let pulling = client.with_state(|s| s.drain_open(now_ms()));
            if (!pulling && tokio::time::Instant::now() >= next_drain)
                || (pulling && tokio::time::Instant::now() >= next_refresh) {
                let status = BindingStatus::sign(&state.identity, &binding.pointer, binding.ttl_max_secs, binding.quota_bytes, binding.held_bytes, now_ms()/1000);
                next_drain = tokio::time::Instant::now() + Duration::from_secs(600);
                next_refresh = next_drain;
                let reply = send(&state, relay, kind::KIND_RELAY_DRAIN, serde_json::json!({"max":if pulling {0} else {64},"status":status})).await;
                match reply {
                    Ok(reply) => { if !pulling { full_batch = reply.item_count == Some(64); } },
                    Err(error) => {
                        if error.contains("relay_no_binding") { client.with_state(|s| { if let Some(b) = &mut s.own { b.registered = false; } }); }
                        tracing::warn!(%error, "relay drain deferred");
                    }
                }
            }
            Ok(())
        }.await;
        if let Err(error) = result {
            tracing::warn!(%error, "relay client work deferred");
        }
        if let Err(error) = persist(&state, &path) {
            tracing::warn!(%error, "relay client state save deferred");
        }
    }
    if let Err(error) = persist(&state, &path) {
        tracing::warn!(%error, "relay client final state save deferred");
    }
}
