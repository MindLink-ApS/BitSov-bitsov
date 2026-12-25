//! Offline port of LDK do_test_forming_justice_tx_from_monitor_updates.
use super::*;
use lightning::ln::functional_test_utils::*;
use lightning::sign::SignerProvider;
use lightning::util::test_utils::TestPersister;
use lightning_persister::fs_store::FilesystemStore;

fn hook(path: &std::path::Path, script: ScriptBuf) -> TowerPersister<TestPersister> {
    TowerPersister::new(
        TestPersister::new(),
        Some(Arc::new(TowerClient::new(Arc::new(FilesystemStore::new(
            path.into(),
        ))))),
        Arc::new(|| 1000),
        Arc::new(move || Ok(script.clone())),
    )
}

// Swap the entire decorator/client at a crash boundary while the in-memory peer harness lives on.
struct Restartable(Mutex<TowerPersister<TestPersister>>);
impl<S: EcdsaChannelSigner> Persist<S> for Restartable {
    fn persist_new_channel(
        &self,
        n: MonitorName,
        m: &ChannelMonitor<S>,
    ) -> ChannelMonitorUpdateStatus {
        self.0.lock().unwrap().persist_new_channel(n, m)
    }
    fn update_persisted_channel(
        &self,
        n: MonitorName,
        u: Option<&ChannelMonitorUpdate>,
        m: &ChannelMonitor<S>,
    ) -> ChannelMonitorUpdateStatus {
        self.0.lock().unwrap().update_persisted_channel(n, u, m)
    }
    fn archive_persisted_channel(&self, n: MonitorName) {
        <TowerPersister<TestPersister> as Persist<S>>::archive_persisted_channel(
            &self.0.lock().unwrap(),
            n,
        );
    }
}
impl Restartable {
    fn candidates(&self, id: ChannelId) -> Vec<JusticeCandidate> {
        self.0
            .lock()
            .unwrap()
            .client
            .as_ref()
            .unwrap()
            .pending_candidates(id)
            .unwrap()
    }
}

fn forming_justice(initial: bool, restart: bool, anchors: bool) {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let cfg = create_chanmon_cfgs(2);
    let scripts: Vec<_> = cfg
        .iter()
        .map(|c| c.keys_manager.get_destination_script([0; 32]).unwrap())
        .collect();
    let persisters = [
        Restartable(Mutex::new(hook(dirs[0].path(), scripts[0].clone()))),
        Restartable(Mutex::new(hook(dirs[1].path(), scripts[1].clone()))),
    ];
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let mut config = test_default_channel_config();
    config.manually_accept_inbound_channels = anchors;
    config
        .channel_handshake_config
        .negotiate_anchors_zero_fee_htlc_tx = anchors;
    let managers = create_node_chanmgrs(2, &configs, &[Some(config.clone()), Some(config)]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, channel_id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let initial_other =
        lightning::get_local_commitment_txn!(nodes[1], channel_id)[0].compute_txid();
    if !initial {
        send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    }
    let revoked = lightning::get_local_commitment_txn!(nodes[0], channel_id).remove(0);
    assert!(persisters[1]
        .candidates(channel_id)
        .iter()
        .all(|c| c.ladder[0].input[0].previous_output.txid != revoked.compute_txid()));
    if restart {
        let restored = hook(dirs[1].path(), ScriptBuf::new());
        let bytes = restored
            .client
            .as_ref()
            .unwrap()
            .store
            .read("tower", "pending", &channel_id.to_string())
            .unwrap();
        let state: PendingChannel = decode(&bytes).unwrap();
        assert!(
            state
                .pending
                .iter()
                .any(|c| c.candidate.ladder[0].input[0].previous_output.txid
                    == revoked.compute_txid())
        );
        *persisters[1].0.lock().unwrap() = restored;
        // Match builder startup: persist the reloaded monitor before later revocations arrive.
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(channel_id)
            .unwrap();
        assert_eq!(
            persisters[1].persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let candidates = persisters[1].candidates(channel_id);
    let candidate = candidates
        .iter()
        .find(|c| c.ladder[0].input[0].previous_output.txid == revoked.compute_txid())
        .unwrap();
    assert_eq!(candidate.channel_id, channel_id);
    assert_eq!(candidate.ladder.len(), 3);
    let mut prev_fee = 0;
    for tx in &candidate.ladder {
        lightning::check_spends!(tx, revoked);
        assert_eq!(tx.output[0].script_pubkey, scripts[1]);
        let fee = candidate.value - tx.output[0].value.to_sat();
        assert!(fee > prev_fee && fee <= candidate.value / 2);
        prev_fee = fee;
    }
    // The unfunded peer's initial to_local was dust: no justice candidate for it.
    assert!(persisters[0]
        .candidates(channel_id)
        .iter()
        .all(|c| c.ladder[0].input[0].previous_output.txid != initial_other));
    // Re-open all queue state from disk, independent of the original client.
    let restored = hook(dirs[1].path(), ScriptBuf::new());
    assert_eq!(
        restored
            .client
            .as_ref()
            .unwrap()
            .pending_candidates(channel_id)
            .unwrap(),
        candidates
    );
    // Complete the upstream functional-test port using only simulated blocks.
    if !anchors {
        let justice = &candidate.ladder[0];
        mine_transactions(&nodes[1], &[&revoked, justice]);
        mine_transactions(&nodes[0], &[&revoked, justice]);
        get_announce_close_broadcast_events(&nodes, 1, 0);
        for (index, peer) in [(1, 0), (0, 1)] {
            check_added_monitors(&nodes[index], 1);
            check_closed_event(
                &nodes[index],
                1,
                lightning::events::ClosureReason::CommitmentTxConfirmed,
                false,
                &[nodes[peer].node.get_our_node_id()],
                100_000,
            );
        }
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(channel_id)
            .unwrap();
        let total: u64 = monitor
            .get_claimable_balances()
            .iter()
            .map(|balance| match balance {
                lightning::chain::channelmonitor::Balance::ClaimableAwaitingConfirmations {
                    amount_satoshis,
                    ..
                } => *amount_satoshis,
                _ => panic!("unexpected claim balance"),
            })
            .sum();
        let original_balance = if initial {
            0
        } else {
            revoked.output[0].value.to_sat()
        };
        assert_eq!(total, original_balance + justice.output[0].value.to_sat());
    }
}

#[test]
fn initial_commitment_justice_and_below_dust() {
    forming_justice(true, false, false);
}
#[test]
fn later_commitment_justice_and_below_dust() {
    forming_justice(false, false, false);
}

#[test]
fn restart_mid_queue_keeps_initial_pending() {
    forming_justice(true, true, false);
}
#[test]
fn restart_mid_queue_keeps_later_pending_with_anchors() {
    forming_justice(false, true, true);
}

#[test]
fn inbound_splice_retires_dead_head_and_restart_signs_later_justice() {
    inbound_splice_retirement(false);
}

#[test]
fn retirement_ahead_of_durable_monitor_restores_head_on_rollback() {
    inbound_splice_retirement(true);
}

fn inbound_splice_retirement(rollback: bool) {
    use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
    use lightning::ln::funding::SpliceContribution;
    use lightning::ln::splicing_tests::{lock_splice_after_blocks, splice_channel};

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let cfg = create_chanmon_cfgs(2);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let persisters = [
        Restartable(Mutex::new(hook(dirs[0].path(), script.clone()))),
        Restartable(Mutex::new(hook(dirs[1].path(), script))),
    ];
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let before = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    let monitor_bytes = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap()
        .encode();
    let splice = splice_channel(
        &nodes[0],
        &nodes[1],
        id,
        SpliceContribution::SpliceOut {
            outputs: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: cfg[0].keys_manager.get_destination_script([0; 32]).unwrap(),
            }],
        },
    );
    mine_transaction(&nodes[0], &splice);
    mine_transaction(&nodes[1], &splice);
    lock_splice_after_blocks(&nodes[0], &nodes[1], ANTI_REORG_DELAY - 1);
    // The acceptor now cannot sign the old funding scope, even after its secret arrives.
    let client = persisters[1]
        .0
        .lock()
        .unwrap()
        .client
        .as_ref()
        .unwrap()
        .clone();
    let state: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    assert!(state
        .retired_funding
        .contains(&before.input[0].previous_output));
    assert!(!state
        .pending
        .iter()
        .any(|p| candidate_key(&p.candidate) == before.compute_txid().to_string()));
    let retired_key = before.compute_txid().to_string();
    let retired_bytes = client
        .store
        .read("tower_retired", &id.to_string(), &retired_key)
        .unwrap();
    let retired: RetiredCandidate = decode(&retired_bytes).unwrap();
    assert_eq!(retired.reason, "funding retired by splice");
    assert_eq!(
        retired.pending.funding_outpoint,
        Some(before.input[0].previous_output)
    );
    assert!(retired
        .pending
        .candidate
        .ladder
        .iter()
        .all(|tx| tx.input[0].witness.is_empty()));
    if rollback {
        use lightning::util::ser::ReadableArgs;
        use lightning::util::test_channel_signer::TestChannelSigner;
        let (_, monitor) = <(bitcoin::BlockHash, ChannelMonitor<TestChannelSigner>)>::read(
            &mut io::Cursor::new(&monitor_bytes),
            (nodes[1].keys_manager, nodes[1].keys_manager),
        )
        .unwrap();
        let dequeued = state.encode();
        // Keep the post-dequeue journal. Neither startup nor the next secret update
        // is required to redeliver the archived commitment's original update.
        for same_id in [false, true] {
            let mut state: PendingChannel = decode(&dequeued).unwrap();
            if same_id {
                state.funding.as_mut().unwrap().1 = monitor.get_latest_update_id();
            }
            client
                .store
                .write("tower", "pending", &id.to_string(), state.encode())
                .unwrap();
            let restored = hook(dirs[1].path(), ScriptBuf::new());
            assert_eq!(
                restored.persist_new_channel(monitor.persistence_key(), &monitor),
                ChannelMonitorUpdateStatus::Completed
            );
            let recovered: PendingChannel = decode(
                &client
                    .store
                    .read("tower", "pending", &id.to_string())
                    .unwrap(),
            )
            .unwrap();
            assert!(recovered.retired_funding.is_empty());
            let head = recovered
                .pending
                .iter()
                .find(|p| candidate_key(&p.candidate) == retired_key)
                .expect("invalidated retirement must restore the archived head without redelivery");
            assert_eq!(head.observed_update_id, retired.pending.observed_update_id);
            assert_eq!(head.candidate, retired.pending.candidate);
            assert!(recovered
                .pending
                .iter()
                .all(|p| p.observed_update_id <= monitor.get_latest_update_id()));
        }
        return;
    }
    let after = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    assert_ne!(
        before.input[0].previous_output,
        after.input[0].previous_output
    );
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let candidates = client.pending_candidates(id).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| candidate_key(c) == after.compute_txid().to_string())
        .expect("pre-splice head must not block post-splice justice");
    for tx in &candidate.ladder {
        lightning::check_spends!(tx, after);
    }
    assert!(candidates.iter().all(|c| candidate_key(c) != retired_key));
    // A fresh client must not resurrect retired heads, even on update redelivery.
    let mut restored = hook(dirs[1].path(), ScriptBuf::new());
    let replay_store = Arc::new(FailStore {
        store: FilesystemStore::new(dirs[1].path().into()),
        writes_until_failure: usize::MAX.into(),
    });
    restored.client = Some(Arc::new(TowerClient::new(replay_store.clone())));
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            restored.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        let updates = nodes[1].chain_monitor.monitor_updates.lock().unwrap();
        for update in updates.get(&id).unwrap() {
            // Only the normal journal write is needed. Re-enqueueing and retiring
            // a head again would attempt a second write and fail this replay.
            replay_store
                .writes_until_failure
                .store(2, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                restored.update_persisted_channel(
                    monitor.persistence_key(),
                    Some(update),
                    &monitor
                ),
                ChannelMonitorUpdateStatus::Completed
            );
        }
        replay_store
            .writes_until_failure
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        let state: PendingChannel = decode(
            &client
                .store
                .read("tower", "pending", &id.to_string())
                .unwrap(),
        )
        .unwrap();
        assert!(state
            .pending
            .iter()
            .all(|p| p.funding_outpoint != Some(before.input[0].previous_output)));
        assert_eq!(
            client
                .store
                .read("tower_retired", &id.to_string(), &retired_key)
                .unwrap(),
            retired_bytes
        );
    }
    *persisters[1].0.lock().unwrap() = restored;
    let later = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let candidates = persisters[1].candidates(id);
    let candidate = candidates
        .iter()
        .find(|c| candidate_key(c) == later.compute_txid().to_string())
        .unwrap();
    for tx in &candidate.ladder {
        lightning::check_spends!(tx, later);
    }
}

#[test]
fn unretired_funding_scope_keeps_unsigned_head() {
    use lightning::ln::funding::SpliceContribution;
    use lightning::ln::splicing_tests::splice_channel;

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let cfg = create_chanmon_cfgs(2);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let persisters = [
        Restartable(Mutex::new(hook(dirs[0].path(), script.clone()))),
        Restartable(Mutex::new(hook(dirs[1].path(), script))),
    ];
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let splice = splice_channel(
        &nodes[0],
        &nodes[1],
        id,
        SpliceContribution::SpliceOut {
            outputs: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: cfg[0].keys_manager.get_destination_script([0; 32]).unwrap(),
            }],
        },
    );
    let hook = persisters[1].0.lock().unwrap();
    let client = hook.client.as_ref().unwrap();
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let before = client
        .store
        .read("tower", "pending", &id.to_string())
        .unwrap();
    let state: PendingChannel = decode(&before).unwrap();
    assert!(state.retired_funding.is_empty());
    // This different-funding head is live but cannot yet be signed: no revocation secret.
    let head = state
        .pending
        .iter()
        .find(|p| p.funding_outpoint.unwrap().txid == splice.compute_txid())
        .unwrap();
    assert_ne!(
        head.funding_outpoint.unwrap(),
        monitor.get_funding_txo().into_bitcoin_outpoint()
    );
    assert!(monitor
        .sign_to_local_justice_tx(
            head.candidate.ladder[0].clone(),
            0,
            head.candidate.value,
            head.candidate.commitment_number
        )
        .is_err());
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    assert_eq!(
        client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
        before
    );
    assert!(client
        .store
        .list("tower_retired", &id.to_string())
        .unwrap()
        .is_empty());
}

#[test]
fn transient_signing_error_keeps_head_until_retry() {
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let dir = tempfile::tempdir().unwrap();
    let hook = hook(
        dir.path(),
        cfg[1].keys_manager.get_destination_script([0; 32]).unwrap(),
    );
    let client = hook.client.as_ref().unwrap();
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let before: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    let head = &before.pending[0];
    assert_eq!(
        head.funding_outpoint,
        Some(monitor.get_funding_txo().into_bitcoin_outpoint())
    );
    // The same-funding signing error is transient: the secret arrives with revocation.
    assert!(monitor
        .sign_to_local_justice_tx(
            head.candidate.ladder[0].clone(),
            0,
            head.candidate.value,
            head.candidate.commitment_number
        )
        .is_err());
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let state: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    assert!(state
        .pending
        .iter()
        .any(|p| candidate_key(&p.candidate) == revoked.compute_txid().to_string()));
    assert!(client.pending_candidates(id).unwrap().is_empty());
    assert!(client
        .store
        .list("tower_retired", &id.to_string())
        .unwrap()
        .is_empty());
    drop(monitor);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let candidates = client.pending_candidates(id).unwrap();
    assert_eq!(candidates.len(), 1);
    for tx in &candidates[0].ladder {
        lightning::check_spends!(tx, revoked);
    }
    let state: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    assert!(state.pending.is_empty());
}

#[test]
fn candidate_cap_keeps_both_funding_scopes_until_splice_lock() {
    use bitcoin::hashes::Hash;
    use lightning::ln::funding::SpliceContribution;
    use lightning::ln::splicing_tests::{lock_splice_after_blocks, splice_channel};
    let cfg = create_chanmon_cfgs(2);
    let persisters: Vec<_> = cfg
        .iter()
        .map(|cfg| {
            let script = cfg.keys_manager.get_destination_script([0; 32]).unwrap();
            TowerPersister::new(
                TestPersister::new(),
                Some(Arc::new(TowerClient::new(Arc::new(
                    lightning::util::test_utils::TestStore::new(false),
                )))),
                Arc::new(|| 1000),
                Arc::new(move || Ok(script.clone())),
            )
        })
        .collect();
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let original = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    let client = persisters[1].client.as_ref().unwrap();
    let state: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    // Fill the signed inbox with distinct storage fixtures. Only the real commitments
    // below are used for the signing/spending assertions.
    for i in 0u64..10_000 {
        let mut fixture = state.pending[0].candidate.clone();
        fixture.commitment_number = i;
        for tx in &mut fixture.ladder {
            tx.input[0].previous_output.txid = bitcoin::Txid::from_raw_hash(
                bitcoin::hashes::sha256d::Hash::hash(&i.to_le_bytes()),
            );
            tx.input[0].witness.push([1]);
        }
        client
            .store
            .write(
                "tower_candidates",
                &id.to_string(),
                &candidate_key(&fixture),
                fixture.encode(),
            )
            .unwrap();
    }
    let splice = splice_channel(
        &nodes[0],
        &nodes[1],
        id,
        SpliceContribution::SpliceOut {
            outputs: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: cfg[0].keys_manager.get_destination_script([0; 32]).unwrap(),
            }],
        },
    );
    let alternative = {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            monitor.get_funding_txo().into_bitcoin_outpoint(),
            original.input[0].previous_output
        );
        nodes[1]
            .chain_monitor
            .monitor_updates
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .iter()
            .rev()
            .flat_map(|update| monitor.counterparty_commitment_txs_from_update(update))
            .find(|tx| {
                tx.trust().built_transaction().transaction.input[0]
                    .previous_output
                    .txid
                    == splice.compute_txid()
            })
            .unwrap()
            .trust()
            .built_transaction()
            .transaction
            .clone()
    };
    // No simulated confirmation yet: both revoked transactions can still be broadcast.
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let candidates = client.pending_candidates(id).unwrap();
    for commitment in [&original, &alternative] {
        let candidate = candidates
            .iter()
            .find(|c| candidate_key(c) == commitment.compute_txid().to_string())
            .expect("cap must retain every still-live funding alternative");
        for tx in &candidate.ladder {
            lightning::check_spends!(tx, *commitment);
        }
    }
    // Once LDK promotes the splice, the original scope is eligible for pruning.
    mine_transaction(&nodes[0], &splice);
    mine_transaction(&nodes[1], &splice);
    lock_splice_after_blocks(
        &nodes[0],
        &nodes[1],
        lightning::chain::channelmonitor::ANTI_REORG_DELAY - 1,
    );
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let candidates = client.pending_candidates(id).unwrap();
    assert!(!candidates
        .iter()
        .any(|c| candidate_key(c) == original.compute_txid().to_string()));
    assert!(candidates
        .iter()
        .any(|c| candidate_key(c) == alternative.compute_txid().to_string()));
}

#[test]
fn replay_redelivery_of_some_update_does_not_duplicate_pending_or_signed() {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let cfg = create_chanmon_cfgs(2);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let persisters = [
        hook(dirs[0].path(), script.clone()),
        hook(dirs[1].path(), script),
    ];
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    let key = revoked.compute_txid().to_string();
    let update = {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        nodes[1]
            .chain_monitor
            .monitor_updates
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .iter()
            .find(|update| {
                monitor
                    .counterparty_commitment_txs_from_update(update)
                    .iter()
                    .any(|tx| tx.trust().txid().to_string() == key)
            })
            .expect("must replay an update carrying commitment data")
            .clone()
    };
    let client = persisters[1].client.as_ref().unwrap();
    for signed in [false, true] {
        if signed {
            send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
        }
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        let pending_before = client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap();
        let state: PendingChannel = decode(&pending_before).unwrap();
        assert_eq!(
            state
                .pending
                .iter()
                .filter(|p| candidate_key(&p.candidate) == key)
                .count(),
            usize::from(!signed)
        );
        let mut signed_before = client.pending_candidates(id).unwrap();
        signed_before.sort_by_key(candidate_key);
        assert_eq!(
            signed_before
                .iter()
                .filter(|c| candidate_key(c) == key)
                .count(),
            usize::from(signed)
        );
        for _ in 0..2 {
            assert_eq!(
                persisters[1].update_persisted_channel(
                    monitor.persistence_key(),
                    Some(&update),
                    &monitor
                ),
                ChannelMonitorUpdateStatus::Completed
            );
            assert_eq!(
                client
                    .store
                    .read("tower", "pending", &id.to_string())
                    .unwrap(),
                pending_before
            );
            let mut signed_after = client.pending_candidates(id).unwrap();
            signed_after.sort_by_key(candidate_key);
            assert_eq!(signed_after, signed_before);
        }
        if signed {
            let candidate = signed_before
                .iter()
                .find(|c| candidate_key(c) == key)
                .unwrap();
            for tx in &candidate.ladder {
                lightning::check_spends!(tx, revoked);
            }
        }
    }
}

#[test]
fn missing_pending_record_stages_initial_commitment_with_some_update() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let initial = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let later = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    let update = {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        nodes[1]
            .chain_monitor
            .monitor_updates
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .iter()
            .find(|update| {
                monitor
                    .counterparty_commitment_txs_from_update(update)
                    .iter()
                    .any(|tx| tx.trust().txid() == later.compute_txid())
            })
            .unwrap()
            .clone()
    };
    // Deliver an older Some(update) to an advanced monitor, as can happen on replay.
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let hook = hook(dir.path(), script);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert!(monitor.get_latest_update_id() > update.update_id);
    assert_eq!(
        hook.update_persisted_channel(monitor.persistence_key(), Some(&update), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let client = hook.client.as_ref().unwrap();
    let candidates = client.pending_candidates(id).unwrap();
    for commitment in [initial, later.clone()] {
        let candidate = candidates
            .iter()
            .find(|c| candidate_key(c) == commitment.compute_txid().to_string())
            .unwrap();
        for tx in &candidate.ladder {
            lightning::check_spends!(tx, commitment);
        }
    }
    let stored: StoredCandidate = decode(
        &client
            .store
            .read(
                "tower_candidates",
                &id.to_string(),
                &later.compute_txid().to_string(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        stored.observed_update_id,
        Some(update.update_id),
        "redelivery must not make an old alternative newer for cap pruning"
    );
}

type PersistedCall = (String, Vec<u8>, Option<Vec<u8>>);

#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<PersistedCall>>,
    status: Mutex<Option<ChannelMonitorUpdateStatus>>,
}
impl<S: EcdsaChannelSigner> Persist<S> for Recorder {
    fn persist_new_channel(
        &self,
        name: MonitorName,
        m: &ChannelMonitor<S>,
    ) -> ChannelMonitorUpdateStatus {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_string(), m.encode(), None));
        self.status
            .lock()
            .unwrap()
            .take()
            .unwrap_or(ChannelMonitorUpdateStatus::Completed)
    }
    fn update_persisted_channel(
        &self,
        name: MonitorName,
        u: Option<&ChannelMonitorUpdate>,
        m: &ChannelMonitor<S>,
    ) -> ChannelMonitorUpdateStatus {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_string(), m.encode(), u.map(Writeable::encode)));
        self.status
            .lock()
            .unwrap()
            .take()
            .unwrap_or(ChannelMonitorUpdateStatus::Completed)
    }
    fn archive_persisted_channel(&self, name: MonitorName) {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_string(), Vec::new(), None));
    }
    fn get_and_clear_completed_updates(&self) -> Vec<(ChannelId, u64)> {
        vec![(ChannelId([42; 32]), 7)]
    }
}

struct FailStore<S = FilesystemStore> {
    store: S,
    writes_until_failure: std::sync::atomic::AtomicUsize,
}
impl<S: KVStoreSync> KVStoreSync for FailStore<S> {
    fn read(&self, p: &str, s: &str, k: &str) -> Result<Vec<u8>, lightning::io::Error> {
        KVStoreSync::read(&self.store, p, s, k)
    }
    fn write(&self, p: &str, s: &str, k: &str, bytes: Vec<u8>) -> Result<(), lightning::io::Error> {
        use std::sync::atomic::Ordering;
        if self.writes_until_failure.fetch_sub(1, Ordering::SeqCst) == 1 {
            return Err(io::Error::other("injected disk failure").into());
        }
        KVStoreSync::write(&self.store, p, s, k, bytes)
    }
    fn remove(&self, p: &str, s: &str, k: &str, lazy: bool) -> Result<(), lightning::io::Error> {
        KVStoreSync::remove(&self.store, p, s, k, lazy)
    }
    fn list(&self, p: &str, s: &str) -> Result<Vec<String>, lightning::io::Error> {
        KVStoreSync::list(&self.store, p, s)
    }
}

#[test]
fn storage_failure_does_not_advance_monitor_and_restart_retries() {
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut hooks = Vec::new();
    for dir in &dirs {
        let store = Arc::new(FailStore {
            store: FilesystemStore::new(dir.path().into()),
            writes_until_failure: usize::MAX.into(),
        });
        let destination = script.clone();
        let hook = TowerPersister::new(
            Recorder::default(),
            Some(Arc::new(TowerClient::new(store.clone()))),
            Arc::new(|| 1000),
            Arc::new(move || Ok(destination.clone())),
        );
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        hooks.push((hook, store));
    }
    let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    for (index, (hook, store)) in hooks.into_iter().enumerate() {
        store
            .writes_until_failure
            .store(index + 1, std::sync::atomic::Ordering::SeqCst);
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.update_persisted_channel(monitor.persistence_key(), None, &monitor),
            ChannelMonitorUpdateStatus::UnrecoverableError
        );
        assert_eq!(
            hook.inner.calls.lock().unwrap().len(),
            1,
            "failed staging must not advance durable monitor"
        );
        drop(hook);
        // A brand-new client and decorator read only disk. Startup can finish signing/dequeue.
        let restored = super::tests::hook(dirs[index].path(), ScriptBuf::new());
        assert_eq!(
            restored.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        let candidates = restored
            .client
            .as_ref()
            .unwrap()
            .pending_candidates(id)
            .unwrap();
        assert_eq!(candidates.len(), 1);
        for tx in &candidates[0].ladder {
            lightning::check_spends!(tx, revoked);
        }
        assert_eq!(
            restored.update_persisted_channel(monitor.persistence_key(), None, &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        assert_eq!(
            restored
                .client
                .as_ref()
                .unwrap()
                .pending_candidates(id)
                .unwrap(),
            candidates
        );
    }
}

#[test]
fn retirement_writes_are_retryable_and_rollback_clears_proof() {
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FailStore {
        store: FilesystemStore::new(dir.path().into()),
        writes_until_failure: usize::MAX.into(),
    });
    let hook = TowerPersister::new(
        Recorder::default(),
        Some(Arc::new(TowerClient::new(store.clone()))),
        Arc::new(|| 1000),
        Arc::new(move || Ok(script.clone())),
    );
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let mut state: PendingChannel =
        decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
    // Storage-policy fixture: mark this head's scope retired. Its secret is available,
    // so accidentally attempting signing before retirement would emit a signed record.
    let retired_funding = bitcoin::OutPoint::null();
    state.pending[0].funding_outpoint = Some(retired_funding);
    state.retired_funding.push(retired_funding);
    let key = candidate_key(&state.pending[0].candidate);
    let pending_bytes = state.encode();
    for write in 1..=3 {
        store
            .write("tower", "pending", &id.to_string(), pending_bytes.clone())
            .unwrap();
        let calls_before = hook.inner.calls.lock().unwrap().len();
        store
            .writes_until_failure
            .store(write, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::UnrecoverableError
        );
        assert_eq!(hook.inner.calls.lock().unwrap().len(), calls_before);
        let pending: PendingChannel =
            decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
        assert_eq!(pending.pending.len(), 1);
        assert_eq!(
            store.list("tower_retired", &id.to_string()).unwrap().len(),
            usize::from(write == 3)
        );
        let restored = super::tests::hook(dir.path(), ScriptBuf::new());
        assert_eq!(
            restored.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        let pending: PendingChannel =
            decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
        assert!(pending.pending.is_empty());
        assert!(restored
            .client
            .as_ref()
            .unwrap()
            .pending_candidates(id)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list("tower_retired", &id.to_string()).unwrap(),
            vec![key.clone()]
        );
        store
            .remove("tower_retired", &id.to_string(), &key, false)
            .unwrap();
    }
    // Inconclusive journal history must clear retirement proof before processing heads.
    // Keep the archive too: it must not act as independent proof on update redelivery.
    store
        .write(
            "tower_retired",
            &id.to_string(),
            &key,
            RetiredCandidate {
                pending: state.pending.remove(0),
                reason: "funding retired by splice".to_string(),
            }
            .encode(),
        )
        .unwrap();
    for funding in [
        Some((retired_funding, monitor.get_latest_update_id() + 1)),
        Some((retired_funding, monitor.get_latest_update_id())),
        None,
    ] {
        let mut state: PendingChannel = decode(&pending_bytes).unwrap();
        state.funding = funding;
        store
            .write("tower", "pending", &id.to_string(), state.encode())
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        let recovered: PendingChannel =
            decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
        assert!(recovered.retired_funding.is_empty());
        assert!(!hook
            .client
            .as_ref()
            .unwrap()
            .is_retired(id, &key, &recovered.retired_funding)
            .unwrap());
        assert_eq!(
            hook.client
                .as_ref()
                .unwrap()
                .pending_candidates(id)
                .unwrap()
                .len(),
            1
        );
        store
            .remove("tower_candidates", &id.to_string(), &key, false)
            .unwrap();
    }
}

#[test]
fn disabled_delegates_bytes_status_completion_and_archive() {
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let updates = nodes[1].chain_monitor.monitor_updates.lock().unwrap();
    let update = updates.get(&id).unwrap().last().unwrap();
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let hook = TowerPersister::new(
        Recorder::default(),
        None,
        Arc::new(|| 1000),
        Arc::new(|| panic!("disabled allocated a wallet address")),
    );
    let direct = Recorder::default();
    for status in [
        ChannelMonitorUpdateStatus::Completed,
        ChannelMonitorUpdateStatus::InProgress,
        ChannelMonitorUpdateStatus::UnrecoverableError,
    ] {
        *hook.inner.status.lock().unwrap() = Some(status);
        *direct.status.lock().unwrap() = Some(status);
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            direct.persist_new_channel(monitor.persistence_key(), &monitor)
        );
        *hook.inner.status.lock().unwrap() = Some(status);
        *direct.status.lock().unwrap() = Some(status);
        assert_eq!(
            hook.update_persisted_channel(monitor.persistence_key(), None, &monitor),
            direct.update_persisted_channel(monitor.persistence_key(), None, &monitor)
        );
    }
    assert_eq!(
        hook.update_persisted_channel(monitor.persistence_key(), Some(update), &monitor),
        direct.update_persisted_channel(monitor.persistence_key(), Some(update), &monitor)
    );
    type Signer = lightning::util::test_channel_signer::TestChannelSigner;
    assert_eq!(
        <TowerPersister<Recorder> as Persist<Signer>>::get_and_clear_completed_updates(&hook),
        <Recorder as Persist<Signer>>::get_and_clear_completed_updates(&direct)
    );
    <TowerPersister<Recorder> as Persist<Signer>>::archive_persisted_channel(
        &hook,
        monitor.persistence_key(),
    );
    <Recorder as Persist<Signer>>::archive_persisted_channel(&direct, monitor.persistence_key());
    assert_eq!(
        *hook.inner.calls.lock().unwrap(),
        *direct.calls.lock().unwrap()
    );
}

#[test]
fn fee_ladder_caps_floor_dust_and_overflow() {
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let commitment = monitor.initial_counterparty_commitment_tx().unwrap();
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    assert_eq!(
        form_candidate(id, &commitment, &script, 0),
        form_candidate(id, &commitment, &script, 253)
    );
    assert_eq!(
        form_candidate(id, &commitment, &script, 100_000)
            .unwrap()
            .ladder
            .len(),
        1
    );
    // An estimate no penalty can pay (4,000 sat/vB and more) still leaves one: this state
    // is prepared only once. The multipliers never wrap to zero fees.
    for absurd in [1_000_000, 1 << 30, u32::MAX] {
        let kept = form_candidate(id, &commitment, &script, absurd).expect("one penalty is kept");
        assert_eq!(kept.ladder.len(), 1, "{absurd}");
        let fee = kept.value - kept.ladder[0].output[0].value.to_sat();
        assert!((kept.value / 8..=kept.value / 2).contains(&fee), "{fee} of {}", kept.value);
    }
    let dust_monitor = nodes[0]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert!(form_candidate(
        id,
        &dust_monitor.initial_counterparty_commitment_tx().unwrap(),
        &script,
        253
    )
    .is_none());
}

#[test]
fn crash_with_tower_ahead_of_durable_monitor_does_not_block_new_states() {
    use lightning::ln::channelmanager::{PaymentId, RecipientOnionFields};
    use lightning::ln::msgs::BaseMessageHandler;
    use lightning::util::test_utils::TestChainMonitor;
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let cfg = create_chanmon_cfgs(2);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let persisters = [
        hook(dirs[0].path(), script.clone()),
        hook(dirs[1].path(), script.clone()),
    ];
    let (restored, chain_monitor);
    let configs = create_node_cfgs_with_persisters(2, &cfg, persisters.iter().collect());
    let manager;
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let mut nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let manager_bytes = nodes[1].node.encode();
    let monitor_bytes = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap()
        .encode();
    let before: PendingChannel = decode(
        &persisters[1]
            .client
            .as_ref()
            .unwrap()
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    // TestPersister does not write monitors. Keep only the old durable snapshot and discard
    // outbound messages, simulating the crash after staging and before monitor fsync. No message
    // reaches the peer. Restore the LAST durable manager/monitor, not these advanced objects.
    let (route, hash, _, secret) =
        lightning::get_route_and_payment_hash!(nodes[1], nodes[0], 2_000_000);
    nodes[1]
        .node
        .send_payment_with_route(
            route,
            hash,
            RecipientOnionFields::secret_only(secret),
            PaymentId(hash.0),
        )
        .unwrap();
    check_added_monitors(&nodes[1], 1);
    assert!(!nodes[1].node.get_and_clear_pending_msg_events().is_empty()); // discard, never delivered
    let ahead: PendingChannel = decode(
        &persisters[1]
            .client
            .as_ref()
            .unwrap()
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    assert!(ahead.pending.len() > before.pending.len());

    restored = hook(dirs[1].path(), ScriptBuf::new());
    chain_monitor = TestChainMonitor::new(
        Some(nodes[1].chain_source),
        nodes[1].tx_broadcaster,
        nodes[1].logger,
        nodes[1].fee_estimator,
        &restored,
        nodes[1].keys_manager,
    );
    nodes[1].chain_monitor = &chain_monitor;
    manager = _reload_node(
        &nodes[1],
        test_default_channel_config(),
        &manager_bytes,
        &[&monitor_bytes],
    );
    nodes[1].node = &manager;
    nodes[1].onion_messenger.set_offers_handler(&manager);
    nodes[1]
        .onion_messenger
        .set_async_payments_handler(&manager);
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            restored.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    let recovered: PendingChannel = decode(
        &restored
            .client
            .as_ref()
            .unwrap()
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        recovered.pending.len(),
        before.pending.len(),
        "unacknowledged future queue entries must roll back with the monitor"
    );
    nodes[1].node.get_and_clear_pending_events(); // finish startup completion actions
    nodes[0]
        .node
        .peer_disconnected(nodes[1].node.get_our_node_id());
    reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
    send_payment(&nodes[1], &[&nodes[0]], 1_000_000);
    let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    send_payment(&nodes[1], &[&nodes[0]], 1_000_000);
    let candidates = restored
        .client
        .as_ref()
        .unwrap()
        .pending_candidates(id)
        .unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.ladder[0].input[0].previous_output.txid == revoked.compute_txid())
        .unwrap();
    for tx in &candidate.ladder {
        lightning::check_spends!(tx, revoked);
    }
}

#[test]
fn production_tower_fee_uses_unadjusted_one_block_estimate_up_to_the_ceiling() {
    use crate::fee_estimator::{apply_post_estimation_adjustments, OnchainFeeEstimator};
    let estimator = OnchainFeeEstimator::new(60);
    let target = lightning::chain::chaininterface::ConfirmationTarget::MaximumFeeEstimate.into();
    for raw in [253, 254, 1000, 8000, 1 << 30, u32::MAX] {
        let padded = apply_post_estimation_adjustments(
            target,
            bitcoin::FeeRate::from_sat_per_kwu(raw as u64),
        );
        estimator.set_test_fee_rate_cache([(target, padded)].into_iter().collect());
        assert_eq!(estimator.tower_justice_rate(), raw.min(300 * 250));
    }
}

#[test]
fn malformed_candidate_records_are_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let hook = hook(dir.path(), script);
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert_eq!(
        hook.update_persisted_channel(monitor.persistence_key(), None, &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let client = hook.client.as_ref().unwrap();
    let original = client.pending_candidates(id).unwrap().remove(0);
    let key = candidate_key(&original);
    for mutation in 0..4 {
        let mut bad = original.clone();
        match mutation {
            0 => bad.ladder.clear(),
            1 => bad.channel_id = ChannelId([42; 32]),
            2 => bad.ladder[0].input.clear(),
            3 => bad.ladder[0].input[0].witness.clear(),
            _ => unreachable!(),
        }
        client
            .store
            .write("tower_candidates", &id.to_string(), &key, bad.encode())
            .unwrap();
        assert!(
            client.pending_candidates(id).unwrap().is_empty(),
            "malformed signed record {mutation} must be quarantined"
        );
    }
    client
        .store
        .write("tower_candidates", &id.to_string(), &key, original.encode())
        .unwrap();
    let wrong_key = "00".repeat(32);
    client
        .store
        .write(
            "tower_candidates",
            &id.to_string(),
            &wrong_key,
            original.encode(),
        )
        .unwrap();
    assert_eq!(
        client.pending_candidates(id).unwrap(),
        vec![original.clone()]
    );
    assert_eq!(
        client
            .store
            .list("tower_quarantine_candidates", &id.to_string())
            .unwrap()
            .len(),
        5
    );
    let mut state: PendingChannel = decode(
        &client
            .store
            .read("tower", "pending", &id.to_string())
            .unwrap(),
    )
    .unwrap();
    let mut bad = original;
    bad.ladder.clear();
    state.pending.push(PendingCandidate {
        candidate: bad,
        funding_outpoint: None,
        observed_update_id: monitor.get_latest_update_id(),
    });
    let corrupt = state.encode();
    client
        .store
        .write("tower", "pending", &id.to_string(), corrupt.clone())
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let keys = client
        .store
        .list("tower_quarantine_pending", &id.to_string())
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(
        client
            .store
            .read("tower_quarantine_pending", &id.to_string(), &keys[0])
            .unwrap(),
        corrupt
    );
    // Unparseable bytes also recover, and a second startup must not quarantine healthy data.
    client
        .store
        .write("tower", "pending", &id.to_string(), vec![255])
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    assert_eq!(
        client
            .store
            .list("tower_quarantine_pending", &id.to_string())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(client.pending_candidates(id).unwrap().len(), 1);
}

#[test]
fn quarantine_write_failure_never_completes_monitor_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let store = Arc::new(FailStore {
        store: FilesystemStore::new(dir.path().into()),
        writes_until_failure: usize::MAX.into(),
    });
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let hook = TowerPersister::new(
        Recorder::default(),
        Some(Arc::new(TowerClient::new(store.clone()))),
        Arc::new(|| 1000),
        Arc::new(move || Ok(script.clone())),
    );
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    // Startup must inspect signed records even if no pending entry references their keys.
    for (primary, secondary, key, quarantine) in [
        (
            "tower",
            "pending".to_string(),
            id.to_string(),
            "tower_quarantine_pending",
        ),
        (
            "tower_candidates",
            id.to_string(),
            "00".repeat(32),
            "tower_quarantine_candidates",
        ),
    ] {
        store.write(primary, &secondary, &key, vec![255]).unwrap();
        store
            .writes_until_failure
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let before = hook.inner.calls.lock().unwrap().len();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::UnrecoverableError
        );
        assert_eq!(hook.inner.calls.lock().unwrap().len(), before);
        assert_eq!(store.read(primary, &secondary, &key).unwrap(), vec![255]);
        assert!(store.list(quarantine, &id.to_string()).unwrap().is_empty());
        // Retrying after the disk recovers moves the original bytes aside and proceeds.
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        let keys = store.list(quarantine, &id.to_string()).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            store.read(quarantine, &id.to_string(), &keys[0]).unwrap(),
            vec![255]
        );
    }
}

// Encode the existing candidate TLVs plus optional observation metadata. Old W1 readers
// ignore this odd TLV; the public JusticeCandidate and its encoding remain unchanged.
fn dated_candidate(
    candidate: &JusticeCandidate,
    observed_update_id: u64,
    funding_outpoint: Option<bitcoin::OutPoint>,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    lightning::write_tlv_fields!(&mut bytes, {
        (0, candidate.channel_id, required),
        (2, candidate.commitment_number, required),
        (4, candidate.ladder, required_vec),
        (6, candidate.value, required),
        (9, observed_update_id, required),
        (11, funding_outpoint, option),
    });
    Ok(bytes)
}

#[test]
fn candidate_cap_prunes_only_oldest_superseded_alternatives() {
    use bitcoin::hashes::Hash;
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let store = Arc::new(FailStore {
        store: lightning::util::test_utils::TestStore::new(false),
        writes_until_failure: usize::MAX.into(),
    });
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let hook = TowerPersister::new(
        Recorder::default(),
        Some(Arc::new(TowerClient::new(store.clone()))),
        Arc::new(|| 1000),
        Arc::new(move || Ok(script.clone())),
    );
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
    }
    let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    let mut state: PendingChannel =
        decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
    // Storage fixtures model a previously retired funding scope. The real splice test
    // above separately proves that retirement is detected only after LDK promotion.
    let retired = bitcoin::OutPoint::null();
    state.retired_funding.push(retired);
    let pending_bytes = state.encode();
    store
        .write("tower", "pending", &id.to_string(), pending_bytes.clone())
        .unwrap();
    let mut fixture = state.pending[0].candidate.clone();
    fixture.ladder = fixture
        .ladder
        .iter()
        .map(|tx| {
            monitor
                .sign_to_local_justice_tx(tx.clone(), 0, fixture.value, fixture.commitment_number)
                .unwrap()
        })
        .collect();
    // Storage-policy fixtures: 9,998 distinct commitments plus two newer alternatives for
    // one number. Txids are synthetic; actual emitted justice is verified with check_spends.
    let mut keys = Vec::new();
    for i in 0u64..10_000 {
        let mut candidate = fixture.clone();
        candidate.commitment_number = if i < 9_998 { i } else { 0 };
        for tx in &mut candidate.ladder {
            tx.input[0].previous_output.txid = bitcoin::Txid::from_raw_hash(
                bitcoin::hashes::sha256d::Hash::hash(&i.to_le_bytes()),
            );
        }
        let key = candidate_key(&candidate);
        store
            .write(
                "tower_candidates",
                &id.to_string(),
                &key,
                dated_candidate(&candidate, i, Some(retired)).unwrap(),
            )
            .unwrap();
        keys.push(key);
    }
    // A journal ahead of the restored monitor must not turn the reverse funding change
    // into retirement proof. Same-ID transitions and legacy journals are inconclusive too.
    for funding in [
        Some((retired, monitor.get_latest_update_id() + 1)),
        Some((retired, monitor.get_latest_update_id())),
        None,
    ] {
        let mut ahead: PendingChannel = decode(&pending_bytes).unwrap();
        ahead.funding = funding;
        ahead.retired_funding = vec![monitor.get_funding_txo().into_bitcoin_outpoint(), retired];
        store
            .write("tower", "pending", &id.to_string(), ahead.encode())
            .unwrap();
        assert_eq!(
            hook.persist_new_channel(monitor.persistence_key(), &monitor),
            ChannelMonitorUpdateStatus::Completed
        );
        assert!(keys
            .iter()
            .all(|key| store.read("tower_candidates", &id.to_string(), key).is_ok()));
        let recovered: PendingChannel =
            decode(&store.read("tower", "pending", &id.to_string()).unwrap()).unwrap();
        assert!(recovered.retired_funding.is_empty());
        assert_eq!(
            recovered.funding,
            Some((
                monitor.get_funding_txo().into_bitcoin_outpoint(),
                monitor.get_latest_update_id()
            ))
        );
        store
            .remove(
                "tower_candidates",
                &id.to_string(),
                &candidate_key(&fixture),
                false,
            )
            .unwrap();
    }
    store
        .write("tower", "pending", &id.to_string(), pending_bytes.clone())
        .unwrap();
    // A failed incoming signed write must not evict any existing candidate or advance LDK.
    let calls_before_failure = hook.inner.calls.lock().unwrap().len();
    store
        .writes_until_failure
        .store(2, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        hook.update_persisted_channel(monitor.persistence_key(), None, &monitor),
        ChannelMonitorUpdateStatus::UnrecoverableError
    );
    assert_eq!(hook.inner.calls.lock().unwrap().len(), calls_before_failure);
    assert!(keys
        .iter()
        .all(|key| store.read("tower_candidates", &id.to_string(), key).is_ok()));
    assert_eq!(
        store
            .list("tower_candidates", &id.to_string())
            .unwrap()
            .len(),
        10_000
    );
    assert_eq!(
        hook.update_persisted_channel(monitor.persistence_key(), None, &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let candidates = hook
        .client
        .as_ref()
        .unwrap()
        .pending_candidates(id)
        .unwrap();
    assert_eq!(candidates.len(), 10_000);
    assert!(store
        .read("tower_candidates", &id.to_string(), &keys[0])
        .is_err());
    assert!(
        store
            .read("tower_candidates", &id.to_string(), &keys[9_998])
            .is_ok(),
        "drop oldest superseded first"
    );
    assert!(
        store
            .read("tower_candidates", &id.to_string(), &keys[9_999])
            .is_ok(),
        "keep newest per commitment"
    );
    assert!(keys[1..9_998]
        .iter()
        .all(|key| store.read("tower_candidates", &id.to_string(), key).is_ok()));
    let candidate = candidates
        .iter()
        .find(|c| candidate_key(c) == revoked.compute_txid().to_string())
        .unwrap();
    for tx in &candidate.ladder {
        lightning::check_spends!(tx, revoked);
    }
    // Replay at the cap does not evict anything or duplicate the signed candidate.
    store
        .write("tower", "pending", &id.to_string(), pending_bytes.clone())
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    assert_eq!(
        hook.client
            .as_ref()
            .unwrap()
            .pending_candidates(id)
            .unwrap()
            .len(),
        10_000
    );
    // If the target is exceeded by distinct commitments, keep them all and continue.
    store
        .remove("tower_candidates", &id.to_string(), &keys[9_998], false)
        .unwrap();
    for i in 10_000u64..10_002 {
        let mut candidate = fixture.clone();
        candidate.commitment_number = i;
        for tx in &mut candidate.ladder {
            tx.input[0].previous_output.txid = bitcoin::Txid::from_raw_hash(
                bitcoin::hashes::sha256d::Hash::hash(&i.to_le_bytes()),
            );
        }
        store
            .write(
                "tower_candidates",
                &id.to_string(),
                &candidate_key(&candidate),
                dated_candidate(&candidate, i, Some(retired)).unwrap(),
            )
            .unwrap();
    }
    store
        .write("tower", "pending", &id.to_string(), pending_bytes)
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    assert_eq!(
        hook.client
            .as_ref()
            .unwrap()
            .pending_candidates(id)
            .unwrap()
            .len(),
        10_001
    );
}

#[test]
fn restore_retired_skips_destination_mismatch_and_keeps_archive() {
    use bitcoin::{absolute, transaction, Amount, OutPoint, Sequence, TxIn, TxOut, Witness};
    let dir = tempfile::tempdir().unwrap();
    let client = TowerClient::new(Arc::new(FilesystemStore::new(dir.path().into())));
    let id = ChannelId([42; 32]);
    let candidate = JusticeCandidate {
        channel_id: id,
        commitment_number: 3,
        ladder: vec![Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: ScriptBuf::new(),
            }],
        }],
        value: 10_000,
    };
    let key = candidate_key(&candidate);
    client
        .store
        .write(
            "tower_retired",
            &id.to_string(),
            &key,
            RetiredCandidate {
                pending: PendingCandidate {
                    candidate,
                    observed_update_id: 1,
                    funding_outpoint: None,
                },
                reason: "funding retired by splice".into(),
            }
            .encode(),
        )
        .unwrap();
    let mut state = PendingChannel {
        destination: ScriptBuf::from_bytes(vec![0x51]),
        pending: vec![],
        funding: None,
        retired_funding: vec![],
    };
    client.restore_retired(id, &mut state, 2).unwrap();
    assert!(state.pending.is_empty());
    assert!(client.read_retired(id, &key).unwrap().is_some());
    // A later compatible journal can still recover it.
    state.destination = ScriptBuf::new();
    client.restore_retired(id, &mut state, 2).unwrap();
    assert_eq!(state.pending.len(), 1);
}

// Instrument the storage boundary, rather than asserting a particular index implementation.
struct CountTowerIo {
    store: FilesystemStore,
    candidate_lists: std::sync::atomic::AtomicUsize,
    overflow_writes: std::sync::atomic::AtomicUsize,
    monitor_channel_writes: std::sync::atomic::AtomicUsize,
    fail_overflow_remove: std::sync::atomic::AtomicBool,
}
impl KVStoreSync for CountTowerIo {
    fn read(&self, p: &str, s: &str, k: &str) -> Result<Vec<u8>, lightning::io::Error> {
        self.store.read(p, s, k)
    }
    fn write(&self, p: &str, s: &str, k: &str, b: Vec<u8>) -> Result<(), lightning::io::Error> {
        if p == "tower_monitor_channels" {
            self.monitor_channel_writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if p == "tower_overflow" {
            self.overflow_writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.store.write(p, s, k, b)
    }
    fn remove(&self, p: &str, s: &str, k: &str, lazy: bool) -> Result<(), lightning::io::Error> {
        if p == "tower_overflow"
            && self
                .fail_overflow_remove
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::Error::other("injected overflow cleanup failure").into());
        }
        self.store.remove(p, s, k, lazy)
    }
    fn list(&self, p: &str, s: &str) -> Result<Vec<String>, lightning::io::Error> {
        if p == "tower_candidates" {
            self.candidate_lists
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.store.list(p, s)
    }
}

#[test]
fn bounded_candidates_retain_overflow_and_ack_deduplicates_redelivery() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = create_chanmon_cfgs(2);
    let script = cfg[1].keys_manager.get_destination_script([0; 32]).unwrap();
    let store = Arc::new(CountTowerIo {
        store: FilesystemStore::new(dir.path().into()),
        candidate_lists: 0.into(),
        overflow_writes: 0.into(),
        monitor_channel_writes: 0.into(),
        fail_overflow_remove: false.into(),
    });
    let client = Arc::new(TowerClient::new_bounded(store.clone(), 1));
    let hook = TowerPersister::new(
        TestPersister::new(),
        Some(client.clone()),
        Arc::new(|| 1000),
        Arc::new(move || Ok(script.clone())),
    );
    let other = TowerPersister::new(
        TestPersister::new(),
        None,
        Arc::new(|| 1000),
        Arc::new(|| Ok(ScriptBuf::new())),
    );
    let configs = create_node_cfgs_with_persisters(2, &cfg, vec![&other, &hook]);
    let managers = create_node_chanmgrs(2, &configs, &[None, None]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
    assert_eq!(
        store
            .candidate_lists
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "index is rebuilt once, never listed per write"
    );
    let overflow_writes = store
        .overflow_writes
        .load(std::sync::atomic::Ordering::Relaxed);
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                hook.persist_new_channel(monitor.persistence_key(), &monitor),
                ChannelMonitorUpdateStatus::Completed
            );
        }
    }
    assert_eq!(
        store
            .overflow_writes
            .load(std::sync::atomic::Ordering::Relaxed),
        overflow_writes,
        "full capacity must not re-sign/rewrite known overflow"
    );
    let first = client.candidate_page(id, None, 10).unwrap();
    assert_eq!(
        store
            .monitor_channel_writes
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "unchanged monitor mapping must not be rewritten on updates or replay"
    );
    {
        let monitor = nodes[1]
            .chain_monitor
            .chain_monitor
            .get_monitor(id)
            .unwrap();
        let name = monitor.persistence_key().to_string();
        // Simulate a stale mapping; staging must repair a changed value.
        store
            .store
            .write(
                "tower_monitor_channels",
                "",
                &name,
                ChannelId([42; 32]).encode(),
            )
            .unwrap();
        hook.stage(&monitor, None).unwrap();
        assert_eq!(
            store.read("tower_monitor_channels", "", &name).unwrap(),
            id.encode()
        );
        assert_eq!(
            store
                .monitor_channel_writes
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        hook.stage(&monitor, None).unwrap();
        assert_eq!(
            store
                .monitor_channel_writes
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }
    assert_eq!(first.len(), 1);
    assert_eq!(client.pending_candidates(id).unwrap().len(), 1);
    assert!(client.diagnostics(id).unwrap().unsigned_pending > 1);
    let key = candidate_key(&first[0]);
    client.acknowledge_candidate(id, &key).unwrap();
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    let next = client.candidate_page(id, None, 10).unwrap();
    assert_eq!(next.len(), 1);
    assert_ne!(candidate_key(&next[0]), key);
    drop(monitor);
    // Ack tombstones survive process restart and retain the hard limit.
    let restored = TowerClient::new_bounded(Arc::new(FilesystemStore::new(dir.path().into())), 1);
    assert_eq!(restored.candidate_page(id, None, 10).unwrap(), next);
    assert!(restored.delivered(id, &key).unwrap());
    // Roll back a deferred observation: its marker must not become a phantom state.
    let channel = id.to_string();
    let mut journal: PendingChannel =
        decode(&store.read("tower", "pending", &channel).unwrap()).unwrap();
    let deferred: Vec<_> = store.list("tower_overflow", &channel).unwrap();
    for pending in &mut journal.pending {
        if deferred.contains(&candidate_key(&pending.candidate)) {
            pending.observed_update_id = u64::MAX;
        }
    }
    store
        .write("tower", "pending", &channel, journal.encode())
        .unwrap();
    let monitor = nodes[1]
        .chain_monitor
        .chain_monitor
        .get_monitor(id)
        .unwrap();
    assert_eq!(
        hook.persist_new_channel(monitor.persistence_key(), &monitor),
        ChannelMonitorUpdateStatus::Completed
    );
    assert!(store.list("tower_overflow", &channel).unwrap().is_empty());
}

#[test]
fn bounded_quarantine_retries_deferred_marker_cleanup_before_source_removal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(CountTowerIo {
        store: FilesystemStore::new(dir.path().into()),
        candidate_lists: 0.into(),
        overflow_writes: 0.into(),
        monitor_channel_writes: 0.into(),
        fail_overflow_remove: true.into(),
    });
    let client = TowerClient::new_bounded(store.clone(), 10_000);
    let channel = ChannelId([42; 32]).to_string();
    let bytes = vec![0];
    store
        .write("tower", "pending", &channel, bytes.clone())
        .unwrap();
    store
        .write("tower_overflow", &channel, "old", vec![1])
        .unwrap();
    let reason = io::Error::new(io::ErrorKind::InvalidData, "fixture");
    assert!(client
        .quarantine(
            "tower",
            "pending",
            &channel,
            &channel,
            bytes.clone(),
            &reason
        )
        .is_err());
    assert_eq!(store.read("tower", "pending", &channel).unwrap(), bytes);
    store
        .fail_overflow_remove
        .store(false, std::sync::atomic::Ordering::Relaxed);
    client
        .quarantine("tower", "pending", &channel, &channel, bytes, &reason)
        .unwrap();
    assert!(store.list("tower_overflow", &channel).unwrap().is_empty());
    assert_eq!(
        store
            .list("tower_quarantine_pending", &channel)
            .unwrap()
            .len(),
        1
    );
    assert!(store.read("tower", "pending", &channel).is_err());
}
