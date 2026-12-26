use bitcoin::{absolute, transaction, Amount, Transaction, TxOut};
use konsensus_lightning::move_home::*;
use std::collections::BTreeSet;

/// Ids exactly as the real backend writes and reads them. The pretend one used
/// "1" and "2" before, which hid that the real ids could not be read back.
fn id(n: u128) -> String {
    channel_id(ldk_node::UserChannelId(FIRST_ID + n))
}
const FIRST_ID: u128 = 88_160_000_000_000_000_000_000_000_000_000_000_000;
/// How releases up to v0.3.0-rc27 wrote the same id into the journal.
fn old_id(n: u128) -> String {
    ldk_node::UserChannelId(FIRST_ID + n).to_string()
}

const DEST: &str = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";

#[derive(Default)]
struct Fake {
    snapshot: Snapshot,
    closes: std::cell::RefCell<Vec<(String, bool)>>,
    sent: Vec<Sweep>,
    confirmations: u32,
    /// Confirmations of another transaction with a coin of the first sweep.
    overtaken: Option<u32>,
    close_fails: bool,
    closing: std::cell::RefCell<BTreeSet<String>>,
}
impl Backend for Fake {
    fn snapshot(&self) -> Result<Snapshot> {
        let mut snapshot = self.snapshot.clone();
        for channel in &mut snapshot.channels {
            channel.shutting_down |= self.closing.borrow().contains(&channel.id);
        }
        Ok(snapshot)
    }
    fn close(&self, channel: &Channel, force: bool) -> Result<()> {
        parse_channel_id(&channel.id)?;
        self.closes.borrow_mut().push((channel.id.clone(), force));
        if self.close_fails {
            return Err("peer disconnected".into());
        }
        self.closing.borrow_mut().insert(channel.id.clone());
        Ok(())
    }
    fn prepare_sweep(&self, plan: &Plan) -> Result<Sweep> {
        let address = plan.address()?;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(9000),
                script_pubkey: address.script_pubkey(),
            }],
        };
        Ok(Sweep {
            transaction: bitcoin::consensus::encode::serialize_hex(&tx),
            fee_sats: 1000,
        })
    }
    fn broadcast(&mut self, sweep: &Sweep, _: &Plan) -> Result<()> {
        self.sent.push(sweep.clone());
        Ok(())
    }
    fn confirmations(&self, _: &Sweep) -> Result<u32> {
        Ok(self.confirmations)
    }
    fn overtaken(&self, _: &Sweep) -> Result<Option<(String, u32)>> {
        Ok(self.overtaken.map(|n| ("other".into(), n)))
    }
}
fn plan() -> Plan {
    Plan::new("node".into(), "regtest", DEST, 2, None).unwrap()
}

#[test]
fn invalid_network_and_fee_policy_rejected() {
    assert!(Plan::new("n".into(), "bitcoin", DEST, 2, None).is_err());
    assert!(Plan::new("n".into(), "regtest", DEST, 0, None).is_err());
    assert!(Plan::new("n".into(), "regtest", DEST, 10001, None).is_err());
    // The ceiling of the node: 300 unless the owner has set another one.
    for (rate, ceiling, fine) in [
        (300, None, true),
        (301, None, false),
        (50, Some(50), true),
        (51, Some(50), false),
        (301, Some(400), true),
        (10_001, Some(20_000), false),
    ] {
        let plan = Plan::new("n".into(), "regtest", DEST, rate, ceiling);
        assert_eq!(plan.is_ok(), fine, "{rate} under {ceiling:?}");
    }
    let error = Plan::new("n".into(), "regtest", DEST, 5_000, None).unwrap_err();
    for part in [
        "5000",
        "300 sat/vB",
        "Nothing was sent",
        "max_onchain_fee_rate_sat_per_vb = 5000",
    ] {
        assert!(error.to_string().contains(part), "{part}: {error}");
    }
}
#[test]
fn restart_replays_same_transaction_and_never_redirects() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.onchain_sats = 10000;
    let Progress::SweepPreview(sweep) = job.advance(&mut backend).unwrap() else {
        panic!()
    };
    job.approve_sweep(&sweep, &backend).unwrap();
    drop(job); // Crash before broadcast.
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Confirming { .. }
    ));
    assert_eq!(backend.sent[0], sweep);
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Confirming { .. }
    ));
    assert_eq!(backend.sent[1], sweep);
    backend.confirmations = 6;
    backend.snapshot.onchain_sats = 0;
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Complete
    ));
    assert_eq!(backend.sent.len(), 2);
    let mut other = plan();
    other.node_id = "other".into();
    assert!(Job::load(&path, &other).is_err());
}
#[test]
fn a_sweep_that_another_transaction_overtook_is_not_sent_and_ends() {
    let tmp = tempfile::tempdir().unwrap();
    let mut job = Job::begin(&tmp.path().join(JOURNAL_FILE), plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.onchain_sats = 10000;
    let Progress::SweepPreview(sweep) = job.advance(&mut backend).unwrap() else {
        panic!()
    };
    job.approve_sweep(&sweep, &backend).unwrap();
    job.advance(&mut backend).unwrap();
    assert_eq!(backend.sent.len(), 1);
    for depth in [0, 5] {
        backend.overtaken = Some(depth);
        let progress = job.advance(&mut backend).unwrap();
        assert!(
            matches!(&progress, Progress::Overtaken { by, confirmations, .. }
                if by == "other" && *confirmations == depth),
            "{progress:?}"
        );
        // A reorganisation can still bring it back: no other send yet.
        assert!(job.approve_sweep(&sweep, &backend).is_err());
    }
    // That other one is gone again. The same transaction goes on.
    backend.overtaken = None;
    job.advance(&mut backend).unwrap();
    assert_eq!(backend.sent, [sweep.clone(), sweep.clone()]);
    backend.overtaken = Some(6);
    // What is left is offered, with its own consent.
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::SweepPreview(_)
    ));
    job.approve_sweep(&sweep, &backend).unwrap();
    backend.snapshot.onchain_sats = 0;
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Complete
    ));
    assert_eq!(backend.sent.len(), 2);
}
#[test]
fn pending_claims_and_reserves_prevent_sweep() {
    let tmp = tempfile::tempdir().unwrap();
    let mut job = Job::begin(&tmp.path().join(JOURNAL_FILE), plan()).unwrap();
    for snapshot in [
        Snapshot {
            lightning_claims: 1,
            ..Default::default()
        },
        Snapshot {
            pending_sweeps: 1,
            ..Default::default()
        },
        Snapshot {
            pending_monitor_events: 1,
            ..Default::default()
        },
        Snapshot {
            anchor_reserve_sats: 25000,
            ..Default::default()
        },
        Snapshot {
            unresolved_local_spends: 1,
            ..Default::default()
        },
        Snapshot {
            unreadable_local_spends: 1,
            ..Default::default()
        },
    ] {
        let mut backend = Fake {
            snapshot,
            ..Default::default()
        };
        assert!(matches!(
            job.advance(&mut backend).unwrap(),
            Progress::Waiting { .. }
        ));
        assert!(backend.sent.is_empty());
    }
}
#[test]
fn named_force_consent_escapes_connected_stalled_negotiation_and_survives_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.channels.push(Channel {
        id: id(1),
        peer: "p".into(),
        connected: true,
        ..Default::default()
    });
    backend.snapshot.channels.push(Channel {
        id: id(2),
        peer: "q".into(),
        connected: true,
        ..Default::default()
    });
    job.advance(&mut backend).unwrap();
    job.advance(&mut backend).unwrap(); // A connected peer never finishes negotiation.
    assert!(backend.closes.borrow().iter().all(|(_, force)| !force));
    assert!(job
        .approve_force(&BTreeSet::from(["unknown".into()]), &backend)
        .is_err());
    job.approve_force(&BTreeSet::from([id(1)]), &backend)
        .unwrap();
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    job.advance(&mut backend).unwrap();
    let forced: Vec<_> = backend
        .closes
        .borrow()
        .iter()
        .filter(|(_, force)| *force)
        .cloned()
        .collect();
    assert_eq!(forced, vec![(id(1), true)]);
}

#[test]
fn failed_cooperative_close_is_not_recorded_and_can_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake {
        close_fails: true,
        ..Default::default()
    };
    backend.snapshot.channels.push(Channel {
        id: id(1),
        ..Default::default()
    });
    let original = std::fs::read(&path).unwrap();
    let Progress::Waiting { close_errors, .. } = job.advance(&mut backend).unwrap() else {
        panic!()
    };
    assert_eq!(close_errors.len(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    backend.close_fails = false;
    job.advance(&mut backend).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(state["cooperative_attempted"], serde_json::json!([id(1)]));
    assert_eq!(backend.closes.borrow().len(), 2);
}

#[test]
fn disconnected_peer_can_be_explicitly_forced_even_when_cooperative_close_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let mut job = Job::begin(&tmp.path().join(JOURNAL_FILE), plan()).unwrap();
    let mut backend = Fake {
        close_fails: true,
        ..Default::default()
    };
    backend.snapshot.channels.push(Channel {
        id: id(1),
        ..Default::default()
    });
    job.advance(&mut backend).unwrap();
    job.approve_force(&BTreeSet::from([id(1)]), &backend)
        .unwrap();
    backend.close_fails = false;
    job.advance(&mut backend).unwrap();
    assert_eq!(
        *backend.closes.borrow(),
        vec![(id(1), false), (id(1), true)]
    );
}

#[test]
fn successful_cooperative_close_is_not_reissued_or_persisted_on_later_ticks() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.channels.push(Channel {
        id: id(1),
        connected: true,
        ..Default::default()
    });
    job.advance(&mut backend).unwrap();
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    // A later tick must not even try to write the journal.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    for _ in 0..3 {
        let Progress::Waiting { close_errors, .. } = job.advance(&mut backend).unwrap() else {
            panic!()
        };
        assert!(close_errors.is_empty());
    }
    assert_eq!(*backend.closes.borrow(), vec![(id(1), false)]);
}
#[test]
fn live_shutdown_state_overrides_missing_or_legacy_attempt_records() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.channels.push(Channel {
        id: id(1),
        shutting_down: true,
        ..Default::default()
    });
    // Crash after LDK persisted shutdown but before the job recorded success.
    let original = std::fs::read(&path).unwrap();
    job.advance(&mut backend).unwrap();
    assert!(backend.closes.borrow().is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    // Older versions recorded failed requests. They must not suppress a retry.
    let mut state: serde_json::Value = serde_json::from_slice(&original).unwrap();
    state["cooperative_attempted"] = serde_json::json!([id(1)]);
    std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    backend.snapshot.channels[0].shutting_down = false;
    job.advance(&mut backend).unwrap();
    assert_eq!(*backend.closes.borrow(), vec![(id(1), false)]);
}

#[test]
fn corrupt_journal_never_becomes_fresh_job() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    std::fs::write(&path, b"{").unwrap();
    assert!(Job::load(&path, &plan()).is_err());
    assert!(Job::begin(&path, plan()).is_err());
}

#[test]
fn destination_and_network_are_immutable_after_consent() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    Job::begin(&path, plan()).unwrap();
    for changed in [
        Plan {
            destination: "n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi".into(),
            ..plan()
        },
        Plan {
            network: "testnet".into(),
            ..plan()
        },
    ] {
        assert!(Job::load(&path, &changed).is_err());
    }
}
#[test]
fn the_fee_rate_can_be_corrected_and_an_approved_sweep_stays_as_it_is() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mistake = Plan {
        fee_rate_sat_vb: 500,
        ..plan()
    };
    Job::begin(&path, mistake.clone()).unwrap();
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    assert_eq!(job.plan().fee_rate_sat_vb, plan().fee_rate_sat_vb);
    let backend = Fake::default();
    let sweep = backend.prepare_sweep(job.plan()).unwrap();
    job.approve_sweep(&sweep, &backend).unwrap();
    let mut job = Job::load(&path, &mistake).unwrap().unwrap();
    let mut backend = Fake::default();
    let progress = job.advance(&mut backend).unwrap();
    let Progress::Confirming { txid, .. } = progress else {
        panic!("{progress:?}")
    };
    assert_eq!(txid, sweep.txid().unwrap());
}
#[test]
fn changed_sweep_or_extra_output_cannot_be_approved() {
    let tmp = tempfile::tempdir().unwrap();
    let mut job = Job::begin(&tmp.path().join(JOURNAL_FILE), plan()).unwrap();
    let backend = Fake::default();
    let sweep = backend.prepare_sweep(&plan()).unwrap();
    let mut changed = sweep.clone();
    changed.fee_sats += 1;
    assert!(job.approve_sweep(&changed, &backend).is_err());
    let mut tx = sweep.tx().unwrap();
    tx.output.push(tx.output[0].clone());
    changed.transaction = bitcoin::consensus::encode::serialize_hex(&tx);
    assert!(job.approve_sweep(&changed, &backend).is_err());
    let redirect = Plan {
        destination: "n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi".into(),
        ..plan()
    };
    assert!(sweep.validate(&redirect).is_err());
}
#[test]
fn failed_journal_write_never_broadcasts_and_poisoned_job_requires_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("job");
    std::fs::create_dir(&path).unwrap();
    let mut job = Job::begin(&path.join(JOURNAL_FILE), plan()).unwrap();
    let mut backend = Fake::default();
    let sweep = backend.prepare_sweep(&plan()).unwrap();
    std::fs::remove_dir_all(&path).unwrap();
    assert!(job.approve_sweep(&sweep, &backend).is_err());
    assert!(job.advance(&mut backend).is_err());
    assert!(backend.sent.is_empty());
}
#[test]
fn normal_startup_refuses_even_malformed_migration_journal() {
    let tmp = tempfile::tempdir().unwrap();
    konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).unwrap();
    std::fs::write(tmp.path().join(JOURNAL_FILE), b"corrupt").unwrap();
    assert!(konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).is_err());
}

#[test]
fn an_id_has_one_written_form_and_the_old_one_is_still_read() {
    assert_eq!(id(1), "88160000000000000000000000000000000001");
    assert_eq!(
        old_id(1),
        "UserChannelId(88160000000000000000000000000000000001)"
    );
    for text in [id(1), old_id(1), format!(" {} ", id(1))] {
        assert_eq!(plain_id(&text), id(1));
        assert_eq!(parse_channel_id(&text).unwrap().0, FIRST_ID + 1);
    }
    assert_eq!(plain_id("nonsense"), "nonsense");
    assert!(parse_channel_id("nonsense").is_err());
}

/// The journal of a box that v0.3.0-rc10 to rc27 locked, byte for byte in
/// their layout: begun, perhaps with a force consent, and nothing closed.
fn old_journal(path: &std::path::Path, force: &[String]) {
    let text = serde_json::to_vec_pretty(&serde_json::json!({
        "version": 1,
        "plan": {"node_id": "node", "network": "regtest", "destination": DEST, "fee_rate_sat_vb": 2},
        "cooperative_attempted": [], "force_approved": force, "sweeps": []
    }))
    .unwrap();
    std::fs::write(path, text).unwrap();
}
fn one_channel(connected: bool) -> Fake {
    let mut backend = Fake::default();
    backend.snapshot.channels.push(Channel {
        id: id(1),
        peer: "p".into(),
        connected,
        ..Default::default()
    });
    backend
}

#[test]
fn a_force_consent_that_an_old_release_never_carried_out_is_asked_again() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    old_journal(&path, &[old_id(1)]);
    // The partner is back: they close together, without the long wait.
    let mut backend = one_channel(true);
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    assert_eq!(job.lapsed_force_consents(), &BTreeSet::from([id(1)]));
    job.advance(&mut backend).unwrap();
    assert_eq!(*backend.closes.borrow(), vec![(id(1), false)]);
    // Nor does it come back to life once this release has written the journal.
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    assert!(job.lapsed_force_consents().is_empty());
    job.advance(&mut backend).unwrap();
    assert_eq!(*backend.closes.borrow(), vec![(id(1), false)]);
    // Typed again, with the warning of this release, it counts.
    old_journal(&path, &[old_id(1)]);
    let mut backend = one_channel(false);
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    job.approve_force(&BTreeSet::from([id(1)]), &backend)
        .unwrap();
    assert!(job.lapsed_force_consents().is_empty());
    job.advance(&mut backend).unwrap();
    assert_eq!(*backend.closes.borrow(), vec![(id(1), true)]);
}

#[test]
fn force_consent_takes_both_written_forms_of_an_id() {
    for text in [id(1), old_id(1)] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(JOURNAL_FILE);
        let mut job = Job::begin(&path, plan()).unwrap();
        let mut backend = one_channel(false);
        job.approve_force(&BTreeSet::from([text]), &backend)
            .unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["force_approved"], serde_json::json!([id(1)]));
        job.advance(&mut backend).unwrap();
        assert_eq!(*backend.closes.borrow(), vec![(id(1), true)]);
    }
}

#[test]
fn an_old_locked_journal_can_be_cancelled_and_start_is_free_again() {
    for force in [vec![], vec![old_id(1)]] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(JOURNAL_FILE);
        old_journal(&path, &force);
        let before = std::fs::read(&path).unwrap();
        assert!(konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).is_err());
        let job = Job::open(&path).unwrap().unwrap();
        let kept = job.cancel(&one_channel(true)).unwrap();
        konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).unwrap();
        assert_eq!(std::fs::read(kept).unwrap(), before, "kept, not deleted");
        // The way out can be begun again later, to any address.
        Job::begin(&path, plan()).unwrap();
    }
}

/// rc10 to rc27 wrote the wrapped id and could not read it back, so no close
/// left the box. When the partner closed meanwhile, that is not our close.
#[test]
fn a_partner_that_closed_meanwhile_does_not_lock_an_old_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    old_journal(&path, &[old_id(1)]);
    let job = Job::open(&path).unwrap().unwrap();
    job.cancel(&Fake::default()).unwrap();
    konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).unwrap();
    // Asked for by this release: the wrapped form no longer proves anything.
    old_journal(&path, &[old_id(1)]);
    let mut job = Job::open(&path).unwrap().unwrap();
    job.approve_force(&BTreeSet::from([id(1)]), &one_channel(false))
        .unwrap();
    job.advance(&mut one_channel(false)).unwrap();
    assert!(job.cancel(&Fake::default()).is_err());
    assert!(Job::open(&path)
        .unwrap()
        .unwrap()
        .cancel(&Fake::default())
        .is_err());
}

#[test]
fn cancel_is_refused_as_soon_as_anything_was_closed_or_sent() {
    let refused = |path: &std::path::Path, backend: &Fake| {
        let before = std::fs::read(path).unwrap();
        let error = Job::open(path)
            .unwrap()
            .unwrap()
            .cancel(backend)
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot be taken back"), "{error}");
        assert_eq!(std::fs::read(path).unwrap(), before);
    };
    // A close that LDK accepted, also when the channel still looks open.
    for force in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(JOURNAL_FILE);
        let mut job = Job::begin(&path, plan()).unwrap();
        let mut backend = one_channel(true);
        if force {
            job.approve_force(&BTreeSet::from([id(1)]), &backend)
                .unwrap();
        }
        job.advance(&mut backend).unwrap();
        drop(job);
        refused(&path, &one_channel(true));
    }
    // Closing already, whoever asked for it.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    old_journal(&path, &[]);
    let mut closing = one_channel(true);
    closing.snapshot.channels[0].shutting_down = true;
    refused(&path, &closing);
    // Approved for a one-sided close under a plain id, and gone. Whether an old
    // release asked for that close is not known.
    old_journal(&path, &[id(1)]);
    refused(&path, &Fake::default());
    // An approved send, not broadcast yet.
    std::fs::remove_file(&path).unwrap();
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Fake::default();
    backend.snapshot.onchain_sats = 10_000;
    let Progress::SweepPreview(sweep) = job.advance(&mut backend).unwrap() else {
        panic!()
    };
    job.approve_sweep(&sweep, &backend).unwrap();
    drop(job);
    refused(&path, &backend);
}

#[test]
fn a_crash_while_a_close_is_being_requested_leaves_no_way_to_cancel() {
    struct Crash(Fake);
    impl Backend for Crash {
        fn snapshot(&self) -> Result<Snapshot> {
            self.0.snapshot()
        }
        fn close(&self, _: &Channel, _: bool) -> Result<()> {
            panic!("the box lost power here")
        }
        fn prepare_sweep(&self, plan: &Plan) -> Result<Sweep> {
            self.0.prepare_sweep(plan)
        }
        fn broadcast(&mut self, sweep: &Sweep, plan: &Plan) -> Result<()> {
            self.0.broadcast(sweep, plan)
        }
        fn confirmations(&self, sweep: &Sweep) -> Result<u32> {
            self.0.confirmations(sweep)
        }
        fn overtaken(&self, sweep: &Sweep) -> Result<Option<(String, u32)>> {
            self.0.overtaken(sweep)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = Crash(one_channel(true));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = job.advance(&mut backend);
    }))
    .is_err());
    let job = Job::open(&path).unwrap().unwrap();
    assert!(job.cancel(&one_channel(true)).is_err());
    // Going on asks again and finishes the request.
    let mut job = Job::load(&path, &plan()).unwrap().unwrap();
    let mut backend = one_channel(true);
    job.advance(&mut backend).unwrap();
    assert_eq!(*backend.closes.borrow(), vec![(id(1), false)]);
}

#[test]
fn an_absent_partner_leaves_the_way_back_open() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&path, plan()).unwrap();
    let mut backend = one_channel(false);
    backend.close_fails = true;
    for _ in 0..3 {
        job.advance(&mut backend).unwrap();
    }
    job.cancel(&backend).unwrap();
    konsensus_lightning::ldk::ensure_no_move_home(tmp.path()).unwrap();
}

#[test]
fn a_wrong_destination_names_the_one_the_journal_was_begun_with() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join(JOURNAL_FILE);
    Job::begin(&path, plan()).unwrap();
    let other = Plan {
        destination: "n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi".into(),
        ..plan()
    };
    let error = Job::load(&path, &other).err().unwrap().to_string();
    assert!(error.contains(DEST), "{error}");
}

/// A release without the ceiling can have begun with a rate above it. That journal must
/// not lock the box: it goes on at the rate of now, and can be taken back.
#[test]
fn a_journal_with_a_rate_above_the_ceiling_is_still_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(JOURNAL_FILE);
    let old = Plan::new("node".into(), "regtest", DEST, 5_000, Some(10_000)).unwrap();
    Job::begin(&path, old).unwrap();
    let job = Job::open(&path).unwrap().unwrap();
    assert_eq!(job.plan().fee_rate_sat_vb, 5_000);
    let job = Job::load(&path, &plan()).unwrap().unwrap();
    assert_eq!(job.plan().fee_rate_sat_vb, 2);
}
