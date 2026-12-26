use bitcoin::{absolute, transaction, Amount, FeeRate, OutPoint, Transaction, TxIn, TxOut};
use konsensus_chain::recovery::{ChainTransaction, RecoveryChain};
use konsensus_core::traits::chain::ChainError;
use konsensus_lightning::{
    move_home::Plan,
    recover::{self, Fate, Job, Keep, Late, Leaving, Progress, Send, Store, TooSmall},
};
use konsensus_recovery::{FoundOutput, RecoveryError, RecoveryKeys, RecoveryScript, Scanner};
use std::sync::Mutex;

struct Chain {
    discovery_unavailable: std::sync::atomic::AtomicBool,
    outputs: Mutex<Vec<FoundOutput>>,
    transactions: Mutex<Vec<ChainTransaction>>,
    sent: Mutex<Vec<Transaction>>,
    /// A chain source that takes no transaction, as Core does in a fee spike.
    refuses: std::sync::atomic::AtomicBool,
    /// Takes the transaction, but the answer is lost on the way back.
    loses_answer: std::sync::atomic::AtomicBool,
    /// Nor does it show the transaction afterwards.
    hides_sent: std::sync::atomic::AtomicBool,
    /// A pruned Core: the blocks of all transactions that are in one are gone.
    pruned: std::sync::atomic::AtomicBool,
    /// Core without an index: an old transaction is found only by its output.
    no_index: std::sync::atomic::AtomicBool,
    /// Takes no transaction that pays exactly this much.
    refuses_sats: std::sync::atomic::AtomicU64,
    /// Number of scripts requested by each `scan` call, in order.
    scanned: Mutex<Vec<usize>>,
}
#[async_trait::async_trait]
impl Scanner for Chain {
    type Error = ChainError;
    async fn scan(&self, scripts: &[RecoveryScript]) -> Result<Vec<FoundOutput>, ChainError> {
        self.scanned.lock().unwrap().push(scripts.len());
        // Like a real chain source, only outputs on the requested scripts are visible.
        Ok(self
            .outputs
            .lock()
            .unwrap()
            .iter()
            .filter(|o| {
                scripts
                    .iter()
                    .any(|s| s.script_pubkey == o.txout.script_pubkey)
            })
            .cloned()
            .collect())
    }
}
#[async_trait::async_trait]
impl RecoveryChain for Chain {
    async fn funding_spend(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        if self
            .discovery_unavailable
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(ChainError::NotAvailable(
                "outside recent discovery window".into(),
            ));
        }
        Ok(self
            .transactions
            .lock()
            .unwrap()
            .iter()
            .find(|t| {
                t.confirmations > 0
                    && t.transaction
                        .input
                        .iter()
                        .any(|i| i.previous_output == outpoint)
            })
            .cloned())
    }
    async fn transaction_of(
        &self,
        output: &FoundOutput,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        let txid = output.outpoint.txid;
        let all = self.transactions.lock().unwrap();
        let spent = all.iter().any(|t| {
            let mut inputs = t.transaction.input.iter();
            inputs.any(|i| i.previous_output == output.outpoint)
        });
        if self.hides_sent.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        if spent && self.no_index.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ChainError::TxNotFound("old".into()));
        }
        let found = all.iter().find(|t| t.transaction.compute_txid() == txid);
        if self.pruned.load(std::sync::atomic::Ordering::Relaxed)
            && found.is_some_and(|t| t.confirmations > 0)
        {
            return Err(ChainError::NotAvailable("pruned".into()));
        }
        Ok(found.cloned())
    }
    async fn unspent_depth(&self, output: &FoundOutput) -> Result<Option<u32>, ChainError> {
        let all = self.transactions.lock().unwrap();
        let mut inputs = all.iter().flat_map(|t| &t.transaction.input);
        if inputs.any(|i| i.previous_output == output.outpoint) {
            return Ok(None);
        }
        let mut made = all.iter().filter(|t| t.confirmations > 0);
        let made = made.find(|t| t.transaction.compute_txid() == output.outpoint.txid);
        Ok(made.map(|t| t.confirmations))
    }
    async fn transaction(
        &self,
        txid: bitcoin::Txid,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        if self.no_index.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ChainError::TxNotFound("old".into()));
        }
        Ok(self
            .transactions
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.transaction.compute_txid() == txid)
            .cloned())
    }
    async fn recheck(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError> {
        Ok(outputs.iter().all(|o| {
            self.outputs
                .lock()
                .unwrap()
                .iter()
                .any(|v| v.outpoint == o.outpoint && v.txout == o.txout && v.confirmations > 0)
        }))
    }
    async fn broadcast(&self, tx: &Transaction) -> Result<(), ChainError> {
        let refused = self.refuses_sats.load(std::sync::atomic::Ordering::Relaxed);
        if self.refuses.load(std::sync::atomic::Ordering::Relaxed)
            || tx.output[0].value.to_sat() == refused
        {
            return Err(ChainError::Backend("fee too low".into()));
        }
        self.sent.lock().unwrap().push(tx.clone());
        self.outputs
            .lock()
            .unwrap()
            .retain(|o| !tx.input.iter().any(|i| i.previous_output == o.outpoint));
        self.transactions.lock().unwrap().push(ChainTransaction {
            transaction: tx.clone(),
            confirmations: 0,
        });
        if self.loses_answer.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ChainError::Connection("no answer".into()));
        }
        Ok(())
    }
}
fn fixture() -> (tempfile::TempDir, RecoveryKeys, Chain, Plan) {
    let dir = tempfile::tempdir().unwrap();
    recover::initialize(dir.path()).unwrap();
    let keys = RecoveryKeys::from_ldk_seed(&[9; 32]).unwrap();
    let close = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: keys.scripts()[1].script_pubkey.clone(),
        }],
    };
    let output = FoundOutput {
        outpoint: OutPoint {
            txid: close.compute_txid(),
            vout: 0,
        },
        txout: close.output[0].clone(),
        confirmations: 1,
    };
    let chain = Chain {
        discovery_unavailable: std::sync::atomic::AtomicBool::new(false),
        outputs: Mutex::new(vec![output]),
        transactions: Mutex::new(vec![ChainTransaction {
            transaction: close,
            confirmations: 1,
        }]),
        sent: Mutex::new(vec![]),
        refuses: std::sync::atomic::AtomicBool::new(false),
        refuses_sats: Default::default(),
        no_index: Default::default(),
        loses_answer: Default::default(),
        hides_sent: Default::default(),
        pruned: Default::default(),
        scanned: Mutex::new(vec![]),
    };
    let plan = Plan::new(
        "node".into(),
        "regtest",
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
        2,
        None,
    )
    .unwrap();
    (dir, keys, chain, plan)
}
#[tokio::test]
async fn consent_is_durable_and_six_confirmations_plus_self_test_gate_completion() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview");
    };
    assert!(chain.sent.lock().unwrap().is_empty());
    assert!(recover::ensure_normal_start(dir.path()).is_err());
    assert!(job.finish(&chain, "test".into()).await.is_err());
    job.approve(&chain, sweep, inputs).await.unwrap();
    drop(job);
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming {
            confirmations: 0,
            ..
        }
    ));
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    for confirmations in 0..6 {
        chain
            .transactions
            .lock()
            .unwrap()
            .last_mut()
            .unwrap()
            .confirmations = confirmations;
        assert!(matches!(
            job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
            Progress::Confirming { .. }
        ));
        assert!(job.finish(&chain, "test".into()).await.is_err());
    }
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    assert!(job.finish(&chain, String::new()).await.is_err());
    // Reorg between self-test and completion must not clear the fence.
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 5;
    assert!(job.finish(&chain, "test".into()).await.is_err());
    assert!(recover::ensure_normal_start(dir.path()).is_err());
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    job.finish(&chain, "tested".into()).await.unwrap();
    recover::ensure_normal_start(dir.path()).unwrap();
}
#[tokio::test]
async fn verification_keeps_its_live_store_while_rebroadcasting_an_evicted_sweep() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let originals = inputs.clone();
    let approved = sweep.tx().unwrap();
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    job.begin_verification("hub".into()).unwrap();
    std::fs::write(dir.path().join("ldk_node_data.sqlite"), b"new live channel").unwrap();
    let mut verification = job.verification().unwrap().clone();
    verification
        .previous_invoices
        .push("expired pending invoice".into());
    verification.invoice = Some("current invoice".into());
    job.save_verification(verification).unwrap();
    // An offline reorg evicts the sweep and restores its original confirmed inputs.
    chain.transactions.lock().unwrap().pop();
    *chain.outputs.lock().unwrap() = originals;
    drop(job);
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert_eq!(
        job.verification().unwrap().previous_invoices,
        vec!["expired pending invoice"]
    );
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::Confirming {
            confirmations: 0,
            ..
        })
    ));
    assert_eq!(
        chain.sent.lock().unwrap().as_slice(),
        &[approved.clone(), approved]
    );
    assert_eq!(
        std::fs::read(dir.path().join("ldk_node_data.sqlite")).unwrap(),
        b"new live channel"
    );
    assert!(recover::ensure_normal_start(dir.path()).is_err());
}

#[tokio::test]
async fn maturity_input_changes_and_unknown_spends_fail_closed() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    chain.outputs.lock().unwrap()[0].confirmations = 1;
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview");
    };
    chain.outputs.lock().unwrap().clear();
    assert!(job
        .approve(&chain, sweep.clone(), inputs.clone())
        .await
        .is_err());
    *chain.outputs.lock().unwrap() = inputs.clone();
    job.approve(&chain, sweep, inputs).await.unwrap();
    chain.outputs.lock().unwrap().clear();
    assert!(job.advance(&chain, &keys, keys.scripts()).await.is_err());
    assert!(chain.sent.lock().unwrap().is_empty());
}
#[tokio::test]
async fn duplicate_sweep_consent_is_rejected() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview");
    };
    job.approve(&chain, sweep.clone(), inputs.clone())
        .await
        .unwrap();
    assert!(job.approve(&chain, sweep, inputs).await.is_err());
}
#[test]
fn changed_plan_corrupt_journal_and_live_stores_are_refused() {
    let (dir, _, _, mut plan) = fixture();
    Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    plan.destination = OTHER.into();
    assert!(Job::load_or_begin(dir.path(), plan.clone(), vec![]).is_err());
    std::fs::write(dir.path().join("recover.json"), b"{broken").unwrap();
    assert!(recover::ensure_normal_start(dir.path()).is_err());
    assert!(Job::load_or_begin(dir.path(), plan, vec![]).is_err());
    std::fs::write(dir.path().join("ldk_node_data.sqlite"), b"stale").unwrap();
    assert!(recover::ensure_fresh_root(dir.path()).is_err());
    assert!(recover::initialize(dir.path()).is_err());
}

#[tokio::test]
async fn confirmed_zero_claim_channel_does_not_strand_other_recovered_funds() {
    let (dir, keys, chain, plan) = fixture();
    let other = OutPoint {
        txid: "ab".repeat(32).parse().unwrap(),
        vout: 1,
    };
    let close = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: other,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: plan.address().unwrap().script_pubkey(),
        }],
    };
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: close,
        confirmations: 6,
    });
    chain.transactions.lock().unwrap()[0].confirmations = 6;
    let mut job =
        Job::load_or_begin(dir.path(), plan.clone(), vec![OutPoint::null(), other]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview");
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    // A long console pause must revalidate saved close txids, not rediscover
    // funding spends in the chain source's bounded recent-block window.
    chain
        .discovery_unavailable
        .store(true, std::sync::atomic::Ordering::Relaxed);
    drop(job);
    let mut job = Job::load_or_begin(dir.path(), plan, vec![OutPoint::null(), other]).unwrap();
    let report = job.finish(&chain, "tested".into()).await.unwrap();
    assert_eq!(report.closing_txids.len(), 2);
}

#[test]
fn verification_resumes_only_its_designated_new_store() {
    let (dir, _, _, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    job.begin_verification("hub".into()).unwrap();
    let id = job.verification().unwrap().store_id.clone();
    // A crash leaves only an unpublished temporary marker/journal. It must
    // neither masquerade as live state nor strand the untouched fresh store.
    std::fs::remove_file(dir.path().join("RECOVERY_STORE")).unwrap();
    std::fs::write(dir.path().join(".recover-store-interrupted"), b"partial").unwrap();
    std::fs::write(dir.path().join(".recover-interrupted"), b"{partial").unwrap();
    drop(job);
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    job.begin_verification("hub".into()).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("RECOVERY_STORE")).unwrap(),
        id
    );
    std::fs::write(
        dir.path().join("ldk_node_data.sqlite"),
        b"new verification store",
    )
    .unwrap();
    assert!(recover::ensure_normal_start(dir.path()).is_err());
    let mut resumed = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    resumed.begin_verification("hub".into()).unwrap();
    assert_eq!(resumed.verification().unwrap().store_id, id);
    assert!(resumed.begin_verification("another hub".into()).is_err());
    std::fs::remove_file(dir.path().join("RECOVERY_STORE")).unwrap();
    assert!(Job::load_or_begin(dir.path(), plan, vec![]).is_err());
}

#[tokio::test]
async fn seed_only_passes_poll_discovered_scripts_until_the_sweep_confirms() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    // First pass: every derived script, hub close still unconfirmed.
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[2000]);
    // Later passes poll only the discovered output's script.
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    chain.outputs.lock().unwrap()[0].confirmations = 1;
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview");
    };
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 1, 1, 2000]
    );
    assert_eq!(inputs.len(), 1);
    job.approve(&chain, sweep, inputs).await.unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming { .. }
    ));
    // Broadcasting and confirming never scan the key space.
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 1, 1, 2000]
    );
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    // Once the sweep confirms, the next pass scans everything again so a late
    // hub close on another channel is not stranded by the narrowed focus.
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    let scanned = chain.scanned.lock().unwrap().clone();
    assert_eq!(scanned.last(), Some(&2000), "{scanned:?}");
    assert_eq!(scanned.iter().filter(|n| **n == 2000).count(), 3);
}

#[tokio::test]
async fn narrowed_pass_that_finds_nothing_falls_back_to_a_full_scan() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    let unconfirmed = chain.outputs.lock().unwrap().clone();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    // The unconfirmed close is evicted before it confirms: the narrowed pass
    // finds nothing and rescans every script within the same pass, so no
    // decision is ever taken on a stale focus.
    chain.outputs.lock().unwrap().clear();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::WaitingForHub
    ));
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[2000, 1, 2000]);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::WaitingForHub
    ));
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 1, 2000, 2000]
    );
    // A restart always begins with a full pass: the focus is never persisted.
    *chain.outputs.lock().unwrap() = unconfirmed;
    job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 1, 2000, 2000, 2000]
    );
    drop(job);
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    assert_eq!(chain.scanned.lock().unwrap().last(), Some(&2000));
}

#[tokio::test]
async fn vanished_multi_script_focus_can_refocus_and_preview_a_later_close() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let mut original_close = chain.transactions.lock().unwrap()[0].transaction.clone();
    original_close.output.push(TxOut {
        value: Amount::from_sat(40_000),
        script_pubkey: keys.scripts()[2].script_pubkey.clone(),
    });
    chain.transactions.lock().unwrap()[0] = ChainTransaction {
        transaction: original_close.clone(),
        confirmations: 0,
    };
    *chain.outputs.lock().unwrap() = original_close
        .output
        .iter()
        .enumerate()
        .map(|(vout, txout)| FoundOutput {
            outpoint: OutPoint {
                txid: original_close.compute_txid(),
                vout: vout as u32,
            },
            txout: txout.clone(),
            confirmations: 0,
        })
        .collect();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));

    // Both focused scripts disappear. The same pass must discover a new close
    // elsewhere, then retain that new focus while it remains unconfirmed.
    let mut later_close = original_close;
    later_close.output = vec![TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: keys.scripts()[0].script_pubkey.clone(),
    }];
    let mut later_output = FoundOutput {
        outpoint: OutPoint {
            txid: later_close.compute_txid(),
            vout: 0,
        },
        txout: later_close.output[0].clone(),
        confirmations: 0,
    };
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: later_close,
        confirmations: 0,
    });
    *chain.outputs.lock().unwrap() = vec![later_output.clone()];
    for _ in 0..2 {
        assert!(matches!(
            job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
            Progress::Unconfirmed { .. }
        ));
    }
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 2, 2000, 1]
    );

    // Once confirmed, the owned focus must still trigger the second full-scan
    // check and preserve the output used to build the preview.
    later_output.confirmations = 1;
    *chain.outputs.lock().unwrap() = vec![later_output.clone()];
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 1;
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("later close preview");
    };
    assert_eq!(inputs, vec![later_output.clone()]);
    assert_eq!(
        sweep.tx().unwrap().input[0].previous_output,
        later_output.outpoint
    );
    assert_eq!(sweep.validate(&plan).unwrap(), 50_000 - sweep.fee_sats);
    assert_eq!(
        chain.scanned.lock().unwrap().as_slice(),
        &[2000, 2, 2000, 1, 1, 2000]
    );
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn viable_focused_sweep_includes_a_later_dust_close_before_preview() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));

    // While the 90,000-sat focused close was unconfirmed, another script closed.
    // Its 600 sats cannot pay for a separate sweep at the frozen 2 sat/vB rate.
    let mut later_close = chain.transactions.lock().unwrap()[0].transaction.clone();
    later_close.output[0] = TxOut {
        value: Amount::from_sat(600),
        script_pubkey: keys.scripts()[0].script_pubkey.clone(),
    };
    let later_output = FoundOutput {
        outpoint: OutPoint {
            txid: later_close.compute_txid(),
            vout: 0,
        },
        txout: later_close.output[0].clone(),
        confirmations: 1,
    };
    assert_eq!(
        keys.build_sweep(
            std::slice::from_ref(&later_output),
            plan.address().unwrap().script_pubkey(),
            FeeRate::from_sat_per_vb(2).unwrap(),
        )
        .unwrap_err(),
        RecoveryError::DustOutput
    );
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: later_close,
        confirmations: 1,
    });
    chain.outputs.lock().unwrap()[0].confirmations = 1;
    chain.outputs.lock().unwrap().push(later_output);
    let all_outputs = chain.outputs.lock().unwrap().clone();

    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("combined preview");
    };
    assert_eq!(inputs, all_outputs);
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[2000, 1, 2000]);
    assert_eq!(sweep.tx().unwrap().input.len(), 2);
    assert_eq!(sweep.validate(&plan).unwrap(), 90_600 - sweep.fee_sats);
    assert!(chain.sent.lock().unwrap().is_empty());
    job.approve(&chain, sweep, inputs).await.unwrap();
    drop(job);

    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming { .. }
    ));
    assert!(chain.outputs.lock().unwrap().is_empty());
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 6;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    job.finish(&chain, "tested".into()).await.unwrap();
    assert!(recover::ensure_normal_start(dir.path()).is_ok());
}

#[tokio::test]
async fn focused_dust_sweep_rescans_for_a_later_confirmed_close() {
    focused_uneconomic_sweep_rescans(600, RecoveryError::DustOutput).await;
}

#[tokio::test]
async fn focused_insufficient_sweep_rescans_for_a_later_confirmed_close() {
    focused_uneconomic_sweep_rescans(100, RecoveryError::InsufficientFunds).await;
}

async fn focused_uneconomic_sweep_rescans(value: u64, expected: RecoveryError) {
    let (dir, keys, chain, plan) = fixture();
    let later_outputs = chain.outputs.lock().unwrap().clone();
    let mut small_close = chain.transactions.lock().unwrap()[0].transaction.clone();
    small_close.output[0] = TxOut {
        value: Amount::from_sat(value),
        script_pubkey: keys.scripts()[0].script_pubkey.clone(),
    };
    let mut small_output = FoundOutput {
        outpoint: OutPoint {
            txid: small_close.compute_txid(),
            vout: 0,
        },
        txout: small_close.output[0].clone(),
        confirmations: 0,
    };
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: small_close,
        confirmations: 0,
    });
    *chain.outputs.lock().unwrap() = vec![small_output.clone()];
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Unconfirmed { .. }
    ));
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[2000]);

    // The small output confirms alongside a 90,000-sat close on another script.
    // At 2 sat/vB to P2PKH, only the combined inputs produce a viable sweep.
    small_output.confirmations = 1;
    chain
        .transactions
        .lock()
        .unwrap()
        .last_mut()
        .unwrap()
        .confirmations = 1;
    let destination = plan.address().unwrap().script_pubkey();
    assert!(destination.is_p2pkh());
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    assert_eq!(plan.fee_rate_sat_vb, 2);
    assert_eq!(
        keys.build_sweep(
            std::slice::from_ref(&small_output),
            destination.clone(),
            fee_rate,
        )
        .unwrap_err(),
        expected
    );
    let mut all_outputs = vec![small_output];
    all_outputs.extend(later_outputs);
    let full_sweep = keys
        .build_sweep(&all_outputs, destination, fee_rate)
        .unwrap();
    *chain.outputs.lock().unwrap() = all_outputs.clone();

    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview after full-scan fallback");
    };
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[2000, 1, 2000]);
    assert_eq!(inputs, all_outputs);
    assert_eq!(sweep.tx().unwrap(), full_sweep.transaction);
    assert_eq!(
        sweep.validate(&plan).unwrap(),
        value + 90_000 - sweep.fee_sats
    );
    assert!(chain.sent.lock().unwrap().is_empty());
    job.approve(&chain, sweep, inputs).await.unwrap();
}

#[tokio::test]
async fn backup_index_keeps_scanning_every_active_channel_script() {
    let (dir, keys, chain, plan) = fixture();
    // Three active channels in the backup; only one has closed so far.
    let active = &keys.scripts()[..3];
    let mut job = Job::load_or_begin(dir.path(), plan, vec![OutPoint::null()]).unwrap();
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    for _ in 0..3 {
        assert!(matches!(
            job.advance(&chain, &keys, active).await.unwrap(),
            Progress::Unconfirmed { .. }
        ));
    }
    assert_eq!(chain.scanned.lock().unwrap().as_slice(), &[3, 3, 3]);
}

const WALLET: [u8; 64] = [6; 64];
const HOME: &str = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
const OTHER: &str = "n2eMqTT929pb1RDNuqEnxdaLau1rxy3efi";
fn to(address: &str, rate: u64) -> Plan {
    Plan::new("node".into(), "regtest", address, rate, None).unwrap()
}
/// A coin at receive (0) or change (1) address `index` of the wallet.
fn wallet_coin(keychain: u32, index: u32, sats: u64, confirmations: u32) -> FoundOutput {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let path: bitcoin::bip32::DerivationPath =
        format!("m/84'/1'/0'/{keychain}/{index}").parse().unwrap();
    let key = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &WALLET)
        .unwrap()
        .derive_priv(&secp, &path)
        .unwrap();
    let key = bitcoin::bip32::Xpub::from_priv(&secp, &key).to_pub();
    FoundOutput {
        outpoint: OutPoint {
            txid: bitcoin::hashes::Hash::from_byte_array([keychain as u8 + 7; 32]),
            vout: index,
        },
        txout: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: bitcoin::Address::p2wpkh(&key, bitcoin::Network::Regtest)
                .script_pubkey(),
        },
        confirmations,
    }
}
fn no_hub(coins: Vec<FoundOutput>) -> (tempfile::TempDir, Chain, Job) {
    let (dir, _, chain, plan) = fixture();
    *chain.outputs.lock().unwrap() = coins;
    let job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    (dir, chain, job)
}
fn confirm(chain: &Chain, confirmations: u32) {
    let mut transactions = chain.transactions.lock().unwrap();
    transactions.last_mut().unwrap().confirmations = confirmations;
}
async fn step(job: &mut Job, chain: &Chain, to: &Plan) -> Leaving {
    job.advance_leaving(chain, &WALLET, &channel_keys(), to)
        .await
        .unwrap()
        .0
}
/// Where the sends out of the box are while the command waits for them.
async fn waiting(job: &mut Job, chain: &Chain, to: &Plan) -> Vec<Fate> {
    let (step, approved) = job
        .advance_leaving(chain, &WALLET, &channel_keys(), to)
        .await
        .unwrap();
    assert!(matches!(step, Leaving::Waiting), "{step:?}");
    approved.into_iter().map(|a| a.fate).collect()
}
fn channel_keys() -> RecoveryKeys {
    RecoveryKeys::from_ldk_seed(&[9; 32]).unwrap()
}
/// The one transaction of a preview.
fn only(step: Leaving) -> Send {
    let Leaving::Preview { mut sends, .. } = step else {
        panic!("{step:?}")
    };
    assert_eq!(sends.len(), 1);
    sends.remove(0)
}
fn made(sweep: konsensus_lightning::move_home::Sweep, inputs: Vec<FoundOutput>) -> Send {
    Send {
        sweep,
        inputs,
        channel_money: false,
        kept: None,
    }
}

#[tokio::test]
async fn leaving_sends_every_coin_once_without_a_hub() {
    // Index 700 is past the first half of the addresses looked at first.
    let (dir, chain, mut job) = no_hub(vec![
        wallet_coin(0, 0, 139_390, 9),
        wallet_coin(1, 3, 82_697, 6),
        wallet_coin(0, 700, 10_000, 1),
    ]);
    let home = to(HOME, 2);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    assert_eq!(inputs.len(), 3);
    let tx = sweep.tx().unwrap();
    assert_eq!(sweep.validate(&home).unwrap() + sweep.fee_sats, 232_087);
    // Never below the rate asked for, and at most a few bytes above.
    let exact = (2 * tx.weight().to_wu()).div_ceil(4);
    assert!(
        (exact..=exact + 4).contains(&sweep.fee_sats),
        "{} sats, {exact} needed",
        sweep.fee_sats
    );
    assert!(chain.sent.lock().unwrap().is_empty());
    job.approve_leaving(&chain, &home, made(sweep.clone(), inputs.clone()))
        .await
        .unwrap();
    // Power cut between consent and broadcast. The owner comes back with
    // another address: the approved transaction goes first, unchanged.
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    let other = to(OTHER, 5);
    for confirmations in 0..6 {
        assert_eq!(
            waiting(&mut job, &chain, &other).await,
            vec![Fate::Confirming(confirmations)]
        );
        confirm(&chain, confirmations + 1);
    }
    assert_eq!(*chain.sent.lock().unwrap(), vec![tx]);
    assert!(job
        .approve_leaving(&chain, &home, made(sweep, inputs))
        .await
        .unwrap_err()
        .to_string()
        .contains("already authorized"));
    assert!(matches!(
        step(&mut job, &chain, &other).await,
        Leaving::Empty { too_small, kept: 0, store: 0 } if too_small == TooSmall::default()
    ));
    // Money that arrives later is a new send with its own consent.
    chain
        .outputs
        .lock()
        .unwrap()
        .push(wallet_coin(0, 8, 50_000, 1));
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &other).await);
    job.approve_leaving(&chain, &other, made(sweep, inputs))
        .await
        .unwrap();
    assert!(recover::ensure_normal_start(dir.path()).is_err());
    assert_eq!(job.sent().unwrap().sends.len(), 2);
}

#[tokio::test]
async fn leaving_includes_channel_money_that_was_swept_to_the_box_itself() {
    let (dir, keys, chain, _) = fixture();
    let own = recover::wallet_address(&WALLET, bitcoin::Network::Regtest).unwrap();
    let mut job = Job::load_or_begin(dir.path(), to(&own.to_string(), 2), vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let swept = sweep.tx().unwrap();
    job.approve(&chain, sweep, inputs).await.unwrap();
    let home = to(HOME, 2);
    // A fee spike keeps the channel money waiting. Other coins still go.
    chain
        .refuses
        .store(true, std::sync::atomic::Ordering::Relaxed);
    chain
        .outputs
        .lock()
        .unwrap()
        .push(wallet_coin(0, 5, 20_000, 9));
    let Send { inputs, .. } = only(step(&mut job, &chain, &home).await);
    assert_eq!(inputs, vec![wallet_coin(0, 5, 20_000, 9)]);
    chain
        .refuses
        .store(false, std::sync::atomic::Ordering::Relaxed);
    chain.outputs.lock().unwrap().pop();
    // On its way, and nothing else here: wait for it, do not say "empty".
    assert_eq!(
        waiting(&mut job, &chain, &home).await,
        vec![Fate::Confirming(0)]
    );
    confirm(&chain, 6);
    chain.outputs.lock().unwrap().extend([
        FoundOutput {
            outpoint: OutPoint::new(swept.compute_txid(), 0),
            txout: swept.output[0].clone(),
            confirmations: 6,
        },
        wallet_coin(1, 0, 49_695, 40),
    ]);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    assert_eq!(inputs.len(), 2);
    assert_eq!(
        sweep.validate(&home).unwrap() + sweep.fee_sats,
        swept.output[0].value.to_sat() + 49_695
    );
}

#[tokio::test]
async fn leaving_works_after_a_hub_test_that_never_came_and_then_ends_it() {
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 49_695, 6)]);
    job.begin_verification("hub".into()).unwrap();
    let home = to(HOME, 2);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    job.approve_leaving(&chain, &home, made(sweep, inputs))
        .await
        .unwrap();
    assert!(job.begin_verification("hub".into()).is_err());
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    assert!(job.begin_verification("hub".into()).is_err());
    // A partner that closes only now: its money still comes home.
    confirm(&chain, 6);
    let late = another_close(&chain, 9, 60_000, 1);
    let Progress::SweepPreview { sweep, inputs } = offered(&mut job, &chain).await else {
        panic!("preview")
    };
    assert_eq!(inputs[0].outpoint, late);
    job.approve(&chain, sweep, inputs).await.unwrap();
}

#[tokio::test]
async fn a_send_the_chain_refuses_is_kept_and_repeated_unchanged() {
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 49_695, 6)]);
    let home = to(HOME, 1);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    let approved = sweep.tx().unwrap();
    job.approve_leaving(&chain, &home, made(sweep, inputs))
        .await
        .unwrap();
    chain
        .refuses
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(
        waiting(&mut job, &chain, &home).await[..],
        [Fate::Refused(_)]
    ));
    chain
        .refuses
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    // A higher rate now does not make a second transaction.
    assert_eq!(
        waiting(&mut job, &chain, &to(HOME, 50)).await,
        vec![Fate::Confirming(0)]
    );
    assert_eq!(*chain.sent.lock().unwrap(), vec![approved]);
}

#[tokio::test]
async fn a_send_the_chain_no_longer_shows_does_not_lock_later_money() {
    let (_dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 49_695, 6)]);
    let home = to(HOME, 2);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    let txid = sweep.txid().unwrap();
    job.approve_leaving(&chain, &home, made(sweep, inputs.clone()))
        .await
        .unwrap();
    // Its coin was thrown out of its block: wait for it, choose nothing new.
    let mut old = inputs[0].clone();
    old.confirmations = 0;
    let other = wallet_coin(0, 1, 30_000, 3);
    *chain.outputs.lock().unwrap() = vec![old, other.clone()];
    assert!(matches!(
        waiting(&mut job, &chain, &home).await[..],
        [Fate::WaitsFor(_)]
    ));
    // Weeks later, Core without a transaction index: spent, and not found.
    *chain.outputs.lock().unwrap() = vec![other];
    let (now, approved) = job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &home)
        .await
        .unwrap();
    let Send { inputs, .. } = only(now);
    assert_eq!(
        (&approved[0].txid, &approved[0].fate),
        (&txid, &Fate::Unseen)
    );
    assert_eq!(inputs, vec![wallet_coin(0, 1, 30_000, 3)]);
}

#[tokio::test]
async fn leaving_says_what_stays_and_waits_for_what_comes() {
    let home = to(HOME, 10);
    let (_dir, chain, mut job) = no_hub(vec![
        wallet_coin(0, 0, 50_000, 6),
        wallet_coin(0, 1, 682, 6),
        wallet_coin(0, 2, 7_000, 0),
    ]);
    let step_now = step(&mut job, &chain, &home).await;
    let Leaving::Preview { too_small, .. } = step_now else {
        panic!("preview")
    };
    let Send { inputs, .. } = only(step_now);
    assert_eq!(inputs, vec![wallet_coin(0, 0, 50_000, 6)]);
    assert_eq!(
        too_small,
        TooSmall {
            coins: 1,
            sats: 682
        }
    );
    chain.outputs.lock().unwrap().remove(0);
    assert!(matches!(
        step(&mut job, &chain, &home).await,
        Leaving::Unconfirmed { sats: 7_000 }
    ));
    // Worth more than its input, less than a whole transaction.
    *chain.outputs.lock().unwrap() = vec![wallet_coin(0, 1, 1_200, 6)];
    assert!(matches!(
        step(&mut job, &chain, &home).await,
        Leaving::Empty {
            too_small: TooSmall {
                coins: 1,
                sats: 1_200
            },
            kept: 0,
            store: 0,
        }
    ));
}

#[tokio::test]
async fn leaving_refuses_wrong_places_and_changed_coins() {
    assert!(Plan::new("node".into(), "bitcoin", HOME, 2, None).is_err());
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 49_695, 6)]);
    let own = recover::wallet_address(&WALLET, bitcoin::Network::Regtest).unwrap();
    let error = job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &to(&own.to_string(), 2))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("belongs to the box you are leaving"),
        "{error}"
    );
    let stranger = Plan {
        node_id: "another".into(),
        ..to(HOME, 2)
    };
    assert!(job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &stranger)
        .await
        .is_err());
    let home = to(HOME, 2);
    let Send { sweep, inputs, .. } = only(step(&mut job, &chain, &home).await);
    let before = std::fs::read(dir.path().join("recover.json")).unwrap();
    // Approved for one address, asked for another; a wrong fee; a gone coin.
    assert!(job
        .approve_leaving(&chain, &to(OTHER, 2), made(sweep.clone(), inputs.clone()))
        .await
        .is_err());
    let mut wrong_fee = sweep.clone();
    wrong_fee.fee_sats += 1;
    assert!(job
        .approve_leaving(&chain, &home, made(wrong_fee, inputs.clone()))
        .await
        .is_err());
    chain.outputs.lock().unwrap().clear();
    assert!(job
        .approve_leaving(&chain, &home, made(sweep, inputs))
        .await
        .is_err());
    assert_eq!(
        std::fs::read(dir.path().join("recover.json")).unwrap(),
        before
    );
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn leaving_takes_closed_channel_money_that_nobody_has_swept() {
    // The partner has closed; the recovery that would sweep it never ran.
    let (dir, keys, chain, plan) = fixture();
    let close = chain.outputs.lock().unwrap()[0].clone();
    chain
        .outputs
        .lock()
        .unwrap()
        .push(wallet_coin(0, 0, 49_695, 6));
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let home = to(HOME, 2);
    let Leaving::Preview { sends, .. } = step(&mut job, &chain, &home).await else {
        panic!("preview")
    };
    let amounts: Vec<_> = sends
        .iter()
        .map(|s| {
            let total = s.sweep.validate(&home).unwrap() + s.sweep.fee_sats;
            (s.channel_money, total)
        })
        .collect();
    assert_eq!(amounts, vec![(true, 90_000), (false, 49_695)]);
    let tx = sends[0].sweep.tx().unwrap();
    assert_eq!(tx.input[0].previous_output, close.outpoint);
    assert_eq!(
        tx.input[0].sequence.0, 1,
        "an anchor output needs its one block"
    );
    for send in sends {
        job.approve_leaving(&chain, &home, send).await.unwrap();
    }
    assert!(job.sent().unwrap().channel_money);
    // Both go out in one pass, and a later recovery finds nothing to sweep.
    assert_eq!(
        waiting(&mut job, &chain, &home).await,
        vec![Fate::Confirming(0); 2]
    );
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
    for transaction in chain.transactions.lock().unwrap().iter_mut() {
        transaction.confirmations = 6;
    }
    assert!(matches!(
        step(&mut job, &chain, &home).await,
        Leaving::Empty { too_small, kept: 0, store: 0 } if too_small == TooSmall::default()
    ));
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::WaitingForHub
    ));
}

#[tokio::test]
async fn channel_money_too_small_or_too_new_is_named_not_forgotten() {
    let home = to(HOME, 50);
    let (dir, _, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    chain.outputs.lock().unwrap()[0].txout.value = Amount::from_sat(3_000);
    assert!(matches!(
        step(&mut job, &chain, &home).await,
        Leaving::Empty {
            too_small: TooSmall {
                coins: 1,
                sats: 3_000
            },
            kept: 0,
            store: 0,
        }
    ));
    chain.outputs.lock().unwrap()[0].confirmations = 0;
    assert!(matches!(
        step(&mut job, &chain, &home).await,
        Leaving::Unconfirmed { sats: 3_000 }
    ));
}

/// Channel money and wallet money, both approved and nothing sent yet.
async fn two_approved() -> (tempfile::TempDir, Chain, Job, [String; 2], [u64; 2]) {
    let (dir, _, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let home = to(HOME, 2);
    let coin = wallet_coin(0, 0, 49_695, 6);
    chain.outputs.lock().unwrap().push(coin);
    let Leaving::Preview { sends, .. } = step(&mut job, &chain, &home).await else {
        panic!("preview")
    };
    let of = |i: usize| {
        let sweep = &sends[i].sweep;
        (sweep.txid().unwrap(), sweep.validate(&home).unwrap())
    };
    let (channel, wallet) = (of(0), of(1));
    for send in sends {
        job.approve_leaving(&chain, &home, send).await.unwrap();
    }
    let ids = [channel.0, wallet.0];
    (dir, chain, job, ids, [channel.1, wallet.1])
}
fn set_depth(chain: &Chain, txid: &str, confirmations: u32) {
    let mut transactions = chain.transactions.lock().unwrap();
    let found = transactions
        .iter_mut()
        .find(|t| t.transaction.compute_txid().to_string() == txid);
    found.unwrap().confirmations = confirmations;
}

#[tokio::test]
async fn one_of_two_refused_does_not_hide_or_stop_the_other() {
    for refused in [0, 1] {
        let (dir, chain, mut job, ids, sats) = two_approved().await;
        let home = to(HOME, 2);
        let limit = &chain.refuses_sats;
        limit.store(sats[refused], std::sync::atomic::Ordering::Relaxed);
        let (step_now, approved) = job
            .advance_leaving(&chain, &WALLET, &channel_keys(), &home)
            .await
            .unwrap();
        assert!(matches!(step_now, Leaving::Waiting));
        // Each by its own id, amount and place.
        for i in [0, 1] {
            assert_eq!(approved[i].txid, ids[i]);
            assert_eq!(approved[i].sats, sats[i]);
            assert_eq!(approved[i].destination, HOME);
            if i == refused {
                assert!(matches!(approved[i].fate, Fate::Refused(_)));
            } else {
                assert_eq!(approved[i].fate, Fate::Confirming(0));
            }
        }
        // The one that went out is followed to its end, also in a new run.
        let other = 1 - refused;
        set_depth(&chain, &ids[other], 6);
        let mut job = Job::resume(dir.path()).unwrap().unwrap();
        let fates = waiting(&mut job, &chain, &home).await;
        assert_eq!(fates[other], Fate::Final);
        assert!(matches!(fates[refused], Fate::Refused(_)));
        // Fees fall: the same transaction goes, and only that one.
        limit.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            waiting(&mut job, &chain, &home).await[refused],
            Fate::Confirming(0)
        );
        set_depth(&chain, &ids[refused], 6);
        assert!(matches!(
            step(&mut job, &chain, &home).await,
            Leaving::Empty { .. }
        ));
        assert_eq!(chain.sent.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn one_of_two_replaced_by_another_copy_of_the_words_is_not_called_arrived() {
    let (dir, chain, mut job, ids, _) = two_approved().await;
    let home = to(HOME, 2);
    waiting(&mut job, &chain, &home).await;
    set_depth(&chain, &ids[0], 6);
    // Another copy of the words has spent the wallet's coin.
    chain
        .transactions
        .lock()
        .unwrap()
        .retain(|t| t.transaction.compute_txid().to_string() != ids[1]);
    for mut job in [job, Job::resume(dir.path()).unwrap().unwrap()] {
        let (step_now, approved) = job
            .advance_leaving(&chain, &WALLET, &channel_keys(), &home)
            .await
            .unwrap();
        assert!(matches!(step_now, Leaving::Empty { .. }));
        assert_eq!(approved[0].fate, Fate::Final);
        assert_eq!(approved[1].fate, Fate::Unseen);
    }
    assert_eq!(chain.sent.lock().unwrap().len(), 2, "nothing new is sent");
}

#[tokio::test]
async fn a_stop_between_the_two_consents_sends_the_first_and_asks_for_the_second() {
    let (dir, _, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let home = to(HOME, 2);
    let coin = wallet_coin(0, 0, 49_695, 6);
    chain.outputs.lock().unwrap().push(coin.clone());
    let Leaving::Preview { mut sends, .. } = step(&mut job, &chain, &home).await else {
        panic!("preview")
    };
    let first = sends.remove(0);
    let id = first.sweep.txid().unwrap();
    job.approve_leaving(&chain, &home, first).await.unwrap();
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    assert_eq!(
        waiting(&mut job, &chain, &home).await,
        vec![Fate::Confirming(0)]
    );
    set_depth(&chain, &id, 6);
    let Send { inputs, .. } = only(step(&mut job, &chain, &home).await);
    assert_eq!(inputs, vec![coin]);
}

#[tokio::test]
async fn a_send_of_swept_money_waits_for_the_sweep_after_a_reorganisation() {
    let (dir, keys, chain, _) = fixture();
    let own = recover::wallet_address(&WALLET, bitcoin::Network::Regtest).unwrap();
    let mut job = Job::load_or_begin(dir.path(), to(&own.to_string(), 2), vec![]).unwrap();
    let close = chain.outputs.lock().unwrap()[0].clone();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let swept = sweep.tx().unwrap();
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.settle_approved(&chain).await.unwrap();
    confirm(&chain, 1);
    let coin = FoundOutput {
        outpoint: OutPoint::new(swept.compute_txid(), 0),
        txout: swept.output[0].clone(),
        confirmations: 1,
    };
    chain.outputs.lock().unwrap().push(coin.clone());
    let home = to(HOME, 2);
    let send = only(step(&mut job, &chain, &home).await);
    job.approve_leaving(&chain, &home, send).await.unwrap();
    // The sweep is thrown out of its block before the send goes out.
    chain.transactions.lock().unwrap().pop();
    *chain.outputs.lock().unwrap() = vec![close];
    let fates = waiting(&mut job, &chain, &home).await;
    assert_eq!(fates[0], Fate::Confirming(0), "the sweep goes first");
    assert_eq!(
        fates[1],
        Fate::WaitsFor(swept.compute_txid().to_string()),
        "not sent, and not called spent"
    );
    confirm(&chain, 1);
    chain.outputs.lock().unwrap().push(coin);
    assert_eq!(
        waiting(&mut job, &chain, &home).await,
        vec![Fate::Confirming(1), Fate::Confirming(0)]
    );
}

#[tokio::test]
async fn a_close_that_comes_after_the_recovery_is_done_is_still_collected() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    assert!(!job.knows_all_channels());
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.settle_approved(&chain).await.unwrap();
    confirm(&chain, 6);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    job.finish(&chain, "tested".into()).await.unwrap();
    assert!(matches!(
        job.late_closes(&chain, &keys, keys.scripts())
            .await
            .unwrap(),
        Late::Nothing
    ));
    // Weeks later the second partner closes.
    let mut late = chain.transactions.lock().unwrap()[0].transaction.clone();
    late.input[0].previous_output.vout = 7;
    late.output[0].script_pubkey = keys.scripts()[9].script_pubkey.clone();
    late.output[0].value = Amount::from_sat(60_000);
    let output = FoundOutput {
        outpoint: OutPoint::new(late.compute_txid(), 0),
        txout: late.output[0].clone(),
        confirmations: 0,
    };
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: late,
        confirmations: 1,
    });
    chain.outputs.lock().unwrap().push(output);
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    assert!(job.done());
    assert!(matches!(
        job.late_closes(&chain, &keys, keys.scripts())
            .await
            .unwrap(),
        Late::Unconfirmed { sats: 60_000 }
    ));
    chain.outputs.lock().unwrap()[0].confirmations = 1;
    let Late::Sweep { sweep, inputs } = job
        .late_closes(&chain, &keys, keys.scripts())
        .await
        .unwrap()
    else {
        panic!("the late close")
    };
    assert_eq!(sweep.validate(&plan).unwrap() + sweep.fee_sats, 60_000);
    job.approve(&chain, sweep, inputs).await.unwrap();
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::Confirming { .. })
    ));
    assert_eq!(chain.sent.lock().unwrap().len(), 2);
    recover::ensure_normal_start(dir.path()).unwrap();
}

#[tokio::test]
async fn an_old_close_of_a_backup_channel_does_not_stop_the_recovery() {
    // The close is far older than the blocks that Core searches, no index.
    let (dir, keys, chain, plan) = fixture();
    let set = |flag: &std::sync::atomic::AtomicBool| {
        flag.store(true, std::sync::atomic::Ordering::Relaxed)
    };
    set(&chain.no_index);
    set(&chain.discovery_unavailable);
    chain.transactions.lock().unwrap()[0].confirmations = 4_000;
    chain.outputs.lock().unwrap()[0].confirmations = 4_000;
    let funding = vec![OutPoint::null()];
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), funding.clone()).unwrap();
    assert!(job.knows_all_channels());
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.settle_approved(&chain).await.unwrap();
    confirm(&chain, 6);
    let mut job = Job::load_or_begin(dir.path(), plan, funding).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    let report = job.finish(&chain, "tested".into()).await.unwrap();
    assert_eq!(report.closing_txids.len(), 1);
}

#[tokio::test]
async fn a_close_worth_less_than_its_fee_is_named_and_holds_nothing_back() {
    let (dir, keys, chain, plan) = fixture();
    let whole = chain.outputs.lock().unwrap()[0].clone();
    let tiny = |outputs: &mut Vec<FoundOutput>, index: u32| {
        let mut close = chain.transactions.lock().unwrap()[0].transaction.clone();
        close.input[0].previous_output.vout = index;
        close.output[0].value = Amount::from_sat(300);
        outputs.push(FoundOutput {
            outpoint: OutPoint::new(close.compute_txid(), 0),
            txout: close.output[0].clone(),
            confirmations: 3,
        });
        chain.transactions.lock().unwrap().insert(
            1,
            ChainTransaction {
                transaction: close,
                confirmations: 3,
            },
        );
    };
    let mut only_tiny = vec![];
    tiny(&mut only_tiny, 3);
    *chain.outputs.lock().unwrap() = only_tiny.clone();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::TooSmall { sats: 300 }
    ));
    // The other channel closes: its sweep goes, and takes the tiny one along.
    chain.outputs.lock().unwrap().push(whole);
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    assert_eq!(inputs.len(), 2);
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.settle_approved(&chain).await.unwrap();
    confirm(&chain, 6);
    // One more tiny close after that does not stop the recovery either.
    let mut late = vec![];
    tiny(&mut late, 4);
    *chain.outputs.lock().unwrap() = late;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    assert!(matches!(
        job.late_closes(&chain, &keys, keys.scripts())
            .await
            .unwrap(),
        Late::TooSmall { sats: 300 }
    ));
}

/// An approved sweep whose close a reorganisation has put back into the mempool.
fn throw_out_the_close(chain: &Chain, close: &FoundOutput) {
    chain.transactions.lock().unwrap().truncate(1);
    chain.transactions.lock().unwrap()[0].confirmations = 0;
    let mut output = close.clone();
    output.confirmations = 0;
    *chain.outputs.lock().unwrap() = vec![output];
}

#[tokio::test]
async fn a_sweep_that_never_landed_is_not_final_because_its_close_was_reorganised_out() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let close = inputs[0].clone();
    let txid = sweep.txid().unwrap();
    job.approve(&chain, sweep, inputs).await.unwrap();
    throw_out_the_close(&chain, &close);
    for _ in 0..2 {
        let Progress::WaitsFor { txid: id, parent } =
            job.advance(&chain, &keys, keys.scripts()).await.unwrap()
        else {
            panic!("it waits")
        };
        assert_eq!(
            (id, parent),
            (txid.clone(), close.outpoint.txid.to_string())
        );
        assert!(job.finish(&chain, "tested".into()).await.is_err());
        // Also after a restart.
        job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
        assert!(!job.done());
    }
    assert!(chain.sent.lock().unwrap().is_empty());
    // The close is in a block again: the same sweep goes out, and only that one.
    chain.transactions.lock().unwrap()[0].confirmations = 1;
    chain.outputs.lock().unwrap()[0].confirmations = 1;
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming {
            confirmations: 0,
            ..
        }
    ));
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].compute_txid().to_string(), txid);
}

#[tokio::test]
async fn a_final_sweep_is_not_final_any_more_when_its_close_is_in_no_block() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let close = inputs[0].clone();
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    throw_out_the_close(&chain, &close);
    assert!(job.finish(&chain, "tested".into()).await.is_err());
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(
        approved[0].fate,
        Fate::WaitsFor(close.outpoint.txid.to_string())
    );
}

#[tokio::test]
async fn a_late_sweep_that_arrived_and_was_spent_on_does_not_stop_the_next_look() {
    // Core without an index; the next run is weeks after the late sweep.
    let (dir, keys, chain, plan) = fixture();
    chain
        .no_index
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let Late::Sweep { sweep, inputs } = job
        .late_closes(&chain, &keys, keys.scripts())
        .await
        .unwrap()
    else {
        panic!("the late close")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
    // The box spends the money that came home.
    let mut spent = chain.transactions.lock().unwrap()[0].clone();
    spent.transaction.input[0].previous_output =
        OutPoint::new(chain.sent.lock().unwrap()[0].compute_txid(), 0);
    chain.transactions.lock().unwrap().push(spent);
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
}

#[tokio::test]
async fn a_sweep_that_waits_does_not_hide_the_close_of_another_channel() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let Late::Sweep { sweep, inputs } = job
        .late_closes(&chain, &keys, keys.scripts())
        .await
        .unwrap()
    else {
        panic!("the close")
    };
    let close = inputs[0].clone();
    job.approve(&chain, sweep, inputs).await.unwrap();
    throw_out_the_close(&chain, &close);
    let mut other = chain.transactions.lock().unwrap()[0].clone();
    other.transaction.input[0].previous_output.vout = 7;
    other.confirmations = 1;
    chain.outputs.lock().unwrap().push(FoundOutput {
        outpoint: OutPoint::new(other.transaction.compute_txid(), 0),
        txout: other.transaction.output[0].clone(),
        confirmations: 1,
    });
    chain.transactions.lock().unwrap().push(other);
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::WaitsFor { .. })
    ));
    let Late::Sweep { sweep, inputs } = job
        .late_closes(&chain, &keys, keys.scripts())
        .await
        .unwrap()
    else {
        panic!("the other close")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    // The second one goes out although the first still waits.
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::Confirming { .. })
    ));
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
    confirm(&chain, 6);
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::WaitsFor { .. })
    ));
}

#[tokio::test]
async fn the_look_at_the_start_says_how_far_a_wallet_must_look() {
    let look = |indices: &'static [u32]| async move {
        let coins = indices.iter().map(|i| wallet_coin(0, *i, 70_000, 3));
        let (_dir, chain, _job) = no_hub(coins.collect());
        recover::onchain_money(&chain, &WALLET, bitcoin::Network::Regtest)
            .await
            .unwrap()
    };
    assert_eq!(look(&[400]).await.addresses, recover::RESTORED_WALLET_GAP);
    // From 600 on a wallet that stops after 1,000 unused ones ends at 1,600.
    let found = look(&[600, 1_800]).await;
    assert_eq!((found.coins, found.sats), (2, 140_000));
    assert!(found.addresses > 1_800, "{}", found.addresses);
}

/// One approved sweep, not sent yet.
async fn one_approved() -> (tempfile::TempDir, Chain, Job, FoundOutput) {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let Progress::SweepPreview { sweep, inputs } =
        job.advance(&chain, &keys, keys.scripts()).await.unwrap()
    else {
        panic!("preview")
    };
    let close = inputs[0].clone();
    job.approve(&chain, sweep, inputs).await.unwrap();
    (dir, chain, job, close)
}

#[tokio::test]
async fn a_send_whose_answer_was_lost_is_not_said_as_not_sent() {
    let (_dir, chain, mut job, _) = one_approved().await;
    chain
        .loses_answer
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Confirming(0));
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_source_that_refuses_what_it_already_has_does_not_make_it_unsent() {
    let (_dir, chain, mut job, close) = one_approved().await;
    job.settle_approved(&chain).await.unwrap();
    confirm(&chain, 3);
    // Its list of coins is behind and still shows the one that was spent.
    chain.outputs.lock().unwrap().push(close);
    chain
        .refuses
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Confirming(3));
    assert!(matches!(
        job.resume_sweeps(&chain).await.unwrap(),
        Some(Progress::Confirming {
            confirmations: 3,
            ..
        })
    ));
}

#[tokio::test]
async fn a_source_without_an_answer_leaves_the_question_open() {
    let (_dir, chain, mut job, _) = one_approved().await;
    chain
        .loses_answer
        .store(true, std::sync::atomic::Ordering::Relaxed);
    chain
        .hides_sent
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let approved = job.settle_approved(&chain).await.unwrap();
    assert!(matches!(approved[0].fate, Fate::Unknown(_)), "{approved:?}");
}

#[tokio::test]
async fn coins_beyond_the_first_thousand_are_named_and_offered_next() {
    let coins = (0..1_007).map(|i| wallet_coin(0, i, 50_000 + u64::from(i), 9));
    let (_dir, chain, mut job) = no_hub(coins.collect());
    let home = to(HOME, 2);
    let Leaving::Preview {
        mut sends, later, ..
    } = step(&mut job, &chain, &home).await
    else {
        panic!("preview")
    };
    assert_eq!(sends[0].inputs.len(), 1_000);
    // The seven smallest.
    assert_eq!(later, (7, 7 * 50_000 + 21));
    job.approve_leaving(&chain, &home, sends.remove(0))
        .await
        .unwrap();
    waiting(&mut job, &chain, &home).await;
    confirm(&chain, 6);
    let Leaving::Preview { sends, later, .. } = step(&mut job, &chain, &home).await else {
        panic!("the rest")
    };
    assert_eq!((sends[0].inputs.len(), later), (7, (0, 0)));
}

#[tokio::test]
async fn a_sweep_that_waits_does_not_hold_back_the_other_channels() {
    let (_dir, chain, mut job, close) = one_approved().await;
    let keys = channel_keys();
    throw_out_the_close(&chain, &close);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::WaitsFor { .. }
    ));
    // Two other partners have closed: one close is in a block, one is not yet.
    for (vout, confirmations) in [(7, 1), (8, 0)] {
        let mut other = chain.transactions.lock().unwrap()[0].clone();
        other.transaction.input[0].previous_output.vout = vout;
        other.confirmations = confirmations;
        chain.outputs.lock().unwrap().push(FoundOutput {
            outpoint: OutPoint::new(other.transaction.compute_txid(), 0),
            txout: other.transaction.output[0].clone(),
            confirmations,
        });
        chain.transactions.lock().unwrap().push(other);
    }
    let progress = offered(&mut job, &chain).await;
    let Progress::SweepPreview { sweep, inputs } = progress else {
        panic!("{progress:?}")
    };
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].confirmations, 1);
    assert_ne!(inputs[0].outpoint, close.outpoint);
    job.approve(&chain, sweep, inputs).await.unwrap();
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming { .. }
    ));
    confirm(&chain, 6);
    // The second one has arrived. The first is still not forgotten.
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::WaitsFor { .. }
    ));
    assert!(job.finish(&chain, "tested".into()).await.is_err());
    assert_eq!(chain.sent.lock().unwrap().len(), 1);
}

fn set(flag: &std::sync::atomic::AtomicBool) {
    flag.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Another partner's close, paying `sats` to the script at `index`.
fn another_close(chain: &Chain, index: usize, sats: u64, confirmations: u32) -> OutPoint {
    let mut close = chain.transactions.lock().unwrap()[0].transaction.clone();
    close.input[0].previous_output.vout = index as u32;
    close.output[0].script_pubkey = channel_keys().scripts()[index].script_pubkey.clone();
    close.output[0].value = Amount::from_sat(sats);
    let outpoint = OutPoint::new(close.compute_txid(), 0);
    chain.outputs.lock().unwrap().push(FoundOutput {
        outpoint,
        txout: close.output[0].clone(),
        confirmations,
    });
    chain.transactions.lock().unwrap().push(ChainTransaction {
        transaction: close,
        confirmations,
    });
    outpoint
}
/// What the box spends its swept money on.
fn spend_on(chain: &Chain, sweep: usize) {
    let mut spent = chain.transactions.lock().unwrap()[0].clone();
    spent.transaction.input[0].previous_output =
        OutPoint::new(chain.sent.lock().unwrap()[sweep].compute_txid(), 0);
    chain.transactions.lock().unwrap().push(spent);
}

#[tokio::test]
async fn a_pruned_core_without_the_block_of_a_sweep_goes_on_everywhere() {
    for seen_final in [false, true] {
        let (dir, chain, mut job, _) = one_approved().await;
        let keys = channel_keys();
        job.resume_sweeps(&chain).await.unwrap();
        confirm(&chain, 600);
        if seen_final {
            assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
        }
        // Days later. Core still lists the swept coin as unspent.
        set(&chain.pruned);
        let mut job = Job::resume(dir.path()).unwrap().unwrap();
        assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
        assert!(matches!(
            job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
            Progress::SelfTest
        ));
        // Without a hub: out with everything.
        assert!(matches!(
            step(&mut job, &chain, &to(HOME, 2)).await,
            Leaving::Empty { .. }
        ));
        // With one: a close that comes after the end, its block gone as well.
        job.finish(&chain, "tested".into()).await.unwrap();
        another_close(&chain, 9, 60_000, 400);
        let mut job = Job::resume(dir.path()).unwrap().unwrap();
        assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
        let late = job.late_closes(&chain, &keys, keys.scripts()).await;
        let Late::Sweep { sweep, inputs } = late.unwrap() else {
            panic!("the late close")
        };
        job.approve(&chain, sweep, inputs).await.unwrap();
        assert_eq!(chain.sent.lock().unwrap().len(), 1);
        job.resume_sweeps(&chain).await.unwrap();
        assert_eq!(chain.sent.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn a_sweep_seen_final_stays_final_when_the_source_cannot_look_it_up() {
    let (_dir, chain, mut job, _) = one_approved().await;
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
    set(&chain.pruned);
    spend_on(&chain, 0);
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
}

#[tokio::test]
async fn a_close_in_no_block_yet_is_said_with_its_amount_and_holds_nothing_back() {
    let (dir, keys, chain, plan) = fixture();
    chain.outputs.lock().unwrap().clear();
    let mut job = Job::load_or_begin(dir.path(), plan, vec![]).unwrap();
    let say = |progress: Progress| format!("{progress:?}");
    let nothing = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    assert_eq!(say(nothing), "WaitingForHub");
    let waiting = another_close(&chain, 9, 60_000, 0);
    for _ in 0..2 {
        let seen = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
        assert_eq!(say(seen), "Unconfirmed { sats: 60000 }");
    }
    // Another partner's close is in a block. It does not wait for the first.
    let ready = another_close(&chain, 8, 70_000, 1);
    // The polls read only what is on its way, and all scripts every ten minutes.
    let mut progress = Progress::WaitingForHub;
    for _ in 0..20 {
        progress = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
        if matches!(progress, Progress::SweepPreview { .. }) {
            break;
        }
    }
    let Progress::SweepPreview { sweep, inputs } = progress else {
        panic!("{progress:?}")
    };
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].outpoint, ready);
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    let seen = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    assert_eq!(say(seen), "Unconfirmed { sats: 60000 }");
    for output in chain.outputs.lock().unwrap().iter_mut() {
        if output.outpoint == waiting {
            output.confirmations = 1;
        }
    }
    for t in chain.transactions.lock().unwrap().iter_mut() {
        t.confirmations = t.confirmations.max(1);
    }
    let progress = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    assert!(
        matches!(progress, Progress::SweepPreview { .. }),
        "{progress:?}"
    );
}

#[tokio::test]
async fn a_late_sweep_that_nobody_watched_does_not_block_the_next_one() {
    // Core without an index, and the box spent what came home.
    let (dir, chain, mut job, _) = one_approved().await;
    let keys = channel_keys();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    job.finish(&chain, "tested".into()).await.unwrap();
    another_close(&chain, 9, 60_000, 1);
    let late = job.late_closes(&chain, &keys, keys.scripts()).await;
    let Late::Sweep { sweep, inputs } = late.unwrap() else {
        panic!("the late close")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    // The owner stopped here. It confirmed, weeks went by, and it was spent.
    confirm(&chain, 5_000);
    spend_on(&chain, 1);
    set(&chain.no_index);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
    another_close(&chain, 7, 50_000, 1);
    // Its own transaction is read by its unspent output.
    let late = job.late_closes(&chain, &keys, keys.scripts()).await;
    assert!(matches!(late.unwrap(), Late::Sweep { .. }));
}

#[tokio::test]
async fn a_box_recovered_by_an_older_release_still_collects() {
    let (dir, chain, mut job, _) = one_approved().await;
    let keys = channel_keys();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    job.finish(&chain, "tested".into()).await.unwrap();
    // Its journal does not say which sweeps were seen final.
    let path = dir.path().join("recover.json");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(r#","was_final":true"#), "{text}");
    std::fs::write(&path, text.replace(r#","was_final":true"#, "")).unwrap();
    spend_on(&chain, 0);
    set(&chain.no_index);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Final);
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
}

/// Looks until the job offers something; every so often it reads all scripts.
async fn offered(job: &mut Job, chain: &Chain) -> Progress {
    let keys = channel_keys();
    let mut progress = Progress::SelfTest;
    for _ in 0..21 {
        progress = job.advance(chain, &keys, keys.scripts()).await.unwrap();
        if matches!(progress, Progress::SweepPreview { .. }) {
            break;
        }
    }
    progress
}

#[tokio::test]
async fn a_sweep_that_is_refused_or_never_mined_does_not_hold_back_the_others() {
    for refused in [true, false] {
        let (_dir, chain, mut job, _) = one_approved().await;
        if refused {
            set(&chain.refuses);
        }
        let keys = channel_keys();
        let first = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
        assert_eq!(format!("{first:?}").starts_with("Refused"), refused);
        let other = another_close(&chain, 9, 60_000, 1);
        let progress = offered(&mut job, &chain).await;
        let Progress::SweepPreview { sweep, inputs } = progress else {
            panic!("{progress:?}")
        };
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].outpoint, other);
        job.approve(&chain, sweep, inputs).await.unwrap();
        // Neither is given up, and neither is final.
        assert!(job.resume_sweeps(&chain).await.unwrap().is_some());
        assert!(job.finish(&chain, "tested".into()).await.is_err());
    }
}

#[tokio::test]
async fn a_fee_rate_typed_by_mistake_can_be_corrected_until_it_is_approved() {
    let (dir, keys, chain, plan) = fixture();
    let mistake = Plan {
        fee_rate_sat_vb: 50,
        ..plan.clone()
    };
    let mut fees = vec![];
    for plan in [&mistake, &plan] {
        let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
        let progress = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
        let Progress::SweepPreview { sweep, inputs } = progress else {
            panic!("{progress:?}")
        };
        fees.push(sweep.fee_sats);
        if fees.len() == 2 {
            job.approve(&chain, sweep, inputs).await.unwrap();
        }
    }
    assert!(fees[0] > 20 * fees[1], "{fees:?}");
    // From here another rate changes nothing about it.
    let mut job = Job::load_or_begin(dir.path(), mistake, vec![]).unwrap();
    job.settle_approved(&chain).await.unwrap();
    let sent = chain.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].output[0].value.to_sat() + fees[1], 90_000);
}

fn allow(flag: &std::sync::atomic::AtomicBool) {
    flag.store(false, std::sync::atomic::Ordering::Relaxed);
}
/// A send of one coin that the chain source refuses, and what is offered at 50 sat/vB.
async fn refused_and_offered() -> (tempfile::TempDir, Chain, Job, Send, Transaction) {
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 700, 49_695, 6)]);
    let send = only(step(&mut job, &chain, &to(HOME, 1)).await);
    let first = send.sweep.tx().unwrap();
    job.approve_leaving(&chain, &to(HOME, 1), send)
        .await
        .unwrap();
    set(&chain.refuses);
    // At the same rate there is nothing to offer, and to another address nothing goes.
    waiting(&mut job, &chain, &to(HOME, 1)).await;
    waiting(&mut job, &chain, &to(OTHER, 50)).await;
    let better = only(step(&mut job, &chain, &to(HOME, 50)).await);
    let tx = better.sweep.tx().unwrap();
    assert_eq!(tx.input[0].previous_output, first.input[0].previous_output);
    assert_eq!(tx.output[0].script_pubkey, first.output[0].script_pubkey);
    (dir, chain, job, better, first)
}

#[tokio::test]
async fn a_refused_send_can_get_a_higher_fee_and_only_one_of_the_two_goes() {
    let (dir, chain, mut job, better, _) = refused_and_offered().await;
    let home = to(HOME, 50);
    let (tx, sats) = (
        better.sweep.tx().unwrap(),
        better.sweep.validate(&home).unwrap(),
    );
    assert_eq!(sats + better.sweep.fee_sats, 49_695);
    job.approve_leaving(&chain, &home, better).await.unwrap();
    allow(&chain.refuses);
    drop(job); // A power cut between the consent and the broadcast.
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    assert_eq!(
        waiting(&mut job, &chain, &home).await,
        vec![Fate::Confirming(0)]
    );
    assert_eq!(*chain.sent.lock().unwrap(), vec![tx]);
    assert_eq!(job.sent().unwrap().sends, vec![sats]);
}

#[tokio::test]
async fn the_older_of_two_versions_can_still_be_the_one_that_arrives() {
    let (dir, chain, mut job, better, first) = refused_and_offered().await;
    let home = to(HOME, 50);
    job.approve_leaving(&chain, &home, better).await.unwrap();
    // Some node had kept the first one, and a miner took it.
    allow(&chain.refuses);
    chain.broadcast(&first).await.unwrap();
    for depth in [0, 1, 6, 6] {
        confirm(&chain, depth);
        let mut job = Job::resume(dir.path()).unwrap().unwrap();
        let approved = job.settle_approved(&chain).await.unwrap();
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].txid, first.compute_txid().to_string());
        assert_eq!(approved[0].sats, first.output[0].value.to_sat());
        let expected = if depth == 6 {
            Fate::Final
        } else {
            Fate::Confirming(depth)
        };
        assert_eq!(approved[0].fate, expected);
    }
    let job = Job::resume(dir.path()).unwrap().unwrap();
    assert_eq!(
        job.sent().unwrap().sends,
        vec![first.output[0].value.to_sat()]
    );
    assert_eq!(chain.sent.lock().unwrap().len(), 1, "never the second too");
}

#[tokio::test]
async fn a_send_that_was_taken_during_the_question_is_not_replaced() {
    let (_dir, chain, mut job, better, first) = refused_and_offered().await;
    allow(&chain.refuses);
    let home = to(HOME, 50);
    assert!(job.approve_leaving(&chain, &home, better).await.is_err());
    assert_eq!(*chain.sent.lock().unwrap(), vec![first]);
}

#[tokio::test]
async fn a_refused_send_does_not_hold_back_money_that_comes_later() {
    let (_dir, chain, mut job, _, _) = refused_and_offered().await;
    let coin = wallet_coin(0, 8, 70_000, 1);
    chain.outputs.lock().unwrap().push(coin.clone());
    let send = only(step(&mut job, &chain, &to(HOME, 1)).await);
    assert_eq!(send.inputs, vec![coin]);
}

#[tokio::test]
async fn a_refused_sweep_can_get_a_higher_fee_also_on_a_box_in_use() {
    let (dir, keys, chain, plan) = fixture();
    let mut job = Job::load_or_begin(dir.path(), plan.clone(), vec![]).unwrap();
    let progress = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    let Progress::SweepPreview { sweep, inputs } = progress else {
        panic!("{progress:?}")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    set(&chain.refuses);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Refused { .. }
    ));
    let higher = Plan {
        fee_rate_sat_vb: 20,
        ..plan
    };
    let mut job = Job::load_or_begin(dir.path(), higher.clone(), vec![]).unwrap();
    let progress = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    let Progress::SweepPreview { sweep, inputs } = progress else {
        panic!("{progress:?}")
    };
    let better = sweep.tx().unwrap();
    job.approve(&chain, sweep, inputs).await.unwrap();
    allow(&chain.refuses);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::Confirming { .. }
    ));
    assert_eq!(*chain.sent.lock().unwrap(), vec![better]);
    confirm(&chain, 6);
    assert!(matches!(
        job.advance(&chain, &keys, keys.scripts()).await.unwrap(),
        Progress::SelfTest
    ));
    // Later, with the box in use, the same for a late close.
    job.finish(&chain, "tested".into()).await.unwrap();
    let late = another_close(&chain, 9, 60_000, 1);
    let found = job
        .late_closes(&chain, &keys, keys.scripts())
        .await
        .unwrap();
    let Late::Sweep { sweep, inputs } = found else {
        panic!("{found:?}")
    };
    job.approve(&chain, sweep, inputs).await.unwrap();
    set(&chain.refuses);
    let highest = Plan {
        fee_rate_sat_vb: 40,
        ..higher
    };
    let mut job = Job::load_or_begin(dir.path(), highest, vec![]).unwrap();
    assert!(job.done());
    let progress = job.resume_sweeps(&chain).await.unwrap().unwrap();
    let (sweep, inputs) = job.pay_more(&keys, &progress).unwrap().unwrap();
    assert_eq!(inputs[0].outpoint, late);
    job.approve(&chain, sweep, inputs).await.unwrap();
}

/// A stranger, or the store of this box itself, spends one of the wallet's coins.
fn taken_by_another(chain: &Chain, coin: &FoundOutput) {
    let mut outputs = chain.outputs.lock().unwrap();
    outputs.retain(|output| output.outpoint != coin.outpoint);
}
/// Approves the only send of a preview, and gives it back as it was.
async fn approve_only(job: &mut Job, chain: &Chain, to: &Plan) -> Send {
    let send = only(step(job, chain, to).await);
    let same = Send {
        sweep: send.sweep.clone(),
        inputs: send.inputs.clone(),
        channel_money: send.channel_money,
        kept: send.kept.clone(),
    };
    job.approve_leaving(chain, to, send).await.unwrap();
    same
}

#[tokio::test]
async fn a_send_that_lost_one_coin_gives_the_others_back() {
    let coins = [
        wallet_coin(0, 0, 40_000, 6),
        wallet_coin(0, 1, 50_000, 6),
        wallet_coin(0, 2, 60_000, 6),
    ];
    let (dir, chain, mut job) = no_hub(coins.to_vec());
    let home = to(HOME, 2);
    set(&chain.refuses);
    let first = approve_only(&mut job, &chain, &home).await;
    assert_eq!(job.promised().len(), 3, "all its coins are locked");
    assert!(matches!(
        waiting(&mut job, &chain, &home).await[..],
        [Fate::Refused(_)]
    ));
    taken_by_another(&chain, &coins[1]);
    let (step_now, approved) = job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &home)
        .await
        .unwrap();
    assert_eq!(approved[0].fate, Fate::Overtaken);
    let second = only(step_now);
    let left: Vec<_> = second.inputs.iter().map(|i| i.outpoint).collect();
    assert_eq!(left, [coins[0].outpoint, coins[2].outpoint]);
    job.approve_leaving(&chain, &home, second).await.unwrap();
    // The lost coin comes back. Still only the second one goes, also in a new run:
    // the first would be in its way.
    chain.outputs.lock().unwrap().push(coins[1].clone());
    allow(&chain.refuses);
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Overtaken);
    assert_eq!(approved[1].fate, Fate::Confirming(0));
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_ne!(sent[0], first.sweep.tx().unwrap());
    // What came back is offered by itself after that.
    confirm(&chain, 6);
    let third = only(step(&mut job, &chain, &home).await);
    assert_eq!(third.inputs[0].outpoint, coins[1].outpoint);
    assert_eq!(job.promised().len(), 2);
}

#[tokio::test]
async fn a_sweep_that_lost_one_close_does_not_stop_the_recovery() {
    let (_dir, keys, chain, plan) = fixture();
    let friend = another_close(&chain, 9, 60_000, 1);
    let mut job = Job::load_or_begin(_dir.path(), plan, vec![]).unwrap();
    let offer = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    let Progress::SweepPreview { sweep, inputs } = offer else {
        panic!("{offer:?}")
    };
    assert_eq!(inputs.len(), 2);
    set(&chain.refuses);
    job.approve(&chain, sweep, inputs.clone()).await.unwrap();
    let hub = inputs.iter().find(|i| i.outpoint != friend).unwrap();
    taken_by_another(&chain, hub);
    let offer = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
    let Progress::SweepPreview { sweep, inputs } = offer else {
        panic!("the friend's money is offered again: {offer:?}")
    };
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].outpoint, friend);
    let sats = sweep.validate(job.plan()).unwrap();
    allow(&chain.refuses);
    job.approve(&chain, sweep, inputs).await.unwrap();
    job.resume_sweeps(&chain).await.unwrap();
    confirm(&chain, 6);
    assert!(job.resume_sweeps(&chain).await.unwrap().is_none());
    assert_eq!(job.swept_sats().unwrap(), sats, "only what arrives counts");
    let report = job.finish(&chain, "tested".into()).await.unwrap();
    assert_eq!((report.sweep_txids.len(), report.recovered_sats), (1, sats));
}

#[tokio::test]
async fn a_send_whose_coins_are_all_spent_is_not_called_overtaken() {
    let coin = wallet_coin(0, 0, 40_000, 6);
    let (_dir, chain, mut job) = no_hub(vec![coin.clone()]);
    let home = to(HOME, 2);
    set(&chain.refuses);
    approve_only(&mut job, &chain, &home).await;
    taken_by_another(&chain, &coin);
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Unseen, "it may have arrived");
    assert_eq!(job.promised().len(), 1);
}

fn keep(sats: u64) -> Keep {
    let own = wallet_coin(0, 40, 1, 1).txout.script_pubkey;
    Keep {
        sats,
        address: bitcoin::Address::from_script(&own, bitcoin::Network::Regtest).unwrap(),
    }
}

#[tokio::test]
async fn a_box_that_may_have_to_close_a_channel_keeps_a_coin_for_the_fee() {
    let home = to(HOME, 2);
    // The smallest single coin that is enough stays. The rest goes.
    let coins = [12_000, 31_000, 48_000, 200_000];
    let coins: Vec<_> = (0..4)
        .map(|i| wallet_coin(0, i, coins[i as usize], 6))
        .collect();
    let (_dir, chain, mut job) = no_hub(coins.clone());
    job.keep_for_close(Some(keep(25_000)));
    let send = approve_only(&mut job, &chain, &home).await;
    assert_eq!(send.inputs.len(), 3);
    assert!(send.kept.is_none());
    assert!(send.inputs.iter().all(|i| i.outpoint != coins[1].outpoint));
    waiting(&mut job, &chain, &home).await;
    confirm(&chain, 6);
    let end = step(&mut job, &chain, &home).await;
    assert!(
        matches!(end, Leaving::Empty { kept: 31_000, .. }),
        "{end:?}"
    );
    // The close is in a block: nothing is kept any more.
    job.keep_for_close(None);
    let last = only(step(&mut job, &chain, &home).await);
    assert_eq!(last.inputs[0].outpoint, coins[1].outpoint);
}

#[tokio::test]
async fn one_large_coin_is_sent_and_only_the_fee_money_comes_back() {
    let home = to(HOME, 2);
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 900_000, 6)]);
    job.keep_for_close(Some(keep(25_000)));
    let send = approve_only(&mut job, &chain, &home).await;
    let tx = send.sweep.tx().unwrap();
    let own = send.kept.clone().unwrap();
    assert_eq!(tx.output.len(), 2);
    assert_eq!(tx.output[1], own);
    assert_eq!(own.value.to_sat(), 25_000);
    assert_eq!(own.script_pubkey, keep(1).address.script_pubkey());
    let sats = send.sats(&home).unwrap();
    assert_eq!(sats + 25_000 + send.sweep.fee_sats, 900_000);
    assert!(send.sweep.fee_sats >= (2 * tx.weight().to_wu()).div_ceil(4));
    // Read back from disk, with the same check of where everything goes.
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    job.keep_for_close(Some(keep(25_000)));
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(
        (approved[0].sats, &approved[0].fate),
        (sats, &Fate::Confirming(0))
    );
    assert_eq!(job.sent().unwrap().sends, vec![sats]);
    confirm(&chain, 6);
    chain.outputs.lock().unwrap().push(FoundOutput {
        outpoint: OutPoint::new(tx.compute_txid(), 1),
        txout: own,
        confirmations: 6,
    });
    let end = step(&mut job, &chain, &home).await;
    assert!(
        matches!(end, Leaving::Empty { kept: 25_000, .. }),
        "{end:?}"
    );
}

#[tokio::test]
async fn a_send_that_keeps_something_back_can_only_pay_the_owner_and_this_box() {
    let home = to(HOME, 2);
    let (_dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 900_000, 6)]);
    job.keep_for_close(Some(keep(25_000)));
    let mut send = only(step(&mut job, &chain, &home).await);
    send.kept = None;
    assert!(job.approve_leaving(&chain, &home, send).await.is_err());
    // The other way round: the money of the owner to this box.
    let mut send = only(step(&mut job, &chain, &home).await);
    let mut tx = send.sweep.tx().unwrap();
    tx.output.swap(0, 1);
    send.sweep.transaction = bitcoin::consensus::encode::serialize_hex(&tx);
    assert!(job.approve_leaving(&chain, &home, send).await.is_err());
}

#[tokio::test]
async fn a_wallet_with_less_than_the_fee_money_stays_as_it_is() {
    let (_dir, chain, mut job) = no_hub(vec![
        wallet_coin(0, 0, 9_000, 6),
        wallet_coin(0, 1, 11_000, 6),
    ]);
    job.keep_for_close(Some(keep(25_000)));
    let end = step(&mut job, &chain, &to(HOME, 2)).await;
    assert!(
        matches!(end, Leaving::Empty { kept: 20_000, .. }),
        "{end:?}"
    );
    // A little more than that: what would go is not worth a transaction.
    chain
        .outputs
        .lock()
        .unwrap()
        .push(wallet_coin(0, 2, 5_100, 6));
    let end = step(&mut job, &chain, &to(HOME, 2)).await;
    assert!(
        matches!(end, Leaving::Empty { kept: 25_100, .. }),
        "{end:?}"
    );
}

#[tokio::test]
async fn the_same_address_in_capitals_is_the_same_address() {
    let small = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    let (_dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 49_695, 6)]);
    set(&chain.refuses);
    approve_only(&mut job, &chain, &to(small, 1)).await;
    let capitals = to(&small.to_uppercase(), 50);
    let better = only(step(&mut job, &chain, &capitals).await);
    let tx = better.sweep.tx().unwrap();
    job.approve_leaving(&chain, &capitals, better)
        .await
        .unwrap();
    allow(&chain.refuses);
    waiting(&mut job, &chain, &capitals).await;
    assert_eq!(*chain.sent.lock().unwrap(), vec![tx]);
}

#[tokio::test]
async fn every_refused_sweep_can_get_a_higher_fee_while_another_confirms() {
    let (dir, chain, mut job, _) = one_approved().await;
    let keys = channel_keys();
    job.resume_sweeps(&chain).await.unwrap();
    set(&chain.refuses);
    let mut refused = vec![];
    for index in [9, 10] {
        refused.push(another_close(&chain, index, 60_000 + index as u64, 1));
        let offer = job
            .late_closes(&chain, &keys, keys.scripts())
            .await
            .unwrap();
        let Late::Sweep { sweep, inputs } = offer else {
            panic!("{offer:?}")
        };
        job.approve(&chain, sweep, inputs).await.unwrap();
    }
    let higher = Plan {
        fee_rate_sat_vb: 30,
        ..job.plan().clone()
    };
    let mut job = Job::load_or_begin(dir.path(), higher, vec![]).unwrap();
    for coin in refused {
        let offer = job.advance(&chain, &keys, keys.scripts()).await.unwrap();
        let Progress::SweepPreview { sweep, inputs } = offer else {
            panic!("{offer:?}")
        };
        assert_eq!(inputs[0].outpoint, coin);
        job.approve(&chain, sweep, inputs).await.unwrap();
    }
}

/// What a send left in this box, once it is in a block.
fn came_back(chain: &Chain, send: &Send) -> FoundOutput {
    let coin = FoundOutput {
        outpoint: OutPoint::new(send.sweep.tx().unwrap().compute_txid(), 1),
        txout: send.kept.clone().unwrap(),
        confirmations: 6,
    };
    chain.outputs.lock().unwrap().push(coin.clone());
    coin
}

#[tokio::test]
async fn money_kept_on_an_address_far_out_is_found_and_sent_later() {
    // An old box. The next address that its store gives out is beyond the first
    // thousand, and once this coin is gone no other one is far out.
    let home = to(HOME, 2);
    let (dir, chain, mut job) = no_hub(vec![wallet_coin(0, 820, 1_000_000, 6)]);
    let far = wallet_coin(0, 1_021, 1, 1).txout.script_pubkey;
    job.keep_for_close(Some(Keep {
        address: bitcoin::Address::from_script(&far, bitcoin::Network::Regtest).unwrap(),
        ..keep(25_000)
    }));
    let send = approve_only(&mut job, &chain, &home).await;
    waiting(&mut job, &chain, &home).await;
    confirm(&chain, 6);
    let kept = came_back(&chain, &send);
    let end = step(&mut job, &chain, &home).await;
    assert!(
        matches!(end, Leaving::Empty { kept: 25_000, .. }),
        "{end:?}"
    );
    // A later run, and no close can come any more.
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    let last = only(step(&mut job, &chain, &home).await);
    assert_eq!(last.inputs, vec![kept]);
}

#[tokio::test]
async fn channel_money_leaves_the_fee_of_a_close_when_the_wallet_has_too_little() {
    let home = to(HOME, 2);
    for wallet in [vec![], vec![wallet_coin(0, 0, 8_000, 6)]] {
        let (_dir, chain, mut job) = no_hub(wallet);
        another_close(&chain, 9, 300_000, 6);
        job.keep_for_close(Some(keep(25_000)));
        let send = approve_only(&mut job, &chain, &home).await;
        assert!(send.channel_money);
        let kept = send.kept.clone().expect("the fee of a close stays");
        assert_eq!(kept.value.to_sat(), 25_000);
        let sats = send.sats(&home).unwrap();
        assert_eq!(sats + 25_000 + send.sweep.fee_sats, 300_000);
        let weight = send.sweep.tx().unwrap().weight().to_wu();
        assert!(send.sweep.fee_sats >= (2 * weight).div_ceil(4));
        waiting(&mut job, &chain, &home).await;
        assert_eq!(chain.sent.lock().unwrap().len(), 1);
    }
    // Too little for both: all of it goes, and the console says what is missing.
    let (_dir, chain, mut job) = no_hub(vec![]);
    another_close(&chain, 9, 20_000, 6);
    job.keep_for_close(Some(keep(25_000)));
    assert!(only(step(&mut job, &chain, &home).await).kept.is_none());
}

#[tokio::test]
async fn a_refused_send_of_a_coin_far_out_can_still_get_a_higher_fee() {
    let coins = [
        wallet_coin(0, 600, 30_000, 6),
        wallet_coin(0, 1_500, 90_000, 6),
    ];
    let (_dir, chain, mut job) = no_hub(coins.to_vec());
    job.keep_for_close(Some(keep(25_000)));
    set(&chain.refuses);
    let send = approve_only(&mut job, &chain, &to(HOME, 2)).await;
    assert_eq!(send.inputs, vec![coins[1].clone()]);
    // The kept coin paid for a close. It was the one that made the look wide.
    taken_by_another(&chain, &coins[0]);
    let (offer, _) = job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &to(HOME, 50))
        .await
        .expect("one that cannot be offered again must not end the run");
    assert_eq!(only(offer).inputs, vec![coins[1].clone()]);
}

/// The source can take that send at any moment, and then its coins are gone.
#[tokio::test]
async fn coins_of_a_send_that_no_source_takes_are_no_money_that_stays() {
    let (_dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 300_000, 6)]);
    job.keep_for_close(Some(keep(25_000)));
    set(&chain.refuses);
    let first = approve_only(&mut job, &chain, &to(HOME, 2)).await;
    assert_eq!(first.kept.unwrap().value.to_sat(), 25_000);
    waiting(&mut job, &chain, &to(HOME, 2)).await;
    another_close(&chain, 9, 100_000, 6);
    // At the same rate, and at a higher one, which offers the first again as well.
    for (rate, offers) in [(2, 1), (5, 2)] {
        let Leaving::Preview { sends, kept, .. } = step(&mut job, &chain, &to(HOME, rate)).await
        else {
            panic!()
        };
        assert_eq!((sends.len(), kept), (offers, 0), "sends, and whole coins");
        for send in &sends {
            let back = send.kept.as_ref().map(|kept| kept.value.to_sat());
            assert_eq!(back, Some(25_000), "channel money: {}", send.channel_money);
        }
    }
}

#[tokio::test]
async fn a_send_that_no_source_takes_does_not_lock_the_fee_of_a_close() {
    let (_dir, chain, mut job) = no_hub(vec![wallet_coin(0, 0, 300_000, 6)]);
    let home = to(HOME, 2);
    set(&chain.refuses);
    approve_only(&mut job, &chain, &home).await;
    assert_eq!(job.promised().len(), 1, "nobody has said no yet");
    waiting(&mut job, &chain, &home).await;
    assert!(job.promised().is_empty(), "{:?}", job.promised());
    // On its way again: nothing else may take its coin.
    allow(&chain.refuses);
    waiting(&mut job, &chain, &home).await;
    assert_eq!(job.promised().len(), 1);
}

#[tokio::test]
async fn a_send_whose_only_coin_paid_for_a_close_is_offered_again_and_never_sent() {
    let coin = wallet_coin(0, 0, 300_000, 6);
    let (dir, chain, mut job) = no_hub(vec![coin.clone()]);
    let home = to(HOME, 2);
    set(&chain.refuses);
    let first = approve_only(&mut job, &chain, &home).await;
    waiting(&mut job, &chain, &home).await;
    // The store of the last test paid the fee of its close with that coin, and the
    // rest is on a change address of this box.
    taken_by_another(&chain, &coin);
    let change = wallet_coin(1, 3, 280_000, 1);
    chain.outputs.lock().unwrap().push(change.clone());
    let own = first.sweep.tx().unwrap().compute_txid();
    job.taken_by_store(&[(coin.outpoint, own)]).unwrap();
    let approved = job.settle_approved(&chain).await.unwrap();
    assert_eq!(approved[0].fate, Fate::Unseen, "its own spend says nothing");
    job.taken_by_store(&[(coin.outpoint, change.outpoint.txid)])
        .unwrap();
    allow(&chain.refuses);
    drop(job);
    let mut job = Job::resume(dir.path()).unwrap().unwrap();
    let (next, approved) = job
        .advance_leaving(&chain, &WALLET, &channel_keys(), &home)
        .await
        .unwrap();
    assert_eq!(approved[0].fate, Fate::Overtaken, "this box took it back");
    assert_eq!(only(next).inputs, vec![change]);
    // That close is thrown out of its block. Still nothing sends the first one.
    chain.outputs.lock().unwrap().push(coin);
    job.settle_approved(&chain).await.unwrap();
    assert!(chain.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn money_that_the_store_collects_itself_is_not_sent_by_the_words() {
    let home = to(HOME, 2);
    let (_dir, chain, mut job) = no_hub(vec![]);
    let ours = another_close(&chain, 9, 18_000, 1);
    let old = another_close(&chain, 10, 70_000, 6);
    let funding = |sats| FoundOutput {
        outpoint: OutPoint::new(ours.txid, sats as u32),
        txout: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: to(OTHER, 1).address().unwrap().script_pubkey(),
        },
        confirmations: 6,
    };
    let store = |index: usize, funding: FoundOutput| Store {
        addresses: [1, 0],
        channels: vec![(
            channel_keys().scripts()[index].script_pubkey.clone(),
            funding,
        )],
        outputs: vec![],
    };
    job.know_store(Some(store(9, funding(20_000))));
    let send = approve_only(&mut job, &chain, &home).await;
    assert_eq!(send.inputs.len(), 1);
    assert_eq!(send.inputs[0].outpoint, old);
    waiting(&mut job, &chain, &home).await;
    confirm(&chain, 6);
    let end = step(&mut job, &chain, &home).await;
    assert!(
        matches!(end, Leaving::Empty { store: 18_000, .. }),
        "{end:?}"
    );
    // The store has seen the close, and spends that output now.
    job.know_store(Some(Store {
        outputs: vec![ours],
        ..Default::default()
    }));
    let end = step(&mut job, &chain, &home).await;
    assert!(
        matches!(end, Leaving::Empty { store: 18_000, .. }),
        "{end:?}"
    );
    // The channel of the store is still open: this came from another one, long ago.
    let open = funding(20_001);
    chain.outputs.lock().unwrap().push(open.clone());
    job.know_store(Some(store(9, open)));
    assert_eq!(
        only(step(&mut job, &chain, &home).await).inputs[0].outpoint,
        ours
    );
    // And without such a store the words send it.
    job.know_store(None);
    assert_eq!(
        only(step(&mut job, &chain, &home).await).inputs[0].outpoint,
        ours
    );
}

#[tokio::test]
async fn only_a_coin_that_the_store_can_spend_is_kept_whole() {
    let coins = [
        wallet_coin(0, 400, 30_000, 6),
        wallet_coin(0, 3, 40_000, 6),
        wallet_coin(1, 2, 90_000, 6),
    ];
    let (_dir, chain, mut job) = no_hub(coins.to_vec());
    let home = to(HOME, 2);
    job.keep_for_close(Some(keep(25_000)));
    job.know_store(Some(Store {
        addresses: [200, 5],
        ..Default::default()
    }));
    let step_now = step(&mut job, &chain, &home).await;
    assert!(
        matches!(step_now, Leaving::Preview { kept: 40_000, .. }),
        "{step_now:?}"
    );
    let sent = only(step_now).inputs;
    assert!(sent.iter().all(|i| i.outpoint != coins[1].outpoint));
    // Without such a one, the fee money comes back to an address that the store sees.
    taken_by_another(&chain, &coins[1]);
    let send = only(step(&mut job, &chain, &home).await);
    assert_eq!((send.inputs.len(), send.kept.is_some()), (2, true));
    // One alone, too small to share, and of no use here: it goes.
    taken_by_another(&chain, &coins[2]);
    taken_by_another(&chain, &coins[0]);
    let small = wallet_coin(0, 401, 20_000, 6);
    chain.outputs.lock().unwrap().push(small.clone());
    assert_eq!(
        only(step(&mut job, &chain, &home).await).inputs,
        vec![small]
    );
}

#[tokio::test]
async fn a_deposit_beyond_the_first_thousand_addresses_is_found() {
    let far = wallet_coin(0, 1_050, 25_000, 1);
    let (_dir, chain, mut job) = no_hub(vec![far.clone()]);
    job.know_store(Some(Store {
        addresses: [1_051, 0],
        ..Default::default()
    }));
    let send = only(step(&mut job, &chain, &to(HOME, 2)).await);
    assert_eq!(send.inputs, vec![far]);
}
