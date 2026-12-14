use super::*;

// A call reserves 240 minutes plus a per-block fee ceiling, once. Splitting
// that hold into journaled payments must never charge the grant a second time.
#[test]
fn call_reservation_draw_release_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let binding = auth::PairingBinding { client_id: client.clone(), epoch: 1, fingerprint: "identity".into() };
    let other = auth::PairingBinding { client_id: "another-client".into(), ..binding.clone() };
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "call", 20, 5, 240).unwrap();
    let hold = service.reserve_call_spend(&client, 1, terms.clone(), 10_000).unwrap();
    assert_eq!(service.reserve_call_spend(&client, 1, terms, 10_000).unwrap(), hold);
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "block-0".into(), execution_id: "attempt".into(), readmission: false,
    };
    let debit = service.draw_call_spend(&client, 1, &peer, "call", 0, 20, 5, link).unwrap();
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    assert!(service.owns_call_spend(&binding, &peer, "call"));
    assert!(!service.owns_call_media(&binding, &peer, "call"), "a restart must not restore ownership from a hold");
    assert!(!service.owns_call_media(&other, &peer, "call"));
    assert!(!service.owns_call_media(&auth::PairingBinding { epoch: 2, ..binding.clone() }, &peer, "call"));
    assert!(!service.owns_call_media(&binding, "another-peer", "call"));
    assert!(!service.owns_call_media(&binding, &peer, "another-call"));
    let view = service.call_spend_status(&peer, "call").unwrap();
    assert_eq!((view.reserved_msat, view.spent_msat, view.remaining_msat, view.per_block_msat), (6000, 22, 5978, 20));
    service.close_call_spend(&hold).unwrap();
    service.close_call_spend(&hold).unwrap();
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 22);
    assert!(budget.pending.is_empty());
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).payments_last_hour, 1);
}

#[test]
fn call_reservation_caps_liquidity_price_and_unknown_payment() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let terms = |price| crate::spend_budget::CallSpendTerms::new(&peer, "call", price, 5, 240).unwrap();
    assert!(service.reserve_call_spend(&client, 1, terms(50), 20_000).is_err());
    assert!(service.reserve_call_spend(&client, 1, terms(20), 5999).is_err());
    let hold = service.reserve_call_spend(&client, 1, terms(20), 6000).unwrap();
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "block-0".into(), execution_id: "attempt".into(), readmission: false,
    };
    assert!(service.draw_call_spend(&client, 1, &peer, "call", 0, 21, 5, link.clone()).is_err());
    let debit = service.draw_call_spend(&client, 1, &peer, "call", 0, 20, 5, link.clone()).unwrap();
    assert!(service.draw_call_spend(&client, 1, &peer, "call", 0, 20, 5, link).is_err());
    service.close_call_spend(&hold).unwrap();
    assert_eq!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().used_msat, 25);
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    service.close_call_spend(&hold).unwrap();
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 22);
    assert!(budget.pending.is_empty());
}

#[test]
fn concurrent_calls_cannot_reserve_the_same_budget_or_liquidity() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let reserve = |id| {
            barrier.wait();
            service.reserve_call_spend(&client, 1,
                crate::spend_budget::CallSpendTerms::new(&peer, id, 20, 5, 240).unwrap(), 10_000)
        };
        let a = scope.spawn(move || reserve("a"));
        let b = scope.spawn(move || reserve("b"));
        assert_eq!([a.join().unwrap(), b.join().unwrap()].iter().filter(|r| r.is_ok()).count(), 1);
    });
    assert_eq!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().used_msat, 6000);
}

#[test]
fn seventy_blocks_use_one_breaker_entry_and_cannot_exceed_call_duration() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let hold = service.reserve_call_spend(&client, 1,
        crate::spend_budget::CallSpendTerms::new(&peer, "call", 30, 5, 240).unwrap(), 10_000).unwrap();
    for seq in 0..70 {
        let link = crate::spend_budget::OperationReservationLink {
            operation_id: format!("block-{seq}"), execution_id: "attempt".into(), readmission: false,
        };
        let debit = service.draw_call_spend(&client, 1, &peer, "call", seq, 30, 5, link).unwrap();
        service.try_resolve_spend(&debit, &peer, 32).unwrap();
    }
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "too-late".into(), execution_id: "attempt".into(), readmission: false,
    };
    assert!(service.draw_call_spend(&client, 1, &peer, "call", 240, 30, 5, link).is_err());
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 8400);
    let status = budget.breaker_status(chrono::Utc::now().timestamp());
    assert_eq!((status.payments_last_hour, status.unresolved_payments), (1, 1));
    service.close_call_spend(&hold).unwrap();
    assert_eq!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().used_msat, 2240);
}

fn first_contact_service(dir: &Path) -> PairingService {
    let service = PairingService::open(dir, "identity".into(), true).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
    let client = service
        .create_verified_remote_pairing(
            "app",
            &hex::encode(key.verifying_key().to_bytes()),
            &[13; 32],
        )
        .unwrap();
    let now = chrono::Utc::now().timestamp();
    let mut inner = service.lock();
    inner.file.grants.push(SpendGrant {
        owner_approval: None,
        op_id: "grant".into(),
        client_id: client.client_id,
        scopes: vec![Scope::Spend],
        granted_at: now,
        expires_at: now + 600,
        identity_fingerprint: "identity".into(),
        epoch: client.epoch,
        granted_by: "cli".into(),
        budget: Some(GrantBudget::from_terms(&GrantTerms::new(10_000))),
        ended: None,
    });
    service.persist(&mut inner.file).unwrap();
    drop(inner);
    service
}

#[test]
fn first_contact_expiry_is_observable_but_never_spendable() {
    use crate::spend_budget::FirstContactApprovalState as State;
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 4000, None)
        .unwrap();
    // Age the actual node record to its boundary; Tokio's clock cannot age
    // Unix timestamps, and waiting five minutes would hide boundary mistakes.
    service
        .lock()
        .first_contact
        .get_mut(&client)
        .unwrap()
        .grant
        .expires_at = chrono::Utc::now().timestamp();
    assert_eq!(
        service
            .first_contact_approval_status(&client, 1, "grant", &recipient)
            .unwrap()
            .state,
        State::Expired
    );
    assert!(service.take_first_contact(&client, 1, &recipient).is_none());
    assert_eq!(
        service
            .first_contact_approval_status(&client, 1, "grant", &recipient)
            .unwrap()
            .state,
        State::Expired
    );
    assert!(service
        .first_contact_approval_status(&client, 2, "grant", &recipient)
        .is_none());
    // Expiry and revocation of the underlying op cannot be masked by a read.
    service.revoke_grants(Some(&client)).unwrap();
    assert!(service
        .first_contact_approval_status(&client, 1, "grant", &recipient)
        .is_none());
}

#[test]
fn simultaneous_first_contact_consumers_get_exactly_one_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let service = std::sync::Arc::new(first_contact_service(dir.path()));
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 4000, None)
        .unwrap();
    let barrier = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        let consume = || {
            barrier.wait();
            service.take_first_contact(&client, 1, &recipient)
        };
        let a = scope.spawn(consume);
        let b = scope.spawn(consume);
        barrier.wait();
        let approvals = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(approvals.iter().filter(|a| a.is_some()).count(), 1);
        for approval in approvals.into_iter().flatten() {
            service.reserve_first_contact(approval, None).unwrap();
        }
    });
    let budget = service.reload_from_disk().unwrap().grants[0]
        .budget
        .clone()
        .unwrap();
    assert_eq!(budget.used_msat, 4000);
    assert_eq!(budget.pending.len(), 1);
}

fn expiry_during_reservation_persistence(live_reads: usize) {
    expiry_during_reservation_persistence_then(live_reads, false);
}

/// With `restart`, the store is reopened straight after the refusal, before
/// any other access could write the rollback: it must already be on disk.
fn expiry_during_reservation_persistence_then(live_reads: usize, restart: bool) {
    let dir = tempfile::tempdir().unwrap();
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let now = chrono::Utc::now().timestamp();
    let expiry = now + 60;
    {
        let mut inner = service.lock();
        inner.file.clients.push(PairedClient {
            client_id: "client".into(),
            name: "test".into(),
            client_pubkey: "00".repeat(32),
            remote_transport_pubkey: None,
            scopes: default_pairing_scopes(),
            epoch: 1,
            identity_fingerprint: "identity".into(),
            created_at: now,
            last_seen: None,
            kind: ClientKind::App,
        });
        inner.file.grants.push(SpendGrant {
            owner_approval: None,
            op_id: "grant".into(),
            client_id: "client".into(),
            scopes: vec![Scope::Spend],
            granted_at: now,
            expires_at: expiry,
            identity_fingerprint: "identity".into(),
            epoch: 1,
            granted_by: "cli".into(),
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(1000))),
            ended: None,
        });
        service.persist(&mut inner.file).unwrap();
    }
    let mut reads = 0;
    let result = service.reserve_spend_with_clock(
        "client",
        1,
        vec![Charge {
            recipient: "aa".repeat(32),
            amount_msat: 1000,
        }],
        || {
            reads += 1;
            if reads <= live_reads {
                expiry - 1
            } else {
                expiry
            }
        },
    );
    if restart {
        assert_eq!(result, Err(BudgetRefusal::NoGrant));
        drop(service);
        // On disk itself, before anything reads it back through a cleanup.
        let disk: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.path().join("pairing").join("clients.json")).unwrap()).unwrap();
        assert_eq!(disk["grants"], serde_json::json!([]), "no row of the refused reservation on disk");
        let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
        assert!(
            reopened.lock_without_cleanup().file.grants.is_empty(),
            "the refused reservation was rolled back on disk, not left in flight"
        );
        return;
    }
    assert!(service.reload_from_disk().unwrap().grants.is_empty());
    assert_eq!(
        result,
        Err(BudgetRefusal::NoGrant),
        "expired reservation must not authorize dispatch"
    );
}

#[test]
fn a_reservation_refused_at_its_deadline_is_rolled_back_on_disk_before_a_restart() {
    for live_reads in 1..=3 {
        expiry_during_reservation_persistence_then(live_reads, true);
    }
}

#[test]
fn expiry_during_reservation_persistence_refuses_the_debit() {
    expiry_during_reservation_persistence(1);
}

#[test]
fn expiry_during_temp_file_sync_is_pruned_before_publish() {
    expiry_during_reservation_persistence(2);
}

#[test]
fn expiry_during_rename_sync_is_pruned_before_return() {
    expiry_during_reservation_persistence(3);
}

/// Named residual (accepted): a reservation refused at its grant's deadline is
/// rolled back and written, but if that write and the next both fail before a
/// restart, the never-sent row reloads as in flight. It is kept, it is named at
/// reload once stale, and it authorizes nothing: no new draw on that grant.
/// Also accepted, not pinned here: on an allowance window that was not revoked,
/// a renewal at that deadline can move the row into the next live window
/// (allowance.rs:1213), where it holds part of that window's budget and is not
/// named. The durable fix reconciles such rows against the backend at reload.
#[test]
fn a_never_sent_reservation_that_survives_a_restart_is_kept_named_and_authorizes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let now = chrono::Utc::now().timestamp();
    let reservation = {
        let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
        {
            let mut inner = service.lock();
            inner.file.clients.push(PairedClient {
                client_id: "client".into(),
                name: "test".into(),
                client_pubkey: "00".repeat(32),
                remote_transport_pubkey: None,
                scopes: default_pairing_scopes(),
                epoch: 1,
                identity_fingerprint: "identity".into(),
                created_at: now,
                last_seen: None,
                kind: ClientKind::App,
            });
            inner.file.grants.push(SpendGrant {
                owner_approval: None,
                op_id: "grant".into(),
                client_id: "client".into(),
                scopes: vec![Scope::Spend],
                granted_at: now,
                expires_at: now + 60,
                identity_fingerprint: "identity".into(),
                epoch: 1,
                granted_by: "cli".into(),
                budget: Some(GrantBudget::from_terms(&GrantTerms::new(1000))),
                ended: None,
            });
            service.persist(&mut inner.file).unwrap();
        }
        let charge = vec![Charge { recipient: "aa".repeat(32), amount_msat: 400 }];
        let reservation = service.reserve_spend_with_clock("client", 1, charge, || now).unwrap();
        // The disk as two failed rollback writes leave it: the deadline long
        // passed, the never-sent row still pending.
        let mut inner = service.lock_without_cleanup();
        let grant = inner.file.grants.iter_mut().find(|g| g.op_id == "grant").unwrap();
        grant.expires_at = now - STALE_IN_FLIGHT_SECS - 60;
        grant.granted_at = grant.expires_at - 60;
        service.persist(&mut inner.file).unwrap();
        reservation
    };
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    {
        let inner = service.lock_without_cleanup();
        let kept = inner.file.grants.iter().find(|g| g.op_id == "grant").expect("kept: its outcome is not known");
        assert!(!kept.is_live(now) && kept.settles_in_flight_block(now));
        let budget = kept.budget.as_ref().unwrap();
        assert_eq!(budget.pending.keys().collect::<Vec<_>>(), vec![&reservation.id]);
        assert_eq!(budget.used_msat, 400, "held, not released");
    }
    assert_eq!(service.warn_stale_in_flight(now), 1, "named at reload");
    // Still named on the next reload: logged only, never released.
    assert_eq!(service.warn_stale_in_flight(now), 1);
    let again = vec![Charge { recipient: "aa".repeat(32), amount_msat: 1 }];
    assert_eq!(
        service.reserve_spend_with_clock("client", 1, again, || now),
        Err(BudgetRefusal::NoGrant),
        "an ended grant authorizes no new draw, so the phantom can never be exceeded"
    );
    // A grant ended within the bound is not named.
    {
        let mut inner = service.lock_without_cleanup();
        inner.file.grants.iter_mut().find(|g| g.op_id == "grant").unwrap().expires_at = now - 60;
    }
    assert_eq!(service.warn_stale_in_flight(now), 0);
}

#[test]
fn local_device_grant_dispatch_and_staging_keep_deadlines_and_deployment_gates() {
    let dir = tempfile::tempdir().unwrap();
    let owner = first_contact_service(dir.path());
    let client = owner.snapshot().clients[0].clone();
    let now = chrono::Utc::now().timestamp();
    let peer = "aa".repeat(32);
    {
        let mut inner = owner.lock();
        let grant = &mut inner.file.grants[0];
        grant.granted_by = "device:test".into();
        let budget = grant.budget.as_mut().unwrap();
        budget.recipients_only = true;
        budget.per_recipient_msat.insert(peer.clone(), 1000);
        budget.per_act_max_by_recipient.insert(peer.clone(), 1000);
        budget.recipient_expires_at.insert(peer.clone(), now + 60);
        owner.persist(&mut inner.file).unwrap();
    }
    drop(owner);
    let service = PairingService::open(dir.path(), "identity".into(), false)
        .unwrap()
        .with_local_owner_device()
        .with_owner_approval_key(ed25519_dalek::SigningKey::from_bytes(&[14; 32]).verifying_key());
    let binding = auth::PairingBinding {
        client_id: client.client_id.clone(),
        epoch: client.epoch,
        fingerprint: "identity".into(),
    };
    assert_eq!(
        service.live_spend_grant_id(&binding).as_deref(),
        Some("grant")
    );
    let reservation = service
        .reserve_spend(
            &client.client_id,
            client.epoch,
            vec![Charge {
                recipient: peer,
                amount_msat: 1,
            }],
        )
        .unwrap();
    assert_eq!(
        service
            .with_spend_authority_at(&reservation, || now, || 42)
            .unwrap(),
        42
    );
    assert!(matches!(
        service.with_spend_authority_at(
            &reservation,
            || now + 60,
            || panic!("expired envelope dispatched")
        ),
        Err(BudgetRefusal::NoGrant)
    ));
    for (source, recipients_only) in [("cli", true), ("device:test", false)] {
        let mut inner = service.lock();
        inner.file.grants[0].granted_by = source.into();
        inner.file.grants[0]
            .budget
            .as_mut()
            .unwrap()
            .recipients_only = recipients_only;
        drop(inner);
        assert!(service.live_spend_grant_id(&binding).is_none());
        assert!(matches!(
            service.with_spend_authority_at(
                &reservation,
                || now,
                || panic!("forbidden grant dispatched")
            ),
            Err(BudgetRefusal::NoGrant)
        ));
    }
}

#[test]
fn payment_dedupe_and_allowlist_survive_restart_and_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].clone();
    let peer = "aa".repeat(32);
    {
        let mut inner = service.lock();
        inner.file.grants[0]
            .budget
            .as_mut()
            .unwrap()
            .payee_allowlist = Some([peer.clone()].into());
        service.persist(&mut inner.file).unwrap();
    }
    let charges = vec![Charge {
        recipient: peer.clone(),
        amount_msat: 1000,
    }];
    let ids = vec!["hash:payment".into(), "request:retry".into()];
    let reservation = service
        .reserve_payment(
            &client.client_id,
            client.epoch,
            charges.clone(),
            ids.clone(),
        )
        .unwrap();
    service.resolve_spend(&reservation, &peer, 500);
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    for id in &ids {
        assert_eq!(
            service.reserve_payment(
                &client.client_id,
                client.epoch,
                charges.clone(),
                vec![id.clone()]
            ),
            Err(BudgetRefusal::DuplicatePayment)
        );
    }
    let stored = service.reload_from_disk().unwrap();
    let budget = stored.grants[0].budget.as_ref().unwrap();
    assert_eq!(budget.used_msat, 500);
    assert!(budget.pending.is_empty());
    assert_eq!(budget.payment_ids.len(), 2);
    assert!(matches!(
        service.reserve_payment(
            &client.client_id,
            client.epoch,
            vec![Charge {
                recipient: "bb".repeat(32),
                amount_msat: 1000
            }],
            vec!["request:new".into()]
        ),
        Err(BudgetRefusal::PayeeNotAllowed { .. })
    ));
    // Refused payments did not consume their IDs; a corrected request can proceed.
    service
        .reserve_payment(
            &client.client_id,
            client.epoch,
            charges,
            vec!["request:new".into()],
        )
        .unwrap();
    assert_eq!(
        service.reload_from_disk().unwrap().grants[0]
            .budget
            .as_ref()
            .unwrap()
            .used_msat,
        1500
    );
}

#[test]
fn payment_dedupe_rolls_back_with_failed_persistence_and_never_evicts() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].clone();
    let charges = vec![Charge {
        recipient: "aa".repeat(32),
        amount_msat: 1000,
    }];
    // A directory in the temporary-file slot forces a real write failure.
    let blocked = service.file_path.with_extension("json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    assert!(matches!(
        service.reserve_payment(
            &client.client_id,
            client.epoch,
            charges.clone(),
            vec!["request:retry".into()]
        ),
        Err(BudgetRefusal::Ledger(_))
    ));
    assert_eq!(
        service.snapshot().grants[0]
            .budget
            .as_ref()
            .unwrap()
            .used_msat,
        0
    );
    std::fs::remove_dir(blocked).unwrap();
    service
        .reserve_payment(
            &client.client_id,
            client.epoch,
            charges.clone(),
            vec!["request:retry".into()],
        )
        .unwrap();
    {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        budget
            .payment_ids
            .extend((0..4095).map(|n| format!("request:{n}")));
        service.persist(&mut inner.file).unwrap();
    }
    assert!(matches!(
        service.reserve_payment(
            &client.client_id,
            client.epoch,
            charges.clone(),
            vec!["request:overflow".into()]
        ),
        Err(BudgetRefusal::Ledger(_))
    ));
    assert_eq!(
        service.reserve_payment(
            &client.client_id,
            client.epoch,
            charges,
            vec!["request:retry".into()]
        ),
        Err(BudgetRefusal::DuplicatePayment)
    );
    assert_eq!(
        service.reload_from_disk().unwrap().grants[0]
            .budget
            .as_ref()
            .unwrap()
            .used_msat,
        1000
    );
}

fn breaker_service(dir: &Path, minute: u64, failures: u64, velocity: u64) -> PairingService {
    let service = first_contact_service(dir);
    let mut inner = service.lock();
    let b = inner.file.grants[0].budget.as_mut().unwrap();
    b.breakers.max_payments_per_minute = minute;
    b.breakers.max_payments_per_hour = 100;
    b.breakers.max_consecutive_failures = failures;
    b.breakers.max_msat_per_10_minutes = velocity;
    service.persist(&mut inner.file).unwrap();
    drop(inner);
    service
}

#[test]
fn concurrent_breaker_reservations_cannot_overshoot_rate_or_velocity() {
    for (minute, velocity, reason) in [
        (1, 10_000, "rate_limit_minute"),
        (100, 1_000, "velocity_limit"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let service = breaker_service(dir.path(), minute, 100, velocity);
        let client = service.snapshot().clients[0].clone();
        let barrier = std::sync::Barrier::new(9);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        service.reserve_spend(
                            &client.client_id,
                            client.epoch,
                            vec![Charge {
                                recipient: "aa".repeat(32),
                                amount_msat: 1_000,
                            }],
                        )
                    })
                })
                .collect();
            barrier.wait();
            let outcomes: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
            assert!(outcomes
                .iter()
                .filter_map(|r| r.as_ref().err())
                .all(|e| e.reason() == reason));
        });
        let b = service.reload_from_disk().unwrap().grants[0]
            .budget
            .clone()
            .unwrap();
        assert_eq!(b.used_msat, 1000);
        assert_eq!(
            b.breaker_status(chrono::Utc::now().timestamp())
                .payments_last_minute,
            1
        );
    }
}

/// Releases proven unpaid (refused before dispatch, e.g. a session handover)
/// are not failed payments: ten of them leave the grant spendable, and one
/// between two real failures neither counts nor resets the pause counter.
#[test]
fn refusals_before_dispatch_never_pause_and_never_reset_the_failure_count() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 100, 2, 1_000_000);
    let client = service.snapshot().clients[0].clone();
    let peer = "aa".repeat(32);
    let reserve = || {
        service
            .reserve_spend(&client.client_id, client.epoch, vec![Charge { recipient: peer.clone(), amount_msat: 1000 }])
            .unwrap()
    };
    for _ in 0..10 {
        let r = reserve();
        service.try_resolve_spend_resolution(&r, &peer, 0, false, true).unwrap();
    }
    let failures = |service: &PairingService| {
        service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap()
            .breaker_status(chrono::Utc::now().timestamp()).consecutive_failures
    };
    assert_eq!(failures(&service), 0, "ten refusals before dispatch count nothing");

    let fail = reserve();
    service.try_resolve_spend_outcome(&fail, &peer, 0, false).unwrap();
    let refused = reserve();
    service.try_resolve_spend_resolution(&refused, &peer, 0, false, true).unwrap();
    assert_eq!(failures(&service), 1, "the refusal did not reset the count");
    let fail = reserve();
    service.try_resolve_spend_outcome(&fail, &peer, 0, false).unwrap();
    assert_eq!(failures(&service), 2);
    assert_eq!(
        service.reserve_spend(&client.client_id, client.epoch, vec![Charge { recipient: peer.clone(), amount_msat: 1000 }])
            .unwrap_err().reason(),
        "grant_paused",
        "two real failures still pause at the limit"
    );
}

#[test]
fn failures_latch_pause_through_restart_success_and_owner_reset() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 100, 2, 10_000);
    let client = service.snapshot().clients[0].clone();
    let peer = "aa".repeat(32);
    let pay = || {
        vec![Charge {
            recipient: peer.clone(),
            amount_msat: 1000,
        }]
    };
    let a = service
        .reserve_spend(&client.client_id, client.epoch, pay())
        .unwrap();
    let b = service
        .reserve_spend(&client.client_id, client.epoch, pay())
        .unwrap();
    assert_eq!(
        service
            .reserve_spend(&client.client_id, client.epoch, pay())
            .unwrap_err()
            .reason(),
        "failure_limit_pending"
    );
    service.resolve_spend(&a, &peer, 0);
    service.resolve_spend(&a, &peer, 0); // duplicate must not increment the streak
    assert!(!service.grant_views()[0].breakers.paused);
    service.resolve_spend(&b, &peer, 0);
    assert!(service.grant_views()[0].breakers.paused);
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    assert_eq!(
        service
            .reserve_spend(&client.client_id, client.epoch, pay())
            .unwrap_err()
            .reason(),
        "grant_paused"
    );
    service.resolve_spend(&b, &peer, 1000); // duplicate success cannot unpause
    assert!(service.grant_views()[0].breakers.paused);
    service
        .reset_grant_breakers(&client.client_id, "grant")
        .unwrap();
    let a = service
        .reserve_spend(&client.client_id, client.epoch, pay())
        .unwrap();
    service.resolve_spend(&a, &peer, 0);
    let a = service
        .reserve_spend(&client.client_id, client.epoch, pay())
        .unwrap();
    service.resolve_spend(&a, &peer, 500);
    assert_eq!(service.grant_views()[0].breakers.consecutive_failures, 0);
    assert_eq!(service.grant_views()[0].used_msat, 500);
}

#[test]
fn breaker_crash_and_failed_writes_keep_unknown_outcomes_charged() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 100, 1, 10_000);
    let client = service.snapshot().clients[0].clone();
    let peer = "aa".repeat(32);
    let pay = || {
        vec![Charge {
            recipient: peer.clone(),
            amount_msat: 1000,
        }]
    };
    let blocked = service.file_path.with_extension("json.tmp");
    let before = service.snapshot().grants[0].budget.clone();
    std::fs::create_dir(&blocked).unwrap();
    assert!(matches!(
        service.reserve_spend(&client.client_id, client.epoch, pay()),
        Err(BudgetRefusal::Ledger(_))
    ));
    assert_eq!(service.snapshot().grants[0].budget, before);
    std::fs::remove_dir(&blocked).unwrap();
    let a = service
        .reserve_spend(&client.client_id, client.epoch, pay())
        .unwrap();
    let before = service.snapshot().grants[0].budget.clone();
    std::fs::create_dir(&blocked).unwrap();
    assert!(service.try_resolve_spend(&a, &peer, 0).is_err());
    assert_eq!(service.snapshot().grants[0].budget, before);
    assert!(service
        .reset_grant_breakers(&client.client_id, "grant")
        .is_err());
    assert_eq!(service.snapshot().grants[0].budget, before);
    std::fs::remove_dir(&blocked).unwrap();
    drop(service); // crash before the failure outcome could be persisted
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    assert_eq!(
        service
            .reserve_spend(&client.client_id, client.epoch, pay())
            .unwrap_err()
            .reason(),
        "failure_limit_pending"
    );
    assert_eq!(service.grant_views()[0].breakers.payments_last_minute, 1);
    service.resolve_spend(&a, &peer, 0);
    assert!(service.grant_views()[0].breakers.paused);
    drop(service);
    let sidecar = PairingService::open(dir.path(), "identity".into(), false).unwrap();
    assert!(matches!(
        sidecar.reset_grant_breakers(&client.client_id, "grant"),
        Err(PairingError::OwnerChannelUnavailable)
    ));
}

#[test]
fn failure_slots_bound_fanout_and_pause_stops_queued_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 100, 2, 10_000);
    let client = service.snapshot().clients[0].clone();
    let charge = |key: &str| Charge {
        recipient: key.repeat(32),
        amount_msat: 1000,
    };
    let r = service
        .reserve_spend(&client.client_id, client.epoch, vec![charge("aa")])
        .unwrap();
    assert_eq!(
        service
            .reserve_spend(
                &client.client_id,
                client.epoch,
                vec![charge("bb"), charge("cc")]
            )
            .unwrap_err()
            .reason(),
        "failure_limit_pending"
    );
    let queued = service
        .reserve_spend(&client.client_id, client.epoch, vec![charge("bb")])
        .unwrap();
    service.resolve_spend(&r, &"aa".repeat(32), 0);
    // Model a threshold lowered in approved terms while an earlier reservation
    // remains queued. A successful late result must not unlatch the pause.
    {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        budget.breakers.max_consecutive_failures = 1;
        budget.record_outcome(1000, 0, chrono::Utc::now().timestamp());
        service.persist(&mut inner.file).unwrap();
    }
    assert_eq!(
        service.with_spend_authority(&queued, || panic!("paused grant dispatched")),
        Err(BudgetRefusal::GrantPaused)
    );
    service.resolve_spend(&queued, &"bb".repeat(32), 500);
    assert!(service.grant_views()[0].breakers.paused);
}

#[test]
fn legacy_relation_cap_applies_on_first_reservation_without_rewriting_terms() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        *budget = GrantBudget::relations();
        budget.open_envelope(
            &recipient,
            200_000,
            20_000,
            chrono::Utc::now().timestamp() + 600,
        );
        // The pre-upgrade relation format used the aggregate budget as its cap.
        budget.per_call_max_msat = budget.budget_msat;
        service.persist(&mut inner.file).unwrap();
    }
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let stored_cap = service.snapshot().grants[0]
        .budget
        .as_ref()
        .unwrap()
        .per_call_max_msat;
    assert_eq!(
        stored_cap, 200_000,
        "opening a legacy grant must not rewrite its terms"
    );
    let charge = |amount_msat| {
        vec![Charge {
            recipient: recipient.clone(),
            amount_msat,
        }]
    };
    assert!(matches!(
        service.reserve_spend(&client, 1, charge(7_000)),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 0);
    assert_eq!(
        service.grant_view_for(&client).unwrap().message_per_payment_max_msat,
        6_000
    );
    service.reserve_spend(&client, 1, charge(6_000)).unwrap();
    let stored = service.reload_from_disk().unwrap().grants[0]
        .budget
        .clone()
        .unwrap();
    assert_eq!(stored.per_call_max_msat, stored_cap);
    assert_eq!(stored.used_msat, 6_000);
}

#[test]
fn console_first_contact_call_is_bounded_by_its_approved_total() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    // Owner decision (2026-12-11): a confirmed first contact's call ceiling is
    // its approved total, not the 6,000 msat messaging cap. Nightly run
    // 40155311812 quoted 2_001 + 2_001 plus two default 5_000 msat fee floors:
    // 14_002 msat all in. That is over this grant's 10_000 msat per-call term.
    assert!(matches!(
        service.grant_first_contact(&client, "grant", &recipient, 14_002, None),
        Err(BudgetRefusal::PerCall { max_msat: 10_000 })
    ));
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let parent = first_contact_parent(&service, &client, &recipient, 4_000);
    // Message repricing and admission together must fit the approved total.
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &recipient, 5_000, 4_001, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::PerCall { max_msat: 9_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 4_000);
}

#[test]
fn console_first_contact_at_default_fees_is_paid_within_its_approved_total() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    // Over the messaging cap, within the approved total.
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let parent = first_contact_parent(&service, &client, &recipient, 4_000);
    let (total, _) = service
        .reserve_quoted_readmission(&parent, &recipient, 4_500, 4_500, 4_000, None, ReadmissionBasis::Send)
        .unwrap();
    assert_eq!(total, 9_000);
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 9_000);
}

#[test]
fn console_first_contact_through_its_authorization_is_reserved_up_to_its_approved_total() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let approval = service.take_first_contact(&client, 1, &recipient).unwrap();
    // A larger cap is clamped to the approved total, never above it.
    service.reserve_first_contact(approval, Some(12_000)).unwrap();
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 9_000);
}

#[test]
fn an_ordinary_message_keeps_the_messaging_cap() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    // Even while a first-contact confirmation for the same recipient is open.
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    assert!(matches!(
        service.reserve_spend(
            &client,
            1,
            vec![Charge {
                recipient: recipient.clone(),
                amount_msat: 6_001,
            }],
        ),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 0);
}

#[test]
fn a_first_contact_above_its_approved_total_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 8_000, None)
        .unwrap();
    let parent = first_contact_parent(&service, &client, &recipient, 4_000);
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &recipient, 4_000, 4_001, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::PerCall { max_msat: 8_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 4_000);
    // Never above the first-contact maximum, whatever the grant allows.
    assert!(matches!(
        service.grant_first_contact(
            &client,
            "grant",
            &recipient,
            crate::spend_budget::FIRST_CONTACT_MAX_MSAT + 1,
            None
        ),
        Err(BudgetRefusal::FirstContact(_))
    ));
}

/// The first-contact reservation of `amount_msat` to `recipient`, made from
/// its consumed authorization: the parent of a widened re-admission.
fn first_contact_parent(
    service: &PairingService,
    client: &str,
    recipient: &str,
    amount_msat: u64,
) -> Reservation {
    let approval = service.take_first_contact(client, 1, recipient).unwrap();
    service
        .reserve_first_contact(approval, Some(amount_msat))
        .unwrap()
}

/// Budget `recipient` in the first-contact service's grant, as a known contact.
fn budget_contact(service: &PairingService, recipient: &str, cap_msat: u64) {
    let mut inner = service.lock();
    inner.file.grants[0]
        .budget
        .as_mut()
        .unwrap()
        .per_recipient_msat
        .insert(recipient.to_string(), cap_msat);
    service.persist(&mut inner.file).unwrap();
}

/// An ordinary 4,000 msat message reservation to `recipient`: the parent of a
/// re-admission.
fn message_parent(service: &PairingService, client: &str, recipient: &str) -> Reservation {
    service
        .reserve_spend(
            client,
            1,
            vec![Charge {
                recipient: recipient.to_string(),
                amount_msat: 4_000,
            }],
        )
        .unwrap()
}

#[test]
fn only_an_open_confirmation_for_that_recipient_widens_the_call() {
    // (a) Keyed on the owner's open confirmation for exactly this recipient,
    // never on the recipient merely being new.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let (confirmed, known, stranger) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
    budget_contact(&service, &known, 10_000);
    service
        .grant_first_contact(&client, "grant", &confirmed, 9_000, None)
        .unwrap();
    // A known contact's re-admission keeps the messaging cap, even while a
    // confirmation for someone else is open.
    let parent = message_parent(&service, &client, &known);
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &known, 4_000, 2_001, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    // A new peer without a confirmation is not paid at all.
    let parent = message_parent(&service, &client, &stranger);
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &stranger, 4_000, 2_001, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::FirstContact(_))
    ));
    // An expired confirmation widens nothing.
    service
        .lock()
        .first_contact
        .get_mut(&client)
        .unwrap()
        .grant
        .expires_at = chrono::Utc::now().timestamp();
    let parent = service
        .reserve_spend(
            &client,
            1,
            vec![Charge {
                recipient: confirmed.clone(),
                amount_msat: 1_000,
            }],
        )
        .unwrap();
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &confirmed, 1_000, 1_000, 1_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 9_000);
}

#[test]
fn a_known_contacts_readmission_stays_within_the_messaging_cap() {
    // (b) Re-admission of a budgeted contact (also the re-admit after an
    // admission refusal) is widened only inside an open first-contact op.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let known = "bb".repeat(32);
    budget_contact(&service, &known, 10_000);
    let parent = message_parent(&service, &client, &known);
    assert!(matches!(
        service.reserve_readmission(&parent, &known, 2_001, 4_000),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    service
        .reserve_readmission(&parent, &known, 2_000, 4_000)
        .unwrap();
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 6_000);
}

#[test]
fn a_first_contact_confirmation_widens_one_call_only() {
    // (c) Single use: once the first contact is paid, the next message to
    // the same contact is back under the messaging cap.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 8_000, Some(10_000))
        .unwrap();
    let parent = first_contact_parent(&service, &client, &recipient, 4_000);
    service
        .reserve_quoted_readmission(&parent, &recipient, 4_000, 4_000, 4_000, None, ReadmissionBasis::Send)
        .unwrap();
    // The same parent is not widened twice.
    assert!(service
        .reserve_quoted_readmission(&parent, &recipient, 4_000, 1, 8_000, None, ReadmissionBasis::Send)
        .is_err());
    assert!(matches!(
        service.reserve_spend(
            &client,
            1,
            vec![Charge {
                recipient: recipient.clone(),
                amount_msat: 6_001,
            }],
        ),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert!(service.take_first_contact(&client, 1, &recipient).is_none());
}

#[test]
fn fan_out_is_not_widened_by_an_open_confirmation() {
    // (e) Fan-out and every other non-first-contact call keep the cap.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let (confirmed, other) = ("aa".repeat(32), "bb".repeat(32));
    service
        .grant_first_contact(&client, "grant", &confirmed, 9_000, None)
        .unwrap();
    assert!(matches!(
        service.reserve_spend(
            &client,
            1,
            vec![
                Charge {
                    recipient: confirmed.clone(),
                    amount_msat: 4_000,
                },
                Charge {
                    recipient: other,
                    amount_msat: 4_000,
                },
            ],
        ),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 0);
}

#[test]
fn a_fan_outs_readmission_is_not_widened_by_an_open_confirmation() {
    // A room fan-out that includes the confirmed recipient: its later
    // re-admission keeps the messaging cap, not the confirmed total.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let (confirmed, other) = ("aa".repeat(32), "bb".repeat(32));
    budget_contact(&service, &other, 10_000);
    service
        .grant_first_contact(&client, "grant", &confirmed, 9_000, None)
        .unwrap();
    let parent = service
        .reserve_spend(
            &client,
            1,
            vec![
                Charge {
                    recipient: confirmed.clone(),
                    amount_msat: 2_500,
                },
                Charge {
                    recipient: other,
                    amount_msat: 2_500,
                },
            ],
        )
        .unwrap();
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &confirmed, 2_500, 3_000, 5_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 5_000);
    // A single-recipient message under the same open approval is not widened
    // either; the refused re-admissions leave the approval unconsumed.
    let single = message_parent(&service, &client, &confirmed);
    assert!(matches!(
        service.reserve_quoted_readmission(&single, &confirmed, 4_000, 2_001, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert!(service.take_first_contact(&client, 1, &confirmed).is_some());
}

#[test]
fn a_room_members_readmission_never_uses_an_open_approval() {
    // An unbudgeted room member with an open first-contact approval: its
    // re-admission inside the fan-out fits the messaging cap, but the
    // approval authorizes only a message to that one recipient. Refused,
    // nothing paid, the approval still open.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let (member, other) = ("aa".repeat(32), "bb".repeat(32));
    budget_contact(&service, &other, 10_000);
    service
        .grant_first_contact(&client, "grant", &member, 9_000, None)
        .unwrap();
    let room = service
        .reserve_spend(
            &client,
            1,
            vec![
                Charge {
                    recipient: member.clone(),
                    amount_msat: 2_500,
                },
                Charge {
                    recipient: other,
                    amount_msat: 2_500,
                },
            ],
        )
        .unwrap();
    assert!(matches!(
        service.readmission_allowed(&room, &member, ReadmissionBasis::Send),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert!(matches!(
        service.reserve_quoted_readmission(&room, &member, 2_500, 1_000, 5_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 5_000);
    assert!(service.take_first_contact(&client, 1, &member).is_some());
}

#[test]
fn a_relation_first_contacts_repriced_message_stays_within_its_envelope() {
    // A first contact on a relation grant: the repriced message and its
    // admission are held to the envelope's per-act maximum as one act, before
    // anything is reserved, even when the whole call fits the confirmed total.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let envelope = |per_act: u64| {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        if !budget.recipients_only {
            *budget = GrantBudget::relations();
        }
        budget.open_envelope(&peer, 100_000, per_act, chrono::Utc::now().timestamp() + 600);
        service.persist(&mut inner.file).unwrap();
    };
    // Confirmed under a wider envelope that is then renewed at 8,000.
    envelope(20_000);
    service
        .grant_first_contact(&client, "grant", &peer, 11_000, None)
        .unwrap();
    let parent = first_contact_parent(&service, &client, &peer, 4_000);
    envelope(8_000);
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &peer, 10_000, 1_000, 4_000, None, ReadmissionBasis::Send),
        Err(BudgetRefusal::PerCall { max_msat: 8_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 4_000);
    // A quote that fits is paid, exactly once.
    let (total, _) = service
        .reserve_quoted_readmission(&parent, &peer, 6_000, 1_000, 4_000, None, ReadmissionBasis::Send)
        .unwrap();
    assert_eq!(total, 7_000);
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 7_000);
    assert!(service
        .reserve_quoted_readmission(&parent, &peer, 6_000, 1_000, 7_000, None, ReadmissionBasis::Send)
        .is_err());
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 7_000);
    // A new confirmation is bounded by the envelope as well.
    assert!(matches!(
        service.grant_first_contact(&client, "grant", &peer, 11_000, None),
        Err(BudgetRefusal::PerCall { max_msat: 8_000 })
    ));
}

#[test]
fn a_recovery_never_uses_or_consumes_an_open_first_contact_approval() {
    // An operation recovery (#781) for a budgeted contact with an open
    // approval: paid within the messaging cap, never widened, and the
    // approval stays open for the owner's own next first contact.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    budget_contact(&service, &recipient, 10_000);
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let recovery = ReadmissionBasis::Operation {
        confirmed_first_contact: false,
    };
    let parent = message_parent(&service, &client, &recipient);
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &recipient, 4_000, 2_001, 4_000, None, recovery),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    let (total, _) = service
        .reserve_quoted_readmission(&parent, &recipient, 4_000, 2_000, 4_000, None, recovery)
        .unwrap();
    assert_eq!(total, 6_000);
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 6_000);
    assert!(service.take_first_contact(&client, 1, &recipient).is_some());
}

#[test]
fn a_confirmed_first_contacts_recovery_is_readmitted_within_the_messaging_cap() {
    // The operation was itself a confirmed first contact (its approval was
    // consumed at the first send): recovery re-admits it, unbudgeted, within
    // the messaging cap and the grant, never widened to the approved total.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let parent = first_contact_parent(&service, &client, &recipient, 4_000);
    let recovery = ReadmissionBasis::Operation {
        confirmed_first_contact: true,
    };
    assert!(service.readmission_allowed(&parent, &recipient, recovery).is_ok());
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &recipient, 4_000, 2_001, 4_000, None, recovery),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    let (total, _) = service
        .reserve_quoted_readmission(&parent, &recipient, 4_000, 2_000, 4_000, None, recovery)
        .unwrap();
    assert_eq!(total, 6_000);
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 6_000);
}

#[test]
fn an_unbudgeted_recovery_that_was_not_a_first_contact_is_refused() {
    // Neither a budget for the contact nor a confirmed first contact: the
    // recovery is refused before anything is reserved, and an open approval
    // for that contact is neither used nor consumed.
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    service
        .grant_first_contact(&client, "grant", &recipient, 9_000, None)
        .unwrap();
    let parent = service
        .reserve_spend(
            &client,
            1,
            vec![Charge {
                recipient: recipient.clone(),
                amount_msat: 1_000,
            }],
        )
        .unwrap();
    let recovery = ReadmissionBasis::Operation {
        confirmed_first_contact: false,
    };
    assert!(matches!(
        service.readmission_allowed(&parent, &recipient, recovery),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert!(matches!(
        service.reserve_quoted_readmission(&parent, &recipient, 1_000, 1_000, 1_000, None, recovery),
        Err(BudgetRefusal::FirstContact(_))
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 1_000);
    assert!(service.take_first_contact(&client, 1, &recipient).is_some());
}

#[test]
fn console_fanout_cap_checks_the_whole_call_before_any_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let charges = |amount_msat| {
        vec![
            Charge {
                recipient: "aa".repeat(32),
                amount_msat,
            },
            Charge {
                recipient: "bb".repeat(32),
                amount_msat,
            },
        ]
    };
    assert!(matches!(
        service.reserve_spend(&client, 1, charges(3_500)),
        Err(BudgetRefusal::PerCall { max_msat: 6_000 })
    ));
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 0);
    service.reserve_spend(&client, 1, charges(3_000)).unwrap();
    assert_eq!(service.grant_view_for(&client).unwrap().used_msat, 6_000);
}

#[test]
fn call_parent_cannot_be_resolved_as_a_payment() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "parent", 20, 5, 240).unwrap();
    let hold = service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    assert!(service.try_resolve_spend(&hold, &peer, 0).is_err());
    assert_eq!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().used_msat, 6000);
    service.close_call_spend(&hold).unwrap();
    assert_eq!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().used_msat, 0);
}

#[test]
fn declined_call_is_neutral_to_payment_failure_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    for n in 0..4 {
        let terms = crate::spend_budget::CallSpendTerms::new(&peer, &format!("declined-{n}"), 20, 5, 240).unwrap();
        let hold = service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
        service.close_call_spend(&hold).unwrap();
    }
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).consecutive_failures, 0);
    assert!(!budget.is_paused());
}

#[test]
fn finished_call_drops_paid_sequences_and_does_not_fill_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "finished", 20, 5, 240).unwrap();
    let hold = service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    let debit = service.draw_call_spend(&client, 1, &peer, "finished", 0, 20, 5,
        crate::spend_budget::OperationReservationLink {
            operation_id: "block".into(), execution_id: "attempt".into(), readmission: false,
        }).unwrap();
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    service.close_call_spend(&hold).unwrap();
    let mut inner = service.lock();
    let budget = inner.file.grants[0].budget.as_mut().unwrap();
    let tombstone = budget.call_reservations[&hold.id].clone();
    assert!(tombstone.paid_sequences.is_empty());
    for n in 0..1024 {
        let mut call = tombstone.clone();
        call.terms.call_id = format!("old-{n}");
        budget.call_reservations.insert(format!("old-{n}"), call);
    }
    service.persist(&mut inner.file).unwrap();
    drop(inner);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "new", 20, 5, 240).unwrap();
    service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    assert!(service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().call_reservations.len() <= 257);
}

#[test]
fn finished_tombstones_age_out_but_unresolved_draws_survive_and_legacy_shape_returns() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let original = serde_json::to_value(service.snapshot().grants[0].budget.as_ref().unwrap()).unwrap();
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "late", 20, 5, 1).unwrap();
    let hold = service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    let debit = service.draw_call_spend(&client, 1, &peer, "late", 0, 20, 5,
        crate::spend_budget::OperationReservationLink { operation_id: "block".into(), execution_id: "attempt".into(), readmission: false }).unwrap();
    service.close_call_spend(&hold).unwrap();
    let later = chrono::Utc::now().timestamp() + 86401;
    service.prune_call_spend(later).unwrap();
    assert_eq!(service.call_spend_status(&peer, "late").unwrap().remaining_msat, 25);
    service.try_resolve_spend(&debit, &peer, 22).unwrap();
    service.prune_call_spend(later).unwrap();
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 22);
    let pruned = serde_json::to_value(budget).unwrap();
    // All top-level fields are again from the pre-call GrantBudget schema;
    // no call metadata remains in pending or operation links either.
    assert_eq!(pruned.as_object().unwrap().keys().collect::<Vec<_>>(), original.as_object().unwrap().keys().collect::<Vec<_>>());
    assert_eq!(pruned["pending"], serde_json::json!({}));
    assert_eq!(pruned["operation_links"], serde_json::json!({}));
}


#[test]
fn call_terms_keep_legacy_duration_and_bound_new_reservations() {
    use crate::spend_budget::CallSpendTerms;
    let terms = CallSpendTerms::new("peer", "call", 20, 5, 240).unwrap();
    let mut legacy = serde_json::to_value(&terms).unwrap();
    legacy.as_object_mut().unwrap().remove("max_call_minutes");
    let loaded: CallSpendTerms = serde_json::from_value(legacy).unwrap();
    assert_eq!((loaded.max_call_minutes, loaded.reserved_msat), (240, 6000));
    for invalid in [0, 241, u16::MAX] {
        assert!(CallSpendTerms::new("peer", "call", 20, 5, invalid).is_err());
    }
    assert!(CallSpendTerms::new("peer", "call", u64::MAX, 1, 60).is_err());
    assert!(CallSpendTerms::new("peer", "call", u64::MAX / 2, 0, 60).is_err());
}

#[test]
fn a_spend_hold_without_a_committed_invite_does_not_own_media() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let binding = auth::PairingBinding { client_id: service.snapshot().clients[0].client_id.clone(),
        epoch: 1, fingerprint: "identity".into() };
    let terms = crate::spend_budget::CallSpendTerms::new("peer", "call", 20, 5, 60).unwrap();
    service.reserve_call_spend(&binding.client_id, 1, terms, 10_000).unwrap();
    assert!(service.owns_call_spend(&binding, "peer", "call"));
    assert!(!service.owns_call_media(&binding, "peer", "call"), "paying a later block cannot acquire media");
}

#[test]
fn pending_media_authority_requires_exact_paid_operation_and_is_lost_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let binding = auth::PairingBinding { client_id: service.snapshot().clients[0].client_id.clone(),
        epoch: 1, fingerprint: "identity".into() };
    service.remember_call_client(Some(&binding), "peer", "call", "answer", "request").unwrap();
    assert!(!service.owns_call_media(&binding, "peer", "call"), "a pending payment grants no media");
    assert!(service.commit_call_client(None, "peer", "call", "other-operation", "request").is_err());
    assert!(service.commit_call_client(None, "peer", "call", "answer", "other-request").is_err());
    assert!(!service.owns_call_media(&binding, "peer", "call"));
    service.commit_call_client(None, "peer", "call", "answer", "request").unwrap();
    assert!(service.owns_call_media(&binding, "peer", "call"));
    service.finish_call_client("peer", "call", "answer", "request");
    // A subsequent owner-authorized answer cannot inherit a failed app attempt.
    service.remember_call_client(None, "peer", "owner-call", "owner-answer", "request").unwrap();
    service.commit_call_client(Some(&binding), "peer", "owner-call", "owner-answer", "request").unwrap();
    assert!(!service.owns_call_media(&binding, "peer", "owner-call"));
    drop(service);
    let restarted = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    restarted.commit_call_client(None, "peer", "call", "answer", "request").unwrap();
    assert!(!restarted.owns_call_media(&binding, "peer", "call"));
}

#[test]
fn media_ownership_capacity_is_reserved_before_payment() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let binding = auth::PairingBinding { client_id: service.snapshot().clients[0].client_id.clone(),
        epoch: 1, fingerprint: "identity".into() };
    {
        let mut inner = service.lock();
        for n in 1..konsensus_core::payloads::call::MAX_OPEN_CALLS {
            inner.call_media_clients.insert(("peer".into(), n.to_string()), binding.clone());
        }
    }
    service.remember_call_client(Some(&binding), "peer", "last", "answer", "request").unwrap();
    assert!(service.remember_call_client(Some(&binding), "peer", "excess", "answer", "request").is_err(),
        "the pending last slot must count before another payment starts");
    service.commit_call_client(None, "peer", "last", "answer", "request").unwrap();
    service.finish_call_client("peer", "last", "answer", "request");
    assert!(service.owns_call_media(&binding, "peer", "last"));
    assert!(service.remember_call_client(Some(&binding), "peer", "excess", "answer", "request").is_err());
    service.forget_call_client("peer", "last");
    assert!(service.remember_call_client(Some(&binding), "peer", "excess", "answer", "request").is_ok());
}

/// Store a lower per-payment value on the grant, as a grant stored under an
/// earlier rule would read after an upgrade.
fn lower_signed_value(service: &PairingService, max_msat: u64) {
    let mut inner = service.lock();
    inner.file.grants[0].budget.as_mut().unwrap().per_call_max_msat = max_msat;
    service.persist(&mut inner.file).unwrap();
}

#[test]
fn a_hold_above_the_grants_per_payment_value_never_pays_again() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "call", 4_000, 0, 2).unwrap();
    service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    let link = |op: &str| crate::spend_budget::OperationReservationLink {
        operation_id: op.into(), execution_id: "attempt".into(), readmission: false,
    };
    // Within the signed value, a block pays.
    let paid = service.draw_call_spend(&client, 1, &peer, "call", 0, 4_000, 0, link("block-0")).unwrap();
    assert!(service.with_call_spend_authority(&paid, Some((&peer, "call")), || ()).is_ok());
    service.try_resolve_spend(&paid, &peer, 4_000).unwrap();
    // A block drawn but not yet dispatched when the stored value drops.
    let pending = service.draw_call_spend(&client, 1, &peer, "call", 1, 4_000, 0, link("block-1")).unwrap();
    lower_signed_value(&service, 3_000);
    // Its dispatch or recovery is refused before any payment.
    assert!(matches!(
        service.with_call_spend_authority(&pending, Some((&peer, "call")), || ()),
        Err(BudgetRefusal::NoGrant)
    ));
    assert!(matches!(
        service.enforce_call_hold_limit(&peer, "call"),
        Err(BudgetRefusal::PerCall { max_msat: 3_000 })
    ));
    assert!(service.call_spend_status(&peer, "call").unwrap().closed);
    service.try_resolve_spend(&pending, &peer, 0).unwrap();
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 4_000, "only the paid block remains charged");
    assert!(budget.pending.is_empty());
}

#[test]
fn a_hold_above_the_grants_per_payment_value_is_closed_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "call", 4_000, 0, 2).unwrap();
    service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    lower_signed_value(&service, 3_000);
    drop(service);
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "block-0".into(), execution_id: "attempt".into(), readmission: false,
    };
    assert!(matches!(
        service.draw_call_spend(&client, 1, &peer, "call", 0, 4_000, 0, link),
        Err(BudgetRefusal::PerCall { max_msat: 3_000 })
    ));
    assert!(service.call_spend_status(&peer, "call").unwrap().closed);
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 0);
    assert!(budget.pending.is_empty());
}

#[test]
fn the_call_sweep_closes_a_hold_above_the_grants_per_payment_value() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    for (call, price) in [("over", 4_000), ("within", 3_000)] {
        let terms = crate::spend_budget::CallSpendTerms::new(&peer, call, price, 0, 1).unwrap();
        service.reserve_call_spend(&client, 1, terms, 10_000).unwrap();
    }
    lower_signed_value(&service, 3_000);
    service.prune_call_spend(chrono::Utc::now().timestamp()).unwrap();
    assert!(service.call_spend_status(&peer, "over").unwrap().closed);
    assert!(!service.call_spend_status(&peer, "within").unwrap().closed);
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 3_000, "only the compatible hold stays reserved");
}

#[test]
fn a_closing_payment_is_held_to_a_renewed_envelopes_lower_limit_at_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    let envelope = |per_act: u64| {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        if !budget.recipients_only {
            *budget = GrantBudget::relations();
        }
        budget.open_envelope(&peer, 100_000, per_act, chrono::Utc::now().timestamp() + 600);
        service.persist(&mut inner.file).unwrap();
    };
    // A relation grant of 3 sat per act: 1 sat blocks and a 3 sat closing.
    envelope(3_000);
    let terms = crate::spend_budget::CallSpendTerms::new(&peer, "call", 1_000, 0, 1)
        .unwrap()
        .with_closing_signal(3_000, 0)
        .unwrap();
    let hold = service.reserve_call_spend(&client, 1, terms, 100_000).unwrap();
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "closing".into(), execution_id: "attempt".into(), readmission: false,
    };
    let closing = service
        .reserve_call_closing_spend("grant", &peer, "call", vec![Charge { recipient: peer.clone(), amount_msat: 3_000 }], link)
        .unwrap();
    assert!(service.with_call_payment_authority(&closing, Some((&peer, "call")), Some(crate::spend_budget::CallPayment::Signal), || ()).is_ok());
    // The envelope is renewed at 1 sat per act before the closing is paid.
    envelope(1_000);
    let mut paid = false;
    assert!(matches!(
        service.with_call_payment_authority(&closing, Some((&peer, "call")), Some(crate::spend_budget::CallPayment::Signal), || paid = true),
        Err(BudgetRefusal::NoGrant)
    ));
    assert!(!paid, "nothing is dispatched");
    // Not dispatched: the child goes back to its hold, and closing it
    // returns everything to the grant.
    // A replayed resolution changes nothing, before or after the hold closes.
    for _ in 0..2 {
        service.try_resolve_spend(&closing, &peer, 0).unwrap();
        let view = service.call_spend_status(&peer, "call").unwrap();
        assert_eq!((view.spent_msat, view.remaining_msat), (0, 4_000));
    }
    service.close_call_spend(&hold).unwrap();
    service.try_resolve_spend(&closing, &peer, 0).unwrap();
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 0);
    assert!(budget.pending.is_empty());
}

#[test]
fn a_closing_quote_above_the_grant_limit_reserves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let peer = "aa".repeat(32);
    {
        let mut inner = service.lock();
        let budget = inner.file.grants[0].budget.as_mut().unwrap();
        *budget = GrantBudget::from_terms(&GrantTerms::new(200_000).per_call(1_000));
        service.persist(&mut inner.file).unwrap();
    }
    let terms = |closing| crate::spend_budget::CallSpendTerms::new(&peer, "call", 1_000, 0, 1)
        .unwrap()
        .with_closing_signal(closing, 0)
        .unwrap();
    assert!(matches!(
        service.reserve_call_spend(&client, 1, terms(99_000), 200_000),
        Err(BudgetRefusal::CallClosingAboveLimit { closing_msat: 99_000, max_msat: 1_000 })
    ));
    let budget = service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.used_msat, 0);
    assert!(budget.call_reservations.is_empty());
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).payments_last_hour, 0);
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).reserved_msat_last_10_minutes, 0);
    // A closing within the limit is reserved with the call.
    service.reserve_call_spend(&client, 1, terms(1_000), 200_000).unwrap();
}

#[test]
fn a_closing_quote_is_held_to_the_message_cap() {
    let budget = GrantBudget::from_terms(&GrantTerms::new(1_000_000));
    let terms = |block: u64, closing: u64, fee: u64| crate::spend_budget::CallSpendTerms::new(&"aa".repeat(32), "call", block, 0, 1)
        .unwrap()
        .with_closing_signal(closing, fee)
        .unwrap();
    // The routing allowance counts: 5,500 + 500 fits, 5,500 + 501 does not.
    budget.check_call_closing(&terms(1_000, 5_500, 500)).unwrap();
    assert!(matches!(
        budget.check_call_closing(&terms(1_000, 5_500, 501)),
        Err(BudgetRefusal::CallClosingAboveLimit { closing_msat: 6_001, max_msat: 6_000 })
    ));
    // A large block does not widen what the closing signal may cost.
    assert!(budget.check_call_closing(&terms(20_000, 20_000, 0)).is_err());
}

#[test]
fn a_call_signal_is_held_to_the_message_cap_and_media_to_the_call_limit() {
    use crate::spend_budget::CallPayment;
    let peer = "aa".repeat(32);
    let charge = |amount_msat| [Charge { recipient: peer.clone(), amount_msat }];
    let budget = GrantBudget::from_terms(&GrantTerms::new(1_000_000).per_call(20_000));
    assert_eq!(CallPayment::of_kind(403), Some(CallPayment::Signal));
    assert_eq!(CallPayment::of_kind(404), Some(CallPayment::Media));
    assert_eq!(CallPayment::of_kind(100), None);
    budget.check_call_debit(&charge(6_000), CallPayment::Signal).unwrap();
    assert!(matches!(budget.check_call_debit(&charge(6_001), CallPayment::Signal), Err(BudgetRefusal::PerCall { max_msat: 6_000 })));
    budget.check_call_debit(&charge(20_000), CallPayment::Media).unwrap();
    assert!(matches!(budget.check_call_debit(&charge(20_001), CallPayment::Media), Err(BudgetRefusal::PerCall { max_msat: 20_000 })));
    // A relation envelope's per-act maximum bounds both.
    let mut relation = GrantBudget::relations();
    relation.open_envelope(&peer, 100_000, 3_000, chrono::Utc::now().timestamp() + 600);
    relation.check_call_debit(&charge(3_000), CallPayment::Signal).unwrap();
    assert!(relation.check_call_debit(&charge(3_001), CallPayment::Signal).is_err());
    assert!(relation.check_call_debit(&charge(3_001), CallPayment::Media).is_err());
}

/// A reservation whose write stopped after its rename is undone here, so it
/// is reported as not saved (never "may have been saved"); the disk may still
/// hold it until the next write, which any access does, and a restart after
/// that shows no reservation and the whole budget.
#[test]
fn a_reservation_stopped_after_its_rename_is_undone_and_reported_as_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let service = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let now = chrono::Utc::now().timestamp();
    {
        let mut inner = service.lock();
        inner.file.clients.push(PairedClient {
            client_id: "client".into(),
            name: "test".into(),
            client_pubkey: "00".repeat(32),
            remote_transport_pubkey: None,
            scopes: default_pairing_scopes(),
            epoch: 1,
            identity_fingerprint: "identity".into(),
            created_at: now,
            last_seen: None,
            kind: ClientKind::App,
        });
        inner.file.grants.push(SpendGrant {
            owner_approval: None,
            op_id: "grant".into(),
            client_id: "client".into(),
            scopes: vec![Scope::Spend],
            granted_at: now,
            expires_at: now + 3_600,
            identity_fingerprint: "identity".into(),
            epoch: 1,
            granted_by: "cli".into(),
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(1000))),
            ended: None,
        });
        service.persist(&mut inner.file).unwrap();
    }
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
    let result = service.reserve_spend_with_clock(
        "client",
        1,
        vec![Charge { recipient: "aa".repeat(32), amount_msat: 1000 }],
        || chrono::Utc::now().timestamp(),
    );
    assert!(PERSIST_FAULT.with(|x| x.get()).is_none(), "the fault fired, on the reservation's write");
    assert!(
        matches!(&result, Err(BudgetRefusal::Ledger(m)) if m.starts_with("not saved yet")),
        "{result:?}"
    );
    assert!(service.store_unsaved(), "the undo is owed to the disk");
    let held = service.lock();
    let budget = held.file.grants[0].budget.clone().unwrap();
    assert_eq!((budget.used_msat, budget.pending.len()), (0, 0), "undone here");
    drop(held);
    assert!(!service.store_unsaved(), "that access wrote the undo");
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let budget = reopened.lock_without_cleanup().file.grants[0].budget.clone().unwrap();
    assert_eq!((budget.used_msat, budget.pending.len()), (0, 0), "and so after a restart");
}

/// A service with one paired client ("client") and one live grant `op_id`.
fn one_grant_service(dir: &Path, op_id: &str, budget_msat: u64) -> PairingService {
    let service = PairingService::open(dir, "identity".into(), true).unwrap();
    let now = chrono::Utc::now().timestamp();
    let mut inner = service.lock();
    inner.file.clients.push(PairedClient {
        client_id: "client".into(),
        name: "test".into(),
        client_pubkey: "00".repeat(32),
        remote_transport_pubkey: None,
        scopes: default_pairing_scopes(),
        epoch: 1,
        identity_fingerprint: "identity".into(),
        created_at: now,
        last_seen: None,
        kind: ClientKind::App,
    });
    inner.file.grants.push(SpendGrant {
        owner_approval: None,
        op_id: op_id.into(),
        client_id: "client".into(),
        scopes: vec![Scope::Spend],
        granted_at: now,
        expires_at: now + 3_600,
        identity_fingerprint: "identity".into(),
        epoch: 1,
        granted_by: "cli".into(),
        budget: Some(GrantBudget::from_terms(&GrantTerms::new(budget_msat))),
        ended: None,
    });
    service.persist(&mut inner.file).unwrap();
    drop(inner);
    service
}

/// Grant "first" (1000 msat) reserves 300 to `"aa" * 32`, then ends with that
/// payment in flight, so it is kept only until the payment settles. With
/// `second_budget`, a live grant "second" of the same pairing follows it.
fn settle_after_the_grant_ended(dir: &Path, second_budget: Option<u64>) -> (PairingService, Reservation) {
    let service = one_grant_service(dir, "first", 1000);
    let recipient = "aa".repeat(32);
    let reservation = service
        .reserve_spend_with_clock(
            "client",
            1,
            vec![Charge { recipient: recipient.clone(), amount_msat: 300 }],
            || chrono::Utc::now().timestamp(),
        )
        .unwrap();
    {
        let mut inner = service.lock();
        let now = chrono::Utc::now().timestamp();
        let first = &mut inner.file.grants[0];
        first.end_keeping_in_flight(now);
        first.ended = Some(GrantEnd::Replaced);
        first.expires_at = now - 1;
        first.granted_at = now - 61;
        assert!(first.budget.is_some(), "kept for the payment in flight");
        if let Some(budget_msat) = second_budget {
            let second = SpendGrant {
                op_id: "second".into(),
                granted_at: now,
                expires_at: now + 3_600,
                budget: Some(GrantBudget::from_terms(&GrantTerms::new(budget_msat))),
                ended: None,
                ..inner.file.grants[0].clone()
            };
            inner.file.grants.push(second);
        }
        service.persist(&mut inner.file).unwrap();
    }
    (service, reservation)
}

// The old code wrote first's old budget back onto grants[0], which after the prune is "second".
#[test]
fn a_settlement_that_may_have_been_saved_keeps_another_grants_budget() {
    let dir = tempfile::tempdir().unwrap();
    let (service, reservation) = settle_after_the_grant_ended(dir.path(), Some(5000));
    let second = {
        let inner = service.lock_without_cleanup();
        assert_eq!(inner.file.grants.len(), 2);
        assert_eq!(inner.file.grants[1].op_id, "second");
        inner.file.grants[1].budget.clone()
    };
    assert!(second.is_some());
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
    let result = service.try_resolve_spend(&reservation, &"aa".repeat(32), 300);
    assert!(PERSIST_FAULT.with(|f| f.get()).is_none(), "the fault fired, on the settlement's write");
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    {
        let inner = service.lock_without_cleanup();
        let ids: Vec<&str> = inner.file.grants.iter().map(|g| g.op_id.as_str()).collect();
        assert_eq!(ids, ["second"], "the settled grant was pruned");
        assert_eq!(inner.file.grants[0].budget, second, "second's budget is untouched in memory");
    }
    drop(service.lock()); // the owed write
    assert!(!service.store_unsaved());
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let inner = reopened.lock_without_cleanup();
    let ids: Vec<&str> = inner.file.grants.iter().map(|g| g.op_id.as_str()).collect();
    assert_eq!(ids, ["second"]);
    assert_eq!(inner.file.grants[0].budget, second, "and on disk");
}

// The old code indexed grants[0] of a list the prune had emptied, and panicked.
#[test]
fn a_settlement_that_may_have_been_saved_with_no_grant_left_does_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    let (service, reservation) = settle_after_the_grant_ended(dir.path(), None);
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
    let result = service.try_resolve_spend(&reservation, &"aa".repeat(32), 300);
    assert!(PERSIST_FAULT.with(|f| f.get()).is_none(), "the fault fired, on the settlement's write");
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    assert!(service.lock_without_cleanup().file.grants.is_empty(), "the settled grant was pruned");
    drop(service.lock()); // the owed write
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    assert!(reopened.lock_without_cleanup().file.grants.is_empty(), "and on disk");
}

// The old code put the pre-cap budget back on grants[1], out of range once the prune removed grants[0].
#[test]
fn a_first_contact_cap_that_may_have_been_saved_stays_on_its_own_grant() {
    let dir = tempfile::tempdir().unwrap();
    let service = first_contact_service(dir.path());
    let client = service.snapshot().clients[0].client_id.clone();
    let recipient = "aa".repeat(32);
    let before = {
        let mut inner = service.lock();
        let mut old = inner.file.grants[0].clone();
        old.op_id = "old".into();
        old.budget = Some(GrantBudget::from_terms(&GrantTerms::new(3000)));
        inner.file.grants.insert(0, old);
        service.persist(&mut inner.file).unwrap();
        let ids: Vec<&str> = inner.file.grants.iter().map(|g| g.op_id.as_str()).collect();
        assert_eq!(ids, ["old", "grant"]);
        inner.file.grants[1].budget.clone()
    };
    assert!(before.as_ref().is_some_and(|b| !b.per_recipient_msat.contains_key(&recipient)));
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::ExpireFirstThenAfterRename)));
    let result = service.grant_first_contact(&client, "grant", &recipient, 4000, Some(5000));
    assert!(PERSIST_FAULT.with(|f| f.get()).is_none(), "the fault fired, on the cap's write");
    assert!(
        matches!(&result, Err(BudgetRefusal::Ledger(m)) if m.starts_with("may have been saved")),
        "{result:?}"
    );
    let check = |grants: &[SpendGrant], place: &str| {
        let ids: Vec<&str> = grants.iter().map(|g| g.op_id.as_str()).collect();
        assert_eq!(ids, ["grant"], "the first grant was pruned ({place})");
        let budget = grants[0].budget.as_ref().unwrap();
        assert_eq!(budget.per_recipient_msat.get(&recipient), Some(&5000), "the cap is on its grant ({place})");
        assert!(grants.iter().all(|g| g.budget != before), "the pre-cap budget is nowhere ({place})");
    };
    check(&service.lock_without_cleanup().file.grants, "memory");
    drop(service.lock()); // the owed write
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    check(&reopened.lock_without_cleanup().file.grants, "disk");
}

// The old code rolled memory back after the write, and the owed write then erased the refusal from disk.
#[test]
fn a_breaker_refusal_that_may_have_been_saved_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 1, 100, 10_000);
    let client = service.snapshot().clients[0].clone();
    let pay = || vec![Charge { recipient: "aa".repeat(32), amount_msat: 1000 }];
    service.reserve_spend(&client.client_id, client.epoch, pay()).unwrap();
    let last_refusal = |budget: &GrantBudget| {
        serde_json::to_value(&budget.breaker_state).unwrap()["last_refusal"].clone()
    };
    assert!(last_refusal(service.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap()).is_null());
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
    let result = service.reserve_spend(&client.client_id, client.epoch, pay());
    assert!(PERSIST_FAULT.with(|f| f.get()).is_none(), "the fault fired, on the refusal's write");
    assert!(
        matches!(&result, Err(BudgetRefusal::Ledger(m)) if m.starts_with("may have been saved")),
        "{result:?}"
    );
    let memory = last_refusal(service.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap());
    assert_eq!(memory[0], "rate_limit_minute", "the refusal is kept in memory: {memory}");
    drop(service.lock()); // the owed write
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    let disk = last_refusal(reopened.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap());
    assert_eq!(disk[0], "rate_limit_minute", "and on disk: {disk}");
}

// The old code put the tripped breakers back in memory, and the owed write then put them back on disk.
#[test]
fn an_owner_breaker_reset_that_may_have_been_saved_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let service = breaker_service(dir.path(), 100, 1, 10_000);
    let client = service.snapshot().clients[0].clone();
    let peer = "aa".repeat(32);
    let a = service
        .reserve_spend(&client.client_id, client.epoch, vec![Charge { recipient: peer.clone(), amount_msat: 1000 }])
        .unwrap();
    service.resolve_spend(&a, &peer, 0);
    assert!(service.grant_views()[0].breakers.paused);
    let generation = service.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap().breaker_reset_generation;
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
    let result = service.reset_grant_breakers(&client.client_id, "grant");
    assert!(PERSIST_FAULT.with(|f| f.get()).is_none(), "the fault fired, on the reset's write");
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    let check = |budget: &GrantBudget, place: &str| {
        let status = budget.breaker_status(chrono::Utc::now().timestamp());
        assert!(!status.paused, "the reset is kept ({place})");
        assert_eq!(status.consecutive_failures, 0, "({place})");
        assert_eq!(budget.breaker_reset_generation, generation + 1, "({place})");
    };
    check(service.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap(), "memory");
    drop(service.lock()); // the owed write
    drop(service);
    let reopened = PairingService::open(dir.path(), "identity".into(), true).unwrap();
    check(reopened.lock_without_cleanup().file.grants[0].budget.as_ref().unwrap(), "disk");
    assert!(!reopened.grant_views()[0].breakers.paused);
}
