use konsensus_storage::starter::*;
use konsensus_storage::{SqliteStorage, Storage};

fn grant(n: u32, now: i64) -> StarterGrant {
    StarterGrant::new(
        format!("request-{n}"),
        format!("node-{n}"),
        format!("key-{n}"),
        "regtest".into(),
        uuid::Uuid::from_u128(n as u128 + 1).to_string(),
        50_000,
        5_000,
        now,
    )
}
fn limits() -> StarterLimits {
    StarterLimits {
        max_opens_per_day: 20,
        max_concurrent_opens: 100,
        lifetime_budget_sats: 10_000_000,
        max_uninvited_opens_per_hour: 0,
    }
}
async fn admit(db: &dyn Storage, n: u32, now: i64) -> StarterOutcome {
    db.starter_update(
        StarterUpdate::Admit {
            grant: grant(n, now),
            limits: limits(),
        },
        Some(now),
    )
    .await
    .unwrap()
}
async fn seed_invite(db: &dyn Storage, id: &str) {
    let g = db
        .starter_grants()
        .await
        .unwrap()
        .into_iter()
        .find(|g| g.request_id == id)
        .unwrap();
    let invite_id = uuid::Uuid::parse_str(&g.invite_id).unwrap();
    db.add_invite_issued(&konsensus_storage::InviteIssuedRecord {
        id: invite_id,
        invitee_pubkey: [1; 32],
        expiry_unix: 4_000_000_000,
        channel_size_hint_sats: None,
        addr: String::new(),
        max_fee_rate_sat_per_vb: None,
        channel_open_intent_expiry_unix: None,
        nonce: *invite_id.as_bytes(),
        state: konsensus_storage::InviteState::Pending,
        created_at: 1,
        accepted_at: None,
        revoked_at: None,
    })
    .await
    .unwrap();
}
async fn claim(db: &dyn Storage, id: &str, now: i64) {
    seed_invite(db, id).await;
    let op =
        konsensus_storage::ChannelOpenOperation::pending(id.into(), "hash".into(), b"{}".to_vec());
    assert!(
        db.starter_update(
            StarterUpdate::Claim {
                id: id.into(),
                operation: op
            },
            Some(now)
        )
        .await
        .unwrap()
        .claimed
    );
}
#[tokio::test]
async fn midnight_refund_neither_underflows_nor_allows_twenty_first_open() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let yesterday = 1_800_000_000 / 86400 * 86400;
    let today = yesterday + 86400;
    admit(&db, 0, yesterday).await;
    claim(&db, "request-0", yesterday).await;
    db.starter_update(
        StarterUpdate::NonDispatch {
            id: "request-0".into(),
            reason: "fee_too_high".into(),
            terminal: true,
        },
        Some(today),
    )
    .await
    .unwrap();
    for n in 1..=20 {
        assert!(admit(&db, n, today).await.reason.is_none());
    }
    assert_eq!(
        admit(&db, 21, today).await.reason.as_deref(),
        Some("daily_cap_reached")
    );
    let counters = db.starter_counters().await.unwrap();
    assert_eq!(counters.day_count, 20);
    assert_eq!(counters.committed_sats, 1_000_000);
}
#[tokio::test]
async fn late_refund_does_not_discount_already_full_today() {
    let db = SqliteStorage::in_memory().await.unwrap();
    admit(&db, 0, 86400).await;
    claim(&db, "request-0", 86400).await;
    for n in 1..=20 {
        admit(&db, n, 172800).await;
    }
    db.starter_update(
        StarterUpdate::NonDispatch {
            id: "request-0".into(),
            reason: "open_failed".into(),
            terminal: true,
        },
        Some(172800),
    )
    .await
    .unwrap();
    assert_eq!(
        admit(&db, 21, 172800).await.reason.as_deref(),
        Some("daily_cap_reached")
    );
}
#[tokio::test]
async fn racing_identity_maps_to_already_served() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let first = grant(1, 86400);
    let mut second = first.clone();
    second.request_id = "second".into();
    let (a, b) = tokio::join!(
        db.starter_update(
            StarterUpdate::Admit {
                grant: first,
                limits: limits()
            },
            Some(86400)
        ),
        db.starter_update(
            StarterUpdate::Admit {
                grant: second,
                limits: limits()
            },
            Some(86400)
        )
    );
    let results = [a.unwrap(), b.unwrap()];
    assert_eq!(results.iter().filter(|r| r.reason.is_none()).count(), 1);
    assert_eq!(
        results.iter().find_map(|r| r.reason.as_deref()),
        Some("already_served")
    );
    assert_eq!(db.starter_counters().await.unwrap().day_count, 1);
}
#[tokio::test]
async fn resolve_uncertain_releases_only_inflight_and_lifetime_is_separate() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let mut cap = limits();
    cap.lifetime_budget_sats = 50_000;
    db.starter_update(
        StarterUpdate::Admit {
            grant: grant(1, 86400),
            limits: cap.clone(),
        },
        Some(86400),
    )
    .await
    .unwrap();
    claim(&db, "request-1", 86400).await;
    db.resolve_channel_open_operation("request-1", "uncertain", None, None)
        .await
        .unwrap();
    db.starter_update(
        StarterUpdate::ResolveUncertain {
            id: "request-1".into(),
        },
        Some(172800),
    )
    .await
    .unwrap();
    let c = db.starter_counters().await.unwrap();
    assert_eq!(
        (c.day_count, c.inflight_count, c.committed_sats),
        (0, 0, 50_000)
    );
    let out = db
        .starter_update(
            StarterUpdate::Admit {
                grant: grant(2, 172800),
                limits: cap,
            },
            Some(172800),
        )
        .await
        .unwrap();
    assert_eq!(out.reason.as_deref(), Some("budget_exhausted"));
    assert_eq!(admit(&db, 1, 172800).await.grant.unwrap().state, "resolved");
}
#[tokio::test]
async fn dispatch_requires_grant_and_claims_only_once() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let op =
        konsensus_storage::ChannelOpenOperation::pending("request-1".into(), "h".into(), vec![]);
    assert!(
        !db.starter_update(
            StarterUpdate::Claim {
                id: "request-1".into(),
                operation: op.clone()
            },
            Some(86400)
        )
        .await
        .unwrap()
        .claimed
    );
    admit(&db, 1, 86400).await;
    seed_invite(&db, "request-1").await;
    assert!(
        db.starter_update(
            StarterUpdate::Claim {
                id: "request-1".into(),
                operation: op.clone()
            },
            Some(86400)
        )
        .await
        .unwrap()
        .claimed
    );
    assert!(
        !db.starter_update(
            StarterUpdate::Claim {
                id: "request-1".into(),
                operation: op
            },
            Some(86400)
        )
        .await
        .unwrap()
        .claimed
    );
}

#[tokio::test]
async fn encrypted_claim_recovery_and_refusal_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("starter.db");
    {
        let db = konsensus_storage::EncryptedStorage::new(
            SqliteStorage::open(path.to_str().unwrap()).await.unwrap(),
            &[9; 32],
        );
        admit(&db, 1, 86400).await;
        claim(&db, "request-1", 86400).await;
        assert_eq!(
            db.get_channel_open_operation("request-1")
                .await
                .unwrap()
                .unwrap()
                .request,
            b"{}"
        );
    }
    let db = konsensus_storage::EncryptedStorage::new(
        SqliteStorage::open(path.to_str().unwrap()).await.unwrap(),
        &[9; 32],
    );
    assert_eq!(db.starter_grants().await.unwrap()[0].state, "opening");
    db.starter_update(StarterUpdate::Rebuild, Some(172800))
        .await
        .unwrap();
    assert_eq!(db.starter_counters().await.unwrap().day_count, 0);
    assert_eq!(db.starter_counters().await.unwrap().committed_sats, 50_000);
}

#[tokio::test]
async fn sqlite_two_connections_serialize_last_daily_slot_and_ln_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("race.db");
    let a = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let b = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    for n in 0..19 {
        admit(&a, n, 86400).await;
    }
    let (x, y) = tokio::join!(admit(&a, 20, 86400), admit(&b, 21, 86400));
    assert_eq!(
        [x, y]
            .iter()
            .filter(|r| r.reason.as_deref() == Some("daily_cap_reached"))
            .count(),
        1
    );
    assert_eq!(a.starter_counters().await.unwrap().day_count, 20);
    let mut duplicate = grant(99, 172800);
    duplicate.ln_pubkey = "KEY-0".to_ascii_lowercase();
    let result = b
        .starter_update(
            StarterUpdate::Admit {
                grant: duplicate,
                limits: limits(),
            },
            Some(172800),
        )
        .await
        .unwrap();
    assert_eq!(result.reason.as_deref(), Some("already_served"));
    assert_eq!(result.original_request_id.as_deref(), Some("request-0"));
}

#[tokio::test]
#[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
async fn postgres_starter_migration_caps_and_identity_races() {
    let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
    let admin = sqlx::PgPool::connect(&url).await.unwrap();
    let name = format!("starter_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await
        .unwrap();
    let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
    let a = konsensus_storage::PostgresStorage::connect(&db_url)
        .await
        .unwrap();
    let b = konsensus_storage::PostgresStorage::connect(&db_url)
        .await
        .unwrap();
    let (x, y) = tokio::join!(admit(&a, 1, 86400), admit(&b, 1, 86400));
    assert!(x.grant.is_some() && y.grant.is_some());
    for n in 2..20 {
        admit(&a, n, 86400).await;
    }
    let (x, y) = tokio::join!(admit(&a, 20, 86400), admit(&b, 21, 86400));
    assert_eq!(
        [x, y]
            .iter()
            .filter(|r| r.reason.as_deref() == Some("daily_cap_reached"))
            .count(),
        1
    );
    claim(&a, "request-1", 86400).await;
    a.starter_update(
        StarterUpdate::NonDispatch {
            id: "request-1".into(),
            reason: "fee_too_high".into(),
            terminal: true,
        },
        Some(172800),
    )
    .await
    .unwrap();
    assert_eq!(a.starter_counters().await.unwrap().day_count, 0);
    assert_eq!(a.starter_counters().await.unwrap().committed_sats, 950_000);
    // Exercise the dialect-specific bounded queries in the PostgreSQL CI lane.
    assert_eq!(
        a.starter_query(StarterQuery::Work {
            after: String::new()
        })
        .await
        .unwrap()
        .len(),
        19
    );
    assert_eq!(
        a.starter_query(StarterQuery::Request("request-1".into()))
            .await
            .unwrap()[0]
            .state,
        "refused"
    );
    assert_eq!(
        a.starter_query(StarterQuery::LatestRequester("node-1".into()))
            .await
            .unwrap()[0]
            .request_id,
        "request-1"
    );
    assert_eq!(
        a.starter_query(StarterQuery::Identity {
            requester: "absent".into(),
            ln_pubkey: "key-2".into()
        })
        .await
        .unwrap()[0]
            .request_id,
        "request-2"
    );
    assert_eq!(
        a.starter_query(StarterQuery::Recent {
            since: 172800,
            after: (i64::MIN, String::new())
        })
        .await
        .unwrap()
        .len(),
        1
    );
    claim(&a, "request-2", 172800).await;
    a.starter_update(
        StarterUpdate::Observe {
            id: "request-2".into(),
            channel_id: "channel".into(),
            user_channel_id: None,
            funding_txid: None,
            ready: true,
        },
        Some(172800),
    )
    .await
    .unwrap();
    assert!(a.starter_has_served_invite(&[1; 32]).await.unwrap());
    assert!(a
        .find_pending_invite_for_invitee(&[1; 32])
        .await
        .unwrap()
        .is_some());
    assert!(a
        .starter_query(StarterQuery::Work {
            after: String::new()
        })
        .await
        .unwrap()
        .iter()
        .any(|g| g.request_id == "request-2"));
    a.mark_invite_accepted(&uuid::Uuid::from_u128(3), 172800)
        .await
        .unwrap();
    assert!(!a
        .starter_query(StarterQuery::Work {
            after: String::new()
        })
        .await
        .unwrap()
        .iter()
        .any(|g| g.request_id == "request-2"));
    for n in 100..110 {
        let mut g = grant(n, 172800);
        g.requester_node_id = "refusal-flood".into();
        g.state = "refused".into();
        a.starter_update(
            StarterUpdate::Admit {
                grant: g,
                limits: limits(),
            },
            Some(172800),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        a.starter_grants()
            .await
            .unwrap()
            .iter()
            .filter(|g| g.requester_node_id == "refusal-flood")
            .count(),
        1
    );
    uninvited_grants(&a, &b).await;
    drop(a);
    drop(b);
    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&admin)
        .await
        .unwrap();
}

#[tokio::test]
async fn invalid_invite_cancellation_never_refunds_an_existing_operation() {
    let db = SqliteStorage::in_memory().await.unwrap();
    admit(&db, 0, 10).await;
    db.insert_channel_open_operation(&konsensus_storage::ChannelOpenOperation::pending(
        "request-0".into(),
        "hash".into(),
        b"{}".to_vec(),
    ))
    .await
    .unwrap();
    db.starter_update(
        StarterUpdate::CancelInvalidInvite {
            id: "request-0".into(),
        },
        Some(20),
    )
    .await
    .unwrap();
    let c = db.starter_counters().await.unwrap();
    assert_eq!((c.inflight_count, c.committed_sats), (1, 50_000));
    assert_eq!(db.starter_grants().await.unwrap()[0].state, "admitted");
}

#[tokio::test]
async fn capped_refusals_preserve_live_grants_and_accounting() {
    let db = SqliteStorage::in_memory().await.unwrap();
    for n in 0..100 {
        let mut g = grant(n, i64::from(n) * 600);
        g.requester_node_id = "same-node".into();
        g.state = "refused".into();
        g.reason = Some("ln_peer_not_connected".into());
        db.starter_update(
            StarterUpdate::Admit {
                grant: g,
                limits: limits(),
            },
            Some(i64::from(n) * 600),
        )
        .await
        .unwrap();
    }
    assert_eq!(db.starter_grants().await.unwrap().len(), 1);
    let c = db.starter_counters().await.unwrap();
    assert_eq!((c.day_count, c.inflight_count, c.committed_sats), (0, 0, 0));
    let mut g = grant(101, 60_000);
    g.requester_node_id = "same-node".into();
    db.starter_update(
        StarterUpdate::Admit {
            grant: g,
            limits: limits(),
        },
        Some(60_000),
    )
    .await
    .unwrap();
    let rows = db.starter_grants().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "admitted");
    let c = db.starter_counters().await.unwrap();
    assert_eq!(
        (c.day_count, c.inflight_count, c.committed_sats),
        (1, 1, 50_000)
    );
}

#[tokio::test]
async fn indexed_starter_pages_skip_terminal_history_without_losing_work() {
    let db = SqliteStorage::in_memory().await.unwrap();
    // More work than fits in one page, interspersed with terminal history.
    for n in 0..300 {
        let g = grant(n, 10);
        db.starter_update(
            StarterUpdate::Admit {
                grant: g,
                limits: StarterLimits {
                    max_opens_per_day: 500,
                    max_concurrent_opens: 500,
                    lifetime_budget_sats: 50_000_000,
                    max_uninvited_opens_per_hour: 0,
                },
            },
            Some(10),
        )
        .await
        .unwrap();
    }
    sqlx::query("UPDATE starter_grants SET state='refused' WHERE CAST(substr(request_id,9) AS INTEGER) >= 140").execute(db.pool()).await.unwrap();
    // One ready grant needs crash-repair; another already has settled bookkeeping.
    for n in [0, 1] {
        seed_invite(&db, &format!("request-{n}")).await;
        sqlx::query("UPDATE starter_grants SET state='ready' WHERE request_id=?")
            .bind(format!("request-{n}"))
            .execute(db.pool())
            .await
            .unwrap();
    }
    db.mark_invite_accepted(&uuid::Uuid::from_u128(2), 10)
        .await
        .unwrap();
    let mut ids = vec![];
    let mut after = String::new();
    loop {
        let page = db
            .starter_query(StarterQuery::Work { after })
            .await
            .unwrap();
        assert!(page.len() <= 128);
        if page.is_empty() {
            break;
        }
        after = page.last().unwrap().request_id.clone();
        ids.extend(page.into_iter().map(|g| g.request_id));
    }
    assert_eq!(ids.len(), 139);
    assert!(ids.contains(&"request-0".into()));
    assert!(!ids.contains(&"request-1".into()));
    assert!(!ids.contains(&"request-140".into()));
    let mut recent = vec![];
    let mut after = (i64::MIN, String::new());
    loop {
        let page = db
            .starter_query(StarterQuery::Recent { since: 10, after })
            .await
            .unwrap();
        assert!(page.len() <= 128);
        if page.is_empty() {
            break;
        }
        let last = page.last().unwrap();
        after = (last.updated_at, last.request_id.clone());
        recent.extend(page.into_iter().map(|g| g.request_id));
    }
    assert_eq!(recent.len(), 300);
    recent.sort();
    recent.dedup();
    assert_eq!(recent.len(), 300);
    assert!(db
        .starter_query(StarterQuery::Recent {
            since: 11,
            after: (i64::MIN, String::new())
        })
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        db.starter_query(StarterQuery::Request("request-299".into()))
            .await
            .unwrap()[0]
            .request_id,
        "request-299"
    );
    assert_eq!(
        db.starter_query(StarterQuery::LatestRequester("node-299".into()))
            .await
            .unwrap()[0]
            .request_id,
        "request-299"
    );
    assert_eq!(
        db.starter_query(StarterQuery::Identity {
            requester: "absent".into(),
            ln_pubkey: "key-2".into()
        })
        .await
        .unwrap()[0]
            .request_id,
        "request-2"
    );
    assert!(db
        .starter_query(StarterQuery::Identity {
            requester: "node-299".into(),
            ln_pubkey: "key-299".into()
        })
        .await
        .unwrap()
        .is_empty());
    assert!(db.starter_has_served_invite(&[1; 32]).await.unwrap());
    assert!(!db.starter_has_served_invite(&[2; 32]).await.unwrap());
    assert_eq!(
        db.find_pending_invite_for_invitee(&[1; 32])
            .await
            .unwrap()
            .unwrap()
            .id,
        uuid::Uuid::from_u128(1)
    );

    // These are the hot-path predicates: removing their indexes must be visible
    // even when a small fixture would hide the latency regression.
    for (sql, index) in [
        ("SELECT * FROM starter_grants WHERE requester_node_id='node-299' ORDER BY created_at DESC,request_id DESC LIMIT 1", "starter_grants_requester_time"),
        ("SELECT * FROM starter_grants WHERE state IN ('admitted','opening','resolved') AND request_id>'request-2' ORDER BY request_id LIMIT 128", "starter_grants_work"),
        ("SELECT * FROM starter_grants WHERE updated_at>=10 AND (updated_at,request_id)>(10,'request-2') ORDER BY updated_at,request_id LIMIT 128", "starter_grants_recent"),
        ("SELECT id FROM invites_issued WHERE invitee_pubkey=x'01' AND state='pending' ORDER BY created_at DESC LIMIT 1", "starter_invites_requester"),
    ] {
        let plan: Vec<(i64,i64,i64,String)> = sqlx::query_as(&format!("EXPLAIN QUERY PLAN {sql}")).fetch_all(db.pool()).await.unwrap();
        assert!(plan.iter().any(|r|r.3.contains(index)), "{plan:?}");
        assert!(!plan.iter().any(|r|r.3.contains("USE TEMP B-TREE")), "{plan:?}");
    }
}

/// The rules for grants without an invite, the same in both databases.
async fn uninvited_grants(a: &dyn Storage, b: &dyn Storage) {
    const T: i64 = 1_900_000_000;
    let limits = StarterLimits {
        max_opens_per_day: 100,
        max_concurrent_opens: 1000,
        lifetime_budget_sats: 1_000_000_000,
        max_uninvited_opens_per_hour: 2,
    };
    let ask = |n: u8, now: i64, limits: StarterLimits| {
        let grant = StarterGrant::new(
            format!("open-{n}-{now}"),
            hex::encode([n; 32]),
            format!("open-key-{n}"),
            "regtest".into(),
            UNINVITED.into(),
            50_000,
            5_000,
            now,
        );
        (StarterUpdate::Admit { grant, limits }, Some(now))
    };
    let (update, now) = ask(
        200,
        T,
        StarterLimits {
            max_uninvited_opens_per_hour: 0,
            ..limits.clone()
        },
    );
    let shut = a.starter_update(update, now).await.unwrap();
    assert_eq!(shut.reason.as_deref(), Some("not_invited"));
    assert!(shut.grant.is_none());
    // Two connections race for the last place of the hour: one gets it.
    let (update, now) = ask(201, T, limits.clone());
    assert!(a
        .starter_update(update, now)
        .await
        .unwrap()
        .reason
        .is_none());
    let ((x, at), (y, _)) = (
        ask(202, T + 1, limits.clone()),
        ask(203, T + 1, limits.clone()),
    );
    let (x, y) = tokio::join!(a.starter_update(x, at), b.starter_update(y, at));
    let results = [x.unwrap(), y.unwrap()];
    assert_eq!(results.iter().filter(|r| r.reason.is_none()).count(), 1);
    let refused = results.iter().find(|r| r.reason.is_some()).unwrap();
    assert_eq!(refused.reason.as_deref(), Some("rate_limited"));
    assert_eq!(refused.retry_after_unix, Some(T + 3600));
    let of = |grants: Vec<StarterGrant>| {
        grants
            .into_iter()
            .filter(StarterGrant::uninvited)
            .collect::<Vec<_>>()
    };
    let grants = of(a.starter_grants().await.unwrap());
    assert_eq!(grants.len(), 2, "a refusal leaves no row");
    // One is dispatched and stays without an answer, the other never gets that far.
    let id = format!("open-201-{T}");
    let operation =
        konsensus_storage::ChannelOpenOperation::pending(id.clone(), "hash".into(), b"{}".to_vec());
    let claim = StarterUpdate::Claim {
        id: id.clone(),
        operation,
    };
    assert!(a.starter_update(claim, Some(T + 2)).await.unwrap().claimed);
    let expire = |now| {
        (
            StarterUpdate::ExpireUninvited {
                max_age_secs: 600,
                allowed: true,
            },
            Some(now),
        )
    };
    let (update, now) = expire(T + 600);
    a.starter_update(update, now).await.unwrap();
    assert!(of(a.starter_grants().await.unwrap())
        .iter()
        .all(|g| g.state != "refused" && g.state != "resolved"));
    let before = a.starter_counters().await.unwrap();
    let (update, now) = expire(T + 602);
    a.starter_update(update, now).await.unwrap();
    let after = a.starter_counters().await.unwrap();
    assert_eq!(before.inflight_count - after.inflight_count, 2);
    assert_eq!(
        before.committed_sats - after.committed_sats,
        50_000,
        "only the one never dispatched is refunded"
    );
    let grants = of(a.starter_grants().await.unwrap());
    assert_eq!(
        grants.iter().find(|g| g.request_id == id).unwrap().state,
        "resolved"
    );
    assert!(grants
        .iter()
        .any(|g| g.state == "refused" && g.attempts == 1));
    let operation = a.get_channel_open_operation(&id).await.unwrap().unwrap();
    assert_eq!(operation.state, "uncertain");
    // Both still count in the hour, and no longer after it.
    let (update, now) = ask(204, T + 700, limits.clone());
    assert_eq!(
        b.starter_update(update, now)
            .await
            .unwrap()
            .reason
            .as_deref(),
        Some("rate_limited")
    );
    let (update, now) = ask(204, T + 3602, limits.clone());
    assert!(b
        .starter_update(update, now)
        .await
        .unwrap()
        .reason
        .is_none());
}
#[tokio::test]
async fn uninvited_grants_are_capped_by_the_hour_and_expire() {
    let db = SqliteStorage::in_memory().await.unwrap();
    uninvited_grants(&db, &db).await;
}
