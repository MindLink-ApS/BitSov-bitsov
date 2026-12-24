//! `[starter_hub] admit_without_invite`: who gets in, and that the settings bound
//! what someone with a thousand free identities can take.
use super::*;

const T: i64 = 1_800_000_000;

/// A hub without any invite, open to boxes it does not know.
async fn open_hub(outcome: u8) -> (StarterHub, Arc<Backend>) {
    let (mut hub, backend, invited) = setup(outcome).await;
    let invite = hub.storage.list_invites_issued().await.unwrap()[0].id;
    // `invited` stays usable in the tests below: its invite has just run out.
    assert_eq!(invited, NodeId::from_bytes([7; 32]));
    hub.storage
        .mark_invite_expired(&invite, 100_001)
        .await
        .unwrap();
    hub.config.admit_without_invite = true;
    (hub, backend)
}
fn node(n: u32) -> NodeId {
    let mut id = [3; 32];
    id[..4].copy_from_slice(&n.to_be_bytes());
    NodeId::from_bytes(id)
}
fn key(n: u32) -> String {
    format!("02{n:064x}")
}
fn ask_with(hub: &StarterHub, n: u32, k: u32, id: Uuid) -> Frame {
    Frame::StarterRequest {
        v: 1,
        request_id: id,
        network: "regtest".into(),
        ln_pubkey: key(k),
        ln_sig: canonical("regtest", &hub.hub_id, &node(n), id, &key(k)),
    }
}
/// Box `n` connects its Lightning and asks. (state, reason, retry time)
async fn ask(
    hub: &StarterHub,
    backend: &Backend,
    n: u32,
    now: i64,
) -> (String, Option<String>, Option<u64>) {
    backend.others.lock().unwrap().push(key(n));
    let frame = ask_with(hub, n, n, Uuid::new_v4());
    let reply = hub.handle(node(n), frame, Some(now)).await.unwrap();
    let Frame::StarterStatus {
        state,
        reason,
        retry_after_unix,
        ..
    } = reply
    else {
        panic!("not a starter status");
    };
    (state, reason, retry_after_unix)
}
fn channel(n: u32) -> ChannelInfo {
    ChannelInfo {
        is_outbound: None,
        is_announced: None,
        is_channel_ready: None,
        local_reserve_msat: None,
        initial_push_msat: None,
        channel_id: format!("{n:064x}"),
        user_channel_id: Some(n.to_string()),
        funding_txo: Some(format!("{}:0", "cd".repeat(32))),
        peer_pubkey: key(n),
        capacity_msat: 100_000_000,
        local_balance_msat: 90_000_000,
        outbound_capacity_msat: None,
        remote_balance_msat: 10_000_000,
        active: false,
        short_channel_id: None,
    }
}
async fn states(hub: &StarterHub) -> Vec<(String, Option<String>)> {
    let grants = hub.storage.starter_grants().await.unwrap();
    grants.into_iter().map(|g| (g.state, g.reason)).collect()
}

#[test]
fn the_setting_is_off_and_refused_outside_the_test_networks() {
    let mut c: StarterHubConfig = toml::from_str("enabled = true").unwrap();
    assert!(!c.admit_without_invite);
    c.admit_without_invite = true;
    for network in ["signet", "regtest"] {
        c.validate(Some(network), Some(1_000_000), false).unwrap();
    }
    for enabled in [true, false] {
        c.enabled = enabled;
        for network in [Some("bitcoin"), Some("testnet"), Some("mainnet"), None] {
            let error = c.validate(network, Some(1_000_000), false).unwrap_err();
            assert_eq!(error.to_string(), "starter_uninvited_network_not_allowed");
        }
        c.allow_mainnet = true;
        for network in ["bitcoin", "signet"] {
            assert!(c.validate(Some(network), Some(1_000_000), false).is_err());
        }
        c.allow_mainnet = false;
    }
    c.enabled = true;
    for (per_hour, minutes) in [(0, 10), (101, 10), (8, 4), (8, 1441)] {
        (c.max_uninvited_opens_per_hour, c.uninvited_slot_minutes) = (per_hour, minutes);
        assert!(c.validate(Some("signet"), Some(1_000_000), false).is_err());
    }
}

#[tokio::test]
async fn without_the_setting_a_box_without_an_invite_is_refused_as_before() {
    let (mut hub, backend) = open_hub(3).await;
    hub.config.admit_without_invite = false;
    assert_eq!(
        ask(&hub, &backend, 1, T).await,
        ("refused".into(), Some("not_invited".into()), None)
    );
    assert!(hub.storage.starter_grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn five_new_boxes_at_once_all_get_their_channel_on_the_defaults() {
    let (hub, backend) = open_hub(3).await;
    let (a, b, c, d, e) = tokio::join!(
        ask(&hub, &backend, 1, T),
        ask(&hub, &backend, 2, T),
        ask(&hub, &backend, 3, T),
        ask(&hub, &backend, 4, T),
        ask(&hub, &backend, 5, T)
    );
    for reply in [a, b, c, d, e] {
        assert_eq!(reply, ("received".into(), None, None));
    }
    // Room to spare in the same minute, for a box that is set up again.
    assert_eq!(ask(&hub, &backend, 6, T).await.0, "received");
    hub.tick(Some(T + 1)).await.unwrap();
    assert_eq!(backend.calls.load(Ordering::SeqCst), 6);
    // The mock names every channel alike; give each box its own.
    for n in 1..=6 {
        let mut opened = channel(n);
        opened.user_channel_id = Some("1".into());
        backend.channels.lock().unwrap().push(opened);
    }
    hub.tick(Some(T + 15)).await.unwrap();
    assert_eq!(states(&hub).await, vec![("ready".into(), None); 6]);
    let c = hub.storage.starter_counters().await.unwrap();
    assert_eq!(
        (c.inflight_count, c.day_count, c.committed_sats),
        (0, 6, 600_000)
    );
    // Once per box, for ever: also with a new request and after a week.
    let again = ask(&hub, &backend, 1, T + 7 * 86_400).await;
    assert_eq!(
        again,
        ("refused".into(), Some("already_served".into()), None)
    );
    hub.tick(Some(T + 7 * 86_400)).await.unwrap();
    assert_eq!(backend.calls.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn a_thousand_ids_in_an_hour_get_no_more_than_the_hourly_cap() {
    let (mut hub, backend) = open_hub(3).await;
    hub.config.max_uninvited_opens_per_hour = 5;
    hub.config.max_concurrent_opens = 100;
    let mut refused = 0;
    for n in 0..1000 {
        let now = T + i64::from(n) * 3;
        let (state, reason, retry) = ask(&hub, &backend, n, now).await;
        if state == "refused" {
            assert_eq!(reason.as_deref(), Some("rate_limited"));
            let next = u64::try_from(T + 3600).unwrap();
            assert_eq!(retry, Some(next.max(u64::try_from(now).unwrap() + 600)));
            refused += 1;
        }
        if n % 100 == 0 {
            hub.tick(Some(now)).await.unwrap();
        }
    }
    hub.tick(Some(T + 3000)).await.unwrap();
    assert_eq!(refused, 995);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 5);
    let c = hub.storage.starter_counters().await.unwrap();
    assert_eq!(c.committed_sats, 500_000);
    // What the refused ones left behind: no row, no signature check, no window.
    assert_eq!(hub.storage.starter_grants().await.unwrap().len(), 5);
    assert_eq!(backend.verifications.load(Ordering::SeqCst), 5);
    assert_eq!(hub.request_windows.lock().await.len(), 5);
    // The hour rolls on from the first admission, also after a restart of the hub.
    hub.request_windows = Default::default();
    assert_eq!(
        ask(&hub, &backend, 2000, T + 3599).await.1.as_deref(),
        Some("rate_limited")
    );
    assert_eq!(ask(&hub, &backend, 2001, T + 3601).await.0, "received");
}

#[tokio::test]
async fn the_hub_wide_caps_also_hold_and_an_invited_box_is_not_counted_in_the_hour() {
    let (mut hub, backend) = open_hub(3).await;
    hub.config.max_uninvited_opens_per_hour = 1;
    assert_eq!(ask(&hub, &backend, 1, T).await.0, "received");
    assert_eq!(
        ask(&hub, &backend, 2, T).await.1.as_deref(),
        Some("rate_limited")
    );
    let mut invite = hub.storage.list_invites_issued().await.unwrap().remove(0);
    invite.id = Uuid::new_v4();
    invite.invitee_pubkey = *node(3).as_bytes();
    invite.nonce = [2; 16];
    invite.expiry_unix = T as u64 + 86_400;
    invite.state = InviteState::Pending;
    hub.storage.add_invite_issued(&invite).await.unwrap();
    assert_eq!(ask(&hub, &backend, 3, T).await.0, "received");
    hub.config.max_uninvited_opens_per_hour = 100;
    hub.config.max_opens_per_day = 2;
    let (_, reason, retry) = ask(&hub, &backend, 4, T).await;
    assert_eq!(reason.as_deref(), Some("daily_cap_reached"));
    assert_eq!(retry, Some((T as u64 / 86_400 + 1) * 86_400));
    hub.config.max_opens_per_day = 20;
    hub.config.max_concurrent_opens = 2;
    assert_eq!(
        ask(&hub, &backend, 5, T).await,
        (
            "refused".into(),
            Some("hub_busy".into()),
            Some(T as u64 + 600)
        )
    );
    hub.config.max_concurrent_opens = 20;
    hub.config.lifetime_budget_sats = 299_999;
    assert_eq!(
        ask(&hub, &backend, 6, T).await.1.as_deref(),
        Some("budget_exhausted")
    );
    assert_eq!(
        hub.storage.starter_grants().await.unwrap().len(),
        2,
        "refusals leave no row"
    );
}

#[tokio::test]
async fn a_box_that_leaves_before_its_open_gives_the_slot_back_but_stays_counted() {
    let (mut hub, backend) = open_hub(3).await;
    hub.config.max_uninvited_opens_per_hour = 2;
    ask(&hub, &backend, 1, T).await;
    backend.connected.store(false, Ordering::SeqCst);
    hub.tick(Some(T + 599)).await.unwrap();
    assert_eq!(states(&hub).await, [("admitted".into(), None)]);
    hub.tick(Some(T + 600)).await.unwrap();
    assert_eq!(
        states(&hub).await,
        [("refused".into(), Some("ln_peer_not_connected".into()))]
    );
    let c = hub.storage.starter_counters().await.unwrap();
    assert_eq!((c.inflight_count, c.day_count, c.committed_sats), (0, 0, 0));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    // It may come back, and each time takes one of the places of the hour.
    backend.connected.store(true, Ordering::SeqCst);
    assert_eq!(ask(&hub, &backend, 1, T + 601).await.0, "received");
    assert_eq!(
        ask(&hub, &backend, 2, T + 601).await.1.as_deref(),
        Some("rate_limited")
    );
    assert_eq!(ask(&hub, &backend, 2, T + 3601).await.0, "received");
}

#[tokio::test]
async fn a_channel_that_never_completes_frees_its_slot_and_stays_charged() {
    for outcome in [0, 3] {
        let (mut hub, backend) = open_hub(outcome).await;
        hub.config.max_concurrent_opens = 1;
        backend.never_ready.store(true, Ordering::SeqCst);
        ask(&hub, &backend, 1, T).await;
        hub.tick(Some(T)).await.unwrap();
        if outcome == 3 {
            let mut stuck = channel(1);
            stuck.user_channel_id = Some("1".into());
            backend.channels.lock().unwrap().push(stuck);
        }
        hub.tick(Some(T + 599)).await.unwrap();
        assert_eq!(states(&hub).await[0].0, "opening");
        assert_eq!(
            ask(&hub, &backend, 2, T + 599).await.1.as_deref(),
            Some("hub_busy")
        );
        hub.tick(Some(T + 600)).await.unwrap();
        assert_eq!(
            states(&hub).await,
            [("resolved".into(), Some("slot_time_limit".into()))]
        );
        let c = hub.storage.starter_counters().await.unwrap();
        assert_eq!(
            (c.inflight_count, c.day_count, c.committed_sats),
            (0, 1, 100_000)
        );
        assert_eq!(ask(&hub, &backend, 3, T + 600).await.0, "received");
        assert_eq!(
            ask(&hub, &backend, 1, T + 1300).await.1.as_deref(),
            Some("already_served")
        );
        // A Mac that slept through it: the channel completes, and nothing opens twice.
        if outcome == 3 {
            backend.never_ready.store(false, Ordering::SeqCst);
            backend.connected.store(false, Ordering::SeqCst);
            hub.tick(Some(T + 610)).await.unwrap();
            let grants = hub.storage.starter_grants().await.unwrap();
            assert!(grants
                .iter()
                .any(|g| g.requester_node_id == node(1).to_hex() && g.state == "ready"));
            assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn another_lightning_key_another_id_and_a_replay_never_give_a_second_grant() {
    let (hub, backend) = open_hub(3).await;
    let id = Uuid::new_v4();
    backend.others.lock().unwrap().extend([key(1), key(2)]);
    let first = hub
        .handle(node(1), ask_with(&hub, 1, 1, id), Some(T))
        .await
        .unwrap();
    assert_eq!(starter_state(&first).0, "received");
    // The same request again is a read, also from a hub that has restarted.
    hub.request_windows.lock().await.clear();
    let replay = hub
        .handle(node(1), ask_with(&hub, 1, 1, id), Some(T + 5))
        .await
        .unwrap();
    assert_eq!(starter_state(&replay).0, "received");
    // Same box with a new Lightning key; new box with a used Lightning key; and
    // someone who repeats a request they saw, over their own connection.
    let later = T + 700;
    for (n, k, id) in [(1, 2, Uuid::new_v4()), (2, 1, Uuid::new_v4())] {
        let reply = hub
            .handle(node(n), ask_with(&hub, n, k, id), Some(later))
            .await
            .unwrap();
        assert_eq!(starter_state(&reply).1, Some("already_served"));
    }
    let stolen = hub
        .handle(node(3), ask_with(&hub, 1, 1, id), Some(later))
        .await
        .unwrap();
    assert_eq!(starter_state(&stolen).1, Some("operation_mismatch"));
    let other_id = hub
        .handle(node(4), ask_with(&hub, 1, 1, Uuid::new_v4()), Some(later))
        .await
        .unwrap();
    assert_eq!(starter_state(&other_id).1, Some("ln_signature_invalid"));
    assert_eq!(hub.storage.starter_grants().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_restart_in_the_middle_neither_loses_nor_repeats_an_open() {
    let (hub, backend) = open_hub(0).await;
    ask(&hub, &backend, 1, T).await;
    let restarted = |hub: &StarterHub| StarterHub {
        request_windows: Default::default(),
        config: hub.config.clone(),
        storage: hub.storage.clone(),
        lightning: hub.lightning.clone(),
        hub_id: hub.hub_id,
        network: hub.network.clone(),
    };
    // Admitted, then a restart: opened once.
    let hub = restarted(&hub);
    hub.tick(Some(T + 20)).await.unwrap();
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    // Dispatched with no answer, then a restart: found, never opened again.
    let hub = restarted(&hub);
    hub.tick(Some(T + 40)).await.unwrap();
    backend.channels.lock().unwrap().push(channel(1));
    hub.tick(Some(T + 60)).await.unwrap();
    assert_eq!(states(&hub).await, [("ready".into(), None)]);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn turning_the_setting_off_stops_what_has_not_been_opened() {
    let (mut hub, backend) = open_hub(3).await;
    ask(&hub, &backend, 1, T).await;
    hub.config.admit_without_invite = false;
    hub.tick(Some(T + 1)).await.unwrap();
    assert_eq!(
        states(&hub).await,
        [("refused".into(), Some("not_invited".into()))]
    );
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_invite_that_was_taken_back_or_used_still_decides() {
    for (state, reason) in [
        (InviteState::Revoked, "not_invited"),
        (InviteState::Accepted, "already_served"),
    ] {
        let (hub, backend) = open_hub(3).await;
        let mut invite = hub.storage.list_invites_issued().await.unwrap().remove(0);
        invite.id = Uuid::new_v4();
        invite.invitee_pubkey = *node(1).as_bytes();
        invite.nonce = [2; 16];
        invite.expiry_unix = T as u64 + 86_400;
        invite.state = InviteState::Pending;
        // Invited between its request and the open: the open spends the invite.
        ask(&hub, &backend, 1, T).await;
        hub.storage.add_invite_issued(&invite).await.unwrap();
        if state == InviteState::Revoked {
            hub.storage
                .revoke_invite(&invite.id, T as u64 + 1)
                .await
                .unwrap();
        }
        hub.tick(Some(T + 2)).await.unwrap();
        let grant = hub.storage.starter_grants().await.unwrap().remove(0);
        if state == InviteState::Revoked {
            assert_eq!(
                (grant.state.as_str(), grant.reason.as_deref()),
                ("refused", Some(reason))
            );
            assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                ask(&hub, &backend, 1, T + 700).await.1.as_deref(),
                Some(reason)
            );
        } else {
            assert_eq!(
                (grant.state.as_str(), grant.invite_id),
                ("opening", invite.id.to_string())
            );
            let mut opened = channel(1);
            opened.user_channel_id = Some("1".into());
            backend.channels.lock().unwrap().push(opened);
            hub.tick(Some(T + 15)).await.unwrap();
            let invites = hub.storage.list_invites_issued().await.unwrap();
            assert!(invites
                .iter()
                .any(|i| i.id == invite.id && i.state == state));
            assert_eq!(
                ask(&hub, &backend, 1, T + 700).await.1.as_deref(),
                Some(reason)
            );
        }
    }
}

#[tokio::test]
async fn strangers_leave_half_of_the_queue_to_invited_boxes() {
    let (tx, mut rx) = mpsc::channel(4);
    let door = StarterDoor {
        tx,
        uninvited: true,
    };
    let frame = Frame::Ping { nonce: 1 };
    assert!(door.offer(node(1), frame.clone(), false).is_ok());
    assert!(door.offer(node(2), frame.clone(), false).is_ok());
    assert_eq!(door.offer(node(3), frame.clone(), false), Err("queue_full"));
    assert!(door.offer(node(4), frame.clone(), true).is_ok());
    assert!(door.offer(node(5), frame.clone(), true).is_ok());
    assert_eq!(door.offer(node(6), frame, true), Err("queue_full"));
    assert_eq!(rx.recv().await.unwrap().0, node(1));
}
