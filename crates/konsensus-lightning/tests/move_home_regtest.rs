//! Run with BITCOIND_EXE=/path/to/bitcoind cargo test -p konsensus-lightning
//! --test move_home_regtest -- --ignored --nocapture
//! No auto-downloads. This test is compiled in the ordinary test suite.
use bitcoin::Network;
use konsensus_lightning::move_home::{
    channel_id, Backend, Job, LdkBackend, Plan, Progress, JOURNAL_FILE,
};
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Core {
    process: Child,
    url: String,
    port: u16,
    _dir: tempfile::TempDir,
}
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
fn port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
impl Core {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = port();
        let process =
            Command::new(std::env::var("BITCOIND_EXE").unwrap_or_else(|_| "bitcoind".into()))
                .args([
                    "-regtest",
                    "-server",
                    "-listen=0",
                    "-txindex=1",
                    "-fallbackfee=0.00002",
                    "-rpcuser=migration-test",
                    "-rpcpassword=migration-test",
                ])
                .arg(format!("-datadir={}", dir.path().display()))
                .arg(format!("-rpcport={port}"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("requires bitcoind");
        let core = Self {
            process,
            url: format!("http://127.0.0.1:{port}"),
            port,
            _dir: dir,
        };
        for _ in 0..100 {
            if core.try_rpc("getblockchaininfo", json!([])).await.is_some() {
                core.rpc("createwallet", json!(["migration"])).await;
                return core;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("bitcoind startup timeout");
    }
    async fn try_rpc(&self, method: &str, params: Value) -> Option<Value> {
        let result: Value = reqwest::Client::new()
            .post(&self.url)
            .basic_auth("migration-test", Some("migration-test"))
            .json(&json!({"jsonrpc":"1.0", "id":1, "method":method, "params":params}))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        result["error"].is_null().then(|| result["result"].clone())
    }
    async fn rpc(&self, method: &str, params: Value) -> Value {
        self.try_rpc(method, params)
            .await
            .unwrap_or_else(|| panic!("RPC {method} failed"))
    }
    /// This Core as the chain source of a recovery.
    fn source(&self) -> konsensus_chain::BitcoindProvider {
        let password = self._dir.path().join("rpc-password");
        std::fs::write(&password, "migration-test").unwrap();
        konsensus_chain::BitcoindProvider::new(konsensus_chain::BitcoindConfig {
            rpc_host: "127.0.0.1".into(),
            rpc_port: self.port,
            cookie_file: None,
            rpc_user: Some("migration-test".into()),
            rpc_password_file: Some(password),
        })
        .unwrap()
        .with_network(Network::Regtest)
    }
    async fn mine(&self, n: u32, nodes: &[&ldk_node::Node]) {
        let address = self.rpc("getnewaddress", json!([])).await;
        self.rpc("generatetoaddress", json!([n, address])).await;
        let tip = self.rpc("getblockcount", json!([])).await;
        for node in nodes {
            // It can answer with a look of its own that began before the last block.
            for _ in 0..20 {
                tokio::task::block_in_place(|| node.sync_wallets()).unwrap();
                if Some(node.status().current_best_block.height.into()) == tip.as_u64() {
                    break;
                }
            }
            drain_events(node);
        }
    }
}
fn drain_events(node: &ldk_node::Node) {
    while node.next_event().is_some() {
        node.event_handled().unwrap();
    }
}
/// Payments that a commitment of this side still carries.
fn in_channel_msat(node: &ldk_node::Node) -> u64 {
    let balances = node.list_balances().lightning_balances;
    balances
        .iter()
        .map(|balance| match balance {
            ldk_node::LightningBalance::ClaimableOnChannelClose {
                outbound_payment_htlc_rounded_msat,
                inbound_claiming_htlc_rounded_msat,
                inbound_htlc_rounded_msat,
                ..
            } => {
                outbound_payment_htlc_rounded_msat
                    + inbound_claiming_htlc_rounded_msat
                    + inbound_htlc_rounded_msat
            }
            _ => 1,
        })
        .sum()
}
fn node(core: &Core, path: &Path, seed: [u8; 64], listen: u16) -> ldk_node::Node {
    node_on(core.port, path, seed, listen)
}
/// This Core at a time of high fees: so much to be in a block soon, 1 for a day or
/// more. A regtest Core has no estimates of its own, and then all rates are the same.
async fn high_fees(core: &Core, sat_vb: u32) -> (u16, tokio::task::JoinHandle<()>) {
    use axum::{http::HeaderMap, routing::post, Json, Router};
    let url = core.url.clone();
    let app = Router::new().route(
        "/",
        post(move |headers: HeaderMap, Json(asked): Json<Value>| {
            let url = url.clone();
            async move {
                if asked["method"] == "estimatesmartfee" {
                    let blocks = asked["params"][0].as_u64().unwrap();
                    let rate = if blocks < 144 { sat_vb } else { 1 };
                    let rate = f64::from(rate) / 100_000.0;
                    let result = json!({"feerate": rate, "blocks": blocks});
                    return Json(json!({"result": result, "error": null, "id": asked["id"]}));
                }
                let answer = reqwest::Client::new()
                    .post(url)
                    .header("authorization", headers["authorization"].clone())
                    .json(&asked)
                    .send()
                    .await
                    .unwrap();
                Json(answer.json::<Value>().await.unwrap())
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let serve = async move { axum::serve(listener, app).await.unwrap() };
    (port, tokio::spawn(serve))
}
fn node_on(rpc: u16, path: &Path, seed: [u8; 64], listen: u16) -> ldk_node::Node {
    let mut builder = ldk_node::Builder::from_config(ldk_node::config::Config {
        cooperative_close_only: true,
        ..Default::default()
    });
    builder.set_network(Network::Regtest);
    builder.set_entropy_seed_bytes(seed);
    builder.set_storage_dir_path(path.to_str().unwrap().to_owned());
    builder.set_chain_source_bitcoind_rpc(
        "127.0.0.1".into(),
        rpc,
        "migration-test".into(),
        "migration-test".into(),
    );
    builder.set_gossip_source_p2p();
    builder
        .set_listening_addresses(vec![format!("127.0.0.1:{listen}").parse().unwrap()])
        .unwrap();
    let node = builder.build().unwrap();
    node.start().unwrap();
    node
}

/// Two boxes with one 500,000-sat channel that A opened.
struct Pair {
    core: Core,
    a: ldk_node::Node,
    b: ldk_node::Node,
    a_dir: tempfile::TempDir,
    b_dir: tempfile::TempDir,
    a_port: u16,
    b_port: u16,
}
async fn pair() -> Pair {
    let core = Core::start().await;
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a_port = port();
    let b_port = port();
    let a = node(&core, a_dir.path(), [1; 64], a_port);
    let b = node(&core, b_dir.path(), [2; 64], b_port);
    assert_eq!(
        a.node_id().to_string(),
        konsensus_lightning::move_home::node_id_from_seed(&[1; 64]).unwrap()
    );
    core.mine(101, &[&a, &b]).await;
    let funding = a.onchain_payment().new_address().unwrap();
    core.rpc("sendtoaddress", json!([funding.to_string(), 0.02]))
        .await;
    // Preserve the acceptor's 25,000-sat anchor reserve on-chain.
    core.rpc(
        "sendtoaddress",
        json!([
            b.onchain_payment().new_address().unwrap().to_string(),
            0.0005
        ]),
    )
    .await;
    core.mine(6, &[&a, &b]).await;
    a.open_channel(
        b.node_id(),
        format!("127.0.0.1:{b_port}").parse().unwrap(),
        500_000,
        None,
        None,
    )
    .unwrap();
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        core.mine(1, &[&a, &b]).await;
        if a.list_channels().iter().any(|c| c.is_channel_ready) {
            break;
        }
    }
    assert!(a.list_channels().iter().any(|c| c.is_channel_ready));
    Pair {
        core,
        a,
        b,
        a_dir,
        b_dir,
        a_port,
        b_port,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; closes real regtest channels"]
async fn close_current_channel_restart_and_send_only_home() {
    let Pair {
        core,
        mut a,
        mut b,
        a_dir,
        b_dir,
        a_port,
        b_port,
    } = pair().await;
    // A snapshot exists, then state advances. The lock must refuse before
    // booting a historical LDK node or producing a revoked commitment.
    let scb = a_dir.path().join("snapshot");
    konsensus_lightning::scb_export::write_monitor_store_scb(a_dir.path(), &scb).unwrap();
    let description = ldk_node::lightning_invoice::Bolt11InvoiceDescription::Direct(
        ldk_node::lightning_invoice::Description::new("advance state".into()).unwrap(),
    );
    let invoice = b
        .bolt11_payment()
        .receive(10_000, &description, 3600)
        .unwrap();
    a.bolt11_payment().send(&invoice, None).unwrap();
    for _ in 0..60 {
        drain_events(&a);
        drain_events(&b);
        if a.list_payments()
            .iter()
            .any(|p| p.status == ldk_node::payment::PaymentStatus::Succeeded)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a
        .list_payments()
        .iter()
        .any(|p| p.status == ldk_node::payment::PaymentStatus::Succeeded));
    // "Succeeded" comes before the payment has left the channel. If B stops in
    // between, it has claimed a payment that A never confirmed, and later closes
    // one-sided to secure it. This test is about move-home closing the channel.
    for _ in 0..100 {
        drain_events(&a);
        drain_events(&b);
        if in_channel_msat(&a) + in_channel_msat(&b) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(in_channel_msat(&a) + in_channel_msat(&b), 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let restore_dir = a_dir.path().join("forbidden-restore");
    let before = core.rpc("getrawmempool", json!([])).await;
    let blocked = konsensus_lightning::decrypt_and_load_scb_backup(
        &std::fs::read(scb).unwrap(),
        &[0; 32],
        [1; 64],
        &restore_dir,
        "regtest",
        "http://127.0.0.1:1",
    );
    assert!(blocked.err().unwrap().to_string().contains("disabled"));
    assert!(!restore_dir.exists());
    assert_eq!(before, core.rpc("getrawmempool", json!([])).await);

    let destination = core
        .rpc("getnewaddress", json!([]))
        .await
        .as_str()
        .unwrap()
        .to_owned();
    let plan = Plan::new(a.node_id().to_string(), "regtest", &destination, 2, None).unwrap();
    let journal = a_dir.path().join(JOURNAL_FILE);
    let mut job = Job::begin(&journal, plan.clone()).unwrap();
    let id = channel_id(a.list_channels()[0].user_channel_id);
    b.stop().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let Progress::Waiting { close_errors, .. } = job.advance(&mut LdkBackend { node: &a }).unwrap()
    else {
        panic!("an open channel must be waited for");
    };
    assert!(
        close_errors[0].contains("not connected"),
        "{close_errors:?}"
    );
    // Nothing was asked of anybody, so the owner may still change their mind.
    job.cancel(&LdkBackend { node: &a }).unwrap();
    konsensus_lightning::ldk::ensure_no_move_home(a_dir.path()).unwrap();
    job = Job::begin(&journal, plan.clone()).unwrap();
    job.advance(&mut LdkBackend { node: &a }).unwrap();
    assert!(a
        .list_peers()
        .iter()
        .any(|p| p.node_id == b.node_id() && p.is_persisted));
    drop(job);
    a.stop().unwrap();
    drop(a);
    drop(b);
    a = node(&core, a_dir.path(), [1; 64], a_port);
    b = node(&core, b_dir.path(), [2; 64], b_port);
    job = Job::load(&journal, &plan).unwrap().unwrap();

    let mut restarted = false;
    let mut swept = false;
    let mut completed = false;
    let mut closed_by_us = false;
    // The boxes look for each other once a minute, and nothing is asked before
    // that: about 100 passes can go by until the close even begins.
    for pass in 0..400 {
        let mut backend = LdkBackend { node: &a };
        let progress = job.advance(&mut backend).unwrap();
        match &progress {
            Progress::Waiting { snapshot, .. } if pass % 20 == 0 => {
                println!(
                    "pass {pass}: waiting, {} channel(s), connected {:?}, sweeps {}",
                    snapshot.channels.len(),
                    snapshot.channels.first().map(|c| c.connected),
                    snapshot.pending_sweeps
                );
            }
            Progress::Waiting { .. } => {}
            Progress::SweepPreview(_) => println!("pass {pass}: preview"),
            Progress::Confirming { confirmations, .. } => {
                println!("pass {pass}: {confirmations}/6")
            }
            Progress::Overtaken { .. } | Progress::Complete => {
                println!("pass {pass}: {progress:?}")
            }
        }
        let saved: Value = serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
        closed_by_us |= saved["cooperative_attempted"] == json!([id]);
        match progress {
            Progress::SweepPreview(sweep) => {
                assert!(backend.snapshot().unwrap().channels.is_empty());
                let tx = sweep.tx().unwrap();
                assert_eq!(tx.output.len(), 1);
                assert_eq!(
                    tx.output[0].script_pubkey,
                    plan.address().unwrap().script_pubkey()
                );
                job.approve_sweep(&sweep, &backend).unwrap();
                // Crash point: consent durable, broadcast hasn't happened.
                drop(job);
                a.stop().unwrap();
                drop(a);
                a = node(&core, a_dir.path(), [1; 64], a_port);
                job = Job::load(&journal, &plan).unwrap().unwrap();
                restarted = true;
                swept = true;
            }
            Progress::Confirming { .. } => {}
            Progress::Overtaken { .. } => panic!("nobody else spends these coins"),
            Progress::Waiting { .. } => {
                let (balances, _) = a.move_home_balances().unwrap();
                if balances
                    .pending_balances_from_channel_closures
                    .iter()
                    .any(|balance| {
                        matches!(
                            balance,
                            ldk_node::PendingSweepBalance::AwaitingThresholdConfirmations { .. }
                        )
                    })
                {
                    // Migration waits for confirmed closing outputs to leave LDK's
                    // replay-safe tracking set. Advance its real pruning horizon.
                    core.mine(
                        ldk_node::lightning::util::sweep::PRUNE_DELAY_BLOCKS,
                        &[&a, &b],
                    )
                    .await;
                }
            }
            Progress::Complete => {
                completed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        core.mine(1, &[&a, &b]).await;
    }
    assert!(
        restarted && swept && completed,
        "restarted={restarted}, swept={swept}, completed={completed}, snapshot={:?}",
        LdkBackend { node: &a }.snapshot().unwrap()
    );
    assert!(
        closed_by_us,
        "move-home itself must have closed the channel"
    );
    let received = core
        .rpc("getreceivedbyaddress", json!([destination, 6]))
        .await;
    assert!(received.as_f64().unwrap() > 0.0);
    assert!(a.list_channels().is_empty());
    a.stop().unwrap();
    b.stop().unwrap();
}

/// A box that v0.3.0-rc10 to rc27 locked: their journal, a force consent in
/// their wrapped id form that never did anything, and a partner that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; force-closes a real regtest channel"]
async fn an_old_locked_box_gets_out_without_its_partner() {
    let Pair {
        core,
        a,
        b,
        a_dir,
        b_dir: _b_dir,
        ..
    } = pair().await;
    b.stop().unwrap();
    drop(b);
    let destination = core.rpc("getnewaddress", json!([])).await;
    let destination = destination.as_str().unwrap();
    let plan = Plan::new(a.node_id().to_string(), "regtest", destination, 2, None).unwrap();
    let journal = a_dir.path().join(JOURNAL_FILE);
    let old = json!({
        "version": 1, "plan": plan, "cooperative_attempted": [], "sweeps": [],
        "force_approved": [a.list_channels()[0].user_channel_id.to_string()],
    });
    std::fs::write(&journal, serde_json::to_vec_pretty(&old).unwrap()).unwrap();
    assert!(konsensus_lightning::ldk::ensure_no_move_home(a_dir.path()).is_err());
    let mut job = Job::load(&journal, &plan).unwrap().unwrap();
    // The old consent did nothing, and does nothing now. It is typed again.
    let id = channel_id(a.list_channels()[0].user_channel_id);
    assert!(job.lapsed_force_consents().contains(&id));
    job.approve_force(&[id].into(), &LdkBackend { node: &a })
        .unwrap();
    // Up to the money being back in the box's own wallet. The wait for LDK's
    // pruning after that and the send home are the other test's.
    let mut home = 0;
    for _ in 0..60 {
        let Progress::Waiting {
            snapshot,
            close_errors,
        } = job.advance(&mut LdkBackend { node: &a }).unwrap()
        else {
            panic!("a one-sided close is waited for until LDK has pruned it")
        };
        assert!(close_errors.is_empty(), "{close_errors:?}");
        if snapshot.channels.is_empty() && snapshot.lightning_sats == 0 {
            home = snapshot.onchain_sats;
            if home > 1_990_000 {
                break;
            }
        }
        // The partner's delay for our own money is 144 blocks here.
        core.mine(30, &[&a]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(home > 1_990_000, "2,000,000 less fees, got {home}");
    let error = job.cancel(&LdkBackend { node: &a }).unwrap_err();
    assert!(error.to_string().contains("cannot be taken back"));
    println!("MOVE HOME old locked box has its money back: {home} sats");
    let mut job = Job::load(&journal, &plan).unwrap().unwrap();
    // The wait that the console names is the real one: not a block too few.
    core.mine(1, &[&a]).await;
    let snapshot = LdkBackend { node: &a }.snapshot().unwrap();
    assert!(snapshot.only_waits_for_release(), "{snapshot:?}");
    let left = snapshot.blocks_until_released.unwrap();
    assert!((3_900..4_038).contains(&left), "{left}");
    core.mine(left - 1, &[&a]).await;
    let snapshot = LdkBackend { node: &a }.snapshot().unwrap();
    assert_eq!(snapshot.blocks_until_released, Some(1));
    core.mine(1, &[&a]).await;
    assert!(matches!(
        job.advance(&mut LdkBackend { node: &a }).unwrap(),
        Progress::SweepPreview(_)
    ));
    println!("MOVE HOME release after {left} blocks, as said");
    a.stop().unwrap();
}

/// The last test of a recovery opened a channel, and this box closed it one-sided.
/// Leaving that box runs its store again each time until the money is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; force-closes a real regtest channel"]
async fn money_of_a_channel_this_box_closed_comes_home_on_a_later_run() {
    use konsensus_lightning::recover::LastTest;
    let Pair {
        core,
        a,
        b,
        a_dir,
        b_dir: _b_dir,
        a_port,
        ..
    } = pair().await;
    let chain = core.source();
    let open = LastTest::of(&a, &chain).await.unwrap();
    assert!(
        open.open_sats > 490_000 && open.closed_sats == 0,
        "{open:?}"
    );
    b.stop().unwrap();
    drop(b);
    let before = a.list_balances().total_onchain_balance_sats;
    let id = a.list_channels()[0].user_channel_id;
    let hub = a.list_channels()[0].counterparty_node_id;
    a.close_channel_for_move_home(&id, hub, true).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert!(
        left.open_sats == 0 && left.closed_sats > 490_000,
        "{left:?}"
    );
    assert!(left.busy, "its close is in no block: {left:?}");
    core.mine(1, &[&a]).await;
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert!(!left.busy && left.closed_sats > 490_000, "{left:?}");
    let blocks = left.blocks.unwrap();
    println!(
        "OWN CLOSE {} sats free in {blocks} blocks",
        left.closed_sats
    );
    // This run ends here. The box is off while the delay runs out.
    a.stop().unwrap();
    drop(a);
    core.mine(blocks - 2, &[]).await;
    let a = node(&core, a_dir.path(), [1; 64], a_port);
    a.sync_wallets().unwrap();
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert_eq!((left.busy, left.blocks), (false, Some(2)), "not too early");
    // The later run: claimed, and in the wallet after a block.
    core.mine(2, &[&a]).await;
    let mut looks = 0;
    while !LastTest::of(&a, &chain).await.unwrap().is_nothing() {
        looks += 1;
        assert!(looks < 20, "{:?}", LastTest::of(&a, &chain).await.unwrap());
        tokio::time::sleep(Duration::from_secs(1)).await;
        core.mine(1, &[&a]).await;
    }
    let home = a.list_balances().total_onchain_balance_sats;
    assert!(home > before + 480_000, "{before} then {home}");
    println!("OWN CLOSE HOME {} sats after {looks} looks", home - before);
    a.stop().unwrap();
}

/// The hub vanishes while the last test's payment is under way, and the owner sends
/// everything out. When the payment has run out, this box closes the channel itself,
/// and only a coin of its wallet can pay for that: one that the leaving kept, or, in
/// a wallet that an older release emptied, the owner's deposit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; force-closes a real regtest channel"]
async fn a_payment_under_way_comes_home_with_a_kept_coin_or_a_deposit() {
    for keeps in [true, false] {
        a_payment_runs_out(keeps).await;
    }
}
async fn a_payment_runs_out(keeps: bool) {
    use konsensus_lightning::recover::{self, Keep, LastTest, Leaving};
    let Pair {
        core,
        a,
        b,
        a_dir,
        b_dir: _b_dir,
        a_port,
        ..
    } = pair().await;
    let chain = core.source();
    let open = LastTest::of(&a, &chain).await.unwrap();
    assert_eq!((open.closes_at, open.fee_sats), (None, 25_000), "{open:?}");
    // One sat that B never claims.
    let invoice = b
        .bolt11_payment()
        .receive_for_hash(
            1_000,
            &ldk_node::lightning_invoice::Bolt11InvoiceDescription::Direct(
                ldk_node::lightning_invoice::Description::new("test".into()).unwrap(),
            ),
            3_600,
            ldk_node::lightning_types::payment::PaymentHash([5; 32]),
        )
        .unwrap();
    a.bolt11_payment().send(&invoice, None).unwrap();
    let mut left = open;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        left = LastTest::of(&a, &chain).await.unwrap();
        if left.closes_at.is_some() {
            break;
        }
    }
    let closes_at = left.closes_at.expect("a payment is under way");
    let height = a.status().current_best_block.height;
    assert!(closes_at > height && !left.busy, "{left:?} at {height}");
    b.stop().unwrap();
    drop(b);

    // The owner leaves, with what the command found.
    let to = core.rpc("getnewaddress", json!([])).await;
    let to = recover_plan(&a, to.as_str().unwrap());
    let address = a.first_onchain_address().unwrap();
    a.stop().unwrap();
    drop(a);
    let journal = tempfile::tempdir().unwrap();
    recover::initialize(journal.path()).unwrap();
    let mut job = recover::Job::load_or_begin(journal.path(), to.clone(), vec![]).unwrap();
    job.keep_for_close(keeps.then_some(Keep {
        sats: left.fee_sats,
        address,
    }));
    let keys = konsensus_recovery::RecoveryKeys::from_ldk_seed(&[9; 32]).unwrap();
    for _ in 0..8 {
        let (step, _) = job
            .advance_leaving(&chain, &[1; 64], &keys, &to)
            .await
            .unwrap();
        match step {
            Leaving::Preview { sends, .. } => {
                for send in sends {
                    job.approve_leaving(&chain, &to, send).await.unwrap();
                }
            }
            Leaving::Empty { kept, .. } => {
                assert_eq!(kept, if keeps { 25_000 } else { 0 });
                break;
            }
            _ => core.mine(6, &[]).await,
        }
    }
    let rest = if keeps { 25_000 } else { 0 };

    // Not one block too early.
    let height = core.rpc("getblockcount", json!([])).await.as_u64().unwrap() as u32;
    core.mine(closes_at - 1 - height, &[]).await;
    let (rpc, proxy) = high_fees(&core, 10).await;
    let a = node_on(rpc, a_dir.path(), [1; 64], a_port);
    a.sync_wallets().unwrap();
    assert_eq!(a.list_balances().total_onchain_balance_sats, rest);
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert!(left.open_sats > 490_000 && !left.busy, "{left:?}");
    core.mine(1, &[&a]).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert!(
        left.open_sats == 0 && left.closed_sats > 490_000 && left.busy,
        "{left:?}"
    );
    assert_eq!(
        (left.low_fee, left.no_fee_coin),
        (!keeps, false),
        "{left:?}"
    );
    let pool = core.rpc("getrawmempool", json!([])).await;
    // The commitment and its child. Without a coin the child has the anchor's few sats
    // only.
    let mut fees = 0;
    for txid in pool.as_array().unwrap() {
        let entry = core.rpc("getmempoolentry", json!([txid])).await;
        let fee = (entry["fees"]["base"].as_f64().unwrap() * 1e8).round() as i64;
        fees += fee;
        if !keeps {
            // No miner takes it like that.
            let less = json!([txid, 0, -fee]);
            core.rpc("prioritisetransaction", less).await;
        }
    }
    println!("OWN CLOSE fees {fees}, kept coin: {keeps}, {pool}");
    assert_eq!(fees > 2_000, keeps, "{fees}: {pool}");
    if !keeps {
        // The deposit that the console names helps.
        core.mine(8, &[&a]).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let left = LastTest::of(&a, &chain).await.unwrap();
        assert!(left.low_fee && left.closed_sats > 490_000, "{left:?}");
        let deposit = a.first_onchain_address().unwrap().to_string();
        let btc = left.fee_sats as f64 / 1e8;
        core.rpc("sendtoaddress", json!([deposit, btc])).await;
        core.mine(1, &[&a]).await;
        assert!(!LastTest::of(&a, &chain).await.unwrap().low_fee);
    }
    let mut looks = 0;
    let blocks = loop {
        looks += 1;
        assert!(looks < 40, "{:?}", LastTest::of(&a, &chain).await.unwrap());
        tokio::time::sleep(Duration::from_secs(1)).await;
        core.mine(1, &[&a]).await;
        let left = LastTest::of(&a, &chain).await.unwrap();
        if let (Some(blocks), false) = (left.blocks, left.busy) {
            assert_eq!(left.fee_sats, 0, "its close is in a block: {left:?}");
            break blocks;
        }
    };
    core.mine(blocks, &[&a]).await;
    let mut looks = 0;
    while !LastTest::of(&a, &chain).await.unwrap().is_nothing() {
        looks += 1;
        assert!(looks < 20, "{:?}", LastTest::of(&a, &chain).await.unwrap());
        tokio::time::sleep(Duration::from_secs(1)).await;
        core.mine(1, &[&a]).await;
    }
    let home = a.list_balances().total_onchain_balance_sats;
    assert!(home > 490_000, "{home}");
    println!("OWN CLOSE HOME {home} sats, kept coin: {keeps}");
    a.stop().unwrap();
    proxy.abort();
}
/// The hub paid this box and vanished before the payment left the channel. This box
/// can claim it, closes the channel in time for that, and then needs a second
/// transaction of its own for the payment, with its own fee.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; force-closes a real regtest channel"]
async fn a_received_payment_is_claimed_with_a_kept_coin_or_a_deposit() {
    for kept in [Kept::Enough, Kept::Little, Kept::Nothing] {
        a_received_payment(kept).await;
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kept {
    Enough,
    Little,
    Nothing,
}
async fn a_received_payment(keeps: Kept) {
    use bitcoin::hashes::{sha256, Hash};
    use konsensus_lightning::recover::{self, Keep, LastTest, Leaving};
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage};
    let Pair {
        core,
        a,
        b,
        a_dir,
        b_dir: _b_dir,
        a_port,
        ..
    } = pair().await;
    let chain = core.source();
    let text = || {
        ldk_node::lightning_invoice::Bolt11InvoiceDescription::Direct(
            ldk_node::lightning_invoice::Description::new("test".into()).unwrap(),
        )
    };
    let invoice = b
        .bolt11_payment()
        .receive(40_000_000, &text(), 3_600)
        .unwrap();
    a.bolt11_payment().send(&invoice, None).unwrap();
    let settled = || in_channel_msat(&a) + in_channel_msat(&b) == 0;
    let mut quiet = 0;
    for _ in 0..200 {
        drain_events(&a);
        drain_events(&b);
        quiet = if settled() { quiet + 1 } else { 0 };
        if quiet > 20 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(quiet > 20);
    let preimage = PaymentPreimage([7; 32]);
    let hash = PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array());
    let invoice = a
        .bolt11_payment()
        .receive_for_hash(20_000_000, &text(), 3_600, hash)
        .unwrap();
    b.bolt11_payment().send(&invoice, None).unwrap();
    let mut deadline = None;
    for _ in 0..100 {
        if let Some(event) = a.next_event() {
            if let ldk_node::Event::PaymentClaimable { claim_deadline, .. } = event {
                deadline = claim_deadline;
            }
            a.event_handled().unwrap();
        }
        if deadline.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(deadline.is_some(), "the payment never came");
    // Without its secret this box would not close for it.
    let left = LastTest::of(&a, &chain).await.unwrap();
    assert_eq!(left.closes_at, None, "{left:?}");
    b.stop().unwrap();
    drop(b);
    a.bolt11_payment()
        .claim_for_hash(hash, 20_000_000, preimage)
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    a.stop().unwrap();
    drop(a);

    // Fees are high from here on.
    let (rpc, proxy) = high_fees(&core, 35).await;
    let a = node_on(rpc, a_dir.path(), [1; 64], a_port);
    a.sync_wallets().unwrap();
    let left = LastTest::of(&a, &chain).await.unwrap();
    let closes_at = left.closes_at.expect("this box closes in time to claim it");
    let to = core.rpc("getnewaddress", json!([])).await;
    let to = recover_plan(&a, to.as_str().unwrap());
    let address = a.first_onchain_address().unwrap();
    a.stop().unwrap();
    drop(a);
    let journal = tempfile::tempdir().unwrap();
    recover::initialize(journal.path()).unwrap();
    let mut job = recover::Job::load_or_begin(journal.path(), to.clone(), vec![]).unwrap();
    let sats = match keeps {
        Kept::Enough => left.fee_sats,
        // An older release kept enough for a close without a payment in it.
        Kept::Little => 25_000,
        Kept::Nothing => 0,
    };
    job.keep_for_close((sats > 0).then_some(Keep { sats, address }));
    let keys = konsensus_recovery::RecoveryKeys::from_ldk_seed(&[9; 32]).unwrap();
    for _ in 0..8 {
        let (step, _) = job
            .advance_leaving(&chain, &[1; 64], &keys, &to)
            .await
            .unwrap();
        match step {
            Leaving::Preview { sends, .. } => {
                for send in sends {
                    job.approve_leaving(&chain, &to, send).await.unwrap();
                }
            }
            Leaving::Empty { kept, .. } => {
                assert_eq!(kept, sats);
                break;
            }
            _ => core.mine(1, &[]).await,
        }
    }
    let height = core.rpc("getblockcount", json!([])).await.as_u64().unwrap() as u32;
    assert!(height < closes_at, "{height} {closes_at}");
    core.mine(closes_at - height, &[]).await;
    let a = node_on(rpc, a_dir.path(), [1; 64], a_port);
    a.sync_wallets().unwrap();
    let mut deposited = false;
    let mut without_coin = 0;
    let mut looks = 0;
    let blocks = loop {
        looks += 1;
        let left = LastTest::of(&a, &chain).await.unwrap();
        println!("RECEIVED kept {sats}, look {looks}: {left:?}");
        assert!(looks < 14, "the payment is not claimed: {left:?}");
        if left.no_fee_coin || left.low_fee {
            // Then the hub can take it. LDK closes 36 blocks before that.
            assert_eq!(left.claim_before, Some(closes_at + 36), "{left:?}");
            without_coin += 1;
        }
        if left.no_fee_coin && !deposited {
            // What the console names, to the address that it names.
            deposited = true;
            let deposit = a.first_onchain_address().unwrap().to_string();
            let btc = left.fee_sats as f64 / 1e8;
            core.rpc("sendtoaddress", json!([deposit, btc])).await;
            // Core does not tell the wallet the fee of somebody else's transaction.
            a.sync_wallets().unwrap();
            let left = LastTest::of(&a, &chain).await.unwrap();
            assert_eq!(left.arriving_sats, 0, "{left:?}");
            assert_eq!(left.doubtful_sats, left.fee_sats, "{left:?}");
            assert_eq!(left.claim_before, Some(closes_at + 36), "{left:?}");
        }
        if let (Some(blocks), false) = (left.blocks, left.busy) {
            break blocks;
        }
        core.mine(1, &[&a]).await;
        // What did not go out with the block is tried again every half minute.
        tokio::time::sleep(Duration::from_secs(6)).await;
    };
    assert_eq!(deposited, keeps != Kept::Enough);
    assert_eq!(without_coin > 0, keeps != Kept::Enough);
    core.mine(blocks, &[&a]).await;
    let mut looks = 0;
    while !LastTest::of(&a, &chain).await.unwrap().is_nothing() {
        looks += 1;
        assert!(looks < 20, "{:?}", LastTest::of(&a, &chain).await.unwrap());
        tokio::time::sleep(Duration::from_secs(1)).await;
        core.mine(1, &[&a]).await;
    }
    let home = a.list_balances().total_onchain_balance_sats;
    println!("RECEIVED HOME {home} sats, kept: {keeps:?}");
    assert!(home > 470_000, "{home}");
    a.stop().unwrap();
    proxy.abort();
}
fn recover_plan(node: &ldk_node::Node, address: &str) -> Plan {
    Plan::new(node.node_id().to_string(), "regtest", address, 2, None).unwrap()
}

/// Another copy of the words, or a second recovery, sends the coins of an approved
/// sweep home first. That sweep can never arrive, and the move ends all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local bitcoind binary; closes a real regtest channel"]
async fn a_sweep_that_another_transaction_overtook_does_not_lock_the_box() {
    use konsensus_lightning::recover::LastTest;
    let Pair {
        core,
        a,
        b,
        a_dir,
        b_dir,
        b_port,
        ..
    } = pair().await;
    let chain = core.source();
    // B has nothing in the 500,000 sats of A's channel. Whatever a source says, the fee
    // of its close is not measured by A's money.
    b.stop().unwrap();
    drop(b);
    let (rpc, proxy) = high_fees(&core, 5_000).await;
    let b = node_on(rpc, b_dir.path(), [2; 64], b_port);
    b.sync_wallets().unwrap();
    let left = LastTest::of(&b, &chain).await.unwrap();
    assert_eq!(
        left.fee_sats, 180_000,
        "600 vbytes at the ceiling: {left:?}"
    );
    b.stop().unwrap();
    drop(b);
    proxy.abort();
    let b = node(&core, b_dir.path(), [2; 64], b_port);

    // A has no coin, and both close. That is no transaction that waits for a fee of A.
    let away = core.rpc("getnewaddress", json!([])).await;
    let away: bitcoin::Address<_> = away.as_str().unwrap().parse().unwrap();
    a.onchain_payment()
        .send_all_to_address(&away.assume_checked(), false, None)
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    core.mine(7, &[&a, &b]).await;
    assert_eq!(a.list_balances().total_onchain_balance_sats, 0);
    let address = format!("127.0.0.1:{b_port}").parse().unwrap();
    let channel = a.list_channels().remove(0);
    let _ = a.connect(channel.counterparty_node_id, address, true);
    for _ in 0..50 {
        if a.list_channels()[0].is_usable {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    a.close_channel(&channel.user_channel_id, channel.counterparty_node_id)
        .unwrap();
    for _ in 0..50 {
        let pool = core.rpc("getrawmempool", json!([])).await;
        if !pool.as_array().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    a.sync_wallets().unwrap();
    let left = LastTest::of(&a, &chain).await.unwrap();
    println!("CLOSED TOGETHER {left:?}");
    assert!(
        left.open_sats == 0 && left.closed_sats > 490_000,
        "{left:?}"
    );
    assert!(!left.low_fee && !left.no_fee_coin, "{left:?}");

    let home = core.rpc("getnewaddress", json!([])).await;
    let home = home.as_str().unwrap();
    let plan = Plan::new(a.node_id().to_string(), "regtest", home, 2, None).unwrap();
    let faster = Plan::new(a.node_id().to_string(), "regtest", home, 20, None).unwrap();
    let mut backend = LdkBackend { node: &a };
    for _ in 0..20 {
        core.mine(1, &[&a, &b]).await;
        if !backend.snapshot().unwrap().waiting_for_channels() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let mut job = Job::begin(&a_dir.path().join(JOURNAL_FILE), plan).unwrap();
    let Progress::SweepPreview(sweep) = job.advance(&mut backend).unwrap() else {
        panic!("{:?}", backend.snapshot().unwrap())
    };
    let other = backend.prepare_sweep(&faster).unwrap();
    job.approve_sweep(&sweep, &backend).unwrap();
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Confirming { .. }
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let sent = core
        .rpc("sendrawtransaction", json!([other.transaction]))
        .await;
    assert_eq!(sent.as_str().unwrap(), other.txid().unwrap());
    let mut seen = Vec::new();
    for _ in 0..8 {
        a.sync_wallets().unwrap();
        match job.advance(&mut backend) {
            Ok(Progress::Complete) => break,
            Ok(progress) => seen.push(format!("{progress:?}")),
            Err(error) => panic!("locked for good: {error}. Before: {seen:?}"),
        }
        core.mine(1, &[&a]).await;
    }
    println!("OVERTAKEN {seen:#?}");
    assert_eq!(seen.len(), 6, "not before six confirmations: {seen:?}");
    assert!(seen[5].contains("Overtaken") && seen[5].contains("confirmations: 5"));
    let gone = job.overtaken(&backend).unwrap();
    let ids = (sweep.txid().unwrap(), other.txid().unwrap());
    assert_eq!(gone, [(ids.0, ids.1, 6)]);
    assert!(matches!(
        job.advance(&mut backend).unwrap(),
        Progress::Complete
    ));
    a.stop().unwrap();
    b.stop().unwrap();
}
