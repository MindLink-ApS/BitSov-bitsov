//! `start --exit-with-parent`: the node ends in order when the process that started it is gone.
//! The parent is a shell of the test's own; the node runs on mock backends and loopback. As under
//! an app, the node's console is a pipe whose reader goes with the parent; `node.log` stays.
#![cfg(unix)]

use konsensus_api::control::{self, ControlRequest, ControlResponse};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Starts the node as its own child, says the node's pid, and stays. `$$` is the shell itself.
const PARENT: &str = r#"
node="$1"; config="$2"; flag="$3"
if [ "$flag" = watched ]; then set -- --exit-with-parent $$; else set --; fi
"$node" start --owner-control "$@" --config "$config" </dev/null 1>&2 &
echo $!
wait
"#;

struct Started {
    parent: tokio::process::Child,
    node: i32,
    /// Seen to have ended: its pid may be somebody else's from here on.
    over: std::cell::Cell<bool>,
    console: Option<tokio::task::JoinHandle<()>>,
    dir: tempfile::TempDir,
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// A directory with a config and nothing else: the node serves its first run.
fn first_run() -> (tempfile::TempDir, PathBuf, std::net::SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("konsensus.toml");
    let api = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let at = |name: &str| dir.path().join(name).display().to_string();
    let text = format!(
        r#"
tier = "light"
[identity]
mnemonic_file = {:?}
[network]
listen_addr = "127.0.0.1:0"
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
path = {:?}
[backup]
scb_dir = {:?}
[api]
listen_addr = "{api}"
"#,
        at("words.txt"),
        at("node.db"),
        at("backups"),
    );
    std::fs::write(&config, text).unwrap();
    (dir, config, api)
}

fn init() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let init = std::process::Command::new(env!("CARGO_BIN_EXE_konsensus"))
        .args(["init", "--non-interactive", "--tier", "light", "--dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(init.status.success());
    let config = dir.path().join("konsensus.toml");
    let mut cfg: toml::Table = std::fs::read_to_string(&config).unwrap().parse().unwrap();
    let port = || std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (api, peer) = (port(), port());
    cfg["api"]["listen_addr"] = api.local_addr().unwrap().to_string().into();
    cfg["network"]["listen_addr"] = peer.local_addr().unwrap().to_string().into();
    drop((api, peer));
    cfg["lightning"]["backend"] = "mock".into();
    cfg["chain"]["backend"] = "mock".into();
    std::fs::write(&config, toml::to_string(&cfg).unwrap()).unwrap();
    (dir, config)
}

impl Started {
    async fn new(flag: &str) -> Self {
        let (dir, config) = init();
        Self::start(dir, config, flag).await
    }

    async fn start(dir: tempfile::TempDir, config: PathBuf, flag: &str) -> Self {
        let mut parent = tokio::process::Command::new("/bin/sh")
            .args(["-c", PARENT, "parent", env!("CARGO_BIN_EXE_konsensus")])
            .arg(&config)
            .arg(flag)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut read = parent.stderr.take().unwrap();
        let console = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut read, &mut tokio::io::sink()).await;
        });
        let mut lines = BufReader::new(parent.stdout.take().unwrap()).lines();
        let node = lines.next_line().await.unwrap().unwrap().parse().unwrap();
        Self {
            parent,
            node,
            over: Default::default(),
            console: Some(console),
            dir,
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join(control::SOCKET_FILE)
    }

    fn said(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("node.log")).unwrap_or_default()
    }

    async fn ready(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while control::send(&self.socket(), &ControlRequest::Status)
            .await
            .is_err()
        {
            assert!(alive(self.node), "node ended early: {}", self.said());
            assert!(
                std::time::Instant::now() < deadline,
                "not ready: {}",
                self.said()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The parent goes the hard way, as in a crash: it can tell nobody.
    async fn lose_parent(&mut self) {
        self.parent.kill().await.unwrap();
        let console = self.console.take().expect("lost once");
        console.abort();
        let _ = console.await;
    }

    async fn ended(&self) {
        self.ended_within(Duration::from_secs(20)).await;
    }

    async fn ended_within(&self, time: Duration) {
        let deadline = std::time::Instant::now() + time;
        while alive(self.node) {
            assert!(
                std::time::Instant::now() < deadline,
                "still running: {}",
                self.said()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.over.set(true);
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        if !self.over.get() {
            // SAFETY: the node this test started, not seen to have ended.
            unsafe { libc::kill(self.node, libc::SIGKILL) };
        }
    }
}

#[tokio::test]
async fn a_lost_parent_ends_the_node_in_the_order_of_sigterm_with_work_in_hand() {
    let mut node = Started::new("watched").await;
    node.ready().await;
    // An operation whose outcome is still open: its peer accepts and then says nothing.
    let silent = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut control = tokio::net::UnixStream::connect(node.socket())
        .await
        .unwrap();
    let request = serde_json::json!({"op":"add-peer", "node_id":"ab".repeat(32), "addr":silent.local_addr().unwrap().to_string(), "label":null});
    control
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let (_peer, _) = tokio::time::timeout(Duration::from_secs(5), silent.accept())
        .await
        .unwrap()
        .unwrap();
    node.lose_parent().await;
    // The open operation gets its answer before the process ends, as it does on SIGTERM.
    let line = tokio::time::timeout(
        Duration::from_secs(12),
        BufReader::new(control).lines().next_line(),
    )
    .await
    .unwrap()
    .unwrap()
    .expect("an answer before the end");
    assert!(
        matches!(serde_json::from_str::<ControlResponse>(&line).unwrap(), ControlResponse::Error { message } if message.starts_with("node_stopping:") && message.contains("outcome is unknown"))
    );
    node.ended().await;
    let said = node.said();
    let at = |what: &str| {
        said.find(what)
            .unwrap_or_else(|| panic!("no {what:?} in {said}"))
    };
    // The whole path, in its order: work stops, Lightning persists, the node ends.
    assert!(at("PARENT_GONE") < at("initiating graceful shutdown"));
    assert!(at("initiating graceful shutdown") < at("Lightning provider shut down cleanly"));
    assert!(at("Lightning provider shut down cleanly") < at("konsensus node stopped"));
}

#[tokio::test]
async fn a_parent_lost_during_startup_leaves_no_node_behind() {
    let mut node = Started::new("watched").await;
    node.lose_parent().await;
    node.ended().await;
}

#[tokio::test]
async fn a_half_sent_request_cannot_hold_a_first_run_whose_parent_is_lost() {
    let (dir, config, api) = first_run();
    let mut node = Started::start(dir, config, "watched").await;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut client = loop {
        match tokio::net::TcpStream::connect(api).await {
            Ok(client) => break client,
            Err(error) => assert!(
                std::time::Instant::now() < deadline && alive(node.node),
                "{error}: {}",
                node.said()
            ),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    // A body that is announced and never comes, on a connection that stays open.
    client
        .write_all(b"POST /api/v1/pair/request HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    node.lose_parent().await;
    // A look at the parent, the shutdown deadline, and room for a busy machine.
    node.ended_within(Duration::from_secs(2 + 30 + 10)).await;
    drop(client);
}

#[tokio::test]
async fn without_the_flag_a_node_outlives_its_parent_as_before() {
    let mut node = Started::new("plain").await;
    node.ready().await;
    node.lose_parent().await;
    // More than two looks at the parent, had there been any.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(alive(node.node), "{}", node.said());
    node.ready().await;
    // SAFETY: the node this test started, still running.
    assert_eq!(unsafe { libc::kill(node.node, libc::SIGTERM) }, 0);
    node.ended().await;
    assert!(!node.said().contains("PARENT_GONE"));
}

/// Every file below `dir` with its bytes and time. `init` has made them, the lock file included.
fn contents(dir: &Path) -> std::collections::BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
    let mut all = std::collections::BTreeMap::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(dir) = left.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
            } else {
                let changed = path.metadata().unwrap().modified().unwrap();
                all.insert(path.clone(), (std::fs::read(&path).unwrap(), changed));
            }
        }
    }
    all
}

#[test]
fn a_pid_that_is_not_the_parent_is_refused_before_any_data_is_touched() {
    let (dir, config) = init();
    let before = contents(dir.path());
    let start = |pid: String, config: &Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_konsensus"))
            .args(["start", "--exit-with-parent", &pid, "--config"])
            .arg(config)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    // A live process that is not the parent: what a reused pid, or a launcher between, looks like.
    let mut other = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let refused = start(other.id().to_string(), &config);
    other.kill().unwrap();
    other.wait().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("parent_mismatch"));
    assert_eq!(
        contents(dir.path()),
        before,
        "nothing opened for writing, not even node.log"
    );
    // 0 and 1 can never be an app: every orphan's parent is 1.
    for pid in ["0", "1"] {
        assert_eq!(start(pid.into(), &config).status.code(), Some(2), "{pid}");
    }
}
