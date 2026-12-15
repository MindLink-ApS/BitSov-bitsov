//! A revoke the node could not save is never shown as success: the owner is
//! told to run it again, and the command exits non-zero.
#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

async fn run(args: &[&str], reply: Value) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::UnixListener::bind(dir.path().join("control.sock")).unwrap();
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_konsensus"))
        .args(args)
        .arg("--config")
        .arg(dir.path().join("konsensus.toml"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (reader, mut writer) = stream.into_split();
    BufReader::new(reader).lines().next_line().await.unwrap().unwrap();
    writer.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_revoke_that_was_not_saved_says_run_it_again_and_exits_one() {
    let not_saved = json!({
        "result": "error",
        "message": "not_saved: not saved yet: No space left on device"
    });
    for args in [
        vec!["grant-revoke", "--all"],
        vec!["grant-revoke", "--client-id", "client-1"],
        vec!["pair-revoke", "--client-id", "client-1"],
        vec!["pair-revoke", "--client-id", "client-1", "--keep-pairing"],
    ] {
        let output = run(&args, not_saved.clone()).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("Not saved yet: the device may come back after a restart. Run it again."),
            "{args:?}: {stderr}"
        );
        assert!(!stdout.contains("revoked"), "{args:?}: never success: {stdout}");
        assert!(!stderr.contains("refused"), "{args:?}: not a refusal: {stderr}");
    }
}

#[tokio::test]
async fn a_change_that_may_have_been_saved_says_check_first_and_exits_one() {
    let maybe = json!({
        "result": "error",
        "message": "maybe_saved: may have been saved: Input/output error"
    });
    for args in [vec!["grant-revoke", "--all"], vec!["pair-revoke", "--client-id", "client-1"]] {
        let output = run(&args, maybe.clone()).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("May have been saved:"), "{args:?}: {stderr}");
        assert!(stderr.contains("pair-status"), "{args:?}: {stderr}");
        assert!(!stderr.contains("Run it again."), "{args:?}: {stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("revoked"), "{args:?}");
    }
}
