//! `--exit-with-parent`: a node started by an app ends when that app is gone.
//!
//! The question asked is "is my parent still that process", never "does a process with that
//! pid exist". When a parent ends, the kernel gives its children another one at once, so a
//! reused pid cannot pass for the old parent.

use std::time::Duration;

/// How often the parent is looked at. A look is one system call.
const EVERY: Duration = Duration::from_secs(2);

/// Refuse a start whose named parent is not this process's parent: it has already ended, or
/// something between them started this node. Checked before any node data is touched.
pub(crate) fn ensure_parent(expected: Option<u32>) -> anyhow::Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    anyhow::ensure!(
        cfg!(unix),
        "--exit-with-parent is only supported on Unix platforms"
    );
    anyhow::ensure!(
        is_parent(expected),
        "parent_mismatch: --exit-with-parent {expected} does not name the running process that \
         started this node; it has ended, or another process started the node. Nothing was started."
    );
    Ok(())
}

/// Completes when `expected` is no longer the parent. Never without the flag.
pub(crate) async fn gone(expected: Option<u32>) {
    let Some(expected) = expected else {
        return std::future::pending().await;
    };
    while is_parent(expected) {
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(unix)]
fn is_parent(expected: u32) -> bool {
    std::os::unix::process::parent_id() == expected
}

#[cfg(not(unix))]
fn is_parent(_: u32) -> bool {
    false
}
