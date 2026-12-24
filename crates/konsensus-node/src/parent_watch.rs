//! `--exit-with-parent`: a node started by an app ends when that app is gone.
//!
//! The question asked is "is my parent still that process", never "does a process with that
//! pid exist". When a parent ends, the kernel gives its children another one at once, so a
//! reused pid cannot pass for the old parent.

use std::sync::{Arc, Mutex, PoisonError};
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

/// Watches the parent while the main thread waits for somebody to type at the terminal, where
/// [`gone`] cannot be polled. No store, wallet or listener is open then, so a lost parent ends
/// the process at once. Dropped, it never ends anything again. Without the flag it does nothing.
pub(crate) struct WhileTyping(Option<Arc<Mutex<bool>>>);

impl WhileTyping {
    pub(crate) fn watch(expected: Option<u32>) -> Self {
        Self(expected.map(|expected| {
            let over = Arc::new(Mutex::new(false));
            let seen = Arc::clone(&over);
            std::thread::spawn(move || loop {
                std::thread::sleep(EVERY);
                // Held across the exit, so it cannot come after the typing is over.
                let over = seen.lock().unwrap_or_else(PoisonError::into_inner);
                if *over {
                    return;
                }
                if !is_parent(expected) {
                    std::process::exit(0);
                }
            });
            over
        }))
    }
}

impl Drop for WhileTyping {
    fn drop(&mut self) {
        if let Some(over) = &self.0 {
            *over.lock().unwrap_or_else(PoisonError::into_inner) = true;
        }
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
