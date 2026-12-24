//! The block height that `/health` and `/status` show, and that tells how long
//! an approved payment without an outcome has waited.
//!
//! They answer within a second. A source can take longer than that, so the
//! read is a task of its own and the limit is on waiting for it only. The task
//! ends by itself and leaves its header in the chain provider's cache, where
//! the next poll finds it. Cancelling the read instead would start it over with
//! every poll, and a cancelled first request after a 429 closes the source for
//! wallet and Lightning sync as well (`esplora_client::rate_limit`).
//!
//! Nothing is priced, signed or sent on this height: that reads the tip itself.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use konsensus_core::traits::chain::ChainProvider;
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::freshness::DataFreshness;

/// How long a status answer waits for the height.
const WAIT: Duration = Duration::from_secs(1);

/// The longest one read may run. An Esplora tip read ends within five seconds,
/// and may first wait for one that another caller has started.
const READ_LIMIT: Duration = Duration::from_secs(10);

/// The height and the time its read started, or `None` if the read failed.
type Answer = Option<(u64, DataFreshness)>;

struct Reading {
    /// `None` until the read has ended.
    answer: watch::Receiver<Option<Answer>>,
    task: AbortHandle,
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// At most one height read at a time, shared by every status poll of a node.
/// Dropping it, with the node's API state, ends a read that still runs.
#[derive(Default)]
pub(crate) struct ShownHeight(Mutex<Option<Reading>>);

impl ShownHeight {
    /// The current height, or `None` if it is not known within [`WAIT`]. An
    /// answer is only given to polls that waited for it: a later poll asks the
    /// provider again, which judges the age of what it has kept.
    pub(crate) async fn read(&self, chain: &Arc<dyn ChainProvider>) -> Answer {
        let mut answer = self.running_or_new(chain);
        let shown = match tokio::time::timeout(WAIT, answer.wait_for(Option::is_some)).await {
            Ok(Ok(answer)) => (*answer).flatten(),
            _ => None,
        };
        shown
    }

    fn running_or_new(&self, chain: &Arc<dyn ChainProvider>) -> watch::Receiver<Option<Answer>> {
        let mut reading = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = reading.as_ref().filter(|r| !r.task.is_finished()) {
            if running.answer.borrow().is_none() {
                return running.answer.clone();
            }
        }
        let (ended, answer) = watch::channel(None);
        let chain = Arc::clone(chain);
        let task = tokio::spawn(async move {
            let started = DataFreshness::now();
            let height = tokio::time::timeout(READ_LIMIT, chain.get_block_height()).await;
            let height = height.ok().and_then(Result::ok);
            ended.send_replace(Some(height.map(|height| (height, started))));
        });
        *reading = Some(Reading {
            answer: answer.clone(),
            task: task.abort_handle(),
        });
        answer
    }
}
