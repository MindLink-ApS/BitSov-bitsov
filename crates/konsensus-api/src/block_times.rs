//! When blocks were made, by their own timestamps. An approved payment nobody
//! knows waits by them: the box's clock can jump, and a sleeping computer does
//! not count time.
//!
//! As with the height (`shown_height`), nobody waits long and no read is
//! cancelled by a caller that goes away: it is a task of its own, one at a
//! time, and the next caller finds what it left. A block's time never changes,
//! so what was read is kept.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use konsensus_core::traits::chain::ChainProvider;
use tokio::sync::watch;
use tokio::task::AbortHandle;

/// How long a caller waits for a block's time.
const WAIT: Duration = Duration::from_secs(1);
/// The longest one read may run: a header can take two requests.
const READ_LIMIT: Duration = Duration::from_secs(20);
/// How many are kept. One payment needs two: the block its route ended at and
/// the newest.
const KEEP: usize = 8;

#[derive(Default)]
struct Inner {
    /// Height to Unix seconds.
    known: BTreeMap<u64, i64>,
    running: Option<(AbortHandle, watch::Receiver<()>)>,
}

/// Block times read so far. Dropping it, with the node's API state, ends a read
/// that still runs.
#[derive(Default)]
pub(crate) struct BlockTimes(Arc<Mutex<Inner>>);

impl Drop for BlockTimes {
    fn drop(&mut self) {
        if let Some((task, _)) = &self.lock().running {
            task.abort();
        }
    }
}

impl BlockTimes {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When block `height` was made, or `None` if that is not known within
    /// [`WAIT`].
    pub(crate) async fn read(&self, chain: &Arc<dyn ChainProvider>, height: u64) -> Option<i64> {
        let mut ended = {
            let mut inner = self.lock();
            if let Some(time) = inner.known.get(&height) {
                return Some(*time);
            }
            match &inner.running {
                // Another block's, perhaps: wait for it, and ask again next time.
                Some((task, ended)) if !task.is_finished() => ended.clone(),
                _ => {
                    let (end, ended) = watch::channel(());
                    let (shared, chain) = (Arc::clone(&self.0), Arc::clone(chain));
                    let task = tokio::spawn(async move {
                        let header = tokio::time::timeout(READ_LIMIT, chain.get_block_header(height)).await;
                        if let Ok(Ok(header)) = header {
                            if let (true, Ok(time)) = (header.height == height, i64::try_from(header.timestamp)) {
                                let mut inner = shared.lock().unwrap_or_else(PoisonError::into_inner);
                                while inner.known.len() >= KEEP {
                                    inner.known.pop_first();
                                }
                                inner.known.insert(height, time);
                            }
                        }
                        drop(end);
                    });
                    inner.running = Some((task.abort_handle(), ended.clone()));
                    ended
                }
            }
        };
        // Ends with an error when the task drops its side: that is the end.
        let _ = tokio::time::timeout(WAIT, ended.changed()).await;
        self.lock().known.get(&height).copied()
    }
}
