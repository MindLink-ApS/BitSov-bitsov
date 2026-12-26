//! When blocks were made, by their own timestamps. An approved payment nobody
//! knows waits by them: the box's clock can jump, and a sleeping computer does
//! not count time.
//!
//! As with the height (`shown_height`), nobody waits long and no read is
//! cancelled by a caller that goes away: it is a task of its own, one at a
//! time, and the next caller finds what it left. What was read is kept, but a
//! block can be replaced by another at its height: what depends on one reads it
//! again ([`BlockTimes::read_again`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use konsensus_core::traits::chain::ChainProvider;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::Instant;

/// How long a caller waits for a block's time.
const WAIT: Duration = Duration::from_secs(1);
/// The longest one read may run: a header takes two requests, and each may have
/// to wait for a first server that does not answer.
const READ_LIMIT: Duration = Duration::from_secs(20);
/// How long a second reading that agreed with the first one is good for. Longer
/// than callers take to come back for it.
const AGREED: Duration = Duration::from_secs(300);
/// How many are kept. One payment needs two: the block its route ended at and
/// the newest.
const KEEP: usize = 8;
/// The first block's time: nothing on any network is older.
const FIRST_BLOCK: i64 = 1_231_006_505;
/// How far ahead of the clock a block may be, as nodes themselves judge it. A
/// clock that is behind only makes a payment wait.
const AHEAD: i64 = 2 * 3_600;

struct Block {
    hash: String,
    time: i64,
    /// When a reading after the first one found the same block.
    agreed: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    /// By height.
    known: BTreeMap<u64, Block>,
    running: Option<(AbortHandle, watch::Receiver<()>)>,
}

impl Inner {
    fn put(&mut self, height: u64, hash: String, time: i64) {
        let before = self.known.remove(&height);
        let same = before.is_some_and(|before| before.hash == hash && before.time == time);
        while self.known.len() >= KEEP {
            // An earlier newest one, not the block a payment waits for.
            self.known.pop_last();
        }
        self.known.insert(height, Block { hash, time, agreed: same.then(Instant::now) });
    }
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

fn believable(time: i64) -> bool {
    time >= FIRST_BLOCK && time <= chrono::Utc::now().timestamp().saturating_add(AHEAD)
}

impl BlockTimes {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When block `height` was made, or `None` if that is not known within
    /// [`WAIT`], or cannot be true.
    pub(crate) async fn read(&self, chain: &Arc<dyn ChainProvider>, height: u64) -> Option<i64> {
        self.read_until(chain, height, |_| true).await
    }

    /// As [`Self::read`], but only once a second reading, not long ago, found the
    /// same block. A slow source's answer is there for the next caller.
    pub(crate) async fn read_again(&self, chain: &Arc<dyn ChainProvider>, height: u64) -> Option<i64> {
        self.read_until(chain, height, |block| block.agreed.is_some_and(|at| at.elapsed() < AGREED)).await
    }

    async fn read_until(
        &self,
        chain: &Arc<dyn ChainProvider>,
        height: u64,
        good: impl Fn(&Block) -> bool,
    ) -> Option<i64> {
        let known = |inner: &Inner| inner.known.get(&height).filter(|block| good(block)).map(|block| block.time);
        let mut ended = {
            let mut inner = self.lock();
            if let Some(time) = known(&inner) {
                return Some(time);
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
                            let time = i64::try_from(header.timestamp).unwrap_or(i64::MAX);
                            let mut inner = shared.lock().unwrap_or_else(PoisonError::into_inner);
                            if header.height == height && !header.hash.is_empty() && believable(time) {
                                inner.put(height, header.hash, time);
                            } else {
                                // What was believed of it before is in doubt too.
                                inner.known.remove(&height);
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
        let time = known(&self.lock());
        time
    }
}
