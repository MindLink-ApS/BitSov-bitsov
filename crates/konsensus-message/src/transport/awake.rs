//! Waits that end when the machine wakes up.
//!
//! `tokio::time::sleep` runs on the monotonic clock, which stands still while a computer sleeps. A
//! wait that began just before the lid was closed still has all its time to run when it is opened
//! again. The vendored wallet has the same clock (`vendor/ldk-node/src/awake.rs`).
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// How often a wait looks at the wall clock.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// The wall clock got this much further than the monotonic one: the machine slept, or its clock
/// was set ahead.
const SLEPT: Duration = Duration::from_secs(30);

pub(super) struct AwakeClock<W = fn() -> SystemTime> {
    wall: W,
    seen: (Instant, SystemTime),
}

impl AwakeClock {
    pub(super) fn new() -> Self {
        Self::with_wall(SystemTime::now)
    }
}

impl<W: Fn() -> SystemTime> AwakeClock<W> {
    pub(super) fn with_wall(wall: W) -> Self {
        let seen = (Instant::now(), wall());
        Self { wall, seen }
    }

    /// Time since the last look by whichever clock got further, and whether the machine slept.
    /// Each look stands alone, so a wall clock set back costs nothing but that one look.
    fn look(&mut self) -> (Duration, bool) {
        let now = (Instant::now(), (self.wall)());
        let ticked = now.0.saturating_duration_since(self.seen.0);
        let by_wall = now.1.duration_since(self.seen.1).unwrap_or_default();
        self.seen = now;
        (ticked.max(by_wall), by_wall.saturating_sub(ticked) >= SLEPT)
    }

    /// Wait for `delay` by either clock, or until the machine has slept, also since the last wait.
    /// Returns whether it slept. Never waits longer than `delay` of time awake.
    pub(super) async fn pause(&mut self, delay: Duration) -> bool {
        if self.look().1 {
            return true;
        }
        let mut passed = Duration::ZERO;
        while passed < delay {
            tokio::time::sleep((delay - passed).min(LOOK_EVERY)).await;
            let (step, slept) = self.look();
            if slept {
                return true;
            }
            passed += step;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    async fn wait_with_jump(jump_secs: i64) -> (bool, u64) {
        let started = Instant::now();
        let jump = Arc::new(Mutex::new(0i64));
        let seen = jump.clone();
        let mut clock = AwakeClock::with_wall(move || {
            let secs = 1_800_000_000 + *seen.lock().unwrap();
            std::time::UNIX_EPOCH + Duration::from_secs(secs.unsigned_abs()) + started.elapsed()
        });
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(12)).await;
            *jump.lock().unwrap() = jump_secs;
        });
        let slept = clock.pause(Duration::from_secs(60)).await;
        (slept, started.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_soon_after_the_machine_wakes() {
        assert_eq!(wait_with_jump(2 * 60 * 60).await, (true, 15));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_is_unchanged_without_sleep_or_with_a_clock_set_back() {
        assert_eq!(wait_with_jump(0).await, (false, 60));
        assert_eq!(wait_with_jump(-2 * 60 * 60).await, (false, 60));
    }
}
