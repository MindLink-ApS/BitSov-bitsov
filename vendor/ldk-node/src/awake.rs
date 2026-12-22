//! Waits that end when the machine wakes up (BitSov patch, see BITSOV-PATCH.md).
//!
//! `tokio::time::sleep` runs on the monotonic clock, which stands still while a computer sleeps. A
//! ten minute wait that began just before the lid was closed still has ten minutes to run when it
//! is opened again, however long that took.
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// How often a wait looks at the wall clock.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// The wall clock got this much further than the monotonic one: the machine slept, or its clock
/// was set ahead.
const SLEPT: Duration = Duration::from_secs(30);

pub(crate) struct AwakeClock<W = fn() -> SystemTime> {
	wall: W,
	seen: (Instant, SystemTime),
}

impl AwakeClock {
	pub(crate) fn new() -> Self {
		Self::with_wall(SystemTime::now)
	}
}

impl<W: Fn() -> SystemTime> AwakeClock<W> {
	pub(crate) fn with_wall(wall: W) -> Self {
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
	pub(crate) async fn pause(&mut self, delay: Duration) -> bool {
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
