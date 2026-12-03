//! Durable local spend ownership, independent of a chain source's mempool view.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bitcoin::{OutPoint, Transaction, Txid};
use lightning::util::persist::KVStoreSync;

use crate::{types::DynStore, Error};

const NAMESPACE: &str = "bitsov_local_spends";
/// Reservation rows that record whether the spend may be broadcast again.
/// Versions 2 and 3 stay readable. Version 3 has no ready bit; those rows were
/// written by the previous format and an on-chain row of that version remains
/// eligible. New rows are not eligible until the ready bit is stored.
const READY_VERSION: u8 = 4;
/// Last-resort release. A signed spend the chain source has not reported can
/// still propagate, so absence inside this window keeps the inputs reserved.
/// The window is 24 hours.
pub(super) const ABSENCE_WINDOW_SECS: u64 = 24 * 60 * 60;
/// No rebroadcast in the final hour before [`ABSENCE_WINDOW_SECS`]. A
/// transaction offered later can still be propagating after the reservation
/// releases and a conflicting spend of the same inputs is allowed. One hour
/// is the minimum quiet period. The broadcaster's backoff does not know when
/// the inputs unlock, so it is not a substitute.
///
/// A spend of age `age` seconds is offered only when
/// `age < ABSENCE_WINDOW_SECS - REBROADCAST_QUIET_SECS`. Age equal to that
/// cutoff is already inside the quiet period and is not offered.
pub(super) const REBROADCAST_QUIET_SECS: u64 = 60 * 60;
const _: () = assert!(REBROADCAST_QUIET_SECS >= 60 * 60);

/// Why a signed transaction is reserved. Only [`SpendKind::Onchain`] is
/// offered to the broadcaster again. Channel funding is broadcast by LDK
/// after `funding_signed`; offering it earlier can confirm a 2-of-2 output
/// before a counter-signed commitment exists.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SpendKind {
	/// Written before spends were tagged. The row may be channel funding, so
	/// it is not offered again.
	Legacy = 0,
	/// Plain on-chain send already given to the broadcaster, including a
	/// move-home sweep.
	Onchain = 1,
	/// Channel funding transaction.
	Funding = 2,
	/// Fee bump. LDK's bump handler owns any further broadcast.
	Bump = 3,
}

impl SpendKind {
	fn as_byte(self) -> u8 {
		self as u8
	}

	fn from_stored(byte: u8) -> Self {
		match byte {
			1 => Self::Onchain,
			2 => Self::Funding,
			3 => Self::Bump,
			_ => Self::Legacy,
		}
	}
}

pub(crate) fn now() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap_or_default()
		.as_secs()
}

/// Durable reservation metadata; timestamps are Unix seconds.
#[derive(Clone, Debug)]
pub struct LocalSpendReservation {
	/// Transaction owning the inputs.
	pub txid: Txid,
	/// Time the signed spend was first reserved.
	pub created_at: u64,
	/// Most recent successful chain-source sighting.
	pub last_seen_at: Option<u64>,
}

struct Spend {
	tx: Transaction,
	bump: bool,
	kind: SpendKind,
	/// Set only after the reservation and the BDK changeset have both been
	/// persisted. A failed pre-broadcast row stays in memory so its inputs
	/// cannot be selected again, and absence reconciliation does not offer it.
	broadcast_ready: bool,
	verified: bool,
	created_at: u64,
	last_seen_at: Option<u64>,
}

fn reserved_age(spend: &Spend, at: u64) -> u64 {
	at.saturating_sub(spend.last_seen_at.unwrap_or(spend.created_at).max(spend.created_at))
}

pub(super) struct LocalSpends {
	store: Arc<DynStore>,
	spends: HashMap<Txid, Spend>,
	pub(super) unreadable_rows: u64,
}

impl LocalSpends {
	pub(super) fn load(store: Arc<DynStore>) -> Result<Self, Error> {
		let mut result = Self {
			store,
			spends: HashMap::new(),
			unreadable_rows: 0,
		};
		for key in KVStoreSync::list(&*result.store, NAMESPACE, "")
			.map_err(|_| Error::PersistenceFailed)?
		{
			let bytes = KVStoreSync::read(&*result.store, NAMESPACE, "", &key).ok();
			// Version 2 rows predate the kind tag and may be channel funding.
			// Version 3 rows carry the tag. Version 4 also carries the
			// broadcast-ready bit. Anything older is migrated once.
			let legacy = bytes.as_ref().is_some_and(|b| {
				let version = b.first().copied();
				version != Some(2) && version != Some(3) && version != Some(READY_VERSION)
			});
			let decoded = bytes.as_ref().and_then(|bytes| Self::decode(bytes));
			match decoded {
				Some(spend) if spend.tx.compute_txid().to_string() == key => {
					let txid = spend.tx.compute_txid();
					result.spends.insert(txid, spend);
					// Migrate legacy rows once so restarting cannot reset their age.
					if legacy {
						result.persist(txid)?;
					}
				}
				_ => result.unreadable_rows += 1,
			}
		}
		Ok(result)
	}

	fn decode(bytes: &[u8]) -> Option<Spend> {
		let (bump, verified, broadcast_ready, kind, created_at, last_seen_at, tx_bytes) =
			match bytes.first().copied()
			{
				Some(READY_VERSION) => {
					if bytes.len() < 21 {
						return None;
					}
					let bump = *bytes.get(1)?;
					let verified = *bytes.get(2)?;
					let ready = *bytes.get(4)?;
					if bump > 1 || verified > 1 || ready > 1 {
						return None;
					}
					let created = u64::from_le_bytes(bytes.get(5..13)?.try_into().ok()?);
					let seen = u64::from_le_bytes(bytes.get(13..21)?.try_into().ok()?);
					(
						bump == 1,
						verified == 1,
						ready == 1,
						SpendKind::from_stored(*bytes.get(3)?),
						created,
						(seen != 0).then_some(seen),
						bytes.get(21..)?,
					)
				},
				Some(3) => {
					// No ready bit. An on-chain row in this format was retained
					// for a spend this process had already handed off.
					if bytes.len() < 20 {
						return None;
					}
					let bump = *bytes.get(1)?;
					let verified = *bytes.get(2)?;
					if bump > 1 || verified > 1 {
						return None;
					}
					let created = u64::from_le_bytes(bytes.get(4..12)?.try_into().ok()?);
					let seen = u64::from_le_bytes(bytes.get(12..20)?.try_into().ok()?);
					(
						bump == 1,
						verified == 1,
						true,
						SpendKind::from_stored(*bytes.get(3)?),
						created,
						(seen != 0).then_some(seen),
						bytes.get(20..)?,
					)
				},
				Some(2) => {
					// No kind byte. The row may be channel funding, so it must not
					// be offered again.
					if bytes.len() < 19 {
						return None;
					}
					let bump = *bytes.get(1)?;
					let verified = *bytes.get(2)?;
					if bump > 1 || verified > 1 {
						return None;
					}
					let created = u64::from_le_bytes(bytes.get(3..11)?.try_into().ok()?);
					let seen = u64::from_le_bytes(bytes.get(11..19)?.try_into().ok()?);
					(
						bump == 1,
						verified == 1,
						false,
						SpendKind::Legacy,
						created,
						(seen != 0).then_some(seen),
						bytes.get(19..)?,
					)
				},
				_ => {
					if bytes.len() < 3 {
						return None;
					}
					let bump = *bytes.first()?;
					let verified = *bytes.get(1)?;
					if bump > 1 || verified > 1 {
						return None;
					}
					(bump == 1, verified == 1, false, SpendKind::Legacy, now(), None, bytes.get(2..)?)
				},
			};
		Some(Spend {
			tx: bitcoin::consensus::deserialize(tx_bytes).ok()?,
			bump,
			kind,
			broadcast_ready,
			verified,
			created_at,
			last_seen_at,
		})
	}

	pub(super) fn reservations(&self) -> Vec<LocalSpendReservation> {
		self.spends
			.iter()
			.map(|(txid, s)| LocalSpendReservation {
				txid: *txid,
				created_at: s.created_at,
				last_seen_at: s.last_seen_at,
			})
			.collect()
	}

	fn anchor(spend: &Spend) -> u64 {
		spend.last_seen_at.unwrap_or(spend.created_at).max(spend.created_at)
	}

	/// Unix second when a retry must stop: one quiet hour before the release.
	pub(super) fn quiet_deadline(&self, txid: Txid) -> Option<u64> {
		self.spends.get(&txid).map(|spend| {
			Self::anchor(spend)
				.saturating_add(ABSENCE_WINDOW_SECS.saturating_sub(REBROADCAST_QUIET_SECS))
		})
	}

	pub(super) fn broadcast_deadlines(&self) -> Vec<(Txid, u64)> {
		self.spends
			.iter()
			.map(|(txid, spend)| {
				(*txid, Self::anchor(spend).saturating_add(ABSENCE_WINDOW_SECS.saturating_sub(REBROADCAST_QUIET_SECS)))
			})
			.collect()
	}

	/// Age is measured from the later of creation and the last chain-source
	/// sighting. A legacy verified row without a sighting uses its creation time.
	pub(super) fn expired(&self, txid: Txid, at: u64) -> bool {
		self.spends
			.get(&txid)
			.is_some_and(|spend| reserved_age(spend, at) >= ABSENCE_WINDOW_SECS)
	}

	/// Plain on-chain sends only, and only while a full quiet hour remains
	/// before [`ABSENCE_WINDOW_SECS`]. Channel funding, fee bumps, and untagged
	/// rows are not offered. A row is offered only after its reservation and
	/// the BDK changeset have both been persisted; a failed pre-broadcast row
	/// stays reserved and is not offered.
	pub(super) fn should_rebroadcast(&self, txid: Txid, at: u64) -> bool {
		let Some(spend) = self.spends.get(&txid) else {
			return false;
		};
		if !spend.broadcast_ready || spend.kind != SpendKind::Onchain || spend.bump {
			return false;
		}
		reserved_age(spend, at) < ABSENCE_WINDOW_SECS.saturating_sub(REBROADCAST_QUIET_SECS)
	}

	/// A plain on-chain send whose reservation is kept but was never marked
	/// broadcast-ready, for example after a failed rollback. Nothing may
	/// submit it: a release of it keeps its retries stopped.
	pub(super) fn never_broadcast_ready(&self, txid: Txid) -> bool {
		self.spends
			.get(&txid)
			.is_some_and(|spend| spend.kind == SpendKind::Onchain && !spend.broadcast_ready)
	}

	fn persist(&self, txid: Txid) -> Result<(), Error> {
		let spend = &self.spends[&txid];
		let mut bytes = vec![
			READY_VERSION,
			u8::from(spend.bump),
			u8::from(spend.verified),
			spend.kind.as_byte(),
			u8::from(spend.broadcast_ready),
		];
		bytes.extend(spend.created_at.to_le_bytes());
		bytes.extend(spend.last_seen_at.unwrap_or(0).to_le_bytes());
		bytes.extend(bitcoin::consensus::serialize(&spend.tx));
		KVStoreSync::write(&*self.store, NAMESPACE, "", &txid.to_string(), bytes)
			.map_err(|_| Error::PersistenceFailed)
	}

	pub(super) fn record(&mut self, tx: &Transaction, kind: SpendKind) -> Result<(), Error> {
		let txid = tx.compute_txid();
		self.spends.entry(txid).or_insert_with(|| Spend {
			tx: tx.clone(),
			bump: kind == SpendKind::Bump,
			kind,
			broadcast_ready: false,
			verified: false,
			created_at: now(),
			last_seen_at: None,
		});
		// Keep the in-memory reservation even on a failed write so the inputs
		// cannot be selected again. It stays ineligible for rebroadcast until
		// `mark_broadcast_ready` persists after the BDK changeset.
		self.persist(txid)
	}

	/// Persist the broadcast-ready bit for an on-chain send whose reservation
	/// and BDK changeset are already durable. The bit is cleared again before
	/// this returns if that write fails.
	pub(super) fn mark_broadcast_ready(&mut self, txid: Txid) -> Result<(), Error> {
		let Some(spend) = self.spends.get_mut(&txid) else {
			return Err(Error::PersistenceFailed);
		};
		if spend.broadcast_ready {
			return Ok(());
		}
		spend.broadcast_ready = true;
		if let Err(error) = self.persist(txid) {
			if let Some(spend) = self.spends.get_mut(&txid) {
				spend.broadcast_ready = false;
			}
			return Err(error);
		}
		Ok(())
	}

	pub(super) fn verified(&mut self, txid: Txid) -> Result<(), Error> {
		if let Some(spend) = self.spends.get_mut(&txid) {
			spend.verified = true;
			spend.last_seen_at = Some(now());
			self.persist(txid)?;
		}
		Ok(())
	}

	pub(super) fn transaction(&self, txid: Txid) -> Option<Transaction> {
		self.spends.get(&txid).map(|spend| spend.tx.clone())
	}

	pub(super) fn abandon(&mut self, txid: Txid) -> Result<(), Error> {
		KVStoreSync::remove(&*self.store, NAMESPACE, "", &txid.to_string(), false)
			.map_err(|_| Error::PersistenceFailed)?;
		self.spends.remove(&txid);
		Ok(())
	}

	/// Pushes each txid whose reservation this removed onto `removed`, also
	/// those removed before an error.
	pub(super) fn finalized(
		&mut self, tx: &Transaction, removed: &mut Vec<Txid>,
	) -> Result<(), Error> {
		let txid = tx.compute_txid();
		if self.spends.contains_key(&txid) {
			self.abandon(txid)?;
			removed.push(txid);
		}
		// A replacement past ANTI_REORG_DELAY spends the shared claim/input.
		// Its abandoned variants must not strand their additional fee inputs.
		let superseded: Vec<_> = self
			.spends
			.iter()
			.filter_map(|(id, spend)| {
				(*id != txid
					&& spend.tx.input.iter().any(|old| {
						tx.input
							.iter()
							.any(|new| old.previous_output == new.previous_output)
					}))
				.then_some(*id)
			})
			.collect();
		for id in superseded {
			self.abandon(id)?;
			removed.push(id);
		}
		Ok(())
	}

	pub(super) fn bump_inputs(
		&self,
		confirmed: &HashSet<Txid>,
		claim: Option<OutPoint>,
		allow_other_bumps: bool,
	) -> HashSet<OutPoint> {
		self.spends
			.iter()
			.filter(|(txid, spend)| {
				spend.bump
					&& !confirmed.contains(*txid)
					&& (allow_other_bumps
						|| (claim.is_some()
							&& spend.tx.input.first().map(|i| i.previous_output) == claim))
			})
			.flat_map(|(_, spend)| spend.tx.input.iter().map(|i| i.previous_output))
			.filter(|point| {
				!self.spends.values().any(|owner| {
					!owner.bump
						&& owner
							.tx
							.input
							.iter()
							.any(|input| input.previous_output == *point)
				})
			})
			.collect()
	}

	pub(super) fn unavailable(&self) -> Vec<OutPoint> {
		self.spends
			.values()
			.flat_map(|spend| {
				let mut points: Vec<_> = spend.tx.input.iter().map(|i| i.previous_output).collect();
				if !spend.verified {
					let txid = spend.tx.compute_txid();
					points.extend((0..spend.tx.output.len()).map(|vout| OutPoint {
						txid,
						vout: vout as u32,
					}));
				}
				points
			})
			.collect()
	}

	/// LDK selects bump inputs before asking us to sign. Recheck under the wallet
	/// lock so a stale selection can never conflict with a funding/payment spend.
	/// LDK's deliberate bump-vs-bump replacements remain valid; ordinary spends never do.
	pub(super) fn check_bump(&self, tx: &Transaction) -> Result<(), ()> {
		for spend in self.spends.values() {
			if !spend.bump
				&& tx.input.iter().any(|input| {
					spend
						.tx
						.input
						.iter()
						.any(|previous| previous.previous_output == input.previous_output)
				}) {
				return Err(());
			}
		}
		Ok(())
	}
}
