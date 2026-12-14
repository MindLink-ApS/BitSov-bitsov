//! Owner device keys as the approval root on a box that restarts by itself.
//!
//! A box that reads its seed password from a file (a Pi, an Umbrel) cannot
//! treat that password as the owner's presence: whoever can read the file has
//! it. On such a start the node holds only the public half of the owner key
//! (see `[pairing] unattended_device_approvals`), and the authority to approve
//! comes from the owner device keys themselves: each one is a Secure Enclave
//! or Keystore key that needs the owner's biometric for every signature.
//!
//! What the password can still do there is enroll a *new* owner device at the
//! console. So on these starts every change to the set of owner device keys
//! pauses device approvals node-wide for [`COOLDOWN_SECS`]: a key added (or a
//! key swapped) by someone holding the password cannot approve anything until
//! the owner has had three days to see it in the device list, and the owner's
//! own devices stop approving too, which the owner notices. The key enrolled
//! together with a brand-new identity at setup is the starting point, not a
//! change. A store from before this existed starts with a cooldown; the owner
//! can end that one at the console (`konsensus device confirm-owners`) after
//! reviewing the listed keys. A cooldown from a later key change has no such
//! shortcut.
//!
//! The pause counts the node's own running time, never the wall clock: what
//! is left is written down and counted down by the monotonic clock while the
//! node runs, so setting the clock forward or back changes nothing, and time
//! the node is stopped does not count. The record carries a seal keyed from
//! the owner key ([`super::state_seal`]): a record edited on disk (a pause
//! taken out, the key set rewritten, a key relabelled as the setup key) fails
//! it, and the start that finds it so begins a full change pause. Whoever
//! holds the disk and the password can recompute any seal, as they can open
//! the wallet itself; the seal stops edits by anyone without the password.
//!
//! The history is shared with the owner-present self grant, which applies the
//! same cooldown.
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// No device approval on an owner-device-root start within this long of any
/// owner device key change, counted in node running time.
pub const COOLDOWN_SECS: i64 = 3 * 86_400;

/// How often a running pause writes down what is left of it, at most.
pub(super) const CHECKPOINT_SECS: u64 = 600;

/// Stable reason code for a refusal during the cooldown.
pub const KEY_COOLDOWN: &str = "approval_key_cooldown";

/// Provenance of the key enrolled together with a new identity, on the box's
/// own computer or over the box tunnel. Either is the starting point.
const SETUP_ENROLLMENTS: [&str; 2] = ["local_first_run", "remote_first_run"];

/// Domain of the history seal.
const SEAL_DOMAIN: &str = "owner-key-history";

/// The set of owner device keys the node last saw, and the pause their last
/// change started. `None` in the pairing file means "written before this was
/// tracked".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerKeyHistory {
    /// Key ids of the enrolled owner device keys.
    pub keys: BTreeSet<String>,
    /// Unix seconds of the last change, if any since the identity was made.
    /// Shown to the owner; the pause never reads it.
    pub changed_at: Option<i64>,
    /// Node running time, in seconds, the pause still has to run. `None`
    /// when no pause is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_left_secs: Option<i64>,
    /// The cooldown running comes from an upgrade (the store had keys but no
    /// history), not from a key change; only that one can be confirmed away.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upgraded: bool,
    /// Seal over the fields above (see [`super::state_seal`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
    /// Monotonic instant `pause_left_secs` was last counted from. Never
    /// written: a start counts from when it read the record.
    #[serde(skip)]
    pub(super) counted_from: Option<Instant>,
}

impl OwnerKeyHistory {
    /// A full pause for `keys`, starting now.
    fn paused(keys: BTreeSet<String>, now: i64, upgraded: bool) -> Self {
        Self {
            keys,
            changed_at: Some(now),
            pause_left_secs: Some(COOLDOWN_SECS),
            upgraded,
            seal: None,
            counted_from: Some(Instant::now()),
        }
    }

    /// Running time this run has counted against the pause.
    fn counted_secs(&self) -> i64 {
        self.counted_from
            .map_or(0, |t| i64::try_from(t.elapsed().as_secs()).unwrap_or(i64::MAX))
    }

    /// What the pause still has to run, if it is running.
    pub(super) fn pause_left(&self) -> Option<i64> {
        let left = self.pause_left_secs?.saturating_sub(self.counted_secs());
        (left > 0).then_some(left)
    }

    /// Write what this run counted into `pause_left_secs`, and count on from
    /// the last whole second counted. The part of a second not yet counted
    /// carries into the next fold: every store write folds, and writes less
    /// than a second apart must still wear the pause down.
    pub(super) fn fold_counted(&mut self) {
        let Some(from) = self.counted_from else {
            self.pause_left_secs = self.pause_left();
            self.counted_from = Some(Instant::now());
            return;
        };
        let whole = from.elapsed().as_secs();
        let counted = i64::try_from(whole).unwrap_or(i64::MAX);
        self.pause_left_secs = self
            .pause_left_secs
            .map(|left| left.saturating_sub(counted))
            .filter(|left| *left > 0);
        self.counted_from = Some(from + Duration::from_secs(whole));
    }

    /// Whether a checkpoint is due: a running pause that has counted at least
    /// [`CHECKPOINT_SECS`] since it was last written, or one that has ended.
    pub(super) fn checkpoint_due(&self) -> bool {
        self.pause_left_secs.is_some()
            && (self.pause_left().is_none()
                || self
                    .counted_from
                    .is_none_or(|t| t.elapsed().as_secs() >= CHECKPOINT_SECS))
    }

    fn sealed_fields(&self) -> Self {
        Self {
            seal: None,
            counted_from: None,
            ..self.clone()
        }
    }

    /// Seal the record with `key`.
    pub(super) fn seal_with(&mut self, key: &[u8; 32]) {
        self.seal = Some(super::state_seal::seal(key, SEAL_DOMAIN, &self.sealed_fields()));
    }

    /// Whether the record carries the seal `key` makes for it.
    pub(super) fn seal_holds(&self, key: &[u8; 32]) -> bool {
        super::state_seal::holds(key, SEAL_DOMAIN, &self.sealed_fields(), self.seal.as_deref())
    }
}

fn current_keys(file: &super::PairingFile) -> BTreeSet<String> {
    file.device_keys.iter().map(|k| k.key_id.clone()).collect()
}

/// Whether going from `before` to the file's keys is the setup enrollment:
/// no key before, and exactly one now, enrolled together with the identity.
fn is_setup_enrollment(before: &BTreeSet<String>, file: &super::PairingFile) -> bool {
    before.is_empty()
        && file.device_keys.len() == 1
        && SETUP_ENROLLMENTS.contains(&file.device_keys[0].enrolled_by.as_str())
}

/// Record a change in the owner key set at `now`. Returns whether the history
/// changed (and so needs writing). `setup_allowed` is true only for a write
/// the node makes itself: a store read from disk whose keys differ from its
/// history was changed outside the node, and that is always a change.
pub(super) fn note_owner_keys(
    file: &mut super::PairingFile,
    now: i64,
    setup_allowed: bool,
) -> bool {
    let current = current_keys(file);
    match &file.owner_keys {
        None => {
            file.owner_keys = Some(if current.is_empty() {
                OwnerKeyHistory::default()
            } else {
                OwnerKeyHistory::paused(current, now, true)
            });
            true
        }
        Some(history) if history.keys != current => {
            // Any change to the set makes the running pause a change pause.
            let next = if setup_allowed && is_setup_enrollment(&history.keys, file) {
                OwnerKeyHistory {
                    keys: current,
                    upgraded: false,
                    seal: None,
                    ..history.clone()
                }
            } else {
                OwnerKeyHistory::paused(current, now, false)
            };
            file.owner_keys = Some(next);
            true
        }
        Some(_) => false,
    }
}

/// Check the history read from disk against `key`. A record without the
/// seal, or with one that does not hold, is not one this node wrote as it is:
/// device approvals pause in full from `now`, as for a key change (unless no
/// owner key is enrolled, when there is nothing to pause). Returns whether
/// the record was replaced.
pub(super) fn verify_history(file: &mut super::PairingFile, key: &[u8; 32], now: i64) -> bool {
    let Some(history) = &file.owner_keys else {
        return false;
    };
    if history.seal_holds(key) {
        return false;
    }
    let current = current_keys(file);
    file.owner_keys = Some(if current.is_empty() {
        OwnerKeyHistory::default()
    } else {
        OwnerKeyHistory::paused(current, now, false)
    });
    true
}

/// Digest of the current owner key set: the console confirms exactly the
/// list it showed.
pub(super) fn key_set_digest(file: &super::PairingFile) -> String {
    let joined = current_keys(file).into_iter().collect::<Vec<_>>().join(",");
    blake3::hash(joined.as_bytes()).to_hex()[..16].to_string()
}

/// End the upgrade cooldown for the key set with `digest`. Refuses if the set
/// changed since it was shown, or if the running cooldown (or none) is not
/// the upgrade one.
pub(super) fn confirm_upgrade(
    file: &mut super::PairingFile,
    digest: &str,
    now: i64,
) -> Result<(), &'static str> {
    if key_set_digest(file) != digest {
        return Err("the owner devices changed since they were listed; list them again");
    }
    let current = current_keys(file);
    let running = cooldown_until(file, now).is_some();
    match &mut file.owner_keys {
        Some(history) if history.upgraded && history.keys == current => {
            history.changed_at = None;
            history.pause_left_secs = None;
            history.upgraded = false;
            Ok(())
        }
        _ if running => Err(
            "this pause comes from an owner device added or removed; it ends on its own and \
             cannot be confirmed away",
        ),
        _ => Err("there is no upgrade pause to end"),
    }
}

/// When the cooldown ends, if it is running, stated against the wall clock
/// `now` for display only: what is left of the pause alone decides whether
/// it runs. Reads the file as it is: a key set that differs from the recorded
/// one (not yet written) counts as a change now, and an untracked history as
/// one too.
pub(super) fn cooldown_until(file: &super::PairingFile, now: i64) -> Option<i64> {
    let left = match &file.owner_keys {
        None => Some(COOLDOWN_SECS),
        Some(history) if history.keys != current_keys(file) => {
            if is_setup_enrollment(&history.keys, file) {
                history.pause_left()
            } else {
                Some(COOLDOWN_SECS)
            }
        }
        Some(history) => history.pause_left(),
    }?;
    Some(now.saturating_add(left))
}

/// One owner device key as the console lists it for confirmation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewedOwnerKey {
    pub key_id: String,
    pub name: String,
    pub client_id: String,
    pub enrolled_by: String,
    pub registered_at: i64,
}

/// What `konsensus device confirm-owners` shows, and its outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerDeviceReview {
    /// Every enrolled owner device key on the box.
    pub keys: Vec<ReviewedOwnerKey>,
    /// Binds a confirmation to exactly this list.
    pub confirmation: String,
    /// When the running cooldown ends, if one is running.
    pub cooldown_until: Option<i64>,
    /// The running cooldown is the upgrade one, which a confirmation ends.
    pub upgrade_pause: bool,
    /// Whether this call ended it.
    pub confirmed: bool,
}

impl super::PairingService {
    /// Owner console only: list the owner device keys, and with the list's
    /// `confirmation`, record them as reviewed, ending the cooldown that an
    /// upgrade started. A cooldown from a later key change is refused.
    pub fn console_confirm_owner_devices(
        &self,
        confirmation: Option<&str>,
    ) -> Result<OwnerDeviceReview, super::PairingError> {
        if !self.owner_control_enabled {
            return Err(super::PairingError::OwnerChannelUnavailable);
        }
        let now = chrono::Utc::now().timestamp();
        let mut inner = self.lock();
        let review = |file: &super::PairingFile, confirmed: bool| OwnerDeviceReview {
            keys: file
                .device_keys
                .iter()
                .map(|k| ReviewedOwnerKey {
                    key_id: k.key_id.clone(),
                    name: k.name.clone(),
                    client_id: k.client_id.clone(),
                    enrolled_by: k.enrolled_by.clone(),
                    registered_at: k.registered_at,
                })
                .collect(),
            confirmation: key_set_digest(file),
            cooldown_until: cooldown_until(file, now),
            upgrade_pause: file.owner_keys.as_ref().is_some_and(|h| {
                h.upgraded && h.keys == current_keys(file) && cooldown_until(file, now).is_some()
            }),
            confirmed,
        };
        let Some(digest) = confirmation else {
            return Ok(review(&inner.file, false));
        };
        let before = inner.file.clone();
        confirm_upgrade(&mut inner.file, digest, now)
            .map_err(|why| super::PairingError::NotGrantable(why.into()))?;
        if let Err(e) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(e);
        }
        let outcome = review(&inner.file, true);
        let keys: Vec<&str> = outcome.keys.iter().map(|k| k.key_id.as_str()).collect();
        self.enrollment_event(
            "pair.owner_devices_confirmed",
            "console",
            serde_json::json!({"keys": keys, "owner_device_count": keys.len()}),
        );
        Ok(outcome)
    }

    /// Write down what is left of a running owner-key pause, at most every
    /// [`CHECKPOINT_SECS`] of running time, so a restart loses little of
    /// what this run counted. Only a start that can seal the record writes
    /// it; elsewhere the pause counts in memory alone.
    pub fn checkpoint_owner_key_pause(&self) -> Result<(), super::PairingError> {
        if self.state_seal.is_none() {
            return Ok(());
        }
        let mut inner = self.lock_without_cleanup();
        if inner.file.owner_keys.as_ref().is_some_and(OwnerKeyHistory::checkpoint_due) {
            self.persist(&mut inner.file)?;
        }
        Ok(())
    }
}
