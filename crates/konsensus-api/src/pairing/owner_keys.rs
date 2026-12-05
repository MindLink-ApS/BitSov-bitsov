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
//! change. A store from before this existed starts with a cooldown.
//!
//! The history is shared with the owner-present self grant, which applies the
//! same cooldown.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// No device approval on an owner-device-root start within this long of any
/// owner device key change.
pub const COOLDOWN_SECS: i64 = 3 * 86_400;

/// Stable reason code for a refusal during the cooldown.
pub const KEY_COOLDOWN: &str = "approval_key_cooldown";

/// Provenance of the key enrolled together with a new identity, on the box's
/// own computer or over the box tunnel. Either is the starting point.
const SETUP_ENROLLMENTS: [&str; 2] = ["local_first_run", "remote_first_run"];

/// The set of owner device keys the node last saw, and when it last changed.
/// `None` in the pairing file means "written before this was tracked".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerKeyHistory {
    /// Key ids of the enrolled owner device keys.
    pub keys: BTreeSet<String>,
    /// Unix seconds of the last change, if any since the identity was made.
    pub changed_at: Option<i64>,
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
/// changed (and so needs writing).
pub(super) fn note_owner_keys(file: &mut super::PairingFile, now: i64) -> bool {
    let current = current_keys(file);
    match &file.owner_keys {
        None => {
            let changed_at = (!current.is_empty()).then_some(now);
            file.owner_keys = Some(OwnerKeyHistory {
                keys: current,
                changed_at,
            });
            true
        }
        Some(history) if history.keys != current => {
            let changed_at = if is_setup_enrollment(&history.keys, file) {
                history.changed_at
            } else {
                Some(now)
            };
            file.owner_keys = Some(OwnerKeyHistory {
                keys: current,
                changed_at,
            });
            true
        }
        Some(_) => false,
    }
}

/// When the cooldown ends, if it is running at `now`. Reads the file as it is:
/// a key set that differs from the recorded one (not yet written) counts as a
/// change at `now`, and an untracked history as one too.
pub(super) fn cooldown_until(file: &super::PairingFile, now: i64) -> Option<i64> {
    let changed_at = match &file.owner_keys {
        None => Some(now),
        Some(history) if history.keys != current_keys(file) => {
            if is_setup_enrollment(&history.keys, file) {
                history.changed_at
            } else {
                Some(now)
            }
        }
        Some(history) => history.changed_at,
    }?;
    let until = changed_at.saturating_add(COOLDOWN_SECS);
    (now < until).then_some(until)
}
