//! Separate-owner-device approvals. Pending requests and hourly attempt limits
//! are process-local; spend receipts and per-grant reset quotas are durable.
use super::approved_payment::{ApprovedPayment, PaymentState, PaymentTerms};
use super::{device, DeviceKey, Inner, PairingError, PairingService, SpendGrant};
use crate::auth::Scope;
use crate::spend_budget::{
    BreakerStatus, BudgetRefusal, DeviceBreakerReset, GrantBudget, GrantTerms, SpendBounds,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Base feature detection for spend and first-contact approval.
pub const CAPABILITY: &str = "owner_device_approval_v1";
/// Additive feature detection: the base v1 flag alone does not promise resets.
pub const BREAKER_RESET_CAPABILITY: &str = "owner_device_approval_breaker_reset_v1";
/// Additive feature detection for `weekly_budget` requests.
pub const WEEKLY_BUDGET_CAPABILITY: &str = "owner_device_approval_weekly_budget_v1";
/// Additive feature detection: on a box with exactly one owner device, that
/// device may approve its own `weekly_budget` (operations say `self_approval`).
pub const WEEKLY_BUDGET_SELF_CAPABILITY: &str = "owner_device_approval_weekly_budget_self_v1";
/// Additive feature detection: that same device may also approve its own
/// `first_contact`, under the same rules.
pub const FIRST_CONTACT_SELF_CAPABILITY: &str = "owner_device_approval_first_contact_self_v1";
/// Additive feature detection: on a `--local-owner-device` start, the approve
/// route is also on the local API, for operations marked `self_approval` only.
pub const LOCAL_SELF_CAPABILITY: &str = "owner_device_approval_local_self_v1";
/// Additive feature detection: the invite kinds below exist, for the app on
/// the box's own machine only.
pub const LOCAL_INVITES_CAPABILITY: &str = "owner_device_approval_local_invites_v1";
/// The node was not started with `--local-owner-device`.
pub const LOCAL_NEEDS_OWNER_DEVICE_MODE: &str = "local_owner_device_required";
/// The pairing has a tunnel key: it approves over its own Noise session.
pub const LOCAL_NEEDS_NOISE: &str = "noise_required";
/// The operation is not marked `self_approval`.
pub const LOCAL_NEEDS_SELF_APPROVAL: &str = "self_approval_required";
/// An invite kind from anyone but the app on the box's own machine.
pub const LOCAL_APP_ONLY: &str = "local_app_required";
/// The signed act failed after its approval was used up: sending the same
/// signature again can never work, a new request can.
pub const APPROVAL_USED: &str = "approval_used";
/// The longest address an invite may carry.
const MAX_INVITE_ADDRESS: usize = 255;
const RESET_PER_DAY: usize = 3;
const RESET_WINDOW: i64 = 86_400;
const TTL: i64 = 300;
const PER_HOUR: usize = 30;

pub(super) fn local_refusal_message(reason: &str) -> &'static str {
    match reason {
        LOCAL_NEEDS_OWNER_DEVICE_MODE => "the node was not started with --local-owner-device",
        LOCAL_NEEDS_NOISE => "this pairing approves over its own authenticated tunnel",
        LOCAL_APP_ONLY => {
            "only the app on the box's own machine, holding the box's one owner device key, may ask for this"
        }
        _ => "only the box's one owner device may approve here, and only its own request",
    }
}

/// How an approval reached the node. The signature authorizes on both; the
/// channel only narrows what may be approved.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalChannel {
    /// The approver's own authenticated Noise session, checked by the route.
    Tunnel,
    /// The box's local API, which proves nothing about the caller.
    Local,
}

/// Strict request vocabulary: no caller-supplied identity, nonce or operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "kind",
    content = "terms",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ApprovalRequest {
    /// Reset the requesting pairing's current grant; every term comes from the node.
    BreakerReset {},
    /// A messaging budget. Explicit payments require separate owner approval.
    SpendGrant {
        /// Total budget in millisatoshis, at most the box's daily bound.
        budget_msat: u64,
        /// Most one payment may carry, msat, as the owner approves it: at
        /// most the budget and the box's per-payment bound, whichever is
        /// lower, which is also the default. Messages and every other
        /// non-call payment are further held to the messaging cap.
        #[serde(default)]
        per_call_max_msat: Option<u64>,
        /// Window from approval, bounded by the console's limits.
        window_secs: i64,
        /// Optional exclusive recipient (node id).
        recipient: Option<String>,
    },
    /// A single first-contact payment under the client's current live grant.
    FirstContact {
        /// Node id, canonicalized before rendering.
        recipient: String,
        /// Maximum aggregate first-contact payment.
        max_total_msat: u64,
        /// Optional persistent recipient cap, as on the console path.
        budget_msat: Option<u64>,
    },
    /// A standing weekly messaging budget: the node opens the requester's
    /// spend windows itself inside it, under a daily cap and the breakers.
    WeeklyBudget {
        /// Most all windows together may spend over the budget's life, msat.
        weekly_msat: u64,
        /// Most they may spend in any rolling 24 hours, msat. Defaults to the
        /// weekly total, at most 2,500 sats.
        #[serde(default)]
        daily_msat: Option<u64>,
        /// Most one call may reserve in all, msat. Defaults to 700 sats, at
        /// most the daily cap. Messages keep the messaging cap.
        #[serde(default)]
        per_call_max_msat: Option<u64>,
        /// Days it lasts from approval, 1–7. Defaults to 7.
        #[serde(default)]
        days: Option<u32>,
    },
    /// Pay one invoice, once. Approving it is what pays it.
    PayInvoice {
        /// The BOLT11 invoice. The node reads what it pays from here.
        invoice: String,
        /// A lower routing-fee ceiling than the node's own, never a higher one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_fee_msat: Option<u64>,
    },
    /// Create one invite for one node. Approving it is what creates it.
    InviteCreate {
        /// The invited node's id.
        invitee_pubkey: String,
        /// The address the invited node dials (`host:port`).
        addr: String,
        /// When the invite ends, Unix seconds.
        expiry_unix: u64,
    },
    /// Accept one received invite. Approving it is what accepts it.
    InviteAccept {
        /// The invite token, as `POST /api/v1/invites/accept` takes it.
        token: String,
    },
    /// Cancel one pending invite of this node. Approving it cancels it.
    InviteCancel {
        /// The invite's id.
        invite_id: String,
    },
}
/// What an invite operation does, stated and signed by its own lines. The
/// node fills these in from the request it checked, never the caller.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InviteTerms {
    /// The other node: the invitee of our invite, or the inviter of theirs.
    pub peer: String,
    /// The address the invite carries, `-` when it has none.
    pub address: String,
    /// When the invite ends, Unix seconds.
    pub expiry_unix: u64,
    /// Which existing invite: its id (cancel), or the BLAKE3 digest of the
    /// exact token (accept). `-` for a new invite.
    pub invite: String,
}
impl InviteTerms {
    /// The terms are signed as lines and shown to a person: nothing in them
    /// may start a line of its own or hide.
    fn checked(self) -> Result<Self, PairingError> {
        let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        let node = self.peer.len() == 64
            && self.peer.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !node || !plain(&self.address) || self.address.len() > MAX_INVITE_ADDRESS || !plain(&self.invite) {
            return Err(PairingError::Malformed(
                "an invite names a node id and a plain host:port address".into(),
            ));
        }
        Ok(self)
    }
    fn message(&self) -> String {
        format!(
            "\ninvite_address:{}\ninvite_expiry_unix:{}\ninvite:{}",
            self.address, self.expiry_unix, self.invite
        )
    }
}
impl ApprovalRequest {
    /// Stable audit/protocol kind.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::BreakerReset {} => "breaker_reset",
            Self::SpendGrant { .. } => "spend_grant",
            Self::FirstContact { .. } => "first_contact",
            Self::WeeklyBudget { .. } => "weekly_budget",
            Self::PayInvoice { .. } => "pay_invoice",
            Self::InviteCreate { .. } => "invite_create",
            Self::InviteAccept { .. } => "invite_accept",
            Self::InviteCancel { .. } => "invite_cancel",
        }
    }
    /// One invoice payment: carried out when it is approved, and bound to no
    /// spend grant.
    pub fn is_payment(&self) -> bool {
        matches!(self, Self::PayInvoice { .. })
    }
    /// An act on this node's invites: only the app on the box's own machine
    /// asks for one, and only for itself. It moves no money and grants nothing
    /// that outlives the one act.
    pub fn is_invite(&self) -> bool {
        matches!(
            self,
            Self::InviteCreate { .. } | Self::InviteAccept { .. } | Self::InviteCancel { .. }
        )
    }
    /// Normalized weekly terms: (weekly, daily, per call, window seconds).
    /// `bounds` are the node's `[spend]` bounds (defaults unless raised).
    fn weekly_terms(&self, bounds: &SpendBounds) -> Result<WeeklyTerms, PairingError> {
        use super::allowance::{DEFAULT_PER_CALL_SATS, WEEKLY_MAX_DAYS};
        let Self::WeeklyBudget {
            weekly_msat,
            daily_msat,
            per_call_max_msat,
            days,
        } = self
        else {
            return Err(PairingError::BadProof);
        };
        let days = days.unwrap_or(WEEKLY_MAX_DAYS);
        if !(1..=WEEKLY_MAX_DAYS).contains(&days) {
            return Err(PairingError::Malformed(format!(
                "a weekly budget lasts 1 to {WEEKLY_MAX_DAYS} days"
            )));
        }
        let max_daily = bounds.daily_msat();
        let daily = daily_msat.unwrap_or_else(|| (*weekly_msat).min(max_daily));
        if daily == 0 || daily > max_daily {
            return Err(PairingError::Malformed(format!(
                "the daily cap must be 1 to {max_daily} msat"
            )));
        }
        let max_weekly = bounds.weekly_msat(daily, days);
        if *weekly_msat < daily || *weekly_msat > max_weekly {
            return Err(PairingError::Malformed(format!(
                "the weekly total must be at least the daily cap and at most {max_weekly} msat \
                 (the daily cap times the days, within this node's weekly bound)"
            )));
        }
        let max_per_call = bounds.per_payment_msat(daily);
        // The 700-sat default never exceeds the per-payment bound in effect.
        let per_call =
            per_call_max_msat.unwrap_or((DEFAULT_PER_CALL_SATS * 1_000).min(max_per_call));
        if per_call == 0 || per_call > max_per_call {
            return Err(PairingError::Malformed(format!(
                "the per-call cap must be 1 to {max_per_call} msat (at most the daily cap)"
            )));
        }
        Ok(WeeklyTerms {
            weekly_msat: *weekly_msat,
            daily_msat: daily,
            per_call_max_msat: per_call,
            window_secs: i64::from(days) * 86_400,
        })
    }
    /// A spend grant's numbers must lie within the node's `[spend]` amounts, as
    /// a weekly budget's do: at most one day's money, since it lasts at most a
    /// day, and at most the per-payment bound a payment. Asked for and signed
    /// that way, so nobody approves a number the box then does not honour.
    fn spend_terms_within(&self, bounds: &SpendBounds) -> Result<GrantTerms, PairingError> {
        let terms = self.spend_terms(bounds)?;
        let max_budget = bounds.daily_msat();
        if terms.budget_msat > max_budget {
            return Err(PairingError::Malformed(format!("the budget must be 1 to {max_budget} msat")));
        }
        let max_per_call = bounds.per_payment_msat(terms.budget_msat);
        if terms.per_call_max_msat > max_per_call {
            return Err(PairingError::Malformed(format!(
                "the per-call cap must be 1 to {max_per_call} msat (at most the budget)"
            )));
        }
        Ok(terms)
    }
    /// The terms as they are written, with the node's `[spend]` breakers.
    /// Whether they are within its amounts is asked before anybody signs
    /// ([`Self::spend_terms_within`]).
    fn spend_terms(&self, bounds: &SpendBounds) -> Result<GrantTerms, PairingError> {
        let Self::SpendGrant {
            budget_msat,
            per_call_max_msat,
            window_secs,
            recipient,
        } = self
        else {
            return Err(PairingError::BadProof);
        };
        let mut terms = GrantTerms::new(*budget_msat)
            .per_call(per_call_max_msat.unwrap_or(*budget_msat))
            .for_secs(*window_secs);
        terms.breakers = bounds.breakers();
        if let Some(recipient) = recipient {
            terms = terms.recipient(recipient, *budget_msat);
            terms.payee_allowlist = Some([recipient.clone()].into_iter().collect());
        }
        terms.normalized().map_err(PairingError::Malformed)
    }
    /// The kinds the box's only owner device may approve for itself: its
    /// weekly budget, and one first contact under its live spend grant (still
    /// one contact, one use, and the first-contact caps), and one act on an
    /// invite. A new spend grant or a breaker reset always needs a different
    /// device.
    fn self_approvable(&self) -> bool {
        self.is_invite()
            || matches!(
                self,
                Self::WeeklyBudget { .. } | Self::FirstContact { .. } | Self::PayInvoice { .. }
            )
    }
    fn normalize(mut self, bounds: &SpendBounds) -> Result<Self, PairingError> {
        let recipient = match &mut self {
            Self::BreakerReset {}
            | Self::WeeklyBudget { .. }
            | Self::PayInvoice { .. }
            | Self::InviteCreate { .. }
            | Self::InviteAccept { .. }
            | Self::InviteCancel { .. } => None,
            Self::SpendGrant { recipient, .. } => recipient.as_mut(),
            Self::FirstContact { recipient, .. } => Some(recipient),
        };
        if let Some(recipient) = recipient {
            *recipient = crate::spend_budget::canonical_recipient(recipient)
                .filter(|r| r.len() == 64)
                .ok_or_else(|| PairingError::Malformed("recipient must be a node id".into()))?;
        }
        // Present and sign the real per-payment value, defaulting to the most
        // the budget and the node's bounds allow, so the receipt and the grant
        // carry exactly what the owner approved. The messaging cap is applied
        // when spending, not stored.
        if let Self::SpendGrant { budget_msat, per_call_max_msat, .. } = &mut self {
            per_call_max_msat.get_or_insert(bounds.per_payment_msat(*budget_msat));
        }
        match &self {
            Self::SpendGrant { .. } => {
                self.spend_terms_within(bounds)?;
            }
            Self::WeeklyBudget { .. } => {
                // Present and sign every number the node will enforce.
                let terms = self.weekly_terms(bounds)?;
                if let Self::WeeklyBudget {
                    daily_msat,
                    per_call_max_msat,
                    days,
                    ..
                } = &mut self
                {
                    *daily_msat = Some(terms.daily_msat);
                    *per_call_max_msat = Some(terms.per_call_max_msat);
                    *days = Some((terms.window_secs / 86_400) as u32);
                }
            }
            Self::FirstContact { max_total_msat, .. }
                if *max_total_msat == 0
                    || *max_total_msat > crate::spend_budget::FIRST_CONTACT_MAX_MSAT =>
            {
                return Err(PairingError::Malformed(
                    "first contact must cover 1..=100000 msat".into(),
                ))
            }
            _ => {}
        }
        Ok(self)
    }
}

/// A weekly budget's numbers, as the node enforces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WeeklyTerms {
    weekly_msat: u64,
    daily_msat: u64,
    per_call_max_msat: u64,
    window_secs: i64,
}

/// Node-derived reset terms, signed with the base approval bindings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BreakerResetTerms {
    /// The breaker(s) currently blocking or recently refusing payments.
    pub tripped: Vec<String>,
    /// Current counters, failure streak, unresolved slots and configured limits.
    pub breakers: BreakerStatus,
    /// Original grant total, never replenished by reset.
    pub budget_msat: u64,
    /// Current budget left, including outstanding reservations as spent.
    pub remaining_msat: u64,
    /// Original per-call limit.
    pub per_call_max_msat: u64,
    /// Original grant deadline, never extended by reset.
    pub grant_expires_at: i64,
    /// Successful device resets within the rolling day, including future timestamps.
    pub resets_last_day: usize,
    /// Digest of the entire durable meter, preventing stale approvals from laundering state.
    pub state_digest: String,
}
impl BreakerResetTerms {
    fn from_grant(grant: &SpendGrant, now: i64) -> Result<Self, PairingError> {
        let b = grant
            .budget
            .as_ref()
            .ok_or(PairingError::UnknownOperation)?;
        let tripped = b.reset_reasons(now);
        if tripped.is_empty() {
            return Err(PairingError::NotGrantable(
                "grant has no tripped breaker".into(),
            ));
        }
        Ok(Self {
            tripped,
            breakers: b.breaker_status(now),
            budget_msat: b.budget_msat,
            remaining_msat: b.remaining_msat(),
            per_call_max_msat: b.per_call_max_msat,
            grant_expires_at: grant.expires_at,
            resets_last_day: b
                .device_breaker_resets
                .iter()
                .filter(|r| r.at > now.saturating_sub(RESET_WINDOW))
                .count(),
            state_digest: blake3::hash(
                &serde_json::to_vec(b).map_err(|e| PairingError::Io(e.to_string()))?,
            )
            .to_hex()
            .to_string(),
        })
    }
    fn message(&self) -> String {
        let b = &self.breakers;
        let l = &b.limits;
        format!("\ntripped:{}\nremaining_msat:{}\ngrant_expires_at:{}\npaused:{}\nconsecutive_failures:{}\nunresolved_payments:{}\npayments_last_minute:{}\npayments_last_hour:{}\nreserved_msat_last_10_minutes:{}\nmax_payments_per_minute:{}\nmax_payments_per_hour:{}\nmax_consecutive_failures:{}\nmax_msat_per_10_minutes:{}\nresets_last_day:{}\nmax_resets_per_day:{}\nstate_digest:{}",
            self.tripped.join(","), self.remaining_msat, self.grant_expires_at, b.paused, b.consecutive_failures, b.unresolved_payments, b.payments_last_minute, b.payments_last_hour, b.reserved_msat_last_10_minutes, l.max_payments_per_minute, l.max_payments_per_hour, l.max_consecutive_failures, l.max_msat_per_10_minutes, self.resets_last_day, RESET_PER_DAY, self.state_digest)
    }
}

/// Public exact terms, all binding fields supplied by the node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalOperation {
    /// Server-issued operation id.
    pub op_id: String,
    /// Node fingerprint at creation.
    pub node: String,
    /// Requesting pairing id.
    pub client_id: String,
    /// Requesting pairing public key.
    pub client_pubkey: String,
    /// Requesting pairing epoch.
    pub epoch: u64,
    /// Live grant snapshot, if any; replacing it invalidates this request.
    pub grant_op: Option<String>,
    /// Present only for breaker_reset; supplied exclusively by the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker_reset: Option<BreakerResetTerms>,
    /// Present only for pay_invoice: what the node read from the invoice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<PaymentTerms>,
    /// Present only for the invite kinds; supplied exclusively by the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<InviteTerms>,
    /// Canonical bounded terms.
    pub request: ApprovalRequest,
    /// Server-generated 16-byte nonce, hex.
    pub nonce: String,
    /// Absolute approval deadline, included in the signed bytes.
    pub expires_at: i64,
    /// Set by the node on a `weekly_budget`, `first_contact` or invite request
    /// from the pairing that holds the box's only owner device key: that key
    /// approves it itself. No other kind is ever marked.
    /// Signed as a final `self_approval:true` line; absent otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_approval: bool,
}
impl ApprovalOperation {
    /// UTF-8 protocol bytes, without a trailing newline.
    pub fn message(&self) -> String {
        let (recipient, max, budget, per_call, window) = match &self.request {
            ApprovalRequest::BreakerReset {} => (
                "-",
                0,
                self.breaker_reset
                    .as_ref()
                    .map_or_else(|| "-".into(), |r| r.budget_msat.to_string()),
                self.breaker_reset
                    .as_ref()
                    .map_or_else(|| "-".into(), |r| r.per_call_max_msat.to_string()),
                "-".into(),
            ),
            ApprovalRequest::SpendGrant {
                budget_msat,
                per_call_max_msat,
                window_secs,
                recipient,
            } => (
                recipient.as_deref().unwrap_or("-"),
                *budget_msat,
                budget_msat.to_string(),
                per_call_max_msat.unwrap_or(*budget_msat).to_string(),
                window_secs.to_string(),
            ),
            ApprovalRequest::FirstContact {
                recipient,
                max_total_msat,
                budget_msat,
            } => (
                recipient.as_str(),
                *max_total_msat,
                budget_msat.map_or_else(|| "-".into(), |n| n.to_string()),
                "-".into(),
                "-".into(),
            ),
            ApprovalRequest::WeeklyBudget {
                weekly_msat,
                per_call_max_msat,
                days,
                ..
            } => (
                "-",
                *weekly_msat,
                weekly_msat.to_string(),
                per_call_max_msat.map_or_else(|| "-".into(), |n| n.to_string()),
                days.map_or_else(|| "-".into(), |d| (i64::from(d) * 86_400).to_string()),
            ),
            ApprovalRequest::PayInvoice { .. } => (
                self.payment.as_ref().map_or("-", |p| p.payee.as_str()),
                self.payment.as_ref().map_or(0, |p| p.max_total_msat),
                "-".into(),
                "-".into(),
                "-".into(),
            ),
            ApprovalRequest::InviteCreate { .. }
            | ApprovalRequest::InviteAccept { .. }
            | ApprovalRequest::InviteCancel { .. } => (
                self.invite.as_ref().map_or("-", |i| i.peer.as_str()),
                0,
                "-".into(),
                "-".into(),
                "-".into(),
            ),
        };
        // A weekly budget appends its daily cap, after the base fields.
        let weekly = match &self.request {
            ApprovalRequest::WeeklyBudget { daily_msat, .. } => format!(
                "\ndaily_msat:{}",
                daily_msat.map_or_else(|| "-".into(), |n| n.to_string())
            ),
            _ => String::new(),
        };
        format!("bitsov-owner-approval-v1\nnode:{}\nkind:{}\nclient:{}\nclient_pubkey:{}\nepoch:{}\ngrant_op:{}\nrecipient:{}\nmax_total_msat:{}\nbudget_msat:{}\nper_call_max_msat:{}\nwindow_secs:{}\nop_id:{}\nnonce:{}\nexpires_at:{}", self.node, self.request.kind(), self.client_id, self.client_pubkey, self.epoch, self.grant_op.as_deref().unwrap_or("-"), recipient, max, budget, per_call, window, self.op_id, self.nonce, self.expires_at) + &self.breaker_reset.as_ref().map_or_else(String::new, BreakerResetTerms::message) + &weekly
            + &self.payment.as_ref().map_or_else(String::new, PaymentTerms::message)
            + &self.invite.as_ref().map_or_else(String::new, InviteTerms::message)
            + if self.self_approval { "\nself_approval:true" } else { "" }
    }
}
/// A status read conveys no authority.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalView {
    /// Node-issued exact terms.
    #[serde(flatten)]
    pub operation: ApprovalOperation,
    /// Exact bytes the owner displays and signs.
    pub approval_message: String,
    /// pending, consumed, or expired.
    pub status: &'static str,
    /// User action; never contains a console code or signature.
    pub owner_action: &'static str,
}
#[derive(Clone)]
struct Pending {
    operation: ApprovalOperation,
    created: Instant,
    consumed: bool,
    /// Found expired once, and so for good: whoever was told that it expired
    /// may rely on it, also when the clock is set back.
    dead: bool,
}
impl ApprovalView {
    /// An operation whose approval was used up.
    pub(super) fn used(operation: ApprovalOperation) -> Self {
        Pending { operation, created: Instant::now(), consumed: true, dead: false }.view()
    }
}
impl Pending {
    fn live(&self, now: i64) -> bool {
        !self.dead && self.operation.expires_at > now && self.created.elapsed().as_secs() < TTL as u64
    }
    /// Read after [`OwnerApprovals::expire`], which settles what is expired.
    fn view(&self) -> ApprovalView {
        ApprovalView {
            operation: self.operation.clone(),
            approval_message: self.operation.message(),
            status: if self.consumed {
                "consumed"
            } else if self.dead {
                "expired"
            } else {
                "pending"
            },
            owner_action: if self.operation.self_approval {
                "Approve these exact terms on this device, the box's only owner device"
            } else {
                "Approve these exact terms on a different enrolled owner device"
            },
        }
    }
}
/// Bounded, non-durable state. Restart invalidates every pending approval.
#[derive(Default)]
pub(super) struct OwnerApprovals {
    pending: HashMap<String, Pending>,
    requests: HashMap<String, VecDeque<Instant>>,
    approvals: HashMap<String, VecDeque<Instant>>,
    /// Local attempts that carried no valid owner signature, per pairing.
    local_failures: HashMap<String, VecDeque<Instant>>,
}
impl OwnerApprovals {
    /// Mark every operation whose time is over, once and for all.
    fn expire(&mut self, now: i64) {
        for pending in self.pending.values_mut() {
            pending.dead = !pending.live(now);
        }
    }
}
fn rate(map: &mut HashMap<String, VecDeque<Instant>>, key: &str) -> Result<(), PairingError> {
    map.retain(|_, times| {
        times.retain(|t| t.elapsed().as_secs() < 3600);
        !times.is_empty()
    });
    let times = map.entry(key.into()).or_default();
    if times.len() >= PER_HOUR {
        return Err(PairingError::TooManyPending);
    }
    times.push_back(Instant::now());
    Ok(())
}
/// An approval can fail the same budget check as the console.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    /// Pairing, signature, expiry or rate refusal.
    #[error(transparent)]
    Pairing(#[from] PairingError),
    /// Existing console budget validation.
    #[error(transparent)]
    Budget(#[from] BudgetRefusal),
}
/// Persisted evidence, not included in audit logs or status responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalReceipt {
    operation: ApprovalOperation,
    approver: DeviceKey,
    signature: String,
}
impl ApprovalReceipt {
    /// The enrolled owner device key that approved.
    pub(super) fn approver(&self) -> &DeviceKey {
        &self.approver
    }
    /// What was approved.
    pub(super) fn operation(&self) -> &ApprovalOperation {
        &self.operation
    }

    /// The owner key signed the approver's enrollment, the approver signed the
    /// operation's exact bytes, and the bindings between them hold.
    fn chain_verifies(&self, service: &PairingService) -> bool {
        let op = &self.operation;
        let key = &self.approver;
        let Some(root) = service.owner_approval_key.as_ref() else {
            return false;
        };
        let valid = || -> Result<(), PairingError> {
            device::verify_owner_approval(
                root,
                &device::owner_approval_message(
                    &op.node,
                    &key.client_pubkey,
                    key.epoch,
                    &key.public_key,
                ),
                &key.owner_approval,
            )?;
            let public = device::parse_public_key(&key.public_key)?;
            if device::key_id_for(&public) != key.key_id
                || super::client_id_from_pubkey(&key.client_pubkey) != key.client_id
                || super::client_id_from_pubkey(&op.client_pubkey) != op.client_id
            {
                return Err(PairingError::BindingMismatch);
            }
            device::verify_p256(&public, op.message().as_bytes(), &self.signature)
        };
        // A self approval is signed by the requester's own key; every other
        // approval by another pairing's key. The signed bytes say which.
        valid().is_ok() && (op.client_id == key.client_id) == op.self_approval
    }

    /// The weekly budget `allowance` on `client` is exactly what this receipt
    /// approved, and its approving key is still enrolled at its epoch.
    pub(super) fn verifies_weekly(
        &self,
        service: &PairingService,
        inner: &Inner,
        client: &super::PairedClient,
        allowance: &super::allowance::StandingAllowance,
        now: i64,
    ) -> bool {
        let op = &self.operation;
        // What the approval says is checked against the highest bounds any
        // start can set; lower bounds in effect limit what it may spend at
        // each payment (`StandingAllowance::limit`) and never void it.
        let Ok(terms) = op.request.weekly_terms(&SpendBounds::hard_maximums()) else {
            return false;
        };
        // A budget its own device approved holds only while that device is
        // still the box's only owner device and no key change is cooling down.
        if op.self_approval
            && (service.single_owner_key(inner).as_deref() != Some(self.approver.key_id.as_str())
                || super::owner_keys::cooldown_until(&inner.file, now).is_some())
        {
            return false;
        }
        self.chain_verifies(service)
            && service
                .intent_key(inner, &self.approver.client_id, self.approver.epoch, &self.approver.key_id)
                .is_ok_and(|key| key == self.approver)
            && op.client_id == client.client_id
            && op.epoch == client.epoch
            && op.client_pubkey == client.client_pubkey
            && op.node == inner.identity_fingerprint
            && allowance.set_by == format!("device:{}", self.approver.key_id)
            && allowance.epoch == op.epoch
            && allowance.identity_fingerprint == op.node
            && allowance.weekly_msat == Some(terms.weekly_msat)
            && allowance.terms.daily_msat == terms.daily_msat
            && allowance.terms.per_call_max_msat == terms.per_call_max_msat
            && service.spend_bounds().breakers_allowed(&allowance.terms.breakers)
            && allowance.set_at < op.expires_at
            && allowance.set_at >= op.expires_at - TTL
            && allowance.set_at.checked_add(terms.window_secs) == Some(allowance.terms.until)
    }

    /// `grant` is a window a weekly budget approved by this receipt could
    /// have opened: same pairing, inside its numbers and its life.
    pub(super) fn verifies_weekly_window(&self, service: &PairingService, grant: &SpendGrant) -> bool {
        let op = &self.operation;
        // What the approval says is checked against the highest bounds any
        // start can set; lower bounds in effect limit what it may spend at
        // each payment (`StandingAllowance::limit`) and never void it.
        let Ok(terms) = op.request.weekly_terms(&SpendBounds::hard_maximums()) else {
            return false;
        };
        let Some(budget) = &grant.budget else {
            return false;
        };
        self.chain_verifies(service)
            && grant.client_id == op.client_id
            && grant.epoch == op.epoch
            && grant.identity_fingerprint == op.node
            && grant.granted_by == super::allowance::ALLOWANCE_GRANTED_BY
            && grant.scopes == [Scope::Spend]
            && grant.granted_at >= op.expires_at - TTL
            && grant.expires_at <= op.expires_at.saturating_add(terms.window_secs)
            && budget.budget_msat <= terms.daily_msat
            && budget.per_call_max_msat <= terms.per_call_max_msat
            && service.spend_bounds().breakers_allowed(&budget.breakers)
            && !budget.allow_liquidity_fees
            && !budget.recipients_only
    }

    pub(super) fn verifies(&self, service: &PairingService, grant: &SpendGrant) -> bool {
        let op = &self.operation;
        let key = &self.approver;
        let Some(root) = service.owner_approval_key.as_ref() else {
            return false;
        };
        let valid = || -> Result<(), PairingError> {
            device::verify_owner_approval(
                root,
                &device::owner_approval_message(
                    &op.node,
                    &key.client_pubkey,
                    key.epoch,
                    &key.public_key,
                ),
                &key.owner_approval,
            )?;
            let public = device::parse_public_key(&key.public_key)?;
            if device::key_id_for(&public) != key.key_id
                || super::client_id_from_pubkey(&key.client_pubkey) != key.client_id
                || super::client_id_from_pubkey(&op.client_pubkey) != op.client_id
            {
                return Err(PairingError::BindingMismatch);
            }
            device::verify_p256(&public, op.message().as_bytes(), &self.signature)
        };
        if valid().is_err()
            || op.client_id == key.client_id
            || grant.client_id != op.client_id
            || grant.epoch != op.epoch
            || grant.identity_fingerprint != op.node
            || grant.op_id != op.op_id
            || grant.granted_by != format!("device:{}", key.key_id)
            || grant.scopes != [Scope::Spend]
            || grant.granted_at >= op.expires_at
            || grant.granted_at < op.expires_at - TTL
        {
            return false;
        }
        let Ok(terms) = op.request.spend_terms(&service.spend_bounds()) else {
            return false;
        };
        let Some(budget) = &grant.budget else {
            return false;
        };
        // First-contact approval can add a narrower cap later.
        let recipient_caps_fit = terms.per_recipient_msat.iter().all(|(r, cap)| {
            budget
                .per_recipient_msat
                .get(r)
                .is_some_and(|actual| actual <= cap)
        });
        grant.granted_at.checked_add(terms.ttl_secs) == Some(grant.expires_at)
            // Equal, or lowered to the bounds of a later start
            // (`GrantBudget::lower_to`). Never more than was signed.
            && budget.budget_msat <= terms.budget_msat
            && budget.per_call_max_msat <= terms.per_call_max_msat
            && service.spend_bounds().breakers_allowed(&budget.breakers)
            && budget.payee_allowlist == terms.payee_allowlist
            && !budget.allow_liquidity_fees
            && !budget.recipients_only
            && recipient_caps_fit
    }
}
impl PairingService {
    fn approval_mode(&self) -> Result<(), PairingError> {
        if !self.owner_control_enabled && !self.local_owner_device {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        Ok(())
    }
    /// The key id of the box's only owner device, if it has exactly one
    /// whose owner approval verifies at its pairing's current epoch.
    pub(super) fn single_owner_key(&self, inner: &Inner) -> Option<String> {
        self.single_owner_key_in(&inner.file, &inner.identity_fingerprint)
    }
    /// [`Self::single_owner_key`] against `file` and the node `identity`.
    fn single_owner_key_in(&self, file: &super::PairingFile, identity: &str) -> Option<String> {
        let keys: std::collections::BTreeSet<&str> = file
            .device_keys
            .iter()
            .filter(|k| self.intent_key_in(file, identity, &k.client_id, k.epoch, &k.key_id).is_ok())
            .map(|k| k.key_id.as_str())
            .collect();
        match keys.into_iter().collect::<Vec<_>>().as_slice() {
            [only] => Some((*only).to_string()),
            _ => None,
        }
    }
    /// End every open window of a weekly budget its own device approved once
    /// that device is no longer the box's only owner device, or while an
    /// owner key change cools down: the budget stops opening windows then
    /// (see [`ApprovalReceipt::verifies_weekly`]), and the window it already
    /// opened stops paying with the same store write. A payment already on its
    /// way still settles there, once, for what it cost.
    pub(super) fn end_unbacked_self_approved_windows(&self, file: &mut super::PairingFile, now: i64) {
        // A start that cannot check owner devices leaves them as they are.
        if self.owner_approval_key.is_none() || self.device_authority_off.is_some() {
            return;
        }
        let cooling = super::owner_keys::cooldown_until(file, now).is_some();
        let ended: Vec<String> = file
            .grants
            .iter()
            .filter(|g| g.granted_by == super::allowance::ALLOWANCE_GRANTED_BY && g.budget.is_some())
            .filter_map(|g| {
                let receipt = g.owner_approval.as_ref()?;
                let unbacked = receipt.operation.self_approval
                    && (cooling
                        || self.single_owner_key_in(file, &receipt.operation.node).as_deref()
                            != Some(receipt.approver.key_id.as_str()));
                unbacked.then(|| g.op_id.clone())
            })
            .collect();
        for grant in file.grants.iter_mut().filter(|g| ended.contains(&g.op_id)) {
            // The budget keeps counting this window in full.
            if let Some(allowance) = file.allowances.get_mut(&grant.client_id) {
                allowance.end_window(&grant.op_id, now, None);
            }
            grant.end_keeping_in_flight(now, &mut file.box_spend);
            grant.ended = Some(super::GrantEnd::Revoked);
        }
    }
    /// Whether `client` at `epoch` holds the box's only owner device key.
    fn holds_single_owner_key(&self, inner: &Inner, client: &str, epoch: u64) -> bool {
        self.single_owner_key(inner).is_some_and(|only| {
            inner
                .file
                .device_keys
                .iter()
                .any(|k| k.key_id == only && k.client_id == client && k.epoch == epoch)
        })
    }
    fn approval_client<'a>(
        &self,
        inner: &'a Inner,
        id: &str,
        epoch: u64,
    ) -> Result<&'a super::PairedClient, PairingError> {
        let client = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == id)
            .ok_or(PairingError::UnknownClient)?;
        if client.epoch != epoch {
            return Err(PairingError::BindingMismatch);
        }
        Ok(client)
    }
    fn approval_grant<'a>(
        &self,
        inner: &'a Inner,
        id: &str,
        epoch: u64,
        now: i64,
    ) -> Option<&'a SpendGrant> {
        inner.file.grants.iter().find(|g| {
            g.client_id == id
                && g.epoch == epoch
                && g.identity_fingerprint == inner.identity_fingerprint
                && g.is_live(now)
                && self.permits_spend_grant(inner, g)
        })
    }
    /// Creates a proposal only: never writes a grant or first-contact authority.
    pub fn request_owner_approval(
        &self,
        client_id: &str,
        epoch: u64,
        request: ApprovalRequest,
    ) -> Result<ApprovalView, PairingError> {
        self.request_approval(client_id, epoch, request, None, None)
    }
    /// Whether this pairing is the app on the box's own machine: a
    /// `--local-owner-device` start, and no tunnel key. Read before the node
    /// does any work for an invoice.
    pub fn may_ask_for_payment(&self, client_id: &str, epoch: u64) -> Result<(), PairingError> {
        self.approval_mode()?;
        let inner = self.lock();
        let client = self.approval_client(&inner, client_id, epoch)?;
        if !self.local_owner_device || client.remote_transport_pubkey.is_some() {
            return Err(PairingError::LocalApprovalRefused(LOCAL_APP_ONLY));
        }
        Ok(())
    }
    /// No payment for three days after an owner key was added or removed,
    /// whichever device approves: a device somebody just enrolled must not be
    /// able to pay at once. Told when asking, before anybody signs.
    fn payment_pause(&self, inner: &Inner, now: i64) -> Result<(), PairingError> {
        self.owner_root_ready(inner, now)?;
        match super::owner_keys::cooldown_until(&inner.file, now) {
            Some(until) => Err(PairingError::OwnerKeyCooldown { until }),
            None => Ok(()),
        }
    }
    /// Ask to pay one invoice. `terms` is what the node read from it, and what
    /// is signed. Refused here if it would be refused at the signature.
    pub fn request_payment_approval(
        &self,
        client_id: &str,
        epoch: u64,
        request: ApprovalRequest,
        terms: PaymentTerms,
    ) -> Result<ApprovalView, PairingError> {
        self.may_ask_for_payment(client_id, epoch)?;
        self.request_approval(client_id, epoch, request, Some(terms), None)
    }
    /// Ask to create, accept or cancel one invite. `terms` is what the node
    /// read out of the checked request, and what is signed. Only on a
    /// `--local-owner-device` start, from the pairing without a tunnel key that
    /// holds the box's only owner device key: anyone else gets no operation.
    pub fn request_invite_approval(
        &self,
        client_id: &str,
        epoch: u64,
        request: ApprovalRequest,
        terms: InviteTerms,
    ) -> Result<ApprovalView, PairingError> {
        self.request_approval(client_id, epoch, request, None, Some(terms.checked()?))
    }
    fn request_approval(
        &self,
        client_id: &str,
        epoch: u64,
        request: ApprovalRequest,
        payment: Option<PaymentTerms>,
        invite: Option<InviteTerms>,
    ) -> Result<ApprovalView, PairingError> {
        self.approval_mode()?;
        let request = request.normalize(&self.spend_bounds())?;
        if request.is_payment() != payment.is_some() || request.is_invite() != invite.is_some() {
            return Err(PairingError::Malformed("these terms do not belong to this request".into()));
        }
        let mut inner = self.lock();
        let client = self.approval_client(&inner, client_id, epoch)?.clone();
        if request.is_invite()
            && (!self.local_owner_device
                || client.remote_transport_pubkey.is_some()
                || !self.holds_single_owner_key(&inner, client_id, epoch))
        {
            return Err(PairingError::LocalApprovalRefused(LOCAL_APP_ONLY));
        }
        let now = chrono::Utc::now().timestamp();
        if let Some(terms) = &payment {
            self.payment_pause(&inner, now)?;
            self.check_payment(&inner.file, terms, now)?;
        }
        // Neither a payment, which has its own record, nor an invite, which
        // spends nothing, is bound to a spend grant.
        let grant_op = self
            .approval_grant(&inner, client_id, epoch, now)
            .filter(|_| !request.is_payment() && !request.is_invite())
            .map(|g| g.op_id.clone());
        if matches!(request, ApprovalRequest::FirstContact { .. }) && grant_op.is_none() {
            return Err(PairingError::NotGrantable(
                "first contact requires a live spend grant".into(),
            ));
        }
        let breaker_reset = if matches!(request, ApprovalRequest::BreakerReset {}) {
            let grant = self
                .approval_grant(&inner, client_id, epoch, now)
                .ok_or_else(|| {
                    PairingError::NotGrantable("reset requires a live spend grant".into())
                })?;
            Some(BreakerResetTerms::from_grant(grant, now)?)
        } else {
            None
        };
        inner.owner_approvals.pending.retain(|_, p| p.live(now));
        if inner.owner_approvals.pending.len() >= 1024
            || inner
                .owner_approvals
                .pending
                .values()
                .filter(|p| !p.consumed && p.operation.client_id == client_id)
                .count()
                >= 3
        {
            return Err(PairingError::TooManyPending);
        }
        rate(&mut inner.owner_approvals.requests, client_id)?;
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let self_approval =
            request.self_approvable() && self.holds_single_owner_key(&inner, client_id, epoch);
        let op = ApprovalOperation {
            self_approval,
            op_id: uuid::Uuid::new_v4().to_string(),
            node: inner.identity_fingerprint.clone(),
            client_id: client_id.into(),
            client_pubkey: client.client_pubkey,
            epoch,
            grant_op,
            breaker_reset,
            payment,
            invite,
            request,
            nonce: hex::encode(nonce),
            expires_at: now + TTL,
        };
        let pending = Pending {
            operation: op,
            created: Instant::now(),
            consumed: false,
            dead: false,
        };
        let view = pending.view();
        inner
            .owner_approvals
            .pending
            .insert(view.operation.op_id.clone(), pending);
        Ok(view)
    }
    /// Only the requester may read its operation through the requester route.
    pub fn owner_approval_status(
        &self,
        client_id: &str,
        epoch: u64,
        op_id: &str,
    ) -> Result<ApprovalView, PairingError> {
        let mut inner = self.lock();
        self.approval_client(&inner, client_id, epoch)?;
        inner.owner_approvals.expire(chrono::Utc::now().timestamp());
        inner
            .owner_approvals
            .pending
            .get(op_id)
            .filter(|p| p.operation.client_id == client_id && p.operation.epoch == epoch)
            .map(Pending::view)
            .ok_or(PairingError::UnknownOperation)
    }
    /// Discovery for an enrolled owner key, excluding requests it cannot approve.
    pub fn owner_pending_approvals(
        &self,
        client_id: &str,
        epoch: u64,
        key_id: &str,
    ) -> Result<Vec<ApprovalView>, PairingError> {
        self.approval_mode()?;
        let mut inner = self.lock();
        inner.owner_approvals.expire(chrono::Utc::now().timestamp());
        self.intent_key(&inner, client_id, epoch, key_id)?;
        // Another pairing's requests, plus this pairing's own self-approval
        // requests (the box's only owner device approves those itself).
        Ok(Self::pending_approval_views(&inner)
            .into_iter()
            .filter(|v| v.operation.client_id != client_id || v.operation.self_approval)
            .collect())
    }
    fn pending_approval_views(inner: &Inner) -> Vec<ApprovalView> {
        let mut views: Vec<_> = inner
            .owner_approvals
            .pending
            .values()
            .filter(|p| !p.consumed && !p.dead)
            .map(Pending::view)
            .collect();
        views.sort_by(|a, b| a.operation.op_id.cmp(&b.operation.op_id));
        views
    }
    /// Audit metadata only; never expose submitted terms or signatures.
    pub(crate) fn approval_kind_for_audit(&self, op_id: &str) -> Option<&'static str> {
        self.lock()
            .owner_approvals
            .pending
            .get(op_id)
            .map(|p| p.operation.request.kind())
    }
    /// The payment hash an operation that is waiting for its signature would pay.
    pub(crate) fn approval_payment_hash(&self, op_id: &str) -> Option<String> {
        let inner = self.lock();
        let payment = inner.owner_approvals.pending.get(op_id)?.operation.payment.as_ref()?;
        Some(payment.payment_hash.clone())
    }
    /// Console status is observational; it never approves a device operation.
    pub fn pending_owner_approvals(&self) -> Vec<ApprovalView> {
        let mut inner = self.lock();
        inner.owner_approvals.expire(chrono::Utc::now().timestamp());
        Self::pending_approval_views(&inner)
    }
    /// Approve an operation from the approver's own authenticated tunnel.
    pub fn approve_owner_request(
        &self,
        client_id: &str,
        epoch: u64,
        op_id: &str,
        key_id: &str,
        signature: &str,
    ) -> Result<ApprovalView, ApprovalError> {
        self.approve_on(ApprovalChannel::Tunnel, client_id, epoch, op_id, key_id, signature)
    }
    /// Approve this pairing's own `self_approval` operation on the box's local
    /// API: an app on the same machine as its box has no tunnel. Reaching that
    /// API proves nothing, so the enrolled owner key's signature over the exact
    /// operation is what authorizes, with every check of the tunnel route. Only
    /// on a `--local-owner-device` start, never for a pairing that has a tunnel
    /// key, and never for an operation another device must approve.
    pub fn approve_own_request_locally(
        &self,
        client_id: &str,
        epoch: u64,
        op_id: &str,
        key_id: &str,
        signature: &str,
    ) -> Result<ApprovalView, ApprovalError> {
        self.approve_on(ApprovalChannel::Local, client_id, epoch, op_id, key_id, signature)
    }
    /// Authenticates, verifies, writes and consumes under one pairing mutex.
    fn approve_on(
        &self,
        channel: ApprovalChannel,
        client_id: &str,
        epoch: u64,
        op_id: &str,
        key_id: &str,
        signature: &str,
    ) -> Result<ApprovalView, ApprovalError> {
        if channel == ApprovalChannel::Local && !self.local_owner_device {
            return Err(PairingError::LocalApprovalRefused(LOCAL_NEEDS_OWNER_DEVICE_MODE).into());
        }
        self.approval_mode()?;
        let mut inner = self.lock();
        inner.owner_approvals.expire(chrono::Utc::now().timestamp());
        if channel == ApprovalChannel::Local
            && self
                .approval_client(&inner, client_id, epoch)?
                .remote_transport_pubkey
                .is_some()
        {
            return Err(PairingError::LocalApprovalRefused(LOCAL_NEEDS_NOISE).into());
        }
        let approver = self.intent_key(&inner, client_id, epoch, key_id)?;
        let signed_here = channel == ApprovalChannel::Local
            && inner.owner_approvals.pending.get(op_id).is_some_and(|p| {
                p.live(chrono::Utc::now().timestamp())
                    && !p.consumed
                    && p.operation.self_approval
                    && p.operation.client_id == client_id
                    && device::parse_public_key(&approver.public_key).is_ok_and(|key| {
                        device::verify_p256(&key, p.operation.message().as_bytes(), signature).is_ok()
                    })
            });
        if channel == ApprovalChannel::Local && !signed_here {
            // Any program on this machine that got hold of the app's token can
            // send these. They count against the pairing, never against the
            // key, so they cannot use up the owner's own attempts. The general
            // request limit bounds the verification they cost.
            rate(&mut inner.owner_approvals.local_failures, client_id)?;
        } else {
            // Over a tunnel every attempt counts, including bad signatures, so
            // an enrolled key cannot flood verification.
            rate(&mut inner.owner_approvals.approvals, key_id)?;
        }
        // On a box whose approval root is its owner devices, a recent owner
        // key change pauses every device approval.
        self.owner_root_ready(&inner, chrono::Utc::now().timestamp())?;
        let pending = inner
            .owner_approvals
            .pending
            .get(op_id)
            .cloned()
            .ok_or(PairingError::UnknownOperation)?;
        let now = chrono::Utc::now().timestamp();
        inner.owner_approvals.expire(now);
        if !pending.live(now) {
            return Err(PairingError::Expired.into());
        }
        if channel == ApprovalChannel::Local && !pending.operation.self_approval {
            return Err(PairingError::LocalApprovalRefused(LOCAL_NEEDS_SELF_APPROVAL).into());
        }
        // The local route is what carries an approved invite out, and what
        // the app on this machine approves its own payment on.
        if channel == ApprovalChannel::Tunnel
            && (pending.operation.request.is_invite()
                || (pending.operation.self_approval && pending.operation.request.is_payment()))
        {
            return Err(PairingError::LocalApprovalRefused(LOCAL_APP_ONLY).into());
        }
        let by_requester = pending.operation.client_id == client_id;
        if pending.consumed || by_requester != pending.operation.self_approval {
            return Err(PairingError::BadProof.into());
        }
        if pending.operation.self_approval {
            // Checked again now: still the box's only owner device, its own
            // key, and no owner key change in the last three days on any start.
            if !pending.operation.request.self_approvable()
                || self.single_owner_key(&inner).as_deref() != Some(key_id)
            {
                return Err(PairingError::BadProof.into());
            }
            if let Some(until) =
                super::owner_keys::cooldown_until(&inner.file, chrono::Utc::now().timestamp())
            {
                return Err(PairingError::OwnerKeyCooldown { until }.into());
            }
        }
        let op = &pending.operation;
        let requester = self.approval_client(&inner, &op.client_id, op.epoch)?;
        if op.node != inner.identity_fingerprint || op.client_pubkey != requester.client_pubkey {
            return Err(PairingError::BindingMismatch.into());
        }
        device::verify_p256(
            &device::parse_public_key(&approver.public_key)?,
            op.message().as_bytes(),
            signature,
        )?;
        let live_op = self
            .approval_grant(&inner, &op.client_id, op.epoch, now)
            .map(|g| g.op_id.clone());
        if !op.request.is_payment() && !op.request.is_invite() && live_op != op.grant_op {
            return Err(PairingError::BindingMismatch.into());
        }
        match &op.request {
            // Nothing is stored or armed: the caller carries out this one act
            // after the operation is used up below.
            ApprovalRequest::InviteCreate { .. }
            | ApprovalRequest::InviteAccept { .. }
            | ApprovalRequest::InviteCancel { .. } => {}
            ApprovalRequest::PayInvoice { .. } => {
                let terms = op.payment.as_ref().ok_or(PairingError::BadProof)?;
                self.payment_pause(&inner, now)?;
                self.check_payment(&inner.file, terms, now)?;
                let before = inner.file.clone();
                Self::record_payment(
                    &mut inner.file,
                    ApprovedPayment {
                        approval: ApprovalReceipt {
                            operation: op.clone(),
                            approver,
                            signature: signature.into(),
                        },
                        approved_at: now,
                        started: false,
                        sent_height: None,
                        outcome: PaymentState::Unresolved,
                    },
                    now,
                );
                if let Err(e) = self.persist(&mut inner.file) {
                    if matches!(e, PairingError::MaybeSaved(_)) {
                        // The record may be on disk, so the approval is used
                        // up. Nothing is sent; the record is looked up later.
                        Self::consume_approval(&mut inner.owner_approvals, op_id);
                    } else {
                        inner.file = before;
                    }
                    return Err(e.into());
                }
                // Until the attempt is over, nobody takes the missing ledger
                // entry for proof that nothing was sent.
                inner.payments_running.insert(op.op_id.clone());
            }
            ApprovalRequest::BreakerReset {} => {
                let grant = self
                    .approval_grant(&inner, &op.client_id, op.epoch, now)
                    .ok_or(PairingError::UnknownOperation)?;
                let current = BreakerResetTerms::from_grant(grant, now)?;
                if current.resets_last_day >= RESET_PER_DAY {
                    return Err(PairingError::TooManyPending.into());
                }
                let reviewed = op.breaker_reset.as_ref().ok_or(PairingError::BadProof)?;
                if current.state_digest != reviewed.state_digest
                    || current.grant_expires_at != reviewed.grant_expires_at
                {
                    return Err(PairingError::BindingMismatch.into());
                }
                let before = inner.file.clone();
                let budget = inner
                    .file
                    .grants
                    .iter_mut()
                    .find(|g| Some(&g.op_id) == op.grant_op.as_ref())
                    .and_then(|g| g.budget.as_mut())
                    .ok_or(PairingError::UnknownOperation)?;
                budget.reset_breakers();
                budget
                    .device_breaker_resets
                    .retain(|r| r.at > now.saturating_sub(RESET_WINDOW));
                budget.device_breaker_resets.push(DeviceBreakerReset {
                    at: now,
                    approver_key_id: key_id.into(),
                    approval_op_id: op.op_id.clone(),
                });
                if let Err(e) = self.persist(&mut inner.file) {
                    inner.file = before;
                    return Err(e.into());
                }
            }
            ApprovalRequest::SpendGrant { .. } => {
                let terms = op.request.spend_terms_within(&self.spend_bounds())?;
                let budget = GrantBudget::from_terms(&terms);
                let mut grant = SpendGrant {
                    op_id: op.op_id.clone(),
                    client_id: op.client_id.clone(),
                    scopes: vec![Scope::Spend],
                    granted_at: now,
                    expires_at: now + terms.ttl_secs,
                    identity_fingerprint: op.node.clone(),
                    epoch: op.epoch,
                    granted_by: format!("device:{key_id}"),
                    budget: Some(budget),
                    owner_approval: Some(ApprovalReceipt {
                        operation: op.clone(),
                        approver,
                        signature: signature.into(),
                    }),
                    ended: None,
                };
                let before = inner.file.clone();
                inner.file.replace_grants(&mut grant, self.call_continuity);
                inner.file.grants.push(grant);
                if let Err(e) = self.persist(&mut inner.file) {
                    if matches!(e, PairingError::MaybeSaved(_)) {
                        // The new authority may be on disk, so it stays: the
                        // approval that granted it is used up, like on success.
                        Self::consume_approval(&mut inner.owner_approvals, op_id);
                    } else {
                        inner.file = before;
                    }
                    return Err(e.into());
                }
            }
            ApprovalRequest::WeeklyBudget { .. } => {
                let terms = op.request.weekly_terms(&self.spend_bounds())?;
                let allowance_terms = super::allowance::AllowanceTerms {
                    daily_msat: terms.daily_msat,
                    per_call_max_msat: terms.per_call_max_msat,
                    until: now.saturating_add(terms.window_secs),
                    breakers: self.spend_bounds().breakers(),
                };
                allowance_terms
                    .validate(now)
                    .map_err(PairingError::Malformed)?;
                let mut next = super::allowance::StandingAllowance::new(
                    allowance_terms,
                    &format!("device:{key_id}"),
                    None,
                    op.epoch,
                    &op.node,
                    now,
                );
                next.weekly_msat = Some(terms.weekly_msat);
                next.owner_approval = Some(ApprovalReceipt {
                    operation: op.clone(),
                    approver,
                    signature: signature.into(),
                });
                let before = inner.file.clone();
                // New terms keep the ledger: what was spent in the last day
                // still counts against the daily cap. The weekly total starts
                // from this approval.
                match inner.file.allowances.get_mut(&op.client_id) {
                    Some(existing) => existing.replace_terms(next),
                    None => {
                        inner.file.allowances.insert(op.client_id.clone(), next);
                    }
                }
                if let Err(e) = self.persist(&mut inner.file) {
                    if matches!(e, PairingError::MaybeSaved(_)) {
                        // The new authority may be on disk, so it stays: the
                        // approval that granted it is used up, like on success.
                        Self::consume_approval(&mut inner.owner_approvals, op_id);
                    } else {
                        inner.file = before;
                    }
                    return Err(e.into());
                }
            }
            ApprovalRequest::FirstContact {
                recipient,
                max_total_msat,
                budget_msat,
            } => {
                let grant_op = op.grant_op.as_deref().ok_or(BudgetRefusal::NoGrant)?;
                self.grant_first_contact_locked(
                    &mut inner,
                    &op.client_id,
                    grant_op,
                    recipient,
                    *max_total_msat,
                    *budget_msat,
                )?;
                let contact = inner
                    .first_contact
                    .get_mut(&op.client_id)
                    .expect("just issued");
                contact.grant.expires_at = contact.grant.expires_at.min(now + 120);
                contact.grant.granted_by = Some(format!("device:{key_id}"));
                contact.owner_approval = Some(ApprovalReceipt {
                    operation: op.clone(),
                    approver,
                    signature: signature.into(),
                });
            }
        }
        Self::consume_approval(&mut inner.owner_approvals, op_id);
        let pending = inner
            .owner_approvals
            .pending
            .get(op_id)
            .expect("locked operation");
        Ok(pending.view())
    }

    /// One signed approval grants its authority once: whenever that authority
    /// is kept, the approval can't be applied again.
    fn consume_approval(approvals: &mut OwnerApprovals, op_id: &str) {
        if let Some(pending) = approvals.pending.get_mut(op_id) {
            pending.consumed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    struct Fixture {
        _dir: tempfile::TempDir,
        svc: PairingService,
        owner: super::super::PairedClient,
        requester: super::super::PairedClient,
        key: EcdsaKeyPair,
        key_id: String,
    }
    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = konsensus_core::OwnerApprovalKey::from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", &[9;32]).unwrap();
            let svc = PairingService::open(dir.path(), "node-test".into(), true)
                .unwrap()
                .with_owner_approval_key(root.verifying_key());
            let owner = svc
                .create_ticket_remote_pairing(
                    "owner",
                    &hex::encode(
                        ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                            .verifying_key()
                            .to_bytes(),
                    ),
                    &[2; 32],
                )
                .unwrap();
            let requester = svc
                .create_ticket_remote_pairing(
                    "AI read/receive",
                    &hex::encode(
                        ed25519_dalek::SigningKey::from_bytes(&[3; 32])
                            .verifying_key()
                            .to_bytes(),
                    ),
                    &[4; 32],
                )
                .unwrap();
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            let public = hex::encode(key.public_key().as_ref());
            let key_id = device::key_id_for(key.public_key().as_ref());
            // Trusted fixture enrollment; subsequent uses traverse the real intent_key chain.
            svc.lock().file.device_keys.push(DeviceKey {
                key_id: key_id.clone(),
                client_id: owner.client_id.clone(),
                public_key: public.clone(),
                name: "owner".into(),
                registered_at: chrono::Utc::now().timestamp(),
                epoch: owner.epoch,
                client_pubkey: owner.client_pubkey.clone(),
                owner_approval: hex::encode(
                    root.sign(
                        device::owner_approval_message(
                            "node-test",
                            &owner.client_pubkey,
                            owner.epoch,
                            &public,
                        )
                        .as_bytes(),
                    )
                    .to_bytes(),
                ),
                enrolled_by: "console".into(),
            });
            Self {
                _dir: dir,
                svc,
                owner,
                requester,
                key,
                key_id,
            }
        }
        fn revoke_owner(&self, with_pairing: bool) {
            let options = crate::pairing::console::RevokeOptions {
                root: self.key_id.clone(),
                cascade: false,
                with_pairing,
                keep: vec![],
                allow_zero_owner: true,
            };
            let plan = self.svc.console_revoke_devices(&options, None).unwrap();
            self.svc
                .console_revoke_devices(&options, Some(&plan.confirmation))
                .unwrap();
        }
        fn request(&self) -> ApprovalView {
            self.svc
                .request_owner_approval(
                    &self.requester.client_id,
                    self.requester.epoch,
                    ApprovalRequest::SpendGrant {
                        budget_msat: 100_000,
                        per_call_max_msat: Some(10_000),
                        window_secs: 600,
                        recipient: None,
                    },
                )
                .unwrap()
        }
        fn approve(&self, op: &ApprovalView) -> Result<ApprovalView, ApprovalError> {
            let signature = hex::encode(
                self.key
                    .sign(
                        &ring::rand::SystemRandom::new(),
                        op.approval_message.as_bytes(),
                    )
                    .unwrap()
                    .as_ref(),
            );
            self.svc.approve_owner_request(
                &self.owner.client_id,
                self.owner.epoch,
                &op.operation.op_id,
                &self.key_id,
                &signature,
            )
        }
        fn inert(&self) {
            assert!(self.svc.grant_view_for(&self.requester.client_id).is_none());
        }
    }
    #[test]
    fn expired_by_wall_or_monotonic_clock_never_grants() {
        for wall in [true, false] {
            let f = Fixture::new();
            let op = f.request();
            let mut inner = f.svc.lock();
            let pending = inner
                .owner_approvals
                .pending
                .get_mut(&op.operation.op_id)
                .unwrap();
            if wall {
                pending.operation.expires_at = chrono::Utc::now().timestamp();
            } else {
                pending.created = Instant::now() - std::time::Duration::from_secs(301);
            }
            drop(inner);
            assert!(matches!(
                f.approve(&op),
                Err(ApprovalError::Pairing(PairingError::Expired))
            ));
            f.inert();
        }
    }
    /// Whoever read "expired" may rely on it: a clock that jumped ahead and is
    /// set back does not bring the operation back.
    #[test]
    fn expired_is_final_when_the_clock_goes_back() {
        for read in ["status", "discovery", "approve"] {
            let f = Fixture::new();
            let op = f.request();
            let end = op.operation.expires_at;
            let set_end = |at: i64| {
                let mut inner = f.svc.lock();
                let pending = inner.owner_approvals.pending.get_mut(&op.operation.op_id).unwrap();
                pending.operation.expires_at = at;
            };
            let status = || {
                f.svc
                    .owner_approval_status(&f.requester.client_id, f.requester.epoch, &op.operation.op_id)
                    .unwrap()
                    .status
            };
            // The clock is past the end, and somebody looks; then it is not.
            set_end(chrono::Utc::now().timestamp() - 1);
            match read {
                "status" => assert_eq!(status(), "expired"),
                "discovery" => assert!(f.svc.pending_owner_approvals().is_empty()),
                _ => assert!(f.approve(&op).is_err()),
            }
            set_end(end);
            assert_eq!(status(), "expired", "{read}");
            assert!(f.svc.pending_owner_approvals().is_empty());
            assert!(
                matches!(f.approve(&op), Err(ApprovalError::Pairing(PairingError::Expired))),
                "{read}"
            );
            f.inert();
        }
    }
    /// The local route keeps both clocks: an expired self approval is refused
    /// however well it is signed.
    #[test]
    fn an_expired_local_self_approval_never_grants() {
        for wall in [true, false] {
            let mut f = Fixture::new();
            f.svc = f.svc.with_local_owner_device();
            let owner = f.owner.clone();
            {
                let mut inner = f.svc.lock();
                // An app on the box's own machine: no tunnel key.
                for client in &mut inner.file.clients {
                    client.remote_transport_pubkey = None;
                }
                inner.file.owner_keys = Some(super::super::owner_keys::OwnerKeyHistory {
                    keys: [f.key_id.clone()].into(),
                    ..Default::default()
                });
            }
            let ask = || {
                let request = ApprovalRequest::WeeklyBudget {
                    weekly_msat: 1_000_000,
                    daily_msat: None,
                    per_call_max_msat: None,
                    days: None,
                };
                f.svc.request_owner_approval(&owner.client_id, owner.epoch, request).unwrap()
            };
            let approve = |op: &ApprovalView| {
                let rng = ring::rand::SystemRandom::new();
                let signature = f.key.sign(&rng, op.approval_message.as_bytes()).unwrap();
                f.svc.approve_own_request_locally(
                    &owner.client_id,
                    owner.epoch,
                    &op.operation.op_id,
                    &f.key_id,
                    &hex::encode(signature.as_ref()),
                )
            };
            let op = ask();
            assert!(op.operation.self_approval);
            {
                let mut inner = f.svc.lock();
                let pending = inner.owner_approvals.pending.get_mut(&op.operation.op_id).unwrap();
                if wall {
                    pending.operation.expires_at = chrono::Utc::now().timestamp();
                } else {
                    pending.created = Instant::now() - std::time::Duration::from_secs(301);
                }
            }
            assert!(matches!(
                approve(&op),
                Err(ApprovalError::Pairing(PairingError::Expired))
            ));
            assert!(f.svc.allowance_view(&owner.client_id).is_none());
            // The control: the same request in time is approved.
            approve(&ask()).unwrap();
            assert!(f.svc.allowance_view(&owner.client_id).is_some());
        }
    }
    /// On the box's own machine, a self-approved weekly budget and first
    /// contact obey the configured `[spend]` bounds like the tunnel route.
    #[test]
    fn a_local_self_approval_obeys_the_spend_bounds() {
        for raised in [false, true] {
            let mut f = Fixture::new();
            let bounds = if raised {
                SpendBounds::from_sats(Some(6_010), Some(25_000), Some(25_000), Some(12_100)).unwrap()
            } else {
                SpendBounds::default()
            };
            f.svc = f.svc.with_local_owner_device().with_spend_bounds(bounds);
            let owner = f.owner.clone();
            {
                let mut inner = f.svc.lock();
                for client in &mut inner.file.clients {
                    client.remote_transport_pubkey = None;
                }
                inner.file.owner_keys = Some(super::super::owner_keys::OwnerKeyHistory {
                    keys: [f.key_id.clone()].into(),
                    ..Default::default()
                });
            }
            let ask = |per_call: u64| {
                f.svc.request_owner_approval(
                    &owner.client_id,
                    owner.epoch,
                    ApprovalRequest::WeeklyBudget {
                        weekly_msat: 25_000_000,
                        daily_msat: None,
                        per_call_max_msat: Some(per_call),
                        days: None,
                    },
                )
            };
            // Above the per-payment bound in effect: no operation to sign.
            assert!(matches!(ask(6_011_000), Err(PairingError::Malformed(_))), "raised={raised}");
            // The first-contact cap stays 100 sats whatever the bounds.
            assert!(matches!(
                f.svc.request_owner_approval(
                    &owner.client_id,
                    owner.epoch,
                    ApprovalRequest::FirstContact {
                        recipient: "ab".repeat(32),
                        max_total_msat: 100_001,
                        budget_msat: None,
                    },
                ),
                Err(PairingError::Malformed(_))
            ));
            if !raised {
                assert!(matches!(ask(6_010_000), Err(PairingError::Malformed(_))));
                continue;
            }
            let op = ask(6_010_000).unwrap();
            assert!(op.operation.self_approval);
            let rng = ring::rand::SystemRandom::new();
            let signature = f.key.sign(&rng, op.approval_message.as_bytes()).unwrap();
            f.svc
                .approve_own_request_locally(
                    &owner.client_id,
                    owner.epoch,
                    &op.operation.op_id,
                    &f.key_id,
                    &hex::encode(signature.as_ref()),
                )
                .unwrap();
            let allowance = f.svc.lock().file.allowances[&owner.client_id].clone();
            assert_eq!(allowance.weekly_msat, Some(25_000_000));
            assert_eq!(allowance.terms.per_call_max_msat, 6_010_000);
            assert_eq!(allowance.terms.breakers.max_msat_per_10_minutes, 12_100_000);
            assert!(f.svc.allowance_view(&owner.client_id).is_some(), "it verifies");
        }
    }
    #[test]
    fn changed_pending_terms_node_requester_epoch_and_owner_attestation_refused() {
        for change in 0..5 {
            let f = Fixture::new();
            let op = f.request();
            let mut inner = f.svc.lock();
            match change {
                0 => {
                    inner
                        .owner_approvals
                        .pending
                        .get_mut(&op.operation.op_id)
                        .unwrap()
                        .operation
                        .request = ApprovalRequest::SpendGrant {
                        budget_msat: 99999,
                        per_call_max_msat: Some(10000),
                        window_secs: 600,
                        recipient: None,
                    }
                }
                1 => inner.identity_fingerprint = "other-node".into(),
                2 => {
                    inner
                        .file
                        .clients
                        .iter_mut()
                        .find(|c| c.client_id == f.requester.client_id)
                        .unwrap()
                        .epoch += 1
                }
                3 => inner.file.device_keys[0].owner_approval = "00".repeat(64),
                _ => {
                    inner
                        .file
                        .clients
                        .iter_mut()
                        .find(|c| c.client_id == f.requester.client_id)
                        .unwrap()
                        .client_pubkey = "00".repeat(32)
                }
            }
            drop(inner);
            assert!(f.approve(&op).is_err());
            f.inert();
        }
    }
    #[test]
    fn failed_persistence_rolls_back_and_keeps_request_unconsumed() {
        let f = Fixture::new();
        let op = f.request();
        // persist() uses the service's path; make its parent unwritable by shape, not permissions.
        let parent = f.svc.dir().to_path_buf();
        let backup = parent.with_extension("backup");
        std::fs::rename(&parent, &backup).unwrap();
        std::fs::write(&parent, b"not a directory").unwrap();
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::Io(_)))
        ));
        f.inert();
        assert_eq!(
            f.svc
                .owner_approval_status(
                    &f.requester.client_id,
                    f.requester.epoch,
                    &op.operation.op_id
                )
                .unwrap()
                .status,
            "pending"
        );
        std::fs::remove_file(&parent).unwrap();
        std::fs::rename(&backup, &parent).unwrap();
        f.approve(&op).unwrap();
    }
    #[test]
    fn requests_and_approver_attempts_have_independent_hourly_limits() {
        let f = Fixture::new();
        for _ in 0..30 {
            let op = f.request();
            f.approve(&op).unwrap();
        }
        assert!(matches!(
            f.svc.request_owner_approval(
                &f.requester.client_id,
                f.requester.epoch,
                ApprovalRequest::SpendGrant {
                    budget_msat: 100,
                    per_call_max_msat: Some(100),
                    window_secs: 60,
                    recipient: None
                }
            ),
            Err(PairingError::TooManyPending)
        ));
        let f = Fixture::new();
        let op = f.request();
        for _ in 0..30 {
            assert!(f
                .svc
                .approve_owner_request(
                    &f.owner.client_id,
                    f.owner.epoch,
                    &op.operation.op_id,
                    &f.key_id,
                    "00"
                )
                .is_err());
        }
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::TooManyPending))
        ));
        f.inert();
    }
    #[test]
    fn first_contact_rechecks_remaining_and_recipient_caps_at_approval() {
        for recipient_cap in [false, true] {
            let f = Fixture::new();
            let spend = f.request();
            f.approve(&spend).unwrap();
            let recipient = "aa".repeat(32);
            let op = f
                .svc
                .request_owner_approval(
                    &f.requester.client_id,
                    f.requester.epoch,
                    ApprovalRequest::FirstContact {
                        recipient: recipient.clone(),
                        max_total_msat: 1000,
                        budget_msat: None,
                    },
                )
                .unwrap();
            let mut inner = f.svc.lock();
            let budget = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            if recipient_cap {
                budget.per_recipient_msat.insert(recipient.clone(), 500);
            } else {
                budget.used_msat = 99_500;
            }
            drop(inner);
            let refusal = f.approve(&op).unwrap_err();
            assert!(if recipient_cap {
                matches!(
                    refusal,
                    ApprovalError::Budget(BudgetRefusal::Recipient {
                        remaining_msat: 500,
                        ..
                    })
                )
            } else {
                matches!(
                    refusal,
                    ApprovalError::Budget(BudgetRefusal::Total {
                        remaining_msat: 500
                    })
                )
            });
            assert!(f
                .svc
                .take_first_contact(&f.requester.client_id, f.requester.epoch, &recipient)
                .is_none());
            assert_eq!(
                f.svc
                    .owner_approval_status(
                        &f.requester.client_id,
                        f.requester.epoch,
                        &op.operation.op_id
                    )
                    .unwrap()
                    .status,
                "pending"
            );
        }
    }
    #[test]
    fn disabled_mode_and_revoked_approver_pairing_cannot_approve() {
        for mode in [false, true] {
            let mut f = Fixture::new();
            let op = f.request();
            if mode {
                f.svc.owner_control_enabled = false;
            } else {
                f.revoke_owner(true);
            }
            assert!(f.approve(&op).is_err());
            f.inert();
        }
    }
    #[test]
    fn concurrent_approval_consumes_exactly_once() {
        let f = Fixture::new();
        let op = f.request();
        std::thread::scope(|s| {
            let a = s.spawn(|| f.approve(&op));
            let b = s.spawn(|| f.approve(&op));
            assert_eq!(
                usize::from(a.join().unwrap().is_ok()) + usize::from(b.join().unwrap().is_ok()),
                1
            );
        });
        assert_eq!(
            f.svc
                .lock()
                .file
                .grants
                .iter()
                .filter(|g| g.client_id == f.requester.client_id)
                .count(),
            1
        );
    }
    #[test]
    fn receipt_cannot_forge_a_distinct_approver_identity_for_self_approval() {
        let f = Fixture::new();
        let op = f.request();
        f.approve(&op).unwrap();
        let mut grant = f.svc.lock().file.grants.last().unwrap().clone();
        grant.client_id = f.owner.client_id.clone();
        grant.epoch = f.owner.epoch;
        let receipt = grant.owner_approval.as_mut().unwrap();
        receipt.operation.client_id = f.owner.client_id.clone();
        receipt.operation.client_pubkey = f.owner.client_pubkey.clone();
        receipt.operation.epoch = f.owner.epoch;
        receipt.approver.client_id = "forged-other-client".into();
        receipt.signature = hex::encode(
            f.key
                .sign(
                    &ring::rand::SystemRandom::new(),
                    receipt.operation.message().as_bytes(),
                )
                .unwrap()
                .as_ref(),
        );
        assert!(!f.svc.permits_spend_grant(&f.svc.lock(), &grant));
    }
    #[test]
    fn signed_spend_receipt_rejects_larger_budget_and_lifetime() {
        let f = Fixture::new();
        let op = f.request();
        f.approve(&op).unwrap();
        let mut grant = f.svc.lock().file.grants.last().unwrap().clone();
        assert!(f.svc.permits_spend_grant(&f.svc.lock(), &grant));
        grant.budget.as_mut().unwrap().budget_msat += 1;
        assert!(!f.svc.permits_spend_grant(&f.svc.lock(), &grant));
        grant.budget.as_mut().unwrap().budget_msat -= 1;
        grant.expires_at += 1;
        assert!(!f.svc.permits_spend_grant(&f.svc.lock(), &grant));
    }
    impl Fixture {
        fn paused(&self) {
            let grant = self.request();
            self.approve(&grant).unwrap();
            self.trip();
        }
        fn trip(&self) {
            let mut inner = self.svc.lock();
            let budget = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            for _ in 0..5 {
                budget.record_outcome(100, 0, chrono::Utc::now().timestamp());
            }
        }
        fn reset_request(&self) -> ApprovalView {
            self.svc
                .request_owner_approval(
                    &self.requester.client_id,
                    self.requester.epoch,
                    serde_json::from_str(r#"{"kind":"breaker_reset","terms":{}}"#).unwrap(),
                )
                .unwrap()
        }
        fn budget(&self) -> GrantBudget {
            self.svc
                .lock()
                .file
                .grants
                .last()
                .unwrap()
                .budget
                .clone()
                .unwrap()
        }
    }

    #[test]
    fn breaker_reset_preserves_accounting_and_consumes_once() {
        let f = Fixture::new();
        f.paused();
        {
            let mut inner = f.svc.lock();
            let b = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            b.used_msat = 1200;
            b.used_by_recipient.insert("aa".repeat(32), 1200);
            b.pending
                .insert("unknown".into(), [("aa".repeat(32), 200)].into());
            b.payment_ids.insert("paid-once".into());
        }
        let before = f.budget();
        let op = f.reset_request();
        assert!(op.approval_message.contains("kind:breaker_reset"));
        assert!(op.approval_message.contains("remaining_msat:98800"));
        assert!(op.approval_message.contains("consecutive_failures:5"));
        assert!(op.approval_message.contains("tripped:grant_paused"));
        assert_eq!(f.approve(&op).unwrap().status, "consumed");
        let after = f.budget();
        assert!(!after.is_paused());
        assert_eq!(after.used_msat, before.used_msat);
        assert_eq!(after.used_by_recipient, before.used_by_recipient);
        assert_eq!(after.pending, before.pending);
        assert_eq!(after.payment_ids, before.payment_ids);
        assert_eq!(after.breakers, before.breakers);
        let mut expected = before;
        expected.reset_breakers();
        expected.device_breaker_resets = after.device_breaker_resets.clone();
        assert_eq!(after, expected);
        {
            let inner = f.svc.lock();
            assert!(f.svc.permits_spend_grant(&inner, inner.file.grants.last().unwrap()));
        }
        assert!(f.approve(&op).is_err());
    }

    #[test]
    fn breaker_reset_refuses_expired_tampered_revoked_self_and_unenrolled() {
        for case in 0..8 {
            let f = Fixture::new();
            f.paused();
            let mut op = f.reset_request();
            let before = f.budget();
            match case {
                0 => {
                    f.svc
                        .lock()
                        .owner_approvals
                        .pending
                        .get_mut(&op.operation.op_id)
                        .unwrap()
                        .created = Instant::now() - std::time::Duration::from_secs(301);
                }
                1 => {
                    op.approval_message = op
                        .approval_message
                        .replace("remaining_msat:100000", "remaining_msat:99999");
                }
                2 => {
                    f.revoke_owner(false);
                }
                3 => {
                    f.svc
                        .lock()
                        .file
                        .clients
                        .iter_mut()
                        .find(|c| c.client_id == f.owner.client_id)
                        .unwrap()
                        .epoch += 1;
                }
                4 => {
                    f.revoke_owner(true);
                }
                5 => {
                    f.svc
                        .lock()
                        .owner_approvals
                        .pending
                        .get_mut(&op.operation.op_id)
                        .unwrap()
                        .operation
                        .expires_at = chrono::Utc::now().timestamp();
                }
                6 => {
                    f.svc.lock().file.device_keys.clear();
                }
                _ => {
                    // A real enrolled key cannot approve a reset of its own pairing.
                    let mut inner = f.svc.lock();
                    let grant = inner.file.grants.last_mut().unwrap();
                    grant.client_id = f.owner.client_id.clone();
                    grant.epoch = f.owner.epoch;
                    grant.owner_approval = None;
                    grant.granted_by = "cli".into();
                    drop(inner);
                    op = f
                        .svc
                        .request_owner_approval(
                            &f.owner.client_id,
                            f.owner.epoch,
                            serde_json::from_str(r#"{"kind":"breaker_reset","terms":{}}"#).unwrap(),
                        )
                        .unwrap();
                }
            }
            assert!(f.approve(&op).is_err(), "case {case}");
            assert_eq!(f.budget(), before, "case {case}");
        }
        // AI/read-only pairing cannot borrow another device's enrolled key.
        let f = Fixture::new();
        f.paused();
        let op = f.reset_request();
        assert!(f
            .svc
            .approve_owner_request(
                &f.requester.client_id,
                f.requester.epoch,
                &op.operation.op_id,
                &f.key_id,
                "00"
            )
            .is_err());
        assert!(f.budget().is_paused());
    }

    #[test]
    fn breaker_reset_limit_is_per_grant_durable_and_console_is_unchanged() {
        let f = Fixture::new();
        f.paused();
        for _ in 0..3 {
            let op = f.reset_request();
            f.approve(&op).unwrap();
            f.trip();
        }
        let op = f.reset_request();
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::TooManyPending))
        ));
        assert!(f.budget().is_paused());
        // Loading the durable meter must retain the limit.
        let disk = f.svc.reload_from_disk().unwrap();
        f.svc.lock().file = disk;
        f.trip();
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::TooManyPending))
        ));
        let grant_op = f.svc.lock().file.grants.last().unwrap().op_id.clone();
        f.svc
            .reset_grant_breakers(&f.requester.client_id, &grant_op)
            .unwrap();
        assert!(!f.budget().is_paused());
    }

    #[test]
    fn breaker_reset_handles_rate_and_velocity_refusals_and_rejects_stale_snapshot() {
        use crate::spend_budget::Charge;
        for reason in ["rate_limit_minute", "rate_limit_hour", "velocity_limit"] {
            let f = Fixture::new();
            f.paused();
            {
                let mut inner = f.svc.lock();
                let g = inner.file.grants.last_mut().unwrap();
                g.owner_approval = None;
                g.granted_by = "cli".into();
                let b = g.budget.as_mut().unwrap();
                b.reset_breakers();
                match reason {
                    "rate_limit_minute" => b.breakers.max_payments_per_minute = 1,
                    "rate_limit_hour" => b.breakers.max_payments_per_hour = 1,
                    _ => b.breakers.max_msat_per_10_minutes = 150,
                }
            }
            let charge = || {
                vec![Charge {
                    recipient: "aa".repeat(32),
                    amount_msat: 100,
                }]
            };
            let reservation = f
                .svc
                .reserve_spend(&f.requester.client_id, f.requester.epoch, charge())
                .unwrap();
            f.svc.resolve_spend(&reservation, &"aa".repeat(32), 100);
            assert_eq!(
                f.svc
                    .reserve_spend(&f.requester.client_id, f.requester.epoch, charge())
                    .unwrap_err()
                    .reason(),
                reason
            );
            let durable = f.svc.reload_from_disk().unwrap();
            assert_eq!(
                durable
                    .grants
                    .last()
                    .unwrap()
                    .budget
                    .as_ref()
                    .unwrap()
                    .reset_reasons(chrono::Utc::now().timestamp()),
                vec![reason.to_string()]
            );
            let op = f.reset_request();
            assert!(op.approval_message.contains(&format!("tripped:{reason}")));
            let stale = f.reset_request();
            f.approve(&op).unwrap();
            assert!(f.approve(&stale).is_err());
            assert_eq!(f.budget().used_msat, 100);
            f.svc
                .reserve_spend(&f.requester.client_id, f.requester.epoch, charge())
                .unwrap();
        }
    }

    #[test]
    fn breaker_reset_changed_accounting_or_failed_write_never_clears_pause() {
        let f = Fixture::new();
        f.paused();
        let op = f.reset_request();
        f.svc
            .lock()
            .file
            .grants
            .last_mut()
            .unwrap()
            .budget
            .as_mut()
            .unwrap()
            .used_msat += 1;
        assert!(f.approve(&op).is_err());
        let op = f.reset_request();
        let before = f.budget();
        let parent = f.svc.dir().to_path_buf();
        let backup = parent.with_extension("reset-backup");
        std::fs::rename(&parent, &backup).unwrap();
        std::fs::write(&parent, b"not a directory").unwrap();
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::Io(_)))
        ));
        assert_eq!(f.budget(), before);
        assert_eq!(
            f.svc
                .owner_approval_status(
                    &f.requester.client_id,
                    f.requester.epoch,
                    &op.operation.op_id
                )
                .unwrap()
                .status,
            "pending"
        );
        std::fs::remove_file(&parent).unwrap();
        std::fs::rename(&backup, &parent).unwrap();
        f.approve(&op).unwrap();
    }

    #[test]
    fn breaker_reset_console_reset_invalidates_prior_approval_even_if_counters_repeat() {
        let f = Fixture::new();
        f.paused();
        let op = f.reset_request();
        let grant_op = f.svc.lock().file.grants.last().unwrap().op_id.clone();
        f.svc
            .reset_grant_breakers(&f.requester.client_id, &grant_op)
            .unwrap();
        f.trip();
        assert!(f.approve(&op).is_err());
        assert!(f.budget().is_paused());
    }

    #[test]
    fn breaker_reset_daily_limit_boundary_clock_rollback_and_parallel_approvals() {
        let f = Fixture::new();
        f.paused();
        let now = chrono::Utc::now().timestamp();
        {
            let mut inner = f.svc.lock();
            let b = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            b.device_breaker_resets = (0..3)
                .map(|_| DeviceBreakerReset {
                    at: now + 60,
                    approver_key_id: f.key_id.clone(),
                    approval_op_id: "earlier".into(),
                })
                .collect();
        }
        let op = f.reset_request();
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Pairing(PairingError::TooManyPending))
        ));
        {
            let mut inner = f.svc.lock();
            for reset in &mut inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap()
                .device_breaker_resets
            {
                reset.at = now - RESET_WINDOW;
            }
        }
        let a = f.reset_request();
        let b = f.reset_request();
        std::thread::scope(|s| {
            let a = s.spawn(|| f.approve(&a));
            let b = s.spawn(|| f.approve(&b));
            assert_eq!(
                usize::from(a.join().unwrap().is_ok()) + usize::from(b.join().unwrap().is_ok()),
                1
            );
        });
        assert_eq!(f.budget().device_breaker_resets.len(), 1);
    }
    #[test]
    fn breaker_reset_requires_unchanged_live_grant_and_strict_empty_terms() {
        for field in [
            "grant_op",
            "budget_msat",
            "remaining_msat",
            "tripped",
            "client_id",
        ] {
            let body = serde_json::json!({"kind":"breaker_reset","terms":{field: "forged"}});
            assert!(serde_json::from_value::<ApprovalRequest>(body).is_err());
        }
        for change in 0..5 {
            let f = Fixture::new();
            let reset = || {
                f.svc.request_owner_approval(
                    &f.requester.client_id,
                    f.requester.epoch,
                    ApprovalRequest::BreakerReset {},
                )
            };
            assert!(reset().is_err());
            let spend = f.request();
            f.approve(&spend).unwrap();
            assert!(reset().is_err());
            f.trip();
            let op = f.reset_request();
            match change {
                0 => {
                    f.svc.revoke(&f.requester.client_id).unwrap();
                }
                1 => {
                    f.svc.bump_epoch(&f.requester.client_id).unwrap();
                }
                2 => {
                    f.svc.lock().file.grants.last_mut().unwrap().expires_at =
                        chrono::Utc::now().timestamp();
                }
                3 => {
                    let new = f.request();
                    f.approve(&new).unwrap();
                }
                _ => {
                    f.svc.lock().identity_fingerprint = "changed-node".into();
                }
            }
            assert!(f.approve(&op).is_err(), "change {change}");
        }
    }

    #[test]
    fn breaker_reset_v6_defaults_and_current_persistence_retain_security_state() {
        let f = Fixture::new();
        f.paused();
        let mut old = serde_json::to_value(f.svc.lock().file.clone()).unwrap();
        old["version"] = serde_json::json!(6);
        let budget = old["grants"][0]["budget"].as_object_mut().unwrap();
        budget.remove("device_breaker_resets");
        budget.remove("breaker_reset_generation");
        let old: super::super::PairingFile = serde_json::from_value(old).unwrap();
        assert!(old.grants[0]
            .budget
            .as_ref()
            .unwrap()
            .device_breaker_resets
            .is_empty());
        f.svc.lock().file = old;
        let op = f.reset_request();
        f.approve(&op).unwrap();
        let disk = f.svc.reload_from_disk().unwrap();
        assert_eq!(disk.version, super::super::PAIRING_FILE_VERSION);
        let b = disk.grants[0].budget.as_ref().unwrap();
        assert_eq!(b.device_breaker_resets.len(), 1);
        assert_eq!(b.breaker_reset_generation, 1);
        assert_eq!(b.device_breaker_resets[0].approver_key_id, f.key_id);
        assert_eq!(
            b.device_breaker_resets[0].approval_op_id,
            op.operation.op_id
        );
    }
    #[test]
    fn breaker_reset_repeated_refusal_does_not_invalidate_reviewed_snapshot() {
        let f = Fixture::new();
        f.paused();
        let now = chrono::Utc::now().timestamp();
        {
            let mut inner = f.svc.lock();
            let b = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            assert!(b.record_breaker_refusal(&BudgetRefusal::RateLimitMinute, now));
        }
        let op = f.reset_request();
        {
            let mut inner = f.svc.lock();
            let b = inner
                .file
                .grants
                .last_mut()
                .unwrap()
                .budget
                .as_mut()
                .unwrap();
            assert!(!b.record_breaker_refusal(&BudgetRefusal::RateLimitMinute, now + 1));
        }
        f.approve(&op).unwrap();
    }
}
