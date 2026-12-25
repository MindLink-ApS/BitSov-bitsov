//! `POST /api/v1/messages/compose` — compose, encrypt, pay, and send a message.
//!
//! The node handles the full pipeline: E2EE encryption via Double Ratchet,
//! Lightning payment proof creation (keysend or invoice-request fallback),
//! envelope construction, Ed25519 signing, storage, and delivery.
//!
//! This is the primary endpoint for the frontend. Plaintext only exists in RAM
//! on the user's own node — it is encrypted before storage or transport
//! (Principle 4: data sovereignty).

use crate::metered::{Debit, MeteredSpend};
use crate::spend_budget::Charge;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

use konsensus_core::traits::lightning::{
    LightningError, LightningProvider, PaymentDetails, PaymentDirection, PaymentStatus,
};
use konsensus_core::types::{MessageId, NodeId, Recipient};
use konsensus_crypto::ratchet_message_to_bytes;
use konsensus_message::wire::{Frame, InvoicePayeeBinding};

use crate::audit::events;
use crate::error::{ApiError, ObservedTip};
use crate::handlers::payments::once;
use crate::handlers::utils::generate_valid_proof;
use crate::invoice_refusal;
use crate::membrane::InvoicePayeeRefusal;
use crate::state::{AppState, InvoiceRequestOutcome, InvoiceResponseData, PeerLightningKey};
use konsensus_core::lightning_binding::{
    REASON_CONTACT_MUST_UPDATE, REASON_DESTINATION_MISMATCH, REASON_NO_BINDING,
};

/// Request to compose and send a message (node handles encryption + payment).
///
/// This is the primary endpoint for the frontend. The plaintext only exists
/// in RAM on the user's own node — it is encrypted before storage or transport.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRequest {
    /// Signed offer principal; public compose bodies cannot supply this ceiling.
    #[serde(skip)]
    pub(crate) principal_ceiling_msat: Option<u64>,
    /// Client-generated UUIDv4; omitted ids are generated and returned by the node.
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub wait_ack_ms: Option<u64>,
    #[serde(default)]
    pub max_routing_fee_msat: Option<u64>,
    /// Kind-400 consent ceiling for a payable 60-second block.
    #[serde(default)]
    pub max_block_msat: Option<u64>,
    /// Kind-400 consent ceiling for the complete block hold, including fees.
    #[serde(default)]
    pub max_hold_msat: Option<u64>,
    /// Kind-400 consent ceiling for the block hold plus its closing reserve.
    #[serde(default)]
    pub max_total_hold_msat: Option<u64>,
    #[serde(default)]
    pub max_total_msat: Option<u64>,
    #[serde(default)]
    pub max_recipient_msat: Option<std::collections::HashMap<String, u64>>,
    /// Recipient node ID (hex) or room ID (UUID when `is_room` is true).
    pub recipient: String,
    /// Whether the recipient is a room (true) or node (false).
    #[serde(default)]
    pub is_room: bool,
    /// Message kind (u16 from kind taxonomy).
    pub kind: u16,
    /// Plaintext message content (will be E2EE encrypted by the node).
    pub plaintext: String,
    /// Optional references to other messages (for threading/replies).
    #[serde(default)]
    pub references: Vec<String>,
    /// Opt in to sender-held delivery (`message_held_delivery_v1`): when the
    /// contact is offline, seal the message now, keep it unpaid on this node
    /// and pay and deliver it once the contact is reachable again.
    #[serde(default)]
    pub deliver_when_reachable: bool,
    /// The owner's explicit request to buy admission again for a paid message
    /// waiting for admission although this contact's re-admissions in the
    /// last hour are spent. Honoured only for the owner's own session: a
    /// metered caller (paired app, AI peer, grant) with it buys nothing. No
    /// caller, owner included, passes the per-contact limit without it.
    #[serde(default)]
    pub readmit_after_cap: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ComposePolicy {
    pub allow_initial_admission: bool,
    pub allow_readmission: bool,
}

impl ComposePolicy {
    /// Whether a send of `kind` may buy admission again, before it is paid or
    /// after. A porch read never pays an entry fee nobody agreed to, and a call
    /// block pays its minute only.
    pub(super) fn may_readmit(self, kind: u16) -> bool {
        self.allow_readmission
            && !konsensus_core::kind::is_porch_kind(kind)
            && kind != konsensus_core::kind::KIND_CALL_BLOCK
    }
}

impl Default for ComposePolicy {
    fn default() -> Self {
        Self {
            allow_initial_admission: true,
            allow_readmission: true,
        }
    }
}

/// The fields of a [`ComposeResponse`] a caller without `wallet_read` gets:
/// the operation and its delivery, no amount, fee, hash or price.
const COMPOSE_FIELDS_WITHOUT_WALLET: &[&str] =
    &["operation_id", "state", "accepted", "retry_allowed", "message_id", "delivered", "held_until"];

/// The fields of each member outcome a caller without `wallet_read` gets.
const MEMBER_FIELDS_WITHOUT_WALLET: &[&str] = &["recipient", "status", "message_id", "code"];

/// Response after composing and sending a message.
#[derive(Serialize)]
pub struct ComposeResponse {
    pub operation_id: Option<String>,
    pub state: String,
    pub accepted: bool,
    pub payment_hash: Option<String>,
    pub retry_allowed: bool,
    /// Sum of approved routing ceilings for this call.
    pub max_routing_fee_msat: u64,
    /// Actual aggregate LDK routing fee; omitted unless every component is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_paid_msat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_outcomes: Option<Vec<MemberPaymentOutcome>>,
    /// The message ID assigned to this envelope.
    pub message_id: String,
    /// Whether the message was delivered to a connected peer.
    pub delivered: bool,
    /// Settled principal plus reserved principal for unknown room members.
    pub amount_msat: u64,
    /// Admission paid again during this send because a reconnect left the
    /// recipient's connection unpaid, msat. Not part of `amount_msat`: a paired
    /// caller's confirmed cap covers the message, and the contact's budget in
    /// the grant bounds this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readmission_msat: Option<u64>,
    /// Deadline (unix ms) of a sender-held operation; absent for other sends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_until: Option<i64>,
    /// Why a message paid for (`amount_msat`) was never delivered, when that
    /// is final: e.g. `price_changed`. Its message is never paid again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paid_not_delivered: Option<String>,
    /// Whether money left this node for this send, proven from its settled
    /// amounts, never from a state name (a final refusal is stored as
    /// `failed_paid` even for a free or privileged send). `true`: some was
    /// settled (message, admission or readmission). `false`: settlement is
    /// finished and nothing was settled. `null`: not proven either way (a
    /// payment still in flight or unresolved); a reader shows neither.
    pub paid: Option<bool>,
}

/// One room recipient's payment result. Unknown is never retry permission.
#[derive(Serialize)]
pub struct MemberPaymentOutcome {
    pub recipient: String,
    pub status: &'static str,
    /// Settled principal, or the full reserved principal when status is unknown.
    pub amount_msat: u64,
    pub message_id: Option<String>,
    pub reason: Option<String>,
    /// Stable code for a member skipped before any quote (bound rooms), or
    /// refused because its session cannot send yet (`session_handover`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
}

impl ComposeResponse {
    /// This receipt as a caller with `scopes` may see it. Without
    /// `wallet_read` it is built from an allowed set of fields
    /// ([`COMPOSE_FIELDS_WITHOUT_WALLET`], and per member
    /// [`MEMBER_FIELDS_WITHOUT_WALLET`]), so a money field added later stays
    /// hidden by default. An owner's output is unchanged.
    pub fn view_for(&self, scopes: &[crate::auth::Scope]) -> serde_json::Value {
        let full = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if scopes.contains(&crate::auth::Scope::WalletRead) {
            return full;
        }
        let keep = |value: &serde_json::Value, allowed: &[&str]| -> serde_json::Value {
            let mut out = serde_json::Map::new();
            if let Some(map) = value.as_object() {
                for key in allowed {
                    if let Some(v) = map.get(*key) {
                        out.insert((*key).to_string(), v.clone());
                    }
                }
            }
            serde_json::Value::Object(out)
        };
        let mut view = keep(&full, COMPOSE_FIELDS_WITHOUT_WALLET);
        if let Some(members) = full.get("member_outcomes").and_then(|m| m.as_array()) {
            view["member_outcomes"] =
                serde_json::Value::Array(members.iter().map(|m| keep(m, MEMBER_FIELDS_WITHOUT_WALLET)).collect());
        }
        view
    }
}

#[cfg(test)]
mod compose_view_tests {
    use super::*;
    use crate::auth::Scope;

    fn populated() -> ComposeResponse {
        ComposeResponse {
            operation_id: Some("op".into()),
            state: "acked".into(),
            accepted: true,
            payment_hash: Some("ab".repeat(32)),
            retry_allowed: false,
            max_routing_fee_msat: 1000,
            fee_paid_msat: Some(400),
            member_outcomes: Some(vec![MemberPaymentOutcome {
                recipient: "cd".repeat(32),
                status: "settled",
                amount_msat: 1000,
                message_id: Some("m".into()),
                reason: Some("Payment settled but message storage failed".into()),
                code: None,
            }]),
            message_id: "m".into(),
            delivered: true,
            amount_msat: 1000,
            readmission_msat: Some(50),
            held_until: Some(7),
            paid_not_delivered: Some("price_changed".into()),
            paid: Some(true),
        }
    }

    #[test]
    fn a_receipt_without_wallet_read_carries_only_the_allowed_fields() {
        let view = populated().view_for(&[Scope::Read, Scope::MessagesRead, Scope::Receive]);
        let mut keys: Vec<&str> = view.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want: Vec<&str> = COMPOSE_FIELDS_WITHOUT_WALLET.to_vec();
        want.push("member_outcomes");
        want.sort_unstable();
        assert_eq!(keys, want, "{view}");
        let member = view["member_outcomes"][0].as_object().unwrap();
        let mut member_keys: Vec<&str> = member.keys().map(String::as_str).collect();
        member_keys.sort_unstable();
        assert_eq!(member_keys, ["message_id", "recipient", "status"], "{view}");
        let text = view.to_string();
        for money in ["amount_msat", "fee_paid_msat", "payment_hash", "readmission_msat", "max_routing_fee_msat", "paid_not_delivered", "reason"] {
            assert!(!text.contains(money), "{money} in {text}");
        }
        assert!(view.get("paid").is_none(), "whether a payment settled is wallet information: {view}");
    }

    #[test]
    fn an_owner_receipt_is_unchanged() {
        let full = populated();
        assert_eq!(full.view_for(&Scope::all()), serde_json::to_value(&full).unwrap());
    }
}

/// The peer's fresh price for `kind` at `height`. Without one, the peer is
/// asked (`PriceQuery`) and its answer is the price.
///
/// This node's own tariff is never a peer's quote when it would pay anything:
/// a payment below the peer's price is refused by the peer's gate, and a
/// keysend settles before that gate runs, so the money would be lost. With no
/// answer the send fails `409 peer_price_unknown` and nothing is paid. Only a
/// kind this node prices at zero keeps its own (free) quote: it pays nothing.
///
/// `first_contact`: there is no session, so the target's admission quote
/// replaces this price before the message is paid (`first_contact_admission`).
/// A stranger answers no `PriceQuery` before admission; its own tariff is only
/// a placeholder for the cap checks there.
async fn peer_price(state: &AppState, peer: &NodeId, kind: u16, height: u64, first_contact: bool) -> Result<u64, ApiError> {
    if let Some(price) = state.peer_prices.get_fresh_discounted_peer_price(peer, kind, height, MAX_PRICE_AGE).await {
        return Ok(price);
    }
    let own = state.pricing.get_price_msat(kind).await.map_err(crate::error::pricing_error)?;
    // Height zero is `quoted_price`'s free check before any tip is read: a
    // price to pay is always quoted again at an observed tip, so nothing is
    // asked (or paid) at height zero.
    if first_contact || super::caps::payable(own) == 0 || height == 0 {
        return Ok(own);
    }
    // An offline contact cannot be asked, nor paid (`create_metered_payment_proof`
    // refuses the same way): say so rather than that its price is unknown.
    if !state.transport.is_connected(peer).await {
        return Err(ApiError::BadRequest(
            "Recipient is offline. The message was not sent; try again when they are online.".into(),
        ));
    }
    crate::calls::ask_peer_price(state, peer, kind, Some(height), &peer_price_unknown).await
}

/// The recipient's price for this send is not known here; nothing was paid.
fn peer_price_unknown() -> ApiError {
    ApiError::Conflict(
        "their node did not tell us its current price for this message, so nothing was paid; \
         try again shortly"
            .into(),
    )
    .with_reason(REASON_PEER_PRICE_UNKNOWN)
}

/// A paid send whose recipient's price is not known here: nothing was paid.
pub const REASON_PEER_PRICE_UNKNOWN: &str = "peer_price_unknown";

/// A send priced as a first contact (this node's own tariff, a placeholder for
/// the target's admission quote) found a session before it paid, so the
/// admission that would have repriced it did not run. Paying the placeholder
/// could pay less than the target's price, refused after a keysend settles:
/// refuse before paying instead.
fn placeholder_met_session(price_msat: u64) -> Result<(), ApiError> {
    if super::caps::payable(price_msat) == 0 {
        return Ok(());
    }
    Err(ApiError::Conflict(
        "their node connected while this message was being priced, so its price is not \
         known yet and nothing was paid; send it again"
            .into(),
    )
    .with_reason(REASON_PEER_PRICE_UNKNOWN))
}

/// An established zero-price conversation needs no tip or money-ready wallet.
/// Any price to pay is quoted again against this send's observed tip.
///
/// `first_contact` is the caller's one reading of "no session": the price is
/// then only a placeholder for the target's admission quote, and the caller
/// must never pay it unless that admission ran (see [`placeholder_met_session`]).
/// A send that never pays first contact (a room, a hangup) passes `false`.
async fn quoted_price(state: &AppState, peer: &NodeId, kind: u16, tip: &mut Option<ObservedTip>, first_contact: bool) -> Result<u64, ApiError> {
    let ready = state.lightning.money_ready().await;
    if !ready && first_contact {
        return Err(ApiError::NotReady);
    }
    // A wallet that is not ready still needs an established local free price;
    // do not wait on dynamic pricing or assume that a conversation is free.
    // Height zero is only a check for a free send, never a price to pay.
    let quote = peer_price(state, peer, kind, tip.as_ref().map_or(0, ObservedTip::height), first_contact);
    let mut price = if ready { quote.await? } else {
        tokio::time::timeout(Duration::from_millis(100), quote).await.map_err(|_| ApiError::NotReady)??
    };
    if super::caps::payable(price) > 0 || first_contact {
        crate::error::require_money_ready(state).await?;
        if tip.is_none() {
            *tip = Some(crate::error::observe_tip(state).await?);
            price = peer_price(state, peer, kind, tip.as_ref().expect("observed tip").height(), first_contact).await?;
        }
    }
    Ok(super::caps::payable(price))
}

/// Quote closure with the routing ceiling its reservation will pin.
async fn call_closing_quote(state: &AppState, peer: &NodeId, tip: &mut Option<ObservedTip>, caller_fee_cap: Option<u64>) -> Result<(u64, u64), ApiError> {
    let price = quoted_price(state, peer, konsensus_core::kind::KIND_CALL_HANGUP, tip, false).await?;
    let fee_cap = if caller_fee_cap == Some(0)
        || super::caps::direct_channel(state, peer, &[price]).await { Some(0) }
        else { caller_fee_cap };
    Ok((price, state.lightning.routing_fee_policy().ceiling(price, fee_cap)))
}

/// The price to pay a peer we hold a session with for `kind`, as
/// [`quoted_price`] gives it for an established conversation: the peer's
/// fresh price, else its answer to a `PriceQuery`, else `409
/// peer_price_unknown` with nothing paid (an offline peer gets 400). Never
/// this node's own tariff, unless that is zero. For sends that only go over
/// an existing session (files, calendar).
pub(crate) async fn session_peer_price(state: &AppState, peer: &NodeId, kind: u16) -> Result<u64, ApiError> {
    quoted_price(state, peer, kind, &mut None, false).await
}

/// Maximum plaintext message size: 1 MiB.
const MAX_PLAINTEXT_LEN: usize = 1024 * 1024;

/// Maximum number of references per message (prevents CPU waste on oversized arrays).
const MAX_REFERENCES: usize = 100;

/// Timeout for invoice request/response cycle.
const INVOICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a call-bound hangup waits for its recipient's invoice. Past it
/// the call ends here unpaid: a hangup must not wait half a minute.
const HANGUP_INVOICE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of pending invoice requests before rejecting new ones.
///
/// Prevents unbounded HashMap growth if many compose requests are in-flight
/// simultaneously (e.g., a burst of messages to offline/slow peers).
const MAX_PENDING_INVOICE_REQUESTS: usize = 100;

/// Maximum number of send timestamp entries tracked for STDP latency.
///
/// Prevents unbounded HashMap growth from messages that are never acked.
/// The cleanup task in main.rs also prunes entries older than 5 minutes,
/// but this hard cap provides defense-in-depth.
const MAX_SEND_TIMESTAMPS: usize = 10_000;

/// Maximum age for cached peer prices. If a peer's announced price table
/// is older than this, fall back to our own pricing engine.
pub(super) const MAX_PRICE_AGE: Duration = Duration::from_secs(3600);

/// Maximum number of members a single room compose may fan out to.
///
/// Room compose performs one payment + encryption + delivery operation **per
/// member** (Principle 2: every recipient is individually gated). Without a
/// cap, one HTTP request to a huge room amplifies into an unbounded number of
/// Lightning operations against this node and its peers — a latency cliff and
/// an amplification vector. We reject rooms larger than this with explicit
/// back-pressure (`ApiError::BadRequest`) rather than silently processing them.
///
/// This is the bounded interim of `ROOM-FANOUT-STREAM`: a hard guard plus
/// bounded parallelism, not the eventual streaming/batched delivery design.
/// At world scale, very large rooms must move to a fan-out worker; until then
/// this cap keeps the synchronous compose path predictable.
const MAX_ROOM_FANOUT_MEMBERS: usize = 256;

/// Maximum number of per-member fan-out operations processed concurrently.
///
/// Each member still gets its own payment proof and envelope (semantics are
/// unchanged) — this only bounds how many are *in flight* at once. It turns
/// the old `O(N)` serial latency (N × per-member Lightning round-trip) into
/// `O(ceil(N / C))` while never holding more than `C` concurrent Lightning
/// operations open, which also bounds pressure on `invoice_requests`
/// (`MAX_PENDING_INVOICE_REQUESTS`).
const MAX_ROOM_FANOUT_CONCURRENCY: usize = 8;

/// Minimum Lightning invoice amount in millisatoshis.
///
/// LND/LNbits require invoices to be at least 1 sat (1000 msat).
/// When a message price is below this, we round up to the minimum.
/// The sender pays slightly more than the pricing engine says, but
/// the payment gate on the recipient side accepts overpayment.
const MIN_INVOICE_AMOUNT_MSAT: u64 = 1_000;

/// How long to poll an in-flight payment for terminal settlement before giving
/// up. Lightning HTLCs normally settle in well under a second on a warm node,
/// but a freshly-restarted node (cold scorer/network graph) can take several
/// seconds, so the window is generous.
const PAYMENT_SETTLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Longest wait between settlement-status polls.
const PAYMENT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// First settlement re-check after dispatch. Waits double from here up to
/// [`PAYMENT_POLL_INTERVAL`]: a routed HTLC settles in a few hundred ms, and a
/// fixed 2 s first wait was most of every paid send on real LDK.
const PAYMENT_POLL_INITIAL: Duration = Duration::from_millis(50);

/// The backend's outgoing-payment update hints, subscribed BEFORE the payment
/// is dispatched (or, on resume, before its status is first probed). A backend
/// may settle and emit the terminal hint before the dispatch call returns; a
/// subscription taken afterwards would never see it. Taken first, the hint is
/// buffered and ends the first wait at once.
pub(crate) struct SettlementUpdates(Option<futures::stream::BoxStream<'static, String>>);

impl SettlementUpdates {
    pub(crate) fn subscribe(lightning: &dyn LightningProvider) -> Self {
        Self(lightning.outgoing_payment_updates())
    }
}

/// Paces the settlement polls of one outgoing payment. Each wait ends at the
/// backoff timer or at the backend's update hint for this payment, whichever
/// comes first; the caller then re-reads `get_payment_status`, which stays the
/// only thing it acts on (a hint is never proof of settlement).
pub(crate) struct SettlementPoll {
    updates: Option<futures::stream::BoxStream<'static, String>>,
    payment_hash: String,
    next: Duration,
    started: tokio::time::Instant,
    deadline: Duration,
}

impl SettlementPoll {
    pub(crate) fn new(updates: SettlementUpdates, payment_hash: &str) -> Self {
        Self {
            updates: updates.0,
            payment_hash: payment_hash.to_owned(),
            next: PAYMENT_POLL_INITIAL,
            started: tokio::time::Instant::now(),
            deadline: PAYMENT_SETTLE_TIMEOUT,
        }
    }

    /// Give up sooner than the message default. The direct payment routes
    /// answer `202 in_flight` after this window instead of blocking.
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    pub(crate) async fn wait(&mut self) {
        use futures::StreamExt;
        let delay = self.next;
        self.next = (self.next * 2).min(PAYMENT_POLL_INTERVAL);
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        let Some(updates) = self.updates.as_mut() else {
            return sleep.await;
        };
        loop {
            tokio::select! {
                () = &mut sleep => return,
                hint = updates.next() => match hint {
                    Some(hash) if hash.is_empty() || hash == self.payment_hash => return,
                    Some(_) => {}
                    None => break,
                },
            }
        }
        self.updates = None;
        sleep.await;
    }

    pub(crate) fn timed_out(&self) -> bool {
        self.started.elapsed() >= self.deadline
    }
}

/// Outcome of a keysend attempt, distinguishing the two cases the caller must
/// treat very differently:
/// * [`KeysendOutcome::Settled`] — the HTLC settled; proof is ready.
/// * [`KeysendOutcome::NotDispatched`] — the `keysend` call failed *before* any
///   HTLC went out, so it is safe to fall back to the invoice flow.
///
/// A keysend that *was* dispatched but did not settle is NOT represented here —
/// it returns `Err`, because falling back to the invoice flow in that case would
/// risk paying the recipient twice for one message.
enum KeysendOutcome {
    Settled(([u8; 32], [u8; 32], u64)),
    NotDispatched,
}

/// Poll an in-flight Lightning payment to a terminal status.
///
/// Lightning payments dispatch asynchronously: `keysend`/`pay_invoice` return as
/// soon as the HTLC is in flight — often with `InFlight`/`Pending` status before
/// the preimage is known. Treating that as failure (the historic behavior) both
/// dropped successfully-settling messages (the caller `502`'d while the sats
/// actually moved) and, for keysend, invited a double payment when the caller
/// then fell back to the invoice flow. This polls `get_payment_status` until the
/// payment settles, fails, or the timeout elapses.
///
/// Returns the settled [`PaymentDetails`]. Errors if the payment failed, timed
/// out, or carries no payment hash to track — in the last two cases the caller
/// MUST NOT re-dispatch the payment by another path, to avoid paying twice.
///
/// `updates` must have been subscribed before the payment was dispatched.
async fn await_settlement(
    lightning: &Arc<dyn LightningProvider>,
    updates: SettlementUpdates,
    initial: PaymentDetails,
    method: &str,
) -> Result<PaymentDetails, ApiError> {
    match initial.status {
        PaymentStatus::Settled => return Ok(initial),
        PaymentStatus::Failed | PaymentStatus::Expired => {
            return Err(ApiError::Lightning(format!(
                "{method} payment failed before settlement: {:?}",
                initial.status
            )));
        }
        PaymentStatus::Pending | PaymentStatus::InFlight => {}
    }

    if initial.payment_hash.is_empty() {
        // Dispatched but not yet trackable (rare race where the backend had not
        // recorded the payment when it returned). Do NOT re-dispatch via another
        // path — that would risk paying twice. Preserve the unknown outcome.
        return Err(ApiError::PaymentUnresolved(format!(
            "{method} dispatched but returned no payment hash to confirm settlement — \
             not retrying to avoid a double payment; reconcile the original payment before any new send"
        )));
    }

    let mut poll = SettlementPoll::new(updates, &initial.payment_hash);
    loop {
        poll.wait().await;

        // Asked directly: the wallet has answered about this payment, so what it
        // says is of it (`once::status` is for all others).
        let details = lightning
            .get_payment_status(&initial.payment_hash)
            .await
            .map_err(|e| {
                ApiError::PaymentUnresolved(format!("{method}: failed to poll payment status: {e}"))
            })?;

        match details.status {
            PaymentStatus::Settled => return Ok(details),
            PaymentStatus::Failed | PaymentStatus::Expired => {
                return Err(ApiError::Lightning(format!(
                    "{method} payment failed: {:?}",
                    details.status
                )));
            }
            PaymentStatus::Pending | PaymentStatus::InFlight => {
                if poll.timed_out() {
                    return Err(ApiError::PaymentUnresolved(format!(
                        "{method} payment still in flight after {}s — not retrying to avoid a double payment",
                        PAYMENT_SETTLE_TIMEOUT.as_secs()
                    )));
                }
            }
        }
    }
}

/// Keep operation checkpoints while using the subscription taken before dispatch.
async fn await_message_settlement(state: &AppState, debit: &Debit, updates: SettlementUpdates, mut details: PaymentDetails, method: &str) -> Result<PaymentDetails, ApiError> {
    let Some(operation) = debit.operation() else { return await_settlement(&state.lightning, updates, details, method).await; };
    let mut poll = SettlementPoll::new(updates, &details.payment_hash);
    loop {
        operation.record(&details).await.map_err(|e| ApiError::PaymentUnresolved(format!("payment polled but journal failed: {e}")))?;
        match details.status {
            PaymentStatus::Settled => return Ok(details),
            PaymentStatus::Failed | PaymentStatus::Expired => return Err(ApiError::Lightning(format!("{method} payment failed"))),
            _ => {}
        }
        if details.payment_hash.is_empty() || poll.timed_out() {
            return Err(ApiError::PaymentUnresolved(format!("{method} outcome unknown; reconcile operation")));
        }
        poll.wait().await;
        // Asked directly, as above: it has answered about this payment.
        details = state.lightning.get_payment_status(&details.payment_hash).await
            .map_err(|e| ApiError::PaymentUnresolved(format!("{method} status: {e}")))?;
    }
}

/// Create a Lightning payment proof — keysend first, invoice-request fallback.
///
/// Also used by the file send handler (`files.rs`).
///
/// Implements Principle 2 correctly: real economic flow from sender to recipient.
///
/// **Keysend path** (fast, ~0ms round-trip): If the peer's Lightning pubkey is
/// known and its identity-key signature verified (exchanged via
/// `Frame::LightningInfo` after handshake), pushes sats directly to that key.
/// No invoice request needed. Keysend never targets a key the contact's
/// identity did not sign.
///
/// **Invoice path** (fallback, ~100-200ms round-trip): If the peer has no
/// Lightning pubkey, or keysend is positively rejected before dispatch, use the
/// RequestInvoice/InvoiceResponse/pay_invoice flow.
///
/// **Refused**: a peer that advertised a Lightning key without an identity
/// signature (an older version) is paid by neither path. The call fails with
/// the fixed reason [`REASON_CONTACT_MUST_UPDATE`] and nothing is dispatched.
///
/// Pays at most [`super::caps::UNCAPPED_RECIPIENT_MAX_MSAT`] all-in, any
/// admission included.
///
/// Returns (payment_hash, preimage, amount_msat). Never falls back to fake proofs.
pub async fn create_payment_proof(
    state: &AppState,
    price_msat: u64,
    peer_id: &NodeId,
) -> Result<([u8; 32], [u8; 32], u64), ApiError> {
    create_payment_proof_with_fee_report(state, price_msat, peer_id, super::caps::UNCAPPED_RECIPIENT_MAX_MSAT)
        .await
        .map(|(proof, _, _)| proof)
}

/// Return message proof, combined routing-fee ceiling, and all principal settled
/// by this call (including re-admission). Admission never inflates the proof.
pub(crate) async fn create_payment_proof_with_fee_report(
    state: &AppState,
    price_msat: u64,
    peer_id: &NodeId,
    cap: u64,
) -> Result<(([u8; 32], [u8; 32], u64), u64, u64), ApiError> {
    create_payment_proof_reporting_settled(state, price_msat, peer_id, cap)
        .await
        .map_err(|(error, _)| error)
}

/// What a failed payment call moved, for a caller that totals it per
/// recipient. An unresolved error carries these amounts only in its text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FailedPaymentMoved {
    /// Admission principal this call settled before the error.
    pub(crate) settled_admission_msat: u64,
    /// Re-admission principal whose outcome is unknown, when the re-admission
    /// is what is unresolved: the message was then never dispatched. It is 0
    /// when nothing of the admission is still reserved (an already-paid proof
    /// whose re-delivery failed).
    pub(crate) unresolved_admission_msat: Option<u64>,
    /// The blocking re-admission was confirmed settled by an earlier call;
    /// only its proof is outstanding, so a retry re-sends it without paying the
    /// admission again (the message itself is paid as usual).
    pub(crate) admission_paid_earlier: bool,
}

/// What a failed call moved, from its charge. When the re-admission blocked
/// the message, the message was never dispatched: an unresolved outcome is the
/// admission's, even when nothing of it is still reserved (an already-paid
/// proof whose re-delivery failed, an expired cached proof, or a connection
/// that kept changing).
fn failed_payment_moved(charge: &FirstContactCharge) -> FailedPaymentMoved {
    FailedPaymentMoved {
        settled_admission_msat: charge.settled_msat,
        unresolved_admission_msat: charge.readmission_blocks_message
            .then(|| charge.reserved_msat.saturating_sub(charge.settled_msat)),
        admission_paid_earlier: charge.readmission_blocks_message && charge.prior_settled_msat > 0,
    }
}

/// [`create_payment_proof_with_fee_report`], and on error what the call
/// moved ([`FailedPaymentMoved`]). `cap` holds everything this call may pay,
/// all-in: the message, and any admission the recipient asks for first.
// The error carries what moved beside the `ApiError`; one call per attendee,
// never a hot path, so its size is not worth a box.
#[allow(clippy::result_large_err)]
pub(crate) async fn create_payment_proof_reporting_settled(
    state: &AppState,
    price_msat: u64,
    peer_id: &NodeId,
    cap: u64,
) -> Result<(([u8; 32], [u8; 32], u64), u64, u64), (ApiError, FailedPaymentMoved)> {
    super::caps::check_payment(state, super::caps::payable(price_msat), None, Some(cap))
        .map_err(|error| (error, FailedPaymentMoved::default()))?;
    let mut charge = FirstContactCharge::default();
    let readmission = Readmission::for_cap(Some(cap)).allow_non_chat_within_cap();
    let result = create_metered_payment_proof(state, price_msat, peer_id, &Debit::unmetered(), &readmission, None, &mut charge, None).await;
    let message_msat = charge.message_authorized.unwrap_or(super::caps::payable(price_msat));
    let fee = state.lightning.routing_fee_policy().ceiling(message_msat, None);
    let ceiling = fee.saturating_add(readmission.fee_ceiling_msat());
    result.map(|proof| {
        let settled_msat = proof.2.saturating_add(charge.settled_msat);
        (proof, ceiling, settled_msat)
    }).map_err(|error| {
        let moved = failed_payment_moved(&charge);
        (charge.error(error).with_routing_fee(ceiling), moved)
    })
}

/// How a paid send may pay admission again when the recipient refuses it with
/// `admission_required` (a reconnect starts every connection unpaid), and what
/// it paid for that.
#[derive(Debug, Default)]
pub(crate) struct Readmission {
    /// Confirmed all-in ceiling for admission + message + both fee ceilings.
    ///
    /// - `None`: a budget grant without a request cap. The grant bounds it, and
    ///   `ADMISSION_MAX_MSAT` a fresh quote. Never the owner's key: see
    ///   [`Readmission::without_cap`].
    /// - `Some(n)` with `n > 0`: quoted capped re-admission for **single-recipient
    ///   chat**, or for any kind with `non_chat_within_cap` — the payee's signed
    ///   quote must fit this ceiling.
    /// - `Some(0)`: capped call that must refuse before any quote (rooms, files,
    ///   and other non-chat kinds keep pre-#111 fail-closed behaviour until a
    ///   member-/kind-scoped budget exists).
    caller_cap: Option<u64>,
    /// Single-recipient compose already holds the per-peer admission lock.
    lock_held: bool,
    /// Refuse a reconnect instead of buying admission again. Used by Browse:
    /// opening the porch is an explicit Knock, never a side effect of a read.
    forbidden: bool,
    /// Admission paid again during this send, msat.
    paid_msat: std::sync::atomic::AtomicU64,
    fee_ceiling_msat: std::sync::atomic::AtomicU64,
    /// Reporting only: Some(total) once every paid re-admission fee is known.
    fee_paid_msat: std::sync::Mutex<Option<u64>>,
    /// Ceiling on the message principal a re-admission quote may set (a held
    /// message's consented recipient cap). Checked before admission is paid.
    message_ceiling_msat: Option<u64>,
    /// A capped non-chat send may pay re-admission within its cap: a held
    /// file reference, whose own consent covers admission plus the file, a
    /// calendar action, and an owner's send without a cap, held to the default
    /// bound. Off for a non-chat send whose caller named a cap, which refuses
    /// before a quote.
    non_chat_within_cap: bool,
    /// The message is sent only with a payment (a held message): a
    /// re-admission quote that prices it at zero is refused before admission
    /// is paid, so no admission is ever settled for a message left unsent.
    paid_message_only: bool,
    /// The message is already paid and only needs admission on this
    /// connection: re-admission never quotes, reserves or pays the message.
    message_paid: bool,
    /// Who authorizes the spend: a send now, or the recovery of a stored
    /// operation, which never uses or consumes a first-contact approval.
    basis: crate::pairing::ReadmissionBasis,
    /// The recipient did not answer our price query (it does not answer one
    /// from a link it has not admitted). Neither keysend nor a plain invoice
    /// for a guessed amount: admission is bought from its signed quote, which
    /// prices the message, and that price is checked against the caps before
    /// anything is paid. No quoted price: `peer_price_unknown`, nothing paid.
    price_unknown: bool,
}

impl Readmission {
    pub(crate) fn fee_paid_msat(&self) -> Option<u64> {
        if self.paid_msat().is_none() { Some(0) } else { *self.fee_paid_msat.lock().unwrap_or_else(|e| e.into_inner()) }
    }
    pub(crate) fn fee_ceiling_msat(&self) -> u64 {
        self.fee_ceiling_msat.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(crate) fn for_cap(caller_cap: Option<u64>) -> Self {
        Self { caller_cap, ..Self::default() }
    }
    /// A send whose caller named no cap. The owner's key may spend the default
    /// bound on one recipient, the message and this admission together; a
    /// budget grant (`metered`) keeps its own limits.
    pub(crate) fn without_cap(metered: bool) -> Self {
        if metered { return Self::for_cap(None); }
        Self::for_cap(Some(super::caps::UNCAPPED_RECIPIENT_MAX_MSAT)).allow_non_chat_within_cap()
    }
    /// Refuse a re-quoted message principal above `ceiling`, unpaid.
    pub(crate) fn with_message_ceiling(mut self, ceiling: Option<u64>) -> Self {
        self.message_ceiling_msat = ceiling;
        self
    }
    /// Let a capped non-chat send pay re-admission within its cap. The
    /// admission quote's chat price never reprices it; the send's own price
    /// counts against the cap before admission is paid.
    pub(crate) fn allow_non_chat_within_cap(mut self) -> Self {
        self.non_chat_within_cap = true;
        self
    }
    /// Refuse, unpaid, a re-admission quote that prices the message at zero.
    pub(crate) fn requiring_paid_message(mut self) -> Self {
        self.paid_message_only = true;
        self
    }
    /// Who authorizes this re-admission's spend (default: a send now).
    pub(crate) fn with_basis(mut self, basis: crate::pairing::ReadmissionBasis) -> Self {
        self.basis = basis;
        self
    }
    #[cfg(test)]
    pub(crate) fn basis(&self) -> crate::pairing::ReadmissionBasis {
        self.basis
    }

    /// Admission paid again during this send, if any, msat.
    pub(crate) fn paid_msat(&self) -> Option<u64> {
        Some(self.paid_msat.load(std::sync::atomic::Ordering::Relaxed)).filter(|m| *m > 0)
    }
}

/// Paired paid paths carry the original reservation through every fallback.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_metered_payment_proof(
    state: &AppState,
    price_msat: u64,
    peer_id: &NodeId,
    debit: &Debit,
    readmission: &Readmission,
    kind: Option<u16>,
    charge: &mut FirstContactCharge,
    tip: Option<&ObservedTip>,
) -> Result<([u8; 32], [u8; 32], u64), ApiError> {
    // A zero-amount proof never reaches the wallet and needs no chain tip.
    if price_msat == 0 {
        return Ok(generate_valid_proof(0));
    }
    // Recheck after quoting: readiness may have changed before dispatch.
    crate::error::require_money_ready(state).await?;
    // Reuse the quote's observation where available. Every dispatcher checks
    // it again after a long preparation before polling the wallet.
    let observed;
    let tip = match tip {
        Some(tip) => tip,
        None => {
            observed = crate::error::observe_tip(state).await?;
            &observed
        }
    };
    let _reconnect = state.transport.retain_peer(peer_id).await;
    tracing::debug!(peer = %peer_id, tip = tip.height(), "paying a peer against the chain tip");

    // Peer must be connected to receive the invoice request.
    if !state.transport.is_connected(peer_id).await {
        return Err(ApiError::BadRequest(
            "Recipient is offline. The message was not sent; try again when they are online.".into(),
        ));
    }

    // Lightning invoices require a minimum of 1 sat (1000 msat).
    // When message prices are sub-sat, round up to the minimum.
    // The payment gate accepts overpayment, so this is safe.
    let payment_amount_msat = price_msat.max(MIN_INVOICE_AMOUNT_MSAT);

    // An unknown price is never paid by keysend nor by an invoice for an
    // amount we chose: only at the price the recipient's quote states.
    if readmission.price_unknown {
        return readmit_then_pay(state, payment_amount_msat, peer_id, debit, readmission, kind, charge, tip).await;
    }

    // Call blocks require the callee's stop-early check and invoice binding.
    // A caller that forbids re-admission also needs the recipient's invoice
    // gate to refuse before any payment is dispatched.
    //
    // A contact whose Lightning key carries no identity signature runs a
    // version that does not sign bindings yet. Neither path pays them: keysend
    // would target an unbound key and the invoice fallback would pay the same
    // unbound node. Refuse out loud until the contact updates.
    //
    // A verified key is paid directly only if the connection that is live now
    // delivered it: the contact sends its key only to a connection it
    // privileges. A key kept from an earlier connection (the contact
    // restarted, or the link dropped) goes through the invoice path, where the
    // contact checks admission and asks for re-admission if needed.
    // `try_keysend` enforces the same; checking here first keeps the ordinary
    // case out of its not-dispatched fallback.
    let peer_ln_pubkey = match state.peer_ln_pubkeys.lock().await.get(peer_id) {
        Some(PeerLightningKey::Verified(key)) if state.transport.peer_lightning_key_live(peer_id, key) => Some(key.clone()),
        Some(PeerLightningKey::Verified(_)) => None,
        // A key learned only from an invoice binding is paid by invoice: the
        // contact may not privilege us, and keysend would skip the admission
        // and re-admission checks it makes before issuing an invoice.
        Some(PeerLightningKey::InvoiceBound(_)) => None,
        Some(PeerLightningKey::Unsigned) => {
            return Err(ApiError::PeerNotReady {
                reason: REASON_CONTACT_MUST_UPDATE,
            });
        }
        None => None,
    };
    // A call-bound hangup is paid only through the invoice its recipient
    // issues after checking the call is still live there: never by keysend.
    if !debit.is_call_block() && !debit.is_call_hangup() && !readmission.forbidden {
        if let Some(ln_pubkey) = peer_ln_pubkey {
            match try_keysend(state, &ln_pubkey, payment_amount_msat, peer_id, debit, tip).await {
                Ok(KeysendOutcome::Settled(proof)) => return Ok(proof),
                Ok(KeysendOutcome::NotDispatched) => {
                    tracing::warn!(
                        peer = %peer_id,
                        "keysend unavailable (not dispatched) — falling back to invoice-request flow"
                    );
                    // Safe to fall through: no HTLC was dispatched.
                }
                Err(e) => {
                    // No proof of non-dispatch: the payment may already have
                    // settled. Surface the unresolved/terminal error without a
                    // second payment path.
                    tracing::warn!(
                        peer = %peer_id,
                        error = %e,
                        "keysend outcome does not permit fallback (double-pay guard)"
                    );
                    return Err(e);
                }
            }
        }
    }

    // Invoice-request fallback (only reached when keysend was not dispatched).
    match create_payment_proof_via_invoice(state, payment_amount_msat, peer_id, debit, kind, None, tip).await {
        Err(e) if is_admission_refusal(&e) => {
            readmit_then_pay(state, payment_amount_msat, peer_id, debit, readmission, kind, charge, tip).await
        }
        other => other,
    }
}

/// The admission payment itself; it takes the tip this send read. The
/// contact's binding is read again here, without waiting, when the wallet is
/// handed the payment, so one that changed while the admission was being
/// reserved refuses it as not dispatched. An invoice that no longer parses is
/// refused the same way.
fn pay_admission_invoice<'a>(
    state: &'a AppState,
    peer_id: &'a NodeId,
    bolt11: &'a str,
    fee_ceiling_msat: u64,
    _tip: &crate::error::ObservedTip,
    asked: Option<once::Asked>,
) -> impl std::future::Future<Output = Result<PaymentDetails, LightningError>> + 'a {
    async move {
        let invoice = bolt11
            .parse::<lightning_invoice::Bolt11Invoice>()
            .map_err(|_| LightningError::PaymentNotDispatched(INVOICE_PAYEE_MISMATCH.to_owned()))?;
        if let Err(reason) = invoice_payee_reason_now(state, peer_id, &invoice) {
            return Err(LightningError::PaymentNotDispatched(reason.to_owned()));
        }
        if let Some(asked) = asked {
            asked.now();
        }
        pay_contact_invoice(state, peer_id, bolt11, fee_ceiling_msat).await
    }
}

/// Pay an invoice the contact being paid issued. When the contact's verified
/// Lightning key is the payee, the wallet may add route hops the contact's
/// proven peers shared, so a contact behind more than one private channel is
/// reachable; payee, amount, hash and the fee ceiling are unchanged. With no
/// binding (a stranger, whose payee the invoice alone names), contact hops may
/// only lead into the invoice's own hints that start at one of our sharers:
/// never a free search toward a key the stranger chose. A key the contact
/// signed only into an invoice binding (a stranger's admission invoice, bound
/// before that admission is paid) takes the same anchored route: the payee
/// check already matched the invoice to that key, and a plain payment would
/// lose the hints a payee behind private channels needs. Any other binding
/// was refused by the payee check before this point.
async fn pay_contact_invoice(
    state: &AppState,
    peer_id: &NodeId,
    bolt11: &str,
    fee_ceiling_msat: u64,
) -> Result<PaymentDetails, LightningError> {
    // A busy binding map keeps the plain route, as before.
    let route = match binding_now(state, peer_id) {
        Ok(binding) => contact_invoice_route(binding.as_ref()),
        Err(_) => ContactInvoiceRoute::Plain,
    };
    match route {
        ContactInvoiceRoute::Contact(key) => {
            state
                .lightning
                .pay_contact_invoice_with_fee_limit(bolt11, fee_ceiling_msat, &key)
                .await
        }
        ContactInvoiceRoute::Anchored => {
            state
                .lightning
                .pay_anchored_invoice_with_fee_limit(bolt11, fee_ceiling_msat)
                .await
        }
        ContactInvoiceRoute::Plain => {
            state.lightning.pay_invoice_with_fee_limit(bolt11, fee_ceiling_msat).await
        }
    }
}

/// How [`pay_contact_invoice`] routes a contact's invoice.
#[derive(Debug, PartialEq, Eq)]
enum ContactInvoiceRoute {
    /// Contact hops toward the contact's verified key.
    Contact(String),
    /// Contact hops only into the invoice's own hints.
    Anchored,
    /// The wallet's plain invoice payment.
    Plain,
}

/// The decision behind [`pay_contact_invoice`] for the contact's binding.
fn contact_invoice_route(binding: Option<&PeerLightningKey>) -> ContactInvoiceRoute {
    match binding {
        Some(PeerLightningKey::Verified(key)) => ContactInvoiceRoute::Contact(key.clone()),
        Some(PeerLightningKey::InvoiceBound(_)) | None => ContactInvoiceRoute::Anchored,
        Some(PeerLightningKey::Unsigned) => ContactInvoiceRoute::Plain,
    }
}

/// A target issues at most one admission quote per source address per this
/// window (and none in its first second after startup). A re-admission that
/// lands inside it is refused out loud and waits it out once.
const ADMISSION_QUOTE_WINDOW: Duration = Duration::from_secs(10);

/// How long to keep asking for the message invoice after paying admission again.
/// The recipient promotes the connection when its gate accepts the admission
/// envelope, which can land just after our next invoice request.
const READMIT_PROMOTION_TIMEOUT: Duration = Duration::from_secs(20);

/// Interval between invoice requests while that promotion lands.
const READMIT_PROMOTION_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Stable `reason` on the 409 `price_cap_exceeded` that refuses a capped
/// reconnect re-admission (clients match this, not the English message).
pub(crate) const READMISSION_REQUIRED: &str = "readmission_required";
/// The recipient asks more for admission than [`ADMISSION_MAX_MSAT`]. No cap
/// accepts it.
pub(crate) const ADMISSION_ABOVE_LIMIT: &str = "admission_above_limit";
/// A keysend whose key the live connection did not deliver (or no longer
/// does) is not dispatched; the send falls back to an invoice.
const REASON_KEY_NOT_LIVE: &str = "key_not_live";

/// Start of the message of the error for an `admission_required` refusal.
const ADMISSION_REFUSAL_MESSAGE: &str = "the recipient requires admission on this connection";

fn admission_refusal(peer_id: &NodeId) -> ApiError {
    ApiError::PaymentRequired(format!(
        "{ADMISSION_REFUSAL_MESSAGE}: {peer_id} does not hold it as paid (a reconnect starts \
         every connection unpaid) — nothing was paid for this message"
    ))
}

fn is_admission_refusal(e: &ApiError) -> bool {
    matches!(e, ApiError::PaymentRequired(m) if m.starts_with(ADMISSION_REFUSAL_MESSAGE))
}

/// The error for an invoice request whose pending entry was dropped: the peer
/// answered with `InvoiceError`, stating `refusal` when the request was bound.
fn invoice_refused(peer_id: &NodeId, refusal: Option<String>) -> ApiError {
    if let Some(reason) = refusal.as_deref().and_then(invoice_refusal::not_ready_reason) {
        return ApiError::PeerNotReady { reason };
    }
    match refusal.as_deref() {
        Some(invoice_refusal::ADMISSION_REQUIRED) => admission_refusal(peer_id),
        Some("disk_low") => ApiError::NotDispatched("disk_low".into()),
        Some(invoice_refusal::CALL_PRICE_CHANGED) => ApiError::BudgetExceeded(
            crate::spend_budget::BudgetRefusal::CallPriceChanged,
        ),
        Some(invoice_refusal::SESSION_HANDOVER) => ApiError::NotDispatched(
            "recipient session recovery handover is pending; retry shortly".into()
        ).with_reason("session_handover"),
        Some(invoice_refusal::PRICE_CHANGED) => ApiError::NotDispatched(
            "recipient lowered its prices since they were quoted; refresh its prices and retry; nothing was paid".into()
        ).with_reason("price_changed"),
        Some(invoice_refusal::CALL_HANGUP_ENDED) => ApiError::NotDispatched(
            "the call already ended on the other side; the hangup was not sent and nothing was paid".into()
        ).with_reason(super::caps::CALL_ENDED),
        Some(invoice_refusal::CALL_BLOCK_UNPAYABLE) => ApiError::NotDispatched(
            "callee refused the call block invoice: deadline margin, call sequence or no E2EE session; nothing was paid".into()
        ).with_reason("call_block_unpayable"),
        Some(reason) => ApiError::Lightning(format!(
            "Recipient refused the invoice request: {reason}"
        )),
        None => ApiError::Lightning(
            "Recipient could not create invoice — their Lightning wallet may be unavailable".into(),
        ),
    }
}

/// The recipient refused our message invoice with `admission_required`.
///
/// Admission is not a durable object: the recipient holds a connection as paid
/// only after a settled admission on that connection, and a reconnect starts
/// unpaid. So we re-prove it on the normal paid path (the first-contact
/// admission invoice and its signed proof), then ask for the message invoice
/// again. The E2EE session is untouched; both sides still hold it.
///
/// Quoted capped re-admission is only for **single-recipient chat**: the payee
/// must return a fresh signed quote whose admission principal, message
/// principal, and both routing fee ceilings fit the caller cap (and any grant).
/// That all-in amount is reserved before dispatch and reconciled after, exactly
/// like first-contact admission. Rooms, files, and other kinds keep refusing a
/// capped reconnect (`caller_cap = Some(0)`) before any quote. A chat call with
/// `Some(0)` or a cap below the message all-in also refuses before asking,
/// preserving the payee's quote window. No quote, or a quote that does not fit,
/// is refused before payment. An uncapped request may use existing admission
/// authority under the same G1 contact/call/grant limits. Mark and proof send
/// stay generation-bound (#100).
/// Buy admission again on the current connection (the first half of
/// [`readmit_then_pay`]). Returns whether the connection was already covered.
#[allow(clippy::too_many_arguments)]
async fn readmit_connection(
    state: &AppState,
    amount_msat: u64,
    peer_id: &NodeId,
    debit: &Debit,
    readmission: &Readmission,
    kind: Option<u16>,
    charge: &mut FirstContactCharge,
) -> Result<bool, ApiError> {
    let peer_key = peer_id.to_hex();
    if readmission.forbidden {
        return Err(ApiError::PriceCapExceeded(format!(
            "{peer_id} requires admission again on this connection; Browse never pays \
             admission implicitly. Knock again before reading."
        )).with_reason(READMISSION_REQUIRED));
    }
    // Capped non-chat (rooms/files/kind != chat) uses Some(0). Refuse before any
    // quote so we do not spend the payee's per-source admission window.
    let message_all_in = amount_msat
        .checked_add(debit.fee_limit(state, amount_msat))
        .ok_or_else(|| ApiError::PriceCapExceeded("message all-in overflow".into()))?;
    // One call-wide ceiling: admissions already settled in this compose consume
    // the confirmed cap and must not be re-authorized for a mid-call reconnect
    // (review #111 finding 4).
    let already_spent_all_in = charge
        .settled_msat
        .saturating_add(charge.fee_ceiling_msat);
    let remaining_cap = readmission
        .caller_cap
        .map(|cap| cap.saturating_sub(already_spent_all_in));
    let refuse_capped = match remaining_cap {
        Some(0) => true,
        Some(_) if kind != Some(konsensus_core::kind::KIND_CHAT) && !readmission.non_chat_within_cap => true,
        Some(cap) if cap < message_all_in => true,
        _ => false,
    };
    let paid_before_msat = charge.paid_before_msat.saturating_add(already_spent_all_in);
    let cap_refusal = || super::caps::over_cap_after(paid_before_msat, None, format!(
        "{peer_id} requires admission again on a new connection, and the confirmed cap \
         cannot cover a quoted re-admission for this send; no invoice was paid. \
         Ask for the admission quote and send again under an all-in cap that fits \
         admission plus the message (single-recipient chat only)."
    )).with_reason(READMISSION_REQUIRED);
    if !refuse_capped {
        debit.readmission_allowed(&peer_key, readmission.basis)?;
    } else if !readmission.message_paid {
        return Err(cap_refusal());
    }
    tracing::info!(
        peer = %peer_id,
        "recipient requires admission — checking payment on the current connection"
    );
    let _guard = if readmission.lock_held {
        None
    } else {
        Some(acquire_peer_admission_lock(state, peer_id).await.ok_or_else(|| ApiError::Internal("admission capacity reached".into()))?)
    };
    recover_admission_attempt(state, peer_id).await?;
    let connected_since = state.transport.connected_since(peer_id).await;
    let paid_on_live = state.transport.admission_paid_on_connection(peer_id).await;
    let coverage = lock_admission_ledger(state).settled_coverage(peer_id, connected_since, paid_on_live, Instant::now());
    let covered = coverage == SettledCoverage::Covered;
    // A paid message is resent on an admitted connection at no cost, also when
    // its cap is used up. It buys nothing on any other.
    if !covered && refuse_capped {
        return Err(cap_refusal());
    }
    if !covered {
        if coverage == SettledCoverage::Consumed {
            reconcile_admission_budget(state, peer_id, debit.reservation().as_ref()).await?;
            super::admission_journal::clear(state, peer_id)?;
            lock_admission_ledger(state).quotes.remove(peer_id);
        }
        let mut attempt = FirstContactCharge {
            operation: charge.operation.clone(), paid_before_msat, ..Default::default()
        };
        let mut readmit = Readmit {
            parent: debit, reserved: None, fee_ceiling: &readmission.fee_ceiling_msat,
            reprice_message: kind == Some(konsensus_core::kind::KIND_CHAT) && !readmission.message_paid,
            basis: readmission.basis,
            message_ceiling_msat: readmission.message_ceiling_msat,
            message_all_in_msat: if readmission.message_paid { Some(0) } else {
                (kind != Some(konsensus_core::kind::KIND_CHAT)).then_some(message_all_in)
            },
            message_principal_msat: if readmission.message_paid { Some(0) } else {
                (kind != Some(konsensus_core::kind::KIND_CHAT)).then_some(amount_msat)
            },
            paid_message_only: readmission.paid_message_only,
        };
        charge.readmission_blocks_message = true;
        // Remaining call-wide cap (not the original total) — finding 4.
        let result = first_contact_admission(
            state, peer_id, konsensus_core::kind::KIND_CHAT, remaining_cap, &mut attempt,
            debit, Some(&mut readmit),
        ).await;
        if result.is_err() && matches!(lock_admission_ledger(state).prior_admission(peer_id, Instant::now()), PriorAdmission::None) {
            attempt.reserved_msat = 0;
        }
        // Re-admission owns a separate debit from the message. Resolve it once;
        // keep a possibly dispatched payment reserved until reconciliation.
        if let Some(reserved) = &readmit.reserved {
            if result.is_ok() || attempt.reserved_msat <= attempt.settled_msat {
                reserved.settled(&peer_key, attempt.settled_msat);
            }
        }
        if attempt.settled_msat > 0 {
            let mut fees = readmission.fee_paid_msat.lock().unwrap_or_else(|e| e.into_inner());
            let prior_paid = readmission.paid_msat.fetch_add(attempt.settled_msat, std::sync::atomic::Ordering::Relaxed);
            let prior_fee = if prior_paid == 0 { Some(0) } else { *fees };
            *fees = prior_fee.and_then(|a| readmit.reserved.as_ref().and_then(Debit::recorded_fee_paid_msat).and_then(|b| a.checked_add(b)));
        }
        charge.readmission_msat = charge.readmission_msat.saturating_add(attempt.settled_msat);
        charge.include_attempt(attempt);
        result?;
        charge.readmission_blocks_message = false;
    }
    Ok(covered)
}

#[allow(clippy::too_many_arguments)]
async fn readmit_then_pay(
    state: &AppState,
    amount_msat: u64,
    peer_id: &NodeId,
    debit: &Debit,
    readmission: &Readmission,
    kind: Option<u16>,
    charge: &mut FirstContactCharge,
    tip: &crate::error::ObservedTip,
) -> Result<([u8; 32], [u8; 32], u64), ApiError> {
    let covered = readmit_connection(state, amount_msat, peer_id, debit, readmission, kind, charge).await?;
    if covered {
        if let Some((quoted_kind, price)) = lock_admission_ledger(state).quotes.get(peer_id) {
            if Some(*quoted_kind) == kind { charge.message_price = Some(*price); }
        }
    }
    // The stateless admission quote prices chat only. Never substitute it for
    // another service kind's price.
    let quoted_msat = if kind == Some(konsensus_core::kind::KIND_CHAT) {
        charge.message_price.unwrap_or(amount_msat)
    } else { amount_msat };
    if readmission.price_unknown && charge.message_price.is_none() {
        return Err(peer_price_unknown());
    }
    let reserved_msat = amount_msat;
    let amount_msat = quoted_msat;
    if amount_msat == 0 { return Ok(generate_valid_proof(0)); }
    let amount_msat = amount_msat.max(MIN_INVOICE_AMOUNT_MSAT);
    if let Some(ceiling) = readmission.message_ceiling_msat.filter(|ceiling| amount_msat > *ceiling) {
        return Err(ApiError::PriceCapExceeded(format!(
            "{peer_id} prices this message at {amount_msat} msat, above the consented {ceiling} msat \
             per-message ceiling; nothing more was paid."
        )).with_reason(READMISSION_REQUIRED));
    }
    // Whatever branch the re-admission took (a fresh quote, a recovered or
    // in-flight admission, or a connection already covered), the message price
    // it produced is checked again here, before the message is paid (#127
    // review finding 1). Nothing new is paid on a refusal.
    let message_all_in = amount_msat
        .checked_add(debit.fee_limit(state, amount_msat))
        .ok_or_else(|| ApiError::PriceCapExceeded("message all-in overflow".into()))?;
    // A paired caller pays an increase only if this call reserved it (the
    // fresh quote's top-up); otherwise the grant never checked it.
    if debit.is_metered() && amount_msat > reserved_msat
        && charge.message_reserved_all_in.is_none_or(|reserved| reserved < message_all_in)
    {
        return Err(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::Unpriced(
            "recipient's new message quote exceeds the reserved message amount; refresh the price before retrying".into(),
        )));
    }
    // Any caller cap bounds the message after every admission this call paid.
    if let Some(cap) = readmission.caller_cap {
        let spent = charge.settled_msat.saturating_add(charge.fee_ceiling_msat);
        let left = cap.saturating_sub(spent);
        if message_all_in > left {
            return Err(super::caps::over_cap_after(charge.paid_before_msat.saturating_add(spent), Some(message_all_in), format!(
                "{peer_id} prices this message at {amount_msat} msat, {message_all_in} msat all-in with \
                 its routing fee, more than the {left} msat this send may still cost after \
                 admission; nothing more was paid. Send it again with a max_total_msat that fits."
            )).with_reason(READMISSION_REQUIRED));
        }
    }
    charge.message_authorized = Some(amount_msat);

    let deadline = tokio::time::Instant::now() + READMIT_PROMOTION_TIMEOUT;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(admission_refusal(peer_id));
        }
        match create_payment_proof_via_invoice(state, amount_msat, peer_id, debit, kind, Some(deadline), tip).await {
            // One wall-clock budget includes every prepayment request/response
            // and retry sleep. A payment already dispatched is never cancelled.
            Err(e) if is_admission_refusal(&e) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(e);
                }
                tokio::time::sleep_until((now + READMIT_PROMOTION_POLL_INTERVAL).min(deadline)).await;
            }
            other => return other,
        }
    }
}

/// Buy admission on the current connection for an envelope that is already
/// paid and was refused with `admission_required`, so the SAME envelope and
/// proof can be resent. Only the admission is quoted, reserved and paid; the
/// message never is. Returns the admission paid now, msat (0 when the
/// connection was already covered).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn readmit_for_paid_envelope(
    state: &AppState,
    auth: &crate::metered::MeteredSpend,
    operation: super::operations::Operation,
    peer_id: &NodeId,
    kind: u16,
    cap_left_msat: u64,
    max_routing_fee_msat: Option<u64>,
    basis: crate::pairing::ReadmissionBasis,
) -> Result<u64, ApiError> {
    let peer_key = peer_id.to_hex();
    // Held to the caps of the try that paid (`cap_left_msat`: what they leave after
    // everything this operation paid) and its routing-fee ceiling.
    let debit = auth
        .debit_operation(state, vec![Charge { recipient: peer_key.clone(), amount_msat: 0 }], None, Some(cap_left_msat), &operation)?
        .with_fee_limit(max_routing_fee_msat)
        .with_operation(operation.clone());
    // Any kind: its message is already paid, so the cap covers admission only.
    let readmission = Readmission {
        message_paid: true,
        caller_cap: Some(cap_left_msat),
        non_chat_within_cap: true,
        basis,
        ..Readmission::default()
    };
    let mut charge = FirstContactCharge::for_operation(operation);
    let result = readmit_connection(state, 0, peer_id, &debit, &readmission, Some(kind), &mut charge).await;
    // The message reservation is zero: nothing of the message is paid here.
    debit.settled(&peer_key, 0);
    result.map(|_| charge.readmission_msat)
}

/// Whether the current connection to `peer_id` is already admitted, so an envelope
/// that is already paid can be sent again on it. Buys nothing.
pub(crate) async fn connection_admitted(state: &AppState, peer_id: &NodeId) -> Result<bool, ApiError> {
    let _guard = acquire_peer_admission_lock(state, peer_id).await
        .ok_or_else(|| ApiError::Internal("admission capacity reached".into()))?;
    recover_admission_attempt(state, peer_id).await?;
    let connected_since = state.transport.connected_since(peer_id).await;
    let paid_on_live = state.transport.admission_paid_on_connection(peer_id).await;
    let coverage = lock_admission_ledger(state).settled_coverage(peer_id, connected_since, paid_on_live, Instant::now());
    Ok(coverage == SettledCoverage::Covered)
}

/// Attempt a keysend (spontaneous) payment to a peer's Lightning node.
///
/// * `Ok(KeysendOutcome::Settled(proof))` — the HTLC settled.
/// * `Ok(KeysendOutcome::NotDispatched)` — the `keysend` call failed before any
///   HTLC went out; the caller may safely fall back to the invoice flow.
/// * `Err(_)` — dispatch or settlement is uncertain, or a dispatched payment
///   failed/expired. The caller must NOT fall back to another payment path.
async fn try_keysend(
    state: &AppState,
    ln_pubkey: &str,
    amount_msat: u64,
    peer_id: &NodeId,
    debit: &Debit,
    tip: &ObservedTip,
) -> Result<KeysendOutcome, ApiError> {
    // Pay a contact only at the Lightning key their identity signed. Refuse
    // early, before any journal or budget bookkeeping, when the caller's
    // destination is not the contact's verified key.
    require_verified_keysend_destination(state, peer_id, ln_pubkey).await?;
    // Only a key the live connection delivered: the contact sends its key
    // only to a connection it privileges. A key kept from an earlier link is
    // positively not dispatched, before any bookkeeping, so the caller asks
    // for an invoice and the contact checks admission.
    if !state.transport.peer_lightning_key_live(peer_id, ln_pubkey) {
        tracing::debug!(peer = %peer_id, "keysend not dispatched: the live link did not deliver this key");
        return Ok(KeysendOutcome::NotDispatched);
    }
    let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
    let fee_limit = debit.fee_limit(state, amount_msat);
    let destination = ln_pubkey.to_owned();
    // The authorization point proper. `dispatch_message` awaits the journal
    // and budget bookkeeping before it polls this future, so the binding is
    // read again here, at the moment the backend is handed the payment. A
    // rotation or removal that landed during those awaits refuses the
    // payment instead of paying a key the identity no longer signs; the
    // refusal is a positive not-dispatched, so the bookkeeping is rolled
    // back and nothing is paid. The read does not wait: the first poll of
    // this future is the backend's first poll.
    let dispatch = async {
        if let Err(reason) = keysend_destination_reason_now(state, peer_id, &destination) {
            return Err(LightningError::PaymentNotDispatched(reason.to_owned()));
        }
        // Liveness is read again here, in the same step that hands the
        // payment to the wallet: a reconnect or a key rotation during the
        // bookkeeping awaits leaves this key not live, and the positive
        // not-dispatched sends the caller to the invoice path.
        if !state.transport.peer_lightning_key_live(peer_id, &destination) {
            return Err(LightningError::PaymentNotDispatched(REASON_KEY_NOT_LIVE.to_owned()));
        }
        state
            .lightning
            .keysend_with_fee_limit(
                &destination,
                amount_msat,
                Some("konsensus message"),
                fee_limit,
            )
            .await
    };
    let details = match debit
        .dispatch_message(state, None, amount_msat, tip, dispatch)
        .await?
    {
        Ok(details) => details,
        Err(LightningError::NotReady) => return Err(ApiError::NotReady),
        Err(LightningError::PaymentNotDispatched(reason)) if reason == "disk_low" => {
            return Err(ApiError::NotDispatched(reason));
        }
        Err(LightningError::PaymentNotDispatched(reason)) => {
            // A binding refusal never falls back to an invoice: the contact
            // is paid at their verified key or not at all.
            if let Some(fixed) = binding_refusal_reason(&reason) {
                tracing::warn!(
                    peer = %peer_id,
                    reason = fixed,
                    "keysend refused at dispatch: binding changed"
                );
                return Err(ApiError::PeerNotReady { reason: fixed });
            }
            tracing::warn!(peer = %peer_id, %reason, "keysend rejected before dispatch");
            return Ok(KeysendOutcome::NotDispatched);
        }
        Err(e) => {
            // A response read/parse failure or timeout may follow settlement.
            // Keep this amount reserved; NEVER create a second payment without
            // positive evidence that the first was not dispatched.
            return Err(ApiError::PaymentUnresolved(format!(
                "keysend outcome unknown; not retrying via invoice: {e}"
            )));
        }
    };

    // A payment record exists: never re-dispatch by another path. Poll any
    // in-flight payment to terminal settlement.
    let settled = await_message_settlement(state, debit, updates, details, "keysend").await?;
    debit.record_payment(&peer_id.to_hex(), &settled);

    let preimage_hex = settled.preimage.ok_or_else(|| {
        ApiError::PaymentProofUnavailable { amount_msat, reason: "keysend settled but no preimage returned".into() }
    })?;

    let preimage_bytes: [u8; 32] = hex::decode(&preimage_hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| {
            ApiError::PaymentProofUnavailable { amount_msat, reason: "malformed proof from settled keysend".into() }
        })?;

    let hash_bytes: [u8; 32] = Sha256::digest(preimage_bytes).into();

    tracing::info!(
        peer = %peer_id,
        amount_msat,
        method = "keysend",
        "payment proof created via keysend — settled"
    );

    Ok(KeysendOutcome::Settled((hash_bytes, preimage_bytes, amount_msat)))
}

/// Refuse a keysend whose destination is not the contact's verified Lightning
/// key. Fixed reasons; no payment is dispatched.
///
/// This is the authorization point for the destination: the binding is read
/// under the map lock and compared with the exact string handed to the
/// backend. The lock is not held across dispatch (the backend call awaits the
/// network). A rotation or removal that lands after this point does not
/// change the destination of the payment already authorized; it governs the
/// next payment. Every destination that reaches the backend is therefore one
/// the contact's identity signed at the moment it was authorized.
async fn require_verified_keysend_destination(
    state: &AppState,
    peer_id: &NodeId,
    destination: &str,
) -> Result<(), ApiError> {
    keysend_destination_reason(state, peer_id, destination)
        .await
        .map_err(|reason| ApiError::PeerNotReady { reason })
}

/// Read the contact's current binding and decide whether `destination` may
/// be paid; the error is the fixed refusal reason.
async fn keysend_destination_reason(
    state: &AppState,
    peer_id: &NodeId,
    destination: &str,
) -> Result<(), &'static str> {
    let binding = state.peer_ln_pubkeys.lock().await.get(peer_id).cloned();
    keysend_destination_allowed(binding.as_ref(), destination)
}

/// [`keysend_destination_reason`] at the dispatch boundary: the binding is
/// read without waiting, and [`BINDING_BUSY`] refuses when it cannot be.
fn keysend_destination_reason_now(
    state: &AppState,
    peer_id: &NodeId,
    destination: &str,
) -> Result<(), &'static str> {
    let binding = binding_now(state, peer_id)?;
    keysend_destination_allowed(binding.as_ref(), destination)
}

/// Internal marker for a payment refused at the dispatch boundary because the
/// contact's binding was being changed at that instant. It travels as a
/// not-dispatched reason, so the bookkeeping is rolled back and nothing is
/// paid. It is not a binding refusal: a keysend refused this way may still
/// fall back to the invoice path, which reads the binding itself.
const BINDING_BUSY: &str = "lightning_binding_busy";

/// The contact's current binding, read without waiting. The dispatch future
/// must not suspend before the wallet's first poll, so a binding that cannot
/// be read at once refuses the payment with [`BINDING_BUSY`].
fn binding_now(state: &AppState, peer_id: &NodeId) -> Result<Option<PeerLightningKey>, &'static str> {
    state
        .peer_ln_pubkeys
        .try_lock()
        .map(|map| map.get(peer_id).cloned())
        .map_err(|_| BINDING_BUSY)
}

/// The decision behind [`require_verified_keysend_destination`]: only a
/// verified binding equal to the destination lets a keysend proceed.
fn keysend_destination_allowed(
    binding: Option<&PeerLightningKey>,
    destination: &str,
) -> Result<(), &'static str> {
    match binding {
        Some(PeerLightningKey::Verified(key)) if key == destination => Ok(()),
        Some(PeerLightningKey::Verified(_)) => Err(REASON_DESTINATION_MISMATCH),
        Some(PeerLightningKey::Unsigned) => Err(REASON_CONTACT_MUST_UPDATE),
        Some(PeerLightningKey::InvoiceBound(_)) | None => Err(REASON_NO_BINDING),
    }
}

/// The fixed binding reason carried by a not-dispatched keysend that the
/// authorization point refused, if that is what it was.
fn binding_refusal_reason(reason: &str) -> Option<&'static str> {
    [
        REASON_DESTINATION_MISMATCH,
        REASON_CONTACT_MUST_UPDATE,
        REASON_NO_BINDING,
    ]
    .into_iter()
    .find(|fixed| *fixed == reason)
}

#[cfg(test)]
mod keysend_destination_tests {
    use super::*;

    fn key(prefix: &str) -> String {
        format!("{prefix}{}", "ab".repeat(32))
    }

    fn reason(result: Result<(), &'static str>) -> Option<&'static str> {
        result.err()
    }

    #[test]
    fn binding_refusals_are_recognized_in_not_dispatched_reasons() {
        for fixed in [
            REASON_DESTINATION_MISMATCH,
            REASON_CONTACT_MUST_UPDATE,
            REASON_NO_BINDING,
        ] {
            assert_eq!(binding_refusal_reason(fixed), Some(fixed));
        }
        assert_eq!(binding_refusal_reason("no route"), None);
        assert_eq!(binding_refusal_reason("disk_low"), None);
    }

    #[test]
    fn a_contact_invoice_to_an_invoice_bound_key_takes_the_anchored_route() {
        // A stranger's admission invoice binds its key before the admission
        // is paid. The invoice still needs the anchored route, or a payee
        // behind private channels loses the hints that reach it.
        assert_eq!(
            contact_invoice_route(Some(&PeerLightningKey::InvoiceBound(key("02")))),
            ContactInvoiceRoute::Anchored
        );
        assert_eq!(contact_invoice_route(None), ContactInvoiceRoute::Anchored);
        assert_eq!(
            contact_invoice_route(Some(&PeerLightningKey::Verified(key("02")))),
            ContactInvoiceRoute::Contact(key("02"))
        );
        assert_eq!(
            contact_invoice_route(Some(&PeerLightningKey::Unsigned)),
            ContactInvoiceRoute::Plain
        );
    }

    #[test]
    fn a_busy_binding_is_not_a_binding_refusal() {
        assert_eq!(binding_refusal_reason(BINDING_BUSY), None);
    }

    #[test]
    fn verified_binding_matching_destination_is_allowed() {
        let binding = PeerLightningKey::Verified(key("02"));
        assert_eq!(
            reason(keysend_destination_allowed(Some(&binding), &key("02"))),
            None
        );
    }

    #[test]
    fn verified_binding_for_another_key_refuses_destination() {
        let binding = PeerLightningKey::Verified(key("02"));
        assert_eq!(
            reason(keysend_destination_allowed(Some(&binding), &key("03"))),
            Some(REASON_DESTINATION_MISMATCH)
        );
    }

    #[test]
    fn invoice_bound_key_never_allows_a_keysend_even_to_itself() {
        let binding = PeerLightningKey::InvoiceBound(key("02"));
        assert_eq!(
            reason(keysend_destination_allowed(Some(&binding), &key("02"))),
            Some(REASON_NO_BINDING)
        );
    }

    #[test]
    fn unsigned_binding_refuses_with_update_reason() {
        let binding = PeerLightningKey::Unsigned;
        assert_eq!(
            reason(keysend_destination_allowed(Some(&binding), &key("02"))),
            Some(REASON_CONTACT_MUST_UPDATE)
        );
    }

    #[test]
    fn missing_binding_refuses() {
        assert_eq!(
            reason(keysend_destination_allowed(None, &key("02"))),
            Some(REASON_NO_BINDING)
        );
    }
}

/// Check an invoice from a contact against the contact's identity-signed
/// payee binding before anything is paid, and record a binding it carries.
///
/// `peer_id` is the contact being paid, never the connection that answered:
/// callers refuse an answer from another connection first
/// ([`invoice_carrier_refused`]). A binding sent with the invoice must verify
/// for `peer_id` and name the invoice's payee; it then becomes the contact's
/// verified key, replacing an unsigned or older one. Without one, only a
/// payee equal to the contact's verified key is paid, unless the owner set
/// `[payments] allow_unbound_invoice_payee` and no key is on record at all.
async fn require_invoice_payee_bound(
    state: &AppState,
    peer_id: &NodeId,
    binding: Option<&InvoicePayeeBinding>,
    invoice: &lightning_invoice::Bolt11Invoice,
    mismatch: &'static str,
) -> Result<(), ApiError> {
    bind_invoice_payee(state, peer_id, binding, invoice).await.map_err(|reason| {
        let counted = match reason {
            INVOICE_BINDING_INVALID => InvoicePayeeRefusal::Invalid,
            INVOICE_PAYEE_MISMATCH => InvoicePayeeRefusal::Mismatch,
            _ => InvoicePayeeRefusal::Missing,
        };
        state.audit_log.membrane().invoice_payee_refused(counted);
        tracing::warn!(peer = %peer_id, reason, "invoice refused by its payee binding; nothing was paid");
        invoice_binding_error(reason, mismatch).unwrap_or(ApiError::Lightning(mismatch.into()))
    })
}

/// An invoice answered by a connection other than the contact's own: counted
/// and refused before its binding is looked at, so another peer's valid
/// binding never authorises paying that peer.
fn invoice_carrier_refused(state: &AppState, peer_id: &NodeId, carrier: &NodeId) {
    state.audit_log.membrane().invoice_payee_refused(InvoicePayeeRefusal::Carrier);
    tracing::warn!(peer = %peer_id, %carrier, "invoice answered by another connection; nothing was paid");
}

/// Internal marker for a refused invoice whose payee is not the contact's
/// verified key. It travels as a not-dispatched reason from the dispatch
/// future and is mapped back to the caller's mismatch error; never shown.
const INVOICE_PAYEE_MISMATCH: &str = "invoice_payee_mismatch";

/// Internal marker for an invoice whose payee binding does not verify for
/// the contact. Refused whatever `[payments] allow_unbound_invoice_payee` says.
const INVOICE_BINDING_INVALID: &str = "invoice_binding_invalid";

/// The decision behind [`require_invoice_payee_bound`], made and recorded
/// under the binding lock. The error is the fixed refusal reason.
async fn bind_invoice_payee(
    state: &AppState,
    peer_id: &NodeId,
    binding: Option<&InvoicePayeeBinding>,
    invoice: &lightning_invoice::Bolt11Invoice,
) -> Result<(), &'static str> {
    let mut bindings = state.peer_ln_pubkeys.lock().await;
    let Some(binding) = binding else {
        return invoice_payee_allowed(bindings.get(peer_id), invoice, state.allow_unbound_invoice_payee);
    };
    let key = konsensus_core::lightning_binding::verify_hex(peer_id, &binding.ln_pubkey, &binding.sig_hex)
        .map_err(|_| INVOICE_BINDING_INVALID)?;
    if !invoice_payee_is(invoice, &key) {
        return Err(INVOICE_PAYEE_MISMATCH);
    }
    // Recorded as `InvoiceBound`: good for paying invoices, never for keysend.
    // A `LightningInfo` key equal to this one keeps its keysend standing.
    match bindings.get(peer_id) {
        Some(PeerLightningKey::Verified(stored) | PeerLightningKey::InvoiceBound(stored))
            if stored.eq_ignore_ascii_case(&key) => {}
        Some(PeerLightningKey::Verified(stored) | PeerLightningKey::InvoiceBound(stored)) => {
            tracing::info!(peer = %peer_id, old = %stored, new = %key, "contact's Lightning key rotated by a signed invoice binding");
            bindings.insert(*peer_id, PeerLightningKey::InvoiceBound(key));
        }
        Some(PeerLightningKey::Unsigned) | None => {
            bindings.insert(*peer_id, PeerLightningKey::InvoiceBound(key));
        }
    }
    Ok(())
}

/// The contact's binding at the dispatch boundary: read without waiting, and
/// [`BINDING_BUSY`] refuses when it cannot be. A binding that turned
/// `Unsigned` or moved to another key while the payment was being prepared
/// still refuses it before the wallet sees it. An invoice paid with no
/// binding at all (only with the compatibility switch on) is logged and
/// counted here, where it is handed to the wallet.
fn invoice_payee_reason_now(
    state: &AppState,
    peer_id: &NodeId,
    invoice: &lightning_invoice::Bolt11Invoice,
) -> Result<(), &'static str> {
    let binding = binding_now(state, peer_id)?;
    invoice_payee_allowed(binding.as_ref(), invoice, state.allow_unbound_invoice_payee)?;
    if binding.is_none() {
        state.audit_log.membrane().invoice_payee_unbound_paid();
        tracing::warn!(
            peer = %peer_id,
            amount_msat = invoice.amount_milli_satoshis(),
            "paying an invoice with no payee binding ([payments] allow_unbound_invoice_payee is on)"
        );
    }
    Ok(())
}

/// Whether `invoice` may be paid against the contact's stored binding alone
/// (no binding sent with it). Only a verified key equal to the payee is
/// paid; with nothing on record, only when `allow_unbound` is set.
fn invoice_payee_allowed(
    binding: Option<&PeerLightningKey>,
    invoice: &lightning_invoice::Bolt11Invoice,
    allow_unbound: bool,
) -> Result<(), &'static str> {
    match binding {
        Some(PeerLightningKey::Verified(key) | PeerLightningKey::InvoiceBound(key))
            if invoice_payee_is(invoice, key) => Ok(()),
        Some(PeerLightningKey::Verified(_) | PeerLightningKey::InvoiceBound(_)) => Err(INVOICE_PAYEE_MISMATCH),
        Some(PeerLightningKey::Unsigned) => Err(REASON_CONTACT_MUST_UPDATE),
        None if allow_unbound => Ok(()),
        None => Err(REASON_CONTACT_MUST_UPDATE),
    }
}

/// The caller-facing error for an invoice binding refusal, if `reason` is one.
fn invoice_binding_error(reason: &str, mismatch: &'static str) -> Option<ApiError> {
    match reason {
        INVOICE_PAYEE_MISMATCH => Some(ApiError::Lightning(mismatch.into())),
        INVOICE_BINDING_INVALID => Some(ApiError::Lightning(
            "the contact's invoice payee binding does not verify; nothing was paid".into(),
        )),
        REASON_CONTACT_MUST_UPDATE => Some(ApiError::PeerNotReady {
            reason: REASON_CONTACT_MUST_UPDATE,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod invoice_payee_tests {
    use super::*;

    async fn invoice() -> lightning_invoice::Bolt11Invoice {
        konsensus_lightning::MockLightningProvider::new()
            .create_invoice(1_000, "payee", 60)
            .await
            .unwrap()
            .bolt11
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn no_binding_is_refused_unless_unbound_payees_are_allowed() {
        let invoice = invoice().await;
        assert_eq!(invoice_payee_allowed(None, &invoice, false), Err(REASON_CONTACT_MUST_UPDATE));
        assert_eq!(invoice_payee_allowed(None, &invoice, true), Ok(()));
    }

    #[tokio::test]
    async fn the_switch_relaxes_nothing_but_a_missing_binding() {
        let invoice = invoice().await;
        let payee = invoice.recover_payee_pub_key().to_string();
        let other = format!("02{}", "ab".repeat(32));
        for allow_unbound in [false, true] {
            assert_eq!(
                invoice_payee_allowed(Some(&PeerLightningKey::Verified(payee.to_ascii_uppercase())), &invoice, allow_unbound),
                Ok(())
            );
            assert_eq!(
                invoice_payee_allowed(Some(&PeerLightningKey::Verified(other.clone())), &invoice, allow_unbound),
                Err(INVOICE_PAYEE_MISMATCH)
            );
            assert_eq!(
                invoice_payee_allowed(Some(&PeerLightningKey::Unsigned), &invoice, allow_unbound),
                Err(REASON_CONTACT_MUST_UPDATE)
            );
            assert_eq!(
                invoice_payee_allowed(Some(&PeerLightningKey::InvoiceBound(payee.clone())), &invoice, allow_unbound),
                Ok(())
            );
            assert_eq!(
                invoice_payee_allowed(Some(&PeerLightningKey::InvoiceBound(other.clone())), &invoice, allow_unbound),
                Err(INVOICE_PAYEE_MISMATCH)
            );
        }
    }

    #[test]
    fn binding_refusals_map_to_fixed_errors() {
        assert!(matches!(
            invoice_binding_error(REASON_CONTACT_MUST_UPDATE, "m"),
            Some(ApiError::PeerNotReady { reason: REASON_CONTACT_MUST_UPDATE })
        ));
        assert!(matches!(invoice_binding_error(INVOICE_PAYEE_MISMATCH, "m"), Some(ApiError::Lightning(m)) if m == "m"));
        assert!(matches!(invoice_binding_error(INVOICE_BINDING_INVALID, "m"), Some(ApiError::Lightning(_))));
        assert!(invoice_binding_error("no route", "m").is_none());
    }
}

/// Create a payment proof via the invoice-request/response round-trip.
///
/// This is the original flow: send RequestInvoice to peer, wait for their
/// InvoiceResponse, pay their invoice, extract preimage.
/// Compressed Lightning keys. The peer chooses the hex case in `LightningInfo`;
/// BOLT11 display is lowercase. Case does not name a different payee.
fn invoice_payee_is(invoice: &lightning_invoice::Bolt11Invoice, expected: &str) -> bool {
    invoice
        .recover_payee_pub_key()
        .to_string()
        .eq_ignore_ascii_case(expected)
}

async fn create_payment_proof_via_invoice(
    state: &AppState,
    invoice_amount_msat: u64,
    peer_id: &NodeId,
    debit: &Debit,
    kind: Option<u16>,
    promotion_deadline: Option<tokio::time::Instant>,
    tip: &ObservedTip,
) -> Result<([u8; 32], [u8; 32], u64), ApiError> {
    // Generate a unique request ID for correlating request/response.
    let request_id = uuid::Uuid::new_v4().to_string();

    // Create a oneshot channel for the response.
    let (tx, rx) = oneshot::channel::<InvoiceRequestOutcome>();

    // Register the pending request BEFORE sending the frame.
    // Reject if too many requests are already in-flight (defense-in-depth).
    {
        let mut requests = state.invoice_requests.lock().await;
        if requests.len() >= MAX_PENDING_INVOICE_REQUESTS {
            return Err(ApiError::Internal(
                "Too many pending invoice requests — try again shortly".into(),
            ));
        }
        requests.insert(request_id.clone(), tx);
    }
    // Bound to this peer until the answer arrives, so a refusal from it is heard
    // even when it has not paid us (see `invoice_refusal`).
    let binding = invoice_refusal::bind(&request_id, *peer_id);

    // Send RequestInvoice to the peer.
    let frame = Frame::RequestInvoice {
        request_id: request_id.clone(),
        amount_msat: invoice_amount_msat,
        purpose: debit.invoice_purpose(kind),
    };
    let frame_bytes = frame
        .to_bytes()
        .map_err(|e| ApiError::Internal(format!("frame serialization error: {e}")))?;

    // Only the prepayment exchange is cancellable by the promotion deadline.
    // Once an invoice is accepted below, dispatch and settlement keep their
    // existing financial outcome handling even if this deadline then elapses.
    // A call-bound hangup that gets no invoice is never paid. Only silence
    // (the hangup deadline) ends the call here (see `compose_call`); a failed
    // send or a request lost before any answer keeps the call so the hangup
    // can be retried.
    let hangup = debit.is_call_hangup();
    let unanswered = |error: ApiError| if hangup {
        ApiError::NotDispatched(
            "the other side did not answer the hangup; the call ended here and nothing was paid".into()
        ).with_reason(super::caps::CALL_HANGUP_UNANSWERED)
    } else { error };
    let response = async {
        debit.request_invoice(state.transport.send_raw_frame(peer_id, &frame_bytes))
            .await?
            .map_err(|e| ApiError::Internal(format!(
                "failed to send invoice request to peer: {e}"
            )))?;

        tracing::info!(
            peer = %peer_id, %request_id, invoice_amount_msat, method = "invoice",
            "sent invoice request to recipient — awaiting response"
        );

        tokio::time::timeout(if hangup { HANGUP_INVOICE_TIMEOUT } else { INVOICE_REQUEST_TIMEOUT }, rx)
            .await
            .map_err(|_| unanswered(ApiError::Internal(
                "Invoice request timed out — recipient did not respond within 30s".into()
            )))?
            .map_err(|_| ApiError::Lightning(
                "Recipient could not create invoice — their Lightning wallet may be unavailable".into()
            ))?
            .map_err(|error| {
                if error.recipient != *peer_id {
                    return ApiError::Lightning("invoice refusal came from another recipient".into());
                }
                // "Call ended" is honoured only as the answer to a call-bound
                // hangup's own request. To anything else it is an ordinary
                // refusal: retryable, and it never ends a call here.
                if !hangup && error.reason == invoice_refusal::CALL_HANGUP_ENDED {
                    return ApiError::Lightning(format!("Recipient refused the invoice request: {}", error.reason));
                }
                invoice_refused(peer_id, Some(error.reason))
            })
    };
    let response = if let Some(deadline) = promotion_deadline {
        tokio::time::timeout_at(deadline, response)
            .await
            .unwrap_or_else(|_| Err(admission_refusal(peer_id)))
    } else {
        response.await
    };
    let _ = binding.finish();
    // Includes deadline cancellation while sending, before the response wait.
    state.invoice_requests.lock().await.remove(&request_id);
    let response = response?;

    tracing::info!(
        peer = %peer_id,
        %request_id,
        "received invoice from recipient — validating amount before paying"
    );

    // Validate the bolt11 invoice amount matches what we requested.
    // This prevents a malicious peer from responding with an overpriced invoice
    // or a malformed invoice that bypasses amount validation.
    let invoice = response
        .bolt11
        .parse::<lightning_invoice::Bolt11Invoice>()
        .map_err(|e| {
            ApiError::Lightning(format!(
                "recipient returned invalid BOLT11 invoice: {e}"
            ))
        })?;

    let invoice_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
        ApiError::Lightning(
            "recipient returned an amountless invoice — expected a specific amount".into(),
        )
    })?;

    if invoice_msat != invoice_amount_msat {
        return Err(ApiError::Lightning(format!(
            "invoice amount ({invoice_msat} msat) does not match requested amount ({invoice_amount_msat} msat) — \
             recipient may be overcharging"
        )));
    }

    // Message invoices only refuse an already-expired BOLT11 (`is_expired()`
    // uses the payer clock). They do not reject a future `timestamp`, so a
    // recipient a fraction of a second ahead of NTP cannot stall a paid
    // message the way the admission path used to. Expired invoices stay
    // refused; do not add a skew that would keep them payable.
    if response.recipient != *peer_id {
        invoice_carrier_refused(state, peer_id, &response.recipient);
    }
    if response.recipient != *peer_id || response.payment_hash != invoice.payment_hash().to_string() || invoice.is_expired() {
        return Err(ApiError::Lightning("recipient invoice provenance/hash/expiry mismatch".into()));
    }

    require_invoice_payee_bound(
        state,
        peer_id,
        response.payee_binding.as_ref(),
        &invoice,
        "invoice payee does not match recipient",
    )
    .await?;

    if promotion_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        return Err(admission_refusal(peer_id));
    }

    // Pay the recipient's invoice, then poll the in-flight payment to terminal
    // settlement (it commonly returns Pending/InFlight before the preimage is
    // known; treating that as failure dropped settling messages).
    let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
    let fee_limit = debit.fee_limit(state, invoice_amount_msat);
    // The binding is read again at the moment the wallet is handed the
    // payment, as for keysend: a binding that changed during the journal and
    // budget awaits refuses it as not dispatched, so nothing is paid. The
    // read does not wait: the first poll of this future is the wallet's.
    //
    // A contact names the invoice, so it can name one the box has paid before, or
    // may have, for whatever: that one is not paid again.
    let message_hash = invoice.payment_hash().to_string();
    let mut claim = once::take_for_message(state, &message_hash, once::Payer::Message).await?;
    if let Err(error) = claim.hand_over(state).await {
        claim.release(state).await;
        return Err(once::not_sent(error));
    }
    let asked = claim.asking();
    let dispatch = async {
        if let Err(reason) = invoice_payee_reason_now(state, peer_id, &invoice) {
            return Err(LightningError::PaymentNotDispatched(reason.to_owned()));
        }
        asked.now();
        pay_contact_invoice(state, peer_id, &response.bolt11, fee_limit).await
    };
    let dispatched = debit.dispatch_message(state, Some(message_hash.clone()), invoice_amount_msat, tip, dispatch).await;
    match &dispatched {
        Ok(answer) => claim.answered(state, answer).await,
        Err(ApiError::BudgetExceeded(_) | ApiError::ChainNotReady) => claim.release(state).await,
        // An error before the wallet was asked, as of the journal.
        Err(_) if claim.never_asked() => claim.release(state).await,
        Err(_) => {}
    }
    let details = dispatched?
        .map_err(|e| match e {
            LightningError::NotReady => ApiError::NotReady,
            LightningError::PaymentNotDispatched(reason) => {
                match invoice_binding_error(&reason, "invoice payee does not match recipient") {
                    Some(refused) => refused,
                    None => ApiError::NotDispatched(reason),
                }
            }
            other => ApiError::PaymentUnresolved(format!("failed to pay recipient invoice: {other}")),
        })?;

    let details = await_message_settlement(state, debit, updates, details, "invoice payment").await?;
    debit.record_payment(&peer_id.to_hex(), &details);

    // Extract and validate the preimage.
    let preimage_hex = details.preimage.ok_or_else(|| {
        ApiError::PaymentProofUnavailable { amount_msat: invoice_amount_msat, reason: "payment succeeded but no preimage returned".into() }
    })?;

    let preimage_bytes: [u8; 32] = hex::decode(&preimage_hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| {
            ApiError::PaymentProofUnavailable { amount_msat: invoice_amount_msat, reason: "malformed proof from settled invoice payment".into() }
        })?;

    let hash_bytes: [u8; 32] = Sha256::digest(preimage_bytes).into();
    if hex::encode(hash_bytes) != invoice.payment_hash().to_string()
        || details.payment_hash != invoice.payment_hash().to_string()
        || details.amount_msat != invoice_msat || details.direction != PaymentDirection::Outgoing {
        return Err(ApiError::PaymentProofUnavailable { amount_msat: invoice_msat, reason: "settled invoice payment identity/proof mismatch".into() });
    }

    tracing::info!(
        peer = %peer_id,
        %request_id,
        invoice_amount_msat,
        method = "invoice",
        "payment proof created via invoice — real sats flowed from sender to recipient"
    );

    Ok((hash_bytes, preimage_bytes, invoice_amount_msat))
}

/// How long to wait for the target to promote us to privileged and complete the
/// X3DH handshake after a settled first-contact admission payment. The promotion
/// (`msg_handler.rs:257`) and the prekey/self-heal path that follows are async on
/// the target, so we poll our own session store rather than block a single RPC.
const ADMISSION_SESSION_TIMEOUT: Duration = Duration::from_secs(25);

/// Interval between session-establishment polls after a first-contact admission.
/// `can_send` is an in-memory check; the session now forms within round
/// trips of the proof (PSI-SPEED), so a coarse poll would dominate first contact.
const ADMISSION_SESSION_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Fixed non-empty sentinel payload for a first-contact admission envelope.
///
/// MUST be non-empty: `UkmEnvelope::validate()` (the receiver's first gate step)
/// rejects an empty ciphertext before the settlement check, which would drop the
/// admission envelope before promote-on-paid fires. The bytes are not E2EE and
/// carry no message content — admission authenticates the signed outer envelope
/// (recipient + settled proof + signature), which the gate never decrypts.
const ADMISSION_ENVELOPE_MARKER: &[u8] = b"konsensus:admission:v1";

/// Re-derive the admission price (in msat) for a first-contact payment.
///
/// The amount is taken from **our own view of pricing** — the peer's announced
/// `KIND_CHAT` price if we have a fresh cached table, otherwise our own
/// `PricingEngine` — and floored at [`MIN_INVOICE_AMOUNT_MSAT`]. It is **never**
/// taken from caller input: a stranger must not be able to name their own
/// admission price (Principle 2, no free lane). Kept as a pure function so the
/// derivation + floor invariant is unit-testable without a full `AppState`.
fn derive_admission_msat(peer_announced_price_msat: Option<u64>, own_price_msat: u64) -> u64 {
    peer_announced_price_msat
        .unwrap_or(own_price_msat)
        .max(MIN_INVOICE_AMOUNT_MSAT)
}

/// Reserved invoice-request purpose an UNPRIVILEGED (`price_open` stranger) peer
/// is allowed to make: the single admission invoice. MUST match the target's
/// `session_handler::ADMISSION_INVOICE_PURPOSE` byte-for-byte, or the target
/// drops the request.
const ADMISSION_INVOICE_PURPOSE: &str = "konsensus:admission";

/// Upper bound (msat) we will pay for an admission invoice. The target sets the
/// price (recipient-priced), but we refuse an absurd/malicious invoice above this
/// cap so a hostile target cannot drain a stranger who is merely trying to be
/// admitted. Generous relative to any legitimate `KIND_CHAT` admission floor.
const ADMISSION_MAX_MSAT: u64 = 100_000;

/// Whether a target-set admission price is acceptable to pay: strictly positive
/// (no free admission) and within [`ADMISSION_MAX_MSAT`] (bounds a malicious
/// invoice). Pure function so the boundary is unit-testable.
fn admission_price_acceptable(msat: u64) -> bool {
    (1..=ADMISSION_MAX_MSAT).contains(&msat)
}

/// How long a settled admission payment to a peer suppresses a SECOND admission
/// payment to that same peer (idempotence window).
///
/// Scenario this guards: admission settles + envelope is delivered, but the E2EE
/// session does not establish within [`ADMISSION_SESSION_TIMEOUT`], so `compose`
/// returns "retry the message shortly". Without this guard the retry re-enters
/// the no-session branch and PAYS ADMISSION AGAIN — the target happily issues a
/// fresh invoice each time. Within this window a retry re-sends the already-paid
/// admission envelope instead of paying.
///
/// Expiry is deliberate: if the target restarts and loses our promotion, our old
/// payment hash is spent (its `payment_receipts` replay table consumed it) and a
/// genuinely NEW admission payment is the only way back in — so the suppression
/// must not be permanent.
const ADMISSION_SETTLED_TTL: Duration = Duration::from_secs(15 * 60);

/// Bound on peers tracked in the [`AdmissionLedger`] — memory-bounds a caller
/// that composes to many strangers. Expired settled entries and then oldest
/// settled entries are evicted past the cap. In-flight entries are not evicted:
/// forgetting one can let a retry pay again while the original HTLC later
/// settles.
const ADMISSION_LEDGER_MAX_ENTRIES: usize = 1024;

/// A pre-dispatch capacity [`AdmissionRecord::Reserved`] self-heals after this if
/// the admission attempt leaks it (panic before it is released or committed).
/// Short: a reservation resolves to a real dispatch guard or is released within
/// one invoice round-trip; the TTL only backstops a leak.
const ADMISSION_RESERVED_TTL: Duration = Duration::from_secs(90);

/// What the [`AdmissionLedger`] knows about a prior admission to a peer.
#[derive(Debug, Clone, PartialEq)]
enum PriorAdmission {
    /// No live guard — paying is required (the normal first path). Also returned
    /// for a bare `Reserved` slot: a retry re-drives the paid path and `try_reserve`
    /// treats the peer's own reservation as already-held.
    None,
    /// A payment MAY have been dispatched (the pre-`pay_invoice` guard) but is not
    /// confirmed tracked. A retry must PROBE this hash: promote to [`Self::InFlight`]
    /// if the backend knows it. Only a matching terminal failure clears it.
    /// Time passing or PaymentNotFound never authorizes another payment.
    DispatchUnknown {
        payment_hash: String,
        amount_msat: u64,
    },
    /// A trackable payment is CONFIRMED in flight (no TTL). Retry resumes polling
    /// this hash; do NOT request/pay a fresh invoice.
    InFlight {
        payment_hash: String,
        amount_msat: u64,
    },
    /// We settled an admission within the TTL and hold the signed envelope:
    /// re-send it, do NOT pay again.
    SettledWithProof(Box<konsensus_core::UkmEnvelope>),
    /// We settled an admission within the TTL but could not construct the proof
    /// envelope (e.g. the Lightning backend returned a malformed preimage).
    /// Still do NOT pay again — money moved once; never twice for one admission.
    SettledNoProof,
}

/// A re-admission after the recipient refused us with `admission_required`.
struct Readmit<'a> {
    /// The message's debit: a paired caller's re-admission is reserved
    /// against the same grant.
    parent: &'a Debit,
    /// The re-admission's own reservation, once the signed quote is known.
    reserved: Option<Debit>,
    fee_ceiling: &'a std::sync::atomic::AtomicU64,
    /// The message is chat, so the quote's signed chat price replaces the
    /// reserved one: its increase is reserved together with the admission.
    reprice_message: bool,
    /// Ceiling on that signed message price; above it nothing is paid.
    message_ceiling_msat: Option<u64>,
    /// The send's own all-in amount when the quote's chat price does not
    /// price it (a non-chat send): the cap check uses this instead.
    message_all_in_msat: Option<u64>,
    /// The send's own principal in that case: it, not the quote's chat
    /// price, is what a direct channel must carry after the admission.
    message_principal_msat: Option<u64>,
    /// See [`Readmission::requiring_paid_message`].
    paid_message_only: bool,
    /// See [`crate::pairing::ReadmissionBasis`].
    basis: crate::pairing::ReadmissionBasis,
}

/// Record of one admission attempt to one peer.
#[derive(Debug, Clone)]
enum AdmissionRecord {
    /// Atomic capacity hold, taken under the ledger lock BEFORE the invoice
    /// round-trip so parallel distinct-peer admissions cannot overrun the cap
    /// (review finding #2, 2026-07-07). Released on pre-dispatch failure; replaced
    /// by `DispatchUnknown` once we pay. The short TTL backstops a panic leak.
    Reserved { started_at: Instant },
    /// Payment MAY be dispatched; carries the BOLT11 hash so a retry can probe it.
    /// No TTL: only positive failure evidence permits another attempt.
    DispatchUnknown {
        payment_hash: String,
        amount_msat: u64,
    },
    /// Payment CONFIRMED in flight; NO TTL (only cleared on terminal status or on
    /// settlement) — forgetting a pending HTLC would re-open double-pay.
    InFlight {
        payment_hash: String,
        amount_msat: u64,
    },
    /// A payment settled. Retrying either re-sends the proof envelope or refuses
    /// to pay again if proof construction failed.
    Settled {
        settled_at: Instant,
        /// Recovered wall-clock evidence has no identity for this connection.
        /// Its timestamp bounds cache retention, never current admission.
        recovered: bool,
        /// The signed admission envelope, attached once built. Kept so a retry can
        /// re-deliver the PROOF without re-paying (heals settled-but-envelope-lost).
        envelope: Option<Box<konsensus_core::UkmEnvelope>>,
        /// Whether the envelope may have reached a connection. Set before the
        /// write and cleared only when the transport proves nothing was written
        /// (`NotConnected` from `send_on_connection`). An undelivered proof is
        /// unspent: a retry delivers it on the live connection instead of paying.
        delivered: bool,
    },
}

/// How a settled admission relates to the live connection (see
/// [`AdmissionLedger::settled_coverage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettledCoverage {
    /// No settled admission is recorded.
    NoRecord,
    /// It covers the live connection: never pay again.
    Covered,
    /// The proof never went out: deliver it on the live connection, never pay again.
    Unsent,
    /// The proof went out on an earlier connection (a flap, or before a
    /// restart) and was consumed there: this connection needs its own admission.
    Consumed,
}

/// Sender-side ledger of first-contact admission attempts.
///
/// This is the money-path idempotence guard for [`first_contact_admission`]:
/// one reserved/in-flight/settled admission per peer, no matter how many times
/// the caller retries. Production attempts are journaled before dispatch and
/// reloaded after restart. This in-memory cache also supports ephemeral tests.
/// Methods take `now` explicitly so TTL behaviour is unit-testable.
#[derive(Debug, Default)]
pub(crate) struct AdmissionLedger {
    readmissions: std::collections::HashMap<NodeId, super::admission_journal::ReadmissionSettlement>,
    quotes: std::collections::HashMap<NodeId, (u16, u64)>,
    entries: std::collections::HashMap<NodeId, AdmissionRecord>,
}

impl AdmissionLedger {
    /// ATOMIC capacity reserve (replaces the old check-then-act gate, review
    /// finding #2). Under the single ledger lock: prune expired entries, then —
    /// if `peer` already holds a guard/reservation, allow it (a retry reuses its
    /// own slot and adds nothing); else if there is room, insert a `Reserved`
    /// hold and allow it; else the node is at capacity, refuse. Because the check
    /// and the insert are one locked operation, two concurrent NEW peers cannot
    /// both pass at `MAX - 1`.
    fn try_reserve(&mut self, peer: NodeId, now: Instant) -> bool {
        self.prune(now);
        if self.entries.contains_key(&peer) {
            return true;
        }
        if self.entries.len() >= ADMISSION_LEDGER_MAX_ENTRIES {
            return false;
        }
        self.entries
            .insert(peer, AdmissionRecord::Reserved { started_at: now });
        true
    }

    /// Release a capacity reservation on a pre-dispatch failure. Removes the entry
    /// ONLY if it is still `Reserved` — never a real dispatch/settled guard.
    fn release_reservation(&mut self, peer: &NodeId) {
        if matches!(self.entries.get(peer), Some(AdmissionRecord::Reserved { .. })) {
            self.entries.remove(peer);
        }
    }

    /// Record that we are ABOUT to dispatch a payment for `peer` (replaces the
    /// `Reserved` hold). Carries the BOLT11 hash so a retry can probe it.
    /// Unknown outcomes remain reserved until positive failure evidence.
    fn record_dispatch_unknown(
        &mut self,
        peer: NodeId,
        payment_hash: String,
        amount_msat: u64,
        _now: Instant,
    ) {
        self.entries.insert(
            peer,
            AdmissionRecord::DispatchUnknown {
                payment_hash,
                amount_msat,
            },
        );
    }

    /// Promote a `DispatchUnknown` to a CONFIRMED `InFlight` guard once the
    /// backend accepts the payment (no TTL — a confirmed pending HTLC must not
    /// silently expire and re-open double-pay).
    fn promote_to_inflight(&mut self, peer: NodeId, payment_hash: String, amount_msat: u64) {
        self.entries.insert(
            peer,
            AdmissionRecord::InFlight {
                payment_hash,
                amount_msat,
            },
        );
    }

    /// Record that an admission payment to `peer` settled at `now`. Called the
    /// moment settlement is confirmed — BEFORE anything else that can fail — so
    /// no later error path can lead a retry back into paying.
    fn record_settled(&mut self, peer: NodeId, now: Instant) {
        self.prune(now);
        self.entries.insert(
            peer,
            AdmissionRecord::Settled {
                settled_at: now,
                recovered: false,
                envelope: None,
                delivered: false,
            },
        );
    }

    /// Attach the signed admission envelope to the recorded settlement so a
    /// retry can re-send the proof instead of re-paying.
    fn attach_envelope(&mut self, peer: &NodeId, envelope: konsensus_core::UkmEnvelope) {
        if let Some(AdmissionRecord::Settled {
            envelope: stored, ..
        }) = self.entries.get_mut(peer)
        {
            *stored = Some(Box::new(envelope));
        }
    }

    /// Clear a terminal failed/expired tracked payment (`InFlight` OR
    /// `DispatchUnknown`) with the matching hash so a later admission can request
    /// a fresh invoice. Never clears a settled record.
    fn clear_tracked(&mut self, peer: &NodeId, payment_hash: &str) {
        let matches_hash = match self.entries.get(peer) {
            Some(AdmissionRecord::InFlight { payment_hash: h, .. })
            | Some(AdmissionRecord::DispatchUnknown { payment_hash: h, .. }) => h == payment_hash,
            _ => false,
        };
        if matches_hash {
            self.entries.remove(peer);
        }
    }

    /// Whether the settled proof to `peer` may already have gone out.
    fn delivered(&self, peer: &NodeId) -> bool {
        matches!(self.entries.get(peer), Some(AdmissionRecord::Settled { delivered: true, .. }))
    }

    /// Record whether the settled proof to `peer` may have gone out.
    fn set_delivered(&mut self, peer: &NodeId, value: bool) {
        if let Some(AdmissionRecord::Settled { delivered, .. }) = self.entries.get_mut(peer) {
            *delivered = value;
        }
    }

    /// How a settled admission relates to our connection to `peer`,
    /// established at `connected_since`, on which our live paid flag is
    /// `paid_on_live`.
    ///
    /// Another payment is authorized (`Consumed`, and the record is forgotten)
    /// only with evidence that the proof went out on an EARLIER connection: it
    /// may have been written, the live connection is not the one marked paid,
    /// and it is a different connection (recovered after a restart, or opened
    /// after the settlement). A proof that never went out is `Unsent`, whatever
    /// the timestamps say, so a flap between settlement and send never buys the
    /// admission twice. An unknown generation counts as covered, so an
    /// untracked transport never pays twice.
    fn settled_coverage(
        &mut self,
        peer: &NodeId,
        connected_since: Option<Instant>,
        paid_on_live: bool,
        now: Instant,
    ) -> SettledCoverage {
        // The live paid flag wins over any record (or none): this connection
        // was paid for, whatever the cache still holds.
        if paid_on_live {
            return SettledCoverage::Covered;
        }
        let Some(AdmissionRecord::Settled { settled_at, recovered, delivered, .. }) = self.entries.get(peer) else {
            self.prune(now);
            return SettledCoverage::NoRecord;
        };
        if !*delivered {
            return SettledCoverage::Unsent;
        }
        if connected_since.is_some_and(|since| *recovered || *settled_at < since) {
            self.entries.remove(peer);
            return SettledCoverage::Consumed;
        }
        SettledCoverage::Covered
    }

    /// What we know about a prior admission to `peer` as of `now`.
    fn prior_admission(&self, peer: &NodeId, now: Instant) -> PriorAdmission {
        match self.entries.get(peer) {
            Some(AdmissionRecord::InFlight {
                payment_hash,
                amount_msat,
            }) => PriorAdmission::InFlight {
                payment_hash: payment_hash.clone(),
                amount_msat: *amount_msat,
            },
            Some(AdmissionRecord::DispatchUnknown {
                payment_hash,
                amount_msat,
                ..
            }) => {
                PriorAdmission::DispatchUnknown {
                    payment_hash: payment_hash.clone(),
                    amount_msat: *amount_msat,
                }
            }
            Some(AdmissionRecord::Settled {
                settled_at,
                envelope,
                ..
            }) if now.saturating_duration_since(*settled_at) < ADMISSION_SETTLED_TTL => {
                match envelope {
                    Some(env) => PriorAdmission::SettledWithProof(env.clone()),
                    None => PriorAdmission::SettledNoProof,
                }
            }
            // Bare `Reserved`, or any expired record: a retry re-drives the paid
            // path and `try_reserve` treats the peer's own reservation as held.
            _ => PriorAdmission::None,
        }
    }

    /// Drop ONLY expired entries. A live CONFIRMED guard is NEVER evicted:
    /// `InFlight` has no TTL at all (forgetting a pending HTLC would re-open
    /// double-pay); `DispatchUnknown` also has no TTL. The settled cache expires
    /// but durable attempts reload it; bare reservations have a short TTL. Capacity is enforced at
    /// admission time by [`Self::try_reserve`], never by evicting a live guard.
    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, e| match e {
            AdmissionRecord::InFlight { .. } => true,
            AdmissionRecord::Reserved { started_at } => {
                now.saturating_duration_since(*started_at) < ADMISSION_RESERVED_TTL
            }
            AdmissionRecord::DispatchUnknown { .. } => true,
            AdmissionRecord::Settled { settled_at, .. } => {
                now.saturating_duration_since(*settled_at) < ADMISSION_SETTLED_TTL
            }
        });
        self.quotes.retain(|peer, _| self.entries.contains_key(peer));
        self.readmissions.retain(|peer, _| self.entries.contains_key(peer));
    }
}

/// Lock this node's ledger, recovering from poison: a panic elsewhere must
/// not turn into a payment-path panic here. Never held across `await`.
fn lock_admission_ledger(state: &AppState) -> std::sync::MutexGuard<'_, AdmissionLedger> {
    state
        .message_runtime
        .admission_ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Per-peer admission singleflight locks.
///
/// The [`AdmissionLedger`] alone closes the SEQUENTIAL retry double-pay but not
/// the CONCURRENT one: two simultaneous composes to the same no-session peer
/// would both read [`PriorAdmission::None`] before either records a settlement,
/// and both pay (review finding, 2026-07-06). Serializing the whole admission
/// attempt per peer closes that window: the second caller waits on this lock,
/// then re-reads the ledger and takes the resend path instead of paying.
///
/// The map itself is guarded by a `std` mutex held only to clone out the
/// per-peer `Arc` (never across `await`); the per-peer lock is a `tokio` mutex
/// held across the full admission attempt (invoice request → pay → settle →
/// envelope), which is a bounded wait: every awaited step inside has its own
/// timeout. Entries nobody holds are pruned once the map exceeds the cap
/// (fail-safe direction: pruning only forgets an idle lock, and the ledger
/// still suppresses re-pay).
fn admission_locks(
    state: &AppState,
) -> &std::sync::Mutex<std::collections::HashMap<NodeId, Arc<tokio::sync::Mutex<()>>>> {
    &state.message_runtime.admission_locks
}

/// Acquire the per-peer admission lock (see [`admission_locks`]).
///
/// Returns `None` when the node is at admission-lock capacity for a NEW peer:
/// the map is full of locks that are all currently held or awaited (so idle-lock
/// pruning frees nothing). Failing closed here bounds the number of concurrent
/// distinct-peer admission attempts (review finding #3, 2026-07-07) rather than
/// growing the map past the cap. An EXISTING peer's lock is always returned — a
/// retry must be able to serialize on its own in-flight attempt.
async fn acquire_peer_admission_lock(
    state: &AppState,
    peer: &NodeId,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let per_peer = {
        let mut map = admission_locks(state)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = map.get(peer) {
            Arc::clone(existing)
        } else {
            if map.len() >= ADMISSION_LEDGER_MAX_ENTRIES {
                // Drop locks no task currently holds or awaits (map holds the only Arc).
                map.retain(|_, lock| Arc::strong_count(lock) > 1);
            }
            if map.len() >= ADMISSION_LEDGER_MAX_ENTRIES {
                // Still full of active locks — fail closed for this new peer.
                return None;
            }
            Arc::clone(map.entry(*peer).or_default())
        }
    };
    Some(per_peer.lock_owned().await)
}

/// RAII release of a pre-dispatch admission [`AdmissionRecord::Reserved`] slot.
///
/// A reservation is taken atomically before the invoice round-trip. If the
/// admission attempt returns before it commits to a dispatch guard (any `?`
/// early-return during invoice request / parse / price-check, or a panic), this
/// frees the slot so capacity is not leaked. Once we record a `DispatchUnknown`
/// (i.e. we are about to pay), `committed` is set and the slot is left in place —
/// it now has its own bounded lifecycle in the ledger.
struct ReservationGuard<'a> {
    state: &'a AppState,
    peer: &'a NodeId,
    committed: bool,
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            lock_admission_ledger(self.state).release_reservation(self.peer);
        }
    }
}

/// Poll a trackable admission payment to terminal settlement.
///
/// Unlike the generic [`await_settlement`], this helper knows about the
/// admission ledger. If a trackable payment remains pending through the timeout,
/// the ledger entry is intentionally kept so a retry resumes polling the same
/// payment hash instead of paying again. Only terminal failed/expired states
/// clear the in-flight entry and reopen the paid path.
///
/// `updates` must have been subscribed before the payment was dispatched, or
/// on resume before its status was first probed.
async fn await_admission_settlement(
    state: &AppState,
    peer_id: &NodeId,
    updates: SettlementUpdates,
    initial: PaymentDetails,
    resumed: bool,
) -> Result<PaymentDetails, ApiError> {
    let validate = |details: &PaymentDetails| -> Result<(), ApiError> {
        match lock_admission_ledger(state).prior_admission(peer_id, Instant::now()) {
            PriorAdmission::InFlight { payment_hash, amount_msat } | PriorAdmission::DispatchUnknown { payment_hash, amount_msat }
                if details.payment_hash == payment_hash && details.amount_msat == amount_msat && details.direction == PaymentDirection::Outgoing => Ok(()),
            _ => Err(ApiError::PaymentUnresolved("admission backend returned a different payment identity".into())),
        }
    };
    validate(&initial)?;
    match initial.status {
        PaymentStatus::Settled => return Ok(initial),
        PaymentStatus::Failed | PaymentStatus::Expired => {
            super::admission_journal::clear_failed(state, peer_id)?;
            lock_admission_ledger(state).clear_tracked(peer_id, &initial.payment_hash);
            return Err(ApiError::Lightning(format!(
                "admission invoice payment failed before settlement: {:?}",
                initial.status
            )));
        }
        PaymentStatus::Pending | PaymentStatus::InFlight => {}
    }

    if initial.payment_hash.is_empty() {
        return Err(ApiError::Lightning(
            "admission invoice dispatched but returned no payment hash to confirm settlement \
             -- not retrying to avoid a double payment"
                .into(),
        ));
    }

    let mut poll = SettlementPoll::new(updates, &initial.payment_hash);
    loop {
        poll.wait().await;

        // A resumed admission may never have had an answer, and the wallet then names
        // the failure of an earlier payment of its invoice. About one that was sent
        // just now the wallet has answered: what it says is of it.
        let answer = if resumed {
            once::status(state, &initial.payment_hash, once::Payer::Admission(None)).await
        } else {
            state.lightning.get_payment_status(&initial.payment_hash).await.map(once::Told::Is)
        };
        let details = match answer {
            Ok(once::Told::Is(details)) => details,
            // The next send ends it (`admission_over`).
            Ok(once::Told::Unknown) => {
                return Err(ApiError::PaymentUnresolved(
                    "nobody can tell any more whether the admission payment arrived; send again".into(),
                ));
            }
            Err(e) => {
                return Err(ApiError::Lightning(format!(
                    "admission invoice: failed to poll payment status: {e}"
                )));
            }
        };

        validate(&details)?;
        match details.status {
            PaymentStatus::Settled => return Ok(details),
            PaymentStatus::Failed | PaymentStatus::Expired => {
                super::admission_journal::clear_failed(state, peer_id)?;
                lock_admission_ledger(state).clear_tracked(peer_id, &initial.payment_hash);
                return Err(ApiError::Lightning(format!(
                    "admission invoice payment failed: {:?}",
                    details.status
                )));
            }
            PaymentStatus::Pending | PaymentStatus::InFlight => {
                if poll.timed_out() {
                    return Err(ApiError::Lightning(format!(
                        "admission invoice payment {} still in flight after {}s -- \
                         not paying another invoice; retry will resume polling this payment",
                        initial.payment_hash,
                        PAYMENT_SETTLE_TIMEOUT.as_secs()
                    )));
                }
            }
        }
    }
}

/// Called under the per-peer admission lock for both immediate and recovered
/// settlement. The notification belongs to the original attempt, not the
/// retrying client's grant. The journal marker prevents proof replay duplicates.
fn report_readmission_settlement(state: &AppState, peer: &NodeId, amount_msat: u64) -> Result<(), ApiError> {
    let mut journal = super::admission_journal::load(state, peer)?;
    let event = journal.as_ref().and_then(|a| a.readmission.clone())
        .or_else(|| lock_admission_ledger(state).readmissions.get(peer).cloned());
    let Some(mut event) = event.filter(|e| !e.reported) else { return Ok(()); };
    event.reported = true;
    if let Some(attempt) = &mut journal {
        attempt.readmission = Some(event.clone());
        super::admission_journal::save(state, peer, attempt)?;
    }
    lock_admission_ledger(state).readmissions.insert(*peer, event.clone());
    state.audit_log.membrane().readmission_paid(peer, amount_msat, event.budget_msat);
    Ok(())
}

/// Record in the ledger and the journal whether the settled proof to `peer`
/// may have gone out.
fn set_proof_delivered(state: &AppState, peer: &NodeId, delivered: bool) -> Result<(), ApiError> {
    lock_admission_ledger(state).set_delivered(peer, delivered);
    if let Some(mut attempt) = super::admission_journal::load(state, peer)? {
        if attempt.envelope.is_some() && attempt.proof_delivered != delivered {
            attempt.proof_delivered = delivered;
            super::admission_journal::save(state, peer, &attempt)?;
        }
    }
    Ok(())
}

/// PSI-SPEED: bounds the prekey offers the payer sends right after its proof.
///
/// One of three separate limiters, one per eager path (this one, the payee's
/// offer after promotion in `msg_handler`, and the payer's reply in
/// `session_handler`). They are deliberately not shared: each path runs in its
/// own task (this one in API handlers, the others in their own loops), and in
/// one first contact the payer's offer here and its reply there go to the same
/// peer within milliseconds, so a shared per-peer cooldown would drop the
/// reply that the lower-NodeId payee needs. Each is bounded on its own (one
/// offer per peer per 10 s, 16 per second), so the node-wide total is at most
/// three times that.
fn eager_offers(state: &AppState) -> std::sync::MutexGuard<'_, konsensus_message::EagerOfferLimiter> {
    state
        .message_runtime
        .eager_offers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// PSI-SPEED: right after the admission proof went out, offer our X3DH prekey
/// on the same connection, so the session does not wait for the next
/// self-heal tick. Offering it to the node we just paid is part of the act we
/// bought (BUG-PSI); nothing is offered unless that very connection generation
/// is still the live one and marked paid, and the offer is rate-limited. The
/// payee usually reads this before its own promotion and drops it; the session
/// then forms from the payee's offer on promotion (and our reply to it).
/// Best-effort: the periodic self-heal remains the fallback.
async fn offer_prekey_after_proof(state: &AppState, peer_id: &NodeId, since: Option<Instant>) {
    let Some(since) = since else { return };
    if state.session_manager.can_send(peer_id).await {
        return;
    }
    if !eager_offers(state).allow(peer_id, Instant::now()) {
        tracing::debug!(peer = %peer_id, "eager PrekeyOffer after proof rate-limited; self-heal will offer");
        return;
    }
    let frame = match serde_json::to_value(state.session_manager.prekey_bundle().await)
        .map_err(|e| e.to_string())
        .and_then(|bundle| Frame::PrekeyOffer { bundle }.to_bytes().map_err(|e| e.to_string()))
    {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(peer = %peer_id, error = %e, "failed to build eager PrekeyOffer");
            return;
        }
    };
    // Written only on generation `since`, and only while it is still marked
    // paid: checked under that connection's lock, never via a fresh NodeId
    // lookup that could land on an unpaid replacement.
    match state.transport.send_raw_frame_on_paid_connection(peer_id, since, &frame).await {
        Ok(()) => tracing::info!(peer = %peer_id, "sent PrekeyOffer right after the admission proof (PSI-SPEED)"),
        Err(e) => tracing::warn!(peer = %peer_id, error = %e, "failed to send eager PrekeyOffer after the admission proof"),
    }
}

/// Send the admission proof on connection generation `since` (captured by the
/// caller, who marked that generation paid) and on no other.
///
/// The proof is recorded as possibly delivered BEFORE the write, so a crash
/// mid-send errs toward "consumed". If the transport proves nothing was
/// written (the generation was replaced or is gone), the record goes back to
/// what it was before this attempt: a proof that never went out stays unspent
/// (a retry delivers it on the live connection instead of paying again), and
/// a re-send of a proof that already went out never makes it look unspent.
async fn send_admission_proof(
    state: &AppState,
    peer_id: &NodeId,
    since: Option<Instant>,
    envelope: &konsensus_core::UkmEnvelope,
    on_error: impl FnOnce(konsensus_core::traits::transport::TransportError) -> ApiError,
) -> Result<(), ApiError> {
    let before = lock_admission_ledger(state).delivered(peer_id);
    set_proof_delivered(state, peer_id, true)?;
    match state.transport.send_on_connection(peer_id, since, envelope).await {
        Ok(()) => {
            offer_prekey_after_proof(state, peer_id, since).await;
            Ok(())
        }
        Err(e) => {
            if matches!(e, konsensus_core::traits::transport::TransportError::NotConnected(_)) {
                tracing::warn!(
                    peer = %peer_id,
                    error = %e,
                    "admission proof not sent: the connection it was bound to is gone"
                );
                set_proof_delivered(state, peer_id, before)?;
            }
            Err(on_error(e))
        }
    }
}

/// Record a settled admission, build its signed proof envelope, attach it to the
/// ledger, and deliver it. The settlement is recorded before proof construction
/// so any malformed-preimage/backend-contract error still suppresses re-pay.
async fn deliver_settled_admission(
    state: &AppState,
    peer_id: &NodeId,
    settled: PaymentDetails,
) -> Result<(), ApiError> {
    report_readmission_settlement(state, peer_id, settled.amount_msat)?;
    lock_admission_ledger(state).record_settled(*peer_id, Instant::now());
    // Marked BEFORE the proof goes out. Besides guarding against a second
    // payment, this is what lets the payee's replies that complete the act we
    // paid for (its prekey and session handshake, acks, prices) through our own
    // P2 gate on this connection (BUG-PSI). It dies with the connection.
    //
    // The generation is captured ONCE: the proof below is sent on this same
    // connection or not at all (`send_on_connection`), so the connection marked
    // paid and the connection the proof admits cannot differ.
    let since = state.transport.connected_since(peer_id).await;
    if let Some(since) = since {
        state.transport.mark_admission_paid(peer_id, since).await;
    }

    let preimage_hex = settled.preimage.ok_or_else(|| {
        ApiError::Lightning("admission invoice settled but no preimage returned".into())
    })?;
    let preimage_bytes: [u8; 32] = hex::decode(&preimage_hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| {
            ApiError::Lightning(format!(
                "malformed preimage from admission invoice: {preimage_hex}"
            ))
        })?;
    let hash_bytes: [u8; 32] = Sha256::digest(preimage_bytes).into();
    if hex::encode(hash_bytes) != settled.payment_hash {
        return Err(ApiError::Lightning("admission preimage does not match invoice".into()));
    }

    let proof = konsensus_core::PaymentProof::new(hash_bytes, preimage_bytes, settled.amount_msat);

    // Build + sign the admission envelope and send it on the pre-session control
    // path that reaches the target's gate.
    //
    // The payload is a fixed NON-EMPTY sentinel, NOT `Vec::new()`: the receiver's
    // first gate step is `UkmEnvelope::validate()`, which rejects an empty
    // ciphertext before the settlement check.
    let sender = *state.identity.node_id();
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        konsensus_core::kind::KIND_CHAT,
        sender,
        Recipient::Node(*peer_id),
        ADMISSION_ENVELOPE_MARKER.to_vec(),
        proof,
    )
    .build();
    let sig = state.identity.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

    // Attach the signed proof to the ledger BEFORE attempting delivery: if the
    // send fails now, a retry re-sends this envelope instead of paying again.
    lock_admission_ledger(state).attach_envelope(peer_id, envelope.clone());
    let previous = super::admission_journal::load(state, peer_id)?;
    super::admission_journal::save(state, peer_id, &super::admission_journal::Attempt {
        dispatch_started: true,
        previous_attempt: None,
        operation: previous.as_ref().and_then(|a| a.operation.clone()),
        max_routing_fee_msat: previous.as_ref().and_then(|a| a.max_routing_fee_msat),
        readmission: previous.as_ref().and_then(|a| a.readmission.clone())
            .or_else(|| lock_admission_ledger(state).readmissions.get(peer_id).cloned()),
        original_reservation: previous.as_ref().and_then(|a| a.original_reservation.clone()),
        message_may_have_dispatched: previous.as_ref().is_some_and(|a| a.message_may_have_dispatched),
        payment_hash: settled.payment_hash.clone(), amount_msat: settled.amount_msat,
        quote: lock_admission_ledger(state).quotes.get(peer_id).copied(), envelope: Some(envelope.clone()),
        settled_at_unix: Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()),
        proof_delivered: false,
    })?;

    send_admission_proof(state, peer_id, since, &envelope, |e| {
        ApiError::Internal(format!(
            "admission payment settled but delivering the admission envelope failed \
             (a retry will re-send the paid proof, not pay again): {e}"
        ))
    })
    .await?;

    tracing::info!(
        peer = %peer_id,
        admission_msat = settled.amount_msat,
        "first-contact admission: settled recipient-priced admission invoice + delivered signed admission envelope"
    );

    Ok(())
}

/// Sender-side paid first-contact for a `price_open` stranger.
///
/// When `compose` cannot establish an E2EE session with a non-whitelisted peer,
/// the target is withholding its X3DH prekey until we become *privileged*, and
/// we become privileged only when the target's payment gate accepts a settled,
/// recipient-bound payment from us (promote-on-paid, `msg_handler.rs:257`). This
/// function performs exactly that admission step:
///
/// Admission is **invoice-based**, not keysend: we send the target a
/// `Frame::RequestInvoice` with the reserved `konsensus:admission` purpose (the
/// one request an unprivileged peer is allowed to make, `session_handler.rs`).
/// The target re-prices it from *its own* `PricingEngine` at `KIND_CHAT` and
/// returns a BOLT11 — which carries its own routing (including private-channel
/// route hints), so we can pay it WITHOUT knowing the target's Lightning pubkey
/// (`price_open` withholds it) and WITHOUT a public multi-hop route. We pay the
/// invoice, then deliver a signed admission envelope carrying the settled proof;
/// the target gate-checks the signed *outer* envelope before any decrypt and
/// fires promote-on-paid (`msg_handler.rs:257`).
///
/// Money-path safety: the target sets the price (recipient-priced, NEVER caller
/// input); we accept it only in `1..=`[`ADMISSION_MAX_MSAT`] to bound a malicious
/// invoice; [`await_admission_settlement`] is the double-pay guard for a SINGLE
/// attempt (no re-dispatch of an in-flight payment); the [`AdmissionLedger`] is
/// the double-pay guard across SEQUENTIAL attempts (a compose retried after the
/// payment/session-poll timeout resumes or re-sends the already-paid admission
/// proof instead of paying again); the per-peer lock ([`admission_locks`]) is the double-pay
/// guard across CONCURRENT attempts (simultaneous composes to the same stranger
/// serialize here, so the loser of the race re-reads the ledger and resends).
///
/// Returns `Ok(())` once the admission envelope is dispatched (or re-dispatched
/// from the ledger on a retry). The caller then waits for the session to
/// establish and retries the real (E2EE) send.
/// Financial state survives every operational exit. G1 reserves the checked
/// first-contact aggregate once; re-admission owns a separate budget debit.
#[derive(Default)]
pub(crate) struct FirstContactCharge {
    operation: Option<super::operations::Operation>,
    fee_ceiling_msat: u64,
    reserved_msat: u64,
    pub(crate) settled_msat: u64,
    /// Settled re-admission is reported, but has its own budget reservation.
    pub(crate) readmission_msat: u64,
    /// A separate admission debit may be unresolved before any message dispatch.
    pub(crate) readmission_blocks_message: bool,
    message_price: Option<u64>,
    /// All-in message amount a fresh re-admission quote reserved in the grant
    /// (the parent's top-up), if any.
    message_reserved_all_in: Option<u64>,
    /// Message principal this call last authorized the wallet to pay; a
    /// fresh signed quote on re-admission may reprice it (#111 finding 2).
    message_authorized: Option<u64>,
    message_settled: u64,
    current_dispatch: bool,
    /// Reconciled prior payment, never attributed to this call's grant/debit.
    prior_settled_msat: u64,
    /// What earlier tries of this operation paid, all-in. The caps this charge
    /// is held to are already less by it; it is named when one refuses.
    paid_before_msat: u64,
}
impl FirstContactCharge {
    /// A charge whose admission bookkeeping is journaled on `operation`.
    pub(crate) fn for_operation(operation: super::operations::Operation) -> Self {
        Self { operation: Some(operation), ..Self::default() }
    }

    /// A connection can change again during one compose. Retain every paid or
    /// uncertain admission instead of overwriting the earlier attempt.
    fn include_attempt(&mut self, attempt: Self) {
        self.fee_ceiling_msat = self.fee_ceiling_msat.saturating_add(attempt.fee_ceiling_msat);
        self.reserved_msat = self.reserved_msat.saturating_add(attempt.reserved_msat);
        self.settled_msat = self.settled_msat.saturating_add(attempt.settled_msat);
        self.prior_settled_msat = self.prior_settled_msat.saturating_add(attempt.prior_settled_msat);
        self.current_dispatch |= attempt.current_dispatch;
        if attempt.message_price.is_some() { self.message_price = attempt.message_price; }
        if attempt.message_reserved_all_in.is_some() { self.message_reserved_all_in = attempt.message_reserved_all_in; }
    }
    pub(crate) fn error(&self, error: ApiError) -> ApiError {
        if self.reserved_msat > self.settled_msat {
            return ApiError::PaymentUnresolved(format!(
                "admission outcome unknown; {} msat remains reserved: {error}",
                self.reserved_msat
            ));
        }
        // A recovered admission belongs to an earlier call. A definitive cap
        // or grant refusal before this call paid must retain its API/N2 code,
        // and so must a refusal before dispatch (a session handover): this call
        // paid nothing, so compose releases it as unpaid and the grant's pause
        // does not count it.
        if self.settled_msat == 0 && self.message_settled == 0
            && matches!(error.without_reason(), ApiError::PriceCapExceeded(_) | ApiError::BudgetExceeded(_) | ApiError::NotDispatched(_))
        {
            return error;
        }
        if self.settled_msat == 0 && self.message_settled == 0 && self.prior_settled_msat == 0 {
            return error;
        }
        match error {
            ApiError::PaymentUnresolved(reason) => ApiError::PaymentUnresolved(format!("admission settled for {} msat; message outcome unknown: {reason}", self.settled_msat)),
            ApiError::PaymentProofUnavailable { amount_msat, reason } => ApiError::PaymentProofUnavailable { amount_msat: self.settled_msat.saturating_add(amount_msat), reason },
            other => ApiError::PaymentProofUnavailable { amount_msat: self.settled_msat + self.message_settled, reason: format!("payment settled but send did not complete (prior admission: {} msat; current call: {} msat): {other}", self.prior_settled_msat, self.settled_msat + self.message_settled) },
        }
    }
}

/// A stranger's quote, validated: the admission invoice and the signed price
/// of the first message.
struct AdmissionQuote {
    invoice: lightning_invoice::Bolt11Invoice,
    admission_msat: u64,
    message_price: u64,
    /// When the quote stops being payable, unix seconds.
    expires_at_unix: u64,
}

/// Ask the target for its signed admission invoice (F1 payment preparation).
/// The requested amount is a hint only — the target re-prices from its own
/// engine. `debit` authorizes starting the request for a metered caller.
async fn request_admission_invoice(
    state: &AppState,
    peer_id: &NodeId,
    kind: u16,
    debit: &Debit,
) -> Result<(String, InvoiceResponseData), ApiError> {
    if kind != konsensus_core::kind::KIND_CHAT {
        return Err(ApiError::BadRequest("first contact must be a chat message".into()));
    }
    let current_block_height = crate::error::chain_tip(state).await?;
    let peer_announced = state
        .peer_prices
        .get_fresh_discounted_peer_price(
            peer_id,
            konsensus_core::kind::KIND_CHAT,
            current_block_height,
            MAX_PRICE_AGE,
        )
        .await;
    let own_price = state
        .pricing
        .get_price_msat(konsensus_core::kind::KIND_CHAT)
        .await
        .map_err(crate::error::pricing_error)?;
    let requested_msat = derive_admission_msat(peer_announced, own_price);
    let request_id = konsensus_core::admission_quote::request_id(
        peer_id, state.identity.node_id(), std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
    );
    let (tx, rx) = oneshot::channel::<InvoiceRequestOutcome>();
    {
        let mut requests = state.invoice_requests.lock().await;
        if requests.len() >= MAX_PENDING_INVOICE_REQUESTS {
            return Err(ApiError::Internal(
                "Too many pending invoice requests — try again shortly".into(),
            ));
        }
        requests.insert(request_id.clone(), tx);
    }
    let _binding = invoice_refusal::bind(&request_id, *peer_id);
    let frame = Frame::RequestInvoice {
        request_id: request_id.clone(),
        amount_msat: requested_msat,
        purpose: format!("{ADMISSION_INVOICE_PURPOSE}:{kind}"),
    };
    let frame_bytes = frame
        .to_bytes()
        .map_err(|e| ApiError::Internal(format!("frame serialization error: {e}")))?;
    let sent = match debit.request_invoice(state.transport.send_raw_frame(peer_id, &frame_bytes)).await {
        Ok(sent) => sent,
        Err(refused) => {
            state.invoice_requests.lock().await.remove(&request_id);
            return Err(refused);
        }
    };
    if let Err(e) = sent {
        state.invoice_requests.lock().await.remove(&request_id);
        return Err(ApiError::Internal(format!(
            "failed to send admission invoice request: {e}"
        )));
    }

    // Await the target's repriced BOLT11.
    let response = tokio::time::timeout(INVOICE_REQUEST_TIMEOUT, rx)
        .await
        .map_err(|_| {
            let rid = request_id.clone();
            let reqs = Arc::clone(&state.invoice_requests);
            tokio::spawn(async move {
                reqs.lock().await.remove(&rid);
            });
            ApiError::Internal(
                "admission invoice request timed out — target did not respond".into(),
            )
        })?
        .map_err(|_| ApiError::Lightning("target could not create an admission invoice".into()))?
        .map_err(|error| {
            if error.recipient != *peer_id {
                return ApiError::Lightning("invoice refusal came from another recipient".into());
            }
            if let Some(reason) = invoice_refusal::not_ready_reason(&error.reason) {
                ApiError::PeerNotReady { reason }
            } else if error.reason == "disk_low" {
                ApiError::NotDispatched("disk_low".into())
            } else if error.recipient == *peer_id && error.reason == "stateless_quote_unsupported" {
                ApiError::StatelessQuoteUnsupported
            } else if error.recipient == *peer_id
                && error.reason == invoice_refusal::ADMISSION_RATE_LIMITED
            {
                ApiError::TooManyRequests(format!(
                    "the target rate-limits admission quotes; retry in {} s",
                    ADMISSION_QUOTE_WINDOW.as_secs()
                ))
            } else {
                ApiError::Lightning("target refused admission quote".into())
            }
        })?;
    Ok((request_id, response))
}

/// How far a BOLT11 `timestamp` may lead the payer's clock.
///
/// BOLT11 timestamps are whole seconds from the **recipient** clock. A payer
/// a fraction of a second behind NTP can see a same-second invoice as
/// future-dated and refuse it before dispatch (`duration_since_epoch() > now`
/// with zero slack). This bound is **only** for that future-timestamp check:
/// it must not extend invoice expiry, the live attempt window, or what is paid.
const INVOICE_TIMESTAMP_SKEW: Duration = Duration::from_secs(5);

/// Admission-invoice time bounds with an injected payer clock (`now`).
///
/// `attempt_end` is the unix second the live attempt expires
/// ([`konsensus_core::admission_quote::expires_at`]). Relative TTL must still
/// be ≤ [`konsensus_core::admission_quote::EXPIRY_SECS`].
fn admission_invoice_time_valid(
    created: Duration,
    expires_at: Option<Duration>,
    relative_expiry_secs: u64,
    now: Duration,
    attempt_end: Option<u64>,
) -> bool {
    let Some(end) = attempt_end else {
        return false;
    };
    if created > now.saturating_add(INVOICE_TIMESTAMP_SKEW) {
        return false;
    }
    let Some(expiry) = expires_at else {
        return false;
    };
    // Payer clock: already expired. Do not add skew here (would keep paying).
    if now >= expiry {
        return false;
    }
    // Live attempt window. Do not add skew here (would stretch the attempt).
    if expiry > Duration::from_secs(end) {
        return false;
    }
    relative_expiry_secs <= u64::from(konsensus_core::admission_quote::EXPIRY_SECS)
}

/// Check a target's admission invoice before anything is paid: the
/// authenticated responder, its bounded price, hash, live request-bound
/// expiry, known payee and the signed first-message price.
async fn validate_admission_invoice(
    state: &AppState,
    peer_id: &NodeId,
    request_id: &str,
    response: &InvoiceResponseData,
) -> Result<AdmissionQuote, ApiError> {
    // The Noise session authenticates the target that authorized this invoice.
    // Do not trust the UUID alone: a different peer cannot redirect payment.
    if response.recipient != *peer_id {
        invoice_carrier_refused(state, peer_id, &response.recipient);
        return Err(ApiError::Lightning(
            "admission invoice came from another recipient".into(),
        ));
    }
    // 3. Parse + bound the target's price (recipient-priced; accept up to the cap).
    let invoice = response
        .bolt11
        .parse::<lightning_invoice::Bolt11Invoice>()
        .map_err(|e| ApiError::Lightning(format!("target returned invalid BOLT11: {e}")))?;
    let admission_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
        ApiError::Lightning("target returned an amountless admission invoice".into())
    })?;
    if admission_msat > ADMISSION_MAX_MSAT {
        return Err(ApiError::PriceCapExceeded(format!(
            "{peer_id} asks {admission_msat} msat for admission, more than the {ADMISSION_MAX_MSAT} msat \
             this node ever pays for one; no invoice was paid"
        )).with_reason(ADMISSION_ABOVE_LIMIT));
    }
    if !admission_price_acceptable(admission_msat) {
        return Err(ApiError::Lightning(format!(
            "target admission price {admission_msat} msat outside accepted range (1..={ADMISSION_MAX_MSAT})"
        )));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let attempt_expiry = konsensus_core::admission_quote::expires_at(
        request_id, peer_id, state.identity.node_id(), now.as_secs(),
    );
    // A short relative TTL alone does not bound a future-dated or delayed
    // invoice. Its signed absolute expiry must fit the original live attempt.
    // The only slack is `INVOICE_TIMESTAMP_SKEW` on the BOLT11 timestamp
    // itself (recipient clock); it must not stretch expiry or the attempt.
    let valid_invoice_time = admission_invoice_time_valid(
        invoice.duration_since_epoch(),
        invoice.expires_at(),
        invoice.expiry_time().as_secs(),
        now,
        attempt_expiry,
    );
    if response.payment_hash != invoice.payment_hash().to_string() || !valid_invoice_time {
        return Err(ApiError::Lightning(
            "admission invoice hash/expiry mismatch".into(),
        ));
    }
    require_invoice_payee_bound(
        state,
        peer_id,
        response.payee_binding.as_ref(),
        &invoice,
        "admission invoice payee does not match recipient",
    )
    .await?;
    let prefix = format!("konsensus:{request_id}:message=");
    let message_price = invoice
        .description()
        .to_string()
        .strip_prefix(&prefix)
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or_else(|| {
            ApiError::Lightning("target did not sign a request-bound message quote".into())
        })?;
    let message_price = super::caps::payable(message_price);
    // G1: reserve the aggregate cap once BEFORE requesting this invoice,
    // then resolve that same reservation once using the actual combined total.
    // See docs/v2/F1-CAPPED-FIRST-CONTACT.md; never debit only the message.
    // The target is authoritative for BOTH prices. A stale local price cannot
    // spuriously reject a stranger or cause an additional unchecked payment.
    let expires_at_unix = invoice.expires_at().ok_or_else(|| ApiError::Lightning("admission invoice expiry overflow".into()))?.as_secs();
    Ok(AdmissionQuote {
        invoice,
        admission_msat,
        message_price,
        expires_at_unix,
    })
}

/// Quotes the owner has seen, by peer: the send pays exactly this invoice while
/// it is valid, so confirming never makes the target issue a second one (it
/// rate-limits strangers). Memory only; one per peer; validated again on use.
/// Bound to the connection generation that obtained the quote — a reconnect
/// must fetch a fresh one (review #111 finding 5).
pub(crate) struct CachedQuote {
    request_id: String,
    response: InvoiceResponseData,
    expires_at_unix: u64,
    /// `transport.connected_since` when the quote was obtained.
    connected_since: Option<Instant>,
}
type QuoteCache = std::sync::Mutex<std::collections::HashMap<NodeId, CachedQuote>>;

fn quote_cache(state: &AppState) -> &QuoteCache {
    &state.message_runtime.admission_quotes
}

/// Bound on remembered quotes (each expires within five minutes).
const MAX_CACHED_QUOTES: usize = 256;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cache_quote(
    state: &AppState,
    peer: NodeId,
    request_id: String,
    response: InvoiceResponseData,
    expires_at_unix: u64,
    connected_since: Option<Instant>,
) {
    let mut cache = quote_cache(state).lock().unwrap_or_else(|e| e.into_inner());
    let now = now_unix();
    cache.retain(|_, q| q.expires_at_unix > now);
    if cache.len() >= MAX_CACHED_QUOTES && !cache.contains_key(&peer) {
        return; // bounded: the send will simply ask for a fresh quote
    }
    cache.insert(peer, CachedQuote { request_id, response, expires_at_unix, connected_since });
}

/// A cached, still-valid quote for `peer` on the current connection generation.
fn peek_cached_quote(
    state: &AppState,
    peer: &NodeId,
    connected_since: Option<Instant>,
) -> Option<(String, InvoiceResponseData)> {
    let cache = quote_cache(state).lock().unwrap_or_else(|e| e.into_inner());
    let q = cache.get(peer)?;
    (q.expires_at_unix > now_unix() && q.connected_since == connected_since)
        .then(|| (q.request_id.clone(), q.response.clone()))
}

fn take_cached_quote(
    state: &AppState,
    peer: &NodeId,
    connected_since: Option<Instant>,
) -> Option<(String, InvoiceResponseData)> {
    let mut cache = quote_cache(state).lock().unwrap_or_else(|e| e.into_inner());
    let q = cache.remove(peer)?;
    (q.expires_at_unix > now_unix() && q.connected_since == connected_since)
        .then_some((q.request_id, q.response))
}

/// The connection changed between asking for an admission quote and paying it.
/// The quote belongs to the earlier connection and is never paid.
fn quote_generation_changed(peer_id: &NodeId) -> ApiError {
    ApiError::NotDispatched(format!(
        "the connection to {peer_id} changed while its admission quote was in flight; that \
         quote belongs to the earlier connection — nothing was paid"
    ))
}

/// Ask for an admission quote on the live connection and return it with the
/// generation it was asked on. A reconnect before the response refuses it.
async fn request_generation_bound_quote(
    state: &AppState, peer_id: &NodeId, kind: u16, debit: &Debit,
) -> Result<(Option<Instant>, String, InvoiceResponseData), ApiError> {
    let generation = state.transport.connected_since(peer_id).await;
    // No live connection is no generation: never bind a quote to it (#127 review finding 2).
    if generation.is_none() {
        return Err(ApiError::NotDispatched(format!(
            "{peer_id} has no live connection to bind an admission quote to — nothing was paid"
        )));
    }
    let (request_id, response) = request_admission_invoice(state, peer_id, kind, debit).await?;
    if state.transport.connected_since(peer_id).await != generation {
        return Err(quote_generation_changed(peer_id));
    }
    Ok((generation, request_id, response))
}

/// `POST /api/v1/messages/first-contact/quote` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstContactQuoteRequest {
    /// The stranger's node id (64 hex).
    pub recipient: String,
}

/// What a first contact to this stranger would cost, from the target's own
/// signed quote. Nothing has been paid.
#[derive(Debug, Serialize)]
pub struct FirstContactQuoteResponse {
    pub max_routing_fee_msat: u64,
    pub recipient: String,
    /// The target's admission price, msat (paid once).
    pub admission_msat: u64,
    /// The target's price for this first message, msat (signed in the quote).
    pub message_msat: u64,
    /// Admission plus first message plus both routing ceilings: cap to confirm, msat.
    pub total_msat: u64,
    /// The quote is payable until this unix time (≤ five minutes).
    pub expires_at: u64,
}

/// `POST /api/v1/messages/first-contact/quote` — show the owner a stranger's
/// own price before anything is paid (the "door card"). Asks the connected
/// target for its signed admission quote (F1's bounded payment preparation),
/// validates it exactly as a send would, and remembers it for up to five minutes so
/// the confirmed send pays this very invoice. Pays nothing and reserves
/// nothing and creates no obligation. Needs only `read`; HTTP and recipient
/// quote rate limits still apply. Sending separately requires spend authority.
pub(super) async fn first_contact_quote(
    _auth: crate::auth::scoped::ScopedAuth<crate::auth::scoped::Read>,
    _not_agent: crate::auth::NotAgent,
    State(state): State<Arc<AppState>>,
    Json(req): Json<FirstContactQuoteRequest>,
) -> Result<Json<FirstContactQuoteResponse>, ApiError> {
    let peer_id = NodeId::from_hex(&req.recipient)
        .map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
    let _reconnect = state.transport.retain_peer(&peer_id).await;
    if !state.transport.is_connected(&peer_id).await {
        return Err(ApiError::BadRequest(
            "Recipient is offline. A first-contact quote needs a connected node.".into(),
        ));
    }
    // A contact we already hold a session with needs this quote only to be
    // admitted again after a reconnect (its connection starts unpaid). Its
    // earlier admission is spent, so the paid/in-flight check below does not
    // apply; the send re-checks the ledger before paying anything.
    let contact = state.session_manager.has_session(&peer_id).await;
    let generation = state.transport.connected_since(&peer_id).await;
    if let Some((request_id, response)) = contact
        .then(|| peek_cached_quote(&state, &peer_id, generation))
        .flatten()
    {
        // Reuse the quote the refused send already fetched: the target
        // rate-limits quotes, and the send pays exactly this invoice.
        let quote = validate_admission_invoice(&state, &peer_id, &request_id, &response).await?;
        let total_msat = quote_total(&state, &peer_id, quote.admission_msat, quote.message_price).await?;
        return Ok(Json(FirstContactQuoteResponse {
            max_routing_fee_msat: total_msat - quote.admission_msat - quote.message_price,
            recipient: peer_id.to_hex(),
            admission_msat: quote.admission_msat,
            message_msat: quote.message_price,
            total_msat,
            expires_at: quote.expires_at_unix,
        }));
    }
    if !contact
        && (!matches!(lock_admission_ledger(&state).prior_admission(&peer_id, Instant::now()), PriorAdmission::None)
            || super::admission_journal::load(&state, &peer_id)?.is_some())
    {
        return Err(ApiError::Conflict(
            "a first contact to this node is already paid or in flight; sending resumes it without paying again".into(),
        ));
    }
    let (generation, request_id, response) = request_generation_bound_quote(
        &state, &peer_id, konsensus_core::kind::KIND_CHAT, &Debit::unmetered(),
    ).await?;
    let quote = validate_admission_invoice(&state, &peer_id, &request_id, &response).await?;
    let total_msat = quote_total(&state, &peer_id, quote.admission_msat, quote.message_price).await?;
    // Bound to the generation that obtained it, never the one live after the
    // response: a reconnect at any point before the send pays means a new quote.
    if state.transport.connected_since(&peer_id).await != generation {
        return Err(quote_generation_changed(&peer_id));
    }
    state.transport.reconnect_for(&peer_id,
        Duration::from_secs(quote.expires_at_unix.saturating_sub(now_unix()))).await;
    cache_quote(&state, peer_id, request_id, response, quote.expires_at_unix, generation);
    Ok(Json(FirstContactQuoteResponse {
        max_routing_fee_msat: total_msat - quote.admission_msat - quote.message_price,
        recipient: peer_id.to_hex(),
        admission_msat: quote.admission_msat,
        message_msat: quote.message_price,
        total_msat,
        expires_at: quote.expires_at_unix,
    }))
}

/// Admission plus message, each with its routing ceiling: zero when the
/// contact is a usable direct channel for both together. A send capped at this
/// total applies the same rule (see `direct_admission_fits`), so it pays what was quoted.
async fn quote_total(state: &AppState, peer: &NodeId, admission: u64, message: u64) -> Result<u64, ApiError> {
    let direct = super::caps::direct_channel(state, peer, &[admission, message]).await;
    let fee = direct.then_some(0);
    super::caps::first_contact_total(super::caps::all_in(state, admission, fee)?, super::caps::all_in(state, message, fee)?, None)
}

/// A send whose message fits a direct channel may first pay an admission: it
/// is due on a first contact and may be due on a chat to a contact. When that
/// admission's signed quote is already held for this connection, the channel
/// must carry the quote's admission and message, paid one after the other.
/// An admission quoted only during the send is checked once known
/// (`first_contact_admission_at`). The caller's cap is enforced separately.
async fn direct_admission_fits(state: &AppState, peer: &NodeId, first_contact: bool, kind: u16) -> bool {
    if !first_contact && kind != konsensus_core::kind::KIND_CHAT {
        return true;
    }
    cached_admission_fits_direct(state, peer, None).await
}

/// A held message re-quoted on reconnect: whether a direct channel carries
/// the admission this connection already quoted plus the message, as
/// [`direct_admission_fits`] decides for compose. A chat message is priced by
/// the quote; any other kind pays its own `price_msat`, never the quote's
/// chat price.
pub(crate) async fn held_admission_fits_direct(state: &AppState, peer: &NodeId, kind: u16, price_msat: u64) -> bool {
    cached_admission_fits_direct(state, peer, (kind != konsensus_core::kind::KIND_CHAT).then_some(price_msat)).await
}

/// The admission quote held for this connection, if any, and `message` (or,
/// when `None`, the quote's chat price) paid after it, fit a direct channel.
/// No quote held: true; the send then checks the quote it obtains.
async fn cached_admission_fits_direct(state: &AppState, peer: &NodeId, message: Option<u64>) -> bool {
    let generation = state.transport.connected_since(peer).await;
    let Some((request_id, response)) = peek_cached_quote(state, peer, generation) else { return true };
    match validate_admission_invoice(state, peer, &request_id, &response).await {
        Ok(quote) => super::caps::direct_channel(state, peer, &[quote.admission_msat, message.unwrap_or(quote.message_price)]).await,
        // Not payable as held: the send asks for a fresh quote, checked then.
        Err(_) => true,
    }
}

async fn reconcile_admission_budget(
    state: &AppState, peer: &NodeId, current: Option<&crate::spend_budget::Reservation>,
) -> Result<(), ApiError> {
    let Some(attempt) = super::admission_journal::load(state, peer)? else { return Ok(()); };
    let Some(original) = &attempt.original_reservation else { return Ok(()); };
    if Some(original) == current || attempt.message_may_have_dispatched { return Ok(()); }
    let details = match once::status(state, &attempt.payment_hash, once::Payer::Admission(None)).await {
        Ok(once::Told::Is(details)) => details,
        Ok(once::Told::Unknown) => {
            if let Some(service) = &state.pairing { service.resolve_spend_long_over(original).map_err(|e| ApiError::Internal(e.to_string()))?; }
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    if details.payment_hash != attempt.payment_hash || details.amount_msat != attempt.amount_msat
        || details.direction != PaymentDirection::Outgoing { return Ok(()); }
    let actual = match details.status {
        PaymentStatus::Settled => {
            report_readmission_settlement(state, peer, attempt.amount_msat)?;
            let Some(total) = details.fee_msat.and_then(|fee| attempt.amount_msat.checked_add(fee)) else { return Ok(()); };
            total
        },
        PaymentStatus::Failed | PaymentStatus::Expired => 0,
        _ => return Ok(()),
    };
    if let Some(service) = &state.pairing { service.resolve_spend(original, &peer.to_hex(), actual); }
    Ok(())
}

/// An admission that is over and nobody can tell how. It may have been paid, so it
/// counts as spent. No proof of it will ever come: the next send pays a new one.
fn admission_over(state: &AppState, peer_id: &NodeId, payment_hash: &str, charge: &mut FirstContactCharge) -> Result<ApiError, ApiError> {
    if let Some(attempt) = super::admission_journal::load(state, peer_id)? {
        if let (Some(service), Some(original)) = (&state.pairing, &attempt.original_reservation) {
            service.resolve_spend_long_over(original).map_err(|e| ApiError::Internal(e.to_string()))?;
        }
    }
    super::admission_journal::clear(state, peer_id)?;
    charge.reserved_msat = 0;
    lock_admission_ledger(state).clear_tracked(peer_id, payment_hash);
    Ok(ApiError::Lightning(format!(
        "nobody can tell any more whether an earlier admission payment to {peer_id} arrived; it \
         counts as spent. Nothing was paid now. Send again to pay a new admission"
    )))
}

/// Recover payment evidence before deciding whether the current connection is
/// covered. In particular, a restarted sender must classify its settled journal
/// against the new connection before deciding to resend a proof. Uncertain
/// attempts remain recovery guards and never authorize another payment.
pub(super) async fn clear_undispatched_admission(state: &AppState, peer_id: &NodeId, hash: &str) -> Result<bool, ApiError> {
    if let Some(attempt) = super::admission_journal::load(state, peer_id)? {
        if !attempt.dispatch_started && attempt.payment_hash == hash {
            if let Some(link) = &attempt.operation {
                super::operations::record_undispatched_admission(state, peer_id, link, attempt.original_reservation.as_ref(), hash).await?;
            }
        }
    }
    let cleared = super::admission_journal::undo_undispatched(state, peer_id, hash)?;
    if cleared { lock_admission_ledger(state).clear_tracked(peer_id, hash); }
    Ok(cleared)
}

async fn recover_admission_attempt(state: &AppState, peer_id: &NodeId) -> Result<(), ApiError> {
    if let Some(attempt) = super::admission_journal::load(state, peer_id)? {
        clear_undispatched_admission(state, peer_id, &attempt.payment_hash).await?;
        // A dispatched re-admission of a paid envelope: its cost is recorded
        // on that operation before its proof is reused for anything.
        if attempt.dispatch_started {
            if let Some(link) = &attempt.operation {
                super::operations::record_linked_readmission(state, link).await?;
            }
        }
    }
    // Reload a durable attempt before considering any new dispatch. An unknown
    // backend result (including PaymentNotFound) never authorizes a new invoice.
    if matches!(
        lock_admission_ledger(state).prior_admission(peer_id, Instant::now()),
        PriorAdmission::None
    ) {
        if let Some(attempt) = super::admission_journal::load(state, peer_id)? {
            let settled_age = attempt.settled_at_unix.map(|t| Duration::from_secs(
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_secs().saturating_sub(t)
            ));
            let settled_expired = attempt.envelope.is_some()
                && settled_age.is_some_and(|age| age >= ADMISSION_SETTLED_TTL);
            if settled_expired {
                // Preserve the existing settled-admission lifetime. This is
                // positive settlement evidence; unknown attempts never expire.
                super::admission_journal::clear(state, peer_id)?;
            } else {
                let mut ledger = lock_admission_ledger(state);
                if let Some(envelope) = attempt.envelope {
                    let settled_at = Instant::now().checked_sub(settled_age.unwrap_or_default()).unwrap_or_else(Instant::now);
                    ledger.record_settled(*peer_id, settled_at);
                    if let Some(AdmissionRecord::Settled { recovered, delivered, .. }) = ledger.entries.get_mut(peer_id) {
                        *recovered = true;
                        *delivered = attempt.proof_delivered;
                    }
                    ledger.attach_envelope(peer_id, envelope);
                } else {
                    ledger.record_dispatch_unknown(
                        *peer_id,
                        attempt.payment_hash,
                        attempt.amount_msat,
                        Instant::now(),
                    );
                }
                if let Some(quote) = attempt.quote {
                    ledger.quotes.insert(*peer_id, quote);
                }
            }
        }
    }
    Ok(())
}

/// How many times a proof re-send reclassifies after the connection it was
/// classified against was replaced, before giving up without paying.
const RECLASSIFY_ATTEMPTS: u8 = 2;

async fn first_contact_admission(
    state: &AppState,
    peer_id: &NodeId,
    kind: u16,
    cap: Option<u64>,
    charge: &mut FirstContactCharge,
    debit: &Debit,
    readmit: Option<&mut Readmit<'_>>,
) -> Result<(), ApiError> {
    first_contact_admission_at(state, peer_id, kind, cap, charge, debit, readmit, RECLASSIFY_ATTEMPTS).await
}

/// [`first_contact_admission`] with `reclassify` re-classifications left.
#[allow(clippy::too_many_arguments)]
async fn first_contact_admission_at(
    state: &AppState,
    peer_id: &NodeId,
    kind: u16,
    cap: Option<u64>,
    charge: &mut FirstContactCharge,
    debit: &Debit,
    mut readmit: Option<&mut Readmit<'_>>,
    reclassify: u8,
) -> Result<(), ApiError> {
    // The stateless quote signs a chat price, including when cached or recovered.
    if kind != konsensus_core::kind::KIND_CHAT {
        return Err(ApiError::BadRequest("first contact must be a chat message".into()));
    }
    // 0b. Idempotence guard (now race-free under the per-peer lock): if we
    //     already SETTLED an admission payment to this peer within the TTL, do
    //     not pay again — re-send the proof envelope (best-effort) and let the
    //     caller resume polling for the session. This is the fix for the
    //     post-settlement retry double-pay: session-poll timeout → compose
    //     error → user retries → without this guard the stranger pays full
    //     admission on every retry.
    recover_admission_attempt(state, peer_id).await?;
    // 0a. A proof that went out on an OLDER connection (a flap, a reconnect, a
    //     restart that reloaded the journal) was consumed there and cannot admit
    //     us on this one: the recipient admits per connection, and its replay
    //     table (durable) refuses the old proof, so re-sending it could only end
    //     in a 502. As in `readmit_then_pay`, forget it and pay this connection's
    //     admission once. A proof that never went out is kept and delivered
    //     below (`SettledWithProof`), never paid for twice.
    let connected_since = state.transport.connected_since(peer_id).await;
    let paid_on_live = state.transport.admission_paid_on_connection(peer_id).await;
    let coverage = lock_admission_ledger(state).settled_coverage(peer_id, connected_since, paid_on_live, Instant::now());
    if coverage == SettledCoverage::Consumed {
        reconcile_admission_budget(state, peer_id, debit.reservation().as_ref()).await?;
        super::admission_journal::clear(state, peer_id)?;
        lock_admission_ledger(state).quotes.remove(peer_id);
    }
    if let Some((quoted_kind, price)) = lock_admission_ledger(state).quotes.get(peer_id) {
        if *quoted_kind == kind {
            charge.message_price = Some(*price);
        }
    }
    let prior = lock_admission_ledger(state).prior_admission(peer_id, Instant::now());
    match prior {
        PriorAdmission::None => {
            if state.transport.admission_paid_on_connection(peer_id).await {
                return Err(ApiError::PaymentUnresolved("admission already settled on this connection; cached proof expired, refusing a second payment".into()));
            }
        }
        PriorAdmission::InFlight {
            payment_hash,
            amount_msat,
        } => {
            charge.reserved_msat = amount_msat;
            if let Ok(once::Told::Unknown) = once::status(state, &payment_hash, once::Payer::Admission(None)).await {
                return Err(admission_over(state, peer_id, &payment_hash, charge)?);
            }
            tracing::info!(
                peer = %peer_id,
                %payment_hash,
                "admission retry: resuming already-dispatched admission payment (no second invoice)"
            );
            let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
            let initial = PaymentDetails {
                payment_hash,
                preimage: None,
                amount_msat,
                status: PaymentStatus::InFlight,
                direction: PaymentDirection::Outgoing,
                timestamp: 0,
                memo: Some("konsensus admission retry".into()),
                fee_msat: None,
            };
            let settled = await_admission_settlement(state, peer_id, updates, initial, true).await?;
            charge.prior_settled_msat = settled.amount_msat;
            charge.reserved_msat = 0;
            deliver_settled_admission(state, peer_id, settled).await?;
            return Ok(());
        }
        PriorAdmission::DispatchUnknown {
            payment_hash,
            amount_msat,
        } => {
            charge.reserved_msat = amount_msat;
            // A prior attempt may have dispatched this payment but never confirmed
            // it (pay_invoice errored). PROBE the backend before deciding — never
            // pay a fresh invoice while the first may still settle, and never brick
            // the peer permanently (review finding #1, 2026-07-07).
            tracing::info!(
                peer = %peer_id, %payment_hash,
                "admission retry: probing a possibly-dispatched admission payment"
            );
            let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
            match once::status(state, &payment_hash, once::Payer::Admission(None)).await {
                Ok(once::Told::Unknown) => return Err(admission_over(state, peer_id, &payment_hash, charge)?),
                Ok(once::Told::Is(details)) if details.status == PaymentStatus::Settled => {
                    lock_admission_ledger(state).promote_to_inflight(
                        *peer_id,
                        payment_hash.clone(),
                        amount_msat,
                    );
                    let settled =
                        await_admission_settlement(state, peer_id, updates, details, true).await?;
                    charge.prior_settled_msat = settled.amount_msat;
                    charge.reserved_msat = 0;
                    deliver_settled_admission(state, peer_id, settled).await?;
                    return Ok(());
                }
                Ok(once::Told::Is(details))
                    if matches!(
                        details.status,
                        PaymentStatus::Pending | PaymentStatus::InFlight
                    ) =>
                {
                    // Backend confirms it — promote to a durable (no-TTL) in-flight
                    // guard so a still-pending HTLC cannot silently expire and be
                    // re-paid, then resume polling.
                    lock_admission_ledger(state).promote_to_inflight(
                        *peer_id,
                        payment_hash.clone(),
                        amount_msat,
                    );
                    let initial = PaymentDetails {
                        payment_hash,
                        preimage: None,
                        amount_msat,
                        status: PaymentStatus::InFlight,
                        direction: PaymentDirection::Outgoing,
                        timestamp: 0,
                        memo: Some("konsensus admission retry".into()),
                        fee_msat: None,
                    };
                    let settled =
                        await_admission_settlement(state, peer_id, updates, initial, true).await?;
                    charge.prior_settled_msat = settled.amount_msat;
                    charge.reserved_msat = 0;
                    deliver_settled_admission(state, peer_id, settled).await?;
                    return Ok(());
                }
                Ok(once::Told::Is(details)) => {
                    if details.payment_hash != payment_hash
                        || details.amount_msat != amount_msat
                        || details.direction != PaymentDirection::Outgoing
                    {
                        return Err(ApiError::PaymentUnresolved(
                            "admission retry returned mismatched payment".into(),
                        ));
                    }
                    super::admission_journal::clear_failed(state, peer_id)?;
                    charge.reserved_msat = 0;
                    // Terminal failed/expired — the payment did NOT go through.
                    // Clear the guard so a retry can pay a fresh admission invoice.
                    lock_admission_ledger(state).clear_tracked(peer_id, &payment_hash);
                    return Err(ApiError::Lightning(format!(
                        "a possibly-dispatched admission payment to {peer_id} did not go through \
                         ({:?}); the guard is cleared — retry to pay a fresh admission invoice",
                        details.status
                    )));
                }
                Err(_) => {
                    // Backend does not recognize the hash or is unreachable: we
                    // cannot confirm dispatch. Keep the durable reservation:
                    // absence of a record does not prove non-dispatch.
                    return Err(ApiError::PaymentUnresolved(format!(
                        "admission payment to {peer_id} could not be confirmed; not paying a second invoice"
                    )));
                }
            }
        }
        PriorAdmission::SettledWithProof(mut envelope) => {
            // The proof's coverage was classified against `connected_since`.
            // If that connection was replaced since, the classification is
            // stale: the proof may have been consumed on the old connection,
            // and marking the replacement paid for it would block the
            // admission the replacement needs. Classify again on the live one.
            if state.transport.connected_since(peer_id).await != connected_since {
                if reclassify == 0 {
                    return Err(ApiError::PaymentUnresolved(format!(
                        "the connection to {peer_id} kept changing while re-sending an already-paid \
                         admission proof; nothing was re-sent and no second payment was made — retry shortly"
                    )));
                }
                tracing::info!(peer = %peer_id, "admission retry: connection replaced after classification; reclassifying");
                return Box::pin(first_contact_admission_at(
                    state, peer_id, kind, cap, charge, debit, readmit, reclassify - 1,
                )).await;
            }
            report_readmission_settlement(state, peer_id, envelope.payment_proof.amount_msat)?;
            charge.prior_settled_msat = envelope.payment_proof.amount_msat;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_millis().min(u64::MAX as u128) as u64;
            envelope.refresh_for_resend(&state.identity, now)
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            if let Some(mut attempt) = super::admission_journal::load(state, peer_id)? {
                attempt.envelope = Some(*envelope.clone());
                super::admission_journal::save(state, peer_id, &attempt)?;
            }
            lock_admission_ledger(state).attach_envelope(peer_id, *envelope.clone());
            // Re-deliver the already-paid proof. If the target already consumed
            // this payment hash (envelope arrived the first time), its replay
            // table rejects the duplicate — harmless to us, and we are already
            // promoted there. If the first delivery was lost after settlement,
            // this re-send is exactly the heal that makes the payment count.
            //
            // The generation it was classified against is the one marked paid
            // and the only one the proof goes out on. If it was replaced after
            // the check above, the mark is ignored and the send is refused as
            // NotConnected: a replacement is never marked paid for this proof.
            let since = connected_since;
            if let Some(since) = since {
                state.transport.mark_admission_paid(peer_id, since).await;
            }
            send_admission_proof(state, peer_id, since, &envelope, |e| {
                // Do NOT swallow this into Ok: if re-delivery fails we cannot
                // claim the envelope was delivered (review finding #5,
                // 2026-07-07). Return a precise error — the paid proof is safe in
                // the ledger, so a later retry re-sends it and never re-pays.
                tracing::warn!(
                    peer = %peer_id,
                    error = %e,
                    "admission retry: re-sending already-paid admission envelope failed \
                     (will NOT re-pay; a later retry re-sends the same proof)"
                );
                ApiError::PaymentUnresolved(format!(
                    "an already-paid admission proof for {peer_id} exists but re-delivering it \
                     failed ({e}) — no second payment was made; retry shortly"
                ))
            })
            .await?;
            tracing::info!(
                peer = %peer_id,
                "admission retry: re-sent already-paid admission envelope (no second payment)"
            );
            return Ok(());
        }
        PriorAdmission::SettledNoProof => {
            // Money moved but we never obtained a valid preimage to build the
            // proof (Lightning-backend contract violation). Never pay twice for
            // one admission: surface it as an ERROR, not `Ok` — without a proof
            // envelope the target can never promote us, so letting the caller
            // poll 25s for a session (and then claim "envelope delivered") would
            // be both futile and false (review finding, 2026-07-06).
            tracing::warn!(
                peer = %peer_id,
                "admission retry: a prior admission payment settled but no proof envelope \
                 is available (malformed preimage from backend) — refusing to pay again \
                 within the idempotence window"
            );
            return Err(ApiError::PaymentUnresolved(format!(
                "a prior admission payment to {peer_id} settled but no payment proof is \
                 available (the Lightning backend returned a malformed preimage) — refusing \
                 to pay admission again; reconcile the original payment with the backend"
            )));
        }
    }

    // The payment chokepoint for admission: a usable chain tip for this send,
    // read before anything is reserved, journaled or paid.
    let tip = crate::error::observe_tip(state).await?;

    // 0c. ATOMIC capacity reservation (fail closed): we reached the paid path, so
    //     this peer has NO live guard. Reserve a slot in ONE locked operation so
    //     two concurrent NEW peers cannot both pass at MAX-1 and overrun the cap
    //     (review finding #2, 2026-07-07). The reservation is released by the RAII
    //     guard on any pre-dispatch failure, and replaced by a dispatch guard once
    //     we pay — so the capacity slot is never leaked nor double-counted.
    if !lock_admission_ledger(state).try_reserve(*peer_id, Instant::now()) {
        return Err(ApiError::Internal(
            "admission capacity reached: the node is already tracking the maximum number of \
             concurrent/recent first-contact admissions — retry shortly"
                .into(),
        ));
    }
    let mut reservation = ReservationGuard {
        state,
        peer: peer_id,
        committed: false,
    };

    // 1–3. The target's signed quote: the one the owner confirmed (cached by
    //      the quote route) if it is still valid on this connection generation,
    //      else a fresh one. Either way it is validated here, against the clock
    //      now. A quote from a prior generation is discarded (finding 5).
    //      Each quote keeps the generation that obtained it: captured before
    //      its request and required unchanged when the response arrives, then
    //      carried to dispatch. It is never recaptured (#111 review finding 1).
    let live_generation = state.transport.connected_since(peer_id).await;
    let (quote_generation, request_id, response) = match take_cached_quote(state, peer_id, live_generation) {
        Some((request_id, response)) => (live_generation, request_id, response),
        None => match request_generation_bound_quote(state, peer_id, kind, debit).await {
            Err(ApiError::TooManyRequests(_)) => {
                // Retry only a bound prepayment refusal, once, after the source
                // cooldown, as a new request bound to its own generation.
                tokio::time::sleep(ADMISSION_QUOTE_WINDOW).await;
                request_generation_bound_quote(state, peer_id, kind, debit).await?
            }
            other => other?,
        },
    };
    let AdmissionQuote { invoice, admission_msat, message_price, expires_at_unix } =
        validate_admission_invoice(state, peer_id, &request_id, &response).await?;
    // A re-admission's signed message price stays within any per-message
    // ceiling the caller consented to; refuse before anything is reserved or paid.
    if let Some(ceiling) = readmit.as_ref()
        .filter(|r| r.reprice_message)
        .and_then(|r| r.message_ceiling_msat)
        .filter(|ceiling| message_price > *ceiling)
    {
        return Err(ApiError::PriceCapExceeded(format!(
            "{peer_id} asks {message_price} msat for this message with admission again, above the \
             consented {ceiling} msat per-message ceiling; no invoice was paid."
        )).with_reason(READMISSION_REQUIRED));
    }
    // A message sent only with a payment is never re-priced to zero: refuse
    // this quote before anything is reserved or paid, so no admission is
    // settled for a message that would then stay unsent.
    if message_price == 0 && readmit.as_ref().is_some_and(|r| r.reprice_message && r.paid_message_only) {
        return Err(ApiError::NotDispatched(format!(
            "{peer_id} prices this message at zero with admission again; it is sent only with a \
             payment, so no invoice was paid."
        )).with_reason("zero_message_price"));
    }
    // G1: the caller reserved the aggregate cap once before this invoice was
    // requested and resolves that same reservation once with the actual total.
    // See docs/v2/F1-CAPPED-FIRST-CONTACT.md; never debit only the message.
    // The target is authoritative for BOTH prices. A stale local price cannot
    // spuriously reject a stranger or cause an additional unchecked payment.
    let admission_all_in = admission_msat.checked_add(debit.fee_limit(state, admission_msat)).ok_or_else(|| ApiError::PriceCapExceeded("admission debit overflow".into()))?;
    let message_all_in = message_price.checked_add(debit.fee_limit(state, message_price)).ok_or_else(|| ApiError::PriceCapExceeded("message debit overflow".into()))?;
    // A non-chat send keeps its own price: the cap must cover admission plus it.
    let message_all_in = readmit.as_ref().and_then(|r| r.message_all_in_msat).unwrap_or(message_all_in);
    if let Err(error) = super::caps::first_contact_total(
        admission_all_in,
        message_all_in,
        cap.or(Some(ADMISSION_MAX_MSAT)),
    ) {
        let needed = admission_all_in.saturating_add(message_all_in);
        if readmit.is_none() {
            if charge.paid_before_msat == 0 { return Err(error); }
            return Err(super::caps::over_cap_after(charge.paid_before_msat, Some(needed), format!(
                "{peer_id} asks {needed} msat for admission and this message with routing fees, more than \
                 the {} msat this send may still cost; no invoice was paid.", cap.unwrap_or(ADMISSION_MAX_MSAT))));
        }
        // Nothing was paid. Keep this very quote, bound to the generation that
        // obtained it: the owner's quote read shows it, and a send under a cap
        // that fits pays exactly this invoice without asking the target again.
        state.transport.reconnect_for(peer_id,
            Duration::from_secs(expires_at_unix.saturating_sub(now_unix()))).await;
        cache_quote(state, *peer_id, request_id, response, expires_at_unix, quote_generation);
        return Err(super::caps::over_cap_after(charge.paid_before_msat, Some(needed), format!(
            "{peer_id} asks {admission_msat} msat for admission again plus {message_price} msat \
             for this message, {} msat all-in with routing fees, more than the {} msat this \
             send may still cost; no invoice was paid. Ask for the admission quote and send \
             them one message with a max_total_msat that fits.",
            needed, cap.unwrap_or(ADMISSION_MAX_MSAT),
        )).with_reason(READMISSION_REQUIRED));
    }
    // A zero routing ceiling pinned for a direct channel holds only if that
    // channel carries this admission and the message after it. Refuse before
    // anything is reserved or paid, and keep this quote: a send that finds it
    // held classifies by it (`direct_admission_fits`) and is routed within its cap.
    let paid_message_msat = readmit.as_ref().and_then(|r| r.message_principal_msat).unwrap_or(message_price);
    if debit.is_direct() && !super::caps::direct_channel(state, peer_id, &[admission_msat, paid_message_msat]).await {
        state.transport.reconnect_for(peer_id,
            Duration::from_secs(expires_at_unix.saturating_sub(now_unix()))).await;
        cache_quote(state, *peer_id, request_id, response, expires_at_unix, quote_generation);
        return Err(ApiError::NotDispatched(format!(
            "{peer_id} asks {admission_msat} msat for admission plus {message_price} msat for this \
             message, more than the direct channel to it carries; no invoice was paid. Send again \
             to pay over a routed path within your cap."
        )).with_reason("direct_channel_insufficient"));
    }
    // The admission fee ceiling is recorded only at the wallet dispatch boundary
    // below (#127 follow-up): generation checks and grant reservation can still
    // refuse with nothing given to the wallet, so they must not report it.
    charge.message_price = Some(message_price);
    let admission_fee_ceiling = debit.fee_limit(state, admission_msat);
    // Generation must still match before we reserve or pay.
    if state.transport.connected_since(peer_id).await != quote_generation {
        return Err(quote_generation_changed(peer_id));
    }
    // A re-admission reserves the fresh message all-in (replacing the prior
    // message reservation) plus admission+fee against the grant before anything
    // is dispatched; the owner's key is not metered. A refusal here leaves
    // nothing requested on our wallet or paid (review #111 finding 3).
    let readmission_event = readmit.as_ref().map(|r| super::admission_journal::ReadmissionSettlement {
        budget_msat: r.parent.contact_budget(&peer_id.to_hex()), reported: false,
    });
    let readmission_fee_counter = readmit.as_ref().map(|r| r.fee_ceiling);
    let debit: &Debit = match readmit.as_mut() {
        Some(r) => {
            let reserved = r.reserved.insert(r.parent.reserve_quoted_readmission(
                &peer_id.to_hex(),
                if r.reprice_message { message_all_in } else { 0 },
                admission_all_in,
                r.basis,
            )?);
            if r.reprice_message && r.parent.is_metered() {
                charge.message_reserved_all_in = Some(message_all_in);
            }
            reserved
        }
        None => debit,
    };

    // Re-check after the reservation (the grant lock may have waited).
    if state.transport.connected_since(peer_id).await != quote_generation {
        if let Some(r) = readmit.as_ref().and_then(|r| r.reserved.as_ref()) {
            r.released(&peer_id.to_hex());
        }
        return Err(quote_generation_changed(peer_id));
    }
    // What the box paid before is read before this admission is written there too.
    if let Err(error) = once::read_records(state).await.map_err(once::not_sent) {
        if let Some(r) = readmit.as_ref().and_then(|r| r.reserved.as_ref()) {
            r.released(&peer_id.to_hex());
        }
        return Err(error);
    }
    // 4. Record a DispatchUnknown guard from the BOLT11 payment hash BEFORE
    //    dispatching, then pay. This closes the ambiguous-dispatch window (review
    //    finding #4) WITHOUT the permanent-brick hazard (review finding #1,
    //    2026-07-07): DispatchUnknown carries the hash so a retry can PROBE it, and
    //    unknown dispatch never expires. Recording it commits the capacity reservation (the slot is
    //    now a DispatchUnknown with its own lifecycle, no longer released on drop).
    let bolt11_payment_hash = hex::encode(invoice.payment_hash());
    let mut attempt = super::admission_journal::Attempt {
            dispatch_started: false,
            previous_attempt: super::admission_journal::load(state, peer_id)?.map(Box::new),
            operation: charge.operation.as_ref().map(|op| op.reservation_link(readmission_event.is_some())),
            max_routing_fee_msat: Some(admission_fee_ceiling),
            payment_hash: bolt11_payment_hash.clone(),
            amount_msat: admission_msat,
            quote: Some((kind, message_price)),
            envelope: None,
            settled_at_unix: None,
            original_reservation: debit.reservation(),
            message_may_have_dispatched: false,
            readmission: readmission_event.clone(),
            proof_delivered: false,
        };
    super::admission_journal::save(state, peer_id, &attempt)?;
    lock_admission_ledger(state)
        .quotes
        .insert(*peer_id, (kind, message_price));
    lock_admission_ledger(state).record_dispatch_unknown(
        *peer_id,
        bolt11_payment_hash.clone(),
        admission_msat,
        Instant::now(),
    );
    if let Some(operation) = &charge.operation {
        if let Err(error) = operation.admission_started(bolt11_payment_hash.clone(), admission_msat, readmission_event.is_some(), debit).await {
            // Keep the durable false dispatch marker until recovery can also
            // checkpoint the operation; an I/O error may have committed SQL.
            lock_admission_ledger(state).clear_tracked(peer_id, &bolt11_payment_hash);
            return Err(error);
        }
    }
    // The invoice is claimed, unless the box has paid it before, for whatever.
    let payer = once::Payer::Admission(charge.operation.as_ref().map(|op| op.id.as_str()));
    let (mut claim, mut paid_before) = match once::take_for_message(state, &bolt11_payment_hash, payer).await {
        Ok(claim) => (Some(claim), None),
        Err(refused) => (None, Some(refused)),
    };
    if let Some(claim) = &mut claim {
        paid_before = claim.hand_over(state).await.err().map(once::not_sent);
    }
    // Last generation check, before the durable dispatch marker: a reconnect
    // while the journal was written backs out exactly like a wallet refusal.
    let tip_ready = tip.recheck(state).await;
    if state.transport.connected_since(peer_id).await != quote_generation || tip_ready.is_err() || paid_before.is_some() {
        if let Some(claim) = &mut claim {
            claim.release(state).await;
        }
        super::admission_journal::mark_undispatched(state, peer_id, &bolt11_payment_hash)?;
        if let Some(operation) = &charge.operation { operation.admission_not_dispatched().await?; }
        super::admission_journal::clear_failed(state, peer_id)?;
        lock_admission_ledger(state).clear_tracked(peer_id, &bolt11_payment_hash);
        if let Some(r) = readmit.as_ref().and_then(|r| r.reserved.as_ref()) {
            r.released(&peer_id.to_hex());
        }
        return Err(paid_before.or(tip_ready.err()).unwrap_or_else(|| quote_generation_changed(peer_id)));
    }
    // No await separates this durable dispatch marker from the guarded wallet
    // call below. Cancellation while admission_started awaited leaves false.
    attempt.dispatch_started = true;
    attempt.previous_attempt = None;
    if let Err(error) = super::admission_journal::save(state, peer_id, &attempt) {
        if let Some(claim) = &mut claim {
            claim.release(state).await;
        }
        return Err(error);
    }
    if let Some(event) = readmission_event {
        lock_admission_ledger(state).readmissions.insert(*peer_id, event);
    } else {
        lock_admission_ledger(state).readmissions.remove(peer_id);
    }
    reservation.committed = true;
    charge.reserved_msat = admission_msat;

    // Only positively proven non-dispatch releases the durable reservation.
    charge.current_dispatch = true;
    // Dispatch boundary: this ceiling is the one given to the wallet. Report it
    // on errors from here on; earlier refusals leave charge.fee_ceiling_msat at 0.
    charge.fee_ceiling_msat = admission_fee_ceiling;
    if let Some(counter) = readmission_fee_counter {
        counter.fetch_add(admission_fee_ceiling, std::sync::atomic::Ordering::Relaxed);
    }
    let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
    let asked = claim.as_mut().map(once::Claim::asking);
    let dispatched = match debit.dispatch(pay_admission_invoice(state, peer_id, &response.bolt11, admission_fee_ceiling, &tip, asked)).await {
        Ok(result) => result,
        Err(error @ ApiError::BudgetExceeded(_)) => {
            super::admission_journal::mark_undispatched(state, peer_id, &bolt11_payment_hash)?;
            if let Some(claim) = &mut claim { claim.release(state).await; }
            if let Some(operation) = &charge.operation { operation.admission_not_dispatched().await?; }
            super::admission_journal::clear_failed(state, peer_id)?;
            lock_admission_ledger(state).clear_tracked(peer_id, &bolt11_payment_hash);
            charge.reserved_msat = 0;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if let (Some(claim), Ok(_)) = (&mut claim, &dispatched) {
        claim.answered(state, &dispatched).await;
    }
    let details = match dispatched {
        Ok(details) => details,
        Err(LightningError::NotReady) => {
            super::admission_journal::mark_undispatched(state, peer_id, &bolt11_payment_hash)?;
            if let Some(claim) = &mut claim { claim.refused(state).await; }
            if let Some(operation) = &charge.operation { operation.admission_not_dispatched().await?; }
            super::admission_journal::clear_failed(state, peer_id)?;
            lock_admission_ledger(state).clear_tracked(peer_id, &bolt11_payment_hash);
            charge.reserved_msat = 0;
            return Err(ApiError::NotReady);
        }
        Err(LightningError::PaymentNotDispatched(reason)) => {
            super::admission_journal::mark_undispatched(state, peer_id, &bolt11_payment_hash)?;
            if let Some(claim) = &mut claim { claim.refused(state).await; }
            if let Some(operation) = &charge.operation { operation.admission_not_dispatched().await?; }
            super::admission_journal::clear_failed(state, peer_id)?;
            lock_admission_ledger(state).clear_tracked(peer_id, &bolt11_payment_hash);
            charge.reserved_msat = 0;
            return Err(match invoice_binding_error(&reason, "admission invoice payee does not match recipient") {
                Some(refused) => refused,
                None => ApiError::NotDispatched(reason),
            });
        }
        Err(error) => return Err(ApiError::PaymentUnresolved(format!(
            "admission dispatch outcome unknown for {bolt11_payment_hash}; retry will reconcile the same invoice: {error}"
        ))),
    };

    // pay_invoice returned Ok — dispatch is CONFIRMED. Promote the guard to a
    // durable (no-TTL) InFlight so a still-pending HTLC cannot silently expire and
    // be re-paid, then poll to terminal settlement.
    lock_admission_ledger(state).promote_to_inflight(
        *peer_id,
        bolt11_payment_hash.clone(),
        admission_msat,
    );

    // Ensure the polled details carry the payment hash we guarded on: some
    // backends return an empty hash on the dispatch response even though the
    // BOLT11 hash is authoritative.
    let details = if details.payment_hash.is_empty() {
        PaymentDetails {
            payment_hash: bolt11_payment_hash.clone(),
            ..details
        }
    } else {
        details
    };

    if details.payment_hash != bolt11_payment_hash
        || details.amount_msat != admission_msat
        || details.direction != PaymentDirection::Outgoing
    {
        return Err(ApiError::PaymentUnresolved(
            "admission backend returned mismatched payment details".into(),
        ));
    }
    let settled = await_admission_settlement(state, peer_id, updates, details, false).await?;
    if settled.payment_hash != bolt11_payment_hash
        || settled.amount_msat != admission_msat
        || settled.direction != PaymentDirection::Outgoing
    {
        return Err(ApiError::PaymentUnresolved(
            "admission settlement identity mismatch".into(),
        ));
    }
    if let Some(operation) = &charge.operation { operation.admission_settled(&settled).await?; }
    debit.record_payment(&peer_id.to_hex(), &settled);
    charge.settled_msat = admission_msat;
    deliver_settled_admission(state, peer_id, settled).await
}

/// Per-compose invariants shared by every room member's fan-out future.
///
/// These values are identical for all members of a single room compose, so we
/// bundle them once instead of threading each through the per-member helper.
struct RoomFanoutCtx<'a> {
    tip: Option<&'a ObservedTip>,
    debit: &'a Debit,
    readmission: &'a Readmission,
    sender: NodeId,
    /// The admin room's id; `None` (a bound room) addresses each envelope to
    /// its member, so the room id stays inside the encrypted plaintext.
    room_recipient: Option<Recipient>,
    plaintext: &'a str,
    references: &'a [MessageId],
    kind: u16,
    /// Members priced with a placeholder: never paid.
    unpriced: &'a std::collections::HashSet<NodeId>,
}

/// Result of fanning a room message out to a single member.
///
/// Produced by [`compose_room_member`] for each reachable member. The shared,
/// order-sensitive bookkeeping (which member's envelope becomes the canonical
/// `message_id`, the single WebSocket broadcast) is reconciled by the caller
/// *after* the bounded-concurrency fan-out completes, so individual member
/// futures never touch shared state and can run in parallel safely.
struct RoomMemberOutcome {
    envelope: Option<konsensus_core::UkmEnvelope>,
    receipt: MemberPaymentOutcome,
    delivered: bool,
}

impl RoomMemberOutcome {
    fn stopped(member: NodeId, status: &'static str, amount: u64, reason: String) -> Self {
        Self { envelope: None, delivered: false, receipt: MemberPaymentOutcome {
            recipient: member.to_hex(), status, amount_msat: amount, message_id: None, reason: Some(reason), code: None,
        } }
    }
}

impl MemberPaymentOutcome {
    fn skipped(member: NodeId, code: &'static str, reason: String) -> Self {
        Self { recipient: member.to_hex(), status: "refused", amount_msat: 0, message_id: None, reason: Some(reason), code: Some(code) }
    }
}

/// Compose, pay, encrypt, store, and deliver a room message for **one** member.
///
/// This is the per-member body of the room fan-out, extracted so it can be run
/// under a bounded-concurrency limiter. Payment semantics are unchanged: every
/// member is independently gated (Principle 2) — each gets its own E2EE
/// ciphertext, its own Lightning payment proof, and its own signed envelope.
///
/// Always reports this member's payment outcome. The caller has already
/// excluded self and checked every price against the confirmed room budget.
/// A settled payment remains settled even when proof or storage fails.
async fn compose_room_member(
    state: &AppState,
    ctx: &RoomFanoutCtx<'_>,
    member: NodeId,
    price_msat: u64,
) -> RoomMemberOutcome {

    // Its price was never given (no session, offline or no answer when the
    // room was priced). Paying the placeholder could pay less than its price,
    // refused after a keysend settles, even if its session opened since.
    if ctx.unpriced.contains(&member) && super::caps::payable(price_msat) > 0 {
        return RoomMemberOutcome::stopped(member, "refused", 0,
            "their node has not given its current price (no session, offline, or no answer); nothing paid".into());
    }
    let _reconnect = state.transport.retain_peer(&member).await;

    // Encrypt via Double Ratchet for this specific member.
    let ratchet_msg = match state.session_manager.encrypt(&member, ctx.plaintext.as_bytes()).await {
        Ok(msg) => msg,
        Err(konsensus_crypto::SessionError::NotPersisted) => {
            tracing::warn!(peer = %member, "skipping room member: session state could not be saved");
            return RoomMemberOutcome::stopped(member, "refused", 0, "session state could not be saved; nothing paid to this member".into());
        }
        // Its session is still being set up, or being replaced: worth another try.
        Err(konsensus_crypto::SessionError::HandoverPending
            | konsensus_crypto::SessionError::Ratchet(konsensus_crypto::RatchetError::NotInitialized)) => {
            tracing::warn!(peer = %member, "skipping room member: its session cannot send yet");
            let mut outcome = RoomMemberOutcome::stopped(member, "refused", 0,
                "the secure session with this member is still being set up; nothing paid; try again in a moment".into());
            outcome.receipt.code = Some(crate::error::SESSION_HANDOVER);
            return outcome;
        }
        Err(e) => {
            tracing::warn!(
                peer = %member,
                error = %e,
                "skipping room member: E2EE session not established"
            );
            return RoomMemberOutcome::stopped(member, "refused", 0, "E2EE session unavailable; nothing paid".into());
        }
    };
    let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

    // Create payment proof — requests invoice from recipient's wallet (Principle 2).
    // Preserve refused vs unresolved payment state for every member.
    let mut admission = FirstContactCharge::default();
    let (payment_hash, preimage_bytes, amount_msat) =
        match create_metered_payment_proof(state, price_msat, &member, ctx.debit, ctx.readmission, Some(ctx.kind), &mut admission, ctx.tip).await.map_err(|error| admission.error(error)) {
            Ok(proof) => proof,
            Err(e) => {
                tracing::warn!(
                    peer = %member,
                    error = %e,
                    "skipping room member: payment proof unavailable (offline?)"
                );
                state.audit_log.membrane().outbound_refused(&e, Some(&Recipient::Node(member)), Some(ctx.kind), None);
                return match e.payment_state() {
                    ApiError::PaymentUnresolved(_) if admission.readmission_blocks_message => {
                        ctx.debit.settled(&member.to_hex(), admission.settled_msat.saturating_sub(admission.readmission_msat));
                        RoomMemberOutcome::stopped(member, "unknown", 0, "Admission outcome unresolved; message was not dispatched; do not retry".into())
                    },
                    ApiError::PaymentUnresolved(_) => RoomMemberOutcome::stopped(member, "unknown", price_msat, "Payment outcome unresolved; do not retry".into()),
                    ApiError::PaymentProofUnavailable { amount_msat, reason } => RoomMemberOutcome::stopped(member, "settled", amount_msat.saturating_sub(admission.readmission_msat), reason.clone()),
                    // Their price or entry fee does not fit: say which and how much.
                    ApiError::PriceCapExceeded(reason) => RoomMemberOutcome::stopped(member, "refused", 0, reason.clone()),
                    _ => RoomMemberOutcome::stopped(member, "refused", 0, "Payment was not dispatched or was confirmed failed".into()),
                };
            }
        };

    let proof = konsensus_core::PaymentProof::new(payment_hash, preimage_bytes, amount_msat);
    let amount_msat = amount_msat.saturating_add(admission.settled_msat.saturating_sub(admission.readmission_msat));

    // Build and sign envelope.
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        ctx.kind,
        ctx.sender,
        ctx.room_recipient.unwrap_or(Recipient::Node(member)),
        ciphertext,
        proof,
    )
    .references(ctx.references.to_vec())
    .build();

    let sig = state.identity.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

    // Store.
    if let Err(e) = state.storage.store_message(&envelope).await {
        tracing::warn!(peer = %member, error = %e, "failed to store room message");
        return RoomMemberOutcome::stopped(member, "settled", amount_msat, "Payment settled but message storage failed".into());
    }

    // Cache plaintext (encrypted at rest) for API retrieval.
    if let Some(ref cipher) = state.plaintext_cipher {
        match cipher.encrypt(&envelope.id.to_hex(), ctx.plaintext.as_bytes()) {
            Ok(encrypted) => {
                if let Err(e) = state
                    .storage
                    .store_message_plaintext(&envelope.id, &encrypted)
                    .await
                {
                    tracing::warn!(msg_id = %envelope.id, error = %e, "failed to cache room plaintext");
                }
            }
            Err(e) => {
                tracing::warn!(msg_id = %envelope.id, error = %e, "failed to encrypt plaintext for cache");
            }
        }
    }

    if let Err(e) = state.storage.prepare_delivery(&envelope.id, &member).await {
        return RoomMemberOutcome::stopped(member, "settled", amount_msat, format!("Cannot persist delivery: {e}"));
    }
    // Deliver or queue — try sending directly to avoid TOCTOU race.
    {
        let mut ts = state.send_timestamps.lock().await;
        if ts.len() < MAX_SEND_TIMESTAMPS {
            ts.insert(envelope.id, std::time::Instant::now());
        }
    }
    let delivered = state.transport.send(&member, &envelope).await.is_ok();

    RoomMemberOutcome {
        receipt: MemberPaymentOutcome { recipient: member.to_hex(), status: "settled", amount_msat,
            message_id: Some(envelope.id.to_hex()), reason: None, code: None },
        envelope: Some(envelope), delivered,
    }
}

/// Who a room send goes to: the envelope recipient (`None`: each member), the
/// other members to pay, and members already skipped with nothing paid.
type RoomMembers = (Option<Recipient>, Vec<NodeId>, Vec<MemberPaymentOutcome>);

/// Members of an admin room on this node (`POST /api/v1/rooms`).
async fn admin_room_members(state: &AppState, req: &ComposeRequest) -> Result<RoomMembers, ApiError> {
    let room_id = konsensus_core::RoomId::parse(&req.recipient)
        .map_err(|e| ApiError::BadRequest(format!("invalid room ID: {e}")))?;

    // DBH2 / ROOM-FANOUT-STREAM: get_room_members() is now UNBOUNDED (the old
    // LIMIT 10000 was a silent-truncation fail-open). This compose path is the
    // heavier fan-out — it encrypts (Double Ratchet) AND requests a Lightning
    // invoice per member in the loop below — so collecting the full member set
    // into a single Vec and iterating is the worst-case memory/latency cliff on a
    // very large room. Tracked follow-up ROOM-FANOUT-STREAM (TASK_QUEUE.md, Track
    // DBH) replaces this collect-then-send with chunked/streamed per-member
    // delivery + backpressure. Bounded by present mesh size until then.
    let members = state
        .storage
        .get_room_members(&room_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    if members.is_empty() {
        return Err(ApiError::BadRequest("room has no members".into()));
    }

    // Bounded fan-out guard (HARD-12 / ROOM-FANOUT-STREAM interim).
    //
    // Room compose performs one payment + encrypt + deliver per member. A
    // single request to an oversized room would amplify into an unbounded
    // number of Lightning operations and a multi-minute synchronous HTTP
    // request. Reject with explicit back-pressure rather than processing it.
    if members.len() > MAX_ROOM_FANOUT_MEMBERS {
        state.audit_log.record(
            "room_compose_rejected_too_large",
            &state.identity.node_id().to_hex(),
            Some(serde_json::json!({
                "kind": req.kind,
                "room_id": req.recipient,
                "member_count": members.len(),
                "max_members": MAX_ROOM_FANOUT_MEMBERS,
            })),
        );
        return Err(ApiError::BadRequest(format!(
            "room too large for synchronous fan-out: {} members (max {MAX_ROOM_FANOUT_MEMBERS}) — \
             split the room or wait for streamed room delivery",
            members.len()
        )));
    }
    Ok((Some(Recipient::Room(room_id)), members, Vec::new()))
}

/// The other members of a bound room (roster from the binding, at most 3).
/// Skipped before any quote, with nothing paid: a member whose node does not
/// list `room_binding_v1`, or with no E2EE session.
async fn bound_room_members(state: &AppState, recipient: &str, room: &konsensus_core::payloads::room::RoomBinding) -> Result<RoomMembers, ApiError> {
    use crate::room_binding::{NO_SESSION, UNSUPPORTED};
    if recipient != room.id {
        return Err(crate::room_binding::refused(konsensus_core::payloads::room::RoomRefusal::Invalid("recipient must be the room id")));
    }
    let own = state.identity.node_id();
    let (mut members, mut skipped) = (Vec::new(), Vec::new());
    for member in room.members().into_iter().filter(|m| m != own) {
        if !crate::room_binding::advertises(state.transport.as_ref(), &member).await {
            skipped.push(MemberPaymentOutcome::skipped(member, UNSUPPORTED, "their node does not advertise room_binding_v1 (not connected, or an older node); nothing paid".into()));
        } else if !state.session_manager.has_session(&member).await {
            skipped.push(MemberPaymentOutcome::skipped(member, NO_SESSION, "E2EE session unavailable; nothing paid".into()));
        } else {
            members.push(member);
        }
    }
    Ok((None, members, skipped))
}

/// Before a one-recipient send records, reserves, locks or pays anything: give
/// a session that is still being set up a short time to become able to send.
/// Still not able after it, `compose_peer` refuses the send, so the refusal
/// carries the operation it belongs to and its unpaid state.
///
/// An operation that already got further (paid, held, in flight) is answered
/// from its journal and never waits here.
async fn wait_for_session_setup(state: &AppState, req: &ComposeRequest) -> Result<(), ApiError> {
    let peer = NodeId::from_hex(&req.recipient)
        .map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
    if !crate::session_setup::pending(state, &peer).await {
        return Ok(());
    }
    if let Some(id) = req.operation_id.as_deref() {
        let id = super::operations::operation_id(Some(id))?;
        let op = state.storage.get_outbox_operation(&id).await.map_err(|e| ApiError::Storage(e.to_string()))?;
        if op.is_some_and(|op| !matches!(op.state.as_str(), "prepared" | "released")) {
            return Ok(());
        }
    }
    let limit = if crate::calls::is_call_kind(req.kind) {
        crate::session_setup::CALL_WAIT
    } else {
        crate::session_setup::SEND_WAIT
    };
    let _ = crate::session_setup::wait(state, &peer, limit).await;
    Ok(())
}

/// `POST /api/v1/messages/compose` — compose, encrypt, pay, and send a message.
///
/// The node handles the full pipeline:
/// 1. Encrypt plaintext via Double Ratchet (requires active E2EE session)
/// 2. Get price for message kind from pricing engine
/// 3. Create Lightning payment proof (pay recipient's invoice)
/// 4. Build UKM envelope with ciphertext + payment proof
/// 5. Sign with Ed25519
/// 6. Store, deliver via transport, broadcast to WebSocket
pub(super) async fn compose_message(
    auth: MeteredSpend,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ComposeRequest>,
) -> Result<Json<ComposeResponse>, ApiError> {
    compose_message_with_policy(auth, state, req, ComposePolicy::default()).await
}

pub(super) async fn compose_message_with_policy(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    policy: ComposePolicy,
) -> Result<Json<ComposeResponse>, ApiError> {
    // Validate plaintext size
    if req.plaintext.is_empty() {
        return Err(ApiError::BadRequest("message plaintext is empty".into()));
    }
    if req.plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(ApiError::BadRequest(format!(
            "plaintext too large: {} bytes (max {MAX_PLAINTEXT_LEN})",
            req.plaintext.len()
        )));
    }
    if req.references.len() > MAX_REFERENCES {
        return Err(ApiError::BadRequest(format!(
            "too many references: {} (max {MAX_REFERENCES})",
            req.references.len()
        )));
    }
    if req.is_room && crate::calls::is_call_kind(req.kind) {
        return Err(ApiError::BadRequest("calls are 1:1; a room cannot be called".into()).with_reason("call_room"));
    }
    if req.is_room && konsensus_core::kind::is_porch_kind(req.kind) {
        return Err(ApiError::BadRequest(
            "page and manifest messages require a single peer; room compose is not supported"
                .into(),
        )
        .with_reason("porch_room"));
    }

    if req.deliver_when_reachable {
        super::operations::held::check_opt_in(&state, &req)?;
    }

    // Parse references (shared by peer and room paths)
    let references: Vec<MessageId> = req
        .references
        .iter()
        .filter_map(|r| {
            MessageId::from_hex(r).map_err(|e| {
                tracing::warn!(reference = %r, error = %e, "dropping malformed reference ID");
                e
            }).ok()
        })
        .collect();

    let sender = *state.identity.node_id();
    let room = crate::room_binding::outgoing(&sender, req.kind, &req.plaintext)?;

    if req.is_room {
        if req.operation_id.is_some() {
            return Err(ApiError::BadRequest("operation_id for rooms requires per-member operations (slice 4)".into()));
        }
        // ── Room compose: encrypt + pay + deliver to each member individually ──
        let (room_recipient, members, skipped) = match room {
            Some(room) => bound_room_members(&state, &req.recipient, &room).await?,
            None => admin_room_members(&state, &req).await?,
        };

        // Before any price is asked or reserved. A member still being set up
        // after this is refused on its own row, unpaid.
        crate::session_setup::wait_for_all(&state, &members, crate::session_setup::SEND_WAIT).await;

        // Observe only when a member needs a positive price or a new session.
        let mut tip = None;

        // A member that cannot give its price (no session, offline, or no
        // answer) is refused before any payment (`compose_room_member`) and
        // keeps its outcome row. It is not counted in the room's caps or
        // debit: a member that is certain to be refused must not block the
        // members that can be paid.
        let mut prices = Vec::new();
        let mut unpriced = std::collections::HashSet::new();
        for member in members.iter().filter(|m| *m != state.identity.node_id()) {
            let reachable = state.session_manager.has_session(member).await
                && state.transport.is_connected(member).await;
            let quoted = if reachable {
                match quoted_price(&state, member, req.kind, &mut tip, false).await {
                    Ok(price) => Some(price),
                    Err(ApiError::Reasoned { reason: REASON_PEER_PRICE_UNKNOWN, .. }) => None,
                    // It went offline while being priced: refused on its own
                    // row like any offline member, never the whole room.
                    Err(_) if !state.transport.is_connected(member).await => None,
                    Err(e) => return Err(e),
                }
            } else {
                None
            };
            let price = match quoted {
                Some(price) => price,
                None => {
                    unpriced.insert(*member);
                    let own = state.pricing.get_price_msat(req.kind).await.map_err(crate::error::pricing_error)?;
                    super::caps::payable(own)
                }
            };
            prices.push((*member, price));
        }
        if prices.is_empty() && !skipped.is_empty() {
            return Ok(Json(ComposeResponse {
                operation_id: None, state: "untracked".into(), accepted: false, payment_hash: None, retry_allowed: false,
                fee_paid_msat: None,
                max_routing_fee_msat: 0, member_outcomes: Some(skipped), message_id: String::new(),
                delivered: false, amount_msat: 0, readmission_msat: None, held_until: None, paid_not_delivered: None, paid: Some(false),
            }));
        }
        // A member certain to be refused stays in the lists (membership and
        // per-recipient caps still match the room) at amount 0.
        let payable_prices: Vec<(NodeId, u64)> = prices
            .iter()
            .map(|(member, price)| {
                let refused = unpriced.contains(member) && super::caps::payable(*price) > 0;
                (*member, if refused { 0 } else { *price })
            })
            .collect();
        let debit_prices = payable_prices.iter().map(|(peer, price)| match price {
            0 if unpriced.contains(peer) => Ok((*peer, 0)),
            _ => super::caps::all_in(&state, *price, req.max_routing_fee_msat).map(|total| (*peer, total)),
        }).collect::<Result<Vec<_>, _>>()?;
        let max_routing_fee_msat = debit_prices.iter().zip(&payable_prices)
            .try_fold(0u64, |sum, ((_, total), (_, principal))| sum.checked_add(total - principal))
            .ok_or_else(|| ApiError::PriceCapExceeded("room routing fee total overflow".into()))?;
        super::caps::check_room(&debit_prices, req.max_total_msat, req.max_recipient_msat.as_ref()).map_err(|e| e.with_routing_fee(max_routing_fee_msat))?;
        if !auth.is_metered() && req.max_total_msat.is_none() && req.max_recipient_msat.is_none() {
            for (_, principal) in &payable_prices {
                super::caps::check_owner_payment(&state, *principal, req.max_routing_fee_msat, None)
                    .map_err(|e| e.with_routing_fee(max_routing_fee_msat))?;
            }
        }
        // G1: the whole fan-out is one call against a budget grant, debited
        // before any member's invoice is requested.
        let debit = auth.debit(
            &state,
            debit_prices
                .iter()
                .map(|(member, price)| Charge {
                    recipient: member.to_hex(),
                    amount_msat: *price,
                })
                .collect(),
        ).map_err(|e| e.with_routing_fee(max_routing_fee_msat))?.with_fee_limit(req.max_routing_fee_msat);

        // Fan out to members with bounded parallelism. Each member future is
        // fully independent (its own payment proof + envelope — Principle 2 is
        // unchanged) and touches no shared state; we keep the original index so
        // the canonical `message_id` and the single WS broadcast stay
        // deterministic regardless of completion order.
        use futures::stream::StreamExt;
        // Rooms keep fail-closed capped re-admission (Some(0)) until a
        // member-scoped remaining budget exists — refuse before any quote.
        // Without a cap the default bound holds for each member on its own.
        let readmission = if req.max_total_msat.is_some() || req.max_recipient_msat.is_some() {
            Readmission::for_cap(Some(0))
        } else {
            Readmission::without_cap(auth.is_metered())
        };
        let ctx = RoomFanoutCtx {
            tip: tip.as_ref(),
            debit: &debit,
            readmission: &readmission,
            sender,
            room_recipient,
            plaintext: req.plaintext.as_str(),
            references: &references,
            kind: req.kind,
            unpriced: &unpriced,
        };
        let mut outcomes: Vec<(usize, RoomMemberOutcome)> = futures::stream::iter(
            prices.into_iter().enumerate(),
        )
        .map(|(idx, (member, price))| {
            let state = &state;
            let ctx = &ctx;
            async move {
                let result = compose_room_member(state, ctx, member, price).await;
                (idx, result)
            }
        })
        .buffer_unordered(MAX_ROOM_FANOUT_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

        // Restore deterministic ordering: the canonical message + WS broadcast
        // is the lowest-indexed member that succeeded, matching the old
        // first-success-wins behaviour.
        outcomes.sort_by_key(|(idx, _)| *idx);

        // Resolve each member's reservation from its terminal outcome. An
        // Unknown message payments keep their price reserved. If only a separate
        // admission was dispatched, compose_room_member already released this debit.
        for (_idx, outcome) in &outcomes {
            let r = &outcome.receipt;
            match r.status {
                "settled" => debit.settled(&r.recipient, r.amount_msat),
                "refused" => debit.released(&r.recipient),
                _ => {}
            }
        }

        let mut any_delivered = false;
        let mut total_amount_msat: u64 = 0;
        let mut first_message_id: Option<String> = None;

        for (_idx, outcome) in &outcomes {
            total_amount_msat = total_amount_msat.saturating_add(outcome.receipt.amount_msat);
            any_delivered |= outcome.delivered;

            if let Some(envelope) = outcome.envelope.as_ref().filter(|_| first_message_id.is_none()) {
                first_message_id = Some(envelope.id.to_hex());

                // Broadcast to WS once (with plaintext — we composed this message).
                if let Err(e) = state.ws_broadcast.send(Arc::new(crate::state::WsMessage {
                    envelope: envelope.clone(),
                    plaintext: Some(req.plaintext.clone()),
                })) {
                    tracing::debug!(
                        error = %e,
                        "no WebSocket clients connected for room compose broadcast"
                    );
                }
            }
        }

        // Even when every member is refused/unknown, return every outcome.
        let message_id = first_message_id.unwrap_or_default();

        state.audit_log.record(
            events::MESSAGE_COMPOSED,
            &sender.to_hex(),
            Some(serde_json::json!({
                "message_id": message_id,
                "kind": req.kind,
                "room_id": req.recipient,
                "delivered": any_delivered,
                "amount_msat": total_amount_msat,
            })),
        );

        let mut receipts: Vec<_> = outcomes.into_iter().map(|(_, o)| o.receipt).chain(skipped).collect();
        if room_recipient.is_none() {
            // A bound room reports in roster order.
            receipts.sort_by(|a, b| a.recipient.cmp(&b.recipient));
        }
        // Delivered free sends prove nothing about money; only a settled amount does.
        let paid = if receipts.iter().any(|r| r.status == "unknown") { None } else { (total_amount_msat > 0).then_some(true) };
        return Ok(Json(ComposeResponse {
            operation_id: None, state: "untracked".into(), accepted: false, payment_hash: None, retry_allowed: false,
            fee_paid_msat: if state.lightning_backend == "ldk" && receipts.iter().all(|r| r.status != "unknown") {
                debit.recorded_fee_paid_msat().and_then(|fee| readmission.fee_paid_msat().and_then(|r| fee.checked_add(r)))
            } else { None },
            max_routing_fee_msat: max_routing_fee_msat.saturating_add(readmission.fee_ceiling_msat()),
            member_outcomes: Some(receipts),
            message_id,
            delivered: any_delivered,
            amount_msat: total_amount_msat,
            paid,
            readmission_msat: readmission.paid_msat(),
            held_until: None,
            paid_not_delivered: None,
        }));
    }
    // A room-bound chat to one member: checked before any quote or payment.
    // A retry of a journaled operation was checked when it began and replays
    // from its journal (a paid one must stay retryable).
    if let Some(room) = &room {
        let peer = NodeId::from_hex(&req.recipient).map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
        let journaled = match req.operation_id.as_deref() {
            Some(id) => state.storage.get_outbox_operation(&super::operations::operation_id(Some(id))?).await
                .map_err(|e| ApiError::Storage(e.to_string()))?.is_some(),
            None => false,
        };
        if !journaled {
            crate::room_binding::check_one(&state, &sender, &peer, room).await?;
        }
    }
    wait_for_session_setup(&state, &req).await?;
    if crate::calls::is_call_kind(req.kind) {
        // Calls: reserved before any quote or payment and resolved afterwards,
        // under the operation's lock; the paid transition is published at
        // settlement (compose_peer).
        super::operations::compose_call(auth, state, req, references, policy).await
    } else {
        super::operations::compose(auth, state, req, references, policy).await
    }
}

pub(super) async fn compose_peer(
    auth: MeteredSpend, state: Arc<AppState>, mut req: ComposeRequest,
    references: Vec<MessageId>, operation: super::operations::Operation,
    policy: ComposePolicy, paid_before: u64,
) -> Result<Json<ComposeResponse>, ApiError> {
    let policy = if konsensus_core::kind::is_porch_kind(req.kind) {
        ComposePolicy { allow_initial_admission: false, allow_readmission: false }
    } else { policy };
    let sender = *state.identity.node_id();
        // ── Peer compose: existing single-recipient path ──
        let peer_id = NodeId::from_hex(&req.recipient)
            .map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
        let _reconnect = state.transport.retain_peer(&peer_id).await;
        // A room-bound chat is checked again here, before any quote: a
        // journaled retry that found nothing paid re-enters this path.
        let room = crate::room_binding::outgoing(&sender, req.kind, &req.plaintext)?;
        if let Some(room) = &room {
            crate::room_binding::check_one(&state, &sender, &peer_id, room).await?;
        }
        let _admission_guard = acquire_peer_admission_lock(&state, &peer_id).await.ok_or_else(||
            ApiError::Internal("too many concurrent peer sends".into()))?;
        // First: an admission record that cannot be read is reported as itself,
        // never as a refusal that reads as unpaid.
        reconcile_admission_budget(&state, &peer_id, None).await?;
        // `wait_for_session_setup` gave it its time, before this lock. Not a
        // first contact and not able to send: refused before any quote or debit.
        if crate::session_setup::pending(&state, &peer_id).await {
            return Err(crate::session_setup::refusal());
        }
        let mut admission = FirstContactCharge {
            operation: Some(operation.clone()), paid_before_msat: paid_before, ..Default::default()
        };
        let recipient = Recipient::Node(peer_id);
        // An answer or a decline to a call this node is ringing for, sent to a
        // caller that accepts it free (`[calls] call_reply_free_v1` on both
        // nodes): no quote, no invoice, no grant debit, no reservation and no
        // payment. It is bound to that call and to the open session below.
        let free_reply = state.session_manager.has_session(&peer_id).await
            && crate::calls::free_reply_allowed(&state, &peer_id, req.kind, &req.plaintext, &references).await?;
        // A hangup of a live call, to a peer that issues call-bound hangup
        // invoices (`[calls] call_hangup_invoice_v1` on both nodes): paid only
        // through the invoice the peer issues while the call is live there.
        let hangup_invoice = if free_reply { None } else {
            crate::calls::hangup_invoice_purpose(&state, &peer_id, req.kind, &req.plaintext).await?
        };
        let references = if free_reply {
            let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            vec![konsensus_core::payloads::call::free_reply_reference(&signal.call_id)]
        } else { references };

        // Read once (review P1): pricing, the admission branch and the guard
        // before paying must agree on whether this is a first contact.
        let first_contact = !state.session_manager.has_session(&peer_id).await;
        let mut price_unknown = false;
        let mut tip = if state.lightning.money_ready().await && first_contact {
            Some(crate::error::observe_tip(&state).await?)
        } else { None };
        let mut price_msat = if free_reply {
            0
        } else if req.kind == konsensus_core::kind::KIND_PAGE_REQUEST {
            let price_msat = crate::handlers::browse::page_price(&state, peer_id, &req.plaintext, req.max_routing_fee_msat, &mut tip).await?;
            // Every unpaid operation retry quotes here again. Page requests
            // forbid admission/readmission below, so no later reprice can
            // bypass this principal check or spend the routing allowance.
            if let Some(ceiling) = req.principal_ceiling_msat.filter(|ceiling| price_msat > *ceiling) {
                return Err(ApiError::PriceCapExceeded(format!(
                    "live porch tariff {price_msat} msat exceeds signed price {ceiling} msat; nothing was paid"
                )));
            }
            price_msat
        } else {
            match quoted_price(&state, &peer_id, req.kind, &mut tip, first_contact).await {
                // A contact that has not admitted this link answers no price
                // query. A single-recipient chat then pays at the price its
                // admission quote states (see `price_unknown`), within the
                // caller's caps and grant as any re-admission: the quoted
                // message and admission are reserved against the grant before
                // anything is dispatched. Our own tariff is never paid.
                Err(ApiError::Reasoned { reason: REASON_PEER_PRICE_UNKNOWN, .. })
                    if req.kind == konsensus_core::kind::KIND_CHAT
                        && room.is_none()
                        && policy.allow_readmission
                        // The owner's uncapped send has no bound to check a
                        // quote against: it keeps the 409. A paired caller's
                        // grant reserves the quoted price before paying.
                        && (auth.is_metered() || req.max_total_msat.is_some() || req.max_recipient_msat.is_some()) =>
                {
                    price_unknown = true;
                    super::caps::payable(state.pricing.get_price_msat(req.kind).await.map_err(crate::error::pricing_error)?)
                }
                other => other?,
            }
        };
        let mut cap = req.max_total_msat;
        if let Some(per) = &req.max_recipient_msat {
            let recipient_cap = *per.get(&peer_id.to_hex()).ok_or_else(|| ApiError::PriceCapExceeded("recipient cap missing".into()))?;
            cap = Some(cap.map_or(recipient_cap, |total| total.min(recipient_cap)));
        }
        // The caps cover the whole operation: from here on `cap` is what they
        // leave after what earlier tries paid (`paid_before`).
        let asked_cap = cap;
        cap = cap.map(|total| total.saturating_sub(paid_before));
        // A room never pays a first contact, even if the session went away
        // since the check above.
        if first_contact && room.is_some() {
            return Err(crate::room_binding::no_session());
        }
        if first_contact && !policy.allow_initial_admission {
            return Err(ApiError::Conflict(
                "porch_knock_first: no E2EE session with this node; Knock (paid first contact) \
                 before reading its porch"
                    .into(),
            ).with_reason("porch_knock_first"));
        }
        if crate::calls::is_call_kind(req.kind) {
            // A call never pays first-contact admission: without an E2EE
            // session the contact is new, and first contact is a chat message
            // under the owner's approval. (Re-admission after a reconnect uses
            // the existing flow below, as for any non-chat kind.)
            if first_contact {
                return Err(ApiError::BadRequest(
                    "calls go to contacts you already message: send them a message first; nothing was paid".into(),
                ).with_reason("call_needs_contact"));
            }
            // The offer pays the callee's own call price, asked of it just now.
            if matches!(req.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK) {
                price_msat = super::caps::payable(crate::calls::peer_call_kind_price(&state, &peer_id, req.kind).await?);
            }
        }
        // A payee at the far end of a usable direct channel is paid in one hop,
        // which owes no routing fee. The zero ceiling also bounds the payment,
        // so it can never fall back to a fee-paying route. The channel must
        // carry the exact principals this send dispatches, not its cap: the
        // message, and any admission paid before it (`direct_admission_fits`).
        // A call block keeps the fee pinned by its call's hold; an offer's
        // blocks are checked with its hold below.
        let caller_fee_cap = req.max_routing_fee_msat;
        let direct = req.kind != konsensus_core::kind::KIND_CALL_BLOCK
            && super::caps::direct_channel(&state, &peer_id, &[price_msat]).await
            && direct_admission_fits(&state, &peer_id, first_contact, req.kind).await;
        if direct {
            req.max_routing_fee_msat = Some(0);
        }
        if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
            crate::calls::revalidate_outgoing_block(&state, &peer_id, &req.plaintext).await?;
        }
        let offer_consent = req.kind == konsensus_core::kind::KIND_CALL_INVITE
            && (req.max_block_msat.is_some() || req.max_hold_msat.is_some() || req.max_total_hold_msat.is_some());
        // A metered offer's new hold, reserved together with the offer.
        let mut new_hold = None;
        if (auth.is_metered() && matches!(req.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK)) || offer_consent {
            let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            let existing = state.pairing.as_ref().and_then(|s| s.call_spend_status(&peer_id.to_hex(), &signal.call_id));
            if existing.as_ref().is_some_and(|hold| hold.closed) {
                return Err(ApiError::BadRequest("call reservation is closed; start a new call".into())
                    .with_reason("call_reservation_closed"));
            }
            // A hold kept from before its grant's current per-payment value
            // never pays above it: the hold is closed and the call ends.
            if let (true, Some(service)) = (existing.is_some() && auth.is_metered(), state.pairing.as_ref()) {
                service.enforce_call_hold_limit(&peer_id.to_hex(), &signal.call_id)
                    .map_err(|refusal| ApiError::BudgetExceeded(refusal).with_reason(super::caps::CALL_ABOVE_PAYMENT_LIMIT))?;
            }
            if existing.is_none() || offer_consent {
                let block_price = if req.kind == konsensus_core::kind::KIND_CALL_BLOCK { price_msat }
                    else { super::caps::payable(crate::calls::peer_call_kind_price(&state, &peer_id, konsensus_core::kind::KIND_CALL_BLOCK).await?) };
                // The offer's zero fee would be pinned for every block. Each
                // block goes over the same channel after the offer, so it must
                // fit there too; otherwise refuse before any hold or payment.
                if direct && req.kind == konsensus_core::kind::KIND_CALL_INVITE
                    && !super::caps::direct_channel(&state, &peer_id, &[price_msat, block_price]).await
                {
                    return Err(ApiError::NotDispatched(
                        "the direct channel to this contact carries the call offer but not its per-block payment; nothing was paid".into(),
                    ).with_reason("call_block_not_direct"));
                }
                let fee = state.lightning.routing_fee_policy().ceiling(block_price, req.max_routing_fee_msat);
                let minutes = crate::calls::call_max_minutes(&state, &peer_id, &signal.call_id);
                let mut closing_quote = None;
                // Check before any ledger reservation or offer payment. A retry
                // cannot consent to less than either the live price or a hold
                // already pinned by this call's earlier attempt.
                if offer_consent {
                    let price = block_price.max(existing.as_ref().map_or(0, |hold| hold.per_block_msat));
                    if req.max_block_msat.is_some_and(|cap| price > cap) {
                        return Err(ApiError::NotDispatched("call block price exceeds caller consent; nothing was paid".into())
                            .with_reason("call_price_above_consent"));
                    }
                    // Widen before comparing: even a u64 quote whose bundle
                    // overflows must produce the caller's typed consent refusal.
                    // The legacy max_hold_msat covers minutes only. The whole
                    // reserve has its own optional ceiling, including on retry.
                    let pinned = existing.as_ref().map_or(0, |hold|
                        (u128::from(hold.per_block_msat) + u128::from(hold.per_block_fee_msat))
                            * u128::from(hold.max_call_minutes));
                    let hold = ((u128::from(block_price) + u128::from(fee)) * u128::from(minutes)).max(pinned);
                    if req.max_hold_msat.is_some_and(|cap| hold > u128::from(cap)) {
                        return Err(ApiError::NotDispatched("call reservation exceeds caller consent; nothing was paid".into())
                            .with_reason("call_hold_above_consent"));
                    }
                    if let Some(cap) = req.max_total_hold_msat {
                        let closing = if let Some(existing) = &existing {
                            // A retry must cover the original closing reserve,
                            // even when the current quotes have fallen.
                            u128::from(existing.reserved_msat).saturating_sub(pinned)
                        } else if auth.is_metered() {
                            let (price, fee) = call_closing_quote(&state, &peer_id, &mut tip, caller_fee_cap).await?;
                            closing_quote = Some((price, fee));
                            (u128::from(price) + u128::from(fee)).max(u128::from(crate::spend_budget::CALL_CLOSING_MSAT))
                        } else { 0 };
                        if hold + closing > u128::from(cap) {
                            return Err(ApiError::NotDispatched("call reservation exceeds caller consent; nothing was paid".into())
                                .with_reason("call_hold_above_consent"));
                        }
                    }
                }
                // Every refusal that needs no hold is decided before the hold
                // is reserved: a reserved hold counts against the grant's
                // breakers even when released. The ledger checks them again.
                if auth.is_metered() {
                    let ceiling = existing.as_ref().map_or(block_price.saturating_add(fee),
                        |hold| hold.per_block_msat.saturating_add(hold.per_block_fee_msat));
                    let owner_max = auth.call_per_payment_max_msat(&state);
                    if let Some(max_msat) = owner_max.filter(|max| ceiling > *max) {
                        return Err(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::PerCall { max_msat }));
                    }
                    if req.kind == konsensus_core::kind::KIND_CALL_INVITE {
                        // The offer is its own payment: within the caller's
                        // cap for it or, without one, the per-block ceiling,
                        // and within the owner's per-payment limit.
                        let offer = super::caps::check_payment_after(&state, price_msat, req.max_routing_fee_msat, asked_cap, paid_before)?;
                        let limit = owner_max.into_iter().chain(cap.is_none().then_some(ceiling)).min();
                        if let Some(max_msat) = limit.filter(|max| offer > *max) {
                            return Err(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::PerCall { max_msat }));
                        }
                    }
                }
                if existing.is_none() {
                    // Quote closure as an ordinary hangup: the callee's
                    // payable signal price plus its approved routing ceiling.
                    let (closing_price, closing_fee) = if auth.is_metered() {
                        match closing_quote {
                            Some(quote) => quote,
                            None => call_closing_quote(&state, &peer_id, &mut tip, caller_fee_cap).await?,
                        }
                    } else { (0, 0) };
                    let terms = crate::spend_budget::CallSpendTerms::new(&peer_id.to_hex(), &signal.call_id, block_price, fee, minutes)
                        .and_then(|terms| if auth.is_metered() { terms.with_closing_signal(closing_price, closing_fee) } else { Ok(terms) })
                        .map_err(ApiError::BudgetExceeded)?
                        .over_direct_channel(direct && fee == 0);
                    // An offer's hold is reserved with the offer below, in one
                    // ledger transaction, so a refusal of either keeps neither.
                    if req.kind == konsensus_core::kind::KIND_CALL_INVITE && auth.is_metered() {
                        new_hold = Some(terms);
                    } else {
                        crate::calls::ensure_call_spend(&auth, &state, &peer_id, &signal, terms).await?;
                    }
                }
            }
            if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
                let hold = state.pairing.as_ref().and_then(|s| s.call_spend_status(&peer_id.to_hex(), &signal.call_id))
                    .ok_or_else(|| ApiError::BadRequest("call reservation unavailable".into()))?;
                if price_msat > hold.per_block_msat {
                    return Err(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::CallPriceChanged));
                }
                // A zero block fee pinned for a direct channel never routes
                // with a fee: once that channel cannot carry this block, the
                // call ends and its hold is released, with nothing paid.
                if hold.direct && !super::caps::direct_channel(&state, &peer_id, &[price_msat]).await {
                    return Err(ApiError::NotDispatched(
                        "the direct channel to this contact no longer carries the next call block; the call ends and nothing more is paid".into(),
                    ).with_reason(super::caps::CALL_DIRECT_CHANNEL_LOST));
                }
                req.max_routing_fee_msat = Some(req.max_routing_fee_msat.unwrap_or(u64::MAX).min(hold.per_block_fee_msat));
            }
        }
        // G1 × F1 (#85): an aggregate cap alone never lets a budget pay a
        // stranger. A paired caller also needs the owner's one-time
        // confirmation for exactly this recipient (a first-contact grant,
        // consumed here), which bounds the cap. The owner's own key is not
        // metered (the #80 caps still apply).
        let confirmation = if first_contact { auth.take_first_contact(&state, &peer_id.to_hex())? } else { None };
        // As any cap, the confirmed total covers what earlier tries paid, whether
        // the request names one of its own or not.
        let approved = confirmation.as_ref()
            .map(|confirmed| asked_cap.map_or(confirmed.max_total_msat, |asked| asked.min(confirmed.max_total_msat)));
        if let Some(total) = approved {
            cap = Some(total.saturating_sub(paid_before));
        }
        let asked_cap = approved.or(asked_cap);
        // The owner's key without a cap: what is left of the default bound for
        // this recipient, after everything earlier tries of this same operation
        // paid.
        let default_bound = !auth.is_metered() && !first_contact && cap.is_none();
        let default_left = default_bound
            .then(|| super::caps::UNCAPPED_RECIPIENT_MAX_MSAT.saturating_sub(paid_before));
        if !first_contact {
            // An unknown price is checked against the caps once the quote
            // states it, before anything is paid (`readmit_connection`).
            if !price_unknown {
                // A grant has its own limits. A call's consent fields bound its minutes,
                // not this payment, so the owner's key is held here for calls as well.
                if auth.is_metered() {
                    super::caps::check_payment_after(
                        &state, price_msat, req.max_routing_fee_msat, asked_cap, paid_before)?;
                } else {
                    super::caps::check_owner_payment_after(
                        &state, price_msat, req.max_routing_fee_msat, asked_cap, paid_before)?;
                }
            }
        } else if cap.is_none() {
            auth.refuse_unpriced("first contact requires an aggregate cap")?;
            // The owner's key too: a payment to a peer without an open session
            // (first contact or re-admission) is bounded by a total the caller
            // states. A cap of 0 is a cap ("pay nothing new") and passes here.
            return Err(super::caps::over_cap_after(paid_before, None,
                "a payment to a peer without an open session needs max_total_msat (0 pays \
                 nothing new) — nothing was requested or paid now."
                    .into(),
            )
            .with_reason("total_cap_required"));
        }

        // Reject budget limits before advancing the ratchet or requesting an invoice.
        let peer_key = peer_id.to_hex();
        let debit = if free_reply {
            Ok(crate::metered::Debit::unmetered())
        } else if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
            let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            auth.debit_call_block(&state, &signal, &peer_key, price_msat,
                state.lightning.routing_fee_policy().ceiling(price_msat, req.max_routing_fee_msat), &operation)
        } else {
            let charges = vec![Charge {
                recipient: peer_key.clone(),
                amount_msat: if first_contact { cap.unwrap_or(ADMISSION_MAX_MSAT) } else { super::caps::all_in(&state, price_msat, req.max_routing_fee_msat)? },
            }];
            if req.kind == konsensus_core::kind::KIND_CALL_INVITE {
                let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                let reserved = match new_hold.take() {
                    Some(terms) => crate::calls::with_new_call_spend(&state, &peer_id, &signal, |capacity|
                        auth.debit_call_with_offer(&state, terms, capacity, charges.clone(), cap, &operation)).await?,
                    None => None,
                };
                match reserved {
                    Some(debit) => Ok(debit),
                    None => auth.debit_call_offer(&state, charges, &signal.call_id, cap, &operation),
                }
            } else { auth.debit_operation(&state, charges, confirmation, cap, &operation) }
        }
            .map_err(|e| e.with_routing_fee(state.lightning.routing_fee_policy().ceiling(price_msat, req.max_routing_fee_msat)))?
            .with_fee_limit(req.max_routing_fee_msat)
            .with_direct_channel(direct);
        let debit = debit.with_operation(operation.clone()).for_call_payment(req.kind);
        let debit = match hangup_invoice {
            Some(purpose) => debit.for_call_hangup(purpose),
            None => debit,
        };
        let debit = if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
            debit.for_call_block(peer_id, req.plaintext.clone())
        } else if req.kind == konsensus_core::kind::KIND_CALL_INVITE && auth.is_metered() {
            debit.for_call_offer(peer_id, req.plaintext.clone())
        } else { debit };
        if let Err(error) = operation.attach_debit(&debit, approved).await {
            // No payment/invoice future has been polled under this debit.
            debit.released(&peer_key);
            return Err(error);
        }
        if matches!(req.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_ANSWER) {
            if let Some(service) = state.pairing.as_ref() {
                let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                let request_hash = super::operations::request_digest(&peer_id, &req)?;
                // This follows the operation's caller check and precedes every
                // payment dispatch. Recovery may promote only this exact proof.
                if let Err(error) = service.remember_call_client(auth.user.pairing.as_ref(), &peer_key,
                    &signal.call_id, &operation.id, &request_hash)
                {
                    debit.released(&peer_key);
                    return Err(ApiError::Storage(error.to_string()));
                }
            }
        }
        let result = async {

        // Encrypt via Double Ratchet.
        //
        // For an already-sessioned/whitelisted/privileged peer this succeeds on
        // the first call and the path is byte-identical to before. The ONLY new
        // behaviour is for a `price_open` STRANGER: the target withholds its X3DH
        // prekey until we pay our way in, so `encrypt` fails with no session. In
        // that specific case we run the sender-side first-contact admission
        // (settled recipient-priced admission invoice + signed admission
        // envelope → the target's gate → promote-on-paid → prekey released →
        // session), then retry the encrypt once. Retries after a settled
        // payment are idempotent (AdmissionLedger): they re-send the paid
        // proof, never pay a second time.
        let ratchet_msg = match state
            .session_manager
            .encrypt(&peer_id, req.plaintext.as_bytes())
            .await
        {
            Ok(msg) => {
                // Priced as a first contact, but a session opened before the
                // admission that reprices it: never pay the placeholder.
                if first_contact {
                    placeholder_met_session(price_msat)?;
                }
                msg
            }
            Err(e) => {
                // Only bootstrap admission for the no-session, connected-stranger
                // case. If a session already exists (some other encrypt failure)
                // or the peer is offline, surface the original error unchanged.
                //
                // If a previously live session disappeared, fail closed: that
                // call reserved only the message, not an admission aggregate.
                let no_session = !state.session_manager.has_session(&peer_id).await;
                let connected = state.transport.is_connected(&peer_id).await;
                if !(first_contact && no_session && connected) {
                    return Err(ApiError::from_encrypt_failure(e, |e| ApiError::BadRequest(format!(
                        "E2EE encryption failed (session may not be established): {e}"
                    ))));
                }

                tracing::info!(
                    peer = %peer_id,
                    "no E2EE session with connected peer — attempting paid first-contact admission"
                );
                if let Err(error) = first_contact_admission(&state, &peer_id, req.kind, cap, &mut admission, &debit, None).await {
                    if matches!(lock_admission_ledger(&state).prior_admission(&peer_id, Instant::now()), PriorAdmission::None) {
                        admission.reserved_msat = 0;
                    }
                    return Err(error);
                }
                reconcile_admission_budget(&state, &peer_id, debit.reservation().as_ref()).await?;
                if let Some(target_price) = admission.message_price {
                    // A kept quote is the target's price, but this payment
                    // still needs a usable tip (none was read if the wallet
                    // was not ready when the send began).
                    if target_price > 0 && tip.is_none() {
                        tip = Some(crate::error::observe_tip(&state).await?);
                    }
                    price_msat = target_price;
                } else {
                    // A resumed admission may belong to another kind. Never
                    // substitute this node's own price for the target's quote,
                    // and never check that quote against a missing tip.
                    if tip.is_none() {
                        tip = Some(crate::error::observe_tip(&state).await?);
                    }
                    price_msat = state.peer_prices.get_fresh_discounted_peer_price(
                        &peer_id, req.kind, tip.as_ref().expect("observed tip").height(), MAX_PRICE_AGE,
                    ).await.map(super::caps::payable).ok_or_else(|| ApiError::Lightning(
                        "prior admission is paid, but the target quote for this kind is unknown".into()
                    ))?;
                }

                // Poll for the session the target establishes after promotion via
                // the existing prekey/self-heal path, until we can SEND on it. An
                // X3DH acceptor holds a session before it has a sending chain: that
                // needs the initiator's RatchetInit. Waiting on `has_session` alone
                // raced it (payer-higher order: we are the acceptor) and failed the
                // encrypt below after a consumed admission.
                let mut waited = Duration::ZERO;
                while !state.session_manager.can_send(&peer_id).await {
                    if waited >= ADMISSION_SESSION_TIMEOUT {
                        return Err(ApiError::Internal(format!(
                            "first-contact admission payment for {peer_id} settled and a signed \
                             proof is held, but the E2EE session did not establish within {}s \
                             (the proof envelope may still need re-delivery) — retry the message \
                             shortly; on this connection the retry is guarded by admission \
                             idempotence and will NOT pay admission again (after a reconnect a new \
                             admission is paid only within the request's max_total_msat)",
                            ADMISSION_SESSION_TIMEOUT.as_secs()
                        )));
                    }
                    tokio::time::sleep(ADMISSION_SESSION_POLL_INTERVAL).await;
                    waited += ADMISSION_SESSION_POLL_INTERVAL;
                }

                // Session is up — retry the encrypt exactly once.
                state
                    .session_manager
                    .encrypt(&peer_id, req.plaintext.as_bytes())
                    .await
                    .map_err(|e| {
                        // Reported through `admission.error` below, which keeps a
                        // settled admission as paid.
                        ApiError::from_encrypt_failure(e, |e| ApiError::BadRequest(format!(
                            "E2EE encryption failed after admission (session may not be \
                             established): {e}"
                        )))
                    })?
            }
        };
        // What is left of the cap after the entry fee, paid by this try or an
        // earlier one, must cover the message.
        let entry_all_in = super::caps::all_in(&state, admission.settled_msat, req.max_routing_fee_msat)?;
        let message_all_in = super::caps::all_in(&state, price_msat, req.max_routing_fee_msat)?;
        super::caps::first_contact_total(entry_all_in, message_all_in, cap).map_err(|refusal| {
            let spent = paid_before.saturating_add(entry_all_in);
            match asked_cap {
                Some(asked) if spent > 0 => super::caps::over_cap_after(spent, (!price_unknown).then_some(message_all_in), format!(
                    "this message costs {message_all_in} msat including the routing fee, more than is left of \
                     max_total_msat={asked}; nothing more was paid."
                )),
                _ => refusal,
            }
        })?;
        let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

        let draft = konsensus_core::UkmEnvelopeBuilder::new(
            req.kind, sender, recipient, ciphertext,
            konsensus_core::PaymentProof::new([0; 32], [0; 32], 0),
        ).references(references).build();
        operation.draft(draft, price_msat,
            debit.fee_limit(&state, price_msat).saturating_add(admission.fee_ceiling_msat),
            admission.settled_msat.saturating_sub(admission.readmission_msat),
            if matches!(req.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK) {
                let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                Some((signal.call_id, signal.seq.unwrap_or_default()))
            } else { None }).await?;

        // Create payment proof — requests invoice from recipient's wallet (Principle 2).
        if let Some(mut attempt) = super::admission_journal::load(&state, &peer_id)? {
            if attempt.original_reservation == debit.reservation() {
                attempt.message_may_have_dispatched = true;
                super::admission_journal::save(&state, &peer_id, &attempt)?;
            }
        }
        admission.current_dispatch = true;
        // Quoted capped re-admission is priced only for single-recipient chat.
        // Other kinds keep Some(0) refuse-before-quote when a cap is present.
        // Without one, every kind shares the owner's default bound with it.
        let readmission_cap = if !policy.may_readmit(req.kind) {
            Some(0)
        } else if req.kind == konsensus_core::kind::KIND_CHAT {
            cap.or(default_left)
        } else {
            cap.map(|_| 0).or(default_left)
        };
        let readmission = Readmission {
            lock_held: true,
            forbidden: !policy.allow_readmission,
            non_chat_within_cap: default_left.is_some(),
            price_unknown,
            ..Readmission::for_cap(readmission_cap)
        };
        let (payment_hash, preimage_bytes, amount_msat) = if free_reply {
            // Judged free: it stays free or is not sent. Recheck the call
            // right before it goes out; a closed ring window refuses it.
            let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            let decline = req.kind == konsensus_core::kind::KIND_CALL_HANGUP;
            crate::calls::free_reply_still_eligible(&state, &peer_id, &signal.call_id, decline).await?;
            // Not a payment: a fresh preimage only makes the envelope's replay
            // keys unique. The caller's gate binds the reply to its ringing
            // offer instead of to a settlement.
            let preimage: [u8; 32] = rand::random();
            (sha2::Sha256::digest(preimage).into(), preimage, 0)
        } else {
            create_metered_payment_proof(&state, price_msat, &peer_id, &debit, &readmission, Some(req.kind), &mut admission, tip.as_ref()).await?
        };
        admission.message_settled = amount_msat;
        let proof =
            konsensus_core::PaymentProof::new(payment_hash, preimage_bytes, amount_msat);

        let envelope = if free_reply {
            // Free: save the signed reply first, then publish the call
            // transition with this reply's receipt, then queue the reply. A
            // stop or failed write before the transition leaves the call
            // ringing and the reply unsent; after it, recovery queues the
            // saved reply. A call that moved on without it never gets it.
            let call_id = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?.call_id;
            let envelope = operation.sealed_envelope(proof, debit.fee_limit(&state, amount_msat).saturating_add(admission.fee_ceiling_msat), &call_id).await?;
            match operation.free_reply_transition(auth.user.pairing.as_ref()).await? {
                super::operations::FreeReplyGate::Queue(call_id) => operation.publish_sealed(&envelope, &call_id).await?,
                super::operations::FreeReplyGate::Withdrawn => {
                    return Err(ApiError::NotDispatched(
                        "the call is no longer ringing; the reply was not sent and nothing was paid".into(),
                    ).with_reason("call_reply_expired"));
                }
                super::operations::FreeReplyGate::NotApplied => {
                    // Unsent only once the saved reply is taken back. Otherwise
                    // it is still saved and recovery sends it after moving the
                    // call, so the outcome is unresolved, as for a paid send.
                    if let Err(error) = operation.unseal().await {
                        tracing::warn!(%error, "free call reply kept saved; recovery sends it");
                        return Err(ApiError::PaymentUnresolved(
                            "the call could not be updated and the saved reply could not be withdrawn; \
                             it may still be sent, nothing was paid — read the operation before acting again".into()
                        ).with_reason("call_reply_unresolved"));
                    }
                    return Err(ApiError::NotDispatched(
                        "the call could not be updated; the reply was not sent and nothing was paid".into()
                    ).with_reason("call_reply_unavailable"));
                }
                super::operations::FreeReplyGate::Unresolved { why, .. } => {
                    return Err(ApiError::PaymentUnresolved(format!(
                        "the call could not be confirmed ({why}); the saved reply is not sent now but may be later, \
                         nothing was paid — read the operation before acting again"
                    )).with_reason("call_reply_unresolved"));
                }
            }
            envelope
        } else {
            if crate::calls::is_call_kind(req.kind) {
                // Paid: publish the call transition before the envelope goes out.
                let request_hash = super::operations::request_digest(&peer_id, &req).unwrap_or_default();
                crate::calls::commit_outgoing_for(&state, &auth.user, &peer_id, &req.plaintext, &operation.id, &request_hash).await
                    .map_err(|e| ApiError::PaymentProofUnavailable { amount_msat, reason: format!("paid call transition failed: {e}") })?;
            }
            operation.settled_envelope(proof, debit.fee_limit(&state, amount_msat).saturating_add(admission.fee_ceiling_msat)).await?
        };

        // A paid web request's outstanding-reply row was committed by
        // `settled_envelope` in the same transaction as the envelope, and every
        // resend refreshes it (`operations::resend`). Nothing to write here.

        // Cache plaintext (encrypted at rest) for API retrieval
        if let Some(ref cipher) = state.plaintext_cipher {
            match cipher.encrypt(&envelope.id.to_hex(), req.plaintext.as_bytes()) {
                Ok(encrypted) => {
                    if let Err(e) = state
                        .storage
                        .store_message_plaintext(&envelope.id, &encrypted)
                        .await
                    {
                        tracing::warn!(msg_id = %envelope.id, error = %e, "failed to cache compose plaintext");
                    }
                }
                Err(e) => {
                    tracing::warn!(msg_id = %envelope.id, error = %e, "failed to encrypt compose plaintext");
                }
            }
        }

        // The paid transaction already queued this envelope. Do not insert again:
        // a concurrent flusher may already have received its ACK.
        // Deliver via transport; keep queued until ACK.
        // Try sending directly — avoids TOCTOU race where peer disconnects
        // between an is_connected check and the actual send.
        {
            let mut ts = state.send_timestamps.lock().await;
            if ts.len() < MAX_SEND_TIMESTAMPS {
                ts.insert(envelope.id, std::time::Instant::now());
            }
        }
        let delivered = operation.resend().await?;

        // Broadcast to WebSocket clients (with plaintext — we composed this message)
        if let Err(e) = state.ws_broadcast.send(Arc::new(crate::state::WsMessage {
            envelope: envelope.clone(),
            plaintext: Some(req.plaintext.clone()),
        })) {
            tracing::debug!(
                error = %e,
                "no WebSocket clients connected for compose broadcast"
            );
        }

        // Audit log
        state.audit_log.record(
            events::MESSAGE_COMPOSED,
            &sender.to_hex(),
            Some(serde_json::json!({
                "message_id": envelope.id.to_hex(),
                "kind": req.kind,
                "recipient": req.recipient,
                "delivered": delivered,
                "amount_msat": amount_msat,
            })),
        );

        Ok(Json(ComposeResponse {
            operation_id: Some(operation.id.clone()), state: "sent".into(), accepted: false,
            payment_hash: Some(hex::encode(payment_hash)), retry_allowed: true,
            // The public operation response derives fees from durable settlement evidence.
            fee_paid_msat: None,
            max_routing_fee_msat: debit.fee_limit(&state, admission.message_authorized.unwrap_or(price_msat)).saturating_add(admission.fee_ceiling_msat),
            member_outcomes: None,
            message_id: envelope.id.to_hex(),
            delivered,
            amount_msat: admission.settled_msat.saturating_sub(admission.readmission_msat) + amount_msat,
            paid: sent_reply_paid(admission.settled_msat, amount_msat),
            readmission_msat: readmission.paid_msat(),
            held_until: None,
            paid_not_delivered: None,
        }))
        }.await;
        // Told apart here: `admission.error` turns this into the settled class below,
        // which the debit handling matches on, so its reason goes back on afterwards.
        let save_failed = matches!(&result, Err(error) if error.is_session_save_failure());
        let result = result.map_err(|error| admission.error(error));
        match &result {
            Ok(response) => debit.settled(&peer_key, response.0.amount_msat),
            Err(ApiError::PaymentUnresolved(_)) if admission.readmission_blocks_message => debit.settled(&peer_key, admission.settled_msat.saturating_sub(admission.readmission_msat)),
            Err(ApiError::PaymentUnresolved(_)) if admission.current_dispatch => {},
            Err(ApiError::PaymentProofUnavailable { amount_msat, .. }) => debit.settled(&peer_key, amount_msat.saturating_sub(admission.readmission_msat)),
            Err(_) if req.kind == konsensus_core::kind::KIND_CALL_BLOCK => operation.release_call_debit(&debit, &peer_key).await,
            // Refused before dispatch: this call paid nothing, so it is not a
            // failed payment for the grant's pause (e.g. a session handover).
            // The guard is `FirstContactCharge::error` above: once this call
            // has a settled or in-flight admission or message, it turns every
            // error, a NotDispatched included, into PaymentProofUnavailable or
            // PaymentUnresolved, so a call that paid never reaches this arm.
            Err(error) if matches!(error.without_reason(), ApiError::NotDispatched(_)) => debit.refused_unpaid(&peer_key),
            Err(_) => debit.released(&peer_key),
        }
        let message_msat = admission.message_authorized.unwrap_or(price_msat);
        result.map_err(|e| {
            let e = if save_failed && !e.is_session_save_failure() { e.with_reason(crate::error::SESSION_SAVE_FAILED) } else { e };
            e.with_routing_fee(debit.fee_limit(&state, message_msat).saturating_add(admission.fee_ceiling_msat))
        })
}

#[cfg(test)]
mod admission_invoice_clock_tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;
    /// A legacy short attempt, still accepted inside the five-minute ceiling.
    const ATTEMPT_END: u64 = NOW + 60;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn check(created: u64, relative_expiry: u64, now: u64, attempt_end: Option<u64>) -> bool {
        admission_invoice_time_valid(
            secs(created),
            Some(secs(created.saturating_add(relative_expiry))),
            relative_expiry,
            secs(now),
            attempt_end,
        )
    }

    #[test]
    fn human_approval_window_is_payable_until_its_strict_deadline() {
        assert!(check(NOW, 300, NOW + 299, Some(NOW + 300)));
        assert!(!check(NOW, 300, NOW + 300, Some(NOW + 300)));
    }

    #[test]
    fn timestamp_up_to_skew_is_accepted() {
        // Invoice stamped +5 s still fits the attempt (short relative TTL).
        assert!(check(NOW + 5, 50, NOW, Some(ATTEMPT_END)));
        assert!(check(NOW, 60, NOW, Some(ATTEMPT_END)));
    }

    #[test]
    fn timestamp_beyond_skew_is_refused() {
        assert!(!check(NOW + 6, 50, NOW, Some(ATTEMPT_END)));
    }

    #[test]
    fn expired_invoice_is_refused() {
        // Created in the past; relative TTL already elapsed on the payer clock.
        assert!(!check(NOW - 60, 60, NOW, Some(ATTEMPT_END)));
        // Exactly at expiry is expired (`now >= expiry`).
        assert!(!check(NOW - 30, 30, NOW, Some(ATTEMPT_END)));
    }

    #[test]
    fn expiry_beyond_attempt_end_is_refused() {
        // Fresh 60 s TTL issued one second into the attempt overruns the end.
        assert!(!check(NOW + 1, 60, NOW + 1, Some(ATTEMPT_END)));
    }

    #[test]
    fn skew_does_not_extend_attempt_window() {
        // +5 s timestamp with a 60 s TTL would expire at NOW+65 > attempt end.
        assert!(!check(NOW + 5, 60, NOW, Some(ATTEMPT_END)));
    }

    #[test]
    fn skew_does_not_keep_expired_invoice_payable() {
        let created = NOW - 10;
        let relative = 10; // expired exactly at NOW
        assert!(!admission_invoice_time_valid(
            secs(created),
            Some(secs(created + relative)),
            relative,
            secs(NOW),
            Some(ATTEMPT_END),
        ));
        // Even if created looks slightly in the future of a *wrong* now, expiry
        // vs the injected payer clock stays strict.
        assert!(!admission_invoice_time_valid(
            secs(NOW + 1),
            Some(secs(NOW)), // already expired at payer now
            60,
            secs(NOW),
            Some(ATTEMPT_END),
        ));
    }

    #[test]
    fn relative_ttl_above_cap_is_refused() {
        assert!(!check(NOW, 301, NOW, Some(NOW + 301)));
    }

    #[test]
    fn missing_attempt_end_is_refused() {
        assert!(!check(NOW, 50, NOW, None));
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::*;
    use konsensus_core::traits::lightning::PaymentDirection;
    use konsensus_lightning::MockLightningProvider;

    /// The core (c)-gap fix: an in-flight keysend that settles a few polls later
    /// must resolve to a settled proof — not error out. This is the historic
    /// "compose 502s while the sats actually move and the message never
    /// delivers" bug, reproduced against the mock's deferred-settlement knob.
    #[tokio::test(start_paused = true)]
    async fn await_settlement_polls_inflight_to_settled() {
        let mock = Arc::new(MockLightningProvider::new());
        mock.defer_next_keysend_settlement(2).await;
        let lightning: Arc<dyn LightningProvider> = mock;

        let pubkey = format!("02{}", "ab".repeat(32)); // 66 hex chars
        let initial = lightning.keysend(&pubkey, 5_000, None).await.unwrap();
        assert_eq!(initial.status, PaymentStatus::InFlight);
        assert!(!initial.payment_hash.is_empty());
        assert!(initial.preimage.is_none());

        let settled = await_settlement(
            &lightning,
            SettlementUpdates::subscribe(lightning.as_ref()),
            initial,
            "keysend",
        )
        .await
        .expect("in-flight payment should poll through to Settled");
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert!(
            settled.preimage.is_some(),
            "settled payment must reveal the preimage"
        );
    }

    /// An already-settled payment passes through immediately.
    #[tokio::test(start_paused = true)]
    async fn await_settlement_passes_through_settled() {
        let lightning: Arc<dyn LightningProvider> = Arc::new(MockLightningProvider::new());
        let pubkey = format!("03{}", "cd".repeat(32));
        let settled = lightning.keysend(&pubkey, 5_000, None).await.unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);

        let out = await_settlement(
            &lightning,
            SettlementUpdates::subscribe(lightning.as_ref()),
            settled,
            "keysend",
        )
        .await
        .unwrap();
        assert_eq!(out.status, PaymentStatus::Settled);
    }

    /// Double-pay guard: a dispatched-but-untrackable payment (no hash) must
    /// surface an error, NOT silently allow the caller to re-dispatch via another
    /// path. The error names the double-pay risk.
    #[tokio::test(start_paused = true)]
    async fn await_settlement_refuses_untrackable_inflight() {
        let lightning: Arc<dyn LightningProvider> = Arc::new(MockLightningProvider::new());
        let inflight = PaymentDetails {
            payment_hash: String::new(),
            preimage: None,
            amount_msat: 1_000,
            status: PaymentStatus::InFlight,
            direction: PaymentDirection::Outgoing,
            timestamp: 0,
            memo: None,
            fee_msat: None,
        };
        let err = await_settlement(
            &lightning,
            SettlementUpdates::subscribe(lightning.as_ref()),
            inflight,
            "keysend",
        )
        .await
        .expect_err("untrackable in-flight payment must error, not settle");
        assert!(
            format!("{err}").contains("double payment"),
            "expected the double-pay guard message, got: {err}"
        );
    }

    /// REAL-LATENCY: without update hints the first re-checks come fast
    /// (50, 100, 200 ms ...), not after a fixed 2 s.
    #[tokio::test(start_paused = true)]
    async fn await_settlement_backs_off_from_a_fast_first_recheck() {
        let mock = Arc::new(MockLightningProvider::new());
        mock.defer_next_keysend_settlement(2).await;
        let lightning: Arc<dyn LightningProvider> = mock;
        let initial = lightning
            .keysend(&format!("02{}", "ef".repeat(32)), 5_000, None)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let settled = await_settlement(
            &lightning,
            SettlementUpdates::subscribe(lightning.as_ref()),
            initial,
            "keysend",
        )
        .await
        .unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(350),
            "third poll at 50+100+200 ms"
        );
    }

    async fn deferred_keysend(mock: &MockLightningProvider, polls: u32) -> PaymentDetails {
        mock.defer_next_keysend_settlement(polls).await;
        let initial = mock
            .keysend(&format!("02{}", "aa".repeat(32)), 5_000, None)
            .await
            .unwrap();
        assert_eq!(initial.status, PaymentStatus::InFlight);
        initial
    }

    async fn let_run() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// REAL-LATENCY: the backend's hint for this payment ends the wait at
    /// once; a hint for another payment does not.
    #[tokio::test(start_paused = true)]
    async fn await_settlement_wakes_on_this_payments_update_hint() {
        let mock = Arc::new(MockLightningProvider::new());
        let initial = deferred_keysend(&mock, 0).await;
        let hash = initial.payment_hash.clone();
        let lightning: Arc<dyn LightningProvider> = mock.clone();
        let started = tokio::time::Instant::now();
        let waiting = tokio::spawn(async move {
            await_settlement(
                &lightning,
                SettlementUpdates::subscribe(lightning.as_ref()),
                initial,
                "keysend",
            )
            .await
        });
        let_run().await;
        mock.hint_outgoing(&"bb".repeat(32));
        let_run().await;
        // The next status read would report Settled: no read happened.
        assert!(
            !waiting.is_finished(),
            "another payment's hint is not a reason to poll"
        );

        mock.hint_outgoing(&hash);
        let settled = waiting.await.unwrap().unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert!(
            started.elapsed() < PAYMENT_POLL_INITIAL,
            "woken by the hint, not the timer"
        );
    }

    // Match node.rs -> AppState.lightning: RecoveringLightning wraps the backend;
    // CircuitBreakerLightning is only on the separate inbound gate verifier.
    async fn recovered_lightning(
        mock: Arc<MockLightningProvider>,
        initially_offline: bool,
    ) -> Arc<dyn LightningProvider> {
        let mut offline = initially_offline;
        let lightning = Arc::new(
            konsensus_lightning::RecoveringLightning::new(
                move || {
                    let unavailable = std::mem::take(&mut offline);
                    let backend = mock.clone();
                    async move {
                        if unavailable {
                            Err(LightningError::ChainSourceUnavailable {
                                network: "bitcoin".into(),
                                service: "localhost".into(),
                                attempts: 1,
                                elapsed_ms: 0,
                                cause: "unavailable".into(),
                            })
                        } else {
                            Ok(backend as Arc<dyn LightningProvider>)
                        }
                    }
                },
                Default::default(),
            )
            .await
            .unwrap(),
        );
        assert!(lightning.outgoing_payment_updates().is_none());
        let_run().await;
        if initially_offline {
            assert!(!lightning.money_ready().await);
            assert!(lightning.outgoing_payment_updates().is_none());
            tokio::time::advance(Duration::from_secs(5)).await;
            let_run().await;
        }
        assert!(lightning.money_ready().await);
        lightning
    }

    /// Missing wrapper delegation or lazy subscription loses the dispatch hint.
    /// Also exercise subscription to the live backend after offline recovery.
    #[tokio::test(start_paused = true)]
    async fn production_wrapper_dispatch_hint_wakes_settlement() {
        for initially_offline in [false, true] {
            let mock = Arc::new(MockLightningProvider::new());
            let lightning = recovered_lightning(mock.clone(), initially_offline).await;
            let updates = SettlementUpdates::subscribe(lightning.as_ref());
            mock.defer_next_keysend_settlement(0).await;
            mock.hint_during_next_deferred_keysend();
            let initial = lightning
                .keysend(&format!("02{}", "aa".repeat(32)), 5_000, None)
                .await
                .unwrap();
            assert_eq!(initial.status, PaymentStatus::InFlight);
            let started = tokio::time::Instant::now();
            let settled = await_settlement(&lightning, updates, initial, "keysend")
                .await
                .unwrap();
            assert_eq!(settled.status, PaymentStatus::Settled);
            assert_eq!(started.elapsed(), Duration::ZERO, "hint must bypass timer");
            lightning.shutdown().await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn production_wrapper_hint_is_not_proof_or_a_timeout_extension() {
        let mock = Arc::new(MockLightningProvider::new());
        let lightning = recovered_lightning(mock.clone(), false).await;
        for polls in [1, u32::MAX] {
            let updates = SettlementUpdates::subscribe(lightning.as_ref());
            mock.defer_next_keysend_settlement(polls).await;
            mock.hint_during_next_deferred_keysend();
            let initial = lightning
                .keysend(&format!("02{}", "aa".repeat(32)), 5_000, None)
                .await
                .unwrap();
            let started = tokio::time::Instant::now();
            let result = await_settlement(&lightning, updates, initial, "keysend").await;
            if polls == 1 {
                assert_eq!(result.unwrap().status, PaymentStatus::Settled);
                assert_eq!(started.elapsed(), Duration::from_millis(100));
            } else {
                assert!(matches!(result, Err(ApiError::PaymentUnresolved(_))));
                assert!(started.elapsed() >= PAYMENT_SETTLE_TIMEOUT);
                assert!(started.elapsed() < PAYMENT_SETTLE_TIMEOUT + PAYMENT_POLL_INTERVAL);
            }
        }
        lightning.shutdown().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn production_wrapper_retired_backend_stream_closes_and_poll_uses_timer() {
        use futures::{FutureExt, StreamExt};

        let old_backend = Arc::new(MockLightningProvider::new());
        let old_lightning = recovered_lightning(old_backend.clone(), false).await;
        let updates = SettlementUpdates::subscribe(old_lightning.as_ref());
        let mut closure_probe = old_lightning
            .outgoing_payment_updates()
            .expect("ready wrapper must forward hints");
        old_lightning.shutdown().await.unwrap();
        assert!(old_lightning.outgoing_payment_updates().is_none());
        drop(old_backend);
        assert_eq!(
            closure_probe.next().now_or_never(),
            Some(None),
            "subscription must not keep the retired backend alive"
        );

        // Recovery never rebuilds an initialized backend. Simulate a node restart
        // with a new wrapper; an old subscription must not prevent timer polling.
        let mock = Arc::new(MockLightningProvider::new());
        let lightning = recovered_lightning(mock.clone(), true).await;
        mock.defer_next_keysend_settlement(2).await;
        let initial = lightning
            .keysend(&format!("02{}", "aa".repeat(32)), 5_000, None)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let settled = await_settlement(&lightning, updates, initial, "keysend")
            .await
            .unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert_eq!(started.elapsed(), Duration::from_millis(350));
        lightning.shutdown().await.unwrap();
    }

    /// #108 review: a backend may settle and emit its terminal hint while the
    /// dispatch call is still returning its earlier `InFlight` snapshot. The
    /// subscription is taken before dispatch, so that hint is buffered and the
    /// first status re-read happens at once, not after the 50 ms timer.
    #[tokio::test(start_paused = true)]
    async fn hint_fired_during_dispatch_is_not_lost() {
        let mock = Arc::new(MockLightningProvider::new());
        let lightning: Arc<dyn LightningProvider> = mock.clone();

        // As the dispatch paths do: subscribe, then dispatch.
        let updates = SettlementUpdates::subscribe(lightning.as_ref());
        mock.hint_during_next_deferred_keysend();
        let initial = deferred_keysend(&mock, 0).await;
        let started = tokio::time::Instant::now();
        let settled = await_settlement(&lightning, updates, initial, "keysend")
            .await
            .unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "woken by the buffered hint"
        );

        // Control: the pre-fix order (subscribe after dispatch) misses the same
        // hint and sits out the fallback timer, so this test detects the bug.
        mock.hint_during_next_deferred_keysend();
        let initial = deferred_keysend(&mock, 0).await;
        let started = tokio::time::Instant::now();
        let late = SettlementUpdates::subscribe(lightning.as_ref());
        await_settlement(&lightning, late, initial, "keysend")
            .await
            .unwrap();
        assert_eq!(started.elapsed(), PAYMENT_POLL_INITIAL);
    }

    /// The early hint only wakes the poll: a payment still in flight at the
    /// re-read keeps waiting on the timer; nothing is decided from the hint.
    #[tokio::test(start_paused = true)]
    async fn hint_fired_during_dispatch_is_not_settlement() {
        let mock = Arc::new(MockLightningProvider::new());
        let lightning: Arc<dyn LightningProvider> = mock.clone();
        let updates = SettlementUpdates::subscribe(lightning.as_ref());
        mock.hint_during_next_deferred_keysend();
        let initial = deferred_keysend(&mock, 1).await;
        let started = tokio::time::Instant::now();
        let settled = await_settlement(&lightning, updates, initial, "keysend")
            .await
            .unwrap();
        assert_eq!(settled.status, PaymentStatus::Settled);
        assert_eq!(
            started.elapsed(),
            PAYMENT_POLL_INITIAL * 2,
            "second re-read on the timer"
        );
    }

    /// A hint is never proof: it only triggers a status re-read, and a payment
    /// still reported in flight keeps waiting (and times out unresolved).
    #[tokio::test(start_paused = true)]
    async fn await_settlement_update_hint_is_not_settlement() {
        let mock = Arc::new(MockLightningProvider::new());
        let initial = deferred_keysend(&mock, 1).await;
        let hash = initial.payment_hash.clone();
        let lightning: Arc<dyn LightningProvider> = mock.clone();
        let waiting = tokio::spawn(async move {
            await_settlement(
                &lightning,
                SettlementUpdates::subscribe(lightning.as_ref()),
                initial,
                "keysend",
            )
            .await
        });
        let_run().await;
        mock.hint_outgoing(&hash);
        let_run().await;
        assert!(
            !waiting.is_finished(),
            "the re-read said in flight: keep waiting"
        );
        mock.hint_outgoing(&hash);
        let started = tokio::time::Instant::now();
        assert_eq!(
            waiting.await.unwrap().unwrap().status,
            PaymentStatus::Settled
        );
        assert!(started.elapsed() < PAYMENT_POLL_INITIAL);

        let initial = deferred_keysend(&mock, u32::MAX).await;
        let hash = initial.payment_hash.clone();
        let lightning: Arc<dyn LightningProvider> = mock.clone();
        let started = tokio::time::Instant::now();
        let waiting = tokio::spawn(async move {
            await_settlement(
                &lightning,
                SettlementUpdates::subscribe(lightning.as_ref()),
                initial,
                "keysend",
            )
            .await
        });
        let_run().await;
        mock.hint_outgoing(&hash);
        let err = waiting.await.unwrap().expect_err("never settled");
        assert!(matches!(err, ApiError::PaymentUnresolved(_)), "{err}");
        assert!(started.elapsed() >= PAYMENT_SETTLE_TIMEOUT);
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use konsensus_core::identity::NodeIdentity;

    /// #742 thread: a blocking re-admission with nothing reserved in this call
    /// is still the admission's outcome, never the message's. Only one
    /// confirmed settled earlier is marked paid earlier.
    #[test]
    fn a_blocking_readmission_with_nothing_reserved_is_the_admissions_outcome() {
        let paid_earlier = FirstContactCharge { readmission_blocks_message: true, prior_settled_msat: 7000, ..Default::default() };
        let moved = failed_payment_moved(&paid_earlier);
        assert_eq!(moved.unresolved_admission_msat, Some(0), "blocked with nothing reserved is the admission's, not the message's");
        assert!(moved.admission_paid_earlier, "a confirmed earlier settle is paid earlier");
        let expired = FirstContactCharge { readmission_blocks_message: true, ..Default::default() };
        let moved = failed_payment_moved(&expired);
        assert_eq!(moved.unresolved_admission_msat, Some(0), "blocked with nothing reserved is the admission's, not the message's");
        assert!(!moved.admission_paid_earlier, "nothing confirmed settled earlier is never paid earlier");
        let in_flight = FirstContactCharge { readmission_blocks_message: true, reserved_msat: 7000, ..Default::default() };
        assert_eq!(failed_payment_moved(&in_flight).unresolved_admission_msat, Some(7000));
        assert!(!failed_payment_moved(&in_flight).admission_paid_earlier, "nothing confirmed settled earlier is never paid earlier");
        let not_blocking = FirstContactCharge { prior_settled_msat: 7000, reserved_msat: 7000, ..Default::default() };
        assert_eq!(failed_payment_moved(&not_blocking), FailedPaymentMoved::default(), "a re-admission that did not block leaves the message's outcome");
    }

    #[test]
    fn reconnect_during_compose_retains_prior_spend_and_unresolved_attempt() {
        let mut charge = FirstContactCharge { reserved_msat: 7000, settled_msat: 7000, ..Default::default() };
        charge.include_attempt(FirstContactCharge { reserved_msat: 7000, current_dispatch: true, ..Default::default() });
        assert_eq!(charge.settled_msat, 7000);
        assert!(matches!(charge.error(ApiError::Lightning("pending second admission".into())), ApiError::PaymentUnresolved(_)));
        let mut settled = FirstContactCharge { reserved_msat: 7000, settled_msat: 7000, ..Default::default() };
        settled.include_attempt(FirstContactCharge { reserved_msat: 7000, settled_msat: 7000, ..Default::default() });
        assert!(matches!(settled.error(ApiError::Internal("message failed".into())), ApiError::PaymentProofUnavailable { amount_msat: 14000, .. }));
    }

    /// Pins the guard for compose's `refused_unpaid` arm: a NotDispatched
    /// refusal (a session handover here) after this call settled or
    /// dispatched anything never stays NotDispatched, so the debit settles or
    /// stays reserved instead of being released as unpaid.
    #[test]
    fn a_refusal_after_this_call_paid_is_never_reported_unpaid() {
        let handover = || ApiError::NotDispatched("handover".into()).with_reason("session_handover");
        let message = FirstContactCharge { message_settled: 2000, ..Default::default() };
        assert!(matches!(message.error(handover()), ApiError::PaymentProofUnavailable { amount_msat: 2000, .. }));
        let admission = FirstContactCharge { reserved_msat: 7000, settled_msat: 7000, ..Default::default() };
        assert!(matches!(admission.error(handover()), ApiError::PaymentProofUnavailable { amount_msat: 7000, .. }));
        let in_flight = FirstContactCharge { reserved_msat: 7000, current_dispatch: true, ..Default::default() };
        assert!(matches!(in_flight.error(handover()), ApiError::PaymentUnresolved(_)));
        // Control: a call that paid nothing keeps the refusal as it is.
        assert!(matches!(FirstContactCharge::default().error(handover()).without_reason(), ApiError::NotDispatched(_)));
    }

    /// A recovered admission belongs to an earlier call. A refusal before
    /// dispatch after only that stays NotDispatched (compose releases it as
    /// unpaid, so the grant's pause does not count it); any other error after
    /// it still reports the recovered admission.
    #[test]
    fn a_refusal_after_only_a_prior_admission_stays_unpaid() {
        let handover = || ApiError::NotDispatched("handover".into()).with_reason("session_handover");
        let prior = FirstContactCharge { prior_settled_msat: 7000, ..Default::default() };
        assert!(matches!(prior.error(handover()).without_reason(), ApiError::NotDispatched(_)));
        assert!(matches!(prior.error(ApiError::NotDispatched("disk_low".into())), ApiError::NotDispatched(_)));
        assert!(matches!(prior.error(ApiError::Internal("send failed".into())), ApiError::PaymentProofUnavailable { amount_msat: 0, .. }));
        // This call's own settled message still wins over the refusal.
        let paid = FirstContactCharge { prior_settled_msat: 7000, message_settled: 2000, ..Default::default() };
        assert!(matches!(paid.error(handover()), ApiError::PaymentProofUnavailable { amount_msat: 2000, .. }));
    }

    /// The admission amount must come from OUR pricing (peer-announced if fresh,
    /// else our own engine), floored at the invoice minimum — never a caller
    /// value. A stranger must not be able to name their own admission price.
    #[test]
    fn admission_amount_re_derived_from_pricing_not_caller() {
        // Peer announced a fresh price → use it (above the floor).
        assert_eq!(derive_admission_msat(Some(5_000), 2_000), 5_000);
        // No fresh peer price → fall back to our own engine.
        assert_eq!(derive_admission_msat(None, 2_000), 2_000);
        // Sub-minimum peer price is floored up to the invoice minimum.
        assert_eq!(
            derive_admission_msat(Some(1), 0),
            MIN_INVOICE_AMOUNT_MSAT,
            "sub-sat prices must round up to the invoice minimum"
        );
        // Sub-minimum own price is also floored.
        assert_eq!(derive_admission_msat(None, 0), MIN_INVOICE_AMOUNT_MSAT);
        // The derived amount is always at least the floor.
        for peer in [None, Some(0u64), Some(1), Some(999), Some(1_000), Some(50_000)] {
            for own in [0u64, 1, 999, 1_000, 7_777] {
                assert!(
                    derive_admission_msat(peer, own) >= MIN_INVOICE_AMOUNT_MSAT,
                    "admission amount must never drop below MIN_INVOICE_AMOUNT_MSAT"
                );
            }
        }
    }

    /// The admission invoice-request purpose MUST equal the reserved string the
    /// target recognizes for an unprivileged peer (`session_handler`), or the
    /// target drops the request and the stranger can never be admitted.
    #[test]
    fn admission_invoice_purpose_matches_reserved() {
        assert_eq!(
            ADMISSION_INVOICE_PURPOSE, "konsensus:admission",
            "must match session_handler::ADMISSION_INVOICE_PURPOSE byte-for-byte"
        );
    }

    /// Build a signed admission envelope the way `first_contact_admission` does
    /// (valid proof, non-empty sentinel) for ledger tests.
    fn test_admission_envelope(
        sender_identity: &NodeIdentity,
        peer: NodeId,
    ) -> konsensus_core::UkmEnvelope {
        let preimage = [7u8; 32];
        let hash: [u8; 32] = Sha256::digest(preimage).into();
        let proof = konsensus_core::PaymentProof::new(hash, preimage, 1_000);
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_CHAT,
            *sender_identity.node_id(),
            Recipient::Node(peer),
            ADMISSION_ENVELOPE_MARKER.to_vec(),
            proof,
        )
        .build();
        let sig = sender_identity.sign(&envelope.signable_bytes());
        envelope.signature = konsensus_core::Signature::from_ed25519(&sig);
        envelope
    }

    /// THE idempotence invariant (the #324 pre-merge fix): once an admission
    /// payment to a peer has settled, a retry within the TTL must never lead
    /// back to the paid path — with the proof envelope it re-sends
    /// (`SettledWithProof`), without it it refuses to double-pay
    /// (`SettledNoProof`) — and only TTL expiry re-opens paying (`None`).
    #[test]
    fn admission_ledger_settled_retry_never_pays_twice() {
        let (_m, identity) = NodeIdentity::generate().expect("generate identity");
        let (_m2, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();

        let mut ledger = AdmissionLedger::default();
        let base = Instant::now();

        // Before any payment: paying is required.
        assert_eq!(
            ledger.prior_admission(&peer, base),
            PriorAdmission::None,
            "no settlement recorded — the paid path must run"
        );

        // Settlement recorded (money moved) but envelope not yet built: a retry
        // in this window must NOT pay again even though there is no proof yet.
        ledger.record_settled(peer, base);
        assert_eq!(
            ledger.prior_admission(&peer, base + Duration::from_secs(1)),
            PriorAdmission::SettledNoProof,
            "settled-without-proof must suppress a second payment"
        );

        // Envelope attached: a retry re-sends the paid proof.
        let envelope = test_admission_envelope(&identity, peer);
        ledger.attach_envelope(&peer, envelope.clone());
        match ledger.prior_admission(&peer, base + Duration::from_secs(2)) {
            PriorAdmission::SettledWithProof(resend) => {
                assert_eq!(
                    *resend, envelope,
                    "retry must re-send the EXACT paid envelope (same proof, same signature)"
                );
            }
            other => panic!("expected SettledWithProof, got {other:?}"),
        }

        // Just inside the TTL boundary: still suppressed.
        assert_ne!(
            ledger.prior_admission(
                &peer,
                base + ADMISSION_SETTLED_TTL - Duration::from_secs(1)
            ),
            PriorAdmission::None,
            "within the TTL a retry must never re-pay"
        );

        // Past the TTL: suppression expires — a genuinely new admission (e.g.
        // after the target lost our promotion) is allowed to pay again.
        assert_eq!(
            ledger.prior_admission(&peer, base + ADMISSION_SETTLED_TTL),
            PriorAdmission::None,
            "TTL expiry must re-open the paid path"
        );

        // A different peer is unaffected by this peer's settlement.
        let (_m3, other_identity) = NodeIdentity::generate().expect("generate identity");
        assert_eq!(
            ledger.prior_admission(other_identity.node_id(), base + Duration::from_secs(1)),
            PriorAdmission::None,
            "idempotence is per-peer"
        );
    }

    /// The CONCURRENT double-pay guard (2026-07-06 review blocking finding):
    /// simultaneous admission attempts to the same peer must serialize on the
    /// per-peer lock so exactly ONE pays and the rest observe the recorded
    /// settlement and take the resend path.
    ///
    /// Exercises the exact production sequence from `first_contact_admission`
    /// (acquire per-peer lock → read ledger → pay-if-None → record settlement)
    /// against the node's real singleflight locks and ledger, with a counter
    /// standing in for the paid path and a simulated settlement latency.
    #[tokio::test]
    async fn admission_concurrent_callers_pay_exactly_once() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let state = crate::test_common::independent_test_state();

        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id(); // fresh id — no cross-test collisions
        let payments = Arc::new(AtomicU32::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let payments = Arc::clone(&payments);
            let state = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                // 0a. serialize per peer (the fix under test)
                let _guard = acquire_peer_admission_lock(&state, &peer).await.expect("admission lock available in test");
                // 0b. race-free ledger read under the lock (bind first: the
                // std MutexGuard must drop before the await below, same as
                // production)
                let prior = lock_admission_ledger(&state).prior_admission(&peer, Instant::now());
                match prior {
                    PriorAdmission::None => {
                        // paid path: settlement takes real time — without the
                        // per-peer lock every concurrent task lands here
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        payments.fetch_add(1, Ordering::SeqCst);
                        lock_admission_ledger(&state).record_settled(peer, Instant::now());
                    }
                    // resume / probe / resend / refuse paths: no payment
                    PriorAdmission::InFlight { .. }
                    | PriorAdmission::DispatchUnknown { .. }
                    | PriorAdmission::SettledWithProof(_)
                    | PriorAdmission::SettledNoProof => {}
                }
            }));
        }
        for handle in handles {
            handle.await.expect("admission task panicked");
        }

        assert_eq!(
            payments.load(Ordering::SeqCst),
            1,
            "concurrent admission attempts to one peer must pay EXACTLY once"
        );
    }

    /// A CONFIRMED in-flight admission payment (no TTL) suppresses a fresh invoice
    /// and is only cleared by a terminal failed/expired result on the same hash.
    #[test]
    fn admission_ledger_inflight_retry_never_pays_fresh_invoice() {
        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();
        let mut ledger = AdmissionLedger::default();
        let base = Instant::now();
        let payment_hash = "ab".repeat(32);

        ledger.promote_to_inflight(peer, payment_hash.clone(), 7_000);
        // No TTL: still in-flight far past ADMISSION_SETTLED_TTL.
        assert_eq!(
            ledger.prior_admission(&peer, base + ADMISSION_SETTLED_TTL + Duration::from_secs(60)),
            PriorAdmission::InFlight {
                payment_hash: payment_hash.clone(),
                amount_msat: 7_000,
            },
            "a confirmed in-flight payment has no TTL and must keep suppressing a fresh invoice"
        );

        // Wrong hash must not clear the guard.
        ledger.clear_tracked(&peer, &"cd".repeat(32));
        assert!(matches!(
            ledger.prior_admission(&peer, base + Duration::from_secs(2)),
            PriorAdmission::InFlight { .. }
        ));

        // A terminal failed/expired result for the same hash re-opens the paid path.
        ledger.clear_tracked(&peer, &payment_hash);
        assert_eq!(
            ledger.prior_admission(&peer, base + Duration::from_secs(3)),
            PriorAdmission::None,
            "terminal failed/expired in-flight payment may reopen admission"
        );
    }

    /// A DispatchUnknown guard (pay_invoice may or may not have dispatched):
    /// carries the hash so a retry can PROBE it, suppresses a fresh invoice within
    /// without expiry. A missing backend record cannot prove non-dispatch.
    #[test]
    fn admission_ledger_dispatch_unknown_never_expires_without_evidence() {
        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();
        let mut ledger = AdmissionLedger::default();
        let base = Instant::now();
        let payment_hash = "ab".repeat(32);

        ledger.record_dispatch_unknown(peer, payment_hash.clone(), 11_000, base);
        assert_eq!(
            ledger.prior_admission(&peer, base + Duration::from_secs(1)),
            PriorAdmission::DispatchUnknown {
                payment_hash: payment_hash.clone(),
                amount_msat: 11_000,
            },
            "DispatchUnknown must carry the hash so a retry can probe it (not re-pay)"
        );

        ledger.prune(base + ADMISSION_SETTLED_TTL * 100);
        assert!(matches!(ledger.prior_admission(&peer, base + ADMISSION_SETTLED_TTL * 100), PriorAdmission::DispatchUnknown { .. }),
            "elapsed time is not proof of non-dispatch");

        // A confirmed probe promotes it to a durable (no-TTL) InFlight guard.
        ledger.record_dispatch_unknown(peer, payment_hash.clone(), 11_000, base);
        ledger.promote_to_inflight(peer, payment_hash.clone(), 11_000);
        assert_eq!(
            ledger.prior_admission(&peer, base + ADMISSION_SETTLED_TTL + Duration::from_secs(1)),
            PriorAdmission::InFlight {
                payment_hash,
                amount_msat: 11_000,
            },
            "a probe-confirmed payment promotes to no-TTL InFlight (must not silently expire)"
        );
    }

    /// Atomic reservation: `try_reserve` inserts a capacity hold under the lock,
    /// `release_reservation` frees ONLY a bare reservation, and a committed
    /// dispatch/settled guard is never released by it.
    #[test]
    fn admission_reservation_is_atomic_and_release_only_frees_reservations() {
        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();
        let mut ledger = AdmissionLedger::default();
        let base = Instant::now();

        assert!(ledger.try_reserve(peer, base), "fresh peer reserves");
        assert!(
            ledger.try_reserve(peer, base),
            "same peer's own reservation is reusable (retry adds no slot)"
        );
        assert_eq!(ledger.entries.len(), 1, "no double-count for one peer");
        // A bare reservation reads as None (retry re-drives the paid path).
        assert_eq!(ledger.prior_admission(&peer, base), PriorAdmission::None);

        // release frees the reservation.
        ledger.release_reservation(&peer);
        assert_eq!(ledger.entries.len(), 0, "release frees a bare reservation");

        // But release must NOT free a committed guard.
        ledger.record_settled(peer, base);
        ledger.release_reservation(&peer);
        assert_ne!(
            ledger.prior_admission(&peer, base + Duration::from_secs(1)),
            PriorAdmission::None,
            "release_reservation must never drop a settled guard"
        );
    }

    /// Regression for a review finding after ae36b69: first attempt
    /// dispatches a trackable admission payment, settlement polling times out,
    /// and a second compose retries. The second attempt must observe the
    /// in-flight ledger state and poll/resume the original payment hash instead
    /// of paying another invoice.
    #[tokio::test]
    async fn admission_inflight_timeout_retry_does_not_pay_again() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let state = crate::test_common::independent_test_state();

        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();
        let payments = Arc::new(AtomicU32::new(0));
        let resumes = Arc::new(AtomicU32::new(0));
        let payment_hash = "ef".repeat(32);

        // First call: exact critical sequence up to the timeout boundary
        // (lock -> ledger read -> pay -> record in-flight). It then returns an
        // error to the caller without settlement, leaving the in-flight guard in
        // place for retry.
        {
            let _guard = acquire_peer_admission_lock(&state, &peer).await.expect("admission lock available in test");
            assert_eq!(
                lock_admission_ledger(&state).prior_admission(&peer, Instant::now()),
                PriorAdmission::None
            );
            payments.fetch_add(1, Ordering::SeqCst);
            // Production flow: record DispatchUnknown pre-pay, then promote to
            // confirmed InFlight once pay_invoice returns Ok.
            lock_admission_ledger(&state).record_dispatch_unknown(
                peer,
                payment_hash.clone(),
                9_000,
                Instant::now(),
            );
            lock_admission_ledger(&state).promote_to_inflight(peer, payment_hash.clone(), 9_000);
        }

        // Retry: under the same real per-peer lock, the ledger read must take
        // the in-flight resume path, not the paid path.
        {
            let _guard = acquire_peer_admission_lock(&state, &peer).await.expect("admission lock available in test");
            match lock_admission_ledger(&state).prior_admission(&peer, Instant::now()) {
                PriorAdmission::InFlight {
                    payment_hash: seen,
                    amount_msat,
                } => {
                    assert_eq!(seen, payment_hash);
                    assert_eq!(amount_msat, 9_000);
                    resumes.fetch_add(1, Ordering::SeqCst);
                }
                other => panic!("expected in-flight retry guard, got {other:?}"),
            }
        }

        assert_eq!(
            payments.load(Ordering::SeqCst),
            1,
            "retry after in-flight timeout must not pay a second invoice"
        );
        assert_eq!(
            resumes.load(Ordering::SeqCst),
            1,
            "retry must resume the original payment hash"
        );
    }

    /// `prune` drops ONLY expired entries and never a live one (review finding
    /// #1, 2026-07-07). A fresh settled guard cannot be evicted and repaid inside
    /// its TTL, even under ledger pressure.
    #[test]
    fn admission_ledger_prune_never_evicts_a_live_guard() {
        let mut ledger = AdmissionLedger::default();
        let base = Instant::now();

        // A fresh settled guard for the peer we care about.
        let (_m, peer_identity) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_identity.node_id();
        ledger.record_settled(peer, base);

        // Fill far past the cap with OTHER fresh settled guards (synthetic ids).
        for i in 0..(ADMISSION_LEDGER_MAX_ENTRIES + 50) {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            raw[8] = 0xff; // avoid colliding with `peer`
            ledger.record_settled(NodeId::from_bytes(raw), base + Duration::from_millis(i as u64));
        }

        // Prune at a time still inside TTL: our fresh guard MUST survive.
        ledger.prune(base + Duration::from_secs(1));
        assert_ne!(
            ledger.prior_admission(&peer, base + Duration::from_secs(1)),
            PriorAdmission::None,
            "a non-expired settled guard must NEVER be evicted (would allow repay inside TTL)"
        );

        // Expired entries ARE dropped.
        let (_m2, expired_identity) = NodeIdentity::generate().expect("generate identity");
        let expired_peer = *expired_identity.node_id();
        ledger.record_settled(expired_peer, base);
        ledger.prune(base + ADMISSION_SETTLED_TTL + Duration::from_secs(1));
        assert!(
            !ledger.entries.contains_key(&expired_peer),
            "expired settlement must be pruned"
        );
    }

    /// Capacity is enforced at admission time, fail-closed, not by silent
    /// eviction (review finding #1/#2, 2026-07-07). When the ledger is full of
    /// LIVE guards, a NEW peer is refused while an EXISTING guarded peer's retry
    /// still proceeds. Covers all-settled, all-in-flight, and all-untrackable.
    #[test]
    fn admission_ledger_capacity_fails_closed_for_new_peer() {
        for mode in ["settled", "inflight", "dispatch_unknown", "reserved"] {
            let mut ledger = AdmissionLedger::default();
            let base = Instant::now();

            // Fill exactly to the cap with live guards of this kind.
            let mut first_peer = None;
            for i in 0..ADMISSION_LEDGER_MAX_ENTRIES {
                let mut raw = [0u8; 32];
                raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let p = NodeId::from_bytes(raw);
                if i == 0 {
                    first_peer = Some(p);
                }
                match mode {
                    "settled" => ledger.record_settled(p, base),
                    "inflight" => ledger.promote_to_inflight(p, format!("{i:064x}"), 1_000),
                    "dispatch_unknown" => {
                        ledger.record_dispatch_unknown(p, format!("{i:064x}"), 1_000, base)
                    }
                    // A bare reservation also holds a slot (atomic reserve).
                    _ => assert!(ledger.try_reserve(p, base)),
                }
            }
            assert_eq!(ledger.entries.len(), ADMISSION_LEDGER_MAX_ENTRIES);

            // A brand-new peer's reserve is refused (fail closed — no live guard evicted).
            let (_m, new_identity) = NodeIdentity::generate().expect("generate identity");
            assert!(
                !ledger.try_reserve(*new_identity.node_id(), base + Duration::from_secs(1)),
                "mode {mode}: a new peer must be refused when the ledger is full of live guards"
            );

            // An already-guarded peer may still proceed (its retry reuses its slot).
            assert!(
                ledger.try_reserve(first_peer.unwrap(), base + Duration::from_secs(1)),
                "mode {mode}: an existing-guard peer must not be blocked by capacity"
            );
            assert_eq!(
                ledger.entries.len(),
                ADMISSION_LEDGER_MAX_ENTRIES,
                "mode {mode}: a refused new peer + a reused existing peer must not grow the ledger"
            );
        }
    }

    /// The per-peer admission lock map is hard-capped: once it is full of ACTIVE
    /// (held) locks, a new distinct peer is refused rather than growing the map
    /// past the cap (review finding #3, 2026-07-07). An existing peer always gets
    /// its lock so a retry can serialize.
    #[tokio::test]
    async fn admission_lock_map_hard_caps_distinct_peers() {
        let state = crate::test_common::independent_test_state();

        // Hold a lock for every slot so idle-pruning frees nothing.
        let mut held = Vec::new();
        let mut first_peer = None;
        for i in 0..ADMISSION_LEDGER_MAX_ENTRIES {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            raw[8] = 0xa5; // distinct namespace from other tests
            let p = NodeId::from_bytes(raw);
            if i == 0 {
                first_peer = Some(p);
            }
            held.push(
                acquire_peer_admission_lock(&state, &p)
                    .await
                    .expect("initial fill acquires"),
            );
        }

        // New distinct peer (different namespace): refused (map full of held locks).
        let mut new_raw = [0u8; 32];
        new_raw[8] = 0x5a;
        assert!(
            acquire_peer_admission_lock(&state, &NodeId::from_bytes(new_raw))
                .await
                .is_none(),
            "a new distinct peer must be refused when the lock map is full of active locks"
        );

        // Existing peer: its (already-held) lock is still handed out so a retry
        // can serialize behind the holder — acquire in a task since it will block.
        let existing = first_peer.unwrap();
        let waiter_state = Arc::clone(&state);
        let waiter = tokio::spawn(async move { acquire_peer_admission_lock(&waiter_state, &existing).await });
        // Give the waiter a moment to prove it did not return None immediately.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !waiter.is_finished(),
            "an existing peer's retry must wait on its held lock, not be refused"
        );
        drop(held); // release all held locks; the waiter now acquires
        assert!(
            waiter.await.expect("waiter task").is_some(),
            "existing-peer retry must acquire once the holder releases"
        );
    }

    /// The target sets the admission price (recipient-priced); we accept it only
    /// strictly-positive and up to the cap. Rejecting 0 stops a free-admission
    /// invoice; the cap bounds a malicious target draining a stranger.
    #[test]
    fn admission_price_cap_bounds_target_invoice() {
        assert!(!admission_price_acceptable(0), "zero-price admission is a free lane — reject");
        assert!(admission_price_acceptable(1), "any positive price is acceptable");
        assert!(admission_price_acceptable(MIN_INVOICE_AMOUNT_MSAT));
        assert!(admission_price_acceptable(ADMISSION_MAX_MSAT), "cap boundary is inclusive");
        assert!(
            !admission_price_acceptable(ADMISSION_MAX_MSAT + 1),
            "above the cap a malicious invoice must be refused"
        );
    }

    /// The signed admission envelope has the admission-floor kind, is addressed to
    /// the target peer, and carries a valid signature over its signable bytes —
    /// exactly the outer envelope the receiver gate-checks before any decrypt.
    #[test]
    fn admission_envelope_shape_and_signature() {
        let (_m, sender_id) = NodeIdentity::generate().expect("generate identity");
        let sender = *sender_id.node_id();
        let (_m2, peer_id) = NodeIdentity::generate().expect("generate identity");
        let peer = *peer_id.node_id();

        // Same construction as first_contact_admission: non-empty sentinel
        // payload + a VALID payment proof (hash == SHA-256(preimage)) so the
        // envelope survives the receiver's `validate()` gate-first step.
        let preimage = [1u8; 32];
        let hash: [u8; 32] = Sha256::digest(preimage).into();
        let proof = konsensus_core::PaymentProof::new(hash, preimage, 1_000);
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_CHAT,
            sender,
            Recipient::Node(peer),
            ADMISSION_ENVELOPE_MARKER.to_vec(),
            proof,
        )
        .build();
        let sig = sender_id.sign(&envelope.signable_bytes());
        envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

        assert_eq!(
            envelope.kind,
            konsensus_core::kind::KIND_CHAT,
            "admission envelope must use the KIND_CHAT admission floor"
        );
        assert_eq!(
            envelope.recipient,
            Recipient::Node(peer),
            "admission envelope must be addressed to the target peer"
        );
        assert!(
            !envelope.ciphertext.is_empty(),
            "admission payload MUST be non-empty or the receiver's validate() \
             drops it before promote-on-paid (the-fool CRITICAL, 2026-07-01)"
        );
        // The receive-side gate's FIRST step is validate(); it must accept the
        // admission envelope (non-empty ciphertext + matching id + valid
        // preimage). This is the regression guard for the empty-ciphertext bug.
        assert!(
            envelope.validate().is_ok(),
            "admission envelope must pass UkmEnvelope::validate() (receiver's \
             first gate step) — else the stranger pays and is never admitted"
        );
        // The signature is non-zero and verifies against the sender's key over
        // the exact signable bytes.
        assert_ne!(
            envelope.signature.as_bytes(),
            &[0u8; 64],
            "signature must be filled in, not the zero placeholder"
        );
        sender_id
            .verify(&envelope.signable_bytes(), &sig)
            .expect("admission envelope signature must verify against the sender key");
    }
}

#[cfg(test)]
mod reviewer_same_connection_ttl {
    use super::*;

    #[test]
    fn same_connection_settlement_still_prevents_repayment_after_ttl() {
        let peer = NodeId::from_bytes([173; 32]);
        let connected_at = Instant::now();
        let settled_at = connected_at + Duration::from_secs(1);
        let mut ledger = AdmissionLedger::default();
        ledger.record_settled(peer, settled_at);
        ledger.set_delivered(&peer, true);
        assert_eq!(ledger.settled_coverage(
            &peer, Some(connected_at), false, settled_at + ADMISSION_SETTLED_TTL - Duration::from_secs(1)
        ), SettledCoverage::Covered);
        assert_eq!(ledger.settled_coverage(
            &peer, Some(connected_at), false, settled_at + ADMISSION_SETTLED_TTL
        ), SettledCoverage::Covered, "same connection must not reopen admission payment solely because 15 minutes passed");
    }

    /// Review P1 (#100): a proof that never went out is unspent. However the
    /// settlement time compares to the live connection, it is delivered, never
    /// paid for again; only a proof that went out on an earlier connection
    /// authorizes another admission.
    #[test]
    fn only_a_sent_proof_on_an_earlier_connection_authorizes_another_payment() {
        let peer = NodeId::from_bytes([174; 32]);
        let settled_at = Instant::now();
        let replacement = settled_at + Duration::from_secs(1);
        let mut ledger = AdmissionLedger::default();
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), true, replacement), SettledCoverage::Covered, "the live flag wins");
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), false, replacement), SettledCoverage::NoRecord);
        ledger.record_settled(peer, settled_at);
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), false, replacement), SettledCoverage::Unsent);
        assert!(ledger.entries.contains_key(&peer), "unsent proof evidence is kept");
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), true, replacement), SettledCoverage::Covered);
        ledger.set_delivered(&peer, true);
        assert_eq!(ledger.settled_coverage(&peer, Some(settled_at), false, replacement), SettledCoverage::Covered);
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), false, replacement), SettledCoverage::Consumed);
        assert_eq!(ledger.settled_coverage(&peer, Some(replacement), false, replacement), SettledCoverage::NoRecord);
    }
}

#[cfg(test)]
mod disk_refusal_tests {
    use super::*;

    #[test]
    fn recipient_disk_refusal_keeps_machine_reason() {
        let error = invoice_refused(&NodeId::from_bytes([9; 32]), Some("disk_low".into()));
        assert!(matches!(error, ApiError::NotDispatched(ref reason) if reason == "disk_low"));
    }
}

#[cfg(test)]
mod peer_not_ready_tests {
    use super::*;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn recipient_not_ready_is_a_typed_retryable_503() {
        for reason in ["chain_unavailable", "not_synced"] {
            let error = invoice_refused(
                &NodeId::from_bytes([9; 32]),
                Some(format!("konsensus:not_ready:{reason}")),
            );
            let response = error.into_response();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "peer_not_ready");
            assert_eq!(body["reason"], reason);
            assert_eq!(body["retry_allowed"], true);
        }
    }

    #[test]
    fn unknown_refusal_does_not_become_peer_not_ready() {
        let error = invoice_refused(
            &NodeId::from_bytes([9; 32]),
            Some("konsensus:not_ready:arbitrary peer text".into()),
        );
        assert!(matches!(error, ApiError::Lightning(_)));
    }
}

#[cfg(test)]
mod node_state_isolation_tests {
    use super::*;
    use crate::test_common::independent_test_state as test_state;

    #[test]
    fn settled_admission_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let a_clone = (*a).clone();
        let peer = NodeId::from_bytes([0xc1; 32]);
        let now = Instant::now();
        lock_admission_ledger(&a).record_settled(peer, now);
        assert_eq!(
            lock_admission_ledger(&a_clone).prior_admission(&peer, now),
            PriorAdmission::SettledNoProof
        );
        assert_eq!(
            lock_admission_ledger(&b).prior_admission(&peer, now),
            PriorAdmission::None,
            "A's settled payment must not suppress B's first contact to C"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn admission_singleflight_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let a_clone = (*a).clone();
        let peer = NodeId::from_bytes([0xc2; 32]);
        let _held = acquire_peer_admission_lock(&a, &peer).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                acquire_peer_admission_lock(&a_clone, &peer)
            )
            .await
            .is_err(),
            "clones of A must still serialize admissions to C"
        );
        let independent = tokio::time::timeout(
            Duration::from_millis(100),
            acquire_peer_admission_lock(&b, &peer),
        )
        .await;
        assert!(
            independent.is_ok_and(|guard| guard.is_some()),
            "A's admission must not block B's admission to C"
        );
    }

    #[test]
    fn eager_offer_cooldown_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let a_clone = (*a).clone();
        let peer = NodeId::from_bytes([0xc3; 32]);
        let now = Instant::now();
        assert!(eager_offers(&a).allow(&peer, now));
        assert!(!eager_offers(&a_clone).allow(&peer, now));
        assert!(
            eager_offers(&b).allow(&peer, now),
            "A's offer must not suppress B's offer to C"
        );
    }

    #[test]
    fn admission_quotes_are_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let a_clone = (*a).clone();
        let peer = NodeId::from_bytes([0xc4; 32]);
        let response = InvoiceResponseData {
            recipient: peer,
            bolt11: "A's quote".into(),
            payment_hash: "A's payment".into(),
            payee_binding: None,
        };
        cache_quote(
            &a,
            peer,
            "A's request".into(),
            response,
            now_unix() + 60,
            None,
        );
        assert!(peek_cached_quote(&a_clone, &peer, None).is_some());
        assert!(
            peek_cached_quote(&b, &peer, None).is_none(),
            "B must not see A's recipient quote"
        );
        assert!(
            take_cached_quote(&b, &peer, None).is_none(),
            "B must not consume A's recipient quote"
        );
        cache_quote(
            &b,
            peer,
            "B's request".into(),
            InvoiceResponseData {
                recipient: peer,
                bolt11: "B's quote".into(),
                payment_hash: "B's payment".into(),
                payee_binding: None,
            },
            now_unix() + 60,
            None,
        );
        assert_eq!(take_cached_quote(&a, &peer, None).unwrap().0, "A's request");
        assert_eq!(take_cached_quote(&b, &peer, None).unwrap().0, "B's request");
    }
}

#[cfg(test)]
// Kept outside handlers/: the scope scanner reads every fn there as a route.
#[path = "../../compose_principal_tests.rs"]
mod principal_tests;

/// `paid` for a sent reply. Any settled admission counts, readmission
/// included (it is part of `settled_msat`), even when the reply's
/// `amount_msat`, which leaves readmission out, is 0. A free send proves
/// nothing about money, so it is `None`, never `false`.
pub(crate) fn sent_reply_paid(admission_settled_msat: u64, amount_msat: u64) -> Option<bool> {
    (admission_settled_msat > 0 || amount_msat > 0).then_some(true)
}

#[cfg(test)]
mod sent_reply_paid_tests {
    #[test]
    fn a_readmission_alone_reads_paid_and_a_free_send_proves_nothing() {
        // Admission settled exactly its readmission, message free: amount 0, paid.
        let (settled, readmission, amount) = (300u64, 300u64, 0u64);
        assert_eq!(settled.saturating_sub(readmission) + amount, 0, "the reply's amount leaves readmission out");
        assert_eq!(super::sent_reply_paid(settled, amount), Some(true));
        assert_eq!(super::sent_reply_paid(0, 5), Some(true));
        assert_eq!(super::sent_reply_paid(0, 0), None, "a free send is not proof of no payment");
    }
}
