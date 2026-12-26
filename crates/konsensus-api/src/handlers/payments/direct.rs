//! Direct Lightning payments: `POST /payments/pay` and `POST /payments/keysend`.
//!
//! Every request carries a client `request_id` (idempotency key). It is
//! recorded in the encrypted operation ledger before the budget is debited or
//! the backend is called (`pay:<caller>:<id>` / `keysend:<caller>:<id>` rows
//! of the `channel_open_operations` store, as send-onchain does), so a retry
//! after a timeout, a dropped connection or a restart answers from the record
//! and never dispatches a second payment. Ids are scoped to the authenticated
//! caller (`owner`, or a paired client's id): two callers reusing the same
//! string name two operations, and neither can read the other's receipt.
//!
//! Status codes tell the truth about settlement:
//! - `200` with `status: settled` only once the backend reports the payment
//!   settled; the preimage and the actual fee are reported then.
//! - `202` with `status: in_flight` while the outcome is not final: the
//!   payment hash and operation id are returned; repeat the same request to
//!   learn the outcome, or poll `GET /payments/{hash}`.
//! - A failure returns its proper error. A positive backend failure is bound
//!   to the `request_id` and repeated on retry; a refusal before dispatch
//!   frees the id.
//!
//! Recovery only reads: a later request under the same id re-reads the
//! backend by payment hash and finalizes the record from what it reports.
//! Elapsed time or a missing backend record never counts as non-dispatch.
//! Every outcome write is fenced on the row it was derived from (request
//! binding, insertion time and state): a refusal that freed the id and a new
//! request that reused it can never receive an earlier request's receipt.

use super::{fee_paid_msat, once::Payer};
use crate::handlers::messages::{SettlementPoll, SettlementUpdates};
use crate::{error::ApiError, metered::Debit, pairing::PairingService, state::{AppState, MessageRuntime}};
use axum::{http::StatusCode, Json};
use konsensus_core::traits::lightning::{
    LightningError, PaymentDetails, PaymentDirection, PaymentStatus,
};
use crate::spend_budget::OperationReservationLink;
use konsensus_storage::{
    channel_open::{CHANNEL_OPEN_OPENED, CHANNEL_OPEN_PENDING, CHANNEL_OPEN_UNCERTAIN},
    ChannelOpenOperation,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{future::Future, sync::{atomic, Arc}, time::Duration};

pub(super) type Response = Result<(StatusCode, Json<Value>), ApiError>;

/// Advertised in `/api/v1/status` `api_capabilities`: `request_id` is
/// required and `202 in_flight` / `200 settled` carry settlement truth.
pub const CAPABILITY: &str = "direct_payment_operations_v1";

/// `status` once the backend reports the payment settled.
pub const STATUS_SETTLED: &str = "settled";
/// `status` while the outcome is not final (dispatched, pending, or unrecorded).
pub const STATUS_IN_FLIGHT: &str = "in_flight";

/// How long a dispatched payment is given to settle before the route answers
/// `202 in_flight`. A routed HTLC settles in a few hundred milliseconds on a
/// warm node; a longer wait would only block the client, never change truth.
const SETTLE_WAIT: Duration = Duration::from_secs(3);

/// Bound on one backend status read, so a stalled provider still yields a
/// timely answer (`202 in_flight`) instead of hanging the request.
pub(super) const STATUS_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Of a payment that is over and whose outcome nobody can tell any more.
pub(super) const STATUS_UNKNOWN: &str = "unknown";

const UNKNOWN_MESSAGE: &str = "Nobody can tell any more whether this payment arrived: its answer was lost, and it can no longer be on its way. Ask the recipient. Nothing is dispatched again, under this request_id or another; the recipient can make a new invoice.";

const IN_FLIGHT_MESSAGE: &str = "Not settled yet. Repeat this request with the same request_id to learn the outcome, or poll GET /api/v1/payments/{payment_hash}. Nothing is dispatched again under this request_id.";

/// The response of both direct payment routes. The pre-existing fields keep
/// their names and types; `status`, `request_id`, `operation_id` and
/// `replayed` are additions.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DirectPaymentResponse {
    /// `settled`, `in_flight`, or `unknown` when nobody can tell any more (a
    /// failure is an error response).
    pub status: String,
    /// The client's idempotency key, echoed.
    pub request_id: String,
    /// The durable operation this request is bound to (`pay:<caller>:<id>` /
    /// `keysend:<caller>:<id>`).
    pub operation_id: String,
    /// Answered from the record of an earlier request; nothing was dispatched.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replayed: bool,
    pub max_routing_fee_msat: u64,
    /// Actual settled LDK routing fee, including a proven zero; never the ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_paid_msat: Option<u64>,
    /// Payment hash (hex); empty only while a keysend has not reported one.
    pub payment_hash: String,
    /// Amount in millisatoshis.
    pub amount_msat: u64,
    /// Payment preimage (hex proof of payment); empty until settled.
    pub preimage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// What the ledger stores for a request id once the backend has answered.
#[derive(Serialize, Deserialize)]
enum Receipt {
    /// `opened`: final, replayed verbatim.
    Settled(DirectPaymentResponse),
    /// `uncertain`: dispatched with a hash; the backend decides on replay.
    InFlight(DirectPaymentResponse),
    /// `opened`: a positive backend failure, repeated on replay.
    Failed {
        error: String,
        max_routing_fee_msat: u64,
    },
}

/// The payment hash an invoice payment's row names, if it can be read.
pub(super) fn invoice_hash(row: &ChannelOpenOperation) -> Option<String> {
    let request: Value = serde_json::from_slice(&row.request).ok()?;
    if let Some(hash) = request["payment_hash"].as_str() {
        return Some(hash.to_owned());
    }
    let invoice: lightning_invoice::Bolt11Invoice = request["bolt11"].as_str()?.parse().ok()?;
    Some(invoice.payment_hash().to_string())
}

/// The amount of the invoice that a row is of.
pub(super) fn invoice_amount(row: &ChannelOpenOperation) -> Option<u64> {
    let request: Value = serde_json::from_slice(&row.request).ok()?;
    let invoice: lightning_invoice::Bolt11Invoice = request["bolt11"].as_str()?.parse().ok()?;
    invoice.amount_milli_satoshis()
}

/// Whether `id` is the key of an invoice payment in this ledger.
pub(super) fn is_key(id: &str) -> bool {
    id.starts_with("pay:") || id.starts_with("pay_approved:")
}

/// What a row says of its payment, or `None` if it is final and failed. A row
/// that cannot be read may have been paid.
pub(super) fn sent(row: &ChannelOpenOperation) -> Option<super::once::Sent> {
    use super::once::Sent;
    if row.state != CHANNEL_OPEN_OPENED {
        return Some(Sent::Open);
    }
    match row.result.as_deref().map(serde_json::from_slice::<Receipt>) {
        Some(Ok(Receipt::Failed { .. })) => None,
        Some(Ok(Receipt::Settled(_))) => Some(Sent::Settled),
        _ => Some(Sent::Open),
    }
}

/// Who a `request_id` belongs to. Part of the ledger key, so operations of
/// different callers never collide, and part of the request binding.
pub(super) enum Caller {
    /// The owner's own key (not metered).
    Owner,
    /// A paired client; the pairing epoch is not part of the scope, so a retry
    /// after a key rotation still finds its operation instead of paying again.
    Client(String),
}

impl Caller {
    pub(super) fn of(auth: &crate::metered::MeteredSpend) -> Self {
        match &auth.user.pairing {
            Some(binding) => Self::Client(binding.client_id.clone()),
            None => Self::Owner,
        }
    }
    fn scope(&self) -> String {
        match self {
            Self::Owner => "owner".into(),
            Self::Client(id) => format!("client:{id}"),
        }
    }
    /// The ledger key of this caller's request.
    pub(super) fn key(&self, route: &str, request_id: &str) -> String {
        format!("{route}:{}:{request_id}", self.scope())
    }
    /// The narrower answer for an invoice this client's own grant paid.
    fn same_grant_paid(&self, state: &AppState, payment_hash: &str) -> Option<ApiError> {
        let Self::Client(id) = self else { return None };
        let paid = state.pairing.as_ref()?.grant_paid_invoice(id, payment_hash);
        paid.then_some(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::DuplicatePayment))
    }
}

/// Everything a route knows about one payment before it is dispatched.
pub(super) struct Dispatch {
    /// Canonical parameters the `request_id` binds; a change is `409 operation_mismatch`.
    pub fingerprint: Value,
    /// Known before dispatch for an invoice; a keysend learns it from the backend.
    pub payment_hash: Option<String>,
    pub amount_msat: u64,
    pub max_routing_fee_msat: u64,
    /// Budget key the debit is resolved against.
    pub recipient: String,
}

struct Ident {
    route: &'static str,
    request_id: String,
    key: String,
}

fn storage(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(%error, "direct payment operation storage failure");
    ApiError::Storage("payment operation unavailable".into())
}

/// Validate the client's idempotency key. Missing is a 400 with the remedy.
pub(super) fn required_request_id(id: Option<&str>) -> Result<String, ApiError> {
    let Some(id) = id else {
        return Err(ApiError::BadRequest(
            "request_id is required: send a client-generated idempotency key (1–128 printable \
             ASCII bytes, no spaces) and repeat it unchanged on every retry of this payment; \
             nothing was paid"
                .into(),
        ));
    };
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ApiError::BadRequest(
            "request_id must be 1–128 printable ASCII bytes without spaces".into(),
        ));
    }
    Ok(id.to_owned())
}

fn failure_text(route: &str) -> String {
    match route {
        "pay" | "pay_approved" => "invoice payment failed before settlement".into(),
        _ => format!("{route} payment failed before settlement"),
    }
}

fn is_terminal(details: &PaymentDetails) -> bool {
    matches!(
        details.status,
        PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired
    )
}

impl DirectPaymentResponse {
    fn in_flight(ident: &Ident, op: &Dispatch) -> Self {
        Self {
            status: STATUS_IN_FLIGHT.into(),
            request_id: ident.request_id.clone(),
            operation_id: ident.key.clone(),
            replayed: false,
            max_routing_fee_msat: op.max_routing_fee_msat,
            fee_paid_msat: None,
            payment_hash: op.payment_hash.clone().unwrap_or_default(),
            amount_msat: op.amount_msat,
            preimage: String::new(),
            message: Some(IN_FLIGHT_MESSAGE.into()),
        }
    }

    /// Never reports a preimage or a fee before the backend says settled.
    fn from_details(backend: &str, mut template: Self, details: &PaymentDetails) -> Self {
        let settled = details.status == PaymentStatus::Settled;
        if !details.payment_hash.is_empty() {
            template.payment_hash = details.payment_hash.clone();
        }
        template.amount_msat = details.amount_msat;
        template.fee_paid_msat = fee_paid_msat(backend, details);
        template.preimage = if settled {
            details.preimage.clone().unwrap_or_default()
        } else {
            String::new()
        };
        template.status = if settled {
            STATUS_SETTLED
        } else {
            STATUS_IN_FLIGHT
        }
        .into();
        template.message = (!settled).then(|| IN_FLIGHT_MESSAGE.into());
        template
    }
}

fn view(mut body: DirectPaymentResponse, replayed: bool) -> Result<Value, ApiError> {
    body.replayed = replayed;
    serde_json::to_value(body).map_err(storage)
}

/// Run one direct payment under its `request_id`.
///
/// `prepare` parses and validates the request (its errors are the route's
/// ordinary 400s); `debit` reserves a metered caller's budget; `send` builds
/// the backend call. Only the durable insert winner reaches `debit` and `send`.
pub(super) async fn run<Fut>(
    state: &Arc<AppState>,
    route: &'static str,
    caller: Caller,
    request_id: String,
    prepare: impl FnOnce() -> Result<Dispatch, ApiError>,
    debit: impl FnOnce(&Dispatch, OperationReservationLink) -> Result<Option<Debit>, ApiError>,
    send: impl FnOnce(&Dispatch) -> Fut,
) -> Response
where
    Fut: Future<Output = Result<PaymentDetails, LightningError>>,
{
    let scope = caller.scope();
    let ident = Ident {
        route,
        key: caller.key(route, &request_id),
        request_id,
    };
    // Saved receipts answer even while the wallet is not money-ready.
    let existing = state
        .storage
        .get_channel_open_operation(&ident.key)
        .await
        .map_err(storage)?;
    if existing.is_none() {
        crate::error::require_money_ready(state).await?;
    }
    let mut op = prepare()?;
    // The caller is part of the binding as well as the key.
    op.fingerprint["caller"] = scope.into();
    let request = serde_json::to_vec(&op.fingerprint).map_err(storage)?;
    let hash = hex::encode(Sha256::digest(&request));
    if let Some(row) = existing {
        return replay(state, row, &ident, &op, &hash).await;
    }
    let pending = ChannelOpenOperation::pending(ident.key.clone(), hash.clone(), request);
    let running = Running::start(&state.message_runtime, &ident.key);
    // One invoice is paid once, whoever asks: looked for in every record the box
    // has, and claimed, before another payment can look.
    let (mut claim, mut turn) = (None, None);
    if let Some(invoice) = op.payment_hash.as_deref() {
        match super::once::take(state, invoice, Payer::Direct(&ident.key)).await {
            Ok((claimed, held)) => (claim, turn) = (Some(claimed), Some(held)),
            Err(refused) => {
                // The same request, at the same moment, was first: this one is
                // told what becomes of that one, not that there is another.
                if let Some(row) = state.storage.get_channel_open_operation(&ident.key).await.map_err(storage)? {
                    drop(running);
                    return replay(state, row, &ident, &op, &hash).await;
                }
                return Err(caller.same_grant_paid(state, invoice).unwrap_or(refused).with_routing_fee(op.max_routing_fee_msat));
            }
        }
    }
    if !state
        .storage
        .insert_channel_open_operation(&pending)
        .await
        .map_err(storage)?
    {
        let row = state
            .storage
            .get_channel_open_operation(&ident.key)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing operation after duplicate insert"))?;
        drop(turn);
        if let Some(claim) = &mut claim {
            claim.release(state).await;
        }
        drop(running);
        return replay(state, row, &ident, &op, &hash).await;
    }
    drop(turn);
    let cap = op.max_routing_fee_msat;
    // Only the durable insert winner reaches the budget and the backend. A
    // refusal before dispatch frees the id; anything after may have paid.
    let debit = match debit(&op, link(&pending)) {
        Ok(debit) => debit,
        Err(error) => {
            release(state, &ident.key, claim.as_mut()).await;
            return Err(error.with_routing_fee(cap));
        }
    };
    if let Some(claim) = &mut claim {
        if let Err(error) = claim.hand_over(state).await {
            debit.as_ref().unwrap_or(&Debit::unmetered()).released(&op.recipient);
            release(state, &ident.key, Some(claim)).await;
            return Err(error.with_routing_fee(cap));
        }
    }
    let unmetered = Debit::unmetered();
    let guard = debit.as_ref().unwrap_or(&unmetered);
    // Subscribed before dispatch so a hint emitted during the call is kept.
    let updates = SettlementUpdates::subscribe(state.lightning.as_ref());
    let (asked, wallet) = (claim.as_mut().map(super::once::Claim::asking), send(&op));
    let sent = guard.dispatch(async move {
        if let Some(asked) = asked {
            asked.now();
        }
        wallet.await
    })
    .await;
    if let (Some(claim), Ok(answer @ Ok(_))) = (&mut claim, &sent) {
        claim.answered(state, answer).await;
    }
    match sent {
        Err(error @ ApiError::BudgetExceeded(_)) => {
            // Authority was lost before the backend was polled: nothing moved.
            guard.released(&op.recipient);
            release(state, &ident.key, claim.as_mut()).await;
            Err(error.with_routing_fee(cap))
        }
        Err(error) => {
            // Polled, then lost authority: the backend may have sent. Unknown.
            record(
                state,
                &pending,
                CHANNEL_OPEN_UNCERTAIN,
                None,
                Some(error.to_string()),
            )
            .await;
            Err(error.with_routing_fee(cap))
        }
        Ok(Err(error @ (LightningError::PaymentNotDispatched(_) | LightningError::NotReady))) => {
            guard.released(&op.recipient);
            if let Some(claim) = &mut claim {
                claim.refused(state).await;
            }
            release(state, &ident.key, None).await;
            Err(ApiError::from(error).with_routing_fee(cap))
        }
        Ok(Err(error)) => {
            let error = ApiError::from(error);
            tracing::warn!(operation_id = %ident.key, %error, "direct payment outcome uncertain; a retry will not dispatch");
            record(
                state,
                &pending,
                CHANNEL_OPEN_UNCERTAIN,
                None,
                Some(error.to_string()),
            )
            .await;
            Err(error.with_routing_fee(cap))
        }
        Ok(Ok(details)) => {
            let details = settle_briefly(state, updates, details).await;
            super::resolve_payment(guard, &op.recipient, &Ok(details.clone()));
            conclude(state, &ident, &op, &pending, details, false).await
        }
    }
}

/// Names a ledger row to the budget: its key, and when it was written, since a
/// refused request frees its key for another one.
fn link(row: &ChannelOpenOperation) -> OperationReservationLink {
    OperationReservationLink {
        operation_id: row.operation_id.clone(),
        execution_id: row.created_at.to_string(),
        readmission: false,
    }
}

/// A payment this run is making. Until its task is done nobody else says how it
/// ended: a wallet can still hold an earlier, failed try of the same invoice.
///
/// Counted: the same request can come twice at once, and the one that is only told
/// of the payment leaves while the other still makes it.
struct Running(Arc<MessageRuntime>, String);
impl Running {
    fn start(runtime: &Arc<MessageRuntime>, key: &str) -> Self {
        *running(runtime).entry(key.into()).or_default() += 1;
        Self(Arc::clone(runtime), key.into())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let mut running = running(&self.0);
        if let Some(requests) = running.get_mut(&self.1) {
            *requests -= 1;
            if *requests == 0 {
                running.remove(&self.1);
            }
        }
    }
}
fn running(runtime: &MessageRuntime) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, usize>> {
    runtime.direct_running.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a reservation's link names a payment of this ledger.
pub(super) fn is_metered_key(key: &str) -> bool {
    key.starts_with("pay:") || key.starts_with("keysend:")
}

/// The direct payments a budget still holds money for and nobody is making now.
pub(super) fn to_settle(state: &AppState, service: &PairingService) -> Vec<String> {
    let mut keys: Vec<String> = service
        .pending_operation_reservations()
        .into_iter()
        .map(|(link, _)| link.operation_id)
        .filter(|key| is_metered_key(key))
        .collect();
    keys.sort();
    keys.dedup();
    let running = running(&state.message_runtime);
    keys.retain(|key| !running.contains_key(key));
    keys
}

/// Give every reservation of one attempt its outcome: `spent` says what a
/// reservation of that size cost, `None` that nothing was sent. Once only: a
/// reservation is gone from the budget when it has been resolved, in the write
/// that also tells the box's total.
fn settle_budget(state: &AppState, key: &str, ours: impl Fn(&str) -> bool, spent: impl Fn(u64) -> Option<u64>) {
    let Some(service) = state.pairing.as_ref() else { return };
    if running(&state.message_runtime).contains_key(key) {
        return;
    }
    for (link, reservation) in service.pending_operation_reservations() {
        if link.operation_id != key || !ours(&link.execution_id) {
            continue;
        }
        for charge in &reservation.charges {
            let spent = spent(charge.amount_msat);
            let resolved = service.try_resolve_spend_resolution(
                &reservation,
                &charge.recipient,
                spent.unwrap_or(0),
                spent == Some(0),
                spent.is_none(),
            );
            if let Err(error) = resolved {
                tracing::warn!(operation_id = %key, %error, "payment outcome not in the budget yet; tried again");
            }
        }
    }
}

/// Tell the budget what the wallet or a final row says of `row`'s payment. A fee
/// nobody knows counts as the most it could be, as it was reserved.
fn settle_budget_as(state: &AppState, row: &ChannelOpenOperation, settled: Option<(u64, Option<u64>)>) {
    let written = row.created_at.to_string();
    settle_budget(state, &row.operation_id, |attempt| attempt == written, |reserved| {
        Some(settled.map_or(0, |(amount_msat, fee_msat)| match fee_msat {
            Some(fee_msat) => amount_msat.saturating_add(fee_msat),
            None => reserved.max(amount_msat),
        }))
    });
}

/// `row`'s payment is over and nobody can tell how: its budget keeps the amount as
/// spent, and the box's total lets go of it.
fn let_go(state: &AppState, row: &ChannelOpenOperation) {
    let Some(service) = state.pairing.as_ref() else { return };
    let written = row.created_at.to_string();
    for (link, reservation) in service.pending_operation_reservations() {
        if link.operation_id == row.operation_id && link.execution_id == written {
            if let Err(error) = service.resolve_spend_long_over(&reservation) {
                tracing::warn!(operation_id = %row.operation_id, %error, "a payment nobody can tell the end of is still held; tried again");
            }
        }
    }
}

/// Earlier versions reserved money for a payment without writing down which row of the
/// ledger it was for, so how it ended never reached the budget. Find those rows, once
/// in a run, by the request ids the budget did write down, the payee and the amount.
/// From then on they end like any other ([`settle`]).
pub(super) async fn link_old_payments(state: &AppState, service: &PairingService) {
    if state.message_runtime.old_payments_linked.load(atomic::Ordering::SeqCst) {
        return;
    }
    let linked: std::collections::HashSet<_> =
        service.pending_operation_reservations().into_iter().map(|(link, _)| link.operation_id).collect();
    let mut taken = std::collections::HashSet::new();
    // What is held for the same payee and amount by the same budget can be told apart
    // by nothing but the ids, and those are of all payments of that budget.
    let mut alike = std::collections::BTreeMap::<_, Vec<_>>::new();
    for unlinked in service.unlinked_reservations() {
        let [charge] = unlinked.reservation.charges.as_slice() else { continue };
        let of = (unlinked.reservation.client_id.clone(), unlinked.payment_ids.clone(), charge.recipient.clone(), charge.amount_msat);
        alike.entry(of).or_default().push(unlinked.reservation);
    }
    for ((client_id, payment_ids, recipient, reserved), reservations) in alike {
        let mut rows = Vec::new();
        let mut unreadable = false;
        for id in payment_ids.iter().filter_map(|id| id.strip_prefix("request:")) {
            for route in ["pay", "keysend"] {
                let key = Caller::Client(client_id.clone()).key(route, id);
                if linked.contains(&key) || taken.contains(&key) {
                    continue;
                }
                match state.storage.get_channel_open_operation(&key).await {
                    Ok(Some(row)) => {
                        if let Some(end) = old_payment(state, &row, &recipient, reserved) {
                            rows.push((end, row));
                        }
                    }
                    Ok(None) => {}
                    Err(error) if error.is_damaged_row() => {
                        unreadable = true;
                        tracing::warn!(operation_id = %key, %error, "payment record unreadable");
                    }
                    // The database did not answer. Looked for again in the next pass.
                    Err(error) => return tracing::warn!(%error, "old payments not looked up yet"),
                }
            }
        }
        // What is held can be for the one that nobody can read, not for one that failed.
        rows.retain(|(end, _)| !unreadable || *end != Old::Failed);
        // Those that are not over are what is held, then what cost something. What
        // failed comes last: a budget forgets no id, also not of what failed at once.
        // Which of two like holds gets which record is all one: they are the same money.
        rows.sort_by_key(|(end, row)| (*end, std::cmp::Reverse(row.created_at)));
        if rows.iter().filter(|(end, _)| *end == Old::Open).count() > reservations.len() {
            continue;
        }
        for (reservation, (end, row)) in reservations.iter().zip(rows) {
            if end == Old::Lost {
                continue;
            }
            let link = OperationReservationLink {
                operation_id: row.operation_id.clone(),
                execution_id: row.created_at.to_string(),
                readmission: false,
            };
            taken.insert(row.operation_id);
            if let Err(error) = service.link_reservation(reservation, link) {
                return tracing::warn!(%error, "an old payment is not tied to its record yet");
            }
        }
    }
    state.message_runtime.old_payments_linked.store(true, atomic::Ordering::SeqCst);
}

/// How far a payment on record is, in the order in which it can be what is held.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Old {
    Open,
    /// Nobody can ask how it ended. It stays held ([`let_go_of_unnamed`]).
    Lost,
    Settled,
    Failed,
}

/// How far `row` is, if a payment of it reserved so much for `recipient`.
fn old_payment(state: &AppState, row: &ChannelOpenOperation, recipient: &str, reserved: u64) -> Option<Old> {
    let request: Value = serde_json::from_slice(&row.request).ok()?;
    let (amount_msat, payee) = match request["bolt11"].as_str() {
        Some(invoice) => super::invoice_terms(invoice).ok()?,
        None => (request["amount_msat"].as_u64()?, request["dest_pubkey"].as_str()?.to_owned()),
    };
    let receipt = row.result.as_deref().and_then(|kept| serde_json::from_slice::<Receipt>(kept).ok());
    let final_row = row.state == CHANNEL_OPEN_OPENED;
    let (end, fee) = match receipt {
        Some(Receipt::Settled(body)) if final_row => (Old::Settled, body.max_routing_fee_msat),
        Some(Receipt::Failed { max_routing_fee_msat, .. }) if final_row => (Old::Failed, max_routing_fee_msat),
        Some(Receipt::InFlight(body)) if !body.payment_hash.is_empty() => (Old::Open, body.max_routing_fee_msat),
        _ => {
            let fee = state.lightning.routing_fee_policy().ceiling(amount_msat, request["max_routing_fee_msat"].as_u64());
            // A keysend whose answer was lost has no hash to ask for.
            (if final_row || invoice_hash(row).is_none() { Old::Lost } else { Old::Open }, fee)
        }
    };
    let same = |key: &str| crate::spend_budget::canonical_recipient(key);
    (same(&payee) == same(recipient) && amount_msat.checked_add(fee) == Some(reserved)).then_some(end)
}

/// Let go of what is held for a payment that no record names, or whose record is
/// retired or says nothing any more, when it could no longer be on its way: by the
/// same blocks as an approved payment, counted from when this version first saw it.
/// Its budget keeps it as spent.
pub(super) async fn let_go_of_unnamed(state: &AppState, service: &PairingService) {
    let mut unnamed: Vec<_> = service.unlinked_reservations().into_iter().map(|unlinked| unlinked.reservation).collect();
    for (link, reservation) in service.pending_operation_reservations() {
        if !is_metered_key(&link.operation_id) {
            continue;
        }
        if let Ok(Some(row)) = state.storage.get_channel_open_operation(&link.operation_id).await {
            let says = row.result.as_deref().is_some_and(|kept| serde_json::from_slice::<Receipt>(kept).is_ok());
            if row.state == CHANNEL_OPEN_OPENED && !says {
                unnamed.push(reservation);
            }
        }
    }
    if unnamed.is_empty() {
        return;
    }
    let Some(height) = super::approved::height(state).await else { return };
    let ids: Vec<_> = unnamed.iter().map(|reservation| reservation.id.clone()).collect();
    let seen = match service.first_seen(&ids, height) {
        Ok(seen) => seen,
        Err(error) => return tracing::warn!(%error, "block height of a payment not written"),
    };
    for (reservation, seen) in unnamed.iter().zip(seen) {
        if super::approved::is_over(state, seen, height).await {
            tracing::warn!(reservation_id = %reservation.id, "a payment that no record names is over; it counts as spent");
            if let Err(error) = service.resolve_spend_long_over(reservation) {
                tracing::warn!(reservation_id = %reservation.id, %error, "still held; tried again");
            }
        }
    }
}

/// Look up a direct payment a budget still holds money for, and tell the ledger
/// and the budget how it ended, if that is known. Sends nothing.
pub(super) async fn settle(state: &Arc<AppState>, key: &str) {
    if running(&state.message_runtime).contains_key(key) {
        return;
    }
    let row = match state.storage.get_channel_open_operation(key).await {
        Ok(Some(row)) => row,
        // Freed: a row goes only when it is proven that nothing was sent.
        Ok(None) => return settle_budget(state, key, |_| true, |_| None),
        Err(error) => return tracing::warn!(operation_id = %key, %error, "payment record unreadable"),
    };
    // Of an earlier attempt under this id, whose row was freed.
    let written = row.created_at.to_string();
    settle_budget(state, key, |attempt| attempt != written, |_| None);
    let route = if key.starts_with("pay:") { "pay" } else { "keysend" };
    if row.state == CHANNEL_OPEN_OPENED {
        return settle_final_row(state, &row);
    }
    let template = match row.result.as_deref().map(serde_json::from_slice::<Receipt>) {
        Some(Ok(Receipt::InFlight(body))) => Some(body),
        _ => None,
    };
    let hash = template.as_ref().map(|body| body.payment_hash.clone()).filter(|hash| !hash.is_empty());
    // A keysend whose answer was lost names no hash: nobody can ask for it.
    let Some(hash) = hash.or_else(|| invoice_hash(&row)) else { return };
    let Some(details) = terminal_outgoing(state, &hash, key).await else {
        let body = template.unwrap_or_else(|| lost_template(state, &row, hash));
        is_unknown(state, &row, &body).await;
        return;
    };
    let ident = Ident {
        route,
        key: key.into(),
        request_id: template.as_ref().map_or_else(|| last_part(key), |body| body.request_id.clone()),
    };
    let op = Dispatch {
        fingerprint: Value::Null,
        payment_hash: Some(hash),
        amount_msat: details.amount_msat,
        max_routing_fee_msat: template.map_or_else(
            || {
                let request: Value = serde_json::from_slice(&row.request).unwrap_or_default();
                let asked = request["max_routing_fee_msat"].as_u64();
                state.lightning.routing_fee_policy().ceiling(details.amount_msat, asked)
            },
            |body| body.max_routing_fee_msat,
        ),
        recipient: String::new(),
    };
    // The answer is for a caller who is not here; what counts is what it writes.
    let _ = conclude(state, &ident, &op, &row, details, true).await;
}

/// What a row without an answer says of its payment.
fn lost_template(state: &AppState, row: &ChannelOpenOperation, payment_hash: String) -> DirectPaymentResponse {
    let request: Value = serde_json::from_slice(&row.request).unwrap_or_default();
    let invoice = request["bolt11"].as_str().and_then(|text| text.parse::<lightning_invoice::Bolt11Invoice>().ok());
    let amount_msat = invoice.and_then(|invoice| invoice.amount_milli_satoshis()).unwrap_or_default();
    DirectPaymentResponse {
        status: STATUS_IN_FLIGHT.into(),
        request_id: last_part(&row.operation_id),
        operation_id: row.operation_id.clone(),
        replayed: false,
        max_routing_fee_msat: state.lightning.routing_fee_policy().ceiling(amount_msat, request["max_routing_fee_msat"].as_u64()),
        fee_paid_msat: None,
        payment_hash,
        amount_msat,
        preimage: String::new(),
        message: None,
    }
}

/// The request id in a ledger key. A client's id has no colon; the owner's
/// scope has none either.
fn last_part(key: &str) -> String {
    let scoped = key.split_once(':').map_or(key, |(_, rest)| rest);
    let id = match scoped.strip_prefix("client:") {
        Some(client) => client.split_once(':').map(|(_, id)| id),
        None => scoped.strip_prefix("owner:"),
    };
    id.unwrap_or(scoped).to_owned()
}

fn settle_final_row(state: &AppState, row: &ChannelOpenOperation) {
    match row.result.as_deref().map(serde_json::from_slice::<Receipt>) {
        Some(Ok(Receipt::Settled(body))) => settle_budget_as(state, row, Some((body.amount_msat, body.fee_paid_msat))),
        Some(Ok(Receipt::Failed { .. })) => settle_budget_as(state, row, None),
        // Unreadable: it may have cost all it reserved ([`let_go_of_unnamed`]).
        _ => {}
    }
}

/// What the ledger proves about one operation.
pub(super) enum Outcome {
    Settled(DirectPaymentResponse),
    /// A positive backend failure.
    Failed,
    /// Dispatched or about to be; not final.
    Unknown(DirectPaymentResponse),
}

/// Look one operation up, asking the backend if it is not final yet. `None`:
/// nothing was ever recorded under this id. Never dispatches.
pub(super) async fn recorded(
    state: &Arc<AppState>,
    route: &'static str,
    caller: &Caller,
    request_id: &str,
    mut op: Dispatch,
) -> Result<Option<Outcome>, ApiError> {
    let scope = caller.scope();
    let ident = Ident {
        route,
        key: caller.key(route, request_id),
        request_id: request_id.into(),
    };
    let read = || state.storage.get_channel_open_operation(&ident.key);
    let Some(row) = read().await.map_err(storage)? else {
        return Ok(None);
    };
    op.fingerprint["caller"] = scope.into();
    let hash = hex::encode(Sha256::digest(serde_json::to_vec(&op.fingerprint).map_err(storage)?));
    match replay(state, row, &ident, &op, &hash).await {
        Ok((_, Json(body))) => {
            let body: DirectPaymentResponse = serde_json::from_value(body).map_err(storage)?;
            Ok(Some(if body.status == STATUS_SETTLED {
                Outcome::Settled(body)
            } else {
                Outcome::Unknown(body)
            }))
        }
        // Only the final record says that it failed; any other error is not
        // an answer.
        Err(error) => match read().await.map_err(storage)? {
            Some(row) if row.state == CHANNEL_OPEN_OPENED && row.request_hash == hash => {
                match row.result.as_deref().map(serde_json::from_slice::<Receipt>) {
                    Some(Ok(Receipt::Failed { .. })) => Ok(Some(Outcome::Failed)),
                    _ => Err(error),
                }
            }
            _ => Err(error),
        },
    }
}

/// Answer a request whose id is already recorded, without dispatching.
async fn replay(
    state: &Arc<AppState>,
    row: ChannelOpenOperation,
    ident: &Ident,
    op: &Dispatch,
    hash: &str,
) -> Response {
    if row.request_hash != hash {
        return Err(ApiError::OperationConflict("operation_mismatch"));
    }
    if row.state == CHANNEL_OPEN_OPENED {
        // Final since before a stop, perhaps, and the budget not told yet.
        settle_final_row(state, &row);
    }
    let receipt = row
        .result
        .as_deref()
        .map(serde_json::from_slice::<Receipt>)
        .transpose()
        .map_err(storage)?;
    let template = match (row.state.as_str(), receipt) {
        (CHANNEL_OPEN_OPENED, Some(Receipt::Settled(body))) => {
            return Ok((StatusCode::OK, Json(view(body, true)?)));
        }
        (
            CHANNEL_OPEN_OPENED,
            Some(Receipt::Failed {
                error,
                max_routing_fee_msat,
            }),
        ) => return Err(ApiError::Lightning(error).with_routing_fee(max_routing_fee_msat)),
        (CHANNEL_OPEN_OPENED, _) => return Err(storage("unreadable final payment receipt")),
        // Dispatched with a hash, or pending/ambiguous: the backend decides.
        (_, Some(Receipt::InFlight(body))) => body,
        (_, _) => DirectPaymentResponse::in_flight(ident, op),
    };
    if !template.payment_hash.is_empty() {
        if let Some(details) = terminal_outgoing(state, &template.payment_hash, &row.operation_id).await {
            return conclude(state, ident, op, &row, details, true).await;
        }
    }
    let mut body = template;
    if is_unknown(state, &row, &body).await {
        body.status = STATUS_UNKNOWN.into();
        body.message = Some(UNKNOWN_MESSAGE.into());
    } else {
        body.status = STATUS_IN_FLIGHT.into();
        body.message = Some(IN_FLIGHT_MESSAGE.into());
    }
    let mut value = view(body, true)?;
    if let Some(error) = row.last_error {
        value["last_error"] = error.into();
    }
    Ok((StatusCode::ACCEPTED, Json(value)))
}

/// Whether nobody can tell any more how `row`'s payment ended, written down when
/// that is first known. The row is not final: a settlement the wallet learns of
/// after all is still told. An approval has a record of its own for this.
async fn is_unknown(state: &AppState, row: &ChannelOpenOperation, body: &DirectPaymentResponse) -> bool {
    if body.status == STATUS_UNKNOWN {
        let_go(state, row);
        return true;
    }
    if !row.operation_id.starts_with("pay:") || !super::once::is_lost(state, &body.payment_hash, Some(Payer::Direct(&row.operation_id))).await {
        return false;
    }
    let body = DirectPaymentResponse { status: STATUS_UNKNOWN.into(), ..body.clone() };
    // An earlier version reads it as in flight. Not written: found again.
    if let Ok(receipt) = serde_json::to_vec(&Receipt::InFlight(body)) {
        write(state, row, CHANNEL_OPEN_UNCERTAIN, Some(&receipt), row.last_error.as_deref()).await;
    }
    let_go(state, row);
    true
}

/// Report `details` and record it against `expected`: the row this request
/// inserted (`pending`, fresh dispatch) or the row a replay read before it
/// asked the backend. A replay whose row changed underneath it answers from
/// the authoritative row instead; it never attaches its result to another
/// request's binding.
async fn conclude(
    state: &Arc<AppState>,
    ident: &Ident,
    op: &Dispatch,
    expected: &ChannelOpenOperation,
    details: PaymentDetails,
    replayed: bool,
) -> Response {
    let body = DirectPaymentResponse::from_details(
        &state.lightning_backend,
        DirectPaymentResponse::in_flight(ident, op),
        &details,
    );
    let (recorded, response) = match details.status {
        PaymentStatus::Settled => {
            let receipt = serde_json::to_vec(&Receipt::Settled(body.clone())).map_err(storage)?;
            let fenced = record(state, expected, CHANNEL_OPEN_OPENED, Some(receipt), None).await;
            (fenced, Ok((StatusCode::OK, Json(view(body, replayed)?))))
        }
        PaymentStatus::Failed | PaymentStatus::Expired => {
            let error = failure_text(ident.route);
            let receipt = serde_json::to_vec(&Receipt::Failed {
                error: error.clone(),
                max_routing_fee_msat: op.max_routing_fee_msat,
            })
            .map_err(storage)?;
            let fenced = record(
                state,
                expected,
                CHANNEL_OPEN_OPENED,
                Some(receipt),
                Some(error.clone()),
            )
            .await;
            (
                fenced,
                Err(ApiError::Lightning(error).with_routing_fee(op.max_routing_fee_msat)),
            )
        }
        PaymentStatus::Pending | PaymentStatus::InFlight => {
            let recorded = if expected.state == CHANNEL_OPEN_PENDING {
                let receipt =
                    serde_json::to_vec(&Receipt::InFlight(body.clone())).map_err(storage)?;
                record(state, expected, CHANNEL_OPEN_UNCERTAIN, Some(receipt), None).await
            } else {
                Recorded::Written
            };
            (
                recorded,
                Ok((StatusCode::ACCEPTED, Json(view(body, replayed)?))),
            )
        }
    };
    if !replayed {
        // A fresh dispatch has told its budget itself. It
        // answers from its own backend result: the row is the
        // one this request inserted, whether or not the write landed first.
        return response;
    }
    match recorded {
        Recorded::Written => {
            // The ledger has learned the end: so does the budget that holds the
            // money, and the box's total with it.
            match details.status {
                PaymentStatus::Settled => {
                    settle_budget_as(state, expected, Some((details.amount_msat, details.fee_msat)));
                }
                PaymentStatus::Failed | PaymentStatus::Expired => settle_budget_as(state, expected, None),
                PaymentStatus::Pending | PaymentStatus::InFlight => {}
            }
            response
        }
        // The row this replay read is gone or finalized: only the authoritative
        // row may answer, and only when it is still the same binding.
        Recorded::FenceMissed => reread(state, ident, op, expected).await,
        // The write failed, so the fence proved nothing. Serve the backend's
        // answer only after the authoritative row shows the same binding; the
        // receipt itself is persisted by the retry.
        Recorded::Failed => {
            same_binding(state, ident, expected).await?;
            response
        }
    }
}

/// The authoritative row still carries `expected`'s binding (request hash
/// and insertion time); otherwise the operation changed underneath a replay.
async fn same_binding(
    state: &Arc<AppState>,
    ident: &Ident,
    expected: &ChannelOpenOperation,
) -> Result<(), ApiError> {
    let current = state
        .storage
        .get_channel_open_operation(&ident.key)
        .await
        .map_err(storage)?;
    match current {
        Some(row)
            if row.request_hash == expected.request_hash
                && row.created_at == expected.created_at =>
        {
            Ok(())
        }
        _ => Err(ApiError::Conflict(
            "operation changed concurrently; retry".into(),
        )),
    }
}

/// After a replay lost its fence: the row it read was finalized by another
/// writer, or deleted and re-created under the same id for another request.
/// Only the former may be answered, and only from the authoritative row.
async fn reread(
    state: &Arc<AppState>,
    ident: &Ident,
    op: &Dispatch,
    expected: &ChannelOpenOperation,
) -> Response {
    let changed = || ApiError::Conflict("operation changed concurrently; retry".into());
    let current = state
        .storage
        .get_channel_open_operation(&ident.key)
        .await
        .map_err(storage)?
        .ok_or_else(changed)?;
    if current.request_hash != expected.request_hash
        || current.created_at != expected.created_at
        || current.state != CHANNEL_OPEN_OPENED
    {
        return Err(changed());
    }
    let hash = current.request_hash.clone();
    Box::pin(replay(state, current, ident, op, &hash)).await
}

/// Give a dispatched payment a short window to settle. Returns the latest
/// outgoing status the backend reported; never invents one.
async fn settle_briefly(
    state: &AppState,
    updates: SettlementUpdates,
    initial: PaymentDetails,
) -> PaymentDetails {
    if is_terminal(&initial) || initial.payment_hash.is_empty() {
        return initial;
    }
    let started = tokio::time::Instant::now();
    let mut poll = SettlementPoll::new(updates, &initial.payment_hash).with_deadline(SETTLE_WAIT);
    let mut latest = initial;
    loop {
        poll.wait().await;
        // The window bounds the read too: a stalled provider yields a timely 202.
        let remaining = SETTLE_WAIT
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(50));
        if let Ok(Ok(details)) = tokio::time::timeout(
            remaining,
            // Asked directly: the wallet has answered about this payment, so
            // what it says is of it (`once::status` is for all others).
            state.lightning.get_payment_status(&latest.payment_hash),
        )
        .await
        {
            if details.direction == PaymentDirection::Outgoing {
                latest = details;
            }
        }
        if is_terminal(&latest) || poll.timed_out() {
            return latest;
        }
    }
}

/// The final word on the payment under the ledger key `key`, if there is one. An
/// incoming record under the same hash (a self-payment's invoice, or someone
/// else paying it) is not proof that this payment settled.
pub(super) async fn terminal_outgoing(state: &AppState, payment_hash: &str, key: &str) -> Option<PaymentDetails> {
    let told = tokio::time::timeout(
        STATUS_READ_TIMEOUT,
        super::once::status(state, payment_hash, Payer::Direct(key)),
    );
    let Ok(Ok(super::once::Told::Is(details))) = told.await else { return None };
    (details.direction == PaymentDirection::Outgoing && is_terminal(&details)).then_some(details)
}

/// Free an id after a proven non-dispatch. Not retried: after an ambiguous
/// acknowledgement another request may already own a new pending row.
async fn release(state: &AppState, key: &str, claim: Option<&mut super::once::Claim>) {
    // First: while the row stands nobody else can have claimed the invoice.
    if let Some(claim) = claim {
        claim.release(state).await;
    }
    if let Err(error) = state
        .storage
        .delete_pending_channel_open_operation(key)
        .await
    {
        tracing::warn!(operation_id = %key, %error, "direct payment refusal not released");
    }
}

/// What an outcome write proved.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Recorded {
    /// The fenced update matched `expected` and landed.
    Written,
    /// Nothing matched: the row was finalized by another writer, or deleted
    /// and re-created for another request. Nothing was written.
    FenceMissed,
    /// Storage failed; the fence proved nothing. The write is retried off the
    /// request's lifetime with the same fence, so a late retry can never land
    /// on a replacement row.
    Failed,
}

/// Record an outcome against `expected`, the row this result was derived from.
async fn record(
    state: &Arc<AppState>,
    expected: &ChannelOpenOperation,
    to: &'static str,
    receipt: Option<Vec<u8>>,
    last_error: Option<String>,
) -> Recorded {
    match write(
        state,
        expected,
        to,
        receipt.as_deref(),
        last_error.as_deref(),
    )
    .await
    {
        Some(true) => return Recorded::Written,
        Some(false) => return Recorded::FenceMissed,
        None => {}
    }
    let state = Arc::clone(state);
    let expected = expected.clone();
    tokio::spawn(async move {
        for delay_ms in [100, 500, 1_000, 5_000, 30_000] {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            if write(
                &state,
                &expected,
                to,
                receipt.as_deref(),
                last_error.as_deref(),
            )
            .await
            .is_some()
            {
                return;
            }
        }
        tracing::error!(operation_id = %expected.operation_id, "direct payment outcome persistence retries exhausted; the backend record stays the truth");
    });
    Recorded::Failed
}

// Some(true): written. Some(false): the fence did not match, nothing written.
// None: storage error, retry.
async fn write(
    state: &AppState,
    expected: &ChannelOpenOperation,
    to: &str,
    receipt: Option<&[u8]>,
    last_error: Option<&str>,
) -> Option<bool> {
    match state
        .storage
        .record_channel_open_outcome(expected, to, receipt, last_error)
        .await
    {
        Ok(true) => Some(true),
        Ok(false) => {
            tracing::warn!(operation_id = %expected.operation_id, "direct payment operation changed before outcome recording");
            Some(false)
        }
        Err(error) => {
            tracing::warn!(operation_id = %expected.operation_id, %error, "direct payment outcome not recorded; retrying persistence");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same request twice at once: the one that leaves first does not take the
    /// mark of the one that still pays.
    #[test]
    fn a_payment_is_marked_until_the_last_request_for_it_is_done() {
        let runtime = Arc::new(MessageRuntime::default());
        let paying = Running::start(&runtime, "pay:owner:a");
        drop(Running::start(&runtime, "pay:owner:a"));
        assert!(running(&runtime).contains_key("pay:owner:a"));
        drop(paying);
        assert!(running(&runtime).is_empty());
    }
}
