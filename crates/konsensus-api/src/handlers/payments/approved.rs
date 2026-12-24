//! Paying the one invoice an owner device approved (`pay_invoice` in owner
//! approvals), and telling what became of it.
//!
//! The approval is used up, and the payment recorded, before anything here
//! runs (see `pairing::approved_payment`). The payment itself goes through the
//! same ledger as `POST /payments/pay`, under the approval's operation id: it
//! is dispatched at most once, and only that ledger and the wallet decide its
//! outcome.
use super::{direct, invoice_terms, MAX_BOLT11_LEN};
use crate::error::ApiError;
use crate::pairing::approval::{ApprovalRequest, ApprovalView};
use crate::pairing::approved_payment::{
    ApprovedPayment, PaymentState, PaymentTerms, ALREADY_MADE, HELD_AT_MOST_SECS, INVOICE_USED, INVOICE_EXPIRED, LIMIT_PER_PAYMENT, UNRESOLVED,
};
use crate::pairing::PairingService;
use crate::state::AppState;
use axum::http::StatusCode;
use konsensus_core::traits::lightning::{PaymentDirection, PaymentStatus};
use serde_json::{json, Value};
use std::sync::Arc;

/// Ledger name of these payments, apart from `/payments/pay` request ids.
const ROUTE: &str = "pay_approved";

fn invalid(reason: &'static str, text: &str) -> ApiError {
    ApiError::BadRequest(text.into()).with_reason(reason)
}

fn conflict(reason: &'static str, text: &str) -> ApiError {
    ApiError::Conflict(text.into()).with_reason(reason)
}

/// Read what an invoice asks for. Nothing but the invoice and an optional lower
/// fee ceiling comes from the caller. Refuses what could not be paid.
pub(crate) async fn read_invoice(
    state: &Arc<AppState>,
    service: &PairingService,
    request: ApprovalRequest,
) -> Result<(ApprovalRequest, PaymentTerms), ApiError> {
    let ApprovalRequest::PayInvoice { invoice, max_fee_msat } = request else {
        return Err(ApiError::BadRequest("not a payment request".into()));
    };
    let unreadable = || invalid("payment_invoice_invalid", "this is not an invoice the box can read");
    let invoice = invoice.trim().to_ascii_lowercase();
    if invoice.is_empty() || invoice.len() > MAX_BOLT11_LEN {
        return Err(unreadable());
    }
    let parsed: lightning_invoice::Bolt11Invoice = invoice.parse().map_err(|_| unreadable())?;
    if parsed.amount_milli_satoshis().unwrap_or(0) == 0 {
        return Err(invalid("payment_no_amount", "this invoice names no amount; ask for one that does"));
    }
    let (amount_msat, payee) = invoice_terms(&invoice).map_err(|_| unreadable())?;
    let network = match parsed.currency() {
        lightning_invoice::Currency::Bitcoin => "bitcoin",
        lightning_invoice::Currency::BitcoinTestnet => "testnet",
        lightning_invoice::Currency::Signet => "signet",
        lightning_invoice::Currency::Regtest => "regtest",
        lightning_invoice::Currency::Simnet => "simnet",
    };
    if state.introduction.network.as_deref().is_some_and(|ours| ours != network) {
        return Err(invalid("payment_wrong_network", "this invoice is for another Bitcoin network"));
    }
    let own = || invalid("payment_own_invoice", "this invoice is from this box");
    if state.lightning.get_node_pubkey().await.is_some_and(|key| key.eq_ignore_ascii_case(&payee)) {
        return Err(own());
    }
    let expires_at = parsed
        .expires_at()
        .and_then(|at| i64::try_from(at.as_secs()).ok())
        .ok_or_else(unreadable)?;
    if expires_at <= chrono::Utc::now().timestamp() {
        return Err(invalid(INVOICE_EXPIRED, "this invoice has expired; ask for a new one"));
    }
    let payment_hash = parsed.payment_hash().to_string();
    // The wallet may know this invoice from another way of paying it.
    if let Ok(known) = state.lightning.get_payment_status(&payment_hash).await {
        match (known.direction, known.status) {
            (PaymentDirection::Incoming, _) => return Err(own()),
            (_, PaymentStatus::Settled) => {
                return Err(conflict(ALREADY_MADE, "this invoice was paid already"))
            }
            (_, PaymentStatus::Pending | PaymentStatus::InFlight) => {
                return Err(conflict(UNRESOLVED, "this invoice is being paid already"))
            }
            // The wallet takes a payment hash once, also after a failure: a
            // new signature for this invoice could only fail.
            (_, PaymentStatus::Failed | PaymentStatus::Expired) => {
                return Err(conflict(INVOICE_USED, "this invoice was tried before; ask for a new one"))
            }
        }
    }
    // The caller may lower the fee ceiling. The box lowers its own to what the
    // limit for one payment leaves, but not below what an ordinary route may
    // take: such a payment would be signed only to fail.
    let policy = state.lightning.routing_fee_policy();
    let wanted = policy.ceiling(amount_msat, max_fee_msat);
    let room = service.payment_max_total_msat().checked_sub(amount_msat);
    let max_fee_msat = match room {
        Some(room) if room >= wanted.min(policy.minimum_msat) => wanted.min(room),
        _ => return Err(conflict(LIMIT_PER_PAYMENT, "this is more than one payment may cost on this box")),
    };
    Ok((
        ApprovalRequest::PayInvoice { invoice, max_fee_msat: Some(max_fee_msat) },
        PaymentTerms {
            payment_hash,
            payee,
            amount_msat,
            max_fee_msat,
            max_total_msat: amount_msat.saturating_add(max_fee_msat),
            invoice_expires_at: expires_at,
        },
    ))
}

fn dispatch(view: &ApprovalView) -> Option<(String, direct::Dispatch)> {
    let ApprovalRequest::PayInvoice { invoice, .. } = &view.operation.request else {
        return None;
    };
    let terms = view.operation.payment.as_ref()?;
    let dispatch = direct::Dispatch {
        fingerprint: json!({
            "bolt11": invoice,
            "max_routing_fee_msat": terms.max_fee_msat,
            "payment_hash": terms.payment_hash,
        }),
        payment_hash: Some(terms.payment_hash.clone()),
        amount_msat: terms.amount_msat,
        max_routing_fee_msat: terms.max_fee_msat,
        recipient: terms.payee.clone(),
    };
    Some((invoice.clone(), dispatch))
}

fn caller(view: &ApprovalView) -> direct::Caller {
    direct::Caller::Client(view.operation.client_id.clone())
}

/// Ends the attempt however its task ends.
struct Attempt(Arc<PairingService>, String);
impl Drop for Attempt {
    fn drop(&mut self) {
        self.0.payment_attempt_over(&self.1);
    }
}

/// Pay what was just approved, exactly as signed. Detached from the request:
/// a client that goes away does not stop a payment half way.
pub(crate) async fn pay(state: &Arc<AppState>, view: &ApprovalView) -> direct::Response {
    let service = state.pairing.clone().ok_or_else(|| ApiError::Internal("pairing is off".into()))?;
    let op_id = view.operation.op_id.clone();
    let attempt = Attempt(Arc::clone(&service), op_id.clone());
    let (invoice, op) = dispatch(view).ok_or_else(|| ApiError::Internal("not a payment".into()))?;
    let caller = caller(view);
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let result = direct::run(
            &state,
            ROUTE,
            caller,
            op_id.clone(),
            || Ok(op),
            // The amount was reserved with the approval, under the pairing
            // lock. What is left to save before the wallet is asked is that
            // it is being asked.
            |_| match service.mark_payment_started(&op_id) {
                Ok(()) => Ok(None),
                Err(e) => Err(ApiError::Internal(format!("not paid, the record could not be saved: {e}"))),
            },
            |op| state.lightning.pay_invoice_with_fee_limit(&invoice, op.max_routing_fee_msat),
        )
        .await;
        drop(attempt);
        look_up(&state, &op_id, true).await;
        result
    })
    .await
    .map_err(|e| ApiError::Internal(format!("payment task ended early: {e}")))?
}

/// Look up an approved payment without a final outcome and write down what is
/// proven. Reads only: nothing is ever sent from here.
pub(crate) async fn settle(state: &Arc<AppState>, op_id: &str) {
    look_up(state, op_id, false).await;
}

/// [`settle`]; `just_tried` right after an attempt of this run ended. Only then
/// does a ledger entry that is gone say that the wallet refused before it sent
/// anything. Later it can also be a ledger that lost it.
async fn look_up(state: &Arc<AppState>, op_id: &str, just_tried: bool) {
    let Some(service) = state.pairing.as_ref() else { return };
    let Some(payment) = service.approved_payment(op_id) else { return };
    if payment.outcome.is_proven() || service.payment_running(op_id) {
        return;
    }
    let mut outcome = proven_outcome(state, &payment, just_tried).await;
    if outcome.is_none() && payment.outcome == PaymentState::Unresolved && given_up(state, &payment).await {
        outcome = Some(PaymentState::Unknown { at: chrono::Utc::now().timestamp() });
    }
    if let Some(outcome) = outcome {
        if let Err(error) = service.resolve_payment_record(op_id, outcome) {
            tracing::warn!(operation_id = %op_id, %error, "approved payment outcome not written; looked up again");
        }
    }
}

/// What is proven. That the wallet has no record of a payment proves nothing
/// by itself: earlier versions sent before they wrote the record, and a stop in
/// between lost it for good. A payment tried now is recorded before it is sent,
/// and one that was recorded but never sent is failed after the next start.
async fn proven_outcome(
    state: &Arc<AppState>,
    payment: &ApprovedPayment,
    just_tried: bool,
) -> Option<PaymentState> {
    let now = chrono::Utc::now().timestamp();
    let view = payment.view();
    let (_, op) = dispatch(&view)?;
    let terms = payment.terms()?;
    match direct::recorded(state, ROUTE, &caller(&view), payment.op_id(), op).await.ok()? {
        None => match direct::terminal_outgoing(state, &terms.payment_hash).await {
            Some(d) if d.status == PaymentStatus::Settled => Some(PaymentState::Settled {
                spent_msat: d.amount_msat.saturating_add(d.fee_msat.unwrap_or(terms.max_fee_msat)),
                at: now,
            }),
            Some(_) => Some(PaymentState::Failed),
            None if wallet_may_hold(state, &terms.payment_hash).await => None,
            None => (just_tried || !payment.started).then_some(PaymentState::Failed),
        },
        Some(direct::Outcome::Settled(body)) => Some(PaymentState::Settled {
            spent_msat: body.amount_msat.saturating_add(body.fee_paid_msat.unwrap_or(terms.max_fee_msat)),
            at: now,
        }),
        Some(direct::Outcome::Failed) => Some(PaymentState::Failed),
        // Entered in the ledger, but the wallet was never asked.
        Some(direct::Outcome::Unknown(_)) if !payment.started => {
            (!wallet_may_hold(state, &terms.payment_hash).await).then_some(PaymentState::Failed)
        }
        Some(direct::Outcome::Unknown(_)) => None,
    }
}

/// Whether to stop waiting for a payment nobody can tell the outcome of: the
/// wallet is ready and does not know it, and it is older than any payment can
/// be held and still count. Never on time alone, and never while the wallet
/// cannot answer.
async fn given_up(state: &Arc<AppState>, payment: &ApprovedPayment) -> bool {
    let Some(terms) = payment.terms() else { return false };
    let old = chrono::Utc::now().timestamp().saturating_sub(terms.invoice_expires_at) > HELD_AT_MOST_SECS;
    old && state.lightning.money_ready().await
        && matches!(
            state.lightning.get_payment_status(&terms.payment_hash).await,
            Err(konsensus_core::traits::lightning::LightningError::PaymentNotFound(_))
        )
}

/// Whether the wallet has an outgoing payment under this hash that is not over,
/// or cannot say.
async fn wallet_may_hold(state: &AppState, payment_hash: &str) -> bool {
    use konsensus_core::traits::lightning::LightningError;
    match state.lightning.get_payment_status(payment_hash).await {
        Ok(details) => details.direction == PaymentDirection::Outgoing,
        Err(LightningError::PaymentNotFound(_)) => false,
        Err(_) => true,
    }
}

/// Every approved payment without a final outcome, looked up once. Run with the
/// message recovery sweep, so a late settlement counts without anybody asking.
pub(crate) async fn settle_all(state: &Arc<AppState>) {
    let Some(service) = state.pairing.as_ref() else { return };
    for op_id in service.payments_to_look_up() {
        settle(state, &op_id).await;
    }
}

/// What became of an approved payment: the body `POST /payments/pay` gives, or
/// `status: failed` when it is proven that nothing was paid, or
/// `status: unknown` when that can no longer be learned.
pub(crate) async fn result(state: &Arc<AppState>, payment: &ApprovedPayment) -> (StatusCode, Value) {
    let view = payment.view();
    let Some((_, op)) = dispatch(&view) else {
        return (StatusCode::OK, Value::Null);
    };
    let mut body = json!({
        "status": direct::STATUS_IN_FLIGHT,
        "request_id": payment.op_id(),
        "payment_hash": op.payment_hash,
        "amount_msat": op.amount_msat,
        "max_routing_fee_msat": op.max_routing_fee_msat,
        "preimage": "",
    });
    if payment.outcome == PaymentState::Unresolved {
        body["unknown_from"] = json!(payment.unknown_from());
    }
    if payment.outcome == PaymentState::Failed {
        body["status"] = "failed".into();
        return (StatusCode::OK, body);
    }
    if matches!(payment.outcome, PaymentState::Unknown { .. }) {
        body["status"] = "unknown".into();
        return (StatusCode::OK, body);
    }
    let hash = op.payment_hash.clone().unwrap_or_default();
    match direct::recorded(state, ROUTE, &caller(&view), payment.op_id(), op).await {
        Ok(Some(direct::Outcome::Settled(body))) => (StatusCode::OK, json!(body)),
        Ok(Some(direct::Outcome::Unknown(open))) => {
            let mut open = json!(open);
            open["unknown_from"] = body["unknown_from"].take();
            (StatusCode::ACCEPTED, open)
        }
        // The ledger lost its entry; the record knows that it settled.
        _ if matches!(payment.outcome, PaymentState::Settled { .. }) => {
            body["status"] = direct::STATUS_SETTLED.into();
            if let Some(details) = direct::terminal_outgoing(state, &hash).await {
                body["preimage"] = details.preimage.unwrap_or_default().into();
            }
            (StatusCode::OK, body)
        }
        _ => (StatusCode::ACCEPTED, body),
    }
}
