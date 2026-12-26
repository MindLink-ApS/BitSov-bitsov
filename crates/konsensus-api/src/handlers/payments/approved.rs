//! Paying the one invoice an owner device approved (`pay_invoice` in owner
//! approvals), and telling what became of it.
//!
//! The approval is used up, and the payment recorded, before anything here
//! runs (see `pairing::approved_payment`). The payment itself goes through the
//! same ledger as `POST /payments/pay`, under the approval's operation id: it
//! is dispatched at most once, and only that ledger and the wallet decide its
//! outcome.
use super::{direct, invoice_terms, once::Payer, MAX_BOLT11_LEN};
use crate::error::ApiError;
use crate::pairing::approval::{ApprovalRequest, ApprovalView};
use crate::pairing::approved_payment::{
    blocks_left, route_ends_at, ApprovedPayment, PaymentState, PaymentTerms, ALREADY_MADE, COUNTS_AT_MOST_SECS, INVOICE_USED, INVOICE_EXPIRED, LIMIT_PER_PAYMENT, UNRESOLVED,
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
    // Or another record of the box, though the wallet does not.
    super::once::check(state, &payment_hash).await?;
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

/// The key of an approved payment in the ledger.
fn ledger_key(view: &ApprovalView) -> String {
    caller(view).key(ROUTE, &view.operation.op_id)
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
        // Kept with the mark below. Without one, the first height seen later
        // takes its place.
        let height = height(&state).await;
        let result = direct::run(
            &state,
            ROUTE,
            caller,
            op_id.clone(),
            || Ok(op),
            // The amount was reserved with the approval, under the pairing
            // lock. What is left to save before the wallet is asked is that
            // it is being asked.
            |_, _| match service.mark_payment_started(&op_id, height) {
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
    // Asked before the wallet is, so that its one answer serves for both.
    let given_up = payment.outcome == PaymentState::Unresolved && given_up(state, service, &payment).await;
    let (mut outcome, not_known) = proven_outcome(state, &payment, just_tried).await;
    if outcome.is_none() && given_up && not_known {
        outcome = Some(PaymentState::Unknown { at: chrono::Utc::now().timestamp() });
    }
    if let Some(outcome) = outcome {
        if let Err(error) = service.resolve_payment_record(op_id, outcome) {
            tracing::warn!(operation_id = %op_id, %error, "approved payment outcome not written; looked up again");
        }
    }
}

/// What is proven, and whether the wallet answered that it does not know the
/// payment. That the wallet has no record of a payment proves nothing
/// by itself: earlier versions sent before they wrote the record, and a stop in
/// between lost it for good. A payment tried now is recorded before it is sent,
/// and one that was recorded but never sent is failed after the next start.
async fn proven_outcome(
    state: &Arc<AppState>,
    payment: &ApprovedPayment,
    just_tried: bool,
) -> (Option<PaymentState>, bool) {
    let view = payment.view();
    let (Some((_, op)), Some(terms)) = (dispatch(&view), payment.terms()) else {
        return (None, false);
    };
    let settled = |amount_msat: u64, fee_msat: Option<u64>| PaymentState::Settled {
        spent_msat: amount_msat.saturating_add(fee_msat.unwrap_or(terms.max_fee_msat)),
        at: chrono::Utc::now().timestamp(),
    };
    let recorded = direct::recorded(state, ROUTE, &caller(&view), payment.op_id(), op).await;
    match &recorded {
        Ok(Some(direct::Outcome::Settled(body))) => return (Some(settled(body.amount_msat, body.fee_paid_msat)), false),
        Ok(Some(direct::Outcome::Failed)) => return (Some(PaymentState::Failed), false),
        Ok(Some(direct::Outcome::Unknown(_)) | None) => {}
        // Damaged, perhaps for good. The wallet is asked all the same.
        Err(error) => tracing::warn!(operation_id = %payment.op_id(), %error, "ledger entry of an approved payment not read"),
    }
    let key = ledger_key(&view);
    // Refused because another payment of the invoice came first. The wallet was not
    // asked for this one: what it says of the invoice is of the other.
    if !payment.started && super::once::is_claimed_by_another(state, &terms.payment_hash, Payer::Direct(&key)).await {
        return (Some(PaymentState::Failed), false);
    }
    // No final ledger entry: the wallet may know more.
    match ask_wallet(state, &terms.payment_hash, &key).await {
        WalletSays::Over(d) if d.status == PaymentStatus::Settled => (Some(settled(d.amount_msat, d.fee_msat)), false),
        WalletSays::Over(_) => (Some(PaymentState::Failed), false),
        WalletSays::Open | WalletSays::Nothing => (None, false),
        // Never asked, or refused just now before anything was sent.
        WalletSays::NotKnown => {
            let never_sent = !payment.started || (just_tried && matches!(recorded, Ok(None)));
            (never_sent.then_some(PaymentState::Failed), true)
        }
    }
}

/// Whether to stop waiting for a payment if the wallet does not know it: see
/// [`is_over`].
async fn given_up(state: &Arc<AppState>, service: &PairingService, payment: &ApprovedPayment) -> bool {
    let Some(height) = height(state).await else { return false };
    let Some(sent_height) = payment.sent_height else {
        if let Err(error) = service.note_sent_height(payment.op_id(), height) {
            tracing::warn!(operation_id = %payment.op_id(), %error, "block height of a payment not written");
        }
        return false;
    };
    is_over(state, sent_height, height).await
}

/// Whether a payment that was sent at `sent_height` is over at `height`, however
/// it ended, and the wallet is ready to say what it knows of it: so many blocks
/// have passed that nothing of it can be held any more, and so much time by their
/// timestamps that it would count for no limit. Never on the box's clock, never
/// without a height and the times of those blocks, and never while the wallet
/// cannot answer.
pub(super) async fn is_over(state: &AppState, sent_height: u64, height: u64) -> bool {
    if blocks_left(sent_height, height) > 0 {
        return false;
    }
    let (times, chain, route_ends_at) = (&state.message_runtime.block_times, &state.chain, route_ends_at(sent_height));
    let Some(newest) = times.read(chain, height).await else { return false };
    let passed = |route_ended: i64, newest: i64| newest.saturating_sub(route_ended) >= COUNTS_AT_MOST_SECS;
    if !times.read(chain, route_ends_at).await.is_some_and(|route_ended| passed(route_ended, newest)) {
        return false;
    }
    // Block 1,008 was read long ago, perhaps, and may have been replaced since,
    // or a source may have said something odd once: the same block has to be
    // there when it is asked for again. So has the newest one.
    let Some(route_ended) = times.read_again(chain, route_ends_at).await else { return false };
    let Some(newest) = times.read_again(chain, height).await else { return false };
    passed(route_ended, newest) && state.lightning.money_ready().await
}

/// The block height, or none if it is not known within a second. Read the way
/// the status screens do: an app polls its open payment, and a read that it
/// cancels by going away starts over each time and can close the chain source
/// for the wallet too (`shown_height`). Without a height a payment waits.
pub(super) async fn height(state: &AppState) -> Option<u64> {
    let shown = state.message_runtime.shown_height.read(&state.chain).await;
    shown.map(|(height, _)| height).filter(|height| *height > 0)
}

/// About when an open payment could end as unknown by the rule of [`given_up`],
/// at ten minutes for each block to come. Unix seconds, for a person to read;
/// nothing is decided by it.
pub(crate) async fn unknown_from(state: &AppState, payment: &ApprovedPayment) -> Option<i64> {
    let height = height(state).await?;
    let now = chrono::Utc::now().timestamp();
    let in_blocks = |blocks: u64| Some(now.saturating_add(i64::try_from(blocks).ok()?.saturating_mul(600)));
    let route_ends_at = payment.route_ends_at(height);
    let route_ends = match route_ends_at.checked_sub(height) {
        Some(blocks) if blocks > 0 => in_blocks(blocks)?,
        _ => state.message_runtime.block_times.read(&state.chain, route_ends_at).await?,
    };
    Some(in_blocks(payment.blocks_left(height))?.max(route_ends.saturating_add(COUNTS_AT_MOST_SECS)))
}

/// How long the wallet may take to say what it knows of one payment.
const WALLET_ANSWER: std::time::Duration = std::time::Duration::from_secs(15);

/// What the wallet knows of an outgoing payment.
enum WalletSays {
    /// Settled or failed: an outcome.
    Over(konsensus_core::traits::lightning::PaymentDetails),
    /// On its way.
    Open,
    NotKnown,
    /// No answer, or none that says.
    Nothing,
}

async fn ask_wallet(state: &AppState, payment_hash: &str, key: &str) -> WalletSays {
    use konsensus_core::traits::lightning::LightningError;
    let answer = tokio::time::timeout(WALLET_ANSWER, super::once::status_or_unclear(state, payment_hash, Some(Payer::Direct(key))));
    match answer.await {
        Ok(Ok((details, _))) if details.direction != PaymentDirection::Outgoing => WalletSays::NotKnown,
        // Nobody can tell: it ends as unknown like one the wallet has lost.
        Ok(Ok((_, true))) => WalletSays::NotKnown,
        Ok(Ok((details, false))) => match details.status {
            PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired => WalletSays::Over(details),
            PaymentStatus::Pending | PaymentStatus::InFlight => WalletSays::Open,
        },
        Ok(Err(LightningError::PaymentNotFound(_))) => WalletSays::NotKnown,
        Ok(Err(_)) | Err(_) => WalletSays::Nothing,
    }
}

/// How long anybody waits for a pass over the payments, and how long a pass
/// starts new look-ups. More than the wallet has for one answer.
const PASS: std::time::Duration = std::time::Duration::from_secs(20);

/// Look up approved payments without a proven outcome, and direct payments a
/// budget still holds money for, and wait at most [`PASS`] for it. Run with the message recovery sweep, so a late settlement counts
/// without anybody asking. Unknown ones stay on record for a month or longer,
/// and a wallet can take its time for each. So they take turns: one after the
/// other, never two passes at once, and a pass goes on where the last one
/// stopped.
pub(crate) async fn settle_all(state: &Arc<AppState>) {
    let _ = tokio::time::timeout(PASS, settle_in_turn(state, None)).await;
}

/// Before a new payment is asked for: the one that holds it back first, then the
/// others as in [`settle_all`], and for no longer than that in all.
pub(crate) async fn settle_before_asking(state: &Arc<AppState>) {
    let _ = tokio::time::timeout(PASS, async {
        let open = state.pairing.as_ref().and_then(|service| service.open_payment());
        let open = open.map(|payment| payment.op_id().to_owned());
        if let Some(op_id) = open.clone() {
            let state = Arc::clone(state);
            let _ = tokio::spawn(async move { settle(&state, &op_id).await }).await;
        }
        settle_in_turn(state, open).await;
    })
    .await;
}

/// One pass. It is a task of its own: whoever waits for it may stop waiting, but
/// a look-up that has begun is never cut off, so what the wallet answered is
/// always written down.
async fn settle_in_turn(state: &Arc<AppState>, already: Option<String>) {
    let mut last = Arc::clone(&state.message_runtime.payment_look_ups).lock_owned().await;
    let state = Arc::clone(state);
    let pass = tokio::spawn(async move {
        let Some(service) = state.pairing.as_ref() else { return };
        let begun = tokio::time::Instant::now();
        direct::link_old_payments(&state, service).await;
        direct::let_go_of_unnamed(&state, service).await;
        let mut op_ids = service.payments_to_look_up();
        op_ids.extend(direct::to_settle(&state, service));
        if let Some(turn) = last.as_ref().and_then(|last| op_ids.iter().position(|id| id == last)) {
            op_ids.rotate_left(turn + 1);
        }
        for op_id in op_ids.into_iter().filter(|id| already.as_ref() != Some(id)) {
            if begun.elapsed() >= PASS {
                return;
            }
            if direct::is_metered_key(&op_id) {
                direct::settle(&state, &op_id).await;
            } else {
                settle(&state, &op_id).await;
            }
            *last = Some(op_id);
        }
    });
    let _ = pass.await;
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
        body["unknown_from"] = json!(unknown_from(state, payment).await);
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
        Ok(Some(direct::Outcome::Unknown(open))) if payment.outcome == PaymentState::Unresolved => {
            let mut open = json!(open);
            open["unknown_from"] = body["unknown_from"].take();
            (StatusCode::ACCEPTED, open)
        }
        // The ledger has no final entry; the record knows that it settled.
        _ if matches!(payment.outcome, PaymentState::Settled { .. }) => {
            body["status"] = direct::STATUS_SETTLED.into();
            if let Some(details) = direct::terminal_outgoing(state, &hash, &ledger_key(&view)).await {
                body["preimage"] = details.preimage.unwrap_or_default().into();
            }
            (StatusCode::OK, body)
        }
        _ => (StatusCode::ACCEPTED, body),
    }
}
