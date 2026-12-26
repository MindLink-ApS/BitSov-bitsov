//! API error types — maps internal errors to HTTP responses.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;

/// A fixed log-only classification, never part of the HTTP headers or body.
#[derive(Clone, Copy)]
pub(crate) struct RefusalReason(pub &'static str);

pub(crate) fn refusal_response(response: impl IntoResponse, reason: &'static str) -> Response {
    let mut response = response.into_response();
    response.extensions_mut().insert(RefusalReason(reason));
    response
}

/// API errors — converted to appropriate HTTP status codes.
#[derive(Debug, Error)]
pub enum ApiError {
    /// Unlocked process has no live owner signer.
    #[error("box locked")]
    BoxLocked,
    /// Another scanner retired this provisional enrollment.
    #[error("pairing invalid: contested")]
    PairingContested,
    #[error("{source}")]
    /// `settled_msat` is the stored settled amount, reported as is; `paid` is
    /// proven from the amounts (see `operations::paid_proven`), never from the
    /// state name: a free send can end `failed_paid`. `None` proves nothing.
    Operation { source: Box<ApiError>, operation_id: String, state: String, payment_hash: Option<String>, retry_allowed: bool, settled_msat: i64, paid: Option<bool> },
    #[error("{0}")]
    OperationConflict(&'static str),
    #[error("Lightning is offline or synchronizing; retry when money_ready is true")]
    NotReady,
    /// The local chain tip could not be read, is height 0, or is older than
    /// the network's bound. `not_ready` with reason `chain_unavailable`.
    #[error("the chain source has no current tip (unreachable, height 0 or stale); retry when it is current")]
    ChainNotReady,
    #[error("recipient is not ready to receive payments: {reason}")]
    PeerNotReady { reason: &'static str },

    #[error("{source}")]
    RoutingFee { source: Box<ApiError>, max_routing_fee_msat: u64 },
    /// `source`'s response plus a stable machine `reason`, for clients that
    /// must not parse the English message. Status and `code` are unchanged.
    #[error("{source}")]
    Reasoned { source: Box<ApiError>, reason: &'static str },
    /// `source`'s response plus what earlier tries of the same operation already
    /// paid, all-in, and the total cap that covers those and this try.
    #[error("{source}")]
    AlreadyPaid { source: Box<ApiError>, already_paid_msat: u64, required_msat: Option<u64> },
    /// The backend positively refused the operation before any dispatch.
    #[error("not dispatched: {0}")]
    NotDispatched(String),
    #[error("recipient backend does not support stateless first-contact quotes")]
    StatelessQuoteUnsupported,

    #[error("price cap exceeded: {0}")]
    PriceCapExceeded(String),

    /// A paired client's budget grant refused the debit (G1). Nothing was
    /// reserved and no invoice was requested or paid.
    #[error("budget exceeded: {0}")]
    BudgetExceeded(crate::spend_budget::BudgetRefusal),

    /// A dispatch may have happened, but no terminal payment evidence is available.
    #[error("payment outcome unknown: {0}")]
    PaymentUnresolved(String),
    /// Payment settled, but an envelope proof could not be constructed.
    #[error("payment settled but proof unavailable: {reason}")]
    PaymentProofUnavailable { amount_msat: u64, reason: String },

    /// Resource not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Bad request (invalid input).
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Conflict (resource state prevents operation).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Authentication failed.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated, but the token does not carry the scope this operation needs.
    ///
    /// Distinct from [`ApiError::Unauthorized`] on purpose (#72): the caller proved who
    /// it is and simply may not do this. Answering 401 would invite a client to
    /// re-authenticate in a loop for authority its issuer can never grant. Mirrors the
    /// 403 that `ScopedAuth` returns, for the cases where the required scope depends on
    /// the request body and cannot be stated in the extractor.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Payment gate rejected the message.
    #[error("payment required: {0}")]
    PaymentRequired(String),

    /// Storage error.
    #[error("storage error: {0}")]
    Storage(String),

    /// Transport error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Lightning error.
    #[error("lightning error: {0}")]
    Lightning(String),

    /// Internal error.
    #[error("internal error: {0}")]
    Internal(String),

    /// Rate limit exceeded.
    #[error("too many requests: {0}")]
    TooManyRequests(String),
}

/// JSON error response body.
#[derive(Serialize)]
struct ErrorBody {
    error: String,
    code: u16,
}

/// `reason` of a send refused because the session state could not be saved.
pub const SESSION_SAVE_FAILED: &str = "session_save_failed";
/// `reason` of a send refused because its session cannot send yet.
pub(crate) const SESSION_HANDOVER: &str = "session_handover";
/// A final refusal the store refused because the operation's payment is
/// still in flight or unresolved: 409 with `code` and `reason` both this,
/// never the session-handover 409 (`not_dispatched`, `session_handover`).
pub const PAYMENT_IN_FLIGHT: &str = "payment_in_flight";

/// `reason` of a revoke, removal or other end of authority that is in force on
/// the box but may not be saved: a restart could bring back what it ended, so
/// run it again.
pub const NOT_SAVED: &str = "not_saved";

/// `reason` of a change whose new store was put in place but whose write did
/// not finish: it may have been saved and may survive a restart, so check the
/// box's state before running it again.
pub const MAYBE_SAVED: &str = "maybe_saved";

impl ApiError {
    /// An E2EE encrypt failed. When only the save failed, its ciphertext was withheld
    /// and no payment was started for it. That says nothing about a whole operation:
    /// callers that have already paid (an admission) keep their own accounting.
    pub fn from_encrypt_failure(error: konsensus_crypto::SessionError, otherwise: impl FnOnce(konsensus_crypto::SessionError) -> ApiError) -> ApiError {
        match error {
            konsensus_crypto::SessionError::NotPersisted => ApiError::NotDispatched(
                "the session state could not be saved, so this was not sent or paid for".into(),
            )
            .with_reason(SESSION_SAVE_FAILED),
            konsensus_crypto::SessionError::HandoverPending => ApiError::NotDispatched(
                "session recovery handover is pending; retry shortly".into(),
            ).with_reason("session_handover"),
            // The peer started this session and its first message under it is
            // still on the way: the ratchet cannot send yet.
            konsensus_crypto::SessionError::Ratchet(konsensus_crypto::RatchetError::NotInitialized) => {
                crate::session_setup::refusal()
            }
            other => otherwise(other),
        }
    }

    pub(crate) fn with_routing_fee(self, max_routing_fee_msat: u64) -> Self {
        Self::RoutingFee { source: Box::new(self), max_routing_fee_msat }
    }
    pub(crate) fn with_reason(self, reason: &'static str) -> Self {
        Self::Reasoned { source: Box::new(self), reason }
    }
    /// Whether this is a send refused because its session state could not be saved.
    pub(crate) fn is_session_save_failure(&self) -> bool {
        matches!(self, Self::Reasoned { reason, .. } if *reason == SESSION_SAVE_FAILED)
    }
    /// A send refused, unpaid by this attempt, because its session cannot send
    /// yet; under any routing-fee or operation wrapper.
    pub(crate) fn is_session_refusal(&self) -> bool {
        match self {
            Self::RoutingFee { source, .. } | Self::AlreadyPaid { source, .. } | Self::Operation { source, .. } => source.is_session_refusal(),
            Self::Reasoned { source, reason } => (*reason == SESSION_HANDOVER
                && matches!(source.without_reason(), Self::NotDispatched(_))) || source.is_session_refusal(),
            _ => false,
        }
    }
    /// The payment outcome under any routing-fee, reason or operation
    /// wrapper, for classifying what moved: `PaymentUnresolved` (unknown),
    /// `PaymentProofUnavailable` (settled), or anything else (not paid).
    pub(crate) fn payment_state(&self) -> &Self {
        match self {
            Self::RoutingFee { source, .. } | Self::Reasoned { source, .. }
            | Self::AlreadyPaid { source, .. } | Self::Operation { source, .. } => {
                source.payment_state()
            }
            other => other,
        }
    }
    /// The error a `reason`, or what was already paid, was added to.
    pub(crate) fn without_reason(&self) -> &Self {
        match self { Self::Reasoned { source, .. } | Self::AlreadyPaid { source, .. } => source.without_reason(), other => other }
    }
    pub(crate) fn response_parts(&self) -> (StatusCode, serde_json::Value) {
        if let Self::Operation { source, operation_id, state, payment_hash, retry_allowed, settled_msat, paid } = self {
            let (status, mut body) = source.response_parts();
            body["operation_id"] = operation_id.clone().into(); body["state"] = state.clone().into();
            body["payment_hash"] = serde_json::json!(payment_hash);
            body["accepted"] = false.into(); body["retry_allowed"] = (*retry_allowed).into();
            // A negative stored amount (no writer makes one) is shown as 0, never as
            // a negative balance; `paid` is then null.
            body["settled_msat"] = (*settled_msat).max(0).into(); body["paid"] = serde_json::json!(paid);
            return (status, body);
        }
        if let Self::OperationConflict(code) = self {
            return (StatusCode::CONFLICT, serde_json::json!({"error": code, "code": code}));
        }
        if let Self::PeerNotReady { reason } = self {
            return (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({
                "error": self.to_string(), "code": "peer_not_ready",
                "reason": reason, "retry_allowed": true
            }));
        }
        if matches!(self, Self::NotReady) {
            return (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({
                "error": self.to_string(), "code": "not_ready", "money_ready": false
            }));
        }
        if matches!(self, Self::ChainNotReady) {
            return (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({
                "error": self.to_string(), "code": "not_ready",
                "reason": CHAIN_UNAVAILABLE, "retry_allowed": true
            }));
        }
        if let Self::RoutingFee { source, max_routing_fee_msat } = self {
            let (status, mut body) = source.response_parts();
            body["max_routing_fee_msat"] = (*max_routing_fee_msat).into();
            return (status, body);
        }
        if let Self::AlreadyPaid { source, already_paid_msat, required_msat } = self {
            let (status, mut body) = source.response_parts();
            body["already_paid_msat"] = (*already_paid_msat).into();
            if let Some(required) = required_msat { body["required_msat"] = (*required).into(); }
            return (status, body);
        }
        if let Self::Reasoned { source, reason } = self {
            let (status, mut body) = source.response_parts();
            body["reason"] = (*reason).into();
            // An operation states its own below; a file or RSVP has none.
            if self.is_session_refusal() { body["retry_allowed"] = true.into(); }
            return (status, body);
        }
        if let Self::NotDispatched(reason) = self {
            if reason == "disk_low" {
                return (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({
                    "error": "Insufficient free disk space for new paid work or channel opens",
                    "code": "disk_low", "retry_allowed": true
                }));
            }
            if reason == konsensus_core::traits::lightning::CHANNEL_CAPACITY_EXCEEDED
                || reason == konsensus_core::traits::lightning::TOTAL_CHANNEL_CAPACITY_EXCEEDED
            {
                return (
                    StatusCode::FORBIDDEN,
                    serde_json::json!({
                        "error": "Channel open refused by the active capacity ceiling. Check channel_safety in owner status.",
                        "code": reason, "retry_allowed": false
                    }),
                );
            }
            if reason == konsensus_core::traits::lightning::HUB_ONLY_WHILE_LOCKABLE {
                return (
                    StatusCode::FORBIDDEN,
                    serde_json::json!({
                        "error": "The active hub-only policy limits new channels to configured hubs/LSPs. While this node is locked or offline its channels are unmonitored; this policy still requires trust in those counterparties.",
                        "code": reason, "retry_allowed": false
                    }),
                );
            }
            return (StatusCode::BAD_REQUEST, serde_json::json!({
                "error": reason, "code": "not_dispatched"
            }));
        }
        if matches!(self, ApiError::StatelessQuoteUnsupported) {
            return (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({
                "error": self.to_string(), "code": "stateless_quote_unsupported"
            }));
        }
        if let ApiError::PriceCapExceeded(message) = &self {
            return (StatusCode::CONFLICT, serde_json::json!({
                "error": message, "code": "price_cap_exceeded"
            }));
        }
        if let ApiError::PaymentProofUnavailable { amount_msat, reason } = &self {
            return (StatusCode::BAD_GATEWAY, serde_json::json!({
                "error": reason, "code": "payment_settled_send_incomplete", "amount_msat": amount_msat
            }));
        }
        if let ApiError::BudgetExceeded(refusal) = &self {
            if matches!(
                refusal,
                crate::spend_budget::BudgetRefusal::PerCall { .. }
                    | crate::spend_budget::BudgetRefusal::MessagingGrant
            )
            {
                tracing::info!(reason = refusal.reason(), "grant spend refused");
            }
            let remaining = match refusal {
                crate::spend_budget::BudgetRefusal::Total { remaining_msat }
                | crate::spend_budget::BudgetRefusal::Recipient { remaining_msat, .. } => {
                    Some(*remaining_msat)
                }
                _ => None,
            };
            let mut body = serde_json::json!({
                "error": refusal.to_string(),
                "code": "budget_exceeded",
                "reason": refusal.reason(),
                "remaining_msat": remaining,
            });
            if let crate::spend_budget::BudgetRefusal::BoxLimit { held_msat, .. } = refusal {
                body["held_msat"] = (*held_msat).into();
            }
            return (StatusCode::CONFLICT, body);
        }
        if matches!(self, ApiError::BoxLocked) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error":"box locked","code":503,"kind":"box_locked"}),
            );
        }
        if matches!(self, ApiError::PairingContested) {
            return (
                StatusCode::FORBIDDEN,
                serde_json::json!({"error":self.to_string(),"code":403,"kind":"contested"}),
            );
        }
        let (status, message) = match &self {
            ApiError::BoxLocked
            | ApiError::PairingContested
            | ApiError::Operation { .. }
            | ApiError::OperationConflict(_)
            | ApiError::NotReady
            | ApiError::ChainNotReady
            | ApiError::PeerNotReady { .. }
            | ApiError::RoutingFee { .. }
            | ApiError::Reasoned { .. }
            | ApiError::AlreadyPaid { .. }
            | ApiError::NotDispatched(_)
            | ApiError::PriceCapExceeded(_)
            | ApiError::BudgetExceeded(_)
            | ApiError::StatelessQuoteUnsupported => unreachable!(),
            ApiError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            ApiError::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
            ApiError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg.clone()),
            ApiError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg.clone()),
            ApiError::PaymentRequired(msg) => (StatusCode::PAYMENT_REQUIRED, msg.clone()),
            ApiError::Storage(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg.clone()),
            ApiError::Transport(msg) => (StatusCode::BAD_GATEWAY, msg.clone()),
            ApiError::PaymentUnresolved(msg) => (StatusCode::BAD_GATEWAY, msg.clone()),
            ApiError::PaymentProofUnavailable { reason, .. } => (StatusCode::BAD_GATEWAY, reason.clone()),
            ApiError::Lightning(msg) => (StatusCode::BAD_GATEWAY, msg.clone()),
            ApiError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg.clone()),
            ApiError::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg.clone()),
        };

        let body = ErrorBody {
            error: message,
            code: status.as_u16(),
        };

        (status, serde_json::to_value(body).expect("error body serializes"))
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, body) = self.response_parts();
        (status, Json(body)).into_response()
    }
}

/// Check before parsing payment details, consuming grants, or issuing invoices.
pub(crate) async fn require_money_ready(state: &crate::state::AppState) -> Result<(), ApiError> {
    if state.lightning.money_ready().await { Ok(()) } else { Err(ApiError::NotReady) }
}

/// The local chain tip a price, a signed card or a payment is checked against.
/// A failed read (or a zero tip) is refused as `not_ready` with reason
/// `chain_unavailable`, before anything is paid or signed: no caller goes on
/// with height 0 in its place.
pub(crate) async fn chain_tip(state: &crate::state::AppState) -> Result<u64, ApiError> {
    chain_tip_of(state.chain.as_ref()).await
}

/// Evidence that this send read a usable chain tip. Only [`observe_tip`]
/// makes one, and every function that dispatches a peer payment takes one:
/// a path that never read a usable tip cannot pay.
/// Deliberately neither `Clone` nor `Copy`: the evidence cannot be duplicated.
#[derive(Debug)]
pub(crate) struct ObservedTip {
    height: u64,
    observed_at: tokio::time::Instant,
}

// Compile-time check that `ObservedTip` is not `Clone` (so not `Copy`): if it
// were, both impls below would apply and the item path would be ambiguous.
const _: () = {
    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}
    let _ = <ObservedTip as AmbiguousIfClone<_>>::some_item;
};

impl ObservedTip {
    pub(crate) fn height(&self) -> u64 {
        self.height
    }

    /// Reuse a send's observation for at most 30 seconds, including any wait
    /// for its recipient. A longer preparation needs another usable tip.
    pub(crate) async fn recheck(&self, state: &crate::state::AppState) -> Result<(), ApiError> {
        if self.observed_at.elapsed() >= std::time::Duration::from_secs(30) {
            chain_tip(state).await?;
        }
        Ok(())
    }
}

/// Read the tip for a payment about to be dispatched ([`chain_tip`]).
pub(crate) async fn observe_tip(state: &crate::state::AppState) -> Result<ObservedTip, ApiError> {
    let observed_at = tokio::time::Instant::now();
    chain_tip(state).await.map(|height| ObservedTip { height, observed_at })
}

/// [`chain_tip`] for a caller holding only the chain source.
pub(crate) async fn chain_tip_of(
    chain: &dyn konsensus_core::traits::chain::ChainProvider,
) -> Result<u64, ApiError> {
    match chain.get_block_height().await {
        Ok(height) if height > 0 => Ok(height),
        Ok(_) => {
            tracing::warn!("not_ready: chain tip is height zero");
            Err(ApiError::ChainNotReady)
        }
        Err(error) => {
            tracing::warn!(%error, "not_ready: chain tip unavailable");
            Err(ApiError::ChainNotReady)
        }
    }
}

/// Machine reason of [`ApiError::ChainNotReady`].
pub(crate) const CHAIN_UNAVAILABLE: &str = "chain_unavailable";

/// A pricing failure: a chain-aware engine without a usable tip is the typed
/// chain readiness refusal; anything else is `other(error)`.
pub(crate) fn pricing_error_or(
    error: konsensus_core::traits::pricing::PricingError,
    other: impl FnOnce(konsensus_core::traits::pricing::PricingError) -> ApiError,
) -> ApiError {
    match error {
        konsensus_core::traits::pricing::PricingError::ChainUnavailable(_) => ApiError::ChainNotReady,
        error => other(error),
    }
}

/// [`pricing_error_or`] with the usual internal `pricing error: …`.
pub(crate) fn pricing_error(error: konsensus_core::traits::pricing::PricingError) -> ApiError {
    pricing_error_or(error, |e| ApiError::Internal(format!("pricing error: {e}")))
}

impl From<konsensus_core::traits::lightning::LightningError> for ApiError {
    fn from(error: konsensus_core::traits::lightning::LightningError) -> Self {
        match error {
            konsensus_core::traits::lightning::LightningError::NotReady => Self::NotReady,
            // Preserve positive non-dispatch evidence for every generic caller.
            // Unclassified failures must remain ambiguous, regardless of their text.
            konsensus_core::traits::lightning::LightningError::PaymentNotDispatched(reason) => {
                Self::NotDispatched(reason)
            }
            other => Self::Lightning(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse the JSON body from an ApiError response.
    async fn error_body(err: ApiError) -> (StatusCode, serde_json::Value) {
        let resp = err.into_response();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn reasoned_price_cap_keeps_status_and_code_and_adds_only_reason() {
        let (status, body) = error_body(ApiError::PriceCapExceeded("capped".into()).with_reason("readmission_required")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, serde_json::json!({"error": "capped", "code": "price_cap_exceeded", "reason": "readmission_required"}));
        let (status, body) = error_body(ApiError::PriceCapExceeded("capped".into())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, serde_json::json!({"error": "capped", "code": "price_cap_exceeded"}), "other producers unchanged");
    }

    #[tokio::test]
    async fn lightning_conversion_preserves_only_proven_non_dispatch() {
        use konsensus_core::traits::lightning::LightningError;
        let (status, body) = error_body(ApiError::from(
            LightningError::PaymentNotDispatched("fee ceiling exceeded".into()),
        )).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "not_dispatched");
        assert_eq!(body["error"], "fee ceiling exceeded");
        assert!(body.get("max_routing_fee_msat").is_none());
        for error in [
            LightningError::Connection("response lost".into()),
            LightningError::Backend("not dispatched (untrusted backend text)".into()),
            LightningError::PaymentFailed("failed".into()),
        ] {
            let (status, body) = error_body(ApiError::from(error)).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert_eq!(body["code"], 502);
        }
        let (status, body) = error_body(ApiError::from(LightningError::NotReady)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "not_ready");
    }

    #[tokio::test]
    async fn not_dispatched_keeps_400_and_code_when_wrapped_with_routing_fee() {
        for ceiling in [0, 5_000] {
            let (status, body) = error_body(
                ApiError::NotDispatched("announce_unavailable".into()).with_routing_fee(ceiling),
            ).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["code"], "not_dispatched");
            assert_eq!(body["error"], "announce_unavailable");
            assert_eq!(body["max_routing_fee_msat"], ceiling);
        }
    }

    #[tokio::test]
    async fn disk_refusal_is_retryable_and_preserves_non_dispatch() {
        let (status, body) = error_body(ApiError::from(
            konsensus_core::traits::lightning::LightningError::PaymentNotDispatched("disk_low".into()),
        )).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "disk_low");
        assert_eq!(body["retry_allowed"], true);
    }

    #[tokio::test]
    async fn channel_capacity_refusals_have_distinct_owner_actionable_codes() {
        for code in [
            "CHANNEL_CAPACITY_EXCEEDED",
            "TOTAL_CHANNEL_CAPACITY_EXCEEDED",
        ] {
            let (status, body) = error_body(ApiError::from(
                konsensus_core::traits::lightning::LightningError::PaymentNotDispatched(
                    code.into(),
                ),
            ))
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body["code"], code);
            assert_eq!(body["retry_allowed"], false);
        }
    }

    #[tokio::test]
    async fn hub_only_refusal_is_forbidden_and_not_retryable() {
        use konsensus_core::traits::lightning::{LightningError, HUB_ONLY_WHILE_LOCKABLE};
        let (status, body) = error_body(ApiError::from(
            LightningError::PaymentNotDispatched(HUB_ONLY_WHILE_LOCKABLE.into()),
        )).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], HUB_ONLY_WHILE_LOCKABLE);
        assert_eq!(body["retry_allowed"], false);
        assert!(body["error"].as_str().unwrap().contains("hub-only"));
    }

    #[tokio::test]
    async fn not_found_returns_404() {
        let (status, json) = error_body(ApiError::NotFound("room not found".into())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
        assert_eq!(json["error"], "room not found");
    }

    #[tokio::test]
    async fn bad_request_returns_400() {
        let (status, json) = error_body(ApiError::BadRequest("invalid input".into())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["code"], 400);
        assert_eq!(json["error"], "invalid input");
    }

    #[tokio::test]
    async fn unauthorized_returns_401() {
        let (status, json) = error_body(ApiError::Unauthorized("bad token".into())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(json["code"], 401);
    }

    #[tokio::test]
    async fn conflict_returns_409() {
        let (status, json) = error_body(ApiError::Conflict("already accepted".into())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json["code"], 409);
        assert_eq!(json["error"], "already accepted");
    }

    #[tokio::test]
    async fn payment_required_returns_402() {
        let (status, json) = error_body(ApiError::PaymentRequired("insufficient".into())).await;
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(json["code"], 402);
    }

    #[tokio::test]
    async fn storage_error_returns_500() {
        let (status, json) = error_body(ApiError::Storage("db failed".into())).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json["code"], 500);
    }

    #[tokio::test]
    async fn transport_error_returns_502() {
        let (status, json) = error_body(ApiError::Transport("peer unreachable".into())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(json["code"], 502);
    }

    #[tokio::test]
    async fn lightning_error_returns_502() {
        let (status, json) = error_body(ApiError::Lightning("lnbits down".into())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(json["code"], 502);
    }

    #[tokio::test]
    async fn internal_error_returns_500() {
        let (status, json) = error_body(ApiError::Internal("unexpected".into())).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json["code"], 500);
    }

    #[test]
    fn error_display_messages() {
        assert_eq!(
            ApiError::NotFound("x".into()).to_string(),
            "not found: x"
        );
        assert_eq!(
            ApiError::BadRequest("y".into()).to_string(),
            "bad request: y"
        );
        assert_eq!(
            ApiError::Conflict("c".into()).to_string(),
            "conflict: c"
        );
        assert_eq!(
            ApiError::Unauthorized("z".into()).to_string(),
            "unauthorized: z"
        );
        assert_eq!(
            ApiError::PaymentRequired("p".into()).to_string(),
            "payment required: p"
        );
        assert_eq!(
            ApiError::Storage("s".into()).to_string(),
            "storage error: s"
        );
        assert_eq!(
            ApiError::Transport("t".into()).to_string(),
            "transport error: t"
        );
        assert_eq!(
            ApiError::Lightning("l".into()).to_string(),
            "lightning error: l"
        );
        assert_eq!(
            ApiError::Internal("i".into()).to_string(),
            "internal error: i"
        );
    }

    #[tokio::test]
    async fn error_body_has_correct_json_structure() {
        let (_, json) = error_body(ApiError::NotFound("test".into())).await;
        // Should have exactly "error" and "code" fields
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert!(obj.contains_key("error"));
        assert!(obj.contains_key("code"));
    }

    #[tokio::test]
    async fn empty_error_message_still_valid() {
        let (status, json) = error_body(ApiError::NotFound(String::new())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["error"], "");
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn unicode_error_message_preserved() {
        let msg = "unicod\u{00e9} err\u{00f6}r m\u{00e8}ssage";
        let (_, json) = error_body(ApiError::BadRequest(msg.into())).await;
        assert_eq!(json["error"], msg);
    }
}

#[cfg(test)]
mod payment_in_flight_tests {
    use super::*;

    /// The write-guard 409 and the session-handover 409 are told apart by
    /// both `code` and `reason`, so a client never books one as the other.
    #[test]
    fn a_payment_in_flight_conflict_is_distinguishable_from_a_handover_conflict() {
        let handover = ApiError::Conflict("the existing payment is retained while the E2EE session recovers; retry this operation".into())
            .with_reason("session_handover");
        let in_flight = ApiError::OperationConflict(PAYMENT_IN_FLIGHT).with_reason(PAYMENT_IN_FLIGHT);
        let (hs, hb) = handover.response_parts();
        let (fs, fb) = in_flight.response_parts();
        assert_eq!((hs, fs), (StatusCode::CONFLICT, StatusCode::CONFLICT));
        assert_eq!((fb["code"].as_str(), fb["reason"].as_str()), (Some("payment_in_flight"), Some("payment_in_flight")), "{fb}");
        assert_eq!(hb["reason"].as_str(), Some("session_handover"), "{hb}");
        assert_ne!(hb["code"], fb["code"], "{hb} vs {fb}");
        assert_ne!(hb["reason"], fb["reason"], "{hb} vs {fb}");
    }
}
