//! Capped all-in debit amounts: decide once, then pay exactly the checked snapshot.
use std::collections::HashMap;
use crate::error::ApiError;

pub const CAPABILITY: &str = "paid_send_caps_v1";

/// The most one recipient is paid, all-in, when the owner's key gives no
/// `max_total_msat`: what a first contact may cost at most. It covers the whole
/// action: the message and any admission their node asks for again.
pub const UNCAPPED_RECIPIENT_MAX_MSAT: u64 = crate::spend_budget::FIRST_CONTACT_MAX_MSAT;

/// A capped single-recipient chat pays a reconnect's re-admission when the
/// contact's fresh signed quote (admission + message + both routing ceilings)
/// fits the cap and any grant. A cap that does not fit is refused before any
/// payment with 409 `price_cap_exceeded`, `reason: readmission_required`; the
/// quote it fetched is then served by `POST /messages/first-contact/quote` on
/// the same connection, so the same operation can be sent again under it.
pub const QUOTED_READMISSION_CAPABILITY: &str = "quoted_readmission_v1";
pub const ROOM_CAPABILITY: &str = "room_terminal_outcomes_v1";

/// A call block refused because the direct channel its zero fee relies on no
/// longer carries it. Terminal for the call: it ends and its hold is released.
pub const CALL_DIRECT_CHANNEL_LOST: &str = "call_direct_channel_lost";

/// A call's hold pins a per-block ceiling above what its grant now allows per
/// payment. Terminal for the call: its hold is closed and nothing more is paid.
pub const CALL_ABOVE_PAYMENT_LIMIT: &str = "call_above_payment_limit";

/// A call-bound hangup whose recipient answered that the call is no longer
/// live there. Terminal: nothing was paid, and the call is ended here too.
pub const CALL_ENDED: &str = "call_ended";

/// A call-bound hangup whose recipient did not answer its invoice request.
/// Terminal: nothing was paid, and the call is ended here.
pub const CALL_HANGUP_UNANSWERED: &str = "call_hangup_unanswered";

pub fn payable(price: u64) -> u64 { if price == 0 { 0 } else { price.max(1000) } }

pub fn check(amount: u64, cap: Option<u64>) -> Result<(), ApiError> {
    if cap.is_some_and(|max| amount > max) {
        return Err(ApiError::PriceCapExceeded(format!("required {amount} msat exceeds the confirmed cap")));
    }
    Ok(())
}

pub fn check_room(prices: &[(konsensus_core::NodeId, u64)], total: Option<u64>, per: Option<&HashMap<String, u64>>) -> Result<(), ApiError> {
    if per.is_some_and(|caps| caps.len() != prices.len()) {
        return Err(ApiError::PriceCapExceeded("room membership changed; refresh the quote".into()));
    }
    let mut sum = 0u64;
    for (peer, amount) in prices {
        sum = sum.checked_add(*amount).ok_or_else(|| ApiError::PriceCapExceeded("room total overflow".into()))?;
        if let Some(per) = per {
            let cap = per.get(&peer.to_hex()).ok_or_else(|| ApiError::PriceCapExceeded("room membership changed or recipient cap missing".into()))?;
            check(*amount, Some(*cap))?;
        }
    }
    check(sum, total)
}

/// One authorization covers both first-contact acts. Never reserve/debit them
/// as separate calls: G1 per-call limits apply to this aggregate.
pub fn first_contact_total(admission: u64, message: u64, cap: Option<u64>) -> Result<u64, ApiError> {
    let total = admission.checked_add(message).ok_or_else(|| ApiError::PriceCapExceeded("first-contact total overflow".into()))?;
    check(total, cap)?;
    Ok(total)
}

/// Snapshot principal plus the policy-approved routing fee before any dispatch.
pub fn all_in(state: &crate::state::AppState, principal: u64, caller: Option<u64>) -> Result<u64, ApiError> {
    let fee = state.lightning.routing_fee_policy().ceiling(principal, caller);
    principal.checked_add(fee).ok_or_else(|| ApiError::PriceCapExceeded(format!("all-in amount overflow; max_routing_fee_msat={fee}")))
}
/// Whether `peer`'s Lightning node is the counterparty of an active channel
/// whose known outbound capacity carries each of `principals` in one hop. They
/// are paid one after another over that channel, so their sum must fit. An
/// unknown key or capacity, nothing to pay, or a failed channel listing answer
/// false, keeping the ordinary routing ceiling.
pub async fn direct_channel(state: &crate::state::AppState, peer: &konsensus_core::types::NodeId, principals: &[u64]) -> bool {
    let Some(total) = principals.iter().try_fold(0u64, |sum, p| sum.checked_add(payable(*p))) else { return false };
    if total == 0 { return false; }
    let Some(crate::state::PeerLightningKey::Verified(key)) =
        state.peer_ln_pubkeys.lock().await.get(peer).cloned()
    else {
        return false;
    };
    state.lightning.list_channels().await.is_ok_and(|channels| channels.iter().any(|c| {
        c.active && c.is_channel_ready != Some(false) && c.peer_pubkey.eq_ignore_ascii_case(&key)
            && c.outbound_capacity_msat.is_some_and(|cap| cap >= total)
    }))
}
pub fn check_payment(state: &crate::state::AppState, principal: u64, caller: Option<u64>, cap: Option<u64>) -> Result<u64, ApiError> {
    let total = all_in(state, principal, caller)?;
    let fee = total - principal;
    if cap.is_some_and(|cap| total > cap) {
        return Err(ApiError::PriceCapExceeded(format!("required {total} msat including max_routing_fee_msat={fee} exceeds the confirmed cap")).with_routing_fee(fee));
    }
    Ok(total)
}

/// [`check_payment`] where the owner's key may leave the cap out: the price is the
/// other node's own word, so without a cap [`UNCAPPED_RECIPIENT_MAX_MSAT`] holds.
pub fn check_owner_payment(
    state: &crate::state::AppState,
    principal: u64,
    caller: Option<u64>,
    cap: Option<u64>,
) -> Result<u64, ApiError> {
    check_owner_payment_after(state, principal, caller, cap, 0)
}

/// [`check_owner_payment`] for a retry of an action that already paid `spent`
/// msat all-in: both together stay within the cap, or the bound without one.
pub fn check_owner_payment_after(
    state: &crate::state::AppState,
    principal: u64,
    caller: Option<u64>,
    cap: Option<u64>,
    spent: u64,
) -> Result<u64, ApiError> {
    let total = check_payment_after(state, principal, caller, cap, spent)?;
    if cap.is_none() && total > 0 && spent.saturating_add(total) > UNCAPPED_RECIPIENT_MAX_MSAT {
        return Err(over_cap_after(spent, Some(total), format!(
            "their node asks {total} msat including the routing fee, more than is left of the {UNCAPPED_RECIPIENT_MAX_MSAT} msat paid without max_total_msat; nothing more was paid. Send max_total_msat to accept it."
        )).with_reason("total_cap_required"));
    }
    Ok(total)
}

/// [`check_payment`] for a retry of an action that already paid `spent` msat
/// all-in: `cap` covers that too.
pub fn check_payment_after(
    state: &crate::state::AppState,
    principal: u64,
    caller: Option<u64>,
    cap: Option<u64>,
    spent: u64,
) -> Result<u64, ApiError> {
    let total = all_in(state, principal, caller)?;
    match cap {
        Some(cap) if spent > 0 && total > 0 && spent.saturating_add(total) > cap => {
            Err(over_cap_after(spent, Some(total), format!(
                "their node asks {total} msat including the routing fee, more than is left of max_total_msat={cap}; nothing more was paid."
            )).with_routing_fee(total - principal))
        }
        _ => check_payment(state, principal, caller, cap),
    }
}

/// A refusal on a cap, unpaid by this try. When earlier tries of the same action
/// paid `spent` msat it names that and, with what this try `asks`, the total
/// needed: a retry never gets fresh money.
pub(crate) fn over_cap_after(spent: u64, asks: Option<u64>, text: String) -> ApiError {
    if spent == 0 {
        return ApiError::PriceCapExceeded(text);
    }
    let required = asks.map(|asks| spent.saturating_add(asks));
    let needed = required.map_or_else(
        || "max_total_msat must cover that too".to_string(),
        |total| format!("a max_total_msat of {total} msat covers both"),
    );
    ApiError::AlreadyPaid {
        source: Box::new(ApiError::PriceCapExceeded(format!(
            "{text} {spent} msat with fees is already paid for this message; {needed}."
        ))),
        already_paid_msat: spent,
        required_msat: required,
    }
}

#[cfg(test)]
mod first_contact_tests {
    use super::*;
    #[test]
    fn admission_and_message_share_one_cap() {
        assert_eq!(first_contact_total(2000, 2000, Some(4000)).unwrap(), 4000);
        assert!(matches!(first_contact_total(2000, 2000, Some(3999)), Err(ApiError::PriceCapExceeded(_))));
        assert!(first_contact_total(u64::MAX, 1, None).is_err());
        assert_eq!(first_contact_total(2000, 0, Some(2000)).unwrap(), 2000);
    }
}
