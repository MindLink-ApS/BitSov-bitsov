// BitSov patch, see BITSOV-PATCH.md, "Outbound record before send".

//! An outbound Lightning payment is recorded first and sent second.
//!
//! Upstream sends first. A stop between the two loses the record of a payment that is on its way,
//! and a payment that ends before the record is written stays `Pending` for good: LDK's end event
//! only updates a record that exists.

use lightning::ln::channelmanager::{PaymentId, RecentPaymentDetails};

use crate::error::Error;
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::payment::store::{PaymentDetails, PaymentDirection, PaymentStatus};
use crate::types::PaymentStore;

/// Why LDK did not take a payment. In every case nothing was sent by this call.
pub(crate) enum NotSent {
	/// LDK still holds an earlier try under this id.
	Duplicate,
	/// The payment could not be started, for example because no route was found.
	Failed,
	/// The request itself is invalid; the record of an earlier try is put back.
	Invalid(Error),
}

/// Record `payment` as pending, then `send` it. Refuses an id that is pending or succeeded. If the
/// record cannot be written nothing is sent.
pub(crate) fn record_then_send(
	store: &PaymentStore, logger: &Logger, mut payment: PaymentDetails,
	send: impl FnOnce() -> Result<(), NotSent>,
) -> Result<PaymentId, Error> {
	debug_assert_eq!(payment.status, PaymentStatus::Pending);
	debug_assert_eq!(payment.direction, PaymentDirection::Outbound);
	payment.recorded_before_send = true;
	let id = payment.id;
	let earlier = store.claim(payment.clone(), |stored| match stored.status {
		PaymentStatus::Pending | PaymentStatus::Succeeded => {
			log_error!(logger, "Payment error: must not send duplicate payments.");
			Err(Error::DuplicatePayment)
		},
		PaymentStatus::Failed => Ok(()),
	})?;

	// From here on an end event may change the record at any time, so every change below is made
	// only if the record is still the one written above.
	match send() {
		Ok(()) => Ok(id),
		Err(NotSent::Duplicate) => {
			// LDK's events for the earlier try settle this record. It may have ended before,
			// without a record, so its absence at the next start would prove nothing.
			let unmarked = PaymentDetails { recorded_before_send: false, ..payment.clone() };
			store.replace_if_unchanged(&payment, Some(unmarked))?;
			Err(Error::DuplicatePayment)
		},
		Err(NotSent::Failed) => {
			store.replace_if_unchanged(&payment, Some(failed(&payment)))?;
			Err(Error::PaymentSendingFailed)
		},
		Err(NotSent::Invalid(error)) => {
			store.replace_if_unchanged(&payment, earlier)?;
			Err(error)
		},
	}
}

/// Pending payments recorded before their send that LDK does not know, given what it lists right
/// after it was read from disk. An end event waiting to be handled may still settle them, so handle
/// those before [`settle_not_in_flight`].
///
/// LDK lists every payment that can still move money: a payment in a channel that was closed, or
/// that is newer than the saved channel manager, is put back into the list from the channel
/// monitor until its end event was handled.
pub(crate) fn not_in_flight(
	store: &PaymentStore, listed: &[RecentPaymentDetails],
) -> Vec<PaymentDetails> {
	let known = |id: PaymentId| {
		listed.iter().any(|payment| match payment {
			RecentPaymentDetails::AwaitingInvoice { payment_id }
			| RecentPaymentDetails::Pending { payment_id, .. }
			| RecentPaymentDetails::Fulfilled { payment_id, .. }
			| RecentPaymentDetails::Abandoned { payment_id, .. } => *payment_id == id,
		})
	};
	store.list_filter(|payment| {
		payment.recorded_before_send
			&& payment.direction == PaymentDirection::Outbound
			&& payment.status == PaymentStatus::Pending
			&& !known(payment.id)
	})
}

/// Set each of these payments to failed, unless its record changed meanwhile. A write that fails
/// leaves the payment pending for the next start.
pub(crate) fn settle_not_in_flight(
	store: &PaymentStore, logger: &Logger, payments: Vec<PaymentDetails>,
) {
	for payment in payments {
		match store.replace_if_unchanged(&payment, Some(failed(&payment))) {
			Ok(true) => {
				log_info!(
					logger,
					"Payment {} is not in flight: it was never sent, or failed before the last stop.",
					payment.id
				);
			},
			Ok(false) => {},
			Err(e) => {
				log_error!(logger, "Failed to settle payment {}: {}", payment.id, e);
			},
		}
	}
}

fn failed(payment: &PaymentDetails) -> PaymentDetails {
	let fresh = PaymentDetails::new(
		payment.id,
		payment.kind.clone(),
		payment.amount_msat,
		None,
		payment.direction,
		PaymentStatus::Failed,
	);
	PaymentDetails { recorded_before_send: payment.recorded_before_send, ..fresh }
}
