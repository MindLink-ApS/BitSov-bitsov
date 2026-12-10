//! Counts of this node's own invoice payments decided by the contact's payee
//! binding. Fixed reasons only, no peer or invoice data; volatile, reset on
//! restart.

use serde::Serialize;

/// Why an invoice from a contact was refused before anything was paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvoicePayeeRefusal {
    /// No identity-signed binding of the payee key (and the compatibility
    /// switch is off).
    Missing,
    /// A binding was sent but its signature does not verify for the contact.
    Invalid,
    /// The invoice was answered by a connection other than the contact's.
    Carrier,
    /// The invoice pays a key other than the contact's bound key.
    Mismatch,
}

/// Since-start counts, as `GET /api/v1/membrane` shows them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InvoicePayeeCounts {
    /// Refused: no payee binding.
    pub missing: u64,
    /// Refused: the binding's signature does not verify.
    pub invalid: u64,
    /// Refused: answered by another connection than the contact's.
    pub carrier: u64,
    /// Refused: the payee is not the contact's bound key.
    pub mismatch: u64,
    /// Paid with no binding because `[payments] allow_unbound_invoice_payee` is on.
    pub unbound_paid: u64,
}

impl InvoicePayeeCounts {
    pub(super) fn refused(&mut self, reason: InvoicePayeeRefusal) {
        let count = match reason {
            InvoicePayeeRefusal::Missing => &mut self.missing,
            InvoicePayeeRefusal::Invalid => &mut self.invalid,
            InvoicePayeeRefusal::Carrier => &mut self.carrier,
            InvoicePayeeRefusal::Mismatch => &mut self.mismatch,
        };
        *count = count.saturating_add(1);
    }

    pub(super) fn unbound_paid(&mut self) {
        self.unbound_paid = self.unbound_paid.saturating_add(1);
    }
}
