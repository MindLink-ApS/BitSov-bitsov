//! Payments a budget still holds money for and that name no record. Earlier versions
//! did not write down which row of the payment ledger a reservation was for, and files,
//! rooms and shared content keep no row at all. Nobody could tell such a budget how the
//! payment ended, and what it held would be taken from the box's total for good.
use super::{PairingError, PairingService};
use crate::spend_budget::{Charge, OperationReservationLink, Reservation};

pub(crate) struct Unlinked {
    pub reservation: Reservation,
    /// What `/payments/pay` and `/payments/keysend` wrote down beside it: the
    /// `request:` ids and `hash:`es of this payment, or of every payment this budget
    /// made.
    pub payment_ids: Vec<String>,
}

impl PairingService {
    pub(crate) fn unlinked_reservations(&self) -> Vec<Unlinked> {
        let inner = self.lock();
        let mut found = Vec::new();
        for grant in &inner.file.grants {
            let Some(budget) = &grant.budget else { continue };
            for (id, held) in &budget.pending {
                // A call has its own end, and its minutes name their operation.
                if budget.operation_links.contains_key(id) || budget.call_reservations.contains_key(id) {
                    continue;
                }
                let own = inner.file.allowances.get(&grant.client_id).and_then(|a| a.payment_ids_in_flight.get(id));
                found.push(Unlinked {
                    reservation: Reservation {
                        id: id.clone(),
                        client_id: grant.client_id.clone(),
                        op_id: grant.op_id.clone(),
                        charges: held
                            .iter()
                            .map(|(recipient, amount_msat)| Charge { recipient: recipient.clone(), amount_msat: *amount_msat })
                            .collect(),
                    },
                    payment_ids: own.cloned().unwrap_or_else(|| budget.payment_ids.iter().cloned().collect()),
                });
            }
        }
        found
    }

    /// Write down which record `reservation` is for. Nothing else of it changes.
    pub(crate) fn link_reservation(&self, reservation: &Reservation, link: OperationReservationLink) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let budget = inner.file.grants.iter_mut().filter_map(|g| g.budget.as_mut()).find(|b| b.pending.contains_key(&reservation.id));
        let Some(budget) = budget.filter(|b| !b.operation_links.contains_key(&reservation.id)) else { return Ok(()) };
        budget.operation_links.insert(reservation.id.clone(), link);
        self.persist(&mut inner.file).inspect_err(|error| {
            if !matches!(error, PairingError::MaybeSaved(_)) {
                for budget in inner.file.grants.iter_mut().filter_map(|g| g.budget.as_mut()) {
                    budget.operation_links.remove(&reservation.id);
                }
            }
        })
    }

    /// The block height at which each of these was first seen: `height` if that is now.
    pub(crate) fn first_seen(&self, ids: &[String], height: u64) -> Result<Vec<u64>, PairingError> {
        let mut inner = self.lock();
        let before = inner.file.box_spend.unnamed.clone();
        let seen = ids.iter().map(|id| *inner.file.box_spend.unnamed.entry(id.clone()).or_insert(height)).collect();
        if inner.file.box_spend.unnamed != before {
            if let Err(error) = self.persist(&mut inner.file) {
                if !matches!(error, PairingError::MaybeSaved(_)) {
                    inner.file.box_spend.unnamed = before;
                }
                return Err(error);
            }
        }
        Ok(seen)
    }
}
