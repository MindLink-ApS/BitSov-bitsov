//! Call holds share the pairing ledger's mutex, atomic publication and grant checks.
use super::*;
use crate::spend_budget::{CallSpendStatus, CallSpendTerms, OperationReservationLink};

pub(super) struct PendingMediaClient {
    operation_id: String,
    request_hash: String,
    client: Option<auth::PairingBinding>,
}

impl PairingService {
    pub(crate) fn call_spend_grant(&self, peer: &str, call_id: &str) -> Option<String> {
        let inner = self.lock();
        inner.file.call_spend_grants.get(&format!("{peer}:{call_id}")).cloned().or_else(|| {
            // Also recognize holds admitted before provenance was separate.
            inner.file.grants.iter().find(|g| g.budget.as_ref().is_some_and(|b|
                b.call_reservations.values().any(|c| c.terms.peer == peer && c.terms.call_id == call_id)))
                .map(|g| g.op_id.clone())
        })
    }

    pub(crate) fn call_spend_grant_keys(&self) -> Vec<String> {
        self.lock().file.call_spend_grants.keys().cloned().collect()
    }

    pub(crate) fn call_closing_limits(&self, peer: &str, call_id: &str) -> Option<(u64, u64)> {
        let inner = self.lock();
        inner.file.grants.iter().filter_map(|g| g.budget.as_ref())
            .flat_map(|b| b.call_reservations.values())
            .find(|call| call.terms.peer == peer && call.terms.call_id == call_id)
            .map(|call| (call.terms.closing_allowance_msat(), call.terms.closing_fee_msat))
    }

    pub(crate) fn forget_call_spend_grants(&self, keys: &[String]) -> Result<(), PairingError> {
        if keys.is_empty() { return Ok(()) }
        let mut inner = self.lock();
        let before = inner.file.clone();
        for key in keys { inner.file.call_spend_grants.remove(key); }
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(error);
        }
        Ok(())
    }

    /// Transfer the prepaid allowance to a journaled child of the original
    /// hold. Neither budget nor breaker velocity is reserved a second time.
    pub(crate) fn reserve_call_closing_spend(&self, grant_op_id: &str, peer: &str, call_id: &str, charges: Vec<Charge>,
        link: OperationReservationLink) -> Result<Reservation, BudgetRefusal> {
        let (client, epoch) = {
            let inner = self.lock();
            let grant = inner.file.grants.iter().find(|g| g.op_id == grant_op_id).ok_or(BudgetRefusal::NoGrant)?;
            (grant.client_id.clone(), grant.epoch)
        };
        let [charge] = charges.as_slice() else { return Err(BudgetRefusal::NoGrant) };
        if charge.recipient != peer {
            return Err(BudgetRefusal::NoGrant);
        }
        self.draw_call_spend_for_grant(&client, epoch, peer, call_id, u32::MAX, charge.amount_msat, 0, link, Some(grant_op_id))
    }

    pub(crate) fn prune_call_spend(&self, now: i64) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let before = inner.file.clone();
        for budget in inner.file.grants.iter_mut().filter_map(|g| g.budget.as_mut()) {
            // A hold above what its grant now allows per payment never pays.
            budget.close_holds_over_limit(None);
            budget.prune_call_tombstones(now);
        }
        if inner.file.grants.iter().zip(&before.grants).any(|(a, b)| a.budget != b.budget) {
            if let Err(error) = self.persist(&mut inner.file) {
                inner.file = before;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Before a call draws on its existing hold: if the hold's per-block
    /// ceiling no longer fits its grant (`GrantBudget::check_call_hold`),
    /// close it, releasing what it has not paid, and refuse.
    pub(crate) fn enforce_call_hold_limit(&self, peer: &str, call_id: &str) -> Result<(), BudgetRefusal> {
        let mut inner = self.lock();
        let before = inner.file.clone();
        let mut refused = None;
        for budget in inner.file.grants.iter_mut().filter_map(|g| g.budget.as_mut()) {
            refused = budget.close_holds_over_limit(Some((peer, call_id))).or(refused);
        }
        let Some(refusal) = refused else { return Ok(()) };
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(BudgetRefusal::Ledger(error.undone().to_string()));
        }
        Err(refusal)
    }

    fn call_grant_index(
        &self,
        inner: &Inner,
        client: &str,
        epoch: u64,
    ) -> Result<usize, BudgetRefusal> {
        let now = chrono::Utc::now().timestamp();
        if !inner.file.clients.iter().any(|c| {
            c.client_id == client
                && c.epoch == epoch
                && c.identity_fingerprint == inner.identity_fingerprint
        }) {
            return Err(BudgetRefusal::NoGrant);
        }
        inner
            .file
            .grants
            .iter()
            .position(|g| {
                g.client_id == client
                    && g.epoch == epoch
                    && g.identity_fingerprint == inner.identity_fingerprint
                    && g.is_live(now)
                    && g.scopes.contains(&Scope::Spend)
                    && self.permits_spend_grant(inner, g)
            })
            .ok_or(BudgetRefusal::NoGrant)
    }

    /// With continuity on, the grant of this pairing that holds call
    /// `(peer, call_id)`: live, or ended by expiry or replacement (see
    /// [`SpendGrant::continues_call`]). Draws on it stay inside the hold
    /// pinned at admission; nothing new is reserved through it.
    fn call_hold_grant_index(&self, inner: &Inner, client: &str, epoch: u64, peer: &str, call_id: &str) -> Option<usize> {
        if !self.call_continuity {
            return None;
        }
        let now = chrono::Utc::now().timestamp();
        if !inner.file.clients.iter().any(|c| {
            c.client_id == client && c.epoch == epoch && c.identity_fingerprint == inner.identity_fingerprint
        }) {
            return None;
        }
        inner.file.grants.iter().position(|g| {
            g.client_id == client
                && g.epoch == epoch
                && g.identity_fingerprint == inner.identity_fingerprint
                && (g.is_live(now) || g.continues_call(now))
                && g.scopes.contains(&Scope::Spend)
                && self.permits_spend_grant(inner, g)
                && g.budget.as_ref().is_some_and(|b| {
                    b.call_reservations.values().any(|c| c.terms.peer == peer && c.terms.call_id == call_id)
                })
        })
    }

    /// The capacity is an observed outbound channel bound. Subtract all holds
    /// under the same lock as the grant debit so concurrent calls cannot both
    /// promise the same funds. This is deliberately conservative across routes.
    pub(crate) fn reserve_call_spend(
        &self,
        client: &str,
        epoch: u64,
        terms: CallSpendTerms,
        capacity_msat: u64,
    ) -> Result<Reservation, BudgetRefusal> {
        self.prune_call_spend(chrono::Utc::now().timestamp())
            .map_err(|e| BudgetRefusal::Ledger(e.to_string()))?;
        let mut inner = self.lock();
        if let Some(existing) = self.check_call_hold(&inner, client, epoch, &terms, capacity_msat)? {
            return Ok(existing);
        }
        self.reserve_spend_locked(
            &mut inner,
            client,
            epoch,
            vec![Charge {
                recipient: terms.peer.clone(),
                amount_msat: terms.reserved_msat,
            }],
            ReservationAuthority {
                call: Some(terms),
                ..Default::default()
            },
            || chrono::Utc::now().timestamp(),
        )
    }

    /// Reserve a new call's hold and its offer together. Every check of both
    /// runs before anything is kept: a refusal of either leaves no hold and
    /// no breaker count, only the refusal observation. Both are persisted in
    /// one write. Returns the offer's reservation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_call_with_offer(
        &self,
        client: &str,
        epoch: u64,
        terms: CallSpendTerms,
        capacity_msat: u64,
        offer: Vec<Charge>,
        offer_cap: Option<u64>,
        link: OperationReservationLink,
    ) -> Result<Reservation, BudgetRefusal> {
        self.prune_call_spend(chrono::Utc::now().timestamp())
            .map_err(|e| BudgetRefusal::Ledger(e.to_string()))?;
        let mut inner = self.lock();
        if self.check_call_hold(&inner, client, epoch, &terms, capacity_msat)?.is_some() {
            return Err(BudgetRefusal::Unpriced(
                "call already reserved; send its offer again".into(),
            ));
        }
        let before = inner.file.clone();
        let call_id = terms.call_id.clone();
        let hold = vec![Charge {
            recipient: terms.peer.clone(),
            amount_msat: terms.reserved_msat,
        }];
        let clock = || chrono::Utc::now().timestamp();
        let reserved = self
            .reserve_spend_locked(&mut inner, client, epoch, hold, ReservationAuthority {
                call: Some(terms),
                in_memory: true,
                ..Default::default()
            }, clock)
            .and_then(|_| {
                self.reserve_spend_locked(&mut inner, client, epoch, offer, ReservationAuthority {
                    operation: Some(link),
                    call_offer: Some((call_id.as_str(), offer_cap)),
                    in_memory: true,
                    ..Default::default()
                }, clock)
            });
        let reservation = match reserved {
            Ok(reservation) => reservation,
            Err(refusal) => {
                // Undo the hold and every count it made; keep only what the
                // refusal observed, as a lone refusal would.
                let refused = std::mem::replace(&mut inner.file, before);
                let mut changed = false;
                for (grant, seen) in inner.file.grants.iter_mut().zip(&refused.grants) {
                    if let (Some(budget), Some(seen)) = (grant.budget.as_mut(), seen.budget.as_ref()) {
                        let kept = budget.clone();
                        budget.keep_refusal_observation(seen);
                        changed |= *budget != kept;
                    }
                }
                if changed {
                    if let Err(error) = self.persist(&mut inner.file) {
                        return Err(BudgetRefusal::Ledger(error.to_string()));
                    }
                }
                // The hold that was just undone is not one that has to end.
                return Err(match refusal {
                    BudgetRefusal::BoxLimit { period, held_msat } => {
                        BudgetRefusal::BoxLimit { period, held_msat: held_msat.min(inner.file.unfinished()) }
                    }
                    refusal => refusal,
                });
            }
        };
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(BudgetRefusal::Ledger(error.undone().to_string()));
        }
        // Persistence may have pruned this grant at the expiry boundary.
        let now = chrono::Utc::now().timestamp();
        if !inner.file.grants.iter().any(|g| g.op_id == reservation.op_id && g.is_live(now)) {
            return Err(BudgetRefusal::NoGrant);
        }
        Ok(reservation)
    }

    /// Renew open call `(peer, call_id)`'s hold by `add_minutes` minutes at
    /// its pinned per-block ceiling (`GrantBudget::renew_call`), under the
    /// live grant that holds it: never through a grant that only continues
    /// the call after its window ended, was revoked or replaced. The caller
    /// names the minutes it last saw (`from_minutes`): a hold already renewed
    /// to `from_minutes + add_minutes` is answered as it is, any other change
    /// is refused. The renewed call may cover at most the owner's `[calls]
    /// max_renewed_call_minutes`. The renewed total must stay within the caller's consent
    /// (`max_hold_msat`), the owner's per-call allowance limit and the
    /// outbound liquidity not already promised to holds. One write; a
    /// refusal changes nothing but a breaker refusal observation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn renew_call_spend(&self, client: &str, epoch: u64, peer: &str, call_id: &str, from_minutes: u16,
        add_minutes: u16, max_hold_msat: u64, capacity_msat: u64) -> Result<CallSpendStatus, CallRenewRefusal> {
        self.prune_call_spend(chrono::Utc::now().timestamp())
            .map_err(|e| CallRenewRefusal::Budget(BudgetRefusal::Ledger(e.to_string())))?;
        let mut inner = self.lock();
        let idx = self.call_grant_index(&inner, client, epoch).map_err(CallRenewRefusal::Budget)?;
        let key = format!("{peer}:{call_id}");
        if inner.file.call_spend_grants.get(&key).is_some_and(|grant| *grant != inner.file.grants[idx].op_id) {
            return Err(CallRenewRefusal::Budget(BudgetRefusal::NoGrant));
        }
        let (id, call) = inner.file.grants[idx].budget.as_ref()
            .and_then(|b| b.call_reservations.iter().find(|(_, c)| c.terms.peer == peer && c.terms.call_id == call_id))
            .map(|(id, call)| (id.clone(), call.clone()))
            .ok_or(CallRenewRefusal::Budget(BudgetRefusal::NoGrant))?;
        if call.closed {
            return Err(CallRenewRefusal::Closed);
        }
        let renewed = from_minutes.checked_add(add_minutes);
        if renewed == Some(call.terms.max_call_minutes) && add_minutes > 0 {
            return Ok(call.status());
        }
        if call.terms.max_call_minutes != from_minutes {
            return Err(CallRenewRefusal::Stale { max_call_minutes: call.terms.max_call_minutes });
        }
        let max_minutes = self.max_renewed_call_minutes;
        if renewed.is_none_or(|minutes| minutes > max_minutes) {
            return Err(CallRenewRefusal::TotalCap { max_minutes });
        }
        let ceiling = call.terms.per_block_msat.saturating_add(call.terms.per_block_fee_msat);
        let amount = ceiling.saturating_mul(u64::from(add_minutes));
        let reserved_msat = call.terms.reserved_msat.saturating_add(amount);
        if reserved_msat > max_hold_msat {
            return Err(CallRenewRefusal::AboveConsent { reserved_msat, max_hold_msat });
        }
        let mut terms = call.terms.clone();
        terms.max_call_minutes = renewed.unwrap_or(u16::MAX);
        terms.reserved_msat = reserved_msat;
        Self::check_allowance_call(&inner.file, &self.spend_bounds(), &inner.file.grants[idx], Some(&terms), None, &[])
            .map_err(CallRenewRefusal::Budget)?;
        let held = inner.file.grants.iter().filter_map(|g| g.budget.as_ref())
            .flat_map(|b| b.call_reservations.values())
            .fold(0u64, |sum, call| sum.saturating_add(call.status().remaining_msat));
        let available_msat = capacity_msat.saturating_sub(held);
        if amount > available_msat {
            return Err(CallRenewRefusal::Budget(BudgetRefusal::CallLiquidity { required_msat: amount, available_msat }));
        }
        let before = inner.file.clone();
        let op_id = inner.file.grants[idx].op_id.clone();
        let now = chrono::Utc::now().timestamp();
        // Read before the renewal below counts in it.
        let box_total = self.check_box_total(&inner.file, amount, now);
        let budget = inner.file.grants[idx].budget.as_mut().ok_or(CallRenewRefusal::Budget(BudgetRefusal::NoGrant))?;
        if let Some(refusal) = budget.close_holds_over_limit(Some((peer, call_id))) {
            if let Err(error) = self.persist(&mut inner.file) {
                inner.file = before;
                return Err(CallRenewRefusal::Budget(BudgetRefusal::Ledger(error.undone().to_string())));
            }
            return Err(CallRenewRefusal::Budget(refusal));
        }
        if let Err(refusal) = budget.renew_call(&id, add_minutes, now) {
            if budget.record_breaker_refusal(&refusal, now) {
                if let Err(error) = self.persist(&mut inner.file) {
                    inner.file = before;
                    return Err(CallRenewRefusal::Budget(BudgetRefusal::Ledger(error.undone().to_string())));
                }
            }
            tracing::warn!(client_id = client, grant_op_id = %op_id, reason = refusal.reason(), "call hold renewal refused");
            return Err(CallRenewRefusal::Budget(refusal));
        }
        // The call in all was held to the per-payment limit above; the renewal
        // also stays within the daily and weekly room of a weekly budget, and of
        // the whole box.
        let used =
            |file: &super::PairingFile| file.grants[idx].budget.as_ref().map_or(0, |b| b.used_msat);
        let added = used(&inner.file).saturating_sub(used(&before));
        let within = self.check_window_bounds(&inner.file, &inner.file.grants[idx], 0, added, now).and(box_total);
        if let Err(refusal) = within {
            inner.file = before;
            return Err(CallRenewRefusal::Budget(refusal));
        }
        inner.file.box_spend.reserved(&format!("{id}+{}", terms.max_call_minutes), amount, now);
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(CallRenewRefusal::Budget(BudgetRefusal::Ledger(error.undone().to_string())));
        }
        // The renewal is durable. Report the hold as written: with continuity
        // on, a grant whose window closed during the write is kept, still
        // funding this call, and the renewed minutes stand. Only a grant the
        // write pruned (continuity off) leaves nothing to report.
        let status = inner.file.grants.iter()
            .filter(|g| g.op_id == op_id)
            .filter_map(|g| g.budget.as_ref())
            .find_map(|b| b.call_reservations.get(&id))
            .map(|call| call.status())
            .ok_or(CallRenewRefusal::Budget(BudgetRefusal::NoGrant))?;
        tracing::info!(client_id = client, grant_op_id = %op_id, minutes = status.max_call_minutes, "call hold renewed");
        Ok(status)
    }

    /// Checks before a new hold, under the ledger lock: the grant, the call's
    /// existing hold (returned when identical), liquidity and ledger room.
    fn check_call_hold(
        &self,
        inner: &Inner,
        client: &str,
        epoch: u64,
        terms: &CallSpendTerms,
        capacity_msat: u64,
    ) -> Result<Option<Reservation>, BudgetRefusal> {
        let idx = self.call_grant_index(inner, client, epoch)?;
        let key = format!("{}:{}", terms.peer, terms.call_id);
        if inner.file.call_spend_grants.get(&key).is_some_and(|grant| *grant != inner.file.grants[idx].op_id) {
            return Err(BudgetRefusal::NoGrant);
        }
        if !inner.file.call_spend_grants.contains_key(&key) && inner.file.call_spend_grants.len() >= 4096 {
            return Err(BudgetRefusal::Ledger("call funding ledger is full; wait for call cleanup".into()));
        }
        for (grant_idx, grant) in inner.file.grants.iter().enumerate() {
            if let Some(budget) = &grant.budget {
                for (id, call) in &budget.call_reservations {
                    if call.terms.peer == terms.peer && call.terms.call_id == terms.call_id {
                        if grant_idx != idx || call.closed || call.terms != *terms {
                            return Err(BudgetRefusal::Unpriced(
                                "call already reserved with different authority or terms".into(),
                            ));
                        }
                        return Ok(Some(call_reference(grant, id, &call.terms)));
                    }
                }
            }
        }
        let held = inner
            .file
            .grants
            .iter()
            .filter_map(|g| g.budget.as_ref())
            .flat_map(|b| b.call_reservations.values())
            .fold(0u64, |sum, call| {
                sum.saturating_add(call.status().remaining_msat)
            });
        let available_msat = capacity_msat.saturating_sub(held);
        if terms.reserved_msat > available_msat {
            return Err(BudgetRefusal::CallLiquidity {
                required_msat: terms.reserved_msat,
                available_msat,
            });
        }
        if inner.file.grants[idx]
            .budget
            .as_ref()
            .is_some_and(|b| b.call_reservations.values().filter(|c| !c.closed || !c.draws.is_empty()).count() >= 1024)
        {
            return Err(BudgetRefusal::Ledger(
                "call reservation ledger is full; ask the owner for a new grant".into(),
            ));
        }
        Ok(None)
    }

    /// Reserve a call offer under the call's existing hold: bounded by `cap`,
    /// the caller's consented all-in cap for it, or without one by the hold's
    /// pinned per-block ceiling, and by the owner's per-payment limit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_call_offer_spend(
        &self,
        client: &str,
        epoch: u64,
        charges: Vec<Charge>,
        call_id: &str,
        cap: Option<u64>,
        link: OperationReservationLink,
    ) -> Result<Reservation, BudgetRefusal> {
        let mut inner = self.lock();
        self.reserve_spend_locked(
            &mut inner,
            client,
            epoch,
            charges,
            ReservationAuthority {
                operation: Some(link),
                call_offer: Some((call_id, cap)),
                ..Default::default()
            },
            || chrono::Utc::now().timestamp(),
        )
    }

    /// Transfer a bounded part of a hold to an ordinary recoverable operation.
    /// No reserve_at here: neither budget nor breakers are charged again.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn draw_call_spend(
        &self,
        client: &str,
        epoch: u64,
        peer: &str,
        call_id: &str,
        seq: u32,
        price: u64,
        fee: u64,
        link: OperationReservationLink,
    ) -> Result<Reservation, BudgetRefusal> {
        self.draw_call_spend_for_grant(client, epoch, peer, call_id, seq, price, fee, link, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_call_spend_for_grant(&self, client: &str, epoch: u64, peer: &str, call_id: &str,
        seq: u32, price: u64, fee: u64, link: OperationReservationLink, closing_grant: Option<&str>) -> Result<Reservation, BudgetRefusal> {
        let mut inner = self.lock();
        // With continuity, a draw on an admitted call's existing hold is
        // bounded by that hold, not by the window it was admitted in.
        let (idx, existing_hold) = match self.call_hold_grant_index(&inner, client, epoch, peer, call_id) {
            Some(idx) => (idx, true),
            None => (self.call_grant_index(&inner, client, epoch)?, false),
        };
        if closing_grant.is_some_and(|id| inner.file.grants[idx].op_id != id) { return Err(BudgetRefusal::NoGrant); }
        let before = inner.file.clone();
        let grant = &mut inner.file.grants[idx];
        let budget = grant.budget.as_mut().ok_or(BudgetRefusal::NoGrant)?;
        if budget.is_paused() {
            return Err(BudgetRefusal::GrantPaused);
        }
        if let Some(refusal) = budget.close_holds_over_limit(Some((peer, call_id))) {
            if let Err(error) = self.persist(&mut inner.file) {
                inner.file = before;
                return Err(BudgetRefusal::Ledger(error.undone().to_string()));
            }
            return Err(refusal);
        }
        // A relation envelope's deadline ends new spending for its peer. An
        // admitted call's own hold keeps paying past it, up to its pinned
        // amount and minute limit (checked below), unless revoked.
        if !existing_hold && !budget.envelopes_live(
            std::iter::once(&peer.to_owned()),
            chrono::Utc::now().timestamp(),
        ) {
            return Err(BudgetRefusal::NoGrant);
        }
        let closing_limit = budget.call_debit_limit(peer, crate::spend_budget::CallPayment::Signal);
        if closing_grant.is_some() && price > closing_limit {
            return Err(BudgetRefusal::PerCall { max_msat: closing_limit });
        }
        let (parent, call) = budget
            .call_reservations
            .iter_mut()
            .find(|(_, call)| call.terms.peer == peer && call.terms.call_id == call_id)
            .ok_or_else(|| BudgetRefusal::Unpriced("call has no spend reservation".into()))?;
        if call.closed
            || (closing_grant.is_none() && seq >= u32::from(call.terms.max_call_minutes))
        {
            return Err(BudgetRefusal::Unpriced(
                "call reservation is closed or duration cap reached".into(),
            ));
        }
        if closing_grant.is_none() && (price > call.terms.per_block_msat || fee > call.terms.per_block_fee_msat) {
            return Err(BudgetRefusal::CallPriceChanged);
        }
        if call.paid_sequences.contains(&seq) || call.draws.values().any(|s| *s == seq) {
            return Err(BudgetRefusal::DuplicatePayment);
        }
        let amount = price
            .checked_add(fee)
            .ok_or(BudgetRefusal::CallPriceChanged)?;
        if closing_grant.is_some() && amount > call.terms.closing_allowance_msat() {
            return Err(BudgetRefusal::CallPriceChanged);
        }
        let remaining = budget
            .pending
            .get_mut(parent)
            .and_then(|r| r.get_mut(peer))
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation is not available".into()))?;
        if amount > *remaining {
            return Err(BudgetRefusal::Total {
                remaining_msat: *remaining,
            });
        }
        let id = uuid::Uuid::new_v4().to_string();
        *remaining -= amount;
        call.draws.insert(id.clone(), seq);
        budget
            .pending
            .insert(id.clone(), BTreeMap::from([(peer.into(), amount)]));
        budget.operation_links.insert(id.clone(), link);
        let reservation = Reservation {
            id,
            client_id: client.into(),
            op_id: grant.op_id.clone(),
            charges: vec![Charge {
                recipient: peer.into(),
                amount_msat: amount,
            }],
        };
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(BudgetRefusal::Ledger(error.undone().to_string()));
        }
        Ok(reservation)
    }

    pub(crate) fn close_call_spend(&self, reservation: &Reservation) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let before = inner.file.clone();
        let Some(budget) = inner
            .file
            .grants
            .iter_mut()
            .find(|g| g.op_id == reservation.op_id && g.client_id == reservation.client_id)
            .and_then(|g| g.budget.as_mut())
        else {
            return Ok(());
        };
        if budget
            .call_reservations
            .get(&reservation.id)
            .is_none_or(|call| call.closed)
        {
            return Ok(());
        }
        budget.close_call(&reservation.id);
        if let Err(error) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(error);
        }
        Ok(())
    }

    /// Reconciliation references only. No method here restores spend authority.
    pub(crate) fn call_spend_holds(&self) -> Vec<(Reservation, CallSpendTerms)> {
        let inner = self.lock();
        inner
            .file
            .grants
            .iter()
            .flat_map(|grant| {
                grant.budget.iter().flat_map(move |budget| {
                    budget
                        .call_reservations
                        .iter()
                        .filter(|(_, call)| !call.closed)
                        .map(move |(id, call)| {
                            (call_reference(grant, id, &call.terms), call.terms.clone())
                        })
                })
            })
            .collect()
    }

    pub fn call_spend_status(&self, peer: &str, call_id: &str) -> Option<CallSpendStatus> {
        self.lock()
            .file
            .grants
            .iter()
            .filter_map(|g| g.budget.as_ref())
            .flat_map(|b| b.call_reservations.values())
            .find(|call| call.terms.peer == peer && call.terms.call_id == call_id)
            .map(|call| call.status())
    }

    /// Preserve authenticated authority before dispatch. An ambiguous payment
    /// can settle later in this process, but a restart loses this proof.
    pub(crate) fn remember_call_client(&self, client: Option<&auth::PairingBinding>, peer: &str,
        call_id: &str, operation_id: &str, request_hash: &str) -> Result<(), konsensus_storage::StorageError>
    {
        let mut inner = self.lock();
        let key = (peer.to_owned(), call_id.to_owned());
        if inner.pending_call_media_clients.len() >= konsensus_core::payloads::call::MAX_OPEN_CALLS as usize
            && !inner.pending_call_media_clients.contains_key(&key)
        {
            return Err(konsensus_storage::StorageError::Conversion("call media ownership capacity reached".into()));
        }
        let reserved = inner.pending_call_media_clients.iter().filter(|(key, pending)|
            pending.client.is_some() && !inner.call_media_clients.contains_key(*key)).count();
        let already_reserved = inner.call_media_clients.contains_key(&key)
            || inner.pending_call_media_clients.get(&key).is_some_and(|pending| pending.client.is_some());
        if client.is_some() && !already_reserved
            && inner.call_media_clients.len() + reserved >= konsensus_core::payloads::call::MAX_OPEN_CALLS as usize
        {
            return Err(konsensus_storage::StorageError::Conversion("call media ownership capacity reached".into()));
        }
        inner.pending_call_media_clients.insert(key, PendingMediaClient {
            operation_id: operation_id.into(), request_hash: request_hash.into(), client: client.cloned(),
        });
        Ok(())
    }

    pub(crate) fn commit_call_client(&self, fallback: Option<&auth::PairingBinding>, peer: &str,
        call_id: &str, operation_id: &str, request_hash: &str) -> Result<(), konsensus_storage::StorageError>
    {
        let mut inner = self.lock();
        let key = (peer.to_owned(), call_id.to_owned());
        let client = match inner.pending_call_media_clients.get(&key) {
            Some(pending) if pending.operation_id == operation_id && pending.request_hash == request_hash => pending.client.clone(),
            Some(_) => return Err(konsensus_storage::StorageError::Conversion("call media operation mismatch".into())),
            None => match fallback {
                Some(client) => Some(client.clone()),
                None => return Ok(()),
            },
        };
        if let Some(client) = client {
            if inner.call_media_clients.len() >= konsensus_core::payloads::call::MAX_OPEN_CALLS as usize
                && !inner.call_media_clients.contains_key(&key)
            {
                return Err(konsensus_storage::StorageError::Conversion("call media ownership capacity reached".into()));
            }
            inner.call_media_clients.insert(key, client);
        } else {
            inner.call_media_clients.remove(&key);
        }
        Ok(())
    }

    pub(crate) fn finish_call_client(&self, peer: &str, call_id: &str, operation_id: &str, request_hash: &str) {
        let mut inner = self.lock();
        let key = (peer.to_owned(), call_id.to_owned());
        if inner.pending_call_media_clients.get(&key).is_some_and(|p|
            p.operation_id == operation_id && p.request_hash == request_hash)
        {
            inner.pending_call_media_clients.remove(&key);
        }
    }

    pub(crate) fn call_media_clients(&self) -> Vec<(String, String)> {
        let inner = self.lock();
        inner.call_media_clients.keys().chain(inner.pending_call_media_clients.keys())
            .cloned().collect::<HashSet<_>>().into_iter().collect()
    }

    pub(crate) fn forget_call_client(&self, peer: &str, call_id: &str) {
        let mut inner = self.lock();
        let key = (peer.to_owned(), call_id.to_owned());
        inner.call_media_clients.remove(&key);
        inner.pending_call_media_clients.remove(&key);
    }

    /// Only a committed invite/answer establishes paired media ownership.
    /// Spend holds alone never grant media; all bindings fail closed on restart.
    /// Live token/grant checks and paid call admission are still required.
    pub fn owns_call_media(&self, binding: &auth::PairingBinding, peer: &str, call_id: &str) -> bool {
        if self.lock().call_media_clients.get(&(peer.to_owned(), call_id.to_owned())) != Some(binding) {
            return false;
        }
        self.call_spend_status(peer, call_id).is_none() || self.owns_call_spend(binding, peer, call_id)
    }

    pub(crate) fn owns_call_spend(&self, binding: &auth::PairingBinding, peer: &str, call_id: &str) -> bool {
        self.lock()
            .file
            .grants
            .iter()
            .filter(|g| g.client_id == binding.client_id && g.epoch == binding.epoch
                && g.identity_fingerprint == binding.fingerprint)
            .filter_map(|g| g.budget.as_ref())
            .flat_map(|b| b.call_reservations.values())
            .any(|call| call.terms.peer == peer && call.terms.call_id == call_id)
    }
}

impl PairingService {
    /// Whether `binding` may keep the media of call `(peer, call_id)` without
    /// holding `spend`: live-call continuity is on, and an open hold for that
    /// call is funded by a grant of this exact pairing that is live or ended
    /// by expiry or replacement. Never after a revocation, an epoch bump, a
    /// pairing removal or an identity change.
    pub fn call_hold_live(&self, binding: &auth::PairingBinding, peer: &str, call_id: &str) -> bool {
        if !self.call_continuity {
            return false;
        }
        let inner = self.lock();
        if inner.identity_fingerprint != binding.fingerprint {
            return false;
        }
        self.call_hold_grant_index(&inner, &binding.client_id, binding.epoch, peer, call_id)
            .and_then(|idx| inner.file.grants[idx].budget.as_ref())
            .is_some_and(|b| b.call_reservations.values()
                .any(|c| c.terms.peer == peer && c.terms.call_id == call_id && !c.closed))
    }
}

#[cfg(feature = "test-support")]
impl PairingService {
    /// Test hook: reserve a call's hold as an admitted paid invite does.
    pub fn reserve_call_hold_for_test(&self, client: &str, epoch: u64, terms: CallSpendTerms,
        capacity_msat: u64) -> Result<Reservation, BudgetRefusal> {
        self.reserve_call_spend(client, epoch, terms, capacity_msat)
    }

    /// Test hook: end every recipient envelope of `client_id`'s relation
    /// grants one second ago, as if the clock had run past them.
    pub fn end_recipient_windows_for_test(&self, client_id: &str) {
        let mut inner = self.lock_without_cleanup();
        let now = chrono::Utc::now().timestamp();
        for grant in inner.file.grants.iter_mut().filter(|g| g.client_id == client_id) {
            if let Some(budget) = grant.budget.as_mut() {
                for deadline in budget.recipient_expires_at.values_mut() {
                    *deadline = now - 1;
                }
            }
        }
    }

    /// Test hook: end every spend window of `client_id` one second ago,
    /// keeping its length, as if the clock had run past it.
    pub fn end_spend_windows_for_test(&self, client_id: &str) {
        let mut inner = self.lock_without_cleanup();
        let now = chrono::Utc::now().timestamp();
        for grant in inner.file.grants.iter_mut().filter(|g| g.client_id == client_id) {
            let length = grant.expires_at - grant.granted_at;
            grant.expires_at = now - 1;
            grant.granted_at = grant.expires_at - length;
        }
    }
}

fn call_reference(grant: &SpendGrant, id: &str, terms: &CallSpendTerms) -> Reservation {
    Reservation {
        id: id.into(),
        client_id: grant.client_id.clone(),
        op_id: grant.op_id.clone(),
        charges: vec![Charge {
            recipient: terms.peer.clone(),
            amount_msat: terms.reserved_msat,
        }],
    }
}

/// Why a call's hold was not renewed. Nothing was reserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallRenewRefusal {
    /// A budget, breaker, grant or liquidity limit refused it.
    Budget(BudgetRefusal),
    /// The hold is closed: the call is over.
    Closed,
    /// The hold's minutes are not the ones the caller saw.
    Stale { max_call_minutes: u16 },
    /// The renewed call would pass the owner's `[calls]
    /// max_renewed_call_minutes`.
    TotalCap { max_minutes: u16 },
    /// The renewed hold would pass what the caller agreed to.
    AboveConsent { reserved_msat: u64, max_hold_msat: u64 },
}
