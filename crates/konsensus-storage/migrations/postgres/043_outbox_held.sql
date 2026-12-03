-- Sender-held delivery ("deliver when reachable"): `held` (sealed, unpaid,
-- waiting for the recipient), terminal unpaid `expired_unpaid`, and the held
-- deadline `held_until` in unix ms.
ALTER TABLE outbox_operations DROP CONSTRAINT outbox_operations_state_check;
ALTER TABLE outbox_operations ADD CONSTRAINT outbox_operations_state_check
CHECK (state IN ('prepared','paying','paid','sent','acked','released','payment_unknown','rejected_retryable','failed_paid','abandoned','held','expired_unpaid'));
ALTER TABLE outbox_operations ADD COLUMN held_until BIGINT;
DROP INDEX outbox_operations_retention;
CREATE INDEX outbox_operations_retention ON outbox_operations(updated_at)
WHERE accounting_pending = FALSE AND recovery_compacted = FALSE AND state IN ('acked', 'failed_paid', 'released', 'abandoned', 'expired_unpaid');
CREATE INDEX outbox_operations_held ON outbox_operations(recipient, held_until) WHERE state = 'held';
