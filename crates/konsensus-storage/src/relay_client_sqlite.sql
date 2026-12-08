CREATE TABLE IF NOT EXISTS relay_client_operations (
    operation_id TEXT NOT NULL PRIMARY KEY,
    recipient TEXT NOT NULL,
    kind BIGINT NOT NULL,
    request_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('prepared','paying','paid','sent','acked','released','payment_unknown','rejected_retryable','failed_paid','abandoned','held','expired_unpaid','deposited','paid_not_confirmed')),
    payment_hash TEXT,
    admission_payment_hash TEXT,
    message_id TEXT,
    settled_msat BIGINT NOT NULL,
    readmission_msat BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    last_sent_at BIGINT,
    attempts BIGINT NOT NULL,
    last_error TEXT,
    version BIGINT NOT NULL,
    recovery BLOB NOT NULL,
    accounting_pending BOOLEAN NOT NULL DEFAULT TRUE,
    recovery_compacted BOOLEAN NOT NULL DEFAULT FALSE,
    held_until BIGINT
);
CREATE INDEX IF NOT EXISTS relay_client_operations_message ON relay_client_operations(message_id, recipient);
CREATE INDEX IF NOT EXISTS relay_client_operations_state ON relay_client_operations(state);
CREATE INDEX IF NOT EXISTS relay_client_operations_recovery ON relay_client_operations(created_at)
WHERE accounting_pending = TRUE OR state IN ('paying', 'payment_unknown', 'paid', 'sent', 'rejected_retryable');
DROP INDEX IF EXISTS relay_client_operations_retention;
CREATE INDEX IF NOT EXISTS relay_client_operations_retention_v2 ON relay_client_operations(updated_at)
WHERE accounting_pending = FALSE AND recovery_compacted = FALSE AND state IN ('acked', 'failed_paid', 'released', 'abandoned', 'expired_unpaid', 'paid_not_confirmed');
CREATE TABLE IF NOT EXISTS relay_client_unconfirmed (operation_id TEXT PRIMARY KEY NOT NULL);
CREATE TRIGGER IF NOT EXISTS relay_client_unconfirmed_count AFTER UPDATE OF state ON relay_client_operations
WHEN NEW.state = 'paid_not_confirmed'
BEGIN
    INSERT OR IGNORE INTO relay_client_unconfirmed(operation_id) VALUES(NEW.operation_id);
END;

CREATE TABLE IF NOT EXISTS relay_client_control_budget (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    refused_over_cap_count BIGINT NOT NULL DEFAULT 0
);
INSERT INTO relay_client_control_budget(id) VALUES(1) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS relay_client_control_spend (
    operation_id TEXT PRIMARY KEY NOT NULL,
    amount_msat BIGINT NOT NULL CHECK (amount_msat >= 0),
    reserved_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS relay_client_control_spend_time ON relay_client_control_spend(reserved_at);

CREATE TRIGGER IF NOT EXISTS relay_client_control_settled AFTER UPDATE OF settled_msat ON relay_client_operations
WHEN OLD.settled_msat <= 0 AND NEW.settled_msat > 0
BEGIN
    UPDATE relay_client_control_spend SET reserved_at = MAX(reserved_at, NEW.updated_at)
    WHERE operation_id = NEW.operation_id;
END;
