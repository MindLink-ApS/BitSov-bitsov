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
    recovery BYTEA NOT NULL,
    accounting_pending BOOLEAN NOT NULL DEFAULT TRUE,
    recovery_compacted BOOLEAN NOT NULL DEFAULT FALSE,
    held_until BIGINT
);
CREATE INDEX IF NOT EXISTS relay_client_operations_message ON relay_client_operations(message_id, recipient);
CREATE INDEX IF NOT EXISTS relay_client_operations_state ON relay_client_operations(state);
CREATE INDEX IF NOT EXISTS relay_client_operations_recovery ON relay_client_operations(created_at)
WHERE accounting_pending = TRUE OR state IN ('paying', 'payment_unknown', 'paid', 'sent', 'rejected_retryable');
CREATE INDEX IF NOT EXISTS relay_client_operations_retention ON relay_client_operations(updated_at)
WHERE accounting_pending = FALSE AND recovery_compacted = FALSE AND state IN ('acked', 'failed_paid', 'released', 'abandoned', 'expired_unpaid');
CREATE TABLE IF NOT EXISTS relay_client_unconfirmed (operation_id TEXT PRIMARY KEY NOT NULL);
CREATE OR REPLACE FUNCTION record_relay_client_unconfirmed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'paid_not_confirmed' THEN
        INSERT INTO relay_client_unconfirmed(operation_id) VALUES(NEW.operation_id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'relay_client_unconfirmed_count' AND tgrelid = 'relay_client_operations'::regclass) THEN
        CREATE TRIGGER relay_client_unconfirmed_count AFTER UPDATE OF state ON relay_client_operations
        FOR EACH ROW EXECUTE FUNCTION record_relay_client_unconfirmed();
    END IF;
END $$;
