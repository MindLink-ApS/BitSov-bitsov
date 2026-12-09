-- Experimental relay delivery states and cumulative unconfirmed-payment receipts.
ALTER TABLE outbox_operations DROP CONSTRAINT outbox_operations_state_check;
ALTER TABLE outbox_operations ADD CONSTRAINT outbox_operations_state_check
CHECK (state IN ('prepared','paying','paid','sent','acked','released','payment_unknown','rejected_retryable','failed_paid','abandoned','held','expired_unpaid','deposited','paid_not_confirmed'));
CREATE TABLE relay_unconfirmed (operation_id TEXT PRIMARY KEY NOT NULL);
CREATE FUNCTION record_relay_unconfirmed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'paid_not_confirmed' THEN
        INSERT INTO relay_unconfirmed(operation_id) VALUES(NEW.operation_id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER relay_unconfirmed_count AFTER UPDATE OF state ON outbox_operations
FOR EACH ROW EXECUTE FUNCTION record_relay_unconfirmed();
