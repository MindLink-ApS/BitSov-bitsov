-- Version 044 is reserved for the relay client migration on another branch; 045 is intentional.
-- Recovery metadata only: the original ciphertext and payment proof remain in messages.
-- Unknown intents fence retries until wallet status or non-dispatch is confirmed.
CREATE TABLE calendar_deliveries (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES calendar_events(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    payment TEXT NOT NULL CHECK (payment IN ('unknown', 'refused', 'settled')),
    payment_hash TEXT,
    admission_hash TEXT,
    admission_state TEXT NOT NULL DEFAULT 'none' CHECK (admission_state IN ('none', 'unknown', 'refused', 'settled')),
    admission_msat BIGINT NOT NULL DEFAULT 0 CHECK (admission_msat >= 0),
    amount_msat BIGINT NOT NULL CHECK (amount_msat >= 0),
    message_id TEXT,
    delivered BOOLEAN NOT NULL DEFAULT FALSE,
    dispatching BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL DEFAULT 0,
    attempt_order BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX calendar_deliveries_event ON calendar_deliveries(event_id, created_at_ms, id);
CREATE UNIQUE INDEX calendar_deliveries_unknown ON calendar_deliveries(event_id, recipient)
    WHERE payment = 'unknown' OR admission_state = 'unknown';
CREATE INDEX calendar_deliveries_message ON calendar_deliveries(message_id, recipient);
CREATE INDEX calendar_deliveries_attempt_order ON calendar_deliveries(event_id, attempt_order, id);
