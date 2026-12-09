-- Recovery metadata only: the original ciphertext and payment proof remain in messages.
-- An intent is unknown before dispatch, so cancellation cannot authorize another payment.
CREATE TABLE calendar_deliveries (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES calendar_events(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    payment TEXT NOT NULL CHECK (payment IN ('unknown', 'refused', 'settled')),
    amount_msat BIGINT NOT NULL CHECK (amount_msat >= 0),
    message_id TEXT,
    delivered BOOLEAN NOT NULL DEFAULT FALSE,
    dispatching BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX calendar_deliveries_event ON calendar_deliveries(event_id, created_at_ms, id);
CREATE UNIQUE INDEX calendar_deliveries_unknown ON calendar_deliveries(event_id, recipient)
    WHERE payment = 'unknown';
CREATE INDEX calendar_deliveries_message ON calendar_deliveries(message_id, recipient);
