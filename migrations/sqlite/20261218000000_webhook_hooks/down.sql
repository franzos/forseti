-- Hook rows have no client and are dropped.

CREATE TABLE webhook_outbox_old (
    id              TEXT PRIMARY KEY NOT NULL,
    event_id        TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    url             TEXT NOT NULL,
    payload         TEXT NOT NULL,
    state           TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    last_error      TEXT,
    created_at      TEXT NOT NULL,
    delivered_at    TEXT
);
INSERT INTO webhook_outbox_old (id, event_id, client_id, url, payload, state, attempts, next_attempt_at, last_error, created_at, delivered_at)
    SELECT id, event_id, client_id, url, payload, state, attempts, next_attempt_at, last_error, created_at, delivered_at
    FROM webhook_outbox WHERE kind = 'set' AND client_id IS NOT NULL;
DROP TABLE webhook_outbox;
ALTER TABLE webhook_outbox_old RENAME TO webhook_outbox;
CREATE INDEX idx_webhook_outbox_state_next ON webhook_outbox (state, next_attempt_at);
CREATE INDEX idx_webhook_outbox_event ON webhook_outbox (event_id);
