DROP INDEX IF EXISTS idx_webhook_outbox_drain;
CREATE INDEX idx_webhook_outbox_state_next ON webhook_outbox (state, next_attempt_at);
