-- Delivered rows keep state CONFIRMED, so only the undelivered rows are indexed.
DROP INDEX IF EXISTS idx_webhook_outbox_state_next;
CREATE INDEX idx_webhook_outbox_drain ON webhook_outbox (state, next_attempt_at) WHERE delivered_at IS NULL;
