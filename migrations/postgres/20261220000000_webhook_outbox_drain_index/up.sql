-- Webhook outbox drain index (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261220000000_webhook_outbox_drain_index/up.sql; see that file for notes.
DROP INDEX IF EXISTS idx_webhook_outbox_state_next;
CREATE INDEX idx_webhook_outbox_drain ON webhook_outbox (state, next_attempt_at) WHERE delivered_at IS NULL;
