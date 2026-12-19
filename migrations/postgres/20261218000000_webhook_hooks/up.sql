-- `kind` is 'set' (account-deletion SET, per client) or 'hook' (operator hook, no client).
ALTER TABLE webhook_outbox ALTER COLUMN client_id DROP NOT NULL;
ALTER TABLE webhook_outbox ADD COLUMN kind TEXT NOT NULL DEFAULT 'set';
ALTER TABLE webhook_outbox ADD COLUMN method TEXT;
ALTER TABLE webhook_outbox ADD COLUMN headers TEXT;
ALTER TABLE webhook_outbox ADD COLUMN hook_ref TEXT;
