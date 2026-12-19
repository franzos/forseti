-- Hook rows have no client and are dropped.
DELETE FROM webhook_outbox WHERE kind <> 'set' OR client_id IS NULL;
ALTER TABLE webhook_outbox DROP COLUMN hook_ref;
ALTER TABLE webhook_outbox DROP COLUMN headers;
ALTER TABLE webhook_outbox DROP COLUMN method;
ALTER TABLE webhook_outbox DROP COLUMN kind;
ALTER TABLE webhook_outbox ALTER COLUMN client_id SET NOT NULL;
