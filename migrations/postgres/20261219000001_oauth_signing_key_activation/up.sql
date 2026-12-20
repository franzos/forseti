-- Publish then activate (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261219000001_oauth_signing_key_activation/up.sql; see that file for notes.
ALTER TABLE oauth_signing_keys ADD COLUMN activate_at TEXT;
CREATE UNIQUE INDEX idx_oauth_signing_keys_pending_alg ON oauth_signing_keys (alg) WHERE status = 'pending';
