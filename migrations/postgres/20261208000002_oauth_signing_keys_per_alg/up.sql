-- One active signing key per algorithm (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261208000002_oauth_signing_keys_per_alg/up.sql; see that file for notes.
DROP INDEX idx_oauth_signing_keys_active;
CREATE UNIQUE INDEX idx_oauth_signing_keys_active_alg ON oauth_signing_keys (alg) WHERE status = 'active';
