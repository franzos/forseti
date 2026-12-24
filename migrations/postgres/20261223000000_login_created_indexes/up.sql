-- Login created_at indexes (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261223000000_login_created_indexes/up.sql; see that file for notes.
CREATE INDEX idx_hydra_login_sessions_created_at ON hydra_login_sessions (created_at);
CREATE INDEX idx_hydra_consent_grants_created_at ON hydra_consent_grants (created_at);
DROP INDEX IF EXISTS idx_audit_target;
