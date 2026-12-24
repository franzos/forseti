-- Every accepted login prunes both tables by created_at. No query filters audit_events on target_kind.
CREATE INDEX idx_hydra_login_sessions_created_at ON hydra_login_sessions (created_at);
CREATE INDEX idx_hydra_consent_grants_created_at ON hydra_consent_grants (created_at);
DROP INDEX IF EXISTS idx_audit_target;
