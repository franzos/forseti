DROP INDEX IF EXISTS idx_hydra_consent_grants_created_at;
DROP INDEX IF EXISTS idx_hydra_login_sessions_created_at;
CREATE INDEX idx_audit_target ON audit_events (target_kind, target_id, created_at DESC);
