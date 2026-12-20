-- Audit org and target-id indexes (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261219000000_audit_org_target_indexes/up.sql; see that file for notes.
CREATE INDEX idx_audit_org       ON audit_events (org_id, created_at DESC);
CREATE INDEX idx_audit_target_id ON audit_events (target_id, created_at DESC);
