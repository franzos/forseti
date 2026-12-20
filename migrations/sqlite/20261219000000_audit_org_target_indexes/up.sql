-- idx_audit_target leads with target_kind, so it can't serve the audit filter on target_id alone.
CREATE INDEX idx_audit_org       ON audit_events (org_id, created_at DESC);
CREATE INDEX idx_audit_target_id ON audit_events (target_id, created_at DESC);
