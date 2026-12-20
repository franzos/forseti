-- A rotated key is stored 'pending' and published at once; it signs from activate_at, so verifiers
-- holding a cached JWKS see it first. Maintenance then makes it 'active' and retires the old key.
ALTER TABLE oauth_signing_keys ADD COLUMN activate_at TEXT;
CREATE UNIQUE INDEX idx_oauth_signing_keys_pending_alg ON oauth_signing_keys (alg) WHERE status = 'pending';
