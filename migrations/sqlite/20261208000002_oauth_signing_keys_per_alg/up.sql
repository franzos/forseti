-- One active signing key per algorithm (RS256 and ES256) instead of one in total.
DROP INDEX idx_oauth_signing_keys_active;
CREATE UNIQUE INDEX idx_oauth_signing_keys_active_alg ON oauth_signing_keys (alg) WHERE status = 'active';
