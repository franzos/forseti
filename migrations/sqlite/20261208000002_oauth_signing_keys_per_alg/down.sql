DELETE FROM oauth_signing_keys WHERE alg <> 'RS256';
DROP INDEX idx_oauth_signing_keys_active_alg;
CREATE UNIQUE INDEX idx_oauth_signing_keys_active ON oauth_signing_keys (status) WHERE status = 'active';
