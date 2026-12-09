-- Consumed `jti` values of JWT assertions, per issuer (`client:<client id>` for private_key_jwt,
-- `issuer:<iss>` for the JWT bearer grant), kept until expires_at, which covers the assertion's
-- exp plus the clock skew it was accepted with.
CREATE TABLE oauth_assertion_jtis (
  issuer     TEXT NOT NULL,
  jti        TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (issuer, jti)
);

CREATE INDEX idx_oauth_assertion_jtis_expires ON oauth_assertion_jtis (expires_at);
