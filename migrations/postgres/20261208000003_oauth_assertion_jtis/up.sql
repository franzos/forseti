-- Consumed JWT assertion jti values (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261208000003_oauth_assertion_jtis/up.sql; see that file for notes.
CREATE TABLE oauth_assertion_jtis (
  issuer     TEXT NOT NULL,
  jti        TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (issuer, jti)
);

CREATE INDEX idx_oauth_assertion_jtis_expires ON oauth_assertion_jtis (expires_at);
