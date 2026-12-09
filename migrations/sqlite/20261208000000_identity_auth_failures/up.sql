-- Consecutive failed sign-in attempts per identity and authenticator ('password', 'totp',
-- 'webauthn', 'lookup') of the native identity backend. A success deletes the row.
CREATE TABLE identity_auth_failures (
  identity_id   TEXT NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
  authenticator TEXT NOT NULL,
  failures      INTEGER NOT NULL DEFAULT 0,
  retry_after   TEXT,
  disabled_at   TEXT,
  updated_at    TEXT NOT NULL,
  PRIMARY KEY (identity_id, authenticator)
);
