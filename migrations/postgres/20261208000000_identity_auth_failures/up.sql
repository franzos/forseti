-- Consecutive sign-in failures (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261208000000_identity_auth_failures/up.sql; see that file for notes.
CREATE TABLE identity_auth_failures (
  identity_id   TEXT NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
  authenticator TEXT NOT NULL,
  failures      INTEGER NOT NULL DEFAULT 0,
  retry_after   TEXT,
  disabled_at   TEXT,
  updated_at    TEXT NOT NULL,
  PRIMARY KEY (identity_id, authenticator)
);
