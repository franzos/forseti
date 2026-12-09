-- JWT bearer grant trusted issuers (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261208000004_oauth_trusted_issuers/up.sql; see that file for notes.
CREATE TABLE oauth_trusted_issuers (
  id          TEXT PRIMARY KEY NOT NULL,
  issuer      TEXT NOT NULL,
  subject     TEXT NOT NULL DEFAULT '',
  any_subject INTEGER NOT NULL DEFAULT 0,
  kid         TEXT NOT NULL,
  jwk         TEXT NOT NULL,
  scope       TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  UNIQUE (issuer, subject, kid)
);
