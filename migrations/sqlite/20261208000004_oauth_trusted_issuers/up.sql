-- Issuers whose signed assertions the JWT bearer grant (RFC 7523 section 2.1) accepts. A row
-- trusts one public key (jwk, its kid) of an issuer for one subject, or for any subject when
-- any_subject is 1 (subject is then ''), within scope (space-separated) until expires_at.
-- created_by is the adding admin's identity id, '' once that identity is deleted.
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
