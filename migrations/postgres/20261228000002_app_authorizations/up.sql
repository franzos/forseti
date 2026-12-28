-- App authorizations (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261228000002_app_authorizations/up.sql; see that file for notes.
CREATE TABLE app_authorizations (
  subject       TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  authorized_at TEXT NOT NULL,
  PRIMARY KEY (subject, client_id)
);
INSERT INTO app_authorizations (subject, client_id, authorized_at)
  SELECT subject, client_id, MIN(handled_at) FROM oauth_consent_grants GROUP BY subject, client_id;
CREATE INDEX idx_app_authorizations_client_id ON app_authorizations (client_id);
CREATE INDEX idx_hydra_consent_grants_client_id ON hydra_consent_grants (client_id);
ALTER TABLE oauth_client_metadata ADD COLUMN grants_outdated TEXT;
