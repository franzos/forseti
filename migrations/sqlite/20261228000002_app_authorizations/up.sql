-- Apps a user authorized and has not revoked; a deletion notifies them. The row outlives the
-- grant. No foreign key: Hydra keeps the clients in its own database.
CREATE TABLE app_authorizations (
  subject       TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  authorized_at TEXT NOT NULL,
  PRIMARY KEY (subject, client_id)
);
-- The built-in server's grants; Hydra's are recorded before Forseti ends them.
INSERT INTO app_authorizations (subject, client_id, authorized_at)
  SELECT subject, client_id, MIN(handled_at) FROM oauth_consent_grants GROUP BY subject, client_id;
CREATE INDEX idx_app_authorizations_client_id ON app_authorizations (client_id);
CREATE INDEX idx_hydra_consent_grants_client_id ON hydra_consent_grants (client_id);
-- Set while grants issued under an earlier claim_org may be left; a new value with every save.
ALTER TABLE oauth_client_metadata ADD COLUMN grants_outdated TEXT;
