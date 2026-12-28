ALTER TABLE oauth_client_metadata DROP COLUMN grants_outdated;
DROP INDEX idx_hydra_consent_grants_client_id;
DROP TABLE app_authorizations;
