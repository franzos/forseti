-- Client claim org (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261228000000_client_claim_org/up.sql; see that file for notes.
ALTER TABLE oauth_client_metadata ADD COLUMN claim_org TEXT;
