-- Grant claims (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261221000000_oauth_grant_claims/up.sql; see that file for notes.
ALTER TABLE oauth_consent_grants ADD COLUMN granted_claims TEXT NOT NULL DEFAULT '{}';
ALTER TABLE oauth_consent_grants ADD COLUMN userinfo_claims TEXT NOT NULL DEFAULT '{}';
