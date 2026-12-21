-- Claims granted through the `claims` request parameter: the names per target the user agreed to,
-- and the values /userinfo adds. '{}' on a row means none.
ALTER TABLE oauth_consent_grants ADD COLUMN granted_claims TEXT NOT NULL DEFAULT '{}';
ALTER TABLE oauth_consent_grants ADD COLUMN userinfo_claims TEXT NOT NULL DEFAULT '{}';
