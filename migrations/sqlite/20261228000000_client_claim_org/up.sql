-- The org an operator client's `org` and `groups` claims come from: an org id, or '*' for all
-- orgs. NULL means no operator has confirmed it; the client is held to the Default org.
ALTER TABLE oauth_client_metadata ADD COLUMN claim_org TEXT;
