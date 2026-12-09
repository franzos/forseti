-- redirect_uri omitted at authorize (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261208000001_oauth_redirect_uri_sent/up.sql; see that file for notes.
ALTER TABLE oauth_authorize_requests ADD COLUMN redirect_uri_sent INTEGER NOT NULL DEFAULT 1;
ALTER TABLE oauth_authorization_codes ADD COLUMN redirect_uri_sent INTEGER NOT NULL DEFAULT 1;
