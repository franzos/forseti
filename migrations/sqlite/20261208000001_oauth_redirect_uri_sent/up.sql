-- 0 when the authorization request omitted redirect_uri and the client's only registered URI was
-- used; the token request must then omit it as well (RFC 6749 4.1.3).
ALTER TABLE oauth_authorize_requests ADD COLUMN redirect_uri_sent INTEGER NOT NULL DEFAULT 1;
ALTER TABLE oauth_authorization_codes ADD COLUMN redirect_uri_sent INTEGER NOT NULL DEFAULT 1;
