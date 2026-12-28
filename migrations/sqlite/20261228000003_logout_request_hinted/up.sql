-- 1 when an id_token_hint named the session, 0 when the browser's cookie did. client_id is also
-- set without a hint, when the request names the client its redirect URI is registered for.
ALTER TABLE oauth_logout_requests ADD COLUMN hinted INTEGER NOT NULL DEFAULT 0;
UPDATE oauth_logout_requests SET hinted = 1 WHERE client_id IS NOT NULL;
