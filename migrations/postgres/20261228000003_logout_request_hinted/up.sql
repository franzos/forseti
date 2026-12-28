-- Hinted logout requests (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261228000003_logout_request_hinted/up.sql; see that file for notes.
ALTER TABLE oauth_logout_requests ADD COLUMN hinted INTEGER NOT NULL DEFAULT 0;
UPDATE oauth_logout_requests SET hinted = 1 WHERE client_id IS NOT NULL;
