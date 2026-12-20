-- A pending key may already have signed tokens, so it stays published as a retired key.
UPDATE oauth_signing_keys
   SET status = 'retired',
       retired_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS') || '.000000+00:00'
 WHERE status = 'pending';
DROP INDEX idx_oauth_signing_keys_pending_alg;
ALTER TABLE oauth_signing_keys DROP COLUMN activate_at;
