-- Sortello template slug (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261228000004_sortello_template_slug/up.sql; see that file for notes.
UPDATE oauth_client_metadata SET template_slug = 'sortello' WHERE template_slug = 'kenning';
