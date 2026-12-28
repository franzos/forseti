-- The `kenning` client template is `sortello`; the slug picks the logo on the client list.
UPDATE oauth_client_metadata SET template_slug = 'sortello' WHERE template_slug = 'kenning';
