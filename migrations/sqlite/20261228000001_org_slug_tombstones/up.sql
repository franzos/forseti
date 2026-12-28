-- Slugs an org gave up through a rename or its deletion. Apps receive slugs in the `groups`
-- claim, so only org_id may take one again; the row is deleted when it does. No foreign key: a
-- deleted org keeps its slugs reserved.
CREATE TABLE org_slug_tombstones (
  slug        TEXT PRIMARY KEY NOT NULL,
  org_id      TEXT NOT NULL,
  released_at TEXT NOT NULL
);
