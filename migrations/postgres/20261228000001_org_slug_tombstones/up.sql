-- Released org slugs (postgres twin). Must stay in lockstep with
-- migrations/sqlite/20261228000001_org_slug_tombstones/up.sql; see that file for notes.
CREATE TABLE org_slug_tombstones (
  slug        TEXT PRIMARY KEY NOT NULL,
  org_id      TEXT NOT NULL,
  released_at TEXT NOT NULL
);
