-- ============================================================================
-- 0002_content_cms.sql — CMS content schema (Projects / Articles / Media /
-- Site Content / CMS Audit Log). Additive, forward-only migration.
-- Phase 1: created in the canonical repo and validated ONLY against a fresh
-- isolated local D1 database (synthetic data). NOT applied to real staging
-- in Phase 1 — real-staging application is Phase 1B (separate explicit
-- owner approval + authenticated staging verification + backup/safety
-- checks); production application is Phase 8 (runbook §A verified backup
-- first). Forward-only once applied anywhere: never edit this file after
-- first apply; fix forward with a later migration instead.
-- Conventions mirror 0001_init.sql: integer unix-seconds timestamps,
-- CHECK-constrained enums, additive tables only (old code ignores new tables).
-- Index note: the WHERE-clause indexes below are ordinary NON-UNIQUE query
-- indexes only (live / published / cover lookups). There are intentionally
-- NO partial UNIQUE indexes: slug and object_key uniqueness are global
-- column constraints that also cover soft-deleted rows (see below).
-- Lifecycle rules enforced by the application (DB is only a backstop):
-- creation always inserts status='draft'; only the dedicated publish
-- endpoint may set 'published'. Soft-delete sets deleted_at only; restore
-- clears deleted_at and forces status back to 'draft'. Slug uniqueness is
-- GLOBAL (UNIQUE incl. soft-deleted rows): a soft-deleted slug stays reserved
-- and cannot be reused until that row is hard-purged; restore therefore
-- cannot collide with a live row. This draft intentionally does not change
-- the uniqueness model to partial (live-only) indexes. Gallery ids are JSON
-- (no FK): purging a project deletes only the project row (plus its atomic
-- audit row); media rows/objects are retained unless separately purged, and
-- the purged gallery/cover media ids are recorded in audit metadata.
-- Every CMS/message mutation and its cms_audit_log insert must be issued in
-- one D1 batch so they succeed or fail together. A production D1 export must
-- never be restored into the real staging database (see 04-...md §A/B).
-- ============================================================================

-- ----------------------------------------------------------------------------
-- media: metadata for objects stored in R2 (binaries NEVER stored in D1;
-- D1 caps a row/string at 2 MB and the app cap is 10 MB per file).
-- object_key is server-generated (UUID + validated extension), immutable:
-- "replace" creates a NEW media row/object and repoints references.
-- ----------------------------------------------------------------------------
CREATE TABLE media (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  object_key TEXT NOT NULL UNIQUE CHECK (length(object_key) BETWEEN 8 AND 128),
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
  content_type TEXT NOT NULL CHECK (content_type IN ('image/jpeg', 'image/png', 'image/webp')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
  alt_text TEXT NOT NULL DEFAULT '' CHECK (length(alt_text) <= 200),
  caption TEXT NOT NULL DEFAULT '' CHECK (length(caption) <= 300),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);
CREATE INDEX idx_media_live_created ON media(created_at DESC, id DESC) WHERE deleted_at IS NULL;

-- ----------------------------------------------------------------------------
-- projects: cover via FK; gallery is a validated JSON array of media ids
-- (array order = display order). Slug uniqueness is global within
-- this table, including soft-deleted rows.
-- ----------------------------------------------------------------------------
CREATE TABLE projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE CHECK (
    length(slug) BETWEEN 1 AND 80
    AND slug NOT GLOB '*[^a-z0-9-]*'
    AND slug NOT LIKE '-%' AND slug NOT LIKE '%-' AND slug NOT LIKE '%--%'
  ),
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
  summary TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 300),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 10000),
  technologies TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(technologies) AND json_type(technologies) = 'array'),
  category TEXT NOT NULL DEFAULT '' CHECK (length(category) <= 60),
  links TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(links) AND json_type(links) = 'array'),
  cover_media_id INTEGER REFERENCES media(id) ON DELETE SET NULL,
  gallery TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(gallery) AND json_type(gallery) = 'array'),
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'archived')),
  sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order BETWEEN -10000 AND 10000),
  published_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);
CREATE INDEX idx_projects_public_order
  ON projects(sort_order ASC, published_at DESC, id DESC)
  WHERE status = 'published' AND deleted_at IS NULL;
CREATE INDEX idx_projects_cover ON projects(cover_media_id) WHERE cover_media_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- articles: body is plain text, paragraphs separated by blank lines.
-- Public visibility = status 'published' AND published_at <= now
-- (future published_at therefore means "scheduled").
-- ----------------------------------------------------------------------------
CREATE TABLE articles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE CHECK (
    length(slug) BETWEEN 1 AND 80
    AND slug NOT GLOB '*[^a-z0-9-]*'
    AND slug NOT LIKE '-%' AND slug NOT LIKE '%-' AND slug NOT LIKE '%--%'
  ),
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
  excerpt TEXT NOT NULL DEFAULT '' CHECK (length(excerpt) <= 500),
  body TEXT NOT NULL DEFAULT '' CHECK (length(body) <= 50000),
  categories TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(categories) AND json_type(categories) = 'array'),
  cover_media_id INTEGER REFERENCES media(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'archived')),
  published_at INTEGER,
  seo_title TEXT NOT NULL DEFAULT '' CHECK (length(seo_title) <= 120),
  seo_description TEXT NOT NULL DEFAULT '' CHECK (length(seo_description) <= 320),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);
CREATE INDEX idx_articles_public_date
  ON articles(published_at DESC, id DESC)
  WHERE status = 'published' AND deleted_at IS NULL;
CREATE INDEX idx_articles_cover ON articles(cover_media_id) WHERE cover_media_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- site_content: short editable strings for the homepage/profile.
-- The authoritative per-key registry (allowed keys, tighter per-key caps,
-- formats) lives in src/lib/content.js; the DB only enforces a ceiling.
-- lang exists from day one (v1 writes 'en' only).
-- ----------------------------------------------------------------------------
CREATE TABLE site_content (
  key TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 80 AND key NOT GLOB '*[^a-z0-9._-]*'),
  lang TEXT NOT NULL DEFAULT 'en' CHECK (length(lang) BETWEEN 2 AND 5),
  value TEXT NOT NULL CHECK (length(value) <= 20000),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (key, lang)
);

-- ----------------------------------------------------------------------------
-- cms_audit_log: who did what to which CMS/message target, when.
-- metadata is a safe, allowlisted JSON object (ids, status from/to, field
-- names, counts, formats). NEVER content, titles/bodies, emails, or secrets.
-- ----------------------------------------------------------------------------
CREATE TABLE cms_audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER REFERENCES admin_users(id) ON DELETE SET NULL,
  action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 80),
  target_type TEXT NOT NULL CHECK (length(target_type) BETWEEN 1 AND 40),
  target_id INTEGER,
  metadata TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(metadata) AND json_type(metadata) = 'object'),
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_cms_audit_created ON cms_audit_log(created_at DESC, id DESC);
CREATE INDEX idx_cms_audit_target ON cms_audit_log(target_type, target_id, created_at DESC);
CREATE INDEX idx_cms_audit_actor ON cms_audit_log(actor_user_id, created_at DESC);

-- End of migration 0002. Existing tables (messages, auth, sessions, ...) are untouched.
