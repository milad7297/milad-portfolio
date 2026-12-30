-- ============================================================================
-- 0003_media_sources.sql — repository-managed media sources (R2-free CMS).
-- ADDITIVE, forward-only migration. Existing tables, rows, and references are
-- preserved untouched:
--   * media.source_kind defaults to 'r2' for every pre-existing row, meaning
--     "legacy row whose bytes were stored in the former private bucket".
--     Those rows keep their object_key/display_name/content_type/size data,
--     and projects/articles keep referencing them by media id exactly as
--     before. The Worker no longer serves legacy bucket bytes (there is no
--     MEDIA binding anymore); such rows surface in the admin media library
--     as legacy records and can be replaced by registering a repository
--     asset or https URL (see docs/cms-operations.md).
--   * New rows register an EXISTING image instead of uploading bytes:
--       source_kind = 'asset' -> source_url is a normalized same-origin
--                                path (e.g. /images/hero.jpg) deployed as a
--                                Workers Static Asset from public/.
--       source_kind = 'url'   -> source_url is a validated https image URL.
--     object_key stays the unique internal key: the path itself for assets
--     (validated <= 128 chars to fit the 0002 constraint) and
--     "url:<sha256-hex>" for external URLs. size_bytes for asset/url rows
--     is the placeholder 1: the Worker cannot know a repository file's or a
--     third-party host's byte size and never downloads either to check, so
--     the legacy R2 byte count is meaningless for these rows (the admin UI
--     displays the source kind instead of a size). This is documented in
--     code and docs; no fake measurements are presented as real.
--   * The partial unique index on source_url prevents registering the same
--     path/URL twice. Legacy rows have source_url NULL and are unaffected
--     (SQLite partial indexes ignore NULLs for uniqueness).
-- No data is copied, rewritten, or deleted by this migration. Apply it to a
-- database BEFORE deploying the Worker build that reads source_kind/
-- source_url (the previous Worker build ignores the new columns, so code
-- rollback remains safe). Never edit this file after first apply; fix
-- forward with a later migration.
-- ============================================================================

ALTER TABLE media ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'r2'
  CHECK (source_kind IN ('r2', 'asset', 'url'));
ALTER TABLE media ADD COLUMN source_url TEXT;
CREATE UNIQUE INDEX idx_media_source_url ON media(source_url) WHERE source_url IS NOT NULL;

-- End of migration 0003. Existing rows/columns/indexes are untouched.
