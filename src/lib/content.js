// CMS content APIs. Phase 2 (top section): public read APIs — published
// projects/articles and public site content only. Anonymous handlers; every
// query is parameterized and pinned to published, non-deleted content
// (articles also require published_at <= now), so draft/archived/deleted/
// future content can never leak. Serializers are allowlists: internal
// fields (status, timestamps, raw media ids, audit data) are never exposed.
// Phase 3 (bottom section): authenticated admin CRUD + site-content
// registry + audit-log read, reusing the existing session/CSRF/same-origin/
// rate-limit machinery; every mutation commits atomically with its
// cms_audit_log row (see cms-audit.js). All responses use jsonResponse
// (Cache-Control: no-store).

import { ApiError, assertSameOrigin, jsonResponse, readJsonBody } from "./http.js";
import { consumeStepUp, requireFullSession } from "./auth.js";
import { cmsAuditMarkerTimestamp, cmsAuditStatement, cmsConditionalAuditStatement, commitWithAudit } from "./cms-audit.js";
import { fetchPublicMediaByIds, parseGalleryIds } from "./media.js";
import { consumeRateLimit, limitFromEnv } from "./ratelimit.js";
import { escapeLike, nowSeconds, parsePositiveInt, truncateUtf8 } from "./util.js";

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const CONTROL_RE = /[\u0000-\u001F\u007F]/;

// Authoritative per-key site-content registry (Phase 3): allowed keys,
// groups, per-key caps (code points), multiline flag, and optional format.
// DB ceiling is 20,000 chars; registry caps are tighter. Keys are the short
// editable homepage/profile strings served by GET /api/public/site-content
// (lang='en' only in v1; the DB lang column exists from day one). Public
// reads stay data-driven: stored en keys are returned, missing keys absent.
// Admin writes accept registry keys only — unknown keys (including
// prototype-pollution names) and unsupported languages are rejected.
const SITE_REGISTRY_SEED = {
  about_heading: { group: "sections", maxLength: 80, multiline: false },
  contact_email: { group: "contact", maxLength: 254, multiline: false, format: "email" },
  contact_heading: { group: "contact", maxLength: 80, multiline: false },
  hero_heading: { group: "hero", maxLength: 160, multiline: false },
  hero_intro: { group: "hero", maxLength: 600, multiline: true },
  profile_location: { group: "profile", maxLength: 120, multiline: false },
  profile_name: { group: "profile", maxLength: 80, multiline: false },
  profile_role: { group: "profile", maxLength: 200, multiline: false },
  projects_heading: { group: "sections", maxLength: 80, multiline: false },
  projects_intro: { group: "sections", maxLength: 600, multiline: true },
  site_tagline: { group: "hero", maxLength: 160, multiline: false },
  skills_heading: { group: "sections", maxLength: 80, multiline: false },
  skills_intro: { group: "sections", maxLength: 600, multiline: true },
};
export const SITE_CONTENT_LANGUAGES = Object.freeze(["en"]);
export const SITE_CONTENT_REGISTRY = Object.freeze(
  Object.fromEntries(Object.entries(SITE_REGISTRY_SEED).map(([key, def]) => [key, Object.freeze(def)])),
);

const PROJECT_COLUMNS =
  "id, slug, title, summary, description, technologies, category, links, cover_media_id, gallery, published_at, sort_order";
const ARTICLE_COLUMNS =
  "id, slug, title, excerpt, body, categories, cover_media_id, published_at, seo_title, seo_description";

function requireDb(env) {
  if (!env?.DB) throw new ApiError(500, "config_error");
  return env.DB;
}

function parsePagination(url) {
  const page = parsePositiveInt(url.searchParams.get("page"), 1);
  const pageSizeRaw = parsePositiveInt(url.searchParams.get("pageSize"), 25);
  if (page === null || pageSizeRaw === null) throw new ApiError(400, "invalid_pagination");
  if (page > 1000) throw new ApiError(400, "invalid_pagination");
  return { page, pageSize: Math.min(pageSizeRaw, 50) };
}

function slugParam(params) {
  const slug = params?.id ?? "";
  if (typeof slug !== "string" || slug.length > 80 || !SLUG_RE.test(slug)) {
    throw new ApiError(404, "not_found");
  }
  return slug;
}

function parseJsonArray(value) {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function stringArray(value) {
  return parseJsonArray(value).filter((item) => typeof item === "string");
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseLinks(value) {
  return parseJsonArray(value)
    .filter(isPlainObject)
    .map((link) => ({
      label: typeof link.label === "string" ? link.label : "",
      url: typeof link.url === "string" ? link.url : "",
    }))
    .filter((link) => link.label !== "" && link.url !== "");
}

function serializeProject(row, mediaById) {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    summary: row.summary,
    description: row.description,
    technologies: stringArray(row.technologies),
    category: row.category,
    links: parseLinks(row.links),
    cover: row.cover_media_id ? (mediaById.get(row.cover_media_id) ?? null) : null,
    gallery: parseGalleryIds(row.gallery)
      .map((id) => mediaById.get(id))
      .filter(Boolean),
    published_at: row.published_at ?? null,
    sort_order: row.sort_order,
  };
}

function serializeArticle(row, mediaById) {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    excerpt: row.excerpt,
    body: row.body,
    categories: stringArray(row.categories),
    cover: row.cover_media_id ? (mediaById.get(row.cover_media_id) ?? null) : null,
    published_at: row.published_at ?? null,
    seo_title: row.seo_title,
    seo_description: row.seo_description,
  };
}

async function withProjectMedia(db, rows) {
  const ids = [];
  for (const row of rows) {
    if (row.cover_media_id) ids.push(row.cover_media_id);
    ids.push(...parseGalleryIds(row.gallery));
  }
  const mediaById = await fetchPublicMediaByIds(db, ids);
  return rows.map((row) => serializeProject(row, mediaById));
}

async function withArticleMedia(db, rows) {
  const ids = rows.map((row) => row.cover_media_id).filter(Boolean);
  const mediaById = await fetchPublicMediaByIds(db, ids);
  return rows.map((row) => serializeArticle(row, mediaById));
}

export async function handleListPublicProjects(request, env) {
  const db = requireDb(env);
  const url = new URL(request.url);
  const { page, pageSize } = parsePagination(url);
  const offset = (page - 1) * pageSize;
  const whereSql = "WHERE status = 'published' AND deleted_at IS NULL";
  const totalRow = await db
    .prepare(`SELECT COUNT(*) AS total FROM projects ${whereSql}`)
    .first();
  const { results } = await db
    .prepare(
      `SELECT ${PROJECT_COLUMNS} FROM projects ${whereSql}
       ORDER BY sort_order ASC, published_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(pageSize, offset)
    .all();
  const projects = await withProjectMedia(db, results || []);
  return jsonResponse(200, { projects, total: totalRow?.total ?? 0, page, pageSize });
}

export async function handleGetPublicProject(request, env, params) {
  const db = requireDb(env);
  const slug = slugParam(params);
  const row = await db
    .prepare(
      `SELECT ${PROJECT_COLUMNS} FROM projects
       WHERE slug = ? AND status = 'published' AND deleted_at IS NULL LIMIT 1`,
    )
    .bind(slug)
    .first();
  if (!row) throw new ApiError(404, "not_found");
  const [project] = await withProjectMedia(db, [row]);
  return jsonResponse(200, { project });
}

export async function handleListPublicArticles(request, env) {
  const db = requireDb(env);
  const url = new URL(request.url);
  const { page, pageSize } = parsePagination(url);
  const offset = (page - 1) * pageSize;

  const where = ["status = 'published'", "deleted_at IS NULL", "published_at IS NOT NULL", "published_at <= ?"];
  const binds = [nowSeconds()];

  const categoryParam = url.searchParams.get("category");
  if (categoryParam !== null && categoryParam.trim() !== "") {
    const category = categoryParam.trim();
    if ([...category].length > 40 || CONTROL_RE.test(category)) {
      throw new ApiError(400, "invalid_category");
    }
    where.push("EXISTS (SELECT 1 FROM json_each(articles.categories) AS je WHERE je.value = ?)");
    binds.push(category);
  }

  const qParam = url.searchParams.get("q") || "";
  if (qParam.trim() !== "") {
    // D1 caps LIKE patterns at 50 bytes; truncate safely on a codepoint boundary.
    const q = truncateUtf8(qParam.trim(), 42);
    const pattern = `%${escapeLike(q)}%`;
    where.push("(articles.title LIKE ? ESCAPE '\\' OR articles.excerpt LIKE ? ESCAPE '\\' OR articles.body LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern, pattern);
  }
  const whereSql = `WHERE ${where.join(" AND ")}`;

  const totalRow = await db
    .prepare(`SELECT COUNT(*) AS total FROM articles ${whereSql}`)
    .bind(...binds)
    .first();
  const { results } = await db
    .prepare(
      `SELECT ${ARTICLE_COLUMNS} FROM articles ${whereSql}
       ORDER BY published_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(...binds, pageSize, offset)
    .all();
  const articles = await withArticleMedia(db, results || []);
  return jsonResponse(200, { articles, total: totalRow?.total ?? 0, page, pageSize });
}

export async function handleGetPublicArticle(request, env, params) {
  const db = requireDb(env);
  const slug = slugParam(params);
  const row = await db
    .prepare(
      `SELECT ${ARTICLE_COLUMNS} FROM articles
       WHERE slug = ? AND status = 'published' AND deleted_at IS NULL
         AND published_at IS NOT NULL AND published_at <= ? LIMIT 1`,
    )
    .bind(slug, nowSeconds())
    .first();
  if (!row) throw new ApiError(404, "not_found");
  const [article] = await withArticleMedia(db, [row]);
  return jsonResponse(200, { article });
}

export async function handlePublicSiteContent(request, env) {
  const db = requireDb(env);
  const { results } = await db
    .prepare("SELECT key, value FROM site_content WHERE lang = 'en' ORDER BY key ASC")
    .all();
  const values = {};
  for (const row of results || []) {
    if (typeof row.key === "string") {
      Object.defineProperty(values, row.key, {
        value: row.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return jsonResponse(200, { values });
}


// ---------------------------------------------------------------------------
// Admin CMS APIs (Phase 3)
//
// Authorization: full passkey session required everywhere (recovery sessions
// are denied by requireFullSession); every mutation additionally requires
// exact same Origin, a CSRF token, and the admin_mutation rate limit — the
// same machinery as message mutations. Permanent purge (final hardening)
// additionally requires a fresh single-use step-up. All SQL is parameterized; every
// mutation commits with its cms_audit_log row in one D1 batch (fail-closed).
//
// Mass-assignment policy: writable fields are allowlisted per resource.
// Unknown keys are rejected (400 invalid_fields). On create, a client-sent
// `status` (and project `published_at`) is ignored and creation always
// stores draft/NULL — publishing happens only via the publish endpoint.
// On PATCH, `status` is not patchable (rejected as an unknown field).
// ---------------------------------------------------------------------------

const ADMIN_PROJECT_COLUMNS =
  "id, slug, title, summary, description, technologies, category, links, cover_media_id, gallery, status, sort_order, published_at, created_at, updated_at, deleted_at";
const ADMIN_ARTICLE_COLUMNS =
  "id, slug, title, excerpt, body, categories, cover_media_id, status, published_at, seo_title, seo_description, created_at, updated_at, deleted_at";
const CONTENT_STATUSES = ["draft", "published", "archived"];
const SINGLE_LINE_CONTROL_RE = /[\u0000-\u001F\u007F]/;
const MULTI_LINE_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PROJECT_BODY_MAX_BYTES = 262144;
const ARTICLE_BODY_MAX_BYTES = 1048576;
const SITE_CONTENT_BODY_MAX_BYTES = 131072;

function cpLen(text) {
  return [...text].length;
}

function isPlainObj(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalidFields(fields) {
  return new ApiError(400, "invalid_fields", { fields });
}

// True only when both statements of a mutation+audit batch applied one row.
function batchPairApplied(results) {
  return results?.[0]?.meta?.changes === 1 && results?.[1]?.meta?.changes === 1;
}

// True only when all three statements of a marker batch applied one row
// (conditional mutation, marker-conditional audit, marker restore).
function batchTripleApplied(results) {
  return (
    results?.[0]?.meta?.changes === 1 &&
    results?.[1]?.meta?.changes === 1 &&
    results?.[2]?.meta?.changes === 1
  );
}

// Returns the trimmed/normalized string, or null when invalid (wrong type,
// length outside [min,max] code points, or forbidden control characters).
function cleanText(value, { min = 0, max, multiline = false }) {
  if (typeof value !== "string") return null;
  const normalized = multiline ? value.replace(/\r\n?/g, "\n") : value;
  const text = normalized.trim();
  const len = cpLen(text);
  if (len < min || len > max) return null;
  if ((multiline ? MULTI_LINE_CONTROL_RE : SINGLE_LINE_CONTROL_RE).test(text)) return null;
  return text;
}

function cleanStringArray(value, { maxItems, maxItemLength }) {
  if (!Array.isArray(value) || value.length > maxItems) return null;
  const out = [];
  for (const item of value) {
    const cleaned = cleanText(item, { min: 1, max: maxItemLength });
    if (cleaned === null) return null;
    out.push(cleaned);
  }
  return out;
}

function cleanLinks(value) {
  if (!Array.isArray(value) || value.length > 5) return null;
  const out = [];
  for (const item of value) {
    if (!isPlainObj(item)) return null;
    const label = cleanText(item.label, { min: 1, max: 80 });
    if (label === null) return null;
    if (typeof item.url !== "string") return null;
    const urlText = item.url.trim();
    if (cpLen(urlText) < 1 || cpLen(urlText) > 2048 || SINGLE_LINE_CONTROL_RE.test(urlText)) return null;
    let parsed;
    try {
      parsed = new URL(urlText);
    } catch {
      return null;
    }
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") return null;
    out.push({ label, url: urlText });
  }
  return out;
}

function cleanGalleryIds(value) {
  if (!Array.isArray(value) || value.length > 12) return null;
  const out = [];
  for (const item of value) {
    if (!Number.isSafeInteger(item) || item <= 0) return null;
    if (!out.includes(item)) out.push(item);
  }
  return out;
}

// ISO-8601 -> unix seconds. Returns null for an explicit null (clear/unset),
// undefined for invalid input.
function parsePublishedAt(value) {
  if (value === null) return null;
  if (typeof value !== "string") return undefined;
  const text = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(text)) {
    return undefined;
  }
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return undefined;
  return Math.floor(ms / 1000);
}

const PROJECT_ORDER = ["slug", "title", "summary", "description", "technologies", "category", "links", "cover_media_id", "gallery", "sort_order"];
const ARTICLE_ORDER = ["slug", "title", "excerpt", "body", "categories", "cover_media_id", "seo_title", "seo_description", "published_at"];

function collectUnknownKeys(body, allowed, ignored, fields) {
  // `fields` is null-prototype at every call site (F3).
  for (const key of Object.keys(body)) {
    if (!allowed.includes(key) && !ignored.includes(key)) fields[key] = "unknown_field";
  }
}

// Parses/validates project fields from a JSON body. Returns DB-ready values
// (JSON columns pre-serialized), the provided field names (spec order, for
// audit), collected field errors, and the provided media references.
function parseProjectFields(body, { partial }) {
  const fields = Object.create(null);
  const values = {};
  const provided = [];
  const has = (key) => Object.hasOwn(body, key);

  if (!partial || has("slug")) {
    const raw = typeof body.slug === "string" ? body.slug.trim() : null;
    if (raw === null || raw === "" || cpLen(raw) > 80 || !SLUG_RE.test(raw)) fields.slug = "invalid";
    else { values.slug = raw; provided.push("slug"); }
  }
  if (!partial || has("title")) {
    const v = cleanText(body.title, { min: 1, max: 120 });
    if (v === null) fields.title = "invalid"; else { values.title = v; provided.push("title"); }
  }
  for (const [key, max, multiline] of [["summary", 300, false], ["description", 10000, true], ["category", 60, false]]) {
    if (has(key)) {
      const v = cleanText(body[key], { min: 0, max, multiline });
      if (v === null) fields[key] = "invalid"; else { values[key] = v; provided.push(key); }
    } else if (!partial) values[key] = "";
  }
  if (has("technologies")) {
    const v = cleanStringArray(body.technologies, { maxItems: 20, maxItemLength: 40 });
    if (v === null) fields.technologies = "invalid"; else { values.technologies = JSON.stringify(v); provided.push("technologies"); }
  } else if (!partial) values.technologies = "[]";
  if (has("links")) {
    const v = cleanLinks(body.links);
    if (v === null) fields.links = "invalid"; else { values.links = JSON.stringify(v); provided.push("links"); }
  } else if (!partial) values.links = "[]";

  let coverId;
  if (has("cover_media_id")) {
    if (body.cover_media_id === null) { values.cover_media_id = null; coverId = null; provided.push("cover_media_id"); }
    else if (Number.isSafeInteger(body.cover_media_id) && body.cover_media_id > 0) {
      values.cover_media_id = body.cover_media_id; coverId = body.cover_media_id; provided.push("cover_media_id");
    } else fields.cover_media_id = "invalid";
  } else if (!partial) values.cover_media_id = null;

  let galleryIds;
  if (has("gallery")) {
    const v = cleanGalleryIds(body.gallery);
    if (v === null) fields.gallery = "invalid"; else { values.gallery = JSON.stringify(v); galleryIds = v; provided.push("gallery"); }
  } else if (!partial) values.gallery = "[]";

  if (has("sort_order")) {
    const v = body.sort_order;
    if (!Number.isSafeInteger(v) || v < -10000 || v > 10000) fields.sort_order = "invalid";
    else { values.sort_order = v; provided.push("sort_order"); }
  } else if (!partial) values.sort_order = 0;

  collectUnknownKeys(body, PROJECT_ORDER, partial ? [] : ["status", "published_at"], fields);
  return { values, provided, fields, media: { coverId, galleryIds } };
}

function parseArticleFields(body, { partial }) {
  const fields = Object.create(null);
  const values = {};
  const provided = [];
  const has = (key) => Object.hasOwn(body, key);

  if (!partial || has("slug")) {
    const raw = typeof body.slug === "string" ? body.slug.trim() : null;
    if (raw === null || raw === "" || cpLen(raw) > 80 || !SLUG_RE.test(raw)) fields.slug = "invalid";
    else { values.slug = raw; provided.push("slug"); }
  }
  if (!partial || has("title")) {
    const v = cleanText(body.title, { min: 1, max: 160 });
    if (v === null) fields.title = "invalid"; else { values.title = v; provided.push("title"); }
  }
  for (const [key, max, multiline] of [["excerpt", 500, true], ["body", 50000, true], ["seo_title", 120, false], ["seo_description", 320, false]]) {
    if (has(key)) {
      const v = cleanText(body[key], { min: 0, max, multiline });
      if (v === null) fields[key] = "invalid"; else { values[key] = v; provided.push(key); }
    } else if (!partial) values[key] = "";
  }
  if (has("categories")) {
    const v = cleanStringArray(body.categories, { maxItems: 10, maxItemLength: 40 });
    if (v === null) fields.categories = "invalid"; else { values.categories = JSON.stringify(v); provided.push("categories"); }
  } else if (!partial) values.categories = "[]";

  let coverId;
  if (has("cover_media_id")) {
    if (body.cover_media_id === null) { values.cover_media_id = null; coverId = null; provided.push("cover_media_id"); }
    else if (Number.isSafeInteger(body.cover_media_id) && body.cover_media_id > 0) {
      values.cover_media_id = body.cover_media_id; coverId = body.cover_media_id; provided.push("cover_media_id");
    } else fields.cover_media_id = "invalid";
  } else if (!partial) values.cover_media_id = null;

  if (has("published_at")) {
    const v = parsePublishedAt(body.published_at);
    if (v === undefined) fields.published_at = "invalid";
    else { values.published_at = v; provided.push("published_at"); }
  } else if (!partial) values.published_at = null;

  collectUnknownKeys(body, ARTICLE_ORDER, partial ? [] : ["status"], fields);
  return { values, provided, fields, media: { coverId } };
}

async function requireAdminRead(request, env) {
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: false });
  return db;
}

async function requireAdminMutation(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  await consumeRateLimit(db, env, {
    scope: "admin_mutation",
    identifier: `admin:${session.user_id}`,
    windowSeconds: 600,
    limit: limitFromEnv(env, "CMS_ADMIN_MUTATION_LIMIT", 60),
  });
  return { db, session };
}

function adminId(params) {
  const id = parsePositiveInt(params?.id);
  if (id === null) throw new ApiError(404, "not_found");
  return id;
}

function isSlugConflict(error) {
  const message = String(error?.message || error || "");
  return message.includes("UNIQUE constraint failed") && message.includes("slug");
}

async function slugTaken(db, table, slug, excludeId = null) {
  const row = await db.prepare(`SELECT id FROM ${table} WHERE slug = ?`).bind(slug).first();
  return Boolean(row) && row.id !== excludeId;
}

// Admin media lookup: returns rows incl. soft-deleted so callers can
// distinguish missing vs deleted references. Valid = exists && not deleted.
async function fetchAdminMedia(db, ids) {
  const unique = [...new Set(ids)];
  const byId = new Map();
  if (unique.length === 0) return byId;
  const placeholders = unique.map(() => "?").join(", ");
  const { results } = await db
    .prepare(`SELECT id, object_key, alt_text, source_kind, source_url, deleted_at FROM media WHERE id IN (${placeholders})`)
    .bind(...unique)
    .all();
  for (const row of results || []) byId.set(row.id, row);
  return byId;
}

function mediaUsable(row) {
  return Boolean(row) && (row.deleted_at === null || row.deleted_at === undefined);
}

async function assertRefsValid(db, coverId, galleryIds) {
  const fields = {};
  const ids = [...(coverId ? [coverId] : []), ...(galleryIds || [])];
  if (ids.length > 0) {
    const byId = await fetchAdminMedia(db, ids);
    if (coverId && !mediaUsable(byId.get(coverId))) fields.cover_media_id = "invalid_media_ref";
    if ((galleryIds || []).some((id) => !mediaUsable(byId.get(id)))) fields.gallery = "invalid_media_ref";
  }
  if (Object.keys(fields).length > 0) throw invalidFields(fields);
}

async function assertPublishableMedia(db, coverId, galleryIds) {
  const ids = [...(coverId ? [coverId] : []), ...(galleryIds || [])];
  if (ids.length === 0) return;
  const byId = await fetchAdminMedia(db, ids);
  for (const id of ids) {
    if (!mediaUsable(byId.get(id))) throw new ApiError(400, "invalid_media_ref");
  }
  for (const id of ids) {
    const media = byId.get(id);
    if (typeof media.alt_text !== "string" || media.alt_text.trim() === "") {
      throw new ApiError(400, "media_alt_required");
    }
  }
}

async function projectViews(db, rows) {
  const ids = [];
  for (const row of rows) {
    if (row.cover_media_id) ids.push(row.cover_media_id);
    ids.push(...parseGalleryIds(row.gallery));
  }
  const mediaById = await fetchPublicMediaByIds(db, ids);
  return rows.map((row) => ({
    ...serializeProject(row, mediaById),
    status: row.status,
    cover_media_id: row.cover_media_id ?? null,
    gallery_ids: parseGalleryIds(row.gallery),
    created_at: row.created_at,
    updated_at: row.updated_at,
    deleted_at: row.deleted_at ?? null,
  }));
}

async function articleViews(db, rows) {
  const ids = rows.map((row) => row.cover_media_id).filter(Boolean);
  const mediaById = await fetchPublicMediaByIds(db, ids);
  return rows.map((row) => ({
    ...serializeArticle(row, mediaById),
    status: row.status,
    cover_media_id: row.cover_media_id ?? null,
    created_at: row.created_at,
    updated_at: row.updated_at,
    deleted_at: row.deleted_at ?? null,
  }));
}

async function getProjectRow(db, id) {
  return db.prepare(`SELECT ${ADMIN_PROJECT_COLUMNS} FROM projects WHERE id = ?`).bind(id).first();
}

async function getArticleRow(db, id) {
  return db.prepare(`SELECT ${ADMIN_ARTICLE_COLUMNS} FROM articles WHERE id = ?`).bind(id).first();
}

async function loadProjectLive(db, id) {
  const row = await getProjectRow(db, id);
  if (!row || row.deleted_at !== null && row.deleted_at !== undefined) throw new ApiError(404, "not_found");
  return row;
}

async function loadArticleLive(db, id) {
  const row = await getArticleRow(db, id);
  if (!row || row.deleted_at !== null && row.deleted_at !== undefined) throw new ApiError(404, "not_found");
  return row;
}


// ------------------------------------------------------------------ projects

export async function handleListAdminProjects(request, env) {
  const db = await requireAdminRead(request, env);
  const url = new URL(request.url);
  const { page, pageSize } = parsePagination(url);
  const offset = (page - 1) * pageSize;

  const where = [];
  const binds = [];
  if (url.searchParams.get("deleted") !== "1") where.push("deleted_at IS NULL");
  const statusParam = url.searchParams.get("status");
  if (statusParam !== null && statusParam !== "") {
    if (!CONTENT_STATUSES.includes(statusParam)) throw new ApiError(400, "invalid_status");
    where.push("status = ?");
    binds.push(statusParam);
  }
  const categoryParam = url.searchParams.get("category");
  if (categoryParam !== null && categoryParam.trim() !== "") {
    const category = categoryParam.trim();
    if (cpLen(category) > 60 || SINGLE_LINE_CONTROL_RE.test(category)) {
      throw new ApiError(400, "invalid_category");
    }
    where.push("category = ?");
    binds.push(category);
  }
  const q = (url.searchParams.get("q") || "").trim();
  if (q !== "") {
    const pattern = `%${escapeLike(truncateUtf8(q, 42))}%`;
    where.push("(title LIKE ? ESCAPE '\\' OR slug LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern, pattern);
  }
  const whereSql = `WHERE ${where.join(" AND ")}`;
  const totalRow = await db.prepare(`SELECT COUNT(*) AS total FROM projects ${whereSql}`).bind(...binds).first();
  const { results } = await db
    .prepare(
      `SELECT ${ADMIN_PROJECT_COLUMNS} FROM projects ${whereSql}
       ORDER BY sort_order ASC, updated_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(...binds, pageSize, offset)
    .all();
  const projects = await projectViews(db, results || []);
  return jsonResponse(200, { projects, total: totalRow?.total ?? 0, page, pageSize });
}

export async function handleGetAdminProject(request, env, params) {
  const db = await requireAdminRead(request, env);
  const row = await getProjectRow(db, adminId(params));
  if (!row) throw new ApiError(404, "not_found");
  const [project] = await projectViews(db, [row]);
  return jsonResponse(200, { project });
}

export async function handleCreateAdminProject(request, env) {
  const { db, session } = await requireAdminMutation(request, env);
  const body = await readJsonBody(request, { maxBytes: PROJECT_BODY_MAX_BYTES });
  const parsed = parseProjectFields(body, { partial: false });
  if (Object.keys(parsed.fields).length > 0) throw invalidFields(parsed.fields);
  const v = parsed.values;
  if (await slugTaken(db, "projects", v.slug)) throw new ApiError(409, "slug_taken");
  await assertRefsValid(db, parsed.media.coverId ?? null, parsed.media.galleryIds || []);

  const now = nowSeconds();
  const stmt = db
    .prepare(
      `INSERT INTO projects (slug, title, summary, description, technologies, category, links, cover_media_id, gallery, status, sort_order, published_at, created_at, updated_at, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, NULL, ?, ?, NULL)`,
    )
    .bind(v.slug, v.title, v.summary, v.description, v.technologies, v.category, v.links, v.cover_media_id, v.gallery, v.sort_order, now, now);
  const audit = cmsAuditStatement(db, {
    actorUserId: session.user_id,
    action: "project_created",
    targetType: "project",
    metadata: { status: "draft" },
    targetIdFromLastInsert: true,
  });
  let createdId;
  try {
    const results = await commitWithAudit(db, stmt, audit);
    createdId = results?.[0]?.meta?.last_row_id;
  } catch (error) {
    if (isSlugConflict(error)) throw new ApiError(409, "slug_taken");
    throw error;
  }
  const row = createdId ? await getProjectRow(db, createdId) : await db.prepare(`SELECT ${ADMIN_PROJECT_COLUMNS} FROM projects WHERE slug = ?`).bind(v.slug).first();
  const [project] = await projectViews(db, [row]);
  return jsonResponse(201, { project });
}

export async function handlePatchAdminProject(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const body = await readJsonBody(request, { maxBytes: PROJECT_BODY_MAX_BYTES });
  const id = adminId(params);
  const row = await loadProjectLive(db, id);
  const parsed = parseProjectFields(body, { partial: true });
  if (Object.keys(parsed.fields).length > 0) throw invalidFields(parsed.fields);
  if (parsed.provided.length === 0) throw invalidFields({ body: "invalid" });

  const merged = {
    slug: parsed.provided.includes("slug") ? parsed.values.slug : row.slug,
    title: parsed.provided.includes("title") ? parsed.values.title : row.title,
    summary: parsed.provided.includes("summary") ? parsed.values.summary : row.summary,
    description: parsed.provided.includes("description") ? parsed.values.description : row.description,
    technologies: parsed.provided.includes("technologies") ? parsed.values.technologies : row.technologies,
    category: parsed.provided.includes("category") ? parsed.values.category : row.category,
    links: parsed.provided.includes("links") ? parsed.values.links : row.links,
    cover_media_id: parsed.provided.includes("cover_media_id") ? parsed.values.cover_media_id : row.cover_media_id,
    gallery: parsed.provided.includes("gallery") ? parsed.values.gallery : row.gallery,
    sort_order: parsed.provided.includes("sort_order") ? parsed.values.sort_order : row.sort_order,
  };
  if (merged.slug !== row.slug && (await slugTaken(db, "projects", merged.slug, id))) {
    throw new ApiError(409, "slug_taken");
  }
  const coverId = parsed.media.coverId !== undefined ? parsed.media.coverId : row.cover_media_id;
  const galleryIds = parsed.media.galleryIds !== undefined ? parsed.media.galleryIds : parseGalleryIds(row.gallery);
  await assertRefsValid(db, coverId || null, galleryIds);

  const now = nowSeconds();
  // Conditional update (complete remediation): marker write + CAS on
  // updated_at and every pre-read field value, so a concurrent writer that
  // committed in between (including same-second, via the all-field values)
  // makes this update apply zero rows and write no audit; the loser reloads
  // to a deterministic 404/409 instead of overwriting newer values.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare(
      `UPDATE projects SET slug = ?, title = ?, summary = ?, description = ?, technologies = ?, category = ?, links = ?, cover_media_id = ?, gallery = ?, sort_order = ?, updated_at = ?
       WHERE id = ? AND deleted_at IS NULL AND updated_at = ?
         AND slug = ? AND title = ? AND summary = ? AND description = ? AND technologies = ? AND category = ? AND links = ? AND cover_media_id IS ? AND gallery = ? AND sort_order = ?`,
    )
    .bind(
      merged.slug, merged.title, merged.summary, merged.description, merged.technologies, merged.category, merged.links, merged.cover_media_id, merged.gallery, merged.sort_order, marker,
      id, row.updated_at,
      row.slug, row.title, row.summary, row.description, row.technologies, row.category, row.links, row.cover_media_id, row.gallery, row.sort_order,
    );
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "project_updated",
    targetType: "project",
    targetId: id,
    metadata: { fields: parsed.provided },
    conditionSql: "EXISTS (SELECT 1 FROM projects WHERE id = ? AND deleted_at IS NULL AND updated_at = ?)",
    conditionBinds: [id, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE projects SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  let results;
  try {
    results = await commitWithAudit(db, stmt, audit, restoreMarker);
  } catch (error) {
    if (isSlugConflict(error)) throw new ApiError(409, "slug_taken");
    throw error;
  }
  if (!batchTripleApplied(results)) {
    const current = await getProjectRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  const [project] = await projectViews(db, [await getProjectRow(db, id)]);
  return jsonResponse(200, { project });
}

async function projectTransition(request, env, params, toStatus, action) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await loadProjectLive(db, id);
  const from = row.status;
  if (toStatus === "published") {
    if (from !== "draft" && from !== "archived") throw new ApiError(409, "invalid_status_transition");
    await assertPublishableMedia(db, row.cover_media_id, parseGalleryIds(row.gallery));
  } else if (toStatus === "draft") {
    if (from !== "published") throw new ApiError(409, "invalid_status_transition");
  } else if (from === "archived") {
    throw new ApiError(409, "invalid_status_transition");
  }
  const now = nowSeconds();
  // Conditional transition: CAS on the pre-read status/updated_at/
  // published_at plus the marker triple, so a concurrent transition,
  // soft-delete, restore or patch committing in between makes this apply
  // zero rows with no audit; double transitions cannot both succeed.
  const marker = cmsAuditMarkerTimestamp(now);
  const cas = "WHERE id = ? AND deleted_at IS NULL AND status = ? AND updated_at = ? AND published_at IS ?";
  const stmt = toStatus === "published"
    ? db.prepare(`UPDATE projects SET status = 'published', published_at = ?, updated_at = ? ${cas}`).bind(row.published_at ?? now, marker, id, from, row.updated_at, row.published_at ?? null)
    : db.prepare(`UPDATE projects SET status = ?, updated_at = ? ${cas}`).bind(toStatus, marker, id, from, row.updated_at, row.published_at ?? null);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action,
    targetType: "project",
    targetId: id,
    metadata: { from, to: toStatus },
    conditionSql: "EXISTS (SELECT 1 FROM projects WHERE id = ? AND deleted_at IS NULL AND updated_at = ?)",
    conditionBinds: [id, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE projects SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await getProjectRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  const [project] = await projectViews(db, [await getProjectRow(db, id)]);
  return jsonResponse(200, { project });
}

export async function handlePublishAdminProject(request, env, params) {
  return projectTransition(request, env, params, "published", "project_published");
}

export async function handleUnpublishAdminProject(request, env, params) {
  return projectTransition(request, env, params, "draft", "project_unpublished");
}

export async function handleArchiveAdminProject(request, env, params) {
  return projectTransition(request, env, params, "archived", "project_archived");
}

export async function handleSoftDeleteAdminProject(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await loadProjectLive(db, id);
  const now = nowSeconds();
  // Conditional soft-delete (complete remediation): CAS on deleted_at/
  // updated_at/status plus the marker triple. A concurrent deleter wins
  // alone (loser reloads to 404 with no duplicate audit), a row purged in
  // between yields 404 (never a false 200 + audit), and a stale delete
  // cannot re-delete a just-restored row (updated_at/status moved).
  const marker = cmsAuditMarkerTimestamp(now);
  const results = await commitWithAudit(
    db,
    db
      .prepare("UPDATE projects SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL AND updated_at = ? AND status = ?")
      .bind(now, marker, id, row.updated_at, row.status),
    cmsConditionalAuditStatement(db, {
      actorUserId: session.user_id,
      action: "project_soft_deleted",
      targetType: "project",
      targetId: id,
      metadata: { from_status: row.status },
      conditionSql: "EXISTS (SELECT 1 FROM projects WHERE id = ? AND deleted_at = ? AND updated_at = ?)",
      conditionBinds: [id, now, marker],
    }),
    db
      .prepare("UPDATE projects SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at = ?")
      .bind(now, id, marker, now),
  );
  if (!batchTripleApplied(results)) {
    const current = await getProjectRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

export async function handleRestoreAdminProject(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await getProjectRow(db, id);
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_deleted");
  if (!SLUG_RE.test(row.slug) || cpLen(row.slug) > 80) throw invalidFields({ slug: "invalid" });
  if (await slugTaken(db, "projects", row.slug, id)) throw new ApiError(409, "slug_taken");

  const galleryIds = parseGalleryIds(row.gallery);
  const refIds = [...(row.cover_media_id ? [row.cover_media_id] : []), ...galleryIds];
  const byId = await fetchAdminMedia(db, refIds);
  const mediaRefWarnings = [...new Set(refIds.filter((refId) => !mediaUsable(byId.get(refId))))];

  const now = nowSeconds();
  // L7: conditional restore. The UPDATE carries an exact deleted_at
  // compare-and-swap on the observed soft-delete timestamp and writes a
  // per-batch updated_at marker; the conditional audit requires that
  // marker; a third statement restores whole-second updated_at guarded by
  // the marker. A concurrent purge (row gone), concurrent restore
  // (deleted_at already NULL), or restore+re-delete cycle therefore
  // changes no data and writes no spurious audit — and the loser reloads
  // to a deterministic 404/409 instead of dereferencing a missing row.
  const marker = cmsAuditMarkerTimestamp(now);
  const results = await commitWithAudit(
    db,
    db
      .prepare("UPDATE projects SET deleted_at = NULL, status = 'draft', updated_at = ? WHERE id = ? AND deleted_at = ? AND updated_at = ?")
      .bind(marker, id, row.deleted_at, row.updated_at),
    cmsConditionalAuditStatement(db, {
      actorUserId: session.user_id,
      action: "project_restored",
      targetType: "project",
      targetId: id,
      metadata: { from: row.status, to: "draft", media_ref_warnings: mediaRefWarnings },
      conditionSql:
        "EXISTS (SELECT 1 FROM projects WHERE id = ? AND deleted_at IS NULL AND status = 'draft' AND updated_at = ?)",
      conditionBinds: [id, marker],
    }),
    db
      .prepare("UPDATE projects SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
      .bind(now, id, marker),
  );
  if (!batchTripleApplied(results)) {
    const current = await getProjectRow(db, id);
    if (!current) throw new ApiError(404, "not_found");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_deleted");
    throw new ApiError(409, "conflict");
  }
  const restoredRow = await getProjectRow(db, id);
  if (!restoredRow) throw new ApiError(404, "not_found");
  const [project] = await projectViews(db, [restoredRow]);
  return jsonResponse(200, { project, media_ref_warnings: mediaRefWarnings });
}

// Permanent purge (final hardening): step-up required, only from the
// soft-deleted state. Hard-deletes only the project row atomically with
// its audit row; media rows/objects are never touched (gallery is JSON,
// cover is an FK to media — neither cascades here). The conditional audit
// insert fires only if the row is actually gone at audit time in the same
// batch, so a restore racing the purge cannot produce a purge audit for a
// row that survived.
export async function handlePurgeAdminProject(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await getProjectRow(db, id);
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
  await consumeStepUp(db, session);

  const stmt = db
    .prepare("DELETE FROM projects WHERE id = ? AND deleted_at = ? AND updated_at = ?")
    .bind(id, row.deleted_at, row.updated_at);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "project_purged",
    targetType: "project",
    targetId: id,
    metadata: {
      slug: row.slug,
      cover_media_id: row.cover_media_id ?? null,
      gallery_media_ids: parseGalleryIds(row.gallery),
    },
    // L1 delete discrimination: row gone AND no prior purge audit for this
    // (never-reused) id, so only the winning deleter audits.
    conditionSql:
      "NOT EXISTS (SELECT 1 FROM projects WHERE id = ?) AND NOT EXISTS (SELECT 1 FROM cms_audit_log WHERE action = 'project_purged' AND target_type = 'project' AND target_id = ?)",
    conditionBinds: [id, id],
  });
  const results = await commitWithAudit(db, stmt, audit);
  if (!batchPairApplied(results)) {
    const current = await getProjectRow(db, id);
    // No loser-200 fallback: only the DELETE+audit winner may succeed.
    if (!current) throw new ApiError(409, "conflict");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

// ------------------------------------------------------------------ articles

export async function handleListAdminArticles(request, env) {
  const db = await requireAdminRead(request, env);
  const url = new URL(request.url);
  const { page, pageSize } = parsePagination(url);
  const offset = (page - 1) * pageSize;

  const where = [];
  const binds = [];
  if (url.searchParams.get("deleted") !== "1") where.push("deleted_at IS NULL");
  const statusParam = url.searchParams.get("status");
  if (statusParam !== null && statusParam !== "") {
    if (!CONTENT_STATUSES.includes(statusParam)) throw new ApiError(400, "invalid_status");
    where.push("status = ?");
    binds.push(statusParam);
  }
  const q = (url.searchParams.get("q") || "").trim();
  if (q !== "") {
    const pattern = `%${escapeLike(truncateUtf8(q, 42))}%`;
    where.push("(title LIKE ? ESCAPE '\\' OR excerpt LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern, pattern);
  }
  const whereSql = `WHERE ${where.join(" AND ")}`;
  const totalRow = await db.prepare(`SELECT COUNT(*) AS total FROM articles ${whereSql}`).bind(...binds).first();
  const { results } = await db
    .prepare(
      `SELECT ${ADMIN_ARTICLE_COLUMNS} FROM articles ${whereSql}
       ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(...binds, pageSize, offset)
    .all();
  const articles = await articleViews(db, results || []);
  return jsonResponse(200, { articles, total: totalRow?.total ?? 0, page, pageSize });
}

export async function handleGetAdminArticle(request, env, params) {
  const db = await requireAdminRead(request, env);
  const row = await getArticleRow(db, adminId(params));
  if (!row) throw new ApiError(404, "not_found");
  const [article] = await articleViews(db, [row]);
  return jsonResponse(200, { article });
}

export async function handleCreateAdminArticle(request, env) {
  const { db, session } = await requireAdminMutation(request, env);
  const body = await readJsonBody(request, { maxBytes: ARTICLE_BODY_MAX_BYTES });
  const parsed = parseArticleFields(body, { partial: false });
  if (Object.keys(parsed.fields).length > 0) throw invalidFields(parsed.fields);
  const v = parsed.values;
  if (await slugTaken(db, "articles", v.slug)) throw new ApiError(409, "slug_taken");
  await assertRefsValid(db, parsed.media.coverId ?? null, []);

  const now = nowSeconds();
  const stmt = db
    .prepare(
      `INSERT INTO articles (slug, title, excerpt, body, categories, cover_media_id, status, published_at, seo_title, seo_description, created_at, updated_at, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, NULL)`,
    )
    .bind(v.slug, v.title, v.excerpt, v.body, v.categories, v.cover_media_id, v.published_at, v.seo_title, v.seo_description, now, now);
  const audit = cmsAuditStatement(db, {
    actorUserId: session.user_id,
    action: "article_created",
    targetType: "article",
    metadata: { status: "draft" },
    targetIdFromLastInsert: true,
  });
  let createdId;
  try {
    const results = await commitWithAudit(db, stmt, audit);
    createdId = results?.[0]?.meta?.last_row_id;
  } catch (error) {
    if (isSlugConflict(error)) throw new ApiError(409, "slug_taken");
    throw error;
  }
  const row = createdId ? await getArticleRow(db, createdId) : await db.prepare(`SELECT ${ADMIN_ARTICLE_COLUMNS} FROM articles WHERE slug = ?`).bind(v.slug).first();
  const [article] = await articleViews(db, [row]);
  return jsonResponse(201, { article });
}

export async function handlePatchAdminArticle(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const body = await readJsonBody(request, { maxBytes: ARTICLE_BODY_MAX_BYTES });
  const id = adminId(params);
  const row = await loadArticleLive(db, id);
  const parsed = parseArticleFields(body, { partial: true });
  if (Object.keys(parsed.fields).length > 0) throw invalidFields(parsed.fields);
  if (parsed.provided.length === 0) throw invalidFields({ body: "invalid" });
  // published_at (the schedule) is editable only while draft.
  if (parsed.provided.includes("published_at") && row.status !== "draft") {
    throw invalidFields({ published_at: "invalid" });
  }

  const merged = {
    slug: parsed.provided.includes("slug") ? parsed.values.slug : row.slug,
    title: parsed.provided.includes("title") ? parsed.values.title : row.title,
    excerpt: parsed.provided.includes("excerpt") ? parsed.values.excerpt : row.excerpt,
    body: parsed.provided.includes("body") ? parsed.values.body : row.body,
    categories: parsed.provided.includes("categories") ? parsed.values.categories : row.categories,
    cover_media_id: parsed.provided.includes("cover_media_id") ? parsed.values.cover_media_id : row.cover_media_id,
    published_at: parsed.provided.includes("published_at") ? parsed.values.published_at : row.published_at,
    seo_title: parsed.provided.includes("seo_title") ? parsed.values.seo_title : row.seo_title,
    seo_description: parsed.provided.includes("seo_description") ? parsed.values.seo_description : row.seo_description,
  };
  if (merged.slug !== row.slug && (await slugTaken(db, "articles", merged.slug, id))) {
    throw new ApiError(409, "slug_taken");
  }
  const coverId = parsed.media.coverId !== undefined ? parsed.media.coverId : row.cover_media_id;
  await assertRefsValid(db, coverId || null, []);

  const now = nowSeconds();
  // Conditional update (complete remediation): marker write + CAS on
  // updated_at and every pre-read field value (nullable columns via IS),
  // so concurrent writers — including same-second ones — cannot be
  // silently overwritten; the loser reloads to a deterministic 404/409
  // and writes no audit.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare(
      `UPDATE articles SET slug = ?, title = ?, excerpt = ?, body = ?, categories = ?, cover_media_id = ?, published_at = ?, seo_title = ?, seo_description = ?, updated_at = ?
       WHERE id = ? AND deleted_at IS NULL AND updated_at = ?
         AND slug = ? AND title = ? AND excerpt = ? AND body = ? AND categories = ? AND cover_media_id IS ? AND published_at IS ? AND seo_title IS ? AND seo_description IS ?`,
    )
    .bind(
      merged.slug, merged.title, merged.excerpt, merged.body, merged.categories, merged.cover_media_id, merged.published_at, merged.seo_title, merged.seo_description, marker,
      id, row.updated_at,
      row.slug, row.title, row.excerpt, row.body, row.categories, row.cover_media_id, row.published_at, row.seo_title, row.seo_description,
    );
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "article_updated",
    targetType: "article",
    targetId: id,
    metadata: { fields: parsed.provided },
    conditionSql: "EXISTS (SELECT 1 FROM articles WHERE id = ? AND deleted_at IS NULL AND updated_at = ?)",
    conditionBinds: [id, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE articles SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  let results;
  try {
    results = await commitWithAudit(db, stmt, audit, restoreMarker);
  } catch (error) {
    if (isSlugConflict(error)) throw new ApiError(409, "slug_taken");
    throw error;
  }
  if (!batchTripleApplied(results)) {
    const current = await getArticleRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  const [article] = await articleViews(db, [await getArticleRow(db, id)]);
  return jsonResponse(200, { article });
}

async function articleTransition(request, env, params, toStatus, action) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await loadArticleLive(db, id);
  const from = row.status;
  if (toStatus === "published") {
    if (from !== "draft" && from !== "archived") throw new ApiError(409, "invalid_status_transition");
    await assertPublishableMedia(db, row.cover_media_id, []);
  } else if (toStatus === "draft") {
    if (from !== "published") throw new ApiError(409, "invalid_status_transition");
  } else if (from === "archived") {
    throw new ApiError(409, "invalid_status_transition");
  }
  const now = nowSeconds();
  // Conditional transition (complete remediation): CAS on the pre-read
  // status/updated_at/published_at plus the marker triple — concurrent
  // transitions, deletes, restores or patches committing in between make
  // this apply zero rows with no audit.
  const marker = cmsAuditMarkerTimestamp(now);
  const cas = "WHERE id = ? AND deleted_at IS NULL AND status = ? AND updated_at = ? AND published_at IS ?";
  const stmt = toStatus === "published"
    ? db.prepare(`UPDATE articles SET status = 'published', published_at = ?, updated_at = ? ${cas}`).bind(row.published_at ?? now, marker, id, from, row.updated_at, row.published_at ?? null)
    : db.prepare(`UPDATE articles SET status = ?, updated_at = ? ${cas}`).bind(toStatus, marker, id, from, row.updated_at, row.published_at ?? null);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action,
    targetType: "article",
    targetId: id,
    metadata: { from, to: toStatus },
    conditionSql: "EXISTS (SELECT 1 FROM articles WHERE id = ? AND deleted_at IS NULL AND updated_at = ?)",
    conditionBinds: [id, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE articles SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await getArticleRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  const [article] = await articleViews(db, [await getArticleRow(db, id)]);
  return jsonResponse(200, { article });
}

export async function handlePublishAdminArticle(request, env, params) {
  return articleTransition(request, env, params, "published", "article_published");
}

export async function handleUnpublishAdminArticle(request, env, params) {
  return articleTransition(request, env, params, "draft", "article_unpublished");
}

export async function handleArchiveAdminArticle(request, env, params) {
  return articleTransition(request, env, params, "archived", "article_archived");
}

export async function handleSoftDeleteAdminArticle(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await loadArticleLive(db, id);
  const now = nowSeconds();
  // Conditional soft-delete (complete remediation), mirroring projects:
  // CAS on deleted_at/updated_at/status plus the marker triple; losers
  // reload to deterministic 404/409 with no duplicate or spurious audit.
  const marker = cmsAuditMarkerTimestamp(now);
  const results = await commitWithAudit(
    db,
    db
      .prepare("UPDATE articles SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL AND updated_at = ? AND status = ?")
      .bind(now, marker, id, row.updated_at, row.status),
    cmsConditionalAuditStatement(db, {
      actorUserId: session.user_id,
      action: "article_soft_deleted",
      targetType: "article",
      targetId: id,
      metadata: { from_status: row.status },
      conditionSql: "EXISTS (SELECT 1 FROM articles WHERE id = ? AND deleted_at = ? AND updated_at = ?)",
      conditionBinds: [id, now, marker],
    }),
    db
      .prepare("UPDATE articles SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at = ?")
      .bind(now, id, marker, now),
  );
  if (!batchTripleApplied(results)) {
    const current = await getArticleRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

export async function handleRestoreAdminArticle(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await getArticleRow(db, id);
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_deleted");
  if (!SLUG_RE.test(row.slug) || cpLen(row.slug) > 80) throw invalidFields({ slug: "invalid" });
  if (await slugTaken(db, "articles", row.slug, id)) throw new ApiError(409, "slug_taken");

  const refIds = row.cover_media_id ? [row.cover_media_id] : [];
  const byId = await fetchAdminMedia(db, refIds);
  const mediaRefWarnings = [...new Set(refIds.filter((refId) => !mediaUsable(byId.get(refId))))];

  const now = nowSeconds();
  // L7: conditional restore, mirroring handleRestoreAdminProject — exact
  // deleted_at compare-and-swap, per-batch updated_at marker, conditional
  // audit requiring the marker, marker restore as statement three.
  const marker = cmsAuditMarkerTimestamp(now);
  const results = await commitWithAudit(
    db,
    db
      .prepare("UPDATE articles SET deleted_at = NULL, status = 'draft', updated_at = ? WHERE id = ? AND deleted_at = ? AND updated_at = ?")
      .bind(marker, id, row.deleted_at, row.updated_at),
    cmsConditionalAuditStatement(db, {
      actorUserId: session.user_id,
      action: "article_restored",
      targetType: "article",
      targetId: id,
      metadata: { from: row.status, to: "draft", media_ref_warnings: mediaRefWarnings },
      conditionSql:
        "EXISTS (SELECT 1 FROM articles WHERE id = ? AND deleted_at IS NULL AND status = 'draft' AND updated_at = ?)",
      conditionBinds: [id, marker],
    }),
    db
      .prepare("UPDATE articles SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
      .bind(now, id, marker),
  );
  if (!batchTripleApplied(results)) {
    const current = await getArticleRow(db, id);
    if (!current) throw new ApiError(404, "not_found");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_deleted");
    throw new ApiError(409, "conflict");
  }
  const restoredRow = await getArticleRow(db, id);
  if (!restoredRow) throw new ApiError(404, "not_found");
  const [article] = await articleViews(db, [restoredRow]);
  return jsonResponse(200, { article, media_ref_warnings: mediaRefWarnings });
}

export async function handlePurgeAdminArticle(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const id = adminId(params);
  const row = await getArticleRow(db, adminId(params));
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
  await consumeStepUp(db, session);

  const stmt = db
    .prepare("DELETE FROM articles WHERE id = ? AND deleted_at = ? AND updated_at = ?")
    .bind(id, row.deleted_at, row.updated_at);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "article_purged",
    targetType: "article",
    targetId: id,
    metadata: {
      slug: row.slug,
      cover_media_id: row.cover_media_id ?? null,
    },
    conditionSql:
      "NOT EXISTS (SELECT 1 FROM articles WHERE id = ?) AND NOT EXISTS (SELECT 1 FROM cms_audit_log WHERE action = 'article_purged' AND target_type = 'article' AND target_id = ?)",
    conditionBinds: [id, id],
  });
  const results = await commitWithAudit(db, stmt, audit);
  if (!batchPairApplied(results)) {
    const current = await getArticleRow(db, id);
    // No loser-200 fallback: only the DELETE+audit winner may succeed.
    if (!current) throw new ApiError(409, "conflict");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

// Authenticated preview: returns the public-shape serialization (drafts and
// future-scheduled included) to the admin only. Read-only: no audit row.
// Still a POST, so same-origin + CSRF are enforced like every CMS POST.
export async function handlePreviewAdminArticle(request, env, params) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: true });
  const row = await getArticleRow(db, adminId(params));
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) throw new ApiError(404, "not_found");
  const [article] = await withArticleMedia(db, [row]);
  return jsonResponse(200, { article });
}

// ---------------------------------------------------------------- site content

export async function handleListAdminSiteContent(request, env) {
  const db = await requireAdminRead(request, env);
  const { results } = await db
    .prepare("SELECT key, value, updated_at FROM site_content WHERE lang = 'en'")
    .all();
  const stored = new Map((results || []).map((row) => [row.key, row]));
  const entries = Object.keys(SITE_CONTENT_REGISTRY).sort().map((key) => {
    const def = SITE_CONTENT_REGISTRY[key];
    const row = stored.get(key);
    return {
      key,
      lang: "en",
      value: row ? row.value : null,
      updated_at: row ? row.updated_at : null,
      group: def.group,
      maxLength: def.maxLength,
      multiline: def.multiline,
    };
  });
  return jsonResponse(200, { entries, languages: [...SITE_CONTENT_LANGUAGES] });
}

export async function handlePatchAdminSiteContent(request, env, params) {
  const { db, session } = await requireAdminMutation(request, env);
  const key = typeof params?.id === "string" ? params.id : "";
  if (!Object.hasOwn(SITE_CONTENT_REGISTRY, key)) throw new ApiError(400, "invalid_key");
  const def = SITE_CONTENT_REGISTRY[key];

  const body = await readJsonBody(request, { maxBytes: SITE_CONTENT_BODY_MAX_BYTES });
  const fields = Object.create(null); // F3: safe own-property handling
  for (const bodyKey of Object.keys(body)) {
    if (bodyKey !== "value" && bodyKey !== "lang" && bodyKey !== "expected_updated_at") fields[bodyKey] = "unknown_field";
  }
  const lang = body.lang === undefined ? "en" : body.lang;
  if (lang !== "en") throw new ApiError(400, "invalid_lang");
  const value = cleanText(body.value, { min: 0, max: def.maxLength, multiline: def.multiline });
  if (value === null) fields.value = "invalid";
  else if (def.format === "email" && value !== "" && !EMAIL_RE.test(value)) fields.value = "invalid";
  // Optimistic-concurrency token from the editor's loaded entry: null when
  // the key had no stored row, else the row's updated_at at load time. A
  // stale editor therefore loses deterministically instead of silently
  // overwriting a newer value (complete remediation).
  const expected = body.expected_updated_at;
  const expectedValid =
    Object.hasOwn(body, "expected_updated_at") &&
    (expected === null || (Number.isSafeInteger(expected) && expected > 0));
  if (!expectedValid) fields.expected_updated_at = "invalid";
  if (Object.keys(fields).length > 0) throw invalidFields(fields);

  const now = nowSeconds();
  const marker = cmsAuditMarkerTimestamp(now);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "site_content_updated",
    targetType: "site_content",
    targetId: null,
    metadata: { key, length: cpLen(value) },
    conditionSql: "EXISTS (SELECT 1 FROM site_content WHERE key = ? AND lang = 'en' AND updated_at = ?)",
    conditionBinds: [key, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE site_content SET updated_at = ? WHERE key = ? AND lang = 'en' AND updated_at = ?")
    .bind(now, key, marker);
  let results;
  if (expected === null) {
    // Create-only branch: inserts only while no row exists for the key.
    const insertStmt = db
      .prepare(
        `INSERT INTO site_content (key, lang, value, updated_at)
         SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM site_content WHERE key = ? AND lang = 'en')`,
      )
      .bind(key, "en", value, marker, key);
    results = await commitWithAudit(db, insertStmt, audit, restoreMarker);
  } else {
    const updateStmt = db
      .prepare("UPDATE site_content SET value = ?, updated_at = ? WHERE key = ? AND lang = 'en' AND updated_at = ?")
      .bind(value, marker, key, expected);
    results = await commitWithAudit(db, updateStmt, audit, restoreMarker);
  }
  if (!batchTripleApplied(results)) throw new ApiError(409, "conflict");
  return jsonResponse(200, {
    entry: { key, lang: "en", value, updated_at: now, group: def.group, maxLength: def.maxLength, multiline: def.multiline },
  });
}

// ------------------------------------------------------------------ audit log

export async function handleListAdminAuditLog(request, env) {
  const db = await requireAdminRead(request, env);
  const url = new URL(request.url);
  const { page, pageSize } = parsePagination(url);
  const offset = (page - 1) * pageSize;

  const where = [];
  const binds = [];
  const action = url.searchParams.get("action");
  if (action !== null && action !== "") {
    if (cpLen(action) > 80) throw new ApiError(400, "invalid_action");
    where.push("action = ?");
    binds.push(action);
  }
  const targetType = url.searchParams.get("target_type");
  if (targetType !== null && targetType !== "") {
    if (cpLen(targetType) > 40) throw new ApiError(400, "invalid_target_type");
    where.push("target_type = ?");
    binds.push(targetType);
  }
  const targetIdParam = url.searchParams.get("target_id");
  if (targetIdParam !== null && targetIdParam !== "") {
    const targetId = parsePositiveInt(targetIdParam);
    if (targetId === null) throw new ApiError(400, "invalid_target_id");
    where.push("target_id = ?");
    binds.push(targetId);
  }
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const totalRow = await db.prepare(`SELECT COUNT(*) AS total FROM cms_audit_log ${whereSql}`).bind(...binds).first();
  const { results } = await db
    .prepare(
      `SELECT id, actor_user_id, action, target_type, target_id, metadata, created_at FROM cms_audit_log ${whereSql}
       ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(...binds, pageSize, offset)
    .all();
  const auditLog = (results || []).map((row) => {
    let metadata = {};
    try {
      const parsed = JSON.parse(row.metadata ?? "{}");
      if (isPlainObj(parsed)) metadata = parsed;
    } catch { /* keep {} */ }
    return {
      id: row.id,
      actor_user_id: row.actor_user_id ?? null,
      action: row.action,
      target_type: row.target_type,
      target_id: row.target_id ?? null,
      metadata,
      created_at: row.created_at,
    };
  });
  return jsonResponse(200, { auditLog, total: totalRow?.total ?? 0, page, pageSize });
}
