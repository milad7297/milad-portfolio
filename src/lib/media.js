// Media library (Phase 2 reference resolution + Phase 4 backend, revised
// R2-free). Media rows no longer own uploaded bytes: a row REGISTERS an
// existing image source that the Worker never stores or fetches:
//   source_kind 'asset' -> source_url is a normalized same-origin path
//     (e.g. /images/hero.jpg) deployed as a Workers Static Asset.
//   source_kind 'url'   -> source_url is a validated https image URL.
//   source_kind 'r2'    -> legacy row from the former private bucket era
//     (migration 0003 default). Metadata and project/article references are
//     preserved; the bytes are no longer served by this Worker.
// Public serializers resolve asset/url rows directly to their source URL;
// references still gate visibility (only published content exposes covers),
// exactly as the old token-delivery endpoint did. Admin endpoints keep full
// session + CSRF + same-origin + rate-limit behaviour, step-up for purge and
// for replace of published-referenced media, conditional mutation+audit
// batches, and reference guards. There is deliberately NO upload endpoint:
// multipart bodies are rejected (501 upload_not_supported) rather than
// stored anywhere, and there is no orphan-bucket reconciliation anymore.

import { ApiError, assertSameOrigin, jsonResponse, readJsonBody } from "./http.js";
import { consumeStepUp, requireFullSession } from "./auth.js";
import { cmsAuditMarkerTimestamp, cmsAuditStatement, cmsConditionalAuditStatement, commitWithAudit } from "./cms-audit.js";
import { consumeRateLimit, limitFromEnv } from "./ratelimit.js";
import { escapeLike, nowSeconds, parsePositiveInt, truncateUtf8 } from "./util.js";

const PUBLIC_TOKEN_RE =
  /^([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.(?:jpg|png|webp))$/;

export function publicMediaUrl(objectKey) {
  if (typeof objectKey !== "string") return null;
  if (!objectKey.startsWith("media/")) return null;
  const token = objectKey.slice("media/".length);
  if (!PUBLIC_TOKEN_RE.test(token)) return null;
  return `/api/public/media/${token}`;
}

const TYPE_BY_EXT = { jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp" };
const EXT_RE = /\.(jpe?g|png|webp)$/i;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const ASSET_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const SOURCE_CONTROL_RE = /[\u0000-\u0020\u007F]/;

// Validate + normalize a same-origin repository asset path. Accepts a
// leading-slash path (a bare relative path is normalized to one) and
// rejects everything that could escape the static-assets root or smuggle
// a non-image: traversal/dot segments, backslashes, percent-encodings
// (including %2e), query/fragment, /api/* paths, hidden segments, and any
// extension other than jpg/jpeg/png/webp. The 128-char cap mirrors the
// media.object_key CHECK from migration 0002 (the path IS the object key).
export function normalizeAssetPath(raw) {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (text === "" || text.length > 128) return null;
  if (SOURCE_CONTROL_RE.test(text)) return null;
  if (text.includes("\\") || text.includes("%") || text.includes("?") || text.includes("#")) return null;
  const withSlash = text.startsWith("/") ? text : `/${text}`;
  if (withSlash === "/api" || withSlash.startsWith("/api/")) return null;
  const segments = withSlash.slice(1).split("/");
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") return null;
    if (segment.startsWith(".") || segment.includes("..")) return null;
    if (!ASSET_SEGMENT_RE.test(segment)) return null;
  }
  const file = segments[segments.length - 1];
  const extMatch = file.match(EXT_RE);
  if (!extMatch) return null;
  const ext = extMatch[1].toLowerCase();
  segments[segments.length - 1] = file.slice(0, file.length - extMatch[0].length) + `.${ext}`;
  return { kind: "asset", url: `/${segments.join("/")}`, contentType: TYPE_BY_EXT[ext] };
}

// Validate + normalize an external https image URL. This is purely
// syntactic: the Worker NEVER fetches the URL (no SSRF surface, no byte
// verification claim). Requires https, a public dotted hostname, no
// credentials, no fragment, and a .jpg/.jpeg/.png/.webp path (query strings
// such as signed-URL parameters are preserved). Remaining encoded dots in
// the path (%2e) are rejected; whole dot segments (%2e%2e as a full segment)
// never survive URL parsing — the parser resolves them before we see the
// path, and only the resolved canonical form is ever stored. The normalized
// href (lowercased scheme/host/extension) is what
// gets stored, so later re-validation of stored rows is stable.
export function normalizeExternalImageUrl(raw) {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (text === "" || text.length > 2048) return null;
  if (SOURCE_CONTROL_RE.test(text)) return null;
  let url;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (url.protocol !== "https:") return null;
  if (url.username !== "" || url.password !== "") return null;
  if (url.hash !== "") return null;
  const host = url.hostname.toLowerCase();
  const labels = host.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((label) => HOST_LABEL_RE.test(label))) return null;
  if (!/^[a-z]{2,}$/.test(labels[labels.length - 1])) return null;
  const pathname = url.pathname;
  if (/%2e/i.test(pathname)) return null;
  const extMatch = pathname.match(EXT_RE);
  if (!extMatch) return null;
  const ext = extMatch[1].toLowerCase();
  const cleanPath = pathname.slice(0, pathname.length - extMatch[0].length) + `.${ext}`;
  return {
    kind: "url",
    url: `${url.origin}${cleanPath}${url.search}`,
    contentType: TYPE_BY_EXT[ext],
  };
}

// Classify an admin-supplied source value. A same-origin absolute URL for
// THIS deployment's ORIGIN is normalized to its asset path; any other
// scheme (http:, javascript:, data:, file:, blob:, drive letters,
// protocol-relative //host/...) is rejected, never stored.
export function normalizeMediaSource(raw, { origin = "" } = {}) {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (text === "") return null;
  const originText = typeof origin === "string" ? origin.trim().replace(/\/+$/, "") : "";
  if (originText && text.toLowerCase().startsWith(`${originText.toLowerCase()}/`)) {
    return normalizeAssetPath(text.slice(originText.length));
  }
  if (/^https:\/\//i.test(text)) return normalizeExternalImageUrl(text);
  if (/^[a-z][a-z0-9+.-]*:/i.test(text)) return null;
  if (text.startsWith("//")) return null;
  return normalizeAssetPath(text);
}

// The resolved public URL for a stored media row, re-validated on every
// read (defense in depth against tampered/stale rows): asset/url rows
// resolve to their stored source only when it still validates exactly;
// legacy rows keep the historical token URL shape.
export function resolvePublicMedia(row) {
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) return null;
  const alt = typeof row.alt_text === "string" ? row.alt_text : "";
  const kind = typeof row.source_kind === "string" ? row.source_kind : "";
  const stored = typeof row.source_url === "string" ? row.source_url : "";
  if (kind === "asset" && stored !== "") {
    const normalized = normalizeAssetPath(stored);
    if (!normalized || normalized.url !== stored) return null;
    return { id: row.id, key: row.object_key, url: stored, alt };
  }
  if (kind === "url" && stored !== "") {
    const normalized = normalizeExternalImageUrl(stored);
    if (!normalized || normalized.url !== stored) return null;
    return { id: row.id, key: row.object_key, url: stored, alt };
  }
  const url = publicMediaUrl(row.object_key);
  if (!url) return null;
  return {
    id: row.id,
    key: row.object_key,
    url,
    alt,
  };
}

export function parseGalleryIds(value) {
  let parsed = value;
  if (typeof value === "string") {
    try {
      parsed = JSON.parse(value);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(parsed)) return [];
  return parsed.filter((id) => Number.isSafeInteger(id) && id > 0);
}

export async function fetchPublicMediaByIds(db, ids) {
  const unique = [...new Set(ids.filter((id) => Number.isSafeInteger(id) && id > 0))];
  const byId = new Map();
  if (unique.length === 0) return byId;
  const placeholders = unique.map(() => "?").join(", ");
  const { results } = await db
    .prepare(
      `SELECT id, object_key, alt_text, source_kind, source_url, deleted_at FROM media
       WHERE deleted_at IS NULL AND id IN (${placeholders})`,
    )
    .bind(...unique)
    .all();
  for (const row of results || []) {
    const resolved = resolvePublicMedia(row);
    if (resolved) byId.set(row.id, resolved);
  }
  return byId;
}

// ---------------------------------------------------------------------------
// Admin backend (Phase 4, R2-free revision):
// - Media register/replace write metadata rows only; statements are still
//   prepared before any mutation and commit atomically with their audit row.
// - Conditional UPDATEs carry their state predicates in SQL and pair with
//   conditional audit inserts, so a lost race changes neither data nor
//   audit log. Published-reference and alt-text guards are evaluated in the
//   same statement.
// ---------------------------------------------------------------------------

const SOFT_DELETE_GRACE_SECONDS = 30 * 24 * 60 * 60;
const MEDIA_BODY_MAX_BYTES = 16384;
const MEDIA_TYPES = ["image/jpeg", "image/png", "image/webp"];
// Placeholder byte count for asset/url rows (migration 0003): the Worker
// cannot know a repository file's or external host's size and never
// downloads either to measure it, so size_bytes carries no meaning for
// these rows and the admin UI shows the source kind instead of a size.
const REFERENCE_SIZE_BYTES = 1;
const SINGLE_LINE_CONTROL_RE = /[\u0000-\u001F\u007F]/;
const HSTS_VALUE = "max-age=31536000; includeSubDomains";
const ADMIN_MEDIA_COLUMNS =
  "id, object_key, display_name, content_type, size_bytes, alt_text, caption, source_kind, source_url, created_at, updated_at, deleted_at";
// Published-reference guards for conditional updates (binds: project cover
// id, gallery id / article due-now, article cover id — see call sites).
const PROJECT_PUBLISHED_GUARD_SQL =
  "NOT EXISTS (SELECT 1 FROM projects WHERE deleted_at IS NULL AND status = 'published' AND (cover_media_id = ? OR EXISTS (SELECT 1 FROM json_each(projects.gallery) je WHERE je.value = ?)))";
const ARTICLE_PUBLISHED_GUARD_SQL =
  "NOT EXISTS (SELECT 1 FROM articles WHERE deleted_at IS NULL AND status = 'published' AND published_at IS NOT NULL AND published_at <= ? AND cover_media_id = ?)";

function requireDb(env) {
  if (!env?.DB) throw new ApiError(500, "config_error");
  return env.DB;
}

async function requireMediaRead(request, env) {
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: false });
  return db;
}

async function requireMediaMutation(request, env, { register = false } = {}) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  if (register) {
    await consumeRateLimit(db, env, {
      scope: "media_register",
      identifier: `admin:${session.user_id}`,
      windowSeconds: 3600,
      limit: limitFromEnv(env, "MEDIA_REGISTER_LIMIT", 30),
    });
  } else {
    await consumeRateLimit(db, env, {
      scope: "admin_mutation",
      identifier: `admin:${session.user_id}`,
      windowSeconds: 600,
      limit: limitFromEnv(env, "CMS_ADMIN_MUTATION_LIMIT", 60),
    });
  }
  return { db, session };
}

function cpLen(text) {
  return [...text].length;
}

function cleanMediaText(value, { min = 0, max }) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (cpLen(text) < min || cpLen(text) > max) return null;
  if (SINGLE_LINE_CONTROL_RE.test(text)) return null;
  return text;
}

function sanitizeDisplayName(rawName) {
  const base = String(rawName || "").split(/[\\/]/).pop() || "";
  const cleaned = base.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  const capped = [...cleaned].slice(0, 120).join("").trim();
  return capped === "" ? "media" : capped;
}

function isUniqueError(error, needle) {
  const message = String(error?.message || error || "");
  return message.includes("UNIQUE constraint failed") && message.includes(needle);
}

// True only when both statements of a mutation+audit batch applied one row.
function batchPairApplied(results) {
  return results?.[0]?.meta?.changes === 1 && results?.[1]?.meta?.changes === 1;
}

// True only when all three statements of a marker batch applied one row:
// conditional mutation (writes the marker), conditional audit (requires
// the marker), marker restore (rewrites whole-second updated_at).
function batchTripleApplied(results) {
  return (
    results?.[0]?.meta?.changes === 1 &&
    results?.[1]?.meta?.changes === 1 &&
    results?.[2]?.meta?.changes === 1
  );
}

// Only rows referencing the requested media ids are loaded (SQL-filtered
// by id set), so JS-side reference computation stays bounded by the ids a
// handler actually needs — never by total table size. Callers pass a single
// id (mutations) or one page of ids (list).
async function loadLiveRefs(db, ids) {
  const clean = [...new Set((ids || []).filter((id) => Number.isSafeInteger(id) && id > 0))];
  if (clean.length === 0) return { projects: [], articles: [] };
  const ph = clean.map(() => "?").join(",");
  const projects = await db
    .prepare(
      `SELECT cover_media_id, gallery, status FROM projects WHERE deleted_at IS NULL AND (cover_media_id IN (${ph}) OR EXISTS (SELECT 1 FROM json_each(projects.gallery) je WHERE je.value IN (${ph})))`,
    )
    .bind(...clean, ...clean)
    .all();
  const articles = await db
    .prepare(
      `SELECT cover_media_id, status, published_at FROM articles WHERE deleted_at IS NULL AND cover_media_id IN (${ph})`,
    )
    .bind(...clean)
    .all();
  return { projects: projects.results || [], articles: articles.results || [] };
}

// referenced_by per media id: 'published' (counts toward the soft-delete
// block rule: published project cover/gallery, or published-and-due article
// cover), else 'draft' (any other live reference), else 'none'.
function computeReferencedBy(refs, now) {
  const publishedRefs = new Map();
  const anyRefs = new Map();
  const mark = (map, id) => map.set(id, (map.get(id) || 0) + 1);
  for (const project of refs.projects) {
    const ids = [...(project.cover_media_id ? [project.cover_media_id] : []), ...parseGalleryIds(project.gallery)];
    for (const id of ids) {
      mark(anyRefs, id);
      if (project.status === "published") mark(publishedRefs, id);
    }
  }
  for (const article of refs.articles) {
    if (!article.cover_media_id) continue;
    mark(anyRefs, article.cover_media_id);
    if (
      article.status === "published" &&
      article.published_at !== null && article.published_at !== undefined &&
      article.published_at <= now
    ) {
      mark(publishedRefs, article.cover_media_id);
    }
  }
  return { publishedRefs, anyRefs };
}

function mediaView(row, referencedBy) {
  const kind =
    row.source_kind === "asset" || row.source_kind === "url" || row.source_kind === "r2" ? row.source_kind : "r2";
  return {
    id: row.id,
    object_key: row.object_key,
    source_kind: kind,
    source_url: typeof row.source_url === "string" ? row.source_url : null,
    // For deleted rows resolvePublicMedia returns null; the admin detail
    // view still shows source_url above so a deleted item stays inspectable.
    url: resolvePublicMedia(row)?.url ?? null,
    display_name: row.display_name,
    content_type: row.content_type,
    size_bytes: row.size_bytes,
    alt_text: row.alt_text,
    caption: row.caption,
    referenced_by: referencedBy,
    created_at: row.created_at,
    updated_at: row.updated_at,
    deleted_at: row.deleted_at ?? null,
    purge_eligible_at: row.deleted_at !== null && row.deleted_at !== undefined
      ? row.deleted_at + SOFT_DELETE_GRACE_SECONDS
      : null,
  };
}

async function getMediaRow(db, id) {
  return db.prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media WHERE id = ?`).bind(id).first();
}

function mediaId(params) {
  const id = parsePositiveInt(params?.id);
  if (id === null) throw new ApiError(404, "not_found");
  return id;
}

// ------------------------------------------------------------- public delivery
// The Worker no longer stores or serves image bytes. asset/url media resolve
// directly to their source in the public serializers (see
// resolvePublicMedia), so this historical token endpoint has nothing to
// serve: after strict token-shape validation it always fails closed with
// 404, indistinguishable from an unknown token. Legacy r2 rows therefore
// degrade to a missing image rather than an error leak, and published
// references to them stay intact in D1 for repointing.

export async function handlePublicMedia(request, env, params) {
  const token = typeof params?.id === "string" ? params.id : "";
  if (!PUBLIC_TOKEN_RE.test(token)) throw new ApiError(404, "not_found");
  throw new ApiError(404, "not_found");
}

// ---------------------------------------------------------------- admin reads

export async function handleListAdminMedia(request, env) {
  const db = await requireMediaRead(request, env);
  const url = new URL(request.url);
  const page = parsePositiveInt(url.searchParams.get("page"), 1);
  const pageSizeRaw = parsePositiveInt(url.searchParams.get("pageSize"), 25);
  if (page === null || pageSizeRaw === null || page > 1000) throw new ApiError(400, "invalid_pagination");
  const pageSize = Math.min(pageSizeRaw, 50);
  const offset = (page - 1) * pageSize;

  const where = [];
  const binds = [];
  const includeDeleted = url.searchParams.get("deleted") === "1";
  if (!includeDeleted) where.push("deleted_at IS NULL");
  const typeParam = url.searchParams.get("type");
  if (typeParam !== null && typeParam !== "") {
    if (!MEDIA_TYPES.includes(typeParam)) throw new ApiError(400, "invalid_type");
    where.push("content_type = ?");
    binds.push(typeParam);
  }
  const q = (url.searchParams.get("q") || "").trim();
  if (q !== "") {
    const pattern = `%${escapeLike(truncateUtf8(q, 42))}%`;
    where.push("(display_name LIKE ? ESCAPE '\\' OR object_key LIKE ? ESCAPE '\\' OR source_url LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern, pattern);
  }
  if (url.searchParams.get("unused") === "1") {
    // Unused = referenced by no live project/article (cover or gallery).
    // Expressed as correlated NOT EXISTS anti-joins so COUNT and the
    // LIMIT/OFFSET page query stay fully SQL-bounded (L6): no unbounded
    // id set is ever materialized in JavaScript, whatever the library size.
    where.push(
      "NOT EXISTS (SELECT 1 FROM projects WHERE projects.deleted_at IS NULL AND (projects.cover_media_id = media.id OR EXISTS (SELECT 1 FROM json_each(projects.gallery) je WHERE je.value = media.id)))",
      "NOT EXISTS (SELECT 1 FROM articles WHERE articles.deleted_at IS NULL AND articles.cover_media_id = media.id)",
    );
  }
  const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
  const orderSql = "ORDER BY created_at DESC, id DESC";

  const referencedByOf = (id) => (publishedRefs.has(id) ? "published" : anyRefs.has(id) ? "draft" : "none");

  const totalRow = await db
    .prepare(`SELECT COUNT(*) AS total FROM media ${whereSql}`)
    .bind(...binds)
    .first();
  const total = totalRow?.total ?? 0;
  const { results } = await db
    .prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media ${whereSql} ${orderSql} LIMIT ? OFFSET ?`)
    .bind(...binds, pageSize, offset)
    .all();
  const rows = results || [];
  // Reference computation is scoped to this page's ids in SQL (see
  // loadLiveRefs); media rows themselves are paginated in SQL (F7).
  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db, rows.map((r) => r.id)), nowSeconds());

  const media = rows.map((row) => mediaView(row, referencedByOf(row.id)));
  return jsonResponse(200, { media, total, page, pageSize });
}

export async function handleGetAdminMedia(request, env, params) {
  const db = await requireMediaRead(request, env);
  const row = await getMediaRow(db, mediaId(params));
  if (!row) throw new ApiError(404, "not_found");
  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db, [row.id]), nowSeconds());
  const referencedBy = publishedRefs.has(row.id) ? "published" : anyRefs.has(row.id) ? "draft" : "none";
  return jsonResponse(200, { media: mediaView(row, referencedBy) });
}

export async function handleGetAdminMediaContent(request, env, params) {
  const db = await requireMediaRead(request, env);
  const row = await getMediaRow(db, mediaId(params));
  if (!row) throw new ApiError(404, "not_found");
  // asset/url rows: the bytes live at the registered source (deployed
  // static asset or external host), never in this Worker. Redirect the
  // authenticated admin browser there; the response itself carries no
  // image bytes and is never cacheable. Legacy r2 rows have no byte store
  // anymore and fail closed with 404.
  if (row.source_kind !== "asset" && row.source_kind !== "url") {
    throw new ApiError(404, "not_found");
  }
  const resolved = resolvePublicMedia({ ...row, deleted_at: null });
  if (!resolved) throw new ApiError(404, "not_found");
  if (!resolved.url.startsWith("/") && !resolved.url.startsWith("https://")) {
    throw new ApiError(404, "not_found");
  }
  return new Response(null, {
    status: 302,
    headers: {
      location: resolved.url,
      "cache-control": "private, no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "strict-transport-security": HSTS_VALUE,
    },
  });
}

// ------------------------------------------------------------------- mutations

// There is no file-upload mutation anymore. Registering media records an
// EXISTING source (a deployed repository asset path or a validated https
// image URL); the Worker stores no bytes and fetches nothing. Multipart
// bodies (the historical upload/replace shape) are rejected outright with
// 501 upload_not_supported — after authentication, before any parsing —
// so an old client can never believe an upload succeeded.

function assertNotMultipartUpload(request) {
  const contentType = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (contentType === "multipart/form-data") {
    throw new ApiError(501, "upload_not_supported");
  }
}

const REGISTER_ORDER = ["source", "display_name", "alt_text", "caption"];
const REPLACE_ORDER = ["source", "display_name"];

// Shared JSON body validation for register/replace sources. Returns the
// normalized source plus validated optional metadata. Unknown fields
// (including __proto__/constructor) are rejected fail-closed (F3 style).
async function parseMediaSourceBody(request, env, { order, requireAltCaption = false }) {
  assertNotMultipartUpload(request);
  const body = await readJsonBody(request, { maxBytes: MEDIA_BODY_MAX_BYTES });
  const fields = Object.create(null);
  for (const key of Object.keys(body)) {
    if (!order.includes(key)) fields[key] = "unknown_field";
  }
  const source = normalizeMediaSource(body.source, { origin: env?.ORIGIN || "" });
  if (!source) fields.source = "invalid";
  const values = {};
  for (const key of order) {
    if (key === "source" || !Object.hasOwn(body, key)) continue;
    const limits = { display_name: 120, alt_text: 200, caption: 300 };
    const v = cleanMediaText(body[key], { min: key === "display_name" ? 1 : 0, max: limits[key] });
    if (v === null) fields[key] = "invalid";
    else values[key] = v;
  }
  // A solely-invalid source gets the dedicated code; combined with other
  // field errors the full invalid_fields shape wins.
  if (!source && Object.keys(fields).length === 1) throw new ApiError(400, "invalid_source");
  if (Object.keys(fields).length > 0) throw new ApiError(400, "invalid_fields", { fields });
  if (requireAltCaption) {
    values.alt_text = values.alt_text ?? "";
    values.caption = values.caption ?? "";
  }
  values.display_name = values.display_name ?? defaultDisplayName(source);
  return { source, values };
}

function defaultDisplayName(source) {
  let base = "";
  try {
    base = new URL(source.url, "https://placeholder.invalid").pathname.split("/").pop() || "";
  } catch {
    base = "";
  }
  try {
    base = decodeURIComponent(base);
  } catch {
    /* keep the encoded tail; sanitizeDisplayName strips controls anyway */
  }
  return sanitizeDisplayName(base);
}

// Internal unique key for a source row: the asset path itself (already
// length-capped by validation), or a hash label for external URLs so the
// full URL lives only in source_url and object_key stays within the
// migration-0002 length constraint.
async function objectKeyForSource(source) {
  if (source.kind === "asset") return source.url;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(source.url));
  const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `url:${hex}`;
}

// For repository assets, verify the path is actually deployed when the
// ASSETS binding is available (real Worker runtimes): a HEAD against our
// own static assets must return 200 with an image content type. This makes
// "register a typo'd path" fail at registration instead of publishing a
// broken image. Unit-test environments without ASSETS skip the check.
// External URLs are NEVER fetched (no SSRF); their content type cannot be
// verified and the admin is responsible for the host they point at.
async function assertAssetDeployed(request, env, source) {
  if (source.kind !== "asset" || !env?.ASSETS) return;
  let res;
  try {
    const target = new URL(source.url, request.url);
    res = await env.ASSETS.fetch(new Request(target, { method: "HEAD" }));
  } catch {
    throw new ApiError(400, "invalid_source");
  }
  const type = String(res?.headers?.get?.("content-type") || "").split(";")[0].trim().toLowerCase();
  if (res?.status !== 200 || !MEDIA_TYPES.includes(type)) {
    throw new ApiError(400, "invalid_source");
  }
}

// Duplicate-source fast path (the UNIQUE indexes remain the race backstop).
async function sourceAlreadyRegistered(db, objectKey, sourceUrl) {
  const row = await db
    .prepare("SELECT id FROM media WHERE object_key = ? OR source_url = ?")
    .bind(objectKey, sourceUrl)
    .first();
  return Boolean(row);
}

function sourceTakenError() {
  return new ApiError(409, "source_taken");
}

export async function handleRegisterAdminMedia(request, env) {
  const { db, session } = await requireMediaMutation(request, env, { register: true });
  const { source, values } = await parseMediaSourceBody(request, env, {
    order: REGISTER_ORDER,
    requireAltCaption: true,
  });
  await assertAssetDeployed(request, env, source);
  const objectKey = await objectKeyForSource(source);
  if (await sourceAlreadyRegistered(db, objectKey, source.url)) throw sourceTakenError();

  const now = nowSeconds();
  const stmt = db
    .prepare(
      `INSERT INTO media (object_key, display_name, content_type, size_bytes, alt_text, caption, source_kind, source_url, created_at, updated_at, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
    )
    .bind(
      objectKey, values.display_name, source.contentType, REFERENCE_SIZE_BYTES,
      values.alt_text, values.caption, source.kind, source.url, now, now,
    );
  const audit = cmsAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_registered",
    targetType: "media",
    metadata: { source_kind: source.kind, content_type: source.contentType },
    targetIdFromLastInsert: true,
  });
  let results;
  try {
    results = await commitWithAudit(db, stmt, audit);
  } catch (error) {
    if (isUniqueError(error, "object_key") || isUniqueError(error, "source_url")) throw sourceTakenError();
    throw error;
  }
  const createdId = results?.[0]?.meta?.last_row_id;
  let row = null;
  try {
    row = createdId
      ? await getMediaRow(db, createdId)
      : await db.prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media WHERE object_key = ?`).bind(objectKey).first();
  } catch {
    row = null;
  }
  if (!row) {
    row = {
      id: createdId ?? null,
      object_key: objectKey,
      display_name: values.display_name,
      content_type: source.contentType,
      size_bytes: REFERENCE_SIZE_BYTES,
      alt_text: values.alt_text,
      caption: values.caption,
      source_kind: source.kind,
      source_url: source.url,
      created_at: now,
      updated_at: now,
      deleted_at: null,
    };
  }
  return jsonResponse(201, { media: mediaView(row, "none") });
}

export async function handleReplaceAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env, { register: true });
  const oldId = mediaId(params);
  const oldRow = await getMediaRow(db, oldId);
  if (!oldRow || (oldRow.deleted_at !== null && oldRow.deleted_at !== undefined)) {
    throw new ApiError(404, "not_found");
  }
  // Validate the replacement source completely BEFORE any step-up decision
  // or consumption, so an invalid source (400) can be refused without
  // burning the operator's single-use step-up grant.
  const { source, values } = await parseMediaSourceBody(request, env, { order: REPLACE_ORDER });
  await assertAssetDeployed(request, env, source);
  const objectKey = await objectKeyForSource(source);
  if (await sourceAlreadyRegistered(db, objectKey, source.url)) throw sourceTakenError();

  const now = nowSeconds();
  const refsBefore = computeReferencedBy(await loadLiveRefs(db, [oldId]), now);
  const oldReferencedBy = refsBefore.publishedRefs.has(oldId)
    ? "published"
    : refsBefore.anyRefs.has(oldId) ? "draft" : "none";
  // Step-up is required only when published references would be repointed.
  let stepUpConsumed = false;
  if (refsBefore.publishedRefs.has(oldId)) {
    await consumeStepUp(db, session);
    stepUpConsumed = true;
  }
  const marker = cmsAuditMarkerTimestamp(now);

  // The pre-check above is an advisory fast path only; authorization is
  // re-decided ATOMICALLY inside the batch by the claim statement
  // (statement 0). The claim succeeds (changes = 1) only if, at
  // batch-execution time, either step-up was consumed for this request or
  // no published reference to the old media exists. Every later statement
  // is guarded on the claim marker (the new row is inserted only if the
  // marker is present, repoints only touch rows while the marker stands,
  // the old row is soft-deleted only from the marked state writing the
  // marker itself, and the audit row is inserted only while that marker
  // stands — a denied claim writes no audit row and no stale
  // last_insert_rowid() can reach the audit log). A publish committing
  // between the advisory pre-check and the batch therefore makes the claim
  // change zero rows, every guarded statement changes zero rows, and the
  // handler maps the outcome to 403 step_up_required — no partial writes.
  // Unlike the former byte-upload flow there is no object write and no
  // compensation: the batch either applies completely or not at all.
  const claimStmt = db
    .prepare(
      `UPDATE media SET updated_at = ?
       WHERE id = ? AND deleted_at IS NULL AND alt_text = ? AND caption = ?
         AND (? = 1 OR (${PROJECT_PUBLISHED_GUARD_SQL} AND ${ARTICLE_PUBLISHED_GUARD_SQL}))`,
    )
    .bind(
      marker, oldId, oldRow.alt_text ?? "", oldRow.caption ?? "",
      stepUpConsumed ? 1 : 0, oldId, oldId, now, oldId,
    );
  // Conditional insert: runs only while the claim marker stands, so a
  // denied claim creates no media row. last_insert_rowid() remains the
  // new row for the guarded repoints/audit when it does insert.
  const insertStmt = db
    .prepare(
      `INSERT INTO media (object_key, display_name, content_type, size_bytes, alt_text, caption, source_kind, source_url, created_at, updated_at, deleted_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL
       WHERE EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND deleted_at IS NULL)`,
    )
    .bind(
      objectKey, values.display_name, source.contentType, REFERENCE_SIZE_BYTES,
      oldRow.alt_text ?? "", oldRow.caption ?? "", source.kind, source.url,
      now, now, oldId, marker,
    );
  const repointProjectCover = db
    .prepare(
      "UPDATE projects SET cover_media_id = last_insert_rowid(), updated_at = ? WHERE cover_media_id = ? AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND deleted_at IS NULL)",
    )
    .bind(now, oldId, oldId, marker);
  const repointProjectGallery = db
    .prepare(
      `UPDATE projects
       SET gallery = (SELECT json_group_array(CASE WHEN je.value = ? THEN last_insert_rowid() ELSE je.value END) FROM json_each(projects.gallery) je),
           updated_at = ?
       WHERE deleted_at IS NULL
         AND EXISTS (SELECT 1 FROM json_each(projects.gallery) je2 WHERE je2.value = ?)
         AND EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND deleted_at IS NULL)`,
    )
    .bind(oldId, now, oldId, oldId, marker);
  const repointArticleCover = db
    .prepare(
      "UPDATE articles SET cover_media_id = last_insert_rowid(), updated_at = ? WHERE cover_media_id = ? AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND deleted_at IS NULL)",
    )
    .bind(now, oldId, oldId, marker);
  // The soft-delete writes the claim marker (not whole-second now), the
  // audit requires that exact marker, and a trailing statement restores
  // whole-second updated_at — the same discrimination pattern as every
  // other conditional-audit triple.
  const softDeleteOld = db
    .prepare(
      "UPDATE media SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL AND updated_at = ?",
    )
    .bind(now, marker, oldId, marker);
  const auditReplace = db
    .prepare(
      `INSERT INTO cms_audit_log (actor_user_id, action, target_type, target_id, metadata, created_at)
       SELECT ?, 'media_replaced', 'media', last_insert_rowid(), '{"old_id":' || ? || ',"new_id":' || last_insert_rowid() || '}', ?
       WHERE EXISTS (SELECT 1 FROM media WHERE id = ? AND deleted_at = ? AND updated_at = ?)`,
    )
    .bind(session.user_id, oldId, now, oldId, now, marker);
  const restoreMarker = db
    .prepare("UPDATE media SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at = ?")
    .bind(now, oldId, marker, now);

  let results;
  try {
    results = await db.batch([claimStmt, insertStmt, repointProjectCover, repointProjectGallery, repointArticleCover, softDeleteOld, auditReplace, restoreMarker]);
  } catch (error) {
    // The D1 batch is atomic: a unique-source collision (race with the
    // pre-check) applies nothing, claim included.
    if (isUniqueError(error, "object_key") || isUniqueError(error, "source_url")) throw sourceTakenError();
    throw error;
  }
  if (results?.[0]?.meta?.changes !== 1) {
    // Claim denied at commit time: guarded statements changed nothing.
    const current = await getMediaRow(db, oldId);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) {
      throw new ApiError(404, "not_found");
    }
    const refsNow = computeReferencedBy(await loadLiveRefs(db, [oldId]), nowSeconds());
    if (refsNow.publishedRefs.has(oldId) && !stepUpConsumed) {
      throw new ApiError(403, "step_up_required");
    }
    throw new ApiError(409, "conflict");
  }
  // Claim applied: every guarded statement must have applied exactly one
  // row (insert, old-row soft-delete, audit, marker-restore). Under an
  // atomic batch this is guaranteed; a mismatch means the batch did not
  // execute atomically (or meta is unreliable) — surface it loudly
  // instead of returning a misleading 201.
  if (
    results?.[1]?.meta?.changes !== 1 ||
    results?.[5]?.meta?.changes !== 1 ||
    results?.[6]?.meta?.changes !== 1 ||
    results?.[7]?.meta?.changes !== 1
  ) {
    console.error("event=media_replace_incomplete code=integrity_failed");
    throw new ApiError(500, "storage_error");
  }
  const createdId = results?.[1].meta?.last_row_id;
  let row = null;
  try {
    row = createdId ? await getMediaRow(db, createdId) : null;
  } catch {
    row = null;
  }
  if (!row) {
    row = {
      id: createdId ?? null,
      object_key: objectKey,
      display_name: values.display_name,
      content_type: source.contentType,
      size_bytes: REFERENCE_SIZE_BYTES,
      alt_text: oldRow.alt_text ?? "",
      caption: oldRow.caption ?? "",
      source_kind: source.kind,
      source_url: source.url,
      created_at: now,
      updated_at: now,
      deleted_at: null,
    };
  }
  return jsonResponse(201, { media: mediaView(row, oldReferencedBy), replaced_media_id: oldId });
}

const MEDIA_PATCH_ORDER = ["alt_text", "caption", "display_name"];

export async function handlePatchAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env);
  const body = await readJsonBody(request, { maxBytes: MEDIA_BODY_MAX_BYTES });
  const id = mediaId(params);
  const row = await getMediaRow(db, id);
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) throw new ApiError(404, "not_found");

  // Null-prototype collector so "__proto__" is recorded as an ordinary own
  // (unknown) field instead of hitting the prototype setter (F3).
  const fields = Object.create(null);
  for (const key of Object.keys(body)) {
    if (!MEDIA_PATCH_ORDER.includes(key)) fields[key] = "unknown_field";
  }
  const provided = MEDIA_PATCH_ORDER.filter((key) => Object.hasOwn(body, key));
  const limits = { alt_text: 200, caption: 300, display_name: 120 };
  const values = {};
  for (const key of provided) {
    const v = cleanMediaText(body[key], { min: key === "display_name" ? 1 : 0, max: limits[key] });
    if (v === null) fields[key] = "invalid";
    else values[key] = v;
  }
  if (Object.keys(fields).length > 0) throw new ApiError(400, "invalid_fields", { fields });
  if (provided.length === 0) throw new ApiError(400, "invalid_fields", { fields: { body: "invalid" } });

  const merged = {
    alt_text: provided.includes("alt_text") ? values.alt_text : row.alt_text,
    caption: provided.includes("caption") ? values.caption : row.caption,
    display_name: provided.includes("display_name") ? values.display_name : row.display_name,
  };
  const now = nowSeconds();
  const refsBefore = computeReferencedBy(await loadLiveRefs(db, [id]), now);
  // F6: published-referenced media must not lose its alt text. The SQL
  // guard below re-checks atomically at update time; this pre-check gives
  // the deterministic error without touching the row.
  if (provided.includes("alt_text") && merged.alt_text === "" && refsBefore.publishedRefs.has(id)) {
    throw new ApiError(400, "media_alt_required");
  }

  // L1/I4: the UPDATE writes a per-batch fractional updated_at marker and
  // carries compare-and-swap predicates on every pre-read field value, so
  // (a) a concurrent writer that already applied identical values in the
  // same second cannot satisfy this update, and cannot satisfy the audit
  // either (it never wrote this request's marker), and (b) stale merged
  // values can never overwrite a concurrent metadata change — the loser
  // gets a deterministic 409 instead. The third statement restores
  // whole-second updated_at, guarded by the marker.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare(
      `UPDATE media SET alt_text = ?, caption = ?, display_name = ?, updated_at = ?
       WHERE id = ? AND deleted_at IS NULL AND updated_at = ?
         AND (? <> '' OR (${PROJECT_PUBLISHED_GUARD_SQL} AND ${ARTICLE_PUBLISHED_GUARD_SQL}))
         AND alt_text = ? AND caption = ? AND display_name = ?`,
    )
    .bind(
      merged.alt_text, merged.caption, merged.display_name, marker,
      id, row.updated_at,
      merged.alt_text, id, id, now, id,
      row.alt_text, row.caption, row.display_name,
    );
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_metadata_updated",
    targetType: "media",
    targetId: id,
    metadata: { fields: provided },
    conditionSql:
      "EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND alt_text = ? AND caption = ? AND display_name = ? AND deleted_at IS NULL)",
    conditionBinds: [id, marker, merged.alt_text, merged.caption, merged.display_name],
  });
  const restoreMarker = db
    .prepare("UPDATE media SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await getMediaRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) {
      throw new ApiError(404, "not_found");
    }
    if (provided.includes("alt_text") && merged.alt_text === "") {
      const refsNow = computeReferencedBy(await loadLiveRefs(db, [id]), nowSeconds());
      if (refsNow.publishedRefs.has(id)) throw new ApiError(400, "media_alt_required");
    }
    throw new ApiError(409, "conflict");
  }
  const referencedBy = refsBefore.publishedRefs.has(id) ? "published" : refsBefore.anyRefs.has(id) ? "draft" : "none";
  let viewRow = null;
  try {
    viewRow = await getMediaRow(db, id);
  } catch {
    viewRow = null;
  }
  if (!viewRow) {
    viewRow = { ...row, ...merged, updated_at: now };
  }
  return jsonResponse(200, { media: mediaView(viewRow, referencedBy) });
}

export async function handleSoftDeleteAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env);
  const id = mediaId(params);
  const row = await getMediaRow(db, id);
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) throw new ApiError(404, "not_found");

  const now = nowSeconds();
  const refsBefore = computeReferencedBy(await loadLiveRefs(db, [id]), now);
  const publishedCount = refsBefore.publishedRefs.get(id) || 0;
  if (publishedCount > 0) {
    throw new ApiError(409, "media_in_use_published", { published_refs: publishedCount });
  }

  // The published-reference guard lives inside the UPDATE itself (F2), so
  // a concurrent publish cannot slip between check and write unnoticed.
  // L1: the UPDATE writes a per-batch updated_at marker; the audit requires
  // that exact marker (a same-second concurrent deleter wrote whole-second
  // updated_at, never this marker), and the third statement restores
  // whole-second updated_at guarded by the marker.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare(
      `UPDATE media SET deleted_at = ?, updated_at = ?
       WHERE id = ? AND deleted_at IS NULL AND updated_at = ? AND ${PROJECT_PUBLISHED_GUARD_SQL} AND ${ARTICLE_PUBLISHED_GUARD_SQL}`,
    )
    .bind(now, marker, id, row.updated_at, id, id, now, id);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_soft_deleted",
    targetType: "media",
    targetId: id,
    metadata: {},
    conditionSql: "EXISTS (SELECT 1 FROM media WHERE id = ? AND deleted_at = ? AND updated_at = ?)",
    conditionBinds: [id, now, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE media SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at = ?")
    .bind(now, id, marker, now);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await getMediaRow(db, id);
    if (!current || (current.deleted_at !== null && current.deleted_at !== undefined)) {
      throw new ApiError(404, "not_found");
    }
    const refsNow = computeReferencedBy(await loadLiveRefs(db, [id]), nowSeconds());
    const countNow = refsNow.publishedRefs.get(id) || 0;
    if (countNow > 0) throw new ApiError(409, "media_in_use_published", { published_refs: countNow });
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

export async function handleRestoreAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env);
  const id = mediaId(params);
  const row = await getMediaRow(db, id);
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_deleted");
  const now = nowSeconds();
  if (now - row.deleted_at >= SOFT_DELETE_GRACE_SECONDS) {
    throw new ApiError(409, "restore_window_expired");
  }
  // L1: marker discrimination as in PATCH/soft-delete, plus an exact
  // deleted_at compare-and-swap on the observed soft-delete timestamp so
  // a row that was restored and re-deleted in between (even in the same
  // second, if the timestamp differs) cannot be restored under stale
  // assumptions. The audit requires this batch's marker; the third
  // statement restores whole-second updated_at guarded by the marker.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare(
      `UPDATE media SET deleted_at = NULL, updated_at = ?
       WHERE id = ? AND deleted_at IS NOT NULL AND deleted_at > ? AND deleted_at = ? AND updated_at = ?`,
    )
    .bind(marker, id, now - SOFT_DELETE_GRACE_SECONDS, row.deleted_at, row.updated_at);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_restored",
    targetType: "media",
    targetId: id,
    metadata: {},
    conditionSql: "EXISTS (SELECT 1 FROM media WHERE id = ? AND deleted_at IS NULL AND updated_at = ?)",
    conditionBinds: [id, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE media SET updated_at = ? WHERE id = ? AND updated_at = ? AND deleted_at IS NULL")
    .bind(now, id, marker);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await getMediaRow(db, id);
    if (!current) throw new ApiError(404, "not_found");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_deleted");
    if (nowSeconds() - current.deleted_at >= SOFT_DELETE_GRACE_SECONDS) {
      throw new ApiError(409, "restore_window_expired");
    }
    throw new ApiError(409, "conflict");
  }
  let viewRow = null;
  try {
    viewRow = await getMediaRow(db, id);
  } catch {
    viewRow = null;
  }
  if (!viewRow) {
    viewRow = { ...row, deleted_at: null, updated_at: now };
  }
  let referencedBy = "none";
  try {
    const refsNow = computeReferencedBy(await loadLiveRefs(db, [id]), nowSeconds());
    referencedBy = refsNow.publishedRefs.has(id) ? "published" : refsNow.anyRefs.has(id) ? "draft" : "none";
  } catch {
    referencedBy = "none";
  }
  return jsonResponse(200, { media: mediaView(viewRow, referencedBy) });
}

export async function handlePurgeAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env);
  const id = mediaId(params);
  const row = await getMediaRow(db, id);
  if (!row) throw new ApiError(404, "not_found");
  if (row.deleted_at === null || row.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
  const now = nowSeconds();
  if (now - row.deleted_at < SOFT_DELETE_GRACE_SECONDS) {
    throw new ApiError(409, "purge_not_eligible");
  }
  const refsBefore = computeReferencedBy(await loadLiveRefs(db, [id]), now);
  if (refsBefore.anyRefs.has(id)) {
    throw new ApiError(409, "media_in_use", { references: refsBefore.anyRefs.get(id) });
  }
  await consumeStepUp(db, session);

  // Metadata-only purge: there is no stored object to delete anymore. For
  // asset/url rows the image itself lives in the repository deployment or
  // on a third-party host and is deliberately NOT touched (removing the
  // file from Git/a future deploy is a separate, reviewed change); for
  // legacy r2 rows any bytes left in the abandoned bucket become
  // unreachable orphans under operator control (see docs). The audit
  // condition additionally requires no prior media_purged audit for this
  // id: ids are never reused, so a concurrent loser's "row gone" match
  // cannot duplicate the winner's audit (L1 delete discrimination).
  // The DELETE re-checks live references in SQL (not just the JS snapshot
  // above), so a reference restored/created between the snapshot and this
  // batch blocks the purge atomically; the loser reloads to media_in_use.
  const stmt = db
    .prepare(
      `DELETE FROM media WHERE id = ? AND deleted_at IS NOT NULL AND deleted_at <= ?
       AND NOT EXISTS (SELECT 1 FROM projects WHERE deleted_at IS NULL AND (cover_media_id = ? OR EXISTS (SELECT 1 FROM json_each(projects.gallery) je WHERE je.value = ?)))
       AND NOT EXISTS (SELECT 1 FROM articles WHERE deleted_at IS NULL AND cover_media_id = ?)`,
    )
    .bind(id, now - SOFT_DELETE_GRACE_SECONDS, id, id, id);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_purged",
    targetType: "media",
    targetId: id,
    metadata: {},
    conditionSql:
      "NOT EXISTS (SELECT 1 FROM media WHERE id = ?) AND NOT EXISTS (SELECT 1 FROM cms_audit_log WHERE action = 'media_purged' AND target_type = 'media' AND target_id = ?)",
    conditionBinds: [id, id],
  });
  const results = await commitWithAudit(db, stmt, audit);
  if (!batchPairApplied(results)) {
    const current = await getMediaRow(db, id);
    // No loser-200 fallback (cf. message DELETE L2): only the batch that
    // applied DELETE+audit may succeed. A concurrent loser reloads here.
    if (!current) throw new ApiError(409, "conflict");
    if (current.deleted_at === null || current.deleted_at === undefined) throw new ApiError(409, "not_soft_deleted");
    if (nowSeconds() - current.deleted_at < SOFT_DELETE_GRACE_SECONDS) throw new ApiError(409, "purge_not_eligible");
    const refsNow = computeReferencedBy(await loadLiveRefs(db, [id]), nowSeconds());
    if (refsNow.anyRefs.has(id)) throw new ApiError(409, "media_in_use", { references: refsNow.anyRefs.get(id) });
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}
