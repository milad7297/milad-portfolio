// Media library (Phase 2 reference resolution + Phase 4 R2 backend,
// final-hardening revisions). Phase 2 helpers resolve stored rows to the
// public shape {id,key,url,alt}; only active rows with well-formed server
// keys are exposed there. The backend adds authenticated admin upload/
// list/inspect/metadata/soft-delete/restore/purge/replace (full session +
// CSRF + same-origin + rate limits; step-up for purge and for replace of
// published-referenced media), magic-byte-verified uploads to the private
// MEDIA R2 binding under media/<uuid>.<ext> keys, fail-closed audit
// coupling with tightly scoped compensating R2 deletes, and public byte
// delivery at /api/public/media/:token gated on a currently-published
// reference with Cache-Control: no-store. Media objects are immutable:
// purge/replace never rewrite an existing key's bytes.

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

export function resolvePublicMedia(row) {
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) return null;
  const url = publicMediaUrl(row.object_key);
  if (!url) return null;
  return {
    id: row.id,
    key: row.object_key,
    url,
    alt: typeof row.alt_text === "string" ? row.alt_text : "",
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
      `SELECT id, object_key, alt_text, deleted_at FROM media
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
// Phase 4 backend + final hardening (F1/F2/F3/F5/F7):
// - Statements are prepared BEFORE any R2 write, and compensating deletes
//   run only when the D1 commit itself fails (F1). Once row+audit commit,
//   a later read/serialization failure never deletes the object; the
//   response is built from known inserted values instead.
// - A compensation delete that itself fails can leave a DB-less orphan
//   object. Such orphans grant no access (no DB row => no id to reference,
//   no public delivery) and are not visible in DB-backed admin lists;
//   reconciling them requires a bucket inventory comparison (operational
//   procedure, no automatic reaping in v1).
// - Conditional UPDATEs carry their state predicates in SQL and pair with
//   conditional audit inserts, so a lost race changes neither data nor
//   audit log (F2). Published-reference and alt-text guards are evaluated
//   in the same statement (F2/F6).
// ---------------------------------------------------------------------------

const MAX_FILE_BYTES = 10485760; // 10 MiB authoritative post-parse cap
const MAX_TOTAL_BYTES = 11534336; // 11 MiB pre-parse Content-Length cap
const MAX_MEDIA_PARTS = 4;
const MAX_TEXT_FIELDS = 3;
const MAX_TEXT_FIELD_BYTES = 2048;
const MAX_TEXT_FIELDS_TOTAL_BYTES = 8192;
const SOFT_DELETE_GRACE_SECONDS = 30 * 24 * 60 * 60;
const MEDIA_BODY_MAX_BYTES = 16384;
const MEDIA_TYPES = ["image/jpeg", "image/png", "image/webp"];
const EXT_BY_TYPE = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
const SINGLE_LINE_CONTROL_RE = /[\u0000-\u001F\u007F]/;
const HSTS_VALUE = "max-age=31536000; includeSubDomains";
const ADMIN_MEDIA_COLUMNS =
  "id, object_key, display_name, content_type, size_bytes, alt_text, caption, created_at, updated_at, deleted_at";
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

function requireMediaBinding(env) {
  if (!env?.MEDIA) throw new ApiError(500, "config_error");
  return env.MEDIA;
}

async function requireMediaRead(request, env) {
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: false });
  return db;
}

async function requireMediaMutation(request, env, { upload = false } = {}) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  if (upload) {
    await consumeRateLimit(db, env, {
      scope: "media_upload",
      identifier: `admin:${session.user_id}`,
      windowSeconds: 3600,
      limit: limitFromEnv(env, "MEDIA_UPLOAD_LIMIT", 30),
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

function sniffImageType(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
  ) return "image/png";
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 && // RIFF
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50 // WEBP
  ) return "image/webp";
  return null;
}

function isSlugStyleUniqueError(error, needle) {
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
  return {
    id: row.id,
    object_key: row.object_key,
    url: publicMediaUrl(row.object_key),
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

function mediaBodyResponse(bytes, contentType, cacheControl, etag, headOnly) {
  const headers = {
    "content-type": contentType,
    "cache-control": cacheControl,
    "x-content-type-options": "nosniff",
    "content-disposition": "inline",
    "content-length": String(bytes.byteLength),
    "strict-transport-security": HSTS_VALUE,
    "referrer-policy": "no-referrer",
  };
  if (etag) headers.etag = etag;
  return new Response(headOnly ? null : bytes, { status: 200, headers });
}

// ------------------------------------------------------------- public delivery

export async function handlePublicMedia(request, env, params) {
  const token = typeof params?.id === "string" ? params.id : "";
  // Strict token validation before any DB or R2 lookup (03 §2).
  if (!PUBLIC_TOKEN_RE.test(token)) throw new ApiError(404, "not_found");
  const db = requireDb(env);
  const objectKey = `media/${token}`;
  const row = await db
    .prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media WHERE object_key = ? AND deleted_at IS NULL`)
    .bind(objectKey)
    .first();
  if (!row) throw new ApiError(404, "not_found");

  const now = nowSeconds();
  const projectRef = await db
    .prepare(
      `SELECT 1 AS hit FROM projects
       WHERE status = 'published' AND deleted_at IS NULL
         AND (cover_media_id = ? OR EXISTS (SELECT 1 FROM json_each(projects.gallery) AS je WHERE je.value = ?))
       LIMIT 1`,
    )
    .bind(row.id, row.id)
    .first();
  let referenced = Boolean(projectRef);
  if (!referenced) {
    const articleRef = await db
      .prepare(
        `SELECT 1 AS hit FROM articles
         WHERE status = 'published' AND deleted_at IS NULL
           AND published_at IS NOT NULL AND published_at <= ? AND cover_media_id = ?
         LIMIT 1`,
      )
      .bind(now, row.id)
      .first();
    referenced = Boolean(articleRef);
  }
  if (!referenced) throw new ApiError(404, "not_found");

  const media = requireMediaBinding(env);
  const object = await media.get(objectKey);
  if (!object) throw new ApiError(404, "not_found");
  const bytes = new Uint8Array(await object.arrayBuffer());
  return mediaBodyResponse(bytes, row.content_type, "no-store", object.etag || null, request.method === "HEAD");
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
    where.push("(display_name LIKE ? ESCAPE '\\' OR object_key LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern);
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
  const media = requireMediaBinding(env);
  const object = await media.get(row.object_key);
  if (!object) throw new ApiError(404, "not_found");
  const bytes = new Uint8Array(await object.arrayBuffer());
  return mediaBodyResponse(bytes, row.content_type, "private, no-store", object.etag || null, false);
}

// ------------------------------------------------------------------- mutations

function parseMultipartGate(request) {
  // Boundary parsing note (I2, documented limitation — validation is NOT
  // weakened to accommodate it): the header is split on ";" naively, so a
  // *quoted* boundary value containing ";" (or embedded '"') is rejected
  // with 400 invalid_multipart. RFC 2046 boundary characters never include
  // ";", and browser FormData boundaries are alphanumeric, so conforming
  // clients are unaffected; anything exotic fails closed before parsing.
  const contentType = request.headers.get("content-type") || "";
  const segments = contentType.split(";");
  if ((segments[0] || "").trim().toLowerCase() !== "multipart/form-data") {
    throw new ApiError(400, "invalid_multipart");
  }
  const boundaryParams = segments.slice(1).filter((seg) => /^\s*boundary\s*=/i.test(seg));
  if (boundaryParams.length !== 1) throw new ApiError(400, "invalid_multipart");
  let boundary = boundaryParams[0].slice(boundaryParams[0].indexOf("=") + 1).trim();
  if (boundary.startsWith('"')) {
    const quoted = boundary.match(/^"([^"]*)"$/);
    if (!quoted) throw new ApiError(400, "invalid_multipart");
    boundary = quoted[1];
  } else if (boundary === "" || /[\s"]/.test(boundary)) {
    throw new ApiError(400, "invalid_multipart");
  }
  if (!boundary || boundary.length > 70) throw new ApiError(400, "invalid_multipart");

  const declaredRaw = request.headers.get("content-length");
  if (declaredRaw === null || declaredRaw === "") throw new ApiError(400, "content_length_required");
  if (!/^\d+$/.test(declaredRaw.trim())) throw new ApiError(400, "invalid_content_length");
  const declared = Number(declaredRaw.trim());
  if (!Number.isSafeInteger(declared)) throw new ApiError(400, "invalid_content_length");
  if (declared > MAX_TOTAL_BYTES) throw new ApiError(413, "payload_too_large");
}

// Shared upload validation for POST /media and POST /media/:id/replace.
// No R2 write happens here; every check completes before returning bytes.
async function parseValidatedUpload(request) {
  parseMultipartGate(request);

  let form;
  try {
    form = await request.formData();
  } catch {
    throw new ApiError(400, "invalid_multipart");
  }
  const entries = [...form.entries()];
  if (entries.length > MAX_MEDIA_PARTS) throw new ApiError(400, "invalid_multipart");

  const isFilePart = (value) =>
    typeof value === "object" && value !== null && typeof value.arrayBuffer === "function";
  const fileNamed = entries.filter(([key]) => key === "file");
  const fileParts = entries.filter(([, value]) => isFilePart(value));
  if (fileNamed.length !== 1 || fileParts.length !== 1 || fileParts[0][0] !== "file") {
    throw new ApiError(400, "invalid_multipart");
  }
  const textFields = entries.filter(([, value]) => typeof value === "string");
  if (textFields.length > MAX_TEXT_FIELDS) throw new ApiError(400, "invalid_multipart");
  let textTotal = 0;
  const encoder = new TextEncoder();
  for (const [, value] of textFields) {
    const size = encoder.encode(value).byteLength;
    if (size > MAX_TEXT_FIELD_BYTES) throw new ApiError(400, "invalid_multipart");
    textTotal += size;
  }
  if (textTotal > MAX_TEXT_FIELDS_TOTAL_BYTES) throw new ApiError(400, "invalid_multipart");

  const file = fileParts[0][1];
  if (file.size === 0) throw new ApiError(400, "empty_file");
  if (file.size > MAX_FILE_BYTES) throw new ApiError(413, "payload_too_large");

  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.byteLength === 0) throw new ApiError(400, "empty_file");
  if (bytes.byteLength > MAX_FILE_BYTES) throw new ApiError(413, "payload_too_large");
  const sniffedType = sniffImageType(bytes);
  const declaredType = String(file.type || "").toLowerCase().split(";")[0].trim();
  if (!sniffedType || sniffedType !== declaredType) throw new ApiError(415, "unsupported_media_type");

  return { bytes, sniffedType, displayName: sanitizeDisplayName(file.name) };
}

// Returns true only when the object is actually gone. Callers must not
// report a clean purge success on false (L5): the DB row and audit are
// already committed at that point (DB-first ordering, see purge), so a
// failure means an unreachable orphan object remains for bucket-inventory
// reconciliation — surfaced to the operator as a storage_error, never
// silently swallowed into a 200.
async function deletePurgedObject(env, objectKey) {
  try {
    await requireMediaBinding(env).delete(objectKey);
    return true;
  } catch {
    console.error(`event=media_purge_object_delete_failed code=cleanup_failed key=${objectKey}`);
    return false;
  }
}

// Create-only R2 put (I3): `onlyIf: {etagDoesNotMatch: "*"}` is the
// Workers-API form of If-None-Match: * — the write commits only if no
// object exists at the key, atomically with the put. A failed precondition
// resolves to null (nothing stored) rather than throwing. Returns true only
// when THIS operation created the object; callers may compensate-delete
// exclusively on true, so a UUID collision can neither overwrite nor delete
// a pre-existing object's bytes. (Spelling verified against the installed
// Workers types R2PutOptions.onlyIf and Cloudflare's conditional-operations
// docs; Miniflare-local behaviour is covered by the E2E probe, remote R2
// verification remains a staging prerequisite.)
async function putCreateOnly(media, objectKey, bytes, sniffedType) {
  let result;
  try {
    result = await media.put(objectKey, bytes, {
      httpMetadata: { contentType: sniffedType },
      onlyIf: { etagDoesNotMatch: "*" },
    });
  } catch {
    throw new ApiError(500, "storage_error");
  }
  return result !== null;
}

async function compensatePut(media, objectKey) {
  try {
    await media.delete(objectKey);
  } catch {
    console.error("event=media_compensation_failed code=cleanup_failed");
  }
}

export async function handleUploadMedia(request, env) {
  const { db, session } = await requireMediaMutation(request, env, { upload: true });
  const media = requireMediaBinding(env);
  const { bytes, sniffedType, displayName } = await parseValidatedUpload(request);
  const now = nowSeconds();

  for (let attempt = 0; attempt < 2; attempt++) {
    const objectKey = `media/${crypto.randomUUID()}.${EXT_BY_TYPE[sniffedType]}`;
    // Prepare both statements BEFORE the R2 write (F1): preparation errors
    // then cannot strand an object, and the post-put region is commit-only.
    const stmt = db
      .prepare(
        `INSERT INTO media (object_key, display_name, content_type, size_bytes, alt_text, caption, created_at, updated_at, deleted_at)
         VALUES (?, ?, ?, ?, '', '', ?, ?, NULL)`,
      )
      .bind(objectKey, displayName, sniffedType, bytes.byteLength, now, now);
    const audit = cmsAuditStatement(db, {
      actorUserId: session.user_id,
      action: "media_uploaded",
      targetType: "media",
      metadata: { content_type: sniffedType, size_bytes: bytes.byteLength },
      targetIdFromLastInsert: true,
    });
    // I3: create-only put. A null result means the generated key already
    // exists in the bucket: this operation wrote nothing, must not
    // overwrite or delete the pre-existing object, and retries with a
    // fresh key (the D1 UNIQUE constraint remains as backstop).
    if (!(await putCreateOnly(media, objectKey, bytes, sniffedType))) continue;
    let results;
    try {
      results = await commitWithAudit(db, stmt, audit);
    } catch (error) {
      // Compensation is scoped strictly to commit failure (F1) and only to
      // the object this operation provably created above.
      await compensatePut(media, objectKey);
      if (attempt === 0 && isSlugStyleUniqueError(error, "object_key")) continue;
      throw error;
    }
    // Commit succeeded: never delete the object from here on. Build the
    // response from known inserted values, with a best-effort refetch.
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
        display_name: displayName,
        content_type: sniffedType,
        size_bytes: bytes.byteLength,
        alt_text: "",
        caption: "",
        created_at: now,
        updated_at: now,
        deleted_at: null,
      };
    }
    return jsonResponse(201, { media: mediaView(row, "none") });
  }
  throw new ApiError(500, "storage_error");
}

export async function handleReplaceAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env, { upload: true });
  const media = requireMediaBinding(env);
  const oldId = mediaId(params);
  const oldRow = await getMediaRow(db, oldId);
  if (!oldRow || (oldRow.deleted_at !== null && oldRow.deleted_at !== undefined)) {
    throw new ApiError(404, "not_found");
  }
  // L4: validate the replacement upload completely BEFORE any step-up
  // decision or consumption. Validation is stateless, so an invalid file
  // (400/413/415) can now be refused without burning the operator's
  // single-use step-up grant.
  const { bytes, sniffedType, displayName } = await parseValidatedUpload(request);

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

  // L3 design (see audit-remediation report): the pre-check above is an
  // advisory fast path only; authorization is re-decided ATOMICALLY inside
  // the batch by the claim statement (statement 0). The claim succeeds
  // (changes = 1) only if, at batch-execution time, either step-up was
  // consumed for this request or no published reference to the old media
  // exists. Every later statement is guarded on the claim marker (the new
  // row is inserted only if the marker is present, repoints only touch
  // rows while the marker stands, the old row is soft-deleted only from
  // the marked state writing the marker itself, and the audit row is
  // inserted only while that marker stands — a denied claim, including one
  // denied by a same-second concurrent soft-delete, writes no audit row
  // and no stale last_insert_rowid() can reach the audit log). A publish
  // that commits between the
  // advisory pre-check and the batch therefore makes the claim change zero
  // rows, every guarded statement changes zero rows, and the handler maps
  // the outcome to 403 step_up_required with the just-put object
  // compensated — no partial writes, and no reliance on error-driven
  // rollback (zero-change statements, not failed statements). A publish
  // committing after the batch is the ordinary draft relationship: the
  // references were repointed while draft, exactly as a pre-step-up
  // replacement of draft-referenced media is already authorized to do.
  for (let attempt = 0; attempt < 2; attempt++) {
    const objectKey = `media/${crypto.randomUUID()}.${EXT_BY_TYPE[sniffedType]}`;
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
        `INSERT INTO media (object_key, display_name, content_type, size_bytes, alt_text, caption, created_at, updated_at, deleted_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL
         WHERE EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ? AND deleted_at IS NULL)`,
      )
      .bind(objectKey, displayName, sniffedType, bytes.byteLength, oldRow.alt_text ?? "", oldRow.caption ?? "", now, now, oldId, marker);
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
    // other conditional-audit triple. A concurrent soft-delete of the old
    // row in the same second therefore cannot satisfy this audit (it wrote
    // whole-second updated_at, never this batch's marker), and a denied
    // claim can never emit a media_replaced row with a stale
    // last_insert_rowid() target.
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

    // I3: create-only put (see putCreateOnly). A null result = key existed:
    // nothing was written by this operation, so retry with a fresh key and
    // never compensate-delete a pre-existing object.
    if (!(await putCreateOnly(media, objectKey, bytes, sniffedType))) continue;
    let results;
    try {
      results = await db.batch([claimStmt, insertStmt, repointProjectCover, repointProjectGallery, repointArticleCover, softDeleteOld, auditReplace, restoreMarker]);
    } catch (error) {
      await compensatePut(media, objectKey);
      // I3: same object-key-collision retry as upload (one fresh key).
      if (attempt === 0 && isSlugStyleUniqueError(error, "object_key")) continue;
      throw error;
    }
    if (results?.[0]?.meta?.changes !== 1) {
      // Claim denied at commit time: guarded statements changed nothing.
      await compensatePut(media, objectKey);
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
    // instead of returning a misleading 201. The just-created object is
    // deliberately NOT compensated here: the insert may have applied and
    // references may point at it, so deleting it would corrupt live refs.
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
        display_name: displayName,
        content_type: sniffedType,
        size_bytes: bytes.byteLength,
        alt_text: oldRow.alt_text ?? "",
        caption: oldRow.caption ?? "",
        created_at: now,
        updated_at: now,
        deleted_at: null,
      };
    }
    return jsonResponse(201, { media: mediaView(row, oldReferencedBy), replaced_media_id: oldId });
  }
  throw new ApiError(500, "storage_error");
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
  // L5: detect a missing MEDIA binding BEFORE consuming step-up or doing
  // any destructive work, so a configuration error can neither burn the
  // single-use grant nor strand a purged row pointing at an undeletable
  // object. The row and object both survive a refusal here.
  requireMediaBinding(env);
  await consumeStepUp(db, session);

  // DB batch first: if the conditional delete/audit does not apply (race),
  // the row and its object both survive untouched. Only after the row is
  // gone is the object deleted. The reverse order would strand a live row
  // pointing at a deleted object on any lost race. If the object delete
  // then fails, the row/audit stay purged (DB is authoritative) and the
  // object becomes an unreachable orphan — no row means no id or public
  // path to it — reported as storage_error with purged:true for bucket
  // inventory reconciliation, never as a silent 200 (L5). The audit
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
  if (!(await deletePurgedObject(env, row.object_key))) {
    throw new ApiError(500, "storage_error", { purged: true });
  }
  return jsonResponse(200, { ok: true });
}

// ---------------------------------------------------------- orphan recovery
// Objects can be stranded in the bucket when a purge's DB commit succeeds
// but the R2 delete fails (or the Worker dies between the two). They are
// unreachable (no media row => no admin/public path) but consume storage.
// Listing is read-only: bucket keys are diffed against media.object_key in
// bounded pages (R2 list limit + cursor). Deletion is manual, step-up
// gated, and re-verifies immediately before deleting that no media row —
// in any state, including soft-deleted — references the key. A new row can
// never adopt an existing orphan key meanwhile: upload/replace use
// create-only puts and retry on collision (putCreateOnly).

export async function handleListMediaOrphans(request, env) {
  const db = await requireMediaRead(request, env);
  const media = requireMediaBinding(env);
  const url = new URL(request.url);
  const cursorParam = url.searchParams.get("cursor");
  let listed;
  try {
    listed = await media.list({
      limit: 1000,
      ...(cursorParam ? { cursor: cursorParam } : {}),
    });
  } catch {
    throw new ApiError(500, "storage_error");
  }
  const objects = Array.isArray(listed?.objects) ? listed.objects : [];
  const keys = objects.map((o) => o?.key).filter((k) => typeof k === "string");
  const referenced = new Set();
  for (let i = 0; i < keys.length; i += 50) {
    const chunk = keys.slice(i, i + 50);
    const placeholders = chunk.map(() => "?").join(",");
    const { results } = await db
      .prepare(`SELECT object_key FROM media WHERE object_key IN (${placeholders})`)
      .bind(...chunk)
      .all();
    for (const row of results || []) referenced.add(row.object_key);
  }
  const orphans = objects
    .filter((o) => typeof o?.key === "string" && !referenced.has(o.key))
    .map((o) => {
      const uploaded = o.uploaded ?? null;
      return {
        key: o.key,
        size_bytes: o.size ?? null,
        uploaded_at: uploaded instanceof Date ? uploaded.toISOString() : uploaded,
      };
    });
  return jsonResponse(200, {
    orphans,
    scanned: objects.length,
    truncated: Boolean(listed?.truncated),
    cursor: listed?.cursor ?? null,
  });
}

export async function handleDeleteMediaOrphan(request, env) {
  const { db, session } = await requireMediaMutation(request, env);
  const media = requireMediaBinding(env);
  const body = await readJsonBody(request, { maxBytes: 4096 });
  const objectKey = typeof body?.object_key === "string" ? body.object_key : "";
  const token = objectKey.startsWith("media/") ? objectKey.slice("media/".length) : "";
  if (!PUBLIC_TOKEN_RE.test(token)) throw new ApiError(400, "invalid_object_key");

  const byKey = () =>
    db.prepare("SELECT id FROM media WHERE object_key = ?").bind(objectKey).first();
  // Refuse (without burning the step-up grant) while any row references
  // the key; then consume the grant and re-verify immediately before the
  // destructive delete, so a row created/referenced in between is safe.
  if (await byKey()) throw new ApiError(409, "media_still_referenced");
  await consumeStepUp(db, session);
  if (await byKey()) throw new ApiError(409, "media_still_referenced");

  let head;
  try {
    head = await media.head(objectKey);
  } catch {
    throw new ApiError(500, "storage_error");
  }
  if (!head) throw new ApiError(404, "orphan_not_found");
  try {
    await media.delete(objectKey);
  } catch {
    throw new ApiError(500, "storage_error");
  }
  const audit = cmsAuditStatement(db, {
    actorUserId: session.user_id,
    action: "media_orphan_deleted",
    targetType: "media",
    targetId: null,
    metadata: { object_key: objectKey },
  });
  const results = await commitWithAudit(db, audit);
  if (results?.[0]?.meta?.changes !== 1) {
    console.error("event=media_orphan_delete_audit_failed code=integrity_failed");
    throw new ApiError(500, "storage_error");
  }
  return jsonResponse(200, { ok: true });
}
