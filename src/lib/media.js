// Media library (Phase 2 reference resolution + Phase 4 R2 backend).
// Phase 2 helpers resolve stored rows to the public shape {id,key,url,alt};
// only active rows with well-formed server keys are exposed there.
// Phase 4 adds: authenticated admin upload/list/inspect/metadata/
// soft-delete/restore (full session + CSRF + same-origin + rate limits),
// magic-byte-verified uploads to the private MEDIA R2 binding under
// media/<uuid>.<ext> keys, fail-closed audit coupling with compensating
// R2 deletes, and public byte delivery at /api/public/media/:token gated
// on a currently-published reference with Cache-Control: no-store.
// Permanent purge and media replace are intentionally absent in Phase 4.

import { ApiError, assertSameOrigin, jsonResponse, readJsonBody } from "./http.js";
import { requireFullSession } from "./auth.js";
import { cmsAuditStatement, commitWithAudit } from "./cms-audit.js";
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
// Phase 4: R2 storage backend + admin media APIs + public delivery.
// Cross-system atomicity note: R2 cannot join a D1 batch. Upload writes the
// object first, then commits row+audit in one batch; on batch failure the
// object is deleted best-effort (compensation). A failed compensation can
// leave an unreferenced orphan object — harmless (no DB row, no public
// access, flagged by unused-media listing) but not automatically reaped.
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
const ADMIN_MEDIA_COLUMNS =
  "id, object_key, display_name, content_type, size_bytes, alt_text, caption, created_at, updated_at, deleted_at";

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

async function loadLiveRefs(db) {
  const projects = await db
    .prepare("SELECT cover_media_id, gallery, status FROM projects WHERE deleted_at IS NULL")
    .all();
  const articles = await db
    .prepare("SELECT cover_media_id, status, published_at FROM articles WHERE deleted_at IS NULL")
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

  const where = [];
  const binds = [];
  if (url.searchParams.get("deleted") !== "1") where.push("deleted_at IS NULL");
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
  const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
  const { results } = await db
    .prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media ${whereSql} ORDER BY created_at DESC, id DESC`)
    .bind(...binds)
    .all();
  const rows = results || [];

  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db), nowSeconds());
  const referencedByOf = (id) => (publishedRefs.has(id) ? "published" : anyRefs.has(id) ? "draft" : "none");
  const filtered = url.searchParams.get("unused") === "1"
    ? rows.filter((row) => referencedByOf(row.id) === "none")
    : rows;
  const offset = (page - 1) * pageSize;
  const media = filtered.slice(offset, offset + pageSize).map((row) => mediaView(row, referencedByOf(row.id)));
  return jsonResponse(200, { media, total: filtered.length, page, pageSize });
}

export async function handleGetAdminMedia(request, env, params) {
  const db = await requireMediaRead(request, env);
  const row = await getMediaRow(db, mediaId(params));
  if (!row) throw new ApiError(404, "not_found");
  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db), nowSeconds());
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
  const contentType = request.headers.get("content-type") || "";
  const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  if (!/^multipart\/form-data\s*(;|$)/i.test(contentType) || !boundaryMatch) {
    throw new ApiError(400, "invalid_multipart");
  }
  const boundary = boundaryMatch[1] ?? boundaryMatch[2];
  if (!boundary || boundary.length > 70) throw new ApiError(400, "invalid_multipart");

  const declaredRaw = request.headers.get("content-length");
  if (declaredRaw === null || declaredRaw === "") throw new ApiError(400, "content_length_required");
  if (!/^\d+$/.test(declaredRaw.trim())) throw new ApiError(400, "invalid_content_length");
  const declared = Number(declaredRaw.trim());
  if (!Number.isSafeInteger(declared)) throw new ApiError(400, "invalid_content_length");
  if (declared > MAX_TOTAL_BYTES) throw new ApiError(413, "payload_too_large");
}

export async function handleUploadMedia(request, env) {
  const { db, session } = await requireMediaMutation(request, env, { upload: true });
  const media = requireMediaBinding(env);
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

  const displayName = sanitizeDisplayName(file.name);
  const now = nowSeconds();

  for (let attempt = 0; attempt < 2; attempt++) {
    const objectKey = `media/${crypto.randomUUID()}.${EXT_BY_TYPE[sniffedType]}`;
    try {
      await media.put(objectKey, bytes, { httpMetadata: { contentType: sniffedType } });
    } catch {
      throw new ApiError(500, "storage_error");
    }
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
    try {
      const results = await commitWithAudit(db, stmt, audit);
      const createdId = results?.[0]?.meta?.last_row_id;
      const row = createdId
        ? await getMediaRow(db, createdId)
        : await db.prepare(`SELECT ${ADMIN_MEDIA_COLUMNS} FROM media WHERE object_key = ?`).bind(objectKey).first();
      return jsonResponse(201, { media: mediaView(row, "none") });
    } catch (error) {
      // Compensate: never leave a DB-less object behind a failed batch.
      try {
        await media.delete(objectKey);
      } catch {
        console.error("event=media_compensation_failed code=cleanup_failed");
      }
      if (attempt === 0 && isSlugStyleUniqueError(error, "object_key")) continue;
      throw error;
    }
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

  const fields = {};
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
  await commitWithAudit(
    db,
    db.prepare("UPDATE media SET alt_text = ?, caption = ?, display_name = ?, updated_at = ? WHERE id = ?")
      .bind(merged.alt_text, merged.caption, merged.display_name, now, id),
    cmsAuditStatement(db, {
      actorUserId: session.user_id,
      action: "media_metadata_updated",
      targetType: "media",
      targetId: id,
      metadata: { fields: provided },
    }),
  );
  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db), nowSeconds());
  const referencedBy = publishedRefs.has(id) ? "published" : anyRefs.has(id) ? "draft" : "none";
  return jsonResponse(200, { media: mediaView(await getMediaRow(db, id), referencedBy) });
}

export async function handleSoftDeleteAdminMedia(request, env, params) {
  const { db, session } = await requireMediaMutation(request, env);
  const id = mediaId(params);
  const row = await getMediaRow(db, id);
  if (!row || (row.deleted_at !== null && row.deleted_at !== undefined)) throw new ApiError(404, "not_found");

  const { publishedRefs } = computeReferencedBy(await loadLiveRefs(db), nowSeconds());
  const publishedCount = publishedRefs.get(id) || 0;
  if (publishedCount > 0) {
    throw new ApiError(409, "media_in_use_published", { published_refs: publishedCount });
  }

  const now = nowSeconds();
  await commitWithAudit(
    db,
    db.prepare("UPDATE media SET deleted_at = ?, updated_at = ? WHERE id = ?").bind(now, now, id),
    cmsAuditStatement(db, {
      actorUserId: session.user_id,
      action: "media_soft_deleted",
      targetType: "media",
      targetId: id,
      metadata: {},
    }),
  );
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
  await commitWithAudit(
    db,
    db.prepare("UPDATE media SET deleted_at = NULL, updated_at = ? WHERE id = ?").bind(now, id),
    cmsAuditStatement(db, {
      actorUserId: session.user_id,
      action: "media_restored",
      targetType: "media",
      targetId: id,
      metadata: {},
    }),
  );
  const { publishedRefs, anyRefs } = computeReferencedBy(await loadLiveRefs(db), nowSeconds());
  const referencedBy = publishedRefs.has(id) ? "published" : anyRefs.has(id) ? "draft" : "none";
  return jsonResponse(200, { media: mediaView(await getMediaRow(db, id), referencedBy) });
}
