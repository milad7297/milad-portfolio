// Protected admin message APIs. Every handler independently requires a full
// session; mutations additionally require CSRF + exact Origin. All queries are
// parameterized. Message/author data is returned only over these endpoints.
// Status changes, deletion, and export now commit a cms_audit_log row
// atomically with the mutation (final hardening): metadata carries only
// statuses/counts — never message content, names, or addresses.

import { requireFullSession, validateCsrf } from "./auth.js";
import { ApiError, assertSameOrigin, jsonResponse, readJsonBody } from "./http.js";
import { cmsAuditMarkerTimestamp, cmsAuditStatement, cmsConditionalAuditStatement, commitWithAudit } from "./cms-audit.js";
import { MESSAGE_STATUSES } from "./validation.js";
import { escapeLike, nowSeconds, parsePositiveInt, truncateUtf8 } from "./util.js";

function requireDb(env) {
  if (!env?.DB) throw new ApiError(500, "config_error");
  return env.DB;
}

function messageId(params) {
  const id = parsePositiveInt(params?.id);
  if (id === null) throw new ApiError(404, "not_found");
  return id;
}

const PUBLIC_COLUMNS = "id, name, email, topic, message, status, created_at, updated_at";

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

const HSTS_VALUE = "max-age=31536000; includeSubDomains";

export async function handleListMessages(request, env) {
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: false });

  const url = new URL(request.url);
  const statusParam = url.searchParams.get("status");
  const qParam = url.searchParams.get("q") || "";

  const page = parsePositiveInt(url.searchParams.get("page"), 1);
  const pageSizeRaw = parsePositiveInt(url.searchParams.get("pageSize"), 25);
  if (page === null || pageSizeRaw === null) throw new ApiError(400, "invalid_pagination");
  const pageSize = Math.min(pageSizeRaw, 50);
  if (page > 1000) throw new ApiError(400, "invalid_pagination");
  const offset = (page - 1) * pageSize;

  const where = [];
  const binds = [];
  if (statusParam !== null && statusParam !== "") {
    if (!MESSAGE_STATUSES.includes(statusParam)) throw new ApiError(400, "invalid_status");
    where.push("status = ?");
    binds.push(statusParam);
  }
  if (qParam.trim() !== "") {
    // D1 caps LIKE patterns at 50 bytes; truncate safely on a codepoint boundary.
    const q = truncateUtf8(qParam.trim(), 42);
    const pattern = `%${escapeLike(q)}%`;
    where.push("(name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')");
    binds.push(pattern, pattern, pattern);
  }
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

  const totalRow = await db
    .prepare(`SELECT COUNT(*) AS total FROM messages ${whereSql}`)
    .bind(...binds)
    .first();
  const { results } = await db
    .prepare(
      `SELECT ${PUBLIC_COLUMNS} FROM messages ${whereSql}
       ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
    )
    .bind(...binds, pageSize, offset)
    .all();

  return jsonResponse(200, {
    messages: results || [],
    total: totalRow?.total ?? 0,
    page,
    pageSize,
  });
}

export async function handleGetMessage(request, env, params) {
  const db = requireDb(env);
  await requireFullSession(request, env, { csrf: false });
  const id = messageId(params);
  const row = await db.prepare(`SELECT ${PUBLIC_COLUMNS} FROM messages WHERE id = ?`).bind(id).first();
  if (!row) throw new ApiError(404, "not_found");
  return jsonResponse(200, { message: row });
}

export async function handlePatchMessage(request, env, params) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  const body = await readJsonBody(request, { maxBytes: 4096 });
  const id = messageId(params);
  if (!MESSAGE_STATUSES.includes(body.status)) throw new ApiError(400, "invalid_status");

  const prev = await db.prepare(`SELECT ${PUBLIC_COLUMNS} FROM messages WHERE id = ?`).bind(id).first();
  if (!prev) throw new ApiError(404, "not_found");

  // I4: a no-op status update (requested == current) changes nothing and
  // writes no audit event — the stored row is returned as-is.
  if (body.status === prev.status) {
    return jsonResponse(200, { message: prev });
  }

  const now = nowSeconds();
  // L1: per-batch updated_at marker discrimination (see cms-audit.js), so
  // a same-second concurrent writer setting the same status cannot make
  // this loser's audit fire; the third statement restores whole seconds.
  const marker = cmsAuditMarkerTimestamp(now);
  const stmt = db
    .prepare("UPDATE messages SET status = ?, updated_at = ? WHERE id = ? AND status = ?")
    .bind(body.status, marker, id, prev.status);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "message_status_changed",
    targetType: "message",
    targetId: id,
    metadata: { from: prev.status, to: body.status },
    conditionSql: "EXISTS (SELECT 1 FROM messages WHERE id = ? AND status = ? AND updated_at = ?)",
    conditionBinds: [id, body.status, marker],
  });
  const restoreMarker = db
    .prepare("UPDATE messages SET updated_at = ? WHERE id = ? AND updated_at = ?")
    .bind(now, id, marker);
  const results = await commitWithAudit(db, stmt, audit, restoreMarker);
  if (!batchTripleApplied(results)) {
    const current = await db.prepare("SELECT id FROM messages WHERE id = ?").bind(id).first();
    if (!current) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { message: { ...prev, status: body.status, updated_at: now } });
}

export async function handleDeleteMessage(request, env, params) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  const body = await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    // DELETE normally carries no body; tolerate absent/non-JSON bodies.
    if (error instanceof ApiError && (error.code === "invalid_json" || error.code === "unsupported_media_type")) return {};
    throw error;
  });
  void body;
  const id = messageId(params);
  const prev = await db.prepare("SELECT id, status FROM messages WHERE id = ?").bind(id).first();
  if (!prev) throw new ApiError(404, "not_found");

  const stmt = db.prepare("DELETE FROM messages WHERE id = ?").bind(id);
  const audit = cmsConditionalAuditStatement(db, {
    actorUserId: session.user_id,
    action: "message_deleted",
    targetType: "message",
    targetId: id,
    metadata: { prev_status: prev.status },
    // L2: row gone AND no prior message_deleted audit for this
    // (never-reused) id. Exactly one concurrent deleter — the winner,
    // whose DELETE applied — can satisfy both; the loser inserts no
    // audit and reloads to a deterministic 404 below, never a false 200.
    conditionSql:
      "NOT EXISTS (SELECT 1 FROM messages WHERE id = ?) AND NOT EXISTS (SELECT 1 FROM cms_audit_log WHERE action = 'message_deleted' AND target_type = 'message' AND target_id = ?)",
    conditionBinds: [id, id],
  });
  const results = await commitWithAudit(db, stmt, audit);
  if (!batchPairApplied(results)) {
    // L2: only the winner (DELETE + audit both applied) may return 200.
    // A loser whose DELETE changed zero rows reloads to a deterministic
    // 404 when the row is gone — never a success.
    const current = await db.prepare("SELECT id FROM messages WHERE id = ?").bind(id).first();
    if (!current) throw new ApiError(404, "not_found");
    throw new ApiError(409, "conflict");
  }
  return jsonResponse(200, { ok: true });
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  // Neutralize spreadsheet formula injection, including payloads hidden
  // behind leading whitespace (some importers trim before evaluating).
  const firstSignificant = text.replace(/^[ \t\r\n]+/, "");
  if (/^[=+\-@|%]/.test(firstSignificant) || /^[\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

export async function handleExportMessages(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: false });
  await validateCsrf(request, session, env);

  const url = new URL(request.url);
  const format = url.searchParams.get("format") || "json";
  if (format !== "json" && format !== "csv") throw new ApiError(400, "invalid_format");

  // Fetch one row past the cap so truncation is detected and reported
  // instead of silently producing an incomplete export.
  const { results } = await db
    .prepare(`SELECT ${PUBLIC_COLUMNS} FROM messages ORDER BY id ASC LIMIT 10001`)
    .all();
  const fetched = results || [];
  const truncated = fetched.length > 10000;
  const rows = truncated ? fetched.slice(0, 10000) : fetched;
  const stamp = new Date(nowSeconds() * 1000).toISOString().slice(0, 10).replaceAll("-", "");

  // Generate the full payload first; the audit row commits before any
  // body is returned (fail-closed: audit failure discards the payload).
  let payload;
  let headers;
  if (format === "json") {
    payload = JSON.stringify(
      { exportedAt: new Date().toISOString(), exported: rows.length, truncated, messages: rows },
      null,
      2,
    );
    headers = {
      "content-type": "application/json; charset=utf-8",
      "content-disposition": `attachment; filename="portfolio-messages-${stamp}.json"`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      // I1: same HSTS policy as jsonResponse() (this raw Response bypasses it).
      "strict-transport-security": HSTS_VALUE,
    };
  } else {
    const header = ["id", "created_at", "name", "email", "topic", "status", "message"].map(csvCell).join(",");
    const lines = rows.map((row) =>
      [row.id, row.created_at, row.name, row.email, row.topic, row.status, row.message].map(csvCell).join(","),
    );
    payload = [header, ...lines].join("\r\n") + "\r\n";
    headers = {
      "content-type": "text/csv; charset=utf-8",
      "content-disposition": `attachment; filename="portfolio-messages-${stamp}.csv"`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      // I1: same HSTS policy as jsonResponse() (this raw Response bypasses it).
      "strict-transport-security": HSTS_VALUE,
    };
    if (truncated) headers["x-export-truncated"] = "true";
  }

  const audit = cmsAuditStatement(db, {
    actorUserId: session.user_id,
    action: "messages_exported",
    targetType: "message",
    targetId: null,
    metadata: { format, count: rows.length, truncated },
  });
  const auditResults = await db.batch([audit]);
  if (auditResults?.[0]?.meta?.changes !== 1) throw new Error("export audit insert failed");

  return new Response(payload, { status: 200, headers });
}
