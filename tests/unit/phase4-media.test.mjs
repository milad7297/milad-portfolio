// Phase 4 media backend tests: multipart pre-parse gate, magic-byte type
// verification, R2 storage via an in-memory test double (NOT real R2),
// DB/audit compensation, public delivery authorization, soft-delete gate
// + 30-day grace restore, admin metadata APIs, and rate limiting. Uses the
// in-memory fake D1 pattern from prior phases; the same handlers/SQL are
// additionally exercised against real disposable SQLite + Wrangler-local
// R2 emulation in manual validation (see final report).

import { test } from "node:test";
import assert from "node:assert/strict";

import worker from "../../src/worker.js";
import { createSession, FULL_COOKIE, RECOVERY_COOKIE } from "../../src/lib/auth.js";

const ORIGIN = "https://example.test";
const NOW = Math.floor(Date.now() / 1000);
const UUID_V4_RE = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";

// ------------------------------------------------------------ fake D1 helpers
function splitTopLevel(text) {
  const out = [];
  let depth = 0, cur = "", quote = false;
  for (const ch of text) {
    if (quote) { cur += ch; if (ch === "'") quote = false; continue; }
    if (ch === "'") { quote = true; cur += ch; continue; }
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    if (ch === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; }
    cur += ch;
  }
  if (cur.trim() !== "") out.push(cur.trim());
  return out;
}

function parseValues(sql, params) {
  const start = sql.indexOf("VALUES (") + "VALUES (".length;
  let depth = 1, end = start;
  for (; end < sql.length; end++) {
    if (sql[end] === "(") depth++;
    else if (sql[end] === ")") { depth--; if (depth === 0) break; }
  }
  const tokens = splitTopLevel(sql.slice(start, end));
  let pi = 0;
  return tokens.map((tok) => {
    if (tok === "?") return params[pi++];
    if (tok === "NULL") return null;
    if (tok === "last_insert_rowid()") return "__LAST_INSERT_ID__";
    if (tok.startsWith("'")) return tok.slice(1, -1);
    return tok;
  });
}

function parseCols(sql) {
  const m = sql.match(/INSERT INTO \w+ \(([^)]+)\)/);
  return m ? m[1].split(",").map((s) => s.trim()) : [];
}

function applySet(row, sql, params) {
  const m = sql.match(/SET (.+?) WHERE /s);
  if (!m) return 0;
  let pi = 0;
  for (const assign of splitTopLevel(m[1])) {
    const eq = assign.indexOf("=");
    const col = assign.slice(0, eq).trim();
    const expr = assign.slice(eq + 1).trim();
    if (expr === "?") row[col] = params[pi++];
    else if (expr === "NULL") row[col] = null;
    else if (expr.startsWith("'")) row[col] = expr.slice(1, -1);
    else row[col] = expr;
  }
  return pi;
}

function parseGalleryIdsFake(value) {
  try {
    const parsed = typeof value === "string" ? JSON.parse(value) : value;
    return Array.isArray(parsed) ? parsed.filter((id) => Number.isSafeInteger(id) && id > 0) : [];
  } catch { return []; }
}

function setBindCount(sql) {
  const m = sql.match(/SET (.+?) WHERE /s);
  if (!m) return 0;
  return splitTopLevel(m[1]).filter((a) => a.slice(a.indexOf("=") + 1).trim() === "?").length;
}
function setCols(sql) {
  const m = sql.match(/SET (.+?) WHERE /s);
  if (!m) return [];
  return splitTopLevel(m[1]).map((a) => a.slice(0, a.indexOf("=")).trim());
}

function unescapeLikePattern(stored) {
  return String(stored || "").slice(1, -1).replace(/\\(.)/g, "$1");
}

class Stmt {
  constructor(db, sql) { this.db = db; this.sql = sql; this.params = []; }
  bind(...p) { this.params = p; return this; }
  async first() { return this.db.execFirst(this); }
  async all() { return this.db.execAll(this); }
  async run() { return this.db.execRun(this); }
}

class FakeDB {
  constructor() {
    this.users = [{ id: 1, singleton_key: "admin", user_handle: "handle", display_name: "Admin", disabled_at: null, created_at: NOW }];
    this.sessions = [];
    this.rateLimits = new Map();
    this.media = [];
    this.nextMediaId = 1;
    this.projects = [];
    this.articles = [];
    this.siteContent = [];
    this.audit = [];
    this.nextProjectId = 1;
    this.nextArticleId = 1;
    this.nextAuditId = 1;
    this.lastInsertId = 0;
    this.failAuditInsert = false;
    this.statements = [];
  }
  prepare(sql) { return new Stmt(this, sql); }
  async batch(stmts) {
    if (this.failAuditInsert && stmts.some((s) => s.sql.includes("INSERT INTO cms_audit_log"))) {
      throw new Error("simulated audit insert failure");
    }
    const out = [];
    for (const s of stmts) out.push(await s.run());
    return out;
  }
  record(stmt) { this.statements.push(stmt); }

  execRun(stmt) {
    this.record(stmt);
    const { sql, params: p } = stmt;
    if (sql.includes("INSERT INTO sessions")) {
      const cols = parseCols(sql);
      const vals = parseValues(sql, p);
      const row = { revoked_at: null, step_up_verified_at: null };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      this.sessions.push(row);
      return { success: true, meta: { changes: 1, last_row_id: 0 } };
    }
    if (sql.includes("INSERT INTO cms_audit_log") && sql.includes(" SELECT ?, ?, ?, ?, ?, ? WHERE ")) {
      if (this.failAuditInsert) throw new Error("simulated audit insert failure");
      const cond = sql.slice(sql.indexOf(" WHERE ") + 7);
      let pass;
      if (cond.startsWith("NOT EXISTS (SELECT 1 FROM media")) {
        pass = !this.media.some((r) => r.id === p[6]);
        if (pass && cond.includes("FROM cms_audit_log")) {
          const m = cond.match(/action = '([^']+)'/);
          if (m) pass = !this.audit.some((a) => a.action === m[1] && a.target_id === p[7]);
        }
      } else if (cond.startsWith("EXISTS (SELECT 1 FROM") && /FROM (projects|articles) WHERE/.test(cond)) {
        const table = cond.includes("FROM projects") ? this.projects : this.articles;
        const row = table.find((r) => r.id === p[6]);
        const deletedOk = cond.includes("deleted_at IS NULL") ? !row?.deleted_at : row?.deleted_at != null;
        pass = Boolean(row && deletedOk && row.updated_at === p[p.length - 1]);
      } else if (cond.includes("deleted_at = ?")) {
        const row = this.media.find((r) => r.id === p[6]);
        pass = Boolean(row && row.deleted_at === p[7] && row.updated_at === p[8]);
      } else if (cond.includes("updated_at = ?")) {
        const row = this.media.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.updated_at === p[7]);
      } else {
        throw new Error("FakeDB: unhandled conditional audit: " + cond);
      }
      if (!pass) return { success: true, meta: { changes: 0 } };
      const row = { id: this.nextAuditId++, actor_user_id: p[0], action: p[1], target_type: p[2], target_id: p[3], metadata: p[4], created_at: p[5] };
      this.audit.push(row);
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO cms_audit_log")) {
      if (this.failAuditInsert) throw new Error("simulated audit insert failure");
      const cols = parseCols(sql);
      const vals = parseValues(sql, p).map((v) => (v === "__LAST_INSERT_ID__" ? this.lastInsertId : v));
      const row = { id: this.nextAuditId++ };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      this.audit.push(row);
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO media")) {
      const cols = parseCols(sql);
      const vals = parseValues(sql, p);
      const row = { id: this.nextMediaId++ };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      if (this.media.some((m) => m.object_key === row.object_key)) {
        throw new Error("UNIQUE constraint failed: media.object_key");
      }
      this.media.push(row);
      this.lastInsertId = row.id;
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.startsWith("UPDATE media")) {
      if (sql.includes("AND (? <> ''")) {
        // PATCH: [alt,caption,display,marker,id,expectedUpdatedAt,newAlt,projCoverId,projGalleryId,now,artCoverId,oldAlt,oldCaption,oldDisplay]
        const row = this.media.find((r) => r.id === p[4]);
        if (!row || row.deleted_at || row.updated_at !== p[5]) return { success: true, meta: { changes: 0 } };
        if (row.alt_text !== p[11] || row.caption !== p[12] || row.display_name !== p[13]) return { success: true, meta: { changes: 0 } };
        if (p[6] === "" && this.publishedRefCount(p[4], p[9]) > 0) return { success: true, meta: { changes: 0 } };
        applySet(row, sql, p);
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("SET deleted_at = ?") && sql.includes("json_each(projects.gallery)")) {
        // soft-delete: [now,marker,id,prevUpdatedAt,projCoverId,projGalleryId,guardNow,artCoverId]
        const row = this.media.find((r) => r.id === p[2]);
        if (!row || row.deleted_at || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
        if (this.publishedRefCount(p[2], p[6]) > 0) return { success: true, meta: { changes: 0 } };
        applySet(row, sql, p);
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("deleted_at IS NOT NULL AND deleted_at > ?")) {
        const row = this.media.find((r) => r.id === p[1]);
        if (!row || !row.deleted_at || !(row.deleted_at > p[2]) || row.deleted_at !== p[3] || (p[4] !== undefined && row.updated_at !== p[4])) return { success: true, meta: { changes: 0 } };
        applySet(row, sql, p);
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("SET deleted_at = ?") && !sql.includes("json_each(projects.gallery)")) {
        // replace soft-delete-old: [now,marker,oldId,marker]
        const row = this.media.find((r) => r.id === p[2]);
        if (!row || row.deleted_at || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
        applySet(row, sql, p);
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("SET updated_at = ?") && sql.includes("AND updated_at = ?")) {
        const row = this.media.find((r) => r.id === p[1]);
        if (!row || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
        if (sql.includes("deleted_at IS NULL") && row.deleted_at) return { success: true, meta: { changes: 0 } };
        if (sql.includes("AND deleted_at = ?") && row.deleted_at !== p[3]) return { success: true, meta: { changes: 0 } };
        row.updated_at = p[0];
        return { success: true, meta: { changes: 1 } };
      }
      const id = p[p.length - 1];
      const row = this.media.find((r) => r.id === id);
      if (!row) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM media")) {
      const [id, threshold] = p;
      const idx = this.media.findIndex((r) => r.id === id && r.deleted_at !== null && r.deleted_at !== undefined && r.deleted_at <= threshold);
      if (idx === -1) return { success: true, meta: { changes: 0 } };
      this.media.splice(idx, 1);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.includes("INSERT INTO projects")) {
      const cols = parseCols(sql);
      const vals = parseValues(sql, p);
      const row = { id: this.nextProjectId++ };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      this.projects.push(row);
      this.lastInsertId = row.id;
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO articles")) {
      const cols = parseCols(sql);
      const vals = parseValues(sql, p);
      const row = { id: this.nextArticleId++ };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      this.articles.push(row);
      this.lastInsertId = row.id;
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO site_content")) {
      const ex = this.siteContent.find((r) => r.key === p[0] && r.lang === p[1]);
      if (ex) { ex.value = p[2]; ex.updated_at = p[3]; }
      else this.siteContent.push({ key: p[0], lang: p[1], value: p[2], updated_at: p[3] });
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects") && sql.includes("status = 'draft'") && sql.includes("deleted_at = ?")) {
      const row = this.projects.find((r) => r.id === p[1]);
      if (!row || row.deleted_at !== p[2] || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects") && sql.includes("SET updated_at = ?") && sql.includes("AND updated_at = ?")) {
      const row = this.projects.find((r) => r.id === p[1]);
      const deletedOk = sql.includes("AND deleted_at = ?") ? row && row.deleted_at === p[3] : row && !row.deleted_at;
      if (!row || !deletedOk || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
      row.updated_at = p[0];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects") && sql.includes("AND status = ? AND updated_at = ?")) {
      const n = setBindCount(sql);
      const row = this.projects.find((r) => r.id === p[n]);
      if (!row || row.deleted_at || row.status !== p[n + 1] || row.updated_at !== p[n + 2] || (row.published_at ?? null) !== (p[n + 3] ?? null)) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects") && sql.includes("AND slug = ?")) {
      const n = setBindCount(sql);
      const row = this.projects.find((r) => r.id === p[n]);
      if (!row || row.deleted_at || row.updated_at !== p[n + 1]) return { success: true, meta: { changes: 0 } };
      const casCols = setCols(sql).filter((c) => c !== "updated_at");
      for (let i = 0; i < casCols.length; i++) {
        if ((row[casCols[i]] ?? null) !== (p[n + 2 + i] ?? null)) return { success: true, meta: { changes: 0 } };
      }
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects") && sql.includes("updated_at = ? AND status = ?")) {
      const row = this.projects.find((r) => r.id === p[2]);
      if (!row || row.deleted_at || row.updated_at !== p[3] || row.status !== p[4]) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE projects")) {
      const id = p[p.length - 1];
      const row = this.projects.find((r) => r.id === id);
      if (!row) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("status = 'draft'") && sql.includes("deleted_at = ?")) {
      const row = this.articles.find((r) => r.id === p[1]);
      if (!row || row.deleted_at !== p[2] || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("SET updated_at = ?") && sql.includes("AND updated_at = ?")) {
      const row = this.articles.find((r) => r.id === p[1]);
      const deletedOk = sql.includes("AND deleted_at = ?") ? row && row.deleted_at === p[3] : row && !row.deleted_at;
      if (!row || !deletedOk || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
      row.updated_at = p[0];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("AND status = ? AND updated_at = ?")) {
      const n = setBindCount(sql);
      const row = this.articles.find((r) => r.id === p[n]);
      if (!row || row.deleted_at || row.status !== p[n + 1] || row.updated_at !== p[n + 2] || (row.published_at ?? null) !== (p[n + 3] ?? null)) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("AND slug = ?")) {
      const n = setBindCount(sql);
      const row = this.articles.find((r) => r.id === p[n]);
      if (!row || row.deleted_at || row.updated_at !== p[n + 1]) return { success: true, meta: { changes: 0 } };
      const casCols = setCols(sql).filter((c) => c !== "updated_at");
      for (let i = 0; i < casCols.length; i++) {
        if ((row[casCols[i]] ?? null) !== (p[n + 2 + i] ?? null)) return { success: true, meta: { changes: 0 } };
      }
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("updated_at = ? AND status = ?")) {
      const row = this.articles.find((r) => r.id === p[2]);
      if (!row || row.deleted_at || row.updated_at !== p[3] || row.status !== p[4]) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE articles")) {
      const id = p[p.length - 1];
      const row = this.articles.find((r) => r.id === id);
      if (!row) return { success: true, meta: { changes: 0 } };
      applySet(row, sql, p);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE sessions")) {
      const row = this.sessions.find((s) => s.token_hash === p[p.length - 1]);
      if (row) applySet(row, sql, p);
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }
    if (sql.includes("DELETE FROM rate_limits")) {
      const cutoff = p[0];
      for (const [k, v] of this.rateLimits) if (v.expires_at < cutoff) this.rateLimits.delete(k);
      return { success: true, meta: { changes: 0 } };
    }
    throw new Error("FakeDB: unhandled run SQL: " + sql);
  }

  publishedRefCount(id, now) {
    let count = 0;
    for (const pr of this.projects) {
      if (pr.deleted_at || pr.status !== "published") continue;
      if (pr.cover_media_id === id) count++;
      if (parseGalleryIdsFake(pr.gallery).includes(id)) count++;
    }
    for (const a of this.articles) {
      if (a.deleted_at || a.status !== "published") continue;
      if (a.published_at === null || a.published_at === undefined || a.published_at > now) continue;
      if (a.cover_media_id === id) count++;
    }
    return count;
  }

  mediaFiltered(stmt) {
    const { sql, params: p } = stmt;
    let rows = [...this.media];
    let idx = 0;
    if (sql.includes("deleted_at IS NULL")) rows = rows.filter((r) => !r.deleted_at);
    if (sql.includes("content_type = ?")) { const t = p[idx++]; rows = rows.filter((r) => r.content_type === t); }
    if (sql.includes("LIKE")) {
      const raw = unescapeLikePattern(p[idx]).toLowerCase();
      rows = rows.filter((r) => `${r.display_name} ${r.object_key}`.toLowerCase().includes(raw));
    }
    if (sql.includes("NOT EXISTS (SELECT 1 FROM projects")) {
      rows = rows.filter((r) => {
        const inProject = this.projects.some((pr) => !pr.deleted_at && (pr.cover_media_id === r.id || parseGalleryIdsFake(pr.gallery).includes(r.id)));
        const inArticle = this.articles.some((a) => !a.deleted_at && a.cover_media_id === r.id);
        return !inProject && !inArticle;
      });
    }
    return rows;
  }

  projectsFiltered(stmt) {
    const { sql, params: p } = stmt;
    let rows = [...this.projects];
    if (sql.includes("deleted_at IS NULL")) rows = rows.filter((r) => !r.deleted_at);
    let idx = 0;
    if (sql.includes("status = 'published'")) rows = rows.filter((r) => r.status === "published");
    else if (sql.includes("status = ?")) { const st = p[idx++]; rows = rows.filter((r) => r.status === st); }
    if (sql.includes("category = ?")) { const c = p[idx++]; rows = rows.filter((r) => r.category === c); }
    if (sql.includes("LIKE")) {
      const raw = unescapeLikePattern(p[idx]).toLowerCase();
      rows = rows.filter((r) => `${r.title} ${r.slug} ${r.summary}`.toLowerCase().includes(raw));
      idx += 3;
    }
    return rows;
  }

  articlesFiltered(stmt) {
    const { sql, params: p } = stmt;
    let rows = [...this.articles];
    let idx = 0;
    const isPublic = sql.includes("published_at <= ?");
    if (isPublic) {
      const now = p[idx++];
      rows = rows.filter((r) => r.status === "published" && !r.deleted_at && r.published_at !== null && r.published_at !== undefined && r.published_at <= now);
      if (sql.includes("json_each")) {
        const category = p[idx++];
        rows = rows.filter((r) => { try { return JSON.parse(r.categories || "[]").includes(category); } catch { return false; } });
      }
      if (sql.includes("LIKE")) {
        const raw = unescapeLikePattern(p[idx]).toLowerCase();
        rows = rows.filter((r) => `${r.title} ${r.excerpt} ${r.body}`.toLowerCase().includes(raw));
      }
      return rows;
    }
    if (sql.includes("deleted_at IS NULL")) rows = rows.filter((r) => !r.deleted_at);
    if (sql.includes("status = ?")) { const st = p[idx++]; rows = rows.filter((r) => r.status === st); }
    if (sql.includes("LIKE")) {
      const raw = unescapeLikePattern(p[idx]).toLowerCase();
      rows = rows.filter((r) => `${r.title} ${r.excerpt} ${r.body}`.toLowerCase().includes(raw));
    }
    return rows;
  }

  auditFiltered(stmt) {
    const { sql, params: p } = stmt;
    let rows = [...this.audit];
    let idx = 0;
    if (sql.includes("action = ?")) { const v = p[idx++]; rows = rows.filter((r) => r.action === v); }
    if (sql.includes("target_type = ?")) { const v = p[idx++]; rows = rows.filter((r) => r.target_type === v); }
    if (sql.includes("target_id = ?")) { const v = p[idx++]; rows = rows.filter((r) => r.target_id === v); }
    return rows;
  }

  execFirst(stmt) {
    this.record(stmt);
    const { sql, params: p } = stmt;
    if (sql.includes("FROM sessions s JOIN admin_users")) {
      const [tokenHash, kind, now] = p;
      const s = this.sessions.find((x) => x.token_hash === tokenHash && x.kind === kind && !x.revoked_at && x.expires_at > now);
      if (!s) return null;
      const u = this.users.find((x) => x.id === s.user_id);
      if (!u || u.disabled_at !== null) return null;
      return {
        token_hash: s.token_hash, kind: s.kind, user_id: s.user_id, credential_id: s.credential_id,
        csrf_hash: s.csrf_hash, step_up_verified_at: s.step_up_verified_at ?? null,
        created_at: s.created_at, expires_at: s.expires_at,
        user_handle: u.user_handle, display_name: u.display_name, disabled_at: u.disabled_at,
      };
    }
    if (sql.includes("INSERT INTO rate_limits")) {
      const [bucket, expires] = p;
      const cur = this.rateLimits.get(bucket) || { count: 0, expires_at: expires };
      cur.count += 1;
      cur.expires_at = expires;
      this.rateLimits.set(bucket, cur);
      return { count: cur.count };
    }
    if (sql.includes("COUNT(*)")) {
      if (sql.includes("FROM media")) return { total: this.mediaFiltered(stmt).length };
      if (sql.includes("FROM projects")) return { total: this.projectsFiltered(stmt).length };
      if (sql.includes("FROM articles")) return { total: this.articlesFiltered(stmt).length };
      if (sql.includes("FROM cms_audit_log")) return { total: this.auditFiltered(stmt).length };
      if (sql.includes("FROM media")) return { total: this.mediaFiltered(stmt).length };
    }
    if (sql.includes("FROM projects") && sql.includes("json_each(projects.gallery)")) {
      const mediaId = p[0];
      const hit = this.projects.some((r) => r.status === "published" && !r.deleted_at &&
        (r.cover_media_id === mediaId || parseGalleryIdsFake(r.gallery).includes(mediaId)));
      return hit ? { hit: 1 } : null;
    }
    if (sql.includes("FROM projects")) {
      if (sql.includes("status = 'published'") && sql.includes("slug = ?")) {
        const row = this.projects.find((r) => r.slug === p[0] && r.status === "published" && !r.deleted_at);
        return row ? { ...row } : null;
      }
      if (sql.includes("slug = ?")) {
        const row = this.projects.find((r) => r.slug === p[0]);
        return row ? { ...row } : null;
      }
      if (sql.includes("WHERE id = ?") || sql.includes("id = ?")) {
        const row = this.projects.find((r) => r.id === p[0]);
        return row ? { ...row } : null;
      }
    }
    if (sql.includes("FROM articles") && sql.includes("cover_media_id = ?") && sql.includes("published_at <= ?")) {
      const [now, coverId] = p;
      const hit = this.articles.some((r) => r.status === "published" && !r.deleted_at &&
        r.published_at !== null && r.published_at !== undefined && r.published_at <= now && r.cover_media_id === coverId);
      return hit ? { hit: 1 } : null;
    }
    if (sql.includes("FROM media")) {
      if (sql.includes("object_key = ?")) {
        let row = this.media.find((r) => r.object_key === p[0]);
        if (row && sql.includes("deleted_at IS NULL") && row.deleted_at) row = undefined;
        return row ? { ...row } : null;
      }
      if (sql.includes("id = ?")) {
        const row = this.media.find((r) => r.id === p[0]);
        return row ? { ...row } : null;
      }
    }
    if (sql.includes("FROM articles")) {
      if (sql.includes("slug = ?") && sql.includes("published_at <= ?")) {
        const row = this.articles.find((r) => r.slug === p[0] && r.status === "published" && !r.deleted_at && r.published_at !== null && r.published_at !== undefined && r.published_at <= p[1]);
        return row ? { ...row } : null;
      }
      if (sql.includes("slug = ?")) {
        const row = this.articles.find((r) => r.slug === p[0]);
        return row ? { ...row } : null;
      }
      if (sql.includes("id = ?")) {
        const row = this.articles.find((r) => r.id === p[0]);
        return row ? { ...row } : null;
      }
    }
    return null;
  }

  execAll(stmt) {
    this.record(stmt);
    const { sql, params: p } = stmt;
    const paginate = (rows) => {
      if (/LIMIT \? OFFSET \?/.test(sql)) {
        const [limit, offset] = p.slice(-2);
        return rows.slice(offset, offset + limit);
      }
      return rows;
    };
    const primaryTable = sql.match(/\bFROM (media|projects|articles|messages|site_content|cms_audit_log)\b/)?.[1];
    if (primaryTable === "projects") {
      const rows = this.projectsFiltered(stmt);
      if (sql.includes("updated_at DESC")) rows.sort((a, b) => (a.sort_order - b.sort_order) || (b.updated_at - a.updated_at) || (b.id - a.id));
      else rows.sort((a, b) => (a.sort_order - b.sort_order) || ((b.published_at ?? -1) - (a.published_at ?? -1)) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    if (primaryTable === "articles") {
      const rows = this.articlesFiltered(stmt);
      if (sql.includes("updated_at DESC")) rows.sort((a, b) => (b.updated_at - a.updated_at) || (b.id - a.id));
      else rows.sort((a, b) => ((b.published_at ?? -1) - (a.published_at ?? -1)) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    if (primaryTable === "media") {
      if (sql.includes("id IN (")) {
        const ids = new Set(p);
        const onlyLive = sql.includes("deleted_at IS NULL");
        return { results: this.media.filter((r) => ids.has(r.id) && (!onlyLive || !r.deleted_at)).map((r) => ({ ...r })) };
      }
      const rows = this.mediaFiltered(stmt);
      rows.sort((a, b) => (b.created_at - a.created_at) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    if (primaryTable === "site_content") {
      return { results: this.siteContent.filter((r) => r.lang === "en").map((r) => ({ ...r })) };
    }
    if (primaryTable === "cms_audit_log") {
      const rows = this.auditFiltered(stmt);
      rows.sort((a, b) => (b.created_at - a.created_at) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    return { results: [] };
  }
}


// In-memory R2 test double (deterministic; NOT real R2).
class FakeR2 {
  constructor() {
    this.objects = new Map();
    this.failPut = false;
    this.failGet = false;
    this.puts = 0;
    this.deletes = 0;
  }
  async put(key, body, opts = {}) {
    if (this.failPut) throw new Error("simulated R2 put failure");
    // Faithful create-only emulation: onlyIf etagDoesNotMatch "*" resolves
    // null and stores nothing when the key already exists.
    if (opts?.onlyIf?.etagDoesNotMatch === "*" && this.objects.has(key)) return null;
    const bytes = body instanceof Uint8Array ? Uint8Array.from(body) : new Uint8Array(await new Response(body).arrayBuffer());
    this.objects.set(key, {
      bytes,
      contentType: opts?.httpMetadata?.contentType || null,
      etag: `"fake-${this.objects.size}-${key}"`,
    });
    this.puts += 1;
    return {};
  }
  async get(key) {
    if (this.failGet) throw new Error("simulated R2 get failure");
    const entry = this.objects.get(key);
    if (!entry) return null;
    return {
      etag: entry.etag,
      httpMetadata: { contentType: entry.contentType },
      arrayBuffer: async () => Uint8Array.from(entry.bytes).buffer,
    };
  }
  async delete(key) {
    this.deletes += 1;
    this.objects.delete(key);
    return {};
  }
  async head(key) {
    const entry = this.objects.get(key);
    if (!entry) return null;
    return { key, size: entry.bytes.byteLength, etag: entry.etag, uploaded: entry.uploaded ?? null, httpMetadata: { contentType: entry.contentType } };
  }
  async list({ limit = 1000, cursor } = {}) {
    const keys = [...this.objects.keys()].sort();
    const start = cursor ? Number.parseInt(cursor, 10) || 0 : 0;
    const slice = keys.slice(start, start + limit);
    const end = start + slice.length;
    return {
      objects: slice.map((key) => ({ key, size: this.objects.get(key).bytes.byteLength, uploaded: this.objects.get(key).uploaded ?? null })),
      truncated: end < keys.length,
      cursor: end < keys.length ? String(end) : null,
    };
  }
}

// ------------------------------------------------------------ test plumbing
async function makeEnv(extra = {}) {
  const db = new FakeDB();
  const r2 = new FakeR2();
  const env = {
    DB: db, MEDIA: r2, ORIGIN,
    SESSION_SECRET: "test-session-secret-0123456789",
    IP_HASH_SECRET: "test-ip-hash-secret",
    RP_ID: "example.test",
    ...extra,
  };
  const full = await createSession(db, env, { userId: 1, kind: "full" });
  const rec = await createSession(db, env, { userId: 1, kind: "recovery" });
  return { db, env, full, rec, r2 };
}

function headers(ctx, { csrf = true, cookie = null, origin = ORIGIN } = {}) {
  const h = { origin };
  h.cookie = cookie === null ? `${FULL_COOKIE}=${ctx.full.token}` : cookie;
  if (csrf) h["x-csrf-token"] = ctx.full.csrfToken;
  return h;
}

async function call(ctx, method, path, { json = null, ...opts } = {}) {
  const h = headers(ctx, opts);
  const init = { method, headers: h };
  if (json !== null) { h["content-type"] = "application/json"; init.body = JSON.stringify(json); }
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), ctx.env);
}

const body = async (res) => JSON.parse(await res.text());


async function createProjectOk(ctx, overrides = {}) {
  const res = await call(ctx, "POST", "/api/admin/projects", {
    json: {
      slug: "p1",
      title: "Project One",
      ...overrides,
    },
  });
  assert.equal(res.status, 201, `create project failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).project;
}

// ------------------------------------------------------------ multipart helpers
function jpegBytes(n = 64) {
  const b = new Uint8Array(3 + n);
  b[0] = 0xff; b[1] = 0xd8; b[2] = 0xff;
  b.fill(0x11, 3);
  return b;
}
function pngBytes(n = 64) {
  const b = new Uint8Array(8 + n);
  b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  b.fill(0x22, 8);
  return b;
}
function webpBytes(n = 64) {
  const b = new Uint8Array(12 + n);
  b.set(new TextEncoder().encode("RIFF"), 0);
  b.set(new TextEncoder().encode("WEBP"), 8);
  b.fill(0x33, 12);
  return b;
}
function gifBytes() {
  return new TextEncoder().encode("GIF89a" + "x".repeat(32));
}
function svgBytes() {
  return new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
}

function buildMultipart(parts, boundary = "----phase4boundary") {
  const enc = new TextEncoder();
  const chunks = [];
  for (const part of parts) {
    let head = `--${boundary}\r\nContent-Disposition: form-data; name="${part.name}"`;
    if (part.filename !== undefined) head += `; filename="${part.filename}"`;
    head += "\r\n";
    if (part.contentType) head += `Content-Type: ${part.contentType}\r\n`;
    head += "\r\n";
    chunks.push(enc.encode(head));
    chunks.push(typeof part.bytes === "string" ? enc.encode(part.bytes) : part.bytes);
    chunks.push(enc.encode("\r\n"));
  }
  chunks.push(enc.encode(`--${boundary}--\r\n`));
  const total = chunks.reduce((s, c) => s + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}

function filePart(bytes, { filename = "photo.jpg", contentType = "image/jpeg" } = {}) {
  return { name: "file", filename, contentType, bytes };
}

async function upload(ctx, { parts, boundary = "----phase4boundary", contentType = null, contentLength, csrf = true, cookie = null, origin = ORIGIN } = {}) {
  const bodyBytes = buildMultipart(parts, boundary);
  const h = headers(ctx, { csrf, cookie, origin });
  h["content-type"] = contentType ?? `multipart/form-data; boundary=${boundary}`;
  if (contentLength !== null) h["content-length"] = String(contentLength ?? bodyBytes.byteLength);
  return worker.fetch(new Request(`${ORIGIN}/api/admin/media`, { method: "POST", headers: h, body: bodyBytes }), ctx.env);
}

async function uploadOk(ctx, bytes, opts = {}) {
  const res = await upload(ctx, { parts: [filePart(bytes, opts)] });
  assert.equal(res.status, 201, `upload failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).media;
}

test("media auth matrix: anon/recovery 401, CSRF 403, cross-origin 403", async () => {
  const ctx = await makeEnv();
  const parts = [filePart(jpegBytes())];
  let res = await upload(ctx, { parts, cookie: "" });
  assert.equal(res.status, 401);
  res = await upload(ctx, { parts, cookie: `${RECOVERY_COOKIE}=${ctx.rec.token}` });
  assert.equal(res.status, 401);
  res = await upload(ctx, { parts, csrf: false });
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "csrf_invalid");
  res = await upload(ctx, { parts, origin: "https://evil.example" });
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "origin_invalid");
  res = await worker.fetch(new Request(`${ORIGIN}/api/admin/media`), ctx.env);
  assert.equal(res.status, 401);
  res = await worker.fetch(new Request(`${ORIGIN}/api/admin/media/1/content`), ctx.env);
  assert.equal(res.status, 401);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.r2.objects.size, 0);
});

test("upload acceptance: JPEG/PNG/WebP by magic bytes, UUID keys, audit shape", async () => {
  const ctx = await makeEnv();
  const cases = [
    [jpegBytes(), "a.jpg", "image/jpeg", "jpg"],
    [pngBytes(), "b.png", "image/png", "png"],
    [webpBytes(), "c.webp", "image/webp", "webp"],
  ];
  const uploaded = [];
  for (const [bytes, filename, mime, ext] of cases) {
    const media = await uploadOk(ctx, bytes, { filename, contentType: mime });
    uploaded.push(media);
    assert.equal(media.content_type, mime);
    assert.equal(media.size_bytes, bytes.byteLength);
    assert.match(media.object_key, new RegExp(`^media/${UUID_V4_RE}\\.${ext}$`));
    assert.equal(media.display_name, filename);
    assert.equal(media.alt_text, "");
    assert.equal(media.deleted_at, null);
    const stored = ctx.r2.objects.get(media.object_key);
    assert.ok(stored, "object stored in R2");
    assert.deepEqual([...stored.bytes], [...bytes]);
    assert.equal(stored.contentType, mime);
  }
  assert.equal(new Set(uploaded.map((m) => m.object_key)).size, 3);

  // Sniffed type wins over a lying filename.
  const lied = await uploadOk(ctx, pngBytes(), { filename: "lied.jpg", contentType: "image/png" });
  assert.ok(lied.object_key.endsWith(".png"));
  assert.equal(lied.content_type, "image/png");

  const audits = ctx.db.audit.filter((a) => a.action === "media_uploaded");
  assert.equal(audits.length, 4);
  assert.deepEqual(JSON.parse(audits[0].metadata), { content_type: "image/jpeg", size_bytes: jpegBytes().byteLength });
  assert.equal(audits[0].target_type, "media");
  assert.equal(audits[0].target_id, uploaded[0].id);
  assert.equal(JSON.stringify(audits.map((a) => a.metadata)).includes("a.jpg"), false);
});

test("upload rejection: SVG/GIF/spoofed/mismatched types -> 415, nothing stored", async () => {
  const ctx = await makeEnv();
  const cases = [
    [svgBytes(), "x.svg", "image/svg+xml"],
    [gifBytes(), "x.gif", "image/gif"],
    [new TextEncoder().encode("not an image at all"), "x.jpg", "image/jpeg"],
    [pngBytes(), "x.jpg", "image/jpeg"],   // declared disagrees with magic
    [jpegBytes(), "x.png", "image/png"],   // declared disagrees with magic
    [jpegBytes(), "x.jpg", "text/plain"],
    [jpegBytes(), "x.jpg", ""],            // no declared type -> cannot agree
  ];
  for (const [bytes, filename, ct] of cases) {
    const res = await upload(ctx, { parts: [filePart(bytes, { filename, contentType: ct })] });
    assert.equal(res.status, 415, `${filename} as ${ct}`);
    assert.equal((await body(res)).error, "unsupported_media_type");
  }
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.r2.objects.size, 0);
  assert.equal(ctx.db.audit.length, 0);
});

test("upload size gates: zero-byte -> empty_file, >10MiB -> 413, nothing stored", async () => {
  const ctx = await makeEnv();
  let res = await upload(ctx, { parts: [filePart(new Uint8Array(0))] });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "empty_file");

  const big = new Uint8Array(10485761);
  big[0] = 0xff; big[1] = 0xd8; big[2] = 0xff;
  res = await upload(ctx, { parts: [filePart(big)] });
  assert.equal(res.status, 413);
  assert.equal((await body(res)).error, "payload_too_large");

  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.r2.objects.size, 0);
});

test("multipart pre-parse gate: boundary, Content-Length, part structure", async () => {
  const ctx = await makeEnv();
  const good = [filePart(jpegBytes())];

  let res = await upload(ctx, { parts: good, contentType: "multipart/form-data" });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  res = await upload(ctx, { parts: good, contentLength: null });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "content_length_required");

  res = await upload(ctx, { parts: good, contentLength: "abc" });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_content_length");

  res = await upload(ctx, { parts: good, contentLength: 11534337 });
  assert.equal(res.status, 413);
  assert.equal((await body(res)).error, "payload_too_large");

  res = await upload(ctx, {
    parts: [filePart(jpegBytes()), { name: "a", bytes: "1" }, { name: "b", bytes: "2" }, { name: "c", bytes: "3" }, { name: "d", bytes: "4" }],
  });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  res = await upload(ctx, { parts: [filePart(jpegBytes()), filePart(pngBytes(), { filename: "second.png", contentType: "image/png" })] });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  res = await upload(ctx, { parts: [{ name: "note", bytes: "hello" }] });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  res = await upload(ctx, { parts: [filePart(jpegBytes()), { name: "note", bytes: "x".repeat(2049) }] });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  // Declared boundary does not match body boundary -> parse failure mapped.
  res = await upload(ctx, { parts: good, contentType: "multipart/form-data; boundary=----WRONG" });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  // Not multipart at all.
  res = await upload(ctx, { parts: good, contentType: "application/json" });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_multipart");

  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.r2.objects.size, 0);
});

test("upload failures: R2 put failure stores nothing; DB/audit failure compensates R2 object", async () => {
  const ctx = await makeEnv();
  ctx.r2.failPut = true;
  let res = await upload(ctx, { parts: [filePart(jpegBytes())] });
  assert.equal(res.status, 500);
  assert.equal((await body(res)).error, "storage_error");
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.db.audit.length, 0);
  assert.equal(ctx.r2.objects.size, 0);
  ctx.r2.failPut = false;

  ctx.db.failAuditInsert = true;
  res = await upload(ctx, { parts: [filePart(jpegBytes())] });
  assert.equal(res.status, 500);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.db.audit.length, 0);
  assert.equal(ctx.r2.objects.size, 0, "orphan R2 object compensated");
  assert.equal(ctx.r2.deletes >= 1, true);
  ctx.db.failAuditInsert = false;

  const media = await uploadOk(ctx, jpegBytes());
  assert.ok(media.id > 0);
  assert.equal(ctx.r2.objects.size, 1);
});

test("public delivery lifecycle: alt gate, publish grants, unpublish/delete revokes, HEAD", async () => {
  const ctx = await makeEnv();
  const bytes = jpegBytes(128);
  const media = await uploadOk(ctx, bytes, { filename: "hero.jpg" });
  assert.equal(media.url, `/api/public/media/${media.object_key.slice("media/".length)}`);
  const token = media.object_key.slice("media/".length);
  const pubUrl = `/api/public/media/${token}`;

  const project = await createProjectOk(ctx, { slug: "pub-media", title: "Pub", cover_media_id: media.id, gallery: [media.id] });

  // Draft-only reference: indistinguishable 404.
  let res = await call(ctx, "GET", pubUrl, { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  // Publish blocked: uploaded media has no alt text yet.
  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "media_alt_required");

  res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Hero alt" } });
  assert.equal(res.status, 200);
  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);
  assert.equal(res.status, 200);

  res = await call(ctx, "GET", pubUrl, { cookie: "", csrf: false });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "image/jpeg");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("content-disposition"), "inline");
  const got = new Uint8Array(await res.arrayBuffer());
  assert.deepEqual([...got], [...bytes]);

  res = await call(ctx, "HEAD", pubUrl, { cookie: "", csrf: false });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-length"), String(bytes.byteLength));
  assert.equal((await res.text()), "");

  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/unpublish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", pubUrl, { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "DELETE", `/api/admin/projects/${project.id}`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", pubUrl, { cookie: "", csrf: false });
  assert.equal(res.status, 404);
});

test("public delivery: malformed tokens, unknown, draft-only, scheduled article, missing object", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, pngBytes(), { filename: "p.png", contentType: "image/png" });
  const token = media.object_key.slice("media/".length);
  const uuid = token.split(".")[0];

  const malformed = [
    `/api/public/media/${token.toUpperCase()}`,
    `/api/public/media/${uuid}-extra.png`,
    `/api/public/media/${uuid.slice(0, -1)}5.png`, // version nibble tampered (still hex, version != 4 likely)
    `/api/public/media/${uuid}.gif`,
    `/api/public/media/${uuid}`,
    `/api/public/media/media%2F${token}`,
    `/api/public/media/11111111-1111-5111-8111-111111111111.jpg`,
    `/api/public/media/not-a-token`,
    `/api/public/media/22222222-2222-4222-8222-222222222222.png`, // well-formed, unknown
  ];
  for (const path of malformed) {
    const res = await call(ctx, "GET", path, { cookie: "", csrf: false });
    assert.equal(res.status, 404, path);
    assert.deepEqual(await body(res), { error: "not_found" });
  }

  // Draft-only reference.
  await createProjectOk(ctx, { slug: "draft-ref", title: "Draft", cover_media_id: media.id });
  let res = await call(ctx, "GET", `/api/public/media/${token}`, { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  // Scheduled article cover: still 404 until due.
  const futureIso = new Date((NOW + 3600) * 1000).toISOString();
  res = await call(ctx, "POST", "/api/admin/articles", { json: { slug: "sched-cover", title: "S", body: "b", cover_media_id: media.id, published_at: futureIso } });
  const article = (await body(res)).article;
  res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Cover alt" } });
  assert.equal(res.status, 200);
  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/publish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", `/api/public/media/${token}`, { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/unpublish`);
  res = await call(ctx, "PATCH", `/api/admin/articles/${article.id}`, { json: { published_at: "2020-01-01T00:00:00Z" } });
  assert.equal(res.status, 200);
  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/publish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", `/api/public/media/${token}`, { cookie: "", csrf: false });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "image/png");

  // Object vanishes from storage while still referenced -> safe 404.
  ctx.r2.objects.delete(media.object_key);
  res = await call(ctx, "GET", `/api/public/media/${token}`, { cookie: "", csrf: false });
  assert.equal(res.status, 404);
});

test("media soft-delete gate, grace-period restore, list visibility", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes(), { filename: "keep.jpg" });
  await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Keep alt" } });
  const project = await createProjectOk(ctx, { slug: "keep-proj", title: "Keep", cover_media_id: media.id });
  await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);

  const auditBefore = ctx.db.audit.length;
  let res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
  assert.equal(res.status, 409);
  const blocked = await body(res);
  assert.equal(blocked.error, "media_in_use_published");
  assert.equal(blocked.published_refs, 1);
  assert.equal(ctx.db.media[0].deleted_at, null);
  assert.equal(ctx.db.audit.length, auditBefore, "refused soft-delete writes no audit");

  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/unpublish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
  assert.equal(res.status, 200);
  const sd = ctx.db.audit.find((a) => a.action === "media_soft_deleted");
  assert.ok(sd);
  assert.deepEqual(JSON.parse(sd.metadata), {});
  assert.equal(sd.target_id, media.id);

  // Gone from default list; visible with deleted=1 with purge eligibility.
  res = await call(ctx, "GET", "/api/admin/media");
  assert.equal((await body(res)).total, 0);
  res = await call(ctx, "GET", "/api/admin/media?deleted=1");
  let data = await body(res);
  assert.equal(data.total, 1);
  assert.ok(data.media[0].deleted_at > 0);
  assert.equal(data.media[0].purge_eligible_at, data.media[0].deleted_at + 2592000);

  // Public delivery dead too (deleted media never resolves).
  const token = media.object_key.slice("media/".length);
  res = await call(ctx, "GET", `/api/public/media/${token}`, { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  res = await call(ctx, "GET", `/api/admin/projects/${project.id}`);
  data = await body(res);
  assert.equal(data.project.cover, null);

  // Restore within grace.
  res = await call(ctx, "POST", `/api/admin/media/${media.id}/restore`);
  assert.equal(res.status, 200);
  assert.equal((await body(res)).media.deleted_at, null);
  const restored = ctx.db.audit.find((a) => a.action === "media_restored");
  assert.ok(restored);
  assert.equal(restored.target_id, media.id);

  res = await call(ctx, "POST", `/api/admin/media/${media.id}/restore`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "not_deleted");

  // Grace expired: restore refused.
  res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
  assert.equal(res.status, 200);
  ctx.db.media[0].deleted_at = NOW - 31 * 86400;
  res = await call(ctx, "POST", `/api/admin/media/${media.id}/restore`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "restore_window_expired");
  assert.ok(ctx.db.media[0].deleted_at > 0, "still soft-deleted (purge is a later phase)");
});

test("admin media management: list filters, referenced_by, content, PATCH metadata", async () => {
  const ctx = await makeEnv();
  const jpeg = await uploadOk(ctx, jpegBytes(), { filename: "alpha.jpg" });
  const png = await uploadOk(ctx, pngBytes(), { filename: "beta.png", contentType: "image/png" });
  const webp = await uploadOk(ctx, webpBytes(), { filename: "gamma.webp", contentType: "image/webp" });

  await call(ctx, "PATCH", `/api/admin/media/${png.id}`, { json: { alt_text: "Beta alt" } });
  const proj = await createProjectOk(ctx, { slug: "ref-proj", title: "Ref", cover_media_id: png.id, gallery: [jpeg.id] });

  let res = await call(ctx, "GET", "/api/admin/media?type=image/png");
  let data = await body(res);
  assert.equal(data.total, 1);
  assert.equal(data.media[0].id, png.id);

  res = await call(ctx, "GET", "/api/admin/media?type=image/gif");
  assert.equal(res.status, 400);

  res = await call(ctx, "GET", "/api/admin/media?q=alpha");
  data = await body(res);
  assert.equal(data.total, 1);
  assert.equal(data.media[0].object_key, jpeg.object_key);

  res = await call(ctx, "GET", "/api/admin/media?unused=1");
  data = await body(res);
  assert.deepEqual(data.media.map((m) => m.id), [webp.id]);

  // referenced_by: png draft-ref, jpeg draft gallery-ref, webp none -> publish flips png+jpeg.
  res = await call(ctx, "GET", `/api/admin/media/${png.id}`);
  assert.equal((await body(res)).media.referenced_by, "draft");
  res = await call(ctx, "POST", `/api/admin/projects/${proj.id}/publish`);
  assert.equal(res.status, 400, "jpeg alt empty blocks publish");
  await call(ctx, "PATCH", `/api/admin/media/${jpeg.id}`, { json: { alt_text: "Alpha alt" } });
  res = await call(ctx, "POST", `/api/admin/projects/${proj.id}/publish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", `/api/admin/media/${png.id}`);
  assert.equal((await body(res)).media.referenced_by, "published");
  res = await call(ctx, "GET", `/api/admin/media/${jpeg.id}`);
  assert.equal((await body(res)).media.referenced_by, "published");
  res = await call(ctx, "GET", `/api/admin/media/${webp.id}`);
  assert.equal((await body(res)).media.referenced_by, "none");

  // Authenticated content delivery.
  res = await call(ctx, "GET", `/api/admin/media/${png.id}/content`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "private, no-store");
  assert.equal(res.headers.get("content-type"), "image/png");
  assert.deepEqual([...new Uint8Array(await res.arrayBuffer())], [...pngBytes()]);

  // PATCH metadata: allowlist, audit fields in spec order, validation.
  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: { display_name: "Gamma renamed", caption: "cap", alt_text: "Gamma alt" } });
  data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.media.display_name, "Gamma renamed");
  assert.equal(data.media.alt_text, "Gamma alt");
  assert.equal(data.media.caption, "cap");
  const upd = ctx.db.audit.filter((a) => a.action === "media_metadata_updated").pop();
  assert.deepEqual(JSON.parse(upd.metadata), { fields: ["alt_text", "caption", "display_name"] });

  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: { size_bytes: 5 } });
  assert.equal(res.status, 400);
  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: {} });
  assert.equal(res.status, 400);
  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: { alt_text: "x".repeat(201) } });
  assert.equal(res.status, 400);
  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: { display_name: "  " } });
  assert.equal(res.status, 400);

  // PATCH on soft-deleted media -> 404.
  res = await call(ctx, "DELETE", `/api/admin/media/${webp.id}`);
  assert.equal(res.status, 200);
  res = await call(ctx, "PATCH", `/api/admin/media/${webp.id}`, { json: { alt_text: "nope" } });
  assert.equal(res.status, 404);
});

test("media upload rate limit trips (429) under media_upload scope", async () => {
  const ctx = await makeEnv({ MEDIA_UPLOAD_LIMIT: "2" });
  await uploadOk(ctx, jpegBytes());
  await uploadOk(ctx, jpegBytes());
  const res = await upload(ctx, { parts: [filePart(jpegBytes())] });
  assert.equal(res.status, 429);
  assert.equal((await body(res)).error, "rate_limited");
  assert.equal(ctx.db.media.length, 2);
  assert.equal(ctx.r2.objects.size, 2);
});

test("deleted media never leaks into public serializers (dangling draft refs)", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes(), { filename: "gone.jpg" });
  const project = await createProjectOk(ctx, { slug: "dangling", title: "Dangling", cover_media_id: media.id, gallery: [media.id] });
  const res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
  assert.equal(res.status, 200, "draft-only refs may soft-delete");

  const detail = await body(await call(ctx, "GET", `/api/admin/projects/${project.id}`));
  assert.equal(detail.project.cover, null);
  assert.deepEqual(detail.project.gallery, []);

  const pub = await call(ctx, "GET", "/api/public/projects", { cookie: "", csrf: false });
  assert.equal((await body(pub)).projects.length, 0);

  const publish = await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);
  assert.equal(publish.status, 400);
  assert.equal((await body(publish)).error, "invalid_media_ref");
});
