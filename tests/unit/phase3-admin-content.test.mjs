// Phase 3 admin CMS API tests: auth/CSRF/origin matrix, project/article
// CRUD + status lifecycle, slug/media/field validation, scheduling,
// site-content registry, audit creation + fail-closed atomicity, rate
// limiting, and public-API regression. Uses an in-memory fake D1 that
// pattern-matches the SQL the handlers emit (mirroring existing test style,
// incl. all-or-nothing batch simulation); the same handlers/SQL are also
// exercised against real disposable SQLite in the manual validation step.

import { test } from "node:test";
import assert from "node:assert/strict";

import worker from "../../src/worker.js";
import { createSession, FULL_COOKIE, RECOVERY_COOKIE } from "../../src/lib/auth.js";
import { SITE_CONTENT_REGISTRY } from "../../src/lib/content.js";

const ORIGIN = "https://example.test";
const NOW = Math.floor(Date.now() / 1000);
const KEY_A = "media/11111111-1111-4111-8111-111111111111.jpg";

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
    this.media = [
      { id: 1, object_key: KEY_A, display_name: "Hero", content_type: "image/jpeg", size_bytes: 100, alt_text: "Hero alt", caption: "cap-a", created_at: NOW, updated_at: NOW, deleted_at: null },
      { id: 2, object_key: "media/22222222-2222-4222-8222-222222222222.webp", display_name: "Gone", content_type: "image/webp", size_bytes: 100, alt_text: "Gone alt", caption: "cap-b", created_at: NOW, updated_at: NOW, deleted_at: NOW },
      { id: 3, object_key: "media/33333333-3333-4333-8333-333333333333.png", display_name: "NoAlt", content_type: "image/png", size_bytes: 100, alt_text: "", caption: "cap-c", created_at: NOW, updated_at: NOW, deleted_at: null },
    ];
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
      if (cond.includes("FROM projects WHERE id = ? AND deleted_at IS NULL AND status = 'draft'")) {
        const row = this.projects.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.status === "draft" && row.updated_at === p[7]);
      } else if (cond.includes("FROM articles WHERE id = ? AND deleted_at IS NULL AND status = 'draft'")) {
        const row = this.articles.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.status === "draft" && row.updated_at === p[7]);
      } else if (/^EXISTS \(SELECT 1 FROM (projects|articles) WHERE id = \? AND (deleted_at IS NULL|deleted_at = \?) AND updated_at = \?\)$/.test(cond)) {
        const table = cond.includes("FROM projects") ? this.projects : this.articles;
        const row = table.find((r) => r.id === p[6]);
        const markerVal = p[p.length - 1];
        const deletedOk = cond.includes("deleted_at IS NULL") ? !row?.deleted_at : row?.deleted_at != null;
        pass = Boolean(row && deletedOk && row.updated_at === markerVal);
      } else if (cond.startsWith("EXISTS (SELECT 1 FROM site_content")) {
        const row = this.siteContent.find((r) => r.key === p[6] && r.lang === "en");
        pass = Boolean(row && row.updated_at === p[7]);
      } else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM projects")) {
        pass = !this.projects.some((r) => r.id === p[6]);
      } else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM articles")) {
        pass = !this.articles.some((r) => r.id === p[6]);
      } else {
        throw new Error("FakeDB: unhandled conditional audit: " + cond);
      }
      if (pass && cond.includes("FROM cms_audit_log")) {
        const m = cond.match(/action = '([^']+)'/);
        if (m) pass = !this.audit.some((a) => a.action === m[1] && a.target_id === p[7]);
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
    if (sql.includes("INSERT INTO site_content") && sql.includes("SELECT")) {
      const ex = this.siteContent.find((r) => r.key === p[0] && r.lang === p[1]);
      if (ex) return { success: true, meta: { changes: 0 } };
      this.siteContent.push({ key: p[0], lang: p[1], value: p[2], updated_at: p[3] });
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE site_content") && sql.includes("SET updated_at = ?")) {
      const row = this.siteContent.find((r) => r.key === p[1] && r.lang === "en");
      if (!row || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
      row.updated_at = p[0];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE site_content")) {
      const row = this.siteContent.find((r) => r.key === p[2] && r.lang === "en");
      if (!row || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
      row.value = p[0];
      row.updated_at = p[1];
      return { success: true, meta: { changes: 1 } };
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
      if (sql.includes("FROM projects")) return { total: this.projectsFiltered(stmt).length };
      if (sql.includes("FROM articles")) return { total: this.articlesFiltered(stmt).length };
      if (sql.includes("FROM cms_audit_log")) return { total: this.auditFiltered(stmt).length };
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
    if (sql.includes("FROM projects")) {
      const rows = this.projectsFiltered(stmt);
      if (sql.includes("updated_at DESC")) rows.sort((a, b) => (a.sort_order - b.sort_order) || (b.updated_at - a.updated_at) || (b.id - a.id));
      else rows.sort((a, b) => (a.sort_order - b.sort_order) || ((b.published_at ?? -1) - (a.published_at ?? -1)) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    if (sql.includes("FROM articles")) {
      const rows = this.articlesFiltered(stmt);
      if (sql.includes("updated_at DESC")) rows.sort((a, b) => (b.updated_at - a.updated_at) || (b.id - a.id));
      else rows.sort((a, b) => ((b.published_at ?? -1) - (a.published_at ?? -1)) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    if (sql.includes("FROM media")) {
      const ids = new Set(p);
      return { results: this.media.filter((r) => ids.has(r.id)).map((r) => ({ ...r })) };
    }
    if (sql.includes("FROM site_content")) {
      return { results: this.siteContent.filter((r) => r.lang === "en").map((r) => ({ ...r })) };
    }
    if (sql.includes("FROM cms_audit_log")) {
      const rows = this.auditFiltered(stmt);
      rows.sort((a, b) => (b.created_at - a.created_at) || (b.id - a.id));
      return { results: paginate(rows).map((r) => ({ ...r })) };
    }
    return { results: [] };
  }
}

// ------------------------------------------------------------ test plumbing
async function makeEnv(extra = {}) {
  const db = new FakeDB();
  const env = {
    DB: db, ORIGIN,
    SESSION_SECRET: "test-session-secret-0123456789",
    IP_HASH_SECRET: "test-ip-hash-secret",
    RP_ID: "example.test",
    ...extra,
  };
  const full = await createSession(db, env, { userId: 1, kind: "full" });
  const rec = await createSession(db, env, { userId: 1, kind: "recovery" });
  return { db, env, full, rec };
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

async function createProjectOk(ctx, json) {
  const res = await call(ctx, "POST", "/api/admin/projects", { json });
  assert.equal(res.status, 201, JSON.stringify(json));
  return (await body(res)).project;
}

test("auth matrix: anon/recovery 401, missing CSRF 403, cross-origin 403", async () => {
  const ctx = await makeEnv();
  let res = await worker.fetch(new Request(`${ORIGIN}/api/admin/projects`), ctx.env);
  assert.equal(res.status, 401);
  res = await worker.fetch(new Request(`${ORIGIN}/api/admin/projects/1`), ctx.env);
  assert.equal(res.status, 401);
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "a", title: "A" }, cookie: "" });
  assert.equal(res.status, 401);
  res = await call(ctx, "GET", "/api/admin/projects", { cookie: `${RECOVERY_COOKIE}=${ctx.rec.token}`, csrf: false });
  assert.equal(res.status, 401);
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "a", title: "A" }, cookie: `${RECOVERY_COOKIE}=${ctx.rec.token}` });
  assert.equal(res.status, 401);
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "a", title: "A" }, csrf: false });
  assert.equal(res.status, 403);
  assert.deepEqual(await body(res), { error: "csrf_invalid" });
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "a", title: "A" }, origin: "https://evil.example" });
  assert.equal(res.status, 403);
  assert.deepEqual(await body(res), { error: "origin_invalid" });
  res = await call(ctx, "GET", "/api/admin/site-content", { cookie: "", csrf: false });
  assert.equal(res.status, 401);
  res = await call(ctx, "GET", "/api/admin/audit-log", { cookie: "", csrf: false });
  assert.equal(res.status, 401);
});

test("project create: forced draft, slug rules, audit created w/ target id", async () => {
  const ctx = await makeEnv();
  const res = await call(ctx, "POST", "/api/admin/projects", {
    json: { slug: "alpha", title: "Alpha", status: "published", published_at: "2030-01-01T00:00:00Z", cover_media_id: 1 },
  });
  assert.equal(res.status, 201);
  const project = (await body(res)).project;
  assert.equal(project.status, "draft");
  assert.equal(project.published_at, null);
  assert.equal(project.cover.key, KEY_A);

  const created = ctx.db.audit.find((a) => a.action === "project_created");
  assert.ok(created, "audit row exists");
  assert.equal(created.target_id, project.id);
  assert.equal(created.target_type, "project");
  assert.deepEqual(JSON.parse(created.metadata), { status: "draft" });
  assert.equal(created.actor_user_id, 1);

  let res2 = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "alpha", title: "Dup" } });
  assert.equal(res2.status, 409);
  assert.deepEqual(await body(res2), { error: "slug_taken" });

  for (const bad of ["Bad Slug", "-lead", "trail-", "a".repeat(81), "", "UPPER"]) {
    const r = await call(ctx, "POST", "/api/admin/projects", { json: { slug: bad, title: "T" } });
    assert.equal(r.status, 400, bad);
    assert.equal((await body(r)).fields.slug, "invalid", bad);
  }
  assert.equal(ctx.db.projects.length, 1);
});

test("project validation battery: fields, links, technologies, gallery, unknowns", async () => {
  const ctx = await makeEnv();
  const cases = [
    [{ slug: "s1", title: "x".repeat(121) }, "title"],
    [{ slug: "s2", title: "T", summary: "x".repeat(301) }, "summary"],
    [{ slug: "s3", title: "T", technologies: Array(21).fill("a") }, "technologies"],
    [{ slug: "s4", title: "T", technologies: ["ok", 5] }, "technologies"],
    [{ slug: "s5", title: "T", technologies: ["x".repeat(41)] }, "technologies"],
    [{ slug: "s6", title: "T", links: [{ label: "x", url: "http://example.com" }] }, "links"],
    [{ slug: "s7", title: "T", links: [{ label: "x", url: "https://user:pass@example.com" }] }, "links"],
    [{ slug: "s8", title: "T", links: Array(6).fill({ label: "x", url: "https://example.com" }) }, "links"],
    [{ slug: "s9", title: "T", gallery: Array(13).fill(1) }, "gallery"],
    [{ slug: "s10", title: "T", gallery: ["1"] }, "gallery"],
    [{ slug: "s11", title: "T", sort_order: 10001 }, "sort_order"],
    [{ slug: "s12", title: "T", sort_order: 1.5 }, "sort_order"],
    [{ slug: "s13", title: "T", bogus_field: 1 }, "bogus_field"],
    [{ slug: "s14", title: "badtitle" }, "title"],
    [{ slug: "s15", title: 42 }, "title"],
    [{ slug: "s16" }, "title"],
  ];
  for (const [json, field] of cases) {
    const res = await call(ctx, "POST", "/api/admin/projects", { json });
    assert.equal(res.status, 400, JSON.stringify(json).slice(0, 80));
    const payload = await body(res);
    assert.equal(payload.error, "invalid_fields", JSON.stringify(json).slice(0, 80));
    assert.ok(payload.fields[field], `expected fields.${field} in ${JSON.stringify(payload.fields)}`);
  }
  assert.equal(ctx.db.projects.length, 0);
  assert.equal(ctx.db.audit.length, 0);
});

test("project media refs: deleted/missing cover & gallery rejected", async () => {
  const ctx = await makeEnv();
  let res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "p1", title: "T", cover_media_id: 2 } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).fields.cover_media_id, "invalid_media_ref");
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "p2", title: "T", cover_media_id: 999 } });
  assert.equal(res.status, 400);
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "p3", title: "T", gallery: [1, 2] } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).fields.gallery, "invalid_media_ref");
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "p4", title: "T", cover_media_id: "1" } });
  assert.equal(res.status, 400);
  assert.equal(ctx.db.projects.length, 0);
});

test("project PATCH: allowlist, merge semantics, audit fields, slug change rules", async () => {
  const ctx = await makeEnv();
  const p1 = await createProjectOk(ctx, { slug: "one", title: "One", summary: "keep me", cover_media_id: 1 });
  await createProjectOk(ctx, { slug: "two", title: "Two" });

  let res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: { status: "published" } });
  assert.equal(res.status, 400);
  res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: { published_at: "2020-01-01T00:00:00Z" } });
  assert.equal(res.status, 400);

  res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: { title: "One v2" } });
  let data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.project.title, "One v2");
  assert.equal(data.project.summary, "keep me");
  assert.equal(data.project.cover_media_id, 1);
  const upd = ctx.db.audit.filter((a) => a.action === "project_updated");
  assert.equal(upd.length, 1);
  assert.deepEqual(JSON.parse(upd[0].metadata), { fields: ["title"] });

  res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: { slug: "two" } });
  assert.equal(res.status, 409);
  assert.deepEqual(await body(res), { error: "slug_taken" });

  res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: { slug: "one-renamed" } });
  assert.equal(res.status, 200);
  assert.equal((await body(res)).project.slug, "one-renamed");

  res = await call(ctx, "PATCH", `/api/admin/projects/${p1.id}`, { json: {} });
  assert.equal(res.status, 400);

  res = await call(ctx, "PATCH", `/api/admin/projects/9999`, { json: { title: "nope" } });
  assert.equal(res.status, 404);
});

test("project lifecycle: publish gates, transitions, soft-delete, restore", async () => {
  const ctx = await makeEnv();
  const p = await createProjectOk(ctx, { slug: "life", title: "Life", cover_media_id: 3, gallery: [1] });

  // media 3 has empty alt -> publish blocked
  let res = await call(ctx, "POST", `/api/admin/projects/${p.id}/publish`);
  assert.equal(res.status, 400);
  assert.deepEqual(await body(res), { error: "media_alt_required" });

  res = await call(ctx, "PATCH", `/api/admin/projects/${p.id}`, { json: { cover_media_id: 1 } });
  assert.equal(res.status, 200);
  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/publish`);
  let data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.project.status, "published");
  assert.ok(data.project.published_at > 0 && data.project.published_at <= Math.floor(Date.now() / 1000));
  const firstPublishedAt = data.project.published_at;

  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/publish`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "invalid_status_transition");

  res = await call(ctx, "GET", "/api/public/projects/life", { cookie: "", csrf: false });
  assert.equal(res.status, 200);

  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/unpublish`);
  assert.equal((await body(res)).project.status, "draft");
  res = await call(ctx, "GET", "/api/public/projects/life", { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/unpublish`);
  assert.equal(res.status, 409);

  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/archive`);
  assert.equal((await body(res)).project.status, "archived");
  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/archive`);
  assert.equal(res.status, 409);

  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/publish`);
  data = await body(res);
  assert.equal(data.project.status, "published");
  assert.equal(data.project.published_at, firstPublishedAt);

  // soft-delete: public invisible, admin detail still visible, slug reserved
  res = await call(ctx, "DELETE", `/api/admin/projects/${p.id}`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", "/api/public/projects/life", { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  res = await call(ctx, "GET", `/api/admin/projects/${p.id}`);
  data = await body(res);
  assert.equal(res.status, 200);
  assert.ok(data.project.deleted_at > 0);
  res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "life", title: "Reuse" } });
  assert.equal(res.status, 409);
  assert.deepEqual(await body(res), { error: "slug_taken" });

  // mutations on soft-deleted -> 404
  res = await call(ctx, "PATCH", `/api/admin/projects/${p.id}`, { json: { title: "x" } });
  assert.equal(res.status, 404);
  res = await call(ctx, "DELETE", `/api/admin/projects/${p.id}`);
  assert.equal(res.status, 404);

  // restore -> draft only
  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/restore`);
  data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.project.status, "draft");
  assert.equal(data.project.deleted_at, null);
  assert.deepEqual(data.media_ref_warnings, []);
  res = await call(ctx, "POST", `/api/admin/projects/${p.id}/restore`);
  assert.equal(res.status, 409);
  assert.deepEqual(await body(res), { error: "not_deleted" });

  const restored = ctx.db.audit.find((a) => a.action === "project_restored");
  assert.deepEqual(JSON.parse(restored.metadata), { from: "published", to: "draft", media_ref_warnings: [] });

  // restore warnings when refs went bad while deleted
  const p2 = await createProjectOk(ctx, { slug: "warn", title: "Warn", cover_media_id: 1, gallery: [3] });
  await call(ctx, "DELETE", `/api/admin/projects/${p2.id}`);
  ctx.db.media.find((m) => m.id === 1).deleted_at = NOW;
  res = await call(ctx, "POST", `/api/admin/projects/${p2.id}/restore`);
  data = await body(res);
  assert.equal(res.status, 200);
  assert.deepEqual(data.media_ref_warnings, [1]);
  res = await call(ctx, "POST", `/api/admin/projects/${p2.id}/publish`);
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_media_ref");
});

test("article lifecycle: draft create, scheduling, preview, publish boundaries", async () => {
  const ctx = await makeEnv();
  const future = Math.floor(Date.now() / 1000) + 86400;
  const futureIso = new Date(future * 1000).toISOString();

  let res = await call(ctx, "POST", "/api/admin/articles", {
    json: { slug: "sched", title: "Sched", body: "body needle", categories: ["tech"], cover_media_id: 1, published_at: futureIso, status: "published" },
  });
  assert.equal(res.status, 201);
  let data = await body(res);
  assert.equal(data.article.status, "draft");
  assert.equal(data.article.published_at, future);
  const aid = data.article.id;

  res = await call(ctx, "POST", `/api/admin/articles/${aid}/publish`);
  assert.equal(res.status, 200);
  res = await call(ctx, "GET", "/api/public/articles/sched", { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  res = await call(ctx, "GET", "/api/public/articles", { cookie: "", csrf: false });
  assert.equal((await body(res)).articles.length, 0);

  // preview: admin-only public shape
  res = await call(ctx, "POST", `/api/admin/articles/${aid}/preview`);
  data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.article.slug, "sched");
  assert.equal(data.article.cover.key, KEY_A);
  assert.equal("status" in data.article, false);
  res = await worker.fetch(new Request(`${ORIGIN}/api/admin/articles/${aid}/preview`, { method: "POST", headers: { origin: ORIGIN } }), ctx.env);
  assert.equal(res.status, 401);

  // published_at locked once published
  res = await call(ctx, "PATCH", `/api/admin/articles/${aid}`, { json: { published_at: "2020-01-01T00:00:00Z" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).fields.published_at, "invalid");

  res = await call(ctx, "POST", `/api/admin/articles/${aid}/unpublish`);
  assert.equal((await body(res)).article.status, "draft");
  res = await call(ctx, "PATCH", `/api/admin/articles/${aid}`, { json: { published_at: "2020-01-01T00:00:00Z" } });
  assert.equal(res.status, 200);
  assert.equal((await body(res)).article.published_at, 1577836800);
  res = await call(ctx, "POST", `/api/admin/articles/${aid}/publish`);
  assert.equal((await body(res)).article.published_at, 1577836800);
  res = await call(ctx, "GET", "/api/public/articles/sched", { cookie: "", csrf: false });
  assert.equal(res.status, 200);
});

test("article validation battery", async () => {
  const ctx = await makeEnv();
  const cases = [
    [{ slug: "a1", title: "T", categories: Array(11).fill("x") }, "categories"],
    [{ slug: "a2", title: "T", categories: ["ok", 7] }, "categories"],
    [{ slug: "a3", title: "T", categories: ["x".repeat(41)] }, "categories"],
    [{ slug: "a4", title: "x".repeat(161) }, "title"],
    [{ slug: "a5", title: "T", excerpt: "x".repeat(501) }, "excerpt"],
    [{ slug: "a6", title: "T", body: "x".repeat(50001) }, "body"],
    [{ slug: "a7", title: "T", seo_title: "x".repeat(121) }, "seo_title"],
    [{ slug: "a8", title: "T", seo_description: "x".repeat(321) }, "seo_description"],
    [{ slug: "a9", title: "T", published_at: "not-a-date" }, "published_at"],
    [{ slug: "a10", title: "T", published_at: 12345 }, "published_at"],
    [{ slug: "a11", title: "T", cover_media_id: 2 }, "cover_media_id"],
    [{ slug: "a12", title: "T", nonsense: true }, "nonsense"],
  ];
  for (const [json, field] of cases) {
    const res = await call(ctx, "POST", "/api/admin/articles", { json });
    assert.equal(res.status, 400, field);
    const payload = await body(res);
    assert.ok(payload.fields && payload.fields[field], `${field}: ${JSON.stringify(payload).slice(0, 120)}`);
  }
  assert.equal(ctx.db.articles.length, 0);

  // publish without published_at sets it to now; created audit has no content
  let res = await call(ctx, "POST", "/api/admin/articles", { json: { slug: "plain", title: "PlainTitle", body: "SECRET_BODY_TEXT" } });
  const article = (await body(res)).article;
  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/publish`);
  const published = (await body(res)).article;
  assert.equal(published.status, "published");
  assert.ok(published.published_at > 0 && published.published_at <= Math.floor(Date.now() / 1000));
  const auditText = JSON.stringify(ctx.db.audit.map((a) => a.metadata));
  assert.equal(auditText.includes("SECRET_BODY_TEXT"), false);
  assert.equal(auditText.includes("PlainTitle"), false);
});

test("site-content: registry enforcement, language, formats, audit", async () => {
  const ctx = await makeEnv();
  let res = await call(ctx, "GET", "/api/admin/site-content");
  let data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.entries.length, Object.keys(SITE_CONTENT_REGISTRY).length);
  assert.deepEqual(data.languages, ["en"]);
  const hero = data.entries.find((e) => e.key === "hero_heading");
  assert.equal(hero.value, null);
  assert.equal(hero.maxLength, 160);
  assert.equal(hero.multiline, false);
  assert.ok(hero.group);

  const bad = [
    ["/api/admin/site-content/nope_key", { value: "x" }, "invalid_key"],
    ["/api/admin/site-content/__proto__", { value: "x" }, "invalid_key"],
    ["/api/admin/site-content/constructor", { value: "x" }, "invalid_key"],
    ["/api/admin/site-content/hero_heading", { value: "x", lang: "fr" }, "invalid_lang"],
    ["/api/admin/site-content/hero_heading", { value: "y".repeat(161) }, "invalid_fields"],
    ["/api/admin/site-content/hero_heading", { value: "line1\nline2" }, "invalid_fields"],
    ["/api/admin/site-content/contact_email", { value: "not-an-email" }, "invalid_fields"],
    ["/api/admin/site-content/hero_heading", { value: "ok", extra: 1 }, "invalid_fields"],
    ["/api/admin/site-content/hero_heading", { value: 42 }, "invalid_fields"],
    ["/api/admin/site-content/hero_heading", { value: "ok" }, "invalid_fields"],
  ];
  for (const [path, json, code] of bad) {
    const r = await call(ctx, "PATCH", path, { json });
    assert.equal(r.status, 400, path);
    assert.equal((await body(r)).error, code, path);
  }
  assert.equal(ctx.db.siteContent.length, 0);

  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_intro", { json: { value: "Line one\nLine two", expected_updated_at: null } });
  assert.equal(res.status, 200);
  res = await call(ctx, "PATCH", "/api/admin/site-content/contact_email", { json: { value: "me@example.com", expected_updated_at: null } });
  assert.equal(res.status, 200);
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", { json: { value: "Exploring Security.", expected_updated_at: null } });
  assert.equal(res.status, 200);
  const heroUpdatedAt = (await body(res)).entry.updated_at;
  assert.ok(Number.isSafeInteger(heroUpdatedAt) && heroUpdatedAt > 0);

  res = await call(ctx, "GET", "/api/public/site-content", { cookie: "", csrf: false });
  data = await body(res);
  assert.equal(data.values.hero_heading, "Exploring Security.");
  assert.equal(data.values.hero_intro, "Line one\nLine two");
  assert.equal({}.polluted, undefined);

  const scAudit = ctx.db.audit.filter((a) => a.action === "site_content_updated");
  assert.equal(scAudit.length, 3);
  assert.deepEqual(JSON.parse(scAudit[2].metadata), { key: "hero_heading", length: 19 });
  assert.equal(JSON.stringify(scAudit.map((a) => a.metadata)).includes("Exploring Security"), false);

  // conditional update overwrites same key only with the current version
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", { json: { value: "Stale heading", expected_updated_at: null } });
  assert.equal(res.status, 409);
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", { json: { value: "New heading", expected_updated_at: heroUpdatedAt } });
  assert.equal(res.status, 200);
  assert.equal(ctx.db.siteContent.filter((r) => r.key === "hero_heading").length, 1);
  assert.equal(ctx.db.siteContent.find((r) => r.key === "hero_heading").value, "New heading");
});

test("audit log endpoint: filters, ordering, invalid params, safe metadata", async () => {
  const ctx = await makeEnv();
  const p = await createProjectOk(ctx, { slug: "audited", title: "AuditedTitle" });
  await call(ctx, "PATCH", `/api/admin/projects/${p.id}`, { json: { title: "AuditedTitle2" } });
  await call(ctx, "POST", `/api/admin/projects/${p.id}/publish`);
  await call(ctx, "DELETE", `/api/admin/projects/${p.id}`);

  let res = await call(ctx, "GET", "/api/admin/audit-log?pageSize=50");
  let data = await body(res);
  assert.equal(res.status, 200);
  assert.equal(data.total, 4);
  assert.deepEqual(data.auditLog.map((a) => a.action), ["project_soft_deleted", "project_published", "project_updated", "project_created"]);

  res = await call(ctx, "GET", `/api/admin/audit-log?action=project_published&target_type=project&target_id=${p.id}`);
  data = await body(res);
  assert.equal(data.total, 1);
  assert.deepEqual(data.auditLog[0].metadata, { from: "draft", to: "published" });

  res = await call(ctx, "GET", "/api/admin/audit-log?target_id=abc");
  assert.equal(res.status, 400);
  res = await call(ctx, "GET", "/api/admin/audit-log?page=0");
  assert.equal(res.status, 400);

  const metaText = JSON.stringify(ctx.db.audit.map((a) => a.metadata));
  assert.equal(metaText.includes("AuditedTitle"), false);
});

test("audit failure is fail-closed: no mutation without audit row", async () => {
  const ctx = await makeEnv();
  const p = await createProjectOk(ctx, { slug: "atomic", title: "Before" });
  const auditBefore = ctx.db.audit.length;

  ctx.db.failAuditInsert = true;
  let res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "atomic-2", title: "Nope" } });
  assert.equal(res.status, 500);
  assert.equal(ctx.db.projects.length, 1);
  assert.equal(ctx.db.audit.length, auditBefore);

  res = await call(ctx, "PATCH", `/api/admin/projects/${p.id}`, { json: { title: "After" } });
  assert.equal(res.status, 500);
  assert.equal(ctx.db.projects[0].title, "Before");
  assert.equal(ctx.db.audit.length, auditBefore);
  ctx.db.failAuditInsert = false;

  res = await call(ctx, "PATCH", `/api/admin/projects/${p.id}`, { json: { title: "After" } });
  assert.equal(res.status, 200);
  assert.equal(ctx.db.projects[0].title, "After");
  assert.equal(ctx.db.audit.length, auditBefore + 1);
});

test("admin mutation rate limit trips (429)", async () => {
  const ctx = await makeEnv({ CMS_ADMIN_MUTATION_LIMIT: "3" });
  for (let i = 1; i <= 3; i++) {
    const res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: `rl-${i}`, title: `RL${i}` } });
    assert.equal(res.status, 201, `mutation ${i}`);
  }
  const res = await call(ctx, "POST", "/api/admin/projects", { json: { slug: "rl-4", title: "RL4" } });
  assert.equal(res.status, 429);
  assert.equal((await body(res)).error, "rate_limited");
  assert.equal(ctx.db.projects.length, 3);
});

test("admin lists: status/q/category/deleted filters + pagination", async () => {
  const ctx = await makeEnv();
  const p1 = await createProjectOk(ctx, { slug: "list-a", title: "Alpha Story", category: "web" });
  const p2 = await createProjectOk(ctx, { slug: "list-b", title: "Beta", category: "lab" });
  await call(ctx, "POST", `/api/admin/projects/${p2.id}/publish`);
  await call(ctx, "DELETE", `/api/admin/projects/${p1.id}`);

  let res = await call(ctx, "GET", "/api/admin/projects");
  let data = await body(res);
  assert.deepEqual(data.projects.map((p) => p.slug), ["list-b"]);

  res = await call(ctx, "GET", "/api/admin/projects?deleted=1");
  data = await body(res);
  assert.equal(data.total, 2);

  res = await call(ctx, "GET", "/api/admin/projects?status=draft&deleted=1");
  data = await body(res);
  assert.deepEqual(data.projects.map((p) => p.slug), ["list-a"]);

  res = await call(ctx, "GET", "/api/admin/projects?q=ALPHA&deleted=1");
  data = await body(res);
  assert.deepEqual(data.projects.map((p) => p.slug), ["list-a"]);

  res = await call(ctx, "GET", "/api/admin/projects?category=lab");
  data = await body(res);
  assert.deepEqual(data.projects.map((p) => p.slug), ["list-b"]);

  res = await call(ctx, "GET", "/api/admin/projects?status=bogus");
  assert.equal(res.status, 400);

  res = await call(ctx, "GET", "/api/admin/projects?pageSize=1&deleted=1");
  data = await body(res);
  assert.equal(data.projects.length, 1);
  assert.equal(data.total, 2);
  assert.equal(data.pageSize, 1);
});

test("public regression: unpublished/scheduled/deleted content stays invisible", async () => {
  const ctx = await makeEnv();
  const pub = await createProjectOk(ctx, { slug: "pub-proj", title: "Pub" });
  await call(ctx, "POST", `/api/admin/projects/${pub.id}/publish`);
  await createProjectOk(ctx, { slug: "draft-proj", title: "Draft" });

  let res = await call(ctx, "GET", "/api/public/projects", { cookie: "", csrf: false });
  let data = await body(res);
  assert.deepEqual(data.projects.map((p) => p.slug), ["pub-proj"]);
  res = await call(ctx, "GET", "/api/public/projects/draft-proj", { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  res = await call(ctx, "POST", "/api/admin/articles", { json: { slug: "due", title: "Due", body: "b" } });
  const due = (await body(res)).article;
  await call(ctx, "POST", `/api/admin/articles/${due.id}/publish`);
  const future = Math.floor(Date.now() / 1000) + 3600;
  res = await call(ctx, "POST", "/api/admin/articles", { json: { slug: "later", title: "Later", body: "b", published_at: new Date(future * 1000).toISOString() } });
  const later = (await body(res)).article;
  await call(ctx, "POST", `/api/admin/articles/${later.id}/publish`);

  res = await call(ctx, "GET", "/api/public/articles", { cookie: "", csrf: false });
  data = await body(res);
  assert.deepEqual(data.articles.map((a) => a.slug), ["due"]);
  res = await call(ctx, "GET", "/api/public/articles/later", { cookie: "", csrf: false });
  assert.equal(res.status, 404);

  // archived published project disappears publicly too
  await call(ctx, "POST", `/api/admin/projects/${pub.id}/archive`);
  res = await call(ctx, "GET", "/api/public/projects/pub-proj", { cookie: "", csrf: false });
  assert.equal(res.status, 404);
});

test("restore audit metadata shape is exactly {from,to,media_ref_warnings} (project + article)", async () => {
  const ctx = await makeEnv();

  // Project: published -> soft-deleted -> restored (from = status at deletion)
  const proj = await createProjectOk(ctx, { slug: "restore-meta-p", title: "RestoreMetaP" });
  await call(ctx, "POST", `/api/admin/projects/${proj.id}/publish`);
  await call(ctx, "DELETE", `/api/admin/projects/${proj.id}`);
  const pres = await call(ctx, "POST", `/api/admin/projects/${proj.id}/restore`);
  assert.equal(pres.status, 200);
  const pAudit = ctx.db.audit.find((a) => a.action === "project_restored");
  assert.ok(pAudit, "project_restored audit row exists");
  assert.equal(pAudit.target_id, proj.id);
  assert.equal(pAudit.target_type, "project");
  const pMeta = JSON.parse(pAudit.metadata);
  assert.deepEqual(Object.keys(pMeta).sort(), ["from", "media_ref_warnings", "to"]);
  assert.deepEqual(pMeta, { from: "published", to: "draft", media_ref_warnings: [] });
  assert.equal("from_status" in pMeta, false);
  assert.equal("to_status" in pMeta, false);

  // Article: archived -> soft-deleted -> restored (from = "archived")
  let ares = await call(ctx, "POST", "/api/admin/articles", { json: { slug: "restore-meta-a", title: "RestoreMetaA", body: "b" } });
  assert.equal(ares.status, 201);
  const art = (await body(ares)).article;
  await call(ctx, "POST", `/api/admin/articles/${art.id}/archive`);
  await call(ctx, "DELETE", `/api/admin/articles/${art.id}`);
  ares = await call(ctx, "POST", `/api/admin/articles/${art.id}/restore`);
  assert.equal(ares.status, 200);
  assert.equal((await body(ares)).article.status, "draft");
  const aAudit = ctx.db.audit.find((a) => a.action === "article_restored");
  assert.ok(aAudit, "article_restored audit row exists");
  assert.equal(aAudit.target_id, art.id);
  assert.equal(aAudit.target_type, "article");
  const aMeta = JSON.parse(aAudit.metadata);
  assert.deepEqual(Object.keys(aMeta).sort(), ["from", "media_ref_warnings", "to"]);
  assert.deepEqual(aMeta, { from: "archived", to: "draft", media_ref_warnings: [] });
  assert.equal("from_status" in aMeta, false);
  assert.equal("to_status" in aMeta, false);

  // Soft-delete metadata intentionally keeps its {from_status} shape (unchanged).
  const sd = ctx.db.audit.find((a) => a.action === "project_soft_deleted");
  assert.deepEqual(JSON.parse(sd.metadata), { from_status: "published" });
});
