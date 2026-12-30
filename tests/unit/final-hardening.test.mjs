// Final-hardening regression tests (F1-F7 + purge/replace + message audit
// atomicity). Uses an in-memory fake D1 pattern-matching the emitted SQL,
// extended for conditional UPDATE/audit predicates, step-up consumption,
// replace repointing, and messages. batch() is simulated atomic
// all-or-nothing (mirrors D1 batch semantics); `beforeBatch` hooks mutate
// state at commit time to simulate lost-update races. The same handlers are
// additionally exercised against real disposable SQLite in manual
// validation. Run: node --test tests/unit/final-hardening.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";

import worker from "../../src/worker.js";
import { createSession, FULL_COOKIE, markStepUpVerified } from "../../src/lib/auth.js";

const ORIGIN = "https://example.test";
const NOW = Math.floor(Date.now() / 1000);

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
    this.nextProjectId = 1;
    this.articles = [];
    this.nextArticleId = 1;
    this.siteContent = [];
    this.audit = [];
    this.nextAuditId = 1;
    this.messages = [];
    this.nextMessageId = 1;
    this.lastInsertId = 0;
    this.failAuditInsert = false;
    this.failNextMediaById = false;
    this.beforeBatch = null;
    this.statements = [];
  }
  prepare(sql) { return new Stmt(this, sql); }
  async batch(stmts) {
    if (this.beforeBatch) {
      const hook = this.beforeBatch;
      this.beforeBatch = null;
      hook(this);
    }
    if (this.failAuditInsert && stmts.some((s) => s.sql.includes("INSERT INTO cms_audit_log"))) {
      throw new Error("simulated audit insert failure");
    }
    const out = [];
    for (const s of stmts) out.push(await s.run());
    return out;
  }
  record(stmt) { this.statements.push(stmt); }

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
      rows = rows.filter((r) => `${r.display_name} ${r.object_key} ${r.source_url ?? ""}`.toLowerCase().includes(raw));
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

  messagesFiltered(stmt) {
    const { sql, params: p } = stmt;
    let rows = [...this.messages];
    let idx = 0;
    if (sql.includes("status = ?")) { const st = p[idx++]; rows = rows.filter((r) => r.status === st); }
    if (sql.includes("LIKE")) {
      const raw = unescapeLikePattern(p[idx]).toLowerCase();
      rows = rows.filter((r) => `${r.name} ${r.email} ${r.message}`.toLowerCase().includes(raw));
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
      if (cond.startsWith("EXISTS (SELECT 1 FROM") && /FROM (projects|articles) WHERE/.test(cond)) {
        const table = cond.includes("FROM projects") ? this.projects : this.articles;
        const row = table.find((r) => r.id === p[6]);
        const deletedOk = cond.includes("deleted_at IS NULL") ? !row?.deleted_at : row?.deleted_at != null;
        pass = Boolean(row && deletedOk && row.updated_at === p[p.length - 1]);
      } else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM media")) pass = !this.media.some((r) => r.id === p[6]);
      else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM projects")) pass = !this.projects.some((r) => r.id === p[6]);
      else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM articles")) pass = !this.articles.some((r) => r.id === p[6]);
      else if (cond.startsWith("NOT EXISTS (SELECT 1 FROM messages")) pass = !this.messages.some((r) => r.id === p[6]);
      else if (cond.includes("FROM messages WHERE id = ? AND status = ?")) {
        const row = this.messages.find((r) => r.id === p[6]);
        pass = Boolean(row && row.status === p[7] && row.updated_at === p[8]);
      } else if (cond.includes("FROM projects WHERE id = ? AND deleted_at IS NULL AND status = 'draft'")) {
        const row = this.projects.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.status === "draft" && row.updated_at === p[7]);
      } else if (cond.includes("FROM articles WHERE id = ? AND deleted_at IS NULL AND status = 'draft'")) {
        const row = this.articles.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.status === "draft" && row.updated_at === p[7]);
      } else if (cond.includes("deleted_at = ?")) {
        const row = this.media.find((r) => r.id === p[6]);
        pass = Boolean(row && row.deleted_at === p[7] && row.updated_at === p[8]);
      } else if (cond.includes("FROM site_content WHERE")) {
        const row = this.siteContent.find((r) => r.key === p[6] && r.lang === "en");
        pass = Boolean(row && row.updated_at === p[7]);
      } else if (cond.includes("alt_text = ?")) {
        const row = this.media.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.updated_at === p[7] && row.alt_text === p[8] && row.caption === p[9] && row.display_name === p[10]);
      } else if (cond.includes("updated_at = ?")) {
        const row = this.media.find((r) => r.id === p[6]);
        pass = Boolean(row && !row.deleted_at && row.updated_at === p[7]);
      } else {
        throw new Error("FakeDB: unhandled conditional audit: " + cond);
      }
      // L1/L2 delete discrimination: a prior purge/delete audit for the
      // same (never-reused) target id suppresses the loser's audit.
      if (pass && cond.includes("FROM cms_audit_log")) {
        const m = cond.match(/action = '([^']+)'/);
        if (m) pass = !this.audit.some((a) => a.action === m[1] && a.target_id === p[7]);
      }
      if (!pass) return { success: true, meta: { changes: 0 } };
      const row = { id: this.nextAuditId++, actor_user_id: p[0], action: p[1], target_type: p[2], target_id: p[3], metadata: p[4], created_at: p[5] };
      this.audit.push(row);
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO cms_audit_log") && sql.includes("'media_replaced'")) {
      const oldForAudit = this.media.find((r) => r.id === p[3]);
      if (!oldForAudit || oldForAudit.deleted_at !== p[4] || oldForAudit.updated_at !== p[5]) return { success: true, meta: { changes: 0 } };
      const row = {
        id: this.nextAuditId++, actor_user_id: p[0], action: "media_replaced", target_type: "media",
        target_id: this.lastInsertId,
        metadata: JSON.stringify({ old_id: p[1], new_id: this.lastInsertId }),
        created_at: p[2],
      };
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
    if (sql.includes("INSERT INTO media") && sql.includes("SELECT")) {
      // Replace conditional insert: binds = 10 value params, then oldId, marker.
      const oldForInsert = this.media.find((r) => r.id === p[10]);
      if (!oldForInsert || oldForInsert.deleted_at || oldForInsert.updated_at !== p[11]) {
        return { success: true, meta: { changes: 0, last_row_id: 0 } };
      }
      const row = {
        id: this.nextMediaId++, object_key: p[0], display_name: p[1], content_type: p[2],
        size_bytes: p[3], alt_text: p[4], caption: p[5], source_kind: p[6], source_url: p[7],
        created_at: p[8], updated_at: p[9], deleted_at: null,
      };
      if (this.media.some((m) => m.object_key === row.object_key)) {
        throw new Error("UNIQUE constraint failed: media.object_key");
      }
      if (row.source_url && this.media.some((m) => m.source_url === row.source_url)) {
        throw new Error("UNIQUE constraint failed: media.source_url");
      }
      this.media.push(row);
      this.lastInsertId = row.id;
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
      if (row.source_url && this.media.some((m) => m.source_url === row.source_url)) {
        throw new Error("UNIQUE constraint failed: media.source_url");
      }
      this.media.push(row);
      this.lastInsertId = row.id;
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.startsWith("UPDATE media")) {
      if (sql.includes("(? = 1 OR")) {
        // Replace claim: [marker, oldId, oldAlt, oldCaption, consumedFlag, projCoverId, projGalleryId, now, artCoverId]
        const row = this.media.find((r) => r.id === p[1]);
        if (!row || row.deleted_at) return { success: true, meta: { changes: 0 } };
        if (row.alt_text !== p[2] || row.caption !== p[3]) return { success: true, meta: { changes: 0 } };
        if (p[4] !== 1 && this.publishedRefCount(p[1], p[7]) > 0) return { success: true, meta: { changes: 0 } };
        row.updated_at = p[0];
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("AND (? <> ''")) {
        const row = this.media.find((r) => r.id === p[4]);
        if (!row || row.deleted_at || row.updated_at !== p[5]) return { success: true, meta: { changes: 0 } };
        if (row.alt_text !== p[11] || row.caption !== p[12] || row.display_name !== p[13]) return { success: true, meta: { changes: 0 } };
        if (p[6] === "" && this.publishedRefCount(p[4], p[9]) > 0) return { success: true, meta: { changes: 0 } };
        applySet(row, sql, p);
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("SET deleted_at = ?") && sql.includes("NOT EXISTS (SELECT 1 FROM projects")) {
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
      if (sql.includes("SET updated_at = ?") && sql.includes("AND updated_at = ?")) {
        // Marker-restore statements: [now, id, marker(, deleted_at)]
        const row = this.media.find((r) => r.id === p[1]);
        if (!row || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
        if (sql.includes("deleted_at IS NULL") && row.deleted_at) return { success: true, meta: { changes: 0 } };
        if (sql.includes("AND deleted_at = ?") && row.deleted_at !== p[3]) return { success: true, meta: { changes: 0 } };
        row.updated_at = p[0];
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("SET deleted_at = ?") && sql.includes("AND updated_at = ?") && !sql.includes("NOT EXISTS")) {
        // Replace soft-delete-old: [now, now, oldId, marker]
        const row = this.media.find((r) => r.id === p[2]);
        if (!row || row.deleted_at || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
        row.deleted_at = p[0];
        row.updated_at = p[1];
        return { success: true, meta: { changes: 1 } };
      }
      if (sql.includes("WHERE id = ? AND deleted_at IS NULL") && !sql.includes("updated_at = ?")) {
        // replace: soft-delete the superseded row
        const row = this.media.find((r) => r.id === p[2]);
        if (!row || row.deleted_at) return { success: true, meta: { changes: 0 } };
        row.deleted_at = p[0];
        row.updated_at = p[1];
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
      const liveRef = this.projects.some((pr) => !pr.deleted_at && (pr.cover_media_id === id || parseGalleryIdsFake(pr.gallery).includes(id))) ||
        this.articles.some((a) => !a.deleted_at && a.cover_media_id === id);
      if (liveRef) return { success: true, meta: { changes: 0 } };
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
    if (sql.startsWith("UPDATE projects") && sql.includes("last_insert_rowid()")) {
      const markerOk = (oldId, marker) => {
        const r = this.media.find((m) => m.id === oldId);
        return Boolean(r && !r.deleted_at && r.updated_at === marker);
      };
      if (sql.includes("cover_media_id = last_insert_rowid()") && !markerOk(p[1], p[p.length - 1])) {
        return { success: true, meta: { changes: 0 } };
      }
      if (!sql.includes("cover_media_id = last_insert_rowid()") && !markerOk(p[0], p[p.length - 1])) {
        return { success: true, meta: { changes: 0 } };
      }
      const newId = this.lastInsertId;
      let changes = 0;
      if (sql.includes("cover_media_id = last_insert_rowid()")) {
        for (const pr of this.projects) {
          if (!pr.deleted_at && pr.cover_media_id === p[1]) { pr.cover_media_id = newId; pr.updated_at = p[0]; changes++; }
        }
      } else {
        for (const pr of this.projects) {
          if (pr.deleted_at) continue;
          const gal = parseGalleryIdsFake(pr.gallery);
          if (gal.includes(p[0])) { pr.gallery = JSON.stringify(gal.map((x) => (x === p[0] ? newId : x))); pr.updated_at = p[1]; changes++; }
        }
      }
      return { success: true, meta: { changes } };
    }
    if (sql.startsWith("DELETE FROM projects")) {
      const idx = this.projects.findIndex((r) => r.id === p[0] && r.deleted_at === p[1] && (p[2] === undefined || r.updated_at === p[2]));
      if (idx === -1) return { success: true, meta: { changes: 0 } };
      this.projects.splice(idx, 1);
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
    if (sql.includes("INSERT INTO articles")) {
      const cols = parseCols(sql);
      const vals = parseValues(sql, p);
      const row = { id: this.nextArticleId++ };
      cols.forEach((c, i) => { row[c] = vals[i]; });
      this.articles.push(row);
      this.lastInsertId = row.id;
      return { success: true, meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.startsWith("UPDATE articles") && sql.includes("cover_media_id = last_insert_rowid()")) {
      {
        const r = this.media.find((m) => m.id === p[1]);
        if (!r || r.deleted_at || r.updated_at !== p[p.length - 1]) return { success: true, meta: { changes: 0 } };
      }
      const newId = this.lastInsertId;
      let changes = 0;
      for (const a of this.articles) {
        if (!a.deleted_at && a.cover_media_id === p[1]) { a.cover_media_id = newId; a.updated_at = p[0]; changes++; }
      }
      return { success: true, meta: { changes } };
    }
    if (sql.startsWith("DELETE FROM articles")) {
      const idx = this.articles.findIndex((r) => r.id === p[0] && r.deleted_at === p[1] && (p[2] === undefined || r.updated_at === p[2]));
      if (idx === -1) return { success: true, meta: { changes: 0 } };
      this.articles.splice(idx, 1);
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
    if (sql.includes("INSERT INTO site_content") && sql.includes("WHERE NOT EXISTS")) {
      const [key, lang, value, updatedAt] = p;
      if (this.siteContent.some((r) => r.key === key && r.lang === lang)) return { success: true, meta: { changes: 0 } };
      this.siteContent.push({ key, lang, value, updated_at: updatedAt });
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE site_content") && sql.includes("SET updated_at = ? WHERE")) {
      // Marker-restore: [now, key, marker]
      const row = this.siteContent.find((r) => r.key === p[1] && r.lang === "en");
      if (!row || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
      row.updated_at = p[0];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE site_content")) {
      // CAS update: [value, marker, key, expectedUpdatedAt]
      const row = this.siteContent.find((r) => r.key === p[2] && r.lang === "en");
      if (!row || row.updated_at !== p[3]) return { success: true, meta: { changes: 0 } };
      row.value = p[0]; row.updated_at = p[1];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.includes("INSERT INTO site_content")) {
      const ex = this.siteContent.find((r) => r.key === p[0] && r.lang === p[1]);
      if (ex) { ex.value = p[2]; ex.updated_at = p[3]; }
      else this.siteContent.push({ key: p[0], lang: p[1], value: p[2], updated_at: p[3] });
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE sessions")) {
      const row = this.sessions.find((s) => s.token_hash === p[p.length - 1]);
      if (row) applySet(row, sql, p);
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }
    if (sql.startsWith("UPDATE messages") && sql.includes("SET updated_at = ?") && sql.includes("AND updated_at = ?")) {
      const row = this.messages.find((r) => r.id === p[1]);
      if (!row || row.updated_at !== p[2]) return { success: true, meta: { changes: 0 } };
      row.updated_at = p[0];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE messages")) {
      const row = this.messages.find((r) => r.id === p[2]);
      if (!row || row.status !== p[3]) return { success: true, meta: { changes: 0 } };
      row.status = p[0];
      row.updated_at = p[1];
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM messages")) {
      const idx = this.messages.findIndex((r) => r.id === p[0]);
      if (idx === -1) return { success: true, meta: { changes: 0 } };
      this.messages.splice(idx, 1);
      return { success: true, meta: { changes: 1 } };
    }
    if (sql.includes("DELETE FROM rate_limits")) {
      const cutoff = p[0];
      for (const [k, v] of this.rateLimits) if (v.expires_at < cutoff) this.rateLimits.delete(k);
      return { success: true, meta: { changes: 0 } };
    }
    throw new Error("FakeDB: unhandled run SQL: " + sql);
  }

  execFirst(stmt) {
    this.record(stmt);
    const { sql, params: p } = stmt;
    if (sql.includes("UPDATE sessions SET step_up_verified_at = NULL")) {
      const s = this.sessions.find((x) => x.token_hash === p[0] && x.step_up_verified_at !== null && x.step_up_verified_at !== undefined && x.step_up_verified_at >= p[1]);
      if (!s) return null;
      s.step_up_verified_at = null;
      return { token_hash: s.token_hash };
    }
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
      if (sql.includes("FROM messages")) return { total: this.messagesFiltered(stmt).length };
    }
    if (sql.includes("FROM projects") && sql.includes("json_each(projects.gallery)")) {
      const id = p[0];
      const hit = this.projects.some((r) => r.status === "published" && !r.deleted_at &&
        (r.cover_media_id === id || parseGalleryIdsFake(r.gallery).includes(id)));
      return hit ? { hit: 1 } : null;
    }
    if (sql.includes("FROM projects")) {
      if (sql.includes("slug = ?")) {
        const row = this.projects.find((r) => r.slug === p[0]);
        return row ? { ...row } : null;
      }
      if (sql.includes("id = ?")) {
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
      if (sql.includes("source_url = ?") && sql.includes("object_key = ?")) {
        const row = this.media.find((r) => r.object_key === p[0] || r.source_url === p[1]);
        return row ? { id: row.id } : null;
      }
      if (sql.includes("object_key = ?")) {
        let row = this.media.find((r) => r.object_key === p[0]);
        if (row && sql.includes("deleted_at IS NULL") && row.deleted_at) row = undefined;
        return row ? { ...row } : null;
      }
      if (sql.includes("id = ?")) {
        if (this.failNextMediaById) {
          this.failNextMediaById = false;
          throw new Error("simulated post-commit media refetch failure");
        }
        const row = this.media.find((r) => r.id === p[0]);
        return row ? { ...row } : null;
      }
    }
    if (sql.includes("FROM messages") && sql.includes("id = ?")) {
      const row = this.messages.find((r) => r.id === p[0]);
      return row ? { ...row } : null;
    }
    if (sql.includes("FROM articles")) {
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
    if (primaryTable === "messages") {
      const rows = this.messagesFiltered(stmt);
      if (/ORDER BY id ASC/.test(sql)) {
        rows.sort((a, b) => a.id - b.id);
        const m = sql.match(/LIMIT (\d+)/);
        return { results: (m ? rows.slice(0, Number(m[1])) : rows).map((r) => ({ ...r })) };
      }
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

// ------------------------------------------------------------ test plumbing
async function makeEnv(extra = {}) {
  const db = new FakeDB();
  // Deliberately NO MEDIA/storage binding anywhere in this suite: the
  // R2-free backend must work with only DB + secrets (plus ASSETS hooks
  // a test chooses to stub).
  const env = {
    DB: db, ORIGIN,
    SESSION_SECRET: "test-session-secret-0123456789",
    IP_HASH_SECRET: "test-ip-hash-secret",
    RP_ID: "example.test",
    ...extra,
  };
  const full = await createSession(db, env, { userId: 1, kind: "full" });
  return { db, env, full };
}

function headers(ctx, { csrf = true, cookie = null, origin = ORIGIN } = {}) {
  const h = { origin };
  h.cookie = cookie === null ? `${FULL_COOKIE}=${ctx.full.token}` : cookie;
  if (csrf) h["x-csrf-token"] = ctx.full.csrfToken;
  return h;
}

async function call(ctx, method, path, { json = null, raw = null, ...opts } = {}) {
  const h = headers(ctx, opts);
  const init = { method, headers: h };
  if (raw !== null) { h["content-type"] = "application/json"; init.body = raw; }
  else if (json !== null) { h["content-type"] = "application/json"; init.body = JSON.stringify(json); }
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), ctx.env);
}

const body = async (res) => JSON.parse(await res.text());

async function grantStepUp(ctx) {
  await markStepUpVerified(ctx.db, { token_hash: ctx.full.tokenHash });
}

async function createProjectOk(ctx, overrides = {}) {
  const res = await call(ctx, "POST", "/api/admin/projects", {
    json: { slug: "p1", title: "Project One", ...overrides },
  });
  assert.equal(res.status, 201, `create project failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).project;
}

let articleSeq = 0;
async function createArticleOk(ctx, overrides = {}) {
  articleSeq += 1;
  const res = await call(ctx, "POST", "/api/admin/articles", {
    json: { slug: `article-${articleSeq}`, title: "Article One", ...overrides },
  });
  assert.equal(res.status, 201, `create article failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).article;
}

function seedMessage(ctx, overrides = {}) {
  const row = {
    id: ctx.db.nextMessageId++, name: "Jane Doe", email: "jane@example.test",
    topic: "Hello", message: "Sensitive body text", status: "new",
    created_at: NOW, updated_at: NOW, ...overrides,
  };
  ctx.db.messages.push(row);
  return row;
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

async function uploadTo(ctx, path, { parts, boundary = "----phase4boundary", contentType = null, contentLength } = {}) {
  const bodyBytes = buildMultipart(parts, boundary);
  const h = headers(ctx);
  h["content-type"] = contentType ?? `multipart/form-data; boundary=${boundary}`;
  if (contentLength !== null) h["content-length"] = String(contentLength ?? bodyBytes.byteLength);
  return worker.fetch(new Request(`${ORIGIN}${path}`, { method: "POST", headers: h, body: bodyBytes }), ctx.env);
}

const upload = (ctx, opts) => uploadTo(ctx, "/api/admin/media", opts);

let registerCounter = 0;
// Historical helper name kept for downstream tests: registers a unique
// repository asset path instead of uploading bytes. First argument is
// ignored (call-site compatibility); opts.filename sets display name/ext.
async function uploadOk(ctx, _bytes, opts = {}) {
  const ext = opts.filename?.match(/\.(jpe?g|png|webp)$/i)?.[1]?.toLowerCase()
    || (opts.contentType === "image/png" ? "png" : opts.contentType === "image/webp" ? "webp" : "jpg");
  registerCounter += 1;
  const json = { source: opts.source ?? `/images/reg-${registerCounter}.${ext}` };
  if (opts.display_name ?? opts.filename) json.display_name = opts.display_name ?? opts.filename;
  if (opts.alt_text !== undefined) json.alt_text = opts.alt_text;
  if (opts.caption !== undefined) json.caption = opts.caption;
  const res = await call(ctx, "POST", "/api/admin/media", { json });
  assert.equal(res.status, 201, `register failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).media;
}

// JSON replace-by-source call (the current replace contract).
async function replaceSource(ctx, id, source, extra = {}) {
  return call(ctx, "POST", `/api/admin/media/${id}/replace`, { json: { source, ...extra } });
}

async function replaceOk(ctx, id, source, extra = {}) {
  const res = await replaceSource(ctx, id, source, extra);
  assert.equal(res.status, 201, `replace failed: ${res.status} ${await res.clone().text()}`);
  return (await body(res)).media;
}

async function setAltOk(ctx, mediaId, alt) {
  const res = await call(ctx, "PATCH", `/api/admin/media/${mediaId}`, { json: { alt_text: alt } });
  assert.equal(res.status, 200, `set alt failed: ${res.status} ${await res.clone().text()}`);
}

function auditOf(ctx, action) {
  return ctx.db.audit.filter((a) => a.action === action);
}

// ---------------------------------------------------------------------- F1
test("F1: invalid source stores nothing (no row, no audit)", async () => {
  const ctx = await makeEnv();
  const res = await call(ctx, "POST", "/api/admin/media", { json: { source: "/images/evil.svg" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_source");
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.db.audit.length, 0);
});

test("F1: D1 batch failure stores nothing (atomic row+audit register)", async () => {
  const ctx = await makeEnv();
  ctx.db.failAuditInsert = true;
  const res = await call(ctx, "POST", "/api/admin/media", { json: { source: "/images/atomic.jpg" } });
  assert.equal(res.status, 500);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.db.audit.length, 0);
  ctx.db.failAuditInsert = false;
  const ok = await call(ctx, "POST", "/api/admin/media", { json: { source: "/images/atomic.jpg" } });
  assert.equal(ok.status, 201);
  assert.equal(ctx.db.media.length, 1);
});

test("F1: orphan endpoints no longer exist (404, rows intact, no audit)", async () => {
  const ctx = await makeEnv();
  const kept = await uploadOk(ctx, jpegBytes(), { filename: "kept.jpg" });
  const auditsBefore = ctx.db.audit.length;
  let res = await call(ctx, "GET", "/api/admin/media/orphans");
  assert.equal(res.status, 404);
  res = await call(ctx, "DELETE", "/api/admin/media/orphans", { json: { object_key: kept.object_key } });
  assert.equal(res.status, 404);
  assert.equal(ctx.db.media.length, 1);
  assert.equal(ctx.db.media[0].id, kept.id);
  assert.equal(ctx.db.audit.length, auditsBefore, "no orphan audit can be written");
});

test("F1: post-commit refetch failure still returns the committed registration", async () => {
  const ctx = await makeEnv();
  ctx.db.failNextMediaById = true;
  const res = await call(ctx, "POST", "/api/admin/media", { json: { source: "/images/refetch.jpg" } });
  assert.equal(res.status, 201, "response built from known inserted values");
  const data = await body(res);
  assert.equal(ctx.db.media.length, 1);
  assert.equal(data.media.id, ctx.db.media[0].id);
  assert.equal(data.media.object_key, "/images/refetch.jpg");
  assert.equal(data.media.source_url, "/images/refetch.jpg");
  assert.equal(auditOf(ctx, "media_registered").length, 1);
});

// ---------------------------------------------------------------------- F2
test("F2: PATCH lost-update race -> 409 conflict, no data or audit change", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "Original alt");
  const auditBefore = ctx.db.audit.length;
  ctx.db.beforeBatch = (db) => { db.media[0].updated_at += 1000; };
  const res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Raced alt" } });
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "conflict");
  assert.equal(ctx.db.media[0].alt_text, "Original alt");
  assert.equal(ctx.db.audit.length, auditBefore, "loser writes no audit row");
});

test("F2: soft-delete racing a concurrent publish -> 409 media_in_use_published, media intact", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "Cover alt");
  await createProjectOk(ctx, { slug: "race-pub", title: "Race", cover_media_id: media.id });
  ctx.db.beforeBatch = (db) => { db.projects[0].status = "published"; };
  const res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
  assert.equal(res.status, 409);
  const data = await body(res);
  assert.equal(data.error, "media_in_use_published");
  assert.equal(data.published_refs, 1);
  assert.equal(ctx.db.media[0].deleted_at, null);
  assert.equal(auditOf(ctx, "media_soft_deleted").length, 0);
});

test("F2/F6: alt-clear racing a concurrent publish -> 400 media_alt_required, alt intact", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "Keep me");
  await createProjectOk(ctx, { slug: "alt-race", title: "AltRace", cover_media_id: media.id });
  const auditBefore = ctx.db.audit.length;
  ctx.db.beforeBatch = (db) => { db.projects[0].status = "published"; };
  const res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "media_alt_required");
  assert.equal(ctx.db.media[0].alt_text, "Keep me");
  assert.equal(ctx.db.audit.length, auditBefore);
});

// ---------------------------------------------------------------------- F3
test("F3: __proto__/constructor keys rejected as unknown fields, no pollution", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "Safe alt");

  let res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, {
    raw: '{"__proto__":{"polluted":true}}',
  });
  assert.equal(res.status, 400);
  let data = await body(res);
  assert.equal(data.error, "invalid_fields");
  assert.equal(data.fields["__proto__"], "unknown_field");
  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);

  res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, {
    raw: '{"constructor":{"prototype":{"polluted2":true}}}',
  });
  assert.equal(res.status, 400);
  data = await body(res);
  assert.equal(data.fields.constructor, "unknown_field");
  assert.equal({}.polluted2, undefined);

  // Mixed valid + unknown: whole request rejected, valid field not applied.
  res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, {
    json: { alt_text: "Should not apply", bogus_field: 1 },
  });
  assert.equal(res.status, 400);
  data = await body(res);
  assert.equal(data.fields.bogus_field, "unknown_field");
  assert.equal(ctx.db.media[0].alt_text, "Safe alt");

  // Normal valid PATCH still works.
  res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Fine alt" } });
  assert.equal(res.status, 200);
  assert.equal(ctx.db.media[0].alt_text, "Fine alt");

  // Project PATCH gets the same protection.
  const project = await createProjectOk(ctx, { slug: "proto-proj", title: "Proto" });
  res = await call(ctx, "PATCH", `/api/admin/projects/${project.id}`, {
    raw: '{"__proto__":{"polluted":true}}',
  });
  assert.equal(res.status, 400);
  data = await body(res);
  assert.equal(data.fields["__proto__"], "unknown_field");
  assert.equal({}.polluted, undefined);
});

// ---------------------------------------------------------------------- F4
test("F4: multipart rejected before parsing (501); concurrent registers both land", async () => {
  const ctx = await makeEnv();
  const good = [filePart(jpegBytes())];

  for (const variant of [
    { parts: good, contentLength: null },
    { parts: good, contentLength: "12.5" },
    { parts: good, contentLength: 11534337 },
    { parts: good, contentType: "multipart/form-data; boundary=----phase4boundary; boundary=----phase4boundary" },
    { parts: good, contentType: 'multipart/form-data; boundary="----phase4boundary"' },
  ]) {
    const res = await upload(ctx, variant);
    assert.equal(res.status, 501, `multipart variant: ${res.status}`);
    assert.equal((await body(res)).error, "upload_not_supported");
  }
  assert.equal(ctx.db.media.length, 0, "no multipart body ever creates a row");

  // Concurrent registrations of distinct sources both land with audits.
  const [r1, r2] = await Promise.all([
    call(ctx, "POST", "/api/admin/media", { json: { source: "/images/concurrent-1.jpg" } }),
    call(ctx, "POST", "/api/admin/media", { json: { source: "/images/concurrent-2.jpg" } }),
  ]);
  assert.equal(r1.status, 201);
  assert.equal(r2.status, 201);
  assert.equal(ctx.db.media.length, 2);
  assert.equal(auditOf(ctx, "media_registered").length, 2);
});

// ---------------------------------------------------------------------- F5
test("F5: admin content redirect carries HSTS + private no-store; public token 404s carry the same", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "HSTS alt");
  const project = await createProjectOk(ctx, { slug: "hsts-proj", title: "HSTS", cover_media_id: media.id });
  const pub = await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`);
  assert.equal(pub.status, 200);
  const tokenPath = "/api/public/media/11111111-1111-4111-8111-111111111111.jpg";

  let res = await call(ctx, "GET", tokenPath, { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.equal(res.headers.get("cache-control"), "no-store");

  res = await call(ctx, "HEAD", tokenPath, { cookie: "", csrf: false });
  assert.equal(res.status, 404);
  assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.equal(res.headers.get("cache-control"), "no-store");

  res = await call(ctx, "GET", `/api/admin/media/${media.id}/content`);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), media.source_url);
  assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.equal(res.headers.get("cache-control"), "private, no-store");
});

// ---------------------------------------------------------------------- F6
test("F6: published-referenced media cannot lose alt text; draft/scheduled can", async () => {
  const ctx = await makeEnv();

  // Published project reference: blocked.
  const m1 = await uploadOk(ctx, jpegBytes(), { filename: "pub.jpg" });
  await setAltOk(ctx, m1.id, "Published alt");
  const p1 = await createProjectOk(ctx, { slug: "f6-pub", title: "F6Pub", cover_media_id: m1.id });
  assert.equal((await call(ctx, "POST", `/api/admin/projects/${p1.id}/publish`)).status, 200);
  let res = await call(ctx, "PATCH", `/api/admin/media/${m1.id}`, { json: { alt_text: "" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "media_alt_required");
  assert.equal(ctx.db.media.find((m) => m.id === m1.id).alt_text, "Published alt");
  // Non-empty alt change still allowed.
  res = await call(ctx, "PATCH", `/api/admin/media/${m1.id}`, { json: { alt_text: "Still descriptive" } });
  assert.equal(res.status, 200);

  // Draft-only reference: clearing allowed.
  const m2 = await uploadOk(ctx, jpegBytes(), { filename: "draft.jpg" });
  await setAltOk(ctx, m2.id, "Draft alt");
  await createProjectOk(ctx, { slug: "f6-draft", title: "F6Draft", cover_media_id: m2.id });
  res = await call(ctx, "PATCH", `/api/admin/media/${m2.id}`, { json: { alt_text: "" } });
  assert.equal(res.status, 200);
  assert.equal(ctx.db.media.find((m) => m.id === m2.id).alt_text, "");

  // Scheduled article (published_at in future): not yet a published reference.
  const m3 = await uploadOk(ctx, jpegBytes(), { filename: "sched.jpg" });
  await setAltOk(ctx, m3.id, "Scheduled alt");
  const a1 = await createArticleOk(ctx, { cover_media_id: m3.id, published_at: new Date((NOW + 86400) * 1000).toISOString() });
  assert.equal((await call(ctx, "POST", `/api/admin/articles/${a1.id}/publish`)).status, 200);
  res = await call(ctx, "PATCH", `/api/admin/media/${m3.id}`, { json: { alt_text: "" } });
  assert.equal(res.status, 200, "scheduled article does not block alt clear");

  // Due article: blocked.
  const m4 = await uploadOk(ctx, jpegBytes(), { filename: "due.jpg" });
  await setAltOk(ctx, m4.id, "Due alt");
  const a2 = await createArticleOk(ctx, { cover_media_id: m4.id, published_at: new Date((NOW - 10) * 1000).toISOString() });
  assert.equal((await call(ctx, "POST", `/api/admin/articles/${a2.id}/publish`)).status, 200);
  res = await call(ctx, "PATCH", `/api/admin/media/${m4.id}`, { json: { alt_text: "" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "media_alt_required");
});

// ---------------------------------------------------------------------- F7
test("F7: admin media pagination is SQL-bounded, stable, and totals consistently", async () => {
  const ctx = await makeEnv();
  const uploaded = [];
  for (let i = 1; i <= 7; i++) {
    uploaded.push(await uploadOk(ctx, jpegBytes(), { filename: `f${i}.jpg` }));
  }
  const idsDesc = uploaded.map((m) => m.id).reverse();

  const page = async (qs) => {
    const res = await call(ctx, "GET", `/api/admin/media?${qs}`);
    assert.equal(res.status, 200, qs);
    return body(res);
  };

  let data = await page("page=1&pageSize=3");
  assert.deepEqual(data.media.map((m) => m.id), idsDesc.slice(0, 3));
  assert.equal(data.total, 7);
  data = await page("page=2&pageSize=3");
  assert.deepEqual(data.media.map((m) => m.id), idsDesc.slice(3, 6));
  data = await page("page=3&pageSize=3");
  assert.deepEqual(data.media.map((m) => m.id), idsDesc.slice(6));
  data = await page("page=4&pageSize=3");
  assert.deepEqual(data.media, []);
  assert.equal(data.total, 7);

  const badPage = await call(ctx, "GET", "/api/admin/media?page=0");
  assert.equal(badPage.status, 400);
  assert.equal((await body(badPage)).error, "invalid_pagination");
});

test("F7: deleted=1 and unused=1 pagination metadata stay correct", async () => {
  const ctx = await makeEnv();
  const a = await uploadOk(ctx, jpegBytes(), { filename: "keep-a.jpg" });
  const b = await uploadOk(ctx, jpegBytes(), { filename: "drop-b.jpg" });
  const c = await uploadOk(ctx, jpegBytes(), { filename: "used-c.jpg" });
  await createProjectOk(ctx, { slug: "f7-used", title: "Used", cover_media_id: c.id });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${b.id}`)).status, 200);

  let res = await call(ctx, "GET", "/api/admin/media?pageSize=50");
  let data = await body(res);
  assert.equal(data.total, 2);
  assert.deepEqual(data.media.map((m) => m.id), [c.id, a.id]);

  res = await call(ctx, "GET", "/api/admin/media?deleted=1&pageSize=50");
  data = await body(res);
  assert.equal(data.total, 3);
  const deletedRow = data.media.find((m) => m.id === b.id);
  assert.ok(deletedRow.deleted_at > 0);
  assert.equal(deletedRow.purge_eligible_at, deletedRow.deleted_at + 2592000);

  res = await call(ctx, "GET", "/api/admin/media?unused=1&pageSize=50");
  data = await body(res);
  assert.equal(data.total, 1);
  assert.deepEqual(data.media.map((m) => m.id), [a.id]);
});

// --------------------------------------------------------------------- purge
test("purge: project requires soft-delete + step-up; audit carries slug/cover/gallery", async () => {
  const ctx = await makeEnv();
  const m1 = await uploadOk(ctx, jpegBytes(), { filename: "pc1.jpg" });
  const m2 = await uploadOk(ctx, jpegBytes(), { filename: "pc2.jpg" });
  const project = await createProjectOk(ctx, {
    slug: "purge-proj", title: "PurgeMe", cover_media_id: m1.id, gallery: [m2.id],
  });
  const live = await createProjectOk(ctx, { slug: "purge-live", title: "Live" });

  // Live row cannot purge (checked before step-up consumption).
  await grantStepUp(ctx);
  let res = await call(ctx, "POST", `/api/admin/projects/${live.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "not_soft_deleted");

  assert.equal((await call(ctx, "DELETE", `/api/admin/projects/${project.id}`)).status, 200);

  // Same grant still valid (not consumed by the refused live purge).
  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/purge`);
  assert.equal(res.status, 200);
  assert.equal(ctx.db.projects.some((p) => p.id === project.id), false);
  const audits = auditOf(ctx, "project_purged");
  assert.equal(audits.length, 1);
  assert.deepEqual(JSON.parse(audits[0].metadata), {
    slug: "purge-proj", cover_media_id: m1.id, gallery_media_ids: [m2.id],
  });

  // Second purge: gone.
  res = await call(ctx, "POST", `/api/admin/projects/${project.id}/purge`);
  assert.equal(res.status, 404);
});

test("purge: project without step-up -> 403 step_up_required, row intact", async () => {
  const ctx = await makeEnv();
  const project = await createProjectOk(ctx, { slug: "purge-nostep", title: "NoStep" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/projects/${project.id}`)).status, 200);
  const res = await call(ctx, "POST", `/api/admin/projects/${project.id}/purge`);
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "step_up_required");
  assert.equal(ctx.db.projects.some((p) => p.id === project.id), true);
  assert.equal(auditOf(ctx, "project_purged").length, 0);
});

test("purge: article requires soft-delete + step-up; race restore blocks atomically", async () => {
  const ctx = await makeEnv();
  const article = await createArticleOk(ctx, { slug: "purge-article", title: "PurgeArticle" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/articles/${article.id}`)).status, 200);

  let res = await call(ctx, "POST", `/api/admin/articles/${article.id}/purge`);
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "step_up_required");

  await grantStepUp(ctx);
  ctx.db.beforeBatch = (db) => { db.articles[0].deleted_at = null; };
  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "not_soft_deleted");
  assert.equal(ctx.db.articles.some((a) => a.id === article.id), true, "row survives lost race");
  assert.equal(auditOf(ctx, "article_purged").length, 0, "no purge audit for surviving row");

  // The hook restored the row to live; soft-delete again, then purge cleanly.
  assert.equal((await call(ctx, "DELETE", `/api/admin/articles/${article.id}`)).status, 200);
  await grantStepUp(ctx);
  res = await call(ctx, "POST", `/api/admin/articles/${article.id}/purge`);
  assert.equal(res.status, 200);
  assert.equal(ctx.db.articles.length, 0);
  const audits = auditOf(ctx, "article_purged");
  assert.equal(audits.length, 1);
  assert.deepEqual(JSON.parse(audits[0].metadata), { slug: "purge-article", cover_media_id: null });
});

test("purge: media grace + references + step-up, DB-first ordering under race", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes(), { filename: "purge-me.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${media.id}`)).status, 200);

  await grantStepUp(ctx);
  let res = await call(ctx, "POST", `/api/admin/media/${media.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "purge_not_eligible");

  // Age past the 30-day grace; the earlier grant was not consumed.
  ctx.db.media[0].deleted_at = NOW - 31 * 86400;
  res = await call(ctx, "POST", `/api/admin/media/${media.id}/purge`);
  assert.equal(res.status, 200);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(auditOf(ctx, "media_purged").length, 1);

  // Step-up consumed: a second aged media needs a fresh grant.
  const m2 = await uploadOk(ctx, jpegBytes(), { filename: "purge-two.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${m2.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === m2.id).deleted_at = NOW - 31 * 86400;
  res = await call(ctx, "POST", `/api/admin/media/${m2.id}/purge`);
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "step_up_required");
  assert.equal(ctx.db.media.length, 1);

  // Referenced (draft) media cannot purge even when aged.
  const m3 = await uploadOk(ctx, jpegBytes(), { filename: "purge-ref.jpg" });
  const project = await createProjectOk(ctx, { slug: "purge-ref-proj", title: "RefProj", cover_media_id: m3.id });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${m3.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === m3.id).deleted_at = NOW - 31 * 86400;
  await grantStepUp(ctx);
  res = await call(ctx, "POST", `/api/admin/media/${m3.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "media_in_use");
  assert.equal(ctx.db.media.some((m) => m.id === m3.id), true);
  assert.equal(ctx.db.media.some((m) => m.id === m3.id), true);
  // Grant unconsumed by the refusal: unreference then purge succeeds.
  assert.equal((await call(ctx, "DELETE", `/api/admin/projects/${project.id}`)).status, 200);
  res = await call(ctx, "POST", `/api/admin/media/${m3.id}/purge`);
  assert.equal(res.status, 200);

  // Race: row restored at commit time -> purge refuses, object untouched.
  const m4 = await uploadOk(ctx, jpegBytes(), { filename: "purge-race.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${m4.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === m4.id).deleted_at = NOW - 31 * 86400;
  await grantStepUp(ctx);
  ctx.db.beforeBatch = (db) => {
    const row = db.media.find((m) => m.id === m4.id);
    if (row) row.deleted_at = null;
  };
  const purgedBefore = auditOf(ctx, "media_purged").length;
  res = await call(ctx, "POST", `/api/admin/media/${m4.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "not_soft_deleted");
  assert.equal(ctx.db.media.some((m) => m.id === m4.id), true);
  assert.equal(ctx.db.media.some((m) => m.id === m4.id), true, "row survives lost race");
  assert.equal(auditOf(ctx, "media_purged").length, purgedBefore);
});

// ------------------------------------------------------------------- replace
test("replace: draft references repoint atomically, alt/caption inherited, no step-up needed", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "old.jpg" });
  await call(ctx, "PATCH", `/api/admin/media/${oldMedia.id}`, {
    json: { alt_text: "Old alt", caption: "Old caption" },
  });
  const other = await uploadOk(ctx, jpegBytes(), { filename: "other.jpg" });
  const project = await createProjectOk(ctx, {
    slug: "replace-draft", title: "ReplaceDraft", cover_media_id: oldMedia.id, gallery: [oldMedia.id, other.id],
  });

  const fresh = await replaceOk(ctx, oldMedia.id, "/images/new.png");
  assert.equal(fresh.alt_text, "Old alt", "alt inherited across replacement");
  assert.equal(fresh.caption, "Old caption");
  assert.equal(fresh.content_type, "image/png");
  assert.equal(fresh.source_kind, "asset");
  assert.equal(fresh.source_url, "/images/new.png");
  assert.equal(fresh.display_name, "new.png");

  const storedProject = ctx.db.projects.find((p) => p.id === project.id);
  assert.equal(storedProject.cover_media_id, fresh.id);
  assert.deepEqual(JSON.parse(storedProject.gallery), [fresh.id, other.id]);

  const oldRow = ctx.db.media.find((m) => m.id === oldMedia.id);
  assert.ok(oldRow.deleted_at > 0, "old media soft-deleted in same batch");
  assert.equal(oldRow.object_key, oldMedia.object_key, "old row metadata retained until purge");

  const audits = auditOf(ctx, "media_replaced");
  assert.equal(audits.length, 1);
  assert.equal(audits[0].target_id, fresh.id);
  assert.deepEqual(JSON.parse(audits[0].metadata), { old_id: oldMedia.id, new_id: fresh.id });
});

test("replace: published references require step-up; public serializer follows the new media", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "pub-old.jpg" });
  await setAltOk(ctx, oldMedia.id, "Published cover");
  const project = await createProjectOk(ctx, { slug: "replace-pub", title: "ReplacePub", cover_media_id: oldMedia.id });
  assert.equal((await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`)).status, 200);

  const rowsBefore = ctx.db.media.length;
  let res = await replaceSource(ctx, oldMedia.id, "/images/pub-new.png");
  assert.equal(res.status, 403);
  assert.equal((await body(res)).error, "step_up_required");
  assert.equal(ctx.db.media.length, rowsBefore, "nothing registered without step-up");
  assert.equal(ctx.db.projects[0].cover_media_id, oldMedia.id);

  await grantStepUp(ctx);
  const fresh = await replaceOk(ctx, oldMedia.id, "/images/pub-new.png");
  assert.equal(ctx.db.projects[0].cover_media_id, fresh.id);

  res = await call(ctx, "GET", "/api/public/projects/replace-pub", { cookie: "", csrf: false });
  assert.equal(res.status, 200);
  assert.equal((await body(res)).project.cover.url, "/images/pub-new.png", "public cover follows the replacement");

  // Superseded record resolves nowhere public anymore.
  const oldTokenRes = await call(ctx, "GET", "/api/public/media/11111111-1111-4111-8111-111111111111.jpg", { cookie: "", csrf: false });
  assert.equal(oldTokenRes.status, 404);
});

test("replace: DB failure applies nothing; old media and refs untouched", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "keep-old.jpg" });
  await createProjectOk(ctx, { slug: "replace-fail", title: "ReplaceFail", cover_media_id: oldMedia.id });

  ctx.db.failAuditInsert = true;
  const res = await replaceSource(ctx, oldMedia.id, "/images/doomed.png");
  assert.equal(res.status, 500);
  ctx.db.failAuditInsert = false;
  assert.equal(ctx.db.media.find((m) => m.id === oldMedia.id).deleted_at, null);
  assert.equal(ctx.db.projects[0].cover_media_id, oldMedia.id);
  assert.equal(auditOf(ctx, "media_replaced").length, 0);
  assert.equal(ctx.db.media.length, 1, "no new media row");
});

test("replace: soft-deleted target -> 404; invalid source -> 400; multipart -> 501, nothing changed", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "gone.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${oldMedia.id}`)).status, 200);
  let res = await replaceSource(ctx, oldMedia.id, "/images/x.png");
  assert.equal(res.status, 404);

  const live = await uploadOk(ctx, jpegBytes(), { filename: "live.jpg" });
  const rowsBefore = ctx.db.media.length;
  res = await replaceSource(ctx, live.id, "/images/x.svg");
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_source");

  res = await uploadTo(ctx, `/api/admin/media/${live.id}/replace`, {
    parts: [filePart(pngBytes(), { filename: "x.png", contentType: "image/png" })],
  });
  assert.equal(res.status, 501);
  assert.equal((await body(res)).error, "upload_not_supported");

  assert.equal(ctx.db.media.length, rowsBefore);
  assert.equal(ctx.db.media.find((m) => m.id === live.id).deleted_at, null);
});

// ------------------------------------------------------------- message audit
test("messages: status change commits atomic audit with statuses only", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx);
  const res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "reviewed" } });
  assert.equal(res.status, 200);
  assert.equal((await body(res)).message.status, "reviewed");
  assert.equal(ctx.db.messages[0].status, "reviewed");
  const audits = auditOf(ctx, "message_status_changed");
  assert.equal(audits.length, 1);
  assert.equal(audits[0].target_type, "message");
  assert.equal(audits[0].target_id, msg.id);
  assert.deepEqual(JSON.parse(audits[0].metadata), { from: "new", to: "reviewed" });
  assert.equal(audits[0].metadata.includes("Sensitive"), false, "no message content in audit metadata");
  assert.equal(audits[0].metadata.includes("Jane"), false);
});

test("messages: invalid status rejected without audit; lost race -> 409 without audit", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx);
  let res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "bogus" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_status");
  assert.equal(auditOf(ctx, "message_status_changed").length, 0);

  ctx.db.beforeBatch = (db) => { db.messages[0].status = "archived"; };
  res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "reviewed" } });
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "conflict");
  assert.equal(ctx.db.messages[0].status, "archived");
  assert.equal(auditOf(ctx, "message_status_changed").length, 0);

  // Audit failure rolls the status change back (atomic batch).
  ctx.db.failAuditInsert = true;
  res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "reviewed" } });
  assert.equal(res.status, 500);
  ctx.db.failAuditInsert = false;
  assert.equal(ctx.db.messages[0].status, "archived", "status unchanged when audit fails");
});

test("messages: delete commits atomic audit with prev_status; missing id -> 404 no audit", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx, { status: "reviewed" });
  let res = await call(ctx, "DELETE", `/api/admin/messages/${msg.id}`);
  assert.equal(res.status, 200);
  assert.equal(ctx.db.messages.length, 0);
  const audits = auditOf(ctx, "message_deleted");
  assert.equal(audits.length, 1);
  assert.deepEqual(JSON.parse(audits[0].metadata), { prev_status: "reviewed" });

  res = await call(ctx, "DELETE", "/api/admin/messages/9999");
  assert.equal(res.status, 404);
  assert.equal(auditOf(ctx, "message_deleted").length, 1);
});

test("messages: export audits before returning body; audit failure discards payload", async () => {
  const ctx = await makeEnv();
  seedMessage(ctx);
  seedMessage(ctx, { status: "reviewed" });

  let res = await call(ctx, "GET", "/api/admin/export?format=json");
  assert.equal(res.status, 200);
  const payload = JSON.parse(await res.text());
  assert.equal(payload.messages.length, 2);
  assert.equal(payload.truncated, false);
  const audits = auditOf(ctx, "messages_exported");
  assert.equal(audits.length, 1);
  assert.deepEqual(JSON.parse(audits[0].metadata), { format: "json", count: 2, truncated: false });
  assert.equal(audits[0].target_type, "message");
  assert.equal(audits[0].target_id, null);

  ctx.db.failAuditInsert = true;
  res = await call(ctx, "GET", "/api/admin/export?format=json");
  assert.equal(res.status, 500, "fail-closed: no export body without its audit row");
  ctx.db.failAuditInsert = false;
  assert.equal(auditOf(ctx, "messages_exported").length, 1);
});

test("messages: truncated CSV export reports header flag and audits count/truncated", async () => {
  const ctx = await makeEnv();
  for (let i = 0; i < 10001; i++) seedMessage(ctx);
  const res = await call(ctx, "GET", "/api/admin/export?format=csv");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-export-truncated"), "true");
  const audits = auditOf(ctx, "messages_exported");
  assert.equal(audits.length, 1);
  assert.deepEqual(JSON.parse(audits[0].metadata), { format: "csv", count: 10000, truncated: true });
});

// ------------------------------------------------------- audit remediation
// Regression tests for the independent-audit findings L1-L7 + I1-I4.
// Same-second races freeze Date.now so the handler's `now` and the
// simulated concurrent writer's timestamp are deterministically equal —
// the exact ambiguity the marker/CAS mechanisms must resolve.

function freezeNow(seconds) {
  const orig = Date.now;
  Date.now = () => seconds * 1000;
  return () => { Date.now = orig; };
}
const FIXED = 1700000000;

test("L1: same-second PATCH race -> 409, no spurious audit (marker discrimination)", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  await setAltOk(ctx, media.id, "Original alt");
  const auditBefore = auditOf(ctx, "media_metadata_updated").length;
  const unfreeze = freezeNow(FIXED);
  try {
    ctx.db.beforeBatch = (db) => {
      const row = db.media.find((m) => m.id === media.id);
      row.alt_text = "Raced alt";
      row.updated_at = FIXED;
    };
    const res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "Raced alt" } });
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "conflict");
  } finally { unfreeze(); }
  assert.equal(ctx.db.media.find((m) => m.id === media.id).alt_text, "Raced alt");
  assert.equal(auditOf(ctx, "media_metadata_updated").length, auditBefore, "loser writes no audit despite identical post-state");
});

test("L1/I4: concurrent caption change in same second blocks PATCH, stale caption never overwritten", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  assert.equal((await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "A0", caption: "C0" } })).status, 200);
  const auditBefore = auditOf(ctx, "media_metadata_updated").length;
  const unfreeze = freezeNow(FIXED);
  try {
    ctx.db.beforeBatch = (db) => {
      const row = db.media.find((m) => m.id === media.id);
      row.caption = "racer caption";
      row.updated_at = FIXED;
    };
    const res = await call(ctx, "PATCH", `/api/admin/media/${media.id}`, { json: { alt_text: "A1" } });
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "conflict");
  } finally { unfreeze(); }
  const row = ctx.db.media.find((m) => m.id === media.id);
  assert.equal(row.caption, "racer caption", "concurrent caption preserved");
  assert.equal(row.alt_text, "A0", "loser alt change not applied");
  assert.equal(auditOf(ctx, "media_metadata_updated").length, auditBefore);
});

test("L1: same-second double soft-delete -> loser 404, exactly one audit (winner simulated)", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  const unfreeze = freezeNow(FIXED);
  try {
    ctx.db.beforeBatch = (db) => {
      const row = db.media.find((m) => m.id === media.id);
      row.deleted_at = FIXED;
      row.updated_at = FIXED;
      db.audit.push({ id: db.nextAuditId++, actor_user_id: 1, action: "media_soft_deleted", target_type: "media", target_id: media.id, metadata: "{}", created_at: FIXED });
    };
    const res = await call(ctx, "DELETE", `/api/admin/media/${media.id}`);
    // Reload finds the row soft-deleted by the winner -> deterministic 404.
    assert.equal(res.status, 404);
    assert.equal((await body(res)).error, "not_found");
  } finally { unfreeze(); }
  assert.equal(ctx.db.media.find((m) => m.id === media.id).deleted_at, FIXED);
  assert.equal(auditOf(ctx, "media_soft_deleted").length, 1, "only the winner's audit exists");
});

test("L1: same-second double restore -> loser 409 not_deleted, no duplicate audit", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes());
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${media.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === media.id).deleted_at = FIXED - 100;
  const unfreeze = freezeNow(FIXED);
  try {
    ctx.db.beforeBatch = (db) => {
      const row = db.media.find((m) => m.id === media.id);
      row.deleted_at = null;
      row.updated_at = FIXED;
    };
    const res = await call(ctx, "POST", `/api/admin/media/${media.id}/restore`);
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "not_deleted");
  } finally { unfreeze(); }
  assert.equal(ctx.db.media.find((m) => m.id === media.id).deleted_at, null);
  assert.equal(auditOf(ctx, "media_restored").length, 0, "loser restore writes no audit");
});

test("L1/I4: message no-op status writes no audit and changes nothing; real change still audits", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx, { status: "new", updated_at: 12345 });
  let res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "new" } });
  assert.equal(res.status, 200);
  assert.equal((await body(res)).message.status, "new");
  assert.equal(ctx.db.messages[0].updated_at, 12345, "no-op does not bump updated_at");
  assert.equal(auditOf(ctx, "message_status_changed").length, 0);
  res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "reviewed" } });
  assert.equal(res.status, 200);
  assert.equal(auditOf(ctx, "message_status_changed").length, 1);
});

test("L1: same-second message status race -> 409, no spurious audit", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx, { status: "new" });
  const unfreeze = freezeNow(FIXED);
  try {
    ctx.db.beforeBatch = (db) => {
      db.messages[0].status = "reviewed";
      db.messages[0].updated_at = FIXED;
    };
    const res = await call(ctx, "PATCH", `/api/admin/messages/${msg.id}`, { json: { status: "reviewed" } });
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "conflict");
  } finally { unfreeze(); }
  assert.equal(ctx.db.messages[0].status, "reviewed");
  assert.equal(auditOf(ctx, "message_status_changed").length, 0);
});

test("L2: concurrent double DELETE -> loser 404 not_found, exactly one audit, never success", async () => {
  const ctx = await makeEnv();
  const msg = seedMessage(ctx, { status: "reviewed" });
  // Faithfully simulate the winning deleter committing first (row gone +
  // its audit row present) between the loser's prev-read and its batch.
  ctx.db.beforeBatch = (db) => {
    db.messages.splice(db.messages.findIndex((m) => m.id === msg.id), 1);
    db.audit.push({ id: db.nextAuditId++, actor_user_id: 1, action: "message_deleted", target_type: "message", target_id: msg.id, metadata: JSON.stringify({ prev_status: "reviewed" }), created_at: NOW });
  };
  const res = await call(ctx, "DELETE", `/api/admin/messages/${msg.id}`);
  assert.equal(res.status, 404, "loser must not return success");
  assert.equal((await body(res)).error, "not_found");
  assert.equal(ctx.db.messages.length, 0);
  assert.equal(auditOf(ctx, "message_deleted").length, 1, "no duplicate audit from the loser");
});

test("L1: concurrent media purge loser writes no duplicate audit", async () => {
  const ctx = await makeEnv();
  const media = await uploadOk(ctx, jpegBytes(), { filename: "purge-loser.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${media.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === media.id).deleted_at = NOW - 31 * 86400;
  await grantStepUp(ctx);
  ctx.db.beforeBatch = (db) => {
    db.media.splice(db.media.findIndex((m) => m.id === media.id), 1);
    db.audit.push({ id: db.nextAuditId++, actor_user_id: 1, action: "media_purged", target_type: "media", target_id: media.id, metadata: "{}", created_at: NOW });
  };
  const res = await call(ctx, "POST", `/api/admin/media/${media.id}/purge`);
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "conflict");
  assert.equal(auditOf(ctx, "media_purged").length, 1);
});

test("L4: replace validates source before consuming step-up (bad source keeps grant)", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "l4-old.jpg" });
  await setAltOk(ctx, oldMedia.id, "L4 alt");
  const project = await createProjectOk(ctx, { slug: "l4-proj", title: "L4", cover_media_id: oldMedia.id });
  assert.equal((await call(ctx, "POST", `/api/admin/projects/${project.id}/publish`)).status, 200);
  await grantStepUp(ctx);
  const rowsBefore = ctx.db.media.length;
  let res = await replaceSource(ctx, oldMedia.id, "javascript:alert(1)//x.png");
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_source");
  assert.equal(ctx.db.media.length, rowsBefore, "nothing registered for invalid replacement");
  assert.equal(ctx.db.projects[0].cover_media_id, oldMedia.id);
  // Grant unconsumed: the valid published replace succeeds with no re-grant.
  const fresh = await replaceOk(ctx, oldMedia.id, "/images/good.png");
  assert.equal(ctx.db.projects[0].cover_media_id, fresh.id);
});

test("L3: publish racing replace pre-check is caught by the in-batch claim (403, no partial writes)", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "l3-old.jpg" });
  await setAltOk(ctx, oldMedia.id, "L3 alt");
  const project = await createProjectOk(ctx, { slug: "l3-proj", title: "L3", cover_media_id: oldMedia.id });
  // No step-up grant: at pre-check the reference is draft, so none is
  // required — but the publish lands before the batch executes.
  ctx.db.beforeBatch = (db) => { db.projects.find((p) => p.id === project.id).status = "published"; };
  let res = await replaceSource(ctx, oldMedia.id, "/images/l3-new.png");
  assert.equal(res.status, 403, `claim race not caught: ${res.status} ${await res.clone().text()}`);
  assert.equal((await body(res)).error, "step_up_required");
  assert.equal(ctx.db.media.length, 1, "no new media row from the denied claim");
  assert.equal(ctx.db.projects[0].cover_media_id, oldMedia.id, "published reference untouched");
  assert.equal(ctx.db.media[0].deleted_at, null, "old media not soft-deleted");
  assert.equal(auditOf(ctx, "media_replaced").length, 0);
  // With a grant, the same replace now legitimately repoints the published ref.
  await grantStepUp(ctx);
  const fresh = await replaceOk(ctx, oldMedia.id, "/images/l3-new.png");
  assert.equal(ctx.db.projects[0].cover_media_id, fresh.id);
});

test("L5: media purge needs no storage binding (metadata-only purge)", async () => {
  const ctx = await makeEnv();
  assert.equal(ctx.env.MEDIA, undefined, "no storage binding configured at all");
  const media = await uploadOk(ctx, jpegBytes(), { filename: "l5-nobind.jpg" });
  assert.equal((await call(ctx, "DELETE", `/api/admin/media/${media.id}`)).status, 200);
  ctx.db.media.find((m) => m.id === media.id).deleted_at = NOW - 31 * 86400;
  await grantStepUp(ctx);
  // Even a stray MEDIA property in env is ignored: purge touches D1 only.
  ctx.env.MEDIA = { delete: async () => { throw new Error("must not be called"); } };
  const res = await call(ctx, "POST", `/api/admin/media/${media.id}/purge`);
  assert.equal(res.status, 200, `purge failed: ${res.status} ${await res.clone().text()}`);
  assert.equal(ctx.db.media.length, 0);
  assert.equal(auditOf(ctx, "media_purged").length, 1);
  const retry = await call(ctx, "POST", `/api/admin/media/${media.id}/purge`);
  assert.equal(retry.status, 404, "row already gone on retry");
});

test("L5: legacy r2 row purges metadata-only without any storage binding", async () => {
  const ctx = await makeEnv();
  const legacy = {
    id: 700, object_key: "media/44444444-4444-4444-8444-444444444444.jpg",
    display_name: "legacy-old.jpg", content_type: "image/jpeg", size_bytes: 9000,
    alt_text: "Legacy", caption: "", source_kind: "r2", source_url: null,
    created_at: NOW - 40 * 86400, updated_at: NOW - 31 * 86400, deleted_at: NOW - 31 * 86400,
  };
  ctx.db.media.push(legacy);
  await grantStepUp(ctx);
  const res = await call(ctx, "POST", `/api/admin/media/${legacy.id}/purge`);
  assert.equal(res.status, 200, `legacy purge failed: ${res.status} ${await res.clone().text()}`);
  assert.equal(ctx.db.media.some((m) => m.id === legacy.id), false);
  assert.equal(auditOf(ctx, "media_purged").length, 1);
});

test("L6: unused=1 pagination is SQL-bounded (COUNT + LIMIT/OFFSET anti-joins, no id scan)", async () => {
  const ctx = await makeEnv();
  const names = ["u1.jpg", "u2.jpg", "u3.jpg", "u4.jpg", "u5.jpg", "u6.jpg"];
  const uploads = [];
  for (const n of names) uploads.push(await uploadOk(ctx, jpegBytes(), { filename: n }));
  const [a, b, c, d, e, f] = uploads;
  await createProjectOk(ctx, { slug: "l6-proj", title: "L6", cover_media_id: f.id, gallery: [e.id] });
  await createArticleOk(ctx, { cover_media_id: d.id });
  const mark = ctx.db.statements.length;
  const page = async (qs) => {
    const res = await call(ctx, "GET", `/api/admin/media?${qs}`);
    assert.equal(res.status, 200, qs);
    return body(res);
  };
  let data = await page("unused=1&page=1&pageSize=2");
  assert.deepEqual(data.media.map((m) => m.id), [c.id, b.id]);
  assert.equal(data.total, 3);
  data = await page("unused=1&page=2&pageSize=2");
  assert.deepEqual(data.media.map((m) => m.id), [a.id]);
  assert.equal(data.total, 3);
  data = await page("unused=1&page=3&pageSize=2");
  assert.deepEqual(data.media, []);
  assert.equal(data.total, 3);

  const stmts = ctx.db.statements.slice(mark);
  assert.ok(
    stmts.some((s) => s.sql.includes("COUNT(*) AS total FROM media") && s.sql.includes("NOT EXISTS (SELECT 1 FROM projects")),
    "unused total computed in SQL with anti-join",
  );
  assert.ok(
    stmts.some((s) => s.sql.includes("FROM media") && s.sql.includes("NOT EXISTS (SELECT 1 FROM projects") && s.sql.includes("LIMIT ? OFFSET ?")),
    "unused page query is LIMIT/OFFSET bounded in SQL",
  );
  assert.ok(
    !stmts.some((s) => /^SELECT id FROM media/.test(s.sql)),
    "no unbounded SELECT id scan remains",
  );
});

test("L7: restore-vs-purge races both directions -> deterministic 404/409, no spurious audit", async () => {
  // Direction 1: purge wins; restore loses to a gone row.
  {
    const ctx = await makeEnv();
    const project = await createProjectOk(ctx, { slug: "l7-purge-wins", title: "L7A" });
    assert.equal((await call(ctx, "DELETE", `/api/admin/projects/${project.id}`)).status, 200);
    ctx.db.beforeBatch = (db) => {
      db.projects.splice(db.projects.findIndex((p) => p.id === project.id), 1);
      db.audit.push({ id: db.nextAuditId++, actor_user_id: 1, action: "project_purged", target_type: "project", target_id: project.id, metadata: JSON.stringify({ slug: "l7-purge-wins", cover_media_id: null, gallery_media_ids: [] }), created_at: NOW });
    };
    const res = await call(ctx, "POST", `/api/admin/projects/${project.id}/restore`);
    assert.equal(res.status, 404);
    assert.equal((await body(res)).error, "not_found");
    assert.equal(auditOf(ctx, "project_restored").length, 0, "no restored audit for a purged row");
    assert.equal(ctx.db.projects.length, 0);
  }
  // Direction 2: concurrent restore wins; our restore loses cleanly.
  {
    const ctx = await makeEnv();
    const project = await createProjectOk(ctx, { slug: "l7-restore-wins", title: "L7B" });
    assert.equal((await call(ctx, "DELETE", `/api/admin/projects/${project.id}`)).status, 200);
    ctx.db.beforeBatch = (db) => {
      const row = db.projects.find((p) => p.id === project.id);
      row.deleted_at = null;
      row.status = "draft";
    };
    const res = await call(ctx, "POST", `/api/admin/projects/${project.id}/restore`);
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "not_deleted");
    assert.equal(auditOf(ctx, "project_restored").length, 0);
    assert.equal(ctx.db.projects[0].deleted_at, null);
  }
  // Direction 3: restore wins; purge loses (article).
  {
    const ctx = await makeEnv();
    const article = await createArticleOk(ctx, { slug: "l7-purge-loses", title: "L7C" });
    assert.equal((await call(ctx, "DELETE", `/api/admin/articles/${article.id}`)).status, 200);
    await grantStepUp(ctx);
    ctx.db.beforeBatch = (db) => {
      const row = db.articles.find((a) => a.id === article.id);
      row.deleted_at = null;
      row.status = "draft";
    };
    const res = await call(ctx, "POST", `/api/admin/articles/${article.id}/purge`);
    assert.equal(res.status, 409);
    assert.equal((await body(res)).error, "not_soft_deleted");
    assert.equal(auditOf(ctx, "article_purged").length, 0);
    assert.equal(ctx.db.articles.some((a) => a.id === article.id), true);
  }
});

test("I1: message export carries HSTS on JSON and CSV responses", async () => {
  const ctx = await makeEnv();
  seedMessage(ctx);
  for (const format of ["json", "csv"]) {
    const res = await call(ctx, "GET", `/api/admin/export?format=${format}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains", `${format} export HSTS`);
    assert.equal(res.headers.get("cache-control"), "no-store");
    await res.text();
  }
});

test("I2: quoted boundary containing ';' gets the same fail-closed 501 (no parser runs)", async () => {
  const ctx = await makeEnv();
  const res = await upload(ctx, {
    parts: [filePart(jpegBytes())],
    contentType: 'multipart/form-data; boundary="abc;def"',
  });
  assert.equal(res.status, 501);
  assert.equal((await body(res)).error, "upload_not_supported");
  assert.equal(ctx.db.media.length, 0);
});

test("I3: duplicate source on register and replace -> 409 source_taken, original intact", async () => {
  const ctx = await makeEnv();
  const existing = await uploadOk(ctx, jpegBytes(), { filename: "collision-seed.jpg", source: "/images/dup.jpg" });
  const auditsBefore = auditOf(ctx, "media_registered").length;

  // Register: same source again.
  let res = await call(ctx, "POST", "/api/admin/media", { json: { source: "/images/dup.jpg" } });
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "source_taken");
  assert.equal(ctx.db.media.length, 1);
  assert.equal(auditOf(ctx, "media_registered").length, auditsBefore);

  // Replace: point another row at the already-registered source.
  const other = await uploadOk(ctx, jpegBytes(), { filename: "other.jpg", source: "/images/other.jpg" });
  const project = await createProjectOk(ctx, { slug: "i3-proj", title: "I3", cover_media_id: other.id });
  res = await replaceSource(ctx, other.id, "/images/dup.jpg");
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "source_taken");
  assert.equal(ctx.db.projects.find((p) => p.id === project.id).cover_media_id, other.id, "refs untouched");
  assert.equal(ctx.db.media.find((m) => m.id === other.id).deleted_at, null);
  assert.equal(ctx.db.media.find((m) => m.id === existing.id).deleted_at, null, "victim row intact");
  assert.equal(auditOf(ctx, "media_replaced").length, 0);
});

// ------------------------------------------------------------ complete remediation regressions
// Added for the post-audit remediation mission (orphan/R2-put tests were
// rewritten for the R2-free register/replace model): source-collision
// victim preservation, the L3 replace-audit guard
// under a same-second concurrent soft-delete, conditional site-content
// saves, conditional project PATCH under a racing edit, and SQL-bounded
// media reference loading.

test("orphans: endpoints removed — GET/DELETE /api/admin/media/orphans fail closed 404", async () => {
  const ctx = await makeEnv();
  const kept = await uploadOk(ctx, jpegBytes(), { filename: "kept.jpg" });
  const auditsBefore = ctx.db.audit.length;

  let res = await call(ctx, "GET", "/api/admin/media/orphans");
  assert.equal(res.status, 404);
  assert.deepEqual(await body(res), { error: "not_found" });

  await grantStepUp(ctx);
  res = await call(ctx, "DELETE", "/api/admin/media/orphans", { json: { object_key: kept.object_key } });
  assert.equal(res.status, 404);
  assert.equal(ctx.db.media.length, 1, "referenced row untouched");
  assert.equal(ctx.db.media[0].deleted_at, null);
  assert.equal(ctx.db.audit.length, auditsBefore, "no orphan audit exists anymore");
});

test("conditional-create: replace onto an already-registered source preserves the victim row", async () => {
  const ctx = await makeEnv();
  const victim = await uploadOk(ctx, jpegBytes(), { filename: "victim.jpg", source: "/images/victim.jpg" });
  const target = await uploadOk(ctx, jpegBytes(), { filename: "target.jpg", source: "/images/target.jpg" });
  const project = await createProjectOk(ctx, { slug: "cc-proj", title: "CC", cover_media_id: target.id });

  const res = await replaceSource(ctx, target.id, "/images/victim.jpg");
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "source_taken");
  const victimRow = ctx.db.media.find((m) => m.id === victim.id);
  assert.equal(victimRow.deleted_at, null, "victim never soft-deleted by a refused replace");
  assert.equal(victimRow.object_key, "/images/victim.jpg");
  assert.equal(ctx.db.projects.find((p) => p.id === project.id).cover_media_id, target.id);
  assert.equal(ctx.db.media.find((m) => m.id === target.id).deleted_at, null);
  assert.equal(auditOf(ctx, "media_replaced").length, 0);
  assert.equal(ctx.db.media.length, 2);
});

test("replace race (L3 regression): concurrent soft-delete after claim yields no spurious audit and no 201", async () => {
  const ctx = await makeEnv();
  const oldMedia = await uploadOk(ctx, jpegBytes(), { filename: "race-old.jpg" });
  // Simulate the winning concurrent soft-delete landing between the
  // replace claim and the batch: the row is deleted with its OWN updated_at
  // (not the claim marker). The marker-guarded audit must not fire.
  ctx.db.beforeBatch = (db) => {
    const row = db.media.find((m) => m.id === oldMedia.id);
    row.deleted_at = NOW;
    row.updated_at = NOW + 0.5;
  };
  const res = await replaceSource(ctx, oldMedia.id, "/images/race-new.jpg");
  // The conditional insert guard (old row still live at the claim marker)
  // loses first here, so the honest outcome is 404 for the superseded-deleted
  // record — still no success response and no spurious audit.
  assert.equal(res.status, 404, `expected loud failure, got ${res.status}`);
  assert.equal((await body(res)).error, "not_found");
  assert.equal(auditOf(ctx, "media_replaced").length, 0, "no spurious media_replaced audit");
  const row = ctx.db.media.find((m) => m.id === oldMedia.id);
  assert.equal(row.deleted_at, NOW, "concurrent winner's delete intact");
  assert.equal(row.updated_at, NOW + 0.5, "concurrent winner's updated_at intact (not marker-restored)");
});

test("site-content: stale expected_updated_at -> 409, no overwrite, no extra audit", async () => {
  const ctx = await makeEnv();
  let res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", {
    json: { value: "Version one", expected_updated_at: null },
  });
  assert.equal(res.status, 200);
  const v1 = (await body(res)).entry.updated_at;
  assert.ok(Number.isSafeInteger(v1) && v1 > 0);
  assert.equal(auditOf(ctx, "site_content_updated").length, 1);

  // Stale create-only retry (another editor saved first): refused.
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", {
    json: { value: "Stale overwrite", expected_updated_at: null },
  });
  assert.equal(res.status, 409);
  assert.equal((await body(res)).error, "conflict");
  assert.equal(ctx.db.siteContent.find((r) => r.key === "hero_heading").value, "Version one", "value not overwritten");
  assert.equal(auditOf(ctx, "site_content_updated").length, 1, "no audit for the refused save");

  // Missing version token entirely: validation error, not a silent upsert.
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", { json: { value: "No token" } });
  assert.equal(res.status, 400);
  assert.equal((await body(res)).error, "invalid_fields");

  // Current version: succeeds and bumps the version.
  res = await call(ctx, "PATCH", "/api/admin/site-content/hero_heading", {
    json: { value: "Version two", expected_updated_at: v1 },
  });
  assert.equal(res.status, 200);
  assert.equal(ctx.db.siteContent.find((r) => r.key === "hero_heading").value, "Version two");
  assert.equal(auditOf(ctx, "site_content_updated").length, 2);
});

test("project PATCH race: concurrent edit between read and commit -> 409, no audit, winner intact", async () => {
  const ctx = await makeEnv();
  const project = await createProjectOk(ctx, { slug: "patch-race", title: "Original" });
  ctx.db.beforeBatch = (db) => {
    const row = db.projects.find((p) => p.id === project.id);
    row.title = "Winner";
    row.updated_at = NOW + 0.25;
  };
  const res = await call(ctx, "PATCH", `/api/admin/projects/${project.id}`, { json: { title: "Loser" } });
  assert.equal(res.status, 409, `expected conflict, got ${res.status} ${await res.clone().text()}`);
  assert.equal((await body(res)).error, "conflict");
  const row = ctx.db.projects.find((p) => p.id === project.id);
  assert.equal(row.title, "Winner", "concurrent winner's value intact");
  assert.equal(row.updated_at, NOW + 0.25, "loser did not marker-restore over the winner");
  assert.equal(auditOf(ctx, "project_updated").length, 0, "no audit for the lost race");
});

test("media list: reference loading is SQL-bounded to the page ids", async () => {
  const ctx = await makeEnv();
  const m1 = await uploadOk(ctx, jpegBytes(), { filename: "bounded-1.jpg" });
  const m2 = await uploadOk(ctx, jpegBytes(), { filename: "bounded-2.jpg" });
  await createProjectOk(ctx, { slug: "bounded-proj", title: "Bounded", cover_media_id: m1.id });

  const mark = ctx.db.statements.length;
  const res = await call(ctx, "GET", "/api/admin/media");
  assert.equal(res.status, 200);
  const data = await body(res);
  assert.equal(data.media.find((m) => m.id === m1.id).referenced_by, "draft");
  assert.equal(data.media.find((m) => m.id === m2.id).referenced_by, "none");

  const stmts = ctx.db.statements.slice(mark);
  const refQuery = stmts.find((st) => st.sql.includes("FROM projects") && st.sql.includes("json_each(projects.gallery)"));
  assert.ok(refQuery, "scoped project reference query issued");
  assert.ok(refQuery.sql.includes("cover_media_id IN ("), "reference query filters cover ids in SQL");
  assert.ok(
    refQuery.params.length <= 2 * data.media.length,
    `reference binds (${refQuery.params.length}) bounded by page ids (${data.media.length})`,
  );
});
