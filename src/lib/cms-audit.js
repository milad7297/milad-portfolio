// Single writer for cms_audit_log rows (Phase 3).
// Every CMS mutation and its audit insert are committed in one D1 batch()
// via commitWithAudit(), so they succeed together or not at all (fail-closed:
// a failed audit insert rolls the mutation back — never a silent unaudited
// success). Callers build `metadata` exclusively from allowlisted literals
// (ids, statuses, field names, counts, lengths) — never content, titles,
// bodies, emails, tokens, or secrets.

import { nowSeconds } from "./util.js";

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function cmsAuditStatement(
  db,
  { actorUserId, action, targetType, targetId = null, metadata = {}, targetIdFromLastInsert = false },
) {
  if (!isPlainObject(metadata)) throw new TypeError("cms audit metadata must be a plain object");
  // targetIdFromLastInsert is for *_created events: the batch executes the
  // mutation insert first on the same connection, so last_insert_rowid()
  // is the new row id — keeping mutation+audit atomic with a correct target.
  const targetExpr = targetIdFromLastInsert ? "last_insert_rowid()" : "?";
  const binds = [actorUserId ?? null, action, targetType];
  if (!targetIdFromLastInsert) binds.push(targetId);
  binds.push(JSON.stringify(metadata), nowSeconds());
  return db
    .prepare(
      `INSERT INTO cms_audit_log (actor_user_id, action, target_type, target_id, metadata, created_at)
       VALUES (?, ?, ?, ${targetExpr}, ?, ?)`,
    )
    .bind(...binds);
}

// Commit a mutation together with its audit row atomically. Any failure
// rejects the whole batch (D1 batch semantics); callers must not catch and
// continue — the request fails instead of succeeding unaudited.
export async function commitWithAudit(db, mutationStatement, auditStatement) {
  return db.batch([mutationStatement, auditStatement]);
}

// Conditional variant for state-guarded mutations (final hardening F2):
// the audit row is inserted only if `conditionSql` holds at audit-insert
// time within the same batch — i.e. only when the preceding conditional
// UPDATE/DELETE actually applied (changes = 1). If the guard predicate
// stopped the mutation (concurrent state change), both statements apply
// zero changes, so no unaudited mutation and no spurious audit row can
// commit. `conditionSql` is a trusted internal fragment (e.g.
// "EXISTS (SELECT 1 FROM media WHERE id = ? AND updated_at = ?)"); all
// values are bound parameters via `conditionBinds`. Callers must still
// inspect both statements' change counts and map a zero-change batch to a
// deterministic error by reloading current state.
export function cmsConditionalAuditStatement(
  db,
  { actorUserId, action, targetType, targetId = null, metadata = {}, conditionSql, conditionBinds = [] },
) {
  if (!isPlainObject(metadata)) throw new TypeError("cms audit metadata must be a plain object");
  if (typeof conditionSql !== "string" || conditionSql.trim() === "") {
    throw new TypeError("cms conditional audit requires a conditionSql fragment");
  }
  const binds = [actorUserId ?? null, action, targetType, targetId, JSON.stringify(metadata), nowSeconds(), ...conditionBinds];
  return db
    .prepare(
      `INSERT INTO cms_audit_log (actor_user_id, action, target_type, target_id, metadata, created_at)
       SELECT ?, ?, ?, ?, ?, ? WHERE ${conditionSql}`,
    )
    .bind(...binds);
}
