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
// continue — the request fails instead of succeeding unaudited. Accepts two
// statements (mutation + audit) or three (mutation + conditional audit +
// marker-restore; see the conditional-audit note below).
export async function commitWithAudit(db, ...statements) {
  return db.batch(statements);
}

// Per-batch discrimination marker for conditional UPDATEs (audit
// remediation L1). Timestamps are whole seconds, so a post-state predicate
// such as `updated_at = now AND <new values>` cannot distinguish "our
// UPDATE in this batch applied" from "a concurrent writer already applied
// the identical values in the same second" — identical post-states are
// indistinguishable, and a post-state-only audit condition would then
// insert a spurious audit row for the loser. Instead, the mutation sets
// `updated_at` to this unique fractional marker, the conditional audit
// requires `updated_at = marker`, and a third statement in the same batch
// restores `updated_at` to whole seconds (guarded by the marker, so it
// only ever touches the row our own mutation won). The marker is never
// visible outside the batch: either the whole batch commits (marker
// already restored) or it changes nothing. Markers are bound parameters
// compared by exact value, so no connection-local state (changes() etc.)
// is relied upon.
export function cmsAuditMarkerTimestamp(now) {
  const rand = new Uint32Array(1);
  crypto.getRandomValues(rand);
  return now + ((rand[0] % 900000) + 1000) / 1000000;
}

// Conditional variant for state-guarded mutations (final hardening F2,
// remediation L1/L2): the audit row is inserted only if `conditionSql`
// holds at audit-insert time within the same batch. The condition must
// *uniquely identify this batch's own mutation* — a plain post-state
// match is not enough, because a concurrent writer that reached the
// identical post-state in the same second would satisfy it too and the
// loser would emit a spurious/duplicate audit row. Two discrimination
// mechanisms are in use, both relying only on sequential visibility
// within the batch (the same assumption last_insert_rowid() auditing
// already makes):
//   - conditional UPDATEs: the mutation writes a per-batch fractional
//     `updated_at` marker (cmsAuditMarkerTimestamp) and the condition
//     requires `updated_at = <marker>`; a trailing statement restores
//     whole seconds. A same-second identical loser never wrote the
//     winner's marker, so its audit inserts zero rows.
//   - conditional DELETEs (purges, message delete): the condition
//     requires the target row gone AND no prior audit row for the same
//     action/target. Target ids are AUTOINCREMENT and never reused, so
//     exactly one deleter can ever satisfy it — the winner — while a
//     concurrent loser (row already gone, winner's audit present)
//     inserts nothing and is mapped to a deterministic failure.
// If the guard predicate stopped the mutation, every statement applies
// zero changes, so no unaudited mutation and no spurious audit row can
// commit. `conditionSql` is a trusted internal fragment; all values are
// bound parameters via `conditionBinds`. Callers must still inspect
// every statement's change counts and map a zero-change batch to a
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
