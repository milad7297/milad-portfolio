// Sessions, challenges, CSRF, step-up, bootstrap-secret check, and audit events.
// Tokens are opaque CSPRNG values; only SHA-256 hashes are stored in D1.

import { ApiError, parseCookies } from "./http.js";
import {
  b64uDecode,
  b64uEncode,
  configInt,
  nowSeconds,
  randomBytes,
  sha256B64u,
  sha256Bytes,
  timingSafeEqual,
} from "./util.js";

export const FULL_COOKIE = "__Host-mb_admin_session";
export const RECOVERY_COOKIE = "__Host-mb_recovery";

export function sessionTtlSeconds(env) {
  return configInt(env, "SESSION_TTL_SECONDS", 12 * 60 * 60, { min: 300, max: 7 * 24 * 60 * 60 });
}

export function recoveryTtlSeconds(env) {
  return configInt(env, "RECOVERY_SESSION_TTL_SECONDS", 15 * 60, { min: 60, max: 60 * 60 });
}

export function challengeTtlSeconds(env) {
  return configInt(env, "WEBAUTHN_CHALLENGE_TTL_SECONDS", 300, { min: 30, max: 900 });
}

export async function audit(db, eventType, { userId = null, credentialId = null } = {}) {
  try {
    await db
      .prepare("INSERT INTO security_events (event_type, user_id, credential_id, created_at) VALUES (?, ?, ?, ?)")
      .bind(eventType, userId, credentialId, nowSeconds())
      .run();
  } catch {
    console.error("event=audit_write_failed code=audit_failed");
  }
}

export async function issueChallenge(db, env, { purpose, userId = null, pendingUserHandle = null, sessionTokenHash = null }) {
  const now = nowSeconds();
  try {
    await db.prepare("DELETE FROM auth_challenges WHERE expires_at < ?").bind(now - 3600).run();
  } catch {
    // Best-effort cleanup.
  }
  const raw = randomBytes(32);
  const hash = await sha256B64u(raw);
  const expiresAt = now + challengeTtlSeconds(env);
  await db
    .prepare(
      `INSERT INTO auth_challenges
         (challenge_hash, purpose, user_id, pending_user_handle, session_token_hash, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(hash, purpose, userId, pendingUserHandle, sessionTokenHash, now, expiresAt)
    .run();
  return { challenge: b64uEncode(raw), expiresAt };
}

// Atomically claim (consume) a challenge. Returns the row only for the first caller.
export async function claimChallenge(db, challengeB64u, purpose, { userId, sessionTokenHash } = {}) {
  let raw;
  try {
    raw = b64uDecode(challengeB64u);
  } catch {
    return null;
  }
  if (raw.length !== 32) return null;
  const hash = await sha256B64u(raw);
  const now = nowSeconds();
  // Binding predicates are part of the atomic claim itself: a challenge bound
  // to another user/session is neither returned nor consumed.
  let sql = `UPDATE auth_challenges SET consumed_at = ?
             WHERE challenge_hash = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?`;
  const binds = [now, hash, purpose, now];
  if (userId !== undefined) {
    sql += " AND user_id = ?";
    binds.push(userId);
  }
  if (sessionTokenHash !== undefined) {
    sql += " AND session_token_hash = ?";
    binds.push(sessionTokenHash);
  }
  sql += ` RETURNING challenge_hash, purpose, user_id, pending_user_handle, session_token_hash, expires_at`;
  const row = await db.prepare(sql).bind(...binds).first();
  if (!row) return null;
  return row;
}

// CSRF tokens are derived (not random) so /api/admin/me can re-issue the
// current token after a page reload: token = HMAC(secret, "csrf-v1:"+sessionTokenHash).
// The stored csrf_hash is SHA-256 of that derived token.
export async function deriveCsrfToken(env, sessionTokenHash) {
  // SESSION_SECRET is required explicitly (no fallback chain): coupling CSRF
  // derivation to the bootstrap/IP secrets would silently break when the
  // bootstrap secret is deleted after setup, as documented.
  const secret = env?.SESSION_SECRET;
  if (!secret) throw new ApiError(500, "config_error");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`csrf-v1:${sessionTokenHash}`),
  );
  const raw = new Uint8Array(signature);
  return { token: b64uEncode(raw), raw, hash: await sha256B64u(raw) };
}

export async function createSession(db, env, { userId, credentialId = null, kind = "full" }) {
  const now = nowSeconds();
  const ttl = kind === "recovery" ? recoveryTtlSeconds(env) : sessionTtlSeconds(env);
  const tokenRaw = randomBytes(32);
  const tokenHash = await sha256B64u(tokenRaw);
  const derived = await deriveCsrfToken(env, tokenHash);
  const csrfHash = derived.hash;
  const expiresAt = now + ttl;
  await db
    .prepare(
      `INSERT INTO sessions (token_hash, kind, user_id, credential_id, csrf_hash, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(tokenHash, kind, userId, credentialId, csrfHash, now, expiresAt)
    .run();
  return {
    token: b64uEncode(tokenRaw),
    tokenHash,
    csrfToken: derived.token,
    expiresAt,
    kind,
  };
}

export function cookieHeader(name, value, maxAgeSeconds) {
  return `${name}=${value}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`;
}

export function clearCookieHeader(name) {
  return `${name}=; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

export async function getSession(request, env, kind) {
  const cookieName = kind === "recovery" ? RECOVERY_COOKIE : FULL_COOKIE;
  const token = parseCookies(request).get(cookieName);
  if (!token) return null;
  let tokenBytes;
  try {
    tokenBytes = b64uDecode(token);
  } catch {
    return null;
  }
  if (tokenBytes.length !== 32) return null;
  const tokenHash = await sha256B64u(tokenBytes);
  const now = nowSeconds();
  const row = await env.DB
    .prepare(
      `SELECT s.token_hash, s.kind, s.user_id, s.credential_id, s.csrf_hash,
              s.step_up_verified_at, s.created_at, s.expires_at,
              u.user_handle, u.display_name, u.disabled_at
       FROM sessions s JOIN admin_users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.kind = ? AND s.revoked_at IS NULL AND s.expires_at > ?`,
    )
    .bind(tokenHash, kind, now)
    .first();
  if (!row || row.disabled_at !== null) return null;
  return row;
}

export async function requireSession(request, env, kind = "full") {
  const session = await getSession(request, env, kind);
  if (!session) throw new ApiError(401, "unauthorized");
  return session;
}

export async function validateCsrf(request, session, env = null) {
  const presented = request.headers.get("x-csrf-token");
  if (!presented) throw new ApiError(403, "csrf_invalid");
  let bytes;
  try {
    bytes = b64uDecode(presented);
  } catch {
    throw new ApiError(403, "csrf_invalid");
  }
  if (bytes.length !== 32) throw new ApiError(403, "csrf_invalid");
  const presentedHash = await sha256B64u(bytes);
  if (timingSafeEqual(presentedHash, session.csrf_hash)) return;
  // Accept the currently-derived token as well (handles secret rotation:
  // /api/admin/me re-issues the derived token and refreshes csrf_hash).
  if (env) {
    try {
      const derived = await deriveCsrfToken(env, session.token_hash);
      if (timingSafeEqual(bytes, derived.raw)) return;
    } catch {
      // Fall through to rejection.
    }
  }
  throw new ApiError(403, "csrf_invalid");
}

export async function currentCsrfToken(db, env, session) {
  const derived = await deriveCsrfToken(env, session.token_hash);
  if (derived.hash !== session.csrf_hash) {
    try {
      await db
        .prepare("UPDATE sessions SET csrf_hash = ? WHERE token_hash = ?")
        .bind(derived.hash, session.token_hash)
        .run();
    } catch {
      // Validation also accepts the derived token directly.
    }
  }
  return derived.token;
}

export async function requireFullSession(request, env, { csrf = false } = {}) {
  const session = await requireSession(request, env, "full");
  if (csrf) await validateCsrf(request, session, env);
  return session;
}

export async function requireRecoverySession(request, env, { csrf = false } = {}) {
  const session = await requireSession(request, env, "recovery");
  if (csrf) await validateCsrf(request, session, env);
  return session;
}

export async function markStepUpVerified(db, session) {
  await db
    .prepare("UPDATE sessions SET step_up_verified_at = ? WHERE token_hash = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), session.token_hash)
    .run();
}

// Consume a fresh (<=5 min) step-up marker. Exactly one sensitive action per step-up.
export async function consumeStepUp(db, session) {
  const now = nowSeconds();
  const row = await db
    .prepare(
      `UPDATE sessions SET step_up_verified_at = NULL
       WHERE token_hash = ? AND step_up_verified_at IS NOT NULL AND step_up_verified_at >= ?
       RETURNING token_hash`,
    )
    .bind(session.token_hash, now - 300)
    .first();
  if (!row) throw new ApiError(403, "step_up_required");
}

export async function revokeSessionByHash(db, tokenHash) {
  await db
    .prepare("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), tokenHash)
    .run();
}

export async function revokeAllSessions(db, userId) {
  await db
    .prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), userId)
    .run();
}

export async function getInitialized(db) {
  const row = await db
    .prepare(
      `SELECT
         (SELECT COUNT(*) FROM admin_users WHERE disabled_at IS NULL) AS users,
         (SELECT COUNT(*) FROM passkey_credentials WHERE revoked_at IS NULL) AS credentials`,
    )
    .first();
  return (row?.users ?? 0) > 0 && (row?.credentials ?? 0) > 0;
}

export async function bootstrapSecretValid(request, env) {
  const presented = request.headers.get("x-bootstrap-secret");
  const expected = env?.BOOTSTRAP_SECRET;
  if (!presented || !expected) return false;
  const [presentedHash, expectedHash] = await Promise.all([
    sha256Bytes(new TextEncoder().encode(presented)),
    sha256Bytes(new TextEncoder().encode(String(expected))),
  ]);
  return timingSafeEqual(presentedHash, expectedHash);
}
