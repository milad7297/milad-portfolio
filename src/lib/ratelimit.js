// Atomic D1-backed fixed-window rate limiting.
// Each increment is a single UPSERT ... RETURNING statement, so concurrent
// requests cannot lose counts (no read-modify-write in JS). Identifiers are
// HMAC-hashed with a server secret before storage; raw IPs are never stored.

import { ApiError, getClientIp } from "./http.js";
import { configInt, nowSeconds } from "./util.js";

async function hmacB64u(env, value) {
  // IP_HASH_SECRET is required explicitly (no fallback chain); missing
  // configuration fails closed with config_error below.
  const secret = env?.IP_HASH_SECRET;
  if (!secret) throw new ApiError(500, "config_error");
  const keyBytes = new TextEncoder().encode(String(secret));
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  // Reuse the shared base64url encoder via a tiny local conversion.
  const bytes = new Uint8Array(signature);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function consumeRateLimit(db, env, { scope, identifier, windowSeconds, limit }) {
  const now = nowSeconds();
  const windowIndex = Math.floor(now / windowSeconds);
  const hashed = await hmacB64u(env, String(identifier));
  const bucket = `${scope}:${hashed}:${windowIndex}`;
  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket, count, expires_at) VALUES (?, 1, ?)
       ON CONFLICT(bucket) DO UPDATE SET count = count + 1
       RETURNING count`,
    )
    .bind(bucket, now + windowSeconds)
    .first();
  const count = row?.count ?? 0;
  if (count === 1) {
    // A brand-new bucket is a cheap, infrequent moment to prune expired
    // buckets so rate_limits cannot grow without bound.
    await cleanupRateLimits(db);
  }
  if (count > limit) {
    throw new ApiError(429, "rate_limited", {
      retryAfter: Math.max(1, (windowIndex + 1) * windowSeconds - now),
    });
  }
  return count;
}

export function clientIpIdentifier(request) {
  return getClientIp(request);
}

export async function consumeIpRateLimit(db, env, request, { scope, windowSeconds, limit }) {
  return consumeRateLimit(db, env, {
    scope,
    identifier: clientIpIdentifier(request),
    windowSeconds,
    limit,
  });
}

export async function consumeGlobalRateLimit(db, env, { scope, windowSeconds, limit }) {
  return consumeRateLimit(db, env, {
    scope: `${scope}_global`,
    identifier: "global",
    windowSeconds,
    limit,
  });
}

export function limitFromEnv(env, name, fallback) {
  return configInt(env, name, fallback, { min: 1, max: 1000000 });
}

export async function cleanupRateLimits(db) {
  try {
    await db.prepare("DELETE FROM rate_limits WHERE expires_at < ?").bind(nowSeconds() - 3600).run();
  } catch {
    // Best-effort housekeeping only.
  }
}


