// Public contact intake: strict validation, honeypot, atomic rate limiting,
// parameterized INSERT. Message contents are never logged.

import { assertSameOrigin, jsonResponse, readJsonBody, ApiError } from "./http.js";
import { consumeGlobalRateLimit, consumeIpRateLimit, limitFromEnv } from "./ratelimit.js";
import { validateContact } from "./validation.js";
import { nowSeconds } from "./util.js";

export async function handleContact(request, env) {
  assertSameOrigin(request, env);
  if (!env?.DB) throw new ApiError(500, "config_error");
  const body = await readJsonBody(request, { maxBytes: 16384 });

  // Honeypot: bots that fill the invisible field are silently dropped.
  if (typeof body.website === "string" && body.website.trim().length > 0) {
    console.error("event=contact_honeypot_drop code=dropped");
    return jsonResponse(201, { ok: true });
  }
  if (body.website !== undefined && typeof body.website !== "string") {
    throw new ApiError(400, "validation_failed", { fields: { website: "invalid" } });
  }

  await consumeIpRateLimit(env.DB, env, request, {
    scope: "contact",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "CONTACT_IP_LIMIT", 5),
  });
  await consumeGlobalRateLimit(env.DB, env, {
    scope: "contact",
    windowSeconds: 86400,
    limit: limitFromEnv(env, "CONTACT_GLOBAL_LIMIT", 100),
  });

  const validation = validateContact(body);
  if (!validation.ok) {
    throw new ApiError(400, "validation_failed", { fields: validation.fields });
  }

  const now = nowSeconds();
  const { name, email, topic, message } = validation.value;
  await env.DB
    .prepare(
      `INSERT INTO messages (name, email, topic, message, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'new', ?, ?)`,
    )
    .bind(name, email, topic, message, now, now)
    .run();

  console.error("event=contact_received code=stored");
  return jsonResponse(201, { ok: true });
}
