// HTTP helpers: JSON responses, strict body reading, origin/CSRF plumbing.

export class ApiError extends Error {
  constructor(status, code, extra = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};

export function jsonResponse(status, payload, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { ...JSON_HEADERS, ...headers },
  });
}

export function errorResponse(error) {
  if (error instanceof ApiError) {
    const headers = {};
    if (error.extra && Number.isInteger(error.extra.retryAfter)) {
      headers["retry-after"] = String(error.extra.retryAfter);
    }
    return jsonResponse(error.status, { error: error.code, ...error.extra }, headers);
  }
  // Never leak internals (SQL, stacks, message contents) to clients or logs.
  console.error("event=worker_error code=internal_error");
  return jsonResponse(500, { error: "internal_error" });
}

export function requireJsonContentType(request) {
  const header = request.headers.get("content-type") || "";
  const mediaType = header.split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    throw new ApiError(415, "unsupported_media_type");
  }
}

export async function readJsonBody(request, { maxBytes = 16384 } = {}) {
  requireJsonContentType(request);
  const declared = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new ApiError(413, "payload_too_large");
  }
  if (!request.body) throw new ApiError(400, "invalid_json");

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* ignore */ }
      throw new ApiError(413, "payload_too_large");
    }
    chunks.push(value);
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(merged));
  } catch {
    throw new ApiError(400, "invalid_json");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ApiError(400, "invalid_json");
  }
  return parsed;
}

export function assertSameOrigin(request, env) {
  const expected = env?.ORIGIN;
  if (!expected) throw new ApiError(500, "config_error");
  const origin = request.headers.get("origin");
  if (!origin || origin !== expected) {
    throw new ApiError(403, "origin_invalid");
  }
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    throw new ApiError(403, "origin_invalid");
  }
}

export function parseCookies(request) {
  const header = request.headers.get("cookie") || "";
  const cookies = new Map();
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    cookies.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return cookies;
}

export function getClientIp(request) {
  // Cloudflare sets CF-Connecting-IP at the edge; never trust forwarded headers here.
  return request.headers.get("cf-connecting-ip") || "unknown-local";
}
