// Shared small utilities. No dependencies; Workers + Node compatible.

export function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function b64uEncode(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

const B64U_RE = /^[A-Za-z0-9_-]*$/;

export function b64uDecode(value) {
  if (typeof value !== "string" || !B64U_RE.test(value) || value.length % 4 === 1) {
    throw new Error("invalid base64url");
  }
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomB64u(length = 32) {
  return b64uEncode(randomBytes(length));
}

export async function sha256Bytes(data) {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256B64u(data) {
  return b64uEncode(await sha256Bytes(data));
}

export function timingSafeEqual(a, b) {
  const left = a instanceof Uint8Array ? a : new TextEncoder().encode(String(a));
  const right = b instanceof Uint8Array ? b : new TextEncoder().encode(String(b));
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

export function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function truncateUtf8(text, maxBytes) {
  const encoded = new TextEncoder().encode(text);
  if (encoded.length <= maxBytes) return text;
  let end = maxBytes;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  while (end > 0) {
    try {
      return decoder.decode(encoded.slice(0, end));
    } catch {
      end -= 1;
    }
  }
  return "";
}

export function escapeLike(text) {
  return text.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

export function parsePositiveInt(value, fallback = null) {
  if (value === null || value === undefined || value === "") return fallback;
  if (!/^\d+$/.test(String(value))) return null;
  const num = Number(value);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

export function configInt(env, name, fallback, { min = null, max = null } = {}) {
  const raw = env?.[name];
  if (raw === undefined || raw === null || raw === "") return fallback;
  const num = Number(raw);
  if (!Number.isInteger(num)) return fallback;
  if (min !== null && num < min) return fallback;
  if (max !== null && num > max) return fallback;
  return num;
}
