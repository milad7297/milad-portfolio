// Server-side validation for public contact submissions and admin labels.
// The browser does UX validation only; these rules are authoritative.

export const CONTACT_TOPICS = [
  "Full-stack development",
  "Web security",
  "Network security",
  "Web & network penetration testing",
  "Cybersecurity research",
  "Other",
];

export const MESSAGE_STATUSES = ["new", "reviewed", "replied", "archived"];

const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function codePointLength(text) {
  return [...text].length;
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validateContact(input) {
  const fields = {};
  if (!isPlainObject(input)) {
    return { ok: false, fields: { body: "invalid" } };
  }

  const name = typeof input.name === "string" ? input.name.trim() : "";
  if (
    typeof input.name !== "string" ||
    codePointLength(name) < 1 ||
    codePointLength(name) > 120 ||
    CONTROL_RE.test(name)
  ) {
    fields.name = "invalid";
  }

  const email = typeof input.email === "string" ? input.email.trim() : "";
  if (
    typeof input.email !== "string" ||
    email.length < 3 ||
    email.length > 254 ||
    email.split("@")[0].length > 64 ||
    !EMAIL_RE.test(email) ||
    CONTROL_RE.test(email)
  ) {
    fields.email = "invalid";
  }

  const topic = typeof input.topic === "string" ? input.topic : "";
  if (!CONTACT_TOPICS.includes(topic)) {
    fields.topic = "invalid";
  }

  const message = typeof input.message === "string" ? input.message.trim() : "";
  if (
    typeof input.message !== "string" ||
    codePointLength(message) < 1 ||
    codePointLength(message) > 4000 ||
    CONTROL_RE.test(message)
  ) {
    fields.message = "invalid";
  }

  if (Object.keys(fields).length > 0) return { ok: false, fields };
  return { ok: true, value: { name, email, topic, message } };
}

export function validateStatus(status) {
  return MESSAGE_STATUSES.includes(status);
}

// Returns a cleaned label string, "" for empty, or null when invalid.
export function validateLabel(value, { max = 80, fallback = "" } = {}) {
  if (value === undefined || value === null || value === "") return fallback;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (codePointLength(trimmed) > max) return null;
  if (/[\u0000-\u001F\u007F]/.test(trimmed)) return null;
  return trimmed;
}
