// Integration checks against a locally running Worker (wrangler dev).
// Prerequisites:
//   1. Copy .dev.vars.example to .dev.vars, generate local secrets, and keep
//      ORIGIN=http://localhost:8787 (the Origin sent must equal BASE_URL's origin exactly)
//   2. Apply the local migration: npm run db:migrate:local:staging
//   3. Start: npx wrangler dev --local --config wrangler.staging.jsonc --port 8787
//      (Use the staging config locally: the production config's custom-domain
//       route makes workerd rewrite the local Host/Origin to milad.xyz.ci.)
//   4. Run: BASE_URL=http://localhost:8787 npm run test:integration
// Note: the "valid contact" check inserts one row into the LOCAL database.

const BASE = process.env.BASE_URL || "http://127.0.0.1:8787";

let failures = 0;
function check(name, condition, detail = "") {
  if (condition) {
    console.log(`ok   ${name}`);
  } else {
    failures += 1;
    console.log(`FAIL ${name} ${detail}`);
  }
}

async function req(method, path, { body = null, headers = {}, rawBody = null } = {}) {
  const init = {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: rawBody !== null ? rawBody : body !== null ? JSON.stringify(body) : undefined,
  };
  const response = await fetch(`${BASE}${path}`, init);
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON */ }
  return { status: response.status, json, text, headers: response.headers };
}

const sameOrigin = { origin: BASE };
const valid = {
  name: "Integration Tester",
  email: "integration@example.com",
  topic: "Web security",
  message: "Integration check message.",
  website: "",
};

const health = await req("GET", "/api/health");
check("GET /api/health -> 200 ok", health.status === 200 && health.json?.ok === true);

const status = await req("GET", "/api/public/status");
check("GET /api/public/status shape", status.status === 200 && typeof status.json?.initialized === "boolean", status.text);

const created = await req("POST", "/api/contact", { body: valid, headers: sameOrigin });
check("POST /api/contact valid -> 201", created.status === 201, created.text);

const badEmail = await req("POST", "/api/contact", {
  body: { ...valid, email: "not-an-email" },
  headers: sameOrigin,
});
check("POST /api/contact bad email -> 400 fields.email", badEmail.status === 400 && badEmail.json?.fields?.email === "invalid", badEmail.text);

const honeypot = await req("POST", "/api/contact", {
  body: { ...valid, website: "https://spam.example", message: "spam" },
  headers: sameOrigin,
});
check("POST /api/contact honeypot -> 201 (silently dropped)", honeypot.status === 201, honeypot.text);

const crossOrigin = await req("POST", "/api/contact", {
  body: valid,
  headers: { origin: "https://evil.example" },
});
check("POST /api/contact cross-origin -> 403", crossOrigin.status === 403, crossOrigin.text);

const badJson = await req("POST", "/api/contact", { headers: sameOrigin, rawBody: "{broken" });
check("POST /api/contact malformed JSON -> 400", badJson.status === 400, badJson.text);

const unauthList = await req("GET", "/api/admin/messages");
check("GET /api/admin/messages without session -> 401", unauthList.status === 401, unauthList.text);

const noBootstrap = await req("POST", "/api/admin/register/options", {
  body: { displayName: "Admin" },
  headers: sameOrigin,
});
check("POST register/options without bootstrap secret -> 403", noBootstrap.status === 403, noBootstrap.text);

const authOptions = await req("POST", "/api/admin/auth/options", { body: {}, headers: sameOrigin });
check(
  "POST auth/options -> 200 (initialized) or 409 (setup required)",
  authOptions.status === 200 || authOptions.status === 409,
  authOptions.text,
);

const missing = await req("GET", "/api/does-not-exist");
check("unknown API route -> 404 JSON", missing.status === 404 && missing.json?.error === "not_found", missing.text);

const home = await fetch(`${BASE}/`);
check("GET / serves portfolio HTML", home.status === 200 && (await home.text()).includes("Milad Babu"));

const admin = await fetch(`${BASE}/admin/`);
const adminText = await admin.text();
check("GET /admin/ serves shell without message data", admin.status === 200 && !adminText.includes("integration@example.com"));

console.log(failures === 0 ? "\nAll integration checks passed." : `\n${failures} integration check(s) failed.`);
process.exit(failures === 0 ? 0 : 1);
