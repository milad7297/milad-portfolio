// Security-audit regression tests (Stage 4 mega-audit):
// - API JSON responses always carry transport/cache hardening headers.
// - Benign contact events (stored / honeypot-drop) log at info level, never
//   error level, so real errors stay signal in Worker logs.
import { test } from "node:test";
import assert from "node:assert/strict";

import { jsonResponse } from "../../src/lib/http.js";
import { handleContact } from "../../src/lib/contact.js";

const ORIGIN = "https://example.test";

class FakeDB {
  constructor() {
    this.runs = [];
  }
  prepare(sql) {
    const self = this;
    return {
      bind() {
        return this;
      },
      async first() {
        return { count: 1 };
      },
      async run() {
        self.runs.push(sql);
        return { success: true };
      },
      async all() {
        return { results: [] };
      },
    };
  }
}

function contactEnv(db) {
  return { ORIGIN, DB: db, IP_HASH_SECRET: "test-only-ip-hash-secret" };
}

function contactRequest(body) {
  return new Request(`${ORIGIN}/api/contact`, {
    method: "POST",
    headers: {
      origin: ORIGIN,
      "content-type": "application/json",
      "cf-connecting-ip": "203.0.113.7",
    },
    body: JSON.stringify(body),
  });
}

async function captureConsole(fn) {
  const errors = [];
  const logs = [];
  const originalError = console.error;
  const originalLog = console.log;
  console.error = (...args) => errors.push(args.join(" "));
  console.log = (...args) => logs.push(args.join(" "));
  try {
    const result = await fn();
    return { result, errors, logs };
  } finally {
    console.error = originalError;
    console.log = originalLog;
  }
}

const VALID = {
  name: "Audit Tester",
  email: "audit-tester@example.com",
  topic: "Other",
  message: "Security audit regression check.",
};

test("jsonResponse carries HSTS, no-store, nosniff, and referrer headers", async () => {
  const response = jsonResponse(200, { ok: true });
  assert.equal(response.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
});

test("honeypot drop logs at info level (never error) and stores nothing", async () => {
  const db = new FakeDB();
  const { result, errors, logs } = await captureConsole(() =>
    handleContact(contactRequest({ ...VALID, website: "http://spam.invalid" }), contactEnv(db)),
  );
  assert.equal(result.status, 201);
  assert.ok(logs.some((line) => line.includes("event=contact_honeypot_drop")), logs.join(" | "));
  assert.ok(!errors.some((line) => line.includes("contact_honeypot_drop")), errors.join(" | "));
  assert.equal(db.runs.some((sql) => sql.includes("INSERT INTO messages")), false);
});

test("stored contact logs at info level (never error) and inserts exactly once", async () => {
  const db = new FakeDB();
  const { result, errors, logs } = await captureConsole(() =>
    handleContact(contactRequest(VALID), contactEnv(db)),
  );
  assert.equal(result.status, 201);
  assert.ok(logs.some((line) => line.includes("event=contact_received code=stored")), logs.join(" | "));
  assert.ok(!errors.some((line) => line.includes("contact_received")), errors.join(" | "));
  assert.equal(db.runs.filter((sql) => sql.includes("INSERT INTO messages")).length, 1);
});
