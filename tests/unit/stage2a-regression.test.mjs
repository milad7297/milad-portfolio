// Stage 2A regression tests: MEDIUM-1 (atomic initial registration),
// MEDIUM-2 (fail-closed atomic recovery codes), LOW-2 (last-credential race),
// LOW-7 (atomic challenge binding), LOW-4 (CSV whitespace formula injection).
// Uses an in-memory fake D1 that pattern-matches the SQL the handlers emit.
// Batch atomicity is simulated (all-or-nothing), mirroring D1 batch semantics;
// the same code paths are additionally exercised against real local D1 during
// integration testing. Run: npm run test:unit

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  handleRegisterVerify,
  handleRecoveryCodesRegenerate,
  handleCredentialRevoke,
} from "../../src/lib/passkey.js";
import { handleExportMessages } from "../../src/lib/admin.js";
import { claimChallenge, deriveCsrfToken } from "../../src/lib/auth.js";
import { consumeRateLimit } from "../../src/lib/ratelimit.js";
import {
  b64uEncode,
  concatBytes,
  nowSeconds,
  randomBytes,
  sha256B64u,
  sha256Bytes,
} from "../../src/lib/util.js";

const ORIGIN = "http://localhost:8787";
const enc = new TextEncoder();

// ---------------------------------------------------------------- fake D1
class Stmt {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql;
    this.params = [];
  }
  bind(...params) {
    this.params = params;
    return this;
  }
  async run() {
    return this.db.execRun(this);
  }
  async first() {
    return this.db.execFirst(this);
  }
  async all() {
    return this.db.execAll(this);
  }
}

class FakeDB {
  constructor() {
    this.users = [];
    this.creds = [];
    this.challenges = [];
    this.codes = [];
    this.sessions = [];
    this.events = [];
    this.messages = [];
    this.cmsAudit = [];
    this.nextUserId = 1;
    this.nextCredId = 1;
    this.nextCodeId = 1;
    this.failCredentialInsert = false;
    this.failRecoveryBatch = false;
    this.failRollbackBatch = false;
    this.onConditionalRevoke = null;
    this.deletes = [];
    this.rateCleanups = 0;
  }
  prepare(sql) {
    return new Stmt(this, sql);
  }
  async batch(stmts) {
    // Atomic simulation: a recovery-insert failure aborts the whole batch
    // before anything is applied (mirrors D1 batch transactional semantics).
    if (this.failRollbackBatch && stmts.some((s) => s.sql.includes("DELETE FROM admin_users"))) {
      throw new Error("simulated D1 rollback batch failure");
    }
    if (this.failRecoveryBatch && stmts.some((s) => s.sql.includes("INSERT INTO recovery_codes"))) {
      throw new Error("simulated D1 batch failure");
    }
    const out = [];
    for (const stmt of stmts) out.push(await stmt.run());
    return out;
  }
  execRun(stmt) {
    const { sql, params: p } = stmt;
    if (sql.includes("INSERT INTO admin_users")) {
      if (this.users.some((u) => u.singleton_key === "admin")) {
        throw new Error("UNIQUE constraint failed: admin_users.singleton_key");
      }
      const row = {
        id: this.nextUserId++,
        singleton_key: "admin",
        user_handle: p[0],
        display_name: p[1],
        created_at: p[2],
        disabled_at: null,
      };
      this.users.push(row);
      return { meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO passkey_credentials")) {
      if (this.failCredentialInsert) throw new Error("simulated credential insert failure");
      if (this.creds.some((c) => c.credential_id === p[1])) {
        throw new Error("UNIQUE constraint failed: passkey_credentials.credential_id");
      }
      const row = {
        id: this.nextCredId++,
        user_id: p[0],
        credential_id: p[1],
        pubkey_x: p[2],
        pubkey_y: p[3],
        alg: "ES256",
        sign_count: p[4],
        backup_eligible: p[5],
        backup_state: p[6],
        label: p[7],
        created_at: p[8],
        last_used_at: null,
        revoked_at: null,
      };
      this.creds.push(row);
      return { meta: { changes: 1, last_row_id: row.id } };
    }
    if (sql.includes("INSERT INTO recovery_codes")) {
      this.codes.push({
        id: this.nextCodeId++,
        user_id: p[0],
        code_hash: p[1],
        created_at: p[2],
        used_at: null,
        revoked_at: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("UPDATE recovery_codes SET revoked_at")) {
      let changes = 0;
      for (const code of this.codes) {
        if (code.user_id === p[1] && code.used_at === null && code.revoked_at === null) {
          code.revoked_at = p[0];
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.includes("DELETE FROM recovery_codes WHERE user_id")) {
      this.deletes.push(sql);
      const before = this.codes.length;
      this.codes = this.codes.filter((c) => c.user_id !== p[0]);
      return { meta: { changes: before - this.codes.length } };
    }
    if (sql.includes("DELETE FROM passkey_credentials WHERE user_id")) {
      this.deletes.push(sql);
      const before = this.creds.length;
      this.creds = this.creds.filter((c) => c.user_id !== p[0]);
      return { meta: { changes: before - this.creds.length } };
    }
    if (sql.includes("DELETE FROM admin_users WHERE id")) {
      this.deletes.push(sql);
      const before = this.users.length;
      this.users = this.users.filter((u) => u.id !== p[0]);
      return { meta: { changes: before - this.users.length } };
    }
    if (sql.includes("INSERT INTO sessions")) {
      this.sessions.push({
        token_hash: p[0],
        kind: p[1],
        user_id: p[2],
        credential_id: p[3],
        csrf_hash: p[4],
        step_up_verified_at: null,
        created_at: p[5],
        expires_at: p[6],
        revoked_at: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("INSERT INTO security_events")) {
      this.events.push({ event_type: p[0], user_id: p[1], credential_id: p[2], created_at: p[3] });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("UPDATE sessions SET revoked_at") && sql.includes("WHERE user_id")) {
      let changes = 0;
      for (const s of this.sessions) {
        if (s.user_id === p[1] && s.revoked_at === null) {
          s.revoked_at = p[0];
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.includes("UPDATE passkey_credentials SET revoked_at") && sql.includes("SELECT COUNT(*)")) {
      if (this.onConditionalRevoke) this.onConditionalRevoke();
      const cred = this.creds.find((c) => c.id === p[1] && c.user_id === p[2] && c.revoked_at === null);
      const activeCount = this.creds.filter((c) => c.user_id === p[3] && c.revoked_at === null).length;
      if (cred && activeCount > 1) {
        cred.revoked_at = p[0];
        return { meta: { changes: 1 } };
      }
      return { meta: { changes: 0 } };
    }
    if (sql.includes("INSERT INTO cms_audit_log")) {
      this.cmsAudit.push({ actor_user_id: p[0], action: p[1], target_type: p[2], target_id: p[3], metadata: p[4], created_at: p[5] });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("DELETE FROM rate_limits")) {
      this.rateCleanups += 1;
      return { meta: { changes: 0 } };
    }
    if (sql.includes("DELETE FROM auth_challenges")) return { meta: { changes: 0 } };
    throw new Error(`FakeDB: unhandled run SQL: ${sql}`);
  }
  execFirst(stmt) {
    const { sql, params: p } = stmt;
    if (sql.includes("INSERT INTO rate_limits")) return { count: 1 };
    if (sql.includes("UPDATE auth_challenges SET consumed_at")) {
      let idx = 4;
      let wantUser;
      let wantSession;
      if (sql.includes("user_id = ?")) wantUser = p[idx++];
      if (sql.includes("session_token_hash = ?")) wantSession = p[idx++];
      const row = this.challenges.find(
        (c) =>
          c.challenge_hash === p[1] &&
          c.purpose === p[2] &&
          c.consumed_at === null &&
          c.expires_at > p[3] &&
          (wantUser === undefined || c.user_id === wantUser) &&
          (wantSession === undefined || c.session_token_hash === wantSession),
      );
      if (!row) return null;
      row.consumed_at = p[0];
      return {
        challenge_hash: row.challenge_hash,
        purpose: row.purpose,
        user_id: row.user_id,
        pending_user_handle: row.pending_user_handle,
        session_token_hash: row.session_token_hash,
        expires_at: row.expires_at,
      };
    }
    if (sql.includes("UPDATE sessions SET step_up_verified_at = NULL")) {
      const session = this.sessions.find((s) => s.token_hash === p[0]);
      if (session && session.step_up_verified_at !== null && session.step_up_verified_at >= p[1]) {
        session.step_up_verified_at = null;
        return { token_hash: p[0] };
      }
      return null;
    }
    if (sql.includes("FROM sessions s JOIN admin_users u")) {
      const session = this.sessions.find(
        (s) => s.token_hash === p[0] && s.kind === p[1] && s.revoked_at === null && s.expires_at > p[2],
      );
      if (!session) return null;
      const user = this.users.find((u) => u.id === session.user_id);
      if (!user) return null;
      return { ...session, user_handle: user.user_handle, display_name: user.display_name, disabled_at: user.disabled_at };
    }
    if (sql.includes("FROM admin_users WHERE user_handle")) {
      return this.users.find((u) => u.user_handle === p[0]) ?? null;
    }
    if (sql.includes("SELECT * FROM admin_users WHERE id")) {
      return this.users.find((u) => u.id === p[0]) ?? null;
    }
    if (sql.includes("FROM passkey_credentials WHERE credential_id")) {
      return this.creds.find((c) => c.credential_id === p[0]) ?? null;
    }
    if (sql.includes("SELECT revoked_at FROM passkey_credentials WHERE id")) {
      const cred = this.creds.find((c) => c.id === p[0] && c.user_id === p[1]);
      return cred ? { revoked_at: cred.revoked_at } : null;
    }
    if (sql.includes("FROM passkey_credentials WHERE id")) {
      return this.creds.find((c) => c.id === p[0] && c.user_id === p[1] && c.revoked_at === null) ?? null;
    }
    throw new Error(`FakeDB: unhandled first SQL: ${sql}`);
  }
  execAll(stmt) {
    const { sql, params: p } = stmt;
    if (sql.includes("FROM messages ORDER BY id ASC")) return { results: this.messages };
    if (sql.includes("FROM passkey_credentials WHERE user_id")) {
      const rows = this.creds
        .filter((c) => c.user_id === p[0] && c.revoked_at === null)
        .sort((a, b) => a.created_at - b.created_at || a.id - b.id);
      return { results: rows };
    }
    throw new Error(`FakeDB: unhandled all SQL: ${sql}`);
  }
}

// ---------------------------------------------------------------- helpers
function makeEnv(db) {
  return {
    DB: db,
    RP_ID: "localhost",
    ORIGIN,
    RP_NAME: "Milad Babu Admin",
    ENVIRONMENT: "local",
    BOOTSTRAP_SECRET: "test-bootstrap-secret",
    SESSION_SECRET: "test-session-secret",
    IP_HASH_SECRET: "test-ip-hash-secret",
  };
}

function seedUser(db) {
  const user = {
    id: db.nextUserId++,
    singleton_key: "admin",
    user_handle: b64uEncode(randomBytes(16)),
    display_name: "Admin",
    created_at: nowSeconds(),
    disabled_at: null,
  };
  db.users.push(user);
  return user;
}

async function seedSession(db, env, { userId = 1, stepUp = true } = {}) {
  const tokenRaw = randomBytes(32);
  const tokenHash = await sha256B64u(tokenRaw);
  const derived = await deriveCsrfToken(env, tokenHash);
  const now = nowSeconds();
  const row = {
    token_hash: tokenHash,
    kind: "full",
    user_id: userId,
    credential_id: 1,
    csrf_hash: derived.hash,
    step_up_verified_at: stepUp ? now : null,
    created_at: now,
    expires_at: now + 43200,
    revoked_at: null,
  };
  db.sessions.push(row);
  return { cookie: `__Host-mb_admin_session=${b64uEncode(tokenRaw)}`, csrfToken: derived.token, row };
}

function authedRequest(url, session, body = {}) {
  return new Request(url, {
    method: "POST",
    headers: {
      origin: ORIGIN,
      "content-type": "application/json",
      cookie: session.cookie,
      "x-csrf-token": session.csrfToken,
    },
    body: JSON.stringify(body),
  });
}

function hexBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
// NIST P-256 generator point: genuinely on-curve test key material.
const TEST_X = hexBytes("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
const TEST_Y = hexBytes("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

function cborInt(value) {
  if (value >= 0) {
    if (value < 24) return [value];
    if (value < 256) return [0x18, value];
    return [0x19, (value >> 8) & 0xff, value & 0xff];
  }
  const n = -1 - value;
  if (n < 24) return [0x20 + n];
  if (n < 256) return [0x38, n];
  return [0x39, (n >> 8) & 0xff, n & 0xff];
}
function cborBytesValue(bytes) {
  if (bytes.length < 24) return [0x40 + bytes.length, ...bytes];
  if (bytes.length < 256) return [0x58, bytes.length, ...bytes];
  return [0x59, (bytes.length >> 8) & 0xff, bytes.length & 0xff, ...bytes];
}
function coseFromEntries(entries) {
  const parts = [new Uint8Array([0xa0 | entries.length])];
  for (const [key, value] of entries) {
    parts.push(new Uint8Array(cborInt(key)));
    if (typeof value === "number") parts.push(new Uint8Array(cborInt(value)));
    else if (value instanceof Uint8Array) parts.push(new Uint8Array(cborBytesValue(value)));
    else parts.push(new Uint8Array([0x60 + value.text.length, ...enc.encode(value.text)]));
  }
  return concatBytes(...parts);
}

async function buildRegistration(db, credIdBytes, opts = {}) {
  const challengeRaw = randomBytes(32);
  const pending = b64uEncode(randomBytes(16));
  db.challenges.push({
    challenge_hash: await sha256B64u(challengeRaw),
    purpose: "register_initial",
    user_id: null,
    pending_user_handle: pending,
    session_token_hash: null,
    created_at: nowSeconds(),
    expires_at: nowSeconds() + 300,
    consumed_at: null,
  });
  const challengeB64u = b64uEncode(challengeRaw);
  const rpIdHash = await sha256Bytes(enc.encode("localhost"));
  const x = opts.x ?? TEST_X;
  const y = opts.y ?? TEST_Y;
  const entries = opts.entries ?? [[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]];
  const cose = coseFromEntries(entries);
  const authData = concatBytes(
    rpIdHash,
    new Uint8Array([0x45]), // UP | UV | AT
    new Uint8Array([0, 0, 0, 0]), // signCount
    new Uint8Array(16), // AAGUID
    new Uint8Array([0, credIdBytes.length]),
    credIdBytes,
    cose,
  );
  const lenBytes =
    authData.length < 256
      ? new Uint8Array([0x58, authData.length])
      : new Uint8Array([0x59, (authData.length >> 8) & 0xff, authData.length & 0xff]);
  const attestationObject = concatBytes(
    new Uint8Array([0xa3]),
    new Uint8Array([0x63]), enc.encode("fmt"),
    new Uint8Array([0x64]), enc.encode("none"),
    new Uint8Array([0x68]), enc.encode("authData"),
    lenBytes, authData,
    new Uint8Array([0x67]), enc.encode("attStmt"),
    new Uint8Array([0xa0]),
  );
  const clientDataJSON = enc.encode(
    JSON.stringify({ type: "webauthn.create", challenge: challengeB64u, origin: ORIGIN, crossOrigin: false }),
  );
  return {
    attestationObject: b64uEncode(attestationObject),
    clientDataJSON: b64uEncode(clientDataJSON),
    rawId: b64uEncode(credIdBytes),
    id: b64uEncode(credIdBytes),
    displayName: "Admin",
    label: "Test laptop",
  };
}

function registerRequest(payload) {
  return new Request(`${ORIGIN}/api/admin/register/verify`, {
    method: "POST",
    headers: {
      origin: ORIGIN,
      "content-type": "application/json",
      "x-bootstrap-secret": "test-bootstrap-secret",
    },
    body: JSON.stringify(payload),
  });
}

// ---------------------------------------------------------------- MEDIUM-1/2
test("MEDIUM-1/2 success: registration creates user + credential + 10 codes and issues a session", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const payload = await buildRegistration(db, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
  const response = await handleRegisterVerify(registerRequest(payload), env);
  const json = await response.json();
  assert.equal(response.status, 200);
  assert.equal(json.recoveryCodes.length, 10);
  for (const code of json.recoveryCodes) assert.match(code, /^([0-9A-F]{4}-){7}[0-9A-F]{4}$/);
  assert.ok(response.headers.get("set-cookie")?.includes("__Host-mb_admin_session="));
  assert.equal(db.users.length, 1);
  assert.equal(db.creds.length, 1);
  assert.equal(db.codes.length, 10);
  assert.ok(db.codes.every((c) => c.used_at === null && c.revoked_at === null));
  assert.equal(db.sessions.length, 1);
  assert.equal(db.deletes.length, 0);
});

test("MEDIUM-1: credential insertion failure rolls back the user (no orphan singleton, no session)", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  db.failCredentialInsert = true;
  const payload = await buildRegistration(db, new Uint8Array([9, 9, 9, 9]));
  await assert.rejects(
    () => handleRegisterVerify(registerRequest(payload), env),
    (error) => error.code === "registration_failed",
  );
  assert.equal(db.users.length, 0, "orphaned admin user must be rolled back");
  assert.equal(db.creds.length, 0);
  assert.equal(db.codes.length, 0);
  assert.equal(db.sessions.length, 0, "no session may be issued on failure");
  assert.ok(db.deletes.some((s) => s.includes("DELETE FROM admin_users")));
});

test("MEDIUM-1: duplicate credential ID rolls back the new user and keeps the pre-existing credential", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const credId = new Uint8Array([7, 7, 7, 7, 7, 7, 7, 7]);
  db.creds.push({
    id: db.nextCredId++,
    user_id: 999,
    credential_id: b64uEncode(credId),
    pubkey_x: b64uEncode(new Uint8Array(32)),
    pubkey_y: b64uEncode(new Uint8Array(32)),
    alg: "ES256",
    sign_count: 0,
    backup_eligible: 0,
    backup_state: 0,
    label: null,
    created_at: nowSeconds(),
    last_used_at: null,
    revoked_at: null,
  });
  const payload = await buildRegistration(db, credId);
  await assert.rejects(
    () => handleRegisterVerify(registerRequest(payload), env),
    (error) => error.status === 400 && error.code === "registration_failed",
  );
  assert.equal(db.users.length, 0);
  assert.equal(db.creds.length, 1, "pre-existing credential untouched");
  assert.equal(db.sessions.length, 0);
});

test("MEDIUM-2: recovery-code batch failure fails closed — nothing persists, no session", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  db.failRecoveryBatch = true;
  const payload = await buildRegistration(db, new Uint8Array([3, 3, 3, 3]));
  await assert.rejects(
    () => handleRegisterVerify(registerRequest(payload), env),
    (error) => error.status === 500 && error.code === "registration_failed",
  );
  assert.equal(db.users.length, 0, "user must be rolled back");
  assert.equal(db.creds.length, 0, "credential must be rolled back");
  assert.equal(db.codes.length, 0, "no partial/unknown codes may remain");
  assert.equal(db.sessions.length, 0, "no authenticated session on failure");
});

test("MEDIUM-2: regeneration is atomic — batch failure preserves existing codes; success revokes and replaces", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const user = seedUser(db);
  const existing = {
    id: db.nextCodeId++,
    user_id: user.id,
    code_hash: await sha256B64u(new Uint8Array(16).fill(5)),
    created_at: nowSeconds(),
    used_at: null,
    revoked_at: null,
  };
  db.codes.push(existing);
  const session = await seedSession(db, env, { userId: user.id });

  db.failRecoveryBatch = true;
  await assert.rejects(() =>
    handleRecoveryCodesRegenerate(authedRequest(`${ORIGIN}/api/admin/recovery-codes/regenerate`, session), env),
  );
  assert.equal(existing.revoked_at, null, "failed regeneration must not revoke existing codes");
  assert.equal(db.codes.length, 1, "no partial codes may be inserted");

  // Success path needs a fresh step-up (the failed attempt consumed it).
  db.failRecoveryBatch = false;
  session.row.step_up_verified_at = nowSeconds();
  const response = await handleRecoveryCodesRegenerate(
    authedRequest(`${ORIGIN}/api/admin/recovery-codes/regenerate`, session),
    env,
  );
  const json = await response.json();
  assert.equal(response.status, 200);
  assert.equal(json.recoveryCodes.length, 10);
  assert.notEqual(existing.revoked_at, null, "old codes revoked on success");
  assert.equal(db.codes.filter((c) => c.revoked_at === null).length, 10);
});

// ---------------------------------------------------------------- LOW-2
test("LOW-2: concurrent revocation cannot remove the last active credential", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const user = seedUser(db);
  const now = nowSeconds();
  const credA = { id: 1, user_id: user.id, credential_id: "YQ", label: "A", sign_count: 0, backup_eligible: 0, backup_state: 0, created_at: now, last_used_at: null, revoked_at: null };
  const credB = { id: 2, user_id: user.id, credential_id: "Yg", label: "B", sign_count: 0, backup_eligible: 0, backup_state: 0, created_at: now, last_used_at: null, revoked_at: null };
  db.creds.push(credA, credB);
  db.nextCredId = 3;
  const session = await seedSession(db, env, { userId: user.id });

  // Simulate a concurrent request revoking B after this handler's pre-checks
  // but before its UPDATE executes.
  db.onConditionalRevoke = () => {
    credB.revoked_at = nowSeconds();
  };
  await assert.rejects(
    () => handleCredentialRevoke(authedRequest(`${ORIGIN}/api/admin/credentials/1/revoke`, session), env, { id: "1" }),
    (error) => error.status === 409 && error.code === "last_credential",
  );
  assert.equal(credA.revoked_at, null, "last active credential must survive");
  assert.notEqual(credB.revoked_at, null);
  assert.equal(session.row.revoked_at, null, "sessions are only revoked on a successful credential revoke");
});

test("LOW-2: revoking the sole credential is refused by the pre-check as well", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const user = seedUser(db);
  db.creds.push({
    id: 1, user_id: user.id, credential_id: "YQ", label: "only", sign_count: 0,
    backup_eligible: 0, backup_state: 0, created_at: nowSeconds(), last_used_at: null, revoked_at: null,
  });
  const session = await seedSession(db, env, { userId: user.id });
  await assert.rejects(
    () => handleCredentialRevoke(authedRequest(`${ORIGIN}/api/admin/credentials/1/revoke`, session), env, { id: "1" }),
    (error) => error.status === 409 && error.code === "last_credential",
  );
  assert.equal(db.creds[0].revoked_at, null);
});

// ---------------------------------------------------------------- LOW-7
test("LOW-7: challenge binding is enforced in the atomic claim and a mismatch does not consume", async () => {
  const db = new FakeDB();
  const raw = randomBytes(32);
  const row = {
    challenge_hash: await sha256B64u(raw),
    purpose: "auth_stepup",
    user_id: 7,
    pending_user_handle: null,
    session_token_hash: "sessA",
    created_at: nowSeconds(),
    expires_at: nowSeconds() + 300,
    consumed_at: null,
  };
  db.challenges.push(row);
  const challenge = b64uEncode(raw);

  const wrongSession = await claimChallenge(db, challenge, "auth_stepup", { userId: 7, sessionTokenHash: "sessB" });
  assert.equal(wrongSession, null);
  assert.equal(row.consumed_at, null, "mismatched binding must not burn the challenge");

  const claimed = await claimChallenge(db, challenge, "auth_stepup", { userId: 7, sessionTokenHash: "sessA" });
  assert.ok(claimed, "correct binding claims the challenge");
  assert.notEqual(row.consumed_at, null);

  const replay = await claimChallenge(db, challenge, "auth_stepup", { userId: 7, sessionTokenHash: "sessA" });
  assert.equal(replay, null, "one-time consumption preserved");
});

// ---------------------------------------------------------------- LOW-4
test("LOW-4: CSV export neutralizes formula payloads including leading-whitespace variants", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const user = seedUser(db);
  const session = await seedSession(db, env, { userId: user.id });
  const now = nowSeconds();
  db.messages = [
    {
      id: 1, created_at: now, name: " =2+5+cmd|' /C calc'!A0", email: "a@b.co",
      topic: "Other", status: "new", message: "\t@SUM(1+1)",
    },
    {
      id: 2, created_at: now, name: "Alice", email: "alice@example.com",
      topic: "Web security", status: "new", message: "=already-a-formula",
    },
    {
      id: 3, created_at: now, name: "Bob", email: "bob@example.com",
      topic: "Other", status: "new", message: "perfectly normal text",
    },
  ];
  const response = await handleExportMessages(
    new Request(`${ORIGIN}/api/admin/export?format=csv`, {
      headers: { origin: ORIGIN, cookie: session.cookie, "x-csrf-token": session.csrfToken },
    }),
    env,
  );
  assert.equal(response.status, 200);
  const csv = await response.text();
  assert.ok(csv.startsWith('"id","created_at","name","email","topic","status","message"'));
  assert.ok(csv.includes(`"' =2+5+cmd`), "space-led formula prefixed");
  assert.ok(csv.includes("\"'\t@SUM(1+1)\""), "tab-led formula prefixed");
  assert.ok(csv.includes(`"'=already-a-formula"`), "direct formula prefixed");
  assert.ok(csv.includes(`"perfectly normal text"`), "normal cells untouched");
});

// ---------------------------------------------------------------- final-stage fixes
test("COSE matrix: missing/wrong alg, bad kty/crv, bad coordinates, off-curve, duplicate keys rejected; extra param accepted", async () => {
  const cases = [
    ["missing alg", { entries: [[1, 2], [-1, 1], [-2, TEST_X], [-3, TEST_Y]] }],
    ["wrong alg", { entries: [[1, 2], [3, -257], [-1, 1], [-2, TEST_X], [-3, TEST_Y]] }],
    ["bad kty", { entries: [[1, 3], [3, -7], [-1, 1], [-2, TEST_X], [-3, TEST_Y]] }],
    ["bad crv", { entries: [[1, 2], [3, -7], [-1, 2], [-2, TEST_X], [-3, TEST_Y]] }],
    ["short x coordinate", { entries: [[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(31)], [-3, TEST_Y]] }],
    ["text y coordinate", { entries: [[1, 2], [3, -7], [-1, 1], [-2, TEST_X], [-3, { text: "not-bytes" }]] }],
    ["off-curve point", { x: new Uint8Array(32), y: new Uint8Array(32) }],
    ["duplicate kty key", { entries: [[1, 2], [1, 2], [3, -7], [-1, 1], [-2, TEST_X], [-3, TEST_Y]] }],
  ];
  for (const [name, opts] of cases) {
    const db = new FakeDB();
    const env = makeEnv(db);
    const payload = await buildRegistration(db, new Uint8Array([4, 4, 4, 4]), opts);
    await assert.rejects(
      () => handleRegisterVerify(registerRequest(payload), env),
      (error) => error.code === "invalid_credential",
      name,
    );
    assert.equal(db.users.length, 0, `${name}: no user persisted`);
    assert.equal(db.creds.length, 0, `${name}: no credential persisted`);
    assert.equal(db.sessions.length, 0, `${name}: no session issued`);
  }
  // Additional permitted COSE parameters (e.g. kid = key 2) are ignored safely.
  const db = new FakeDB();
  const env = makeEnv(db);
  const payload = await buildRegistration(db, new Uint8Array([8, 8, 8, 8]), {
    entries: [[1, 2], [2, new Uint8Array([1, 2, 3, 4])], [3, -7], [-1, 1], [-2, TEST_X], [-3, TEST_Y]],
  });
  const response = await handleRegisterVerify(registerRequest(payload), env);
  assert.equal(response.status, 200);
  assert.equal(db.creds.length, 1);
});

test("rollback-batch failure still fails closed with no session (orphaned singleton documented)", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  db.failCredentialInsert = true;
  db.failRollbackBatch = true;
  const payload = await buildRegistration(db, new Uint8Array([6, 6, 6, 6]));
  await assert.rejects(
    () => handleRegisterVerify(registerRequest(payload), env),
    (error) => error.code === "registration_failed",
  );
  assert.equal(db.sessions.length, 0, "no session may be issued");
  assert.equal(db.creds.length, 0);
  assert.equal(db.users.length, 1, "orphan remains for the documented manual recovery procedure");
});

test("LOW-9: registration accepts id-only credential payloads (rawId fallback reachable)", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const payload = await buildRegistration(db, new Uint8Array([5, 5, 5, 5]));
  delete payload.rawId;
  const response = await handleRegisterVerify(registerRequest(payload), env);
  assert.equal(response.status, 200);
  assert.equal(db.creds.length, 1);
});

test("LOW-10: export reports truncation instead of silently truncating", async () => {
  const db = new FakeDB();
  const env = makeEnv(db);
  const user = seedUser(db);
  const session = await seedSession(db, env, { userId: user.id });
  const now = nowSeconds();
  db.messages = Array.from({ length: 10001 }, (_, i) => ({
    id: i + 1, created_at: now, name: `U${i + 1}`, email: "u@example.com",
    topic: "Other", status: "new", message: "m",
  }));
  const headers = { origin: ORIGIN, cookie: session.cookie, "x-csrf-token": session.csrfToken };
  const jsonResponse = await handleExportMessages(
    new Request(`${ORIGIN}/api/admin/export?format=json`, { headers }),
    env,
  );
  const json = await jsonResponse.json();
  assert.equal(json.truncated, true);
  assert.equal(json.exported, 10000);
  assert.equal(json.messages.length, 10000);
  assert.equal(json.messages[json.messages.length - 1].id, 10000);
  const csvResponse = await handleExportMessages(
    new Request(`${ORIGIN}/api/admin/export?format=csv`, { headers }),
    env,
  );
  assert.equal(csvResponse.headers.get("x-export-truncated"), "true");
});

test("LOW-1: CSRF derivation requires SESSION_SECRET explicitly (no fallback chain)", async () => {
  const envNoSession = { ...makeEnv(new FakeDB()), SESSION_SECRET: undefined };
  await assert.rejects(
    () => deriveCsrfToken(envNoSession, "some-token-hash"),
    (error) => error.code === "config_error",
  );
});

test("LOW-1/5: rate limiter requires IP_HASH_SECRET and prunes expired buckets on new-window writes", async () => {
  const db = new FakeDB();
  const envNoIp = { ...makeEnv(db), IP_HASH_SECRET: undefined };
  await assert.rejects(
    () => consumeRateLimit(db, envNoIp, { scope: "t", identifier: "1.2.3.4", windowSeconds: 3600, limit: 5 }),
    (error) => error.code === "config_error",
  );
  const env = makeEnv(db);
  const count = await consumeRateLimit(db, env, { scope: "t", identifier: "1.2.3.4", windowSeconds: 3600, limit: 5 });
  assert.equal(count, 1);
  assert.ok(db.rateCleanups >= 1, "expired-bucket cleanup runs when a new bucket is created");
});
