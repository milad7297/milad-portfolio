// Passkey/WebAuthn handlers: initial registration, usernameless login, step-up,
// credential management, and scoped recovery enrollment.
// Security invariants: ES256 only, discoverable credentials, UV required,
// exact origin/RP validation, one-time challenges, hashed recovery codes.

import {
  audit,
  bootstrapSecretValid,
  claimChallenge,
  consumeStepUp,
  createSession,
  currentCsrfToken,
  getInitialized,
  getSession,
  issueChallenge,
  markStepUpVerified,
  requireFullSession,
  requireRecoverySession,
  revokeAllSessions,
  revokeSessionByHash,
  validateCsrf,
  FULL_COOKIE,
  RECOVERY_COOKIE,
  cookieHeader,
  clearCookieHeader,
} from "./auth.js";
import { ApiError, assertSameOrigin, jsonResponse, readJsonBody } from "./http.js";
import {
  consumeGlobalRateLimit,
  consumeIpRateLimit,
  consumeRateLimit,
  limitFromEnv,
} from "./ratelimit.js";
import { validateLabel } from "./validation.js";
import {
  b64uDecode,
  b64uEncode,
  nowSeconds,
  randomBytes,
  sha256B64u,
  timingSafeEqual,
} from "./util.js";
import {
  WebAuthnError,
  assertEcPointOnCurve,
  assertOriginAndRp,
  parseAttestationObject,
  parseAuthenticatorData,
  parseClientDataJSON,
  rpIdHashFor,
  verifyWebAuthnSignature,
} from "./webauthn.js";

function requireDb(env) {
  if (!env?.DB) throw new ApiError(500, "config_error");
  return env.DB;
}

function rpConfig(env) {
  const rpId = env?.RP_ID;
  const origin = env?.ORIGIN;
  if (!rpId || !origin) throw new ApiError(500, "config_error");
  return {
    rpId: String(rpId),
    origin: String(origin),
    rpName: String(env?.RP_NAME || "Milad Babu Admin"),
    environment: String(env?.ENVIRONMENT || "local"),
  };
}

function sessionResponse(session, { status = 200, extra = {}, kind = "full", clearCookies = [] } = {}) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  const cookieName = kind === "recovery" ? RECOVERY_COOKIE : FULL_COOKIE;
  headers.append("set-cookie", cookieHeader(cookieName, session.token, session.expiresAt - nowSeconds()));
  for (const name of clearCookies) headers.append("set-cookie", clearCookieHeader(name));
  return new Response(JSON.stringify({ ok: true, csrfToken: session.csrfToken, expiresAt: session.expiresAt, kind, ...extra }), {
    status,
    headers,
  });
}

function descriptor(idB64u) {
  return { id: idB64u, type: "public-key" };
}

function creationOptions(env, { challenge, userHandleB64u, displayName, excludeIds = [] }) {
  const cfg = rpConfig(env);
  return {
    challenge,
    rp: { id: cfg.rpId, name: cfg.rpName },
    user: { id: userHandleB64u, name: displayName, displayName },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: 120000,
    attestation: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    excludeCredentials: excludeIds.map(descriptor),
  };
}

function requestOptions(env, { challenge, allowIds = [] }) {
  const cfg = rpConfig(env);
  return {
    challenge,
    rpId: cfg.rpId,
    timeout: 120000,
    userVerification: "required",
    allowCredentials: allowIds.map(descriptor),
  };
}

function payloadField(payload, name) {
  if (payload && typeof payload === "object") {
    if (name in payload && payload[name] !== undefined) return payload[name];
    if (payload.response && typeof payload.response === "object" && name in payload.response) {
      return payload.response[name];
    }
  }
  return undefined;
}

function bytesField(payload, name, maxBytes) {
  const value = payloadField(payload, name);
  if (typeof value !== "string") throw new ApiError(400, "invalid_payload");
  let bytes;
  try {
    bytes = b64uDecode(value);
  } catch {
    throw new ApiError(400, "invalid_payload");
  }
  if (bytes.length > maxBytes) throw new ApiError(400, "invalid_payload");
  return bytes;
}

async function activeCredentials(db, userId) {
  const { results } = await db
    .prepare(
      `SELECT id, credential_id, label, sign_count, backup_eligible, backup_state, created_at, last_used_at
       FROM passkey_credentials WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at ASC, id ASC`,
    )
    .bind(userId)
    .all();
  return results || [];
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

async function generateRecoveryCodes(db, userId, { revokeExisting = false } = {}) {
  const now = nowSeconds();
  const codes = [];
  const statements = [];
  if (revokeExisting) {
    statements.push(
      db
        .prepare("UPDATE recovery_codes SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL AND revoked_at IS NULL")
        .bind(now, userId),
    );
  }
  for (let i = 0; i < 10; i++) {
    const raw = randomBytes(16); // 128-bit entropy per code
    const hash = await sha256B64u(raw);
    statements.push(
      db
        .prepare("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)")
        .bind(userId, hash, now),
    );
    const hex = [...raw].map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
    codes.push(hex.match(/.{4}/g).join("-"));
  }
  // Single D1 batch: all-or-nothing. On failure this throws and nothing is
  // half-written (no partial/unknown codes). Callers must fail closed.
  await db.batch(statements);
  return codes;
}

async function verifyRegistration(db, env, payload, purpose, { userId, sessionTokenHash } = {}) {
  const cfg = rpConfig(env);
  try {
    const attestationBytes = bytesField(payload, "attestationObject", 16384);
    const clientDataBytes = bytesField(payload, "clientDataJSON", 8192);
    // Accept either standard field spelling; the bytes are cross-checked
    // against the attested credential ID below, so this cannot be confused.
    const credentialIdString = [payloadField(payload, "rawId"), payloadField(payload, "id")].find(
      (value) => typeof value === "string" && value.length > 0,
    );
    if (!credentialIdString) throw new ApiError(400, "invalid_payload");
    let credentialIdBytes;
    try {
      credentialIdBytes = b64uDecode(credentialIdString);
    } catch {
      throw new ApiError(400, "invalid_payload");
    }
    if (credentialIdBytes.length > 1023) throw new ApiError(400, "invalid_payload");

    const client = parseClientDataJSON(clientDataBytes, "webauthn.create");
    const challengeRow = await claimChallenge(db, client.challenge, purpose, { userId, sessionTokenHash });
    if (!challengeRow) throw new WebAuthnError("challenge invalid");

    if (client.origin !== cfg.origin || client.crossOrigin) throw new WebAuthnError("origin mismatch");
    const attested = parseAttestationObject(attestationBytes);
    assertOriginAndRp({
      clientOrigin: client.origin,
      expectedOrigin: cfg.origin,
      rpIdHash: attested.rpIdHash,
      expectedRpIdHash: await rpIdHashFor(cfg.rpId),
    });
    if (!attested.up || !attested.uv || !attested.at) throw new WebAuthnError("flags invalid");
    if (attested.bs && !attested.be) throw new WebAuthnError("backup flags invalid");
    // Reject off-curve points before anything is persisted: a structurally
    // valid but cryptographically unusable key must never be stored.
    await assertEcPointOnCurve(attested.attested.x, attested.attested.y);
    if (!timingSafeEqual(attested.attested.credentialId, credentialIdBytes)) {
      throw new WebAuthnError("credential id mismatch");
    }
    return { attested, challengeRow };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof WebAuthnError) throw new ApiError(401, "invalid_credential");
    throw error;
  }
}

async function verifyAssertion(db, env, payload, purpose, { expectedUserId = null, sessionTokenHash = null } = {}) {
  const cfg = rpConfig(env);
  try {
    const credentialIdBytesRaw = payloadField(payload, "rawId") ?? payloadField(payload, "id");
    if (typeof credentialIdBytesRaw !== "string") throw new ApiError(400, "invalid_payload");
    let credentialIdBytes;
    try {
      credentialIdBytes = b64uDecode(credentialIdBytesRaw);
    } catch {
      throw new ApiError(400, "invalid_payload");
    }
    if (credentialIdBytes.length < 1 || credentialIdBytes.length > 1023) {
      throw new ApiError(400, "invalid_payload");
    }
    const clientDataBytes = bytesField(payload, "clientDataJSON", 8192);
    const authenticatorData = bytesField(payload, "authenticatorData", 4096);
    const signatureDer = bytesField(payload, "signature", 512);

    const client = parseClientDataJSON(clientDataBytes, "webauthn.get");
    const challengeRow = await claimChallenge(db, client.challenge, purpose, {
      userId: expectedUserId ?? undefined,
      sessionTokenHash: sessionTokenHash ?? undefined,
    });
    if (!challengeRow) throw new WebAuthnError("challenge invalid");
    if (client.origin !== cfg.origin || client.crossOrigin) throw new WebAuthnError("origin mismatch");

    const authData = parseAuthenticatorData(authenticatorData, { requireAttested: false, allowAttested: false });
    assertOriginAndRp({
      clientOrigin: client.origin,
      expectedOrigin: cfg.origin,
      rpIdHash: authData.rpIdHash,
      expectedRpIdHash: await rpIdHashFor(cfg.rpId),
    });
    if (!authData.up || !authData.uv) throw new WebAuthnError("flags invalid");
    if (authData.bs && !authData.be) throw new WebAuthnError("backup flags invalid");

    const credential = await db
      .prepare("SELECT * FROM passkey_credentials WHERE credential_id = ?")
      .bind(b64uEncode(credentialIdBytes))
      .first();
    if (!credential || credential.revoked_at !== null) throw new WebAuthnError("credential not found");

    const user = await db.prepare("SELECT * FROM admin_users WHERE id = ?").bind(credential.user_id).first();
    if (!user || user.disabled_at !== null) throw new WebAuthnError("user unavailable");
    if (expectedUserId !== null && credential.user_id !== expectedUserId) {
      throw new WebAuthnError("credential user mismatch");
    }

    const userHandleField = payloadField(payload, "userHandle");
    if (userHandleField !== null && userHandleField !== undefined) {
      if (typeof userHandleField !== "string") throw new WebAuthnError("invalid userHandle");
      let presentedHandle;
      try {
        presentedHandle = b64uDecode(userHandleField);
      } catch {
        throw new WebAuthnError("invalid userHandle");
      }
      if (!timingSafeEqual(presentedHandle, b64uDecode(user.user_handle))) {
        throw new WebAuthnError("userHandle mismatch");
      }
    }

    const signatureOk = await verifyWebAuthnSignature({
      x: b64uDecode(credential.pubkey_x),
      y: b64uDecode(credential.pubkey_y),
      authenticatorData,
      clientDataJSON: clientDataBytes,
      signatureDer,
    });
    if (!signatureOk) throw new WebAuthnError("signature invalid");

    const storedCount = credential.sign_count ?? 0;
    const assertedCount = authData.signCount;
    const counterOk = (storedCount === 0 && assertedCount === 0) || assertedCount > storedCount;
    if (!counterOk) throw new WebAuthnError("signature counter invalid");

    const updated = await db
      .prepare(
        `UPDATE passkey_credentials
         SET sign_count = ?, backup_eligible = ?, backup_state = ?, last_used_at = ?
         WHERE id = ? AND revoked_at IS NULL AND sign_count = ?`,
      )
      .bind(assertedCount, authData.be ? 1 : 0, authData.bs ? 1 : 0, nowSeconds(), credential.id, storedCount)
      .run();
    if (!updated?.meta || updated.meta.changes !== 1) throw new WebAuthnError("counter update failed");

    return { user, credential, authData, challengeRow };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof WebAuthnError) throw new ApiError(401, "invalid_credential");
    throw error;
  }
}

async function insertCredential(db, userId, attested, label) {
  const now = nowSeconds();
  await db
    .prepare(
      `INSERT INTO passkey_credentials
         (user_id, credential_id, pubkey_x, pubkey_y, alg, sign_count,
          backup_eligible, backup_state, label, created_at)
       VALUES (?, ?, ?, ?, 'ES256', ?, ?, ?, ?, ?)`,
    )
    .bind(
      userId,
      b64uEncode(attested.attested.credentialId),
      b64uEncode(attested.attested.x),
      b64uEncode(attested.attested.y),
      attested.signCount,
      attested.be ? 1 : 0,
      attested.bs ? 1 : 0,
      label || null,
      now,
    )
    .run();
  return db
    .prepare("SELECT * FROM passkey_credentials WHERE credential_id = ?")
    .bind(b64uEncode(attested.attested.credentialId))
    .first();
}

export async function handlePublicStatus(request, env) {
  const db = requireDb(env);
  const cfg = rpConfig(env);
  const initialized = await getInitialized(db);
  return jsonResponse(200, { environment: cfg.environment, rpId: cfg.rpId, initialized });
}

export async function handleRegisterOptions(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const body = await readJsonBody(request, { maxBytes: 4096 });
  await consumeIpRateLimit(db, env, request, {
    scope: "register_options",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "REGISTER_OPTIONS_IP_LIMIT", 5),
  });
  await consumeGlobalRateLimit(db, env, {
    scope: "register_options",
    windowSeconds: 86400,
    limit: limitFromEnv(env, "REGISTER_OPTIONS_GLOBAL_LIMIT", 20),
  });
  if (!(await bootstrapSecretValid(request, env))) throw new ApiError(403, "bootstrap_invalid");
  if (await getInitialized(db)) throw new ApiError(404, "not_found");

  const displayName = validateLabel(body.displayName, { fallback: "Admin" });
  if (displayName === null) throw new ApiError(400, "invalid_payload");

  const pendingUserHandle = b64uEncode(randomBytes(16));
  const { challenge } = await issueChallenge(db, env, {
    purpose: "register_initial",
    pendingUserHandle,
  });
  return jsonResponse(200, creationOptions(env, {
    challenge,
    userHandleB64u: pendingUserHandle,
    displayName,
    excludeIds: [],
  }));
}

export async function handleRegisterVerify(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const body = await readJsonBody(request, { maxBytes: 16384 });
  await consumeIpRateLimit(db, env, request, {
    scope: "register_verify",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "REGISTER_VERIFY_IP_LIMIT", 5),
  });
  await consumeGlobalRateLimit(db, env, {
    scope: "register_verify",
    windowSeconds: 86400,
    limit: limitFromEnv(env, "REGISTER_VERIFY_GLOBAL_LIMIT", 20),
  });
  if (!(await bootstrapSecretValid(request, env))) throw new ApiError(403, "bootstrap_invalid");

  const { attested, challengeRow } = await verifyRegistration(db, env, body, "register_initial", {});
  const displayName = validateLabel(body.displayName, { fallback: "Admin" });
  const label = validateLabel(body.label, { fallback: "" });
  if (displayName === null || label === null) throw new ApiError(400, "invalid_payload");

  let userId = null;
  let credential;
  let recoveryCodes;
  try {
    await db
      .prepare(
        `INSERT INTO admin_users (singleton_key, user_handle, display_name, created_at)
         VALUES ('admin', ?, ?, ?)`,
      )
      .bind(challengeRow.pending_user_handle, displayName, nowSeconds())
      .run();
    const user = await db
      .prepare("SELECT * FROM admin_users WHERE user_handle = ?")
      .bind(challengeRow.pending_user_handle)
      .first();
    if (!user) throw new Error("registered user lookup failed");
    userId = user.id;
    credential = await insertCredential(db, userId, attested, label);
    // Recovery codes are created atomically (single D1 batch) inside this
    // same try: any failure rolls back user + credential below and no
    // session is issued (fail closed, never a silent empty code list).
    recoveryCodes = await generateRecoveryCodes(db, userId);
  } catch (error) {
    // Best-effort compensating rollback so a failed first registration never
    // leaves an orphaned singleton admin with no usable credential/codes.
    // The pending user handle is unique to this ceremony, so the lookup can
    // only match the row this request may have just created.
    try {
      const targetId =
        userId ??
        (
          await db
            .prepare("SELECT id FROM admin_users WHERE user_handle = ?")
            .bind(challengeRow.pending_user_handle)
            .first()
        )?.id;
      if (targetId) {
        await db.batch([
          db.prepare("DELETE FROM recovery_codes WHERE user_id = ?").bind(targetId),
          db.prepare("DELETE FROM passkey_credentials WHERE user_id = ?").bind(targetId),
          db.prepare("DELETE FROM admin_users WHERE id = ?").bind(targetId),
        ]);
      }
    } catch {
      console.error("event=registration_rollback_failed code=rollback_failed");
    }
    if (String(error?.message || "").includes("UNIQUE")) {
      throw new ApiError(400, "registration_failed");
    }
    throw new ApiError(500, "registration_failed");
  }

  const session = await createSession(db, env, { userId, credentialId: credential.id, kind: "full" });
  await audit(db, "credential_registered", { userId, credentialId: credential.id });
  return sessionResponse(session, {
    extra: { displayName, recoveryCodes },
  });
}

export async function handleAuthOptions(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  await consumeIpRateLimit(db, env, request, {
    scope: "auth_options",
    windowSeconds: 60,
    limit: limitFromEnv(env, "AUTH_OPTIONS_IP_LIMIT", 10),
  });
  await consumeGlobalRateLimit(db, env, {
    scope: "auth_options",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "AUTH_OPTIONS_GLOBAL_LIMIT", 300),
  });
  if (!(await getInitialized(db))) throw new ApiError(409, "setup_required");
  const { challenge } = await issueChallenge(db, env, { purpose: "auth" });
  return jsonResponse(200, requestOptions(env, { challenge, allowIds: [] }));
}

export async function handleAuthVerify(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const body = await readJsonBody(request, { maxBytes: 16384 });
  await consumeIpRateLimit(db, env, request, {
    scope: "auth_verify",
    windowSeconds: 60,
    limit: limitFromEnv(env, "AUTH_VERIFY_IP_LIMIT", 20),
  });
  await consumeGlobalRateLimit(db, env, {
    scope: "auth_verify",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "AUTH_VERIFY_GLOBAL_LIMIT", 120),
  });
  const { user, credential } = await verifyAssertion(db, env, body, "auth", {});
  const session = await createSession(db, env, {
    userId: user.id,
    credentialId: credential.id,
    kind: "full",
  });
  await audit(db, "login_success", { userId: user.id, credentialId: credential.id });
  return sessionResponse(session, { extra: { displayName: user.display_name } });
}

export async function handleStepUpOptions(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  await consumeRateLimit(db, env, {
    scope: "stepup_options",
    identifier: `user:${session.user_id}`,
    windowSeconds: 60,
    limit: 10,
  });
  const credentials = await activeCredentials(db, session.user_id);
  if (credentials.length === 0) throw new ApiError(401, "invalid_credential");
  const { challenge } = await issueChallenge(db, env, {
    purpose: "auth_stepup",
    userId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  return jsonResponse(200, requestOptions(env, {
    challenge,
    allowIds: credentials.map((row) => row.credential_id),
  }));
}

export async function handleStepUpVerify(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  const body = await readJsonBody(request, { maxBytes: 16384 });
  await consumeRateLimit(db, env, {
    scope: "stepup_verify",
    identifier: `user:${session.user_id}`,
    windowSeconds: 60,
    limit: 20,
  });
  const { credential } = await verifyAssertion(db, env, body, "auth_stepup", {
    expectedUserId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  await markStepUpVerified(db, session);
  await audit(db, "step_up_verified", { userId: session.user_id, credentialId: credential.id });
  return jsonResponse(200, { ok: true, stepUpExpiresAt: nowSeconds() + 300 });
}

export async function handleCredentialsList(request, env) {
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: false });
  const credentials = await activeCredentials(db, session.user_id);
  return jsonResponse(200, {
    credentials: credentials.map((row) => ({
      id: row.id,
      label: row.label,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      backupEligible: row.backup_eligible === 1,
      backupState: row.backup_state === 1,
    })),
  });
}

export async function handleCredentialRegisterOptions(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  await consumeRateLimit(db, env, {
    scope: "credential_register_options",
    identifier: `user:${session.user_id}`,
    windowSeconds: 3600,
    limit: 5,
  });
  await consumeStepUp(db, session);
  const credentials = await activeCredentials(db, session.user_id);
  const { challenge } = await issueChallenge(db, env, {
    purpose: "register_add",
    userId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  return jsonResponse(200, creationOptions(env, {
    challenge,
    userHandleB64u: session.user_handle,
    displayName: session.display_name,
    excludeIds: credentials.map((row) => row.credential_id),
  }));
}

export async function handleCredentialRegisterVerify(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  const body = await readJsonBody(request, { maxBytes: 16384 });
  const { attested } = await verifyRegistration(db, env, body, "register_add", {
    userId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  const label = validateLabel(body.label, { fallback: "" });
  if (label === null) throw new ApiError(400, "invalid_payload");
  let credential;
  try {
    credential = await insertCredential(db, session.user_id, attested, label);
  } catch (error) {
    if (String(error?.message || "").includes("UNIQUE")) throw new ApiError(400, "registration_failed");
    throw error;
  }
  await audit(db, "credential_added", { userId: session.user_id, credentialId: credential.id });
  return jsonResponse(201, {
    ok: true,
    credential: { id: credential.id, label: credential.label, createdAt: credential.created_at },
  });
}

export async function handleCredentialRevoke(request, env, params) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  const credentialId = Number(params?.id);
  if (!Number.isSafeInteger(credentialId) || credentialId <= 0) throw new ApiError(404, "not_found");
  const credential = await db
    .prepare("SELECT * FROM passkey_credentials WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(credentialId, session.user_id)
    .first();
  if (!credential) throw new ApiError(404, "not_found");
  const active = await activeCredentials(db, session.user_id);
  if (active.length <= 1) throw new ApiError(409, "last_credential");

  await consumeStepUp(db, session);
  // Atomic last-credential guard: the active-count condition lives inside the
  // UPDATE itself, so concurrent revocations cannot both pass a pre-check and
  // strand the account with zero active credentials. (The count check above
  // remains as a fast-path error that does not burn the step-up.)
  const revoked = await db
    .prepare(
      `UPDATE passkey_credentials SET revoked_at = ?
       WHERE id = ? AND user_id = ? AND revoked_at IS NULL
         AND (SELECT COUNT(*) FROM passkey_credentials
              WHERE user_id = ? AND revoked_at IS NULL) > 1`,
    )
    .bind(nowSeconds(), credentialId, session.user_id, session.user_id)
    .run();
  if (!revoked?.meta || revoked.meta.changes !== 1) {
    const current = await db
      .prepare("SELECT revoked_at FROM passkey_credentials WHERE id = ? AND user_id = ?")
      .bind(credentialId, session.user_id)
      .first();
    if (!current || current.revoked_at !== null) throw new ApiError(404, "not_found");
    throw new ApiError(409, "last_credential");
  }
  await revokeAllSessions(db, session.user_id);
  await audit(db, "credential_revoked", { userId: session.user_id, credentialId });

  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  headers.append("set-cookie", clearCookieHeader(FULL_COOKIE));
  return new Response(JSON.stringify({ ok: true, reauthRequired: true }), { status: 200, headers });
}

export async function handleRecoveryCodesRegenerate(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: true });
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  await consumeStepUp(db, session);
  const recoveryCodes = await generateRecoveryCodes(db, session.user_id, { revokeExisting: true });
  await audit(db, "recovery_codes_regenerated", { userId: session.user_id });
  return jsonResponse(200, { ok: true, recoveryCodes });
}

export async function handleRecoveryRedeem(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const body = await readJsonBody(request, { maxBytes: 4096 });
  await consumeIpRateLimit(db, env, request, {
    scope: "recovery_redeem",
    windowSeconds: 3600,
    limit: limitFromEnv(env, "RECOVERY_IP_LIMIT", 5),
  });
  await consumeGlobalRateLimit(db, env, {
    scope: "recovery_redeem",
    windowSeconds: 86400,
    limit: limitFromEnv(env, "RECOVERY_GLOBAL_LIMIT", 20),
  });

  if (typeof body.code !== "string" || body.code.length > 128) {
    throw new ApiError(401, "recovery_failed");
  }
  const normalized = body.code.replaceAll("-", "").replaceAll(/\s/g, "").toUpperCase();
  const codeBytes = /^[0-9A-F]{32}$/.test(normalized)
    ? hexToBytes(normalized)
    : new TextEncoder().encode(normalized);
  const hash = await sha256B64u(codeBytes);

  const existing = await db
    .prepare(
      `SELECT rc.id, rc.user_id, u.disabled_at
       FROM recovery_codes rc JOIN admin_users u ON u.id = rc.user_id
       WHERE rc.code_hash = ?`,
    )
    .bind(hash)
    .first();
  if (!existing || existing.disabled_at !== null) throw new ApiError(401, "recovery_failed");

  const claimed = await db
    .prepare(
      `UPDATE recovery_codes SET used_at = ?
       WHERE code_hash = ? AND used_at IS NULL AND revoked_at IS NULL
       RETURNING id, user_id`,
    )
    .bind(nowSeconds(), hash)
    .first();
  if (!claimed) throw new ApiError(401, "recovery_failed");

  const session = await createSession(db, env, { userId: claimed.user_id, kind: "recovery" });
  await audit(db, "recovery_redeemed", { userId: claimed.user_id });
  return sessionResponse(session, { kind: "recovery", extra: { recovery: true } });
}

export async function handleRecoveryRegisterOptions(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireRecoverySession(request, env, { csrf: true });
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });
  const { challenge } = await issueChallenge(db, env, {
    purpose: "register_recovery",
    userId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  return jsonResponse(200, creationOptions(env, {
    challenge,
    userHandleB64u: session.user_handle,
    displayName: session.display_name,
    excludeIds: [],
  }));
}

export async function handleRecoveryRegisterVerify(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  const session = await requireRecoverySession(request, env, { csrf: true });
  const body = await readJsonBody(request, { maxBytes: 16384 });
  const { attested } = await verifyRegistration(db, env, body, "register_recovery", {
    userId: session.user_id,
    sessionTokenHash: session.token_hash,
  });
  const label = validateLabel(body.label, { fallback: "" });
  if (label === null) throw new ApiError(400, "invalid_payload");

  let credential;
  try {
    credential = await insertCredential(db, session.user_id, attested, label);
  } catch (error) {
    if (String(error?.message || "").includes("UNIQUE")) throw new ApiError(400, "registration_failed");
    throw error;
  }

  await revokeSessionByHash(db, session.token_hash);
  await revokeAllSessions(db, session.user_id);
  await audit(db, "recovery_credential_registered", { userId: session.user_id, credentialId: credential.id });

  const fullSession = await createSession(db, env, {
    userId: session.user_id,
    credentialId: credential.id,
    kind: "full",
  });
  return sessionResponse(fullSession, {
    kind: "full",
    clearCookies: [RECOVERY_COOKIE],
    extra: { displayName: session.display_name },
  });
}

export async function handleLogout(request, env) {
  assertSameOrigin(request, env);
  const db = requireDb(env);
  await readJsonBody(request, { maxBytes: 1024 }).catch((error) => {
    if (error instanceof ApiError && error.code === "invalid_json") return {};
    throw error;
  });

  let session = await getSession(request, env, "full");
  let kind = "full";
  if (!session) {
    session = await getSession(request, env, "recovery");
    kind = "recovery";
  }
  if (!session) throw new ApiError(401, "unauthorized");
  await validateCsrf(request, session, env);
  await revokeSessionByHash(db, session.token_hash);
  await audit(db, "session_revoked", { userId: session.user_id, credentialId: session.credential_id });

  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  headers.append("set-cookie", clearCookieHeader(FULL_COOKIE));
  headers.append("set-cookie", clearCookieHeader(RECOVERY_COOKIE));
  void kind;
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

export async function handleMe(request, env) {
  const db = requireDb(env);
  const session = await requireFullSession(request, env, { csrf: false });
  const csrfToken = await currentCsrfToken(db, env, session);
  return jsonResponse(200, {
    displayName: session.display_name,
    csrfToken,
    expiresAt: session.expires_at,
    stepUpRequired: session.step_up_verified_at === null,
  });
}
