// WebAuthn primitives: strict parsing of clientDataJSON / authenticatorData /
// attestationObject, ES256 COSE key extraction, DER->raw signature conversion,
// and native ECDSA verification. Orchestration (challenges, DB) lives in passkey.js.

import { decodeCborComplete } from "./cbor.js";
import { b64uDecode, concatBytes, sha256Bytes, timingSafeEqual } from "./util.js";

export class WebAuthnError extends Error {}

export const FLAG_UP = 0x01;
export const FLAG_UV = 0x04;
export const FLAG_BE = 0x08;
export const FLAG_BS = 0x10;
export const FLAG_AT = 0x40;
export const FLAG_ED = 0x80;

export function flagsInfo(flags) {
  return {
    up: (flags & FLAG_UP) !== 0,
    uv: (flags & FLAG_UV) !== 0,
    be: (flags & FLAG_BE) !== 0,
    bs: (flags & FLAG_BS) !== 0,
    at: (flags & FLAG_AT) !== 0,
    ed: (flags & FLAG_ED) !== 0,
  };
}

export function parseClientDataJSON(bytes, expectedType) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > 8192) {
    throw new WebAuthnError("invalid clientDataJSON");
  }
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new WebAuthnError("invalid clientDataJSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new WebAuthnError("invalid clientDataJSON");
  }
  if (parsed.type !== expectedType) throw new WebAuthnError("wrong clientData type");
  if (typeof parsed.challenge !== "string" || typeof parsed.origin !== "string") {
    throw new WebAuthnError("missing challenge/origin");
  }
  if ("crossOrigin" in parsed && typeof parsed.crossOrigin !== "boolean") {
    throw new WebAuthnError("invalid crossOrigin");
  }
  if ("tokenBinding" in parsed && parsed.tokenBinding !== undefined) {
    throw new WebAuthnError("tokenBinding unsupported");
  }
  let challengeBytes;
  try {
    challengeBytes = b64uDecode(parsed.challenge);
  } catch {
    throw new WebAuthnError("invalid challenge encoding");
  }
  return {
    challenge: parsed.challenge,
    challengeBytes,
    origin: parsed.origin,
    crossOrigin: parsed.crossOrigin === true,
  };
}

function validateCoseEcKey(map) {
  // COSE_Key for an EC2 credential normally carries five entries
  // (kty, alg, crv, x, y) and may include additional parameters (e.g. kid),
  // so do not pin the map size. Require every security-relevant parameter:
  // kty=EC2 (2), alg=ES256 (-7), crv=P-256 (1), and 32-byte coordinates.
  // Additional parameters are ignored and cannot affect key extraction.
  if (!(map instanceof Map)) throw new WebAuthnError("invalid COSE key");
  const kty = map.get(1);
  const alg = map.get(3);
  const crv = map.get(-1);
  const x = map.get(-2);
  const y = map.get(-3);
  if (kty !== 2 || alg !== -7 || crv !== 1) throw new WebAuthnError("unsupported COSE key");
  if (!(x instanceof Uint8Array) || x.length !== 32) throw new WebAuthnError("invalid x coordinate");
  if (!(y instanceof Uint8Array) || y.length !== 32) throw new WebAuthnError("invalid y coordinate");
  return { x, y };
}

export function parseAuthenticatorData(bytes, { requireAttested = false, allowAttested = false } = {}) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 37) {
    throw new WebAuthnError("authenticatorData too short");
  }
  const rpIdHash = bytes.slice(0, 32);
  const flags = bytes[32];
  const info = flagsInfo(flags);
  const signCount = new DataView(bytes.buffer, bytes.byteOffset + 33, 4).getUint32(0, false);

  if (info.ed) throw new WebAuthnError("extensions unsupported");
  if (requireAttested && !info.at) throw new WebAuthnError("attested credential data required");
  if (!allowAttested && info.at) throw new WebAuthnError("unexpected attested credential data");

  let attested = null;
  if (info.at) {
    if (bytes.length < 37 + 18) throw new WebAuthnError("truncated attested credential data");
    const aaguid = bytes.slice(37, 53);
    const credentialIdLength = (bytes[53] << 8) | bytes[54];
    if (credentialIdLength < 1 || credentialIdLength > 1023) {
      throw new WebAuthnError("invalid credential id length");
    }
    const credentialIdStart = 55;
    const credentialIdEnd = credentialIdStart + credentialIdLength;
    if (credentialIdEnd > bytes.length) throw new WebAuthnError("truncated credential id");
    const credentialId = bytes.slice(credentialIdStart, credentialIdEnd);
    const coseBytes = bytes.slice(credentialIdEnd);
    if (coseBytes.length === 0) throw new WebAuthnError("missing COSE key");
    let coseMap;
    try {
      coseMap = decodeCborComplete(coseBytes);
    } catch {
      throw new WebAuthnError("invalid COSE key encoding");
    }
    const { x, y } = validateCoseEcKey(coseMap);
    attested = { aaguid, credentialId, x, y };
  } else if (bytes.length !== 37) {
    throw new WebAuthnError("unexpected trailing authenticatorData");
  }

  return { rpIdHash, flags, ...info, signCount, attested };
}

export function parseAttestationObject(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > 16384) {
    throw new WebAuthnError("invalid attestationObject");
  }
  let obj;
  try {
    obj = decodeCborComplete(bytes);
  } catch {
    throw new WebAuthnError("invalid attestationObject encoding");
  }
  if (!(obj instanceof Map)) throw new WebAuthnError("attestationObject is not a map");
  const fmt = obj.get("fmt");
  const authData = obj.get("authData");
  const attStmt = obj.get("attStmt");
  if (fmt !== "none") throw new WebAuthnError("unsupported attestation format");
  if (!(attStmt instanceof Map) || attStmt.size !== 0) {
    throw new WebAuthnError("expected empty attStmt for none attestation");
  }
  if (!(authData instanceof Uint8Array)) throw new WebAuthnError("missing authData");
  return parseAuthenticatorData(authData, { requireAttested: true, allowAttested: true });
}

function derReadLength(bytes, pos) {
  if (pos >= bytes.length) throw new WebAuthnError("truncated DER length");
  const first = bytes[pos];
  if (first < 0x80) return [first, pos + 1];
  throw new WebAuthnError("non-canonical DER length");
}

function derReadInteger(bytes, pos) {
  if (pos >= bytes.length || bytes[pos] !== 0x02) throw new WebAuthnError("expected DER integer");
  const [length, afterLength] = derReadLength(bytes, pos + 1);
  const start = afterLength;
  const end = start + length;
  if (length === 0 || end > bytes.length) throw new WebAuthnError("invalid DER integer length");
  const value = bytes.slice(start, end);
  if (value[0] & 0x80) throw new WebAuthnError("negative DER integer");
  if (value.length > 1 && value[0] === 0x00 && (value[1] & 0x80) === 0) {
    throw new WebAuthnError("non-canonical DER integer padding");
  }
  const stripped = value[0] === 0x00 && value.length > 1 ? value.slice(1) : value;
  if (stripped.length > 32) throw new WebAuthnError("DER integer too large");
  if (stripped.every((byte) => byte === 0)) throw new WebAuthnError("zero ECDSA component");
  const padded = new Uint8Array(32);
  padded.set(stripped, 32 - stripped.length);
  return [padded, end];
}

export function derSignatureToRaw(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der.length > 128) {
    throw new WebAuthnError("invalid DER signature size");
  }
  if (der[0] !== 0x30) throw new WebAuthnError("expected DER sequence");
  const [sequenceLength, afterLength] = derReadLength(der, 1);
  if (afterLength + sequenceLength !== der.length) {
    throw new WebAuthnError("DER sequence length mismatch");
  }
  const [r, afterR] = derReadInteger(der, afterLength);
  const [s, afterS] = derReadInteger(der, afterR);
  if (afterS !== der.length) throw new WebAuthnError("trailing DER bytes");
  return concatBytes(r, s);
}

// Reject EC points that are not on the P-256 curve at registration time, so
// a structurally valid but cryptographically unusable key is never persisted.
// (WebCrypto importKey performs full point validation.)
export async function assertEcPointOnCurve(x, y) {
  try {
    await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: b64uEncodeBytes(x), y: b64uEncodeBytes(y) },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    throw new WebAuthnError("invalid EC public key point");
  }
}

export async function verifyWebAuthnSignature({ x, y, authenticatorData, clientDataJSON, signatureDer }) {
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: b64uEncodeBytes(x), y: b64uEncodeBytes(y) },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const rawSignature = derSignatureToRaw(signatureDer);
  const clientDataHash = await sha256Bytes(clientDataJSON);
  const signedData = concatBytes(authenticatorData, clientDataHash);
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    rawSignature,
    signedData,
  );
}

// Tiny local encoder (avoid importing b64uEncode for byte arrays already raw).
function b64uEncodeBytes(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function rpIdHashFor(rpId) {
  return sha256Bytes(new TextEncoder().encode(rpId));
}

export function assertOriginAndRp({ clientOrigin, expectedOrigin, rpIdHash, expectedRpIdHash }) {
  if (clientOrigin !== expectedOrigin) throw new WebAuthnError("origin mismatch");
  if (!timingSafeEqual(rpIdHash, expectedRpIdHash)) throw new WebAuthnError("rpIdHash mismatch");
}
