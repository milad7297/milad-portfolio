// Unit tests for pure Worker library functions (no network, no D1).
// Run: npm run test:unit

import { test } from "node:test";
import assert from "node:assert/strict";

import { validateContact, validateStatus, validateLabel, CONTACT_TOPICS } from "../../src/lib/validation.js";
import {
  b64uEncode,
  b64uDecode,
  sha256B64u,
  timingSafeEqual,
  escapeLike,
  truncateUtf8,
  parsePositiveInt,
} from "../../src/lib/util.js";
import { decodeCbor, decodeCborComplete, CborError } from "../../src/lib/cbor.js";
import { parseCookies } from "../../src/lib/http.js";
import {
  flagsInfo,
  parseClientDataJSON,
  parseAuthenticatorData,
  derSignatureToRaw,
  WebAuthnError,
} from "../../src/lib/webauthn.js";

const enc = new TextEncoder();
const validContact = {
  name: "Test Visitor",
  email: "visitor@example.com",
  topic: "Web security",
  message: "Hello there.",
};

test("validateContact accepts a valid submission and trims fields", () => {
  const result = validateContact({ ...validContact, name: "  Test Visitor  " });
  assert.equal(result.ok, true);
  assert.equal(result.value.name, "Test Visitor");
});

test("validateContact rejects bad email, topic, long message, control chars", () => {
  assert.equal(validateContact({ ...validContact, email: "nope" }).fields.email, "invalid");
  assert.equal(validateContact({ ...validContact, topic: "Hacking services" }).fields.topic, "invalid");
  assert.equal(validateContact({ ...validContact, message: "x".repeat(4001) }).fields.message, "invalid");
  assert.equal(validateContact({ ...validContact, name: "Bad\u0001Name" }).fields.name, "invalid");
  assert.equal(validateContact({ ...validContact, message: "line\nbreak is ok" }).ok, true);
  assert.equal(validateContact(null).ok, false);
  assert.equal(validateContact(["array"]).ok, false);
});

test("validateContact accepts every allowed topic", () => {
  for (const topic of CONTACT_TOPICS) {
    assert.equal(validateContact({ ...validContact, topic }).ok, true, topic);
  }
});

test("validateStatus and validateLabel", () => {
  assert.equal(validateStatus("new"), true);
  assert.equal(validateStatus("bogus"), false);
  assert.equal(validateLabel("  Laptop  "), "Laptop");
  assert.equal(validateLabel(""), "");
  assert.equal(validateLabel("x".repeat(81)), null);
  assert.equal(validateLabel(42), null);
});

test("base64url round-trip and strictness", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  assert.deepEqual([...b64uDecode(b64uEncode(bytes))], [...bytes]);
  assert.equal(b64uEncode(new Uint8Array([])), "");
  assert.throws(() => b64uDecode("not!base64url"));
  assert.throws(() => b64uDecode("AB=C")); // padding in middle rejected by decoder path
});

test("sha256B64u matches known digest of empty input", async () => {
  // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  const digest = await sha256B64u(new Uint8Array([]));
  assert.equal(b64uDecode(digest).length, 32);
  assert.equal(Buffer.from(b64uDecode(digest)).toString("hex"),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("timingSafeEqual semantics", () => {
  assert.equal(timingSafeEqual("abc", "abc"), true);
  assert.equal(timingSafeEqual("abc", "abd"), false);
  assert.equal(timingSafeEqual("abc", "abcd"), false);
  assert.equal(timingSafeEqual(null, "abc"), false);
});

test("escapeLike and truncateUtf8", () => {
  assert.equal(escapeLike("50%_off\\"), "50\\%\\_off\\\\");
  const truncated = truncateUtf8("åß∂ƒ©˙∆˚¬", 8); // multibyte characters
  assert.ok(new TextEncoder().encode(truncated).length <= 8);
  assert.equal(truncateUtf8("short", 100), "short");
});

test("parsePositiveInt", () => {
  assert.equal(parsePositiveInt("42"), 42);
  assert.equal(parsePositiveInt("0"), null);
  assert.equal(parsePositiveInt("-3"), null);
  assert.equal(parsePositiveInt("abc"), null);
  assert.equal(parsePositiveInt("abc", 7), null); // present-but-invalid: no fallback
  assert.equal(parsePositiveInt(null, 7), 7); // missing: fallback applies
  assert.equal(parsePositiveInt("", 7), 7);
  assert.equal(parsePositiveInt("999999999999999999999"), null);
});

test("CBOR primitives: uint, negative, text, bytes, array, map", () => {
  assert.equal(decodeCborComplete(new Uint8Array([0x17])), 23);
  assert.equal(decodeCborComplete(new Uint8Array([0x20])), -1);
  assert.equal(decodeCborComplete(new Uint8Array([0x26])), -7);
  assert.equal(decodeCborComplete(new Uint8Array([0x62, 0x61, 0x62])), "ab");
  assert.deepEqual([...decodeCborComplete(new Uint8Array([0x43, 1, 2, 3]))], [1, 2, 3]);
  assert.deepEqual(decodeCborComplete(new Uint8Array([0x83, 1, 2, 3])), [1, 2, 3]);
  const mapBytes = new Uint8Array([0xa2, 0x01, 0x02, 0x03, 0x26]); // {1:2, 3:-7}
  const map = decodeCborComplete(mapBytes);
  assert.ok(map instanceof Map);
  assert.equal(map.get(1), 2);
  assert.equal(map.get(3), -7);
  const partial = decodeCbor(new Uint8Array([0x01, 0x02]));
  assert.equal(partial.value, 1);
  assert.equal(partial.offset, 1);
  assert.throws(() => decodeCbor(new Uint8Array([0x5f])), CborError); // indefinite length
  assert.throws(() => decodeCborComplete(new Uint8Array([0x01, 0x02])), CborError); // trailing data
});

test("parseCookies splits pairs and keeps values verbatim", () => {
  const req = new Request("http://localhost/", { headers: { cookie: "a=1; b=hello%20world; __Host-x=abc==" } });
  const cookies = parseCookies(req);
  assert.equal(cookies.get("a"), "1");
  assert.equal(cookies.get("b"), "hello%20world");
  assert.equal(cookies.get("__Host-x"), "abc==");
});

test("flagsInfo decodes UP/UV/BE/BS/AT/ED", () => {
  assert.deepEqual(flagsInfo(0x05), { up: true, uv: true, be: false, bs: false, at: false, ed: false });
  assert.deepEqual(flagsInfo(0x40), { up: false, uv: false, be: false, bs: false, at: true, ed: false });
});

test("parseClientDataJSON validates type and decodes challenge", () => {
  const payload = JSON.stringify({
    type: "webauthn.get",
    challenge: b64uEncode(new Uint8Array(32).fill(7)),
    origin: "https://example.com",
    crossOrigin: false,
  });
  const parsed = parseClientDataJSON(enc.encode(payload), "webauthn.get");
  assert.equal(parsed.origin, "https://example.com");
  assert.equal(parsed.challengeBytes.length, 32);
  assert.equal(parsed.crossOrigin, false);
  assert.throws(() => parseClientDataJSON(enc.encode(payload), "webauthn.create"), WebAuthnError);
});

test("parseAuthenticatorData requires exactly 37 bytes without attestation", () => {
  const good = new Uint8Array(37);
  good[32] = 0x05; // UP|UV
  const parsed = parseAuthenticatorData(good);
  assert.equal(parsed.up, true);
  assert.equal(parsed.uv, true);
  assert.equal(parsed.signCount, 0);
  assert.throws(() => parseAuthenticatorData(new Uint8Array(36)), WebAuthnError);
  assert.throws(() => parseAuthenticatorData(new Uint8Array(38)), WebAuthnError);
  const withEd = new Uint8Array(37); withEd[32] = 0x85;
  assert.throws(() => parseAuthenticatorData(withEd), WebAuthnError);
});

test("derSignatureToRaw converts a minimal DER signature", () => {
  // SEQUENCE { INTEGER 1, INTEGER 2 } with short-form lengths.
  const der = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
  const raw = derSignatureToRaw(der);
  assert.equal(raw.length, 64);
  assert.equal(raw[31], 1);
  assert.equal(raw[63], 2);
  assert.throws(() => derSignatureToRaw(new Uint8Array([0x30, 0x00])), WebAuthnError);
});
