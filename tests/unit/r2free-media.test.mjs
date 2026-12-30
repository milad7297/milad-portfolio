// R2-free media source validation/resolution unit tests (pure functions).
// Covers the asset-path and external-URL normalizers that registration and
// the public serializers rely on, plus defensive re-validation of stored
// rows in resolvePublicMedia. Handler-level behaviour (auth, atomicity,
// duplicates, rate limits) is covered in phase4-media/final-hardening.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  normalizeAssetPath,
  normalizeExternalImageUrl,
  normalizeMediaSource,
  resolvePublicMedia,
} from "../../src/lib/media.js";

test("normalizeAssetPath: accepts and normalizes repository paths", () => {
  assert.deepEqual(normalizeAssetPath("/images/hero.jpg"), {
    kind: "asset", url: "/images/hero.jpg", contentType: "image/jpeg",
  });
  assert.deepEqual(normalizeAssetPath("images/hero.JPEG"), {
    kind: "asset", url: "/images/hero.jpeg", contentType: "image/jpeg",
  });
  assert.deepEqual(normalizeAssetPath("/a/b/c-d_e.f/photo.PNG"), {
    kind: "asset", url: "/a/b/c-d_e.f/photo.png", contentType: "image/png",
  });
  assert.deepEqual(normalizeAssetPath("/images/photo.webp"), {
    kind: "asset", url: "/images/photo.webp", contentType: "image/webp",
  });
  // Surrounding whitespace is trimmed (admin paste ergonomics).
  assert.equal(normalizeAssetPath("  /images/hero.jpg  ")?.url, "/images/hero.jpg");
});

test("normalizeAssetPath: rejects traversal, encodings, non-images, unsafe shapes", () => {
  const rejected = [
    "",
    "   ",
    "/images/x.svg",
    "/images/x.gif",
    "/images/x.bmp",
    "/images/x.jpg.exe",
    "/images/x",
    "/images/../secret.jpg",
    "/images/%2e%2e/secret.jpg",
    "/images/%2e/secret.jpg",
    "/images/100%.jpg",
    "/images\\evil.jpg",
    "\\images\\evil.jpg",
    "C:/images/x.jpg",
    "/images//double.jpg",
    "//images/x.jpg",
    "/images/./x.jpg",
    "/images/.hidden.jpg",
    "/images/x..jpg",
    "/images/x.jpg?v=1",
    "/images/x.jpg#frag",
    "/api/images/x.jpg",
    "/api/x.jpg",
    "/images/x y.jpg",
    "/images/x\ty.jpg",
    "/images/x.jpg/extra",
    `/${"a".repeat(130)}.jpg`, // exceeds the object_key 128-char cap
    null,
    undefined,
    42,
    {},
  ];
  for (const value of rejected) {
    assert.equal(normalizeAssetPath(value), null, JSON.stringify(value));
  }
});

test("normalizeExternalImageUrl: accepts strict https image URLs and normalizes them", () => {
  assert.deepEqual(normalizeExternalImageUrl("https://cdn.example.com/a/b.JPG"), {
    kind: "url", url: "https://cdn.example.com/a/b.jpg", contentType: "image/jpeg",
  });
  assert.deepEqual(normalizeExternalImageUrl("https://CDN.Example.COM/img/photo.JPEG?sign=abc&exp=1"), {
    kind: "url", url: "https://cdn.example.com/img/photo.jpeg?sign=abc&exp=1", contentType: "image/jpeg",
  });
  assert.deepEqual(normalizeExternalImageUrl("https://images.example.co.uk/x/y/z.webp"), {
    kind: "url", url: "https://images.example.co.uk/x/y/z.webp", contentType: "image/webp",
  });
  // Non-default ports and deep paths are fine; host is lowercased by URL.
  assert.equal(
    normalizeExternalImageUrl("https://example.com:8443/a.png")?.url,
    "https://example.com:8443/a.png",
  );
});

test("normalizeExternalImageUrl: rejects unsafe schemes, credentials, fragments, non-images", () => {
  const rejected = [
    "http://example.com/x.jpg",
    "https://user@example.com/x.jpg",
    "https://user:pass@example.com/x.jpg",
    "https://example.com/x.jpg#frag",
    "https://example.com/x.svg",
    "https://example.com/x.gif",
    "https://example.com/x",
    "https://example.com/x.jpg.exe",
    "https://localhost/x.jpg",
    "https://example/x.jpg",
    "https://127.0.0.1/x.jpg",
    "https://example.com./x.jpg",
    "https://-example.com/x.jpg",
    "https://exam ple.com/x.jpg",
    "https://example.com/x%2ey.jpg",
    "https://example.com/a/../x.jpg", // URL parser resolves; stored form differs -> still an image path; see below
    "javascript://example.com/x.jpg",
    "data:image/png;base64,AAAA",
    "//example.com/x.jpg",
    "",
    null,
    7,
  ];
  for (const value of rejected) {
    if (value === "https://example.com/a/../x.jpg") continue; // normalized by URL parser to /x.jpg; acceptable
    assert.equal(normalizeExternalImageUrl(value), null, JSON.stringify(value));
  }
  assert.equal(normalizeExternalImageUrl("https://example.com/a/../x.jpg")?.url, "https://example.com/x.jpg");
  // Whole encoded dot segments are resolved by the URL parser itself; only
  // the canonical result is stored, so this is normalization, not traversal.
  assert.equal(normalizeExternalImageUrl("https://example.com/%2e%2e/x.jpg")?.url, "https://example.com/x.jpg");
});

test("normalizeMediaSource: classification, same-origin URLs, scheme rejection", () => {
  const origin = "https://milad.xyz.ci";
  assert.deepEqual(normalizeMediaSource("/images/hero.jpg", { origin }), {
    kind: "asset", url: "/images/hero.jpg", contentType: "image/jpeg",
  });
  // Same-origin absolute URL collapses to its asset path.
  assert.deepEqual(normalizeMediaSource("https://milad.xyz.ci/images/hero.png", { origin }), {
    kind: "asset", url: "/images/hero.png", contentType: "image/png",
  });
  // A different host stays an external URL.
  assert.equal(normalizeMediaSource("https://milad.xyz.ci.evil.example/hero.png", { origin })?.kind, "url");
  // Other-origin http(s) image on the same host name with http is rejected.
  assert.equal(normalizeMediaSource("http://milad.xyz.ci/images/hero.png", { origin }), null);

  const rejected = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)//.jpg",
    "data:image/jpeg;base64,/9j/x.jpg",
    "blob:https://example.com/uuid",
    "file:///etc/passwd.jpg",
    "ftp://example.com/x.jpg",
    "C:\\images\\x.jpg",
    "~/images/x.jpg",
    "//example.com/x.jpg",
    "https:example.com/x.jpg",
  ];
  for (const value of rejected) {
    assert.equal(normalizeMediaSource(value, { origin }), null, value);
  }
  assert.equal(normalizeMediaSource(undefined, { origin }), null);
  assert.equal(normalizeMediaSource(null, { origin }), null);
  assert.equal(normalizeMediaSource(123, { origin }), null);
});

const baseRow = {
  id: 5, object_key: "/images/hero.jpg", alt_text: "Hero alt", deleted_at: null,
  source_kind: "asset", source_url: "/images/hero.jpg",
};

test("resolvePublicMedia: asset/url rows resolve to their validated source", () => {
  assert.deepEqual(resolvePublicMedia(baseRow), {
    id: 5, key: "/images/hero.jpg", url: "/images/hero.jpg", alt: "Hero alt",
  });
  assert.deepEqual(
    resolvePublicMedia({
      ...baseRow,
      object_key: "url:abc123",
      source_kind: "url",
      source_url: "https://cdn.example.com/hero.png",
    }),
    { id: 5, key: "url:abc123", url: "https://cdn.example.com/hero.png", alt: "Hero alt" },
  );
});

test("resolvePublicMedia: tampered/stale stored sources resolve to null, never raw", () => {
  // Stored asset that would no longer validate.
  assert.equal(resolvePublicMedia({ ...baseRow, source_url: "/images/evil.svg" }), null);
  assert.equal(resolvePublicMedia({ ...baseRow, source_url: "/images/../secret.jpg" }), null);
  assert.equal(resolvePublicMedia({ ...baseRow, source_url: "images/hero.jpg" }), null, "unnormalized stored form rejected");
  // Stored external URL downgraded to http or given credentials.
  assert.equal(resolvePublicMedia({ ...baseRow, source_kind: "url", source_url: "http://cdn.example.com/hero.jpg" }), null);
  assert.equal(resolvePublicMedia({ ...baseRow, source_kind: "url", source_url: "https://u:p@cdn.example.com/hero.jpg" }), null);
  assert.equal(resolvePublicMedia({ ...baseRow, source_kind: "url", source_url: "javascript:alert(1)" }), null);
  // Unknown kind without a legacy-shaped key.
  assert.equal(resolvePublicMedia({ ...baseRow, source_kind: "mystery", source_url: "/images/hero.jpg" }), null);
  // Deleted asset rows never resolve.
  assert.equal(resolvePublicMedia({ ...baseRow, deleted_at: 1700000000 }), null);
  assert.equal(resolvePublicMedia(null), null);
  assert.equal(resolvePublicMedia(undefined), null);
});

test("resolvePublicMedia: legacy r2 rows keep the historical token shape", () => {
  const legacy = {
    id: 9,
    object_key: "media/11111111-1111-4111-8111-111111111111.jpg",
    alt_text: "Legacy alt",
    deleted_at: null,
    source_kind: "r2",
    source_url: null,
  };
  assert.deepEqual(resolvePublicMedia(legacy), {
    id: 9,
    key: "media/11111111-1111-4111-8111-111111111111.jpg",
    url: "/api/public/media/11111111-1111-4111-8111-111111111111.jpg",
    alt: "Legacy alt",
  });
  // Pre-migration rows (no source columns at all) behave the same.
  const preMigration = { id: 9, object_key: legacy.object_key, alt_text: "Legacy alt", deleted_at: null };
  assert.equal(resolvePublicMedia(preMigration)?.url, "/api/public/media/11111111-1111-4111-8111-111111111111.jpg");
  assert.equal(resolvePublicMedia({ ...legacy, deleted_at: 1 }), null);
});
