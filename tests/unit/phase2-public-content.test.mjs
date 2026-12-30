// Phase 2 public CMS read API tests: published-only visibility, ordering,
// pagination/filtering, validation, field allowlists, media resolution, and
// existing-route regression. Uses an in-memory fake D1 that pattern-matches
// the SQL emitted by src/lib/content.js (mirroring existing test style);
// the same schemas/queries are additionally exercised against a real
// disposable SQLite database in the manual validation step.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  handleGetPublicArticle,
  handleGetPublicProject,
  handleListPublicArticles,
  handleListPublicProjects,
  handlePublicSiteContent,
} from "../../src/lib/content.js";
import { parseGalleryIds, publicMediaUrl, resolvePublicMedia } from "../../src/lib/media.js";
import worker from "../../src/worker.js";

const ORIGIN = "https://example.test";
const NOW = Math.floor(Date.now() / 1000);
const KEY_A = "media/11111111-1111-4111-8111-111111111111.jpg";
const KEY_B = "media/22222222-2222-4222-8222-222222222222.png";

function mediaRow(over = {}) {
  return {
    id: 1,
    object_key: KEY_A,
    display_name: "Hero photo",
    content_type: "image/jpeg",
    size_bytes: 12345,
    alt_text: "Hero alt",
    caption: "secret caption",
    created_at: NOW,
    updated_at: NOW,
    deleted_at: null,
    ...over,
  };
}

function projectRow(over = {}) {
  return {
    id: 1,
    slug: "alpha",
    title: "Alpha",
    summary: "Sum",
    description: "Desc",
    technologies: JSON.stringify(["Node", 42, "D1"]),
    category: "web",
    links: JSON.stringify([
      { label: "Site", url: "https://example.com", secret: "drop-me" },
      { label: "", url: "https://example.com/empty-label" },
      "not-an-object",
      { label: 7, url: null },
    ]),
    cover_media_id: 1,
    gallery: JSON.stringify([2, 999, 1, "3", 0]),
    status: "published",
    sort_order: 0,
    published_at: NOW - 100,
    created_at: NOW - 500,
    updated_at: NOW - 400,
    deleted_at: null,
    ...over,
  };
}

function articleRow(over = {}) {
  return {
    id: 1,
    slug: "hello",
    title: "Hello",
    excerpt: "Intro",
    body: "Body text",
    categories: JSON.stringify(["news", 5, "tech"]),
    cover_media_id: 1,
    status: "published",
    published_at: NOW - 100,
    seo_title: "SEO title",
    seo_description: "SEO desc",
    created_at: NOW - 500,
    updated_at: NOW - 400,
    deleted_at: null,
    ...over,
  };
}

// Fake D1: handlers SELECT with WHERE/ORDER/LIMIT/OFFSET + COUNT(*).
// This fake faithfully applies the published/visibility filters the SQL
// encodes, then orders and paginates, mirroring SQLite semantics closely
// enough for handler-level assertions. Deleted-media resolution, json_each
// category matching, and LIKE escaping are exercised for real against
// disposable SQLite in the manual validation step.
class Stmt {
  constructor(db, sql) { this.db = db; this.sql = sql; this.params = []; }
  bind(...params) { this.params = params; return this; }
  async first() { return this.db.execFirst(this); }
  async all() { return this.db.execAll(this); }
  async run() { return { success: true, meta: { changes: 0 } }; }
}

class FakeDB {
  constructor({ projects = [], articles = [], media = [], siteContent = [] } = {}) {
    this.projects = projects;
    this.articles = articles;
    this.media = media;
    this.siteContent = siteContent;
    this.statements = [];
  }
  prepare(sql) { return new Stmt(this, sql); }
  projectVisible(row, params) {
    const sqlHasSlug = this._lastSql.includes("slug = ?");
    if (sqlHasSlug) return row.slug === params[0] && row.status === "published" && !row.deleted_at;
    return row.status === "published" && !row.deleted_at;
  }
  _kind(stmt) {
    const sql = stmt.sql;
    if (/FROM projects/.test(sql)) return "projects";
    if (/FROM articles/.test(sql)) return "articles";
    if (/FROM media/.test(sql)) return "media";
    if (/FROM site_content/.test(sql)) return "site_content";
    return "unknown";
  }
  _sorted(rows, kind, stmt) {
    const out = [...rows];
    if (kind === "projects") {
      out.sort((a, b) =>
        (a.sort_order - b.sort_order) ||
        ((b.published_at ?? 0) - (a.published_at ?? 0)) ||
        (b.id - a.id));
    } else if (kind === "articles") {
      out.sort((a, b) => ((b.published_at ?? 0) - (a.published_at ?? 0)) || (b.id - a.id));
    } else if (kind === "site_content") {
      out.sort((a, b) => a.key.localeCompare(b.key));
    }
    if (/LIMIT \? OFFSET \?/.test(stmt.sql)) {
      const [limit, offset] = stmt.params.slice(-2);
      return out.slice(offset, offset + limit);
    }
    return out;
  }
  _articleVisible(row, stmt) {
    const now = stmt.params.find((p) => typeof p === "number" && p >= NOW - 60 && p <= NOW + 60) ?? NOW;
    let ok = row.status === "published" && !row.deleted_at &&
      row.published_at !== null && row.published_at !== undefined && row.published_at <= now;
    if (!ok) return false;
    if (stmt.sql.includes("slug = ?")) ok = row.slug === stmt.params[0];
    if (!ok) return false;
    // Bind order in handler SQL: [now, category?, pattern x3?, limit?, offset?]
    let idx = 1;
    if (stmt.sql.includes("json_each")) {
      const category = stmt.params[idx++];
      let cats = [];
      try { cats = JSON.parse(row.categories || "[]"); } catch { cats = []; }
      if (!cats.includes(category)) return false;
    }
    if (stmt.sql.includes("LIKE")) {
      const pattern = stmt.params[idx];
      const raw = String(pattern).slice(1, -1).replace(/\\(.)/g, "$1");
      const hay = `${row.title} ${row.excerpt} ${row.body}`.toLowerCase();
      if (!hay.includes(raw.toLowerCase())) return false;
    }
    return ok;
  }
  execFirst(stmt) {
    this._lastSql = stmt.sql;
    this.statements.push(stmt);
    const kind = this._kind(stmt);
    if (kind === "projects") {
      const rows = this.projects.filter((r) => this.projectVisible(r, stmt.params));
      if (stmt.sql.startsWith("SELECT id")) return rows[0] || null;
      return { total: rows.length };
    }
    if (kind === "articles") {
      const rows = this.articles.filter((r) => this._articleVisible(r, stmt));
      if (stmt.sql.startsWith("SELECT id")) return rows[0] || null;
      return { total: rows.length };
    }
    if (kind === "media") return this.media.find((r) => r.id === stmt.params[0]) || null;
    return null;
  }
  execAll(stmt) {
    this._lastSql = stmt.sql;
    this.statements.push(stmt);
    const kind = this._kind(stmt);
    if (kind === "projects") {
      return { results: this._sorted(this.projects.filter((r) => this.projectVisible(r, stmt.params)), kind, stmt) };
    }
    if (kind === "articles") {
      return { results: this._sorted(this.articles.filter((r) => this._articleVisible(r, stmt)), kind, stmt) };
    }
    if (kind === "media") {
      const ids = new Set(stmt.params);
      return { results: this.media.filter((r) => ids.has(r.id)) };
    }
    if (kind === "site_content") {
      const rows = this.siteContent.filter((r) => r.lang === "en");
      return { results: this._sorted(rows, kind, stmt) };
    }
    return { results: [] };
  }
}

async function body(res) {
  return JSON.parse(await res.text());
}

test("media helpers: url allowlist, resolution, gallery parsing", () => {
  assert.equal(publicMediaUrl(KEY_A), "/api/public/media/11111111-1111-4111-8111-111111111111.jpg");
  assert.equal(publicMediaUrl("media/22222222-2222-4222-8222-222222222222.png"), "/api/public/media/22222222-2222-4222-8222-222222222222.png");
  assert.equal(publicMediaUrl("media/not-a-uuid.jpg"), null);
  assert.equal(publicMediaUrl("media/11111111-1111-5111-8111-111111111111.jpg"), null);
  assert.equal(publicMediaUrl("media/11111111-1111-4111-8111-111111111111.exe"), null);
  assert.equal(publicMediaUrl("private/11111111-1111-4111-8111-111111111111.jpg"), null);
  assert.equal(publicMediaUrl("media/../11111111-1111-4111-8111-111111111111.jpg"), null);
  assert.equal(publicMediaUrl(null), null);

  assert.deepEqual(resolvePublicMedia(mediaRow()), {
    id: 1,
    key: KEY_A,
    url: "/api/public/media/11111111-1111-4111-8111-111111111111.jpg",
    alt: "Hero alt",
  });
  assert.equal(resolvePublicMedia(mediaRow({ deleted_at: NOW })), null);
  assert.equal(resolvePublicMedia(mediaRow({ object_key: "media/bad.jpg" })), null);
  assert.equal(resolvePublicMedia(null), null);

  assert.deepEqual(parseGalleryIds(JSON.stringify([3, 1, 3, 0, -2, "4", 2.5])), [3, 1, 3]);
  assert.deepEqual(parseGalleryIds("not json"), []);
  assert.deepEqual(parseGalleryIds("{}"), []);
  assert.deepEqual(parseGalleryIds([5]), [5]);
});

test("projects: published-only list, ordering, serialization allowlist", async () => {
  const db = new FakeDB({
    projects: [
      projectRow({ id: 3, slug: "gamma", sort_order: 1, published_at: NOW - 50 }),
      projectRow({ id: 1, slug: "alpha" }),
      projectRow({ id: 5, slug: "draft-one", status: "draft" }),
      projectRow({ id: 6, slug: "arch", status: "archived" }),
      projectRow({ id: 7, slug: "gone", deleted_at: NOW - 10 }),
      projectRow({ id: 2, slug: "beta", published_at: NOW - 10 }),
      projectRow({ id: 4, slug: "delta", published_at: NOW - 10 }),
    ],
    media: [
      mediaRow({ id: 1 }),
      mediaRow({ id: 2, object_key: KEY_B, alt_text: "Second", caption: "hidden-caption" }),
    ],
  });
  const res = await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects`), { DB: db });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("cache-control") || "", /no-store/);
  const data = await body(res);
  assert.equal(data.total, 4);
  assert.deepEqual(data.projects.map((p) => p.slug), ["delta", "beta", "alpha", "gamma"]);
  const alpha = data.projects.find((p) => p.slug === "alpha");
  assert.deepEqual(alpha.cover, {
    id: 1,
    key: KEY_A,
    url: "/api/public/media/11111111-1111-4111-8111-111111111111.jpg",
    alt: "Hero alt",
  });
  assert.deepEqual(alpha.gallery.map((g) => g.id), [2, 1]);
  assert.deepEqual(alpha.technologies, ["Node", "D1"]);
  assert.deepEqual(alpha.links, [{ label: "Site", url: "https://example.com" }]);
  for (const forbidden of ["status", "created_at", "updated_at", "deleted_at", "cover_media_id", "gallery_media_ids"]) {
    assert.equal(forbidden in alpha, false, `project leaks ${forbidden}`);
  }
  for (const m of [alpha.cover, ...alpha.gallery]) {
    assert.deepEqual(Object.keys(m).sort(), ["alt", "id", "key", "url"]);
  }
  assert.equal(JSON.stringify(data).includes("hidden-caption"), false);
  assert.equal(JSON.stringify(data).includes("secret"), false);
});

test("projects: pagination shape, defaults, cap, and invalid params", async () => {
  const rows = Array.from({ length: 60 }, (_, i) =>
    projectRow({ id: i + 1, slug: `p-${i + 1}`, sort_order: i + 1 }));
  const db = new FakeDB({ projects: rows, media: [] });

  let data = await body(await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects`), { DB: db }));
  assert.equal(data.page, 1);
  assert.equal(data.pageSize, 25);
  assert.equal(data.total, 60);
  assert.equal(data.projects.length, 25);

  data = await body(await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects?page=3&pageSize=25`), { DB: db }));
  assert.equal(data.projects.length, 10);

  data = await body(await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects?pageSize=999`), { DB: db }));
  assert.equal(data.pageSize, 50);
  assert.equal(data.projects.length, 50);

  for (const qs of ["page=0", "page=-1", "page=abc", "page=1.5", "pageSize=0", "page=1001"]) {
    await assert.rejects(
      handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects?${qs}`), { DB: db }),
      (err) => err.status === 400 && err.code === "invalid_pagination",
      qs,
    );
  }
});

test("project detail: 404 for draft/archived/deleted/unknown/malformed slugs", async () => {
  const db = new FakeDB({
    projects: [
      projectRow({ slug: "live" }),
      projectRow({ id: 2, slug: "drafty", status: "draft" }),
      projectRow({ id: 3, slug: "old", status: "archived" }),
      projectRow({ id: 4, slug: "trashed", deleted_at: NOW }),
    ],
    media: [mediaRow()],
  });
  const ok = await handleGetPublicProject(new Request(`${ORIGIN}/api/public/projects/live`), { DB: db }, { id: "live" });
  assert.equal(ok.status, 200);
  assert.equal((await body(ok)).project.slug, "live");

  for (const slug of ["drafty", "old", "trashed", "missing", "Bad Slug", "..", "a".repeat(81)]) {
    await assert.rejects(
      handleGetPublicProject(new Request(`${ORIGIN}/api/public/projects/x`), { DB: db }, { id: slug }),
      (err) => err.status === 404 && err.code === "not_found",
      slug,
    );
  }
});

test("articles: published-and-due only, ordering, category + q filters", async () => {
  const future = NOW + 10_000;
  const db = new FakeDB({
    articles: [
      articleRow({ id: 1, slug: "old-post", published_at: NOW - 300, categories: JSON.stringify(["life"]) }),
      articleRow({ id: 2, slug: "new-post", published_at: NOW - 100, categories: JSON.stringify(["tech", "news"]) }),
      articleRow({ id: 3, slug: "same-time", published_at: NOW - 100, categories: JSON.stringify(["life"]) }),
      articleRow({ id: 4, slug: "future-post", published_at: future }),
      articleRow({ id: 5, slug: "draft-post", status: "draft", published_at: NOW - 10 }),
      articleRow({ id: 6, slug: "arch-post", status: "archived", published_at: NOW - 10 }),
      articleRow({ id: 7, slug: "gone-post", deleted_at: NOW, published_at: NOW - 10 }),
      articleRow({ id: 8, slug: "undated", published_at: null }),
      articleRow({ id: 9, slug: "needle-post", published_at: NOW - 50, title: "A Needle Story", body: "hay", categories: JSON.stringify(["stories"]) }),
    ],
    media: [mediaRow()],
  });

  let data = await body(await handleListPublicArticles(new Request(`${ORIGIN}/api/public/articles`), { DB: db }));
  assert.deepEqual(data.articles.map((a) => a.slug), ["needle-post", "same-time", "new-post", "old-post"]);
  assert.equal(data.total, 4);
  const listing = data.articles;

  data = await body(await handleListPublicArticles(new Request(`${ORIGIN}/api/public/articles?category=tech`), { DB: db }));
  assert.deepEqual(data.articles.map((a) => a.slug), ["new-post"]);

  data = await body(await handleListPublicArticles(new Request(`${ORIGIN}/api/public/articles?q=NEEDLE`), { DB: db }));
  assert.deepEqual(data.articles.map((a) => a.slug), ["needle-post"]);

  const longQ = await handleListPublicArticles(
    new Request(`${ORIGIN}/api/public/articles?q=${"x".repeat(500)}`), { DB: db });
  assert.equal(longQ.status, 200);
  assert.equal((await body(longQ)).total, 0);

  for (const qs of ["category=" + "c".repeat(41), "page=abc", "pageSize=-1"]) {
    await assert.rejects(
      handleListPublicArticles(new Request(`${ORIGIN}/api/public/articles?${qs}`), { DB: db }),
      (err) => err.status === 400,
      qs,
    );
  }
  await assert.rejects(
    handleListPublicArticles(
      new Request(`${ORIGIN}/api/public/articles?category=${encodeURIComponent("bad\x01cat")}`), { DB: db }),
    (err) => err.status === 400 && err.code === "invalid_category",
  );

  const serialized = listing.find((a) => a.slug === "new-post");
  assert.deepEqual(serialized.categories, ["tech", "news"]);
  for (const forbidden of ["status", "created_at", "updated_at", "deleted_at", "cover_media_id"]) {
    assert.equal(forbidden in serialized, false, `article leaks ${forbidden}`);
  }
});

test("article detail: future/draft/archived/deleted/unknown -> 404; null published_at -> 404", async () => {
  const db = new FakeDB({
    articles: [
      articleRow({ slug: "live" }),
      articleRow({ id: 2, slug: "future", published_at: NOW + 100 }),
      articleRow({ id: 3, slug: "drafty", status: "draft" }),
      articleRow({ id: 4, slug: "undated", published_at: null }),
    ],
    media: [mediaRow()],
  });
  const ok = await handleGetPublicArticle(new Request(`${ORIGIN}/api/public/articles/live`), { DB: db }, { id: "live" });
  assert.equal(ok.status, 200);
  const article = (await body(ok)).article;
  assert.equal(article.cover.key, KEY_A);
  assert.deepEqual(article.categories, ["news", "tech"]);

  for (const slug of ["future", "drafty", "undated", "missing"]) {
    await assert.rejects(
      handleGetPublicArticle(new Request(`${ORIGIN}/api/public/articles/x`), { DB: db }, { id: slug }),
      (err) => err.status === 404 && err.code === "not_found",
      slug,
    );
  }
});

test("empty sets and missing keys are valid empty responses", async () => {
  const db = new FakeDB();
  const projects = await body(await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects`), { DB: db }));
  assert.deepEqual(projects, { projects: [], total: 0, page: 1, pageSize: 25 });
  const articles = await body(await handleListPublicArticles(new Request(`${ORIGIN}/api/public/articles`), { DB: db }));
  assert.deepEqual(articles, { articles: [], total: 0, page: 1, pageSize: 25 });
  const site = await body(await handlePublicSiteContent(new Request(`${ORIGIN}/api/public/site-content`), { DB: db }));
  assert.deepEqual(site, { values: {} });
});

test("site-content: en pairs only, missing keys absent, proto keys safe", async () => {
  const db = new FakeDB({
    siteContent: [
      { key: "hero_title", lang: "en", value: "Hello", updated_at: NOW },
      { key: "hero_title", lang: "fr", value: "Bonjour", updated_at: NOW },
      { key: "__proto__", lang: "en", value: "polluted?", updated_at: NOW },
      { key: "constructor", lang: "en", value: "ctor", updated_at: NOW },
    ],
  });
  const res = await handlePublicSiteContent(new Request(`${ORIGIN}/api/public/site-content`), { DB: db });
  assert.equal(res.status, 200);
  const data = await body(res);
  assert.equal(data.values.hero_title, "Hello");
  assert.equal(Object.prototype.hasOwnProperty.call(data.values, "__proto__"), true);
  assert.equal(data.values["__proto__"], "polluted?");
  assert.equal({}.polluted, undefined);
  assert.equal(data.values.constructor, "ctor");
  assert.equal("hero_subtitle" in data.values, false);
});

test("media resolution: soft-deleted/missing/dangling refs become null or omitted", async () => {
  const db = new FakeDB({
    projects: [projectRow({ cover_media_id: 9, gallery: JSON.stringify([8, 1]) })],
    media: [mediaRow({ id: 1, deleted_at: NOW })],
  });
  const data = await body(await handleListPublicProjects(new Request(`${ORIGIN}/api/public/projects`), { DB: db }));
  assert.equal(data.projects[0].cover, null);
  assert.deepEqual(data.projects[0].gallery, []);
});

test("worker routing: new public routes wired; existing routes + 404/405 intact", async () => {
  const db = new FakeDB({
    projects: [projectRow()],
    articles: [articleRow()],
    media: [mediaRow()],
    siteContent: [{ key: "hero_title", lang: "en", value: "Hello", updated_at: NOW }],
  });
  const env = { DB: db, ORIGIN, RP_ID: "example.test", RP_NAME: "Test Admin", ENVIRONMENT: "local" };

  for (const path of [
    "/api/public/projects",
    "/api/public/projects/alpha",
    "/api/public/articles",
    "/api/public/articles/hello",
    "/api/public/site-content",
    "/api/public/projects/",
  ]) {
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`), env);
    assert.equal(res.status, 200, path);
  }

  const health = await worker.fetch(new Request(`${ORIGIN}/api/health`), env);
  assert.equal(health.status, 200);
  assert.deepEqual(await body(health), { ok: true });

  const status = await worker.fetch(new Request(`${ORIGIN}/api/public/status`), env);
  assert.equal(status.status, 200);

  const missing = await worker.fetch(new Request(`${ORIGIN}/api/public/projects/nope`), env);
  assert.equal(missing.status, 404);
  assert.deepEqual(await body(missing), { error: "not_found" });

  const wrongMethod = await worker.fetch(new Request(`${ORIGIN}/api/public/projects`, { method: "POST" }), env);
  assert.equal(wrongMethod.status, 405);
  assert.deepEqual(await body(wrongMethod), { error: "method_not_allowed" });

  const unknown = await worker.fetch(new Request(`${ORIGIN}/api/nope`), env);
  assert.equal(unknown.status, 404);
});
