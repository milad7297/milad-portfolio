// Audit-remediation UI regression tests (L8/L9). Loads the real
// public/admin/admin.js in a Node vm context with a minimal hand-rolled
// DOM stub (no new dependencies) and a scripted fetch. Exercises the
// actual replaceMedia / loadCmsPanels / save* functions from the shipped
// file. This is a function-level harness, not a browser test — real
// browser behaviour (passkeys, rendering) remains unverified here.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const ADMIN_JS = new URL("../../public/admin/admin.js", import.meta.url);

class StubElement {
  constructor(tag = "div") {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this._text = "";
    this.className = "";
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.checked = false;
    this.files = null;
    this.src = "";
    this.alt = "";
    this.type = "";
    this.loading = "";
    this.rows = 0;
    this.maxLength = 0;
    this.attrs = {};
    this.listeners = {};
  }
  set textContent(v) {
    this._text = String(v ?? "");
    if (v !== "") this.children = [];
  }
  get textContent() {
    if (this._text !== "") return this._text;
    return this.children.map((c) => c.textContent).join("");
  }
  append(...kids) { this.children.push(...kids); }
  appendChild(kid) { this.children.push(kid); return kid; }
  replaceChildren(...kids) { this.children = [...kids]; this._text = ""; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  setAttribute(k, v) { this.attrs[k] = v; }
  scrollIntoView() {}
  remove() {}
}

function jsonResponse(status, payload) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => payload,
  };
}

async function makeAdminUi(fetchHandler) {
  const byId = new Map();
  const requests = [];
  const documentStub = {
    body: new StubElement("body"),
    getElementById(id) {
      if (!byId.has(id)) byId.set(id, new StubElement("div"));
      return byId.get(id);
    },
    createElement(tag) { return new StubElement(tag); },
  };
  const sandbox = {
    console,
    document: documentStub,
    fetch: async (path, opts = {}) => {
      const entry = { path: String(path), method: opts.method || "GET", body: opts.body ?? null };
      requests.push(entry);
      return fetchHandler(entry);
    },
    FormData,
    URLSearchParams,
    btoa, atob,
    setTimeout, clearTimeout,
  };
  sandbox.window = {
    confirm: () => true,
    PublicKeyCredential: undefined,
  };
  sandbox.navigator = { credentials: null };
  sandbox.globalThis = sandbox;

  vm.createContext(sandbox);
  const code = await readFile(ADMIN_JS, "utf8");
  vm.runInContext(code, sandbox, { filename: "admin.js" });
  // Let init()'s status/me fetches settle against the stub handler.
  await new Promise((r) => setTimeout(r, 0));
  await new Promise((r) => setTimeout(r, 0));

  return {
    sandbox,
    requests,
    el: (id) => documentStub.getElementById(id),
    evalIn: (expr) => vm.runInContext(expr, sandbox),
  };
}

function defaultInitRoutes({ path }) {
  if (path === "/api/public/status") return jsonResponse(200, { environment: "local", initialized: true });
  if (path === "/api/admin/me") return jsonResponse(401, { error: "unauthorized" });
  return null;
}

const mediaRow = (id, extra = {}) => ({
  id,
  object_key: `media/00000000-0000-4000-8000-00000000000${id}.jpg`,
  display_name: `file-${id}.jpg`,
  content_type: "image/jpeg",
  size_bytes: 1234,
  alt_text: "alt",
  caption: "",
  referenced_by: "draft",
  created_at: 1700000000,
  updated_at: 1700000000,
  deleted_at: null,
  purge_eligible_at: null,
  ...extra,
});

test("L8: successful replace selects and displays the newly created media", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "POST" && path === "/api/admin/media/7/replace") {
      return jsonResponse(201, { media: mediaRow(99), replaced_media_id: 7 });
    }
    if (method === "GET" && path.startsWith("/api/admin/media?")) {
      return jsonResponse(200, { media: [mediaRow(99)], total: 1, page: 1, pageSize: 25 });
    }
    if (method === "GET" && path === "/api/admin/media/99") {
      return jsonResponse(200, { media: mediaRow(99) });
    }
    if (method === "GET" && path === "/api/admin/media/7") {
      return jsonResponse(200, { media: mediaRow(7) });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.media.selectedId = 7");
  ui.el("mediaReplaceFile").files = [{ name: "new.jpg" }];
  await ui.sandbox.replaceMedia();

  assert.equal(ui.evalIn("cmsState.media.selectedId"), 99, "selection moves to the new media id");
  assert.ok(
    ui.requests.some((r) => r.method === "GET" && r.path === "/api/admin/media/99"),
    "detail panel loads the new media",
  );
  assert.ok(
    !ui.requests.some((r) => r.method === "GET" && r.path === "/api/admin/media/7"),
    "detail panel never reloads the superseded media",
  );
  assert.match(ui.el("mPreview").src, /\/api\/admin\/media\/99\/content$/, "preview shows the new media");
});

test("L9: panel load failures are visible in their own panel error area", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "GET" && path.startsWith("/api/admin/projects")) {
      return jsonResponse(500, { error: "internal_error" });
    }
    if (method === "GET" && path.startsWith("/api/admin/articles")) {
      return jsonResponse(200, { articles: [], total: 0, page: 1, pageSize: 25 });
    }
    if (method === "GET" && path.startsWith("/api/admin/media")) {
      return jsonResponse(200, { media: [], total: 0, page: 1, pageSize: 25 });
    }
    if (method === "GET" && path.startsWith("/api/admin/site-content")) {
      return jsonResponse(200, { entries: [], languages: ["en"] });
    }
    if (method === "GET" && path.startsWith("/api/admin/audit-log")) {
      return jsonResponse(200, { auditLog: [], total: 0, page: 1, pageSize: 25 });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  await ui.sandbox.loadCmsPanels();

  assert.match(ui.el("projError").textContent, /Could not load projects/, "projects failure is surfaced");
  assert.equal(ui.el("projError").hidden, false);
  assert.equal(ui.el("artError").textContent, "", "healthy panels show no error");
  assert.equal(ui.el("mediaError").textContent, "");
  assert.equal(ui.el("siteError").textContent, "");
  assert.equal(ui.el("auditError").textContent, "");
  assert.match(ui.el("articlesList").textContent, /No articles found/);
});

test("L9: successful project save + failed refresh reports saved-but-refresh-failed, not save-failed", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "PATCH" && path === "/api/admin/projects/5") {
      return jsonResponse(200, { project: { id: 5 } });
    }
    if (method === "GET" && path.startsWith("/api/admin/projects")) {
      return jsonResponse(500, { error: "internal_error" });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.projects.editingId = 5");
  ui.el("pSlug").value = "demo";
  ui.el("pTitle").value = "Demo";
  await ui.sandbox.saveProject();

  assert.equal(ui.el("projOk").textContent, "Project saved.", "success message survives the refresh failure");
  assert.match(ui.el("projectFormError").textContent, /saved, but refreshing this panel failed/);
  assert.doesNotMatch(ui.el("projectFormError").textContent, /Could not save/);
});

test("L9: successful media metadata save + failed refresh keeps the saved message", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "PATCH" && path === "/api/admin/media/7") {
      return jsonResponse(200, { media: mediaRow(7) });
    }
    if (method === "GET" && path.startsWith("/api/admin/media")) {
      return jsonResponse(500, { error: "internal_error" });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.media.selectedId = 7");
  ui.el("mAlt").value = "New alt";
  ui.el("mCaption").value = "";
  ui.el("mDisplayName").value = "file-7.jpg";
  await ui.sandbox.saveMediaMeta();

  assert.equal(ui.el("mediaOk").textContent, "Media metadata saved.");
  assert.match(ui.el("mediaError").textContent, /saved, but refreshing this panel failed/);
});

// ------------------------------------------------------------ complete-remediation UI regressions

function findAll(el, pred, out = []) {
  if (!el || typeof el !== "object") return out;
  if (pred(el)) out.push(el);
  for (const child of el.children || []) findAll(child, pred, out);
  return out;
}

function click(el) {
  const fns = el.listeners?.click || [];
  return Promise.all(fns.map((fn) => fn()));
}

test("site-content save sends the loaded version token and adopts the returned version", async () => {
  const entry = { key: "hero_heading", group: "Hero", maxLength: 160, multiline: false, value: "Old heading", updated_at: 111 };
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "GET" && path === "/api/admin/site-content") return jsonResponse(200, { entries: [entry], languages: ["en"] });
    if (method === "PATCH" && path === "/api/admin/site-content/hero_heading") return jsonResponse(200, { entry: { ...entry, updated_at: 222 } });
    return jsonResponse(404, { error: "not_found" });
  });

  await ui.sandbox.loadSiteContent();
  const saveBtn = findAll(ui.el("siteContentList"), (e) => e.tagName === "BUTTON" && e.textContent === "Save")[0];
  assert.ok(saveBtn, "save button rendered");
  const control = findAll(ui.el("siteContentList"), (e) => e.tagName === "INPUT" || e.tagName === "TEXTAREA")[0];
  control.value = "Edited heading";
  await click(saveBtn);

  const patches = ui.requests.filter((r) => r.method === "PATCH");
  assert.equal(patches.length, 1);
  const firstBody = JSON.parse(patches[0].body);
  assert.equal(firstBody.expected_updated_at, 111, "first save carries the loaded version");
  assert.equal(firstBody.value, "Edited heading");

  control.value = "Edited again";
  await click(saveBtn);
  const secondBody = JSON.parse(ui.requests.filter((r) => r.method === "PATCH")[1].body);
  assert.equal(secondBody.expected_updated_at, 222, "second save carries the version returned by the first");
  assert.equal(saveBtn.disabled, false, "button re-enabled after save");
});

test("successful panel reload clears a stale panel error", async () => {
  let projectsDown = true;
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "GET" && path.startsWith("/api/admin/projects")) {
      return projectsDown ? jsonResponse(500, { error: "internal_error" }) : jsonResponse(200, { projects: [], total: 0, page: 1, pageSize: 25 });
    }
    if (method === "GET" && path.startsWith("/api/admin/articles")) return jsonResponse(200, { articles: [], total: 0, page: 1, pageSize: 25 });
    if (method === "GET" && path.startsWith("/api/admin/media")) return jsonResponse(200, { media: [], total: 0, page: 1, pageSize: 25 });
    if (method === "GET" && path.startsWith("/api/admin/site-content")) return jsonResponse(200, { entries: [], languages: ["en"] });
    if (method === "GET" && path.startsWith("/api/admin/audit-log")) return jsonResponse(200, { auditLog: [], total: 0, page: 1, pageSize: 25 });
    return jsonResponse(404, { error: "not_found" });
  });

  await ui.sandbox.loadCmsPanels();
  assert.match(ui.el("projError").textContent, /Could not load projects/);
  assert.equal(ui.el("projError").hidden, false);

  projectsDown = false;
  await ui.sandbox.loadProjects(true);
  assert.equal(ui.el("projError").textContent, "", "stale error cleared by successful reload");
  assert.equal(ui.el("projError").hidden, true);
});

test("duplicate-submit guard: concurrent saveProject calls issue exactly one PATCH", async () => {
  let resolvePatch;
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "PATCH" && path === "/api/admin/projects/5") {
      return new Promise((resolve) => { resolvePatch = () => resolve(jsonResponse(200, { project: { id: 5 } })); });
    }
    if (method === "GET" && path.startsWith("/api/admin/projects?")) return jsonResponse(200, { projects: [], total: 0, page: 1, pageSize: 25 });
    if (method === "GET" && path === "/api/admin/projects/5") {
      return jsonResponse(200, { project: { id: 5, slug: "demo", title: "Demo", status: "draft", technologies: [], links: [], gallery_ids: [], cover_media_id: null, sort_order: 0 } });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.projects.editingId = 5");
  ui.el("pSlug").value = "demo";
  ui.el("pTitle").value = "Demo";
  const first = ui.sandbox.saveProject();
  const second = ui.sandbox.saveProject();
  // Let both calls run to their first await point.
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(ui.el("saveProjectBtn").disabled, true, "editor buttons disabled while saving");
  resolvePatch();
  await Promise.all([first, second]);

  assert.equal(ui.requests.filter((r) => r.method === "PATCH").length, 1, "exactly one PATCH issued");
  assert.equal(ui.el("saveProjectBtn").disabled, false, "editor buttons re-enabled after save");
});

test("media purge partial completion (purged:true) is reported as partial and surfaces orphans", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "POST" && path === "/api/admin/media/7/purge") return jsonResponse(500, { error: "storage_error", purged: true });
    if (method === "GET" && path.startsWith("/api/admin/media?")) return jsonResponse(200, { media: [], total: 0, page: 1, pageSize: 25 });
    if (method === "GET" && path === "/api/admin/media/orphans") {
      return jsonResponse(200, { orphans: [{ key: "media/orphan-purge.jpg", size_bytes: 42, uploaded_at: null }], scanned: 1, truncated: false, cursor: null });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.media.selectedId = 7");
  ui.el("mediaDetail").hidden = false;
  await ui.sandbox.mediaTransition("purge");

  assert.match(ui.el("mediaOk").textContent, /stored file could not be deleted/, "partial purge communicated honestly");
  assert.doesNotMatch(ui.el("mediaOk").textContent, /purged permanently\./, "not reported as clean success");
  assert.equal(ui.evalIn("cmsState.media.selectedId"), null, "selection cleared");
  assert.equal(ui.el("mediaDetail").hidden, true, "detail closed");
  assert.ok(ui.requests.some((r) => r.method === "GET" && r.path === "/api/admin/media/orphans"), "orphans listed after partial purge");
  assert.match(ui.el("orphansList").textContent, /media\/orphan-purge\.jpg/, "leftover object key visible");
});

test("orphan delete: confirms, sends object_key, then reloads the listing", async () => {
  let deleted = false;
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "GET" && path === "/api/admin/media/orphans") {
      return jsonResponse(200, deleted
        ? { orphans: [], scanned: 0, truncated: false, cursor: null }
        : { orphans: [{ key: "media/lonely.jpg", size_bytes: 7, uploaded_at: null }], scanned: 1, truncated: false, cursor: null });
    }
    if (method === "DELETE" && path === "/api/admin/media/orphans") { deleted = true; return jsonResponse(200, { ok: true }); }
    return jsonResponse(404, { error: "not_found" });
  });

  await ui.sandbox.loadOrphans(true);
  assert.match(ui.el("orphansList").textContent, /media\/lonely\.jpg/);
  const delBtn = findAll(ui.el("orphansList"), (e) => e.tagName === "BUTTON")[0];
  assert.ok(delBtn, "delete button rendered");
  await click(delBtn);

  const delReq = ui.requests.find((r) => r.method === "DELETE");
  assert.ok(delReq, "DELETE issued");
  assert.equal(JSON.parse(delReq.body).object_key, "media/lonely.jpg");
  assert.match(ui.el("mediaOk").textContent, /Orphaned file deleted\./);
  assert.match(ui.el("orphansList").textContent, /No orphaned files found/, "listing refreshed after delete");
});

test("stale media selection: 404 on open closes the detail and refreshes the list", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "GET" && path === "/api/admin/media/7") return jsonResponse(404, { error: "not_found" });
    if (method === "GET" && path.startsWith("/api/admin/media?")) return jsonResponse(200, { media: [], total: 0, page: 1, pageSize: 25 });
    return jsonResponse(404, { error: "not_found" });
  });

  ui.el("mediaDetail").hidden = false;
  await ui.sandbox.openMediaDetail(7);
  assert.equal(ui.evalIn("cmsState.media.selectedId"), null, "stale selection cleared");
  assert.equal(ui.el("mediaDetail").hidden, true, "stale detail closed, not left editable");
  assert.match(ui.el("mediaError").textContent, /no longer exists/);
  assert.ok(ui.requests.some((r) => r.method === "GET" && r.path.startsWith("/api/admin/media?")), "list refreshed");
});

test("article published_at: epoch seconds fill the editor and round-trip without becoming a 1970 date", async () => {
  const ui = await makeAdminUi(({ path }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    return jsonResponse(404, { error: "not_found" });
  });

  // 2030-01-01T00:00:00Z as Unix epoch seconds, exactly as the server returns it.
  const epochSeconds = 1893456000;
  const pad = (n) => String(n).padStart(2, "0");
  const expectedDate = new Date(epochSeconds * 1000);
  const expectedInput =
    `${expectedDate.getFullYear()}-${pad(expectedDate.getMonth() + 1)}-${pad(expectedDate.getDate())}` +
    `T${pad(expectedDate.getHours())}:${pad(expectedDate.getMinutes())}`;

  ui.sandbox.fillArticleForm({
    slug: "scheduled",
    title: "Scheduled",
    excerpt: "",
    body: "Body",
    categories: ["Tech"],
    cover_media_id: null,
    published_at: epochSeconds,
    seo_title: "",
    seo_description: "",
  });

  assert.equal(ui.el("aPublishedAt").value, expectedInput, "editor shows the scheduled local date/time");
  assert.ok(!ui.el("aPublishedAt").value.startsWith("1970"), "epoch seconds are not misread as milliseconds");

  const saved = ui.sandbox.readArticleForm();
  assert.ok(saved.published_at, "saved payload carries a publication date");
  const savedEpochSeconds = Math.floor(Date.parse(saved.published_at) / 1000);
  assert.ok(
    Math.abs(savedEpochSeconds - epochSeconds) < 60,
    `saving does not shift the schedule (got ${saved.published_at})`,
  );

  // Null stays empty/null rather than becoming an epoch date.
  ui.sandbox.fillArticleForm({ published_at: null });
  assert.equal(ui.el("aPublishedAt").value, "");
  assert.equal(ui.sandbox.readArticleForm().published_at, null);
});

test("article preview renders fields from the { article } response shape", async () => {
  const ui = await makeAdminUi(({ path, method }) => {
    const init = defaultInitRoutes({ path });
    if (init) return init;
    if (method === "POST" && path === "/api/admin/articles/42/preview") {
      return jsonResponse(200, {
        article: {
          id: 42,
          slug: "hello-world",
          title: "Hello World",
          excerpt: "Short excerpt",
          body: "Body text here.",
          categories: ["Tech", "Life"],
          cover: { key: "media/cover.jpg", url: "/api/public/media/cover.jpg", alt: "Cover alt text" },
          published_at: 1893456000,
          seo_title: "",
          seo_description: "",
        },
      });
    }
    return jsonResponse(404, { error: "not_found" });
  });

  ui.evalIn("cmsState.articles.editingId = 42");
  await ui.sandbox.previewArticle();

  assert.ok(
    ui.requests.some((r) => r.method === "POST" && r.path === "/api/admin/articles/42/preview"),
    "preview endpoint called",
  );
  const text = ui.el("articlePreviewBody").textContent;
  assert.match(text, /Title: Hello World/);
  assert.match(text, /Slug: hello-world/);
  assert.match(text, /Excerpt: Short excerpt/);
  assert.match(text, /Categories: Tech, Life/);
  assert.match(text, /Body text here\./);
  assert.match(text, /Cover alt text: Cover alt text/);
  assert.equal(ui.el("articlePreview").hidden, false, "preview panel revealed");
});
