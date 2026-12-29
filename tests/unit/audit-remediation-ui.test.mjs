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
      const entry = { path: String(path), method: opts.method || "GET" };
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
