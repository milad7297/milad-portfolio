// Homepage CMS integration tests (approved decisions E1-E4).
// Extracts the inline homepage-cms script block from public/index.html and
// runs it in a Node vm context with a minimal hand-rolled DOM stub (no new
// dependencies, same approach as audit-remediation-ui.test.mjs) plus a
// scripted fetch. This proves the integration logic — endpoint handling,
// timeouts, structural validation, textContent-only rendering, URL
// validation, fallback retention — without a browser. Real-browser
// rendering remains unverified here.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

const INDEX_HTML = new URL("../../public/index.html", import.meta.url);

class StubElement {
  constructor(tag = "div") {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this._text = "";
    this._classes = new Set();
    this.attrs = {};
    this.listeners = {};
    this.style = {};
    this.scrollHeight = 480;
    this.offsetHeight = 0;
    this.parent = null;
    this.removed = false;
  }
  get className() {
    return [...this._classes].join(" ");
  }
  set className(value) {
    this._classes = new Set(String(value).split(/\s+/).filter(Boolean));
  }
  get classList() {
    const self = this;
    return {
      add: (...cs) => cs.forEach((c) => self._classes.add(c)),
      remove: (...cs) => cs.forEach((c) => self._classes.delete(c)),
      contains: (c) => self._classes.has(c),
      toggle: (c, force) => {
        const next = force === undefined ? !self._classes.has(c) : Boolean(force);
        if (next) self._classes.add(c);
        else self._classes.delete(c);
        return next;
      },
    };
  }
  set textContent(value) {
    this._text = String(value ?? "");
    if (value !== "") this.children = [];
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent ?? "").join("");
  }
  appendChild(kid) {
    if (kid && typeof kid === "object") kid.parent = this;
    this.children.push(kid);
    return kid;
  }
  replaceChildren(...kids) {
    this.children = [];
    this._text = "";
    kids.forEach((k) => this.appendChild(k));
  }
  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }
  getAttribute(name) {
    return this.attrs[name];
  }
  addEventListener(type, fn) {
    (this.listeners[type] ||= []).push(fn);
  }
  remove() {
    this.removed = true;
    if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
  }
  findAll(predicate, out = []) {
    for (const child of this.children) {
      if (child instanceof StubElement) {
        if (predicate(child)) out.push(child);
        child.findAll(predicate, out);
      }
    }
    return out;
  }
}

const FALLBACK_IDS = [
  ["heroHeading", "h1", "Exploring Cybersecurity. Building Software."],
  ["heroIntro", "p", "I'm a Computer Engineering student"],
  ["profileName", "div", "Milad Babu"],
  ["profileRole", "div", "Full-Stack Developer"],
  ["skillsHeading", "h2", "Skills & interests"],
  ["skillsIntro", "p", "Things I'm actively learning"],
  ["projectsHeading", "h2", "Projects"],
  ["projectsIntro", "p", "Completed projects will appear here"],
  ["aboutHeading", "h2", "Background"],
  ["contactHeading", "h2", "Get in touch."],
  ["contactEmailLink", "a", "miladbabo3@gmail.com"],
  ["workList", "div", ""],
];

function makeDocument() {
  const byId = new Map();
  for (const [id, tag, text] of FALLBACK_IDS) {
    const el = new StubElement(tag);
    if (text) el.textContent = text;
    el.id = id;
    byId.set(id, el);
  }
  const emailLink = byId.get("contactEmailLink");
  emailLink.setAttribute("href", "mailto:miladbabo3@gmail.com");
  const fallback = new StubElement("div");
  fallback.className = "projects-empty";
  fallback.textContent = "Projects coming soon";
  byId.get("workList").appendChild(fallback);
  return {
    readyState: "complete",
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new StubElement(tag),
    createTextNode: (text) => ({ textContent: String(text), children: [] }),
    addEventListener: () => {},
    _byId: byId,
    _fallback: fallback,
  };
}

const okJson = (payload) => async () => ({
  ok: true,
  status: 200,
  json: async () => payload,
});
const failNet = async () => {
  throw new Error("network failure");
};
const neverUntilAbort = (url, opts) =>
  new Promise((resolve, reject) => {
    opts.signal.addEventListener("abort", () => reject(new Error("aborted")));
  });

function router(routes) {
  const fetchImpl = async (url, opts) => {
    fetchImpl.calls.push(url);
    const handler = routes[url];
    if (!handler) return { ok: false, status: 404, json: async () => ({ error: "not_found" }) };
    return handler(url, opts);
  };
  fetchImpl.calls = [];
  return fetchImpl;
}

async function loadCms(fetchImpl) {
  const html = await readFile(INDEX_HTML, "utf8");
  const start = html.indexOf("/* homepage-cms:start */");
  const end = html.indexOf("/* homepage-cms:end */");
  assert.ok(start >= 0 && end > start, "homepage-cms script markers must exist");
  const code = html.slice(start, end);
  const document = makeDocument();
  const sandbox = {
    document,
    fetch: fetchImpl,
    AbortController,
    setTimeout,
    clearTimeout,
    URL,
    console,
  };
  sandbox.window = sandbox;
  sandbox.addEventListener = () => {};
  sandbox.__cmsTimeoutMs = 40;
  vm.runInNewContext(code, sandbox, { filename: "homepage-cms-inline.js" });
  return { document, sandbox };
}

async function flush() {
  for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
}

const PROJECTS_PAYLOAD = {
  total: 2,
  page: 1,
  pageSize: 20,
  projects: [
    {
      id: 1,
      slug: "alpha",
      title: "Alpha <script>alert(1)</script>",
      summary: "First project",
      description: "Alpha description",
      technologies: ["JavaScript", "Node"],
      category: "Web",
      links: [
        { label: "Code", url: "https://github.com/example/alpha" },
        { label: "Bad", url: "javascript:alert(1)" },
      ],
      cover: { id: 9, key: "k", url: "/images/alpha.jpg", alt: "Alpha cover" },
      published_at: 1767225600,
    },
    {
      id: 2,
      slug: "beta",
      title: "Beta",
      summary: "",
      description: "Beta description",
      technologies: [],
      category: "",
      links: [],
      cover: { id: 10, key: "k2", url: "http://insecure.example/x.jpg", alt: "bad" },
      published_at: null,
    },
  ],
};

const SITE_PAYLOAD = {
  values: {
    hero_heading: "New Hero",
    hero_intro: "Line one\nLine two",
    profile_name: "Milad B.",
    profile_role: "<b>Role</b> & Tester",
    skills_heading: "Skills X",
    skills_intro: "Learn\nmore",
    projects_heading: "Work X",
    projects_intro: "Built\nthings",
    about_heading: "About X",
    contact_heading: "Say hello.",
    contact_email: "hello@example.com",
    unknown_key: "ignored",
  },
};

function allOk() {
  return router({
    "/api/public/projects": okJson(PROJECTS_PAYLOAD),
    "/api/public/site-content": okJson(SITE_PAYLOAD),
  });
}

test("renders CMS projects into the existing work-row design and replaces the fallback", async () => {
  const { document } = await loadCms(allOk());
  await flush();
  const list = document._byId.get("workList");
  assert.equal(list.children.length, 2, "two project rows rendered");
  assert.ok(!list.children.includes(document._fallback), "fallback replaced only on valid data");

  const [first, second] = list.children;
  assert.ok(first.classList.contains("work-row"));
  const head = first.children[0];
  assert.ok(head.classList.contains("work-head"));
  assert.equal(head.children[0].textContent, "01");
  const titleEl = head.children[1];
  assert.equal(titleEl.children[0].tagName, "SMALL");
  assert.equal(titleEl.children[0].textContent, "First project");
  const meta = head.children[2];
  assert.ok(meta.textContent.includes("Web"), "category rendered in meta");
  assert.ok(meta.textContent.includes("2026"), "year rendered in meta");

  const inner = first.children[1].children[0];
  assert.ok(inner.classList.contains("work-body-inner"));
  const imgs = inner.findAll((el) => el.tagName === "IMG");
  assert.equal(imgs.length, 1);
  assert.ok(imgs[0].classList.contains("work-cover"));
  assert.equal(imgs[0].src, "/images/alpha.jpg");
  assert.equal(imgs[0].alt, "Alpha cover");

  const anchors = inner.findAll((el) => el.tagName === "A");
  assert.equal(anchors.length, 1, "javascript: link dropped, https link kept");
  assert.equal(anchors[0].href, "https://github.com/example/alpha");
  const tags = inner.findAll((el) => el.classList.contains("tag"));
  assert.deepEqual(tags.map((t) => t.textContent), ["JavaScript", "Node"]);

  const secondInner = second.children[1].children[0];
  assert.equal(secondInner.findAll((el) => el.tagName === "IMG").length, 0, "http cover rejected");
});

test("CMS strings render as text only (no markup injection) and intros keep line breaks", async () => {
  const { document } = await loadCms(allOk());
  await flush();
  const list = document._byId.get("workList");
  const titleEl = list.children[0].children[0].children[1];
  assert.ok(
    titleEl.textContent.startsWith("Alpha <script>alert(1)</script>"),
    "project title stored as literal text",
  );
  const role = document._byId.get("profileRole");
  assert.equal(role.textContent, "<b>Role</b> & Tester");
  assert.equal(role.children.length, 0, "profile_role created no child elements");
  for (const id of ["heroIntro", "skillsIntro", "projectsIntro"]) {
    assert.ok(document._byId.get(id).classList.contains("cms-prewrap"), `${id} gets pre-wrap`);
  }
  assert.equal(document._byId.get("heroIntro").textContent, "Line one\nLine two");
  assert.equal(document._byId.get("heroHeading").textContent, "New Hero");
  assert.equal(document._byId.get("profileName").textContent, "Milad B.");
  const email = document._byId.get("contactEmailLink");
  assert.equal(email.textContent, "hello@example.com");
  assert.equal(email.getAttribute("href"), "mailto:hello@example.com");
});

test("articles are API-only backend content: homepage never requests them (E1)", async () => {
  const fetchImpl = router({
    "/api/public/projects": okJson(PROJECTS_PAYLOAD),
    "/api/public/site-content": okJson(SITE_PAYLOAD),
    "/api/public/articles": okJson({ articles: [{ id: 1, title: "Post" }] }),
  });
  const { document, sandbox } = await loadCms(fetchImpl);
  await flush();
  assert.ok(!fetchImpl.calls.includes("/api/public/articles"), "no articles request made");
  assert.equal(sandbox.__homepageArticles, undefined, "no articles cache populated");
  const list = document._byId.get("workList");
  assert.equal(list.children.length, 2, "only project rows exist; no articles section added");
});

test("projects failure keeps fallback and does not block site content", async () => {
  const fetchImpl = router({
    "/api/public/projects": failNet,
    "/api/public/site-content": okJson(SITE_PAYLOAD),
  });
  const { document } = await loadCms(fetchImpl);
  await flush();
  const list = document._byId.get("workList");
  assert.deepEqual(list.children, [document._fallback]);
  assert.equal(document._byId.get("heroHeading").textContent, "New Hero");
});

test("site-content failure keeps fallbacks and projects still render", async () => {
  const fetchImpl = router({
    "/api/public/projects": okJson(PROJECTS_PAYLOAD),
    "/api/public/site-content": failNet,
  });
  const { document } = await loadCms(fetchImpl);
  await flush();
  assert.equal(document._byId.get("heroHeading").textContent, "Exploring Cybersecurity. Building Software.");
  assert.equal(document._byId.get("workList").children.length, 2);
});

test("malformed payloads and empty project lists keep the hardcoded fallbacks", async () => {
  const fetchImpl = router({
    "/api/public/projects": okJson({ projects: "not-an-array" }),
    "/api/public/site-content": okJson({ values: ["not", "an", "object"] }),
  });
  const { document } = await loadCms(fetchImpl);
  await flush();
  assert.deepEqual(document._byId.get("workList").children, [document._fallback]);
  assert.equal(document._byId.get("heroHeading").textContent, "Exploring Cybersecurity. Building Software.");

  const emptyFetch = router({
    "/api/public/projects": okJson({ projects: [], total: 0, page: 1, pageSize: 20 }),
    "/api/public/site-content": okJson({ values: {} }),
  });
  const second = await loadCms(emptyFetch);
  await flush();
  assert.deepEqual(second.document._byId.get("workList").children, [second.document._fallback]);
});

test("request timeout aborts a slow endpoint without blocking the others", async () => {
  const fetchImpl = router({
    "/api/public/projects": neverUntilAbort,
    "/api/public/site-content": okJson(SITE_PAYLOAD),
  });
  const { document } = await loadCms(fetchImpl);
  await new Promise((r) => setTimeout(r, 180));
  await flush();
  assert.deepEqual(document._byId.get("workList").children, [document._fallback]);
  assert.equal(document._byId.get("heroHeading").textContent, "New Hero");
});

test("only same-origin paths and https cover URLs are used", async () => {
  const urls = [
    "//evil.example/x.jpg",
    "data:image/png;base64,AAAA",
    "javascript:alert(1)",
    "http://insecure.example/x.jpg",
    "/images/ok.jpg",
    "https://cdn.example/ok.jpg",
  ];
  const payload = {
    projects: urls.map((url, i) => ({
      id: i + 1,
      title: `P${i}`,
      cover: { url, alt: "" },
      links: [],
      technologies: [],
    })),
    total: urls.length,
    page: 1,
    pageSize: 20,
  };
  const fetchImpl = router({
    "/api/public/projects": okJson(payload),
    "/api/public/site-content": okJson({ values: {} }),
  });
  const { document } = await loadCms(fetchImpl);
  await flush();
  const list = document._byId.get("workList");
  const srcs = list.findAll((el) => el.tagName === "IMG").map((img) => img.src);
  assert.deepEqual(srcs, ["/images/ok.jpg", "https://cdn.example/ok.jpg"]);
});

test("a cover that fails to load removes itself and leaves a text-only row", async () => {
  const { document } = await loadCms(allOk());
  await flush();
  const list = document._byId.get("workList");
  const img = list.findAll((el) => el.tagName === "IMG")[0];
  assert.ok(img);
  assert.equal(img.listeners.error?.length, 1);
  img.listeners.error[0]();
  assert.equal(img.removed, true);
  assert.equal(list.children.length, 2, "row remains after image removal");
});

test("row accordion toggle mirrors the static work-row behaviour with measured heights", async () => {
  const { document } = await loadCms(allOk());
  await flush();
  const [first, second] = document._byId.get("workList").children;
  const head1 = first.children[0];
  const head2 = second.children[0];
  const body1 = first.children[1];
  const body2 = second.children[1];
  assert.equal(body1.style.maxHeight, "0px", "closed rows start at measured 0");
  body1.scrollHeight = 5000; // simulate a very long CMS description
  head1.listeners.click[0]();
  assert.ok(first.classList.contains("open"));
  assert.equal(head1.getAttribute("aria-expanded"), "true");
  assert.equal(body1.style.maxHeight, "5000px", "open target is real height, not the old 760px cap");
  assert.equal(body1.listeners.transitionend.length, 1);
  body1.listeners.transitionend[0]({ propertyName: "max-height" });
  assert.equal(body1.style.maxHeight, "none", "inline cap released after opening transition");
  head2.listeners.click[0]();
  assert.ok(second.classList.contains("open"));
  assert.equal(body2.style.maxHeight, "480px");
  assert.ok(!first.classList.contains("open"), "opening second row closes the first");
  assert.equal(head1.getAttribute("aria-expanded"), "false");
  assert.equal(body1.style.maxHeight, "0px", "closed row transitions back to measured 0");
});

test("source invariants: timeouts, text-only rendering, minimal CSS, fallbacks intact", async () => {
  const html = await readFile(INDEX_HTML, "utf8");
  const start = html.indexOf("/* homepage-cms:start */");
  const end = html.indexOf("/* homepage-cms:end */");
  const block = html.slice(start, end);
  assert.ok(block.includes("AbortController"), "real request timeouts via AbortController");
  assert.ok(block.includes("/api/public/projects"));
  assert.ok(!block.includes("/api/public/articles"), "homepage must not fetch articles (E1)");
  assert.ok(!block.includes("__homepageArticles"), "no articles cache remains");
  assert.ok(block.includes("scrollHeight"), "measured accordion heights");
  assert.ok(block.includes("/api/public/site-content"));
  assert.ok(block.includes("textContent"), "textContent rendering");
  assert.ok(!block.includes("innerHTML"), "CMS content must never go through innerHTML");
  assert.ok(!block.includes('createElement("section")'), "no new homepage section (E1)");
  assert.ok(html.includes(".cms-prewrap{white-space:pre-wrap}"), "E4 pre-wrap rule present");
  assert.ok(html.includes(".work-cover{"), "E2 minimal cover rule present");
  for (const fallback of ["Projects coming soon", "Exploring Cybersecurity. Building Software.", "Full-Stack Developer"]) {
    assert.ok(html.includes(fallback), `hardcoded fallback preserved: ${fallback}`);
  }
});
