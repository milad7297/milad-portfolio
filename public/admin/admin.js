// Admin client: passkey login/registration, scoped recovery enrollment,
// message management, and credential security actions.
// All user-controlled content is rendered with textContent/createElement only.
// Session/CSRF tokens live in memory only (never localStorage).

"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  mode: "public", // public | full | recovery
  csrfToken: null,
  recoveryCsrfToken: null,
  page: 1,
  pageSize: 25,
  total: 0,
  selectedId: null,
  lastAuth: null,
  environment: "",
};

const SECTIONS = ["setupSection", "loginSection", "recoverySection", "dashboard", "codesSection"];

function showSection(id) {
  for (const sectionId of SECTIONS) {
    const el = $(sectionId);
    if (el) el.hidden = sectionId !== id;
  }
  $("logoutBtn").hidden = !(id === "dashboard");
}

function setError(element, message) {
  if (!element) return;
  if (message) {
    element.textContent = message;
    element.hidden = false;
  } else {
    element.textContent = "";
    element.hidden = true;
  }
}

function friendlyError(error, fallback = "Something went wrong. Please try again.") {
  const code = error?.payload?.error;
  if (error?.status === 401) return "Not signed in, or your session has expired. Please sign in again.";
  if (error?.status === 403 && code === "step_up_required") return "Confirm with your passkey first, then retry.";
  if (error?.status === 403 && code === "csrf_invalid") return "Session check failed. Please reload and sign in again.";
  if (error?.status === 429) return "Too many attempts. Please wait a little and try again.";
  if (error?.status === 409 && code === "setup_required") return "This site still needs initial passkey setup.";
  return fallback;
}

async function api(path, { method = "GET", body = null, headers = {} } = {}) {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: {
      ...(body !== null ? { "content-type": "application/json" } : {}),
      ...headers,
    },
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const error = new Error(data?.error || `request_failed_${response.status}`);
    error.status = response.status;
    error.payload = data;
    throw error;
  }
  return data;
}

function authHeaders() {
  return state.csrfToken ? { "x-csrf-token": state.csrfToken } : {};
}

function recoveryHeaders() {
  return state.recoveryCsrfToken ? { "x-csrf-token": state.recoveryCsrfToken } : {};
}

// ---------- base64url helpers (browser side) ----------
function bytesToB64u(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function b64uToBuffer(value) {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function ensureWebAuthn() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn is not available in this browser. Use a current Firefox/Chrome/Edge/Safari on HTTPS.");
  }
}

function creationOptionsFromServer(options) {
  return {
    ...options,
    challenge: b64uToBuffer(options.challenge),
    user: { ...options.user, id: b64uToBuffer(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((cred) => ({
      ...cred,
      id: b64uToBuffer(cred.id),
    })),
  };
}

function requestOptionsFromServer(options) {
  return {
    ...options,
    challenge: b64uToBuffer(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((cred) => ({
      ...cred,
      id: b64uToBuffer(cred.id),
    })),
  };
}

function serializeCreate(credential) {
  let transports = [];
  try { transports = credential.getTransports ? credential.getTransports() : []; } catch { transports = []; }
  return {
    id: credential.id,
    rawId: bytesToB64u(credential.rawId),
    type: credential.type,
    transports,
    response: {
      attestationObject: bytesToB64u(credential.response.attestationObject),
      clientDataJSON: bytesToB64u(credential.response.clientDataJSON),
    },
  };
}

function serializeGet(credential) {
  let transports = [];
  try { transports = credential.getTransports ? credential.getTransports() : []; } catch { transports = []; }
  const response = credential.response;
  return {
    id: credential.id,
    rawId: bytesToB64u(credential.rawId),
    type: credential.type,
    transports,
    response: {
      authenticatorData: bytesToB64u(response.authenticatorData),
      clientDataJSON: bytesToB64u(response.clientDataJSON),
      signature: bytesToB64u(response.signature),
      userHandle: response.userHandle ? bytesToB64u(response.userHandle) : null,
    },
  };
}

async function createCredential(serverOptions, label) {
  ensureWebAuthn();
  const credential = await navigator.credentials.create({
    publicKey: creationOptionsFromServer(serverOptions),
  });
  if (!credential) throw new Error("Passkey creation was cancelled.");
  return { ...serializeCreate(credential), label: label || "" };
}

async function getCredential(serverOptions) {
  ensureWebAuthn();
  const credential = await navigator.credentials.get({
    publicKey: requestOptionsFromServer(serverOptions),
  });
  if (!credential) throw new Error("Passkey sign-in was cancelled.");
  return serializeGet(credential);
}

// ---------- session state transitions ----------
function rememberAuth(response) {
  state.lastAuth = response;
}

async function enterDashboard(authResponse) {
  state.mode = "full";
  state.csrfToken = authResponse.csrfToken;
  rememberAuth(authResponse);
  $("detailPanel").hidden = true;
  state.selectedId = null;
  showSection("dashboard");
  await loadMessages(true);
  await loadCredentials();
  // L9: CMS panels load in the background (loadCmsPanels surfaces its own
  // per-panel errors). A slow/hung CMS fetch must not block the dashboard,
  // Messages, or Security panels from painting.
  loadCmsPanels();
}

function resetToLogin(message) {
  state.mode = "public";
  state.csrfToken = null;
  state.recoveryCsrfToken = null;
  state.lastAuth = null;
  state.selectedId = null;
  showSection("loginSection");
  $("logoutBtn").hidden = true;
  if (message) setError($("loginError"), message);
}

function showCodes(codes) {
  $("codesText").value = codes.join("\n");
  showSection("codesSection");
}

async function ensureStepUp() {
  const options = await api("/api/admin/auth/stepup/options", {
    method: "POST",
    body: {},
    headers: authHeaders(),
  });
  const assertion = await getCredential(options);
  await api("/api/admin/auth/stepup/verify", {
    method: "POST",
    body: assertion,
    headers: authHeaders(),
  });
}

// ---------- messages UI ----------
function formatDate(unixSeconds) {
  if (!unixSeconds) return "";
  return new Date(unixSeconds * 1000).toLocaleString();
}

async function loadMessages(resetPage = false) {
  if (resetPage) state.page = 1;
  const params = new URLSearchParams();
  const status = $("statusFilter").value;
  const q = $("searchInput").value.trim();
  if (status) params.set("status", status);
  if (q) params.set("q", q);
  params.set("page", String(state.page));
  params.set("pageSize", String(state.pageSize));

  const data = await api(`/api/admin/messages?${params.toString()}`);
  state.total = data.total || 0;
  const list = $("messagesList");
  list.replaceChildren();

  if (!data.messages || data.messages.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No messages found.";
    list.append(empty);
  } else {
    for (const message of data.messages) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "msg-item";

      const title = document.createElement("span");
      title.className = "msg-title";
      title.textContent = `${message.name} · ${message.topic}`;

      const meta = document.createElement("span");
      meta.className = "msg-meta";
      meta.textContent = `${message.status} · ${formatDate(message.created_at)}`;

      const preview = document.createElement("span");
      preview.className = "msg-preview";
      preview.textContent = message.message;

      item.append(title, meta, preview);
      item.addEventListener("click", () => {
        loadDetail(message.id).catch((error) => setError($("dashError"), friendlyError(error)));
      });
      list.append(item);
    }
  }

  $("pageInfo").textContent = `Page ${state.page} — ${state.total} message${state.total === 1 ? "" : "s"}`;
  $("prevPageBtn").disabled = state.page <= 1;
  $("nextPageBtn").disabled = state.page * state.pageSize >= state.total;
}

async function loadDetail(id) {
  const data = await api(`/api/admin/messages/${id}`);
  const message = data.message;
  state.selectedId = id;
  $("dName").textContent = message.name;
  $("dEmail").textContent = message.email;
  $("dTopic").textContent = message.topic;
  $("dDate").textContent = formatDate(message.created_at);
  $("dStatusText").textContent = message.status;
  $("dMessage").textContent = message.message;
  $("dStatusSelect").value = message.status;
  $("detailPanel").hidden = false;
  $("detailPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadCredentials() {
  const data = await api("/api/admin/credentials");
  const list = $("credentialsList");
  list.replaceChildren();
  if (!data.credentials || data.credentials.length === 0) {
    const item = document.createElement("li");
    item.textContent = "No active passkeys.";
    list.append(item);
    return;
  }
  for (const credential of data.credentials) {
    const item = document.createElement("li");
    const text = document.createElement("span");
    const label = credential.label || "Passkey";
    text.textContent = `${label} — created ${formatDate(credential.createdAt)} — backup ${credential.backupEligible ? "eligible" : "device-bound"}`;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-danger";
    button.textContent = "Revoke";
    button.addEventListener("click", () => {
      revokeCredential(credential.id).catch((error) => setError($("dashError"), friendlyError(error)));
    });
    item.append(text, button);
    list.append(item);
  }
}

async function revokeCredential(id) {
  if (!window.confirm("Revoke this passkey? You will need to sign in again with another passkey.")) return;
  await ensureStepUp();
  await api(`/api/admin/credentials/${id}/revoke`, {
    method: "POST",
    body: {},
    headers: authHeaders(),
  });
  resetToLogin("Passkey revoked. Please sign in again.");
}

async function downloadExport(format) {
  const response = await fetch(`/api/admin/export?format=${format}`, {
    headers: authHeaders(),
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error(`export_failed_${response.status}`);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = format === "csv" ? "portfolio-messages.csv" : "portfolio-messages.json";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}


// ---------- CMS panels (Projects / Articles / Media / Site Content / Audit) ----------
// Same conventions as the rest of this file: textContent/createElement only,
// tokens in memory only, destructive actions confirm first, server errors
// shown verbatim where they help the operator (field codes, step-up).
// Destructive step-up operations retry once after ensureStepUp().

const cmsState = {
  projects: { page: 1, pageSize: 25, total: 0, editingId: null },
  articles: { page: 1, pageSize: 25, total: 0, editingId: null },
  media: { page: 1, pageSize: 25, total: 0, selectedId: null },
  audit: { page: 1, pageSize: 25, total: 0 },
};

function cmsMutate(path, method, body = {}) {
  return api(path, { method, body, headers: authHeaders() });
}

async function withStepUpRetry(operation) {
  try {
    return await operation();
  } catch (error) {
    if (error?.status === 403 && error?.payload?.error === "step_up_required") {
      await ensureStepUp();
      return operation();
    }
    throw error;
  }
}

function cmsErrorText(error, fallback) {
  const code = error?.payload?.error;
  const fields = error?.payload?.fields;
  if (fields && typeof fields === "object") {
    const parts = Object.entries(fields).map(([key, value]) => `${key}: ${value}`);
    if (parts.length > 0) return `Please fix ${parts.join(", ")}.`;
  }
  if (code === "media_alt_required") return "This media is used by published content and needs alt text. Add alt text before clearing it.";
  if (code === "media_in_use_published") return "This media is used by published content and cannot be deleted yet.";
  if (code === "media_in_use") return "This media is still referenced. Remove those references before purging it.";
  if (code === "purge_not_eligible") return "Media can only be purged 30 days after soft-deletion.";
  if (code === "restore_window_expired") return "The 30-day restore window has expired; only a purge remains possible.";
  if (code === "slug_taken") return "That slug is already in use (including by deleted items). Choose another slug.";
  if (code === "not_soft_deleted") return "This item must be soft-deleted before it can be purged.";
  if (code === "not_deleted") return "This item is not deleted.";
  if (code === "conflict") return "Someone changed this item at the same time. It was reloaded — review and try again.";
  return friendlyError(error, fallback);
}

function cmsShowError(elementId, error, fallback) {
  setError($(elementId), error ? cmsErrorText(error, fallback) : null);
}

function cmsShowOk(elementId, message) {
  const el = $(elementId);
  if (!el) return;
  el.textContent = message || "";
  el.hidden = !message;
}

// L9: refresh-after-mutation helper. The mutation has already succeeded
// (and its success message shown) by the time this runs; a failed
// follow-up reload is reported as exactly that — "saved, but the panel
// could not be refreshed" — never as a failed save.
async function refreshAfterMutation(errorElementId, refresh) {
  try {
    await refresh();
  } catch {
    setError(
      $(errorElementId),
      "The change was saved, but refreshing this panel failed. Reload the page to see the latest data.",
    );
  }
}

function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
}

function parseListText(text) {
  return String(text || "").split(",").map((part) => part.trim()).filter((part) => part !== "");
}

function parseIdListText(text) {
  const ids = [];
  for (const part of parseListText(text)) {
    const n = Number(part);
    if (Number.isSafeInteger(n) && n > 0 && !ids.includes(n)) ids.push(n);
  }
  return ids;
}

function linksToText(links) {
  return (links || []).map((link) => `${link.label} | ${link.url}`).join("\n");
}

function textToLinks(text) {
  const links = [];
  for (const line of String(text || "").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const splitAt = trimmed.indexOf("|");
    if (splitAt === -1) continue;
    const label = trimmed.slice(0, splitAt).trim();
    const url = trimmed.slice(splitAt + 1).trim();
    if (label && url) links.push({ label, url });
  }
  return links;
}

function isoToLocalInput(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function localInputToIso(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

async function loadCmsPanels() {
  // L9: surface each panel's load failure in that panel's own error area
  // instead of swallowing it via allSettled — an empty panel must never
  // look indistinguishable from "loaded, nothing found".
  const loaders = [
    ["projError", () => loadProjects(true), "Could not load projects."],
    ["artError", () => loadArticles(true), "Could not load articles."],
    ["mediaError", () => loadMedia(true), "Could not load media."],
    ["siteError", () => loadSiteContent(), "Could not load site content."],
    ["auditError", () => loadAudit(true), "Could not load the audit log."],
  ];
  const results = await Promise.allSettled(loaders.map(([, run]) => run()));
  results.forEach((result, index) => {
    if (result.status === "rejected") {
      cmsShowError(loaders[index][0], result.reason, loaders[index][2]);
    }
  });
}

// ------------------------------ projects ------------------------------
async function loadProjects(resetPage = false) {
  const st = cmsState.projects;
  if (resetPage) st.page = 1;
  const params = new URLSearchParams();
  const status = $("projStatusFilter").value;
  const q = $("projSearch").value.trim();
  if (status) params.set("status", status);
  if (q) params.set("q", q);
  if ($("projShowDeleted").checked) params.set("deleted", "1");
  params.set("page", String(st.page));
  params.set("pageSize", String(st.pageSize));
  const data = await api(`/api/admin/projects?${params.toString()}`);
  st.total = data.total || 0;
  const list = $("projectsList");
  list.replaceChildren();
  if (!data.projects || data.projects.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No projects found.";
    list.append(empty);
  } else {
    for (const project of data.projects) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "msg-item";
      const title = document.createElement("span");
      title.className = "msg-title";
      title.textContent = `${project.title} · ${project.slug}`;
      const meta = document.createElement("span");
      meta.className = "msg-meta";
      meta.textContent = `${project.status}${project.deleted_at ? " · deleted" : ""} · updated ${formatDate(project.updated_at)}`;
      item.append(title, meta);
      item.addEventListener("click", () => {
        openProjectEditor(project.id).catch((e) => cmsShowError("projError", e, "Could not load the project."));
      });
      list.append(item);
    }
  }
  $("projPageInfo").textContent = `Page ${st.page} — ${st.total} project${st.total === 1 ? "" : "s"}`;
  $("projPrevBtn").disabled = st.page <= 1;
  $("projNextBtn").disabled = st.page * st.pageSize >= st.total;
}

function fillProjectForm(project) {
  $("pSlug").value = project?.slug || "";
  $("pTitle").value = project?.title || "";
  $("pSummary").value = project?.summary || "";
  $("pDescription").value = project?.description || "";
  $("pTechnologies").value = (project?.technologies || []).join(", ");
  $("pCategory").value = project?.category || "";
  $("pLinks").value = linksToText(project?.links || []);
  $("pCoverId").value = project?.cover_media_id ?? "";
  $("pGalleryIds").value = (project?.gallery_ids || []).join(", ");
  $("pSortOrder").value = project?.sort_order ?? 0;
}

function readProjectForm() {
  const coverRaw = $("pCoverId").value.trim();
  const sortRaw = $("pSortOrder").value.trim();
  return {
    slug: $("pSlug").value.trim(),
    title: $("pTitle").value.trim(),
    summary: $("pSummary").value.trim(),
    description: $("pDescription").value,
    technologies: parseListText($("pTechnologies").value),
    category: $("pCategory").value.trim(),
    links: textToLinks($("pLinks").value),
    cover_media_id: coverRaw === "" ? null : Number(coverRaw),
    gallery: parseIdListText($("pGalleryIds").value),
    sort_order: sortRaw === "" ? 0 : Number(sortRaw),
  };
}

function refreshProjectButtons(project) {
  const isNew = !project;
  const deleted = Boolean(project?.deleted_at);
  $("saveProjectBtn").textContent = isNew ? "Create project" : "Save changes";
  $("saveProjectBtn").hidden = deleted;
  $("publishProjectBtn").hidden = isNew || deleted || project.status === "published";
  $("unpublishProjectBtn").hidden = isNew || deleted || project.status !== "published";
  $("archiveProjectBtn").hidden = isNew || deleted || project.status === "archived";
  $("restoreProjectBtn").hidden = isNew || !deleted;
  $("deleteProjectBtn").hidden = isNew || deleted;
  $("purgeProjectBtn").hidden = isNew || !deleted;
  $("projectMeta").textContent = project
    ? `Status: ${project.status}${project.deleted_at ? " (deleted)" : ""} · Updated ${formatDate(project.updated_at)}`
    : "New projects are always created as drafts. Publishing is a separate step.";
}

async function openProjectEditor(id) {
  setError($("projError"), null);
  cmsState.projects.editingId = id;
  let project = null;
  if (id) {
    const data = await api(`/api/admin/projects/${id}`);
    project = data.project;
  }
  fillProjectForm(project);
  refreshProjectButtons(project);
  $("projectEditorTitle").textContent = project ? `Edit project — ${project.slug}` : "New project";
  setError($("projectFormError"), null);
  $("projectEditor").hidden = false;
  $("projectEditor").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function saveProject() {
  const id = cmsState.projects.editingId;
  setError($("projectFormError"), null);
  cmsShowOk("projOk", "");
  const body = readProjectForm();
  try {
    if (id) {
      await cmsMutate(`/api/admin/projects/${id}`, "PATCH", body);
      cmsShowOk("projOk", "Project saved.");
    } else {
      const data = await cmsMutate("/api/admin/projects", "POST", body);
      cmsState.projects.editingId = data.project.id;
      cmsShowOk("projOk", "Project created as a draft.");
    }
  } catch (error) {
    cmsShowError("projectFormError", error, "Could not save the project.");
    return;
  }
  // L9: the save above succeeded; a failed reload is not a failed save.
  await refreshAfterMutation("projectFormError", async () => {
    await loadProjects();
    await openProjectEditor(cmsState.projects.editingId);
  });
}

async function projectTransition(action) {
  const id = cmsState.projects.editingId;
  if (!id) return;
  setError($("projectFormError"), null);
  cmsShowOk("projOk", "");
  try {
    if (action === "delete") {
      if (!window.confirm("Soft-delete this project? It can be restored later.")) return;
      await cmsMutate(`/api/admin/projects/${id}`, "DELETE", {});
    } else if (action === "purge") {
      if (!window.confirm("Permanently purge this project? This cannot be undone. Media files are not deleted.")) return;
      await withStepUpRetry(() => cmsMutate(`/api/admin/projects/${id}/purge`, "POST", {}));
      cmsState.projects.editingId = null;
      $("projectEditor").hidden = true;
      cmsShowOk("projOk", "Project purged permanently.");
    } else {
      await cmsMutate(`/api/admin/projects/${id}/${action}`, "POST", {});
    }
  } catch (error) {
    cmsShowError("projectFormError", error, "Action failed.");
    return;
  }
  await refreshAfterMutation("projectFormError", async () => {
    await loadProjects();
    if (cmsState.projects.editingId) await openProjectEditor(cmsState.projects.editingId);
  });
}

// ------------------------------ articles ------------------------------
async function loadArticles(resetPage = false) {
  const st = cmsState.articles;
  if (resetPage) st.page = 1;
  const params = new URLSearchParams();
  const status = $("artStatusFilter").value;
  const q = $("artSearch").value.trim();
  if (status) params.set("status", status);
  if (q) params.set("q", q);
  if ($("artShowDeleted").checked) params.set("deleted", "1");
  params.set("page", String(st.page));
  params.set("pageSize", String(st.pageSize));
  const data = await api(`/api/admin/articles?${params.toString()}`);
  st.total = data.total || 0;
  const list = $("articlesList");
  list.replaceChildren();
  if (!data.articles || data.articles.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No articles found.";
    list.append(empty);
  } else {
    for (const article of data.articles) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "msg-item";
      const title = document.createElement("span");
      title.className = "msg-title";
      title.textContent = `${article.title} · ${article.slug}`;
      const meta = document.createElement("span");
      meta.className = "msg-meta";
      const when = article.published_at ? ` · ${formatDate(article.published_at)}` : "";
      meta.textContent = `${article.status}${article.deleted_at ? " · deleted" : ""}${when} · updated ${formatDate(article.updated_at)}`;
      item.append(title, meta);
      item.addEventListener("click", () => {
        openArticleEditor(article.id).catch((e) => cmsShowError("artError", e, "Could not load the article."));
      });
      list.append(item);
    }
  }
  $("artPageInfo").textContent = `Page ${st.page} — ${st.total} article${st.total === 1 ? "" : "s"}`;
  $("artPrevBtn").disabled = st.page <= 1;
  $("artNextBtn").disabled = st.page * st.pageSize >= st.total;
}

function fillArticleForm(article) {
  $("aSlug").value = article?.slug || "";
  $("aTitle").value = article?.title || "";
  $("aExcerpt").value = article?.excerpt || "";
  $("aBody").value = article?.body || "";
  $("aCategories").value = (article?.categories || []).join(", ");
  $("aCoverId").value = article?.cover_media_id ?? "";
  $("aPublishedAt").value = isoToLocalInput(article?.published_at);
  $("aSeoTitle").value = article?.seo_title || "";
  $("aSeoDescription").value = article?.seo_description || "";
}

function readArticleForm() {
  const coverRaw = $("aCoverId").value.trim();
  const body = {
    slug: $("aSlug").value.trim(),
    title: $("aTitle").value.trim(),
    excerpt: $("aExcerpt").value,
    body: $("aBody").value,
    categories: parseListText($("aCategories").value),
    cover_media_id: coverRaw === "" ? null : Number(coverRaw),
    seo_title: $("aSeoTitle").value.trim(),
    seo_description: $("aSeoDescription").value,
  };
  const publishedAt = $("aPublishedAt").value;
  body.published_at = publishedAt ? localInputToIso(publishedAt) : null;
  return body;
}

function refreshArticleButtons(article) {
  const isNew = !article;
  const deleted = Boolean(article?.deleted_at);
  $("saveArticleBtn").textContent = isNew ? "Create article" : "Save changes";
  $("saveArticleBtn").hidden = deleted;
  $("aPublishedAt").disabled = deleted || (!isNew && article.status !== "draft");
  $("publishArticleBtn").hidden = isNew || deleted || article.status === "published";
  $("unpublishArticleBtn").hidden = isNew || deleted || article.status !== "published";
  $("archiveArticleBtn").hidden = isNew || deleted || article.status === "archived";
  $("previewArticleBtn").hidden = isNew || deleted;
  $("restoreArticleBtn").hidden = isNew || !deleted;
  $("deleteArticleBtn").hidden = isNew || deleted;
  $("purgeArticleBtn").hidden = isNew || !deleted;
  $("articleMeta").textContent = article
    ? `Status: ${article.status}${article.deleted_at ? " (deleted)" : ""} · Updated ${formatDate(article.updated_at)}${article.status !== "draft" && !isNew ? " · Publication date is locked outside Draft." : ""}`
    : "New articles are always created as drafts. Publishing is a separate step.";
}

async function openArticleEditor(id) {
  setError($("artError"), null);
  cmsState.articles.editingId = id;
  let article = null;
  if (id) {
    const data = await api(`/api/admin/articles/${id}`);
    article = data.article;
  }
  fillArticleForm(article);
  refreshArticleButtons(article);
  $("articleEditorTitle").textContent = article ? `Edit article — ${article.slug}` : "New article";
  setError($("articleFormError"), null);
  $("articlePreview").hidden = true;
  $("articleEditor").hidden = false;
  $("articleEditor").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function saveArticle() {
  const id = cmsState.articles.editingId;
  setError($("articleFormError"), null);
  cmsShowOk("artOk", "");
  const body = readArticleForm();
  if (id && $("aPublishedAt").disabled) delete body.published_at;
  try {
    if (id) {
      await cmsMutate(`/api/admin/articles/${id}`, "PATCH", body);
      cmsShowOk("artOk", "Article saved.");
    } else {
      const data = await cmsMutate("/api/admin/articles", "POST", body);
      cmsState.articles.editingId = data.article.id;
      cmsShowOk("artOk", "Article created as a draft.");
    }
  } catch (error) {
    cmsShowError("articleFormError", error, "Could not save the article.");
    return;
  }
  await refreshAfterMutation("articleFormError", async () => {
    await loadArticles();
    await openArticleEditor(cmsState.articles.editingId);
  });
}

async function previewArticle() {
  const id = cmsState.articles.editingId;
  if (!id) return;
  setError($("articleFormError"), null);
  try {
    const data = await cmsMutate(`/api/admin/articles/${id}/preview`, "POST", {});
    const box = $("articlePreviewBody");
    box.replaceChildren();
    const lines = [
      `Title: ${data.title || ""}`,
      `Slug: ${data.slug || ""}`,
      `Excerpt: ${data.excerpt || ""}`,
      "",
      data.body || "",
    ];
    if (data.cover) lines.push("", `Cover alt text: ${data.cover.alt || ""}`);
    box.textContent = lines.join("\n");
    $("articlePreview").hidden = false;
  } catch (error) {
    cmsShowError("articleFormError", error, "Preview failed.");
  }
}

async function articleTransition(action) {
  const id = cmsState.articles.editingId;
  if (!id) return;
  setError($("articleFormError"), null);
  cmsShowOk("artOk", "");
  try {
    if (action === "delete") {
      if (!window.confirm("Soft-delete this article? It can be restored later.")) return;
      await cmsMutate(`/api/admin/articles/${id}`, "DELETE", {});
    } else if (action === "purge") {
      if (!window.confirm("Permanently purge this article? This cannot be undone.")) return;
      await withStepUpRetry(() => cmsMutate(`/api/admin/articles/${id}/purge`, "POST", {}));
      cmsState.articles.editingId = null;
      $("articleEditor").hidden = true;
      cmsShowOk("artOk", "Article purged permanently.");
    } else {
      await cmsMutate(`/api/admin/articles/${id}/${action}`, "POST", {});
    }
  } catch (error) {
    cmsShowError("articleFormError", error, "Action failed.");
    return;
  }
  await refreshAfterMutation("articleFormError", async () => {
    await loadArticles();
    if (cmsState.articles.editingId) await openArticleEditor(cmsState.articles.editingId);
  });
}

// ------------------------------ media ------------------------------
async function loadMedia(resetPage = false) {
  const st = cmsState.media;
  if (resetPage) st.page = 1;
  const params = new URLSearchParams();
  const q = $("mediaSearch").value.trim();
  const type = $("mediaTypeFilter").value;
  if (q) params.set("q", q);
  if (type) params.set("type", type);
  if ($("mediaShowDeleted").checked) params.set("deleted", "1");
  if ($("mediaUnusedOnly").checked) params.set("unused", "1");
  params.set("page", String(st.page));
  params.set("pageSize", String(st.pageSize));
  const data = await api(`/api/admin/media?${params.toString()}`);
  st.total = data.total || 0;
  const list = $("mediaList");
  list.replaceChildren();
  if (!data.media || data.media.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No media found.";
    list.append(empty);
  } else {
    for (const media of data.media) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "msg-item media-item";
      const thumb = document.createElement("img");
      thumb.className = "media-thumb";
      thumb.alt = media.display_name || "";
      thumb.loading = "lazy";
      thumb.src = `/api/admin/media/${media.id}/content`;
      const textBox = document.createElement("span");
      textBox.className = "media-item-text";
      const title = document.createElement("span");
      title.className = "msg-title";
      title.textContent = media.display_name || media.object_key;
      const meta = document.createElement("span");
      meta.className = "msg-meta";
      meta.textContent = `${media.content_type} · ${formatBytes(media.size_bytes)} · ${media.referenced_by}${media.deleted_at ? " · deleted" : ""}`;
      textBox.append(title, meta);
      item.append(thumb, textBox);
      item.addEventListener("click", () => {
        openMediaDetail(media.id).catch((e) => cmsShowError("mediaError", e, "Could not load the media item."));
      });
      list.append(item);
    }
  }
  $("mediaPageInfo").textContent = `Page ${st.page} — ${st.total} item${st.total === 1 ? "" : "s"}`;
  $("mediaPrevBtn").disabled = st.page <= 1;
  $("mediaNextBtn").disabled = st.page * st.pageSize >= st.total;
}

function refreshMediaButtons(media) {
  const deleted = Boolean(media?.deleted_at);
  $("mAlt").disabled = deleted;
  $("mCaption").disabled = deleted;
  $("mDisplayName").disabled = deleted;
  $("saveMediaBtn").hidden = deleted;
  $("replaceMediaBtnWrap").hidden = deleted;
  $("softDeleteMediaBtn").hidden = deleted;
  $("restoreMediaBtn").hidden = !deleted;
  $("purgeMediaBtn").hidden = !deleted;
  const parts = [
    `Key: ${media.object_key}`,
    `Type: ${media.content_type} · ${formatBytes(media.size_bytes)}`,
    `Referenced by: ${media.referenced_by}`,
  ];
  if (deleted) {
    parts.push(`Deleted ${formatDate(media.deleted_at)} — purgeable after ${formatDate(media.purge_eligible_at)}.`);
  }
  $("mediaMeta").textContent = parts.join(" · ");
}

async function openMediaDetail(id) {
  setError($("mediaError"), null);
  cmsShowOk("mediaOk", "");
  cmsState.media.selectedId = id;
  const data = await api(`/api/admin/media/${id}`);
  const media = data.media;
  $("mAlt").value = media.alt_text || "";
  $("mCaption").value = media.caption || "";
  $("mDisplayName").value = media.display_name || "";
  const preview = $("mPreview");
  preview.src = `/api/admin/media/${media.id}/content`;
  preview.alt = media.display_name || "";
  refreshMediaButtons(media);
  $("mediaDetail").hidden = false;
  $("mediaDetail").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function saveMediaMeta() {
  const id = cmsState.media.selectedId;
  if (!id) return;
  setError($("mediaError"), null);
  cmsShowOk("mediaOk", "");
  try {
    await cmsMutate(`/api/admin/media/${id}`, "PATCH", {
      alt_text: $("mAlt").value.trim(),
      caption: $("mCaption").value.trim(),
      display_name: $("mDisplayName").value.trim(),
    });
    cmsShowOk("mediaOk", "Media metadata saved.");
  } catch (error) {
    cmsShowError("mediaError", error, "Could not save media metadata.");
    return;
  }
  await refreshAfterMutation("mediaError", async () => {
    await loadMedia();
    await openMediaDetail(id);
  });
}

async function sendMediaFile(path, file) {
  const form = new FormData();
  form.append("file", file);
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: authHeaders(),
    body: form,
  });
  let data = null;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok) {
    const error = new Error(data?.error || `request_failed_${response.status}`);
    error.status = response.status;
    error.payload = data;
    throw error;
  }
  return data;
}

async function uploadMedia() {
  const input = $("mediaFile");
  const file = input.files && input.files[0];
  if (!file) { setError($("mediaError"), "Choose an image file first (JPEG, PNG, or WebP, up to 10 MB)."); return; }
  setError($("mediaError"), null);
  cmsShowOk("mediaOk", "");
  const btn = $("mediaUploadBtn");
  setBusy(btn, true);
  $("mediaUploadState").textContent = "Uploading\u2026";
  let uploaded = false;
  try {
    await sendMediaFile("/api/admin/media", file);
    input.value = "";
    cmsShowOk("mediaOk", "Uploaded.");
    uploaded = true;
  } catch (error) {
    cmsShowError("mediaError", error, "Upload failed. Only JPEG, PNG, or WebP up to 10 MB are accepted.");
  } finally {
    setBusy(btn, false);
    $("mediaUploadState").textContent = "";
  }
  if (uploaded) {
    await refreshAfterMutation("mediaError", () => loadMedia(true));
  }
}

async function replaceMedia() {
  const id = cmsState.media.selectedId;
  const input = $("mediaReplaceFile");
  const file = input.files && input.files[0];
  if (!id || !file) { setError($("mediaError"), "Choose a replacement image first."); return; }
  if (!window.confirm("Replace this media everywhere it is referenced? The old file is soft-deleted and the new file takes its place.")) return;
  setError($("mediaError"), null);
  cmsShowOk("mediaOk", "");
  const btn = $("replaceMediaBtn");
  setBusy(btn, true);
  let replaced = false;
  try {
    const data = await withStepUpRetry(() => sendMediaFile(`/api/admin/media/${id}/replace`, file));
    input.value = "";
    cmsShowOk("mediaOk", "Media replaced. References now point at the new file.");
    // L8: select and display the NEW media record from the response, not
    // the superseded (now soft-deleted) one.
    const newId = data?.media?.id;
    if (Number.isSafeInteger(newId) && newId > 0) {
      cmsState.media.selectedId = newId;
    }
    replaced = true;
  } catch (error) {
    cmsShowError("mediaError", error, "Replace failed.");
  } finally {
    setBusy(btn, false);
  }
  if (replaced) {
    await refreshAfterMutation("mediaError", async () => {
      await loadMedia();
      await openMediaDetail(cmsState.media.selectedId);
    });
  }
}

async function mediaTransition(action) {
  const id = cmsState.media.selectedId;
  if (!id) return;
  setError($("mediaError"), null);
  cmsShowOk("mediaOk", "");
  try {
    if (action === "delete") {
      if (!window.confirm("Soft-delete this media? It can be restored within 30 days.")) return;
      await cmsMutate(`/api/admin/media/${id}`, "DELETE", {});
    } else if (action === "restore") {
      await cmsMutate(`/api/admin/media/${id}/restore`, "POST", {});
    } else if (action === "purge") {
      if (!window.confirm("Permanently purge this media and delete its stored file? This cannot be undone.")) return;
      await withStepUpRetry(() => cmsMutate(`/api/admin/media/${id}/purge`, "POST", {}));
      cmsState.media.selectedId = null;
      $("mediaDetail").hidden = true;
      cmsShowOk("mediaOk", "Media purged permanently.");
    }
  } catch (error) {
    cmsShowError("mediaError", error, "Action failed.");
    return;
  }
  await refreshAfterMutation("mediaError", async () => {
    await loadMedia();
    if (cmsState.media.selectedId) await openMediaDetail(cmsState.media.selectedId);
  });
}

// ------------------------------ site content ------------------------------
async function loadSiteContent() {
  const data = await api("/api/admin/site-content");
  const box = $("siteContentList");
  box.replaceChildren();
  const entries = data.entries || [];
  if (entries.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No editable site content keys are registered.";
    box.append(empty);
    return;
  }
  let lastGroup = null;
  for (const entry of entries) {
    if (entry.group !== lastGroup) {
      lastGroup = entry.group;
      const heading = document.createElement("h3");
      heading.textContent = entry.group;
      box.append(heading);
    }
    const wrap = document.createElement("div");
    wrap.className = "site-entry";
    const label = document.createElement("label");
    label.className = "field";
    label.textContent = `${entry.key} (max ${entry.maxLength} chars${entry.updated_at ? `, updated ${formatDate(entry.updated_at)}` : ", not set"})`;
    let control;
    if (entry.multiline) {
      control = document.createElement("textarea");
      control.rows = 4;
    } else {
      control = document.createElement("input");
      control.type = "text";
    }
    control.value = entry.value || "";
    control.maxLength = entry.maxLength;
    control.setAttribute("aria-label", entry.key);
    label.append(control);
    const row = document.createElement("div");
    row.className = "toolbar";
    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn";
    saveBtn.textContent = "Save";
    const status = document.createElement("span");
    status.className = "muted small";
    saveBtn.addEventListener("click", async () => {
      setBusy(saveBtn, true);
      status.textContent = "";
      try {
        await cmsMutate(`/api/admin/site-content/${encodeURIComponent(entry.key)}`, "PATCH", {
          value: control.value,
          lang: "en",
        });
        status.textContent = "Saved.";
      } catch (error) {
        status.textContent = cmsErrorText(error, "Save failed.");
      } finally {
        setBusy(saveBtn, false);
      }
    });
    row.append(saveBtn, status);
    wrap.append(label, row);
    box.append(wrap);
  }
}

// ------------------------------ audit log ------------------------------
async function loadAudit(resetPage = false) {
  const st = cmsState.audit;
  if (resetPage) st.page = 1;
  const params = new URLSearchParams();
  const action = $("auditActionFilter").value.trim();
  const targetType = $("auditTypeFilter").value.trim();
  const targetId = $("auditIdFilter").value.trim();
  if (action) params.set("action", action);
  if (targetType) params.set("target_type", targetType);
  if (targetId) params.set("target_id", targetId);
  params.set("page", String(st.page));
  params.set("pageSize", String(st.pageSize));
  const data = await api(`/api/admin/audit-log?${params.toString()}`);
  st.total = data.total || 0;
  const list = $("auditList");
  list.replaceChildren();
  if (!data.auditLog || data.auditLog.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No audit events match.";
    list.append(empty);
  } else {
    for (const event of data.auditLog) {
      const item = document.createElement("div");
      item.className = "msg-item audit-item";
      const title = document.createElement("span");
      title.className = "msg-title";
      const target = event.target_type ? `${event.target_type}${event.target_id ? ` #${event.target_id}` : ""}` : "—";
      title.textContent = `${event.action} · ${target}`;
      const meta = document.createElement("span");
      meta.className = "msg-meta";
      meta.textContent = `${formatDate(event.created_at)} · actor ${event.actor_user_id ?? "system"}`;
      const payload = document.createElement("pre");
      payload.className = "audit-meta";
      payload.textContent = JSON.stringify(event.metadata || {});
      item.append(title, meta, payload);
      list.append(item);
    }
  }
  $("auditPageInfo").textContent = `Page ${st.page} — ${st.total} event${st.total === 1 ? "" : "s"}`;
  $("auditPrevBtn").disabled = st.page <= 1;
  $("auditNextBtn").disabled = st.page * st.pageSize >= st.total;
}

// ------------------------------ wiring ------------------------------
function wireCms() {
  const onError = (panelId) => (error) => cmsShowError(panelId, error, "Request failed.");

  // projects
  $("projSearchBtn").addEventListener("click", () => loadProjects(true).catch(onError("projError")));
  $("projStatusFilter").addEventListener("change", () => loadProjects(true).catch(onError("projError")));
  $("projShowDeleted").addEventListener("change", () => loadProjects(true).catch(onError("projError")));
  $("projPrevBtn").addEventListener("click", () => { if (cmsState.projects.page > 1) { cmsState.projects.page -= 1; loadProjects().catch(onError("projError")); } });
  $("projNextBtn").addEventListener("click", () => { cmsState.projects.page += 1; loadProjects().catch(onError("projError")); });
  $("newProjectBtn").addEventListener("click", () => openProjectEditor(null).catch(onError("projError")));
  $("cancelProjectBtn").addEventListener("click", () => { $("projectEditor").hidden = true; cmsState.projects.editingId = null; });
  $("saveProjectBtn").addEventListener("click", () => saveProject());
  $("publishProjectBtn").addEventListener("click", () => projectTransition("publish"));
  $("unpublishProjectBtn").addEventListener("click", () => projectTransition("unpublish"));
  $("archiveProjectBtn").addEventListener("click", () => projectTransition("archive"));
  $("restoreProjectBtn").addEventListener("click", () => projectTransition("restore"));
  $("deleteProjectBtn").addEventListener("click", () => projectTransition("delete"));
  $("purgeProjectBtn").addEventListener("click", () => projectTransition("purge"));

  // articles
  $("artSearchBtn").addEventListener("click", () => loadArticles(true).catch(onError("artError")));
  $("artStatusFilter").addEventListener("change", () => loadArticles(true).catch(onError("artError")));
  $("artShowDeleted").addEventListener("change", () => loadArticles(true).catch(onError("artError")));
  $("artPrevBtn").addEventListener("click", () => { if (cmsState.articles.page > 1) { cmsState.articles.page -= 1; loadArticles().catch(onError("artError")); } });
  $("artNextBtn").addEventListener("click", () => { cmsState.articles.page += 1; loadArticles().catch(onError("artError")); });
  $("newArticleBtn").addEventListener("click", () => openArticleEditor(null).catch(onError("artError")));
  $("cancelArticleBtn").addEventListener("click", () => { $("articleEditor").hidden = true; cmsState.articles.editingId = null; });
  $("saveArticleBtn").addEventListener("click", () => saveArticle());
  $("previewArticleBtn").addEventListener("click", () => previewArticle());
  $("publishArticleBtn").addEventListener("click", () => articleTransition("publish"));
  $("unpublishArticleBtn").addEventListener("click", () => articleTransition("unpublish"));
  $("archiveArticleBtn").addEventListener("click", () => articleTransition("archive"));
  $("restoreArticleBtn").addEventListener("click", () => articleTransition("restore"));
  $("deleteArticleBtn").addEventListener("click", () => articleTransition("delete"));
  $("purgeArticleBtn").addEventListener("click", () => articleTransition("purge"));

  // media
  $("mediaSearchBtn").addEventListener("click", () => loadMedia(true).catch(onError("mediaError")));
  $("mediaTypeFilter").addEventListener("change", () => loadMedia(true).catch(onError("mediaError")));
  $("mediaShowDeleted").addEventListener("change", () => loadMedia(true).catch(onError("mediaError")));
  $("mediaUnusedOnly").addEventListener("change", () => loadMedia(true).catch(onError("mediaError")));
  $("mediaPrevBtn").addEventListener("click", () => { if (cmsState.media.page > 1) { cmsState.media.page -= 1; loadMedia().catch(onError("mediaError")); } });
  $("mediaNextBtn").addEventListener("click", () => { cmsState.media.page += 1; loadMedia().catch(onError("mediaError")); });
  $("mediaUploadBtn").addEventListener("click", () => uploadMedia());
  $("saveMediaBtn").addEventListener("click", () => saveMediaMeta());
  $("replaceMediaBtn").addEventListener("click", () => replaceMedia());
  $("softDeleteMediaBtn").addEventListener("click", () => mediaTransition("delete"));
  $("restoreMediaBtn").addEventListener("click", () => mediaTransition("restore"));
  $("purgeMediaBtn").addEventListener("click", () => mediaTransition("purge"));

  // site content is rendered (with its own buttons) by loadSiteContent.

  // audit
  $("auditSearchBtn").addEventListener("click", () => loadAudit(true).catch(onError("auditError")));
  $("auditPrevBtn").addEventListener("click", () => { if (cmsState.audit.page > 1) { cmsState.audit.page -= 1; loadAudit().catch(onError("auditError")); } });
  $("auditNextBtn").addEventListener("click", () => { cmsState.audit.page += 1; loadAudit().catch(onError("auditError")); });
}

// ---------- wiring ----------
function wire() {
  $("setupBtn").addEventListener("click", async () => {
    setError($("setupError"), null);
    const secret = $("bootstrapSecret").value;
    const displayName = $("setupDisplayName").value.trim() || "Admin";
    const label = $("setupLabel").value.trim();
    if (!secret) { setError($("setupError"), "Enter the bootstrap secret."); return; }
    try {
      const headers = { "x-bootstrap-secret": secret };
      const options = await api("/api/admin/register/options", {
        method: "POST",
        body: { displayName, label },
        headers,
      });
      const payload = await createCredential(options, label);
      const response = await api("/api/admin/register/verify", {
        method: "POST",
        body: { ...payload, displayName, label },
        headers,
      });
      $("bootstrapSecret").value = "";
      rememberAuth(response);
      state.mode = "full";
      state.csrfToken = response.csrfToken;
      if (response.recoveryCodes && response.recoveryCodes.length > 0) {
        showCodes(response.recoveryCodes);
      } else {
        await enterDashboard(response);
      }
    } catch (error) {
      setError($("setupError"), friendlyError(error, "Setup failed. Check the bootstrap secret and try again with your passkey."));
    }
  });

  $("loginBtn").addEventListener("click", async () => {
    setError($("loginError"), null);
    try {
      const options = await api("/api/admin/auth/options", { method: "POST", body: {} });
      const assertion = await getCredential(options);
      const response = await api("/api/admin/auth/verify", { method: "POST", body: assertion });
      await enterDashboard(response);
    } catch (error) {
      if (error?.payload?.error === "setup_required") {
        showSection("setupSection");
        return;
      }
      setError($("loginError"), friendlyError(error, "Passkey sign-in failed. Please try again."));
    }
  });

  $("showRecoveryBtn").addEventListener("click", () => {
    $("recoveryForm").hidden = !$("recoveryForm").hidden;
  });

  $("redeemBtn").addEventListener("click", async () => {
    setError($("loginError"), null);
    const code = $("recoveryCode").value.trim();
    if (!code) { setError($("loginError"), "Enter a recovery code."); return; }
    try {
      const response = await api("/api/admin/recovery/redeem", { method: "POST", body: { code } });
      state.mode = "recovery";
      state.recoveryCsrfToken = response.csrfToken;
      $("recoveryCode").value = "";
      showSection("recoverySection");
    } catch (error) {
      setError($("loginError"), "That recovery code is invalid or already used.");
    }
  });

  $("recoveryEnrollBtn").addEventListener("click", async () => {
    setError($("recoveryError"), null);
    const label = $("recoveryLabel").value.trim();
    try {
      const options = await api("/api/admin/recovery/register/options", {
        method: "POST",
        body: {},
        headers: recoveryHeaders(),
      });
      const payload = await createCredential(options, label);
      const response = await api("/api/admin/recovery/register/verify", {
        method: "POST",
        body: payload,
        headers: recoveryHeaders(),
      });
      state.recoveryCsrfToken = null;
      await enterDashboard(response);
    } catch (error) {
      setError($("recoveryError"), friendlyError(error, "Passkey creation failed. Please try again."));
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    try {
      await api("/api/admin/logout", { method: "POST", body: {}, headers: authHeaders() });
    } catch {
      // Session may already be expired; reset locally regardless.
    }
    resetToLogin();
  });

  $("searchBtn").addEventListener("click", () => {
    loadMessages(true).catch((error) => setError($("dashError"), friendlyError(error)));
  });
  $("searchInput").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      loadMessages(true).catch((error) => setError($("dashError"), friendlyError(error)));
    }
  });
  $("statusFilter").addEventListener("change", () => {
    loadMessages(true).catch((error) => setError($("dashError"), friendlyError(error)));
  });
  $("prevPageBtn").addEventListener("click", () => {
    if (state.page > 1) { state.page -= 1; loadMessages().catch((e) => setError($("dashError"), friendlyError(e))); }
  });
  $("nextPageBtn").addEventListener("click", () => {
    state.page += 1;
    loadMessages().catch((e) => setError($("dashError"), friendlyError(e)));
  });

  $("saveStatusBtn").addEventListener("click", async () => {
    if (!state.selectedId) return;
    setError($("dashError"), null);
    let data;
    try {
      const status = $("dStatusSelect").value;
      data = await api(`/api/admin/messages/${state.selectedId}`, {
        method: "PATCH",
        body: { status },
        headers: authHeaders(),
      });
      $("dStatusText").textContent = data.message.status;
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not save the status."));
      return;
    }
    // L9: the status change saved; a failed list reload is not a failed save.
    try {
      await loadMessages();
    } catch {
      setError($("dashError"), "Status saved, but refreshing the message list failed. Reload the page to see the latest data.");
    }
  });

  $("deleteBtn").addEventListener("click", async () => {
    if (!state.selectedId) return;
    if (!window.confirm("Delete this message permanently?")) return;
    setError($("dashError"), null);
    try {
      await api(`/api/admin/messages/${state.selectedId}`, {
        method: "DELETE",
        body: {},
        headers: authHeaders(),
      });
      state.selectedId = null;
      $("detailPanel").hidden = true;
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not delete the message."));
      return;
    }
    try {
      await loadMessages();
    } catch {
      setError($("dashError"), "Message deleted, but refreshing the message list failed. Reload the page to see the latest data.");
    }
  });

  $("exportJsonBtn").addEventListener("click", () => {
    downloadExport("json").catch((error) => setError($("dashError"), friendlyError(error, "Export failed.")));
  });
  $("exportCsvBtn").addEventListener("click", () => {
    downloadExport("csv").catch((error) => setError($("dashError"), friendlyError(error, "Export failed.")));
  });

  $("addCredentialBtn").addEventListener("click", async () => {
    setError($("dashError"), null);
    const label = $("newCredLabel").value.trim();
    try {
      await ensureStepUp();
      const options = await api("/api/admin/credentials/register/options", {
        method: "POST",
        body: {},
        headers: authHeaders(),
      });
      const payload = await createCredential(options, label);
      await api("/api/admin/credentials/register/verify", {
        method: "POST",
        body: payload,
        headers: authHeaders(),
      });
      $("newCredLabel").value = "";
      await loadCredentials();
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not add a passkey."));
    }
  });

  $("regenCodesBtn").addEventListener("click", async () => {
    setError($("dashError"), null);
    if (!window.confirm("Regenerate recovery codes? All unused codes will be revoked.")) return;
    try {
      await ensureStepUp();
      const response = await api("/api/admin/recovery-codes/regenerate", {
        method: "POST",
        body: {},
        headers: authHeaders(),
      });
      showCodes(response.recoveryCodes);
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not regenerate recovery codes."));
    }
  });

  $("downloadCodesBtn").addEventListener("click", () => {
    const text = `Milad Babu admin recovery codes (${state.environment || "admin"})\nStore offline securely. Each code works once.\n\n${$("codesText").value}\n`;
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "admin-recovery-codes.txt";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  $("ackCodesBtn").addEventListener("click", async () => {
    $("codesText").value = "";
    const auth = state.lastAuth;
    if (auth && auth.csrfToken) {
      await enterDashboard(auth);
    } else {
      resetToLogin();
    }
  });
}

async function init() {
  wire();
  wireCms();
  try {
    const status = await api("/api/public/status");
    state.environment = status.environment || "";
    $("envBadge").textContent = (status.environment || "local").toUpperCase();
    if (!status.initialized) {
      showSection("setupSection");
      return;
    }
    try {
      const me = await api("/api/admin/me");
      await enterDashboard(me);
      return;
    } catch {
      showSection("loginSection");
      return;
    }
  } catch {
    showSection("loginSection");
  }
}

init();
