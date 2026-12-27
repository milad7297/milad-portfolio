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
    try {
      const status = $("dStatusSelect").value;
      const data = await api(`/api/admin/messages/${state.selectedId}`, {
        method: "PATCH",
        body: { status },
        headers: authHeaders(),
      });
      $("dStatusText").textContent = data.message.status;
      await loadMessages();
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not save the status."));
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
      await loadMessages();
    } catch (error) {
      setError($("dashError"), friendlyError(error, "Could not delete the message."));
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
