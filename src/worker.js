// Worker entrypoint. Static assets are served asset-first by Workers Static
// Assets except /api/* (run_worker_first), which always reaches this router.
// Authentication is enforced inside every admin handler, on every hostname —
// never by hostname allowlists or by hiding the /admin shell.

import { ApiError, errorResponse, jsonResponse } from "./lib/http.js";
import { handleContact } from "./lib/contact.js";
import {
  handleArchiveAdminArticle,
  handleArchiveAdminProject,
  handleCreateAdminArticle,
  handleCreateAdminProject,
  handleGetAdminArticle,
  handleGetAdminProject,
  handleGetPublicArticle,
  handleGetPublicProject,
  handleListAdminArticles,
  handleListAdminAuditLog,
  handleListAdminProjects,
  handleListAdminSiteContent,
  handleListPublicArticles,
  handleListPublicProjects,
  handlePatchAdminArticle,
  handlePatchAdminProject,
  handlePatchAdminSiteContent,
  handlePurgeAdminArticle,
  handlePurgeAdminProject,
  handlePreviewAdminArticle,
  handlePublishAdminArticle,
  handlePublishAdminProject,
  handlePublicSiteContent,
  handleRestoreAdminArticle,
  handleRestoreAdminProject,
  handleSoftDeleteAdminArticle,
  handleSoftDeleteAdminProject,
  handleUnpublishAdminArticle,
  handleUnpublishAdminProject,
} from "./lib/content.js";
import {
  handleGetAdminMedia,
  handleGetAdminMediaContent,
  handleDeleteMediaOrphan,
  handleListAdminMedia,
  handleListMediaOrphans,
  handlePatchAdminMedia,
  handlePublicMedia,
  handlePurgeAdminMedia,
  handleReplaceAdminMedia,
  handleRestoreAdminMedia,
  handleSoftDeleteAdminMedia,
  handleUploadMedia,
} from "./lib/media.js";
import {
  handleDeleteMessage,
  handleExportMessages,
  handleGetMessage,
  handleListMessages,
  handlePatchMessage,
} from "./lib/admin.js";
import {
  handleAuthOptions,
  handleAuthVerify,
  handleCredentialRegisterOptions,
  handleCredentialRegisterVerify,
  handleCredentialRevoke,
  handleCredentialsList,
  handleLogout,
  handleMe,
  handlePublicStatus,
  handleRecoveryCodesRegenerate,
  handleRecoveryRedeem,
  handleRecoveryRegisterOptions,
  handleRecoveryRegisterVerify,
  handleRegisterOptions,
  handleRegisterVerify,
  handleStepUpOptions,
  handleStepUpVerify,
} from "./lib/passkey.js";

const ROUTES = [
  ["GET", /^\/api\/health$/, async () => jsonResponse(200, { ok: true })],
  ["GET", /^\/api\/public\/status$/, (request, env) => handlePublicStatus(request, env)],
  ["POST", /^\/api\/contact$/, (request, env) => handleContact(request, env)],
  ["GET", /^\/api\/public\/projects$/, (request, env) => handleListPublicProjects(request, env)],
  ["GET", /^\/api\/public\/projects\/([^/]+)$/, (request, env, params) => handleGetPublicProject(request, env, params)],
  ["GET", /^\/api\/public\/articles$/, (request, env) => handleListPublicArticles(request, env)],
  ["GET", /^\/api\/public\/articles\/([^/]+)$/, (request, env, params) => handleGetPublicArticle(request, env, params)],
  ["GET", /^\/api\/public\/site-content$/, (request, env) => handlePublicSiteContent(request, env)],
  ["GET", /^\/api\/public\/media\/([^/]+)$/, (request, env, params) => handlePublicMedia(request, env, params)],
  ["HEAD", /^\/api\/public\/media\/([^/]+)$/, (request, env, params) => handlePublicMedia(request, env, params)],

  ["POST", /^\/api\/admin\/register\/options$/, (request, env) => handleRegisterOptions(request, env)],
  ["POST", /^\/api\/admin\/register\/verify$/, (request, env) => handleRegisterVerify(request, env)],
  ["POST", /^\/api\/admin\/auth\/options$/, (request, env) => handleAuthOptions(request, env)],
  ["POST", /^\/api\/admin\/auth\/verify$/, (request, env) => handleAuthVerify(request, env)],
  ["POST", /^\/api\/admin\/auth\/stepup\/options$/, (request, env) => handleStepUpOptions(request, env)],
  ["POST", /^\/api\/admin\/auth\/stepup\/verify$/, (request, env) => handleStepUpVerify(request, env)],
  ["POST", /^\/api\/admin\/recovery\/redeem$/, (request, env) => handleRecoveryRedeem(request, env)],
  ["POST", /^\/api\/admin\/recovery\/register\/options$/, (request, env) => handleRecoveryRegisterOptions(request, env)],
  ["POST", /^\/api\/admin\/recovery\/register\/verify$/, (request, env) => handleRecoveryRegisterVerify(request, env)],

  ["GET", /^\/api\/admin\/me$/, (request, env) => handleMe(request, env)],
  ["POST", /^\/api\/admin\/logout$/, (request, env) => handleLogout(request, env)],

  ["GET", /^\/api\/admin\/messages$/, (request, env) => handleListMessages(request, env)],
  ["GET", /^\/api\/admin\/export$/, (request, env) => handleExportMessages(request, env)],
  ["GET", /^\/api\/admin\/messages\/(\d+)$/, (request, env, params) => handleGetMessage(request, env, params)],
  ["PATCH", /^\/api\/admin\/messages\/(\d+)$/, (request, env, params) => handlePatchMessage(request, env, params)],
  ["DELETE", /^\/api\/admin\/messages\/(\d+)$/, (request, env, params) => handleDeleteMessage(request, env, params)],

  ["GET", /^\/api\/admin\/projects$/, (request, env) => handleListAdminProjects(request, env)],
  ["POST", /^\/api\/admin\/projects$/, (request, env) => handleCreateAdminProject(request, env)],
  ["GET", /^\/api\/admin\/projects\/(\d+)$/, (request, env, params) => handleGetAdminProject(request, env, params)],
  ["PATCH", /^\/api\/admin\/projects\/(\d+)$/, (request, env, params) => handlePatchAdminProject(request, env, params)],
  ["DELETE", /^\/api\/admin\/projects\/(\d+)$/, (request, env, params) => handleSoftDeleteAdminProject(request, env, params)],
  ["POST", /^\/api\/admin\/projects\/(\d+)\/publish$/, (request, env, params) => handlePublishAdminProject(request, env, params)],
  ["POST", /^\/api\/admin\/projects\/(\d+)\/unpublish$/, (request, env, params) => handleUnpublishAdminProject(request, env, params)],
  ["POST", /^\/api\/admin\/projects\/(\d+)\/archive$/, (request, env, params) => handleArchiveAdminProject(request, env, params)],
  ["POST", /^\/api\/admin\/projects\/(\d+)\/restore$/, (request, env, params) => handleRestoreAdminProject(request, env, params)],
  ["POST", /^\/api\/admin\/projects\/(\d+)\/purge$/, (request, env, params) => handlePurgeAdminProject(request, env, params)],

  ["GET", /^\/api\/admin\/articles$/, (request, env) => handleListAdminArticles(request, env)],
  ["POST", /^\/api\/admin\/articles$/, (request, env) => handleCreateAdminArticle(request, env)],
  ["GET", /^\/api\/admin\/articles\/(\d+)$/, (request, env, params) => handleGetAdminArticle(request, env, params)],
  ["PATCH", /^\/api\/admin\/articles\/(\d+)$/, (request, env, params) => handlePatchAdminArticle(request, env, params)],
  ["DELETE", /^\/api\/admin\/articles\/(\d+)$/, (request, env, params) => handleSoftDeleteAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/publish$/, (request, env, params) => handlePublishAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/unpublish$/, (request, env, params) => handleUnpublishAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/archive$/, (request, env, params) => handleArchiveAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/restore$/, (request, env, params) => handleRestoreAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/preview$/, (request, env, params) => handlePreviewAdminArticle(request, env, params)],
  ["POST", /^\/api\/admin\/articles\/(\d+)\/purge$/, (request, env, params) => handlePurgeAdminArticle(request, env, params)],

  ["GET", /^\/api\/admin\/site-content$/, (request, env) => handleListAdminSiteContent(request, env)],
  ["PATCH", /^\/api\/admin\/site-content\/([^/]+)$/, (request, env, params) => handlePatchAdminSiteContent(request, env, params)],
  ["GET", /^\/api\/admin\/audit-log$/, (request, env) => handleListAdminAuditLog(request, env)],

  ["GET", /^\/api\/admin\/media$/, (request, env) => handleListAdminMedia(request, env)],
  ["GET", /^\/api\/admin\/media\/orphans$/, (request, env) => handleListMediaOrphans(request, env)],
  ["DELETE", /^\/api\/admin\/media\/orphans$/, (request, env) => handleDeleteMediaOrphan(request, env)],
  ["POST", /^\/api\/admin\/media$/, (request, env) => handleUploadMedia(request, env)],
  ["GET", /^\/api\/admin\/media\/(\d+)\/content$/, (request, env, params) => handleGetAdminMediaContent(request, env, params)],
  ["GET", /^\/api\/admin\/media\/(\d+)$/, (request, env, params) => handleGetAdminMedia(request, env, params)],
  ["PATCH", /^\/api\/admin\/media\/(\d+)$/, (request, env, params) => handlePatchAdminMedia(request, env, params)],
  ["DELETE", /^\/api\/admin\/media\/(\d+)$/, (request, env, params) => handleSoftDeleteAdminMedia(request, env, params)],
  ["POST", /^\/api\/admin\/media\/(\d+)\/restore$/, (request, env, params) => handleRestoreAdminMedia(request, env, params)],
  ["POST", /^\/api\/admin\/media\/(\d+)\/replace$/, (request, env, params) => handleReplaceAdminMedia(request, env, params)],
  ["POST", /^\/api\/admin\/media\/(\d+)\/purge$/, (request, env, params) => handlePurgeAdminMedia(request, env, params)],

  ["GET", /^\/api\/admin\/credentials$/, (request, env) => handleCredentialsList(request, env)],
  ["POST", /^\/api\/admin\/credentials\/register\/options$/, (request, env) => handleCredentialRegisterOptions(request, env)],
  ["POST", /^\/api\/admin\/credentials\/register\/verify$/, (request, env) => handleCredentialRegisterVerify(request, env)],
  ["POST", /^\/api\/admin\/credentials\/(\d+)\/revoke$/, (request, env, params) => handleCredentialRevoke(request, env, params)],
  ["POST", /^\/api\/admin\/recovery-codes\/regenerate$/, (request, env) => handleRecoveryCodesRegenerate(request, env)],
];

function normalizePathname(pathname) {
  if (pathname.length <= 1) return pathname;
  return pathname.replace(/\/+$/, "") || "/";
}

async function routeApi(request, env) {
  const url = new URL(request.url);
  const path = normalizePathname(url.pathname);
  let pathMatched = false;

  for (const [method, pattern, handler] of ROUTES) {
    const match = pattern.exec(path);
    if (!match) continue;
    pathMatched = true;
    if (method !== request.method) continue;
    const params = match[1] !== undefined ? { id: match[1] } : {};
    return handler(request, env, params);
  }

  if (pathMatched) throw new ApiError(405, "method_not_allowed");
  throw new ApiError(404, "not_found");
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
        return await routeApi(request, env);
      }
      if (env?.ASSETS) {
        return await env.ASSETS.fetch(request);
      }
      return new Response("not_found", { status: 404 });
    } catch (error) {
      return errorResponse(error);
    }
  },
};
