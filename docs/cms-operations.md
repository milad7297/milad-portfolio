# CMS operations — architecture, deployment, and recovery

This document describes the content CMS as implemented in this repository
(Phases 1–4 plus final hardening F1–F7). It distinguishes what is implemented
and locally tested from what still requires real Cloudflare environments.
**Nothing in this document claims production readiness** — no real staging or
production database has the CMS migration applied and no R2 bucket has been
created by this work yet (see "Production prerequisites").

Companion documents: `README.md` (security model, local development) and the
Phase 0 specification set that defined the contracts implemented here.

## Architecture

- **Worker** (`src/worker.js`) routes every `/api/*` request (Static Assets
  `run_worker_first`) and serves `public/` otherwise.
- **D1** (`DB` binding) stores all metadata: messages, passkey credentials,
  sessions, rate limits, `projects`, `articles`, `media`, `site_content`, and
  the append-only `cms_audit_log`. Migrations: `0001_init.sql` (contact/admin
  foundation), then `0002_content_cms.sql` (CMS tables; SHA-256
  `ef3a48e7551e7590db36dd168c984b498718d197fc7a875c907fa6f5285a3b07`).
- **R2** (`MEDIA` binding) stores image bytes privately under
  `media/<uuid-v4>.<jpg|png|webp>` keys derived from the sniffed content type.
  There is no public bucket URL, no `r2.dev`, and no custom domain. The only
  public path is `GET/HEAD /api/public/media/<token>`, which serves a file
  only while a *published* project (cover/gallery) or a due published article
  (cover) references it, always with `Cache-Control: no-store`.
- **Admin UI** (`public/admin/`) is a static shell; everything renders via
  `textContent`/`createElement` (no `innerHTML`), session/CSRF tokens live in
  memory only. Panels: Messages, Projects, Articles, Media library, Site
  content, Audit log, Security (passkeys/recovery codes).
- **Homepage** (`public/index.html`) is still static HTML. It does **not**
  consume the CMS public APIs yet (its only fetches are the contact form POST
  and Three.js internals). The backend serves published content at
  `/api/public/projects`, `/api/public/articles`, `/api/public/site-content`,
  but wiring the homepage to them is a separate owner-approved change — see
  "Known limitations".

## Authorization and safety invariants

- Every admin read/mutation requires a full passkey session (recovery-scoped
  sessions are denied). Mutations additionally require exact `Origin`, a CSRF
  token, and a D1 rate-limit bucket (`admin_mutation` by default,
  `media_upload` for uploads/replaces).
- **Step-up** (fresh passkey assertion, single-use, ≤5 min) is required for:
  credential revocation/registration, recovery-code regeneration, permanent
  purge of projects/articles/media, and media replace when published content
  references the old file. The Admin UI retries once after prompting.
- **Atomic audit**: every CMS mutation commits its `cms_audit_log` row in the
  same D1 `batch()` as the data change. Message status/delete/export are
  audited the same way (`message_status_changed {from,to}`,
  `message_deleted {prev_status}`,
  `messages_exported {format,count,truncated}`). Audit metadata never
  contains message bodies, names, addresses, or file names — only ids,
  statuses, field names, counts, slugs, and media ids (see taxonomy in code).
- **Conditional mutations (F2)**: state guards live in the UPDATE/DELETE
  itself and the audit row is an `INSERT … SELECT … WHERE <guard>` in the
  same batch, so a lost race changes neither data nor audit log. Published-
  reference and alt-text guards are evaluated inside the statement at commit
  time (F6: published-referenced media cannot lose its alt text).
- **Content lifecycle**: new projects/articles are always Draft (`status` and
  project `published_at` sent by clients are ignored on create). Publishing is
  a separate transition. Restore always returns Draft. Slugs are globally
  unique including soft-deleted rows. Soft-delete sets `deleted_at`; purge is
  a separate, step-up-gated hard delete (media purge additionally requires the
  30-day grace to have elapsed and no live references).
- **Mass assignment (F3)**: writable fields are allowlisted per resource.
  Unknown JSON fields — including `__proto__`/`constructor`/`prototype` —
  are rejected with `400 invalid_fields` (null-prototype collectors; no
  prototype pollution).

## Media pipeline (F1, F4, F5, F7)

- Accepted: JPEG/PNG/WebP by **magic bytes** (declared MIME must agree),
  ≤10 MiB file. Pre-parse gate: multipart with exactly one boundary,
  a present and valid `Content-Length` ≤11 MiB total is required before
  `formData()` runs; at most 4 parts / 3 text fields (each ≤2048 B);
  no R2 write happens before every validation passes. Known parsing
  limitation (fail-closed): a *quoted* boundary value containing `;`
  or embedded `"` is rejected with `400 invalid_multipart`; RFC 2046
  boundary characters never include `;` and browser `FormData`
  boundaries are unaffected.
- **F1 ordering**: D1 statements (row + audit) are prepared before the R2
  `put`. Compensating deletes run **only** when the D1 commit fails. After a
  successful commit the response is built from known inserted values, so a
  later read/serialization failure can never delete a committed object.
  Replace uses one batch: insert new row → repoint project cover/gallery and
  article covers via `last_insert_rowid()` → soft-delete old row → audit
  (`media_replaced {old_id,new_id}`); the new row inherits alt text/caption.
  Step-up enforcement for published references is re-decided **inside** the
  batch by a claim statement (statement 0): the claim applies only if
  step-up was consumed for this request or no published reference exists
  at batch-execution time, and every later statement is guarded on the
  claim marker. A publish committing between the advisory pre-check and
  the batch therefore yields `403 step_up_required` with zero DB writes
  and the just-put object compensated — no post-commit check is relied
  upon. The replacement file is fully validated before step-up is
  consumed, so an invalid file never burns the single-use grant.
- **Purge ordering**: a missing `MEDIA` binding is detected up front
  (`500 config_error`, nothing deleted, step-up grant intact). The
  conditional DB delete + audit then commits first, and only then is the
  R2 object deleted. If that delete fails the response is
  `500 storage_error` with `purged: true` — the row/audit stay purged
  (the DB is authoritative; two-phase DB+R2 deletion cannot be atomic)
  and the object remains as an unreachable orphan (no row ⇒ no way to
  reference or serve it) for bucket-inventory reconciliation. A clean
  `200` is returned only when the object is actually gone.
- **Orphan reconciliation (in-admin, no auto-reaping)**: the Media panel's
  "Orphaned files" section lists bucket objects with no `media` row
  (`GET /api/admin/media/orphans`, cursor-paged, read-only) beside their
  keys/sizes. Deleting one (`DELETE /api/admin/media/orphans`) confirms in
  the UI, requires step-up, and the server re-verifies immediately before
  the delete that no row (live or soft-deleted) references the key —
  `409 media_still_referenced` otherwise; every deletion is audited
  (`media_orphan_deleted {object_key}`). Upload/replace keys can never be
  adopted by a later row meanwhile (create-only puts, below). Failed
  upload compensations strand DB-less objects the same way and reconcile
  identically. No access is granted by an orphan.
- **Residual upload risk (F4)**: `Request.formData()` buffers the whole body
  in memory before the 10 MiB file cap can be applied to the extracted file;
  the 11 MiB `Content-Length` gate bounds that buffer per request but
  concurrent uploads multiply it (per-admin rate limit: 30/hour default).
  Rate limiting does not bound memory — keep the caps as configured.
- Media responses (public and admin content) carry HSTS
  (`max-age=31536000; includeSubDomains`) with `Cache-Control: no-store`
  (public) / `private, no-store` (admin content) unchanged (F5).
- Admin media listing is SQL-paginated (`ORDER BY created_at DESC, id DESC`,
  bounded `LIMIT/OFFSET`, `COUNT(*)` total) with `type`, `q`, `deleted=1`,
  and `unused=1` filters (F7). Reference computation scans live
  projects/articles (small at portfolio scale — see limitations).
- EXIF/metadata is **not** stripped in v1. Do not upload images whose
  metadata must not be published.
- **Create-only R2 puts**: upload/replace write with
  `onlyIf: { etagDoesNotMatch: "*" }` (Workers form of `If-None-Match: *`).
  A key collision resolves to `null` (nothing stored) and retries with a
  fresh key — a pre-existing object's bytes are never overwritten, and
  compensation deletes run only for objects this request provably created.
- **Conditional mutations**: project/article PATCH, status transitions,
  soft-deletes, restores, and purges are compare-and-swap on the row state
  read at request start, atomically coupled to their audit row; a lost
  race returns `404`/`409` with no audit. Site-content saves additionally
  require `expected_updated_at` (the loaded `updated_at`, or `null` to
  create); a stale editor gets `409 conflict` and nothing is overwritten.

## Environment variables (names only — never commit values)

Worker secrets (set via `wrangler secret put` / dashboard, per environment):
`BOOTSTRAP_SECRET` (one-time first-admin registration; delete after setup),
`SESSION_SECRET`, `IP_HASH_SECRET`.

Configuration vars (in `wrangler.jsonc` / `wrangler.staging.jsonc`):
`ENVIRONMENT`, `RP_ID`, `ORIGIN`, `RP_NAME`. Optional rate-limit overrides:
`CMS_ADMIN_MUTATION_LIMIT`, `MEDIA_UPLOAD_LIMIT`, `CONTACT_IP_LIMIT`,
`CONTACT_GLOBAL_LIMIT`, `AUTH_OPTIONS_IP_LIMIT`, `AUTH_OPTIONS_GLOBAL_LIMIT`,
`AUTH_VERIFY_IP_LIMIT`, `AUTH_VERIFY_GLOBAL_LIMIT`,
`REGISTER_OPTIONS_IP_LIMIT`, `REGISTER_OPTIONS_GLOBAL_LIMIT`,
`REGISTER_VERIFY_IP_LIMIT`, `REGISTER_VERIFY_GLOBAL_LIMIT`,
`RECOVERY_IP_LIMIT`, `RECOVERY_GLOBAL_LIMIT`.

Bindings: `DB` (D1), `MEDIA` (R2), `ASSETS` (static).

## Local development

Prerequisites: Node ≥22.19 for Wrangler 4.x (sandbox Node 20 is too old;
use a local Node 22), `npm install`.

```bash
cp .dev.vars.example .dev.vars   # fill fresh local secrets; ORIGIN=http://localhost:8787, RP_ID=localhost
npm run db:migrate:local:staging # fresh local D1: 0001 then 0002
npm run dev                      # staging config on http://localhost:8787
npm run test:unit                # 102 unit tests (fake D1/R2 doubles)
npm run test:integration         # 13 checks against the running local Worker
```

Use the **staging config locally**. The production config's custom-domain
route makes local workerd rewrite the request Origin/Host to the production
domain, which breaks same-origin checks against `localhost` (observed during
validation; the integration script documents the same).

The local `MEDIA` bucket is Miniflare-emulated R2 — behavior evidence from
local emulation is **not** evidence about real R2/D1 unless stated.

## Staging setup (owner-gated; not yet done)

1. Create the staging R2 bucket `milad-portfolio-media-staging` (binding
   already declared in `wrangler.staging.jsonc`) — bucket creation is a real
   Cloudflare change and needs explicit owner authorization.
2. Apply migrations to the staging database only:
   `npx wrangler d1 migrations apply portfolio-contact-staging --config wrangler.staging.jsonc`
   (runs 0001 if absent, then 0002).
3. Set staging secrets (`BOOTSTRAP_SECRET`, `SESSION_SECRET`,
   `IP_HASH_SECRET`) scoped to the staging Worker.
4. Deploy the staging Worker (`wrangler deploy --config wrangler.staging.jsonc`)
   from a reviewed commit — **not** by pushing a branch blindly (see the
   Workers Builds warning below).
5. Smoke-test on the `*.workers.dev` staging hostname: passkey setup/login,
   upload, publish, public media delivery, purge/replace step-up prompts.
   RP_ID/ORIGIN for staging are already set to the workers.dev host in
   `wrangler.staging.jsonc` — a passkey enrolled for staging does not work on
   production and vice versa.

## Production prerequisites (owner approval required for each)

- [ ] Explicit authorization to create the production bucket
      `milad-portfolio-media-production` and to migrate the production D1
      (`portfolio-contact-production`, id in `wrangler.jsonc`).
- [ ] Backup of production D1 (`wrangler d1 export`) and a tested restore path.
- [ ] Reviewed commit pushed (see warning) and preview/staging verification of
      that exact commit.
- [ ] Production secrets set; bootstrap secret deleted after first passkey.
- [ ] Real-environment verification: remote D1 `batch()` + `json_each` +
      `last_insert_rowid()` semantics (locally proven on SQLite/Miniflare,
      **not** yet on remote D1); R2 put/delete latency and error shapes;
      passkey ceremonies on the production domain.

> **Workers Builds warning**: this repository's production Worker is connected
> to GitHub `main` (Workers Builds). Pushing to `main` deploys production;
> non-production branches may also trigger preview builds depending on
> dashboard settings (unverified). Treat every push as a deployment decision.

## Deployment checklist

1. Confirm the exact commit (short SHA) from a clean tree; run
   `npm run test:unit` and the local integration suite.
2. Back up the target D1 (`wrangler d1 export <db> --remote`).
3. Apply migrations to the target only (`migrations apply`), verify
   `cms_audit_log`/`media` tables exist.
4. Ensure the `MEDIA` bucket exists for that environment.
5. Deploy (`wrangler deploy --config <env-config>`) or push per owner
   instruction; record Worker version id from the deploy output.
6. Smoke-test: health, `/api/public/status`, passkey login, one upload →
   publish → public GET, one message status change (check audit log).
7. Watch for `media_compensation_failed` / `media_purge_object_delete_failed`
   log events for 24h; reconcile orphans per above if seen.

## Backup and restore

- **Code**: git history + bundle backups (`git bundle create repo.bundle --all`
  verified with `git bundle verify`).
- **D1**: `wrangler d1 export <database> --remote --output backup.sql`;
  restore into a fresh database, point a staging Worker at it, smoke-test,
  then swap. Point-in-time recovery depends on Cloudflare's own features —
  check the dashboard at disaster time; do not assume.
- **R2**: versioning is off by default; export is `r2 object` downloads per
  key or a bucket copy to a backup bucket. DB rows without objects (and vice
  versa) are detectable by comparing `media.object_key` against a bucket
  listing — reconcile per "Orphan reconciliation" above.
- **Secrets/passkeys**: recovery codes + a second passkey are the recovery
  path for admin access; losing both means re-bootstrapping requires the
  singleton admin row to be removed by direct SQL (last resort, documented
  in `README.md`).

## Rollback

- Client/API rollback: redeploy the previous Worker version
  (`wrangler rollback` or dashboard). The CMS backend is additive; older
  Workers ignore new tables/routes.
- Schema rollback: migration 0002 is forward-only in practice — rolling back
  code does not drop CMS tables. Dropping them is a manual, destructive,
  owner-approved operation (`DROP TABLE` in dependency order) plus bucket
  emptying. Prefer leaving tables in place.
- Data rollback: restore the pre-deploy D1 export (above).

## Known limitations and residual risks

- **Homepage is static**: public CMS APIs are implemented and tested, but
  `public/index.html` does not render from them yet. CMS content edited in
  `/admin` will not appear on the homepage until an owner-approved frontend
  integration replaces the static sections. This is the main remaining
  product gap.
- No automatic purge/expiry job: soft-deleted media becomes purgeable after
  30 days but stays until an admin purges it (step-up). No cron in v1.
- No EXIF stripping; upload only images cleared for publication.
- `formData()` buffering residual risk (see Media pipeline).
- Reference loading (`loadLiveRefs`) is SQL-scoped to the media ids being
  operated on (cover `IN` lists + `json_each` gallery membership), so cost
  tracks page size, not table size.
- Cross-system writes (D1 ↔ R2) are best-effort with compensation, not
  atomic; orphans are possible and handled operationally (above).
- Remote D1/R2 behavior (batch atomicity edge cases, `json_each` in batch,
  R2 consistency) is **not yet verified** — all evidence is local SQLite /
  Miniflare plus unit fakes.
- Single-admin design throughout (singleton passkey user).
