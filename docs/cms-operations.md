# CMS operations — architecture, deployment, and recovery

This document describes the content CMS as implemented in this repository
(Phases 1–4 plus final hardening, revised to remove the R2 dependency). It
distinguishes what is implemented and locally tested from what still
requires real Cloudflare environments. **Nothing in this document claims
production readiness** — no real database has been migrated by this work and
no remote Worker has been deployed by it (see "Production prerequisites").

Companion documents: `README.md` (security model, local development) and the
Phase 0 specification set that defined the contracts implemented here.

## Architecture

- **Worker** (`src/worker.js`) routes every `/api/*` request (Static Assets
  `run_worker_first`) and serves `public/` otherwise.
- **D1** (`DB` binding) stores all metadata: messages, passkey credentials,
  sessions, rate limits, `projects`, `articles`, `media`, `site_content`, and
  the append-only `cms_audit_log`. Migrations: `0001_init.sql` (contact/admin
  foundation), `0002_content_cms.sql` (CMS tables; SHA-256
  `ef3a48e7551e7590db36dd168c984b498718d197fc7a875c907fa6f5285a3b07`), then
  `0003_media_sources.sql` (additive `source_kind`/`source_url` columns on
  `media`; existing rows default to legacy `'r2'` and keep all data).
- **Images (no R2, no paid storage)** — a `media` row *registers an existing
  image source*; the Worker stores no bytes and fetches nothing:
  `source_kind='asset'` → `source_url` is a same-origin path (e.g.
  `/images/hero.jpg`) deployed from `public/` as a Workers Static Asset;
  `source_kind='url'` → `source_url` is a validated `https://` image URL.
  Public serializers resolve a cover/gallery directly to that source, and
  only while a *published* project (cover/gallery) or a due published
  article (cover) references the media — the same visibility gate as before.
  The historical `GET/HEAD /api/public/media/<token>` endpoint now always
  fails closed with 404 (it has no byte store), and so do the removed
  `/api/admin/media/orphans` routes. Legacy `'r2'` rows from the previous
  build keep their metadata/references/alt text; if their bytes matter,
  export them from the abandoned bucket manually, commit them under
  `public/images/`, deploy, and register the new path (then repoint or
  replace references in the admin).
- **Admin UI** (`public/admin/`) is a static shell; everything renders via
  `textContent`/`createElement` (no `innerHTML`), session/CSRF tokens live in
  memory only. Panels: Messages, Projects, Articles, Media library, Site
  content, Audit log, Security (passkeys/recovery codes).
- **Homepage** (`public/index.html`) consumes the CMS public APIs
  (`/api/public/projects` and `/api/public/site-content`) from a small
  inline script at the end of
  `<body>`; the existing design is unchanged and no section was added.
  Each endpoint is fetched independently with a 6s `AbortController`
  timeout, so one failure never blocks the others, and every source keeps
  its hardcoded fallback when data is missing/invalid. Projects render as
  the existing `.work-row` accordion (title, summary, category/year,
  description, tech tags, validated links) with CMS cover images via one
  `.work-cover` CSS rule (same-origin asset paths or https URLs only;
  broken images remove themselves). Rows open via a JS-measured
  max-height (same .55s transition), so long descriptions are never
  clipped. Site content applies by element id
  via `textContent` only — never markup — with `white-space: pre-wrap` on
  the `*_intro` fields (`heroIntro`, `skillsIntro`, `projectsIntro`) and
  the complete `profile_role` string rendered as plain text (E3).
  Articles are **API-only by design (E1)**: the homepage deliberately
  does not fetch or render them, and no Articles section exists.
  Covered by `tests/unit/homepage-cms.test.mjs`.

## Authorization and safety invariants

- Every admin read/mutation requires a full passkey session (recovery-scoped
  sessions are denied). Mutations additionally require exact `Origin`, a CSRF
  token, and a D1 rate-limit bucket (`admin_mutation` by default,
  `media_register` for media register/replace).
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

## Media pipeline (registration model)

**Why there is no upload anymore.** The previous build stored uploaded bytes
in a private Cloudflare R2 bucket (`MEDIA` binding). That made an R2 bucket
(and its account/billing prerequisites) a hard deployment requirement, and
kept a large multipart/object-storage code path alive for a single-admin
portfolio. Workers Static Assets cannot be written at runtime, and storing
base64/binary blobs in D1 is explicitly out of bounds — so the backend now
does the only honest thing: it records *references* to images that already
exist (deployed repository files, or https URLs), and refuses everything
else. There is no fake upload: `multipart/form-data` POSTs to the media
register/replace endpoints are rejected with `501 upload_not_supported`
after authentication, before any parsing, and create no row or audit.

**Adding an image (owner workflow).**

1. Put the file in the repository at `public/images/<name>.jpg|.png|.webp`
   (JPEG/PNG/WebP only; keep filenames simple ASCII, ≤128-char paths).
2. Commit and deploy (Workers Static Assets serves `public/`).
3. In `/admin` → Media library, enter `/images/<name>.jpg` (or a validated
   `https://…/<name>.jpg` URL) and choose **Register image**. For repository
   paths the Worker verifies the file is actually deployed via its own
   `ASSETS` binding (HEAD → 200 + image content type) before accepting;
   a typo'd or not-yet-deployed path is rejected with `400 invalid_source`.
   External URLs are **never fetched** by the Worker (no SSRF surface), so
   only their shape is validated — prefer repository assets, and only
   register external URLs whose host you trust to keep serving an image.
4. Reference the returned media **ID** in the Project/Article editor
   (cover/gallery fields), add alt text, and publish as usual. (Repository
   files are publicly reachable by URL once deployed — do not store
   "private until published" images in `public/` expecting secrecy; the
   published-reference gate controls CMS exposure, not direct URL access.)

**Validation (fail-closed).** Asset paths: normalized to a leading-slash
path; `..`/`.`/empty/hidden segments, backslashes, `%` encodings, query/
fragment, `/api/*` paths, control characters, and non-JPEG/PNG/WebP
extensions are rejected; the extension is lowercased and the content type
inferred from it. External URLs: `https` only, dotted public hostname, no
credentials, no fragment, image extension on the path (query strings such
as signed-URL parameters are preserved), length-capped. Same-origin
absolute URLs for the deployment's own `ORIGIN` collapse to asset paths.
Any other scheme (`http:`, `data:`, `javascript:`, `file:`, `blob:`,
protocol-relative, drive letters) is rejected. Stored values are
re-validated on every serializer read, so a tampered row resolves to
“no image” rather than being emitted raw. Registering the same
path/URL twice returns `409 source_taken` (unique indexes are the race
backstop). Audit metadata records only `{source_kind, content_type}` —
never paths or URLs.

**Register / replace semantics.** Register inserts one `media` row +
`media_registered` audit atomically; `size_bytes` for asset/url rows is the
documented placeholder `1` (the Worker cannot know a repository file's or
a third-party host's size and never downloads either to check), and the
admin UI displays the source kind instead of a size. Replace registers a
new source, repoints project covers/galleries and article covers to it,
soft-deletes the old row, and writes `media_replaced {old_id,new_id}` —
all in one conditional batch whose claim statement re-decides step-up
authorization at commit time (published references require it), exactly as
before, minus the object write/compensation dance. The replacement source
is fully validated before step-up is consumed. Purge is metadata-only:
the row (+`media_purged` audit) is deleted atomically after the usual
grace/reference/step-up guards; repository files and external images are
deliberately **not** deleted (removing a file from Git and redeploying is
the reviewed way to unpublish bytes). Admin content GET returns an
authenticated `302` redirect to the registered source with
`Cache-Control: private, no-store` and HSTS; legacy rows 404.

- **Conditional mutations** (unchanged): project/article/media PATCH,
  transitions, soft-deletes, restores, and purges are compare-and-swap on
  the row state read at request start, atomically coupled to their audit
  row; a lost race returns `404`/`409` with no audit. Published-referenced
  media still cannot lose its alt text (F6).
- **Listing** (unchanged F7): SQL-paginated with `type`, `q` (now also
  matching `source_url`), `deleted=1`, and `unused=1` filters; reference
  computation is scoped to live rows referencing the page's media ids.
- EXIF/metadata is **not** stripped: only register images whose metadata
  may be published (repository files are public by URL once deployed).

## Environment variables (names only — never commit values)

Worker secrets (set via `wrangler secret put` / dashboard, per environment):
`BOOTSTRAP_SECRET` (one-time first-admin registration; delete after setup),
`SESSION_SECRET`, `IP_HASH_SECRET`.

Configuration vars (in `wrangler.jsonc` / `wrangler.staging.jsonc`):
`ENVIRONMENT`, `RP_ID`, `ORIGIN`, `RP_NAME`. Optional rate-limit overrides:
`CMS_ADMIN_MUTATION_LIMIT`, `MEDIA_REGISTER_LIMIT`, `CONTACT_IP_LIMIT`,
`CONTACT_GLOBAL_LIMIT`, `AUTH_OPTIONS_IP_LIMIT`, `AUTH_OPTIONS_GLOBAL_LIMIT`,
`AUTH_VERIFY_IP_LIMIT`, `AUTH_VERIFY_GLOBAL_LIMIT`,
`REGISTER_OPTIONS_IP_LIMIT`, `REGISTER_OPTIONS_GLOBAL_LIMIT`,
`REGISTER_VERIFY_IP_LIMIT`, `REGISTER_VERIFY_GLOBAL_LIMIT`,
`RECOVERY_IP_LIMIT`, `RECOVERY_GLOBAL_LIMIT`.

Bindings: `DB` (D1), `ASSETS` (static). There is intentionally **no**
`MEDIA`/R2 binding in either config — the Worker starts and the full CMS
works without one, so no bucket needs to be created or paid for.

## Local development

Prerequisites: Node ≥22.19 for Wrangler 4.x (sandbox Node 20 is too old;
use a local Node 22), `npm install`.

```bash
cp .dev.vars.example .dev.vars   # fill fresh local secrets; ORIGIN=http://localhost:8787, RP_ID=localhost
npm run db:migrate:local:staging # fresh local D1: 0001, 0002, then 0003
npm run dev                      # staging config on http://localhost:8787
npm run test:unit                # unit tests (fake D1 doubles; no storage binding)
npm run test:integration         # checks against the running local Worker
```

Use the **staging config locally**. The production config's custom-domain
route makes local workerd rewrite the request Origin/Host to the production
domain, which breaks same-origin checks against `localhost` (observed during
validation; the integration script documents the same).

Local validation uses Wrangler-local D1/SQLite only; there is no emulated
bucket anymore because the Worker has no storage binding. Real-D1 semantics
(batch atomicity, `json_each`) were proven locally on SQLite and still need
staging verification on the remote database (see below).

## Staging setup (owner-gated; not yet done by this change)

1. Apply migrations to the staging database only:
   `npx wrangler d1 migrations apply portfolio-contact-staging --config wrangler.staging.jsonc`
   (runs any unapplied migrations in order — on a database that already has
   0001/0002 this applies **only** the additive 0003; no data is rewritten).
   **Apply 0003 before deploying the matching Worker build**; the previous
   build ignores the new columns, so the order is safe for rollback.
   No R2 bucket is created — there is nothing to provision or pay for.
2. Set staging secrets (`BOOTSTRAP_SECRET`, `SESSION_SECRET`,
   `IP_HASH_SECRET`) scoped to the staging Worker.
3. Deploy the staging Worker (`wrangler deploy --config wrangler.staging.jsonc`)
   from a reviewed commit — **not** by pushing a branch blindly (see the
   Workers Builds warning below).
4. Smoke-test on the `*.workers.dev` staging hostname: passkey setup/login,
   commit+deploy a test image under `public/images/`, register its path,
   attach it to a project, publish, verify the public cover URL; multipart
   upload attempts show the explanatory error. RP_ID/ORIGIN for staging are
   already set to the workers.dev host in `wrangler.staging.jsonc` — a
   passkey enrolled for staging does not work on production and vice versa.

## Production prerequisites (owner approval required for each)

- [ ] Explicit authorization to migrate the production D1
      (`portfolio-contact-production`, id in `wrangler.jsonc`) — the additive
      0003 migration only, on top of whatever is already applied there —
      backed up first (export) with a tested restore path.
- [ ] Reviewed commit pushed (see warning) and preview/staging verification of
      that exact commit, including the register-image workflow above.
- [ ] Production secrets set; bootstrap secret deleted after first passkey.
- [ ] Real-environment verification: remote D1 `batch()` + `json_each` +
      `last_insert_rowid()` semantics (locally proven on SQLite, **not** yet
      on remote D1); deployed-asset existence check via `ASSETS` on the real
      deployment; passkey ceremonies on the production domain.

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
4. Confirm no `MEDIA`/R2 binding is configured (neither shipped config
   declares one; do not add it back).
5. Deploy (`wrangler deploy --config <env-config>`) or push per owner
   instruction; record Worker version id from the deploy output.
6. Smoke-test: health, `/api/public/status`, passkey login, register a
   deployed `/images/...` asset → attach → publish → public GET shows the
   direct source URL, one message status change (check audit log), and a
   multipart upload attempt fails with `upload_not_supported`.

## Backup and restore

- **Code**: git history + bundle backups (`git bundle create repo.bundle --all`
  verified with `git bundle verify`).
- **D1**: `wrangler d1 export <database> --remote --output backup.sql`;
  restore into a fresh database, point a staging Worker at it, smoke-test,
  then swap. Point-in-time recovery depends on Cloudflare's own features —
  check the dashboard at disaster time; do not assume.
- **Images**: repository assets are backed up by Git itself (the
  `public/images/` files are versioned and redeploy with the Worker).
  External URLs are only as durable as their host. Legacy `'r2'` rows (if
  any database has them) reference bytes in the abandoned bucket from the
  previous build: export those objects manually if they are still needed,
  commit them under `public/images/`, and delete the old bucket when the
  owner is done with it — the Worker no longer reads it.
- **Secrets/passkeys**: recovery codes + a second passkey are the recovery
  path for admin access; losing both means re-bootstrapping requires the
  singleton admin row to be removed by direct SQL (last resort, documented
  in `README.md`).

## Rollback

- Client/API rollback: redeploy the previous Worker version
  (`wrangler rollback` or dashboard). The CMS backend is additive; older
  Workers ignore new tables/routes.
- Schema rollback: migrations are forward-only in practice — rolling back
  code does not drop CMS tables or the 0003 columns (the previous build
  simply ignores `source_kind`/`source_url`; asset/url media then resolve
  as “no cover” under the old serializer until the new build returns).
  Dropping tables is a manual, destructive, owner-approved operation
  (`DROP TABLE` in dependency order). Prefer leaving them in place.
- Data rollback: restore the pre-deploy D1 export (above).

## Known limitations and residual risks

- **Homepage CMS rendering is partial by design**: projects and
  site-content render from the public APIs with hardcoded fallbacks (the
  integration needs JavaScript; `<noscript>` keeps the static page).
  Articles remain API-only backend content and are not fetched by the
  homepage (E1, no homepage section); project gallery images are not
  shown on the homepage (covers only), and site-content
  keys without a clean existing element (`site_tagline`,
  `profile_location`, plus the nav brand role) stay static. Opening a
  CMS row is the only new interaction; it reuses the existing accordion
  styles.
- No automatic purge/expiry job: soft-deleted media becomes purgeable after
  30 days but stays until an admin purges it (step-up). No cron in v1.
- No EXIF stripping; only register images cleared for publication.
- Repository assets are public by direct URL once deployed (Workers Static
  Assets has no per-file ACLs); the published-reference gate controls CMS
  exposure, not direct access. External-URL content types are not verified
  (the Worker never fetches them); repository paths *are* existence-checked
  when the `ASSETS` binding is present, so register assets only after the
  deploy that contains them.
- Reference loading (`loadLiveRefs`) is SQL-scoped to the media ids being
  operated on (cover `IN` lists + `json_each` gallery membership), so cost
  tracks page size, not table size.
- Remote D1 behavior (batch atomicity edge cases, `json_each` in batch,
  `ASSETS` binding semantics) is **not yet verified** — all evidence is
  local SQLite/Miniflare plus unit fakes.
- Single-admin design throughout (singleton passkey user).
