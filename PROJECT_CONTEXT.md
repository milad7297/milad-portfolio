# PROJECT CONTEXT — Milad Portfolio

> **Canonical handoff and operating record for ChatGPT, Arena, and every future agent.**
> Read this file before planning, editing, testing, reviewing, or deploying.
> Update it at the end of every meaningful stage. This file is the current source of truth when older notes conflict with the current status below.

Last verified update: **2026-12-31**  
Production: **https://milad.xyz.ci**  
Repository: **milad7297/milad-portfolio**

---

## 1. Project purpose

Build and operate a secure, premium personal portfolio for Milad, with a private single-admin CMS.

The public site presents the owner's profile, skills, projects, and contact form. The owner manages portfolio projects, articles, media references, site text, contact messages, and security from a protected admin area.

Primary goals, in order:

1. Keep the existing approved public design intact.
2. Keep the application secure and reliable with minimal operating cost.
3. Make content maintainable by the owner through the admin CMS.
4. Use the simplest architecture that meets the real requirements.
5. Deliver useful work quickly without sacrificing essential safety.
6. Preserve project knowledge so agents do not repeatedly rediscover decisions or lose state.

This is a single-owner portfolio, not a multi-tenant SaaS or a general-purpose CMS.

## 2. Current production state — read this first

### Deployed

- Production URL: https://milad.xyz.ci
- Cloudflare Worker: `milad-portfolio`
- Production D1: `portfolio-contact-production`
- Production config: `wrangler.jsonc`
- Worker version deployed on 2026-12-30: `69202821-6f1a-4a06-9cf0-294c4605c27b`
- Deployed source commit: `0fdfa974ec6d856d485345e7471d21c55ade272b`
- Deployed custom domain: `milad.xyz.ci`
- Static assets binding: `ASSETS`
- D1 binding: `DB`
- Production migrations `0001`, `0002_content_cms.sql`, and `0003_media_sources.sql` are applied. Wrangler subsequently reported: `No migrations to apply!`
- Production secrets were checked by name: `SESSION_SECRET` and `IP_HASH_SECRET` exist; `BOOTSTRAP_SECRET` is absent as expected after initial enrollment.
- Production backup was exported immediately before the CMS migrations. The SQL backup is under the ignored local `backups/` directory. Do not commit or publish database backups.

### Verification evidence

- Unit suite: **156/156 passed**.
- Local integration suite: **13/13 passed** when run with `BASE_URL=http://localhost:8787` (the integration script's origin must exactly match local `.dev.vars`).
- Arena's Chromium headless verification of homepage CMS accordion behavior passed, including long content, mobile resize, opening another row, and no page errors.
- Production migration status was checked after applying migrations.
- Wrangler reported successful upload of 5 assets and successful deployment of Worker triggers/custom domain.
- The owner has previously completed Windows Hello/Firefox Passkey registration, sign-in after restart, cancellation fail-closed test, and recovery-code redemption on staging.
- **Important remaining verification:** after the 2026-12-30 production deployment, perform a concise owner-side smoke test of the live homepage, `/admin/`, Passkey login, and the CMS workflows that depend on remote D1/Assets. Do not claim those live interactions passed until the owner reports them.

### Git state at deployment

- Repository: `milad7297/milad-portfolio`
- Branch: `work/cms-complete-remediation`
- Deployed commit: `0fdfa974ec6d856d485345e7471d21c55ade272b`
- Parent baseline: `39625a757bd9f99ad77cc61db130c18dbaadf2b6`
- At deployment, local tree was clean and local HEAD matched the approved commit.
- `main` was not merged or changed as part of this deployment.
- Documentation changes made after deployment are not part of the deployed Worker until a later intentional deployment. Never imply that a docs-only commit changed production.

## 3. Product and design constraints

- Existing public design is approved. Do not redesign, restyle, recolor, or change the visual identity unless Milad explicitly asks.
- Do not add homepage sections or features without explicit request.
- Homepage CMS integration is intentionally limited:
  - Published Projects render in the existing work-row/accordion design, including cover images.
  - Existing site-content elements receive safe text updates.
  - Hardcoded homepage content remains the fallback if API data is missing, invalid, or unavailable.
  - Articles are API-only; the homepage does not fetch or render Articles.
  - Project gallery images are not rendered on the homepage; covers are.
  - Existing content keys without a suitable DOM target remain static.
- No changes to the design are justified merely to make the CMS appear more integrated.

## 4. Architecture

### Runtime and deployment

- Cloudflare Workers + Workers Static Assets + Cloudflare D1.
- Worker entry: `src/worker.js`.
- Public files: `public/`.
- Admin static UI: `public/admin/`.
- Production config: `wrangler.jsonc`.
- Staging config: `wrangler.staging.jsonc`.
- Static Assets binding: `ASSETS`; API routes use `run_worker_first: ["/api/*"]`.
- D1 binding: `DB`.
- Node requirement: Node.js >=22.19 for Wrangler 4.x.
- Runtime application has no framework and no runtime package dependencies; Wrangler is a dev dependency.

### D1 data model

Migration `0001_init.sql` provides the contact and authentication foundation:
- `messages`
- `admin_users` (single-admin/singleton design)
- `passkey_credentials`
- `auth_challenges`
- `sessions`
- `recovery_codes`
- `rate_limits`
- `security_events`
- Wrangler's `d1_migrations` metadata table

Migration `0002_content_cms.sql` adds:
- `projects`
- `articles`
- `media`
- `site_content`
- `cms_audit_log`

Migration `0003_media_sources.sql` adds `source_kind` and `source_url` to `media` plus a unique partial index for source URLs. It is additive. Legacy rows may retain `source_kind='r2'` as historical metadata, but there is no active R2 read/write path.

### Media architecture — permanent decision: no R2

Cloudflare R2 is excluded. Do not recommend, provision, enable, or reintroduce it.

Reason: the owner cannot use the international payment method required for the R2 account/billing path. The app must remain deployable without paid storage.

Current media model:
- D1 stores media metadata/references only; it does not store image bytes.
- Preferred source: repository image files under `public/images/`, deployed as Workers Static Assets.
- Alternative: strictly validated HTTPS image URLs.
- The Worker does not upload, proxy-fetch, or store image bytes.
- There is no `MEDIA` binding, `r2_buckets` configuration, or active R2 dependency.
- Upload endpoints fail closed with `501 upload_not_supported`.
- Legacy R2 media records are retained as inert historical metadata; no active R2 object serving.
- Purge is metadata-only. Removing a repository image requires a reviewed Git change and deployment.
- Repository assets are public by direct URL once deployed; never put private images under `public/`.

### Public API / homepage

- `/api/public/projects`
- `/api/public/site-content`
- `/api/public/articles` exists for API consumers, but homepage deliberately does not call it.
- Homepage requests have independent timeout/fallback behavior.
- Dynamic content is inserted with `textContent` and safe DOM APIs, not unsafe HTML.
- Intro fields preserve line breaks with `white-space: pre-wrap`.
- Project cover images use validated source URLs and the existing design.

### Admin CMS

The admin area includes:
- Messages
- Projects
- Articles
- Media library
- Site content
- Audit log
- Security / Passkeys / recovery codes

All admin data is served through authenticated Worker APIs. The static admin shell must not contain secrets or private data.

## 5. Security model and invariants

These are requirements, not optional suggestions.

### Authentication

- Passkey/WebAuthn only; no password fallback.
- ES256 / P-256 only (`alg=-7`), user verification required.
- Exact RP ID and Origin validation.
- Five-minute, single-use challenges.
- Opaque session tokens; only hashes stored.
- Secure HttpOnly `__Host-` cookies.
- 12-hour absolute session lifetime.
- CSRF token and exact Origin checks on mutations.
- Recovery codes are single-use; only SHA-256 hashes are stored.
- Recovery-scoped sessions may enroll a new passkey but cannot access messages.
- At least one active credential must remain; revocation signs out sessions.
- Bootstrap secret is one-time setup only and must be deleted after initial enrollment.

### Authorization and audit

- Every admin endpoint independently enforces authentication; do not rely on hiding the UI.
- Mutations require exact Origin, CSRF, and rate limiting.
- Sensitive operations require fresh passkey step-up confirmation.
- CMS mutations and message state changes are coupled to audit records in the same D1 batch.
- Audit metadata must not contain message bodies, names, email addresses, or raw image URLs/paths.
- Validate and allowlist writable fields; reject unknown fields and prototype-pollution keys.
- Use conditional state guards to avoid lost-update/race inconsistencies.
- Do not weaken fail-closed behavior to make tests pass.

### Privacy and secrets

- Never reveal, copy into docs, request, or commit secret values.
- Document secret names only: `SESSION_SECRET`, `IP_HASH_SECRET`, and temporary `BOOTSTRAP_SECRET` when needed.
- Never commit `.env`, `.dev.vars`, exports, recovery codes, or production database content.
- Contact form stores messages in D1; it does not send email.
- Message bodies and IP addresses must not be written to logs.
- Rate-limit identifiers are HMAC-hashed.

## 6. Environment inventory

### Production

- Worker: `milad-portfolio`
- Domain: `https://milad.xyz.ci`
- Config: `wrangler.jsonc`
- D1: `portfolio-contact-production`
- D1 ID: `bc332eb5-8762-4b19-96b6-e1d796a2a6fe`
- RP ID: `milad.xyz.ci`
- ORIGIN: `https://milad.xyz.ci`
- Secrets present by name: `SESSION_SECRET`, `IP_HASH_SECRET`
- `BOOTSTRAP_SECRET`: absent after enrollment

### Staging

- Worker: `milad-portfolio-staging`
- URL: `https://milad-portfolio-staging.miladbabo836.workers.dev`
- Config: `wrangler.staging.jsonc`
- D1: `portfolio-contact-staging`
- D1 ID: `6c37b37f-5a14-4aa4-bbf9-536018f5a014`
- Staging migrations 0001–0003 are applied.
- Staging has its own RP ID and Origin. A passkey enrolled for staging is not a production passkey and vice versa.

### Local development

- `npm run dev` starts Wrangler locally using staging config on `http://localhost:8787`.
- `--local` is explicit in the dev script; this does not deploy or mutate remote D1.
- Local `.dev.vars` must use `ORIGIN=http://localhost:8787` and `RP_ID=localhost`.
- Never paste local secret values into chat or agent prompts.

## 7. Repository map

- `public/index.html` — public portfolio and homepage CMS integration.
- `public/admin/index.html` — admin shell.
- `public/admin/admin.js` — admin client logic.
- `public/admin/admin.css` — admin styling.
- `public/images/` — repository-hosted public image assets.
- `src/worker.js` — Worker router and API handlers.
- `src/lib/` — HTTP, validation, utility, CBOR, WebAuthn, rate limit, auth, passkey, contact, and admin modules.
- `migrations/0001_init.sql` — contact/auth schema.
- `migrations/0002_content_cms.sql` — CMS schema.
- `migrations/0003_media_sources.sql` — R2-free media source metadata.
- `tests/unit/` — unit and regression suites.
- `tests/integration.mjs` — local Worker integration checks.
- `docs/cms-operations.md` — detailed CMS/media operations and recovery notes. Some older sections are historical; this file's current deployment status and the latest dated addendum take precedence.
- `README.md` — public-facing repository overview and local setup.

## 8. Work completed — project history

This is a condensed milestone record. Git history and test files remain the detailed evidence.

1. **Portfolio and contact foundation**
   - Built the public single-page portfolio.
   - Added Worker routing, static assets, D1 contact storage, validation, rate limiting, and admin foundation.
2. **Passkey security**
   - Implemented Passkey/WebAuthn single-admin authentication, sessions, CSRF, recovery codes, security events, rate limiting, and fail-closed behavior.
   - Owner verified Windows Hello/Firefox registration, sign-in across browser restart and Windows restart, cancellation behavior, and recovery-code redemption on staging.
3. **CMS implementation**
   - Added Projects, Articles, Media metadata, Site content, Contact management, Audit log, and Security admin panels.
   - Added lifecycle states, soft-delete/restore/purge rules, step-up for sensitive actions, atomic audit coupling, and validation.
4. **R2 removal**
   - Removed all active R2 binding and object-storage dependencies.
   - Replaced binary upload with registration of deployed repository assets or validated HTTPS URLs.
   - Retained legacy R2 rows as inert compatibility metadata.
5. **Homepage integration**
   - Connected Projects and Site content APIs to existing homepage elements.
   - Preserved fallback content and approved visual design.
   - Kept Articles API-only; no new homepage section.
   - Added long-content-safe accordion behavior and regression tests.
6. **Production preparation**
   - Created separate production D1 and production config.
   - Verified production secrets by name only.
   - Exported production D1 backup and tested restoring it into isolated local D1. Restore executed 46 SQL commands; restored schema and selected row counts matched the production observations. `PRAGMA integrity_check` was blocked by D1 with `SQLITE_AUTH`; do not claim that check passed or infer corruption from that restriction.
7. **Production migration and deployment — 2026-12-30**
   - Verified the approved clean commit `0fdfa974ec6d856d485345e7471d21c55ade272b`.
   - Exported a fresh production backup before migration.
   - Applied migrations 0002 and 0003 to production D1.
   - Confirmed Wrangler reported no pending migrations.
   - Deployed the exact approved Worker with `npx wrangler deploy --config wrangler.jsonc`.
   - Cloudflare confirmed successful asset upload, Worker deployment, and custom-domain trigger activation.
   - Worker version ID: `69202821-6f1a-4a06-9cf0-294c4605c27b`.

## 9. Current next action

Do not restart the implementation or repeat the whole audit.

The next useful action is a **single focused live smoke-test pass**:
1. Open `https://milad.xyz.ci` and verify the public homepage.
2. Open `https://milad.xyz.ci/admin/` and verify Passkey sign-in.
3. Check one safe CMS read and, if appropriate, a controlled non-destructive content operation.
4. Verify public Projects/site-content behavior and a repository image asset if one is registered.
5. Report only observed results and concrete failures.

Remote D1 behaviors that deserve targeted verification if the related features are exercised:
- D1 `batch()` atomicity for mutation + audit.
- `json_each` gallery reference queries.
- `last_insert_rowid()` behavior across the media replacement batch.
- `ASSETS` deployed-asset existence checks.

Do not turn this into another broad, repeated readiness loop. Verify the smallest real workflow that proves each required behavior. If a failure occurs, isolate and fix that failure only.

## 10. Permanent operating rules for every agent

### 10.1 Read before acting

At the start of every task:
1. Read this file.
2. Read the relevant source/docs/tests only.
3. Check the current Git branch, HEAD, working tree, and target environment before changing anything.
4. Respect all recorded decisions and constraints.
5. If the task is already completed, report the existing evidence instead of repeating it.

Never ask the owner to repeat information already recorded here.

### 10.2 Speed with safety — no endless verification loops

**The project must move in large, useful, fast stages while preserving essential security.**

- Prefer one coherent implementation batch over many tiny back-and-forth changes.
- Group independent read-only inspections and independent tests where practical.
- Use the existing test commands; do not invent scripts such as `lint`, `typecheck`, or `build` unless they actually exist in `package.json`.
- Run tests proportionate to the risk and affected area. For a documentation-only change, do not rerun application suites.
- Do not rerun a check whose inputs and code have not changed and whose result is already recorded.
- Do not repeat audits just to increase confidence. Reopen a completed check only when new evidence, changed code/configuration, a new environment, or a concrete failure justifies it.
- Do not create check-after-check loops. A check must answer a named question and have a clear pass/fail criterion.
- Time-box investigation. If a low-risk uncertainty does not block the task, record it and continue.
- Stop once the acceptance criteria are met. Do not invent extra hardening tasks or scope.
- Report blockers directly, with the exact evidence and one recommended next action.
- Do not confuse warnings, missing optional scripts, or unsupported PRAGMA commands with application failures.
- Do not claim a test, deployment, or live interaction succeeded unless its output/evidence was actually observed.

### 10.3 Security gates that must remain

Efficiency does not waive these controls:
- Never expose or commit secrets or personal message data.
- Never use production D1 for test data.
- Never run destructive or production-changing commands without explicit owner approval.
- Never deploy an unreviewed or unverified commit.
- Before a production migration: verify target DB identity, take a fresh backup, and verify migration order.
- Never push/merge to `main` casually; production Workers Builds may be connected to `main`. Treat a push to `main` as a production deployment decision unless current dashboard evidence proves otherwise.
- Do not reintroduce R2 or paid services.
- Preserve Passkey, Origin, CSRF, rate-limit, audit, and fail-closed invariants.
- Do not modify the approved design unless requested.
- Keep production and staging resources isolated.

### 10.4 Git and change management

- Do not assume direct access to the owner's PC or Arena workspace.
- The owner may relay prompts/results between ChatGPT and Arena; provide concise, copy-ready instructions.
- Before editing: verify branch, HEAD, clean/dirty status, and exact target.
- Never overwrite user work. Back up or use a separate branch/worktree when appropriate.
- Keep changes scoped. Do not mix unrelated refactors with a requested fix.
- Do not push, merge, rebase, force-push, or deploy unless explicitly authorized.
- No commit unless the owner requested a commit or the agreed task explicitly includes one.
- After changes, report files changed, behavior changed, tests run and results, commit SHA, and whether anything was pushed/deployed.
- Do not state that ChatGPT ran local tests when the owner or Arena actually ran them.

### 10.5 Required end-of-stage update

At the end of every meaningful stage, the responsible agent must update this file in the same change set (unless the owner explicitly says not to). Include:

- Date and stage name.
- Exact commit SHA/branch when applicable.
- What changed and what did not change.
- Commands/tests actually run and their exact outcomes.
- Environment affected: local, staging, or production.
- Deployment version ID when applicable.
- New decisions or changed constraints, with reason and owner approval.
- Remaining blockers/risks, distinguishing verified facts from assumptions.
- The single next recommended action.

Keep the current-state sections near the top accurate. Add dated history rather than silently rewriting history. Do not store secrets, tokens, private messages, or backup contents.

### 10.6 Handoff response format

Every agent's final report should be concise and use this structure:

1. **Result:** completed / blocked / not started.
2. **Scope:** files and systems changed.
3. **Evidence:** tests and commands actually run.
4. **Git:** branch, commit, dirty state, push status.
5. **Environment:** local/staging/production and deployment status.
6. **Risks:** only concrete remaining risks.
7. **Next action:** one action, not a long speculative checklist.
8. **Context update:** confirm this file was updated, or explain why not.

Do not send long generic checklists after a stage has passed.

## 11. Useful commands

Run from the repository root in PowerShell 5.1 unless stated otherwise.

### Local development

```powershell
Set-Location "C:\Users\NIK COMPUTER\Documents\milad-portfolio"
npm run dev
```

### Unit tests

```powershell
npm run test:unit
```

Expected last recorded result: 156/156 passed.

### Integration tests

Start the local Worker first with `npm run dev`. In a second PowerShell window:

```powershell
Set-Location "C:\Users\NIK COMPUTER\Documents\milad-portfolio"
$env:BASE_URL = "http://localhost:8787"
npm run test:integration
Remove-Item Env:\BASE_URL
```

Expected last recorded result: 13/13 passed. `BASE_URL` must exactly match the local `ORIGIN` in `.dev.vars`.

### Read-only migration status

Production:
```powershell
npx wrangler d1 migrations list portfolio-contact-production --remote --config wrangler.jsonc
```

Staging:
```powershell
npx wrangler d1 migrations list portfolio-contact-staging --remote --config wrangler.staging.jsonc
```

### Deploy commands — owner approval required

Production:
```powershell
npx wrangler deploy --config wrangler.jsonc
```

Staging:
```powershell
npx wrangler deploy --config wrangler.staging.jsonc
```

Do not run these as routine checks. They change remote Worker state.

## 12. Known limitations

- Contact form submissions are stored in D1; no email delivery provider is configured.
- Homepage Articles are not rendered by design.
- Homepage uses Project cover images only; gallery images are managed in CMS but not shown on homepage.
- Static files in `public/` are public by URL.
- External image URLs are validated by shape but are not fetched by the Worker to verify their actual content.
- No automated cleanup job for soft-deleted media; eligible items require manual admin purge.
- Registration rollback is compensating rather than a single atomic transaction.
- Authenticators reporting sign count 0 do not provide counter-based clone detection; this is accepted for synced/platform authenticators.
- Remote D1 semantics listed in section 9 should be tested through targeted live workflows, not an open-ended audit.

---

## Source-of-truth precedence

When records disagree, use this order:

1. Current production/deployment evidence and current Git state.
2. This file's **Current production state** and latest dated history.
3. Current source code, migrations, tests, and active configs.
4. Detailed operational docs such as `docs/cms-operations.md`.
5. Older handover notes, preflight documents, and chat summaries.

Historical docs may describe a pre-deployment state. Do not treat old statements such as “no production resources”, “zero placeholder IDs”, “not deployed”, or “no CMS migrations applied” as current facts when contradicted by the deployment record above.
