# Stage 3 — Phase A: Read-Only Preflight Report

Date: 2026-12-27 (Asia/Tehran). Status: **no Cloudflare resources created or modified.**

## 1. Repository state (verified)

- Branch `master`, HEAD `663401eeacd398fc2123f855ef3e79c3eca436d2` — exact match with the accepted Stage 2 commit; `663401e` exists and is HEAD.
- No git remotes configured (`git remote -v` empty). The owner-named repo `milad7297/milad-portfolio` is **not** linked locally; nothing has been pushed from here.
- Working tree clean. Untracked only: `.cache/`, `.npm/`, `stage2-screenshots/` (pre-existing artifacts, intentionally uncommitted).
- Checkpoints intact: `backups/stage2-final-preflight-20261227-194325/` (+ two earlier).
- Node v20.20.2; Wrangler 4.86.0 (sole devDependency; runtime zero deps).
- Scripts: `dev`, `db:migrate:local(:staging)`, `db:export:local`, `test:unit`, `test:integration`.
- Migration: single `0001_init.sql` → 8 tables (messages, admin_users, passkey_credentials, auth_challenges, sessions, recovery_codes, rate_limits, security_events), 8 indexes.
- Env names (actual code): secrets `BOOTSTRAP_SECRET`, `SESSION_SECRET`, `IP_HASH_SECRET`; vars `ENVIRONMENT`, `RP_ID`, `ORIGIN`, `RP_NAME` (+ optional `ENVIRONMENT_LABEL`).

## 2. Cloudflare account & zone status

**Cannot be inspected from this sandbox — hard blocker (see §10).** Evidence: no Cloudflare connector available; no `CLOUDFLARE_API_TOKEN`/account env vars; no Wrangler OAuth config; `wrangler whoami` → "You are not authenticated."

Therefore currently **unknown**: account accessibility, zone `milad.xyz.ci` existence/active state/plan, `workers.dev` subdomain, existing Workers/D1 inventory, DNS records, SSL/TLS mode, whether any paid service is active.

Stale prior observation (Phase 0 research, requires re-verification): zone on Cloudflare nameservers (`leonard/mira.ns.cloudflare.com`), apex A `1.1.1.1`, HTTP/HTTPS 403 (no Worker bound). No production changes will be made regardless; read-only re-verification is in the plan.

## 3. Free-tier feasibility (official docs, checked today)

- **Workers Free**: 100,000 requests/day; 10 ms CPU per invocation; static-asset requests free and unlimited; Workers Logs included [Workers pricing/limits](https://developers.cloudflare.com/workers/platform/pricing/). Waiting on D1/fetch does not count as CPU time.
- **D1 Free**: 5M rows read/day, 100k rows written/day (hard error past limit since 2026-09-01), 5 GB total storage, 10 databases, 500 MB max per database, 7-day Time Travel [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/) / [D1 limits](https://developers.cloudflare.com/d1/platform/limits/). Base price $0; no payment details required for the Free plan.
- **This project vs limits**: homepage is served as static assets (free/unlimited, Worker only invoked for `/api/*` via `run_worker_first`); expected API volume is tiny (contact + single-admin dashboard). D1 writes per contact submission are single-digit rows. **One realistic constraint: the 10 ms CPU cap vs WebCrypto ES256 verification** — Cloudflare warns auth-heavy workloads "typically use 10–20 ms" (their wording), which could brush the Free cap on login/step-up invocations. Our verify path is minimal (one P-256 import+verify, a few hashes), so it may fit; Phase D will measure on staging (failure mode would be Error 1102, immediately visible). If it consistently exceeds, there is no Free-plan remedy and staging acceptance would be reported blocked — Paid is prohibited by mandate.

## 4. Existing resource inventory

Locally declared (not yet created): Worker `milad-portfolio-staging` (`wrangler.staging.jsonc`), D1 `portfolio-contact-staging`. Production config `milad-portfolio` / `portfolio-contact-production` also placeholder-only and **will not be touched**. Remote inventory unknown until access is granted (§2).

## 5. Exact proposed staging architecture

Browser → `https://milad-portfolio-staging.<account-subdomain>.workers.dev` → Worker (`src/worker.js`) → Static Assets (`public/`, `ASSETS` binding, `/api/*` runs Worker first) + D1 (`DB` binding → new staging database `portfolio-contact-staging`).

- `workers_dev: true` (already set); no custom domain; no DNS changes.
- `RP_ID` = full staging hostname; `ORIGIN` = `https://<staging hostname>` (both replace current `REPLACE_WITH_STAGING_WORKERS_DEV_HOSTNAME` placeholders — only `wrangler.staging.jsonc` is edited).
- Production config, zone, and `milad.xyz.ci` remain completely untouched.

## 6. Required resources (all Free)

1. One D1 database: `portfolio-contact-staging` (account Free allowance: 10 DBs).
2. One Worker: `milad-portfolio-staging` on `workers.dev`.
3. Three Worker secrets (staging-only, freshly generated).
4. No DNS records, routes, custom domains, Zero Trust, or paid features.

## 7. Required secrets (names only — values generated in Phase B, never committed)

`BOOTSTRAP_SECRET`, `SESSION_SECRET`, `IP_HASH_SECRET` via `wrangler secret put`. Local `.dev.vars` values are **not** reused.

## 8. Required operations (Phase B–D, on approval)

1. Read-only inventory with provided token (`wrangler whoami`, `d1 list`, `deployments list`, zone/DNS read) → confirm Free plan + workers.dev subdomain.
2. `wrangler d1 create portfolio-contact-staging` → record `database_id` → set `database_id`/`RP_ID`/`ORIGIN` in `wrangler.staging.jsonc` only.
3. `wrangler d1 migrations apply … --remote` → verify 8 tables/indexes.
4. Generate 3 secrets locally → `wrangler secret put` ×3.
5. `wrangler d1 export --remote` (empty-schema snapshot to gitignored `backups/`) as the pre-test restore point.
6. `wrangler deploy --config wrangler.staging.jsonc` → verify URL, assets, `/api/*`, headers.
7. Phase D tests vs staging URL (synthetic data only). Auth positivity: register a **synthetic** first admin via scripted ceremony for functional coverage, then fully wipe that synthetic admin (ordered deletes) so Phase E starts from a clean singleton; the real Windows Hello enrollment remains the owner's gate.
8. Phase E: owner Hello ceremony per README procedure. Immediately after enrollment: `wrangler secret delete BOOTSTRAP_SECRET`.
9. Phase F security review; Phase G final validation + one local commit only if everything passes. **No push.**

## 9. Security risks

- **R1 (main)**: 10 ms Free CPU cap vs ES256 verify — measured in Phase D; possible Error 1102 (see §3).
- **R2**: `workers.dev` staging URL is public by design. Mitigation: synthetic data only; every API handler authenticates independently; bootstrap secret deleted after enrollment; staging secrets unique.
- **R3**: A pasted API token transits this chat. Mitigation: least-privilege scope (below), used only via per-command env vars, never written to files/git; owner can revoke/rotate immediately after Stage 3.
- **R4**: Staging variables must not leak from local `.dev.vars` (localhost RP/origin). Verified: no `localhost`/`127.0.0.1` strings exist in `src/`; staging config placeholders will be replaced atomically before deploy.

## 10. Blockers

- **B1 (blocks everything): Cloudflare access.** Resolution options in the authorization request. Recommended: a scoped API token with exactly — Account: *Workers Scripts: Edit*, *D1: Edit*; Zone (only `milad.xyz.ci`): *Zone: Read*, *DNS: Read*. Deliberately **no** DNS Edit, SSL/TLS edit, billing, or Access permissions. Alternative: dashboard screenshots (then creation steps become manual-guided and slower).
- **B2**: `workers.dev` subdomain unknown until B1 resolves (auto-derived in step 1; not an authorization blocker).

## 11. Estimated usage

Staging test traffic: hundreds of requests, negligible D1 rows — orders of magnitude inside Free limits; expected cost **$0**.

## 12. Owner authorization requested (single consolidated approval)

Creation of the staging-only D1 database and staging Worker deployment per §8, plus read-only account/zone inventory with a least-privilege token. Explicitly **not** requested: production deploy, DNS/SSL changes, custom domains, paid services, GitHub push, or removal of any existing resource.
