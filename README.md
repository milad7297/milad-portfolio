# Milad Babu — portfolio + contact/admin (Cloudflare Workers + D1)

Single-page 3D portfolio (`public/index.html`, embedded Three.js, no external
requests) with a Workers Static Assets + Worker + D1 backend:

- `POST /api/contact` — public contact intake (strict validation, honeypot,
  atomic D1 rate limiting). Submissions are stored in D1 only; **no email is
  sent** and the form says so.
- `/admin` — same-origin admin shell. All data comes from authenticated APIs
  (`/api/admin/*`) that enforce a **Passkey (WebAuthn)** session on every
  request and every hostname. Messages are viewed/search/status-managed/exported
  there and are never public.

## Security model (summary)

- Passkey-only admin auth: ES256 (`alg -7`) only, discoverable credentials,
  user verification required, attestation `none`, exact RP ID/origin checks,
  5-minute single-use challenges, 12-hour absolute sessions (hashed opaque
  tokens, `__Host-` HttpOnly Secure cookies), CSRF token + exact Origin on
  mutations, step-up confirmation for sensitive actions, ≥1 active credential
  enforced on revoke (revocation signs out everywhere).
- Credential keys are validated strictly at registration (required COSE
  parameters `kty=2`, `alg=-7`, `crv=1`, 32-byte coordinates; duplicate CBOR
  map keys rejected; the P-256 point must be on-curve) so a structurally
  valid but cryptographically unusable key is never stored.
- Initial registration requires a one-time bootstrap secret (Worker secret);
  a singleton constraint prevents a second initial registration. Registration
  writes (user → credential → recovery codes) are guarded by a compensating
  rollback on failure — deliberately *not* claimed to be one atomic
  transaction (see "Admin bootstrap and recovery operations").
- Recovery: 10 single-use codes (only SHA-256 hashes stored) create a scoped
  15-minute session that can only enroll a new passkey — it cannot read messages.
- No passwords, no HMAC-only password fallback, no Cloudflare Access, no paid
  services. Message contents and IPs are never written to logs (rate-limit
  identifiers are HMAC-hashed).

## CMS (projects, articles, media, site content)

The admin shell at `/admin` now also manages the portfolio CMS — Projects,
Articles, Media library, Site content, and the Audit log — on top of Messages
and Security. Content and media metadata live in D1
(`migrations/0002_content_cms.sql`, plus the additive
`migrations/0003_media_sources.sql`). **Images are not uploaded to any
storage service and the Worker needs no paid add-on:** the site owner commits
image files to the repository under `public/images/`, deploys them as
Workers Static Assets, and then registers the deployed path (e.g.
`/images/hero.jpg`) — or a validated `https://` image URL — in the Media
library. Registered media are referenced by ID from Projects/Articles and
resolve directly to that source in the public APIs. (Rows created by the
older R2-based build keep their metadata and references; their bytes are
no longer served — see the ops guide.) Every CMS mutation (including message
status/delete/export) commits a `cms_audit_log` row atomically with the
change; permanent purging and media replacement of published references
additionally require a passkey step-up.

**Status:** implemented and locally tested (unit suite in `package.json`;
Wrangler-local D1 checks; integration checks). It has **not** been deployed
by this change: no remote database was migrated and no remote Worker was
updated. The homepage (`public/index.html`) now consumes the public CMS
APIs: published projects render into the existing work-row design (with
CMS cover images) and site-content strings fill their existing elements,
all with the hardcoded content kept as fallback. Articles remain
API-only backend content and are deliberately neither fetched nor
rendered by the homepage (no Articles section was added). See `docs/cms-operations.md` for
architecture, the image workflow, environment variables,
staging/production prerequisites, deployment, backup/restore, rollback, and
known limitations — read it before deploying.

## Local development

Prerequisites: Node ≥22.19 for Wrangler 4.x, `npm install` (installs Wrangler
as the only devDependency; the Worker runtime itself has zero dependencies).

```bash
cp .dev.vars.example .dev.vars   # generate fresh local secrets; keep its ORIGIN=http://localhost:8787
npm run db:migrate:local:staging # apply migrations 0001–0003 to local D1
npm run dev                      # staging config locally on http://localhost:8787
npm run test:unit                # node:test unit tests (pure libs + handler regressions with a fake D1)
BASE_URL=http://localhost:8787 npm run test:integration
npm run db:export:local          # SQL dump of the local DB -> backups/d1-local-export.sql (gitignored)
```

All three secrets in `.dev.vars` are required: `BOOTSTRAP_SECRET` (first-admin
registration), `SESSION_SECRET` (CSRF derivation), `IP_HASH_SECRET`
(rate-limit identifier hashing). Missing values fail closed (`config_error`)
rather than falling back to a weaker secret.

Why the staging config locally: with the production config, workerd rewrites
the local request host/Origin to the `milad.xyz.ci` custom-domain route, which
breaks the exact-Origin checks during local testing. The staging config
(`workers_dev: true`, no custom domain) behaves identically otherwise.

Both configs currently carry placeholder zero D1 `database_id`s — **no cloud
resources exist yet**. Creating them is a separate, approved stage. Before any
deploy: replace each zero ID with that environment's real database_id (the
zero ID binds to no database, so deploys fail closed until then), set strong
per-environment secrets (never reuse the public placeholder values from
`.dev.vars.example`, especially the bootstrap secret), and give staging its
real `RP_ID`/`ORIGIN`.

## Layout

- `public/index.html` — the portfolio site (Three.js, sections, contact form now posting to `/api/contact`)
- `public/admin/` — admin shell (`index.html`, `admin.css`, `admin.js`; no data or secrets in the HTML)
- `public/_headers` — security headers for `/admin/*`
- `src/worker.js` — router (`/api/*` always reaches the Worker; assets served asset-first)
- `src/lib/` — `http`, `validation`, `util`, `cbor`, `webauthn`, `ratelimit`, `auth`, `passkey`, `contact`, `admin`
- `migrations/0001_init.sql` — messages, admin user (singleton), credentials, challenges, sessions, recovery codes, rate limits, security events
- `migrations/0002_content_cms.sql` — CMS tables (projects, articles, media, site content, audit log)
- `migrations/0003_media_sources.sql` — additive media source columns (`source_kind`/`source_url`) for repository-asset/URL media
- `tests/unit/unit.test.mjs`, `tests/unit/stage2a-regression.test.mjs`, `tests/integration.mjs`
- `wrangler.jsonc` (production: `milad.xyz.ci` custom domain, `workers_dev: false`), `wrangler.staging.jsonc` (staging: `workers_dev: true`)

## D1 backup and restore

The in-app Export (JSON/CSV) covers **messages only** and is not a database
backup. Full database backup/restore uses Wrangler:

```bash
# Local (verified procedure):
npm run db:export:local
#   -> backups/d1-local-export.sql  (in gitignored backups/)
# Restore into the local DB (overwrites current local state — export first):
npx wrangler d1 execute portfolio-contact-staging --local \
  --config wrangler.staging.jsonc --file=backups/d1-local-export.sql
```

This export→restore cycle was exercised locally during Stage 2 completion:
the dump was replayed into a fresh empty SQLite database and all tables/rows
verified intact.

For a deployed database (future approved stage, same commands with
`--remote` instead of `--local`): `wrangler d1 export <database> --remote
--output=<file>`, restore with `wrangler d1 execute <database> --remote
--file=<file>`. D1 Time Travel (7 days on the Free plan) is an additional
platform safety net — check `wrangler d1 time-travel --help` for the exact
subcommands at restore time. Treat export files as sensitive (they contain
message contents and credential metadata) and keep them out of Git.

## Admin bootstrap and recovery operations

First-admin setup (staging): set `BOOTSTRAP_SECRET` as a Worker secret, open
`/admin`, enter the secret, create a passkey with Windows Hello in Firefox,
save the recovery codes offline — then **delete or rotate the bootstrap
secret** (`wrangler secret delete BOOTSTRAP_SECRET` or the dashboard). The
secret is only checked while no admin exists, but removing it eliminates the
race window entirely.

Partial-registration recovery (rare; registration failures roll back
automatically, but a rollback failure is logged as
`event=registration_rollback_failed`): inspect with
`wrangler d1 execute <db> (--local|--remote) --command "SELECT ... FROM
admin_users/passkey_credentials"`, then:

- **User without any credential** (singleton consumed, retries blocked):
  delete the orphan, then repeat setup —
  `DELETE FROM admin_users WHERE singleton_key = 'admin' AND id NOT IN
  (SELECT user_id FROM passkey_credentials WHERE revoked_at IS NULL);`
  (also delete any recovery_codes rows for that user id first if present).
- **User + credential but no recovery codes:** sign in with the passkey and
  regenerate codes from the Security panel (step-up required).
- **Complete registration but no session returned:** just sign in normally.

Unavoidable hard-termination window (documented, accepted): if the Worker is
killed in the milliseconds between the user INSERT and the credential INSERT,
no rollback runs and case 1 applies. Probability is negligible for a one-time
setup; the remedy above is deterministic.

## Passkey hardware verification (owner — VERIFIED 2026-12-27)

Completed by the owner on the staging deployment (Firefox + Windows Hello),
owner-confirmed:

1. ✅ Initial Passkey registration via Windows Hello.
2. ✅ Sign-in after logout; ✅ sign-in after fully closing/reopening Firefox;
   ✅ sign-in after a Windows restart.
3. ✅ Cancellation: cancelling the Hello prompt fails closed (generic error,
   no session created).
4. ✅ Recovery-code redemption verified by the owner; the staging
   `BOOTSTRAP_SECRET` was deleted by the owner after enrollment
   (`SESSION_SECRET`/`IP_HASH_SECRET` remain intact).
5. Server-side revocation/last-credential behavior was verified in Stage 3
   staging tests; a separate device-side revocation exercise was not
   separately reported. Sign-count/backup-flag observations were not recorded
   by the owner (server accepts authenticators that always report count 0).

Original procedure was: record versions/Hello method; confirm
`isUserVerifyingPlatformAuthenticatorAvailable()`; `/admin` setup with
bootstrap secret and save recovery codes offline; three sign-ins; cancel test;
recovery enrollment in a separate profile; revocation checks.

## Known limitations

- Global rate-limit buckets (e.g. 100 contact submissions/day) can be
  exhausted by unauthenticated clients; legitimate submissions then wait for
  the window reset. Accepted availability tradeoff under Free-plan limits.
- Registration rollback is compensating, not transactional (see above).
- Authenticators that always report sign count 0 get no clone detection from
  the counter (0/0 is accepted by design for synced/platform passkeys).
- After production deploy, `*.workers.dev` preview/version URLs remain
  reachable by platform design; every API handler authenticates independently
  on every hostname, so this does not bypass authorization.
- App export is capped at 10,000 messages; truncation is reported (`truncated`
  in JSON, `x-export-truncated` header in CSV). Use D1 export for full backups.

## Status (Stage 3)

Staging is deployed on Cloudflare Free:
`https://milad-portfolio-staging.miladbabo836.workers.dev` with its own D1
(`portfolio-contact-staging`, real ID in `wrangler.staging.jsonc`). Verified
end-to-end with scripted ceremonies and browser tests; synthetic staging data
was wiped afterwards. The owner then completed the real Windows
Hello/Firefox enrollment and test set above (see "Passkey hardware
verification"); the staging `BOOTSTRAP_SECRET` was deleted by the owner
afterwards.

Stage 4: the owner has selected `milad.xyz.ci` as the production domain.
Production infrastructure (separate D1, configuration, secrets) is being
prepared in Phase B **without** deploying or attaching the domain; the
production deploy itself is a later, separately authorized phase.

## Not yet done (future stages, require approval)

Production deploy to `milad.xyz.ci` (custom-domain attach + DNS is handled by
Cloudflare at deploy time for a zone already on the account) — requires its
own authorization after Phase B completes. Optional future: move the Git
repository to a remote (none configured today).
