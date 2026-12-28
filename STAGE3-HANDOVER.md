# Stage 3 Handover — Staging deployed, Windows Hello verification pending

Date: 2026-12-27 · Verdict: **STAGING PARTIALLY COMPLETE — OWNER ACTION REQUIRED**
(Phase E real-device ceremony is the only remaining gate; see §6)

Preflight: `STAGE3-PREFLIGHT.md`. No production deployment, DNS change, custom
domain, paid service, or GitHub push occurred at any point.

## 1. Infrastructure

- Cloudflare account: accessible via owner-issued scoped token; zone
  `milad.xyz.ci` **active on Free Website plan**; DNS contains a single apex A
  record (unchanged, unproxied — untouched by Stage 3).
- Staging Worker: `milad-portfolio-staging`
  → **https://milad-portfolio-staging.miladbabo836.workers.dev**
- Staging D1: `portfolio-contact-staging`
  (id `6c37b37f-5a14-4aa4-bbf9-536018f5a014`, region WNAM) — migrations applied
  remotely; 8 tables + 8 indexes verified; database currently **empty of data**
  (`initialized: false`), ready for first-admin enrollment.
- `preview_urls: false` set on staging (version preview hostnames disabled).
- Two operational notes encountered and resolved: (a) Editor-scoped tokens
  cannot create a brand-new Worker — owner created the empty named Worker in
  the dashboard, after which the same token deployed normally; (b) a
  `wrangler d1 execute` multi-statement wipe silently no-opped — deletes were
  run individually in FK-safe order.

## 2. Security

- Secrets (names only): `BOOTSTRAP_SECRET`, `SESSION_SECRET`, `IP_HASH_SECRET`
  — freshly generated for staging, set via `wrangler secret put`, never in git.
  Local `.dev.vars` values were not reused.
- **Bootstrap lifecycle:** BOOTSTRAP_SECRET exists on the staging Worker but
  its value was generated ephemerally for synthetic testing and deliberately
  not retained (Worker secrets are write-only). Since no real admin exists
  yet, **owner action:** set your own `BOOTSTRAP_SECRET` value on the staging
  Worker (dashboard → Worker → Settings → Variables and Secrets, or
  `wrangler secret put BOOTSTRAP_SECRET`), use it for the §6 enrollment, then
  delete it. Registration is additionally impossible once an admin exists
  (singleton + initialized check), so the window is already narrow.
- The scoped API token used for Stage 3 was passed only via per-command env
  vars; temporary local files were deleted. **Recommended:** revoke/rotate it
  now that deployment is complete (no further token access is needed for §6).
- Verified on staging: `__Host-` session cookie (Secure, HttpOnly, SameSite=Lax,
  Path=/), CSRF required on mutations (403 without), exact Origin + RP ID
  enforcement (403/401 on mismatch), generic error bodies, unauthenticated
  admin APIs 401, recovery session cannot read messages, challenge replay 401,
  last-credential revoke 409, code single-use.
- Phase F fix applied + redeployed + retested: global security headers
  (`nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`) added
  for `/*` in `public/_headers`; `/admin/*` strict CSP unchanged.
- R1 (preflight risk: 10 ms Free CPU vs ES256 verify) — **retired
  empirically**: ~12 real ES256 verifications succeeded on the Free plan with
  no Error 1102.

## 3. Testing (exact results)

Local (unchanged code): `npm run test:unit` → **30/30 pass** (fake D1).

Remote staging (real D1 + real Worker, scripted ECDSA ceremonies):
- `BASE_URL=https://milad-portfolio-staging.miladbabo836.workers.dev npm run test:integration` → **13/13 pass**
- Custom E2E (40 checks): synthetic bootstrap registration, 10 recovery codes,
  contact valid/invalid/empty/oversized/malformed/honeypot/wrong-origin,
  exactly-2-stored verification, admin search/filter/pagination/detail,
  status update+persist, JSON/CSV export, delete, CSRF/origin negatives,
  login, step-up, code regeneration (old codes rejected), recovery redeem,
  recovery-scope isolation, second-credential enrollment via recovery,
  single-use enforcement, revoke + sign-out-everywhere, last-credential 409,
  challenge replay 401 — **39/39 substantive checks pass** (1 script-side
  assertion bug on a quoted CSV header; server output verified correct).
- Browser (Playwright/Chromium vs staging): canvas renders, contact POST 201 +
  success panel, admin login screen; only console error is the expected
  unauthenticated `/me` 401.
- **All synthetic staging data wiped afterwards** (messages, admin, credentials,
  sessions, codes, rate limits, events): verified 0 rows, `initialized:false`.

Explicitly NOT claimed: real Windows Hello/Firefox ceremony (§6), remote
backup restore drill beyond the empty-schema export taken pre-test
(`backups/d1-staging-empty-schema.sql`, gitignored), dashboard-only settings
(billing page) — token had no billing scope by design; zone plan verified Free
via API.

## 4. Git

- Branch `master`; Stage 3 started at `663401e`; this stage's local commit
  contains only `wrangler.staging.jsonc` (real staging DB id, RP_ID/ORIGIN,
  `preview_urls`), `public/_headers` (global headers), `README.md`, and these
  Stage 3 reports. No remote exists; nothing pushed.
- Backups: `backups/stage2-final-preflight-20261227-194325/` (Stage 2),
  `backups/d1-staging-empty-schema.sql` (staging schema snapshot, gitignored).

## 5. Operational readiness

- Free-tier headroom: staging usage is negligible (static assets unmetered;
  API + D1 rows orders of magnitude below daily caps). Known accepted limits:
  10 ms CPU/invocation (empirically sufficient here), 100k Worker req/day,
  D1 5M reads/100k writes/day (hard-fail at cap since 2026-09-01).
- Backup/restore: local procedure proven in Stage 2; staging schema export
  taken. Before any production data exists, run one full staging
  export→restore drill (commands in README) and keep exports out of git.

## 6. Remaining manual actions (owner, Phase E gate)

Full procedure already in README §"Passkey hardware verification". Summary:
first set your own `BOOTSTRAP_SECRET` on the staging Worker (§2), then open
the staging URL in Firefox (Windows Hello configured, per-site Passkeys
toggle on) → `/admin` setup with that secret → create passkey →
save recovery codes offline → **delete BOOTSTRAP_SECRET** → 3 logins (normal /
Firefox restart / Windows reboot) → cancel-ceremony check → recovery-code
enrollment in a second profile → revoke/last-credential checks → report
sign-count/backup-flag observations. Staging acceptance can only be declared
after this completes.

## 7. Production prerequisites (future, separately authorized)

Select final production domain (note: `milad.xyz.ci` is development/testing
only) → create production D1 + set real IDs in `wrangler.jsonc` → per-env
secrets → deploy → DNS cutover. None of this was touched in Stage 3.

---

## Addendum — 2026-12-28 (Stage 4 Phase B)

The original verdict above is superseded by owner-confirmed results obtained
after the Stage 3 handover (owner-reported, not re-executed by Arena):

- Windows-restart Passkey sign-in: **successful** (owner-confirmed).
- Recovery-code redemption: **verified successful** (owner-confirmed).
- Staging `BOOTSTRAP_SECRET`: **deleted by the owner** after enrollment;
  `SESSION_SECRET`/`IP_HASH_SECRET` remain intact.
- Owner also selected `milad.xyz.ci` as the production domain for Stage 4.

With these, all Phase E hardware gates are closed. Stage 3 is accepted as
complete; Stage 4 Phase B prepares isolated production infrastructure
(separate D1/config/secrets) without deploying or touching DNS.
