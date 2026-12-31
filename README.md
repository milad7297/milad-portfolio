# Milad Babu — Personal Portfolio & Private CMS

Production: **https://milad.xyz.ci**  
Platform: **Cloudflare Workers + Workers Static Assets + D1**  
Repository: [milad7297/milad-portfolio](https://github.com/milad7297/milad-portfolio)

A single-owner personal portfolio with a protected admin CMS. The public site presents the owner's profile, projects, and contact form. The admin area manages projects, articles, media references, site content, contact messages, and security.

## Project context is mandatory

**Before making any change, every developer, AI assistant, and agent must read [PROJECT_CONTEXT.md](./PROJECT_CONTEXT.md).**

That document is the canonical project handoff and operating record. It contains:
- Project purpose, current production state, architecture, environments, and repository map.
- Security invariants and permanent decisions (including the no-R2 decision).
- Completed milestones, deployment evidence, known limitations, and next action.
- Mandatory workflow rules for safe, fast work and end-of-stage updates.

After every meaningful stage, update PROJECT_CONTEXT.md in the same change set. Keep facts, assumptions, and unverified items clearly distinguished. Do not let old chat messages or historical handover docs override current verified state.

## Current production status

- Live domain: https://milad.xyz.ci
- Cloudflare Worker: milad-portfolio
- Production D1: portfolio-contact-production
- Production migrations 0001–0003 are applied.
- Latest recorded Worker version: 69202821-6f1a-4a06-9cf0-294c4605c27b
- Deployed application commit: 0fdfa974ec6d856d485345e7471d21c55ade272b
- The source branch at deployment was work/cms-complete-remediation; main was not merged as part of that deployment.
- Last recorded test evidence: unit 156/156 and local integration 13/13 passed. See PROJECT_CONTEXT.md for exact conditions and remaining live smoke-test status.

Do not infer that later documentation-only commits redeployed the Worker.

## Architecture at a glance

- **Runtime:** Cloudflare Worker, entry point src/worker.js.
- **Frontend:** static public site in public/; admin UI in public/admin/.
- **Static assets:** Workers Assets binding ASSETS.
- **Database:** Cloudflare D1 binding DB.
- **Authentication:** single-admin Passkey/WebAuthn; no password fallback.
- **CMS:** Projects, Articles, Media metadata, Site content, Contact messages, Audit log, and Security.
- **Public API:** /api/public/projects, /api/public/site-content, and /api/public/articles. The homepage intentionally consumes Projects and Site content only; Articles remain API-only.
- **Media:** D1 metadata plus repository-hosted public/images/ assets or validated HTTPS URLs. **Cloudflare R2 is permanently excluded**; do not add an R2 dependency or paid storage requirement.
- **Contact:** submissions are stored in D1. No email delivery provider is configured.

The approved public design is considered finished. Do not redesign, recolor, or add homepage sections unless the owner explicitly requests it.

## Local development

Prerequisites: **Node.js >=22.19** and npm.

PowerShell 5.1 (Windows):

    Set-Location "<path-to-your-cloned-milad-portfolio-repository>"
    npm install
    Copy-Item .dev.vars.example .dev.vars

Replace the first line with the actual path where you cloned this repository. Edit the local .dev.vars file with fresh local-only values for the required secrets. Do not share or commit them. For local development, set ORIGIN=http://localhost:8787 and RP_ID=localhost.

Start local Wrangler (uses the staging config with --local; this does not deploy or mutate remote D1):

    npm run db:migrate:local:staging
    npm run dev

The local Worker is available at http://localhost:8787.

## Tests

Unit tests:

    npm run test:unit

Integration tests require the local Worker to be running in another terminal. The test base URL must exactly match the local ORIGIN:

    $env:BASE_URL = "http://localhost:8787"
    npm run test:integration
    Remove-Item Env:\BASE_URL

Last recorded results: **156/156 unit tests** and **13/13 integration checks** passed. These are historical results; rerun the relevant suite after changing affected code. Do not invent npm scripts that are not present in package.json.

## Repository map

- public/index.html — public portfolio and homepage CMS integration.
- public/admin/ — admin shell, styles, and client logic.
- public/images/ — public repository-hosted image assets.
- src/worker.js — Worker entry point and API routing.
- src/lib/ — authentication, WebAuthn, validation, rate limiting, contact, and CMS modules.
- migrations/ — D1 schema migrations 0001–0003.
- tests/unit/ — unit and regression tests.
- tests/integration.mjs — local Worker integration checks.
- wrangler.jsonc — production Worker/D1 configuration.
- wrangler.staging.jsonc — staging Worker/D1 configuration.
- docs/cms-operations.md — detailed CMS and operational notes.
- PROJECT_CONTEXT.md — **canonical project context and mandatory agent rules**.

## Safety rules

- Never commit secrets, .env, .dev.vars, recovery codes, production exports, or private contact data.
- Never use Production D1 for test data.
- Never migrate, deploy, or otherwise mutate remote resources without explicit owner approval.
- Before a production migration, confirm the target database, take a fresh backup, and verify migration order.
- Treat a push or merge to main as a potential production deployment until the Cloudflare Git integration is confirmed otherwise.
- Preserve Passkey, exact Origin, CSRF, rate-limit, audit, and fail-closed behavior.
- Do not reintroduce R2 or paid services.
- Keep changes scoped; do not repeat already-passed checks without new evidence or a concrete reason.
- Work in large, useful stages and stop when the acceptance criteria are met. Avoid endless verification loops.

For the full operating rules, handoff format, current risks, and deployment history, read [PROJECT_CONTEXT.md](./PROJECT_CONTEXT.md).
