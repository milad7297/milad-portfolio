// Phase 1 stability regression tests (browser compatibility + responsive):
// - The 2D fallback must never crash on the missing #coord-render element
//   (that crash previously killed scene-control wiring when WebGL was
//   unavailable), must guard a null 2D context, and must run a single loop.
// - Scene initialization is fail-safe: any initGL/fallback throw degrades
//   gracefully instead of leaving controls dead or the page blank.
// - Terminal Session controls wrap on narrow viewports instead of clipping.
// - With JavaScript disabled, content stays visible (noscript fallback).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../public/index.html", import.meta.url), "utf8");

test("2D fallback guards the missing #coord-render element", () => {
  assert.match(html, /const coordEl=\$\("#coord-render"\);\s*if\(coordEl\) coordEl\.textContent="CANVAS 2D";/);
  assert.doesNotMatch(html, /^[ \t]*\$\("#coord-render"\)\.textContent=/m);
});

test("2D fallback guards null context and duplicate loops", () => {
  assert.match(html, /if\(!ctx\)\{ canvas\.style\.display="none"; return; \}/);
  assert.match(html, /let fallbackRunning=false;/);
  assert.match(html, /if\(fallbackRunning\) return;/);
  assert.match(html, /else fallbackRunning=false;/);
});

test("scene init is fail-safe so scene controls always wire up", () => {
  assert.match(html, /try\{ glOk=initGL\(\); \}catch\(err\)\{ renderer=null; glOk=false; \}/);
  assert.match(html, /if\(!glOk\)\{ try\{ startFallback2D\(\); \}catch\(err\)\{ canvas\.style\.display="none"; \} \}/);
  assert.match(html, /function animate\(\)\{\s*if\(!renderer\) return;/);
  assert.match(html, /if\(!renderer&&scenePlaying\) startFallback2D\(\)/);
});

test("terminal controls wrap instead of clipping on narrow viewports", () => {
  assert.match(html, /\.term-bar\{[^}]*flex-wrap:wrap/);
  assert.match(html, /\.term-tabs\{[^}]*flex-wrap:wrap;min-width:0/);
  assert.match(html, /\.term-title\{[^}]*min-width:0/);
  assert.doesNotMatch(html, /\.term-(bar|tabs)\{[^}]*flex-wrap:nowrap/);
});

test("noscript fallback keeps content visible without JavaScript", () => {
  assert.match(html, /<noscript><style>\.reveal\{opacity:1!important;transform:none!important\}/);
  assert.match(html, /#gl-canvas\{display:none!important\}/);
});

test("production email remains intact in the served page", () => {
  assert.equal((html.match(/miladbabo3@gmail\.com/g) || []).length, 4);
  assert.equal(html.includes("YOUR_DOMAIN"), false);
});
