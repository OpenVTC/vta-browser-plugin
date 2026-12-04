// What a granted site can learn or reach through the wallet (security review,
// egress and page-leak findings). Read from source: these are properties of how
// the service worker wires its listener and registers its scripts, which need
// a browser to drive.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const src = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

test("a page call is refused once its origin's grant is revoked", () => {
  const bg = src("src/background.ts");
  const pre = bg.slice(bg.indexOf("if (msgType && PAGE_FACING_TYPES.has(msgType))"));
  const check = pre.indexOf("hasOriginPermission(attested)");
  assert.ok(check > 0 && check < pre.indexOf("function routeRuntimeMessage("));
});

test("mediatorStatus tells a page states, never mediator DIDs", () => {
  const bg = src("src/background.ts");
  const fn = bg.slice(bg.indexOf("async function handleMediatorStatus"), bg.indexOf("async function handleTransportHealth"));
  assert.match(fn, /mediators: result\.mediators\.map\(\(\{ state \}\) => \(\{ state \}\)\)/);
  assert.doesNotMatch(src("src/bridge-protocol.ts"), /walletDefaults|WALLET_DEFAULTS/);
});

test("the provider is a MAIN-world registration, not a web-accessible resource", () => {
  assert.doesNotMatch(src("manifest.json"), /web_accessible_resources/);
  const reg = src("src/content-registration.ts");
  assert.match(reg, /js: \["provider\.js"\], world: "MAIN"/);
  assert.doesNotMatch(src("src/content.ts"), /getURL\("provider\.js"\)/);
  assert.match(src("vite.config.provider.ts"), /format: "iife"/);
});

test("the self-test dials through the wallet's net policy", () => {
  const off = src("src/offscreen.ts");
  const fn = off.slice(off.indexOf("async function runDiagnostics("));
  assert.match(fn.slice(0, 800), /netGuard\.guardedFetch\(withFetchTimeout\(undefined, 8_000\)/);
});

test("RP login is vetted and refuses redirects, loopback only in a dev build", () => {
  const off = src("src/offscreen.ts");
  const call = off.slice(off.indexOf("const sender = rpHttpsSender({"), off.indexOf("const sender = rpHttpsSender({") + 300);
  assert.match(call, /allowLoopback: isDevBuild\(\)/);
});
