// Which context may send which runtime message (security review, finding 2).
//
// `sender.id` admits every content script, so it cannot be the gate. These
// pin the deny-by-default rule and where it runs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { OFFSCREEN_ONLY_TYPES, senderRefusal } from "../src/sender-gating.ts";
import {
  PAGE_FACING_RUNTIME_TYPES,
  RUNTIME_CONSENT_RESULT,
  RUNTIME_LOGIN,
  RUNTIME_MANAGER_TASK,
  RUNTIME_TASK_CONSENT,
  RUNTIME_VAULT_RELEASE,
  RUNTIME_EMIT_WALLET_EVENT,
  RUNTIME_WALLET_READY,
} from "../src/bridge-protocol.ts";

const BASE = "chrome-extension://abcdefghijklmnop/";
const ctx = { extensionBase: BASE, pageFacing: new Set<string>(PAGE_FACING_RUNTIME_TYPES) };
const page = { url: "https://site.example/app" };
const popup = { url: `${BASE}popup.html` };
const offscreen = { url: `${BASE}offscreen.html` };
const confirm = { url: `${BASE}confirm.html?cid=1` };

test("a page context may send the page-facing types and nothing else", () => {
  assert.equal(senderRefusal(RUNTIME_LOGIN, page, ctx), null);
  assert.equal(senderRefusal(RUNTIME_WALLET_READY, page, ctx), null);
  for (const t of [
    RUNTIME_VAULT_RELEASE,
    RUNTIME_TASK_CONSENT,
    RUNTIME_CONSENT_RESULT,
    RUNTIME_EMIT_WALLET_EVENT,
    RUNTIME_MANAGER_TASK,
    "vta-wallet/something-new",
    undefined,
  ]) {
    assert.notEqual(senderRefusal(t, page, ctx), null, String(t));
  }
});

test("a sender with no url is a page context", () => {
  assert.notEqual(senderRefusal(RUNTIME_VAULT_RELEASE, {}, ctx), null);
});

test("a url that merely contains the extension base is not an extension page", () => {
  assert.notEqual(
    senderRefusal(RUNTIME_VAULT_RELEASE, { url: `https://evil.example/?${BASE}` }, ctx),
    null,
  );
});

test("the offscreen document's reports come only from offscreen.html", () => {
  for (const t of OFFSCREEN_ONLY_TYPES) {
    assert.equal(senderRefusal(t, offscreen, ctx), null, t);
    assert.notEqual(senderRefusal(t, popup, ctx), null, t);
    assert.notEqual(senderRefusal(t, confirm, ctx), null, t);
  }
});

test("a consent decision comes only from a consent window", () => {
  assert.equal(senderRefusal(RUNTIME_CONSENT_RESULT, confirm, ctx), null);
  assert.notEqual(senderRefusal(RUNTIME_CONSENT_RESULT, popup, ctx), null);
  assert.notEqual(senderRefusal(RUNTIME_CONSENT_RESULT, offscreen, ctx), null);
});

test("extension pages keep their internal types", () => {
  assert.equal(senderRefusal(RUNTIME_VAULT_RELEASE, popup, ctx), null);
  assert.equal(senderRefusal(RUNTIME_MANAGER_TASK, { url: `${BASE}manager.html` }, ctx), null);
});

const background = readFileSync(new URL("../src/background.ts", import.meta.url), "utf8");
const offscreenSrc = readFileSync(new URL("../src/offscreen.ts", import.meta.url), "utf8");
const content = readFileSync(new URL("../src/content.ts", import.meta.url), "utf8");

test("the background applies the rule before any handler", () => {
  const listener = background.slice(background.indexOf("chrome.runtime.onMessage.addListener((message, sender, sendResponse)"));
  const gate = listener.indexOf("internalSenderRefusal(");
  assert.ok(gate > 0);
  assert.ok(gate < listener.indexOf("if (msgType === RUNTIME_TRIGGER_LINK)"));
});

test("the offscreen document refuses every op from a page context before dispatch", () => {
  const listener = offscreenSrc.slice(offscreenSrc.indexOf("chrome.runtime.onMessage.addListener((message, sender, respond)"));
  const gate = listener.indexOf("if (!isExtensionContextSender(sender)) {");
  const firstOp = listener.indexOf("if (msg.type === OFFSCREEN_");
  assert.ok(gate > 0 && gate < firstOp);
});

test("chrome.storage.local is closed to content scripts, and content.ts does not read it", () => {
  assert.match(background, /chrome\.storage\.local\s*\.setAccessLevel\(\{ accessLevel: "TRUSTED_CONTEXTS" \}\)/);
  assert.doesNotMatch(content, /chrome\.storage\./);
});
