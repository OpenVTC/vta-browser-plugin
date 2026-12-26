// What a web page may ask the wallet to run.
//
// The case that matters is not "an unknown task is refused" — it is that a
// *known, working, consent-prompted* task is refused, because the prompt it
// would get cannot say what it would give away.

import { test } from "node:test";
import assert from "node:assert/strict";

import { materialTaskRefusal, pageSignRefusal, pageTaskRefusal } from "../src/page-task-policy.ts";
import { offscreenTaskRefusal } from "../src/offscreen-task-policy.ts";


const P = "https://trusttasks.org/spec/persona/";

// `preview` is the dangerous one and reads as the safe one. It is documented as
// "signs nothing and sends nothing" — true of the VTA, and irrelevant here,
// because `requestTask` hands the VTA's reply to the page. The reply contains
// the holder's claim values.
test("a page cannot preview a disclosure, whatever the task says about itself", () => {
  const why = pageTaskRefusal(`${P}disclosure/preview/1.0`);
  assert.notEqual(why, null);
  assert.match(why, /disclosure flow/);
});

test("a page cannot present a disclosure", () => {
  assert.notEqual(pageTaskRefusal(`${P}disclosure/present/1.0`), null);
});

// The same shape aimed at other people: the holder's record of what their peers
// disclosed to them.
test("a page cannot read the holder's contacts", () => {
  for (const verb of ["get", "list", "put", "delete"]) {
    assert.notEqual(
      pageTaskRefusal(`${P}contact/${verb}/1.0`),
      null,
      `contact/${verb} should be refused`,
    );
  }
});

// The whole family, so a task added later is refused by default rather than
// admitted by omission — which is the direction this guard must fail in.
test("the refusal covers the family, not a list of known members", () => {
  assert.notEqual(pageTaskRefusal(`${P}some/future/task/9.9`), null);
});

// ── The rooms family ────────────────────────────────────────────────────────
//
// Same shape as persona, aimed at a room instead of the holder. `keys/open`
// returns plaintext the room withholds from its own host, and `requestTask`
// hands the VTA's reply straight to the page.
const R = "https://trusttasks.org/spec/rooms/";

test("a page cannot open a sealed record, at any version", () => {
  for (const v of ["0.1", "0.2"]) {
    const why = pageTaskRefusal(`${R}keys/open/${v}`);
    assert.notEqual(why, null, v);
    assert.match(why, /plaintext/);
  }
});

// The worst of the three: these mint credentials in the ROOM's name, so one
// prompt got past an owner is a page issuing itself membership or admin.
test("a page cannot mint a room's own credentials", () => {
  for (const verb of ["invite", "issue-membership", "issue-authority"]) {
    assert.notEqual(
      pageTaskRefusal(`${R}owner/${verb}/0.1`),
      null,
      `owner/${verb} should be refused`,
    );
  }
});

// Which rooms someone holds keys for is the membership of every one of them,
// seen from their side — the fact a `private` room exists to withhold.
test("a page cannot enumerate the holder's rooms", () => {
  assert.notEqual(pageTaskRefusal(`${R}keys/list/0.1`), null);
  assert.notEqual(pageTaskRefusal(`${R}keys/list/0.2`), null);
});

// A member's own name for a room is theirs: a page may neither read nor write it.
test("a page cannot read or write the member's own labels", () => {
  assert.notEqual(pageTaskRefusal(`${R}keys/label/0.1`), null);
});

// Host-served verbs are refused here too. A page reaching them through the
// wallet would be borrowing the member's standing to read or write a room,
// which is the same borrowing whichever party ends up serving the request.
test("the refusal covers the host-served half as well", () => {
  for (const uri of [`${R}records/get/0.1`, `${R}records/put/0.1`, `${R}create/0.1`]) {
    assert.notEqual(pageTaskRefusal(uri), null, `${uri} should be refused`);
  }
});

test("the rooms refusal covers the family, not a list of known members", () => {
  assert.notEqual(pageTaskRefusal(`${R}some/future/task/9.9`), null);
});

// What a page may request is an allow-list: exactly the tasks relying parties
// send today. Everything else is refused, including tasks no rule named.
test("the tasks relying parties send today are a page's to request", () => {
  for (const uri of [
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.0",
    "https://trusttasks.org/spec/vta/webvh/dids/update/1.1",
    "https://trusttasks.org/spec/vta/webs/dids/update/0.1",
    "https://trusttasks.org/spec/vta/webvh/agent-name/enable/1.0",
    "https://trusttasks.org/spec/vta/webvh/agent-name/disable/1.0",
    "https://trusttasks.org/spec/auth/whoami/0.1",
  ]) {
    assert.equal(pageTaskRefusal(uri), null, `${uri} should be permitted`);
  }
});

test("anything not on the list is refused, and the refusal says what is", () => {
  for (const uri of [
    "https://trusttasks.org/spec/vault/list/0.4",
    "https://trusttasks.org/spec/vault/release/0.2",
    "https://trusttasks.org/spec/vault/sign-trust-task/0.2",
    "https://trusttasks.org/spec/keys/sign/0.1",
    "https://trusttasks.org/spec/keys/derive-and-sign/0.1",
    "https://trusttasks.org/spec/keys/export-secret/0.1",
    "https://trusttasks.org/spec/vta/seeds/export-mnemonic/1.0",
    "https://trusttasks.org/spec/acl/grant/0.1",
    "https://trusttasks.org/spec/vta/calendar/feeds/create/0.1",
    "https://trusttasks.org/spec/auth/authenticate/0.3",
    "https://trusttasks.org/spec/vta/webvh/dids/delete/1.0",
  ]) {
    const why = pageTaskRefusal(uri);
    assert.notEqual(why, null, `${uri} should be refused`);
    assert.match(why!, /vta\/webvh\/dids\/update/);
  }
});

test("an allowed slug with anything but a bare version after it is refused", () => {
  for (const uri of [
    "https://trusttasks.org/spec/auth/whoami/0.1/x",
    "https://trusttasks.org/spec/auth/whoami/0.1?x=1",
    "https://trusttasks.org/spec/auth/whoami/latest",
    "https://trusttasks.org/spec/auth/whoami/",
    "http://trusttasks.org/spec/auth/whoami/0.1",
    "HTTPS://trusttasks.org/spec/auth/whoami/0.1",
  ]) {
    assert.notEqual(pageTaskRefusal(uri), null, uri);
  }
});

test("key material is refused on every path, and no page may request it either", () => {
  for (const uri of [
    "https://trusttasks.org/spec/vta/seeds/export-mnemonic/1.0",
    "https://trusttasks.org/spec/vta/seeds/list/1.0",
    "https://trusttasks.org/spec/vta/attestation/mnemonic-export/0.1",
    "https://trusttasks.org/spec/vta/backup/initiate-export/0.1",
    "https://trusttasks.org/spec/vta/contexts/secrets/0.1",
    "https://trusttasks.org/spec/keys/export-secret/0.1",
    "https://trusttasks.org/spec/keys/set-exportability/0.1",
    "https://trusttasks.org/spec/rooms/keys/file-key/0.1",
  ]) {
    assert.notEqual(offscreenTaskRefusal(uri), null, uri);
    assert.notEqual(pageTaskRefusal(uri), null, uri);
    assert.notEqual(pageSignRefusal({ type: uri, recipient: RP }, AGENT), null, uri);
  }
  assert.equal(offscreenTaskRefusal("https://trusttasks.org/spec/vta/webvh/dids/update/1.0"), null);
  // The room file key is refused by the offscreen document, never listed in the
  // module background.js bundles (CI forbids the slug there).
  assert.equal(materialTaskRefusal("https://trusttasks.org/spec/rooms/keys/file-key/0.1"), null);
});

test("a page cannot have a task-consent decision signed outside approveDecision", () => {
  for (const type of [
    "https://trusttasks.org/spec/task-consent/decision/0.1",
    "https://trusttasks.org/spec/task-consent/decision/0.2",
  ]) {
    const why = pageSignRefusal({ type, recipient: RP, payload: { decision: "approve" } }, AGENT);
    assert.match(why ?? "", /approveDecision/, type);
  }
});

// A refusal that does not say what to do instead gets worked around, and the
// workaround is usually worse than the thing refused.
test("the refusal names the route that exists instead", () => {
  const why = pageTaskRefusal(`${P}disclosure/present/1.0`);
  assert.match(why, /shows the holder/);
  assert.match(why, /returns the presentation rather than the underlying values/);
});

// ── The route that exists instead ──────────────────────────────────────────
//
// `disclose` is what the refusal above points at, and the reason it is safe
// where `requestTask` was not is entirely in its parameters: a site says who it
// is and what it wants, and cannot say which of the holder's faces answers.

import { PAGE_FACING_RUNTIME_TYPES, RUNTIME_DISCLOSE } from "../src/bridge-protocol.ts";
import type { DiscloseParams } from "../src/bridge-protocol.ts";

test("disclose is reachable from a page", () => {
  assert.ok(
    (PAGE_FACING_RUNTIME_TYPES as readonly string[]).includes(RUNTIME_DISCLOSE),
    "the refusal points at a route the page cannot actually call",
  );
});

// A site naming the persona could ask, from a gaming page, for the holder's
// work identity. The type is what stops it — asserted here so a later edit
// that "helpfully" widens the params has to delete this line and say why.
test("a site cannot choose which face answers", () => {
  const params: DiscloseParams = { verifierDid: "did:key:zVerifier" };
  const keys = new Set(Object.keys(params as Record<string, unknown>));
  // @ts-expect-error — personaDid is not part of the contract, deliberately.
  params.personaDid = "did:key:zSomeoneElsesFace";
  // @ts-expect-error — nor is contextId; the wallet takes both from its own
  // profile entry for this origin.
  params.contextId = "ctx-of-my-choosing";
  assert.ok(!keys.has("personaDid") && !keys.has("contextId"));
});

// ── What a page may ask the wallet to sign ──────────────────────────────────
//
// A page-signed document carries an `authentication` proof: at a relying party
// it is the holder's own request. These are the shapes refused before any
// prompt is raised.
const AGENT = "did:webvh:agent.example";
const RP = "did:webvh:hosting.example";
const DM = "https://trusttasks.org/spec/did-management/";

test("a page may have the wallet sign its request to a relying party", () => {
  assert.equal(pageSignRefusal({ type: `${DM}did/list/0.1`, recipient: RP }, AGENT), null);
});

test("a page cannot have the wallet sign an unaddressed document", () => {
  for (const recipient of [undefined, ""]) {
    const why = pageSignRefusal({ type: `${DM}did/delete/0.1`, recipient }, AGENT);
    assert.notEqual(why, null);
    assert.match(why, /no recipient/);
  }
});

test("a page cannot have the wallet sign a document to the holder's own agent", () => {
  const why = pageSignRefusal({ type: "https://trusttasks.org/spec/acl/grant/0.1", recipient: AGENT }, AGENT);
  assert.notEqual(why, null);
  assert.match(why, /own agent/);
});

test("a page cannot have the wallet sign a step-up approval", () => {
  for (const t of [
    "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    "https://trusttasks.org/spec/auth/step-up/approve-request/0.5",
  ]) {
    const why = pageSignRefusal({ type: t, recipient: RP }, AGENT);
    assert.notEqual(why, null, t);
    assert.match(why, /approveSessionStepUp/);
  }
});

test("a page cannot have the wallet sign a sign-in", () => {
  for (const t of [
    "https://trusttasks.org/spec/auth/authenticate/0.3",
  ]) {
    const why = pageSignRefusal({ type: t, recipient: RP }, AGENT);
    assert.notEqual(why, null, t);
    assert.match(why, /login\(\)/);
  }
});

test("a page cannot have the wallet sign a family it may not request", () => {
  assert.notEqual(
    pageSignRefusal({ type: `${P}disclosure/present/1.0`, recipient: RP }, AGENT),
    null,
  );
});

test("a page cannot have the wallet sign something that is not a document", () => {
  for (const env of [undefined, null, "doc", [], { recipient: RP }]) {
    assert.notEqual(pageSignRefusal(env, AGENT), null, JSON.stringify(env));
  }
});

test("a page cannot drive the directory or have a document signed as the holder", () => {
  for (const t of [
    "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
    "https://trusttasks.org/spec/vtc/directory/card/show/0.1",
    "https://trusttasks.org/spec/keys/sign-document/0.1",
  ]) {
    assert.match(pageTaskRefusal(t) ?? "", /cannot be requested by a page/, t);
  }
});

// Where the checks are called matters as much as what they say: the material
// refusal must run before the offscreen document opens a session to sign, and
// the signTrustTask prompt must carry the document it signs.
import { readFileSync } from "node:fs";

const offscreenSrc = readFileSync(new URL("../src/offscreen.ts", import.meta.url), "utf8");
const backgroundSrc = readFileSync(new URL("../src/background.ts", import.meta.url), "utf8");

test("doRequestTask refuses key material before it builds a session", () => {
  const body = offscreenSrc.slice(offscreenSrc.indexOf("async function doRequestTask("));
  const refusal = body.indexOf("offscreenTaskRefusal(req.params.type)");
  const session = body.indexOf("getVtaSession(");
  assert.ok(refusal > 0 && refusal < session);
});

test("the signTrustTask prompt is given the whole envelope to show", () => {
  const body = backgroundSrc.slice(backgroundSrc.indexOf("async function handleSignTrustTask("));
  const end = body.indexOf("\n}\n");
  assert.match(body.slice(0, end), /document: renderOperationPayload\(req\.params\.envelope\)/);
});

test("an approval, a decision or a sign-in in any spelling of its authority is refused before the generic prompt", () => {
  const AGENT = "did:webvh:QmVta:vta.example.org";
  for (const type of [
    "HTTPS://TRUSTTASKS.ORG/spec/auth/step-up/approve-response/0.7",
    "https://TrustTasks.org/spec/auth/step-up/approve-request/0.3",
    "HTTPS://TRUSTTASKS.ORG/SPEC/TASK-CONSENT/DECISION/0.2",
    "https://tasks.example/tt/spec/task-consent/decision/0.2",
    "did:example:a/spec/auth/step-up/approve-response/0.8",
    "urn:x:y:spec:task-consent:decision:0.2",
    "urn:x:y:spec:auth:authenticate:0.2",
    "Https://trusttasks.org/spec/auth/authenticate/0.2",
  ]) {
    assert.ok(pageSignRefusal({ type, recipient: "did:web:rp.example" }, AGENT), type);
  }
  // A free task is still offered to the prompt.
  assert.equal(
    pageSignRefusal({ type: "https://trusttasks.org/spec/vtc/members/list/0.2", recipient: "did:web:rp.example" }, AGENT),
    null,
  );
});
