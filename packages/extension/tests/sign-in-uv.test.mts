// How this browser approves sign-ins at an agent when it is not a passkey
// (`sign-in-uv.ts`), against a fake agent session and an in-memory store.
//
// Pinned: a PIN is enrolled as the VTA's `vtaPin` shape with the public key
// derived from K as the verifier (never K), and only the salt and iterations
// are kept; the approval is a
// decision by this device with the PIN's proof over D; replacing a PIN (with
// another PIN or the phone) carries the current PIN's change proof over the
// new enrolment, and a refused change keeps the old PIN; switching from a
// passkey carries a decision by the passkey's UV key over the change digest
// (and is refused locally without the key); the phone cannot approve its own
// replacement, so that is refused locally with the re-register path; the
// record names the kind (and the phone).

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, hkdfSync, pbkdf2Sync, verify } from "node:crypto";

import {
  InMemoryKVStore,
  generateSigningIdentity,
  jcsCanonicalize,
  verifyTrustTaskProof,
  uvPinParamsKey,
} from "@openvtc/pnm-core";
import {
  enrolPhone,
  enrolPin,
  pinConsent,
  pinUserVerification,
  recordPrfEnrolment,
  recoverEnrolment,
  uvEnrolment,
  uvEnrolmentOrRecovered,
  PinParamsMissingError,
  uvEnrolledKey,
  PinPolicyError,
  UvKeyChangeNeedsPasskeyError,
  UvKeyChangeNeedsPinError,
  UvKeyChangeUnavailableError,
  enrolWithApproval,
  type SignInUvDeps,
} from "../src/sign-in-uv.ts";
import { prfSealedUvKeyEnrolment, uvKeyChangeDigest } from "@openvtc/pnm-core";

const VTA = "did:webvh:QmVta:vta.example.org";
const device = generateSigningIdentity();

function fake(answer: (env: { type: string; payload: Record<string, unknown> }) => unknown = () => ({})) {
  const store = new InMemoryKVStore();
  const sent: Array<{ type: string; payload: Record<string, unknown> }> = [];
  const deps: SignInUvDeps = {
    store,
    holder: async () => ({ did: device.did, signing: device }),
    session: async () => ({
      sender: {
        send: async (env: unknown) => {
          const e = env as { type: string; payload: Record<string, unknown> };
          // An agent that takes signed PIN proofs; one that does not is in
          // `sign-in-pin-older-agent.test.mts`.
          if (e.type.includes("/trust-task-discovery/")) {
            return { supportedTypes: ["https://trusttasks.org/spec/vault/sign-trust-task/0.4"] };
          }
          sent.push(e);
          return answer(e);
        },
      } as never,
      holder: { did: device.did },
      service: { did: VTA },
    }),
    displayName: () => "Chromium on Linux",
    now: () => 1000,
  };
  return { deps, store, sent };
}

const b64 = (s: string) => Buffer.from(s, "base64url");

/** The v2 PIN verifier for K, by Node's own HKDF and Ed25519. */
function verifierOf(K: Uint8Array): Buffer {
  const seed = Buffer.from(hkdfSync("sha256", Buffer.from(K), Buffer.alloc(0), "org.openvtc.uv-pin/v2/ed25519", 32));
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  return Buffer.from(createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32));
}

/** Whether `proof` is a signature over `message` by the PIN `verifier` names. */
function provenBy(verifierB64: string, message: string, proof: string): boolean {
  const pub = createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), b64(verifierB64)]),
    format: "der",
    type: "spki",
  });
  return verify(null, Buffer.from(message), pub, b64(proof));
}
const ext = (e: { payload: Record<string, unknown> }) => e.payload.ext as Record<string, Record<string, unknown>>;

test("a new PIN: the vtaPin enrolment with K's public verifier, never K; only salt and iterations are kept", async () => {
  const { deps, store, sent } = fake();
  const { record: rec, key } = await enrolPin(deps, VTA, undefined, "246810");
  assert.deepEqual(rec, { holderDid: device.did, kind: "vtaPin", at: 1000 });
  const e = ext(sent[0]!)["org.openvtc.uv-key"]!;
  assert.equal(sent[0]!.type, "https://trusttasks.org/spec/device/heartbeat/0.3");
  assert.equal(e.kind, "vtaPin");
  assert.equal(e.iterations, 600_000);
  assert.equal(b64(e.salt as string).length, 32, "not 16: that marks a PIN set by release 0.2.0");
  const K = pbkdf2Sync("246810", b64(e.salt as string), 600_000, 32, "sha256");
  assert.deepEqual(b64(e.verifier as string), verifierOf(K));
  assert.notDeepEqual(b64(e.verifier as string), K, "K never leaves the browser");
  assert.deepEqual(Buffer.from(key), K, "K is handed back for the first proof, derived once");
  assert.equal(e.hardwareBacked, false);
  assert.equal(e.biometricGated, false);
  assert.equal("org.openvtc.uv-key-change" in ext(sent[0]!), false, "nothing to replace");
  assert.deepEqual(await store.get(uvPinParamsKey(VTA)), { salt: e.salt, iterations: 600_000 });
  assert.deepEqual(await store.get(uvEnrolledKey(VTA)), rec);
  assert.deepEqual(await uvEnrolment(deps, VTA), rec);
});

test("a PIN shorter than 6 is refused before anything is sent", async () => {
  const { deps, sent } = fake();
  await assert.rejects(enrolPin(deps, VTA, undefined, "12345"), PinPolicyError);
  assert.equal(sent.length, 0);
});

test("a PIN approval: a decision by this device over D, and a signature over 'org.openvtc.uv-pin/v2|' + D", async () => {
  const { deps, sent } = fake();
  const { key: K } = await enrolPin(deps, VTA, undefined, "246810");
  const verifier = ext(sent[0]!)["org.openvtc.uv-key"]!.verifier as string;
  const consent = (await pinConsent(deps, VTA, undefined, VTA, "246810", "zQmD")) as { decision: never; pinProof: string };
  assert.ok(provenBy(verifier, "org.openvtc.uv-pin/v2|zQmD", consent.pinProof));
  const decision = consent.decision as { issuer: string; recipient: string; payload: unknown };
  assert.equal(decision.issuer, device.did, "the device's transport key, not a UV key");
  assert.equal(decision.recipient, VTA);
  assert.deepEqual(decision.payload, { challenge: "zQmD", payloadDigest: "zQmD", decision: "approve" });
  assert.equal((await verifyTrustTaskProof(decision as never, { expectedProofPurpose: "assertionMethod" })).verified, true);
  // With K in hand (just set), the same proof without deriving again.
  const again = (await pinConsent(deps, VTA, undefined, VTA, "ignored", "zQmD", new Uint8Array(K))) as { pinProof: string };
  assert.equal(again.pinProof, consent.pinProof);
});

test("a level-2 PIN approval: decision/0.3 by this device, evidence pin over the decision/0.3 PIN message, fresh, never the PIN", async () => {
  const { deps, sent } = fake();
  const { key: K } = await enrolPin(deps, VTA, undefined, "246810");
  const verifier = ext(sent[0]!)["org.openvtc.uv-key"]!.verifier as string;
  const decision = (await pinUserVerification(deps, VTA, undefined, VTA, "246810", "zQmD")) as unknown as {
    type: string;
    issuer: string;
    recipient: string;
    issuedAt: string;
    expiresAt: string;
    payload: { challenge: string; payloadDigest: string; decision: string; evidence: { kind: string; proof: string } };
  };
  assert.equal(decision.type, "https://trusttasks.org/spec/task-consent/decision/0.3");
  assert.equal(decision.issuer, device.did, "the device's transport key");
  assert.equal(decision.recipient, VTA);
  assert.equal(Date.parse(decision.issuedAt), 1000, "issued now");
  assert.ok(Date.parse(decision.expiresAt) > 1000, "with an expiry");
  assert.equal(decision.payload.challenge, "zQmD");
  assert.equal(decision.payload.payloadDigest, "zQmD");
  assert.equal(decision.payload.decision, "approve");
  assert.equal(decision.payload.evidence.kind, "pin");
  // The VTA's `decision_pin_message`: prefix | recipient | challenge | payloadDigest.
  assert.ok(provenBy(verifier, `task-consent/decision/0.3/pin|${VTA}|zQmD|zQmD`, decision.payload.evidence.proof));
  assert.ok(!JSON.stringify(decision).includes("246810"), "the PIN itself is never in it");
  assert.equal((await verifyTrustTaskProof(decision as never, { expectedProofPurpose: "authentication" })).verified, true);
  // With K in hand (just set), the same proof without deriving again.
  const again = (await pinUserVerification(deps, VTA, undefined, VTA, "ignored", "zQmD", new Uint8Array(K))) as unknown as {
    payload: { evidence: { proof: string } };
  };
  assert.equal(again.payload.evidence.proof, decision.payload.evidence.proof);
  // A PIN shorter than six is refused at use too.
  await assert.rejects(pinUserVerification(deps, VTA, undefined, VTA, "12345", "zQmD"));
});

test("changing the PIN carries the current PIN's change proof over the new enrolment", async () => {
  const { deps, sent } = fake();
  await enrolPin(deps, VTA, undefined, "246810");
  const oldVerifier = ext(sent[0]!)["org.openvtc.uv-key"]!.verifier as string;
  await enrolPin(deps, VTA, undefined, "new passphrase", "246810");
  const next = ext(sent[1]!)["org.openvtc.uv-key"]!;
  const hex = createHash("sha256").update(jcsCanonicalize(next)).digest("hex");
  const change = ext(sent[1]!)["org.openvtc.uv-key-change"] as { pinProof: string };
  assert.deepEqual(Object.keys(change), ["pinProof"]);
  assert.ok(provenBy(oldVerifier, "org.openvtc.uv-pin/v2|change|" + hex, change.pinProof));
});

test("a refused change keeps the old PIN's salt", async () => {
  let refuse = false;
  const { deps, store } = fake(() => {
    if (refuse) {
      throw Object.assign(new Error("device:uvPinWrong"), {
        details: { code: "taskFailed", details: { code: "device:uvPinWrong", attemptsRemaining: 4 } },
      });
    }
    return {};
  });
  await enrolPin(deps, VTA, undefined, "246810");
  const before = await store.get(uvPinParamsKey(VTA));
  refuse = true;
  await assert.rejects(enrolPin(deps, VTA, undefined, "999999", "000000"));
  assert.deepEqual(await store.get(uvPinParamsKey(VTA)), before);
  assert.equal((await uvEnrolment(deps, VTA))!.kind, "vtaPin");
});

test("from a PIN to the phone: the change proof, then the PIN's salt is forgotten", async () => {
  const { deps, store, sent } = fake();
  await enrolPin(deps, VTA, undefined, "246810");
  const rec = await enrolPhone(deps, VTA, undefined, "did:key:z6MkPhone", "246810");
  assert.deepEqual(rec, { holderDid: device.did, kind: "remoteApprover", approver: "did:key:z6MkPhone", at: 1000 });
  assert.deepEqual(ext(sent[1]!)["org.openvtc.uv-key"], {
    kind: "remoteApprover",
    approver: "did:key:z6MkPhone",
    hardwareBacked: false,
    biometricGated: false,
  });
  assert.ok(ext(sent[1]!)["org.openvtc.uv-key-change"]);
  assert.equal(await store.get(uvPinParamsKey(VTA)), undefined);
});

test("from a passkey: refused here without the passkey's key, nothing sent", async () => {
  const { deps, sent } = fake();
  await recordPrfEnrolment(deps, VTA, device.did, "did:key:z6MkUv");
  await assert.rejects(enrolPhone(deps, VTA, undefined, "did:key:z6MkPhone"), UvKeyChangeNeedsPasskeyError);
  await assert.rejects(enrolPin(deps, VTA, undefined, "246810"), UvKeyChangeNeedsPasskeyError);
  assert.equal(sent.length, 0);
});

test("from a passkey to the phone: a decision by the passkey's UV key over the change digest", async () => {
  const { deps, sent } = fake();
  const uvKey = generateSigningIdentity();
  await recordPrfEnrolment(deps, VTA, device.did, uvKey.did);
  await enrolPhone(deps, VTA, undefined, "did:key:z6MkPhone", undefined, uvKey);
  const next = ext(sent[0]!)["org.openvtc.uv-key"]!;
  const change = ext(sent[0]!)["org.openvtc.uv-key-change"] as { decision: Record<string, unknown> };
  assert.deepEqual(Object.keys(change), ["decision"]);
  const d = change.decision as { type: string; issuer: string; recipient: string; payload: Record<string, unknown> };
  // Over this browser's own device DID: the holder the heartbeat is sent as.
  assert.equal((sent[0] as unknown as { issuer: string }).issuer, device.did);
  const D = await uvKeyChangeDigest(device.did, next as never);
  assert.notEqual(D, await uvKeyChangeDigest(uvKey.did, next as never), "not the UV key's DID");
  assert.equal(d.type, "https://trusttasks.org/spec/task-consent/decision/0.2");
  assert.equal(d.issuer, uvKey.did, "the current UV key, not the transport key");
  assert.equal(d.recipient, VTA);
  assert.deepEqual(d.payload, { challenge: D, payloadDigest: D, decision: "approve" });
  const v = await verifyTrustTaskProof(d as never, { expectedProofPurpose: "assertionMethod" });
  assert.equal(v.verified, true);
  assert.equal(v.signer, uvKey.did);
});

test("from the phone: refused here with the re-register path, nothing sent", async () => {
  const { deps, sent } = fake();
  await enrolPhone(deps, VTA, undefined, "did:key:z6MkPhone");
  const err = await enrolPin(deps, VTA, undefined, "246810").catch((e: unknown) => e);
  assert.ok(err instanceof UvKeyChangeUnavailableError);
  assert.equal(err.code, "sign-in/uv-change-unavailable");
  assert.match(err.message, /Connect this browser to your agent again.*pnm device disable/);
  assert.equal(sent.length, 1, "only the first enrolment");
});

test("replacing a PIN without the current PIN is refused here, so no guess is spent", async () => {
  const { deps, sent } = fake();
  await enrolPin(deps, VTA, undefined, "246810");
  await assert.rejects(enrolPin(deps, VTA, undefined, "999999"), UvKeyChangeNeedsPinError);
  assert.equal(sent.length, 1);
});

test("re-enrolling the passkey's key the agent holds approves itself", async () => {
  const { deps, sent } = fake();
  const uvKey = generateSigningIdentity();
  await recordPrfEnrolment(deps, VTA, device.did, uvKey.did);
  await enrolWithApproval(deps, VTA, undefined, prfSealedUvKeyEnrolment(uvKey.did), { uvKey });
  const d = (ext(sent[0]!)["org.openvtc.uv-key-change"] as { decision: { issuer: string } }).decision;
  assert.equal(d.issuer, uvKey.did);
});

test("no record here but the agent holds a key: its refusal reads the agent's kind and retries with that approval", async () => {
  const uvKey = generateSigningIdentity();
  const { deps, sent } = fake((e) => {
    const x = e.payload.ext as Record<string, unknown> | undefined;
    if (!x?.["org.openvtc.uv-key"]) return { ext: { "org.openvtc.uv-key": { kind: "prfSealedKey" } } };
    if (!x["org.openvtc.uv-key-change"]) {
      throw Object.assign(new Error("device:uvKeyChangeProofRequired"), {
        details: { code: "taskFailed", details: { code: "device:uvKeyChangeProofRequired" } },
      });
    }
    return {};
  });
  await enrolPhone(deps, VTA, undefined, "did:key:z6MkPhone", undefined, uvKey);
  const replacements = sent.filter((e) => (e.payload.ext as Record<string, unknown> | undefined)?.["org.openvtc.uv-key"]);
  assert.equal(replacements.length, 2, "refused once, then sent with the approval");
  assert.ok(ext(replacements[1]!)["org.openvtc.uv-key-change"]!.decision);
  assert.equal((await uvEnrolment(deps, VTA))!.kind, "remoteApprover");
});

test("a record made for another holder (onboarded again) is not this device's", async () => {
  const { deps, store } = fake();
  await store.put(uvEnrolledKey(VTA), { holderDid: "did:key:z6MkOld", kind: "vtaPin", at: 1 });
  assert.equal(await uvEnrolment(deps, VTA), undefined);
});

// ── Who may drive it: the wallet's own pages, never a content script ────────

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const src = (name: string) => readFileSync(fileURLToPath(new URL(`../src/${name}`, import.meta.url)), "utf8");

/** The text of the `if (… === TYPE) { … }` branch that handles `type`. */
function branch(source: string, cond: string): string {
  const at = source.indexOf(cond);
  assert.ok(at >= 0, `${cond} not found`);
  return source.slice(at, at + 600);
}

test("a PIN-bearing message is not page-facing, and both hops check the sender is the wallet's own", () => {
  const protocol = src("bridge-protocol.ts");
  const list = /const PAGE_FACING_RUNTIME_TYPES = \[([^\]]*)\]/.exec(protocol)![1]!;
  assert.equal(list.includes("RUNTIME_UV_SETTINGS"), false);
  assert.equal(list.includes("RUNTIME_SIGN_IN_STEP"), false);
  assert.equal(src("content.ts").includes("vta-wallet/uv-settings"), false);
  assert.match(branch(src("background.ts"), "if (msgType === RUNTIME_UV_SETTINGS)"), /if \(!isExtensionPageSender\(sender\)\)/);
  const offscreen = src("offscreen.ts");
  assert.match(branch(offscreen, "if (msg.type === OFFSCREEN_UV_SETTINGS)"), /if \(!isExtensionContextSender\(sender\)\)/);
  assert.match(branch(offscreen, "if (msg.type === OFFSCREEN_SIGN_IN_STEP)"), /if \(!isExtensionContextSender\(sender\)\)/);
});

// ── A browser whose storage was cleared asks its agent ──────────────────────

/** A heartbeat answer carrying the VTA's summary of this device's UV key. */
const summary = (uvKey: Record<string, unknown>) => (e: { type: string; payload: Record<string, unknown> }) =>
  e.type.includes("heartbeat") && !(e.payload.ext as Record<string, unknown> | undefined)?.["org.openvtc.uv-key"]
    ? { ext: { "org.openvtc.uv-key": uvKey } }
    : {};

test("a lost PIN salt is fetched from the agent's summary, restored, and the PIN approves", async () => {
  const salt = Buffer.alloc(16, 5).toString("base64url");
  const { deps, store, sent } = fake(summary({ kind: "vtaPin", salt, iterations: 600_000, failedAttempts: 0, lockedUntil: null }));
  assert.equal(await store.get(uvPinParamsKey(VTA)), undefined);
  const consent = (await pinConsent(deps, VTA, undefined, VTA, "246810", "zQmD")) as { pinProof: string };
  const K = pbkdf2Sync("246810", Buffer.alloc(16, 5), 600_000, 32, "sha256");
  assert.ok(provenBy(verifierOf(K).toString("base64url"), "org.openvtc.uv-pin/v2|zQmD", consent.pinProof));
  assert.deepEqual(await store.get(uvPinParamsKey(VTA)), { salt, iterations: 600_000 });
  assert.equal((await uvEnrolment(deps, VTA))!.kind, "vtaPin", "the record is restored too");
  assert.deepEqual(sent[0]!.payload, {}, "asked with a plain heartbeat");
});

test("no PIN at the agent either: said plainly", async () => {
  const { deps } = fake(summary({ kind: "remoteApprover", approver: "did:key:z6MkPhone", lockedUntil: null }));
  await assert.rejects(pinConsent(deps, VTA, undefined, VTA, "246810", "zQmD"), PinParamsMissingError);
});

test("no record here: the agent's summary fills it in, phone included", async () => {
  const { deps } = fake(summary({ kind: "remoteApprover", approver: "did:key:z6MkPhone", lockedUntil: null }));
  assert.deepEqual(await uvEnrolmentOrRecovered(deps, VTA), {
    holderDid: device.did,
    kind: "remoteApprover",
    approver: "did:key:z6MkPhone",
    at: 1000,
  });
  // An agent holding nothing (or a kind this wallet does not enrol) leaves it unset.
  assert.equal(await recoverEnrolment(fake(() => ({})).deps, VTA), undefined);
  assert.equal(await recoverEnrolment(fake(summary({ kind: "hardwareKey" })).deps, VTA), undefined);
});
