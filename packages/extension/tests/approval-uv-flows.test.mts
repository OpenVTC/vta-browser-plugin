// An approval the member's agent signs as a held identity only on the person's
// user verification (`approval-uv-flows.ts`; VTI-KEY-089,
// `vault/sign-trust-task/0.4` item 7a), against a fake agent.
//
// Pinned: the window is opened for the flow and shows what is approved; the
// passkey ceremony is bound to the digest of exactly the envelope sent; the
// agent is asked only with a verification (a passkey's PRF output or a PIN of
// six or more), never with a remote approval; a wrong PIN leaves the approval
// open; a decline, a cancel, a closed window or a window that never opened
// signs nothing and rejects the caller; a reply that is not the envelope sent
// is refused.

import { test } from "node:test";
import assert from "node:assert/strict";

import { bytesToBase64url, userVerificationDigest, uvChallengeBytes, VtaClientError } from "@openvtc/pnm-core";

import { readFileSync } from "node:fs";

import {
  ApprovalUvFlows,
  APPROVAL_UV_DECLINED,
  APPROVAL_UV_EXPIRED,
  APPROVAL_UV_MAX_WAIT_MS,
  APPROVAL_UV_REMOTE_ONLY,
  APPROVAL_UV_REMOTE_ONLY_MESSAGE,
  APPROVAL_UV_UNAVAILABLE,
  approvalWhat,
  type ApprovalUvClock,
  type ApprovalUvDeps,
} from "../src/approval-uv-flows.ts";
import type { SignInUv } from "../src/sign-in-flows.ts";
import { SIGN_IN_UV_REMOTE_UNAVAILABLE } from "../src/sign-in-flows.ts";

const VTA = "did:webvh:QmVta:vta.example.org";
const VTC = "did:webvh:QmVtc:members.example.org";
const MEMBER = "did:webvh:QmAlice:members.example.org:alice";

function approveResponse(): Record<string, unknown> {
  return {
    id: "urn:uuid:1b2c3d4e-0000-4000-8000-000000000001",
    type: "https://trusttasks.org/spec/auth/step-up/approve-response/0.8",
    issuer: MEMBER,
    recipient: VTC,
    issuedAt: "2026-12-25T00:00:00Z",
    payload: { subject: MEMBER, sessionId: "s1", challenge: "c1", decision: "approved" },
  };
}

/** A clock the test moves by hand; timers fire when it passes them. */
function fakeClock(start = Date.parse("2026-12-25T00:00:00Z")) {
  let t = start;
  const timers: Array<{ at: number; fn: () => void; live: boolean }> = [];
  const clock: ApprovalUvClock = {
    now: () => t,
    setTimeout: (fn, ms) => {
      const h = { at: t + ms, fn, live: true };
      timers.push(h);
      return h;
    },
    clearTimeout: (h) => {
      (h as { live: boolean }).live = false;
    },
  };
  return {
    clock,
    advance(ms: number) {
      t += ms;
      for (const h of timers) if (h.live && h.at <= t) (h.live = false), h.fn();
    },
  };
}

function setup(opts: {
  sign?: (uv: SignInUv) => Promise<unknown>;
  open?: (flowId: string) => Promise<boolean>;
  uvMethod?: ApprovalUvDeps["uvMethod"];
  clock?: ApprovalUvClock;
  envelope?: Record<string, unknown>;
} = {}) {
  const unsigned = opts.envelope ?? approveResponse();
  const signCalls: SignInUv[] = [];
  const enrolledKeys: Uint8Array[] = [];
  const enrolledPins: string[] = [];
  const opened: string[] = [];
  const deps: ApprovalUvDeps = {
    uvMethod: opts.uvMethod ?? (async () => "prfSealedKey"),
    enrolUvKey: async (k) => void enrolledKeys.push(k),
    enrolPin: async (pin) => {
      enrolledPins.push(pin);
      return new Uint8Array([9, 9]);
    },
    sign:
      opts.sign ??
      (async (uv) => {
        signCalls.push(uv);
        return { ...unsigned, proof: { type: "DataIntegrityProof", proofPurpose: "authentication" } };
      }),
    open: opts.open ?? (async (flowId) => (opened.push(flowId), true)),
  };
  const flows = new ApprovalUvFlows(() => "flow-1", opts.clock);
  const done = flows.run({
    vtaDid: VTA,
    unsigned,
    subject: { identity: MEMBER, recipient: VTC, what: approvalWhat(unsigned) },
    deps,
  });
  return { flows, done, unsigned, signCalls, enrolledKeys, enrolledPins, opened };
}

/** Wait until `run` has registered the flow (it asks for the window right
 *  after), bounded so a regression fails rather than hangs. */
async function registered(flows: ApprovalUvFlows): Promise<void> {
  for (let i = 0; i < 200 && !flows.has("flow-1"); i++) await new Promise((r) => setTimeout(r, 5));
  assert.equal(flows.has("flow-1"), true, "the flow was never registered");
}

test("the window is opened for the flow, and its review says what is approved, as whom, for whom", async () => {
  const s = setup();
  await registered(s.flows);
  assert.deepEqual(s.opened, ["flow-1"]);
  const review = await s.flows.step({ flowId: "flow-1", step: "prepare" });
  const { decisionDeadline, ...rest } = review as { decisionDeadline: number };
  assert.deepEqual(rest, {
    kind: "approval-review",
    identity: MEMBER,
    recipient: VTC,
    what: "Approve the extra check this website asked for",
    documentType: "auth/step-up/approve-response/0.8",
    uvMethod: "prfSealedKey",
  });
  assert.equal(typeof decisionDeadline, "number");
  s.flows.abort("flow-1");
  await assert.rejects(s.done);
});

test("the passkey ceremony is bound to the digest of exactly the envelope, and its PRF output is what signs", async () => {
  const s = setup();
  await registered(s.flows);
  const challenge = await s.flows.step({ flowId: "flow-1", step: "grant-digest" });
  const digest = await userVerificationDigest(s.unsigned);
  assert.deepEqual(challenge, { kind: "uv-challenge", challenge: bytesToBase64url(uvChallengeBytes(digest)), vtaDid: VTA });
  const prf = new Uint8Array(32).fill(7);
  const res = await s.flows.step({ flowId: "flow-1", step: "respond", decision: "approve", prfOutputB64u: bytesToBase64url(prf) });
  assert.deepEqual(res, { kind: "done", decision: "approve", status: "ok" });
  const signed = await s.done;
  assert.ok((signed as { proof?: unknown }).proof);
  assert.equal(s.signCalls.length, 1);
  const uv = s.signCalls[0] as { payloadDigest: string; prfOutput: Uint8Array };
  assert.equal(uv.payloadDigest, digest);
  assert.deepEqual([...uv.prfOutput], [...prf]);
  assert.equal(s.enrolledKeys.length, 1);
  assert.equal(s.flows.has("flow-1"), false);
});

test("a PIN under six is refused before anything is sent; a wrong one leaves the approval open", async () => {
  let attempt = 0;
  const pins: string[] = [];
  const s = setup({
    uvMethod: async () => "vtaPin",
    sign: async (uv) => {
      pins.push((uv as { pin: string }).pin);
      attempt++;
      if (attempt === 1) {
        throw new VtaClientError("e.server.forbidden", "notSignable", {
          details: { code: "notSignable", details: { reason: "userVerificationInvalid", attemptsRemaining: 4 } },
        });
      }
      return { ...approveResponse(), proof: { type: "DataIntegrityProof", proofPurpose: "authentication" } };
    },
  });
  await registered(s.flows);
  await s.flows.step({ flowId: "flow-1", step: "grant-digest" });
  assert.deepEqual(await s.flows.step({ flowId: "flow-1", step: "respond", decision: "approve", pin: "12345" }), {
    kind: "uv-pin",
    tooShort: true,
  });
  assert.equal(pins.length, 0);
  const wrong = await s.flows.step({ flowId: "flow-1", step: "respond", decision: "approve", pin: "000000" });
  assert.equal(wrong.kind, "uv-pin");
  assert.equal(s.flows.has("flow-1"), true);
  const ok = await s.flows.step({ flowId: "flow-1", step: "respond", decision: "approve", pin: "424242" });
  assert.equal(ok.kind, "done");
  await s.done;
  assert.deepEqual(pins, ["000000", "424242"]);
});

test("a remote approval is refused before anything is sent: the agent takes no item 7a form 2 yet", async () => {
  const s = setup();
  await registered(s.flows);
  const res = await s.flows.step({ flowId: "flow-1", step: "respond", decision: "approve", remote: true });
  assert.equal(res.kind, "failed");
  assert.equal((res as { code: string }).code, SIGN_IN_UV_REMOTE_UNAVAILABLE);
  assert.equal(s.signCalls.length, 0);
  await assert.rejects(s.done, (e: { code?: string }) => e.code === SIGN_IN_UV_REMOTE_UNAVAILABLE);
});

test("a decline, a cancel or a closed window signs nothing and tells the caller the person declined", async () => {
  for (const end of [
    (f: ApprovalUvFlows) => f.step({ flowId: "flow-1", step: "respond", decision: "decline" }),
    (f: ApprovalUvFlows) => f.step({ flowId: "flow-1", step: "cancel" }),
    async (f: ApprovalUvFlows) => f.abort("flow-1"),
  ]) {
    const s = setup();
    await registered(s.flows);
    await end(s.flows);
    await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_DECLINED);
    assert.equal(s.signCalls.length, 0);
    // The flow is gone: a late step is out of order.
    assert.equal((await s.flows.step({ flowId: "flow-1", step: "prepare" })).kind, "failed");
  }
});

test("a window that could not be opened rejects the caller, and nothing is signed", async () => {
  const s = setup({ open: async () => false });
  await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_UNAVAILABLE);
  assert.equal(s.signCalls.length, 0);
  const t = setup({ open: async () => Promise.reject(new Error("no background")) });
  await assert.rejects(t.done, (e: { code?: string }) => e.code === APPROVAL_UV_UNAVAILABLE);
});

test("a reply that is not the envelope sent is refused, and the caller rejected", async () => {
  const s = setup({
    sign: async () => ({ ...approveResponse(), payload: { decision: "approved", subject: "did:key:z6MkOther" }, proof: {} }),
  });
  await registered(s.flows);
  await s.flows.step({ flowId: "flow-1", step: "grant-digest" });
  const res = await s.flows.step({
    flowId: "flow-1",
    step: "respond",
    decision: "approve",
    prfOutputB64u: bytesToBase64url(new Uint8Array(32)),
  });
  assert.equal(res.kind, "failed");
  await assert.rejects(s.done);
});

test("a browser that approves only with a phone is told why and what to do, and nothing is signed", async () => {
  const s = setup({ uvMethod: async () => "remoteApprover" });
  await registered(s.flows);
  const res = await s.flows.step({ flowId: "flow-1", step: "prepare" });
  assert.deepEqual(res, { kind: "failed", code: APPROVAL_UV_REMOTE_ONLY, message: APPROVAL_UV_REMOTE_ONLY_MESSAGE });
  // The copy names only what the wallet offers: the options page's
  // "Sign-in approval" section and its "Switch to PIN".
  assert.match(APPROVAL_UV_REMOTE_ONLY_MESSAGE, /“Sign-in approval”/);
  assert.match(APPROVAL_UV_REMOTE_ONLY_MESSAGE, /“Switch to PIN”/);
  const settings = readFileSync(new URL("../src/sign-in-approval-settings.tsx", import.meta.url), "utf8");
  assert.match(settings, />Sign-in approval</);
  assert.match(settings, /"Switch to PIN"/);
  await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_REMOTE_ONLY);
  assert.equal(s.signCalls.length, 0);
});

test("the deadline is the envelope's expiresAt: past it the flow ends, the caller is rejected, nothing is signed", async () => {
  const c = fakeClock();
  const envelope = { ...approveResponse(), expiresAt: new Date(c.clock.now() + 60_000).toISOString() };
  const s = setup({ clock: c.clock, envelope });
  await registered(s.flows);
  const review = (await s.flows.step({ flowId: "flow-1", step: "prepare" })) as { decisionDeadline: number };
  assert.equal(review.decisionDeadline, c.clock.now() + 60_000);
  c.advance(60_000);
  await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_EXPIRED);
  assert.equal(s.flows.has("flow-1"), false);
  assert.equal(s.signCalls.length, 0);
});

test("with no expiresAt the flow waits at most the fixed cap", async () => {
  const c = fakeClock();
  const s = setup({ clock: c.clock });
  await registered(s.flows);
  const review = (await s.flows.step({ flowId: "flow-1", step: "prepare" })) as { decisionDeadline: number };
  assert.equal(review.decisionDeadline, c.clock.now() + APPROVAL_UV_MAX_WAIT_MS);
  c.advance(APPROVAL_UV_MAX_WAIT_MS - 1);
  assert.equal(s.flows.has("flow-1"), true);
  c.advance(1);
  await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_EXPIRED);
});

test("a confirmation that arrives after the deadline is refused; an approval already lapsed is never shown", async () => {
  // A clock whose timers never fire: only the respond-time check stands.
  let t = Date.parse("2026-12-25T00:00:00Z");
  const still: ApprovalUvClock = { now: () => t, setTimeout: () => 0, clearTimeout: () => {} };
  const envelope = { ...approveResponse(), expiresAt: new Date(t + 10_000).toISOString() };
  const s = setup({ clock: still, envelope });
  await registered(s.flows);
  await s.flows.step({ flowId: "flow-1", step: "grant-digest" });
  t += 10_000;
  const res = await s.flows.step({
    flowId: "flow-1",
    step: "respond",
    decision: "approve",
    prfOutputB64u: bytesToBase64url(new Uint8Array(32)),
  });
  assert.equal((res as { code?: string }).code, APPROVAL_UV_EXPIRED);
  await assert.rejects(s.done, (e: { code?: string }) => e.code === APPROVAL_UV_EXPIRED);
  assert.equal(s.signCalls.length, 0);

  const lapsed = setup({ envelope: { ...approveResponse(), expiresAt: "2020-01-01T00:00:00Z" } });
  await assert.rejects(lapsed.done, (e: { code?: string }) => e.code === APPROVAL_UV_EXPIRED);
  assert.equal(lapsed.opened.length, 0);
});

test("the envelope is copied when the flow starts: a later change by the caller is not what is signed", async () => {
  const s = setup();
  await registered(s.flows);
  (s.unsigned.payload as Record<string, unknown>).decision = "denied";
  const challenge = await s.flows.step({ flowId: "flow-1", step: "grant-digest" });
  const original = { ...approveResponse() };
  assert.deepEqual(challenge, {
    kind: "uv-challenge",
    challenge: bytesToBase64url(uvChallengeBytes(await userVerificationDigest(original))),
    vtaDid: VTA,
  });
  s.flows.abort("flow-1");
  await assert.rejects(s.done);
});

test("signAsEntry is the only place the offscreen document signs as a vault entry", () => {
  const src = readFileSync(new URL("../src/offscreen.ts", import.meta.url), "utf8");
  // No 0.2 signer is called directly: it would send an approval to a door
  // that refuses it.
  assert.doesNotMatch(src, /\bvaultSignTrustTask\(/);
  assert.doesNotMatch(src, /\bvaultTaskSigner\(/);
  // Every vaultSignApproval call is inside signAsEntry.
  const start = src.indexOf("async function signAsEntry(");
  assert.ok(start > 0);
  const end = src.indexOf("\n}\n", start);
  const calls = [...src.matchAll(/\bvaultSignApproval\(/g)].map((m) => m.index!);
  assert.ok(calls.length > 0);
  for (const at of calls) assert.ok(at > start && at < end, `vaultSignApproval( at ${at} is outside signAsEntry`);
  // The 0.4 sender is called only for a sign-in grant 0.5 (its own gate).
  const v04 = [...src.matchAll(/\bvaultSignWithUserVerification\(/g)];
  assert.equal(v04.length, 1);
  assert.match(src.slice(v04[0]!.index! - 1200, v04[0]!.index!), /OOB_OPERATIONAL_TYPES\.grant/);
});
