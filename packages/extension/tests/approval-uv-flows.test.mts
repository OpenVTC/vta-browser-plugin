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

import {
  ApprovalUvFlows,
  APPROVAL_UV_DECLINED,
  APPROVAL_UV_UNAVAILABLE,
  approvalWhat,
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

function setup(opts: {
  sign?: (uv: SignInUv) => Promise<unknown>;
  open?: (flowId: string) => Promise<boolean>;
  uvMethod?: ApprovalUvDeps["uvMethod"];
} = {}) {
  const unsigned = approveResponse();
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
  const flows = new ApprovalUvFlows(() => "flow-1");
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
  assert.deepEqual(review, {
    kind: "approval-review",
    identity: MEMBER,
    recipient: VTC,
    what: "Approve the extra check this website asked for",
    documentType: "auth/step-up/approve-response/0.8",
    uvMethod: "prfSealedKey",
  });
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
