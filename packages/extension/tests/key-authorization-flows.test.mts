// A console's key authorization (`auth/signing-key/authorize`), approved in the
// sign-in window (`key-authorization-flows.ts`), against a fake agent.
//
// Pinned: the review shows the key's fingerprint (as the phone shows it), the
// identity and the end date; the UV ceremony is bound to the digest of exactly
// the document sent; the agent is asked with the UV approval and nothing is
// signed without one; a decline sends nothing; a wrong PIN or a waiting phone
// leaves the request open; a reply that is not the document sent is refused;
// a malformed or misaddressed document never reaches the review.

import { test } from "node:test";
import assert from "node:assert/strict";

import { bytesToBase64url, uvChallengeBytes } from "@openvtc/pnm-core";
import { grantDigest, type OobDocument } from "@openvtc/pnm-core/vtc";

import {
  KeyAuthorizationFlows,
  KEY_AUTHORIZATION_INVALID,
  KEY_AUTHORIZATION_REPLY_INVALID,
  keyFingerprint,
  type KeyAuthorizationVta,
} from "../src/key-authorization-flows.ts";
import type { SignInUv } from "../src/sign-in-flows.ts";

const VTA = "did:webvh:QmVta:vta.example.org";
const VTC = "did:webvh:QmVtc:members.example.org";
const MEMBER = "did:webvh:QmAlice:members.example.org:alice";
const KEY = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const ORIGIN = "https://console.example.org";

function envelope(payload: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "urn:uuid:7b1c0d2e-0000-4000-8000-000000000001",
    type: "https://trusttasks.org/spec/auth/signing-key/authorize/0.1",
    recipient: VTC,
    issuedAt: "2026-12-04T12:00:00Z",
    expiresAt: "2026-12-04T12:15:00Z",
    payload: {
      signingKeyDid: KEY,
      identityDid: MEMBER,
      scope: "console",
      deviceLabel: "Work laptop",
      expiresAt: "2026-12-11T12:00:00Z",
      ...payload,
    },
  };
}

function fakeVta(sign: (unsigned: Record<string, unknown>, uv: SignInUv) => Promise<unknown>) {
  const calls: Array<{ entryId: string; unsigned: Record<string, unknown>; uv: SignInUv }> = [];
  const enrolled: Uint8Array[] = [];
  const vta: KeyAuthorizationVta = {
    // The entry is asked for by identity and by the community the document
    // names: the agent signs with no entry that targets another.
    entryFor: async (asDid, recipient) => {
      if (asDid !== MEMBER) throw new Error("no such identity");
      if (recipient !== VTC) throw new Error("no entry for that community");
      return "entry-1";
    },
    signKeyAuthorization: async (entryId, unsigned, uv) => {
      calls.push({ entryId, unsigned, uv });
      return sign(unsigned, uv);
    },
    uvMethod: async () => undefined,
    enrolUvKey: async (prf) => void enrolled.push(prf),
    enrolUvMethod: async () => undefined,
    uvApprovers: async () => [],
  };
  return { vta, calls, enrolled };
}

const signsAsSent = async (unsigned: Record<string, unknown>) => ({
  ...unsigned,
  proof: { type: "DataIntegrityProof", proofPurpose: "assertionMethod" },
});

async function prepared(vta: KeyAuthorizationVta, env = envelope()) {
  const flows = new KeyAuthorizationFlows({ vta: () => vta });
  const prep = await flows.step({
    flowId: "f1",
    vtaDid: VTA,
    step: "prepare",
    request: { origin: ORIGIN, asDid: MEMBER, envelope: env },
  });
  return { flows, prep };
}

test("the review names the key as the phone does, the identity, the device and the end", async () => {
  const { vta } = fakeVta(signsAsSent);
  const { prep } = await prepared(vta);
  assert.deepEqual(prep.result, {
    kind: "key-review",
    origin: ORIGIN,
    identity: MEMBER,
    signingKeyDid: KEY,
    keyFingerprint: "EGta 2doK",
    deviceLabel: "Work laptop",
    keyExpiresAt: Date.parse("2026-12-11T12:00:00Z"),
  });
  assert.equal(keyFingerprint(KEY), "EGta 2doK");
});

test("approving with the passkey: bound to the digest of the document sent, signed with the UV approval", async () => {
  const { vta, calls, enrolled } = fakeVta(signsAsSent);
  const { flows } = await prepared(vta);
  const sent = { ...envelope(), issuer: MEMBER };
  const digest = await grantDigest(sent as unknown as OobDocument);

  const ch = await flows.step({ flowId: "f1", vtaDid: VTA, step: "grant-digest" });
  assert.deepEqual(ch.result, {
    kind: "uv-challenge",
    challenge: bytesToBase64url(uvChallengeBytes(digest)),
    vtaDid: VTA,
  });

  const prf = new Uint8Array(32).fill(7);
  const done = await flows.step({
    flowId: "f1",
    vtaDid: VTA,
    step: "respond",
    decision: "approve",
    prfOutputB64u: bytesToBase64url(prf),
  });
  assert.deepEqual(done.result, { kind: "done", decision: "approve", status: "ok" });
  assert.deepEqual(done.signedEnvelope?.payload, sent.payload);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.entryId, "entry-1");
  assert.deepEqual(calls[0]!.unsigned, sent);
  assert.equal(calls[0]!.uv.payloadDigest, digest);
  assert.ok("prfOutput" in calls[0]!.uv);
  assert.equal(enrolled.length, 1);
  // Spent: nothing more is answered for this flow.
  assert.equal(flows.has("f1"), false);
});

test("approving before the digest was asked for signs nothing", async () => {
  const { vta, calls } = fakeVta(signsAsSent);
  const { flows } = await prepared(vta);
  const r = await flows.step({ flowId: "f1", vtaDid: VTA, step: "respond", decision: "approve", remote: true });
  assert.equal(r.result.kind, "failed");
  assert.equal(r.signedEnvelope, undefined);
  assert.equal(calls.length, 0);
});

test("a decline sends nothing to the agent", async () => {
  const { vta, calls } = fakeVta(signsAsSent);
  const { flows } = await prepared(vta);
  const r = await flows.step({ flowId: "f1", vtaDid: VTA, step: "respond", decision: "decline" });
  assert.deepEqual(r.result, { kind: "done", decision: "decline", status: "declined" });
  assert.equal(r.signedEnvelope, undefined);
  assert.equal(calls.length, 0);
});

test("a phone that has not answered leaves the request open; the next ask signs", async () => {
  let answered = false;
  const { vta } = fakeVta(async (unsigned) => {
    if (!answered) {
      answered = true;
      throw { details: { details: { code: "oobUvPending", matchCode: "42", expiresAt: 2000 } } };
    }
    return signsAsSent(unsigned);
  });
  const { flows } = await prepared(vta);
  await flows.step({ flowId: "f1", vtaDid: VTA, step: "grant-digest" });
  const wait = await flows.step({ flowId: "f1", vtaDid: VTA, step: "respond", decision: "approve", remote: true });
  assert.deepEqual(wait.result, { kind: "uv-pending", matchCode: "42", expiresAt: 2_000_000 });
  assert.equal(wait.signedEnvelope, undefined);
  const done = await flows.step({ flowId: "f1", vtaDid: VTA, step: "respond", decision: "approve", remote: true });
  assert.equal(done.result.kind, "done");
  assert.ok(done.signedEnvelope);
});

test("the agent's refusal ends the request with its code", async () => {
  const { vta } = fakeVta(async () => {
    throw { details: { details: { code: "oobUvInvalid" } } };
  });
  const { flows } = await prepared(vta);
  await flows.step({ flowId: "f1", vtaDid: VTA, step: "grant-digest" });
  const r = await flows.step({
    flowId: "f1",
    vtaDid: VTA,
    step: "respond",
    decision: "approve",
    pin: "123456",
  });
  assert.equal(r.result.kind, "failed");
  assert.equal((r.result as { code: string }).code, "oobUvInvalid");
  assert.equal(flows.has("f1"), false);
});

test("a reply that is not the document sent is refused", async () => {
  const { vta } = fakeVta(async (unsigned) => ({
    ...unsigned,
    payload: { ...(unsigned.payload as object), scope: "everything" },
    proof: {},
  }));
  const { flows } = await prepared(vta);
  await flows.step({ flowId: "f1", vtaDid: VTA, step: "grant-digest" });
  const r = await flows.step({ flowId: "f1", vtaDid: VTA, step: "respond", decision: "approve", remote: true });
  assert.equal(r.result.kind, "failed");
  assert.equal((r.result as { code: string }).code, KEY_AUTHORIZATION_REPLY_INVALID);
  assert.equal(r.signedEnvelope, undefined);
});

test("a document that is not a well-formed authorization for this identity never reaches the review", async () => {
  const cases: Array<Record<string, unknown>> = [
    { ...envelope(), type: "https://trusttasks.org/spec/auth/signing-key/enroll/0.2" },
    { ...envelope(), issuer: "did:webvh:QmBob:members.example.org:bob" },
    envelope({ identityDid: "did:webvh:QmBob:members.example.org:bob" }),
    envelope({ signingKeyDid: "did:web:example.org" }),
    envelope({ signingKeyDid: MEMBER }),
    { ...envelope(), proof: {} },
    { ...envelope(), recipient: undefined },
  ];
  for (const env of cases) {
    const { vta, calls } = fakeVta(signsAsSent);
    const { prep } = await prepared(vta, env);
    assert.equal(prep.result.kind, "failed", JSON.stringify(env));
    assert.equal((prep.result as { code: string }).code, KEY_AUTHORIZATION_INVALID);
    assert.equal(calls.length, 0);
  }
});
