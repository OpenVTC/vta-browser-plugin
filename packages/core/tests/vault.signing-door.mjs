// Which door the wallet asks the member's agent to sign a document at, as a
// held identity: the VTA's one signing classification (VTI-KEY-089,
// `vault/sign-trust-task/0.4` item 7a; verifiable-trust-infrastructure
// `operations::signing_classification`). An approving `approve-response` or
// `task-consent/decision` goes to 0.4 with the principal's user verification
// and never to `keys/sign-document`, `keys/derive-and-sign-document` or vault
// 0.1 / 0.2; a type the member signs on their own device goes to no door.

import { test } from "node:test";
import assert from "node:assert/strict";
import { validateAgainstSchema, describeViolations } from "../dist/trust-tasks/validate.js";

import {
  buildUserVerificationDecision,
  userVerificationDigest,
  vaultSignApproval,
  vaultSignTrustTask,
  vaultSignTrustTaskV02Refusal,
  vaultTaskSigner,
  signWithUserVerificationRequest,
  vaultSignWithUserVerification,
} from "../dist/vault/index.js";
import {
  generateSigningIdentity,
  generalSignerRefusal,
  signingClassOf,
  vaultSigningDoor,
  GATED_SIGNING_SLUGS,
  SigningDoorError,
  SIGN_USER_VERIFICATION_REQUIRED,
  SIGN_OWN_DEVICE,
  SIGN_NOT_SIGNABLE,
} from "../dist/index.js";
import { keysDeriveAndSignDocument } from "../dist/admin/index.js";
import { agentSignCard } from "../dist/vtc/index.js";
import { PAYLOAD_SCHEMA as SIGN_TT_0_4 } from "../dist/specs/vault/sign-trust-task/0.4/payload.js";
import { PAYLOAD_SCHEMA as DECISION_0_3 } from "../dist/specs/task-consent/decision/0.3/payload.js";

const SPEC = "https://trusttasks.org/spec/";
const VTA = "did:webvh:QmVta:vta.example.org";
const VTC = "did:webvh:QmVtc:members.example.org";
const MEMBER = "did:webvh:QmAlice:members.example.org:alice";
const holder = { did: "did:key:z6MkHolder" };
const service = { did: VTA };

function recorder(reply) {
  const sent = [];
  return {
    sent,
    send: async (envelope, opts) => {
      sent.push({ envelope, opts });
      return reply(envelope, sent.length);
    },
  };
}

/** A recorder whose every send fails the test: nothing may reach the agent. */
function mustNotSend() {
  return {
    send: async (envelope) => {
      assert.fail(`sent ${envelope.type} to the agent`);
    },
  };
}

function approveResponse(version, decision = "approved") {
  return {
    id: "urn:uuid:1b2c3d4e-0000-4000-8000-000000000001",
    type: `${SPEC}auth/step-up/approve-response/${version}`,
    issuer: MEMBER,
    recipient: VTC,
    issuedAt: "2026-12-25T00:00:00Z",
    payload: { subject: MEMBER, sessionId: "s1", challenge: "c1", decision },
  };
}

function decisionDoc(version, decision = "approve") {
  return {
    id: "urn:uuid:1b2c3d4e-0000-4000-8000-000000000002",
    type: `${SPEC}task-consent/decision/${version}`,
    issuer: MEMBER,
    recipient: VTC,
    issuedAt: "2026-12-25T00:00:00Z",
    payload: { challenge: "c", payloadDigest: "zQm", decision },
  };
}

const OWN_DEVICE_TYPES = [
  "auth/step-up/approver/attest/0.1",
  "consent/decision/0.1",
  "confirm/response/0.1",
  "git-ns/right/ratify/0.1",
  "hcp/entries/confirm/0.1",
  "hcp/grants/elect/0.1",
];

const APPROVALS = [
  approveResponse("0.7"),
  approveResponse("0.8"),
  decisionDoc("0.2"),
  decisionDoc("0.3"),
];

test("the gated rows are the VTA's: two user-verified, three wallet sign-in, six own-device", () => {
  const byKind = {};
  for (const [slug, cls] of Object.entries(GATED_SIGNING_SLUGS)) {
    const k = cls.kind === "memberOnly" ? cls.gate : cls.kind;
    (byKind[k] ??= []).push(slug);
  }
  assert.deepEqual(byKind.userVerified.sort(), ["auth/step-up/approve-response", "task-consent/decision"]);
  assert.deepEqual(byKind.walletSignIn.sort(), ["auth/oob/grant", "auth/oob/identify", "auth/signing-key/authorize"]);
  assert.deepEqual(byKind.ownDevice.sort(), OWN_DEVICE_TYPES.map((t) => t.replace(/\/\d+\.\d+$/, "")).sort());
  // Matched by slug in every version, with or without a fragment, any authority.
  assert.equal(signingClassOf(`${SPEC}task-consent/decision/0.9#response`).kind, "userVerified");
  assert.equal(signingClassOf("https://registry.example/spec/consent/decision/0.1").kind, "memberOnly");
  assert.equal(signingClassOf(`${SPEC}vtc/join-requests/decide/0.1`).kind, "free");
  assert.equal(signingClassOf(["VerifiableCredential"]).kind, "free");
});

test("an approving approve-response or decision goes to 0.4 with user verification, in every version", () => {
  for (const doc of APPROVALS) {
    assert.deepEqual(vaultSigningDoor(doc), { door: "0.4", userVerification: true }, doc.type);
  }
  // A value that is not exactly the declining one approves (fails closed).
  assert.deepEqual(vaultSigningDoor(approveResponse("0.7", "Denied")), { door: "0.4", userVerification: true });
  assert.deepEqual(vaultSigningDoor({ ...decisionDoc("0.2"), payload: {} }), { door: "0.4", userVerification: true });
});

test("a declining one stays on 0.2 when signed for assertionMethod, and goes to 0.4 without user verification otherwise", () => {
  assert.deepEqual(vaultSigningDoor(approveResponse("0.7", "denied")), { door: "0.2" });
  assert.deepEqual(vaultSigningDoor(decisionDoc("0.2", "deny")), { door: "0.2" });
  assert.deepEqual(vaultSigningDoor(approveResponse("0.8", "denied")), { door: "0.4", userVerification: false });
  assert.deepEqual(vaultSigningDoor(decisionDoc("0.3", "deny")), { door: "0.4", userVerification: false });
});

test("own-device types, gated slugs off the registry's request spelling, and an unparsable registry type go to no door", () => {
  for (const t of OWN_DEVICE_TYPES) {
    const door = vaultSigningDoor({ type: `${SPEC}${t}`, payload: {} });
    assert.equal(door.door, "refused", t);
    assert.equal(door.code, SIGN_OWN_DEVICE, t);
  }
  for (const type of [
    `${SPEC}auth/step-up/approve-response/0.7#response`,
    "https://registry.example/spec/task-consent/decision/0.2",
    "HTTPS://TRUSTTASKS.ORG/spec/auth/step-up/approve-response/0.7",
  ]) {
    const door = vaultSigningDoor({ type, payload: { decision: "denied" } });
    assert.equal(door.door, "refused", type);
    assert.equal(door.code, SIGN_NOT_SIGNABLE, type);
  }
  assert.equal(vaultSigningDoor({ type: "https://trusttasks.org/not-a-task" }).code, SIGN_NOT_SIGNABLE);
  // Free types and non-Trust-Task documents stay on 0.2.
  assert.deepEqual(vaultSigningDoor({ type: `${SPEC}vtc/join-requests/submit/0.1`, payload: {} }), { door: "0.2" });
  assert.deepEqual(vaultSigningDoor({ type: `${SPEC}auth/oob/identify/0.2`, payload: {} }), { door: "0.2" });
  assert.deepEqual(vaultSigningDoor({ "@type": "Card" }), { door: "0.2" });
});

test("vault/sign-trust-task 0.2 never sends an approving approval or an own-device type", async () => {
  for (const doc of [...APPROVALS, approveResponse("0.8", "denied"), decisionDoc("0.3", "deny")]) {
    assert.ok(vaultSignTrustTaskV02Refusal(doc), doc.type);
    await assert.rejects(
      vaultSignTrustTask(mustNotSend(), { holder, service, entryId: "e1", unsignedEnvelope: doc }),
      (e) => e instanceof SigningDoorError && e.code === SIGN_USER_VERIFICATION_REQUIRED,
      doc.type,
    );
  }
  for (const t of OWN_DEVICE_TYPES) {
    await assert.rejects(
      vaultSignTrustTask(mustNotSend(), { holder, service, entryId: "e1", unsignedEnvelope: { type: `${SPEC}${t}`, payload: {} } }),
      (e) => e instanceof SigningDoorError && e.code === SIGN_OWN_DEVICE,
      t,
    );
  }
  // A persona's TaskSigner (vault 0.2) refuses too, before sending.
  const signer = vaultTaskSigner({ session: mustNotSend(), holder, service, entryId: "e1", did: MEMBER });
  await assert.rejects(signer.sign(approveResponse("0.8")), (e) => e instanceof SigningDoorError);

  // What 0.2 still signs: a declining 0.7 / 0.2, and free types.
  const ch = recorder((env) => ({ signedEnvelope: { ...env.payload.unsignedEnvelope, proof: { proofPurpose: "assertionMethod" } } }));
  await vaultSignTrustTask(ch, { holder, service, entryId: "e1", unsignedEnvelope: approveResponse("0.7", "denied") });
  await vaultSignTrustTask(ch, { holder, service, entryId: "e1", unsignedEnvelope: decisionDoc("0.2", "deny") });
  assert.deepEqual(ch.sent.map((s) => s.envelope.type), [`${SPEC}vault/sign-trust-task/0.2`, `${SPEC}vault/sign-trust-task/0.2`]);
});

test("vaultSignApproval: an approving approval is sent as 0.4 carrying item 7a's decision over exactly that envelope", async () => {
  for (const doc of APPROVALS) {
    const signer = generateSigningIdentity();
    const payloadDigest = await userVerificationDigest(doc);
    const uv = await buildUserVerificationDecision({ signer, vtaDid: VTA, payloadDigest });
    assert.equal(validateAgainstSchema(DECISION_0_3, uv.payload).valid, true);
    const ch = recorder((env) => ({ signedEnvelope: { ...env.payload.unsignedEnvelope, proof: { proofPurpose: "authentication" } } }));
    const signed = await vaultSignApproval(ch, { holder, service, entryId: "e1", unsignedEnvelope: doc, userVerification: uv });
    assert.ok(signed.proof);
    assert.equal(ch.sent.length, 1);
    const [{ envelope, opts }] = ch.sent;
    assert.equal(envelope.type, `${SPEC}vault/sign-trust-task/0.4`, doc.type);
    assert.equal(opts.expectedResponseType, `${SPEC}vault/sign-trust-task/0.4#response`);
    assert.match(envelope.idempotencyKey, /^urn:uuid:/);
    assert.deepEqual(envelope.payload, { entryId: "e1", unsignedEnvelope: doc, userVerification: uv });
    const r = validateAgainstSchema(SIGN_TT_0_4, envelope.payload);
    assert.equal(r.valid, true, r.valid ? "" : describeViolations(r.violations));
    // The decision is the VTA's item 7a form 1: to the VTA, approve, bound to the envelope.
    assert.equal(uv.type, `${SPEC}task-consent/decision/0.3`);
    assert.equal(uv.recipient, VTA);
    assert.equal(uv.payload.decision, "approve");
    assert.equal(uv.payload.challenge, payloadDigest);
    assert.equal(uv.payload.payloadDigest, payloadDigest);
    assert.ok(uv.proof);
  }
});

test("vaultSignApproval refuses an approving approval with no user verification, and an own-device type, before sending", async () => {
  for (const doc of APPROVALS) {
    await assert.rejects(
      vaultSignApproval(mustNotSend(), { holder, service, entryId: "e1", unsignedEnvelope: doc }),
      (e) => e instanceof SigningDoorError && e.code === SIGN_USER_VERIFICATION_REQUIRED,
      doc.type,
    );
    // The lower-level 0.4 sender holds the same line.
    await assert.rejects(
      vaultSignWithUserVerification(mustNotSend(), {
        holder,
        service,
        request: signWithUserVerificationRequest({ entryId: "e1", unsignedEnvelope: doc }),
        what: "x",
      }),
      (e) => e instanceof SigningDoorError && e.code === SIGN_USER_VERIFICATION_REQUIRED,
    );
  }
  await assert.rejects(
    vaultSignApproval(mustNotSend(), { holder, service, entryId: "e1", unsignedEnvelope: { type: `${SPEC}consent/decision/0.1`, payload: {} } }),
    (e) => e instanceof SigningDoorError && e.code === SIGN_OWN_DEVICE,
  );
});

test("vaultSignApproval sends a declining approval to the door that signs it, without user verification", async () => {
  const ch = recorder((env) => ({ signedEnvelope: { ...env.payload.unsignedEnvelope, proof: {} } }));
  const uv = { type: `${SPEC}task-consent/decision/0.3`, payload: {} };
  await vaultSignApproval(ch, { holder, service, entryId: "e1", unsignedEnvelope: approveResponse("0.7", "denied"), userVerification: uv });
  await vaultSignApproval(ch, { holder, service, entryId: "e1", unsignedEnvelope: approveResponse("0.8", "denied"), userVerification: uv });
  await vaultSignApproval(ch, { holder, service, entryId: "e1", unsignedEnvelope: decisionDoc("0.3", "deny") });
  assert.deepEqual(
    ch.sent.map((s) => s.envelope.type),
    [`${SPEC}vault/sign-trust-task/0.2`, `${SPEC}vault/sign-trust-task/0.4`, `${SPEC}vault/sign-trust-task/0.4`],
  );
  // A decline never carries one, even when handed one.
  assert.equal(ch.sent[1].envelope.payload.userVerification, undefined);
  assert.equal(ch.sent[2].envelope.payload.userVerification, undefined);
});

test("keys/sign-document and keys/derive-and-sign-document are never asked to sign a gated type", async () => {
  for (const doc of [...APPROVALS, approveResponse("0.7", "denied"), { type: `${SPEC}auth/oob/grant/0.5` }]) {
    assert.ok(generalSignerRefusal(doc), doc.type);
    await assert.rejects(
      keysDeriveAndSignDocument(mustNotSend(), { holder, service, keyType: "ed25519", derivationPath: "m/26'/9'/0'", document: doc }),
      (e) => e instanceof SigningDoorError,
      doc.type,
    );
  }
  for (const t of OWN_DEVICE_TYPES) {
    assert.equal(generalSignerRefusal({ type: `${SPEC}${t}` }).code, SIGN_OWN_DEVICE);
  }
  // A credential's array `type`, a card's `@type` and a free task are not refused.
  assert.equal(generalSignerRefusal({ type: ["VerifiableCredential"] }), null);
  assert.equal(generalSignerRefusal({ "@type": "Card" }), null);
  assert.equal(generalSignerRefusal({ type: `${SPEC}vtc/members/list/0.2` }), null);
  // The directory card helper refuses a gated type before sending.
  await assert.rejects(
    agentSignCard(mustNotSend(), { holder, service }, "k1", approveResponse("0.7"), MEMBER),
    (e) => e instanceof SigningDoorError,
  );
});

test("every SPEC §6.1 authority form is read as the VTA's TypeUri reads it", () => {
  // Path-form prefixes, DID URLs and the URN form name the slug too: a gated
  // slug under any of them is gated, and is not the registry's own request.
  for (const type of [
    "https://x.example/tt/spec/task-consent/decision/0.2",
    "did:example:a/spec/task-consent/decision/0.2",
    "did:web:tasks.example.com:x/spec/auth/step-up/approve-response/0.7",
    "urn:x:y:spec:task-consent:decision:0.2",
    "urn:x:y:sub:spec:auth:step-up:approve-response:0.8",
    "tag:example.com,2026:tasks/spec/task-consent/decision/0.2",
  ]) {
    assert.equal(signingClassOf(type).kind, "userVerified", type);
    const door = vaultSigningDoor({ type, payload: { decision: "approve" } });
    assert.equal(door.door, "refused", type);
    assert.equal(door.code, SIGN_NOT_SIGNABLE, type);
    assert.equal(generalSignerRefusal({ type }).code, SIGN_USER_VERIFICATION_REQUIRED, type);
  }
  for (const type of ["urn:x:y:spec:consent:decision:0.1", "did:example:a/spec/hcp/grants/elect/0.1"]) {
    assert.equal(vaultSigningDoor({ type }).code, SIGN_OWN_DEVICE, type);
  }
  // `#request` is the registry's request; `#response` is not.
  assert.deepEqual(vaultSigningDoor({ ...decisionDoc("0.2"), type: `${SPEC}task-consent/decision/0.2#request` }), {
    door: "0.4",
    userVerification: true,
  });
  // Not Type URIs, as the VTA's grammar says: a leading-zero version, an
  // uppercase slug, `http`, an unknown fragment. Off the registry they are not
  // Trust Tasks (free); naming the registry they are refused.
  for (const type of [
    "https://x.example/spec/task-consent/decision/00.2",
    "https://x.example/spec/task-consent/decision/0.02",
    "https://x.example/spec/Task-Consent/decision/0.2",
    "urn:x:y:spec:Task-consent:decision:0.2",
    "http://x.example/spec/task-consent/decision/0.2",
  ]) {
    assert.equal(signingClassOf(type).kind, "free", type);
    assert.deepEqual(vaultSigningDoor({ type }), { door: "0.2" }, type);
    assert.equal(generalSignerRefusal({ type }), null, type);
  }
  for (const type of [
    `${SPEC}task-consent/decision/00.2`,
    `${SPEC}task-consent/decision/0.02`,
    `${SPEC}Task-Consent/decision/0.2`,
    `${SPEC}task-consent/decision/0.2#cancel`,
  ]) {
    assert.equal(vaultSigningDoor({ type }).code, SIGN_NOT_SIGNABLE, type);
    assert.equal(generalSignerRefusal({ type }).code, SIGN_NOT_SIGNABLE, type);
  }
});
