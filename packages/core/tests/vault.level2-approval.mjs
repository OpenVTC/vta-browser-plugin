// Signing in as an identity at key assurance level 2 or 3: the operational
// `auth/oob` exchange (claim 0.4, prove 0.6, identify 0.2, respond 0.5, grant
// 0.5), `vault/sign-trust-task/0.4` with item 7a's user verification
// (`task-consent/decision/0.3`), the purpose each document is signed for, and
// how the level is read from a DID document.
//
// The contract is the VTA's (verifiable-trust-infrastructure #3464, #3467:
// `operations::vault::user_verification`, `operations::uv_pin`,
// `vta_sdk::trust_task_proof::purpose`, `key_assurance::approver`) and
// dtgwg-trust-tasks-tf #1652.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, hkdfSync, verify } from "node:crypto";
import { validateAgainstSchema, describeViolations } from "../dist/trust-tasks/validate.js";

import {
  buildUserVerificationDecision,
  userVerificationDigest,
  signWithUserVerificationRequest,
  vaultSignWithUserVerification,
  vaultSignRefusal,
  decisionPinMessage,
  decisionPinProof,
  derivePinKey,
  meetsPinMinimum,
  USER_VERIFICATION_LIFETIME_MS,
  SIGN_WITH_UV_IN_FLIGHT_WAITS,
  SIGN_WITH_UV_ATTEMPTS,
  UV_REFUSAL_INVALID,
  UV_REFUSAL_LOCKED,
} from "../dist/vault/index.js";
import {
  generateSigningIdentity,
  verifyTrustTaskProof,
  proofPurposeForDocumentType,
  separatesKeysByRole,
  VtaClientError,
  parseTrustTaskReply,
} from "../dist/index.js";
import {
  newApproverKey,
  buildClaim,
  buildIdentify,
  buildProve,
  buildGrant,
  buildRespond,
  grantDigest,
  contextDigest,
  oobExchangeFor,
  oobReplyPurpose,
  OOB_TYPES,
  OOB_OPERATIONAL_TYPES,
} from "../dist/vtc/index.js";
import { PAYLOAD_SCHEMA as GRANT_0_5 } from "../dist/specs/auth/oob/grant/0.5/payload.js";
import { PAYLOAD_SCHEMA as RESPOND_0_5 } from "../dist/specs/auth/oob/respond/0.5/payload.js";
import { PAYLOAD_SCHEMA as CLAIM_0_4 } from "../dist/specs/auth/oob/claim/0.4/payload.js";
import { PAYLOAD_SCHEMA as IDENTIFY_0_2 } from "../dist/specs/auth/oob/identify/0.2/payload.js";
import { PAYLOAD_SCHEMA as PROVE_0_6 } from "../dist/specs/auth/oob/prove/0.6/payload.js";
import { PAYLOAD_SCHEMA as DECISION_0_3 } from "../dist/specs/task-consent/decision/0.3/payload.js";
import { PAYLOAD_SCHEMA as SIGN_TT_0_4 } from "../dist/specs/vault/sign-trust-task/0.4/payload.js";

const VTA = "did:webvh:QmVta:vta.example.org";
const VTC = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisPviUx:members.example.org";
const MEMBER = "did:webvh:QmAlice:members.example.org:alice";
const REQ = "Hk2pQ9xV4mT7rW1sZ8yN3A";
const holder = { did: "did:key:z6MkHolder" };
const service = { did: VTA };
const SPEC = "https://trusttasks.org/spec/";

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

function assertValid(schema, payload, what) {
  const r = validateAgainstSchema(schema, payload);
  assert.equal(r.valid, true, r.valid ? "" : `${what}: ${describeViolations(r.violations)}`);
}

async function sampleGrant(exchange) {
  return buildGrant(
    MEMBER,
    VTC,
    {
      requestId: REQ,
      decision: "approve",
      sessionKey: newApproverKey().did,
      approverKey: newApproverKey().did,
      origin: "https://members.example.org",
      contextDigest: await contextDigest({ x: 1 }),
      sessionEndsAt: new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    },
    exchange,
  );
}

// ── The digest: a fixed vector computed by the VTA's own construction ─────
//
// Generated with `serde_json_canonicalizer` 0.4.1 (the VTA's), `sha2` and
// `multibase` 0.9 base58btc over the sha2-256 multihash — exactly
// `user_verification::envelope_digest` then `sha256_digest_multibase` — run
// over the JSON below. Non-ASCII text, unsorted keys and JCS number forms are
// all in it.

const VECTOR_ENVELOPE = JSON.parse(String.raw`{"type":"https://trusttasks.org/spec/auth/oob/grant/0.5","id":"urn:uuid:4f6b1c2e-9a7d-4e3b-8c21-5d0f6a7b8c9d","issuer":"did:webvh:QmAlice:members.example.org:alice","recipient":"did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisPviUx:members.example.org","issuedAt":"2026-12-22T01:02:03.456Z","payload":{"requestId":"Hk2pQ9xV4mT7rW1sZ8yN3A","decision":"approve","purpose":"login","sessionKey":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","approverKey":"did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG","origin":"https://members.example.org","contextDigest":"zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR","sessionEndsAt":"2026-12-22T02:02:03Z","signingScope":["vtc/directory","vtc/rooms"],"note":"café ✓ \u00e9 1e21 0.1"}}`);
const VECTOR_ENVELOPE_DIGEST = "zQmda4iKfaZcPNPQE47PmHnRtCT24NH97GDEuguseR5RALW";
const VECTOR_NUMBERS = JSON.parse(String.raw`{"z":"last","a":{"count":3,"ratio":0.5,"big":1e21,"neg":-7,"nested":{"b":true,"a":null}},"é":"\u20ac"}`);
const VECTOR_NUMBERS_DIGEST = "zQmfXAzN9pkBT7sPnC5oUs2tPydeogRptCTXuidqK74dTEW";

test("the user-verification digest is the VTA's envelope_digest, byte for byte (fixed vectors from the Rust)", async () => {
  assert.equal(await userVerificationDigest(VECTOR_ENVELOPE), VECTOR_ENVELOPE_DIGEST);
  assert.equal(await userVerificationDigest(VECTOR_NUMBERS), VECTOR_NUMBERS_DIGEST);
  // The grant digest the passkey ceremony binds is the same value for a grant.
  assert.equal(await grantDigest(VECTOR_ENVELOPE), VECTOR_ENVELOPE_DIGEST);
});

// ── Which purpose each document is signed for ────────────────────────────

test("approval documents are signed by version: the VTA's ASSERTION_METHOD_VERSIONS, later ones for authentication", () => {
  const p = (s) => proofPurposeForDocumentType(SPEC + s);
  for (const s of ["auth/oob/grant/0.3", "auth/oob/grant/0.4", "auth/step-up/approve-response/0.7", "task-consent/decision/0.2", "confirm/response/0.1"]) {
    assert.equal(p(s), "assertionMethod", s);
  }
  for (const s of ["auth/oob/grant/0.5", "auth/step-up/approve-response/0.8", "task-consent/decision/0.3", "auth/oob/identify/0.2", "auth/oob/grant/0.5#response"]) {
    assert.equal(p(s), "authentication", s);
  }
});

// ── How the level is read ────────────────────────────────────────────────

test("an identity separates its keys by role when it binds keyRoles beyond authenticator, or declares level 2 or 3", () => {
  assert.equal(separatesKeysByRole({ id: MEMBER }), false, "nothing declared: level 1");
  assert.equal(separatesKeysByRole({ keyAssurance: { level: 1 } }), false);
  assert.equal(separatesKeysByRole({ keyRoles: { authenticator: ["#passkey"] } }), false, "a persona DID (VTI-KEY-191)");
  assert.equal(separatesKeysByRole({ keyAssurance: { level: 2 } }), true);
  assert.equal(separatesKeysByRole({ keyAssurance: { level: 3, recoveryCommitment: "z" } }), true);
  assert.equal(separatesKeysByRole({ keyRoles: { operational: ["#op"], attestation: ["#att"] } }), true, "roles without a declaration");
  // Malformed is judged by role, never read as level 1 (VTI-KEY-101).
  assert.equal(separatesKeysByRole({ keyAssurance: { level: "2" } }), true);
  assert.equal(separatesKeysByRole({ keyAssurance: [] }), true);
  assert.equal(separatesKeysByRole({ keyRoles: ["operational"] }), true);
  assert.equal(oobExchangeFor(false), "attested");
  assert.equal(oobExchangeFor(true), "operational");
});

// ── The operational exchange ──────────────────────────────────────────────

test("the operational exchange: claim 0.4, prove 0.6 carrying identify 0.2, respond 0.5 carrying grant 0.5 with purpose login", async () => {
  const kA = newApproverKey();
  const claim = buildClaim(kA, VTC, REQ, "operational");
  assert.equal(claim.type, `${SPEC}auth/oob/claim/0.4`);
  assertValid(CLAIM_0_4, claim.payload, "claim 0.4");
  const identify = buildIdentify(MEMBER, VTC, { requestId: REQ, approverKey: kA.did, enteredNumber: "47" }, "operational");
  assert.equal(identify.type, `${SPEC}auth/oob/identify/0.2`);
  assertValid(IDENTIFY_0_2, identify.payload, "identify 0.2");
  const prove = buildProve(kA, VTC, { ...identify, proof: {} }, REQ, "operational");
  assert.equal(prove.type, `${SPEC}auth/oob/prove/0.6`);
  assertValid(PROVE_0_6, prove.payload, "prove 0.6");
  const grant = await sampleGrant("operational");
  assert.equal(grant.type, `${SPEC}auth/oob/grant/0.5`);
  assert.equal(grant.payload.purpose, "login");
  assertValid(GRANT_0_5, grant.payload, "grant 0.5");
  assertValid(GRANT_0_5, { ...grant.payload, decision: "decline" }, "grant 0.5 decline");
  const respond = buildRespond(kA, VTC, { ...grant, proof: {} }, REQ, "operational");
  assert.equal(respond.type, `${SPEC}auth/oob/respond/0.5`);
  assertValid(RESPOND_0_5, respond.payload, "respond 0.5");
  assert.equal(oobReplyPurpose("operational"), "authentication");

  // Level 1 is unchanged: the attested exchange, grant 0.3 with no purpose.
  const g3 = await sampleGrant();
  assert.equal(g3.type, OOB_TYPES.grant);
  assert.equal("purpose" in g3.payload, false);
  assert.equal(buildClaim(kA, VTC, REQ).type, OOB_TYPES.claim);
  assert.equal(oobReplyPurpose("attested"), "assertionMethod");
  assert.equal(OOB_OPERATIONAL_TYPES.cancel, OOB_TYPES.cancel, "cancel 0.1 belongs to both");
});

// ── Item 7a form 1: the user-verification decision ───────────────────────

test("the UV-key decision: task-consent/decision/0.3 to the VTA, fresh, approve, challenge = payloadDigest = D, signed for authentication", async () => {
  const uvKey = generateSigningIdentity();
  const grant = await sampleGrant("operational");
  const D = await userVerificationDigest(grant);
  const now = Date.now();
  const decision = await buildUserVerificationDecision({ signer: uvKey, vtaDid: VTA, payloadDigest: D, now });
  assert.equal(decision.type, `${SPEC}task-consent/decision/0.3`);
  assert.equal(decision.issuer, uvKey.did);
  assert.equal(decision.recipient, VTA);
  assert.equal(Date.parse(decision.issuedAt), now);
  assert.equal(Date.parse(decision.expiresAt), now + USER_VERIFICATION_LIFETIME_MS);
  assert.ok(USER_VERIFICATION_LIFETIME_MS <= 300_000, "no longer than the VTA's acceptance window");
  assert.deepEqual(decision.payload, { challenge: D, payloadDigest: D, decision: "approve" });
  assertValid(DECISION_0_3, decision.payload, "decision 0.3");
  assert.equal(typeof decision.id, "string");
  const v = await verifyTrustTaskProof(decision, { expectedProofPurpose: "authentication" });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.signer, uvKey.did);
});

// The PIN seed for K: HKDF-SHA256(K, info), as the VTA's `pin_signing_key`.
function pinPublicKey(K) {
  const seed = Buffer.from(hkdfSync("sha256", K, Buffer.alloc(0), "org.openvtc.uv-pin/v2/ed25519", 32));
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  return createPublicKey(createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }));
}

test("the PIN decision: the device's key signs, evidence pin = the PIN seed's signature over the decision/0.3 PIN message", async () => {
  // The message is the VTA's `decision_pin_message`, byte for byte.
  assert.equal(
    decisionPinMessage("did:web:vta.example", "zC", "zD"),
    "task-consent/decision/0.3/pin|did:web:vta.example|zC|zD",
  );
  const K = new Uint8Array(32).fill(3);
  const D = await userVerificationDigest(await sampleGrant("operational"));
  const proof = await decisionPinProof(K, VTA, D, D);
  const message = `task-consent/decision/0.3/pin|${VTA}|${D}|${D}`;
  assert.ok(verify(null, Buffer.from(message), pinPublicKey(K), Buffer.from(proof, "base64url")), "checks with the verifier alone");
  assert.ok(!verify(null, Buffer.from(`org.openvtc.uv-pin/v2|${D}`), pinPublicKey(K), Buffer.from(proof, "base64url")), "not the 0.2-path message");

  const device = generateSigningIdentity();
  const decision = await buildUserVerificationDecision({
    signer: device,
    vtaDid: VTA,
    payloadDigest: D,
    evidence: { kind: "pin", proof },
  });
  assert.deepEqual(decision.payload.evidence, { kind: "pin", proof });
  assertValid(DECISION_0_3, decision.payload, "decision 0.3 with pin");
  const v = await verifyTrustTaskProof(decision, { expectedProofPurpose: "authentication" });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.signer, device.did);
});

test("the six-character floor (decision/0.3 producer item 4) is counted in NFC code points, and not imposed on deriving K", async () => {
  assert.equal(meetsPinMinimum("12345"), false);
  assert.equal(meetsPinMinimum("123456"), true);
  assert.equal(meetsPinMinimum("e\u0301e\u0301e\u0301"), false, "counted in NFC code points: three é");
  assert.equal(meetsPinMinimum("\u{1F600}".repeat(6)), true, "six code points, twelve UTF-16 units");
  assert.equal(meetsPinMinimum(123456), false);
  // The floor is the 0.4 path's to apply (`pinUserVerification`, the sign-in
  // flow); K for a PIN set before it still derives, so the earlier path and
  // a PIN change keep working for it.
  assert.equal((await derivePinKey("1234", new Uint8Array(16), 1000)).length, 32);
});

// ── vault/sign-trust-task/0.4 ─────────────────────────────────────────────

test("vault/sign-trust-task/0.4: {entryId, unsignedEnvelope, userVerification} with a top-level idempotencyKey", async () => {
  const grant = await sampleGrant("operational");
  const uv = await buildUserVerificationDecision({
    signer: generateSigningIdentity(),
    vtaDid: VTA,
    payloadDigest: await userVerificationDigest(grant),
  });
  const request = signWithUserVerificationRequest({ entryId: "e1", unsignedEnvelope: grant, userVerification: uv });
  assertValid(SIGN_TT_0_4, request.payload, "sign-trust-task 0.4");
  const ch = recorder(() => ({ signedEnvelope: { ...grant, proof: { proofPurpose: "authentication" } } }));
  const signed = await vaultSignWithUserVerification(ch, { holder, service, request, what: "grant" });
  assert.equal(signed.proof.proofPurpose, "authentication");
  const [{ envelope, opts }] = ch.sent;
  assert.equal(envelope.type, `${SPEC}vault/sign-trust-task/0.4`);
  assert.equal(envelope.issuer, holder.did);
  assert.equal(envelope.recipient, VTA);
  assert.deepEqual(envelope.payload, { entryId: "e1", unsignedEnvelope: grant, userVerification: uv });
  assert.match(envelope.idempotencyKey, /^urn:uuid:/);
  assert.equal(opts.expectedResponseType, `${SPEC}vault/sign-trust-task/0.4#response`);

  // A decline carries no user verification.
  const decline = signWithUserVerificationRequest({ entryId: "e1", unsignedEnvelope: { ...grant, payload: { ...grant.payload, decision: "decline" } } });
  assert.deepEqual(Object.keys(decline.payload).sort(), ["entryId", "unsignedEnvelope"]);
  // Two approvals are two operations: two keys.
  assert.notEqual(decline.idempotencyKey, request.idempotencyKey);
});

test("a lost reply is resent with the same payload and the same idempotency key; a refusal is not resent", async () => {
  const grant = await sampleGrant("operational");
  const request = signWithUserVerificationRequest({ entryId: "e1", unsignedEnvelope: grant, userVerification: { type: "x" } });
  const ch = recorder((_env, n) => {
    if (n === 1) throw new VtaClientError("e.client.timeout", "no answer");
    if (n === 2) throw new VtaClientError("e.client.network", "dropped");
    return { signedEnvelope: { ...grant, proof: {} } };
  });
  await vaultSignWithUserVerification(ch, { holder, service, request, what: "grant" });
  assert.equal(ch.sent.length, 3);
  assert.ok(SIGN_WITH_UV_ATTEMPTS >= 3);
  const keys = new Set(ch.sent.map((s) => s.envelope.idempotencyKey));
  assert.equal(keys.size, 1, "one key across the attempts");
  const payloads = new Set(ch.sent.map((s) => JSON.stringify(s.envelope.payload)));
  assert.equal(payloads.size, 1, "one payload across the attempts (the VTA hashes it under the key)");
  assert.equal(new Set(ch.sent.map((s) => s.envelope.id)).size, 3, "each attempt is a fresh document");

  const refused = recorder(() => {
    throw Object.assign(new Error("notSignable"), { details: { details: { reason: "userVerificationSpent" } } });
  });
  await assert.rejects(vaultSignWithUserVerification(refused, { holder, service, request, what: "grant" }));
  assert.equal(refused.sent.length, 1);

  const gone = recorder(() => {
    throw new VtaClientError("e.client.network", "down");
  });
  await assert.rejects(vaultSignWithUserVerification(gone, { holder, service, request, what: "grant" }));
  assert.equal(gone.sent.length, SIGN_WITH_UV_ATTEMPTS, "bounded");
});

test("0.4 refusals are read from details.reason, with attemptsRemaining and lockedUntil (RFC 3339 → epoch ms)", () => {
  const err = (details) => Object.assign(new Error("vault/sign-trust-task:notSignable"), { details: { code: "taskFailed", details } });
  assert.deepEqual(vaultSignRefusal(err({ reason: UV_REFUSAL_INVALID, attemptsRemaining: 2 })), {
    reason: UV_REFUSAL_INVALID,
    attemptsRemaining: 2,
  });
  assert.deepEqual(vaultSignRefusal(err({ reason: UV_REFUSAL_LOCKED, lockedUntil: "2026-12-22T10:15:00Z" })), {
    reason: UV_REFUSAL_LOCKED,
    lockedUntil: Date.parse("2026-12-22T10:15:00Z"),
  });
  assert.deepEqual(vaultSignRefusal(err({ reason: "assertionMethodVersion" })), { reason: "assertionMethodVersion" });
  assert.equal(vaultSignRefusal(err({ code: "oobUvInvalid" })), undefined, "a 0.2-path code is not a 0.4 reason");
  assert.equal(vaultSignRefusal(new Error("x")), undefined);
  assert.deepEqual(vaultSignRefusal(err({ reason: UV_REFUSAL_INVALID, attemptsRemaining: -1, lockedUntil: "soon" })), {
    reason: UV_REFUSAL_INVALID,
  });
});

test("an in-flight replay (unavailable, retryAfter) is asked again after its wait, a bounded number of times, same key", async () => {
  const grant = await sampleGrant("operational");
  const request = signWithUserVerificationRequest({ entryId: "e1", unsignedEnvelope: grant, userVerification: { type: "x" } });
  // The error the channel throws for the VTA's in-flight answer
  // (vta-service `trust_tasks::idempotency`, `ClaimOutcome::InFlight`), as the
  // reply parser makes it.
  const errorDoc = (payload) => ({ type: "https://trusttasks.org/spec/trust-task-error/0.5", id: "urn:uuid:e", payload });
  const thrown = (payload) => {
    try {
      parseTrustTaskReply(errorDoc(payload));
    } catch (e) {
      return e;
    }
    throw new Error("parseTrustTaskReply did not throw");
  };
  const inFlight = () =>
    thrown({ code: "unavailable", retryable: true, retryAfter: new Date(Date.now() + 2_000).toISOString() });
  const waits = [];
  const sleep = async (ms) => void waits.push(ms);
  const ch = recorder((_env, n) => {
    if (n <= 2) throw inFlight();
    return { signedEnvelope: { ...grant, proof: {} } };
  });
  await vaultSignWithUserVerification(ch, { holder, service, request, what: "grant", sleep });
  assert.equal(ch.sent.length, 3);
  assert.equal(waits.length, 2);
  for (const w of waits) assert.ok(w > 0 && w <= 5_000, `waited ${w} ms`);
  assert.equal(new Set(ch.sent.map((s) => s.envelope.idempotencyKey)).size, 1);

  // Bounded: a VTA that never finishes is given up on.
  const stuck = recorder(() => {
    throw inFlight();
  });
  await assert.rejects(vaultSignWithUserVerification(stuck, { holder, service, request, what: "grant", sleep }));
  assert.equal(stuck.sent.length, SIGN_WITH_UV_IN_FLIGHT_WAITS + 1);

  // An `unavailable` marked not retryable is not waited on.
  const no = recorder(() => {
    throw thrown({ code: "unavailable", retryable: false });
  });
  await assert.rejects(vaultSignWithUserVerification(no, { holder, service, request, what: "grant", sleep }));
  assert.equal(no.sent.length, 1);
});
