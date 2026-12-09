// The wire shapes the VTA reads for wallet sign-in (verifiable-trust-
// infrastructure `feat/oob-sign-in-vta`, contract C9), and the `auth/oob`
// payloads checked against the `dtgwg-trust-tasks-tf` `feat/auth-oob` schemas.
//
// The schema checks read the schema files from a sibling checkout when one is
// present and are skipped otherwise: the schemas are not published yet. When
// `@openvtc/trust-tasks` ships `AuthOob*_v0_1`, replace this with the generated
// validators.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { base58btcEncode, jcsCanonicalize } from "../dist/trust-tasks/canonical.js";
import { validateAgainstSchema, describeViolations } from "../dist/trust-tasks/validate.js";

import {
  EXT_UV_CONSENT,
  EXT_UV_KEY,
  buildUvConsentDecision,
  vaultSignGrant,
  vaultSignIdentify,
  vaultSignKeyAuthorization,
  isKeyAuthorizationType,
  enrolUvKey,
  prfSealedUvKeyEnrolment,
  uvChallengeBytes,
  EXT_UV_KEY_CHANGE,
  UV_KEY_CHANGE_DOMAIN,
  uvKeyChangeDigest,
  buildUvKeyChangeDecision,
  remoteApproverUvKeyEnrolment,
} from "../dist/vault/index.js";
import { generateSigningIdentity, verifyTrustTaskProof } from "../dist/index.js";
import {
  newApproverKey,
  buildClaim,
  buildIdentify,
  buildProve,
  buildGrant,
  buildRespond,
  buildCancel,
  grantDigest,
  contextDigest,
} from "../dist/vtc/index.js";

const VTA = "did:webvh:QmVta:vta.example.org";
const VTC = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisPviUx:members.example.org";
const MEMBER = "did:webvh:QmAlice:members.example.org:alice";
const REQ = "Hk2pQ9xV4mT7rW1sZ8yN3A";

/** A channel that records what it was asked to send and answers `reply`. */
function recorder(reply) {
  const sent = [];
  return {
    sent,
    send: async (envelope) => {
      sent.push(envelope);
      return reply(envelope);
    },
  };
}

const holder = { did: "did:key:z6MkHolder" };
const service = { did: VTA };

async function sampleGrant() {
  const kA = newApproverKey();
  return buildGrant(MEMBER, VTC, {
    requestId: REQ,
    decision: "approve",
    sessionKey: newApproverKey().did,
    approverKey: kA.did,
    origin: "https://members.example.org",
    contextDigest: await contextDigest({ x: 1 }),
    sessionEndsAt: new Date(Date.now() + 3_600_000).toISOString(),
  });
}

test("the grant envelope carries framework members only — no ext", async () => {
  const g = await sampleGrant();
  const allowed = ["id", "type", "issuer", "recipient", "issuedAt", "expiresAt", "threadId", "parentThreadId", "payload"];
  for (const k of Object.keys(g)) assert.ok(allowed.includes(k), k);
  assert.ok(Math.abs(Date.parse(g.issuedAt) - Date.now()) < 300_000);
});

test("the UV decision: task-consent/decision/0.2 to the VTA, by the UV key, challenge = payloadDigest = D, no evidence", async () => {
  const uvKey = generateSigningIdentity();
  const D = await grantDigest(await sampleGrant());
  const decision = await buildUvConsentDecision({ uvKey, vtaDid: VTA, payloadDigest: D });
  assert.equal(decision.type, "https://trusttasks.org/spec/task-consent/decision/0.2");
  assert.equal(decision.issuer, uvKey.did);
  assert.equal(decision.recipient, VTA);
  assert.deepEqual(decision.payload, { challenge: D, payloadDigest: D, decision: "approve" });
  const v = await verifyTrustTaskProof(decision, { expectedProofPurpose: "assertionMethod" });
  assert.equal(v.verified, true);
  assert.equal(v.signer, uvKey.did);
});

test("C9: the passkey ceremony is bound to the UTF-8 bytes of D, not the hash", async () => {
  const D = await grantDigest(await sampleGrant());
  assert.deepEqual(uvChallengeBytes(D), new TextEncoder().encode(D));
  assert.match(D, /^zQm/);
});

test("vault/sign-trust-task/0.2 for a grant: {entryId, unsignedEnvelope, ext[org.openvtc.uv-consent].decision}", async () => {
  const grant = await sampleGrant();
  const decision = { type: "https://trusttasks.org/spec/task-consent/decision/0.2" };
  const ch = recorder(() => ({ signedEnvelope: { ...grant, proof: {} } }));
  await vaultSignGrant(ch, { holder, service, entryId: "e1", unsignedGrant: grant, consent: { decision } });
  assert.equal(ch.sent[0].type, "https://trusttasks.org/spec/vault/sign-trust-task/0.2");
  assert.deepEqual(ch.sent[0].payload, { entryId: "e1", unsignedEnvelope: grant, ext: { [EXT_UV_CONSENT]: { decision } } });
  assert.equal(EXT_UV_CONSENT, "org.openvtc.uv-consent");

  // A decline carries no decision, and no ext.
  const ch2 = recorder(() => ({ signedEnvelope: {} }));
  await vaultSignGrant(ch2, { holder, service, entryId: "e1", unsignedGrant: grant });
  assert.deepEqual(Object.keys(ch2.sent[0].payload).sort(), ["entryId", "unsignedEnvelope"]);
});

test("a key authorization goes through vault/sign-trust-task/0.2 with the UV consent, never without", async () => {
  const authorization = {
    id: "urn:uuid:7b1c0d2e-0000-4000-8000-000000000001",
    type: "https://trusttasks.org/spec/auth/signing-key/authorize/0.1",
    issuer: MEMBER,
    recipient: VTC,
    issuedAt: "2026-12-04T12:00:00Z",
    payload: {
      signingKeyDid: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
      identityDid: MEMBER,
      scope: "console",
    },
  };
  const ch = recorder(() => ({ signedEnvelope: { ...authorization, proof: {} } }));
  await vaultSignKeyAuthorization(ch, {
    holder,
    service,
    entryId: "e1",
    unsignedAuthorization: authorization,
    consent: { remote: true },
  });
  assert.equal(ch.sent[0].type, "https://trusttasks.org/spec/vault/sign-trust-task/0.2");
  assert.deepEqual(ch.sent[0].payload, {
    entryId: "e1",
    unsignedEnvelope: authorization,
    ext: { [EXT_UV_CONSENT]: { remote: true } },
  });
});

test("isKeyAuthorizationType matches the authorize slug at any host and version, nothing else", () => {
  for (const t of [
    "https://trusttasks.org/spec/auth/signing-key/authorize/0.1",
    "https://trusttasks.org/spec/auth/signing-key/authorize/0.2",
    "https://example.org/spec/auth/signing-key/authorize/1.0",
  ]) {
    assert.equal(isKeyAuthorizationType(t), true, t);
  }
  for (const t of [
    "https://trusttasks.org/spec/auth/signing-key/enroll/0.2",
    "https://trusttasks.org/spec/auth/oob/grant/0.3",
    "auth/signing-key/authorize/0.1",
    undefined,
    42,
  ]) {
    assert.equal(isKeyAuthorizationType(t), false, String(t));
  }
});

test("identify goes through vault/sign-trust-task/0.2 as {entryId, unsignedEnvelope}", async () => {
  const id = buildIdentify(MEMBER, VTC, { requestId: REQ, approverKey: newApproverKey().did, enteredNumber: "07" });
  const ch = recorder(() => ({ signedEnvelope: { ...id, proof: {} } }));
  await vaultSignIdentify(ch, { holder, service, entryId: "e1", unsignedIdentify: id });
  assert.deepEqual(ch.sent[0].payload, { entryId: "e1", unsignedEnvelope: id });
  assert.equal(typeof id.payload.enteredNumber, "string");
});

const ENROLMENT = prfSealedUvKeyEnrolment("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");

test("the UV-key enrolment is the VTA's prfSealedKey shape, never claiming hardware", () => {
  assert.deepEqual(ENROLMENT, {
    kind: "prfSealedKey",
    did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    hardwareBacked: false,
    biometricGated: false,
  });
});

test("UV-key enrolment: device/heartbeat/0.3 with payload.ext[org.openvtc.uv-key]", async () => {
  const ch = recorder(() => ({ respondedAt: new Date().toISOString() }));
  await enrolUvKey(ch, { holder, service, enrolment: ENROLMENT, displayName: "Chrome" });
  assert.equal(ch.sent.length, 1);
  assert.equal(ch.sent[0].type, "https://trusttasks.org/spec/device/heartbeat/0.3");
  assert.equal(ch.sent[0].issuer, holder.did);
  assert.deepEqual(ch.sent[0].payload, { ext: { [EXT_UV_KEY]: ENROLMENT } });
});

test("UV-key enrolment of an unregistered device falls back to device/register/0.2 on not_found", async () => {
  const ch = recorder((env) => {
    if (env.type.includes("heartbeat")) {
      throw Object.assign(new Error("device/heartbeat:notRegistered"), {
        details: { code: "taskFailed", details: { reason: "not_found" } },
      });
    }
    return { binding: {} };
  });
  await enrolUvKey(ch, { holder, service, enrolment: ENROLMENT, displayName: "Chrome" });
  assert.equal(ch.sent[1].type, "https://trusttasks.org/spec/device/register/0.2");
  assert.deepEqual(ch.sent[1].payload, {
    consumerKind: { kind: "companion", formFactor: "browser" },
    displayName: "Chrome",
    ext: { [EXT_UV_KEY]: ENROLMENT },
  });
  // Any other refusal is not papered over with a registration.
  const other = recorder(() => {
    throw Object.assign(new Error("disabled"), { details: { details: { reason: "forbidden" } } });
  });
  await assert.rejects(enrolUvKey(other, { holder, service, enrolment: ENROLMENT, displayName: "Chrome" }));
  assert.equal(other.sent.length, 1);
});

// The schemas are the ones this package pins and generates (`src/specs/`), so
// these run everywhere rather than skipping when a sibling checkout is absent.
const OOB_VERSIONS = { claim: "0.2", identify: "0.1", prove: "0.3", grant: "0.3", respond: "0.3", cancel: "0.1" };

async function schemaFor(task) {
  return (await import(`../dist/specs/auth/oob/${task}/${OOB_VERSIONS[task]}/payload.js`)).PAYLOAD_SCHEMA;
}

async function assertValid(task, payload) {
  const r = validateAgainstSchema(await schemaFor(task), payload);
  assert.equal(r.valid, true, r.valid ? "" : `${task}: ${describeViolations(r.violations)}`);
}

test("every auth/oob payload the wallet emits validates against the pinned schema", async () => {
  const kA = newApproverKey();
  await assertValid("claim", buildClaim(kA, VTC, REQ).payload);
  const identify = buildIdentify(MEMBER, VTC, { requestId: REQ, approverKey: kA.did, enteredNumber: "47" });
  await assertValid("identify", identify.payload);
  await assertValid("prove", buildProve(kA, VTC, { ...identify, proof: {} }, REQ).payload);
  const grant = await sampleGrant();
  await assertValid("grant", grant.payload);
  await assertValid("grant", { ...grant.payload, decision: "decline" });
  await assertValid("respond", buildRespond(kA, VTC, { ...grant, proof: {} }, REQ).payload);
  await assertValid("cancel", buildCancel(kA, VTC, REQ).payload);
});

test("the schemas refuse what grant 0.3 rules out", async () => {
  const grant = await sampleGrant();
  const schema = await schemaFor("grant");
  const bad = (p) => assert.equal(validateAgainstSchema(schema, p).valid, false, JSON.stringify(p));
  // The 0.2 bound: epoch seconds under `notAfter`.
  const { sessionEndsAt: _, ...rest } = grant.payload;
  bad({ ...rest, notAfter: Math.floor(Date.now() / 1000) + 3600 });
  bad({ ...grant.payload, contextDigest: "a".repeat(64) });
  const id = buildIdentify(MEMBER, VTC, { requestId: REQ, approverKey: newApproverKey().did, enteredNumber: "47" });
  assert.equal(validateAgainstSchema(await schemaFor("identify"), { ...id.payload, enteredNumber: 47 }).valid, false);
});

// ── Replacing the UV key: the current key's approval ─────────────────────
//
// Known answers from the VTA's own construction, generated by running
// `vta_service::operations::device::uv_key_change_digest(device_did, enrolment)`
// (which hashes `vta_sdk::protocols::device_management::
// uv_key_change_digest_input`) on VTI PR #3174, branch
// `fix/sec-4254-uv-key-device-binding` @ 56d780b5b, over these exact device
// DIDs and enrolments: serde_json_canonicalizer 0.4.1 + sha2 + multibase 0.9.3
// base58btc of the 0x12 0x20 multihash. If the wallet's JCS or framing drifts
// from the VTA's, every replacement is refused as `uvKeyChangeProofInvalid`;
// these vectors catch it here first.
const UV_DEVICE_KEY = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";
const UV_DEVICE_WEBVH =
  "did:webvh:QmZ5s7mAn3BLsJUeFZwGwFprhvFCXnPP8nCh4Spw1Kq9C2:example.com%3A8443:devices:chrome";
const UV_ENROLMENTS = {
  prfSealedKey: {
    kind: "prfSealedKey",
    did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    hardwareBacked: false,
    biometricGated: false,
  },
  vtaPin: {
    kind: "vtaPin",
    salt: "AAECAwQFBgcICQoLDA0ODw",
    iterations: 600000,
    verifier: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
    hardwareBacked: false,
    biometricGated: false,
  },
  remoteApprover: {
    kind: "remoteApprover",
    approver: "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    hardwareBacked: false,
    biometricGated: false,
  },
};
const UV_KEY_CHANGE_VECTORS = [
  [UV_DEVICE_KEY, UV_ENROLMENTS.prfSealedKey, "zQmZwpzqre45s45cZkyFzeK25PaFW6u7yUheZhKLRyqX6R3"],
  [UV_DEVICE_KEY, UV_ENROLMENTS.vtaPin, "zQmbvrocUyuoHEPT3VPyPxc3mmTDZFfhMqWnqbjNuU6GTyu"],
  [UV_DEVICE_KEY, UV_ENROLMENTS.remoteApprover, "zQmY39fs6H7HtRn57Gz9EVg63AFaRp43BWL9Rn8Yvvk8spj"],
  [UV_DEVICE_WEBVH, UV_ENROLMENTS.prfSealedKey, "zQmUw6AvoxVH71HYP1XxArGtDGnonvPH5tyvechhir1vtox"],
  [UV_DEVICE_WEBVH, UV_ENROLMENTS.vtaPin, "zQmeeDaSCcpgJG1aWmHqn15xPMqqBp9gE7QnS716zVYa41x"],
  [UV_DEVICE_WEBVH, UV_ENROLMENTS.remoteApprover, "zQma8ne8mdgKEFF2AmAkwoKVoMn16Qn31UG1hwt8rEVNt1u"],
];
// The VTA's preimage for the first vector, as `uv_key_change_digest_input`
// builds it: domain ‖ device DID ‖ "|" ‖ JCS(enrolment).
const UV_KEY_CHANGE_INPUT_0 =
  "org.openvtc.uv-key-change/v2|did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp|" +
  '{"biometricGated":false,"did":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","hardwareBacked":false,"kind":"prfSealedKey"}';

test("the UV key change digest matches the VTA's v2 construction byte for byte", async () => {
  assert.equal(UV_KEY_CHANGE_DOMAIN, "org.openvtc.uv-key-change/v2|");
  for (const [deviceDid, enrolment, expected] of UV_KEY_CHANGE_VECTORS) {
    assert.equal(await uvKeyChangeDigest(deviceDid, enrolment), expected, `${deviceDid} ${enrolment.kind}`);
  }
  // The preimage is exactly the VTA's.
  const [d0, e0, x0] = UV_KEY_CHANGE_VECTORS[0];
  assert.equal(UV_KEY_CHANGE_DOMAIN + d0 + "|" + jcsCanonicalize(e0), UV_KEY_CHANGE_INPUT_0);
  const direct = createHash("sha256").update(UV_KEY_CHANGE_INPUT_0, "utf8").digest();
  assert.equal("z" + base58btcEncode(Uint8Array.from([0x12, 0x20, ...direct])), x0);
  // Member order does not matter (JCS); a different key does.
  const prf = UV_ENROLMENTS.prfSealedKey;
  const reordered = { biometricGated: false, hardwareBacked: false, did: prf.did, kind: "prfSealedKey" };
  assert.equal(await uvKeyChangeDigest(UV_DEVICE_KEY, reordered), x0);
  assert.notEqual(
    await uvKeyChangeDigest(
      UV_DEVICE_KEY,
      prfSealedUvKeyEnrolment("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"),
    ),
    x0,
  );
});

test("a key-change digest names its device: the same enrolment on another device is another digest", async () => {
  const onKey = await uvKeyChangeDigest(UV_DEVICE_KEY, UV_ENROLMENTS.prfSealedKey);
  const onWebvh = await uvKeyChangeDigest(UV_DEVICE_WEBVH, UV_ENROLMENTS.prfSealedKey);
  assert.notEqual(onKey, onWebvh);
  // A v1 digest (the enrolment alone) is none of them.
  const v1 = createHash("sha256")
    .update("org.openvtc.uv-key-change/v1|" + jcsCanonicalize(UV_ENROLMENTS.prfSealedKey), "utf8")
    .digest();
  const v1Multibase = "z" + base58btcEncode(Uint8Array.from([0x12, 0x20, ...v1]));
  assert.notEqual(onKey, v1Multibase);
  assert.notEqual(onWebvh, v1Multibase);
});

test("a device DID that is not a DID, or holds '|', is refused rather than hashed", async () => {
  for (const bad of ["", "zDev", "did:key:zA|did:key:zB"]) {
    await assert.rejects(uvKeyChangeDigest(bad, UV_ENROLMENTS.prfSealedKey), /device DID/, JSON.stringify(bad));
  }
});

test("the domain prefix keeps a key-change digest apart from a grant-style digest of the same value", async () => {
  const [, enrolment, expected] = UV_KEY_CHANGE_VECTORS[0];
  // What an undomained digest of the enrolment would be — the shape a grant
  // decision approves — is not the key-change digest.
  assert.notEqual(await grantDigest(enrolment), expected);
});

test("the change decision: task-consent/decision/0.2 to the VTA, by the current key, over the change digest, no evidence", async () => {
  const current = generateSigningIdentity();
  const next = remoteApproverUvKeyEnrolment("did:key:z6MkPhone");
  const D = await uvKeyChangeDigest(holder.did, next);
  const decision = await buildUvKeyChangeDecision({
    signer: current,
    vtaDid: VTA,
    deviceDid: holder.did,
    enrolment: next,
  });
  assert.equal(decision.type, "https://trusttasks.org/spec/task-consent/decision/0.2");
  assert.equal(decision.issuer, current.did);
  assert.equal(decision.recipient, VTA);
  assert.ok(typeof decision.id === "string" && decision.id.length > 0);
  assert.ok(Math.abs(Date.parse(decision.issuedAt) - Date.now()) < 300_000);
  assert.deepEqual(decision.payload, { challenge: D, payloadDigest: D, decision: "approve" });
  const v = await verifyTrustTaskProof(decision, { expectedProofPurpose: "assertionMethod" });
  assert.equal(v.verified, true);
  assert.equal(v.signer, current.did);
});

test("a replacement heartbeat carries ext[org.openvtc.uv-key-change].decision beside the new key", async () => {
  assert.equal(EXT_UV_KEY_CHANGE, "org.openvtc.uv-key-change");
  const next = prfSealedUvKeyEnrolment("did:key:z6MkNew");
  const decision = { type: "https://trusttasks.org/spec/task-consent/decision/0.2" };
  const ch = recorder(() => ({}));
  await enrolUvKey(ch, { holder, service, enrolment: next, displayName: "Chrome", change: { decision } });
  assert.deepEqual(ch.sent[0].payload, { ext: { [EXT_UV_KEY]: next, [EXT_UV_KEY_CHANGE]: { decision } } });
  // A first enrolment carries no change member.
  const first = recorder(() => ({}));
  await enrolUvKey(first, { holder, service, enrolment: next, displayName: "Chrome" });
  assert.deepEqual(first.sent[0].payload, { ext: { [EXT_UV_KEY]: next } });
});
