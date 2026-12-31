import { test } from "node:test";
import assert from "node:assert/strict";

import { generateSigningIdentity } from "../dist/siop/self-issued.js";
import {
  parseTaskConsentRequest,
  parseTaskConsentGranted,
  describeEffects,
  buildTaskConsentDecisionDocument,
  buildTaskConsentDecision,
  TASK_CONSENT_REQUEST_TYPE,
  TASK_CONSENT_DECISION_TYPE,
  TASK_CONSENT_GRANTED_TYPE,
} from "../dist/inbound/task-consent.js";
import { signTrustTask } from "../dist/trust-tasks/sign.js";
import { TRUST_TASK_ENVELOPE_TYPE } from "../dist/vta/protocol.js";
import { Identity, unpackMessage } from "../dist/didcomm/index.js";

// Real did:key identities — the wallet's own minting helper, so the DID, the
// verification method and the key actually agree with what the verifier resolves.
const VTA = generateSigningIdentity();
// A second enrolled executor — e.g. a DID-hosting control plane that signs
// task-consent requests. Enrolled below, unlike IMPOSTOR.
const CONTROL_PLANE = generateSigningIdentity();
const IMPOSTOR = generateSigningIdentity();
const DEVICE = generateSigningIdentity();
const HOLDER = DEVICE.did;

function payload(over = {}) {
  return {
    challenge: "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
    taskType: "https://trusttasks.org/spec/webvh/dids/update/1.0",
    payloadDigest: "zQmSK9pGKFnmc77pqyNAPJyPKt8rMqctngfg3vwuMArwGYZ",
    sideEffects: "mutating",
    exposure: { discloses: "none", actsAsSubject: false },
    effects: [
      { kind: "documentChange", summary: "Adds a FileStore service endpoint at #files." },
      {
        kind: "keyRotation",
        summary: "Rotates this DID's update key — the current one stops working.",
      },
    ],
    requester: "did:key:zRequesterBrowser",
    approverSet: "operators",
    minApprovals: 1,
    excludeRequester: true,
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
    subject: "did:webvh:example.com:acme",
    ...over,
  };
}

/**
 * A signed, correctly-addressed inbound request from `as` (default: the VTA).
 *
 * `recipient: null` omits the member entirely, and omits it *before* signing —
 * deleting it afterwards would break the proof, and the request would then be
 * refused for tampering rather than for being unaddressed, which is a different
 * test that already exists.
 */
async function inbound({
  as = VTA,
  over = {},
  drop = [],
  recipient = HOLDER,
  unsigned = false,
  // The executor signs a consent request under `authentication` (VTI #1740).
  proofPurpose = "authentication",
} = {}) {
  const p = payload(over);
  for (const k of drop) delete p[k];
  const doc = {
    id: "urn:uuid:00000000-0000-0000-0000-000000000001",
    type: TASK_CONSENT_REQUEST_TYPE,
    issuer: as.did,
    ...(recipient === null ? {} : { recipient }),
    issuedAt: new Date().toISOString(),
    payload: p,
  };
  if (!unsigned) {
    await signTrustTask({ envelope: doc, signing: as, proofPurpose });
  }
  return { id: doc.id, type: TRUST_TASK_ENVELOPE_TYPE, from: as.did, body: doc };
}

const opts = { enrolledExecutorDids: [VTA.did, CONTROL_PLANE.did], holderDid: HOLDER };

test("a request signed by this device's VTA is accepted", async () => {
  const res = await parseTaskConsentRequest(await inbound(), opts);
  assert.equal(res.ok, true);
  assert.equal(res.parsed.executorDid, VTA.did);
  assert.equal(res.parsed.request.taskType, "https://trusttasks.org/spec/webvh/dids/update/1.0");
});

test("a request signed by any enrolled executor (e.g. a control plane) is accepted", async () => {
  const res = await parseTaskConsentRequest(await inbound({ as: CONTROL_PLANE }), opts);
  assert.equal(res.ok, true);
  assert.equal(res.parsed.executorDid, CONTROL_PLANE.did);
});

test("a request signed for assertionMethod never reaches a human", async () => {
  // A consent request is the executor's operational message, signed with its
  // operational key under `authentication` (VTI #1740; affinidi-webvh-service
  // #213). An `assertionMethod` proof is refused before anything is shown.
  const res = await parseTaskConsentRequest(await inbound({ proofPurpose: "assertionMethod" }), opts);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
  assert.match(res.detail, /authentication/);
});

test("an unsigned request never reaches a human", async () => {
  // The transport authenticates the hop, not the content. Without the proof,
  // anything that can reach this device could author the effects the user reads.
  const res = await parseTaskConsentRequest(await inbound({ unsigned: true }), opts);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
});

test("a request signed by an executor this device is NOT enrolled with is refused", async () => {
  const res = await parseTaskConsentRequest(await inbound({ as: IMPOSTOR }), opts);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
  assert.match(res.detail, /not an executor this device is enrolled with/);
});

test("a request with a long proofValue is refused at once, whoever it names", async () => {
  for (const as of [IMPOSTOR, VTA]) {
    const msg = await inbound({ as });
    msg.body.proof.proofValue = "z".repeat(100_000);
    const start = performance.now();
    const res = await parseTaskConsentRequest(msg, opts);
    assert.ok(performance.now() - start < 200);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "untrusted_issuer");
  }
});

test("a tampered request is refused — the effects are inside the signature", async () => {
  const msg = await inbound();
  // Rewrite the one thing a human actually reads.
  msg.body.payload.effects[1].summary = "Nothing else happens.";
  const res = await parseTaskConsentRequest(msg, opts);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
});

test("a request addressed to another device is refused", async () => {
  // Otherwise a request routed to one approver, replayed at another, would be
  // indistinguishable — and approving it casts a vote the VTA attributes to us.
  const res = await parseTaskConsentRequest(
    await inbound({ recipient: "did:key:zSomeOtherDevice" }),
    opts,
  );
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
  assert.match(res.detail, /another device/);
});

test("a request naming no recipient is refused, not waved through", async () => {
  // The check read `typeof recipient === "string" && recipient !== holderDid`,
  // so leaving the member out skipped it — the addressing gate defeated by
  // omission rather than by naming someone else.
  //
  // The proof stops an attacker stripping it from a signed document; what this
  // catches is an *enrolled executor* sending one unaddressed, which every
  // approver enrolled with it would then accept, each seeing a request that
  // looks addressed to them. `task-consent/request/0.1` declares
  // `isRecipientRequired: true` and nothing else on this path enforces it.
  const res = await parseTaskConsentRequest(await inbound({ recipient: null }), opts);
  assert.equal(res.ok, false);
  assert.equal(res.reason, "untrusted_issuer");
  assert.match(res.detail, /names no recipient/);
});

test("a lapsed request is refused rather than shown", async () => {
  const res = await parseTaskConsentRequest(
    await inbound({ over: { expiresAt: new Date(Date.now() - 1000).toISOString() } }),
    opts,
  );
  assert.equal(res.ok, false);
  assert.equal(res.reason, "expired");
});

test("this device refuses to approve a task it proposed, when policy excludes the requester", async () => {
  // The point of excludeRequester is that one compromised device must not both
  // propose and approve. A device on both ends declines rather than asking its
  // user a question whose answer the VTA would discard.
  const res = await parseTaskConsentRequest(
    await inbound({ over: { requester: HOLDER, excludeRequester: true } }),
    opts,
  );
  assert.equal(res.ok, false);
  assert.equal(res.reason, "not_eligible");
});

test("…but may approve its own task when policy permits it", async () => {
  const res = await parseTaskConsentRequest(
    await inbound({ over: { requester: HOLDER, excludeRequester: false } }),
    opts,
  );
  assert.equal(res.ok, true);
});

test("a payload missing required members is refused, and says so distinctly", async () => {
  // A genuinely-signed request that is nonetheless unusable: without the digest
  // there is nothing to bind an approval to, so there is nothing to approve.
  const res = await parseTaskConsentRequest(await inbound({ drop: ["payloadDigest"] }), opts);
  assert.equal(res.ok, false);
  // NOT "not-a-task-consent-request". That reason means "not addressed to this
  // handler", and callers are entitled to ignore it silently — which is exactly
  // what happened to a malformed request in the field: dropped with no prompt,
  // no log, and its pending record cleared, indistinguishable from a message
  // that never arrived. A request that claimed to be a consent ask and failed
  // is something a human is waiting on, so it must stay reportable.
  assert.equal(res.reason, "malformed-payload");
  // The detail now comes from the schema rather than a hand-written sentence,
  // so it names the member. That is the point: "missing required members" sent
  // an operator looking through eleven of them.
  assert.match(res.detail ?? "", /payloadDigest/);
});

// ── What the human is shown ──────────────────────────────────────────────────

test("effects are rendered from the VTA's own summaries", () => {
  const { lines, determined } = describeEffects(payload());
  assert.equal(determined, true);
  assert.equal(lines.length, 2);
  assert.match(lines[1], /Rotates this DID's update key/);
});

test("an unrecognised effect kind is still rendered — never silently dropped", () => {
  // Handlers evolve faster than this client. A surface that dropped a kind it did
  // not recognise would misinform the human exactly where the design is weakest.
  const { lines } = describeEffects(
    payload({ effects: [{ kind: "somethingThisBuildHasNeverHeardOf", summary: "Burns the barn." }] }),
  );
  assert.deepEqual(lines, ["Burns the barn."]);
});

test("no effects and no consequences reads as UNKNOWN, not as harmless", () => {
  // The case worth being careful about. "No effects" and "effects unknown" render
  // identically if you let them, and the difference is the whole decision: one
  // means the task is inert, the other means nobody can tell you what it does.
  const { lines, determined } = describeEffects(payload({ effects: [] }));
  assert.equal(determined, false);
  assert.match(lines[0], /could not determine/i);
});

test("static consequences are the fallback when the VTA has no dry-run", () => {
  const { lines, determined } = describeEffects(
    payload({ effects: [], consequences: ["Any document change rotates the update keys."] }),
  );
  assert.equal(determined, true);
  assert.deepEqual(lines, ["Any document change rotates the update keys."]);
});

// ── The decision ─────────────────────────────────────────────────────────────

test("the decision echoes the challenge and digest verbatim, and is signed", async () => {
  const doc = await buildTaskConsentDecisionDocument({
    signing: DEVICE,
    vta: { did: VTA.did },
    decision: "approve",
    challenge: "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
    payloadDigest: "zQmSK9pGKFnmc77pqyNAPJyPKt8rMqctngfg3vwuMArwGYZ",
  });

  assert.equal(doc.type, TASK_CONSENT_DECISION_TYPE);
  assert.equal(doc.recipient, VTA.did);
  assert.equal(doc.payload.challenge, "9c1f4b7a2e6d80f35a4c9b1e7d2f6083");
  assert.equal(
    doc.payload.payloadDigest,
    "zQmSK9pGKFnmc77pqyNAPJyPKt8rMqctngfg3vwuMArwGYZ",
  );
  // The proof IS the authorization — the VTA takes the approver's identity from
  // it, not from the session that carried it.
  assert.ok(doc.proof, "an unsigned decision authorizes nothing");
  // Issued by the signer and declaring `assertionMethod`: the approver's own
  // decision is an attestation, which the did-hosting RP requires
  // (affinidi-webvh-service #213). Placed in time and uniquely identified for
  // the executor's freshness and replay checks.
  assert.equal(doc.issuer, DEVICE.did);
  assert.equal(doc.proof.proofPurpose, "assertionMethod");
  assert.ok(!Number.isNaN(Date.parse(doc.issuedAt)));
  assert.match(doc.id, /^urn:uuid:/);
});

test("a denial is an explicit decision, not an absent one", async () => {
  const doc = await buildTaskConsentDecisionDocument({
    signing: DEVICE,
    vta: { did: VTA.did },
    decision: "deny",
    challenge: "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
    payloadDigest: "3b0c",
  });
  // The wire form is an enum precisely so a missing or falsy value can never read
  // as assent: silence, timeouts and dismissals are denials.
  assert.equal(doc.payload.decision, "deny");
});

// ── task-consent/granted (the pub/sub nudge) ──────────────────────────────
//
// Every fixture below is built the way `push_granted` on the VTA actually emits
// the notice (vta-service `trust_tasks/consent_request.rs`): a DIDComm envelope
// whose `body` is a full `task-consent/granted/0.1` Trust Task document, with
// the salted digest under `payload`.
//
// That shape is the point of these tests. They previously asserted the pre-spec
// form — the task type as the DIDComm `type`, and a bare
// `{status, payloadDigest, taskType}` body — which the VTA stopped sending when
// the notice gained its envelope. The parser matched the fixtures rather than
// the wire, so it returned `null` for every real notice while these passed, and
// the requester's page never auto-published.

/** The notice exactly as the VTA puts it on the wire. */
function grantedEnvelope({ digest = "zQmGrantedDigest", from = VTA.did, issuer = VTA.did } = {}) {
  return {
    ...(from ? { from } : {}),
    type: TRUST_TASK_ENVELOPE_TYPE,
    body: {
      id: "urn:uuid:2b0f6a1e-64f2-4a1e-9a6e-1f0f4a0d7c31",
      type: TASK_CONSENT_GRANTED_TYPE,
      threadId: "urn:uuid:0d2f6b1a-1c3e-4f5a-8b7c-9e0d1a2b3c4d",
      recipient: HOLDER,
      ...(issuer ? { issuer } : {}),
      issuedAt: "2026-08-31T14:00:00Z",
      payload: { status: "granted", payloadDigest: digest, taskType: "t" },
    },
  };
}

test("parseTaskConsentGranted accepts the enveloped notice the VTA sends", () => {
  assert.deepEqual(parseTaskConsentGranted(grantedEnvelope(), VTA.did, VTA.did), {
    payloadDigest: "zQmGrantedDigest",
  });
});

test("parseTaskConsentGranted ignores a non-envelope message type", () => {
  const msg = { type: "other", from: VTA.did, body: { payloadDigest: "x" } };
  assert.equal(parseTaskConsentGranted(msg, VTA.did, VTA.did), null);
});

test("parseTaskConsentGranted ignores an envelope carrying another task", () => {
  const msg = grantedEnvelope();
  msg.body.type = TASK_CONSENT_REQUEST_TYPE;
  assert.equal(parseTaskConsentGranted(msg, VTA.did, VTA.did), null);
});

test("parseTaskConsentGranted rejects an authenticated sender that is not our VTA", () => {
  assert.equal(parseTaskConsentGranted(grantedEnvelope({ from: IMPOSTOR.did }), VTA.did, IMPOSTOR.did), null);
});

test("parseTaskConsentGranted goes by the authenticated sender, not `from`", () => {
  // `from` names the VTA; the transport authenticated someone else.
  assert.equal(parseTaskConsentGranted(grantedEnvelope(), VTA.did, IMPOSTOR.did), null);
});

test("parseTaskConsentGranted rejects an in-band issuer that is not our VTA", () => {
  const msg = grantedEnvelope({ from: null, issuer: IMPOSTOR.did });
  assert.equal(parseTaskConsentGranted(msg, VTA.did, VTA.did), null);
});

test("parseTaskConsentGranted drops a notice with no authenticated sender", () => {
  const msg = grantedEnvelope({ from: null, issuer: null });
  assert.equal(parseTaskConsentGranted(msg, VTA.did, null), null);
  assert.equal(parseTaskConsentGranted(grantedEnvelope(), VTA.did, undefined), null);
});

test("parseTaskConsentGranted requires a string payloadDigest", () => {
  const msg = grantedEnvelope();
  delete msg.body.payload.payloadDigest;
  assert.equal(parseTaskConsentGranted(msg, VTA.did, VTA.did), null);
});

// The regression, stated as the shape it was: a bare pre-spec body must not be
// accepted. Keeping it pins the parser to one wire form, so a future edit cannot
// quietly restore the dual-shape tolerance that hid the break.
test("parseTaskConsentGranted rejects the pre-spec bare body", () => {
  const msg = {
    type: TASK_CONSENT_GRANTED_TYPE,
    from: VTA.did,
    body: { status: "granted", payloadDigest: "abc123", taskType: "t" },
  };
  assert.equal(parseTaskConsentGranted(msg, VTA.did, VTA.did), null);
});

// ── The decision is sent by its signer ──────────────────────────────────────
//
// The executor acts on a DIDComm document only when its proven signer is the
// authcrypt sender (VTI #1739). The same-browser relay carries the approver's
// decision over the worker's mediator session, so the inner message has to be
// authcrypted by the approver, not the worker.

function endpoint(identity) {
  return {
    did: identity.did,
    keyAgreementKid: identity.publicJwk().kid,
    keyAgreementPublicJwk: identity.publicJwk().jwk,
  };
}

test("the relay sends the approver's decision as the approver", async () => {
  const worker = Identity.generate(DEVICE.did);
  const approverSigning = generateSigningIdentity();
  const approver = Identity.generate(approverSigning.did);
  const vta = Identity.generate(VTA.did);
  const mediator = Identity.generate("did:key:zMediatorExample");

  const built = await buildTaskConsentDecision({
    holder: worker,
    sender: approver,
    signing: approverSigning,
    vta: endpoint(vta),
    mediator: endpoint(mediator),
    decision: "approve",
    challenge: "9c1f4b7a2e6d80f35a4c9b1e7d2f6083",
    payloadDigest: "3b0c",
    thid: "thread-1",
  });

  // The hop to the mediator is the worker's; the message the VTA opens is the
  // approver's.
  const outer = await unpackMessage(
    { input: built.packed, sender_public_jwk: worker.publicJwk().jwk },
    mediator,
  );
  assert.equal(outer.authenticated, true);
  const innerJwe = outer.message.attachments[0].data.json;
  const inner = await unpackMessage(
    {
      input: typeof innerJwe === "string" ? innerJwe : JSON.stringify(innerJwe),
      sender_public_jwk: approver.publicJwk().jwk,
    },
    vta,
  );
  assert.equal(inner.authenticated, true, "authcrypted by the approver");
  assert.equal(inner.message.from, approverSigning.did);
  assert.equal(inner.message.body.issuer, approverSigning.did, "sender == issuer");
});

test("a decision sent by anyone but its signer is refused before packing", async () => {
  const worker = Identity.generate(DEVICE.did);
  const approverSigning = generateSigningIdentity();
  const vta = Identity.generate(VTA.did);
  const mediator = Identity.generate("did:key:zMediatorExample");
  await assert.rejects(
    () =>
      buildTaskConsentDecision({
        holder: worker,
        signing: approverSigning,
        vta: endpoint(vta),
        mediator: endpoint(mediator),
        decision: "approve",
        challenge: "c",
        payloadDigest: "d",
        thid: "t",
      }),
    /send it as the signer/,
  );
});
