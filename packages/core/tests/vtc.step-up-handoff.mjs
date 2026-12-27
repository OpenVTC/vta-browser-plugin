// The reader's half of the `step-up` trigger-link flow (VTI-LNK-125 – 131),
// against a fake community that signs the way a VTC does: the reply and the
// approve-request inside it, both operational (`authentication`).
//
// What is pinned is what the wallet refuses before it shows the person
// anything: a link on another flow, a request the community did not sign, one
// addressed to someone other than its subject, an expired one, and a binding
// that is not the returned operation's.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  postCommunityTask,
  OobRefusedError,
  buildStepUpShow,
  checkStepUpShown,
  buildStepUpAnswer,
  StepUpHandoffError,
  STEP_UP_REQUESTS_SHOW_0_1,
  STEP_UP_REQUESTS_SHOW_0_2,
  STEP_UP_SHOW_TYPES,
  stepUpAnswerTypeFor,
  isUnservedShowRefusal,
  OobReplyInvalidError,
} from "../dist/vtc/index.js";
import {
  generateSigningIdentity,
  signTrustTask,
  vtcStepUpBoundTo,
  proofPurposeForDocumentType,
} from "../dist/index.js";
import { parseTriggerLink, outcomeOf } from "../dist/links/index.js";

const VTC = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisPviUx:members.example.org";
const HANDLE = "Hk2pQ9xV4mT7rW1sZ8yN3A";
const SUBJECT = "did:webvh:QmS:people.example:alice";
const ENDPOINT = "https://members.example.org/v1/trust-tasks";
const APPROVE_REQUEST_0_5 = "https://trusttasks.org/spec/auth/step-up/approve-request/0.5";
const APPROVE_REQUEST_0_7 = "https://trusttasks.org/spec/auth/step-up/approve-request/0.7";
const APPROVE_RESPONSE_0_7 = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const APPROVE_RESPONSE_0_8 = "https://trusttasks.org/spec/auth/step-up/approve-response/0.8";
const SHOW_0_1 = "https://trusttasks.org/spec/auth/step-up/requests/show/0.1";
const SHOW_0_2 = "https://trusttasks.org/spec/auth/step-up/requests/show/0.2";
const OP = {
  type: "https://trusttasks.org/spec/auth/step-up/approver/invite/0.2",
  payload: { subject: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" },
};

const vtcKey = generateSigningIdentity();
const VM = `${VTC}#key-1`;
const vtcSigner = { ...vtcKey, did: VTC, kid: VM };
const vtcDoc = {
  id: VTC,
  verificationMethod: [
    { id: VM, type: "Multikey", controller: VTC, publicKeyMultibase: vtcKey.did.slice("did:key:".length) },
  ],
  assertionMethod: [VM],
  authentication: [VM],
};

/** The inline request the community refused the operation with. */
async function inline(over = {}) {
  const challenge = "q3XKtZJ0p8m4Ud2vWcH7Rs1aLyN6bEf9";
  return {
    subject: SUBJECT,
    challenge,
    boundTo: await vtcStepUpBoundTo(OP.type, OP.payload, challenge),
    reason: "Invite an approver",
    accepts: ["approverSigned"],
    approvers: ["did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"],
    ...over,
  };
}

/** The approve-request document the community signs to the subject. */
async function requestDoc({
  payload,
  recipient = SUBJECT,
  signer = vtcSigner,
  expiresIn = 240_000,
  type = APPROVE_REQUEST_0_7,
} = {}) {
  const doc = {
    id: crypto.randomUUID(),
    type,
    issuer: VTC,
    recipient,
    issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + expiresIn).toISOString(),
    payload: payload ?? (await inline()),
  };
  await signTrustTask({ envelope: doc, signing: signer, proofPurpose: "authentication" });
  return doc;
}

/** A community answering `requests/show` with `body(doc)`, signed operationally. */
function community(body) {
  const seen = [];
  const fetch = async (url, init) => {
    const doc = JSON.parse(init.body);
    seen.push(doc);
    const out = await body(doc);
    if (out.error) {
      return new Response(
        JSON.stringify({ type: "https://trusttasks.org/spec/trust-task-error/0.3", payload: { code: out.error, retryable: false } }),
        { status: 404, headers: { "content-type": "application/json" } },
      );
    }
    const res = {
      id: crypto.randomUUID(),
      type: `${doc.type}#response`,
      issuer: VTC,
      recipient: doc.issuer,
      threadId: doc.id,
      issuedAt: new Date().toISOString(),
      payload: out.payload,
    };
    await signTrustTask({ envelope: res, signing: vtcSigner, proofPurpose: "authentication" });
    return new Response(JSON.stringify(res), { status: 200, headers: { "content-type": "application/json" } });
  };
  return { fetch, seen };
}

const opts = (fetch) => ({ vtcDid: VTC, vtcDocument: vtcDoc, trustTaskEndpoint: ENDPOINT, fetch });
const want = { vtcDid: VTC, vtcDocument: vtcDoc };

/** The subject's key: the read is signed as the identity the wallet's
 *  records hold for the community, never a key made for it (VTI-LNK-129). */
const subjectKey = generateSigningIdentity();
const subjectSigner = { ...subjectKey, did: SUBJECT, kid: `${SUBJECT}#key-1` };

async function read(c, show) {
  const doc = buildStepUpShow(SUBJECT, VTC, HANDLE, show);
  await signTrustTask({ envelope: doc, signing: subjectSigner, proofPurpose: "authentication" });
  const reply = await postCommunityTask(doc, opts(c.fetch), "show", "authentication");
  return { reply };
}

test("VTI-LNK-125: a step-up link parses as the step-up flow, and needs an expiry", () => {
  const now = 1_791_460_800;
  const link = `https://link.trustoverip.org/t#_from=${VTC}&_id=${HANDLE}&_exp=${now + 200}&_type=/vti/flow/step-up/0.1`;
  const r = parseTriggerLink(link, { now });
  assert.equal(r.ok, true);
  assert.equal(r.link.flow.spec.name, "step-up");
  assert.equal(r.link.flow.uri, "https://link.trustoverip.org/vti/flow/step-up/0.1");

  const noExp = parseTriggerLink(link.replace(`&_exp=${now + 200}`, ""), { now });
  assert.deepEqual([noExp.ok, noExp.reason], [false, "missing-exp"]);

  // Every contact parses: whether it is one of the reader's services is the
  // flow's question (VTI-LNK-128), answered before anything is sent.
  const didKey = parseTriggerLink(link.replace(VTC, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"), { now });
  assert.equal(didKey.ok, true);
});

test("VTI-LNK-128 – 129: the flow's reasons map to the outcomes the chapter gives them", () => {
  assert.equal(outcomeOf("step-up-gone"), "expired");
  for (const r of ["not-in-records", "not-the-subject", "binding-mismatch"]) assert.equal(outcomeOf(r), "invalid");
});

test("VTI-LNK-054 / 129: the first request carries the handle twice, issued by the subject", async () => {
  const c = community(async () => ({ payload: { request: await requestDoc(), operation: OP } }));
  await read(c);
  const [sent] = c.seen;
  assert.equal(sent.type, SHOW_0_2, "show 0.2 unless asked for 0.1");
  assert.equal(sent.issuer, SUBJECT, "the step-up's subject, not a key made for the read");
  assert.equal(buildStepUpShow(SUBJECT, VTC, HANDLE).proof, undefined, "built unsigned, for the agent to sign");
  assert.equal(sent.recipient, VTC);
  assert.equal(sent.parentThreadId, HANDLE);
  assert.deepEqual(sent.payload, { handle: HANDLE });
  assert.equal(sent.proof.proofPurpose, "authentication");
});

test("VTI-LNK-130: a request the community signed to its subject, bound to the returned operation, checks out", async () => {
  const c = community(async () => ({ payload: { request: await requestDoc(), operation: OP } }));
  const { reply } = await read(c);
  const shown = await checkStepUpShown(reply.payload, { ...want, now: Date.now() });
  assert.equal(shown.subject, SUBJECT);
  assert.deepEqual(shown.operation, OP);
  assert.equal(shown.request.reason, "Invite an approver");

  assert.equal(shown.show, SHOW_0_2);
  const answer = buildStepUpAnswer(VTC, shown, { id: "urn:uuid:statement" });
  assert.equal(answer.type, APPROVE_RESPONSE_0_8, "show 0.2 producer item 5");
  assert.equal(proofPurposeForDocumentType(answer.type), "authentication");
  assert.equal(answer.issuer, SUBJECT, "the answer is the subject's");
  assert.equal(answer.recipient, VTC);
  assert.deepEqual(answer.payload, {
    subject: SUBJECT,
    challenge: shown.request.challenge,
    decision: "approved",
    evidence: { kind: "approverSigned", statement: { id: "urn:uuid:statement" } },
  });
});

test("VTI-LNK-130: an operation that is not the one the binding was computed over is binding-mismatch", async () => {
  const other = { ...OP, payload: { subject: "did:key:z6MkSomeoneElse" } };
  const c = community(async () => ({ payload: { request: await requestDoc(), operation: other } }));
  const { reply } = await read(c);
  await assert.rejects(
    checkStepUpShown(reply.payload, { ...want, now: Date.now() }),
    (e) => e instanceof StepUpHandoffError && e.reason === "binding-mismatch",
  );
});

test("VTI-LNK-130: a request someone else signed, addressed elsewhere, or expired is refused", async () => {
  const check = async (request) =>
    checkStepUpShown({ request, operation: OP }, { ...want, now: Date.now() });
  const stranger = generateSigningIdentity();
  await assert.rejects(check(await requestDoc({ signer: { ...stranger, did: VTC, kid: VM } })), /not signed by the community/);
  await assert.rejects(check(await requestDoc({ recipient: "did:webvh:QmX:else.example" })), /not addressed to its subject/);
  await assert.rejects(check(await requestDoc({ expiresIn: -1_000 })), /expired/);
  const tampered = await requestDoc();
  tampered.payload.reason = "Something gentler";
  await assert.rejects(check(tampered), /not signed by the community/);
});

test("VTI-LNK-129: a handle the community cannot answer is its notFound refusal", async () => {
  const c = community(async () => ({ error: "auth/step-up/requests/show:notFound" }));
  await assert.rejects(read(c), (e) => e instanceof OobRefusedError && e.code === "auth/step-up/requests/show:notFound");
});

test("show 0.1 is unchanged: an approve-request 0.5 is read, and answered with approve-response 0.7", async () => {
  const c = community(async () => ({ payload: { request: await requestDoc({ type: APPROVE_REQUEST_0_5 }), operation: OP } }));
  const { reply } = await read(c, STEP_UP_REQUESTS_SHOW_0_1);
  assert.equal(c.seen[0].type, SHOW_0_1);
  assert.deepEqual(c.seen[0].payload, { handle: HANDLE });
  const shown = await checkStepUpShown(reply.payload, { ...want, now: Date.now() }, STEP_UP_REQUESTS_SHOW_0_1);
  assert.equal(shown.show, SHOW_0_1);
  const answer = buildStepUpAnswer(VTC, shown, { id: "urn:uuid:statement" });
  assert.equal(answer.type, APPROVE_RESPONSE_0_7);
  assert.equal(proofPurposeForDocumentType(answer.type), "assertionMethod");
});

test("show 0.2 consumer item 4: the request must be the approve-request version the show version returns", async () => {
  const at = async (type, show) =>
    checkStepUpShown({ request: await requestDoc({ type }), operation: OP }, { ...want, now: Date.now() }, show);
  await assert.rejects(at(APPROVE_REQUEST_0_5, STEP_UP_REQUESTS_SHOW_0_2), OobReplyInvalidError);
  await assert.rejects(at(APPROVE_REQUEST_0_7, STEP_UP_REQUESTS_SHOW_0_1), OobReplyInvalidError);
});

test("show 0.2 producer item 5: a level-1 principal whose key signs only for assertionMethod answers 0.7", () => {
  const vm = `${SUBJECT}#key-1`;
  const level1AssertionOnly = { id: SUBJECT, verificationMethod: [{ id: vm }], assertionMethod: [vm] };
  assert.equal(stepUpAnswerTypeFor(SHOW_0_2, level1AssertionOnly), APPROVE_RESPONSE_0_7);
  assert.equal(proofPurposeForDocumentType(APPROVE_RESPONSE_0_7), "assertionMethod");
  // Level 1 with an authentication key, or no document at all: 0.8.
  assert.equal(stepUpAnswerTypeFor(SHOW_0_2, { ...level1AssertionOnly, authentication: [vm] }), APPROVE_RESPONSE_0_8);
  assert.equal(stepUpAnswerTypeFor(SHOW_0_2), APPROVE_RESPONSE_0_8);
  // Level 2 or 3 never answers 0.7, whatever it lists.
  const level2 = { ...level1AssertionOnly, keyAssurance: { level: 2 } };
  assert.equal(stepUpAnswerTypeFor(SHOW_0_2, level2), APPROVE_RESPONSE_0_8);
  // show 0.1 is answered 0.7 whatever the document.
  assert.equal(stepUpAnswerTypeFor(SHOW_0_1, level2), APPROVE_RESPONSE_0_7);

  const shown = { show: SHOW_0_2, subject: SUBJECT, request: { challenge: "c" } };
  assert.equal(buildStepUpAnswer(VTC, shown, {}, level1AssertionOnly).type, APPROVE_RESPONSE_0_7);
  assert.equal(buildStepUpAnswer(VTC, shown, {}).type, APPROVE_RESPONSE_0_8);
});

test("VTI-LNK-129: 0.2 is tried first, and only a version or type refusal lets the read go again at 0.1", () => {
  assert.deepEqual(STEP_UP_SHOW_TYPES, [SHOW_0_2, SHOW_0_1]);
  assert.equal(isUnservedShowRefusal("unsupportedVersion"), true);
  assert.equal(isUnservedShowRefusal("unsupportedType"), true);
  assert.equal(isUnservedShowRefusal("auth/step-up/requests/show:notFound"), false, "the handle's refusal is final");
  for (const code of ["notFound", "proofInvalid", "http-404", "network", undefined]) {
    assert.equal(isUnservedShowRefusal(code), false, String(code));
  }
});

test("an unknown requests/show version is refused before anything is sent or asked", async () => {
  const show03 = "https://trusttasks.org/spec/auth/step-up/requests/show/0.3";
  assert.throws(() => buildStepUpShow(SUBJECT, VTC, HANDLE, show03), OobReplyInvalidError);
  assert.throws(() => stepUpAnswerTypeFor(show03), OobReplyInvalidError);
  assert.throws(() => stepUpAnswerTypeFor(`${SHOW_0_2}#response`), OobReplyInvalidError);
  await assert.rejects(
    checkStepUpShown({ request: await requestDoc(), operation: OP }, { ...want, now: Date.now() }, show03),
    OobReplyInvalidError,
  );
  const shown = { show: show03, subject: SUBJECT, request: { challenge: "c" } };
  assert.throws(() => buildStepUpAnswer(VTC, shown, {}), OobReplyInvalidError);
});
