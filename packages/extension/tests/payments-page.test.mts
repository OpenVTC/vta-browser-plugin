// A portal page's `window.vtaWallet.payments.enrolApprover`.
//
// The gates run here as they run in the background, against fakes for the
// browser, the offscreen document and the approver store: the page must be the
// community's portal by its DID document, the member must be one of the
// wallet's own identities there, and nothing is signed until the person
// approves with the approver's gesture. The approver's statement is over the
// challenge the community issued, bound to its enrolment id, and the device the
// community bound must be the one enrolled. Then the core builders and the
// answer checks the offscreen half relies on.

import test from "node:test";
import assert from "node:assert/strict";

import { PaymentsPageGates, paymentsPageParamsRefusal, type PaymentsPageDeps } from "../src/payments-page.ts";
import type { OffscreenPaymentsPageOp } from "../src/bridge-protocol.ts";
import type { ApproverConsentRequest } from "../src/approver-policy.ts";
import {
  PAYMENT_APPROVER_ENROL_FINISH,
  PAYMENT_APPROVER_ENROL_START,
  buildPaymentApproverFinish,
  buildPaymentApproverStart,
  paymentApproverEnrolledOf,
  paymentApproverStartOf,
} from "@openvtc/pnm-core/vtc";

const HOST = "did:webvh:QmHost:acme.example";
const PORTAL = "https://members.acme.example";
const ENDPOINT = "https://vtc.acme.example/v1/trust-tasks";
const MEMBER = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";
const OTHER = "did:key:z6MkOtherOtherOtherOtherOtherOtherOtherOther";
const APPROVER = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
const VTA = { vtaDid: "did:webvh:QmVta:vta.example" };
const STARTED = {
  enrollmentId: "enr_0f4c2a9b7d1e3a5c",
  challenge: "Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0",
  audience: HOST,
  expiresAt: "2026-12-18T12:05:00Z",
};
const STATEMENT = { id: "urn:uuid:statement", type: "attest", proof: {} };

function harness(
  opts: { members?: string[]; approve?: boolean; reach?: boolean; known?: string; signs?: string } = {},
) {
  const asked: OffscreenPaymentsPageOp[] = [];
  const prompts: ApproverConsentRequest[] = [];
  const signed: Array<Record<string, unknown>> = [];
  const deps: PaymentsPageDeps = {
    async active() {
      return { ok: true, vta: VTA };
    },
    async offscreen(_vta, op) {
      asked.push(op);
      switch (op.op) {
        case "portal":
          return { ok: true, result: { portalOrigin: PORTAL, endpoint: ENDPOINT } };
        case "members":
          return {
            ok: true,
            result: (opts.members ?? [MEMBER]).map((did) => ({ did, communityName: "Acme Guild" })),
          };
        case "start":
          return { ok: true, result: STARTED };
        case "finish":
          return {
            ok: true,
            result: { approver: { approverDid: op.approverDid, label: op.label, enrolledAt: "2026-12-18T12:01:00Z" } },
          };
      }
    },
    async canReach() {
      return opts.reach ?? true;
    },
    async approverDid() {
      return opts.known;
    },
    async prompt(view) {
      prompts.push(view);
      return opts.approve === false ? { approved: false } : { approved: true, prfOutputB64u: "cHJm" };
    },
    async signEnrol(params, prf) {
      signed.push({ ...params, prf });
      return { ok: true, result: { statement: STATEMENT, approverDid: opts.signs ?? APPROVER } };
    },
    now: () => 0,
  };
  return { gates: new PaymentsPageGates(deps), asked, prompts, signed };
}

test("only enrolApprover, with a DID, an optional member and label and nothing else, is a call", () => {
  assert.equal(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST }), null);
  assert.equal(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, member: MEMBER, label: "Laptop" }), null);
  assert.ok(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, approverDid: APPROVER }), "the page never names a key");
  assert.ok(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, label: "" }));
  assert.ok(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, label: "x".repeat(65) }));
  assert.ok(paymentsPageParamsRefusal({ op: "revokeApprover", hostDid: HOST }));
  assert.ok(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: "acme" }));
  assert.ok(paymentsPageParamsRefusal(null));
});

test("a page that is not the community's portal is refused before anything is shown or signed", async () => {
  const h = harness();
  const res = await h.gates.handle("https://evil.example", { op: "enrolApprover", hostDid: HOST });
  assert.equal(res.ok, false);
  assert.equal((res as { code?: string }).code, "originNotPermitted");
  assert.deepEqual(h.asked.map((o) => o.op), ["portal"]);
  assert.equal(h.prompts.length, 0);
  assert.equal(h.signed.length, 0);
});

test("an endpoint the wallet may not reach is refused before the person is asked", async () => {
  const h = harness({ reach: false });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  assert.equal((res as { code?: string }).code, "hostPermissionRequired");
  assert.equal(h.prompts.length, 0);
});

test("a member the wallet does not hold, or an ambiguous one, is refused before the person is asked", async () => {
  let h = harness();
  let res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, member: OTHER });
  assert.equal((res as { code?: string }).code, "identityUnknown");
  h = harness({ members: [MEMBER, OTHER] });
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  assert.equal((res as { code?: string }).code, "identityAmbiguous");
  assert.equal(h.prompts.length, 0);
});

test("a declined prompt signs nothing and sends nothing", async () => {
  const h = harness({ approve: false });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  assert.equal((res as { code?: string }).code, "declined");
  assert.deepEqual(h.asked.map((o) => o.op), ["portal", "members"]);
  assert.equal(h.signed.length, 0);
});

test("approved: start as the member, the approver's statement over its challenge, then finish with it", async () => {
  const h = harness({ known: APPROVER });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, label: "Work laptop" });
  assert.deepEqual(res, {
    ok: true,
    result: { approverDid: APPROVER, label: "Work laptop", enrolledAt: "2026-12-18T12:01:00Z" },
  });
  // The person saw the community, the identity, the device and the label, as a
  // payments enrolment, before anything was signed.
  assert.equal(h.prompts.length, 1);
  assert.deepEqual(h.prompts[0], {
    kind: "paymentEnrol",
    origin: PORTAL,
    audience: HOST,
    subject: MEMBER,
    communityName: "Acme Guild",
    approverDid: APPROVER,
    label: "Work laptop",
  });
  assert.deepEqual(h.asked.map((o) => o.op), ["portal", "members", "start", "finish"]);
  assert.deepEqual(h.signed, [
    {
      audience: HOST,
      subject: MEMBER,
      purpose: "enrol",
      challenge: STARTED.challenge,
      boundTo: STARTED.enrollmentId,
      prf: "cHJm",
    },
  ]);
  assert.deepEqual(h.asked[3], {
    op: "finish",
    hostDid: HOST,
    member: MEMBER,
    enrollmentId: STARTED.enrollmentId,
    approverDid: APPROVER,
    statement: STATEMENT,
    label: "Work laptop",
  });
});

test("an approver other than the one shown is never enrolled", async () => {
  const h = harness({ known: APPROVER, signs: OTHER });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  assert.equal(res.ok, false);
  assert.deepEqual(h.asked.map((o) => o.op), ["portal", "members", "start"]);
});

test("the core builds both documents as the member, to the community, and checks each answer", () => {
  const start = buildPaymentApproverStart(MEMBER, HOST);
  assert.equal(start.type, PAYMENT_APPROVER_ENROL_START);
  assert.equal(start.issuer, MEMBER);
  assert.equal(start.recipient, HOST);
  assert.deepEqual(start.payload, {});
  assert.match(PAYMENT_APPROVER_ENROL_START, /^https:\/\/trust-tasks\.affinidi\.com\/spec\/payments\/community\/approvers\/enrol\/start\/0\.1$/);

  const finish = buildPaymentApproverFinish(MEMBER, HOST, STARTED.enrollmentId, APPROVER, STATEMENT, "Laptop");
  assert.equal(finish.type, PAYMENT_APPROVER_ENROL_FINISH);
  assert.deepEqual(finish.payload, {
    enrollmentId: STARTED.enrollmentId,
    approverDid: APPROVER,
    label: "Laptop",
    statement: STATEMENT,
  });

  assert.deepEqual(paymentApproverStartOf(STARTED, HOST), STARTED);
  assert.throws(() => paymentApproverStartOf({ ...STARTED, audience: OTHER }, HOST), /audience/);
  assert.throws(() => paymentApproverStartOf({ ...STARTED, challenge: "short" }, HOST), /challenge/);

  const bound = { approver: { approverDid: APPROVER, enrolledAt: "2026-12-18T12:01:00Z" } };
  assert.deepEqual(paymentApproverEnrolledOf(bound, APPROVER), bound);
  assert.throws(() => paymentApproverEnrolledOf(bound, OTHER), /not the device/);
});
