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

import {
  MAX_RESENDS,
  PaymentsPageGates,
  paymentsPageParamsRefusal,
  type HeldEnrolment,
  type PaymentsPageDeps,
} from "../src/payments-page.ts";
import type { OffscreenPaymentsPageOp } from "../src/bridge-protocol.ts";
import type { ApproverConsentRequest } from "../src/approver-policy.ts";
import {
  PAYMENT_APPROVER_ENROL_FINISH,
  PAYMENT_APPROVER_ENROL_START,
  buildPaymentApproverFinish,
  buildPaymentApproverStart,
  paymentApproverEnrolledOf,
  paymentApproverHeldOf,
  paymentApproverStartOf,
  OobRefusedError,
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
const HANDOFF = {
  handle: "AAECAwQFBgcICQoLDA0ODw",
  expiresAt: "2026-12-18T12:05:00Z",
  show: "https://trusttasks.org/spec/auth/step-up/requests/show/0.1",
};

function harness(
  opts: {
    members?: string[];
    approve?: boolean;
    reach?: boolean;
    known?: string;
    signs?: string;
    /** Answers to successive `finish` calls: held, bound, or refused. */
    finishes?: Array<"held" | "bound" | "refused">;
  } = {},
) {
  const asked: OffscreenPaymentsPageOp[] = [];
  const store = new Map<string, HeldEnrolment>();
  let clock = 0;
  let finishes = 0;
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
        case "finish": {
          const answer = opts.finishes?.[finishes++] ?? "bound";
          if (answer === "held") return { ok: true, result: { held: { stepUpHandoff: HANDOFF } } };
          if (answer === "refused") return { ok: false, error: "refused", code: "statementInvalid" };
          return {
            ok: true,
            result: { approver: { approverDid: op.approverDid, label: op.label, enrolledAt: "2026-12-18T12:01:00Z" } },
          };
        }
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
    held: {
      async get(id) {
        return store.get(id);
      },
      async put(h) {
        store.set(h.enrollmentId, h);
      },
      async remove(id) {
        store.delete(id);
      },
    },
    now: () => clock,
  };
  return {
    gates: new PaymentsPageGates(deps),
    asked,
    prompts,
    signed,
    store,
    tick: (ms: number) => {
      clock += ms;
    },
  };
}

test("only enrolApprover, with a DID, an optional member and label and nothing else, is a call", () => {
  assert.equal(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST }), null);
  assert.equal(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, member: MEMBER, label: "Laptop" }), null);
  assert.equal(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId }), null);
  assert.ok(paymentsPageParamsRefusal({ op: "enrolApprover", hostDid: HOST, resume: "" }));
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

test("a later device is held: the page gets the hand-off, and the wallet keeps what it sent", async () => {
  const h = harness({ known: APPROVER, finishes: ["held"] });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, label: "Phone" });
  assert.deepEqual(res, {
    ok: true,
    result: {
      held: { enrollmentId: STARTED.enrollmentId, stepUpHandoff: HANDOFF, heldUntil: new Date(15 * 60 * 1000).toISOString() },
    },
  });
  const kept = h.store.get(STARTED.enrollmentId)!;
  assert.equal(kept.origin, PORTAL);
  assert.equal(kept.member, MEMBER);
  assert.deepEqual(kept.statement, STATEMENT);
});

test("resume sends the identical finish again, without asking or signing anything new", async () => {
  const h = harness({ known: APPROVER, finishes: ["held", "held", "bound"] });
  await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, label: "Phone" });
  const first = h.asked.find((o) => o.op === "finish");
  let res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.ok("held" in (res as { result: object }).result, "not approved yet: still held");
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.deepEqual(res, {
    ok: true,
    result: { approverDid: APPROVER, label: "Phone", enrolledAt: "2026-12-18T12:01:00Z" },
  });
  const sent = h.asked.filter((o) => o.op === "finish");
  assert.equal(sent.length, 3);
  for (const f of sent) assert.deepEqual(f, first);
  assert.equal(h.prompts.length, 1, "asked once, at the first call");
  assert.equal(h.signed.length, 1, "the approver signed once");
  assert.equal(h.store.size, 0, "forgotten once bound");
});

test("resume is refused for another page, another member, after the hold lapses or too many resends", async () => {
  let h = harness({ known: APPROVER, finishes: ["held"] });
  await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  let res = await h.gates.handle("https://evil.example", { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.equal((res as { code?: string }).code, "originNotPermitted");
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: "enr_unknown" });
  assert.equal((res as { code?: string }).code, "enrollmentNotFound");
  h.tick(15 * 60 * 1000);
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.equal((res as { code?: string }).code, "enrollmentNotFound");
  assert.equal(h.store.size, 0);

  h = harness({ known: APPROVER, members: [MEMBER, OTHER], finishes: ["held"] });
  await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, member: MEMBER });
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, member: OTHER, resume: STARTED.enrollmentId });
  assert.equal((res as { code?: string }).code, "enrollmentNotFound");

  h = harness({ known: APPROVER, finishes: Array(MAX_RESENDS + 1).fill("held") });
  await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  for (let i = 0; i < MAX_RESENDS; i++) {
    res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
    assert.equal(res.ok, true);
  }
  res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.equal((res as { code?: string }).code, "enrollmentNotFound");
});

test("a refused resend forgets the enrolment", async () => {
  const h = harness({ known: APPROVER, finishes: ["held", "refused"] });
  await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST });
  const res = await h.gates.handle(PORTAL, { op: "enrolApprover", hostDid: HOST, resume: STARTED.enrollmentId });
  assert.equal((res as { code?: string }).code, "statementInvalid");
  assert.equal(h.store.size, 0);
});

test("only permissionDenied with a requests/show hand-off reads as held", () => {
  const details = { stepUpRequest: {}, stepUpHandoff: HANDOFF };
  const code = "https://trust-tasks.affinidi.com/spec/payments/community/approvers/enrol/finish/0.1:permissionDenied";
  assert.deepEqual(paymentApproverHeldOf(new OobRefusedError("permissionDenied", "x", details)), HANDOFF);
  assert.deepEqual(paymentApproverHeldOf(new OobRefusedError(code, "x", details)), HANDOFF);
  assert.equal(paymentApproverHeldOf(new OobRefusedError("statementInvalid", "x", details)), null);
  assert.equal(paymentApproverHeldOf(new OobRefusedError("permissionDenied", "x")), null);
  assert.equal(
    paymentApproverHeldOf(new OobRefusedError("permissionDenied", "x", { stepUpHandoff: { ...HANDOFF, show: "https://evil.example" } })),
    null,
  );
  assert.equal(paymentApproverHeldOf(new Error("permissionDenied")), null);
});
