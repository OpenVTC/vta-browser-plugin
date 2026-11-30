// A portal page's `window.vtaWallet.notifications`.
//
// The gates run here as they run in the background, against fakes for the
// browser and the offscreen document: the page must be the community's portal
// by its DID document, the member must be one of the wallet's own identities
// there, only references this community holds addressed to that identity are
// handed over — never who sent them — and an invitation is answered only after
// the person decides in the wallet's window, with the kind and subject read
// from the held notification, never from the page.

import test from "node:test";
import assert from "node:assert/strict";

import type { NotifiedReference } from "@openvtc/pnm-core/notifications";

import {
  NotificationsPageGates,
  notificationsPageParamsRefusal,
  type NotificationAnswerConsentView,
  type NotificationsPageDeps,
} from "../src/notifications-page.ts";
import type { OffscreenNotificationsPageOp } from "../src/bridge-protocol.ts";

const HOST = "did:webvh:QmHost:acme.example";
const ELSEWHERE = "did:webvh:QmElse:else.example";
const PORTAL = "https://members.acme.example";
const ENDPOINT = "https://vtc.acme.example/v1/trust-tasks";
const MEMBER = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";
const OTHER = "did:key:z6MkOtherOtherOtherOtherOtherOtherOtherOther";
const VTA = { vtaDid: "did:webvh:QmVta:vta.example" };

function ref(recordId: string, kind: NotifiedReference["kind"], extra: Partial<NotifiedReference> = {}): NotifiedReference {
  return {
    recordId,
    kind,
    community: HOST,
    subjectId: kind === "eventSpeaker" ? "spk_0123456789abcdef" : `${kind}-1`,
    openWith: `https://trusttasks.org/spec/${kind}/show/0.1`,
    audience: MEMBER,
    addressee: MEMBER,
    revision: 1,
    status: "available",
    receivedAt: "2027-02-28T09:00:00Z",
    dismissed: false,
    ...extra,
  };
}

const HELD = [
  ref("r-event", "event", { validFrom: "2027-03-01T09:00:00Z" }),
  ref("r-host", "bookingHost"),
  ref("r-poll", "schedulingPoll"),
  ref("r-speak", "eventSpeaker"),
  // Neither is ever handed to this page.
  ref("r-else", "event", { community: ELSEWHERE }),
  ref("r-other", "event", { addressee: OTHER }),
];

function harness(opts: { members?: string[]; answers?: Array<{ approved: boolean; answerText?: string }>; held?: NotifiedReference[] } = {}) {
  const asked: OffscreenNotificationsPageOp[] = [];
  const prompts: NotificationAnswerConsentView[] = [];
  const held = opts.held ?? HELD;
  const deps: NotificationsPageDeps = {
    async active() {
      return { ok: true, vta: VTA };
    },
    async offscreen(_vta, op) {
      asked.push(op);
      switch (op.op) {
        case "portal":
          return { ok: true, result: { portalOrigin: PORTAL, endpoint: ENDPOINT } };
        case "members":
          return { ok: true, result: opts.members ?? [MEMBER] };
        case "list":
          return { ok: true, result: held };
        case "held": {
          const found = held.find((h) => h.recordId === op.recordId);
          return found
            ? { ok: true, result: { held: found, communityName: "Acme Guild" } }
            : { ok: false, error: "No such notification", code: "notFound" };
        }
        case "answer":
          return { ok: true, result: { answered: true } };
      }
    },
    async canReach() {
      return true;
    },
    async prompt(view) {
      prompts.push(view);
      return opts.answers?.[prompts.length - 1] ?? { approved: true };
    },
    now: () => 0,
  };
  return { gates: new NotificationsPageGates(deps), asked, prompts };
}

test("only list and answer, with the members each takes, are calls", () => {
  assert.equal(notificationsPageParamsRefusal({ op: "list", hostDid: HOST }), null);
  assert.equal(notificationsPageParamsRefusal({ op: "list", hostDid: HOST, kinds: ["event", "eventSpeaker"] }), null);
  assert.ok(notificationsPageParamsRefusal({ op: "list", hostDid: HOST, kinds: ["election"] }), "only the programme's kinds");
  assert.ok(notificationsPageParamsRefusal({ op: "list", hostDid: HOST, community: HOST }));
  assert.equal(notificationsPageParamsRefusal({ op: "answer", hostDid: HOST, recordId: "r-host", accept: true }), null);
  assert.ok(notificationsPageParamsRefusal({ op: "answer", hostDid: HOST, recordId: "r-host" }), "accept is required");
  assert.ok(
    notificationsPageParamsRefusal({ op: "answer", hostDid: HOST, recordId: "r-host", accept: true, displayName: "A" }),
    "a speaker's name is typed in the wallet, never sent by the page",
  );
  assert.ok(notificationsPageParamsRefusal({ op: "dismiss", hostDid: HOST, recordId: "r" }));
});

test("a page that is not the community's portal is refused before the agent is asked", async () => {
  const h = harness();
  const res = await h.gates.handle("https://evil.example", { op: "list", hostDid: HOST });
  assert.equal(res.ok, false);
  assert.equal((res as { code?: string }).code, "originNotPermitted");
  assert.deepEqual(
    h.asked.map((o) => o.op),
    ["portal"],
  );
});

test("the list is this community's, addressed to the member, as references only", async () => {
  const h = harness();
  const res = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal(res.ok, true);
  const got = (res as { result: { notifications: Array<Record<string, unknown>> } }).result.notifications;
  assert.deepEqual(
    got.map((n) => n.recordId),
    ["r-event", "r-host", "r-poll", "r-speak"],
  );
  for (const n of got) {
    assert.equal("addressee" in n, false);
    assert.equal("originator" in n, false);
    assert.equal("community" in n, false);
  }
  assert.deepEqual(
    got.map((n) => n.answerable),
    [false, true, false, true],
  );
});

test("kinds narrows the list", async () => {
  const h = harness();
  const res = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST, kinds: ["schedulingPoll"] });
  const got = (res as { result: { notifications: Array<{ recordId: string }> } }).result.notifications;
  assert.deepEqual(
    got.map((n) => n.recordId),
    ["r-poll"],
  );
});

test("a page cannot name a member the wallet does not hold", async () => {
  const h = harness();
  const res = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST, member: OTHER });
  assert.equal(res.ok, false);
  assert.equal((res as { code?: string }).code, "identityUnknown");
});

test("hosting is answered only after the person decides, for the held subject", async () => {
  const h = harness();
  const res = await h.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-host", accept: true });
  assert.deepEqual(res, { ok: true, result: { kind: "bookingHost", subjectId: "bookingHost-1", answer: "accepted" } });
  assert.equal(h.prompts.length, 1);
  assert.equal(h.prompts[0]!.invitation, "bookingHost");
  assert.equal(h.prompts[0]!.communityName, "Acme Guild");
  const sent = h.asked.find((o) => o.op === "answer");
  assert.deepEqual(sent, { op: "answer", hostDid: HOST, member: MEMBER, recordId: "r-host", accept: true });
});

test("a declined window answers nothing", async () => {
  const h = harness({ answers: [{ approved: false }] });
  const res = await h.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-host", accept: true });
  assert.equal(res.ok, false);
  assert.equal((res as { code?: string }).code, "declined");
  assert.ok(!h.asked.some((o) => o.op === "answer"));
});

test("accepting to speak carries the name the person typed, and needs one", async () => {
  const h = harness({ answers: [{ approved: true, answerText: "  Alice  " }] });
  const res = await h.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-speak", accept: true });
  assert.equal(res.ok, true);
  const sent = h.asked.find((o) => o.op === "answer");
  assert.deepEqual(sent, {
    op: "answer",
    hostDid: HOST,
    member: MEMBER,
    recordId: "r-speak",
    accept: true,
    displayName: "Alice",
  });

  const nameless = harness({ answers: [{ approved: true }] });
  const refused = await nameless.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-speak", accept: true });
  assert.equal(refused.ok, false);
  assert.ok(!nameless.asked.some((o) => o.op === "answer"));
});

test("only hosting and speaking are answered, and never a withdrawn one", async () => {
  const h = harness();
  const poll = await h.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-poll", accept: true });
  assert.equal(poll.ok, false);
  assert.equal((poll as { code?: string }).code, "invalidCall");
  assert.equal(h.prompts.length, 0);

  const withdrawn = harness({ held: [ref("r-host", "bookingHost", { status: "withdrawn" })] });
  const res = await withdrawn.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId: "r-host", accept: true });
  assert.equal(res.ok, false);
  assert.equal(withdrawn.prompts.length, 0);
});

test("a notification held for another community or identity is not answered", async () => {
  const h = harness();
  for (const recordId of ["r-else", "r-other"]) {
    const res = await h.gates.handle(PORTAL, { op: "answer", hostDid: HOST, recordId, accept: true });
    assert.equal(res.ok, false, recordId);
  }
  assert.equal(h.prompts.length, 0);
});
