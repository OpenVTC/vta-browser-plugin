// Find a time, the member's agenda and scheduling-poll answering: the tasks the
// wallet asks its own agent, with only the members given (VTI-PEV-050 – 063,
// VTI-CAL-062, VTI-CAL-080 – 084).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  FINDTIME_MAX_INVITEES,
  FINDTIME_MAX_SLOTS,
  FINDTIME_MIN_SLOTS,
  findTimeClose,
  findTimeCreate,
  findTimeDelete,
  findTimeInvitedAnswer,
  findTimeInvitedList,
  findTimeInvitedShow,
  findTimeList,
  findTimeSettingsSet,
  findTimeSettingsShow,
  findTimeShow,
} from "../dist/findtime/index.js";
import { minRelayBudgetMs } from "../dist/vta/budget.js";
import {
  calendarAgendaAdd,
  calendarAgendaList,
  calendarAgendaRemove,
  calendarPollsSettingsSet,
  calendarPollsSettingsShow,
} from "../dist/calendar/index.js";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const HOST = "did:webvh:QmBob:people.example";
const COMMUNITY = "did:webvh:QmCommunity:community.example";
const SPEC = "https://trusttasks.org/spec/";

function recordingSender(reply) {
  const sent = [];
  return {
    sent,
    async send(envelope, opts) {
      sent.push({ envelope, opts });
      return reply;
    },
  };
}

test("vti_pev_050: the bounds are the task's own", () => {
  assert.equal(FINDTIME_MIN_SLOTS, 2);
  assert.equal(FINDTIME_MAX_SLOTS, 30);
  assert.equal(FINDTIME_MAX_INVITEES, 64);
});

test("host side: create, show, list, close (with or without a time) and delete", async () => {
  const s = recordingSender({ request: {} });
  const when = { start: "2027-03-01T10:00:00", timeZone: "Europe/London", duration: "PT1H" };
  await findTimeCreate(s, AGENT, {
    contextId: "personal",
    host: HOST,
    title: "Planning",
    slots: [
      { slotId: "a", when },
      { slotId: "b", when },
    ],
    voters: "hostsOnly",
    invitees: ["did:key:zCarol"],
    closesAt: undefined,
  });
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/findtime/create/0.1`);
  assert.equal("closesAt" in s.sent[0].envelope.payload, false);
  assert.equal(s.sent[0].envelope.recipient, AGENT.service.did);
  await findTimeShow(s, AGENT, "personal", "ft_1");
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "personal", requestId: "ft_1" });
  await findTimeList(s, AGENT, "personal");
  assert.deepEqual(s.sent[2].envelope.payload, { contextId: "personal" });
  await findTimeClose(s, AGENT, "personal", "ft_1");
  assert.deepEqual(s.sent[3].envelope.payload, { contextId: "personal", requestId: "ft_1" });
  await findTimeClose(s, AGENT, "personal", "ft_1", "b");
  assert.deepEqual(s.sent[4].envelope.payload, { contextId: "personal", requestId: "ft_1", chosenSlotId: "b" });
  await findTimeDelete(s, AGENT, "personal", "ft_1");
  assert.equal(s.sent[5].envelope.type, `${SPEC}vta/findtime/delete/0.1`);
});

test("vti_pev_062_063: invitee side reads as the invited identifier and answers per time", async () => {
  const s = recordingSender({ request: {} });
  await findTimeInvitedList(s, AGENT, "personal", "open");
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "personal", status: "open" });
  await findTimeInvitedShow(s, AGENT, "personal", HOST, "ft_1");
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "personal", host: HOST, requestId: "ft_1" });
  await findTimeInvitedAnswer(s, AGENT, "personal", HOST, "ft_1", [
    { slotId: "a", choice: "yes" },
    { slotId: "b", choice: "no" },
  ]);
  assert.deepEqual(s.sent[2].envelope.payload, {
    contextId: "personal",
    host: HOST,
    requestId: "ft_1",
    answers: [
      { slotId: "a", choice: "yes" },
      { slotId: "b", choice: "no" },
    ],
  });
});

test("vti_pev_060: the per-host choice is set and shown in a context", async () => {
  const s = recordingSender({ choice: {} });
  await findTimeSettingsSet(s, AGENT, "personal", HOST, true, ["work"]);
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "personal", host: HOST, enabled: true, alsoCount: ["work"] });
  await findTimeSettingsShow(s, AGENT, "personal");
  assert.equal(s.sent[1].envelope.type, `${SPEC}vta/findtime/settings/show/0.1`);
});

test("vti_cal_062: a community's polls are answered by the agent only where chosen", async () => {
  const s = recordingSender({ choice: {} });
  await calendarPollsSettingsSet(s, AGENT, "c", COMMUNITY, false);
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c", community: COMMUNITY, enabled: false });
  await calendarPollsSettingsShow(s, AGENT, "c");
  assert.equal(s.sent[1].envelope.type, `${SPEC}vta/calendar/polls/settings/show/0.1`);
});

test("vti_cal_080_083: the agenda adds, lists and removes sessions; a seat only where asked", async () => {
  const s = recordingSender({ items: [] });
  await calendarAgendaAdd(s, AGENT, "c", COMMUNITY, "evt_aaaaaaaaaaaaaaaa", "ses_aaaaaaaaaaaaaaaa", true);
  assert.deepEqual(s.sent[0].envelope.payload, {
    contextId: "c",
    community: COMMUNITY,
    eventId: "evt_aaaaaaaaaaaaaaaa",
    sessionId: "ses_aaaaaaaaaaaaaaaa",
    reserveSeat: true,
  });
  await calendarAgendaList(s, AGENT, "c");
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "c" });
  await calendarAgendaRemove(s, AGENT, "c", COMMUNITY, "evt_aaaaaaaaaaaaaaaa", "ses_aaaaaaaaaaaaaaaa");
  assert.equal("keepSeat" in s.sent[2].envelope.payload, false);
});

test("calls that wait for other people's agents have longer, and the others are not", async () => {
  const s = recordingSender({});
  await findTimeCreate(s, AGENT, { contextId: "personal" });
  await findTimeClose(s, AGENT, "personal", "req_1");
  await findTimeDelete(s, AGENT, "personal", "req_1");
  await findTimeInvitedShow(s, AGENT, "personal", HOST, "req_1");
  await findTimeInvitedAnswer(s, AGENT, "personal", HOST, "req_1", []);
  await findTimeSettingsSet(s, AGENT, "personal", HOST, true);
  assert.deepEqual(s.sent.map((c) => c.opts.timeoutMs), Array(6).fill(minRelayBudgetMs()));
  s.sent.length = 0;
  await findTimeShow(s, AGENT, "personal", "req_1");
  await findTimeList(s, AGENT, "personal");
  await findTimeInvitedList(s, AGENT, "personal");
  await findTimeSettingsShow(s, AGENT, "personal");
  assert.deepEqual(s.sent.map((c) => c.opts.timeoutMs), Array(4).fill(undefined));
});
