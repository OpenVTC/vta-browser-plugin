// Events the member hosts and invitations from people: the tasks the wallet
// asks its own agent, with only the members given (VTI-PEV-001 – 037).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  hostedEventCancel,
  hostedEventCreate,
  hostedEventDelete,
  hostedEventInvite,
  hostedEventList,
  hostedEventPublish,
  hostedEventRegistrations,
  hostedEventRevokeInvitation,
  hostedEventShow,
  hostedEventUpdate,
  invitedEventRespond,
  invitedEventShow,
  invitedEventsList,
} from "../dist/events/index.js";
import { minRelayBudgetMs } from "../dist/vta/budget.js";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const HOST = "did:webvh:QmBob:people.example";
const EVT = "evt_aaaaaaaaaaaaaaaa";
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

test("events you host: create, update, publish, cancel, delete, list, show", async () => {
  const s = recordingSender({ event: {} });
  const when = { start: "2027-03-01T18:00:00", timeZone: "Europe/London", duration: "PT2H" };
  await hostedEventCreate(s, AGENT, {
    contextId: "personal",
    host: HOST,
    title: "Dinner",
    when,
    registration: { mode: "open" },
    roster: "hidden",
    description: undefined,
  });
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/events/create/0.1`);
  assert.equal("description" in s.sent[0].envelope.payload, false);
  await hostedEventUpdate(s, AGENT, EVT, { title: "Dinner at mine" });
  assert.deepEqual(s.sent[1].envelope.payload, { eventId: EVT, title: "Dinner at mine" });
  await hostedEventPublish(s, AGENT, EVT);
  assert.deepEqual(s.sent[2].envelope.payload, { eventId: EVT });
  await hostedEventCancel(s, AGENT, EVT);
  assert.deepEqual(s.sent[3].envelope.payload, { eventId: EVT });
  await hostedEventCancel(s, AGENT, EVT, "Rained off");
  assert.deepEqual(s.sent[4].envelope.payload, { eventId: EVT, reason: "Rained off" });
  await hostedEventDelete(s, AGENT, EVT);
  assert.equal(s.sent[5].envelope.type, `${SPEC}vta/events/delete/0.1`);
  await hostedEventList(s, AGENT, { contextIds: ["personal"] });
  assert.deepEqual(s.sent[6].envelope.payload, { contextIds: ["personal"] });
  await hostedEventShow(s, AGENT, EVT);
  assert.equal(s.sent[7].envelope.recipient, AGENT.service.did);
});

test("vti_pev_010_013: invitations are sent and revoked through the agent", async () => {
  const s = recordingSender({ invitations: [] });
  await hostedEventInvite(s, AGENT, EVT, ["did:key:zCarol"]);
  assert.deepEqual(s.sent[0].envelope.payload, { eventId: EVT, invitees: ["did:key:zCarol"] });
  await hostedEventRevokeInvitation(s, AGENT, EVT, "inv_1");
  assert.deepEqual(s.sent[1].envelope.payload, { eventId: EVT, invitationId: "inv_1" });
  await hostedEventRegistrations(s, AGENT, EVT);
  assert.equal(s.sent[2].envelope.type, `${SPEC}vta/events/registrations/list/0.1`);
});

test("vti_pev_032_036: invitations from people are listed, read and answered as the invited identifier", async () => {
  const s = recordingSender({ items: [] });
  await invitedEventsList(s, AGENT, "personal");
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "personal" });
  await invitedEventsList(s, AGENT, "personal", ["inForce"]);
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "personal", states: ["inForce"] });
  await invitedEventShow(s, AGENT, "personal", HOST, EVT);
  assert.deepEqual(s.sent[2].envelope.payload, { contextId: "personal", host: HOST, eventId: EVT });
  await invitedEventRespond(s, AGENT, "personal", HOST, EVT, "going", { guests: 1 });
  assert.deepEqual(s.sent[3].envelope.payload, { contextId: "personal", host: HOST, eventId: EVT, answer: "going", guests: 1 });
  await invitedEventRespond(s, AGENT, "personal", HOST, EVT, "withdraw");
  assert.deepEqual(s.sent[4].envelope.payload, { contextId: "personal", host: HOST, eventId: EVT, answer: "withdraw" });
});

test("calls that wait for other people's agents have longer, and the others are not", async () => {
  const s = recordingSender({});
  await hostedEventCreate(s, AGENT, { contextId: "personal" });
  await hostedEventDelete(s, AGENT, EVT);
  await hostedEventUpdate(s, AGENT, EVT, { title: "Lunch" });
  await hostedEventPublish(s, AGENT, EVT);
  await hostedEventCancel(s, AGENT, EVT);
  await hostedEventInvite(s, AGENT, EVT, ["did:key:zCarol"]);
  await hostedEventRevokeInvitation(s, AGENT, EVT, "inv_1");
  await invitedEventShow(s, AGENT, "personal", HOST, EVT);
  await invitedEventRespond(s, AGENT, "personal", HOST, EVT, "going");
  assert.deepEqual(s.sent.map((c) => c.opts.timeoutMs), Array(9).fill(minRelayBudgetMs()));
  s.sent.length = 0;
  await hostedEventList(s, AGENT);
  await hostedEventShow(s, AGENT, EVT);
  await hostedEventRegistrations(s, AGENT, EVT);
  await invitedEventsList(s, AGENT, "personal");
  assert.deepEqual(s.sent.map((c) => c.opts.timeoutMs), Array(4).fill(undefined));
});
