// Events the member hosts and invitations from people, in the console: a draft
// read against `vta/events/create/0.1`'s bounds before it is sent, the acts each
// state allows, and what an answer does said before it is sent
// (VTI-PEV-001 – 037).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  answerWords,
  capacityOf,
  eventTitleProblem,
  hostedActs,
  invitedStateWords,
  inviteesOf,
  whenOf,
  whenWords,
} from "../src/manager/events-words.ts";

const HOST = "did:webvh:QmBob:people.example";

test("a draft's time: a local start with seconds, a zone and a JSCalendar duration", () => {
  assert.deepEqual(whenOf("2027-03-01T18:00", 120, "Europe/London"), {
    ok: true,
    when: { start: "2027-03-01T18:00:00", timeZone: "Europe/London", duration: "PT2H" },
  });
  assert.deepEqual(whenOf("2027-03-01T18:00", 1530, "UTC"), {
    ok: true,
    when: { start: "2027-03-01T18:00:00", timeZone: "UTC", duration: "P1DT1H30M" },
  });
  assert.equal(whenOf("", 60, "UTC").ok, false);
  assert.equal(whenOf("2027-03-01T18:00", 0, "UTC").ok, false);
  assert.equal(whenOf("2027-03-01T18:00", 60, "not a zone!").ok, false);
  assert.equal(whenWords({ start: "2027-03-01T18:00:00", timeZone: "UTC", duration: "PT2H" }), "2027-03-01 18:00 (UTC), PT2H");
});

test("title, capacity and invitees are read before sending", () => {
  assert.equal(eventTitleProblem(""), "Give the event a title.");
  assert.equal(eventTitleProblem("Dinner"), null);
  assert.deepEqual(capacityOf(""), { ok: true });
  assert.deepEqual(capacityOf("12"), { ok: true, capacity: 12 });
  assert.equal(capacityOf("0").ok, false);
  assert.equal(capacityOf("ten").ok, false);
  assert.deepEqual(inviteesOf("did:key:zA did:key:zB", HOST), { ok: true, invitees: ["did:key:zA", "did:key:zB"] });
  assert.equal(inviteesOf("did:key:zA did:key:zA", HOST).ok, false);
  assert.equal(inviteesOf(HOST, HOST).ok, false);
  assert.equal(inviteesOf("bob", HOST).ok, false);
});

test("vti_pev_004: a draft is published or deleted; a published event cancelled and invited to; a cancelled one only deleted", () => {
  assert.deepEqual(hostedActs("draft"), { publish: true, cancel: false, remove: true, invite: false });
  assert.deepEqual(hostedActs("published"), { publish: false, cancel: true, remove: false, invite: true });
  assert.deepEqual(hostedActs("cancelled"), { publish: false, cancel: false, remove: true, invite: false });
});

test("vti_pev_032_036: an invitation's state and what an answer does, said before it is sent", () => {
  assert.equal(invitedStateWords("inForce"), "open");
  assert.equal(invitedStateWords("withdrawn"), "withdrawn by the host");
  assert.match(answerWords("going"), /as the identity they invited/);
  assert.match(answerWords("withdraw"), /withdraws your registration/);
});
