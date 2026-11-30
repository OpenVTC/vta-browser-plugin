// Finding a time in the console: a draft request read against
// `vta/findtime/create/0.1`'s own bounds before it is sent, and the answers
// read in words (VTI-PEV-050 – 063).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  VOTERS_WORDS,
  answeredByWords,
  bestSlot,
  buildSlots,
  durationOf,
  localDateTime,
  parseInvitees,
  slotWords,
  titleProblem,
} from "../src/manager/findtime-words.ts";

const HOST = "did:webvh:QmBob:people.example";

test("a local date-time gains its seconds; anything else is refused", () => {
  assert.equal(localDateTime("2027-03-01T10:00"), "2027-03-01T10:00:00");
  assert.equal(localDateTime("2027-03-01T10:00:30"), "2027-03-01T10:00:30");
  assert.equal(localDateTime(""), null);
});

test("minutes become a JSCalendar duration", () => {
  assert.equal(durationOf(60), "PT1H");
  assert.equal(durationOf(90), "PT1H30M");
  assert.equal(durationOf(1440), "P1D");
  assert.equal(durationOf(1500), "P1DT1H");
  assert.equal(durationOf(0), null);
});

test("vti_pev_050: 2 to 30 distinct times, each with a start, a length and a zone", () => {
  const s = { start: "2027-03-01T10:00", minutes: 60, timeZone: "Europe/London" };
  const ok = buildSlots([s, { ...s, start: "2027-03-02T10:00" }]);
  assert.ok(ok.ok);
  assert.deepEqual(ok.slots[0], { slotId: "t1", when: { start: "2027-03-01T10:00:00", timeZone: "Europe/London", duration: "PT1H" } });
  assert.equal(ok.slots[1].slotId, "t2");
  assert.equal(buildSlots([s]).ok, false);
  assert.equal(buildSlots(Array.from({ length: 31 }, (_, i) => ({ ...s, start: `2027-03-01T${String(i % 24).padStart(2, "0")}:00` }))).ok, false);
  assert.equal(buildSlots([s, s]).ok, false, "a repeated time");
  assert.equal(buildSlots([s, { ...s, start: "" }]).ok, false);
  assert.equal(buildSlots([s, { ...s, start: "2027-03-02T10:00", timeZone: "not a zone!" }]).ok, false);
});

test("vti_pev_051: 1 to 64 contacts by DID, each once, never the host", () => {
  assert.deepEqual(parseInvitees("did:key:zA, did:key:zB\ndid:key:zC", HOST), { ok: true, invitees: ["did:key:zA", "did:key:zB", "did:key:zC"] });
  assert.equal(parseInvitees("", HOST).ok, false);
  assert.equal(parseInvitees("alice", HOST).ok, false);
  assert.equal(parseInvitees("did:key:zA did:key:zA", HOST).ok, false);
  assert.equal(parseInvitees(HOST, HOST).ok, false);
  assert.equal(parseInvitees(Array.from({ length: 65 }, (_, i) => `did:key:z${i}`).join(" "), HOST).ok, false);
  assert.equal(titleProblem(""), "Give the request a title.");
  assert.equal(titleProblem("Planning"), null);
});

test("the time most can make: most yes, then yes or if-need-be, then the earliest", () => {
  const order = ["t1", "t2", "t3"];
  assert.equal(bestSlot(undefined, order), undefined);
  assert.equal(bestSlot([{ slotId: "t1", yes: 0, ifNeedBe: 0, no: 0 }], order), undefined);
  assert.equal(
    bestSlot(
      [
        { slotId: "t1", yes: 1, ifNeedBe: 0, no: 2 },
        { slotId: "t2", yes: 2, ifNeedBe: 0, no: 1 },
        { slotId: "t3", yes: 2, ifNeedBe: 1, no: 0 },
      ],
      order,
    ),
    "t3",
  );
  assert.equal(
    bestSlot(
      [
        { slotId: "t2", yes: 1, ifNeedBe: 0, no: 0 },
        { slotId: "t1", yes: 1, ifNeedBe: 0, no: 0 },
      ],
      order,
    ),
    "t1",
  );
});

test("words: who answered, who sees what, and a slot's local time", () => {
  assert.equal(answeredByWords("agent"), "your agent answered from your calendar");
  assert.equal(answeredByWords("invitee"), "you answered");
  assert.equal(answeredByWords("none"), "not answered yet");
  assert.match(VOTERS_WORDS.visible, /display name only/);
  assert.equal(slotWords({ start: "2027-03-01T10:00:00", timeZone: "Europe/London", duration: "PT1H30M" }), "2027-03-01 10:00 (Europe/London), 1 h 30 min");
});
