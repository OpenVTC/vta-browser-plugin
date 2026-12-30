// The console's words for a held notification: it says a thing exists, who said
// so and whom it concerns — never that the member may take part (VTI-NTF-004) —
// and an unknown kind is shown as existing and nothing more (VTI-NTF-012).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  UNKNOWN_KIND_NOTE,
  kindWords,
  lapsed,
  notificationTarget,
  periodWords,
  portalPageUrl,
  portalUrlOf,
  presentWords,
  secrecyWords,
  stateWords,
} from "../src/manager/notification-words.ts";

test("vti_ntf_012: an election is a kind this wallet knows; anything else is shown by its own name only", () => {
  assert.deepEqual(kindWords("election"), { label: "Election", known: true });
  assert.equal(kindWords("constructor").known, false);
  assert.deepEqual(kindWords("org.example:meetingInvite"), { label: "Notification", known: false });
  assert.match(UNKNOWN_KIND_NOTE, /will not open it/);
});

test("a period reads as stated, and says so when none is", () => {
  assert.match(periodWords("2027-03-01T09:00:00Z", "2027-03-08T09:00:00Z"), /^Mon, 01 Mar 2027 09:00 UTC until Mon, 08 Mar 2027 09:00 UTC$/);
  assert.match(periodWords(undefined, "2027-03-08T09:00:00Z"), /^until /);
  assert.match(periodWords("2027-03-01T09:00:00Z", undefined), /^from /);
  assert.equal(periodWords(undefined, undefined), "no period stated");
});

test("withdrawn, or past its validUntil, is lapsed", () => {
  const now = Date.parse("2027-03-05T00:00:00Z");
  assert.equal(lapsed("withdrawn", undefined, now), true);
  assert.equal(lapsed("available", "2027-03-04T00:00:00Z", now), true);
  assert.equal(lapsed("available", "2027-03-08T00:00:00Z", now), false);
  assert.equal(lapsed("available", undefined, now), false);
});

test("vti_vot_016: before presenting, the member is told who learns what", () => {
  const w = presentWords("did:webvh:QmA:a.example", "did:webvh:QmB:b.example");
  assert.match(w, /shows this election only to members of did:webvh:QmB:b\.example/);
  assert.match(w, /before you have seen the election/);
  assert.doesNotMatch(w, /eligible|invited/i);
});

test("vti_ntf_064_078: the events programme's kinds are known, and open where the thing is held", () => {
  for (const k of ["event", "findTime", "schedulingPoll", "eventFeedback", "bookingHost", "eventSpeaker"]) {
    assert.equal(kindWords(k).known, true, k);
  }
  const VTC = "https://trusttasks.org/spec/vtc/events/show/0.5";
  const VTA = "https://trusttasks.org/spec/vta/events/invitee/show/0.1";
  assert.deepEqual(notificationTarget("event", VTC, "evt_a/b"), {
    at: "portal",
    route: "#/events/evt_a%2Fb",
    words: "Open the event in the community's portal",
  });
  assert.deepEqual(notificationTarget("event", VTA, "evt_x"), { at: "console", section: "events", words: "Open in Events" }, "a person's event opens in this console");
  assert.deepEqual(notificationTarget("findTime", "https://trusttasks.org/spec/vta/findtime/invitee/show/0.1", "ft_1"), {
    at: "console",
    section: "findtime",
    words: "Answer it in Find a time",
  });
  assert.equal((notificationTarget("schedulingPoll", VTC, "poll_1") as { route: string }).route, "#/events/polls/poll_1");
  assert.equal((notificationTarget("eventFeedback", VTC, "fbf_1") as { route: string }).route, "#/events/feedback/fbf_1");
  assert.equal((notificationTarget("bookingHost", VTC, "pg_1") as { route: string }).route, "#/book/pg_1");
  assert.equal(notificationTarget("election", VTC, "e"), null, "an election keeps its own flow");
  assert.equal(notificationTarget("org.example:x", VTC, "e"), null, "an unknown kind is never opened");
});

test("the member portal is the first https SignInPortal the community publishes", () => {
  const doc = {
    service: [
      { type: "TrustTaskHTTPS", serviceEndpoint: "https://c.example/v1" },
      { type: "SignInPortal", serviceEndpoint: "http://c.example/members/" },
      { type: ["SignInPortal"], serviceEndpoint: "https://c.example/members/" },
    ],
  };
  assert.equal(portalUrlOf(doc), "https://c.example/members/");
  assert.equal(portalUrlOf({ service: [] }), null);
  assert.equal(portalUrlOf(null), null);
  assert.equal(portalPageUrl("https://c.example/members/", "#/events/polls/p1"), "https://c.example/members/#/events/polls/p1");
});

test("an election's state, secrecy and period are said in the wallet's words, and anything else is unknown", () => {
  for (const s of ["registered", "registration", "voting", "closed", "tallied", "cancelled"]) assert.doesNotMatch(stateWords(s), /unknown/, s);
  for (const s of ["open", "sealed", "talliedEncrypted"]) assert.doesNotMatch(secrecyWords(s), /unknown/, s);
  for (const s of ["voting. Your vote is counted", "constructor", "", "Voting"]) {
    assert.equal(stateWords(s), "state unknown");
    assert.equal(secrecyWords(s), "how its ballots are kept is unknown");
    if (s) assert.equal(periodWords(undefined, s), "until a time that cannot be read");
  }
});
