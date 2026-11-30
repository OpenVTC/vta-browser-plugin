// The events programme's notification kinds as a portal may be shown them
// (VTI-NTF-064 – 077), and answering an invitation only the member's own key
// may answer (VTI-BKG-061, VTI-EVT-305).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EVENT_PROGRAMME_KINDS,
  isEventProgrammeKind,
  notifiedReferenceOf,
} from "../dist/notifications/index.js";
import {
  BOOKING_HOSTS_ACCEPT_TYPE,
  BOOKING_HOSTS_LEAVE_TYPE,
  EVENT_SPEAKERS_ACCEPT_TYPE,
  EVENT_SPEAKERS_DECLINE_TYPE,
  buildInvitationAnswer,
} from "../dist/vtc/index.js";

const COMMUNITY = "did:webvh:QmCommunity:community.example";
const MEMBER = "did:webvh:QmAlice:people.example";

function held(kind, extra = {}) {
  return {
    recordId: "rec-1",
    contextId: "vtc-member",
    addressee: MEMBER,
    originator: COMMUNITY,
    relayedBy: [],
    notification: {
      notificationId: "n-1",
      revision: 3,
      kind,
      subject: { heldBy: COMMUNITY, id: "bkp_abc", openWith: "https://trusttasks.org/spec/vtc/booking/pages/show/0.2" },
      audience: MEMBER,
      status: "available",
      relayable: false,
      ...extra,
    },
    state: "active",
    receivedAt: "2027-02-28T09:00:00Z",
  };
}

test("the programme's kinds are the five a community issues", () => {
  assert.deepEqual([...EVENT_PROGRAMME_KINDS], ["event", "bookingHost", "schedulingPoll", "eventFeedback", "eventSpeaker"]);
  assert.equal(isEventProgrammeKind("election"), false);
  assert.equal(isEventProgrammeKind("bookingHost"), true);
});

test("a held notification becomes its reference only, never who sent it", () => {
  const ref = notifiedReferenceOf(held("bookingHost", { validUntil: "2027-03-08T09:00:00Z" }));
  assert.deepEqual(ref, {
    recordId: "rec-1",
    kind: "bookingHost",
    community: COMMUNITY,
    subjectId: "bkp_abc",
    openWith: "https://trusttasks.org/spec/vtc/booking/pages/show/0.2",
    audience: MEMBER,
    addressee: MEMBER,
    revision: 3,
    status: "available",
    validUntil: "2027-03-08T09:00:00Z",
    receivedAt: "2027-02-28T09:00:00Z",
    dismissed: false,
  });
  assert.equal("originator" in ref, false);
});

test("another kind is not a programme reference", () => {
  assert.equal(notifiedReferenceOf(held("election")), null);
});

test("hosting is accepted with hosts/accept and declined with hosts/leave, as the member", () => {
  const yes = buildInvitationAnswer("bookingHost", MEMBER, COMMUNITY, "bkp_abc", { accept: true });
  assert.equal(yes.type, BOOKING_HOSTS_ACCEPT_TYPE);
  assert.equal(yes.issuer, MEMBER);
  assert.equal(yes.recipient, COMMUNITY);
  assert.deepEqual(yes.payload, { pageId: "bkp_abc" });
  const no = buildInvitationAnswer("bookingHost", MEMBER, COMMUNITY, "bkp_abc", { accept: false });
  assert.equal(no.type, BOOKING_HOSTS_LEAVE_TYPE);
  assert.deepEqual(no.payload, { pageId: "bkp_abc" });
});

test("speaking is accepted with a name and declined without one", () => {
  const yes = buildInvitationAnswer("eventSpeaker", MEMBER, COMMUNITY, "spk_0123456789abcdef", {
    accept: true,
    displayName: "  Alice  ",
  });
  assert.equal(yes.type, EVENT_SPEAKERS_ACCEPT_TYPE);
  assert.deepEqual(yes.payload, { speakerId: "spk_0123456789abcdef", displayName: "Alice" });
  const no = buildInvitationAnswer("eventSpeaker", MEMBER, COMMUNITY, "spk_0123456789abcdef", { accept: false });
  assert.equal(no.type, EVENT_SPEAKERS_DECLINE_TYPE);
  assert.deepEqual(no.payload, { speakerId: "spk_0123456789abcdef" });
  assert.throws(() =>
    buildInvitationAnswer("eventSpeaker", MEMBER, COMMUNITY, "spk_0123456789abcdef", { accept: true, displayName: " " }),
  );
});
