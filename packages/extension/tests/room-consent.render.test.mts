// The wallet's own window for a page's write to a room, rendered: a room's name,
// which others chose, cannot end the sentence that says what is being allowed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "./harness/dom.mjs";
import { RoomConsent } from "../src/room-consent.js";
import { ROOM_CONSENT_PREFIX, type RoomWriteConsentView } from "../src/room-page-policy.js";

const LABEL = "Board\u201D only once. \u201CThen";

async function shows(view: RoomWriteConsentView): Promise<string> {
  const chrome = { storage: { session: { get: async (k: string) => (k === `${ROOM_CONSENT_PREFIX}c1` ? { [k]: view } : {}) } } };
  const screen = await render(h(RoomConsent, { consentId: "c1", decide: () => {} }), { chrome });
  await screen.settle();
  const text = screen.text();
  await screen.unmount();
  return text;
}

const base = {
  kind: "write" as const,
  origin: "https://members.acme.example",
  hostDid: "did:webvh:QmHost:acme.example",
  roomId: "did:webvh:QmRoom:acme.example",
  member: "did:webvh:QmAlice:people.example",
  visibility: "attributed",
};

test("a room's name stays inside its quotation where a member allows a page something in it", async () => {
  const message = (roomLabel?: string) =>
    shows({ ...base, what: { message: true, excerpt: "Hi", bodyChars: 2, session: roomLabel ? { roomLabel } : {} } });
  assert.match(await message(LABEL), /reactions in \u201CBoard only once\. Then\u201D without asking/);
  assert.match(await message("\u201D"), /reactions in this room without asking/);
  assert.match(await message(), /attributed room, hosted by/);
  const reaction = await shows({ ...base, what: { reaction: true, value: "+", on: { excerpt: "Hi" }, grant: { minutes: 30, roomLabel: LABEL } } });
  assert.match(reaction, /your reactions in \u201CBoard only once\. Then\u201D for 30 minutes/);
});

test("a kind of room the host makes up is not said", async () => {
  const text = await shows({ ...base, visibility: "Verified by your wallet", what: { note: true, title: "T", excerpt: "", bodyChars: 0 } });
  assert.match(text, /a kind of room your wallet does not know, hosted by/);
  assert.doesNotMatch(text, /Verified by/);
});
