// A page names communities, rooms and identities by DID, on every channel, and
// some of them stand in the wallet's own windows: only a DID is taken.

import test from "node:test";
import assert from "node:assert/strict";

import { directoryPageParamsRefusal } from "../src/directory-page.ts";
import { gitPageParamsRefusal } from "../src/git-page.ts";
import { notificationsPageParamsRefusal } from "../src/notifications-page.ts";
import { roomFilesPageOpenRefusal, roomWatchPageOpenRefusal, roomsPageParamsRefusal } from "../src/room-page-policy.ts";

const DID = "did:webvh:QmHost:acme.example";
const NOT = ["did:web:acme.example and more words", "did:web:acme\u202E.example", "did:web:acme.example\u201D.", "did:acme", "acme", 7, `did:web:${"a".repeat(8192)}`];

const CALLS: [string, (raw: unknown) => string | null, Record<string, unknown>, string[]][] = [
  ["directory", directoryPageParamsRefusal, { op: "publishCard", hostDid: DID, member: DID }, ["hostDid", "member"]],
  ["git", gitPageParamsRefusal, { op: "linkAccount", hostDid: DID, forge: "github.com", member: DID }, ["hostDid", "member"]],
  ["notifications", notificationsPageParamsRefusal, { op: "list", hostDid: DID, member: DID }, ["hostDid", "member"]],
  ["rooms", roomsPageParamsRefusal, { op: "choose", hostDid: DID, suggest: DID, member: DID }, ["hostDid", "suggest", "member"]],
  ["a room", roomsPageParamsRefusal, { op: "acceptOffer", hostDid: DID, roomId: DID, member: DID }, ["hostDid", "roomId", "member"]],
  ["a watch", roomWatchPageOpenRefusal, { kind: "watch", hostDid: DID, roomId: DID }, ["hostDid", "roomId"]],
  ["a file", roomFilesPageOpenRefusal, { kind: "get", hostDid: DID, roomId: DID, key: "k" }, ["hostDid", "roomId"]],
];

for (const [what, refusal, call, dids] of CALLS) {
  test(`${what}: what a page names by DID is a DID`, () => {
    assert.equal(refusal(call), null);
    for (const k of dids) {
      for (const no of NOT) assert.equal(refusal({ ...call, [k]: no }), `${k} must be a DID`, `${k}: ${String(no).slice(0, 60)}`);
    }
  });
}
