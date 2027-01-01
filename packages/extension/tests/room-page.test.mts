// A portal page's `window.vtaWallet.rooms.*` (P7b; VTI `data-rooms-files.md` §8.5).
//
// The gates run here as they run in the background, against fakes for the
// browser and the offscreen document: the page must be the community's portal
// by its DID document, the room must have been shared with that origin by the
// member, every write is confirmed, and a download's bytes reach the page only
// after the whole file verified.

import test from "node:test";
import assert from "node:assert/strict";

import {
  ROOM_NAMES_CACHE_MS,
  RoomPageGates,
  withProfiles,
  type PortLike,
  type RoomPageBackgroundDeps,
} from "../src/room-page-background.ts";
import {
  ROOM_GRANT_TTL_MS,
  ROOM_NAMES_MAX,
  admittedOpenRooms,
  liveGrants,
  mergeRoomNames,
  rememberedRoomHosts,
  rememberedRoomLabels,
  roomNamesKey,
  membersAt,
  portalRefusal,
  roomFilesPageOpenRefusal,
  roomGrantRefusal,
  roomsPageParamsRefusal,
  selectedShares,
  shareButtonWords,
  shareRefusal,
  shareRows,
  toggleShareRow,
  withGrants,
  type RoomGrant,
  type RoomShareConsentView,
  type RoomWriteConsentView,
} from "../src/room-page-policy.ts";
import { conversationView, readView, runRoomsPageOp } from "../src/room-page-offscreen.ts";
import { signRecordBody } from "@openvtc/pnm-core/rooms/files";
import type { RoomProfileSummary } from "../src/bridge-protocol.ts";
import { signingIdentityFromSecret } from "@openvtc/pnm-core";

const PORTAL = "https://members.northwind.example";
const HOST = "did:webvh:QmHost:northwind.example";
const VTA = "did:webvh:QmAgent:agent.example";
const ROOM = "did:webvh:QmRoom:rooms.example";
const OTHER_ROOM = "did:webvh:QmOther:rooms.example";
const PRIVATE_ROOM = "did:webvh:QmPrivate:rooms.example";
/** An open room the member is in: no group, so the VTA never lists it. */
const OPEN_ROOM = "did:webvh:QmOpen:rooms.example";
const MEMBER = "did:webvh:QmAlice:people.example";
/** A second identity the member signs in to this community with. */
const MEMBER_2 = "did:webvh:QmAliceWork:people.example";
/** A room the VTA holds only as the community itself. */
const COMMUNITY_ROOM = "did:webvh:QmCommunityOnly:rooms.example";
/** A share row's key: the room, as one member. */
const as = (roomId: string, member = MEMBER) => `${roomId}|${member}`;
const NOW = 1_800_000_000_000;

// ── The policy ──────────────────────────────────────────────────────────────

test("a page call is checked for shape before anything else", () => {
  assert.equal(roomsPageParamsRefusal({ op: "list", hostDid: HOST }), null);
  assert.match(roomsPageParamsRefusal({ op: "list", hostDid: "https://x" })!, /hostDid must be a DID/);
  assert.match(roomsPageParamsRefusal({ op: "present", hostDid: HOST })!, /unknown operation present/);
  assert.match(roomsPageParamsRefusal({ op: "read", hostDid: HOST, roomId: ROOM })!, /key is required/);
  assert.match(roomsPageParamsRefusal({ op: "putNote", hostDid: HOST, roomId: ROOM, title: " " })!, /title is required/);
  assert.match(
    roomsPageParamsRefusal({ op: "putNote", hostDid: HOST, roomId: ROOM, title: "t", tags: new Array(33).fill("x") })!,
    /at most 32/,
  );
  assert.equal(roomsPageParamsRefusal({ op: "putMessage", hostDid: HOST, roomId: ROOM, body: "hi" }), null);
  assert.match(roomsPageParamsRefusal({ op: "putMessage", hostDid: HOST, roomId: ROOM, body: " \n" })!, /body is required/);
  assert.match(roomsPageParamsRefusal({ op: "putMessage", hostDid: HOST, roomId: ROOM })!, /body is required/);
  assert.match(roomFilesPageOpenRefusal({ kind: "put", hostDid: HOST, roomId: ROOM, name: "a", size: 65 * 1024 * 1024 })!, /more than/);
  assert.equal(roomFilesPageOpenRefusal({ kind: "get", hostDid: HOST, roomId: ROOM, key: "k" }), null);
});

test("only the community's own portal origin, compared exactly", () => {
  assert.equal(portalRefusal(PORTAL, HOST, PORTAL), null);
  for (const o of ["http://members.northwind.example", "https://members.northwind.example:8443", "https://evil.example"]) {
    assert.match(portalRefusal(o, HOST, PORTAL)!, /is not .*portal/);
  }
});

test("a grant is for one origin, community, VTA and room, and lapses", () => {
  const at = { origin: PORTAL, hostDid: HOST, vtaDid: VTA };
  const grants = withGrants([], at, [{ roomId: ROOM, member: MEMBER }], NOW);
  assert.equal(roomGrantRefusal(grants, at, ROOM, NOW), null);
  assert.ok(roomGrantRefusal(grants, at, OTHER_ROOM, NOW));
  assert.ok(roomGrantRefusal(grants, { ...at, origin: "https://evil.example" }, ROOM, NOW));
  assert.ok(roomGrantRefusal(grants, { ...at, vtaDid: "did:key:zOtherVta" }, ROOM, NOW));
  assert.ok(roomGrantRefusal(grants, at, ROOM, NOW + ROOM_GRANT_TTL_MS + 1), "a lapsed share is no share");
  // One sentence whatever the reason, so a page learns nothing about rooms it was not given.
  assert.equal(roomGrantRefusal([], at, OTHER_ROOM, NOW), roomGrantRefusal(grants, at, OTHER_ROOM, NOW));
});

test("a private room is never shared with a portal page", () => {
  assert.match(shareRefusal("private")!, /private room/);
  assert.equal(shareRefusal("attributed"), null);
});

// ── The gates ───────────────────────────────────────────────────────────────

interface Harness {
  gates: RoomPageGates;
  grants: Map<string, RoomGrant[]>;
  prompts: (RoomShareConsentView | RoomWriteConsentView)[];
  asked: { op: string; [k: string]: unknown }[];
  answer: { approved: boolean; selectedRooms?: string[] };
  inner: FakePort[];
  /** The identities the member uses at HOST, as the wallet's vault says. */
  members: string[];
  /** What the VTA lists: one entry per (room, member). */
  held: { roomId: string; member?: string; actions?: string[] }[];
  /** The open rooms the community's record says the member is in (`openRooms`). */
  open: { roomId: string; member: string; actions: string[] }[];
  /** The names the community's offers give its rooms, or a failed reading. */
  names: Record<string, { label: string; visibility?: string }> | "fail";
  /** Each room's own profile, as the member's VTA reads it, or a failed reading. */
  profiles: Record<string, RoomProfileSummary> | "fail";
  /** How many hold the background awake now. */
  awake: number;
  notices: { title: string; message: string }[];
  /** What waits for a timer. */
  timers: (() => void)[];
}

function harness(over: Partial<RoomPageBackgroundDeps> = {}): Harness {
  const h: Harness = {
    gates: undefined as never,
    grants: new Map(),
    prompts: [],
    asked: [],
    answer: { approved: true },
    inner: [],
    members: [MEMBER],
    // The live case: the VTA also holds the community's own place in ROOM, and
    // a room only the community holds.
    held: [
      { roomId: ROOM, member: HOST, actions: ["read", "write", "curate", "admin"] },
      { roomId: ROOM, member: MEMBER, actions: ["read", "write"] },
      { roomId: OTHER_ROOM, member: MEMBER },
      { roomId: PRIVATE_ROOM, member: MEMBER },
      { roomId: COMMUNITY_ROOM, member: HOST, actions: ["admin"] },
    ],
    open: [],
    names: {},
    profiles: {},
    awake: 0,
    notices: [],
    timers: [],
  };
  const deps: RoomPageBackgroundDeps = {
    active: async () => ({ ok: true, vta: { vtaDid: VTA } }),
    async offscreen(_vta, op) {
      h.asked.push(op as never);
      switch (op.op) {
        case "portal":
          return { ok: true, result: { portalOrigin: PORTAL, endpoint: `${PORTAL}/v1/trust-tasks` } };
        case "held":
          return { ok: true, result: h.held.map((r) => ({ ...r, epoch: 3, earliestReadableEpoch: 1 })) };
        case "members":
          return { ok: true, result: h.members };
        case "openRooms":
          return { ok: true, result: h.open.filter((r) => op.members.includes(r.member)) };
        case "roomNames":
          return h.names === "fail" ? { ok: false, error: "offers: notAMember" } : { ok: true, result: h.names };
        case "roomProfiles":
          return h.profiles === "fail"
            ? { ok: false, error: "unsupportedType" }
            : { ok: true, result: h.profiles };
        case "info":
          if (op.roomId === OTHER_ROOM) return { ok: false, error: "rooms/info: notFound" };
          return {
            ok: true,
            result: {
              roomId: op.roomId,
              visibility: op.roomId === PRIVATE_ROOM ? "private" : op.roomId === OPEN_ROOM ? "open" : "attributed",
              epoch: 3,
              member: op.member,
              limits: {},
              usage: {},
            },
          };
        default:
          return { ok: true, result: { did: op.op } };
      }
    },
    canReach: async () => true,
    loadGrants: async (origin, vtaDid) => h.grants.get(`${origin}|${vtaDid}`) ?? [],
    saveGrants: async (origin, vtaDid, g) => void h.grants.set(`${origin}|${vtaDid}`, g),
    prompt: async (view) => {
      h.prompts.push(view);
      return h.answer;
    },
    openTransfer: async () => {
      const p = new FakePort();
      h.inner.push(p);
      return p;
    },
    holdAwake: () => {
      h.awake++;
      return () => void h.awake--;
    },
    notify: (n) => void h.notices.push(n),
    setTimer: (fn) => h.timers.push(fn),
    now: () => NOW,
    ...over,
  };
  h.gates = new RoomPageGates(deps);
  return h;
}

test("a page that is not the community's portal gets nothing, and no prompt", async () => {
  const h = harness();
  const res = await h.gates.handle("https://evil.example", { op: "choose", hostDid: HOST });
  assert.equal(res.ok, false);
  assert.equal((res as { code?: string }).code, "originNotPermitted");
  assert.equal(h.prompts.length, 0);
  assert.ok(!h.asked.some((a) => a.op === "held"), "the member's rooms were not even listed");
});

test("choose shares what the member ticks, checked with the host, and never a private room", async () => {
  const h = harness();
  h.answer = {
    approved: true,
    selectedRooms: [as(ROOM), as(OTHER_ROOM), as(PRIVATE_ROOM), as(ROOM, HOST), "did:key:zNotOffered|did:key:z"],
  };
  const res = await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST, suggest: ROOM });
  assert.ok(res.ok);
  const { rooms, refused } = res.result as {
    rooms: { roomId: string; member: string }[];
    refused: { roomId: string; reason: string }[];
  };
  assert.deepEqual(rooms.map((r) => [r.roomId, r.member]), [[ROOM, MEMBER]]);
  assert.deepEqual(refused.map((r) => r.roomId).sort(), [OTHER_ROOM, PRIVATE_ROOM].sort());
  const view = h.prompts[0] as RoomShareConsentView;
  assert.equal(view.kind, "share");
  assert.ok(view.rooms.find((r) => r.roomId === ROOM)!.ticked);

  // Unticking a shared room unshares it.
  h.answer = { approved: true, selectedRooms: [] };
  const again = await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  assert.ok(again.ok);
  assert.deepEqual((again.result as { rooms: unknown[] }).rooms, []);
});

test("an open room the member is in is offered, shared, and listed as held — though the VTA never lists it", async () => {
  const h = harness();
  h.open = [{ roomId: OPEN_ROOM, member: MEMBER, actions: ["read"] }];
  h.answer = { approved: true, selectedRooms: [as(OPEN_ROOM)] };
  const res = await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST, suggest: OPEN_ROOM });
  assert.ok(res.ok);
  const view = h.prompts[0] as RoomShareConsentView;
  const row = view.rooms.find((r) => r.roomId === OPEN_ROOM);
  assert.ok(row, "offered in the share window");
  assert.equal(row.member, MEMBER);
  assert.ok(row.ticked, "the room the page suggested is ticked");
  assert.ok(h.asked.some((a) => a.op === "openRooms" && (a.members as string[]).includes(MEMBER)));
  assert.ok(!h.asked.some((a) => a.op === "openRooms" && (a.members as string[]).includes(HOST)), "never as the community");

  const { rooms, refused } = res.result as {
    rooms: { roomId: string; member: string; held: boolean; epoch?: number }[];
    refused: unknown[];
  };
  assert.deepEqual(refused, []);
  const shared = rooms.find((r) => r.roomId === OPEN_ROOM);
  assert.ok(shared);
  assert.equal(shared.held, true);
  assert.equal(shared.epoch, undefined, "an open room has no epoch to report");

  // A removal stops it counting at once: the record is read each time, never kept.
  h.open = [];
  const list = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.ok(list.ok);
  const after = (list.result as { rooms: { roomId: string; held: boolean }[] }).rooms;
  assert.equal(after.find((r) => r.roomId === OPEN_ROOM)?.held, false);
});

test("the community's record is asked about open rooms only for shares the VTA's listing does not name", async () => {
  const h = harness();
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  h.asked.length = 0;
  await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.ok(!h.asked.some((a) => a.op === "openRooms"));
});

test("admittedOpenRooms: admitted, open, as the member asked about", () => {
  const base = { host: HOST, label: "x", validUntil: "2030-01-01T00:00:00Z", offeredAt: "2026-01-01T00:00:00Z" };
  assert.deepEqual(
    admittedOpenRooms(
      [
        { ...base, roomId: OPEN_ROOM, visibility: "open", state: "admitted", actions: ["read"] },
        { ...base, roomId: ROOM, visibility: "attributed", state: "admitted", actions: ["read"] },
        { ...base, roomId: OTHER_ROOM, visibility: "open", state: "offered", actions: ["read"] },
        { ...base, roomId: PRIVATE_ROOM, visibility: "open", state: "removed", actions: ["read"] },
      ],
      MEMBER,
    ),
    [{ roomId: OPEN_ROOM, member: MEMBER, actions: ["read"] }],
  );
});

test("the offscreen open-room reading: each member's record, as that member; one failing costs only its own", async () => {
  const actedAs: string[] = [];
  const open = await runRoomsPageOp(
    {
      agent: async () => ({
        holderDid: "did:key:zWallet",
        sender: {
          async send<Res>(envelope: { type: string; payload: { document: Record<string, unknown> } }) {
            const doc = structuredClone(envelope.payload.document);
            actedAs.push(String(doc.issuer));
            if (doc.issuer === MEMBER_2) throw new Error("rooms/keys/act:issuerNotPrincipal");
            doc.proof = { type: "DataIntegrityProof" };
            return { principal: doc.issuer, document: doc } as Res;
          },
        } as never,
      }),
      portal: async () => ({ portalOrigin: PORTAL, endpoint: `${PORTAL}/v1/trust-tasks` }),
      completed: () => ({
        async sendCompleted<Res>() {
          return {
            items: [
              { roomId: OPEN_ROOM, host: HOST, label: "Public", visibility: "open", state: "admitted", actions: ["read"] },
              { roomId: ROOM, host: HOST, label: "Board pack", visibility: "attributed", state: "admitted", actions: ["read"] },
            ],
          } as Res;
        },
      }),
    },
    { vtaDid: VTA },
    { op: "openRooms", hostDid: HOST, members: [MEMBER, MEMBER_2, MEMBER] },
  );
  assert.deepEqual(open, [{ roomId: OPEN_ROOM, member: MEMBER, actions: ["read"] }]);
  assert.deepEqual(actedAs, [MEMBER, MEMBER_2], "each member once");
});

test("a note for an open room is confirmed with the room said to be open, then written", async () => {
  const h = harness();
  h.open = [{ roomId: OPEN_ROOM, member: MEMBER, actions: ["read", "write"] }];
  h.answer = { approved: true, selectedRooms: [as(OPEN_ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const res = await h.gates.handle(PORTAL, { op: "putNote", hostDid: HOST, roomId: OPEN_ROOM, title: "Hello", body: "World" });
  assert.ok(res.ok);
  const view = h.prompts.at(-1) as RoomWriteConsentView;
  assert.equal(view.kind, "write");
  assert.equal(view.visibility, "open");
  assert.ok(h.asked.some((a) => a.op === "putNote" && a.roomId === OPEN_ROOM && a.member === MEMBER));
});

test("the offscreen note for an open room goes in the clear, as the member, with no seal", async () => {
  const sent: Record<string, unknown>[] = [];
  const out = await runRoomsPageOp(
    {
      agent: async () => ({
        holderDid: "did:key:zWallet",
        sender: {
          async send<Res>(envelope: { type: string; payload: { document: Record<string, unknown> } }) {
            if (envelope.type.includes("rooms/keys/list/")) return { rooms: [] } as Res;
            if (!envelope.type.includes("rooms/keys/act/")) throw new Error(`unexpected ${envelope.type}`);
            const doc = structuredClone(envelope.payload.document);
            doc.proof = { type: "DataIntegrityProof" };
            return { principal: doc.issuer, document: doc } as Res;
          },
        } as never,
      }),
      portal: async () => ({ portalOrigin: PORTAL, endpoint: `${PORTAL}/v1/trust-tasks` }),
      completed: () => ({
        async sendCompleted<Res>(doc: Record<string, unknown>) {
          sent.push(doc);
          const type = String(doc.type);
          const payload = doc.payload as { roomId: string; key?: string };
          if (type.includes("rooms/info/")) {
            return { roomId: payload.roomId, visibility: "open", epoch: 1, limits: {}, usage: {} } as Res;
          }
          if (type.includes("rooms/records/put/")) return { key: payload.key, version: 1 } as Res;
          throw new Error(`unexpected ${type}`);
        },
      }),
    },
    { vtaDid: VTA },
    { op: "putNote", hostDid: HOST, roomId: OPEN_ROOM, member: MEMBER, title: "Hello", body: "World", tags: ["t"] },
  );
  const put = sent.find((d) => String(d.type).includes("rooms/records/put/"))!;
  assert.ok(put, "a put reached the community");
  assert.equal(put.issuer, MEMBER, "as the member");
  const payload = put.payload as { key: string; cleartext?: unknown; sealed?: unknown };
  assert.deepEqual(payload.cleartext, { body: "World", title: "Hello", tags: ["t"] });
  assert.equal(payload.sealed, undefined);
  assert.deepEqual(out, { key: payload.key, version: 1 });
});

test("list never prompts, and reads need a share", async () => {
  const h = harness();
  const list = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.deepEqual(list, { ok: true, result: { rooms: [] } });
  const read = await h.gates.handle(PORTAL, { op: "read", hostDid: HOST, roomId: ROOM, key: "k" });
  assert.equal(read.ok, false);
  assert.equal((read as { code?: string }).code, "notShared");
  assert.ok(!h.asked.some((a) => a.op === "read"));
  const chat = await h.gates.handle(PORTAL, { op: "conversation", hostDid: HOST, roomId: ROOM });
  assert.equal((chat as { code?: string }).code, "notShared", "a conversation needs a share like a read");
  assert.ok(!h.asked.some((a) => a.op === "conversation"));

  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const prompts = h.prompts.length;
  const ok = await h.gates.handle(PORTAL, { op: "read", hostDid: HOST, roomId: ROOM, key: "k" });
  assert.ok(ok.ok);
  assert.equal(h.prompts.length, prompts, "a read rides the share, with no prompt");
});

test("every note is confirmed, showing who signs and what is written", async () => {
  const h = harness();
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });

  h.answer = { approved: false };
  const denied = await h.gates.handle(PORTAL, { op: "putNote", hostDid: HOST, roomId: ROOM, title: "Pricing", body: "Hold." });
  assert.deepEqual(denied, { ok: false, error: "the member declined to add this note", code: "declined" });
  assert.ok(!h.asked.some((a) => a.op === "putNote"), "nothing was written");
  const view = h.prompts.at(-1) as RoomWriteConsentView;
  assert.equal(view.kind, "write");
  assert.equal(view.member, MEMBER);
  assert.deepEqual(view.what, { note: true, title: "Pricing", excerpt: "Hold.", bodyChars: 5 });

  h.answer = { approved: true };
  const ok = await h.gates.handle(PORTAL, { op: "putNote", hostDid: HOST, roomId: ROOM, title: "Pricing", body: "Hold." });
  assert.ok(ok.ok);
  assert.ok(h.asked.some((a) => a.op === "putNote"));
});

test("every message is confirmed as a message, and nothing is written until it is", async () => {
  const h = harness();
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });

  h.answer = { approved: false };
  const denied = await h.gates.handle(PORTAL, { op: "putMessage", hostDid: HOST, roomId: ROOM, body: "Lunch at one?" });
  assert.deepEqual(denied, { ok: false, error: "the member declined to send this message", code: "declined" });
  assert.ok(!h.asked.some((a) => a.op === "putMessage"), "nothing was written");
  const view = h.prompts.at(-1) as RoomWriteConsentView;
  assert.equal(view.kind, "write");
  assert.equal(view.member, MEMBER);
  assert.deepEqual(view.what, { message: true, excerpt: "Lunch at one?", bodyChars: 13 });

  h.answer = { approved: true };
  const ok = await h.gates.handle(PORTAL, { op: "putMessage", hostDid: HOST, roomId: ROOM, body: "Lunch at one?" });
  assert.ok(ok.ok);
  assert.ok(h.asked.some((a) => a.op === "putMessage"));
});

test("a message sent before the room is shared is refused, and nothing is asked", async () => {
  const h = harness();
  const res = await h.gates.handle(PORTAL, { op: "putMessage", hostDid: HOST, roomId: ROOM, body: "hi" });
  assert.equal((res as { code?: string }).code, "notShared");
  assert.ok(!h.prompts.some((p) => (p as { kind?: string }).kind === "write"), "no write prompt");
  assert.ok(!h.asked.some((a) => a.op === "putMessage"));
});

test("the offscreen message for an open room is a message in the clear: kind and writtenAt where the room takes them, no title", async () => {
  for (const [recordMembers, expected] of [
    [["kind", "writtenAt"], ["body", "kind", "writtenAt"]],
    [undefined, ["body"]],
  ] as const) {
    const sent: Record<string, unknown>[] = [];
    const out = await runRoomsPageOp(
      {
        agent: async () => ({
          holderDid: "did:key:zWallet",
          sender: {
            async send<Res>(envelope: { type: string; payload: { document: Record<string, unknown> } }) {
              if (envelope.type.includes("rooms/keys/profile/read/")) {
                return (recordMembers === undefined
                  ? { roomId: OPEN_ROOM, status: "absent" }
                  : { roomId: OPEN_ROOM, status: "found", profile: { name: "R", recordMembers } }) as Res;
              }
              if (envelope.type.includes("rooms/keys/list/")) return { rooms: [] } as Res;
              if (!envelope.type.includes("rooms/keys/act/")) throw new Error(`unexpected ${envelope.type}`);
              const doc = structuredClone(envelope.payload.document);
              doc.proof = { type: "DataIntegrityProof" };
              return { principal: doc.issuer, document: doc } as Res;
            },
          } as never,
        }),
        portal: async () => ({ portalOrigin: PORTAL, endpoint: `${PORTAL}/v1/trust-tasks` }),
        completed: () => ({
          async sendCompleted<Res>(doc: Record<string, unknown>) {
            sent.push(doc);
            const type = String(doc.type);
            const payload = doc.payload as { roomId: string; key?: string };
            if (type.includes("rooms/info/")) {
              return { roomId: payload.roomId, visibility: "open", epoch: 1, limits: {}, usage: {} } as Res;
            }
            if (type.includes("rooms/records/put/")) return { key: payload.key, version: 4 } as Res;
            throw new Error(`unexpected ${type}`);
          },
        }),
      },
      { vtaDid: VTA },
      { op: "putMessage", hostDid: HOST, roomId: OPEN_ROOM, member: MEMBER, body: "Lunch at one?" },
    );
    const put = sent.find((d) => String(d.type).includes("rooms/records/put/"))!;
    assert.ok(put, "a put reached the community");
    assert.equal(put.issuer, MEMBER, "as the member");
    const cleartext = (put.payload as { cleartext: Record<string, unknown> }).cleartext;
    assert.deepEqual(Object.keys(cleartext).sort(), [...expected]);
    assert.equal(cleartext.body, "Lunch at one?");
    if (recordMembers) assert.equal(cleartext.kind, "message");
    assert.deepEqual(out, { key: (put.payload as { key: string }).key, version: 4 });
  }
});

// ── Files ───────────────────────────────────────────────────────────────────

class FakePort implements PortLike {
  posted: unknown[] = [];
  connected = true;
  private onMsg: ((m: unknown) => void)[] = [];
  private onDisc: (() => void)[] = [];
  postMessage(m: unknown) {
    this.posted.push(m);
  }
  disconnect() {
    if (!this.connected) return;
    this.connected = false;
    for (const f of this.onDisc) f();
  }
  onMessage = { addListener: (fn: (m: unknown) => void) => void this.onMsg.push(fn) };
  onDisconnect = { addListener: (fn: () => void) => void this.onDisc.push(fn) };
  /** Deliver `m` as if from the other end. */
  receive(m: unknown) {
    for (const f of this.onMsg) f(m);
  }
}

const settle = () => new Promise((r) => setTimeout(r, 0));

async function sharedHarness(): Promise<Harness> {
  const h = harness();
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  return h;
}

test("a download's bytes reach the page only after the whole file verified", async () => {
  const h = await sharedHarness();
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive({ kind: "get", hostDid: HOST, roomId: ROOM, key: "k" });
  await settle();
  const inner = h.inner[0]!;
  assert.deepEqual(inner.posted[0], { kind: "get", vtaDid: VTA, roomId: ROOM, hostDid: HOST, member: MEMBER, key: "k" });

  inner.receive({ kind: "provisional", data: "AAAA" });
  inner.receive({ kind: "progress", stage: "downloading", done: 1, total: 2 });
  assert.ok(!page.posted.some((m) => (m as { kind: string }).kind === "data"), "nothing provisional is posted");
  inner.receive({ kind: "provisional", data: "BBBB" });
  inner.receive({ kind: "got", file: { name: "a.pdf", size: 6 }, author: MEMBER, signed: false, version: 2 });
  const kinds = page.posted.map((m) => (m as { kind: string }).kind);
  assert.deepEqual(kinds, ["progress", "got", "data", "data", "done"]);
  const got = page.posted.find((m) => (m as { kind: string }).kind === "got") as { signed?: boolean };
  assert.equal(got.signed, false, "the page is told an open room's record is not signed");
  assert.equal(page.connected, false);
});

test("a download that fails releases nothing to the page", async () => {
  const h = await sharedHarness();
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive({ kind: "get", hostDid: HOST, roomId: ROOM, key: "k" });
  await settle();
  h.inner[0]!.receive({ kind: "provisional", data: "AAAA" });
  h.inner[0]!.receive({ kind: "failed", error: "chunk 1 does not match the manifest", code: "hostMisbehaved" });
  assert.deepEqual(page.posted, [{ kind: "failed", error: "chunk 1 does not match the manifest", code: "hostMisbehaved" }]);
});

test("a file from a room not shared, or another origin, is refused before the offscreen document is asked", async () => {
  const h = await sharedHarness();
  for (const [origin, roomId, code] of [
    ["https://evil.example", ROOM, "originNotPermitted"],
    [PORTAL, OTHER_ROOM, "notShared"],
  ] as const) {
    const page = new FakePort();
    h.gates.servePort(page, origin);
    page.receive({ kind: "get", hostDid: HOST, roomId, key: "k" });
    await settle();
    assert.equal((page.posted[0] as { kind: string }).kind, "failed");
    assert.equal((page.posted[0] as { code?: string }).code, code);
  }
  assert.equal(h.inner.length, 0);
});

test("an upload is confirmed, then its bytes are sent, and the record comes back", async () => {
  const h = await sharedHarness();
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive({ kind: "put", hostDid: HOST, roomId: ROOM, name: "terms.pdf", size: 3, mediaType: "application/pdf" });
  await settle();
  const view = h.prompts.at(-1) as RoomWriteConsentView;
  assert.deepEqual(view.what, { file: true, name: "terms.pdf", size: 3, mediaType: "application/pdf" });
  assert.deepEqual(page.posted.at(-1), { kind: "ready" });
  const inner = h.inner[0]!;
  assert.equal((inner.posted[0] as { kind: string; size: number }).size, 3);
  page.receive({ kind: "data", data: "AAEC" });
  page.receive({ kind: "end" });
  assert.deepEqual(inner.posted.slice(1), [{ kind: "data", data: "AAEC" }, { kind: "end" }]);
  inner.receive({ kind: "put", key: "rk", version: 4, blobRef: "zRef", size: 3, author: MEMBER });
  assert.deepEqual(page.posted.at(-1), { kind: "put", key: "rk", version: 4, size: 3 });
});

test("a declined upload opens no transfer, and data sent early is refused", async () => {
  const h = await sharedHarness();
  h.answer = { approved: false };
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive({ kind: "put", hostDid: HOST, roomId: ROOM, name: "a", size: 1 });
  page.receive({ kind: "data", data: "AA" });
  await settle();
  assert.equal(h.inner.length, 0);
  assert.equal((page.posted[0] as { kind: string }).kind, "failed");
  // The early data is what is refused first: bytes before the wallet is ready.
  assert.equal((page.posted[0] as { code?: string }).code, "invalidCall");
});

test("a declined upload is declined", async () => {
  const h = await sharedHarness();
  h.answer = { approved: false };
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive({ kind: "put", hostDid: HOST, roomId: ROOM, name: "a", size: 1 });
  await settle();
  assert.deepEqual(page.posted, [{ kind: "failed", error: "the member declined to add this file", code: "declined" }]);
});

const PUT = { kind: "put", hostDid: HOST, roomId: ROOM, name: "terms.pdf", size: 3 };
const DONE = { kind: "put", key: "rk", version: 4, blobRef: "zRef", size: 3, author: MEMBER };

/** An upload the member agreed to and the page has handed over, and the two ports. */
async function uploading(h: Harness) {
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive(PUT);
  await settle();
  page.receive({ kind: "data", data: "AAEC" });
  page.receive({ kind: "end" });
  return { page, inner: h.inner.at(-1)! };
}

test("the background is kept awake from a page's request until the transfer is done, has failed or is dropped", async () => {
  const GET = { kind: "get", hostDid: HOST, roomId: ROOM, key: "k" };
  const ends: [object, (page: FakePort, inner: FakePort) => void][] = [
    [PUT, (_, inner) => inner.receive(DONE)],
    [GET, (_, inner) => inner.receive({ kind: "got", file: { name: "a", size: 0 }, author: MEMBER, signed: true, version: 2 })],
    [PUT, (_, inner) => inner.receive({ kind: "failed", error: "no" })],
    [GET, (_, inner) => inner.disconnect()],
    [GET, (page) => page.disconnect()],
  ];
  for (const [open, end] of ends) {
    const h = await sharedHarness();
    const page = new FakePort();
    h.gates.servePort(page, PORTAL);
    assert.equal(h.awake, 0, "a port that asked for nothing holds nothing");
    page.receive(open);
    assert.equal(h.awake, 1);
    await settle();
    h.inner[0]!.receive({ kind: "progress", stage: "uploading" });
    assert.equal(h.awake, 1);
    end(page, h.inner[0]!);
    assert.equal(h.awake, 0);
  }
  const refused = await sharedHarness();
  refused.answer = { approved: false };
  const page = new FakePort();
  refused.gates.servePort(page, PORTAL);
  page.receive(PUT);
  await settle();
  assert.equal(refused.awake, 0);
  assert.deepEqual(refused.notices, [], "the page is there to say it");
});

test("a member whose page is gone is told in a notice whether the upload arrived", async () => {
  const cases: [boolean, (inner: FakePort) => void, RegExp][] = [
    [false, (inner) => inner.receive({ kind: "failed", error: "stopped", code: "aborted" }), /^File not added/],
    [true, (inner) => inner.receive(DONE), /^File added/],
    [true, (inner) => inner.receive({ kind: "failed", error: "refused", code: "notAMember" }), /^File not added/],
    [true, (inner) => inner.receive({ kind: "failed", error: "no answer", code: "timedOut", unsure: true }), /may be in the room/],
    [true, (inner) => inner.disconnect(), /may be in the room/],
    [true, (inner) => inner.receive({ kind: "failed", error: "refused", code: "notAMember", left: true }), /does not open in the room/],
    [true, (inner) => inner.receive({ kind: "failed", error: "Put the file again.", code: "versionRace", left: true }), /does not open in the room/],
    [true, (inner) => inner.receive({ kind: "failed", error: "no answer", code: "timedOut", unsure: true, left: true }), /may be in the room/],
  ];
  for (const [writing, end, title] of cases) {
    const h = await sharedHarness();
    const { page, inner } = await uploading(h);
    if (writing) inner.receive({ kind: "progress", stage: "writing" });
    page.disconnect();
    assert.deepEqual(inner.posted.at(-1), { kind: "cancel" }, "stopped where it still can be");
    assert.equal(inner.connected, true, "and its answer is waited for");
    assert.equal(h.awake, 1);
    assert.deepEqual(h.notices, []);
    end(inner);
    assert.equal(h.notices.length, 1);
    assert.match(h.notices[0]!.title, title);
    assert.match(h.notices[0]!.message, /\nFile: terms\.pdf$/);
    assert.equal(h.awake, 0);
  }
});

test("a page that closes before its upload began sends nothing, and the member is told", async () => {
  const h = await sharedHarness();
  const page = new FakePort();
  h.gates.servePort(page, PORTAL);
  page.receive(PUT);
  page.disconnect();
  await settle();
  assert.equal(h.inner.length, 0);
  assert.match(h.notices[0]!.title, /^File not added/);
  assert.equal(h.awake, 0);
});

test("the page is told when an upload may have arrived all the same", async () => {
  for (const [writing, may] of [[true, true], [false, false]]) {
    const h = await sharedHarness();
    const { page, inner } = await uploading(h);
    if (writing) inner.receive({ kind: "progress", stage: "writing" });
    inner.disconnect();
    const last = page.posted.at(-1) as { kind: string; error: string };
    assert.equal(last.kind, "failed");
    assert.equal(/may be in the room all the same/.test(last.error), may);
    assert.deepEqual(h.notices, []);
  }
});

test("the page is told of a record that does not open and may be left, unless the error says so", async () => {
  for (const [failed, said] of [
    [{ error: "refused", code: "notAMember", left: true }, "refused. A record that does not open may be left in the room."],
    [{ error: "It does not open. Put the file again.", code: "versionRace", left: true }, "It does not open. Put the file again."],
  ] as const) {
    const h = await sharedHarness();
    const { page, inner } = await uploading(h);
    inner.receive({ kind: "progress", stage: "writing" });
    inner.receive({ kind: "failed", ...failed });
    assert.deepEqual(page.posted.at(-1), { kind: "failed", error: said, code: failed.code });
  }
});

test("a page that sends nothing that moves its upload forward does not keep it open", async () => {
  for (const ended of [false, true]) {
    const h = await sharedHarness();
    const page = new FakePort();
    h.gates.servePort(page, PORTAL);
    page.receive(PUT);
    await settle();
    if (ended) {
      page.receive({ kind: "data", data: "AAEC" });
      page.receive({ kind: "end" });
      h.timers.shift()!();
    }
    assert.equal(h.awake, 1);
    page.receive({ kind: "data", data: ended ? "AAEC" : "" });
    h.timers.shift()!();
    assert.equal(h.awake, 0);
    assert.match((page.posted.at(-1) as { error: string }).error, /went silent/);
  }
});

test("a transfer that goes silent is given up, and the background let go", async () => {
  const h = await sharedHarness();
  const { page, inner } = await uploading(h);
  inner.receive({ kind: "progress", stage: "writing" });
  h.timers.shift()!();
  assert.equal(h.awake, 1, "something was heard since");
  h.timers.shift()!();
  assert.match((page.posted.at(-1) as { error: string }).error, /went silent.*may be in the room/);
  assert.equal(inner.connected, false);
  assert.equal(h.awake, 0);
});

// ── What a record looks like to a page ──────────────────────────────────────

test("a sealed record's body is verified before the page sees a word of it", async () => {
  const author = signingIdentityFromSecret(new Uint8Array(32).fill(4));
  const body = { roomId: ROOM, key: "k", version: 2, author: author.did, title: "Pricing", body: "Hold." };
  const plaintext = Buffer.from(await signRecordBody(body, author)).toString("base64url");
  const read = { key: "k", version: 2, status: "active", updatedAt: "2026-10-16T00:00:00Z", author: author.did, plaintext, verification: {} };
  const view = await readView(ROOM, "k", read);
  assert.equal(view.title, "Pricing");
  assert.equal(view.body, "Hold.");
  assert.equal(view.sealed, true);

  await assert.rejects(readView(ROOM, "k", { ...read, version: 3 }), /signed for/, "a relocated body is refused");
  await assert.rejects(readView(ROOM, "k", { ...read, author: MEMBER }), /host recorded/);
  await assert.rejects(readView(ROOM, "other", read), /answered for record/);
});

test("a retracted record is its tombstone, and an open room's cleartext says it is not sealed", async () => {
  const tomb = await readView(ROOM, "k", { key: "k", version: 3, status: "retracted", updatedAt: "x", verification: {} });
  assert.equal(tomb.status, "retracted");
  assert.equal(tomb.body, undefined);
  const open = await readView(ROOM, "k", {
    key: "k", version: 1, status: "active", updatedAt: "x", verification: {},
    cleartext: { title: "Hello", body: "World", extra: { nested: true } },
  });
  assert.equal(open.sealed, false);
  assert.equal(open.title, "Hello");
  assert.ok(!("extra" in open));
});

test("an open room's file reaches the page as its name, size and type — never its key", async () => {
  const view = await readView(ROOM, "k", {
    key: "k", version: 2, status: "active", updatedAt: "x", verification: {},
    cleartext: {
      title: "Brochure",
      body: "",
      file: { name: "b.pdf", size: 42, mediaType: "application/pdf", blobRef: "zBlob", fileKey: "K".repeat(43) },
    },
  });
  assert.deepEqual(view.file, { name: "b.pdf", size: 42, mediaType: "application/pdf" });
  assert.ok(!JSON.stringify(view).includes("K".repeat(43)), "the key stays with the wallet");
});

// ── A room as a conversation (`rooms.conversation`) ────────────────────────
//
// The reading rules' view, built by the same path the wallet's console reads a
// room with: who said what, in which order, under whose own name.

test("a conversation: messages and notes by kind, in writtenAt order, under members' own names", async () => {
  const alice = signingIdentityFromSecret(new Uint8Array(32).fill(4));
  const sealed = async (key: string, body: Record<string, unknown>) => ({
    key,
    version: 1,
    status: "active",
    updatedAt: "2026-11-17T23:54:30Z",
    createdAt: "2026-11-17T23:54:30Z",
    author: alice.did,
    plaintext: Buffer.from(await signRecordBody({ roomId: ROOM, key, version: 1, author: alice.did, ...body }, alice)).toString("base64url"),
    verification: {},
  });
  const answers = [
    await sealed("hi", { kind: "message", body: "Hi", writtenAt: "2026-11-17T23:54:00Z" }),
    await sealed("q", { body: "Do you have correlation off?", writtenAt: "2026-11-17T23:54:10Z" }),
    await sealed("note", { title: "test1", body: "the note", writtenAt: "2026-11-24T17:18:00Z" }),
    await sealed("name", { kind: "memberProfile", title: "Alberto Leon" }),
    await sealed("thumb", { kind: "reaction", body: "👍", inReplyTo: { key: "hi" }, writtenAt: "2026-11-17T23:55:00Z" }),
    { key: "forged", error: { code: "x", message: "the agent could not open it" } },
  ];
  // The listing in key order: the reading rules, not the listing, put them in order.
  const rows = answers
    .map((a) => ({ key: a.key, version: 1, status: "active", updatedAt: "2026-11-17T23:54:30Z" }))
    .sort((a, b) => a.key.localeCompare(b.key));
  const view = await conversationView(ROOM, rows, answers as never, async () => undefined, Date.parse("2026-11-24T18:00:00Z"));

  assert.deepEqual(view.names, { [alice.did]: "Alberto Leon" });
  const shown = view.records.map((r) => [r.key, r.shown]);
  assert.deepEqual(shown, [
    ["hi", "message"],
    ["q", "message"],
    // One that did not open keeps its place by the host's time, with nothing of it.
    ["forged", "unreadable"],
    ["note", "note"],
  ], "the name and the reaction are records of no row; an untitled record without a kind is a message");
  const hi = view.records.find((r) => r.key === "hi")!;
  assert.equal(hi.body, "Hi");
  assert.equal(hi.author, alice.did);
  assert.equal(hi.written.at, "2026-11-17T23:54:00Z");
  assert.deepEqual(hi.reactions, [{ value: "👍", count: 1, authors: [alice.did] }]);
  assert.equal(view.records.find((r) => r.key === "note")!.title, "test1");
  const forged = view.records.find((r) => r.key === "forged")!;
  assert.equal(forged.body, undefined);
  assert.equal(forged.author, undefined, "nothing of a record that did not open");
});

test("a conversation refuses a body its author did not sign for this place, and shows an open room's file without its key", async () => {
  const alice = signingIdentityFromSecret(new Uint8Array(32).fill(4));
  const relocated = Buffer.from(
    await signRecordBody({ roomId: ROOM, key: "elsewhere", version: 1, author: alice.did, kind: "message", body: "moved" }, alice),
  ).toString("base64url");
  const answers = [
    { key: "k", version: 1, status: "active", updatedAt: "2026-11-24T10:00:00Z", author: alice.did, plaintext: relocated, verification: {} },
    {
      key: "f", version: 1, status: "active", updatedAt: "2026-11-24T11:00:00Z", author: MEMBER, verification: {},
      cleartext: { title: "Brochure", body: "", file: { name: "b.pdf", size: 42, blobRef: "zBlob", fileKey: "K".repeat(43) } },
    },
  ];
  const rows = answers.map((a) => ({ key: a.key, version: 1, status: "active", updatedAt: a.updatedAt }));
  const view = await conversationView(ROOM, rows, answers as never, async () => undefined, Date.parse("2026-11-24T18:00:00Z"));
  const k = view.records.find((r) => r.key === "k")!;
  assert.equal(k.shown, "refused");
  assert.equal(k.body, undefined);
  const f = view.records.find((r) => r.key === "f")!;
  assert.equal(f.shown, "note");
  assert.equal(f.author, MEMBER);
  assert.deepEqual(f.file, { name: "b.pdf", size: 42 });
  assert.ok(!JSON.stringify(view).includes("K".repeat(43)), "the key stays with the wallet");
});

// trust-tasks-tf #1027: what a record is and where it sits reach the page; a
// record past its `validUntil`, or whose author cannot be verified, reaches it
// with nothing of its content.
test("a record's kind, reply, writtenAt and editedAt reach the page with its body", async () => {
  const author = signingIdentityFromSecret(new Uint8Array(32).fill(4));
  const body = {
    roomId: ROOM, key: "k", version: 2, author: author.did, kind: "message", body: "Yes",
    inReplyTo: { key: "q", version: 1 }, writtenAt: "2026-11-01T09:00:00Z", editedAt: "2026-11-01T09:05:00Z",
  };
  const plaintext = Buffer.from(await signRecordBody(body, author)).toString("base64url");
  const view = await readView(ROOM, "k", {
    key: "k", version: 2, updatedAt: "2026-11-01T09:05:00Z", createdAt: "2026-11-01T09:00:00Z",
    bodyStoredAt: "2026-11-01T09:05:00Z", plaintext, verification: {},
  });
  assert.equal(view.kind, "message");
  assert.deepEqual(view.inReplyTo, { key: "q", version: 1 });
  assert.equal(view.writtenAt, "2026-11-01T09:00:00Z");
  assert.equal(view.editedAt, "2026-11-01T09:05:00Z");
  assert.equal(view.createdAt, "2026-11-01T09:00:00Z");
  const open = await readView(ROOM, "k", {
    key: "k", version: 1, verification: {}, cleartext: { body: "hi", kind: "reaction", inReplyTo: { key: "q" } },
  });
  assert.equal(open.kind, "reaction");
  assert.deepEqual(open.inReplyTo, { key: "q" });
});

test("a record past its validUntil reaches the page as expired, with nothing of it", async () => {
  const author = signingIdentityFromSecret(new Uint8Array(32).fill(4));
  const body = { roomId: ROOM, key: "k", version: 2, author: author.did, title: "Old", body: "Stale", validUntil: "2026-01-01T00:00:00Z" };
  const plaintext = Buffer.from(await signRecordBody(body, author)).toString("base64url");
  const view = await readView(ROOM, "k", { key: "k", version: 2, plaintext, verification: {} });
  assert.equal(view.expired, true);
  assert.equal(view.title, undefined);
  assert.equal(view.body, undefined);
  const open = await readView(ROOM, "k", { key: "k", version: 1, verification: {}, cleartext: { body: "x", validUntil: "2026-01-01T00:00:00Z" } });
  assert.equal(open.expired, true);
  assert.equal(open.body, undefined);
});

test("a record whose author's DID does not resolve reaches the page as a placeholder, not a failure", async () => {
  const doc = { roomId: ROOM, key: "k", version: 2, author: "did:webvh:QmGone:people.example", body: "Hidden" };
  const signer = { ...signingIdentityFromSecret(new Uint8Array(32).fill(4)), did: doc.author, kid: `${doc.author}#key-1` };
  const { signTrustTask } = await import("@openvtc/pnm-core/trust-tasks");
  await signTrustTask({ envelope: doc, signing: signer, proofPurpose: "assertionMethod" });
  const view = await readView(
    ROOM,
    "k",
    { key: "k", version: 2, plaintext: Buffer.from(JSON.stringify(doc)).toString("base64url"), verification: {} },
    {
      resolveDid: async () => {
        throw new Error("not found");
      },
    },
  );
  assert.equal(view.authorUnverified, true);
  assert.equal(view.body, undefined);
});

test("a sealed record is checked against its author's document as of bodyStoredAt", async () => {
  const author = "did:webvh:QmAuthor:people.example.org";
  const then = signingIdentityFromSecret(new Uint8Array(32).fill(5));
  const now = signingIdentityFromSecret(new Uint8Array(32).fill(6));
  const documentWith = (key: { kid: string }) => ({
    id: author,
    verificationMethod: [{ id: `${author}#key-1`, type: "Multikey", controller: author, publicKeyMultibase: key.kid.split("#")[1] }],
    assertionMethod: [`${author}#key-1`],
  });
  const doc = { roomId: ROOM, key: "k", version: 2, author, body: "Before the rotation" };
  const { signTrustTask } = await import("@openvtc/pnm-core/trust-tasks");
  await signTrustTask({ envelope: doc, signing: { ...then, did: author, kid: `${author}#key-1` }, proofPurpose: "assertionMethod" });
  const read = {
    key: "k", version: 2, bodyStoredAt: "2026-10-01T00:00:00Z", verification: {},
    plaintext: Buffer.from(JSON.stringify(doc)).toString("base64url"),
  };
  const asked: Array<[string, string]> = [];
  const view = await readView(ROOM, "k", read, {
    resolveDid: async () => documentWith(now),
    resolveDidAt: async (did, at) => {
      asked.push([did, at]);
      return documentWith(then);
    },
  });
  assert.equal(view.body, "Before the rotation");
  assert.deepEqual(asked, [[author, "2026-10-01T00:00:00Z"]]);
  // History that says the author had no document then is a refusal, not a placeholder.
  await assert.rejects(
    readView(ROOM, "k", read, { resolveDid: async () => documentWith(then), resolveDidAt: async () => null }),
    /signature does not hold/,
  );
});

test("liveGrants drops other communities", () => {
  const at = { origin: PORTAL, hostDid: HOST, vtaDid: VTA };
  const g = withGrants([], { ...at, hostDid: "did:web:other.example" }, [{ roomId: ROOM, member: MEMBER }], NOW);
  assert.deepEqual(liveGrants(g, at, NOW), []);
});

test("nothing a page adds to a call reaches the offscreen document", async () => {
  const h = await sharedHarness();
  await h.gates.handle(PORTAL, { op: "read", hostDid: HOST, roomId: ROOM, key: "k", host: "did:key:zElsewhere", extra: 1 });
  const read = h.asked.find((a) => a.op === "read")!;
  assert.deepEqual(read, { op: "read", hostDid: HOST, roomId: ROOM, member: MEMBER, key: "k" });
});

// ── Two members of one room ─────────────────────────────────────────────────
//
// One VTA holding two members of a room — the community's own place in a room
// the community owns, and an administrator's own membership — lists the room
// twice. The share prompt offers it only as the identity the member uses at
// this community, never as the community; the count says what is ticked; and
// every request for the page names the member, so the VTA never has to choose.

test("two members of one room: offered only as the member signed in here, never as the community", async () => {
  const h = harness();
  h.answer = { approved: false };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST, suggest: ROOM });
  const view = h.prompts[0] as RoomShareConsentView;
  assert.deepEqual(view.members, [MEMBER]);
  assert.deepEqual(
    view.rooms.filter((r) => r.roomId === ROOM).map((r) => [r.member, r.role]),
    [[MEMBER, "member"]],
    "one row for the room, as the member; the community's own place is not offered",
  );
  assert.ok(!view.rooms.some((r) => r.member === HOST));
  assert.equal(view.others, 1, "the room only the community holds is counted, not offered");
  const ticked = view.rooms.filter((r) => r.ticked);
  assert.deepEqual(ticked.map((r) => r.key), [as(ROOM)]);
  assert.equal(shareButtonWords(ticked.length), "Share 1 room");
});

test("a share names its member, and every request for the page carries it", async () => {
  const h = harness();
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const confirm = h.asked.find((a) => a.op === "info")!;
  assert.equal(confirm.member, MEMBER, "the host confirms the room as the member, not as whoever the VTA picks");
  const saved = h.grants.get(`${PORTAL}|${VTA}`)!;
  assert.deepEqual(saved.map((g) => [g.roomId, g.member]), [[ROOM, MEMBER]]);

  await h.gates.handle(PORTAL, { op: "info", hostDid: HOST, roomId: ROOM });
  await h.gates.handle(PORTAL, { op: "browse", hostDid: HOST, roomId: ROOM });
  await h.gates.handle(PORTAL, { op: "read", hostDid: HOST, roomId: ROOM, key: "k" });
  await h.gates.handle(PORTAL, { op: "conversation", hostDid: HOST, roomId: ROOM, member: "did:key:zSomeoneElse", extra: 1 });
  h.answer = { approved: true };
  await h.gates.handle(PORTAL, { op: "putNote", hostDid: HOST, roomId: ROOM, title: "t" });
  await h.gates.handle(PORTAL, { op: "putMessage", hostDid: HOST, roomId: ROOM, body: "hi", member: "did:key:zSomeoneElse" });
  assert.deepEqual(
    h.asked.find((a) => a.op === "conversation"),
    { op: "conversation", hostDid: HOST, roomId: ROOM, member: MEMBER },
    "the share's member, never the page's, and nothing else the page added",
  );
  assert.deepEqual(
    h.asked.find((a) => a.op === "putMessage"),
    { op: "putMessage", hostDid: HOST, roomId: ROOM, member: MEMBER, body: "hi" },
    "a message is written as the share's member, with nothing the page added",
  );
  for (const op of ["info", "browse", "read", "conversation", "putNote", "putMessage"]) {
    const asked = h.asked.filter((a) => a.op === op);
    assert.ok(asked.length > 0, op);
    assert.ok(asked.every((a) => a.member === MEMBER), `${op} names the member`);
  }
  const list = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.ok(list.ok);
  const [view] = (list.result as { rooms: { member: string; held: boolean }[] }).rooms;
  assert.equal(view!.member, MEMBER);
  assert.equal(view!.held, true, "held as the member it is shared as");
});

test("two identities used here: the member picks, the page's word only chooses among them", () => {
  const held = [
    { roomId: ROOM, member: MEMBER },
    { roomId: ROOM, member: MEMBER_2 },
    { roomId: ROOM, member: HOST },
  ];
  const plain = shareRows(held, [MEMBER, MEMBER_2, HOST], HOST, [], { suggest: ROOM });
  assert.deepEqual(plain.rows.map((r) => r.member), [MEMBER, MEMBER_2], "the community's DID is never an identity here");
  assert.ok(!plain.rows.some((r) => r.ticked), "two candidates and no word on which: nothing is picked");

  const hinted = shareRows(held, [MEMBER, MEMBER_2], HOST, [], { suggest: ROOM, member: MEMBER_2 });
  assert.deepEqual(hinted.rows.filter((r) => r.ticked).map((r) => r.member), [MEMBER_2]);

  const stranger = shareRows(held, [MEMBER, MEMBER_2], HOST, [], { suggest: ROOM, member: "did:key:zStranger" });
  assert.ok(!stranger.rows.some((r) => r.ticked), "a page naming someone else picks nobody");
  assert.ok(!stranger.rows.some((r) => r.member === "did:key:zStranger"), "and adds nobody");

  // Ticking a room as one identity unticks it as the other; the count follows the ticks.
  let ticked = toggleShareRow(plain.rows, new Set(), as(ROOM, MEMBER));
  ticked = toggleShareRow(plain.rows, ticked, as(ROOM, MEMBER_2));
  assert.deepEqual([...ticked], [as(ROOM, MEMBER_2)]);
  assert.equal(shareButtonWords(ticked.size), "Share 1 room");

  // An answer naming the room as both is refused rather than resolved.
  const both = selectedShares(plain.rows, [as(ROOM, MEMBER), as(ROOM, MEMBER_2)]);
  assert.equal(both.ok, false);
  const one = selectedShares(plain.rows, [as(ROOM, MEMBER_2), as(ROOM, HOST)]);
  assert.deepEqual(one, { ok: true, shares: [{ roomId: ROOM, member: MEMBER_2 }] });
});

test("no identity used here: nothing is offered", async () => {
  const h = harness();
  h.members = [];
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  const res = await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  assert.ok(res.ok);
  const view = h.prompts[0] as RoomShareConsentView;
  assert.deepEqual(view.rooms, []);
  assert.deepEqual((res.result as { rooms: unknown[] }).rooms, []);
});

test("the identities used at a community are its vault entries' principals, never the community", () => {
  const entries = [
    { secretKind: "didSelfIssued", principalDid: MEMBER, targets: [{ kind: "did", did: HOST }] },
    { secretKind: "didSelfIssued", principalDid: HOST, targets: [{ kind: "did", did: HOST }] },
    { secretKind: "didSelfIssued", principalDid: MEMBER_2, targets: [{ kind: "did", did: "did:web:elsewhere.example" }] },
    { secretKind: "bearerToken", principalDid: MEMBER_2, targets: [{ kind: "did", did: HOST }] },
  ];
  assert.deepEqual(membersAt(entries, HOST), [MEMBER]);
});

test("a share made before shares named a member is asked for again", () => {
  const at = { origin: PORTAL, hostDid: HOST, vtaDid: VTA };
  const old = [{ ...at, roomId: ROOM, grantedAt: NOW, expiresAt: NOW + 1000 }] as unknown as RoomGrant[];
  assert.deepEqual(liveGrants(old, at, NOW), []);
  assert.ok(roomGrantRefusal(old, at, ROOM, NOW));
});

// ── The names of the community's own rooms ──────────────────────────────────

/** A harness that remembers room names, with a clock the test moves. */
function namingHarness() {
  const store = new Map<string, unknown>();
  const clock = { now: NOW };
  const h = harness({
    now: () => clock.now,
    loadRoomNames: async (vtaDid, hostDid) => store.get(roomNamesKey(vtaDid, hostDid)),
    saveRoomNames: async (vtaDid, hostDid, names) => void store.set(roomNamesKey(vtaDid, hostDid), names),
  });
  return { h, store, clock };
}

async function shareAndList(h: Harness) {
  h.answer = { approved: true, selectedRooms: [as(ROOM)] };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const list = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.ok(list.ok);
  return (list.result as { rooms: { roomId: string; label?: string; visibility?: string }[] }).rooms;
}

test("a community's own room is listed by its name, read from the community's offers to the member", async () => {
  const { h } = namingHarness();
  h.names = { [ROOM]: { label: "Board pack", visibility: "attributed" } };
  const [room] = await shareAndList(h);
  assert.equal(room!.label, "Board pack");
  assert.equal(room!.visibility, "attributed");
  const asked = h.asked.filter((a) => a.op === "roomNames");
  assert.ok(asked.length > 0);
  assert.ok(
    asked.every((a) => a.hostDid === HOST && (a.members as string[]).every((m) => m === MEMBER)),
    "read at this portal's community, as the member, never as the community",
  );
  // The share prompt names it too.
  h.answer = { approved: false };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const view = h.prompts.at(-1) as RoomShareConsentView;
  assert.equal(view.rooms.find((r) => r.roomId === ROOM)!.label, "Board pack");
  assert.equal(view.rooms.find((r) => r.roomId === OTHER_ROOM)!.label, undefined, "a member's own room has no name here");
});

test("a failed reading leaves rooms unnamed, and the list still answers", async () => {
  const { h } = namingHarness();
  h.names = "fail";
  const [room] = await shareAndList(h);
  assert.equal(room!.roomId, ROOM);
  assert.equal(room!.label, undefined);
});

test("offers are read at most once a minute per member, and a name outlives its offer", async () => {
  const { h, clock } = namingHarness();
  h.names = { [ROOM]: { label: "Board pack" } };
  await shareAndList(h);
  const reads = () => h.asked.filter((a) => a.op === "roomNames").length;
  const before = reads();
  await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal(reads(), before, "inside the minute: no new reading");

  // The community stops listing the accepted offer: the room keeps its name.
  h.names = {};
  clock.now += ROOM_NAMES_CACHE_MS;
  const later = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal(reads(), before + 1);
  assert.equal((later.result as { rooms: { label?: string }[] }).rooms[0]!.label, "Board pack");

  // Renamed and offered again: the new name replaces the old.
  h.names = { [ROOM]: { label: "Board papers" } };
  clock.now += ROOM_NAMES_CACHE_MS;
  const renamed = await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal((renamed.result as { rooms: { label?: string }[] }).rooms[0]!.label, "Board papers");
});

test("remembered names: fresh over old, bounded, and read back for the console by VTA", () => {
  const merged = mergeRoomNames(
    { [ROOM]: { label: "Old", seenAt: 1 }, junk: { label: 3 }, [OTHER_ROOM]: { label: "Kept", seenAt: 2 } },
    { [ROOM]: { label: "New", visibility: "private" } },
    NOW,
  );
  assert.deepEqual(merged[ROOM], { label: "New", visibility: "private", seenAt: NOW });
  assert.equal(merged[OTHER_ROOM]!.label, "Kept");
  assert.equal(merged.junk, undefined);
  assert.deepEqual(mergeRoomNames("not a record", {}, NOW), {});

  const many = Object.fromEntries(
    Array.from({ length: ROOM_NAMES_MAX + 5 }, (_, i) => [`did:key:z${i}`, { label: `r${i}`, seenAt: i }]),
  );
  const bounded = mergeRoomNames(many, {}, NOW);
  assert.equal(Object.keys(bounded).length, ROOM_NAMES_MAX);
  assert.equal(bounded["did:key:z0"], undefined, "the least recently seen go first");

  const all = {
    [roomNamesKey(VTA, HOST)]: { [ROOM]: { label: "Board pack", seenAt: 5 } },
    [roomNamesKey(VTA, "did:web:other.example")]: { [ROOM]: { label: "Newer", seenAt: 9 } },
    [roomNamesKey("did:key:zOtherVta", HOST)]: { [OTHER_ROOM]: { label: "Not this agent's", seenAt: 1 } },
    "room-grants:x": [],
  };
  assert.deepEqual(rememberedRoomLabels(all, VTA), { [ROOM]: "Newer" });
  // And the community each came from: where the console reads the room's own profile.
  assert.deepEqual(rememberedRoomHosts(all, VTA), { [ROOM]: "did:web:other.example" });
});

test("the offscreen reading: each member's offers, signed as that member, at the community; one failing costs only its own", async () => {
  const actedAs: string[] = [];
  const sentTo: string[] = [];
  const names = await runRoomsPageOp(
    {
      agent: async () => ({
        holderDid: "did:key:zWallet",
        sender: {
          async send<Res>(envelope: { type: string; payload: { document: Record<string, unknown> } }) {
            const doc = structuredClone(envelope.payload.document);
            actedAs.push(String(doc.issuer));
            if (doc.issuer === MEMBER_2) throw new Error("rooms/keys/act:issuerNotPrincipal");
            doc.proof = { type: "DataIntegrityProof" };
            return { principal: doc.issuer, document: doc } as Res;
          },
        } as never,
      }),
      portal: async () => ({ portalOrigin: PORTAL, endpoint: `${PORTAL}/v1/trust-tasks` }),
      completed: (hostDid, endpoint) => ({
        async sendCompleted<Res>(doc: Record<string, unknown>) {
          sentTo.push(`${hostDid} ${endpoint} ${String(doc.recipient)}`);
          return {
            items: [{ roomId: ROOM, host: HOST, label: "Board pack", visibility: "attributed", state: "admitted" }],
          } as Res;
        },
      }),
    },
    { vtaDid: VTA },
    { op: "roomNames", hostDid: HOST, members: [MEMBER, MEMBER_2, MEMBER] },
  );
  assert.deepEqual(names, { [ROOM]: { label: "Board pack", visibility: "attributed" } });
  assert.deepEqual(actedAs, [MEMBER, MEMBER_2], "each member once");
  assert.deepEqual(sentTo, [`${HOST} ${PORTAL}/v1/trust-tasks ${HOST}`]);
});

// ── The room's own profile ──────────────────────────────────────────────────

type ListedRoom = {
  roomId: string;
  label?: string;
  labelSource?: string;
  description?: string;
  profileStale?: boolean;
  renameRefused?: boolean;
  visibility?: string;
};

test("the room's own profile names it over the community's offer label, with its description", async () => {
  const { h } = namingHarness();
  h.names = { [ROOM]: { label: "Board pack", visibility: "attributed" } };
  h.profiles = { [ROOM]: { status: "found", name: "Board papers 2027", description: "For the board", stale: false, renameRefused: false } };
  const [room] = (await shareAndList(h)) as ListedRoom[];
  assert.equal(room!.label, "Board papers 2027");
  assert.equal(room!.labelSource, "profile");
  assert.equal(room!.description, "For the board");
  assert.equal(room!.visibility, "attributed", "the tier still comes from the offer");
  assert.equal(room!.renameRefused, undefined);
  const asked = h.asked.filter((a) => a.op === "roomProfiles");
  assert.ok(asked.length > 0);
  assert.ok(
    asked.every(
      (a) => a.hostDid === HOST && (a.rooms as { member: string }[]).every((r) => r.member === MEMBER),
    ),
    "read from this community, as the member each room is held as",
  );
  // The share prompt shows the profile name too.
  h.answer = { approved: false };
  await h.gates.handle(PORTAL, { op: "choose", hostDid: HOST });
  const view = h.prompts.at(-1) as RoomShareConsentView;
  assert.equal(view.rooms.find((r) => r.roomId === ROOM)!.label, "Board papers 2027");
});

test("without a profile the offer label stands; without either, the DID", async () => {
  const { h } = namingHarness();
  h.names = { [ROOM]: { label: "Board pack" } };
  h.profiles = { [ROOM]: { status: "absent", stale: false, renameRefused: false } };
  const [room] = (await shareAndList(h)) as ListedRoom[];
  assert.equal(room!.label, "Board pack");
  assert.equal(room!.labelSource, "community");

  const { h: bare } = namingHarness();
  bare.profiles = "fail";
  const [unnamed] = (await shareAndList(bare)) as ListedRoom[];
  assert.equal(unnamed!.label, undefined, "a VTA without the task leaves the room unnamed, the list answering");
});

test("a refused rename and a stale profile reach the page as facts", async () => {
  const { h } = namingHarness();
  h.profiles = { [ROOM]: { status: "found", name: "Board pack", stale: true, renameRefused: true } };
  const [room] = (await shareAndList(h)) as ListedRoom[];
  assert.equal(room!.label, "Board pack");
  assert.equal(room!.profileStale, true);
  assert.equal(room!.renameRefused, true);

  // A refused rename with no accepted profile still says so, over the offer label.
  const { h: h2 } = namingHarness();
  h2.names = { [ROOM]: { label: "Offered name" } };
  h2.profiles = { [ROOM]: { status: "absent", stale: false, renameRefused: true } };
  const [r2] = (await shareAndList(h2)) as ListedRoom[];
  assert.equal(r2!.label, "Offered name");
  assert.equal(r2!.renameRefused, true);
});

test("profiles are read at most once a minute per room and member, never stored", async () => {
  const { h, store, clock } = namingHarness();
  h.profiles = { [ROOM]: { status: "found", name: "Board pack", stale: false, renameRefused: false } };
  await shareAndList(h);
  const reads = () => h.asked.filter((a) => a.op === "roomProfiles").length;
  const before = reads();
  await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal(reads(), before, "inside the minute: no new reading");
  clock.now += ROOM_NAMES_CACHE_MS;
  await h.gates.handle(PORTAL, { op: "list", hostDid: HOST });
  assert.equal(reads(), before + 1);
  assert.ok(
    ![...store.values()].some((v) => JSON.stringify(v).includes("Board pack")),
    "the profile is held for the view, not written to storage",
  );
});

test("withProfiles: profile over offer, facts kept, nameless profiles add nothing but facts", () => {
  const merged = withProfiles(
    { [ROOM]: { label: "Offer", visibility: "private" }, [OTHER_ROOM]: { label: "Other" } },
    {
      [ROOM]: { status: "found", name: "Own", stale: false, renameRefused: false },
      [OTHER_ROOM]: { status: "cleared", stale: false, renameRefused: false },
      [PRIVATE_ROOM]: { status: "absent", stale: false, renameRefused: true },
    },
  );
  assert.deepEqual(merged[ROOM], { label: "Own", visibility: "private", labelSource: "profile" });
  assert.deepEqual(merged[OTHER_ROOM], { label: "Other", labelSource: "community" });
  assert.equal(merged[PRIVATE_ROOM], undefined, "no name to show, so no entry");
});

test("the offscreen profile reading: through the member's VTA, as the member, one failing costs only its own", async () => {
  const asked: { type: string; payload: Record<string, unknown>; recipient: string }[] = [];
  const out = await runRoomsPageOp(
    {
      agent: async () => ({
        holderDid: "did:key:zWallet",
        sender: {
          async send<Res>(envelope: { type: string; payload: Record<string, unknown>; recipient: string }) {
            asked.push(envelope);
            if (envelope.payload.roomId === OTHER_ROOM) throw new Error("unsupportedType");
            return {
              roomId: envelope.payload.roomId,
              status: "found",
              profile: { name: "Board\u001b[2J pack", description: "Papers" },
              stale: false,
              rejected: [{ epoch: 4, version: 9, reason: "noAuthority", author: "did:example:mallory" }],
            } as Res;
          },
        } as never,
      }),
    },
    { vtaDid: VTA },
    {
      op: "roomProfiles",
      hostDid: HOST,
      rooms: [
        { roomId: ROOM, member: MEMBER },
        { roomId: OTHER_ROOM, member: MEMBER },
      ],
    },
  );
  assert.deepEqual(out, {
    [ROOM]: { status: "found", name: "Board[2J pack", description: "Papers", stale: false, renameRefused: true },
  });
  assert.equal(asked[0]!.type, "https://trusttasks.org/spec/rooms/keys/profile/read/0.1");
  assert.equal(asked[0]!.recipient, VTA, "asked of the member's own VTA");
  assert.deepEqual(asked[0]!.payload, {
    roomId: ROOM,
    host: HOST,
    ext: { "org.openvtc.rooms": { member: MEMBER } },
  });
});

// rooms/keys/list/0.2 consumer item 3: a wallet answering a page asks for the
// member's rooms WITHOUT their personal labels, and passes none on — even if an
// agent answered with one.
test("a portal's list of held rooms never asks for, or carries, the member's own labels", async () => {
  const asked: unknown[] = [];
  const held = (await runRoomsPageOp(
    {
      agent: async () => ({
        holderDid: "did:key:zWallet",
        sender: {
          async send<Res>(envelope: { type: string; payload: unknown }) {
            asked.push(envelope.payload);
            return {
              rooms: [
                {
                  roomId: ROOM,
                  member: MEMBER,
                  epoch: 2,
                  earliestReadableEpoch: 1,
                  personal: { label: "What I call it", updatedAt: "2026-10-16T09:00:00Z" },
                },
              ],
            } as Res;
          },
        } as never,
      }),
    } as never,
    { vtaDid: VTA },
    { op: "held", hostDid: HOST } as never,
  )) as unknown[];
  assert.deepEqual(asked, [{}], "no includePersonal");
  assert.ok(!JSON.stringify(held).includes("What I call it"), JSON.stringify(held));
  assert.deepEqual(held, [{ roomId: ROOM, member: MEMBER, epoch: 2, earliestReadableEpoch: 1 }]);
});
