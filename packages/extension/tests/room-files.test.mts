// Room files across the console ↔ offscreen port.
//
// The flow itself — seal, upload, write, read, open, verify — is tested in core
// against the real cipher (`packages/core/tests/rooms.file-engine.mjs`). What is
// pinned here is the boundary: a download reaches a pane only once it is
// verified, and is dropped otherwise; an upload is held to the size it
// declared; and a name another member chose cannot choose where a file lands.

import test from "node:test";
import assert from "node:assert/strict";

import {
  describeProgress,
  formatBytes,
  getRoomFileIntoConsole,
  putRoomFileFromConsole,
  ROOM_FILE_MAX_BYTES,
  roomFileClaimOf,
  safeFileName,
} from "../src/manager/room-files.ts";
import { serveRoomFilesPort } from "../src/room-files-offscreen.ts";
import { ROOM_FILE_MAX_BYTES as CORE_MAX } from "@openvtc/pnm-core/rooms/files";

const TARGET = { roomId: "did:webvh:QmRoom:rooms.example", hostDid: "did:webvh:QmHost:host.example" };
const PREPARED = async () => ({ endpoint: "https://host.example/v1/trust-tasks", granted: true, vtaDid: "did:webvh:QmAgent:agent.example" });
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

type Listener = (m: unknown) => void;

/** Two ends of a `chrome.runtime.Port`, as Chrome links them: a message posted on one
 *  arrives (as JSON) on the other, and a disconnect is heard only by the other end. */
function portPair() {
  const end = () => {
    const msg: Listener[] = [];
    const disc: Array<() => void> = [];
    const port = {
      name: "vta-wallet/room-files",
      sender: { url: "chrome-extension://wallet/manager.html" },
      connected: true,
      /** This end called `disconnect` itself, and so hears nothing more. */
      hungUp: false,
      other: undefined as unknown as ReturnType<typeof end>,
      posted: [] as unknown[],
      onMessage: { addListener: (f: Listener) => msg.push(f), removeListener: () => undefined },
      onDisconnect: { addListener: (f: () => void) => disc.push(f) },
      postMessage(m: unknown) {
        if (!port.connected) throw new Error("Attempting to use a disconnected port object");
        port.posted.push(m);
        const copy = JSON.parse(JSON.stringify(m));
        // Delivered even if this end hangs up next: Chrome keeps the order, a
        // message before the disconnect.
        queueMicrotask(() => !port.other.hungUp && port.other.fire(copy));
      },
      disconnect() {
        if (!port.connected) return;
        port.connected = false;
        port.hungUp = true;
        port.other.connected = false;
        queueMicrotask(() => port.other.hangUp());
      },
      fire: (m: unknown) => msg.forEach((f) => f(m)),
      hangUp: () => disc.forEach((f) => f()),
    };
    return port;
  };
  const a = end();
  const b = end();
  a.other = b;
  b.other = a;
  return { console: a, offscreen: b };
}

/** Wait until the offscreen end has received `n` messages. */
async function received(end: { posted: unknown[] }, other: { posted: unknown[] }, n: number) {
  for (let i = 0; i < 100 && other.posted.length < n; i++) await new Promise((r) => setTimeout(r, 1));
  return end;
}

// ── names ───────────────────────────────────────────────────────────────────

test("a file name chosen by another member cannot leave the directory or hide", () => {
  assert.equal(safeFileName("../../etc/passwd"), "passwd");
  assert.equal(safeFileName("C:\\Users\\x\\evil.exe"), "evil.exe");
  assert.equal(safeFileName(".bashrc"), "bashrc");
  assert.equal(safeFileName("term sheet.pdf"), "term sheet.pdf");
  assert.equal(safeFileName("../"), "room-file");
  assert.equal(safeFileName("a\nb.txt"), "a b.txt");
  assert.equal(safeFileName("a\u001b[2Jb.txt"), "a[2Jb.txt");
});

test("the console's ceiling is core's", () => {
  assert.equal(ROOM_FILE_MAX_BYTES, CORE_MAX);
});

// ── what a record says it carries ─────────────────────────────────────────

const signedBody = (file: unknown, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ roomId: "r", key: "k", version: 2, author: "did:key:zA", ...extra, file, proof: { type: "DataIntegrityProof" } });

test("an opened file record is offered as a file, by what it claims", () => {
  const claim = roomFileClaimOf(
    signedBody({ fileId: "f", name: "term sheet.pdf", mediaType: "application/pdf", size: 1234, blobRef: "zRef" }, { title: "Terms" }),
  );
  assert.deepEqual(claim, { name: "term sheet.pdf", size: 1234, mediaType: "application/pdf", title: "Terms" });
});

test("a record that is not a file, or claims one badly, is shown as a record", () => {
  assert.equal(roomFileClaimOf("plain text"), null);
  assert.equal(roomFileClaimOf(JSON.stringify({ body: "hi" })), null);
  assert.equal(roomFileClaimOf("null"), null);
  assert.equal(roomFileClaimOf(signedBody({ name: "a", size: 1 })), null, "no blob to fetch");
  assert.equal(roomFileClaimOf(signedBody({ name: "a", size: -1, blobRef: "z" })), null);
  assert.equal(roomFileClaimOf(signedBody({ name: "a", size: 1.5, blobRef: "z" })), null);
  assert.equal(roomFileClaimOf(signedBody({ name: 7, size: 1, blobRef: "z" })), null);
});

test("progress and sizes read as words", () => {
  assert.equal(describeProgress({ stage: "uploading", done: 3, total: 9 }), "Uploading — 3 of 9");
  assert.equal(describeProgress({ stage: "sealing" }), "Encrypting…");
  assert.equal(describeProgress({ stage: "somethingNew" }), "somethingNew…");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(1536), "1.5 KiB");
  assert.equal(formatBytes(ROOM_FILE_MAX_BYTES), "64.0 MiB");
});

// ── a download is released only once verified ──────────────────────────────

/** Script the offscreen end: answer the `get` with `replies`, then hang up. */
function scriptedGet(replies: unknown[], hangUp = true) {
  const pair = portPair();
  pair.offscreen.onMessage.addListener(() => {
    for (const r of replies) pair.offscreen.postMessage(r);
    if (hangUp) pair.offscreen.disconnect();
  });
  return pair;
}

const GOT = (size: number) => ({
  kind: "got",
  file: { name: "a.txt", mediaType: "text/html", size },
  author: "did:key:zAuthor",
  signed: true,
  version: 1,
});

test("a verified download becomes one blob, typed as bytes whatever its author said", async () => {
  const { console: c } = scriptedGet([
    { kind: "provisional", data: b64u(new TextEncoder().encode("hello ")) },
    { kind: "provisional", data: b64u(new TextEncoder().encode("room")) },
    GOT(10),
  ]);
  const got = await getRoomFileIntoConsole(TARGET, "k", { connect: () => c as never, prepare: PREPARED });
  assert.equal(await got.blob.text(), "hello room");
  assert.equal(got.blob.type, "application/octet-stream", "never rendered by the author's media type");
  assert.equal(got.file.mediaType, "text/html", "the claim is still reported, as a claim");
});

test("pieces that opened but did not verify are never handed out", async () => {
  const { console: c } = scriptedGet([
    { kind: "provisional", data: b64u(new Uint8Array([1, 2, 3])) },
    { kind: "failed", error: "the file did not verify against the digest its author signed", code: "notVerified" },
  ]);
  await assert.rejects(
    getRoomFileIntoConsole(TARGET, "k", { connect: () => c as never, prepare: PREPARED }),
    (e: { code?: string }) => e.code === "notVerified",
  );
});

test("a transfer the offscreen document abandons is a failure, not a short file", async () => {
  const { console: c } = scriptedGet([{ kind: "provisional", data: b64u(new Uint8Array([1, 2, 3])) }]);
  await assert.rejects(
    getRoomFileIntoConsole(TARGET, "k", { connect: () => c as never, prepare: PREPARED }),
    /closed before the transfer finished/,
  );
});

test("a verified size that is not what arrived is refused", async () => {
  const { console: c } = scriptedGet([{ kind: "provisional", data: b64u(new Uint8Array([1, 2, 3])) }, GOT(4)]);
  await assert.rejects(
    getRoomFileIntoConsole(TARGET, "k", { connect: () => c as never, prepare: PREPARED }),
    /reported 4 bytes verified but delivered 3/,
  );
});

test("an aborted download rejects and closes the port", async () => {
  const pair = portPair();
  const stop = new AbortController();
  const pending = getRoomFileIntoConsole(TARGET, "k", { connect: () => pair.console as never, prepare: PREPARED, signal: stop.signal });
  await received(pair.console, pair.console, 1);
  stop.abort();
  await assert.rejects(pending, /stopped/);
  assert.equal(pair.offscreen.connected, false);
});

// ── an upload is held to what it declared ───────────────────────────────────

test("an upload is sent in slices and ended, and resolves on the record", async () => {
  const pair = portPair();
  const file = new Blob([new Uint8Array(500_000).fill(7)], { type: "application/pdf" });
  pair.offscreen.onMessage.addListener((m: unknown) => {
    if ((m as { kind: string }).kind === "end") {
      pair.offscreen.postMessage({ kind: "put", key: "k", version: 3, blobRef: "zRef", size: 500_000, author: "did:webvh:QmAlice:people.example" });
    }
  });
  const put = await putRoomFileFromConsole(TARGET, file, { name: "a.pdf" }, { connect: () => pair.console as never, prepare: PREPARED });
  assert.deepEqual(put, { key: "k", version: 3, blobRef: "zRef", size: 500_000, author: "did:webvh:QmAlice:people.example" });
  const sent = pair.console.posted as Array<{ kind: string; size?: number; mediaType?: string; data?: string }>;
  assert.equal(sent[0]!.kind, "put");
  assert.equal(sent[0]!.size, 500_000);
  assert.equal(sent[0]!.mediaType, "application/pdf");
  const bytes = sent.filter((m) => m.kind === "data").reduce((n, m) => n + Buffer.from(m.data!, "base64url").length, 0);
  assert.equal(bytes, 500_000);
  assert.equal(sent.at(-1)!.kind, "end");
});

test("a file over the ceiling is refused before anything is sent", async () => {
  let connected = false;
  const big = { size: ROOM_FILE_MAX_BYTES + 1 } as Blob;
  await assert.rejects(
    putRoomFileFromConsole(TARGET, big, {}, { connect: () => ((connected = true), portPair().console) as never, prepare: PREPARED }),
    /seals at most/,
  );
  assert.equal(connected, false);
});

/** The offscreen end, served for real, with an agent that must never be reached. */
function served() {
  const pair = portPair();
  let reached = false;
  serveRoomFilesPort(pair.offscreen as never, {
    agent: async () => {
      reached = true;
      throw new Error("the agent was reached");
    },
    fromExtensionPage: () => true,
  });
  return { pair, reached: () => reached };
}

async function failure(pair: ReturnType<typeof portPair>) {
  for (let i = 0; i < 200; i++) {
    const f = (pair.offscreen.posted as Array<{ kind: string; error?: string }>).find((m) => m.kind === "failed");
    if (f) return f.error!;
    await new Promise((r) => setTimeout(r, 1));
  }
  throw new Error("no failure was reported");
}

const PUT_OPEN = { kind: "put", vtaDid: "did:a", roomId: TARGET.roomId, hostDid: TARGET.hostDid, name: "a" };

test("the offscreen document refuses to allocate for a file over the ceiling", async () => {
  const { pair, reached } = served();
  pair.console.postMessage({ ...PUT_OPEN, size: ROOM_FILE_MAX_BYTES + 1 });
  assert.match(await failure(pair), /not one this wallet seals/);
  assert.equal(reached(), false);
});

test("more bytes than declared are refused, not grown into", async () => {
  const { pair, reached } = served();
  pair.console.postMessage({ ...PUT_OPEN, size: 2 });
  pair.console.postMessage({ kind: "data", data: b64u(new Uint8Array(3)) });
  assert.match(await failure(pair), /more bytes than the file was declared/);
  assert.equal(reached(), false);
});

test("an upload that ends short is refused before the agent is asked for anything", async () => {
  const { pair, reached } = served();
  pair.console.postMessage({ ...PUT_OPEN, size: 4 });
  pair.console.postMessage({ kind: "data", data: b64u(new Uint8Array(3)) });
  pair.console.postMessage({ kind: "end" });
  assert.match(await failure(pair), /ended after 3 of 4 bytes/);
  assert.equal(reached(), false);
});

test("a cancelled upload is answered, and the agent is not asked for anything", async () => {
  const { pair, reached } = served();
  pair.console.postMessage({ ...PUT_OPEN, size: 4 });
  pair.console.postMessage({ kind: "cancel" });
  assert.match(await failure(pair), /stopped before it finished/);
  assert.equal(reached(), false);
});

test("an upload that breaks off while its record is written is said to be maybe there", async () => {
  for (const [stage, end, may] of [
    ["writing", undefined, true],
    ["writing", { kind: "failed", error: "No answer", code: "timedOut", unsure: true }, true],
    ["writing", { kind: "failed", error: "Refused", code: "notAMember" }, false],
    ["uploading", undefined, false],
  ] as const) {
    const pair = portPair();
    pair.offscreen.onMessage.addListener((m: unknown) => {
      if ((m as { kind: string }).kind !== "end") return;
      pair.offscreen.postMessage({ kind: "progress", stage });
      if (end) pair.offscreen.postMessage(end);
      pair.offscreen.disconnect();
    });
    await assert.rejects(
      putRoomFileFromConsole(TARGET, new Blob(["abc"]), { name: "a" }, { connect: () => pair.console as never, prepare: PREPARED }),
      (e: Error) => /may be in the room all the same/.test(e.message) === may,
    );
  }
});

test("a failure in the flow reaches the console with its message", async () => {
  const { pair } = served();
  pair.console.postMessage({ kind: "get", vtaDid: "did:a", roomId: TARGET.roomId, hostDid: TARGET.hostDid, key: "k" });
  assert.match(await failure(pair), /the agent was reached/);
  assert.equal(pair.offscreen.connected, false, "the offscreen end hangs up after a terminal message");
});

// The background worker holds the transfer port too and must not let it go
// (a receiver's disconnect closes the whole channel), so an offscreen document
// that dies mid-transfer would otherwise go unheard. Silence is a failure.
test("a transfer that goes silent is given up, and its port closed", async () => {
  const pair = portPair();
  const pending = getRoomFileIntoConsole(TARGET, "k", { connect: () => pair.console as never, prepare: PREPARED, stallMs: 20 });
  await assert.rejects(pending, /no word from the wallet's background document/);
  assert.equal(pair.console.connected, false);
});

// The bug this file's stall test exists for, pinned at its source. A receiver
// calling `disconnect()` closes the whole channel, so the worker answering this
// port by letting it go failed every console download 1–2 ms in. It may open
// the port (the portal path does); it must never be a receiver that closes it.
test("the background worker never closes a console's transfer port", async () => {
  const { readFile } = await import("node:fs/promises");
  const src = await readFile(new URL("../src/background.ts", import.meta.url), "utf8");
  const code = src
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
    .join("\n");
  assert.doesNotMatch(code, /===\s*ROOM_FILES_PORT\b/, "the worker must not single this port out at all");
});

// ── notes and curation, offscreen ───────────────────────────────────────────

/** Serve a port against a fake agent and host; the host's room is `visibility`. */
function servedRoom(visibility: "private" | "open", opts: { head?: number; recordMembers?: string[]; held?: boolean; putFails?: Error; races?: number } = {}) {
  const head = opts.head ?? 4;
  let races = opts.races ?? 0;
  let landed = head;
  const pair = portPair();
  const host: { type: string; payload: Record<string, unknown>; issuer: string }[] = [];
  const sealed: unknown[] = [];
  serveRoomFilesPort(pair.offscreen as never, {
    agent: async () => ({
      signing: { did: "did:key:zWallet" } as never,
      sender: {
        async send(envelope: { type: string; payload: Record<string, unknown> }) {
          if (envelope.type.includes("rooms/keys/list/")) {
            return { rooms: opts.held ? [{ roomId: TARGET.roomId, member: "did:webvh:QmMe:people.example", epoch: 1 }] : [] };
          }
          if (envelope.type.includes("rooms/keys/file-key/")) return { key: b64u(new Uint8Array(32)), epoch: 1 };
          if (envelope.type.includes("rooms/keys/seal/")) {
            sealed.push(envelope.payload);
            return { sealed: { ciphertext: "c", nonce: "n", epoch: 1 } };
          }
          if (envelope.type.includes("rooms/keys/profile/read/")) {
            return opts.recordMembers === undefined
              ? { roomId: TARGET.roomId, status: "absent" }
              : { roomId: TARGET.roomId, status: "found", profile: { name: "R", recordMembers: opts.recordMembers } };
          }
          const doc = structuredClone(envelope.payload.document) as Record<string, unknown> & { payload: Record<string, unknown> };
          doc.issuer = "did:webvh:QmMe:people.example";
          doc.payload.presentation = { membership: "vmc" };
          doc.proof = { type: "DataIntegrityProof" };
          return { principal: "did:webvh:QmMe:people.example", document: doc };
        },
      } as never,
    }),
    fromExtensionPage: () => true,
    host: async () => ({
      signedBy: () => ({}) as never,
      completed: {
        async sendCompleted(doc: { type: string; payload: Record<string, unknown>; issuer: string }) {
          host.push(doc);
          if (doc.type.includes("rooms/info/")) return { roomId: TARGET.roomId, visibility, epoch: 1, limits: { filesEnabled: true }, usage: {} };
          if (doc.type.includes("rooms/blobs/upload/begin/")) return { alreadyCommitted: true };
          if (doc.type.includes("rooms/records/put/")) {
            // Another member's write lands first, so the record is stored at the version after the one it was sealed for.
            if (races-- > 0) return { key: doc.payload.key, version: (landed += 2) };
            if (opts.putFails) throw opts.putFails;
          }
          if (doc.type.includes("rooms/records/list/")) return { roomId: TARGET.roomId, records: [], headVersion: head };
          if (doc.type.includes("rooms/records/put/")) return { key: doc.payload.key, version: head + 1 };
          if (doc.type.includes("rooms/records/curate/")) return { key: doc.payload.key, version: head + 1, status: doc.payload.status };
          throw new Error(`unexpected ${doc.type}`);
        },
      } as never,
    }),
  });
  return { pair, host, sealed };
}

async function reply(pair: ReturnType<typeof portPair>, kind: string) {
  for (let i = 0; i < 200; i++) {
    const m = (pair.offscreen.posted as Array<{ kind: string }>).find((x) => x.kind === kind || x.kind === "failed");
    if (m) return m as Record<string, unknown>;
    await new Promise((r) => setTimeout(r, 1));
  }
  throw new Error(`no ${kind}`);
}

test("an upload whose record got no answer may be there; one the host refused is not", async () => {
  for (const [putFails, unsure] of [
    [new Error("the host did not answer in time"), true],
    [Object.assign(new Error("refused"), { code: "rooms/records/put:quotaExceeded" }), undefined],
    [undefined, undefined],
  ] as const) {
    const { pair } = servedRoom("open", putFails ? { putFails } : {});
    pair.console.postMessage({ ...NOTE_OPEN, kind: "put", name: "a.txt", size: 3 });
    pair.console.postMessage({ kind: "data", data: b64u(new Uint8Array(3)) });
    pair.console.postMessage({ kind: "end" });
    const said = await reply(pair, "put");
    assert.equal(said.kind, putFails ? "failed" : "put", JSON.stringify(said));
    assert.equal(said.unsure, unsure, JSON.stringify(said));
  }
});

test("an upload that fails after a record was stored at another version says that one may be left", async () => {
  const refused = () => Object.assign(new Error("refused"), { code: "rooms/records/put:quotaExceeded" });
  for (const [opts, code, unsure, left] of [
    [{ races: 4 }, "versionRace", undefined, true],
    [{ races: 1, putFails: refused() }, "quotaExceeded", undefined, true],
    [{ races: 1, putFails: new Error("no answer in time") }, "unclassified", true, true],
    [{ putFails: refused() }, "quotaExceeded", undefined, undefined],
  ] as const) {
    const { pair } = servedRoom("private", opts);
    pair.console.postMessage({ ...NOTE_OPEN, kind: "put", name: "a.txt", size: 3 });
    pair.console.postMessage({ kind: "data", data: b64u(new Uint8Array(3)) });
    pair.console.postMessage({ kind: "end" });
    const said = await reply(pair, "put");
    assert.deepEqual([said.code, said.unsure, said.left], [code, unsure, left], JSON.stringify(said));
  }
});

const NOTE_OPEN = { vtaDid: "did:a", roomId: TARGET.roomId, hostDid: TARGET.hostDid, member: "did:webvh:QmMe:people.example" };

test("a note in a sealed room is signed by the member and sealed; the host never sees it", async () => {
  const { pair, host, sealed } = servedRoom("private");
  pair.console.postMessage({ kind: "note", ...NOTE_OPEN, title: "Decision", body: "We ship Friday" });
  const out = await reply(pair, "noted");
  assert.equal(out.kind, "noted", JSON.stringify(out));
  assert.equal(out.author, "did:webvh:QmMe:people.example");
  assert.equal(sealed.length, 1);
  const put = host.find((d) => d.type.includes("rooms/records/put/"))!;
  assert.ok(put.payload.sealed);
  assert.equal("cleartext" in put.payload, false);
  assert.equal(put.payload.expectedVersion, 0, "a new note is create-only");
});

test("an edit in an open room goes in the clear, over the version read", async () => {
  const { pair, host, sealed } = servedRoom("open");
  pair.console.postMessage({ kind: "note", ...NOTE_OPEN, key: "n1", replaces: 3, title: "Decision", body: "Friday" });
  assert.equal((await reply(pair, "noted")).kind, "noted");
  const put = host.find((d) => d.type.includes("rooms/records/put/"))!;
  assert.deepEqual(put.payload.cleartext, { title: "Decision", body: "Friday" });
  assert.equal(put.payload.key, "n1");
  assert.equal(put.payload.expectedVersion, 3);
  assert.equal(sealed.length, 0);
});

test("a note is not sent in the clear to a host that calls the agent's sealed room open", async () => {
  const { pair, host } = servedRoom("open", { held: true });
  pair.console.postMessage({ kind: "note", ...NOTE_OPEN, title: "Decision", body: "We ship Friday" });
  const out = await reply(pair, "noted");
  assert.equal(out.kind, "failed");
  assert.equal(out.code, "hostMisbehaved");
  assert.ok(!host.some((d) => d.type.includes("rooms/records/put/")));
});

test("a curation reaches the host as the member, and its standing comes back", async () => {
  const { pair, host } = servedRoom("private");
  pair.console.postMessage({ kind: "curate", ...NOTE_OPEN, key: "n1", status: "retracted", reason: "wrong room", expectedVersion: 5 });
  const out = await reply(pair, "curated");
  assert.deepEqual({ kind: out.kind, key: out.key, status: out.status }, { kind: "curated", key: "n1", status: "retracted" });
  const sent = host.find((d) => d.type.includes("rooms/records/curate/"))!;
  assert.equal(sent.issuer, "did:webvh:QmMe:people.example");
  assert.equal(sent.payload.reason, "wrong room");
});

// ── the member's name, near the room's head (trust-tasks-tf #1038) ──────────

const ME = "did:webvh:QmMe:people.example";
const sealedBody = (p: unknown) =>
  JSON.parse(new TextDecoder().decode(base64urlDecode((p as { plaintext: string }).plaintext))) as Record<string, unknown>;
function base64urlDecode(s: string): Uint8Array {
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
}

test("a note that lands more than 500 versions past the member's name writes the name again, unchanged", async () => {
  const { pair, host, sealed } = servedRoom("private", { head: 700, recordMembers: ["kind", "memberProfile", "writtenAt", "editedAt"] });
  const ownName = { key: "mine", version: 100, name: "Me", writtenAt: "2026-09-01T00:00:00Z" };
  pair.console.postMessage({ kind: "note", ...NOTE_OPEN, ownName, title: "Decision", body: "Friday" });
  const out = await reply(pair, "noted");
  assert.equal(out.kind, "noted", JSON.stringify(out));
  const puts = host.filter((d) => d.type.includes("rooms/records/put/"));
  assert.equal(puts.length, 2, "the note, then the name");
  assert.equal(puts[1]!.payload.key, "mine");
  assert.equal(puts[1]!.payload.expectedVersion, 100, "over the version the console read");
  const name = sealedBody(sealed[1]);
  assert.equal(name.kind, "memberProfile");
  assert.equal(name.title, "Me");
  assert.equal(name.author, ME);
  assert.equal(name.writtenAt, "2026-09-01T00:00:00Z", "writtenAt kept");
  assert.equal("editedAt" in name, false, "no new editedAt");
});

test("a write within 500 versions of the member's name writes nothing more", async () => {
  const { pair, host } = servedRoom("private", { head: 700, recordMembers: ["kind", "memberProfile"] });
  pair.console.postMessage({ kind: "note", ...NOTE_OPEN, ownName: { key: "mine", version: 300, name: "Me" }, title: "T" });
  assert.equal((await reply(pair, "noted")).kind, "noted");
  assert.equal(host.filter((d) => d.type.includes("rooms/records/put/")).length, 1);
});

test("a curation far past the name writes it again too; one the room no longer takes names for does not", async () => {
  const open = servedRoom("open", { head: 900, recordMembers: ["kind", "memberProfile"] });
  open.pair.console.postMessage({ kind: "curate", ...NOTE_OPEN, ownName: { key: "mine", version: 2, name: "Me" }, key: "n1", status: "deprecated", expectedVersion: 900 });
  assert.equal((await reply(open.pair, "curated")).kind, "curated");
  const [put] = open.host.filter((d) => d.type.includes("rooms/records/put/"));
  assert.deepEqual(put!.payload.cleartext, { kind: "memberProfile", title: "Me", body: "" });

  const closed = servedRoom("open", { head: 900, recordMembers: ["kind"] });
  closed.pair.console.postMessage({ kind: "curate", ...NOTE_OPEN, ownName: { key: "mine", version: 2, name: "Me" }, key: "n1", status: "deprecated", expectedVersion: 900 });
  assert.equal((await reply(closed.pair, "curated")).kind, "curated", "the curation stands");
  assert.equal(closed.host.filter((d) => d.type.includes("rooms/records/put/")).length, 0);
});

