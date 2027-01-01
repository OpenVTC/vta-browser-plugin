/// <reference types="chrome" />

// Room files — the offscreen document's half. See `ROOM_FILES_PORT` in
// `bridge-protocol.ts` for the protocol and `@openvtc/pnm-core/rooms/files` for
// the flow itself.
//
// ## Why here and only here
//
// A file's key is material that never expires: whoever holds it opens that
// file's ciphertext for as long as the ciphertext exists. This document is the
// one context the extension owns that is not a page, so it is where the key is
// asked for, used and dropped. The console sends intents and bytes and gets back
// progress and plaintext — never a key, a presentation or a host reply.
// Everything that names `rooms/keys/file-key` is imported from this module,
// which only `offscreen.ts` imports, and CI holds the built bundles to that.
//
// The cipher (`@openvtc/vti-rooms-wasm`, ~2.6 MB of wasm) is loaded on the
// first transfer rather than with the document, which starts on every wake.

import {
  getRoomFile,
  putRoomFile,
  RoomHostChannel,
  roomHostEndpoint,
  isNoTrustTaskService,
  ROOM_FILE_MAX_BYTES,
  type RoomFileCipher,
  type RoomFileContext,
} from "@openvtc/pnm-core/rooms/files";
import type { SigningIdentity, TrustTaskSender } from "@openvtc/pnm-core";
import {
  curateRecordAsMember,
  opaqueRecordKey,
  putCleartextAsMember,
  recordLeftBy,
  rewriteMemberNameAsMember,
  roomInfoAsMember,
  writeMemberNameAsMember,
  writeSealedAsMember,
  type CompletedDocumentSender,
  type PersonaRoom,
} from "@openvtc/pnm-core/rooms";
import { base64url } from "@openvtc/vti-didcomm-js";

import {
  ROOM_FILES_PORT,
  ROOM_FILE_WRITING,
  type RoomFilesMessage,
  type RoomFilesOpen,
  type RoomFilesUpload,
} from "./bridge-protocol.js";
import { pageErrorCode } from "./page-error.js";

export interface RoomFilesDeps {
  /** The agent's session and the wallet's signing identity for it. */
  agent(vtaDid: string, restBaseUrl?: string): Promise<{ sender: TrustTaskSender; signing: SigningIdentity }>;
  /** Whether the port was opened by one of this extension's own pages. */
  fromExtensionPage(port: chrome.runtime.Port): boolean;
  /** The channels to the room's host: one for documents the member's VTA
   *  completed, one per upload key. Defaults to HTTPS at the endpoint the host's
   *  DID document names; replaced only by tests. */
  host?(hostDid: string): Promise<RoomHostChannels>;
}

/** What `run` sends to the host on: completed documents, and an upload key's own. */
export interface RoomHostChannels {
  completed: CompletedDocumentSender;
  signedBy(key: SigningIdentity): TrustTaskSender;
}

async function hostChannels(hostDid: string): Promise<RoomHostChannels> {
  const endpoint = await roomHostEndpoint(hostDid);
  return {
    completed: new RoomHostChannel({ hostDid, endpoint }),
    signedBy: (signing) => new RoomHostChannel({ hostDid, endpoint, signing }),
  };
}

let cipherLoad: Promise<RoomFileCipher> | undefined;

function loadCipher(): Promise<RoomFileCipher> {
  cipherLoad ??= import("@openvtc/vti-rooms-wasm").then(
    (m) => m as unknown as RoomFileCipher,
    (e: unknown) => {
      // Not cached: a load that failed once (a torn-down document mid-fetch)
      // should be retried by the next transfer, not remembered.
      cipherLoad = undefined;
      throw e;
    },
  );
  return cipherLoad;
}

/** Whether a resolution failed because the host publishes no Trust-Task HTTPS endpoint. */
export { isNoTrustTaskService };

/** The host's dispatcher URL — for the background's permission check. */
export function resolveRoomHostEndpoint(hostDid: string): Promise<string> {
  return roomHostEndpoint(hostDid);
}

/** Listen for transfers. Call once, at document start. */
export function installRoomFilesPort(deps: RoomFilesDeps): void {
  chrome.runtime.onConnect.addListener((port) => {
    if (port.name !== ROOM_FILES_PORT) return;
    if (!deps.fromExtensionPage(port)) {
      console.warn(`[room files] refusing a transfer port from ${port.sender?.url}`);
      port.disconnect();
      return;
    }
    serveRoomFilesPort(port, deps);
  });
}

/** The failures that are not the answer of the agent or the host: what was asked may have been done. */
const NO_ANSWER: ReadonlySet<string> = new Set(["timedOut", "unreachable", "walletUnavailable", "unclassified"]);

/** Run one transfer over `port`. Exported for tests; `installRoomFilesPort` gates the port first. */
export function serveRoomFilesPort(port: chrome.runtime.Port, deps: RoomFilesDeps): void {
  const abort = new AbortController();
  let open = true;
  /** What this port is doing, for the log: the verb and the record, never its contents. */
  let what = "transfer";
  /** An upload's record is on its way to the room. */
  let writing = false;
  const post = (m: RoomFilesMessage) => {
    if (m.kind === "progress" && m.stage === ROOM_FILE_WRITING) writing = true;
    if (!open) return;
    try {
      port.postMessage(m);
    } catch (e) {
      // Nobody is reading; stop rather than finish a transfer for no one.
      console.warn(`[room files] ${what}: could not send ${m.kind} to the console:`, e instanceof Error ? e.message : String(e));
      open = false;
      abort.abort();
    }
  };
  // Registered before anything awaits: Chrome does not replay a disconnect to a
  // listener added later, and an upload nobody is waiting for must still
  // release what the host reserved.
  port.onDisconnect.addListener(() => {
    // Read so Chrome does not log it as unchecked.
    void globalThis.chrome?.runtime?.lastError;
    // The console going away mid-transfer is worth a line: from its side the
    // same event reads as this document having closed, and only one end can
    // tell the two apart.
    if (open) console.info(`[room files] ${what} stopped: the console closed the transfer`);
    open = false;
    abort.abort();
  });
  const finish = (m: RoomFilesMessage) => {
    post(m);
    // Said after the send, and only if it went: "got" here means the console
    // was handed the file, not merely that this document finished.
    if (m.kind !== "failed") {
      console.info(open ? `[room files] ${what}: ${m.kind}, sent to the console` : `[room files] ${what}: ${m.kind}, but the console was gone`);
    }
    if (open) {
      open = false;
      port.disconnect();
    }
  };
  const fail = (e: unknown) => {
    const code = (e as { code?: unknown })?.code;
    // The error and its code only: never a key, a body or a byte.
    console.warn(`[room files] ${what} failed${typeof code === "string" ? ` (${code})` : ""}:`, e instanceof Error ? e.message : String(e));
    // The page code, read off the error while its class is known: a portal's
    // transfer carries it to the page (`page-error.ts`).
    const pageCode = pageErrorCode(e);
    const unsure = writing && NO_ANSWER.has(pageCode);
    finish({ kind: "failed", error: e instanceof Error ? e.message : String(e), code: pageCode, ...(unsure ? { unsure } : {}), ...(recordLeftBy(e) ? { left: true } : {}) });
  };

  let upload: { into: Uint8Array; filled: number; begin: RoomFilesOpen & { kind: "put" } } | undefined;
  let started = false;

  port.onMessage.addListener((raw: unknown) => {
    const msg = raw as RoomFilesOpen | RoomFilesUpload;
    try {
      if (!started) {
        started = true;
        what =
          msg.kind === "get"
            ? `get ${msg.key}`
            : msg.kind === "put"
              ? `put of ${msg.size} bytes`
              : msg.kind === "note"
                ? msg.key
                  ? `note edit of ${msg.key}`
                  : "new note"
                : msg.kind === "curate"
                  ? `curate ${msg.key}`
                  : msg.kind === "name"
                    ? "member name"
                    : String(msg.kind);
        console.info(`[room files] ${what} in ${"roomId" in msg ? msg.roomId : "?"}: started`);
        if (msg.kind === "get" || msg.kind === "note" || msg.kind === "curate" || msg.kind === "name") {
          void run(deps, msg, abort.signal, post).then(finish, fail);
        } else if (msg.kind === "put") {
          // Allocated once, at the size declared, so a console that sends more
          // than it said is refused rather than grown into.
          if (!Number.isSafeInteger(msg.size) || msg.size < 0 || msg.size > ROOM_FILE_MAX_BYTES) {
            throw new Error(`a file of ${msg.size} bytes is not one this wallet seals (at most ${ROOM_FILE_MAX_BYTES})`);
          }
          upload = { into: new Uint8Array(msg.size), filled: 0, begin: msg };
        } else {
          throw new Error("a transfer starts with put or get");
        }
        return;
      }
      if (msg.kind === "cancel") {
        abort.abort();
        // Once the file is complete, `run` stops where it can and says what came of it.
        if (upload) throw Object.assign(new Error("stopped before it finished"), { code: "aborted" });
        return;
      }
      if (!upload) throw new Error("only an upload takes data");
      if (msg.kind === "data") {
        const bytes = base64url.decode(msg.data);
        if (upload.filled + bytes.length > upload.into.length) throw new Error("more bytes than the file was declared to hold");
        upload.into.set(bytes, upload.filled);
        upload.filled += bytes.length;
      } else if (msg.kind === "end") {
        if (upload.filled !== upload.into.length) {
          throw new Error(`the file ended after ${upload.filled} of ${upload.into.length} bytes`);
        }
        const { begin, into } = upload;
        upload = undefined;
        void run(deps, begin, abort.signal, post, into).then(finish, fail);
      }
    } catch (e) {
      upload = undefined;
      fail(e);
    }
  });
}

async function run(
  deps: RoomFilesDeps,
  open: RoomFilesOpen,
  signal: AbortSignal,
  post: (m: RoomFilesMessage) => void,
  bytes?: Uint8Array,
): Promise<RoomFilesMessage> {
  // Notes and curation need no file key and no cipher: the cipher is loaded
  // only for a transfer, so a record write cannot fail on the module that
  // seals files.
  const files = open.kind === "put" || open.kind === "get";
  const [{ sender: vtaSender, signing }, cipher] = await Promise.all([
    deps.agent(open.vtaDid, open.restBaseUrl),
    files ? loadCipher() : Promise.resolve(undefined),
  ]);
  const host = await (deps.host ?? hostChannels)(open.hostDid);
  if (open.kind === "note" || open.kind === "curate" || open.kind === "name") {
    // The same room handle the portal's writes use: built here, completed by
    // the VTA as the member, sent to the host unchanged.
    const room: PersonaRoom = {
      roomId: open.roomId,
      holder: { did: signing.did },
      vta: { did: open.vtaDid, sender: vtaSender },
      host: { did: open.hostDid, sender: host.completed },
      ...(open.member !== undefined ? { member: open.member } : {}),
    };
    if (open.kind === "name") {
      // The writer's gate (`recordMembers` listing `kind` and `memberProfile`) is
      // applied in core, against the profile read here as the member, before
      // anything is sealed or sent.
      const out = await writeMemberNameAsMember(room, {
        name: open.name,
        ...(open.held !== undefined ? { held: open.held } : {}),
      });
      return { kind: "named", key: out.key, version: out.version, author: out.principal };
    }
    if (open.kind === "curate") {
      const out = await curateRecordAsMember(room, {
        key: open.key,
        ...(open.status !== undefined ? { status: open.status } : {}),
        ...(open.pinned !== undefined ? { pinned: open.pinned } : {}),
        ...(open.reason !== undefined ? { reason: open.reason } : {}),
        ...(open.expectedVersion !== undefined ? { expectedVersion: open.expectedVersion } : {}),
      });
      await nameNearTheHead(room, open.ownName, out.version);
      return {
        kind: "curated",
        key: out.key,
        version: out.version,
        status: out.status,
        ...(out.pinned !== undefined ? { pinned: out.pinned } : {}),
      };
    }
    // Sealed or in the clear is the room's, read as the member — never assumed.
    const { principal, info } = await roomInfoAsMember(room);
    const key = open.key ?? opaqueRecordKey();
    const version =
      info.visibility === "open"
        ? await putCleartextAsMember(room, {
            key,
            title: open.title,
            ...(open.body !== undefined ? { body: open.body } : {}),
            ...(open.replaces !== undefined ? { replaces: open.replaces } : {}),
          })
        : await writeSealedAsMember(
            room,
            {
              roomId: open.roomId,
              key,
              author: principal,
              title: open.title,
              ...(open.body !== undefined ? { body: open.body } : {}),
            },
            undefined,
            open.replaces !== undefined ? { replaces: open.replaces } : {},
          );
    await nameNearTheHead(room, open.ownName, version);
    return { kind: "noted", key, version, author: principal };
  }
  const ctx: RoomFileContext = {
    roomId: open.roomId,
    // The wallet asks its VTA; the VTA acts as the member. The wallet's own DID
    // reaches no host.
    holder: { did: signing.did },
    vta: { did: open.vtaDid, sender: vtaSender },
    host: { did: open.hostDid, sender: host.completed },
    // Every request names the member, so a VTA holding two members of the
    // room is never asked to choose between them.
    ...(open.member !== undefined ? { member: open.member } : {}),
    uploadChannel: host.signedBy,
    cipher: cipher!,
    onProgress: (p) => post({ kind: "progress", ...p }),
    signal,
  };
  if (open.kind === "put") {
    const put = await putRoomFile(ctx, {
      name: open.name,
      bytes: bytes!,
      ...(open.mediaType !== undefined ? { mediaType: open.mediaType } : {}),
      ...(open.title !== undefined ? { title: open.title } : {}),
      ...(open.description !== undefined ? { description: open.description } : {}),
      ...(open.tags !== undefined ? { tags: open.tags } : {}),
      ...(open.padme !== undefined ? { padme: open.padme } : {}),
    });
    await nameNearTheHead(
      {
        roomId: open.roomId,
        holder: { did: signing.did },
        vta: { did: open.vtaDid, sender: vtaSender },
        host: { did: open.hostDid, sender: host.completed },
        ...(open.member !== undefined ? { member: open.member } : {}),
      },
      open.ownName,
      put.version,
    );
    return { kind: "put", ...put };
  }
  const got = await getRoomFile(ctx, open.key, (provisional) =>
    post({ kind: "provisional", data: base64url.encode(provisional) }),
  );
  return {
    kind: "got",
    file: {
      name: got.file.name,
      size: got.file.size,
      ...(got.file.mediaType !== undefined ? { mediaType: got.file.mediaType } : {}),
    },
    author: got.author,
    signed: got.signed,
    version: got.version,
    ...(got.title !== undefined ? { title: got.title } : {}),
    ...(got.description !== undefined ? { description: got.description } : {}),
    ...(got.tags !== undefined ? { tags: got.tags } : {}),
  };
}

/**
 * After a write the host assigned `version`, write the member's name again where
 * it has fallen more than 500 versions behind (*Near the room's head*,
 * rooms/_shared/0.3 `MemberProfileRecord`, trust-tasks-tf #1038), from the name
 * record the console read (`ownName`). A SHOULD, done once on this write: its
 * failure — a concurrent change on another device, a profile that no longer
 * takes names — leaves the write that was asked for done, and is only logged.
 */
async function nameNearTheHead(
  room: PersonaRoom,
  own: RoomFilesOpen["ownName"],
  version: number,
): Promise<void> {
  try {
    await rewriteMemberNameAsMember(room, own, version);
  } catch (err) {
    console.warn("[pnm rooms] could not write the member's name again near the room's head:", err);
  }
}
