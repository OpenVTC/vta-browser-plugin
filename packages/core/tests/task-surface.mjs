// This library against the agent's canonical Trust-Task surface.
//
// Every VTA call this package makes names a task URI. Three ways that goes
// wrong, none of which any other test here would catch:
//
//   - a **typo or a rename**: the URI is well-formed, the agent has never heard
//     of it, and the failure arrives as a rejected request at a user;
//   - a **version left behind**: the agent still accepts `vault/list/0.1`
//     during its deprecation window, so everything works right up until the
//     release that drops it;
//   - a **gap nobody can see**: the agent grows tasks, this library does not,
//     and the distance is invisible until somebody goes looking.
//
// The first two fail this test. The third is reported as a number that moves in
// a diff, because a library heading for general use should make its own
// coverage reviewable rather than a thing you discover by grepping.
//
// The canonical side is `../task-surface.json`, a committed snapshot of
// `vta-sdk` — refresh it with `npm run tasks:sync`. It is a snapshot because
// `vta-sdk` is in another repository and CI here builds from a cold checkout of
// this one; a test that needed the sibling checkout would not run where it
// counts.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

const PKG_ROOT = resolve(import.meta.dirname, "..");
const SRC = join(PKG_ROOT, "src");
const SURFACE = JSON.parse(readFileSync(join(PKG_ROOT, "task-surface.json"), "utf8"));

const CANONICAL = new Map(SURFACE.tasks.map((t) => [t.uri, t]));

/**
 * Task URIs this library references that are **not** `vta-sdk` client
 * constants, with the reason each is legitimate. Same discipline as the module
 * boundary list: every entry is justified, and the test fails when one stops
 * being needed, so it can only shrink.
 */
const MEDIATOR_SERVED =
  "Mediator-served: addressed to the mediator's own DID and answered by " +
  "affinidi-messaging-mediator about itself (trust_tasks.rs served_tasks!). The VTA " +
  "is not the counterparty.";

const PAYMENTS_BRANCH =
  "The owner's payment instruments at their own VTA (payments/index.ts). vta-sdk serves the " +
  "draft payments/* family only on VTI's payments branch; this snapshot is of a release. Drop " +
  "this entry when the family is in a released vta-sdk and the snapshot is resynced.";

const NOT_IN_SDK = [
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/community/approvers/enrol/",
    why:
      "A member's payment approval device at a community (vtc/payment-approver.ts): " +
      "enrol/start and enrol/finish go to the community's VTC, signed as the member through " +
      "vault/sign-trust-task. The VTC, not the VTA, is the counterparty, so vta-sdk carries no " +
      "constant for them. They are the draft payments/* family (authority trust-tasks.affinidi.com).",
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/providers/status/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/instruments/list/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/instruments/get/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/instruments/enrol/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/instruments/authorize/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trust-tasks.affinidi.com/spec/payments/instruments/delete/",
    why: PAYMENTS_BRANCH,
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/directory/",
    why:
      "A member's own directory card (vtc/directory-card.ts): card/show, fields/list and " +
      "card/publish go to the community's VTC, signed as the member through " +
      "vault/sign-trust-task. The VTC, not the VTA, is the counterparty, so vta-sdk carries " +
      "no constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/git-ns/account/",
    why:
      "A member's forge account at a community (vtc/forge-account.ts): link and unlink go " +
      "to the community's VTC, signed as the member through vault/sign-trust-task. The VTC, " +
      "not the VTA, is the counterparty, so vta-sdk carries no constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/elections/",
    why:
      "A member's elections at a community (vtc/elections.ts): list and show are read, and " +
      "tickets/issue sent, as documents the member's VTA signs through vta/pcs/voter/read and " +
      "vta/pcs/voter/register, posted by the wallet to the community's VTC. The VTC, not the " +
      "VTA, is the counterparty, so vta-sdk carries no constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/booking/pages/hosts/",
    why:
      "A member answering an invitation to host a team booking page (vtc/invitation-answer.ts): " +
      "hosts/accept and hosts/leave go to the community's VTC, signed as the member through " +
      "vault/sign-trust-task. The VTC, not the VTA, is the counterparty, so vta-sdk carries no " +
      "constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/events/speakers/",
    why:
      "A member answering a request to speak (vtc/invitation-answer.ts): speakers/accept and " +
      "speakers/decline go to the community's VTC, signed as the member through " +
      "vault/sign-trust-task. The VTC, not the VTA, is the counterparty, so vta-sdk carries no " +
      "constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/trust-task-error/",
    why:
      "The error envelope the *service* emits (vta-service/src/trust_tasks/wire_v0_2.rs). " +
      "This library parses it, never sends it, so it is not part of the SDK's client surface.",
  },
  {
    prefix: "https://trusttasks.org/spec/auth/oob/",
    why:
      "Wallet sign-in (vtc/oob-sign-in.ts): claim, prove, respond and cancel go to the " +
      "community's VTC, and identify/grant are documents the member's VTA signs through " +
      "vault/sign-trust-task, never tasks sent to the agent. The VTC, not the VTA, is the " +
      "counterparty, so vta-sdk carries no constant for them.",
  },
  {
    prefix: "https://trusttasks.org/spec/auth/step-up/requests/show/",
    why:
      "A step-up handed to the person by a trigger link (vtc/step-up-handoff.ts, " +
      "VTI-LNK-129): the wallet reads the step-up from the community's VTC as the step-up's " +
      "subject, at 0.2 or 0.1. The VTC, not the VTA, is the counterparty, so vta-sdk carries " +
      "no constant for it.",
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/join-requests/submit/0.3",
    why:
      "Joining a community from a trigger link (vtc/join.ts): the member's VTA signs it " +
      "through vault/sign-trust-task and the wallet posts it to the VTC, so the agent is " +
      "not the counterparty. vta-sdk 0.65 declares it (JOIN_REQUEST_SUBMIT_TYPE); this " +
      "snapshot (0.56.1) predates it. Drop this entry when the snapshot is resynced.",
  },
  {
    prefix: "https://trusttasks.org/spec/task-consent/decision/0.2",
    why:
      "Never sent as a task by this library. vault/sign-oob.ts builds one only as the " +
      "device's UV approval of a sign-in grant, carried inside vault/sign-trust-task's " +
      "payload.ext['org.openvtc.uv-consent'] (VTA feat/oob-sign-in-vta), which the VTA " +
      "reads as a document, not a dispatched task.",
  },
  {
    prefix: "https://trusttasks.org/spec/push/register/",
    why:
      "Defined in the vta-mobile-core crate, not vta-sdk. The wallet registers a push " +
      "handle with a gateway; the agent is not the counterparty.",
  },
  {
    prefix: "https://trusttasks.org/spec/auth/step-up/approve-request/",
    why:
      "Emitted by the relying party during a step-up and consumed here. The RP side lives " +
      "in did-hosting, so vta-sdk carries the approve-*response* half only.",
  },
  {
    prefix: "https://trusttasks.org/spec/auth/step-up/approver/attest/",
    why:
      "A step-up approver's statement, issued by the wallet's per-audience approver and " +
      "verified by the VTC it is addressed to. Never sent on its own, and never to the VTA.",
  },
  {
    prefix: "https://trusttasks.org/spec/task-consent/granted/",
    why:
      "Inbound notification from the agent once an approver decided. Not a request this " +
      "library can send, so it has no client constant.",
  },
  // The rooms family is split across two recipients on purpose, and this list is
  // where that split becomes visible. `rooms/keys/*` and `rooms/owner/*`
  // terminate at a VTA — the member's own key holder, or the owner's — so they
  // are vta-sdk constants and are checked above. The five below are served by
  // the room's HOST, which holds ciphertext it cannot read and never holds a
  // key. A host is not a VTA, so no vta-sdk constant should exist for them, and
  // one appearing here would mean the boundary had moved.
  {
    prefix: "https://trusttasks.org/spec/rooms/create/",
    why:
      "Host-served: mints the room at whoever is hosting it (vti-rooms::wire, " +
      "served by vtc-service/src/rooms). The VTA is not the counterparty.",
  },
  {
    prefix: "https://trusttasks.org/spec/rooms/records/",
    why:
      "Host-served: list/get/put move sealed bytes to and from the host. Sealing " +
      "and opening happen at the member's VTA under `rooms/keys/*`, which is the " +
      "half that does have SDK constants.",
  },
  {
    prefix: "https://trusttasks.org/spec/rooms/blobs/",
    why:
      "Host-served: a file's ciphertext moves to and from the room's host in " +
      "chunks (vti-rooms::blob_tasks). Only ciphertext crosses; the key is " +
      "`rooms/keys/file-key`, at the member's own VTA.",
  },
  {
    prefix: "https://trusttasks.org/spec/rooms/info/",
    why:
      "Host-served: the room's tier, epoch, limits and usage, answered by its " +
      "host to a `read` presentation.",
  },
  {
    prefix: "https://trusttasks.org/spec/rooms/epoch/",
    why:
      "Host-served: the host records that an epoch advanced and serves the key " +
      "chain. It never learns a key — the rung it carries is sealed under the " +
      "incoming epoch, which only members hold.",
  },
  // The mediator's own operations surface (`@openvtc/pnm-core/mediator`). These
  // are addressed to the MEDIATOR's DID and served by affinidi-messaging-mediator
  // about itself — its statistics, its accounts' queues and messages, its
  // traffic monitor. A VTA serves none of them, so a vta-sdk constant for one
  // would mean the recipient had moved.
  {
    prefix: "https://trusttasks.org/spec/messaging/stats/",
    why: MEDIATOR_SERVED,
  },
  {
    prefix: "https://trusttasks.org/spec/messaging/queue/",
    why: MEDIATOR_SERVED,
  },
  {
    prefix: "https://trusttasks.org/spec/messaging/message/",
    why: MEDIATOR_SERVED,
  },
  {
    prefix: "https://trusttasks.org/spec/messaging/monitor/",
    why: MEDIATOR_SERVED,
  },
  {
    prefix: "https://trusttasks.org/spec/messaging/account/",
    why: MEDIATOR_SERVED,
  },
];

// ── what this library references ────────────────────────────────────────────

// `src/specs/` is generated from `trust-tasks.lock` and spells out every
// pinned URI; what counts is which of them the library's own code imports.
const SPECS = join(SRC, "specs");

function tsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (full === SPECS) continue;
    if (statSync(full).isDirectory()) out.push(...tsFiles(full));
    else if (entry.endsWith(".ts")) out.push(full);
  }
  return out;
}

const LITERAL = /"(https:\/\/trusttasks\.org\/spec\/[^"]*)"/g;
/** `const NAME = "https://…"` — a prefix other URIs are built from. */
const PREFIX_CONST = /const\s+([A-Z0-9_]+)\s*=\s*"(https:\/\/trusttasks\.org\/spec\/[^"]*)"/g;
/** `` `${NAME}/suffix/0.1` `` — the concatenated form (see vta/protocol.ts). */
const TEMPLATE = /`\$\{([A-Z0-9_]+)\}([^`]*)`/g;
/**
 * `from "../specs/acl/grant/0.2/payload.js"` — most modules take their URIs
 * from the generated bindings rather than spelling them out, which is the
 * point of those bindings. Resolving the import is how this test still sees
 * what they target: the module's own `TYPE_URI` is the answer, and it cannot
 * disagree with the schema it was generated from. A relative import into
 * `specs/` is loaded from its built copy in `dist/`; a framework specification
 * (`trust-task-discovery`) is still taken from `@openvtc/trust-tasks` itself.
 */
const BINDING_IMPORT = /from "((?:\.\.?\/)+specs\/[^"]+|@openvtc\/trust-tasks\/[^"]+)"/g;
const DIST = join(PKG_ROOT, "dist");

/** Every task URI this library can emit or match on, with where it came from. */
async function referencedTasks() {
  const found = new Map(); // uri → Set(file)
  const add = (uri, file) => {
    const base = uri.replace(/#response$/, "");
    // A bare prefix (`…/spec/vta/passkey-vms`) is a building block, not a task.
    if (!/\/\d+\.\d+$/.test(base)) return;
    if (!found.has(base)) found.set(base, new Set());
    found.get(base).add(file);
  };

  for (const file of tsFiles(SRC)) {
    const rel = file.slice(SRC.length + 1);
    const source = readFileSync(file, "utf8");

    const prefixes = new Map();
    for (const m of source.matchAll(PREFIX_CONST)) prefixes.set(m[1], m[2]);
    for (const m of source.matchAll(LITERAL)) add(m[1], rel);
    for (const m of source.matchAll(TEMPLATE)) {
      const base = prefixes.get(m[1]);
      if (base) add(base + m[2], rel);
    }
    for (const m of source.matchAll(BINDING_IMPORT)) {
      const spec = m[1].startsWith(".")
        ? join(DIST, relative(SRC, resolve(dirname(file), m[1])))
        : m[1];
      const mod = await import(spec);
      if (typeof mod.TYPE_URI === "string") add(mod.TYPE_URI, rel);
    }
  }
  return found;
}

const REFERENCED = await referencedTasks();

function allowedOutsideSdk(uri) {
  return NOT_IN_SDK.find((e) => uri.startsWith(e.prefix));
}

// ── the checks ──────────────────────────────────────────────────────────────

test("the snapshot it is checking against is a real one", () => {
  assert.ok(SURFACE.tasks.length > 100, "task-surface.json looks truncated");
  assert.match(SURFACE.source.version, /^\d+\.\d+/, "no vta-sdk version recorded");
});

test("every task this library names exists in the agent's surface", () => {
  const unknown = [...REFERENCED.entries()]
    .filter(([uri]) => !CANONICAL.has(uri) && !allowedOutsideSdk(uri))
    .map(([uri, files]) => `${uri}  (${[...files].join(", ")})`);

  assert.deepEqual(
    unknown.sort(),
    [],
    `these URIs are in no vta-sdk constant — a typo, a rename, or a task that ` +
      `moved. If one is legitimately outside the SDK's client surface, add it ` +
      `to NOT_IN_SDK with the reason. If the SDK moved on, run: ` +
      `npm run tasks:sync --workspace @openvtc/pnm-core`,
  );
});

test("this library targets no deprecated task version", () => {
  // The window between "the agent still accepts 0.1" and "the agent dropped
  // 0.1" is exactly when this is cheap to fix, and it is invisible without a
  // check — everything works.
  const stale = [...REFERENCED.entries()]
    .map(([uri, files]) => ({ uri, files, task: CANONICAL.get(uri) }))
    .filter((r) => r.task?.deprecated)
    .map((r) => `${r.uri} — ${r.task.deprecated} (${[...r.files].join(", ")})`);

  assert.deepEqual(stale.sort(), [], "move to the superseding version");
});

test("every NOT_IN_SDK entry is still needed", () => {
  const stale = NOT_IN_SDK.filter(
    (e) => ![...REFERENCED.keys()].some((uri) => uri.startsWith(e.prefix)),
  ).map((e) => e.prefix);
  assert.deepEqual(stale, [], "delete these from NOT_IN_SDK — nothing references them");
});

test("coverage against the agent's surface is recorded, not discovered", () => {
  // Not a threshold — a snapshot. The number moves in a diff when a family is
  // added or dropped, which is the point: the gap should be reviewed, not
  // stumbled upon. Update `expected` in the same commit that changes coverage.
  const family = (uri) => uri.replace(/\/\d+\.\d+$/, "");
  const canonicalFamilies = new Set([...CANONICAL.keys()].map(family));
  const implemented = new Set(
    [...REFERENCED.keys()].map(family).filter((f) => canonicalFamilies.has(f)),
  );

  // 187 of 207 as of vta-sdk 0.33.0. The steps below are in the order they
  // happened. The 0.32.3 -> 0.33.0 resync moved no task: the surface is the
  // same 226 URIs, and VTI's breaking ACL change in that window
  // (OpenVTC/verifiable-trust-infrastructure#1279) narrows what an entry may
  // do without adding a task or a schema member — an entry's capabilities
  // travel in `ext` as `org.openvtc.capabilities`, which this check cannot
  // see and this library does not yet set.
  //
  // It was 130 until the specced-but-unimplemented gap was closed in one pass: `trust-task-discovery/0.1`,
  // `acl/update/0.1`, `vta/webvh/servers/retire-orphan/0.1`,
  // `vtc/members/removal-notice/0.1`, `vta/app-state/*` (6), `vta/services/*`
  // (8), `vta/credentials/{issue,revoke}/0.1`, and
  // `auth/passkey/login/{start,finish}/0.2`.
  //
  // 160 -> 161 is `vta/credentials/list/0.1`, and the canonical total moved
  // with it (177 -> 178) because the task did not exist on either side before.
  // Specified at trustoverip/dtgwg-trust-tasks-tf#342 and implemented at
  // OpenVTC/verifiable-trust-infrastructure#1235, in response to a gap this
  // console surfaced: `revoke` is keyed on a `credentialId` that `issue`
  // returns exactly once, so an issuer that had not recorded it could not ask.
  // Unlike the eight below, this is not a family that moved off the unspecced
  // list — it is new.
  //
  // 152 -> 160 is the whole `vault/credentials/*` sub-family — receive, query,
  // get, archive, unarchive, delete, restore, purge — which moved here from
  // the unspecced list rather than from a backlog. The agent had been
  // dispatching all eight with no schema in the registry; specifying them
  // (trustoverip/dtgwg-trust-tasks-tf#338, shipped in @openvtc/trust-tasks
  // 0.16.4) is what produced bindings to implement against.
  //
  // 161 -> 163 is `vta/backup/abort` and `vta/management/reload-services`,
  // specced at trustoverip/dtgwg-trust-tasks-tf#347 and shipped in
  // @openvtc/trust-tasks 0.16.8. Same shape as the eight before them: the
  // agent was already dispatching both with no schema in the registry.
  //
  // **`vta/backup/*` is now specced in full and deliberately implemented in
  // part**, which makes it the first family whose absence is a decision rather
  // than a gap upstream. All five verbs have bindings; this library exposes
  // `abort` alone. `initiate-export` and `finalize-import` carry a `password`
  // — the key to a complete copy of the agent, travelling inbound — and a
  // browser is the wrong place to collect it, for reasons `admin/backup.ts`
  // sets out at length. Do not "finish" the family to make this number
  // rounder; the four that are missing are missing on purpose.
  //
  // **The other 15 outstanding are unspecced** — no schema in the registry, so
  // no binding in @openvtc/trust-tasks to implement against: `vault/*`'s own
  // archive/restore/purge/unarchive (the *secrets* lifecycle, distinct from
  // the credential one above), `vta/attestation/*`, `vta/seeds/*` and
  // `vta/audit/*-retention`.
  //
  // `vta/seeds/*` is a third category again, and will never move: it returns
  // key material, and CI bans its URIs from every extension bundle including
  // the console. A spec landing upstream would not change that.
  //
  // 163 -> 177 is the `persona/*` family: the holder's own identity, specced
  // at trustoverip/dtgwg-trust-tasks-tf#360 and implemented at
  // OpenVTC/verifiable-trust-infrastructure#1255. The canonical total moved
  // 178 -> 207, which is 24 persona families plus the five `rooms/keys/*` this
  // library does not implement.
  //
  // **All twenty-four are here now, and the split between them is the whole
  // design.** The family has two halves, and until the console gained a persona
  // pane only one of them was implementable.
  //
  // `persona/attribute/*`, `persona/profile/*`, `persona/binding/set`,
  // `persona/correlation/analyze` and `persona/disclosure/history` read or
  // write the agent-scoped attribute pool, which sits above every trust
  // context; the agent gates all ten on an *unscoped holder* credential —
  // `Admin` AND unrestricted scope, not merely an administrative role. This
  // note used to say those ten "cannot be" here, on the grounds that a wallet's
  // holder identity is scoped to a context and every call would come back
  // `e.p.msg.forbidden`. That was true of the wallet and wrong about the
  // library: `@openvtc/pnm-core` also backs the **management console**, which
  // administers an agent rather than acting as one inside it, and whose
  // operator can hold exactly that credential.
  //
  // So 177 -> 187 is those ten, in `admin/persona.ts` — the `admin` subpath,
  // never the root barrel and never `./persona`, so a wallet surface cannot
  // reach them by accident. CI greps the built bundles for their URIs and
  // permits exactly one file, `manager.js`, the same way it does for `admin/*`.
  //
  // The other fourteen are the context-scoped half plus
  // `persona/renderers/list` — disclosure's two-call gate, contacts, read-only
  // bindings, and the context-local profiles a wallet may author because
  // nothing crosses the boundary to build one. They live in `./persona`, which
  // stays wallet-safe.
  //
  // The two subpaths are not a filing convention. A single module holding both
  // halves would be one root-barrel import away from putting the pool's URIs
  // into the service worker, and the boundary would then be a comment rather
  // than something a grep can check.
  //
  // **Nothing is behind any more.** Every implemented family names the newest
  // version `vta-sdk` publishes: `vault/{list,get,upsert}` and
  // `provision/integration` at 0.3 (both the hex-digest -> `digestMultibase`
  // change), `device/wipe` at 0.2, `vta/credentials/issue` at 0.2. The last of
  // those was a *removal* rather than a deprecation — VTI dropped the 0.1
  // constant outright — which is why it surfaced in the check above as a URI
  // the agent does not name, rather than as a deprecation warning. That is the
  // expected shape of a cutover here: nothing is deployed, so neither side
  // keeps an old version alive.
  // 188 -> 194 is the rooms family, and the canonical total moved 208 -> 214
  // with it (six new SDK constants: `rooms/keys/{list,seal,chain}` and
  // `rooms/owner/{invite,issue-membership,issue-authority}`, implemented at
  // OpenVTC/verifiable-trust-infrastructure#1320 and #1329). The six this
  // library gained are those minus `keys/chain`, plus `keys/open`, which was
  // canonical and unimplemented until the rooms pane needed to read a record.
  //
  // 194 -> 196 closes that: `rooms/keys/chain` (the delivery that repairs a
  // member reading only from where they joined) and `rooms/keys/present` (the
  // presentation oracle). The canonical total does not move — both were already
  // in the SDK and merely unimplemented here.
  //
  // **`present` was the load-bearing one, and its absence was not visible as a
  // gap.** Every host-served room task takes an authority presentation, and
  // nothing in this library could produce one — so `records/{list,get,put}` and
  // `epoch/mint` were exported, typechecked, and impossible to call. A count
  // does not catch that; the missing family was in a *different* half of the
  // surface from the ones it made unreachable.
  //
  // The three remaining `rooms/keys/*` — commit, key-package, welcome — are MLS
  // group operations a browser does not perform. They belong to whatever holds
  // the group state, which is the VTA, not this library.
  // 196 -> 198, and the canonical total 214 -> 216, are the two tasks that let a
  // surface reach a room's host without being able to address one:
  // `rooms/keys/backfill` and `rooms/owner/register`
  // (trustoverip/dtgwg-trust-tasks-tf#402, implemented at
  // OpenVTC/verifiable-trust-infrastructure#1332). Both terminate at the
  // member's own agent, which is the whole point — the agent makes the host
  // call, being the party with a channel to one.
  //
  // Their host-served counterparts stay in NOT_IN_SDK and stay uncallable from
  // the console. That is not a gap left open: `rooms/create` and
  // `rooms/epoch/chain` are what the agent sends onward, and a second copy of
  // that call from here would be one that never arrives.
  // 198 → 201: persona/facet/{put,list,delete} (now persona/world/*), the holder's arrangement of
  // their own identity (dtgwg-trust-tasks-tf#405, VTI#1338).
  // 201 → 204: rooms/keys/{read,browse} — the console reads a record through
  // its own agent, because `rooms/records/*` is served by a host it cannot
  // address (dtgwg-trust-tasks-tf#426). The third is `rooms/keys/present/0.2`
  // and `rooms/owner/issue-authority/0.2` counting as new families beside the
  // 0.1 this library had drifted behind.
  //
  // 204 → 205 is `vta/webvh/dids/realign-keys/1.0` — the repair for a DID whose
  // key records are not named after the verification methods it publishes
  // (dtgwg-trust-tasks-tf#456, VTI#1466 and #1470).
  //
  // **The canonical total jumps 227 → 235 in the same commit, and only one of
  // those eight is this task.** The other seven were always in the SDK and
  // invisible to the scanner: `vta-sdk` derives a growing number of constants
  // from the generated payload type rather than writing the URI out, and
  // `sync-task-surface.mjs` matched only literals until it was taught to
  // resolve them. So this is not the agent growing seven families — it is a
  // snapshot that had been under-counting the denominator, and with it the gap
  // this number exists to keep reviewable.
  //
  // 205 → 206 is `persona/attribute/purge-version/1.0` — removing an earlier
  // value the agent kept for a pinned face (dtgwg-trust-tasks-tf#538). The
  // canonical total moves 235 → 240 with the snapshot resynced from vta-sdk
  // 0.45.1; the other four are families the agent gained since, not this one.
  //
  // 206 → 212 is the face lifecycle: `persona/profile/compose/1.0` and
  // `persona/attribute/promote/1.0` (dtgwg-trust-tasks-tf#569),
  // `persona/profile/{retire,reinstate}/1.0` (#570) and
  // `persona/profile/{usage,timeline}/1.0` (#577). The canonical total moves
  // 240 → 246 with the snapshot resynced from vta-sdk 0.47.0 — exactly these
  // six. The resync also taught the scanner that a constant taken from a
  // generated `error_codes::NAME.code` is an error code, not a task.
  //
  // 212 → 213 is `rooms/keys/file-key/0.1`, one file's key from the member's
  // own VTA (verifiable-trust-infrastructure `data-rooms-files.md` §4). It is
  // in its own subpath, `rooms/files`, which only the offscreen document
  // imports, and CI bans its URI from every other bundle: what it returns is
  // key material. The host-served half of room files (`rooms/blobs/*`,
  // `rooms/info`) is in NOT_IN_SDK, beside the other host verbs.
  //
  // 213 → 216 is acting as the member (`data-rooms-files.md` §8.5):
  // `rooms/keys/act/0.1` is new, and the snapshot, resynced from vta-sdk 0.69.0,
  // now lists `rooms/info` and `rooms/records/get` — host verbs the SDK names
  // since its own client builds them for `act` — so they count here too.
  //
  // 216 → 220: `vtc/rooms/offers/list/0.1`, read as the member through
  // `rooms/keys/act/0.3` for the names of a community's own rooms (the
  // portal's room list). The snapshot, resynced from vta-sdk 0.70.0, also now
  // lists `rooms/blobs/chunk` and `rooms/blobs/upload/{commit,abort}` — host
  // verbs the SDK's own client builds for `act` — so they count here too.
  //
  // 220 → 223: accepting one of those offers from the wallet
  // (`rooms/offer-accept.ts`) — `vtc/rooms/offers/accept/0.1` as the member,
  // with `rooms/keys/key-package/0.1` and `rooms/keys/welcome/0.1` at the
  // member's own VTA, the CLI's `pnm rooms offers accept` step for step.
  // 223 → 224: `rooms/keys/profile/read/0.1`, the room's own name read through
  // the member's VTA (trust-tasks-tf #807). `write` stays the CLI's for now.
  // 224 → 225: `rooms/keys/label/0.1`, the member's own name for a room (the
  // console's Data rooms rows). `rooms/keys/list` moved 0.1 → 0.2 in place, so it
  // is still one family.
  // 225 → 226: `vtc/rooms/memberships/list/0.1`, the community's record of the
  // member's rooms, which every surface reads so each shows the same ones. Its
  // reads and acceptances move to `rooms/keys/act/0.5` and the KeyPackage to
  // `rooms/keys/key-package/0.2` in place — still one family each.
  // 226 → 227: `keys/sign-document/0.1`, the member's agent signing their
  // external directory card as their DID (vtc/directory-card.ts).
  // 227 → 230: `persona/contact/lists/{put,list,delete}/1.0`, the member's
  // own lists, behind the portal's marks (`persona/annotations.ts`).
  // 230 → 231: `vault/credentials/present/0.1`, the member's agent presenting a
  // credential to the community to verify directory fields
  // (vtc/directory-present.ts).
  // 231 → 229, with the snapshot resynced from vta-sdk 0.75.0 (canonical total
  // 332): the did-hosting control plane retired `did-management/did/{enable,
  // disable}` for one `did/set-state/0.1` (−1) and `did/publish/0.1` for
  // `did/register`, which now carries a DID's next log as well as its first
  // (−1). `domain/disable` → `domain/set-state` is one family for one. The
  // same resync moved 64 tasks to the version the agent serves today;
  // `persona/facet/*` became `persona/world/*`, one family each for one.
  // 229 → 235: the member's voter engine behind a community's elections
  // (vtc/elections.ts): `vta/pcs/voter/{read,register,accept,receipt}`,
  // `vta/pcs/vote` and `vta/pcs/vote-encrypted`.
  // 235 → 242, with the snapshot resynced from vta-sdk 0.79.0 (canonical total
  // 340): the held notifications (notifications/index.ts) —
  // `vta/notifications/{list,show,dismiss,deposit}` and the `notifications/
  // {notify,relay}` a deposit carries (+6) — and `vtc/elections/show`, which
  // this library read all along and the SDK now names (+1).
  // 242 → 244, with the snapshot resynced from vta-sdk 0.83.0 (canonical total
  // 347): watching rooms through the member's VTA (rooms/watch.ts) —
  // `rooms/keys/watch` and the `rooms/keys/changed` it signals with.
  // 244 → 245, resynced from vta-sdk on main: `vta/pcs/voter/receipts/list`,
  // the receipts a member's VTA keeps, so the wallet checks a vote after close
  // (VTI-VOT-053).
  // 245 → 247, resynced from vta-sdk 0.90.0 with VTI's method-neutral DIDs:
  // `vta/dids/{list,get,methods/list}` (vta/dids.ts, +3), and the retired
  // `vta/webvh/dids/list` no longer spoken (−1) — every "which DIDs" question
  // asked once, whatever the method.
  // 247 → 259, resynced from vta-sdk 0.97.0 (canonical total 424): the
  // member's calendar (calendar/index.ts) — `vta/calendar/{list,sync,export}`,
  // `settings/{show,update}`, `busy/share`, `feeds/{create,list,revoke}`,
  // `receipts/list` and `alerts/{set,clear}` (+12).
  // 259 → 274: finding a time with contacts (findtime/index.ts) —
  // `vta/findtime/{create,show,list,close,delete}`, `invited/{list,show,
  // answer}` and `settings/{set,show}` (+10) — and the calendar's
  // `polls/settings/{set,show}` and `agenda/{add,remove,list}` (+5).
  // 274 → 287: events the member hosts and invitations from people
  // (events/index.ts) — `vta/events/{create,update,publish,cancel,delete,list,
  // show}`, `invitations/{send,revoke}`, `registrations/list` and
  // `invited/{list,show,respond}` (+13).
  // 287 → 294, resynced from vta-sdk 0.98.0: connected calendars
  // (calendar/connectors.ts) — `vta/calendar/connectors/{create,
  // authorize/complete,list,show,update,remove}` (+6) — and
  // `keys/import-wrapping-key`, which seals a CalDAV password (+1).
  // 294 → 295, resynced from vta-sdk at #2972: the connect wizard asks what the
  // agent offers, `vta/calendar/connectors/providers/list` (+1).
  // 295 → 296, resynced from vta-sdk 0.104.0 (canonical total 466): host-named
  // DIDs resolve through the agent, `vta/dids/resolve` (+1, SEC-4045).
  // 296 → 297, resynced from vta-sdk 0.117.0 (canonical total 480) for the
  // level-2 approval versions (grant 0.5, respond 0.5, decision 0.3,
  // sign-trust-task 0.4, which add no family): the SDK now names
  // `messaging/account/update`, which the Mediator Lens already sends (+1).
  const expected = 297;
  assert.equal(
    implemented.size,
    expected,
    `this library implements ${implemented.size} of ${canonicalFamilies.size} canonical ` +
      `task families; the checked-in expectation is ${expected}. If you added or removed ` +
      `one, update \`expected\` here in the same commit.`,
  );
});
