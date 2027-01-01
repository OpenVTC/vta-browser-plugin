// The offscreen half of `window.vtaWallet.elections`: the member's VTA is asked,
// and what it signs is carried — reads and the ticket request to the community,
// the cast to the ballot box. Against a fake VTA, a community that signs its
// replies, and a ballot box that signs its receipt.
//
// What is pinned: nothing the community receives carries a ballot or a cast;
// the cast reaches the ballot box exactly as the VTA built it, after the pause
// the background chose (capped);
// the receipt goes back to the VTA; the community's ticket answer reaches the
// VTA without its `ext`.

import test from "node:test";
import assert from "node:assert/strict";

import { generateSigningIdentity, signTrustTask } from "@openvtc/pnm-core";
import { documentDigest } from "@openvtc/pnm-core/vtc";

import { ElectionsPageGates, type ElectionConsentView } from "../src/elections-page.ts";
import { runElectionsPageOp, type ElectionsPageDeps } from "../src/elections-page-offscreen.ts";
import { pageFailure } from "../src/page-error.ts";

const VTC = "did:webvh:QmCommunity:acme.example";
const PORTAL = "https://members.acme.example";
const ENDPOINT = "https://vtc.acme.example/v1/trust-tasks";
const BOX_BASE = "https://ballots.example";
const BOX_DOOR = `${BOX_BASE}/trust-tasks`;
const MEMBER = "did:webvh:QmAlice:people.example";
const VTA = { vtaDid: "did:webvh:QmVta:vta.example" };
const T = "https://trusttasks.org/spec/";

const vtcKey = generateSigningIdentity();
const VM = `${VTC}#key-1`;
const vtcSigner = { ...vtcKey, did: VTC, kid: VM };
const vtcDoc = {
  id: VTC,
  verificationMethod: [{ id: VM, type: "Multikey", controller: VTC, publicKeyMultibase: vtcKey.did.slice("did:key:".length) }],
  assertionMethod: [VM],
  authentication: [VM],
};
const box = generateSigningIdentity();
const voterKey = generateSigningIdentity();

const manifest = {
  electionId: "agm-2027",
  community: VTC,
  questions: [{ key: "chair", type: "choice", text: "Chair", options: [{ key: "ana", label: "Ana" }, { key: "bo", label: "Bo" }], minSelections: 1, maxSelections: 1, optional: false }],
  secrecy: "open",
  revote: "replace",
  board: { visibility: "public", auditors: [] },
  ballotBox: box.did,
};
const disclosure = {
  ballotBox: box.did,
  ballotBoxOperator: "Independent Ballots Ltd",
  sameOperator: false,
  boardVisibility: "public",
  auditors: [],
  revote: "replace",
  coercionResistance: false,
};
/** An election of the earlier rules is named by the digest of its whole manifest. */
const DIGEST = await documentDigest(manifest);
const shown = { manifest, manifestDigest: DIGEST, state: "voting", parameters: { suite: "s" }, disclosure, checkpoints: [] };
const ballot = { electionId: "agm-2027", manifestDigest: DIGEST, answers: [{ question: "chair", choice: ["ana"] }] };

const memberDoc = (type: string, payload: unknown) => ({
  id: crypto.randomUUID(),
  type,
  issuer: MEMBER,
  recipient: VTC,
  issuedAt: new Date().toISOString(),
  payload,
  proof: { type: "DataIntegrityProof" },
});

const PARTY = "did:webvh:QmParty:party.example";
/** The election as the member was shown it, plain and put to `PARTY`'s members. */
const AGREED = { manifestDigest: DIGEST };
const partyManifest = { ...manifest, roll: { rule: "credential", memberOf: PARTY } };
const PARTY_AGREED = { manifestDigest: await documentDigest(partyManifest) };
const VMC = { id: "cred-party", types: ["VerifiableCredential", "MembershipCredential"], issuerDid: PARTY, status: "valid" };

interface WorldOpts {
  registerFails?: string;
  /** The election's roll: the holders of a membership credential for this DID. */
  memberOf?: string;
  /** The member's vault, as `vault/credentials/query` answers it. */
  vault?: Record<string, unknown>[];
  /** The community refuses the n-th document it receives (0-based) with this code. */
  refuse?: { at: number; code: string; retryable?: boolean }[];
  /** The notifications the member's VTA holds (`vta/notifications/*`). */
  held?: Record<string, unknown>[];
  /** Voting has closed, and the community kept this head after it. */
  closedAt?: { treeSize: number };
  /** Voting was closed early, and this head is from before the manifest's time. */
  closedEarlyAt?: { treeSize: number };
  /** `voter/receipt` is refused with `receiptInvalid`, and the VTA says this of the receipt. */
  receiptRefusedWith?: Record<string, unknown>;
  /** What the VTA says beside its checked receipts. */
  receiptsExt?: Record<string, unknown>;
  /** The election's board was deleted: `show` answers electionUnknown, and the tombstone keeps this head. */
  tombstone?: { treeSize: number };
  /** The receipts the member's VTA keeps. */
  receipts?: Record<string, unknown>[];
  /** What the community answers its n-th `show` (0-based) with, given what it would. */
  showsAs?(n: number, election: Record<string, unknown>): Record<string, unknown>;
  /** The ballot box's DID document names another door than the one allowed. */
  boxMoved?: boolean;
  /** Whether the list says the member holds a ticket; they do by default. */
  ticketHeld?: boolean;
  /** The election the tombstone is of, where it is not the one asked for. */
  tombstoneOf?: string;
}

function world(opts: WorldOpts = {}) {
  const vtaAsked: { type: string; payload: Record<string, unknown> }[] = [];
  const toCommunity: Record<string, unknown>[] = [];
  const toBox: Record<string, unknown>[] = [];
  const slept: number[] = [];
  /** Who was reached, and the pauses between, in order. */
  const order: string[] = [];
  let cast: Record<string, unknown> | undefined;
  let shows = 0;
  const head = (treeSize: number, issuedAt = "2026-11-10T00:00:05Z") => {
    const signed = { electionId: "agm-2027", treeSize, rootHash: "zRoot", issuedAt };
    return { head: signed, document: { type: `${T}voting/board/head/0.1#response`, issuer: box.did, payload: { head: signed } } };
  };
  const closed = opts.closedAt
    ? { ...shown, state: "tallied", manifest: { ...manifest, votingClosesAt: "2026-11-10T00:00:00Z" }, checkpoints: [head(opts.closedAt.treeSize)] }
    : opts.closedEarlyAt
      ? {
          ...shown,
          state: "closed",
          manifest: { ...manifest, votingClosesAt: "2026-11-10T00:00:00Z", allowEarlyClose: true },
          checkpoints: [head(opts.closedEarlyAt.treeSize, "2026-11-09T00:00:00Z")],
        }
      : shown;
  const election = opts.memberOf
    ? {
        ...shown,
        manifest: { ...manifest, roll: { rule: "credential", memberOf: opts.memberOf } },
        disclosure: { ...disclosure, rollCredential: { memberOf: opts.memberOf, memberOfKind: "memberParty", presenterDisclosed: true } },
      }
    : closed;

  const sender = {
    async send(envelope: { type: string; payload: Record<string, unknown> }) {
      vtaAsked.push(envelope);
      const p = envelope.payload;
      switch (envelope.type) {
        case `${T}vta/pcs/voter/read/0.7`:
          if (p.read === "tombstone") return { document: memberDoc(`${T}vtc/elections/tombstones/show/0.1`, p.payload) };
          return {
            document: memberDoc(
              p.read === "list" ? `${T}vtc/elections/list/0.5` : `${T}vtc/elections/show/0.6`,
              p.membershipCredential ? { ...(p.payload as object), presentation: { holder: MEMBER, of: p.membershipCredential } } : p.payload,
            ),
          };
        case `${T}vault/credentials/query/0.1`:
          return { credentials: (opts.vault ?? []).filter((c) => c.issuerDid === p.issuerDid) };
        case `${T}vta/pcs/voter/register/0.5`:
          if (opts.registerFails) throw new Error(opts.registerFails);
          return {
            electionId: "agm-2027",
            manifestDigest: await documentDigest(p.manifest),
            request: {},
            ticketDocument: memberDoc(`${T}vtc/elections/tickets/issue/0.3`, {
              electionId: "agm-2027",
              ...(p.membershipCredential ? { presentation: { holder: MEMBER, of: p.membershipCredential } } : {}),
            }),
          };
        case `${T}vta/pcs/voter/accept/0.1`:
          return { electionId: "agm-2027", ticketHeld: true };
        case `${T}vta/pcs/vote/0.4`:
          cast = {
            id: crypto.randomUUID(),
            type: `${T}voting/ballot/cast/0.1#request`,
            issuer: voterKey.did,
            recipient: box.did,
            issuedAt: new Date().toISOString(),
            payload: { sealed: "…" },
            proof: { type: "DataIntegrityProof" },
          };
          return { castDocument: cast, tag: "zTag" };
        case `${T}vta/pcs/voter/receipt/0.1`:
          if (opts.receiptRefusedWith) {
            const code = "vta/pcs/voter/receipt:receiptInvalid";
            throw Object.assign(new Error(code), { details: { code, details: { "org.openvtc.elections": opts.receiptRefusedWith } } });
          }
          return {
            electionId: "agm-2027",
            status: p.inclusion && (p.inclusion as { path: unknown[] }).path.length === 0 ? "notIncluded" : "included",
            leafIndex: 7,
          };
        case `${T}vta/pcs/voter/receipts/list/0.1`:
          return { electionId: "agm-2027", ballotBox: box.did, receipts: opts.receipts ?? [], ...(opts.receiptsExt ? { ext: { "org.openvtc.elections": opts.receiptsExt } } : {}) };
        case `${T}vta/notifications/list/0.1`:
          return { items: opts.held ?? [] };
        case `${T}vta/notifications/show/0.1`: {
          const item = (opts.held ?? []).find((h) => h.recordId === p.recordId);
          if (!item) throw new Error("notificationUnknown");
          return { item, document: { type: `${T}notifications/notify/0.1` } };
        }
      }
      throw new Error(`unexpected ${envelope.type}`);
    },
  };

  const answered = async () => {
    const honest = { ...election, manifestDigest: await documentDigest(election.manifest) };
    return opts.showsAs?.(shows++, honest) ?? honest;
  };

  const fetch = async (url: string, init: RequestInit) => {
    const doc = JSON.parse(String(init.body)) as Record<string, unknown>;
    order.push(url === BOX_DOOR ? "ballot box" : "community");
    if (url === BOX_DOOR && String(doc.type).includes("board/inclusion")) {
      toBox.push(doc);
      const q = doc.payload as { leafIndex: number; treeSize: number };
      const r = {
        id: crypto.randomUUID(),
        type: `${T}voting/board/inclusion/0.1#response`,
        issuer: box.did,
        threadId: doc.id,
        issuedAt: new Date().toISOString(),
        payload: { leafIndex: q.leafIndex, treeSize: q.treeSize, entryHash: "zEntry", path: ["zA"] },
      };
      await signTrustTask({ envelope: r, signing: box, proofPurpose: "assertionMethod" });
      return new Response(JSON.stringify(r), { status: 200 });
    }
    if (url === BOX_DOOR) {
      toBox.push(doc);
      const r = {
        id: crypto.randomUUID(),
        type: `${T}voting/ballot/cast/0.1#response`,
        issuer: box.did,
        recipient: doc.issuer,
        threadId: doc.id,
        issuedAt: new Date().toISOString(),
        payload: { outcome: "counted", leafIndex: 7 },
      };
      await signTrustTask({ envelope: r, signing: box, proofPurpose: "assertionMethod" });
      return new Response(JSON.stringify(r), { status: 200 });
    }
    toCommunity.push(doc);
    const type = String(doc.type);
    const refusal =
      opts.refuse?.find((x) => x.at === toCommunity.length - 1) ??
      (opts.tombstone && type.endsWith("show/0.6") ? { code: "vtc/elections/show:electionUnknown", retryable: false } : undefined);
    if (refusal) {
      const err = {
        id: crypto.randomUUID(),
        type: `${T}trust-task-error/0.2`,
        issuer: VTC,
        recipient: doc.issuer,
        threadId: doc.id,
        issuedAt: new Date().toISOString(),
        payload: { code: refusal.code, retryable: refusal.retryable ?? false },
      };
      return new Response(JSON.stringify(err), { status: 400 });
    }
    const payload = type.endsWith("tombstones/show/0.1")
      ? { electionId: opts.tombstoneOf ?? "agm-2027", manifestDigest: DIGEST, ballotBox: box.did, checkpoints: [head(opts.tombstone?.treeSize ?? 1)], deletedAt: "2026-11-12T00:00:00Z" }
      : type.endsWith("list/0.5")
      ? { elections: [{ electionId: "agm-2027", state: "voting", ticketHeld: opts.ticketHeld ?? true }] }
      : type.endsWith("show/0.6")
        ? await answered()
        : { electionId: "agm-2027", label: "voter/agm-2027", preCredential: "zPre", ext: { "org.example": { x: 1 } } };
    const res = {
      id: crypto.randomUUID(),
      type: `${type}#response`,
      issuer: VTC,
      recipient: doc.issuer,
      threadId: doc.id,
      issuedAt: new Date().toISOString(),
      payload,
    };
    await signTrustTask({ envelope: res, signing: vtcSigner, proofPurpose: "authentication" });
    return new Response(JSON.stringify(res), { status: 200 });
  };

  const deps: ElectionsPageDeps = {
    async agent() {
      return { sender: sender as never, holder: { did: "did:key:zWallet" }, service: { did: VTA.vtaDid } };
    },
    async identities() {
      return [{ id: "e1", label: "Acme Guild", principalDid: MEMBER, targets: [{ kind: "did", did: VTC }] }] as never;
    },
    async contextOf() {
      return "vtc-acme";
    },
    community: async () => ({ portalOrigin: PORTAL, endpoint: ENDPOINT, document: vtcDoc }),
    resolve: async () => {
      order.push("ballot box's DID");
      return { id: box.did, service: [{ id: "#tt", type: "TrustTaskHTTPS", serviceEndpoint: opts.boxMoved ? "https://moved.example" : BOX_BASE }] };
    },
    fetch: fetch as typeof globalThis.fetch,
    sleep: async (ms) => {
      slept.push(ms);
      order.push("pause");
    },
  };
  return { deps, vtaAsked, toCommunity, toBox, slept, order, cast: () => cast };
}

test("a list is read as the member, through their VTA, from the context their identity lives in", async () => {
  const w = world();
  const got = (await runElectionsPageOp(w.deps, VTA, { op: "list", hostDid: VTC, member: MEMBER })) as { elections: unknown[] };
  assert.equal(got.elections.length, 1);
  assert.deepEqual(w.vtaAsked[0]!.payload, { contextId: "vtc-acme", community: VTC, member: MEMBER, read: "list", payload: {} });
  assert.equal(w.toCommunity[0]!.issuer, MEMBER, "the community gets the document the VTA signed as the member");
});

test("a ticket: register as the member, the community issues it, the VTA accepts the answer without its ext", async () => {
  const w = world();
  const got = await runElectionsPageOp(w.deps, VTA, { op: "takeTicket", hostDid: VTC, member: MEMBER, electionId: "agm-2027", agreed: AGREED });
  assert.deepEqual(got, { taken: true });
  assert.deepEqual(
    w.vtaAsked.map((a) => a.type.slice(T.length)),
    ["vta/pcs/voter/read/0.7", "vta/pcs/voter/register/0.5", "vta/pcs/voter/accept/0.1"],
  );
  assert.equal(w.toCommunity[1]!.type, `${T}vtc/elections/tickets/issue/0.3`);
  assert.deepEqual(w.vtaAsked[2]!.payload.response, { electionId: "agm-2027", label: "voter/agm-2027", preCredential: "zPre" });
});

test("a ticket the agent already holds is not taken again", async () => {
  const w = world({ registerFails: "vta/pcs/voter/register:ticketHeld" });
  assert.deepEqual(
    await runElectionsPageOp(w.deps, VTA, { op: "takeTicket", hostDid: VTC, member: MEMBER, electionId: "agm-2027", agreed: AGREED }),
    { taken: false },
  );
  assert.equal(w.toCommunity.length, 1, "only the read reached the community");
});

async function castInSteps(w: ReturnType<typeof world>, delayMs: number) {
  const prepared = (await runElectionsPageOp(w.deps, VTA, {
    op: "castPrepare",
    hostDid: VTC,
    member: MEMBER,
    electionId: "agm-2027",
    ballot,
  })) as { castDocument: Record<string, unknown>; ballotBox: string };
  const posted = (await runElectionsPageOp(w.deps, VTA, { op: "castPost", ...prepared, endpoint: BOX_DOOR, delayMs })) as {
    receipt: Record<string, unknown>;
  };
  const kept = await runElectionsPageOp(w.deps, VTA, {
    op: "castKeep",
    hostDid: VTC,
    member: MEMBER,
    electionId: "agm-2027",
    receipt: posted.receipt,
  });
  return { prepared, posted, kept };
}

test("a cast goes to the ballot box as the VTA built it, after the pause it is given, and never to the community", async () => {
  const w = world();
  const { prepared, posted, kept } = await castInSteps(w, 7_000);
  assert.equal(prepared.ballotBox, box.did);
  assert.deepEqual(prepared.castDocument, w.cast());
  assert.equal((posted.receipt.payload as { outcome: string }).outcome, "counted");
  assert.deepEqual(kept, { status: "included", leafIndex: 7 });
  assert.deepEqual(w.toBox, [w.cast()]);
  assert.deepEqual(w.slept, [7_000]);
  assert.equal(
    w.toCommunity.some((d) => JSON.stringify(d).includes("ballot") || JSON.stringify(d).includes("cast")),
    false,
    "the community saw no ballot and no cast",
  );
  const vote = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/vote/0.4`)!;
  assert.deepEqual(vote.payload.ballot, ballot);
  const receipt = w.vtaAsked.at(-1)!;
  assert.equal(receipt.type, `${T}vta/pcs/voter/receipt/0.1`);
  assert.equal((receipt.payload.receipt as { issuer: string }).issuer, box.did);
});

test("the pause is capped at the longest the wallet waits, and never negative", async () => {
  const long = world();
  await castInSteps(long, 10 * 60_000);
  assert.deepEqual(long.slept, [20_000]);
  const negative = world();
  await castInSteps(negative, -5);
  assert.deepEqual(negative.slept, [0]);
});

test("a cast looks up the ballot box and sends to it once the pause is over", async () => {
  const w = world();
  await castInSteps(w, 7_000);
  assert.deepEqual(w.order, ["community", "pause", "ballot box's DID", "ballot box"]);
  // Moved since the member allowed it: nothing is sent, there or to the old door.
  const moved = world({ boxMoved: true });
  await assert.rejects(castInSteps(moved, 7_000), /another door.*was not sent/);
  assert.deepEqual(moved.order, ["community", "pause", "ballot box's DID"]);
});

test("a check asks the ballot box once the pause is over", async () => {
  const w = world({ closedAt: { treeSize: 9 }, receipts: [receiptOf(7), receiptOf(8)] });
  await runElectionsPageOp(w.deps, VTA, CHECK);
  assert.deepEqual(w.order, ["community", "pause", "ballot box", "ballot box"]);
  assert.deepEqual(w.slept, [5_000]);
});

test("a cast addressed to another ballot box is never posted", async () => {
  const w = world();
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, {
      op: "castPost",
      castDocument: { id: "c", recipient: "did:webvh:QmOther:other.example" },
      ballotBox: box.did,
      endpoint: BOX_DOOR,
      delayMs: 0,
    }),
    /another ballot box/,
  );
  assert.equal(w.toBox.length, 0);
});

test("a ballot that no longer fits the election is refused before the VTA builds a cast", async () => {
  const w = world();
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, {
      op: "castPrepare",
      hostDid: VTC,
      member: MEMBER,
      electionId: "agm-2027",
      ballot: { ...ballot, manifestDigest: "uEiOld" },
    }),
    /changed the election/,
  );
  assert.equal(w.vtaAsked.some((a) => a.type === `${T}vta/pcs/vote/0.4`), false);
  assert.equal(w.toBox.length, 0);
});

test("an identity the wallet does not hold at this community is refused", async () => {
  const w = world();
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "list", hostDid: VTC, member: "did:webvh:QmEve:eve.example" }),
    /no such identity/,
  );
});

// ── Credential rolls (VTI-VOT-015 – 018, 025) ───────────────────────────────

test("vti_vot_025: under a credential roll the claim presents the member's credential issued by exactly roll.memberOf", async () => {
  const other = { ...VMC, id: "cred-group", issuerDid: `${PARTY}:groups:g1` };
  const w = world({ memberOf: PARTY, vault: [other, VMC] });
  const got = await runElectionsPageOp(w.deps, VTA, {
    op: "takeTicket",
    hostDid: VTC,
    member: MEMBER,
    electionId: "agm-2027",
    presentFor: PARTY,
    agreed: PARTY_AGREED,
  });
  assert.deepEqual(got, { taken: true });
  const query = w.vtaAsked.find((a) => a.type === `${T}vault/credentials/query/0.1`)!;
  assert.deepEqual(query.payload, { issuerDid: PARTY, status: "valid", subjectDid: MEMBER });
  const register = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/voter/register/0.5`)!;
  assert.equal(register.payload.membershipCredential, "cred-party", "the credential the party itself issued");
  assert.deepEqual((w.toCommunity[1]!.payload as { presentation: unknown }).presentation, { holder: MEMBER, of: "cred-party" });
});

test("vti_vot_016: a credential roll the member did not choose to present for is refused before anything is presented", async () => {
  const w = world({ memberOf: PARTY, vault: [VMC] });
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "takeTicket", hostDid: VTC, member: MEMBER, electionId: "agm-2027", agreed: PARTY_AGREED }),
    /changed whose membership/,
  );
  assert.equal(w.vtaAsked.some((a) => a.type === `${T}vta/pcs/voter/register/0.5`), false);
  assert.equal(w.toCommunity.length, 1, "only the read, which presented nothing");
});

test("a member holding no credential from the roll's party is told so, and nothing is registered", async () => {
  const w = world({ memberOf: PARTY, vault: [{ ...VMC, issuerDid: "did:webvh:QmElse:else.example" }] });
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "takeTicket", hostDid: VTC, member: MEMBER, electionId: "agm-2027", presentFor: PARTY, agreed: PARTY_AGREED }),
    /don't hold a membership credential issued by did:webvh:QmParty/,
  );
  assert.equal(w.vtaAsked.some((a) => a.type === `${T}vta/pcs/voter/register/0.5`), false);
});

test("vti_vot_015: a read asked to present for a party carries the credential that party issued, with memberOf", async () => {
  const w = world({ memberOf: PARTY, vault: [VMC] });
  await runElectionsPageOp(w.deps, VTA, { op: "show", hostDid: VTC, member: MEMBER, electionId: "agm-2027", readAs: { memberOf: PARTY } });
  const read = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/voter/read/0.7`)!;
  assert.equal(read.payload.membershipCredential, "cred-party");
  assert.equal(read.payload.memberOf, PARTY);
  assert.ok((w.toCommunity[0]!.payload as { presentation?: unknown }).presentation);
});

test("a read that presents nothing names no credential", async () => {
  const w = world({ memberOf: PARTY, vault: [VMC] });
  await runElectionsPageOp(w.deps, VTA, { op: "show", hostDid: VTC, member: MEMBER, electionId: "agm-2027" });
  const read = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/voter/read/0.7`)!;
  assert.equal("membershipCredential" in read.payload, false);
  assert.equal("memberOf" in read.payload, false);
  assert.equal(w.vtaAsked.some((a) => a.type === `${T}vault/credentials/query/0.1`), false, "the vault is not even looked at");
});

test("membership answers whether the member holds a credential issued by exactly that party", async () => {
  const w = world({ vault: [VMC] });
  assert.deepEqual(await runElectionsPageOp(w.deps, VTA, { op: "membership", hostDid: VTC, member: MEMBER, memberOf: PARTY }), { held: true });
  assert.deepEqual(
    await runElectionsPageOp(w.deps, VTA, { op: "membership", hostDid: VTC, member: MEMBER, memberOf: "did:webvh:QmNone:none.example" }),
    { held: false },
  );
});

test("vti_vot_018: an indeterminate answer is resent as the same document, with backoff, and then succeeds", async () => {
  const w = world({
    memberOf: PARTY,
    vault: [VMC],
    refuse: [
      { at: 1, code: "indeterminate", retryable: true },
      { at: 2, code: "indeterminate", retryable: true },
    ],
  });
  const got = await runElectionsPageOp(w.deps, VTA, {
    op: "takeTicket",
    hostDid: VTC,
    member: MEMBER,
    electionId: "agm-2027",
    presentFor: PARTY,
    agreed: PARTY_AGREED,
  });
  assert.deepEqual(got, { taken: true });
  assert.equal(w.toCommunity.length, 4, "the read, then the claim three times");
  assert.deepEqual(w.toCommunity[1], w.toCommunity[2]);
  assert.deepEqual(w.toCommunity[2], w.toCommunity[3]);
  assert.deepEqual(w.slept, [2000, 4000]);
  assert.equal(w.vtaAsked.filter((a) => a.type === `${T}vta/pcs/voter/register/0.5`).length, 1, "the VTA was asked once");
});

test("an indeterminate answer that persists is said to be worth trying later, with its code", async () => {
  const refuse = [1, 2, 3, 4].map((at) => ({ at, code: "indeterminate", retryable: true }));
  const w = world({ memberOf: PARTY, vault: [VMC], refuse });
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "takeTicket", hostDid: VTC, member: MEMBER, electionId: "agm-2027", presentFor: PARTY, agreed: PARTY_AGREED }),
    (e: Error & { code?: string }) => e.code === "indeterminate" && /Nothing was recorded/.test(e.message),
  );
  assert.equal(w.toCommunity.length, 5, "the read, and the claim sent four times in all");
});

test("an electionUnknown refusal reaches the background with its code", async () => {
  const w = world({ refuse: [{ at: 0, code: "vtc/elections/show:electionUnknown" }] });
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "show", hostDid: VTC, member: MEMBER, electionId: "agm-2027" }),
    (e: Error & { code?: string }) => e.code === "electionUnknown",
  );
});

const NOTE_MEMBER = "did:webvh:QmBob:people.example";
const heldElection = (over: Record<string, unknown> = {}) => ({
  recordId: "hn-0123456789abcdef",
  contextId: "vtc-party",
  addressee: NOTE_MEMBER,
  originator: VTC,
  relayedBy: [PARTY],
  state: "active",
  receivedAt: "2026-11-01T00:00:00Z",
  notification: {
    notificationId: "n-1",
    revision: 1,
    kind: "election",
    subject: { heldBy: VTC, id: "agm-2027", openWith: `${T}vtc/elections/show/0.6` },
    audience: PARTY,
    status: "available",
    relayable: true,
    validUntil: "2026-11-03T00:00:00Z",
  },
  ...over,
});

test("vti_ntf_063: the member's election notifications are read from the context of their identity, of this community only", async () => {
  const other = heldElection({ recordId: "hn-other-0000000000" });
  (other.notification as { subject: { heldBy: string } }).subject = { heldBy: "did:webvh:QmElse:else.example", id: "x", openWith: "https://x.example/t" };
  const w = world({ held: [heldElection(), other] });
  const got = (await runElectionsPageOp(w.deps, VTA, { op: "notified", hostDid: VTC, member: MEMBER })) as { electionId: string; audience: string }[];
  assert.deepEqual(got.map((n) => [n.electionId, n.audience]), [["agm-2027", PARTY]]);
  const ask = w.vtaAsked.find((a) => a.type === `${T}vta/notifications/list/0.1`)!;
  assert.deepEqual(ask.payload, { contextId: "vtc-acme", kind: "election", heldBy: VTC });
  assert.equal(w.toCommunity.length, 0, "listing notifications tells the community nothing (VTI-NTF-053)");
});

test("vti_ntf_063: a notified election is read as the DID it was addressed to, in its context, presenting only when told", async () => {
  const w = world({ held: [heldElection()], memberOf: PARTY, vault: [VMC] });
  await runElectionsPageOp(w.deps, VTA, { op: "notifiedShow", contextId: "vtc-party", recordId: "hn-0123456789abcdef" });
  await runElectionsPageOp(w.deps, VTA, { op: "notifiedShow", contextId: "vtc-party", recordId: "hn-0123456789abcdef", present: true });
  const reads = w.vtaAsked.filter((a) => a.type === `${T}vta/pcs/voter/read/0.7`);
  assert.equal(reads.length, 2);
  assert.equal(reads[0]!.payload.member, NOTE_MEMBER);
  assert.equal(reads[0]!.payload.contextId, "vtc-party");
  assert.equal(reads[0]!.payload.membershipCredential, undefined);
  assert.equal(reads[1]!.payload.membershipCredential, VMC.id);
  assert.equal(reads[1]!.payload.memberOf, PARTY);
});

test("a withdrawn election notification is not opened", async () => {
  const held = heldElection();
  (held.notification as { status: string }).status = "withdrawn";
  const w = world({ held: [held] });
  await assert.rejects(
    runElectionsPageOp(w.deps, VTA, { op: "notifiedShow", contextId: "vtc-party", recordId: "hn-0123456789abcdef" }),
    /withdrew/,
  );
  assert.equal(w.toCommunity.length, 0);
});

test("an election notification is opened, and listed, only where the party it is for is a DID", async () => {
  const about = (audience: string) => {
    const held = heldElection();
    (held.notification as { audience: string }).audience = audience;
    return world({ held: [held], vault: [VMC] });
  };
  const ref = { contextId: "vtc-party", recordId: "hn-0123456789abcdef" };
  for (const audience of ["did:web:a.example\u201d,\u2800and\u2800more", "did:web:a\u202Eb", "did:web:a.example/x", "everybody"]) {
    const w = about(audience);
    for (const op of ["notifiedTarget", "notifiedShow", "notifiedMembership"] as const) {
      await assert.rejects(runElectionsPageOp(w.deps, VTA, { op, ...ref }), /names a party by something that is not a DID/, `${op} ${audience}`);
    }
    assert.deepEqual(await runElectionsPageOp(w.deps, VTA, { op: "notified", hostDid: VTC, member: MEMBER }), []);
    assert.equal(w.toCommunity.length, 0);
  }
  // So is the community that holds it.
  const odd = heldElection();
  (odd.notification as { subject: { heldBy: string } }).subject.heldBy = "did:web:a.example:b\u2800c";
  await assert.rejects(runElectionsPageOp(world({ held: [odd] }).deps, VTA, { op: "notifiedTarget", ...ref }), /names a party by something/);
  assert.ok(await runElectionsPageOp(about(PARTY).deps, VTA, { op: "notifiedTarget", ...ref }));
});

// ── The code each refusal carries to the background (docs/page-bridge-errors.md) ──
//
// What the offscreen document sends is `pageFailure(e)`: the message as the
// member reads it, and the code read off the error while its class is known.

async function failureOf(run: Promise<unknown>) {
  try {
    await run;
  } catch (e) {
    return pageFailure(e);
  }
  throw new Error("expected the operation to be refused");
}

test("page code: the community's electionUnknown and indeterminate keep their codes across the hop", async () => {
  const unknown = await failureOf(
    runElectionsPageOp(world({ refuse: [{ at: 0, code: "vtc/elections/show:electionUnknown" }] }).deps, VTA, {
      op: "show",
      hostDid: VTC,
      member: MEMBER,
      electionId: "agm-2027",
    }),
  );
  assert.equal(unknown.code, "electionUnknown");
  assert.match(unknown.error, /shows you no such election/, "the message is the member's words, unchanged");

  const refuse = [1, 2, 3, 4].map((at) => ({ at, code: "indeterminate", retryable: true }));
  const indeterminate = await failureOf(
    runElectionsPageOp(world({ memberOf: PARTY, vault: [VMC], refuse }).deps, VTA, {
      op: "takeTicket",
      hostDid: VTC,
      member: MEMBER,
      electionId: "agm-2027",
      presentFor: PARTY,
      agreed: PARTY_AGREED,
    }),
  );
  assert.equal(indeterminate.code, "indeterminate");
});

test("page code: an identity the wallet does not hold is identityUnknown", async () => {
  const f = await failureOf(
    runElectionsPageOp(world().deps, VTA, { op: "list", hostDid: VTC, member: "did:webvh:QmEve:eve.example" }),
  );
  assert.deepEqual(f, { ok: false, error: "The wallet holds no such identity for this community.", code: "identityUnknown" });
});

test("page code: no credential of the roll's party is membershipNotHeld, a changed roll rollChanged", async () => {
  const notHeld = await failureOf(
    runElectionsPageOp(world({ memberOf: PARTY, vault: [{ ...VMC, issuerDid: "did:webvh:QmElse:else.example" }] }).deps, VTA, {
      op: "takeTicket",
      hostDid: VTC,
      member: MEMBER,
      electionId: "agm-2027",
      presentFor: PARTY,
      agreed: PARTY_AGREED,
    }),
  );
  assert.equal(notHeld.code, "membershipNotHeld");
  const changed = await failureOf(
    runElectionsPageOp(world({ memberOf: PARTY, vault: [VMC] }).deps, VTA, {
      op: "takeTicket",
      hostDid: VTC,
      member: MEMBER,
      electionId: "agm-2027",
      agreed: PARTY_AGREED,
    }),
  );
  assert.equal(changed.code, "rollChanged");
});

// ── VTI-VOT-053: checking a vote after close ─────────────────────────────────

const receiptOf = (leafIndex: number) => ({
  type: `${T}voting/ballot/cast/0.1#response`,
  issuer: box.did,
  payload: { electionId: "agm-2027", leafIndex, entryHash: "zEntry", receiptToken: "zToken" },
});
const CHECK = { op: "receiptsCheck", hostDid: VTC, member: MEMBER, electionId: "agm-2027", endpoint: BOX_DOOR, delayMs: 5_000 } as const;
const HEAD_AT = Date.parse("2026-11-10T00:00:05Z");

test("vti_vot_053: each receipt's inclusion comes from the ballot box, and the VTA checks it against the head kept at close", async () => {
  const w = world({ closedAt: { treeSize: 9 }, receipts: [receiptOf(7)] });
  const kept = await runElectionsPageOp(w.deps, VTA, { op: "receiptsKept", hostDid: VTC, member: MEMBER, electionId: "agm-2027" });
  assert.deepEqual(kept, { count: 1, ballotBox: box.did });
  const got = await runElectionsPageOp(w.deps, VTA, CHECK);
  assert.deepEqual(got, { deleted: false, treeSize: 9, takenAt: HEAD_AT, closedEarly: false, receipts: [{ leafIndex: 7, status: "included" }] });
  // The ballot box was asked, unsigned, with the receipt's token; the community only for the show.
  assert.equal(w.toBox.length, 1);
  assert.equal(w.toBox[0]!.issuer, undefined);
  assert.equal((w.toBox[0]!.payload as { receiptToken: string }).receiptToken, "zToken");
  assert.ok(!w.toCommunity.some((d) => String(d.type).includes("inclusion")));
  const check = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/voter/receipt/0.1`)!;
  assert.deepEqual(check.payload.receipt, receiptOf(7));
  assert.equal((check.payload.checkpoint as { type: string }).type, `${T}voting/board/head/0.1#response`);
  assert.deepEqual(check.payload.inclusion, { leafIndex: 7, treeSize: 9, entryHash: "zEntry", path: ["zA"] });
});

test("vti_vot_053 / vti_brd_009: once the board is deleted, the head comes from the tombstone; a head too small omits the cast", async () => {
  const w = world({ tombstone: { treeSize: 5 }, receipts: [receiptOf(7)], receiptsExt: { votingClosesAt: "2026-11-10T00:00:00Z" } });
  const got = await runElectionsPageOp(w.deps, VTA, CHECK);
  assert.deepEqual(got, { deleted: true, treeSize: 5, takenAt: HEAD_AT, closedEarly: false, receipts: [{ leafIndex: 7, status: "notIncluded" }] });
  // Without the closing time, such a head may be an older one: nothing is said to be missing.
  const untold = world({ tombstone: { treeSize: 5 }, receipts: [receiptOf(7)] });
  await assert.rejects(runElectionsPageOp(untold.deps, VTA, CHECK), /deleted election, of .*, is from before a vote of yours\. This does not show that your vote was left out/);
  assert.equal(untold.vtaAsked.some((a) => a.type.includes("voter/receipt/")), false);
  const apart = world({ tombstone: { treeSize: 5 }, receiptsExt: { unchecked: [receiptOf(7)] } });
  await assert.rejects(runElectionsPageOp(apart.deps, VTA, CHECK), /is from before a vote of yours/);
  const enough = world({ tombstone: { treeSize: 9 }, receipts: [receiptOf(7)] });
  assert.equal(((await runElectionsPageOp(enough.deps, VTA, CHECK)) as { untold?: true }).untold, true);
  assert.ok(w.vtaAsked.some((a) => a.type === `${T}vta/pcs/voter/read/0.7` && a.payload.read === "tombstone"));
  assert.equal(w.toBox.length, 0, "no inclusion is asked for a leaf past the head");
});

test("a vote is checked only in the election it was cast in, from the show and from the tombstone", async () => {
  const receipts = [receiptOf(7)];
  for (const kept of [{ closedAt: { treeSize: 9 } }, { tombstone: { treeSize: 9 } }]) {
    const digest = "tombstone" in kept ? DIGEST : await documentDigest({ ...manifest, votingClosesAt: "2026-11-10T00:00:00Z" });
    const same = world({ ...kept, receipts });
    await runElectionsPageOp(same.deps, VTA, { ...CHECK, votedIn: digest });
    assert.equal(same.toBox.length, 1);
    const other = world({ ...kept, receipts });
    const f = await failureOf(runElectionsPageOp(other.deps, VTA, { ...CHECK, votedIn: "zAnother" }));
    assert.equal(f.code, "manifestMismatch");
    assert.match(f.error, /another election than the one you voted in/);
    assert.equal(other.toBox.length, 0);
    assert.equal(other.vtaAsked.some((a) => /voter\/receipt/.test(a.type)), false);
  }
});

test("a check with no receipt, and one whose read fails, read and wait like any other", async () => {
  const { endpoint: _, ...none } = CHECK;
  const w = world({ closedAt: { treeSize: 9 } });
  assert.deepEqual(await runElectionsPageOp(w.deps, VTA, none), {});
  assert.deepEqual(w.order, ["community", "pause"]);
  assert.deepEqual(w.slept, [5_000]);
  const open = world({ receipts: [receiptOf(7)] });
  await assert.rejects(runElectionsPageOp(open.deps, VTA, CHECK), /not closed/);
  assert.deepEqual(open.order, ["community", "pause"]);
  assert.deepEqual(await runElectionsPageOp(world().deps, VTA, none), {});
});

test("vti_vot_053: a vote in an election closed early is checked, and a head from before the vote says nothing against it", async () => {
  const w = world({ closedEarlyAt: { treeSize: 9 }, receipts: [receiptOf(7)] });
  const got = (await runElectionsPageOp(w.deps, VTA, CHECK)) as { closedEarly: boolean; takenAt: number };
  assert.equal(got.closedEarly, true);
  assert.equal(got.takenAt, Date.parse("2026-11-09T00:00:00Z"));
  const before = world({ closedEarlyAt: { treeSize: 5 }, receipts: [receiptOf(7)] });
  await assert.rejects(runElectionsPageOp(before.deps, VTA, CHECK), /closed early.*from before a vote of yours\. Try again/);
  assert.equal(before.vtaAsked.some((a) => a.type.includes("voter/receipt/")), false);
});

test("a receipt the VTA has not checked is sent with the evidence too, and what the VTA says of it is told", async () => {
  const of = { hostDid: VTC, member: MEMBER, electionId: "agm-2027" };
  const ext = { manifestDigest: "zD", votingClosesAt: "2026-11-10T00:00:00Z", documentReadAt: "2026-11-11T00:00:00Z" };
  const checked = async (opts: WorldOpts) => {
    const w = world({ closedAt: { treeSize: 9 }, ...opts });
    return ((await runElectionsPageOp(w.deps, VTA, CHECK)) as { receipts: unknown[]; unchecked?: unknown });
  };
  const w = world({ closedAt: { treeSize: 9 }, receiptsExt: { ...ext, unchecked: [receiptOf(8)] } });
  assert.deepEqual(await runElectionsPageOp(w.deps, VTA, { op: "receiptsKept", ...of }), { count: 1, ballotBox: box.did, manifestDigest: "zD" });
  for (const onBoard of [true, false]) {
    const got = await checked({ receiptsExt: { ...ext, unchecked: [receiptOf(8)] }, receiptRefusedWith: { stored: true, onBoard } });
    assert.deepEqual(got.receipts, []);
    assert.deepEqual(got.unchecked, [{ leafIndex: 8, onBoard, final: true }]);
  }
  // The document was read before the close: checking again can change it. An entry that cannot be read is not asked for.
  const early = await checked({ receiptsExt: { ...ext, documentReadAt: "2026-11-09T00:00:00Z", unchecked: [receiptOf(8), receiptOf("x" as never)] }, receiptRefusedWith: {} });
  assert.deepEqual(early.unchecked, [{ leafIndex: 8 }, { leafIndex: null }]);
  // One the VTA accepts by now is like any other.
  const accepted = await checked({ receiptsExt: { ...ext, unchecked: [receiptOf(8)] } });
  assert.equal(accepted.receipts.length, 1);
  assert.equal(accepted.unchecked, undefined);
});

test("after a vote, only a receipt the VTA stored is one not checked yet; one it refuses is told as that", async () => {
  const keep = { op: "castKeep", hostDid: VTC, member: MEMBER, electionId: "agm-2027", receipt: receiptOf(7) } as const;
  const got = (receiptRefusedWith: Record<string, unknown>) => runElectionsPageOp(world({ receiptRefusedWith }).deps, VTA, keep);
  await assert.rejects(got({ stored: true }), /receiptInvalid/);
  assert.match(((await got({})) as { refused: string }).refused, /receiptInvalid/);
});

test("vti_vot_053: before close nothing is asked of the ballot box", async () => {
  const w = world({ receipts: [receiptOf(7)] });
  await assert.rejects(runElectionsPageOp(w.deps, VTA, CHECK), /not closed/);
  assert.equal(w.toBox.length, 0);
});

test("vti_vot_053: a vote is checked once the voting period is over, whatever state the community gives", async () => {
  const still = (_: number, e: Record<string, unknown>) => ({ ...e, state: "voting" });
  const over = world({ closedAt: { treeSize: 9 }, receipts: [receiptOf(7)], showsAs: still });
  over.deps.now = () => Date.parse("2026-11-10T01:00:00Z");
  assert.deepEqual(((await runElectionsPageOp(over.deps, VTA, CHECK)) as { receipts: unknown[] }).receipts, [{ leafIndex: 7, status: "included" }]);
  const during = world({ closedAt: { treeSize: 9 }, receipts: [receiptOf(7)], showsAs: still });
  during.deps.now = () => Date.parse("2026-11-09T01:00:00Z");
  await assert.rejects(runElectionsPageOp(during.deps, VTA, CHECK), /not closed/);
  assert.equal(during.toBox.length, 0);
});

// ── The manifest read is the one its digest names (VTI-VOT-012) ─────────────

/** The background's gates over this module, the member deciding by `decide`. */
function gatesOver(w: ReturnType<typeof world>, decide: (v: ElectionConsentView) => { approved: boolean; ballot?: unknown; window?: string }) {
  const views: ElectionConsentView[] = [];
  const gates = new ElectionsPageGates({
    active: async () => ({ ok: true, vta: VTA }),
    offscreen: async (vta, op) => {
      try {
        return { ok: true, result: await runElectionsPageOp(w.deps, vta, op) };
      } catch (e) {
        return pageFailure(e);
      }
    },
    canReach: async () => true,
    prompt: async (v) => {
      views.push(v);
      return decide(v);
    },
    progress: async () => true,
    ticketTakenAt: async () => undefined,
    rememberTicket: async () => {},
    votedAt: async () => undefined,
    rememberVote: async () => {},
    forgetVote: async () => {},
    disclosedFor: async () => undefined,
    rememberDisclosure: async () => {},
    sleep: async () => {},
    castDelayMs: () => 0,
    awake: (work) => work,
    now: () => Date.now(),
  });
  return { gates, views };
}

/** The same answer, its two options' labels the other way round. */
function relabelled(election: Record<string, unknown>) {
  const e = structuredClone(election) as typeof shown;
  const [a, b] = e.manifest.questions[0]!.options as [{ label: string }, { label: string }];
  [a.label, b.label] = [b.label, a.label];
  return e as unknown as Record<string, unknown>;
}

test("vti_vot_012: the ballot window shows no manifest but the one the election's digest names, and nothing else is cast", async () => {
  const w = world({ showsAs: (n, e) => (n === 0 ? relabelled(e) : e) });
  const { gates, views } = gatesOver(w, (v) => {
    if (v.kind !== "ballot") return { approved: true };
    const options = (v.manifest.questions[0] as { options: { key: string; label?: string }[] }).options;
    return {
      approved: true,
      window: "w",
      ballot: { electionId: "agm-2027", manifestDigest: v.manifestDigest, answers: [{ question: "chair", choice: [options.find((o) => o.label === "Ana")!.key] }] },
    };
  });
  const res = await gates.handle(PORTAL, { op: "vote", hostDid: VTC, electionId: "agm-2027" });
  await Promise.all([...gates.casting]);
  const vote = w.vtaAsked.find((a) => a.type === `${T}vta/pcs/vote/0.4`);
  assert.equal(vote, undefined, `the member chose Ana, and the agent was asked for ${JSON.stringify(vote?.payload.ballot)}`);
  assert.equal(w.toBox.length, 0);
  assert.equal(res.ok, false);
  assert.deepEqual(views, [], "no ballot window opened");
});

const of = { hostDid: VTC, member: MEMBER, electionId: "agm-2027" };
const READS: Record<string, Parameters<typeof runElectionsPageOp>[2]> = {
  show: { op: "show", ...of },
  "a ticket": { op: "takeTicket", ...of, agreed: AGREED },
  "a cast": { op: "castPrepare", ...of, ballot },
  "a check": { op: "receiptsCheck", ...of, endpoint: BOX_DOOR, delayMs: 0 },
  "a notified election": { op: "notifiedShow", contextId: "vtc-party", recordId: "hn-0123456789abcdef" },
};
/** Answers no read takes, and what each is refused for. */
const WRONG: Record<string, [(e: Record<string, unknown>) => Promise<Record<string, unknown>>, RegExp]> = {
  "a digest that is not its manifest's": [async (e) => relabelled(e), /digest is not that of the manifest/],
  "another election": [async () => stated({ ...manifest, electionId: "agm-2026" }), /another election/],
  "another community's election": [async () => stated({ ...manifest, community: "did:webvh:QmElse:else.example" }), /another community/],
  "no manifest": [async ({ manifest: _, ...e }) => e, /no manifest/],
  "a disclosure that contradicts its manifest": [
    async (e) => ({ ...e, disclosure: { ...(e.disclosure as object), revote: "reject" } }),
    /do not agree on whether a vote can be changed/,
  ],
  "a party named by what no DID can be": [
    async () => stated({ ...manifest, roll: { rule: "credential", memberOf: "did:webvh:QmParty:party.example. Nothing is shown to anybody" } }),
    /not a DID/,
  ],
};
const stated = async (m: object) => ({ ...shown, manifest: m, manifestDigest: await documentDigest(m) });

for (const [name, op] of Object.entries(READS)) {
  test(`vti_vot_012: ${name} is refused on an answer that is not the election asked for, under its own digest`, async () => {
    for (const [what, [wrong, why]] of Object.entries(WRONG)) {
      const answer = await wrong(shown);
      const w = world({ showsAs: () => answer, held: [heldElection()], receipts: [receiptOf(7)] });
      const f = await failureOf(runElectionsPageOp(w.deps, VTA, op));
      assert.equal(f.code, "electionInvalid", what);
      assert.match(f.error, why);
      assert.equal(w.toCommunity.length, 1, `${what}: only the read reached the community`);
      assert.equal(w.toBox.length, 0, what);
      assert.equal(w.vtaAsked.some((a) => /register|pcs\/vote\/|receipt/.test(a.type)), false, what);
    }
  });
}

test("vti_vot_012: a ticket and a cast are for the election the member was shown, and no other", async () => {
  const another = await stated({ ...manifest, title: "Another" });
  const ticket = world({ showsAs: () => another });
  assert.equal((await failureOf(runElectionsPageOp(ticket.deps, VTA, READS["a ticket"]!))).code, "manifestMismatch");
  assert.equal(ticket.vtaAsked.length, 1, "nothing was registered");
  const cast = world({ showsAs: () => another });
  await assert.rejects(runElectionsPageOp(cast.deps, VTA, READS["a cast"]!), /changed the election/);
  assert.equal(cast.vtaAsked.length, 1, "no cast was built");
});

test("a page's ticket carries the digest of the election its window showed, alone and in a batch", async () => {
  const another = await stated({ ...manifest, title: "Another" });
  for (const op of ["takeTicket", "takeTickets"] as const) {
    const w = world({ ticketHeld: false, showsAs: (n, e) => (n === 0 ? e : another) });
    const { gates, views } = gatesOver(w, () => ({ approved: true }));
    const res = await gates.handle(PORTAL, op === "takeTicket" ? { op, hostDid: VTC, electionId: "agm-2027" } : { op, hostDid: VTC, electionIds: ["agm-2027"] });
    assert.equal(views.length, 1);
    const code = res.ok ? (res.result as { tickets: { code?: string }[] }).tickets[0]!.code : res.code;
    assert.equal(code, "manifestMismatch", op);
    assert.equal(w.vtaAsked.some((a) => a.type === `${T}vta/pcs/voter/register/0.5`), false, op);
  }
});

test("a tombstone of another election is not checked against", async () => {
  const w = world({ tombstone: { treeSize: 9 }, tombstoneOf: "agm-2026", receipts: [receiptOf(7)] });
  assert.equal((await failureOf(runElectionsPageOp(w.deps, VTA, CHECK))).code, "electionInvalid");
  assert.equal(w.toBox.length, 0);
});

test("a vote whose ballot box cannot be looked up is said not to be sent, with a code for it", async () => {
  let posted = 0;
  const deps = {
    resolve: async () => Promise.reject(new Error("no answer")),
    sleep: async () => {},
    fetch: async () => {
      posted++;
      return new Response("{}");
    },
  } as unknown as Parameters<typeof runElectionsPageOp>[0];
  const op = { op: "castPost", castDocument: {}, ballotBox: "did:webvh:QmBox:b.example", endpoint: "https://b.example/trust-tasks", delayMs: 0 } as const;
  await assert.rejects(runElectionsPageOp(deps, VTA, op), { code: "voteNotSent", message: "Your vote was not sent: no answer" });
  assert.equal(posted, 0);
});
