// A member's side of a community election: the VTA tasks the wallet asks, the
// ballot rules checked in the member's own window, and the cast's post to the
// ballot box, whose receipt is believed only once it is the ballot box's.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CastRefusedError,
  ElectionInvalidError,
  MAX_CAST_DELAY_MS,
  ballotOf,
  ballotRefusal,
  castDelayMs,
  closingCheckpoint,
  receiptLeaf,
  receiptsExtOf,
  fetchInclusion,
  pcsVoterReceipt,
  pcsVoterReceiptsList,
  pcsCast,
  pcsVoterRead,
  pcsVoterRegister,
  postCast,
  membershipCredentialFor,
  readPresentationWarning,
  requireDisclosureAgrees,
  requireElectionShown,
  rollCredentialOf,
  rollCredentialWarning,
  TEXT_RELEASE_THRESHOLD_ADVISED,
  textReleaseWarning,
  wholeManifestDigestOf,
} from "../dist/vtc/index.js";
import { signingIdentityFromSecret } from "../dist/siop/index.js";
import { signTrustTask } from "../dist/trust-tasks/sign.js";

const WALLET = { did: "did:key:zWallet" };
const VTA = { did: "did:webvh:QmAgent:agent.example" };
const COMMUNITY = "did:webvh:QmCommunity:community.example";
const MEMBER = "did:webvh:QmAlice:people.example";
const TARGET = { contextId: "vtc-community", community: COMMUNITY, member: MEMBER };
const BOX = signingIdentityFromSecret(new Uint8Array(32).fill(5));
const VOTER_KEY = signingIdentityFromSecret(new Uint8Array(32).fill(7));
const ENDPOINT = "https://ballots.example.net/trust-tasks";
const DIGEST = "uEiDigest";

const manifest = {
  electionId: "agm-2027",
  community: COMMUNITY,
  questions: [
    { key: "chair", type: "choice", text: "Chair", options: [{ key: "ana" }, { key: "bo" }], minSelections: 1, maxSelections: 1, optional: false },
    { key: "order", type: "ranking", options: [{ key: "a" }, { key: "b" }, { key: "c" }], partial: false, optional: true },
    { key: "fit", type: "score", options: [{ key: "x" }, { key: "y" }], min: 0, max: 5, optional: true },
    { key: "note", type: "text", maxLength: 4, optional: true },
  ],
  secrecy: "open",
  ballotBox: BOX.did,
};

function recordingSender(reply) {
  const sent = [];
  return {
    sent,
    async send(envelope, opts) {
      sent.push({ envelope, opts });
      return reply;
    },
  };
}

test("a read is asked of the member's VTA as the member, never sent to the community by the wallet's own key", async () => {
  const s = recordingSender({ document: { id: "x" } });
  await pcsVoterRead(s, { holder: WALLET, service: VTA }, TARGET, "show", { electionId: "agm-2027" });
  const { envelope, opts } = s.sent[0];
  assert.equal(envelope.type, "https://trusttasks.org/spec/vta/pcs/voter/read/0.7");
  assert.equal(envelope.recipient, VTA.did);
  assert.deepEqual(envelope.payload, { ...TARGET, read: "show", payload: { electionId: "agm-2027" } });
  assert.equal(opts.expectedResponseType, "https://trusttasks.org/spec/vta/pcs/voter/read/0.7#response");
});

test("the ticket request names the member, so the VTA returns it signed as them", async () => {
  const s = recordingSender({});
  await pcsVoterRegister(s, { holder: WALLET, service: VTA }, TARGET, { parameters: { p: 1 }, manifest });
  assert.equal(s.sent[0].envelope.payload.member, MEMBER);
  assert.deepEqual(s.sent[0].envelope.payload.manifest, manifest);
});

test("an open election casts with vote/0.4; an encrypted one needs the trustees' ceremony", async () => {
  const s = recordingSender({ castDocument: { id: "c" }, tag: "t" });
  const ballot = ballotOf(manifest, DIGEST, { chair: { choice: ["ana"] } });
  await pcsCast(s, { holder: WALLET, service: VTA }, TARGET, { manifest, parameters: {}, manifestDigest: DIGEST }, ballot);
  assert.equal(s.sent[0].envelope.type, "https://trusttasks.org/spec/vta/pcs/vote/0.4");

  const sealed = { ...manifest, secrecy: "sealed" };
  await assert.rejects(
    pcsCast(s, { holder: WALLET, service: VTA }, TARGET, { manifest: sealed, parameters: {}, manifestDigest: DIGEST }, ballot),
    /trustees have not formed/,
  );
  await pcsCast(s, { holder: WALLET, service: VTA }, TARGET, { manifest: sealed, parameters: {}, manifestDigest: DIGEST, ceremony: { steps: [] } }, ballot);
  assert.equal(s.sent[1].envelope.type, "https://trusttasks.org/spec/vta/pcs/vote-encrypted/0.5");
  assert.deepEqual(s.sent[1].envelope.payload.ceremony, { steps: [] });
});

test("a question is named in a refusal by its words, or by its key, said to be that", () => {
  const q = { key: "chair", type: "choice", options: [{ key: "ana" }], minSelections: 1, maxSelections: 1, optional: false };
  const refusal = (text) => ballotRefusal({ electionId: "e", questions: [{ ...q, ...(text === undefined ? {} : { text }) }] }, "zD", { electionId: "e", manifestDigest: "zD", answers: [] });
  assert.equal(refusal("Who chairs?"), "“Who chairs?” is unanswered.");
  for (const none of [undefined, " ", "\u200B"]) assert.equal(refusal(none), "The question with the key “chair” is unanswered.");
  const few = ballotRefusal({ electionId: "e", questions: [q] }, "zD", { electionId: "e", manifestDigest: "zD", answers: [{ question: "chair", choice: [] }] });
  assert.equal(few, "Choose 1 for the question with the key “chair”.");
});

test("an unanswered optional question is abstained, and a complete ballot passes", () => {
  const ballot = ballotOf(manifest, DIGEST, { chair: { choice: ["bo"] } });
  assert.deepEqual(ballot.answers.map((a) => Object.keys(a).sort().join()), [
    "choice,question",
    "abstain,question",
    "abstain,question",
    "abstain,question",
  ]);
  assert.equal(ballotRefusal(manifest, DIGEST, ballot), null);
  const full = ballotOf(manifest, DIGEST, {
    chair: { choice: ["ana"] },
    order: { ranking: ["c", "a", "b"] },
    fit: { scores: { x: 0, y: 5 } },
    note: { text: "👍🏽ok" },
  });
  assert.equal(ballotRefusal(manifest, DIGEST, full), null, "text is counted in characters, not UTF-16 units");
});

test("the ballot rules are the ballot box's", () => {
  const with_ = (answers) => ballotOf(manifest, DIGEST, { chair: { choice: ["ana"] }, ...answers });
  assert.match(ballotRefusal(manifest, DIGEST, ballotOf(manifest, DIGEST, {})), /must be answered/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ chair: { choice: [] } })), /Choose 1/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ chair: { choice: ["zed"] } })), /unknown or repeated/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ order: { ranking: ["a"] } })), /Rank every option/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ fit: { scores: { x: 1 } } })), /Score every option/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ fit: { scores: { x: 1, y: 9 } } })), /from 0 to 5/);
  assert.match(ballotRefusal(manifest, DIGEST, with_({ note: { text: "toolong" } })), /at most 4/);
  assert.match(ballotRefusal(manifest, "uEiOther", with_({})), /another election/);
});

test("the pause before a cast stays under its bound", () => {
  assert.equal(castDelayMs(() => 0), 0);
  assert.ok(castDelayMs(() => 0.999999) < MAX_CAST_DELAY_MS);
});

const cast = () => ({
  id: crypto.randomUUID(),
  type: "https://trusttasks.org/spec/voting/ballot/cast/0.1#request",
  issuer: VOTER_KEY.did,
  recipient: BOX.did,
  issuedAt: new Date().toISOString(),
  payload: {},
  proof: { type: "DataIntegrityProof" },
});

async function receipt(c, { signing = BOX, ...over } = {}) {
  const r = {
    id: crypto.randomUUID(),
    type: "https://trusttasks.org/spec/voting/ballot/cast/0.1#response",
    issuer: signing.did,
    recipient: c.issuer,
    threadId: c.id,
    issuedAt: new Date().toISOString(),
    payload: { outcome: "counted", leafIndex: 3 },
    ...over,
  };
  await signTrustTask({ envelope: r, signing, proofPurpose: "assertionMethod" });
  return r;
}

const answering = (status, body, seen = []) => async (url, init) => {
  seen.push({ url, init });
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
};

test("a cast goes out unchanged, and comes back with the ballot box's whole signed receipt", async () => {
  const c = cast();
  const r = await receipt(c);
  const seen = [];
  const got = await postCast(c, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(200, r, seen) });
  assert.deepEqual(got, r);
  assert.equal(seen[0].url, ENDPOINT);
  assert.deepEqual(JSON.parse(seen[0].init.body), c);
  assert.equal(seen[0].init.credentials, "omit");
});

test("a receipt signed by anyone else, or for another cast, is refused", async () => {
  const c = cast();
  const other = signingIdentityFromSecret(new Uint8Array(32).fill(6));
  await assert.rejects(postCast(c, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(200, await receipt(c, { signing: other })) }));
  await assert.rejects(
    postCast(c, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(200, await receipt(c, { threadId: "urn:uuid:other" })) }),
    /another cast/,
  );
  await assert.rejects(
    postCast({ ...c, recipient: other.did }, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(200, {}) }),
    /another ballot box/,
  );
});

test("a refusal is the ballot box's code, in words", async () => {
  const c = cast();
  const err = {
    type: "https://trusttasks.org/spec/trust-task-error/0.1",
    threadId: c.id,
    payload: { code: "https://trusttasks.org/spec/voting/ballot/cast/0.1#voting/ballot/cast:notOpen" },
  };
  await assert.rejects(postCast(c, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(409, err) }), (e) => {
    assert.ok(e instanceof CastRefusedError);
    assert.match(e.message, /not open/);
    return true;
  });
});

test("a release threshold below 10 is warned of, in the words VTI-VOT-090 asks for; 10 and above is not", () => {
  assert.equal(TEXT_RELEASE_THRESHOLD_ADVISED, 10);
  assert.equal(
    textReleaseWarning(3),
    "Written answers are released once 3 ballots are counted. Below 10, a written answer may identify who wrote it.",
  );
  assert.match(textReleaseWarning(1), /released once 1 ballot is counted/);
  assert.match(textReleaseWarning(9), /once 9 ballots/);
  for (const t of [10, 25, undefined]) assert.equal(textReleaseWarning(t), null);
});

test("a manifest releasing written answers after one ballot is a manifest the wallet votes in", async () => {
  const low = { ...manifest, textReleaseThreshold: 1 };
  const ballot = ballotOf(low, DIGEST, { chair: { choice: ["ana"] }, note: { text: "hi" } });
  assert.equal(ballotRefusal(low, DIGEST, ballot), null);
  const s = recordingSender({ castDocument: { id: "c" }, tag: "t" });
  await pcsCast(s, { holder: WALLET, service: VTA }, TARGET, { manifest: low, parameters: {}, manifestDigest: DIGEST }, ballot);
  assert.equal(s.sent[0].envelope.payload.manifest.textReleaseThreshold, 1);
});

// ── Credential rolls (VTI-VOT-015, 016, 025, 090) ───────────────────────────

const PARTY = "did:webvh:QmParty:party.example";

test("vti_vot_015: a show can present the member's credential, naming memberOf; a list cannot", async () => {
  const s = recordingSender({ document: { id: "x" } });
  const presenting = { membershipCredential: "cred-1", memberOf: PARTY };
  await pcsVoterRead(s, { holder: WALLET, service: VTA }, TARGET, "show", { electionId: "agm-2027" }, presenting);
  assert.deepEqual(s.sent[0].envelope.payload, {
    ...TARGET,
    read: "show",
    payload: { electionId: "agm-2027" },
    membershipCredential: "cred-1",
    memberOf: PARTY,
  });
  await assert.rejects(
    pcsVoterRead(s, { holder: WALLET, service: VTA }, TARGET, "list", {}, presenting),
    /Only a show presents/,
  );
  assert.equal(s.sent.length, 1);
});

test("vti_vot_025: register/0.5 carries the membership credential only when given one", async () => {
  const s = recordingSender({});
  await pcsVoterRegister(s, { holder: WALLET, service: VTA }, TARGET, { parameters: {}, manifest }, "cred-1");
  assert.equal(s.sent[0].envelope.type, "https://trusttasks.org/spec/vta/pcs/voter/register/0.5");
  assert.equal(s.sent[0].envelope.payload.membershipCredential, "cred-1");
  await pcsVoterRegister(s, { holder: WALLET, service: VTA }, TARGET, { parameters: {}, manifest });
  assert.equal("membershipCredential" in s.sent[1].envelope.payload, false);
});

test("a credential roll is the manifest's memberOf, with the disclosure's kind and name only when they agree", () => {
  const roll = { rule: "credential", memberOf: PARTY };
  const d = { rollCredential: { memberOf: PARTY, memberOfKind: "memberParty", memberOfName: "Party Co-op", presenterDisclosed: true } };
  assert.deepEqual(rollCredentialOf({ manifest: { ...manifest, roll }, disclosure: d }), {
    memberOf: PARTY,
    memberOfKind: "memberParty",
    memberOfName: "Party Co-op",
  });
  const other = { rollCredential: { ...d.rollCredential, memberOf: "did:webvh:QmElse:else.example" } };
  assert.deepEqual(rollCredentialOf({ manifest: { ...manifest, roll }, disclosure: other }), { memberOf: PARTY });
  assert.equal(rollCredentialOf({ manifest: { ...manifest, roll: { rule: "members" } }, disclosure: {} }), null);
  // Whether it is the community itself is the manifest's to say.
  const own = { ...manifest, community: PARTY, roll };
  assert.deepEqual(rollCredentialOf({ manifest: own, disclosure: d }), { memberOf: PARTY, memberOfKind: "thisCommunity" });
  const claimed = { rollCredential: { memberOf: PARTY, memberOfKind: "thisCommunity" } };
  assert.deepEqual(rollCredentialOf({ manifest: { ...manifest, roll }, disclosure: claimed }), { memberOf: PARTY });
});

test("vti_vot_016: only an active, valid credential issued by exactly memberOf is chosen, the longest-lived first", () => {
  const now = Date.parse("2026-11-03T00:00:00Z");
  const held = [
    { id: "group", issuerDid: `${PARTY}:groups:g1`, status: "valid" },
    { id: "revoked", issuerDid: PARTY, status: "revoked" },
    { id: "archived", issuerDid: PARTY, status: "valid", lifecycle: "archived" },
    { id: "expired", issuerDid: PARTY, status: "valid", validUntil: "2026-10-01T00:00:00Z" },
    { id: "short", issuerDid: PARTY, status: "valid", validUntil: "2026-12-01T00:00:00Z" },
    { id: "long", issuerDid: PARTY, status: "valid", validUntil: "2027-06-01T00:00:00Z" },
  ];
  assert.equal(membershipCredentialFor(held, PARTY, now), "long");
  assert.equal(membershipCredentialFor(held.slice(0, 4), PARTY, now), null);
  assert.equal(membershipCredentialFor(held, "did:webvh:QmNone:none.example", now), null);
});

test("vti_vot_090: the member is told whose credential counts, and that presenting it shows the membership", () => {
  assert.equal(
    rollCredentialWarning({ memberOf: PARTY, memberOfKind: "communityGroup", memberOfName: "Engineering" }),
    `Only holders of a membership credential issued by ${PARTY} (which this community says is one of its groups) take a ticket. Taking one presents yours to the community, so the community learns that you are a member of that party.`,
  );
  // Whatever the community calls it, the party is named by its DID.
  for (const said of [{}, { memberOfName: " " }, { memberOfName: "Chess club" }, { memberOfKind: "memberParty" }, { memberOfKind: "thisCommunity" }]) {
    assert.ok(rollCredentialWarning({ memberOf: PARTY, ...said }).includes(PARTY), JSON.stringify(said));
  }
  assert.match(rollCredentialWarning({ memberOf: PARTY, memberOfKind: "thisCommunity" }), /a member of it\.$/);
  assert.match(readPresentationWarning(PARTY), /before you have seen what the election asks/);
});

// ── VTI-VOT-053: checking a vote after close ─────────────────────────────────

/** A kept head: the ballot box's signed one, and the community's copy, which may say something else. */
const cp = (issuedAt, treeSize = 9, beside = {}) => {
  const head = { electionId: "agm-2027", treeSize, rootHash: "zRoot", issuedAt };
  return { head: { ...head, ...beside }, document: { payload: { head } } };
};
const AT = Date.parse("2026-11-10T00:00:05Z");

test("vti_vot_053: the head checked against is the newest, from the close on", () => {
  const kept = { state: "voting", manifest: { votingClosesAt: "2026-11-10T00:00:00Z" }, checkpoints: [cp("2026-11-09T00:00:00Z")] };
  const during = Date.parse("2026-11-09T12:00:00Z");
  assert.throws(() => closingCheckpoint(kept, false, during), /not closed/);
  kept.state = "closed";
  assert.throws(() => closingCheckpoint(kept, false), /from the close/);
  kept.checkpoints.push(cp("2026-11-10T00:00:05Z", 12));
  assert.deepEqual(closingCheckpoint(kept, false), { document: kept.checkpoints[1].document, treeSize: 12, takenAt: AT, closedEarly: false });
  assert.throws(() => closingCheckpoint({ ...kept, state: "cancelled" }, false), /cancelled/);
  // Over once its period is, whatever state the community still gives; never without a head from then.
  const after = Date.parse("2026-11-10T01:00:00Z");
  for (const state of ["voting", undefined]) {
    assert.equal(closingCheckpoint({ ...kept, state }, false, after).treeSize, 12);
    assert.throws(() => closingCheckpoint({ ...kept, state }, false, during), /not closed/);
    assert.throws(() => closingCheckpoint({ ...kept, state, checkpoints: kept.checkpoints.slice(0, 1) }, false, after), /from the close.*ask the community/);
    assert.throws(() => closingCheckpoint({ ...kept, state, manifest: {} }, false, after), /not closed/);
  }
  // A tombstone has no state or manifest: its newest head.
  const stone = [cp("2026-11-09T00:00:00Z", 3), cp("2026-11-10T00:00:05Z", 4)];
  assert.deepEqual(closingCheckpoint({ checkpoints: stone }, true), { document: stone[1].document, treeSize: 4, takenAt: AT, closedEarly: false, untold: true });
  assert.throws(() => closingCheckpoint({ checkpoints: [] }, true), /not kept a head/);
});

test("vti_vot_053: a head's size and date are the signed document's, and the community's copy says the same", () => {
  const closed = (checkpoint) => ({ state: "closed", manifest: { votingClosesAt: "2026-11-10T00:00:00Z" }, checkpoints: [checkpoint] });
  const signedAt = "2026-11-10T00:00:05Z";
  assert.equal(closingCheckpoint(closed(cp(signedAt)), false).treeSize, 9);
  for (const [why, checkpoint] of Object.entries({
    "another date beside it": cp("2026-11-09T00:00:00Z", 9, { issuedAt: signedAt }),
    "another size beside it": cp(signedAt, 9, { treeSize: 12 }),
    "another root beside it": cp(signedAt, 9, { rootHash: "zOther" }),
    "no date": cp(undefined),
    "a date that is none": cp("soon"),
    "a size in words": cp(signedAt, "9 entries. Counted for Ana"),
    "a negative size": cp(signedAt, -1),
    "half an entry": cp(signedAt, 1.5),
    "no signed head": { head: cp(signedAt).head, document: {} },
  })) {
    assert.throws(() => closingCheckpoint(closed(checkpoint), false), /not the one the ballot box signed/, why);
    assert.throws(() => closingCheckpoint({ checkpoints: [checkpoint] }, true), /not the one the ballot box signed/, why);
  }
});

test("vti_vot_053: an election closed early is checked against its newest head, and only where its manifest allows that", () => {
  const early = { state: "closed", manifest: { votingClosesAt: "2026-11-10T00:00:00Z", allowEarlyClose: true }, checkpoints: [cp("2026-11-09T00:00:00Z")] };
  const during = Date.parse("2026-11-09T12:00:00Z");
  for (const state of ["closed", "tallied"]) {
    const got = closingCheckpoint({ ...early, state }, false, during);
    assert.equal(got.closedEarly, true);
    assert.equal(got.takenAt, Date.parse("2026-11-09T00:00:00Z"));
  }
  assert.throws(() => closingCheckpoint({ ...early, state: "voting" }, false, during), /not closed/);
  assert.throws(() => closingCheckpoint({ ...early, state: "voting" }, false, AT), /from the close/);
  assert.throws(() => closingCheckpoint({ ...early, manifest: { ...early.manifest, allowEarlyClose: false } }, false, AT), /from the close/);
  assert.equal(closingCheckpoint({ ...early, checkpoints: [cp("2026-11-10T00:00:05Z")] }, false).closedEarly, false);
});

test("vti_vot_053: a deleted board's head is held to the closing time the VTA gives for the ticket", () => {
  const stone = (at) => ({ checkpoints: [cp(at)] });
  const votingClosesAt = "2026-11-10T00:00:00Z";
  const [before, after] = ["2026-11-09T00:00:00Z", "2026-11-10T00:00:05Z"];
  const got = (at, ticket) => {
    const { closedEarly, untold } = closingCheckpoint(stone(at), true, AT, ticket);
    return { closedEarly, untold };
  };
  assert.deepEqual(got(after, { votingClosesAt }), { closedEarly: false, untold: undefined });
  assert.deepEqual(got(before, { votingClosesAt, allowEarlyClose: true }), { closedEarly: true, untold: undefined });
  assert.throws(() => got(before, { votingClosesAt, allowEarlyClose: false }), /from the close/);
  // Not settled: no closing time, or no word on an early close.
  assert.deepEqual(got(after, {}), { closedEarly: false, untold: true });
  assert.deepEqual(got(before, { votingClosesAt }), { closedEarly: false, untold: true });
});

test("what the VTA says beside its checked receipts, and nothing from one that says none of it", () => {
  const none = { unchecked: [], final: false };
  for (const kept of [{}, { ext: {} }, { ext: { "org.example": { unchecked: [{}] } } }, { ext: { "org.openvtc.elections": { manifestDigest: 7, unchecked: "x", allowEarlyClose: "yes" } } }]) {
    assert.deepEqual(receiptsExtOf(kept), none);
  }
  const of = (leafIndex) => ({ payload: { leafIndex } });
  const said = { manifestDigest: "zD", votingClosesAt: "2026-11-10T00:00:00Z", allowEarlyClose: false };
  const got = (documentReadAt) => receiptsExtOf({ ext: { "org.openvtc.elections": { ...said, documentReadAt, unchecked: [of(4), null] } } });
  assert.deepEqual(got("2026-11-10T00:00:00Z"), { ...said, unchecked: [of(4)], final: true });
  assert.equal(got("2026-11-09T23:59:59Z").final, false);
  assert.equal(got(undefined).final, false);
  assert.deepEqual([of(4), of("x"), of(-1), {}].map(receiptLeaf), [4, null, null, null]);
});

test("vti_vot_053: every read, a tombstone read included, goes as voter/read 0.7", async () => {
  const sender = recordingSender({ document: {} });
  await pcsVoterRead(sender, { holder: WALLET, service: VTA }, TARGET, "tombstone", { electionId: "agm-2027" });
  await pcsVoterRead(sender, { holder: WALLET, service: VTA }, TARGET, "show", { electionId: "agm-2027" });
  assert.equal(sender.sent[0].envelope.type, "https://trusttasks.org/spec/vta/pcs/voter/read/0.7");
  assert.equal(sender.sent[0].envelope.payload.read, "tombstone");
  assert.equal(sender.sent[1].envelope.type, "https://trusttasks.org/spec/vta/pcs/voter/read/0.7");
  await assert.rejects(
    pcsVoterRead(sender, { holder: WALLET, service: VTA }, TARGET, "tombstone", {}, { membershipCredential: "h", memberOf: COMMUNITY }),
    /Only a show/,
  );
});

test("vti_vot_053: the receipts and the evidence go to the member's VTA, the receipt unchanged", async () => {
  const sender = recordingSender({ electionId: "agm-2027", ballotBox: BOX.did, receipts: [] });
  await pcsVoterReceiptsList(sender, { holder: WALLET, service: VTA }, TARGET, "agm-2027");
  assert.equal(sender.sent[0].envelope.type, "https://trusttasks.org/spec/vta/pcs/voter/receipts/list/0.1");
  assert.deepEqual(sender.sent[0].envelope.payload, { contextId: TARGET.contextId, community: COMMUNITY, electionId: "agm-2027" });
  const r = { type: "receipt", payload: { leafIndex: 3 } };
  const inclusion = { leafIndex: 3, treeSize: 9, entryHash: "zE", path: ["zP"] };
  await pcsVoterReceipt(sender, { holder: WALLET, service: VTA }, TARGET, "agm-2027", r, { checkpoint: { at: 1 }, inclusion });
  assert.deepEqual(sender.sent[1].envelope.payload.receipt, r);
  assert.deepEqual(sender.sent[1].envelope.payload.checkpoint, { at: 1 });
  assert.deepEqual(sender.sent[1].envelope.payload.inclusion, inclusion);
});

const kept = { payload: { electionId: "agm-2027", leafIndex: 3, entryHash: "zEntry", receiptToken: "zToken" } };

test("vti_vot_053: the inclusion proof is asked of the ballot box, unsigned, with the receipt's token", async () => {
  const seen = [];
  const fetch = async (url, init) => {
    seen.push({ url, init });
    const req = JSON.parse(init.body);
    const reply = {
      id: crypto.randomUUID(),
      type: "https://trusttasks.org/spec/voting/board/inclusion/0.1#response",
      issuer: BOX.did,
      threadId: req.id,
      issuedAt: new Date().toISOString(),
      payload: { leafIndex: 3, treeSize: 9, entryHash: "zEntry", path: ["zA", "zB"] },
    };
    await signTrustTask({ envelope: reply, signing: BOX, proofPurpose: "assertionMethod" });
    return new Response(JSON.stringify(reply), { status: 200, headers: { "content-type": "application/json" } });
  };
  const got = await fetchInclusion(kept, COMMUNITY, 9, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch });
  assert.deepEqual(got, { leafIndex: 3, treeSize: 9, entryHash: "zEntry", path: ["zA", "zB"] });
  const req = JSON.parse(seen[0].init.body);
  assert.equal(seen[0].url, ENDPOINT);
  assert.equal(seen[0].init.credentials, "omit");
  assert.equal(req.issuer, undefined, "nothing names the member");
  assert.equal(req.proof, undefined);
  assert.deepEqual(req.payload, { community: COMMUNITY, electionId: "agm-2027", leafIndex: 3, treeSize: 9, receiptToken: "zToken" });
});

test("vti_vot_053: a head too small to hold the cast is not asked about; a refusal or a stray answer is an error", async () => {
  let asked = 0;
  const never = async () => {
    asked++;
    throw new Error("asked");
  };
  assert.deepEqual(await fetchInclusion(kept, COMMUNITY, 3, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: never }), {
    leafIndex: 3,
    treeSize: 3,
    entryHash: "zEntry",
    path: [],
  });
  assert.equal(asked, 0);
  const err = { type: "https://trusttasks.org/spec/trust-task-error/0.1", payload: { code: "voting/board/inclusion:electionUnknown" } };
  await assert.rejects(fetchInclusion(kept, COMMUNITY, 9, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(404, err) }), /would not show/);
  await assert.rejects(
    fetchInclusion(kept, COMMUNITY, 9, { ballotBox: BOX.did, endpoint: ENDPOINT, fetch: answering(200, { threadId: "other", payload: {} }) }),
    /another request/,
  );
});

// ── An answer is of the election asked for, under its own digest ─────────────

const DIGESTED = {
  "electionId": "agm-2027",
  "community": "did:webvh:QmHost:acme.example",
  "title": "Élection 2027 €",
  "binding": false,
  "textReleaseThreshold": 10,
  "questions": [
    {
      "key": "chair",
      "type": "choice",
      "text": "Chair",
      "options": [
        {
          "key": "ana",
          "label": "Ana"
        },
        {
          "key": "bo",
          "label": "Bo"
        }
      ],
      "minSelections": 1,
      "maxSelections": 1
    }
  ]
};
/** Worked out apart from this code: SHA-256 of the RFC 8785 form, `12 20` before it, in base58btc. */
const DIGESTED_AS = "zQmcy244SnqrPeUKyFcJnSTHzg2E7XxNqF9PRSpLsM1ukcg";

test("vti_vot_012: a manifest's digest is worked out from the whole of it", async () => {
  assert.equal(await wholeManifestDigestOf(DIGESTED), DIGESTED_AS);
  const swapped = structuredClone(DIGESTED);
  const [a, b] = swapped.questions[0].options;
  [a.label, b.label] = [b.label, a.label];
  assert.notEqual(await wholeManifestDigestOf(swapped), DIGESTED_AS);
});

test("vti_vot_012: an answer is taken only of the election asked for, and under its manifest's digest", async () => {
  const asked = { community: DIGESTED.community, electionId: DIGESTED.electionId };
  const shown = { manifest: DIGESTED, manifestDigest: DIGESTED_AS, disclosure: {} };
  await requireElectionShown(shown, asked);
  const refused = [
    [{ ...shown, manifest: { ...DIGESTED, title: "Another" } }, asked],
    [{ ...shown, manifestDigest: undefined }, asked],
    [{ manifestDigest: DIGESTED_AS }, asked],
    [shown, { ...asked, electionId: "agm-2026" }],
    [shown, { ...asked, community: "did:webvh:QmElse:else.example" }],
  ];
  for (const [answer, of] of refused) {
    await assert.rejects(requireElectionShown(answer, of), (e) => e instanceof ElectionInvalidError && e.code === "electionInvalid");
  }
});

/** An election answered as a VTI-Fig community answers it: the disclosure is
 *  made of the manifest and the ballot box's entry (`elections/ops.rs`). */
async function answered(over = {}, { operator = "Ballots Ltd", same = false, kind, name } = {}) {
  const m = { ...manifest, revote: "replace", board: { visibility: "public", auditors: ["did:web:audit.example"] }, roll: { rule: "members" }, ...over };
  return {
    manifest: m,
    manifestDigest: await wholeManifestDigestOf(m),
    disclosure: {
      ballotBox: m.ballotBox,
      ballotBoxOperator: operator,
      sameOperator: same,
      boardVisibility: m.board.visibility,
      auditors: m.board.auditors,
      revote: m.revote,
      coercionResistance: false,
      ...(m.trustees ? { trustees: structuredClone(m.trustees) } : {}),
      ...(kind ? { rollCredential: { memberOf: m.roll.memberOf, memberOfKind: kind, presenterDisclosed: true, ...(name ? { memberOfName: name } : {}) } } : {}),
    },
  };
}
const put = (memberOf) => ({ roll: { rule: "credential", memberOf } });
const ASKED = { community: COMMUNITY, electionId: "agm-2027" };

test("vti_vot_090: a community's own answers are taken, whatever the election's terms", async () => {
  const honest = {
    plain: await answered(),
    "a private board, one vote each": await answered({ revote: "reject", board: { visibility: "private", auditors: [] } }),
    trustees: await answered({ secrecy: "secret", trustees: { threshold: 2, members: ["did:key:zA", "did:key:zB", "did:key:zC"] } }),
    "a ballot box no longer trusted": await answered({}, { operator: "unknown", same: true }),
    "a group": await answered(put(PARTY), { kind: "communityGroup", name: "Engineering" }),
    "a group whose name is not told": await answered(put(PARTY), { kind: "communityGroup" }),
    "a member party": await answered(put(PARTY), { kind: "memberParty" }),
    "the community itself": await answered(put(COMMUNITY), { kind: "thisCommunity" }),
    "a party it does not describe": await answered(put(PARTY)),
  };
  for (const [what, shown] of Object.entries(honest)) await assert.doesNotReject(requireElectionShown(shown, ASKED), what);
});

test("vti_vot_090: a disclosure that contradicts the manifest is refused", async () => {
  const plain = await answered();
  const party = await answered(put(PARTY), { kind: "memberParty" });
  const own = await answered(put(COMMUNITY), { kind: "thisCommunity" });
  const says = (shown, over) => ({ ...shown, disclosure: { ...shown.disclosure, ...over } });
  const rc = (memberOf, memberOfKind) => ({ rollCredential: { memberOf, memberOfKind, presenterDisclosed: true } });
  const refused = {
    "another ballot box": says(plain, { ballotBox: "did:key:zElse" }),
    "a vote that cannot be changed": says(plain, { revote: "reject" }),
    "a private board": says(plain, { boardVisibility: "private" }),
    "other auditors": says(plain, { auditors: [] }),
    "trustees the manifest has not": says(plain, { trustees: { threshold: 2 } }),
    "a party where the roll names none": says(plain, rc(PARTY, "memberParty")),
    "another party": says(party, rc("did:webvh:QmElse:else.example", "memberParty")),
    "a party called this community": says(party, rc(PARTY, "thisCommunity")),
    "this community called a party": says(own, rc(COMMUNITY, "memberParty")),
    "no disclosure": { ...plain, disclosure: undefined },
  };
  for (const [what, shown] of Object.entries(refused)) await assert.rejects(requireElectionShown(shown, ASKED), ElectionInvalidError, what);
});

test("a manifest that names a party by what no DID can be is refused", () => {
  const roll = { rule: "credential", memberOf: PARTY };
  const m = { ...manifest, roll, trustees: { dids: ["did:web:t1.example", "did:web:t2.example"], threshold: 2 }, board: { visibility: "public", auditors: ["did:web:audit.example"] } };
  requireDisclosureAgrees({ manifest: m, disclosure: {} });
  for (const bad of [`${PARTY} shows nothing to anybody`, `${PARTY}”`, `did:web:a\u202Eb`, `did:web:${"a".repeat(20_000)}`, 7]) {
    for (const over of [
      { community: bad },
      { ballotBox: bad },
      { roll: { ...roll, memberOf: bad } },
      { trustees: { ...m.trustees, dids: [m.trustees.dids[0], bad] } },
      { board: { ...m.board, auditors: [bad] } },
    ]) {
      assert.throws(
        () => requireDisclosureAgrees({ manifest: { ...m, ...over }, disclosure: {} }),
        (e) => e instanceof ElectionInvalidError && /not a DID/.test(e.message),
        `${Object.keys(over)}: ${String(bad).slice(0, 60)}`,
      );
    }
  }
});
