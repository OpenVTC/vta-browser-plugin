// A deactivated DID has no document any more: what its last key signs after
// that is nobody's. An earlier version still resolves as of its time, so what
// was signed while the DID was in use stays readable.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  checkRemoteResolution,
  deriveSigningKeyId,
  isDidResolutionError,
  RemoteResolverUnavailableError,
  resolveDidDocumentAt,
  setDnsResolver,
  setRemoteDidResolver,
  verifyDid,
} from "../dist/did/index.js";
import { verifyRecordBody } from "../dist/rooms/index.js";
import { signingIdentityFromSecret } from "../dist/siop/index.js";
import { signTrustTask } from "../dist/trust-tasks/sign.js";
import { verifyTrustTaskProof } from "../dist/trust-tasks/verify.js";
import { resolveCommunityDocument } from "../dist/vtc/oob-sign-in.js";
import { webvhHost } from "./fixtures/webvh-host.mjs";

const AT = { roomId: "did:webvh:QmRoom:rooms.example", key: "k1", version: 3 };
const KEY = signingIdentityFromSecret(new Uint8Array(32).fill(7));

/** A DID created on 1 January and deactivated on 2 January, served by its host. */
function ended(t) {
  const host = webvhHost((did) => ({
    id: did,
    verificationMethod: [
      { id: `${did}#key-1`, type: "Multikey", controller: did, publicKeyMultibase: KEY.kid.split("#")[1] },
    ],
    assertionMethod: [`${did}#key-1`],
  }));
  const real = globalThis.fetch;
  globalThis.fetch = host.fetch;
  setDnsResolver(null);
  t.after(() => {
    globalThis.fetch = real;
    setDnsResolver(undefined);
    setRemoteDidResolver(null);
  });
  host.deactivate();
  return { did: host.did, signer: { ...KEY, did: host.did, kid: `${host.did}#key-1` }, endedAt: host.lastTime };
}

// What a VTA (0.117.0) answers `vta/dids/resolve/0.1` for such a DID, recorded:
// for a time before the deactivation (`before`), and for any later time or none
// (`current`). The task asks for a success with `deactivated: true` (rule 2).
const ANSWERS = JSON.parse(readFileSync(new URL("./fixtures/deactivated-webvh-answers.json", import.meta.url), "utf8"));

/** That DID, resolved by the user's agent. `metadata` changes its answers. */
function atAgent(t, metadata = {}) {
  setDnsResolver(null);
  t.after(() => {
    setDnsResolver(undefined);
    setRemoteDidResolver(null);
  });
  const { did, before, current } = ANSWERS;
  const endedAt = current.didDocumentMetadata.updated;
  setRemoteDidResolver(async (_did, { versionTime } = {}) => {
    const answer = versionTime !== undefined && Date.parse(versionTime) < Date.parse(endedAt) ? before : current;
    return { ...answer, didDocumentMetadata: { ...answer.didDocumentMetadata, ...metadata } };
  });
  return { did, endedAt, signer: { ...KEY, did, kid: `${did}#key-1` } };
}

async function signed(signer) {
  const doc = { ...AT, author: signer.did, body: "Hello" };
  await signTrustTask({ envelope: doc, signing: signer, proofPurpose: "assertionMethod" });
  return doc;
}
const bytes = (doc) => new TextEncoder().encode(JSON.stringify(doc));
const read = async (signer, bodyStoredAt) =>
  verifyRecordBody(bytes(await signed(signer)), AT, undefined, { bodyStoredAt, resolveDidAt: (d, at) => resolveDidDocumentAt(d, at) });

async function refusesProof(signer) {
  const proof = verifyTrustTaskProof(await signed(signer), { expectedProofPurpose: "assertionMethod" });
  assert.equal(await proof.then((r) => r.verified, () => false), false);
}

const BEFORE = "2026-01-01T12:00:00Z";
const AFTER = "2026-01-03T00:00:00Z";

test("a record stored while the author's DID was in use stays readable", async (t) => {
  const { signer, did } = ended(t);
  assert.equal((await read(signer, BEFORE)).author, did);
});

test("a record stored at or after the deactivation is refused", async (t) => {
  const { signer, endedAt } = ended(t);
  for (const at of [endedAt, AFTER]) await assert.rejects(read(signer, at), { kind: "signature" }, at);
});

test("where the user's agent resolves the DID, a record stored before the deactivation stays readable", async (t) => {
  const author = atAgent(t);
  assert.equal((await read(author.signer, BEFORE)).author, author.did);
});

test("where the user's agent resolves the DID, one stored at or after the deactivation is refused", async (t) => {
  const author = atAgent(t);
  for (const at of [author.endedAt, AFTER, "2999-01-01T00:00:00Z"]) {
    await assert.rejects(read(author.signer, at), { kind: "signature" }, at);
  }
});

test("a deactivated DID whose versions are not named is not resolved as of a time", async (t) => {
  const author = atAgent(t, { versionId: undefined });
  await assert.rejects(read(author.signer, BEFORE), { kind: "authorUnresolvable" });
});

test("a deactivated DID is not resolved as of a time when the version of now lacks the deactivation", async (t) => {
  const { did } = atAgent(t);
  const { before, current } = ANSWERS;
  const answers = [
    current,
    { ...before, didDocumentMetadata: { ...before.didDocumentMetadata, deactivated: false } },
  ];
  await assert.rejects(resolveDidDocumentAt(did, AFTER, { resolve: async () => answers.shift() }), /does not say so/);
  assert.equal(answers.length, 0);
});

test("nor when the agent that gave the version of then does not answer again", async (t) => {
  const { did } = atAgent(t);
  let asked = 0;
  setRemoteDidResolver(async () => {
    if (++asked > 1) throw new RemoteResolverUnavailableError("the session has ended");
    return ANSWERS.current;
  });
  await assert.rejects(resolveDidDocumentAt(did, AFTER), /did not answer again/);
  assert.equal(asked, 2);
});

test("a proof by a deactivated DID does not hold now", async (t) => {
  const { signer } = ended(t);
  await refusesProof(signer);
});

test("nor where the user's agent resolves the DID", async (t) => {
  const author = atAgent(t);
  await refusesProof(author.signer);
});

test("a deactivated DID gives no document to encrypt to", async (t) => {
  for (const resolvedBy of [ended, atAgent]) {
    const { did } = resolvedBy(t);
    assert.deepEqual(await resolveCommunityDocument(did), { ok: false, reason: "did-document-unverified" });
  }
});

test("a deactivated DID the user's agent resolves is shown as such, without a key to offer", async (t) => {
  const author = atAgent(t);
  const shown = await verifyDid(author.did);
  assert.equal(shown.resolved, false);
  assert.match(shown.error, /is deactivated/);
  const offered = await deriveSigningKeyId(author.did);
  assert.deepEqual(offered.candidates, []);
  assert.match(offered.error, /is deactivated/);
});

test("only `deactivated` left out or false means that a DID is in use", () => {
  const did = "did:webvh:QmScid:agent.example.org";
  const answer = (didDocumentMetadata) => ({ didDocument: { id: did }, didDocumentMetadata, didResolutionMetadata: {} });
  for (const metadata of [{}, { deactivated: false }]) {
    assert.doesNotThrow(() => checkRemoteResolution(did, answer(metadata)));
  }
  for (const deactivated of [true, "true", "false", 0, 1, null, {}]) {
    assert.throws(
      () => checkRemoteResolution(did, answer({ deactivated })),
      (e) => isDidResolutionError(e) && e.reason === "deactivated" && !e.retryable,
      JSON.stringify(deactivated),
    );
  }
});
