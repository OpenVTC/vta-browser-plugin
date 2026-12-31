// A signer that changed its keys since its DID document was resolved: the
// wallet resolves the DID once more before it refuses a key it does not know.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createResolveAgain,
  newerLocalDocument,
  resolveDidDocumentAgain,
  resolveDidDocumentPreferRemote,
  RESOLVE_AGAIN_INTERVAL_MS,
  RESOLVE_AGAIN_MAX_DIDS,
  setDnsResolver,
  setRemoteDidResolver,
} from "../dist/did/index.js";
import { generateSigningIdentity, signTrustTask, verifyTrustTaskProof } from "../dist/index.js";
import { resolve as libraryResolve } from "@openvtc/vti-didcomm-js";
import { webvhHost } from "./fixtures/webvh-host.mjs";

const SIGNER = "did:webvh:QmSCID:agent.example.org";

/** Key `fragment` of the signer, and the entry its document holds for it. */
function keyOf(fragment) {
  const key = generateSigningIdentity();
  const kid = `${SIGNER}#${fragment}`;
  const publicKeyMultibase = key.did.slice("did:key:".length);
  return {
    signing: { ...key, did: SIGNER, kid },
    method: { id: kid, type: "Multikey", controller: SIGNER, publicKeyMultibase },
  };
}
const documentOf = (keys, over = {}) => ({
  id: SIGNER,
  verificationMethod: keys.map((k) => k.method),
  authentication: keys.map((k) => k.method.id),
  ...over,
});

async function signed(...keys) {
  const envelope = {
    id: "urn:uuid:1",
    type: "https://trusttasks.org/spec/task-consent/request/0.1",
    issuer: SIGNER,
    recipient: "did:key:zHolder",
    issuedAt: "2026-12-31T10:00:00Z",
    payload: { hello: "world" },
  };
  const proofs = [];
  for (const { signing } of keys) {
    const one = structuredClone(envelope);
    await signTrustTask({ envelope: one, signing, proofPurpose: "authentication" });
    proofs.push(one.proof);
  }
  return { ...envelope, proof: proofs.length === 1 ? proofs[0] : proofs };
}

async function verify(envelope, kept, newer) {
  const again = [];
  const v = await verifyTrustTaskProof(envelope, {
    expectedProofPurpose: "authentication",
    resolveDid: async () => kept,
    resolveDidAgain: async (did) => (again.push(did), newer),
  });
  return { ...v, again };
}

const [oldKey, newKey] = [keyOf("key-1"), keyOf("key-2")];

test("a proof by a key only the newer document lists is accepted", async () => {
  const v = await verify(await signed(newKey), documentOf([oldKey]), documentOf([newKey]));
  assert.equal(v.verified, true, v.reason);
  assert.deepEqual(v.again, [SIGNER]);
});

test("a known key is not asked for again, and neither is a bad signature", async () => {
  const good = await signed(oldKey);
  assert.deepEqual((await verify(good, documentOf([oldKey]), undefined)).again, []);
  const v = await verify({ ...good, payload: {} }, documentOf([oldKey]), undefined);
  assert.equal(v.verified, false);
  assert.deepEqual(v.again, []);
});

test("a key that neither document lists is refused", async () => {
  for (const newer of [undefined, documentOf([oldKey])]) {
    const v = await verify(await signed(newKey), documentOf([oldKey]), newer);
    assert.equal(v.verified, false);
    assert.match(v.reason, /not listed under authentication/);
  }
});

test("every proof is held to the newer document, also one whose key it no longer lists", async () => {
  const both = await signed(oldKey, newKey);
  assert.equal((await verify(both, documentOf([oldKey]), documentOf([oldKey, newKey]))).verified, true);
  const v = await verify(both, documentOf([oldKey]), documentOf([newKey]));
  assert.equal(v.verified, false);
  assert.match(v.reason, /key-1 is not listed/);
});

function counted(answers) {
  const calls = { resolved: 0 };
  let time = 0;
  const resolver = createResolveAgain({
    resolve: async () => {
      const answer = answers[Math.min(calls.resolved++, answers.length - 1)];
      if (answer instanceof Error) throw answer;
      return answer;
    },
    now: () => time,
  });
  return { ...resolver, calls, wait: (ms) => (time += ms) };
}

test("one fetch per DID and interval, shared by all who ask", async () => {
  const doc = documentOf([newKey]);
  const c = counted([{ didDocument: doc }]);
  assert.deepEqual(await Promise.all([c.again(SIGNER), c.again(SIGNER)]), [doc, doc]);
  c.wait(RESOLVE_AGAIN_INTERVAL_MS - 1);
  assert.equal(await c.again(SIGNER), doc);
  assert.equal(c.calls.resolved, 1);
  await c.again("did:webvh:QmOther:other.example.org");
  assert.equal(c.calls.resolved, 2);
  c.wait(1);
  await c.again(SIGNER);
  assert.equal(c.calls.resolved, 3);
});

test("many DIDs do not buy a second fetch of one: with no place left, nothing is fetched", async () => {
  const c = counted([{ didDocument: documentOf([newKey]) }]);
  await c.again(SIGNER);
  for (let i = 1; i < RESOLVE_AGAIN_MAX_DIDS; i++) await c.again(`did:webvh:Qm${i}:a.example.org`);
  assert.equal(c.calls.resolved, RESOLVE_AGAIN_MAX_DIDS);
  assert.equal(await c.again("did:webvh:QmLast:a.example.org"), undefined);
  assert.ok(await c.again(SIGNER));
  assert.equal(c.calls.resolved, RESOLVE_AGAIN_MAX_DIDS);
  c.wait(RESOLVE_AGAIN_INTERVAL_MS);
  assert.ok(await c.again("did:webvh:QmLast:a.example.org"));
});

test("the newer document stays known when later fetches fail, for as long as a cache would keep it", async () => {
  const doc = documentOf([newKey]);
  const c = counted([{ didDocument: doc }, new Error("offline")]);
  assert.equal(c.known(SIGNER), undefined);
  await c.again(SIGNER);
  c.wait(RESOLVE_AGAIN_INTERVAL_MS);
  assert.equal(await c.again(SIGNER), undefined);
  assert.equal(c.calls.resolved, 2);
  assert.equal(c.known(SIGNER), doc);
  c.wait(5 * 60_000);
  assert.equal(c.known(SIGNER), undefined);
});

test("a slow fetch does not replace the answer of one started after it", async () => {
  const [older, newer] = [documentOf([oldKey]), documentOf([newKey])];
  const pending = [];
  const forgotten = [];
  let time = 0;
  const { again, known } = createResolveAgain({
    resolve: () => new Promise((resolve) => pending.push(resolve)),
    forget: (did) => forgotten.push(did),
    now: () => time,
  });
  const first = again(SIGNER);
  time += RESOLVE_AGAIN_INTERVAL_MS;
  const second = again(SIGNER);
  pending[1]({ didDocument: newer });
  assert.equal(await second, newer);
  pending[0]({ didDocument: older });
  await first;
  assert.equal(known(SIGNER), newer);
  assert.deepEqual(forgotten, [SIGNER]);
});

test("a fetch that gives no document counts against the limit", async () => {
  for (const answer of [new Error("offline"), { didResolutionMetadata: { error: "notFound" } }, { didDocument: null }]) {
    const c = counted([answer]);
    assert.equal(await c.again(SIGNER), undefined);
    assert.equal(await c.again(SIGNER), undefined);
    assert.equal(c.calls.resolved, 1);
    assert.equal(c.known(SIGNER), undefined);
  }
});

test("only a document the wallet keeps itself is fetched again", async (t) => {
  const real = globalThis.fetch;
  const fetched = [];
  globalThis.fetch = async (input) => {
    fetched.push(new URL(String(input?.url ?? input)).host);
    throw new Error("offline");
  };
  setDnsResolver(null);
  t.after(() => {
    globalThis.fetch = real;
    setDnsResolver(undefined);
    setRemoteDidResolver(null);
  });
  const agent = "did:webvh:QmAgent:vta.example.org";
  setRemoteDidResolver(async () => assert.fail("the VTA is not asked"), { localOnly: () => [agent] });
  for (const did of [SIGNER, "did:key:z6Mk", "did:scid:vh:1:QmX?src=a.example.org", "did:webvh:QmX:localhost"]) {
    assert.equal(await resolveDidDocumentAgain(did), undefined);
  }
  assert.deepEqual(fetched, []);
  // The agent's own DID is resolved here, never by the agent.
  assert.equal(await resolveDidDocumentAgain(agent), undefined);
  assert.deepEqual([...new Set(fetched)], ["vta.example.org"]);
});

test("an agent changes its key: one fetch, and the newer document is used from then on", async (t) => {
  const real = globalThis.fetch;
  setDnsResolver(null);
  t.after(() => {
    globalThis.fetch = real;
    setDnsResolver(undefined);
  });
  const keys = [generateSigningIdentity(), generateSigningIdentity()];
  const stateOf = (did, n) => ({
    id: did,
    verificationMethod: [
      { id: `${did}#key-${n}`, type: "Multikey", controller: did, publicKeyMultibase: keys[n].did.slice("did:key:".length) },
    ],
    authentication: [`${did}#key-${n}`],
  });
  const host = webvhHost((did) => stateOf(did, 0));
  globalThis.fetch = host.fetch;
  const reply = async (n) => {
    const envelope = { id: `urn:uuid:${n}`, type: "https://trusttasks.org/spec/x/0.1", issuer: host.did, payload: {} };
    await signTrustTask({
      envelope,
      signing: { ...keys[n], did: host.did, kid: `${host.did}#key-${n}` },
      proofPurpose: "authentication",
    });
    return (await verifyTrustTaskProof(envelope)).verified;
  };

  assert.equal(await reply(0), true);
  assert.equal(host.fetches, 1);
  host.update(stateOf(host.did, 1));
  assert.equal(await reply(1), true);
  assert.equal(host.fetches, 2);

  // The host is down now. The newer document is still there, for proofs and
  // for any other resolution, and the key taken out of it is refused.
  host.mode = "down";
  assert.equal(await reply(1), true);
  assert.deepEqual((await resolveDidDocumentPreferRemote(host.did)).authentication, [`${host.did}#key-1`]);
  assert.equal(await reply(0), false);
  assert.equal(host.fetches, 2);
});

test("the older document does not come back when the newer one has made room for others", async (t) => {
  const real = { fetch: globalThis.fetch, now: Date.now };
  setDnsResolver(null);
  t.after(() => {
    globalThis.fetch = real.fetch;
    Date.now = real.now;
    setDnsResolver(undefined);
  });
  const stateOf = (did, n) => ({ id: did, service: [{ id: `${did}#s${n}`, type: "X", serviceEndpoint: "https://a.example" }] });
  const host = webvhHost((did) => stateOf(did, 0), "moving.example.org");
  globalThis.fetch = host.fetch;
  const serviceOf = (doc) => doc.service.map((s) => s.id).find((id) => /#s[01]$/.test(id));

  // Kept by the library, asked directly and through the wallet.
  assert.equal(serviceOf((await libraryResolve(host.did)).didDocument), `${host.did}#s0`);
  host.update(stateOf(host.did, 1));
  assert.equal(serviceOf(await resolveDidDocumentAgain(host.did)), `${host.did}#s1`);
  assert.equal(serviceOf((await libraryResolve(host.did)).didDocument), `${host.did}#s1`);

  Date.now = () => real.now() + RESOLVE_AGAIN_INTERVAL_MS;
  for (let i = 0; i < RESOLVE_AGAIN_MAX_DIDS; i++) await resolveDidDocumentAgain(`did:webvh:Qm${i}:b.example.org`);
  assert.equal(newerLocalDocument(host.did), undefined, "it has made room");
  assert.equal(serviceOf(await resolveDidDocumentPreferRemote(host.did)), `${host.did}#s1`);
});
