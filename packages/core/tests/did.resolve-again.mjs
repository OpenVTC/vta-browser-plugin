// A signer that changed its keys since its DID document was resolved: the
// wallet resolves the DID once more before it refuses a key it does not know.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createResolveAgain,
  resolveDidDocumentAgain,
  RESOLVE_AGAIN_INTERVAL_MS,
  setDnsResolver,
  setRemoteDidResolver,
} from "../dist/did/index.js";
import { generateSigningIdentity, signTrustTask, verifyTrustTaskProof } from "../dist/index.js";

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
  const calls = { resolved: 0, forgotten: 0 };
  let time = 0;
  const again = createResolveAgain({
    resolve: async () => {
      const answer = answers[Math.min(calls.resolved++, answers.length - 1)];
      if (answer instanceof Error) throw answer;
      return answer;
    },
    forget: () => calls.forgotten++,
    now: () => time,
  });
  return { again, calls, wait: (ms) => (time += ms) };
}

test("one fetch per DID and interval, shared by all who ask", async () => {
  const doc = documentOf([newKey]);
  const c = counted([{ didDocument: doc }]);
  assert.deepEqual(await Promise.all([c.again(SIGNER), c.again(SIGNER)]), [doc, doc]);
  c.wait(RESOLVE_AGAIN_INTERVAL_MS - 1);
  assert.equal(await c.again(SIGNER), doc);
  assert.deepEqual(c.calls, { resolved: 1, forgotten: 1 });
  await c.again("did:webvh:QmOther:other.example.org");
  assert.equal(c.calls.resolved, 2);
  c.wait(1);
  await c.again(SIGNER);
  assert.equal(c.calls.resolved, 3);
});

test("a failed fetch keeps the document the wallet has, and counts against the limit", async () => {
  for (const answer of [new Error("offline"), { didResolutionMetadata: { error: "notFound" } }, { didDocument: null }]) {
    const c = counted([answer]);
    assert.equal(await c.again(SIGNER), undefined);
    assert.equal(await c.again(SIGNER), undefined);
    assert.deepEqual(c.calls, { resolved: 1, forgotten: 0 });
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
