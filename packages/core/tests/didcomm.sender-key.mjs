// The key a DIDComm message names as its sender's (`skid`): read from the
// sender's DID document, which is resolved once more before a key it does not
// list is refused.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  resolveDidDocumentAgain,
  resolveLocalDidDocumentAgain,
  setDnsResolver,
  setRemoteDidResolver,
} from "../dist/did/index.js";
import {
  resolveDidDocument,
  resolveKeyAgreement,
  resolveSenderKey,
  setLocalDidGuard,
  setLocalResolveAgain,
} from "../dist/didcomm/index.js";
import { generateSigningIdentity } from "../dist/index.js";

// Resolves without a network; which method it is makes no difference here.
const SENDER = generateSigningIdentity().did;
const NEW = `${SENDER}#key-2`;

async function setup(t, again) {
  const asked = [];
  setLocalResolveAgain(async (did) => (asked.push(did), again?.(did)));
  t.after(() => {
    setLocalResolveAgain(null);
    setLocalDidGuard(null);
  });
  const kept = await resolveDidDocument(SENDER);
  const { keyAgreementKid, keyAgreementPublicJwk } = await resolveKeyAgreement(SENDER);
  const absolute = (id) => (id.startsWith("#") ? SENDER + id : id);
  const entry = [...kept.verificationMethod, ...kept.keyAgreement].find(
    (m) => typeof m === "object" && absolute(m.id) === keyAgreementKid,
  );
  /** The sender's document after its key agreement key got another id. */
  const newer = { id: SENDER, verificationMethod: [{ ...entry, id: NEW }], keyAgreement: [NEW] };
  return { asked, newer, kid: keyAgreementKid, publicJwk: keyAgreementPublicJwk };
}

test("a key the document lists is returned without asking again", async (t) => {
  const { asked, kid, publicJwk } = await setup(t);
  assert.deepEqual(await resolveSenderKey(SENDER, kid), { kid, publicJwk });
  assert.deepEqual(asked, []);
});

test("a key only the newer document lists is found there", async (t) => {
  let newer;
  const s = await setup(t, () => newer);
  newer = s.newer;
  assert.deepEqual(await resolveSenderKey(SENDER, NEW), { kid: NEW, publicJwk: s.publicJwk });
  assert.deepEqual(s.asked, [SENDER]);
});

test("a key that no document lists for key agreement is refused", async (t) => {
  let newer;
  const s = await setup(t, () => newer);
  await assert.rejects(resolveSenderKey(SENDER, NEW));
  newer = { ...s.newer, keyAgreement: [], authentication: [NEW] };
  await assert.rejects(resolveSenderKey(SENDER, NEW));
  assert.equal(s.asked.length, 2);
});

test("a sender whose host is refused is not resolved, nor asked for again", async (t) => {
  const s = await setup(t);
  setLocalDidGuard(async () => {
    throw new Error("refused");
  });
  await assert.rejects(resolveSenderKey(SENDER, NEW), /refused/);
  assert.deepEqual(s.asked, []);
});

test("without a registered resolver an unknown key is refused as before", async () => {
  await assert.rejects(resolveSenderKey(SENDER, NEW));
});

test("proofs and messages share one fetch per DID", async (t) => {
  const real = globalThis.fetch;
  let fetches = 0;
  globalThis.fetch = async () => {
    fetches++;
    throw new Error("offline");
  };
  setDnsResolver(null);
  t.after(() => {
    globalThis.fetch = real;
    setDnsResolver(undefined);
    setRemoteDidResolver(null);
  });
  const did = "did:webvh:QmShared:agent.example.org";
  assert.equal(await resolveDidDocumentAgain(did), undefined);
  const once = fetches;
  assert.ok(once > 0);
  assert.equal(await resolveLocalDidDocumentAgain(did), undefined);
  assert.equal(fetches, once);
  // A sender's document is always resolved here, also where the VTA resolves
  // the signers of proofs.
  setRemoteDidResolver(async () => assert.fail("the VTA is not asked"));
  await resolveLocalDidDocumentAgain("did:webvh:QmOther:other.example.org");
  assert.ok(fetches > once);
});

test("the newer document is used by every resolution here, also after the host is guarded", async (t) => {
  const s = await setup(t);
  setLocalResolveAgain(async () => assert.fail("not asked"), (did) => (did === SENDER ? s.newer : undefined));
  assert.deepEqual(await resolveSenderKey(SENDER, NEW), { kid: NEW, publicJwk: s.publicJwk });
  assert.equal((await resolveKeyAgreement(SENDER)).keyAgreementKid, NEW);
  assert.equal(await resolveDidDocument(SENDER), s.newer);
  setLocalDidGuard(async () => {
    throw new Error("refused");
  });
  await assert.rejects(resolveDidDocument(SENDER), /refused/);
});
