// A holder record's seed must be the key of the DID it names. Every agent's
// holder on a device is sealed under one passkey key with no record binding,
// so a wrapped secret copied between records decrypts cleanly; loading must
// refuse it rather than sign as one DID with another's key.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { multibase } from "@openvtc/vti-didcomm-js";

import {
  InMemoryKVStore,
  assertSeedIsDid,
  installVtaMintedHolder,
  loadHolderStrict,
} from "../dist/index.js";

function minted() {
  const edSeed = ed25519.utils.randomSecretKey();
  const mb = multibase.encodeMultikey(multibase.MULTICODEC.ED25519_PUB, ed25519.getPublicKey(edSeed));
  const did = `did:key:${mb}`;
  return { did, signingKid: `${did}#${mb}`, keyAgreementKid: `${did}#x`, edSeed };
}

test("a seed that derives the DID loads", async () => {
  const store = new InMemoryKVStore();
  const h = minted();
  await installVtaMintedHolder(store, { ...h, vtaDid: "did:web:a" });
  const loaded = await loadHolderStrict(store, { vtaDid: "did:web:a" });
  assert.equal(loaded.signing.did, h.did);
});

test("a ciphertext swapped in from another agent's record is refused", async () => {
  const store = new InMemoryKVStore();
  await installVtaMintedHolder(store, { ...minted(), vtaDid: "did:web:a" });
  await installVtaMintedHolder(store, { ...minted(), vtaDid: "did:web:b" });
  const keys = await store.keys();
  const [ka, kb] = [keys.find((k) => k.endsWith("did:web:a")), keys.find((k) => k.endsWith("did:web:b"))];
  const a = await store.get(ka);
  const b = await store.get(kb);
  await store.put(ka, { ...a, wrappedSecret: b.wrappedSecret });
  await assert.rejects(() => loadHolderStrict(store, { vtaDid: "did:web:a" }), /different DID/);
});

test("assertSeedIsDid names the mismatch", () => {
  const h = minted();
  assertSeedIsDid(h.edSeed, h.did);
  assert.throws(() => assertSeedIsDid(minted().edSeed, h.did), /different DID/);
});
