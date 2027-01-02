// Proof sets on Trust-Task replies (VTI-KEY-103, VTI-KEY-222).
//
// A VTA whose DID lists an ML-DSA `authentication` key signs each reply with
// an `eddsa-jcs-2022` proof by its operational key and an `mldsa*-jcs-2024`
// proof by that ML-DSA key (VTI PR #3508). The replies here were signed by
// VTI's `vta-signing` at that PR's head with the same `prepare_proof_set_for`
// / `finish_proof_set` the VTA uses (`fixtures/proof-sets/generate.rs`), so a
// suite, hash or multibase base that disagreed with the Rust side would fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { generateSigningIdentity } from "../dist/siop/index.js";
import { signTrustTask, verifyTrustTaskProof } from "../dist/trust-tasks/index.js";
import { base58btcDecode } from "../dist/trust-tasks/canonical.js";
import { verifyTrustTaskReply } from "../dist/vta/trust-task.js";
import { ML_DSA_65, effectiveCryptoPosture, isMlDsa, selectKey } from "../dist/did/index.js";
import { assertSignedByCommunity } from "../dist/vtc/index.js";

const F = JSON.parse(readFileSync(new URL("./fixtures/proof-sets/vti-3508-replies.json", import.meta.url), "utf8"));
const VTA = F.vtaDid;
const OTHER = F.otherDid;
const clone = (v) => structuredClone(v);

/** A resolver serving `docs` by DID; counts what it was asked for. */
function resolverOf(docs) {
  const asked = [];
  const resolveDid = async (did) => {
    asked.push(did);
    const doc = docs[did];
    if (!doc) throw new Error(`no document for ${did}`);
    return clone(doc);
  };
  return { resolveDid, asked };
}
const hybrid = () => resolverOf({ [VTA]: F.didDocuments.hybrid, [OTHER]: F.didDocuments.other });
const classical = () => resolverOf({ [VTA]: F.didDocuments.classical, [OTHER]: F.didDocuments.other });
const reply = (name) => clone(F.replies[name]);

/** The hybrid VTA's document declaring `posture`. A whole `pq` suite here: key
 *  roles, ML-DSA-65 under authentication, an ML-DSA attestation key, and no
 *  DIDComm or TSP service to need ML-KEM. `authentication` binds Ed25519 and
 *  ML-DSA-65 only, so a `pq` signer owes a proof under each. */
function declaring(posture) {
  const doc = clone(F.didDocuments.hybrid);
  doc.cryptoPosture = posture;
  doc.keyRoles = { operational: [`${VTA}#key-0`, `${VTA}#key-65`], attestation: [`${VTA}#key-0`, `${VTA}#key-44`] };
  doc.authentication = [`${VTA}#key-0`, `${VTA}#key-65`];
  doc.assertionMethod = [`${VTA}#key-0`, `${VTA}#key-44`];
  return doc;
}

test("a single eddsa-jcs-2022 proof still verifies, as an object", async () => {
  const doc = reply("single");
  assert.ok(!Array.isArray(doc.proof));
  const r = await verifyTrustTaskProof(doc, { expectedProofPurpose: "authentication", ...classical() });
  assert.equal(r.verified, true, r.reason);
  assert.equal(r.signer, VTA);
  await verifyTrustTaskReply(doc, VTA, classical());
});

test("an Ed25519 + ML-DSA-65 set made by vta-signing verifies, every member", async () => {
  const r = await verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, true, r.reason);
  assert.equal(r.signer, VTA);
  assert.deepEqual(r.proofs.map((p) => p.cryptosuite), ["eddsa-jcs-2022", "mldsa65-jcs-2024"]);
  await verifyTrustTaskReply(reply("ed25519MlDsa65"), VTA, hybrid());
});

test("every ML-DSA suite verifies in its own hash and base: 44 (SHA-256, u), 87 (SHA-512, z)", async () => {
  for (const [name, base] of [["ed25519MlDsa44", "u"], ["ed25519MlDsa87", "z"]]) {
    const doc = reply(name);
    assert.ok(doc.proof[1].proofValue.startsWith(base), name);
    await verifyTrustTaskReply(doc, VTA, hybrid());
  }
});

test("an ML-DSA key published as an RFC 9964 AKP JWK verifies", async () => {
  const doc = F.didDocuments.hybrid;
  const k = selectKey(doc, VTA, "authentication", { kid: `${VTA}#key-65-jwk` });
  assert.equal(k.crv, ML_DSA_65);
  assert.ok(isMlDsa(k.crv));
  await verifyTrustTaskReply(reply("ed25519MlDsa65Jwk"), VTA, hybrid());
});

test("one bad member refuses the whole set", async () => {
  // A flipped ML-DSA signature byte.
  const pq = reply("ed25519MlDsa65");
  const v = pq.proof[1].proofValue;
  pq.proof[1].proofValue = v.slice(0, 40) + (v[40] === "A" ? "B" : "A") + v.slice(41);
  let r = await verifyTrustTaskProof(pq, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, false);
  assert.match(r.reason, /proof 1: signature verification failed/);
  await assert.rejects(verifyTrustTaskReply(pq, VTA, hybrid()), /does not verify/);

  // A member whose config was edited after signing (its own input changes).
  const edited = reply("ed25519MlDsa65");
  edited.proof[0].created = "2026-12-25T00:00:01Z";
  r = await verifyTrustTaskProof(edited, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.match(r.reason, /proof 0: signature verification failed/);

  // The document changed under both.
  const body = reply("ed25519MlDsa65");
  body.payload.released = false;
  r = await verifyTrustTaskProof(body, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, false);

  // A suite this wallet does not implement is refused, not skipped.
  const unknown = reply("ed25519MlDsa65");
  unknown.proof.push({ ...unknown.proof[1], cryptosuite: "example-future-2030" });
  r = await verifyTrustTaskProof(unknown, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.match(r.reason, /proof 2: unsupported proof suite/);

  // A proof in the wrong base for its suite (mldsa65 is base64url `u`).
  const base = reply("ed25519MlDsa65");
  base.proof[1].proofValue = "z" + base.proof[1].proofValue.slice(1);
  r = await verifyTrustTaskProof(base, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.match(r.reason, /expected multibase 'u' for mldsa65-jcs-2024/);

  // A member naming a key of another suite's curve.
  const swapped = reply("ed25519MlDsa65");
  swapped.proof[1].verificationMethod = `${VTA}#key-44`;
  r = await verifyTrustTaskProof(swapped, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, false);
  assert.match(r.reason, /ML-DSA-44, not ML-DSA-65/);
});

test("a hybrid or unposed signer is held to the proofs it sent: one classical proof is accepted", async () => {
  // A hybrid VTA (posture undeclared, or declared hybrid) that sends one
  // Ed25519 proof — the VTC, the did-hosting server and a ballot box sign so.
  for (const doc of [F.didDocuments.hybrid, declaring("hybrid")]) {
    assert.notEqual(effectiveCryptoPosture(doc), "pq");
    const stripped = reply("ed25519MlDsa65");
    stripped.proof = stripped.proof[0];
    await verifyTrustTaskReply(stripped, VTA, resolverOf({ [VTA]: doc }));
    await verifyTrustTaskReply(reply("single"), VTA, resolverOf({ [VTA]: doc }));
  }
});

test("a pq signer's reply without its ML-DSA proof is refused (VTI-KEY-222)", async () => {
  const pq = declaring("pq");
  assert.equal(effectiveCryptoPosture(pq), "pq");
  const res = () => resolverOf({ [VTA]: pq });
  // The whole set verifies.
  await verifyTrustTaskReply(reply("ed25519MlDsa65"), VTA, res());
  // Stripped to the Ed25519 proof, as an object or a one-member array, or never
  // made: refused, though that proof alone is a valid signature.
  const stripped = reply("ed25519MlDsa65");
  stripped.proof = stripped.proof[0];
  await assert.rejects(verifyTrustTaskReply(stripped, VTA, res()), /VTI-KEY-222/);
  const asSet = reply("ed25519MlDsa65");
  asSet.proof = [asSet.proof[0]];
  await assert.rejects(verifyTrustTaskReply(asSet, VTA, res()), /no proof under it/);
  await assert.rejects(verifyTrustTaskReply(reply("single"), VTA, res()), /ML-DSA-65 authentication key/);
  // The ML-DSA proof alone is missing the Ed25519 algorithm the signer publishes.
  const pqOnly = reply("ed25519MlDsa65");
  pqOnly.proof = [pqOnly.proof[1]];
  await assert.rejects(verifyTrustTaskReply(pqOnly, VTA, res()), /Ed25519 authentication key/);
});

test("up to 64 listed keys of a pq signer are read, repeated ones included", async () => {
  const check = (change) => {
    const doc = declaring("pq");
    change(doc);
    return verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", ...resolverOf({ [VTA]: doc }) });
  };
  const again = (n, id) => (d) => d.authentication.push(...Array(n).fill(`${VTA}${id}`));
  const [short, long] = [declaring("pq").authentication.length, 1];
  assert.equal((await check(again(64 - short, "#key-0"))).verified, true);
  assert.match((await check(again(65 - short, "#key-0"))).reason, /lists more than 64 authentication keys/);
  assert.equal((await check(again(8 - long, "#key-65"))).verified, true);
  assert.match((await check(again(9 - long, "#key-65"))).reason, /more than 8 authentication keys of over 200/);

  const others = (n) => Array.from({ length: n }, (_, i) => ({ id: `${VTA}#x${i}`, type: "Multikey", controller: "did:web:other.example" }));
  assert.equal((await check((d) => d.authentication.push(...others(62)))).verified, true);
  const r = await check((d) => d.authentication.push(...others(63)));
  assert.equal(r.verified, false);
  assert.match(r.reason, /lists more than 64 authentication keys/);
});

test("up to 8 long keys of a relationship are read", async () => {
  const check = async (relationship, n, characters) => {
    const doc = declaring("pq");
    const isLong = (e) => (typeof e === "string" ? doc.verificationMethod.find((m) => m.id === e || m.id === `${VTA}${e}` || `${VTA}${m.id}` === e) : e)?.publicKeyMultibase?.length > 200;
    doc[relationship] ??= [];
    const has = doc[relationship].filter(isLong).length;
    const controller = "did:web:other.example";
    doc[relationship].push(...Array.from({ length: n - (characters > 200 ? has : 0) }, (_, i) => ({ id: `${VTA}#x${i}`, type: "Multikey", controller, publicKeyMultibase: "z".padEnd(characters, "2") })));
    return verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", ...resolverOf({ [VTA]: doc }) });
  };
  for (const relationship of ["authentication", "keyAgreement"]) {
    assert.equal((await check(relationship, 8, 201)).verified, true);
    const r = await check(relationship, 9, 201);
    assert.equal(r.verified, false);
    assert.match(r.reason, new RegExp(`more than 8 ${relationship} keys of over 200 characters`));
    assert.equal((await check(relationship, 50, 200)).verified, true);
  }
});

test("a key text of more than 4,096 characters leaves the posture as it is", () => {
  const doc = declaring("pq");
  for (const relationship of ["keyAgreement", "assertionMethod", "authentication"]) {
    const extra = (i) => ({ id: `${VTA}#${relationship}${i}`, type: "Multikey", controller: VTA, publicKeyMultibase: "z".padEnd(8_192, "2") });
    doc[relationship] = [...(doc[relationship] ?? doc.authentication), extra(0)];
  }
  assert.equal(effectiveCryptoPosture(doc), "pq");
});

test("a proofValue longer than its suite's signature is refused before anything is resolved", async () => {
  for (const [i, limit] of [[0, 89], [1, 4522]]) {
    const at = async (length) => {
      const doc = reply("ed25519MlDsa65");
      doc.proof[i].proofValue = doc.proof[i].proofValue[0].padEnd(length, "2");
      const r = resolverOf({ [VTA]: F.didDocuments.hybrid });
      return { ...(await verifyTrustTaskProof(doc, { expectedProofPurpose: "authentication", ...r })), asked: r.asked.length };
    };
    assert.doesNotMatch((await at(limit)).reason, /too long/);
    for (const length of [limit + 1, 1_000_000]) {
      const r = await at(length);
      assert.match(r.reason, /proofValue is too long/);
      assert.equal(r.asked, 0);
    }
  }
});

test("base58btcDecode reads up to 8,192 characters", () => {
  assert.doesNotThrow(() => base58btcDecode("z".repeat(8192)));
  assert.throws(() => base58btcDecode("z".repeat(8193)), /more than 8192/);
});

test("a refused signer's DID is not resolved", async () => {
  const r = resolverOf({ [VTA]: F.didDocuments.hybrid });
  const asked = [];
  const refuseSigner = (did) => (asked.push(did), "not known here");
  const result = await verifyTrustTaskProof(reply("ed25519MlDsa65"), { ...r, refuseSigner });
  assert.deepEqual([result.verified, result.signer, result.reason], [false, VTA, "not known here"]);
  assert.deepEqual([asked, r.asked], [[VTA], []]);
});

test("a pq signer's multikey of more than 4,096 characters is refused", async () => {
  const doc = declaring("pq");
  doc.authentication.push({ id: `${VTA}#long`, type: "Multikey", controller: VTA, publicKeyMultibase: "z".repeat(4097) });
  const r = await verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", ...resolverOf({ [VTA]: doc }) });
  assert.equal(r.verified, false);
  assert.match(r.reason, /multikey too long/);
});

test("a pq signer whose ML-DSA authentication method cannot be read is refused, not read as classical", async () => {
  const pq = declaring("pq");
  pq.verificationMethod.push({ id: `${VTA}#key-bad`, type: "Multikey", controller: VTA, publicKeyMultibase: "z6Mk" });
  pq.authentication.push(`${VTA}#key-bad`);
  const r = await verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", ...resolverOf({ [VTA]: pq }) });
  assert.equal(r.verified, false);
  assert.match(r.reason, /declares the pq posture, but its authentication method .*key-bad cannot be read/);
});

test("the posture is read as affinidi-did-common reads it", () => {
  const pq = declaring("pq");
  assert.equal(effectiveCryptoPosture(pq), "pq");
  // Without key roles, an ML-DSA-65 operational key, or an ML-DSA attestation
  // key, the suite is not whole and the posture is classical.
  const noRoles = declaring("pq");
  delete noRoles.keyRoles;
  assert.equal(effectiveCryptoPosture(noRoles), "classical");
  const no65 = declaring("pq");
  no65.authentication = [`${VTA}#key-0`, `${VTA}#key-44`];
  assert.equal(effectiveCryptoPosture(no65), "classical");
  const noAttest = declaring("pq");
  noAttest.assertionMethod = [`${VTA}#key-0`];
  assert.equal(effectiveCryptoPosture(noAttest), "classical");
  // A DIDComm service needs an ML-KEM-1024 key and the hybrid accept profile.
  const didcomm = declaring("pq");
  didcomm.service = [{ id: "#didcomm", type: "DIDCommMessaging", serviceEndpoint: { uri: "did:example:m", accept: ["didcomm/v2;env=pq-hybrid"] } }];
  assert.equal(effectiveCryptoPosture(didcomm), "classical");
  // Unknown or absent declarations are classical.
  for (const v of [undefined, "classical", "PQ", 3]) {
    const d = declaring("pq");
    d.cryptoPosture = v;
    assert.equal(effectiveCryptoPosture(d), "classical", String(v));
  }
  assert.equal(effectiveCryptoPosture(declaring("hybrid")), "hybrid");
});

test("an ML-DSA member by a key not listed under authentication is refused", async () => {
  // The document moves key-65 to assertionMethod: an authentication proof by it
  // is not a proof by the VTA's ML-DSA authentication key.
  const doc = clone(F.didDocuments.hybrid);
  doc.authentication = [`${VTA}#key-0`, `${VTA}#key-44`];
  doc.assertionMethod = [`${VTA}#key-0`, `${VTA}#key-65`];
  const { resolveDid } = resolverOf({ [VTA]: doc });
  const r = await verifyTrustTaskProof(reply("ed25519MlDsa65"), { expectedProofPurpose: "authentication", resolveDid });
  assert.match(r.reason, /proof 1: .*not listed under authentication/);
});

test("a reply names as its issuer the agent that was asked, or nobody", async () => {
  // Signed here, since the issuer is under the proof: the signer is the agent
  // every time, and only what the reply says of its issuer changes.
  const agent = generateSigningIdentity();
  const answered = async (issuer) => {
    const doc = clone(reply("single"));
    delete doc.proof;
    delete doc.issuer;
    if (issuer !== undefined) doc.issuer = issuer;
    await signTrustTask({ envelope: doc, signing: agent, proofPurpose: "authentication" });
    return verifyTrustTaskReply(doc, agent.did);
  };
  await answered(agent.did);
  await answered(undefined);
  for (const other of [generateSigningIdentity().did, `${agent.did}#key-0`, agent.did.toUpperCase(), "", null, 7, [agent.did]]) {
    await assert.rejects(answered(other), /names another issuer/, JSON.stringify(other));
  }
});

test("an empty proof array is refused", async () => {
  const doc = reply("ed25519MlDsa65");
  doc.proof = [];
  const r = await verifyTrustTaskProof(doc, hybrid());
  assert.equal(r.verified, false);
  assert.match(r.reason, /empty proof set/);
  await assert.rejects(verifyTrustTaskReply(doc, VTA, hybrid()), /empty proof set/);
  for (const bad of [[null], ["x"], [[]]]) {
    doc.proof = bad;
    assert.match((await verifyTrustTaskProof(doc, hybrid())).reason, /not a proof object/);
  }
});

test("a set whose members declare different purposes is refused, required purpose or not", async () => {
  const mixed = reply("ed25519MlDsa65");
  mixed.proof[1].proofPurpose = "assertionMethod";
  const r = await verifyTrustTaskProof(mixed, hybrid());
  assert.equal(r.verified, false);
  assert.match(r.reason, /different proofPurposes/);
  await assert.rejects(verifyTrustTaskReply(mixed, VTA, { proofPurpose: "any", ...hybrid() }), /different proofPurposes/);
});

test("a set naming one verification method twice is refused", async () => {
  const dup = reply("ed25519MlDsa65");
  dup.proof = [dup.proof[0], dup.proof[1], clone(dup.proof[1])];
  const r = await verifyTrustTaskProof(dup, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, false);
  assert.match(r.reason, /proof 2: the proof set names the verification method .*key-65 twice/);
});

test("assertSignedByCommunity checks every member of a set", async () => {
  await assertSignedByCommunity(reply("ed25519MlDsa65"), VTA, clone(F.didDocuments.hybrid), "test", "authentication");
  // A community document that lists key-65 under assertionMethod only refuses
  // the authentication set at its second member.
  const doc = clone(F.didDocuments.hybrid);
  doc.authentication = [`${VTA}#key-0`];
  await assert.rejects(
    assertSignedByCommunity(reply("ed25519MlDsa65"), VTA, doc, "test", "authentication"),
    /not signed by the community \(proof 1: .*not listed under authentication/,
  );
});

test("a set signed by two DIDs is refused, before the second is resolved", async () => {
  const mixed = reply("ed25519MlDsa65");
  mixed.proof = [mixed.proof[0], F.replies.otherMlDsa65OverReply2.proof];
  const res = hybrid();
  const r = await verifyTrustTaskProof(mixed, { expectedProofPurpose: "authentication", ...res });
  assert.equal(r.verified, false);
  assert.match(r.reason, /by one signer \(VTI-KEY-103\)/);
  assert.deepEqual(res.asked, [], "nothing is resolved for a mixed-signer set");
  await assert.rejects(verifyTrustTaskReply(mixed, VTA, hybrid()), /one signer/);
  // The other DID's proof is itself valid over the same document.
  const alone = reply("ed25519MlDsa65");
  alone.proof = F.replies.otherMlDsa65OverReply2.proof;
  assert.equal((await verifyTrustTaskProof(alone, { expectedProofPurpose: "authentication", ...hybrid() })).verified, true);
});
