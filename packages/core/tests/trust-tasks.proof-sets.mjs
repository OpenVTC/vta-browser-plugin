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

import { verifyTrustTaskProof } from "../dist/trust-tasks/index.js";
import { verifyTrustTaskReply } from "../dist/vta/trust-task.js";
import { ML_DSA_65, isMlDsa, selectKey } from "../dist/did/index.js";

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

test("stripping the ML-DSA member from a hybrid VTA's reply is refused", async () => {
  const stripped = reply("ed25519MlDsa65");
  stripped.proof = stripped.proof[0];
  // The Ed25519 proof alone is a valid signature …
  const r = await verifyTrustTaskProof(stripped, { expectedProofPurpose: "authentication", ...hybrid() });
  assert.equal(r.verified, true, r.reason);
  // … but not a reply from a signer that publishes an ML-DSA authentication key.
  await assert.rejects(verifyTrustTaskReply(stripped, VTA, hybrid()), /VTI-KEY-222/);
  const asSet = reply("ed25519MlDsa65");
  asSet.proof = [asSet.proof[0]];
  await assert.rejects(verifyTrustTaskReply(asSet, VTA, hybrid()), /VTI-KEY-222/);
  // The same classical reply from a classical VTA is fine.
  await verifyTrustTaskReply(reply("single"), VTA, classical());
  await assert.rejects(verifyTrustTaskReply(reply("single"), VTA, hybrid()), /no ML-DSA proof/);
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
