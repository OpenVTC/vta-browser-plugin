// The cryptographic posture (`vta/dids/_shared/0.5` §21), read as
// `affinidi-did-common` 0.6.9 `posture::crypto_posture` reads it. These cases
// mirror that module's own tests, including its `Doc` builder, so a rule
// dropped from `did/posture.ts` fails here as it would there.

import { test } from "node:test";
import assert from "node:assert/strict";
import { multibase } from "@openvtc/vti-didcomm-js";

import { effectiveCryptoPosture, PQ_HYBRID_ACCEPT } from "../dist/did/index.js";
import { bytesToBase64url } from "../dist/util/index.js";

const DID = "did:webvh:QmExample:example.com";
// Multicodec varints (affinidi-encoding 0.2.5; posture::MLKEM768_X25519_PUB).
const ED25519 = [0xed, 0x01];
const X25519 = [0xec, 0x01];
const ML_DSA_65 = [0x91, 0x24];
const ML_KEM_1024 = [0x8d, 0x24];
const MLKEM768_X25519 = [0x80, 0x80, 0xc0, 0x01];

const vm = (frag, codec, len) => ({
  id: `${DID}#${frag}`,
  type: "Multikey",
  controller: DID,
  publicKeyMultibase: multibase.encodeMultikey(new Uint8Array(codec), new Uint8Array(len).fill(7)),
});

/** Rust's `Doc`: by default a full `hybrid` identity with a DIDComm service and no TSP service. */
function build(o = {}) {
  const d = {
    declared: "hybrid",
    keyRoles: true,
    mldsa65Auth: true,
    mlkem1024: true,
    tspHybrid: false,
    x25519: true,
    didcommAccept: [PQ_HYBRID_ACCEPT, "didcomm/v2"],
    tsp: undefined, // undefined: no TSP service; null: unnamed; a string: its encryptionKey
    ...o,
  };
  const methods = [vm("ed-0", ED25519, 32)];
  const auth = [`${DID}#ed-0`];
  const ka = [];
  if (d.mldsa65Auth) {
    methods.push(vm("mldsa65-0", ML_DSA_65, 1952));
    auth.push(`${DID}#mldsa65-0`);
  }
  if (d.x25519) {
    methods.push(vm("x25519-0", X25519, 32));
    ka.push(`${DID}#x25519-0`);
  }
  if (d.mlkem1024) {
    methods.push(vm("mlkem1024-0", ML_KEM_1024, 1568));
    ka.push(`${DID}#mlkem1024-0`);
  }
  if (d.tspHybrid) {
    methods.push(vm("tsp-kem-0", MLKEM768_X25519, 1216));
    ka.push(`${DID}#tsp-kem-0`);
  }
  const service = [];
  if (d.didcommAccept) {
    service.push({
      id: `${DID}#didcomm`,
      type: "DIDCommMessaging",
      serviceEndpoint: { uri: "https://example.com/didcomm", accept: d.didcommAccept },
    });
  }
  if (d.tsp !== undefined) {
    const s = { id: `${DID}#tsp`, type: "TSPTransport", serviceEndpoint: "https://example.com/tsp" };
    if (d.tsp !== null) s.encryptionKey = d.tsp;
    service.push(s);
  }
  const doc = { id: DID, verificationMethod: methods, authentication: auth, keyAgreement: ka, service };
  if (d.keyRoles) {
    doc.keyRoles = {};
    doc.keyAssurance = { level: 2 };
  }
  if (d.declared !== undefined) doc.cryptoPosture = d.declared;
  return doc;
}

test("a full hybrid suite is hybrid", () => {
  assert.equal(effectiveCryptoPosture(build()), "hybrid");
});

test("no declaration is classical", () => {
  assert.equal(effectiveCryptoPosture(build({ declared: undefined, keyRoles: false })), "classical");
});

test("a declaration without operational ML-DSA, or without key roles, is capped at classical", () => {
  assert.equal(effectiveCryptoPosture(build({ mldsa65Auth: false })), "classical");
  assert.equal(effectiveCryptoPosture(build({ keyRoles: false })), "classical");
});

test("a DIDComm service needs ML-KEM-1024 and the accept profile", () => {
  assert.equal(effectiveCryptoPosture(build({ mlkem1024: false })), "classical");
  assert.equal(effectiveCryptoPosture(build({ didcommAccept: ["didcomm/v2"] })), "classical");
});

test("pq accepting classical profiles is capped at hybrid", () => {
  assert.equal(effectiveCryptoPosture(build({ declared: "pq" })), "hybrid");
});

test("pq accepting only the hybrid profile, with a whole DIDComm suite, is pq", () => {
  assert.equal(effectiveCryptoPosture(build({ declared: "pq", didcommAccept: [PQ_HYBRID_ACCEPT] })), "pq");
});

test("an unknown declaration is read as classical", () => {
  assert.equal(effectiveCryptoPosture(build({ declared: "quantum" })), "classical");
});

test("a TSP service naming its hybrid key keeps the posture", () => {
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: "#tsp-kem-0" })), "hybrid");
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: `${DID}#tsp-kem-0` })), "hybrid");
  // Naming the X25519 key is a valid choice too.
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: "#x25519-0" })), "hybrid");
});

test("both TSP key types and no name is a gap, not a guess", () => {
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: null })), "classical");
});

test("a TSP-only pq identity needs no name", () => {
  const doc = build({ declared: "pq", mlkem1024: false, x25519: false, tspHybrid: true, didcommAccept: null, tsp: null });
  assert.equal(effectiveCryptoPosture(doc), "pq");
});

test("a TSP service naming a missing key, or a key that is not a TSP key, is a gap", () => {
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: "#nope" })), "classical");
  assert.equal(effectiveCryptoPosture(build({ tspHybrid: true, tsp: "#mlkem1024-0" })), "classical");
});

test("a TSP service without its hybrid key is a gap", () => {
  assert.equal(effectiveCryptoPosture(build({ tsp: null })), "classical");
  // Named X25519, but still no MLKEM768-X25519 key under keyAgreement.
  assert.equal(effectiveCryptoPosture(build({ tsp: "#x25519-0" })), "classical");
});

test("an ML-DSA-65 key in its canonical base64url multikey form is read", () => {
  const doc = build({ declared: "pq", didcommAccept: [PQ_HYBRID_ACCEPT] });
  const raw = new Uint8Array([...ML_DSA_65, ...new Uint8Array(1952).fill(7)]);
  doc.verificationMethod.find((m) => m.id.endsWith("#mldsa65-0")).publicKeyMultibase = `u${bytesToBase64url(raw)}`;
  assert.equal(effectiveCryptoPosture(doc), "pq");
  // base64url is canonical for ML-DSA only: an X25519 key in `u` is not read,
  // so a TSP service naming it names no TSP key.
  const x = build({ tspHybrid: true, tsp: "#x25519-0" });
  x.verificationMethod.find((m) => m.id.endsWith("#x25519-0")).publicKeyMultibase =
    `u${bytesToBase64url(new Uint8Array([...X25519, ...new Uint8Array(32).fill(7)]))}`;
  assert.equal(effectiveCryptoPosture(x), "classical");
});
