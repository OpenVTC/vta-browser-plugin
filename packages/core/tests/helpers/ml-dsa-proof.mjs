// The ML-DSA-44 proof a hybrid signer adds beside its Ed25519 one.
import { createHash } from "node:crypto";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { multibase } from "@openvtc/vti-didcomm-js";
import { jcsCanonicalize } from "../../dist/trust-tasks/canonical.js";
import { bytesToBase64url } from "../../dist/util/index.js";

const PQ = ml_dsa44.keygen(new Uint8Array(32).fill(44));
const sha256 = (value) => createHash("sha256").update(jcsCanonicalize(value)).digest();

export const mlDsaMethod = (did, id = `${did}#pq`) => ({
  id,
  type: "Multikey",
  controller: did,
  publicKeyMultibase: multibase.encodeMultikey(multibase.MULTICODEC.ML_DSA_44_PUB ?? new Uint8Array([0x90, 0x24]), PQ.publicKey),
});

/** `signed` with its one proof turned into a set: that proof, and an `mldsa44-jcs-2024` one by `id`. */
export function withMlDsa(signed, id, over = {}) {
  const { proof, ...document } = signed;
  const { proofValue: _v, ...config } = { ...proof, cryptosuite: "mldsa44-jcs-2024", verificationMethod: id, ...over };
  const hash = new Uint8Array([...sha256(config), ...sha256(document)]);
  return { ...document, proof: [proof, { ...config, proofValue: `u${bytesToBase64url(ml_dsa44.sign(hash, PQ.secretKey))}` }] };
}
