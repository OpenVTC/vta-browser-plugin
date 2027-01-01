// A did:webvh whose log a test writes itself, and a `fetch` that serves it: for
// tests of what the wallet does when a DID changes its keys.

import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";

import { base58btcEncode, jcsCanonicalize } from "../../dist/trust-tasks/canonical.js";

const sha256 = (data) => createHash("sha256").update(data).digest();
/** The multihash of an object, as did:webvh writes it. */
const hashOf = (value) => base58btcEncode(new Uint8Array([0x12, 0x20, ...sha256(jcsCanonicalize(value))]));

/**
 * Create the DID. `stateOf(did)` is its first document. Returns the DID,
 * `update(state)`, `deactivate()` (the document stays, as agents write it), the
 * time of its last entry (`lastTime`), and what the host does: `fetches`
 * counts, and `mode` is `"up"`, `"down"` or `"hangs"`.
 */
export function webvhHost(stateOf, host = "agent.example.org") {
  const secret = ed25519.utils.randomSecretKey();
  const updateKey = `z${base58btcEncode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(secret)]))}`;
  const prove = (entry) => {
    const proof = {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `did:key:${updateKey}#${updateKey}`,
      created: entry.versionTime,
      proofPurpose: "assertionMethod",
    };
    const input = Buffer.concat([sha256(jcsCanonicalize(proof)), sha256(jcsCanonicalize(entry))]);
    return { ...entry, proof: [{ ...proof, proofValue: `z${base58btcEncode(ed25519.sign(input, secret))}` }] };
  };
  const draft = {
    versionId: "{SCID}",
    versionTime: "2026-01-01T00:00:00Z",
    parameters: { method: "did:webvh:1.0", scid: "{SCID}", updateKeys: [updateKey], portable: false },
    state: { "@context": ["https://www.w3.org/ns/did/v1"], ...stateOf(`did:webvh:{SCID}:${host}`) },
  };
  const scid = hashOf(draft);
  const first = JSON.parse(JSON.stringify(draft).replaceAll("{SCID}", scid));
  const log = [prove({ ...first, versionId: `1-${hashOf(first)}` })];
  const append = (state, parameters) => {
    const entry = {
      versionId: log.at(-1).versionId,
      versionTime: `2026-01-0${log.length + 1}T00:00:00Z`,
      parameters,
      state,
    };
    log.push(prove({ ...entry, versionId: `${log.length + 1}-${hashOf(entry)}` }));
  };
  const at = {
    did: `did:webvh:${scid}:${host}`,
    fetches: 0,
    mode: "up",
    get lastTime() {
      return log.at(-1).versionTime;
    },
    update(state) {
      append({ "@context": ["https://www.w3.org/ns/did/v1"], ...state }, {});
    },
    deactivate() {
      append(log.at(-1).state, { deactivated: true, updateKeys: [] });
    },
    async fetch(input) {
      if (new URL(String(input?.url ?? input)).host !== host) throw new Error("unknown host");
      at.fetches++;
      if (at.mode === "hangs") return new Promise(() => {});
      if (at.mode === "down") throw new Error("offline");
      return new Response(log.map((e) => JSON.stringify(e)).join("\n") + "\n", { status: 200 });
    },
  };
  return at;
}
