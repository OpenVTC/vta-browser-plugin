// Verify the W3C Data Integrity proof — or proof set — on a Trust-Task
// envelope: the inverse of `./sign.ts`. The wallet uses this to verify the
// `proof` on inbound proof-bearing Trust-Task documents (e.g. a
// `task-consent/request` whose effects are bound to the executor's key, or a
// step-up `approve-request` whose `reason` is bound to the RP's key) and on
// every reply (`verifyTrustTaskReply`), mirroring the Rust
// `verify_trust_task_proof` / `verify_proof_set` in the VTA.
//
// Same canonicalization (JCS / RFC 8785) and signing input as `sign.ts`:
// H(JCS(proofConfig-minus-proofValue)) || H(JCS(doc-minus-proof)), verified
// against the key the proof's `verificationMethod` resolves to — read from the
// signer's DID document under the relationship the proof is for, in either
// encoding (`publicKeyMultibase`, or a `publicKeyJwk`; VTI-KEY-003), through
// `did/vm-key.ts`.
//
// ## Suites
//
// Chosen by the proof's `cryptosuite`, exactly as VTI's `vta-signing`
// (`di.rs`, `Cryptosuite::proof_value_base` / `hash_data`) makes them:
//
// | suite              | key        | H       | `proofValue`        |
// |--------------------|------------|---------|---------------------|
// | `eddsa-jcs-2022`   | Ed25519    | SHA-256 | base58btc `z`       |
// | `mldsa44-jcs-2024` | ML-DSA-44  | SHA-256 | base64url `u`       |
// | `mldsa65-jcs-2024` | ML-DSA-65  | SHA-384 | base64url `u`       |
// | `mldsa87-jcs-2024` | ML-DSA-87  | SHA-512 | base58btc `z`       |
//
// ML-DSA is FIPS 204 pure, with an empty context. A proof in any other base
// than its suite's is refused, as the Rust verifier refuses it.
//
// ## Proof sets (VTI-KEY-103)
//
// `proof` may be one object or an array of them (W3C Data Integrity *Proof
// Sets*). A hybrid VTA signs each reply with an Ed25519 proof and an ML-DSA one
// (VTI PR #3508, `vta/contexts/secrets/2.0` *Conformance* item 10). Every
// member is independent: its input is its own configuration without
// `proofValue` plus the document without `proof`. **Every** member must verify
// and they must all name one signer — a valid proof from Alice beside a valid
// proof from Bob is not a document signed by anyone. An empty array, and a
// member in a suite this wallet does not implement, are refused rather than
// skipped: nothing here is deployed (CLAUDE.md), so there is no older
// counterparty a skip would serve.

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { didKey, sameReference, stripScidSrc } from "@openvtc/vti-didcomm-js";
import {
  ED25519,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  isVerificationRelationship,
  selectKey,
  type KeyCurve,
  type VerificationRelationship,
} from "../did/vm-key.js";
import { resolveDidDocumentPreferRemote } from "../did/verify.js";
import { base64urlToBytes } from "../util/base64url.js";
import { base58btcDecode, jcsCanonicalize } from "./canonical.js";

/** A Data Integrity proof as produced by {@link signTrustTask}. */
interface DataIntegrityProof {
  type?: string;
  cryptosuite?: string;
  verificationMethod?: string;
  proofPurpose?: string;
  created?: string;
  proofValue?: string;
}

/** A cryptosuite this verifier implements, as `vta-signing` defines it. */
interface Suite {
  curve: KeyCurve;
  hash: "SHA-256" | "SHA-384" | "SHA-512";
  /** The multibase prefix of `proofValue`: `z` base58btc, `u` base64url. */
  base: "z" | "u";
  /** Signature length in bytes (Ed25519; FIPS 204 Table 2). */
  signatureLength: number;
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
}

const SUITES: Readonly<Record<string, Suite>> = {
  "eddsa-jcs-2022": {
    curve: ED25519,
    hash: "SHA-256",
    base: "z",
    signatureLength: 64,
    verify: (sig, msg, pk) => ed25519.verify(sig, msg, pk),
  },
  "mldsa44-jcs-2024": {
    curve: ML_DSA_44,
    hash: "SHA-256",
    base: "u",
    signatureLength: 2420,
    verify: (sig, msg, pk) => ml_dsa44.verify(sig, msg, pk),
  },
  "mldsa65-jcs-2024": {
    curve: ML_DSA_65,
    hash: "SHA-384",
    base: "u",
    signatureLength: 3309,
    verify: (sig, msg, pk) => ml_dsa65.verify(sig, msg, pk),
  },
  "mldsa87-jcs-2024": {
    curve: ML_DSA_87,
    hash: "SHA-512",
    base: "z",
    signatureLength: 4627,
    verify: (sig, msg, pk) => ml_dsa87.verify(sig, msg, pk),
  },
};

/** Whether `cryptosuite` is one of the ML-DSA suites. */
export function isMlDsaSuite(cryptosuite: unknown): boolean {
  return typeof cryptosuite === "string" && cryptosuite.startsWith("mldsa") && Object.hasOwn(SUITES, cryptosuite);
}

/** One verified member of a proof set. */
export interface VerifiedProofMember {
  cryptosuite: string;
  /** The member's `verificationMethod`, as written. */
  verificationMethod: string;
  proofPurpose: string;
}

export interface VerifyTrustTaskProofResult {
  /** Whether every proof verified against its resolved key, all by one signer. */
  verified: boolean;
  /** The DID that controls the proofs' `verificationMethod`s (the proven
   *  signer). Present whenever the proofs parsed and named one signer, even if
   *  a signature check failed — callers should gate on `verified`. */
  signer?: string;
  /** Failure detail when `verified` is false. */
  reason?: string;
  /** When verified: each proof, in document order. */
  proofs?: VerifiedProofMember[];
  /** When verified: the DID URL base the first proof was resolved through (for
   *  a did:scid, with its `src`), and the signer's DID document as resolved
   *  for it — what a caller holding the signer to its published keys reads. */
  controller?: string;
  didDocument?: Record<string, unknown>;
}

export interface VerifyTrustTaskProofOptions {
  /** The proof purpose the caller requires (e.g. `"assertionMethod"`). When
   *  set, a proof with a different `proofPurpose` fails verification.
   *
   *  Either way, the key is read only from the relationship the proof is for
   *  (this purpose, or the `proofPurpose` the proof states when none is
   *  required), so a proof whose `verificationMethod` the signer's DID document
   *  does not list there fails. A proof that says `authentication` is an
   *  authentication by the DID only when its controller put the key there — and
   *  a did:webs with key roles puts different keys under each relationship. */
  expectedProofPurpose?: "assertionMethod" | "authentication";
  /** Resolve a DID to its DID document. Defaults to
   *  {@link resolveDidDocumentPreferRemote}: host guard first, then the user's
   *  VTA (`vta/dids/resolve`) for a did:webvh / did:webs / did:web, else the
   *  guarded local resolver. A signer that is the VTA itself is never resolved
   *  by that VTA (`vtaDidResolver`'s `localOnly`), so a proof by the agent is
   *  not verified against a document the agent supplied.
   *  `did:key` is always resolved locally regardless of this. */
  resolveDid?: (did: string) => Promise<Record<string, unknown>>;
}

/**
 * Verify the Data Integrity proof, or proof set, on a Trust-Task envelope.
 * Does NOT check framework-level bindings (issuer==signer, recipient, expiry,
 * challenge echo) — that's the caller's job; this only answers "is every proof
 * a valid signature by the key it names, over these bytes, and are they all by
 * one signer".
 */
export async function verifyTrustTaskProof(
  document: Record<string, unknown> & { proof?: unknown },
  opts: VerifyTrustTaskProofOptions = {},
): Promise<VerifyTrustTaskProofResult> {
  const raw = document.proof;
  let proofs: DataIntegrityProof[];
  if (Array.isArray(raw)) {
    if (raw.length === 0) return { verified: false, reason: "an empty proof set" };
    if (!raw.every((p) => typeof p === "object" && p !== null && !Array.isArray(p))) {
      return { verified: false, reason: "a proof set member is not a proof object" };
    }
    proofs = raw as DataIntegrityProof[];
  } else if (raw && typeof raw === "object") {
    proofs = [raw as DataIntegrityProof];
  } else {
    return { verified: false, reason: "no proof" };
  }
  const at = (i: number) => (proofs.length > 1 ? `proof ${i}: ` : "");

  // Shape first, and one signer, before anything is resolved: a set naming a
  // second DID is refused without fetching that DID's document.
  const parsed: { proof: DataIntegrityProof; suite: Suite; vm: string; controller: string; relationship: VerificationRelationship }[] = [];
  let signer: string | undefined;
  for (const [i, proof] of proofs.entries()) {
    const name = proof.cryptosuite;
    const suite =
      proof.type === "DataIntegrityProof" && typeof name === "string" && Object.hasOwn(SUITES, name)
        ? SUITES[name]
        : undefined;
    if (!suite) {
      return { verified: false, reason: `${at(i)}unsupported proof suite: ${proof.type}/${proof.cryptosuite}` };
    }
    if (opts.expectedProofPurpose && proof.proofPurpose !== opts.expectedProofPurpose) {
      return { verified: false, reason: `${at(i)}proofPurpose ${proof.proofPurpose} != ${opts.expectedProofPurpose}` };
    }
    const vm = proof.verificationMethod;
    if (typeof vm !== "string" || !vm.includes("#")) {
      return { verified: false, reason: `${at(i)}missing/invalid verificationMethod` };
    }
    if (typeof proof.proofValue !== "string" || !proof.proofValue.startsWith(suite.base)) {
      return {
        verified: false,
        reason: `${at(i)}missing/invalid proofValue (expected multibase '${suite.base}' for ${proof.cryptosuite})`,
      };
    }
    // The relationship the key must be listed under: the purpose the caller
    // requires, or failing that the one the proof claims (Data Integrity: a
    // verification method is used only for a purpose its controller authorised).
    const relationship = opts.expectedProofPurpose ?? proof.proofPurpose;
    if (!isVerificationRelationship(relationship)) {
      return { verified: false, reason: `${at(i)}unsupported proofPurpose: ${String(proof.proofPurpose)}` };
    }
    // Resolved through the DID URL the proof names — for a did:scid, with the
    // `src` a verifier that has not seen it needs — and attributed to its
    // identity, the DID without that `src` (VTI-KEY-163).
    const controller = vm.slice(0, vm.indexOf("#"));
    const memberSigner = stripScidSrc(controller);
    if (signer === undefined) {
      signer = memberSigner;
    } else if (memberSigner !== signer) {
      return {
        verified: false,
        reason: `a proof set's proofs are by one signer (VTI-KEY-103), but it names ${signer} and ${memberSigner}`,
      };
    }
    parsed.push({ proof, suite, vm, controller, relationship });
  }

  const first = parsed[0];
  if (signer === undefined || first === undefined) return { verified: false, reason: "no proof" };

  const unsecured: Record<string, unknown> = { ...document };
  delete unsecured.proof;
  const documentJcs = jcsCanonicalize(unsecured);
  const documentHashes = new Map<string, Promise<Uint8Array>>();
  const documents = new Map<string, Promise<Record<string, unknown>>>();
  const resolve = (controller: string): Promise<Record<string, unknown>> => {
    let pending = documents.get(controller);
    if (!pending) {
      pending = controller.startsWith("did:key:")
        ? Promise.resolve().then(() => didKey.resolve(controller).didDocument as Record<string, unknown>)
        : (opts.resolveDid ?? resolveDidDocumentPreferRemote)(controller);
      documents.set(controller, pending);
    }
    return pending;
  };

  let firstDocument: Record<string, unknown> | undefined;
  for (const [i, { proof, suite, vm, controller, relationship }] of parsed.entries()) {
    let didDocument: Record<string, unknown>;
    try {
      didDocument = await resolve(controller);
    } catch (e) {
      return { verified: false, signer, reason: `${at(i)}verificationMethod resolution failed: ${errorText(e)}` };
    }
    firstDocument ??= didDocument;
    // The VTA, the VTC and the did-hosting RP check the relationship the same
    // way (VTI #1740, affinidi-webvh-service #213).
    if (!listsMethodUnder(didDocument, vm, relationship)) {
      return {
        verified: false,
        signer,
        reason: `${at(i)}${vm} is not listed under ${relationship} in the DID document of ${controller}`,
      };
    }
    let publicKey: Uint8Array;
    try {
      ({ publicKey } = selectKey(didDocument, controller, relationship, { kid: vm, curves: [suite.curve] }));
    } catch (e) {
      return { verified: false, signer, reason: `${at(i)}verificationMethod resolution failed: ${errorText(e)}` };
    }

    let signature: Uint8Array;
    try {
      const value = (proof.proofValue as string).slice(1);
      signature = suite.base === "z" ? base58btcDecode(value) : base64urlToBytes(value);
    } catch (e) {
      return { verified: false, signer, reason: `${at(i)}undecodable proofValue: ${errorText(e)}` };
    }
    if (signature.length !== suite.signatureLength) {
      return { verified: false, signer, reason: `${at(i)}unexpected signature length: ${signature.length}` };
    }

    // The member's own configuration — every member but `proofValue` — over
    // the document without `proof`.
    const proofConfig: Record<string, unknown> = { ...proof };
    delete proofConfig.proofValue;
    let docHash = documentHashes.get(suite.hash);
    if (!docHash) {
      docHash = digest(suite.hash, documentJcs);
      documentHashes.set(suite.hash, docHash);
    }
    const configHash = await digest(suite.hash, jcsCanonicalize(proofConfig));
    const dh = await docHash;
    const toVerify = new Uint8Array(configHash.length + dh.length);
    toVerify.set(configHash, 0);
    toVerify.set(dh, configHash.length);

    let ok: boolean;
    try {
      ok = suite.verify(signature, toVerify, publicKey);
    } catch {
      ok = false;
    }
    if (!ok) return { verified: false, signer, reason: `${at(i)}signature verification failed` };
  }

  return {
    verified: true,
    signer,
    proofs: parsed.map(({ proof, vm, relationship }) => ({
      cryptosuite: proof.cryptosuite as string,
      verificationMethod: vm,
      proofPurpose: relationship,
    })),
    controller: first.controller,
    ...(firstDocument ? { didDocument: firstDocument } : {}),
  };
}

async function digest(hash: Suite["hash"], input: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(hash, new TextEncoder().encode(input)));
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Whether `doc` lists the verification method `vm` under `relationship`: by
 * absolute DID URL, by relative `#fragment`, or as an embedded method.
 */
export function listsMethodUnder(
  doc: Record<string, unknown>,
  vm: string,
  relationship: VerificationRelationship,
): boolean {
  const hash = vm.indexOf("#");
  const fragment = hash >= 0 ? vm.slice(hash) : undefined;
  const names = (id: unknown): boolean =>
    typeof id === "string" && (sameReference(id, vm) || (fragment !== undefined && id === fragment));
  const entries = doc[relationship];
  if (!Array.isArray(entries)) return false;
  return entries.some((entry) =>
    typeof entry === "string"
      ? names(entry)
      : typeof entry === "object" && entry !== null && names((entry as { id?: unknown }).id),
  );
}
