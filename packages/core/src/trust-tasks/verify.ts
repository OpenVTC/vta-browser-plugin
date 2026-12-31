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
// and they must all name one signer and declare one `proofPurpose` — a valid
// proof from Alice beside a valid proof from Bob is not a document signed by
// anyone. An empty array, a member naming a verification method another member
// already named, and a member in a suite this wallet does not implement are
// refused rather than skipped: nothing here is deployed (CLAUDE.md), so there
// is no older counterparty a skip would serve.
//
// ## A `pq` signer's proofs cannot be stripped (VTI-KEY-222)
//
// As VTI's `verify_core` (`vta-sdk/src/trust_task_proof/verify.rs`) holds it:
// a signer whose effective cryptographic posture is `pq`
// (`did/posture.ts`, `vta/dids/_shared/0.5` §21) must carry a proof under every
// algorithm it publishes for the proofs' relationship, where it publishes more
// than one (`require_published_algorithms`). A `classical` or `hybrid` signer
// is held to the proofs it sent, so a single Ed25519 proof from it verifies as
// before — the VTC, the did-hosting server, a ballot box or room host, and a
// mediator without an ML-DSA key all sign that way today.

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { didKey, sameReference, stripScidSrc } from "@openvtc/vti-didcomm-js";
import {
  ED25519,
  P256,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  isVerificationRelationship,
  publicKeyOf,
  selectKey,
  type KeyCurve,
  type VerificationRelationship,
} from "../did/vm-key.js";
import { CRYPTO_POSTURE_MEMBER, MAX_MULTIKEY_LEN, effectiveCryptoPosture, listedEntries, tooManyKeys, tooManyLongKeys } from "../did/posture.js";
import { resolveDidDocumentAgain } from "../did/resolve-again.js";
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

/**
 * The multibase prefix `cryptosuite` writes its `proofValue` with, or
 * `undefined` for a suite this wallet does not implement.
 */
export function proofValueBaseOf(cryptosuite: unknown): "z" | "u" | undefined {
  return typeof cryptosuite === "string" && Object.hasOwn(SUITES, cryptosuite) ? SUITES[cryptosuite]!.base : undefined;
}

/** The most proofs read on a document many people read: `RoomProof`'s bound (`rooms/_shared/0.6`). */
export const MAX_PROOFS = 8;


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
}

export interface VerifyTrustTaskProofOptions {
  /**
   * Why the DID the proofs name as their signer is refused, or `undefined` to
   * go on. Asked before that DID is resolved and any signature is checked.
   */
  refuseSigner?: (signer: string) => string | undefined;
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
  /** Resolve a DID once more when its document does not list the key a proof
   *  names, before the proof is refused; `undefined` for "nothing newer".
   *  Defaults to {@link resolveDidDocumentAgain}, or to not asking again where
   *  `resolveDid` is given. */
  resolveDidAgain?: (did: string) => Promise<Record<string, unknown> | undefined>;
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
    // One purpose across the set, required or not (Rust `verify_core`).
    if (i > 0 && proof.proofPurpose !== proofs[0]!.proofPurpose) {
      return { verified: false, reason: "the proof set's members declare different proofPurposes" };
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
    // Base58 has at most 1.366 characters a byte, base64url fewer.
    if (proof.proofValue.length > 1 + Math.ceil(suite.signatureLength * 1.366)) {
      return { verified: false, reason: `${at(i)}proofValue is too long for ${proof.cryptosuite}` };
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
    const named = `${memberSigner}${vm.slice(vm.indexOf("#"))}`;
    if (parsed.some((p) => `${stripScidSrc(p.controller)}${p.vm.slice(p.vm.indexOf("#"))}` === named)) {
      return { verified: false, reason: `${at(i)}the proof set names the verification method ${vm} twice` };
    }
    parsed.push({ proof, suite, vm, controller, relationship });
  }

  const first = parsed[0];
  if (signer === undefined || first === undefined) return { verified: false, reason: "no proof" };
  const refused = opts.refuseSigner?.(signer);
  if (refused !== undefined) return { verified: false, signer, reason: refused };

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

  // A key the document does not list may be newer than the document. Done for
  // every member before any is checked, so that all of them, and the posture
  // below, are held to the same document.
  const resolveAgain = opts.resolveDidAgain ?? (opts.resolveDid ? undefined : resolveDidDocumentAgain);
  if (resolveAgain) {
    for (const { vm, controller, relationship } of parsed) {
      const known = await resolve(controller).catch(() => undefined);
      if (known === undefined || listsMethodUnder(known, vm, relationship)) continue;
      const newer = await resolveAgain(controller);
      if (newer) documents.set(controller, Promise.resolve(newer));
    }
  }

  for (const [i, { proof, suite, vm, controller, relationship }] of parsed.entries()) {
    let didDocument: Record<string, unknown>;
    try {
      didDocument = await resolve(controller);
    } catch (e) {
      return { verified: false, signer, reason: `${at(i)}verificationMethod resolution failed: ${errorText(e)}` };
    }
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

  // VTI-KEY-222, from every document the set was resolved through (a
  // did:scid's controllers may differ by `src`), never only the first.
  for (const controller of new Set(parsed.map((p) => p.controller))) {
    const refusal = publishedAlgorithmsRefusal(await resolve(controller), signer, first.relationship, parsed);
    if (refusal) return { verified: false, signer, reason: refusal };
  }

  return {
    verified: true,
    signer,
    proofs: parsed.map(({ proof, vm, relationship }) => ({
      cryptosuite: proof.cryptosuite as string,
      verificationMethod: vm,
      proofPurpose: relationship,
    })),
  };
}

/** Curves a cryptosuite VTI accepts signs with (`data_integrity_suites`):
 *  `eddsa-jcs-2022`, `ecdsa-jcs-2019` (P-256, which this wallet does not
 *  verify) and the three ML-DSA suites. */
const ACCEPTED_CURVES: readonly KeyCurve[] = [ED25519, P256, ML_DSA_44, ML_DSA_65, ML_DSA_87];

/**
 * VTI-KEY-222 for a `pq` signer (Rust `verify_core` → `declares_pq` →
 * `require_published_algorithms`): where the effective posture of `doc` is `pq` and
 * binds keys of more than one algorithm to `relationship`, each algorithm an
 * accepted suite signs with must be the curve of some proof. `undefined` when
 * the set satisfies it, else why not.
 *
 * One step stricter than Rust, which passes over a method it cannot read: a
 * document that *declares* `pq` and lists a method under `relationship` that
 * cannot be read is refused, so a malformed ML-DSA key cannot turn the rule
 * off by making the posture read as `classical`.
 */
function publishedAlgorithmsRefusal(
  doc: Record<string, unknown>,
  signer: string,
  relationship: VerificationRelationship,
  parsed: readonly { suite: Suite }[],
): string | undefined {
  // The effective posture is at most the declared one.
  if (doc[CRYPTO_POSTURE_MEMBER] !== "pq") return undefined;
  // `published_key_types`: only a document for the signer, and only methods
  // it controls.
  if (doc.id !== signer) return undefined;
  const methods = Array.isArray(doc.verificationMethod) ? (doc.verificationMethod as unknown[]) : [];
  for (const r of ["keyAgreement", "authentication", "assertionMethod", relationship]) {
    const refused = tooManyKeys(doc, r);
    if (refused !== undefined) return `${signer} declares the pq posture and ${refused}`;
  }
  const listed: { id: unknown; vm: unknown }[] = [];
  for (const entry of listedEntries(doc, relationship)) {
    const id = typeof entry === "string" ? entry : (entry as { id?: unknown } | null)?.id;
    const vm =
      typeof entry === "string"
        ? methods.find((m) => {
            const mid = (m as { id?: unknown } | null)?.id;
            return typeof mid === "string" && typeof id === "string" && (sameReference(mid, id) || `${signer}${mid}` === id || `${signer}${id}` === mid);
          })
        : entry;
    const controller = (vm as { controller?: unknown } | undefined)?.controller;
    if (vm && controller !== undefined && controller !== signer) continue;
    listed.push({ id, vm });
  }
  // Counted again: a reference is matched more widely here than for the posture.
  const refused = tooManyLongKeys(listed.map(({ vm }) => vm), relationship);
  if (refused !== undefined) return `${signer} declares the pq posture and ${refused}`;
  const published = new Set<KeyCurve>();
  for (const { id, vm } of listed) {
    try {
      const multikey = (vm as { publicKeyMultibase?: unknown } | undefined)?.publicKeyMultibase;
      if (typeof multikey === "string" && multikey.length > MAX_MULTIKEY_LEN) throw new Error("multikey too long");
      published.add(publicKeyOf(vm).crv);
    } catch (e) {
      return `${signer} declares the pq posture, but its ${relationship} method ${String(id)} cannot be read (${errorText(e)}); its proofs cannot be held to the algorithms it publishes`;
    }
  }
  if (effectiveCryptoPosture(doc) !== "pq" || published.size < 2) return undefined;
  for (const curve of published) {
    if (!ACCEPTED_CURVES.includes(curve)) continue;
    if (!parsed.some((p) => p.suite.curve === curve)) {
      return (
        `${signer}, whose effective posture is pq, publishes a ${curve} ${relationship} key, but the ` +
        `document carries no proof under it (VTI-KEY-222: a proof stripped from a pq signer's set is refused)`
      );
    }
  }
  return undefined;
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
