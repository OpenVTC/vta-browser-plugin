// Which `proofPurpose` a Trust-Task document is signed for.
//
// The purpose is decided by the document's **type**, never by whoever asked
// for the signature. That is the VTA's rule (`vta_sdk::trust_task_proof::
// purpose_for_document_type`, VTI-KEY-022 / VTI-KEY-106) and this is a copy of
// it for the documents the wallet signs with its own holder key, so the two
// signers of a page's `signTrustTask` — the holder here, the VTA's
// `vault/sign-trust-task` for an `asDid` — answer the same question the same
// way:
//
// - `assertionMethod` for a request document of a registry slug in
//   {@link ATTESTATION_SLUGS}, of a version in
//   {@link ASSERTION_METHOD_VERSIONS} — the approval versions whose
//   specifications have the approver attest (`auth/oob/grant` 0.1–0.4,
//   `auth/step-up/approve-response` 0.1–0.7, `task-consent/decision` 0.1–0.2,
//   `confirm/response` 0.1);
// - `authentication` for every other document: a later version of those slugs
//   (`auth/oob/grant/0.5`, `auth/step-up/approve-response/0.8`,
//   `task-consent/decision/0.3`, which an approver at key assurance level 2 or
//   3 signs with its operational key — VTI-KEY-089, dtgwg-trust-tasks-tf
//   #1652), the `#response` variant of such a slug (the executor's reply is an
//   operational message) and a private registry's reuse of the slug (only
//   `https://trusttasks.org` slugs are classified).
//
// The VTA refuses a version of an approval slug it does not classify; this
// copy answers `authentication` for one, which is `vault/sign-trust-task/0.4`
// item 7's rule ("later versions of those tasks included") and the VTA's own
// `purpose_for_document_type`. It never puts an attestation key on an
// operational document.
//
// A relying party that binds proofs to key roles refuses the wrong one either
// way: an operational document signed for `assertionMethod` reads as an
// attestation, and an approve-response 0.7 signed for `authentication` is
// refused by a VTC that requires the subject's assertion (approve-response
// 0.7, consumer step 1a).

const REGISTRY_PREFIX = "https://trusttasks.org/spec/";

/** Registry slugs whose request documents are attestations. Mirrors
 *  `vta_sdk::trust_task_proof::ATTESTATION_SLUGS`; keep the two in step. */
export const ATTESTATION_SLUGS: readonly string[] = [
  "auth/step-up/approve-response",
  "task-consent/decision",
  "confirm/response",
  // The wallet sign-in grant ("let this browser key act as me"), an
  // attestation the VTC verifies against `assertionMethod`. Added to the VTA's
  // list in the same change (sign-in trigger-link contract C5). Its sibling
  // `auth/oob/identify` is deliberately absent: it is `authentication`.
  "auth/oob/grant",
];

/** The last minor (major 0) of each {@link ATTESTATION_SLUGS} task whose
 *  documents are signed for `assertionMethod`: minors 1 to that one. Mirrors
 *  `vta_sdk::trust_task_proof::ASSERTION_METHOD_VERSIONS`. Every later version
 *  is signed for `authentication` (`AUTHENTICATION_APPROVAL_VERSIONS` there). */
export const ASSERTION_METHOD_VERSIONS: Readonly<Record<string, number>> = {
  "auth/oob/grant": 4,
  "auth/step-up/approve-response": 7,
  "task-consent/decision": 2,
  "confirm/response": 1,
};

export type ProofPurpose = "assertionMethod" | "authentication";

/** The purpose a Trust-Task document of type `typeUri` must be signed for. */
export function proofPurposeForDocumentType(typeUri: string): ProofPurpose {
  if (typeof typeUri !== "string" || !typeUri.startsWith(REGISTRY_PREFIX)) {
    return "authentication";
  }
  if (typeUri.includes("#")) return "authentication";
  const rest = typeUri.slice(REGISTRY_PREFIX.length);
  const m = /^(.+)\/(\d+)\.(\d+)$/.exec(rest);
  if (!m) return "authentication";
  const slug = m[1] as string;
  if (!ATTESTATION_SLUGS.includes(slug)) return "authentication";
  const last = ASSERTION_METHOD_VERSIONS[slug];
  const major = Number(m[2]);
  const minor = Number(m[3]);
  return last !== undefined && major === 0 && minor >= 1 && minor <= last ? "assertionMethod" : "authentication";
}
