// The half of the step-up ceremony that is not the relying party's exchange:
// verifying an approve-request that arrives signed, and building the signed
// approve-response that answers it.
//
// **It lives here, one layer below `rp-login/`, because two unrelated callers
// need it.** The did-hosting control plane answers `auth/step-up/start` with an
// approve-request; `persona/`'s disclosure gate gets one back inside a
// Trust-Task *refusal* from the agent. Same document family, same verification
// rules, same response — and `rp-login/` and `persona/` are the same layer, so
// neither can import the other.
//
// `rp-login/step-up.ts` re-exports every name here.
//
// The rule that makes this security-relevant rather than plumbing: a consumer
// MUST verify the approve-request's proof BEFORE surfacing its reason.
// Everything a human is shown, and everything the wallet signs over, comes out
// of the verified payload.

import { proofPurposeForDocumentType } from "../trust-tasks/purpose.js";
import { verifyTrustTaskProof } from "../trust-tasks/verify.js";
import { VtaClientError } from "./errors.js";
import type { TrustTask } from "./protocol.js";
import { asTaskSigner, type ChannelSigner } from "./trust-task.js";

import { TYPE_URI as APPROVE_RESPONSE_0_7 } from "../specs/auth/step-up/approve-response/0.7/payload.js";
import { TYPE_URI as APPROVE_RESPONSE_0_8 } from "../specs/auth/step-up/approve-response/0.8/payload.js";
import { TYPE_URI as APPROVE_REQUEST } from "../specs/auth/step-up/approve-request/0.5/payload.js";

/**
 * The approve-request version every party this wallet answers mints — the
 * agent (in a disclosure step-up refusal and in the one it pushes alike,
 * vta-service `step_up.rs`), the did-hosting control plane (embedded in its
 * `auth/step-up/start/0.2` reply) and a VTC's inline refusal
 * (`trust-tasks/approver-attest.ts`). One pinned version, matched with `===`:
 * a request of any other version is refused, whoever signed it.
 */
export const STEP_UP_APPROVE_REQUEST_TYPE = APPROVE_REQUEST;

/** The approve-request payload, verified out of the signed Trust-Task
 *  document by {@link verifyStepUpApproveRequest}. */
export interface StepUpApproveRequest {
  /** The VID whose session is being elevated — the wallet must speak for it. */
  subject: string;
  /** The session the RP wants elevated. Echoed into the response. */
  sessionId: string;
  /** RP-issued nonce the approve-response signs over. */
  challenge: string;
  /** Human-readable reason to surface for consent. */
  reason?: string;
}

export type VerifyStepUpApproveRequestResult =
  | {
      ok: true;
      /** Built ONLY from the verified document's payload. */
      request: StepUpApproveRequest;
      /** The proven signer (== the document's `issuer`). */
      issuer: string;
      expiresAt?: string;
    }
  | { ok: false; reason: string };

export interface VerifyStepUpApproveRequestOptions {
  /** The executors this wallet is enrolled with (its VTA DID(s) plus any
   *  operator-enrolled executor DIDs, e.g. the webvh control plane). The
   *  approve-request's proven signer must be in this set. */
  enrolledExecutorDids: readonly string[];
  /** Defaults to now. Injected for tests. */
  now?: Date;
}

/**
 * Verify an RP step-up approve-request before anything derived from it is
 * shown to a human or signed over.
 *
 * Spec rule: the `reason` is the basis of the user's consent decision, so
 * "consumers MUST verify the proof BEFORE surfacing the reason". Accordingly:
 *
 *  - the document is REQUIRED, and must be {@link STEP_UP_APPROVE_REQUEST_TYPE};
 *  - its Data-Integrity proof must verify (`eddsa-jcs-2022`,
 *    `proofPurpose: authentication` — a request is its issuer's operational
 *    message; `assertionMethod` is for the approver's attestation, the
 *    approve-response), the in-band `issuer` must equal the proven signer, and
 *    that signer must be an executor this wallet is enrolled with;
 *  - its `accepts` must list `didSigned`, the only evidence this wallet gives;
 *  - it must not have lapsed (`expiresAt` on the document or in the payload);
 *  - the returned request is built ONLY from the verified document.
 */
export async function verifyStepUpApproveRequest(
  doc: Record<string, unknown> | undefined,
  opts: VerifyStepUpApproveRequestOptions,
): Promise<VerifyStepUpApproveRequestResult> {
  const refuse = (reason: string): VerifyStepUpApproveRequestResult => ({ ok: false, reason });

  if (!doc || typeof doc !== "object") {
    return refuse("no signed approve-request document");
  }
  const type = doc.type;
  if (type !== STEP_UP_APPROVE_REQUEST_TYPE) {
    return refuse(`document type ${String(type)} is not ${STEP_UP_APPROVE_REQUEST_TYPE}`);
  }

  const verification = await verifyTrustTaskProof(doc, {
    expectedProofPurpose: "authentication",
  });
  if (!verification.verified || !verification.signer) {
    return refuse(verification.reason ?? "proof did not verify");
  }
  if (typeof doc.issuer !== "string" || doc.issuer !== verification.signer) {
    return refuse("issuer does not match the proven signer");
  }
  if (!opts.enrolledExecutorDids.includes(verification.signer)) {
    return refuse(
      `signed by ${verification.signer}, not an executor this wallet is enrolled with`,
    );
  }

  const payload = (doc.payload ?? {}) as {
    subject?: unknown;
    sessionId?: unknown;
    challenge?: unknown;
    reason?: unknown;
    expiresAt?: unknown;
    accepts?: unknown;
  };
  if (
    typeof payload.subject !== "string" ||
    typeof payload.sessionId !== "string" ||
    typeof payload.challenge !== "string"
  ) {
    return refuse("verified document is missing subject/sessionId/challenge");
  }
  // This wallet answers with `didSigned` evidence and nothing else. A request
  // that does not list it (the agent drops it once the subject holds a
  // passkey) would be refused `noGate` after the human approved — so say so
  // before they are asked.
  if (!Array.isArray(payload.accepts) || !payload.accepts.includes("didSigned")) {
    return refuse("the request does not accept a DID-signed approval, which is the one this wallet gives");
  }

  const now = opts.now ?? new Date();
  for (const at of [doc.expiresAt, payload.expiresAt]) {
    if (typeof at !== "string") continue;
    const expiry = new Date(at);
    if (Number.isNaN(expiry.getTime()) || expiry <= now) {
      return refuse(`approve-request lapsed at ${at}`);
    }
  }

  return {
    ok: true,
    issuer: verification.signer,
    request: {
      subject: payload.subject,
      sessionId: payload.sessionId,
      challenge: payload.challenge,
      // The reason a human may be shown comes from inside the signature.
      ...(typeof payload.reason === "string" ? { reason: payload.reason } : {}),
    },
    ...(typeof doc.expiresAt === "string"
      ? { expiresAt: doc.expiresAt }
      : typeof payload.expiresAt === "string"
        ? { expiresAt: payload.expiresAt }
        : {}),
  };
}

/**
 * The two `auth/step-up/approve-response` versions this wallet answers with —
 * the lock's recorded multi-version exception (CLAUDE.md, "Repo mechanics").
 *
 * They carry the same payload and differ only in the relationship the
 * approver's proof is made for: 0.7 is `assertionMethod`, 0.8 `authentication`
 * (approve-response/0.8, "Changes from 0.7"; VTI-KEY-089). Neither extends the
 * other, so an answer meets exactly one version's check. Both are live: the
 * did-hosting control plane accepts only 0.7, while the VTA and a VTC accept
 * 0.8 beside it and name it in a hold's `expects` (0.8 consumer item 6a).
 */
export const STEP_UP_APPROVE_RESPONSE_0_7 = APPROVE_RESPONSE_0_7;
export const STEP_UP_APPROVE_RESPONSE_0_8 = APPROVE_RESPONSE_0_8;

export type StepUpApproveResponseType =
  | typeof STEP_UP_APPROVE_RESPONSE_0_7
  | typeof STEP_UP_APPROVE_RESPONSE_0_8;

/** The version answered when the request names none: 0.7, which every relying
 *  party this wallet answers accepts. */
export const DEFAULT_STEP_UP_APPROVE_RESPONSE_TYPE: StepUpApproveResponseType =
  STEP_UP_APPROVE_RESPONSE_0_7;

const APPROVE_RESPONSE_FAMILY = "https://trusttasks.org/spec/auth/step-up/approve-response/";

function isStepUpApproveResponseType(t: unknown): t is StepUpApproveResponseType {
  return t === STEP_UP_APPROVE_RESPONSE_0_7 || t === STEP_UP_APPROVE_RESPONSE_0_8;
}

/** The type URI an `expects` entry names: a bare string or a next-step entry's
 *  `typeUri`, with a `#request` fragment taken as the request it names. Any
 *  other fragment (`#response`) names something that is not an answer. */
function expectsEntryType(entry: unknown): string | undefined {
  const uri =
    typeof entry === "string"
      ? entry
      : entry && typeof entry === "object" && typeof (entry as { typeUri?: unknown }).typeUri === "string"
        ? (entry as { typeUri: string }).typeUri
        : undefined;
  if (uri === undefined) return undefined;
  return uri.endsWith("#request") ? uri.slice(0, -"#request".length) : uri;
}

/**
 * Which `approve-response` version answers a step-up, from what the relying
 * party said it expects.
 *
 * `expects` is the `expects` list of the hold that carried the request
 * (`trust-task-next-step`, approve-request/0.7 "Inline delivery"): type URIs,
 * or entries with a `typeUri`. Its entries are alternatives.
 *
 *  - **absent** — the request named no version: 0.7, as every relying party
 *    this wallet answers accepts it (the did-hosting control plane accepts
 *    nothing else);
 *  - **names 0.8** — 0.8, whatever else it names. A relying party lists 0.8
 *    so that an approver who signs only for `authentication` can answer
 *    (0.8 consumer item 6a); answering 0.7 instead would put the approver's
 *    attestation key behind the approval it asked to keep it out of. Never
 *    downgraded;
 *  - **names 0.7 and not 0.8** — 0.7;
 *  - **anything else** — an empty list, a non-list, or one that names only
 *    other versions or other tasks — is refused: the relying party would
 *    refuse every answer this wallet can make, and it is better said before
 *    the human is asked.
 */
export function stepUpApproveResponseTypeFor(expects: unknown): StepUpApproveResponseType {
  if (expects === undefined) return DEFAULT_STEP_UP_APPROVE_RESPONSE_TYPE;
  if (!Array.isArray(expects) || expects.length === 0) {
    throw new VtaClientError(
      "e.client.parse",
      "step-up approve-request refused: its expects is not a list of the responses it accepts",
    );
  }
  const named = new Set(expects.map(expectsEntryType));
  if (named.has(STEP_UP_APPROVE_RESPONSE_0_8)) return STEP_UP_APPROVE_RESPONSE_0_8;
  if (named.has(STEP_UP_APPROVE_RESPONSE_0_7)) return STEP_UP_APPROVE_RESPONSE_0_7;
  const versions = [...named].filter(
    (t): t is string => typeof t === "string" && t.startsWith(APPROVE_RESPONSE_FAMILY),
  );
  throw new VtaClientError(
    "e.client.parse",
    `step-up approve-request refused: it expects ${
      versions.length > 0 ? versions.join(" or ") : "no approve-response"
    }, and this wallet answers only ${STEP_UP_APPROVE_RESPONSE_0_7} or ${STEP_UP_APPROVE_RESPONSE_0_8}`,
  );
}

/** Payload of the `approve-response` (0.7 or 0.8) the wallet signs. */
export interface StepUpApproveResponsePayload {
  subject: string;
  sessionId: string;
  challenge: string;
  decision: "approved" | "denied";
  deniedReason?: string;
}

export interface BuildStepUpApprovalArgs {
  /** Who answers — its `did` is the response `issuer`. It MUST be the DID
   *  the RP session authenticated as: the wallet's own key, or, for a site
   *  signed in to as a persona, a `TaskSigner` that signs through the VTA
   *  (which holds that persona's key and signs this type for
   *  `assertionMethod`, by the same rule as below). */
  signing: ChannelSigner;
  /** The RP's DID — bound in-band as `recipient` so the signed proof commits
   *  to this audience (SPEC §4.8.2). */
  rpDid: string;
  /** The verified approve-request being answered. */
  request: StepUpApproveRequest;
  /** The user's decision. */
  approved: boolean;
  /** Human-readable rationale, attached when the user denies. */
  deniedReason?: string;
  /** The version to answer with — {@link stepUpApproveResponseTypeFor} of
   *  what the request expects. Defaults to 0.7. */
  responseType?: StepUpApproveResponseType;
}

/**
 * Build and sign an `auth/step-up/approve-response` Trust-Task document, at
 * `args.responseType` (0.7 unless the request asked for 0.8).
 *
 * The DI proof (`eddsa-jcs-2022`) over the subject key is what the RP
 * verifies, and its purpose is the version's: `assertionMethod` for 0.7,
 * `authentication` for 0.8 (VTI-KEY-089). It comes from the document's type
 * ({@link proofPurposeForDocumentType}), the rule the VTA's
 * `vault/sign-trust-task` applies when a persona's key signs it there — so a
 * 0.8 answer is never signed by an attestation key, and a 0.7 one never by an
 * operational key the relying party would refuse.
 */
export async function buildStepUpApproval(
  args: BuildStepUpApprovalArgs,
): Promise<TrustTask<StepUpApproveResponsePayload> & { proof?: unknown }> {
  const type = args.responseType ?? DEFAULT_STEP_UP_APPROVE_RESPONSE_TYPE;
  // A typed field, checked anyway: a caller in plain JS (or a cast) must not
  // be able to mint a version no relying party was asked about.
  if (!isStepUpApproveResponseType(type)) {
    throw new VtaClientError("e.client.parse", `cannot answer a step-up as ${String(type)}`);
  }
  const decision: "approved" | "denied" = args.approved ? "approved" : "denied";
  const payload: StepUpApproveResponsePayload = {
    subject: args.request.subject,
    sessionId: args.request.sessionId,
    challenge: args.request.challenge,
    decision,
    ...(decision === "denied" && args.deniedReason ? { deniedReason: args.deniedReason } : {}),
  };

  const document: TrustTask<StepUpApproveResponsePayload> & { proof?: unknown } = {
    id: globalThis.crypto.randomUUID(),
    type,
    issuer: args.signing.did,
    recipient: args.rpDid,
    issuedAt: new Date().toISOString(),
    payload,
  };

  await asTaskSigner(args.signing).sign(document as TrustTask<unknown>, {
    proofPurpose: proofPurposeForDocumentType(type),
  });
  return document;
}
