// The reader's half of the `step-up` trigger-link flow (VTI-LNK-125 – 131).
//
// A party acting for the person with a key they delegated — an assistant, say
// — is refused a gated act by a community, with the step-up inline and a
// single-use handle beside it. It shows the person a `step-up` link. This
// module is what the wallet does with that link once it has decided the
// community is one it holds an identity at:
//
//   1. `buildStepUpShow`: `auth/step-up/requests/show` — 0.2, or 0.1 to a
//      community that does not answer 0.2 (VTI-LNK-129) — issued by the
//      identity the wallet's records hold for the community — the step-up's
//      subject — carrying the handle as `handle` and as `parentThreadId`
//      (VTI-LNK-054, 129). The person's agent signs it as that identity, for
//      `authentication`. Never a key made for the exchange: the community
//      answers a handle only to a reading signed by its step-up's subject, and
//      refuses any other as it refuses an unknown handle, without spending it
//      (VTI-LNK-126). Signing as the subject links nothing new — the community
//      already knows that identity as the step-up's subject.
//   2. `checkStepUpShown`: the reply's `request` is a document in its own
//      right — the approve-request version the show version names, signed by
//      the community, addressed to the step-up's subject, unexpired — and its
//      `boundTo` is recomputed from the returned operation and the request's
//      challenge (VTI-LNK-130, VTI-APV-015). Nothing the party that made the
//      link said is taken; it never reaches the wallet.
//   3. `buildStepUpAnswer`: the approve-response the subject signs, at the
//      version the show version fixes, carrying the approver's statement, sent
//      to the community directly and never back through the link's producer
//      (VTI-LNK-131).
//
// Which show version reads the step-up is the wallet's to choose: the link
// carries the handle and not the hand-off's `show` member, which only the
// link's producer saw. The wallet reads with 0.2 and, where the community
// refuses that as a version or type it does not serve (`unsupportedVersion`,
// `unsupportedType`), reads again with 0.1 — the same handle, as the same
// identity (VTI-LNK-129: "MAY send 0.1 instead to a service that does not yet
// answer 0.2, under the same rules"). A refusal of the handle itself
// (`requests/show:notFound`) is final under either version: the reader stops
// with `step-up-gone` and tries nothing else.

import { vtcStepUpBoundTo } from "../trust-tasks/domain-digest.js";
import { separatesKeysByRole } from "../did/key-assurance.js";
import {
  TYPE_URI as REQUESTS_SHOW_0_1,
  type Payload as ShowPayload,
} from "../specs/auth/step-up/requests/show/0.1/payload.js";
import { TYPE_URI as REQUESTS_SHOW_0_2 } from "../specs/auth/step-up/requests/show/0.2/payload.js";
import { TYPE_URI as APPROVE_REQUEST_0_5 } from "../specs/auth/step-up/approve-request/0.5/payload.js";
import { TYPE_URI as APPROVE_REQUEST_0_7 } from "../specs/auth/step-up/approve-request/0.7/payload.js";
import {
  STEP_UP_APPROVE_RESPONSE_0_7,
  STEP_UP_APPROVE_RESPONSE_0_8,
  type StepUpApproveResponseType,
} from "../vta/step-up.js";
import { assertSignedByCommunity, OobReplyInvalidError, type OobDocument } from "./oob-sign-in.js";

export { REQUESTS_SHOW_0_1 as STEP_UP_REQUESTS_SHOW_0_1, REQUESTS_SHOW_0_2 as STEP_UP_REQUESTS_SHOW_0_2 };

/** A `requests/show` version this wallet reads a hand-off with. */
export type StepUpShowType = typeof REQUESTS_SHOW_0_1 | typeof REQUESTS_SHOW_0_2;

/** The show versions, in the order a read tries them: 0.2, then 0.1 for a
 *  community that does not answer 0.2 (VTI-LNK-129). */
export const STEP_UP_SHOW_TYPES: readonly StepUpShowType[] = [REQUESTS_SHOW_0_2, REQUESTS_SHOW_0_1];

/**
 * What each `requests/show` version fixes. Not negotiated: neither version
 * carries an `expects` to the wallet, so the request it returns and the answer
 * it takes are the show specification's own.
 *
 *  - show 0.1 returns an approve-request 0.5 and is answered with
 *    approve-response 0.7 (`assertionMethod`);
 *  - show 0.2 returns an approve-request 0.7 (consumer item 4) and is answered
 *    with approve-response 0.8 (`authentication`, producer item 5,
 *    VTI-KEY-089) — or 0.7 for a principal at level 1 whose key signs only for
 *    `assertionMethod` ({@link stepUpAnswerTypeFor}).
 */
const READING = {
  [REQUESTS_SHOW_0_1]: { request: APPROVE_REQUEST_0_5, answer: STEP_UP_APPROVE_RESPONSE_0_7 },
  [REQUESTS_SHOW_0_2]: { request: APPROVE_REQUEST_0_7, answer: STEP_UP_APPROVE_RESPONSE_0_8 },
} as const satisfies Record<StepUpShowType, { request: string; answer: StepUpApproveResponseType }>;

/** Whether `t` is a `requests/show` version this wallet reads with. Compared
 *  as a whole string: a version not in the table is not read with. */
export function isStepUpShowType(t: unknown): t is StepUpShowType {
  return typeof t === "string" && Object.prototype.hasOwnProperty.call(READING, t);
}

function readingFor(show: unknown): (typeof READING)[StepUpShowType] {
  if (!isStepUpShowType(show)) {
    throw new OobReplyInvalidError(
      `step-up request: ${String(show)} is not a requests/show version this wallet reads (${STEP_UP_SHOW_TYPES.join(", ")})`,
    );
  }
  return READING[show];
}

/** Whether a DID document lists a key under `authentication`. */
function listsAuthentication(doc: unknown): boolean {
  const auth = doc && typeof doc === "object" ? (doc as { authentication?: unknown }).authentication : undefined;
  return Array.isArray(auth) && auth.length > 0;
}

/**
 * The approve-response a step-up read with `show` is answered with.
 *
 * show 0.1 → 0.7. show 0.2 → 0.8, signed for `authentication` — except that
 * show 0.2 producer item 5 lets an agent answering for a principal at level 1
 * (`separatesKeysByRole` false) whose key signs only for `assertionMethod`
 * (its document lists nothing under `authentication`) send 0.7 instead, which
 * a VTC accepts beside 0.8. That exception needs the subject's verified DID
 * document; without one, or for any other document, the answer is 0.8.
 *
 * The wallet's own link flow passes no document: a community answers a 0.2
 * read only when the subject's proof verifies under `authentication` (show 0.2
 * consumer item 1), so a subject the read was answered for can sign 0.8.
 *
 * An unknown show version throws, so a caller learns it before the person is
 * asked anything.
 */
export function stepUpAnswerTypeFor(show: unknown, subjectDocument?: unknown): StepUpApproveResponseType {
  const { answer } = readingFor(show);
  if (
    answer === STEP_UP_APPROVE_RESPONSE_0_8 &&
    subjectDocument !== undefined &&
    !separatesKeysByRole(subjectDocument) &&
    !listsAuthentication(subjectDocument)
  ) {
    return STEP_UP_APPROVE_RESPONSE_0_7;
  }
  return answer;
}

/** A step-up the community's reply did not bear out, by the reason the flow
 *  stops with (VTI-LNK-130). */
export class StepUpHandoffError extends Error {
  constructor(
    readonly reason: "binding-mismatch" | "not-the-subject",
    message: string,
  ) {
    super(message);
    this.name = "StepUpHandoffError";
  }
}

function envelope<P>(type: string, issuer: string, recipient: string, payload: P): OobDocument<P> {
  return {
    id: globalThis.crypto.randomUUID(),
    type,
    issuer,
    recipient,
    issuedAt: new Date().toISOString(),
    payload,
  };
}

/** `auth/step-up/requests/show` at version `show` (0.2 unless given),
 *  unsigned: issuer the identity the wallet's records hold for the community
 *  (`subjectDid`, VTI-LNK-129), recipient the community, the handle as
 *  `payload.handle` and as `parentThreadId`. The person's agent signs it as
 *  that identity. Both versions carry the same payload. An unknown version
 *  throws. */
export function buildStepUpShow(
  subjectDid: string,
  vtcDid: string,
  handle: string,
  show: StepUpShowType = REQUESTS_SHOW_0_2,
): OobDocument<ShowPayload> {
  readingFor(show);
  return { ...envelope<ShowPayload>(show, subjectDid, vtcDid, { handle }), parentThreadId: handle };
}

/** Whether a community's refusal of a read says it does not serve that show
 *  version (`unsupportedVersion`, `unsupportedType` — the framework's codes,
 *  matched on the code's last segment), so the read may go again at 0.1
 *  (VTI-LNK-129). `requests/show:notFound` is not: it is the refusal of the
 *  handle, final under either version. */
export function isUnservedShowRefusal(code: unknown): boolean {
  if (typeof code !== "string") return false;
  const local = code.slice(code.lastIndexOf(":") + 1);
  return local === "unsupportedVersion" || local === "unsupportedType";
}

/** A step-up, read and checked. */
export interface ShownStepUp {
  /** The `requests/show` version the step-up was read with: it fixes the
   *  answer's version. */
  show: StepUpShowType;
  /** The step-up's subject: the identity the operation acts as. */
  subject: string;
  /** The approve-request payload, as the community signed it. */
  request: Record<string, unknown> & { subject: string; challenge: string; boundTo: string };
  /** The operation, exactly as the community received it. */
  operation: { type: string; payload: Record<string, unknown> };
  /** When the request stops being answerable (epoch ms). */
  expiresAt: number;
}

export interface StepUpShownExpectations {
  vtcDid: string;
  /** The community's verified DID document, the one the reply was checked
   *  against. */
  vtcDocument: Record<string, unknown>;
  /** Epoch milliseconds. */
  now: number;
}

/** The reply to either `requests/show` version: the same two members. */
export interface StepUpShowResponse {
  request: Record<string, unknown>;
  operation: { type: string; payload: Record<string, unknown> };
}

/**
 * Check the reply to `requests/show` at version `show` (VTI-LNK-130). The
 * `request` must be a document of the approve-request version that show
 * version returns — 0.5 for show 0.1, 0.7 for show 0.2 — that the community
 * signed (`authentication`, an operational proof), addressed to the step-up's
 * subject and unexpired; the binding recomputed from the returned operation and
 * its challenge must be the request's `boundTo`, or the flow stops
 * `binding-mismatch`. An unknown show version, and a malformed reply, throw
 * {@link OobReplyInvalidError}.
 */
export async function checkStepUpShown(
  reply: StepUpShowResponse,
  want: StepUpShownExpectations,
  show: StepUpShowType = REQUESTS_SHOW_0_2,
): Promise<ShownStepUp> {
  const bad = (what: string): never => {
    throw new OobReplyInvalidError(`step-up request: ${what}`);
  };
  const reading = readingFor(show);
  const doc = reply?.request as unknown as OobDocument<Record<string, unknown>> | undefined;
  if (!doc || typeof doc !== "object") bad("no request");
  if (doc!.type !== reading.request) bad(`a ${String(doc!.type)}, not the ${reading.request} ${show} returns`);
  if (doc!.issuer !== want.vtcDid) bad("not issued by the community");
  await assertSignedByCommunity(doc!, want.vtcDid, want.vtcDocument, "step-up request", "authentication");
  const p = doc!.payload;
  if (!p || typeof p !== "object") bad("no payload");
  const subject = p.subject;
  const challenge = p.challenge;
  const boundTo = p.boundTo;
  if (typeof subject !== "string" || typeof challenge !== "string" || typeof boundTo !== "string") {
    bad("no subject, challenge or binding");
  }
  if (doc!.recipient !== subject) bad("not addressed to its subject");
  const expiresAt = typeof doc!.expiresAt === "string" ? Date.parse(doc!.expiresAt) : Number.NaN;
  if (!Number.isFinite(expiresAt)) bad("no expiry");
  if (expiresAt <= want.now) bad("expired");
  const op = reply.operation;
  if (!op || typeof op.type !== "string" || !op.payload || typeof op.payload !== "object") {
    bad("no operation");
  }
  const recomputed = await vtcStepUpBoundTo(op.type, op.payload, challenge as string);
  if (recomputed !== boundTo) {
    throw new StepUpHandoffError(
      "binding-mismatch",
      "the step-up is not bound to the operation the community returned",
    );
  }
  return {
    show,
    subject: subject as string,
    request: p as ShownStepUp["request"],
    operation: { type: op.type, payload: op.payload as Record<string, unknown> },
    expiresAt,
  };
}

/** The approve-response the subject signs: approved, with the approver's
 *  statement as evidence, at the version the show it was read with fixes
 *  ({@link stepUpAnswerTypeFor}: 0.7 for show 0.1, 0.8 for show 0.2, or 0.7
 *  for a level-1 subject whose `subjectDocument` lists no `authentication`
 *  key). Unsigned; the person's agent signs it as the subject, for the purpose
 *  its type decides. */
export function buildStepUpAnswer(
  vtcDid: string,
  shown: ShownStepUp,
  statement: Record<string, unknown>,
  subjectDocument?: unknown,
): OobDocument {
  return envelope(stepUpAnswerTypeFor(shown.show, subjectDocument), shown.subject, vtcDid, {
    subject: shown.subject,
    challenge: shown.request.challenge,
    decision: "approved",
    evidence: { kind: "approverSigned", statement },
  });
}
