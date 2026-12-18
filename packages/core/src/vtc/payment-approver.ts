// A member's payment approval device at a community
// (`payments/community/approvers/enrol/{start,finish}/0.1`, the draft
// `payments/*` family on VTI's `payments` branch): a key that approves the
// member's own payments with the community's cards, and nothing else.
//
// Enrolling one is the member's own signature, never a portal sign-in key's:
// the device is what guards a payment against that key. The wallet signs both
// documents as the member, and the device's key proves it holds itself with an
// `auth/step-up/approver/attest` statement (`purpose: enrol`) over the start's
// challenge, bound to its enrolment id.

import { TYPE_URI as ENROL_START } from "../specs/affinidi/payments/community/approvers/enrol/start/0.1/payload.js";
import type { Response as EnrolStartResponse } from "../specs/affinidi/payments/community/approvers/enrol/start/0.1/payload.js";
import { TYPE_URI as ENROL_FINISH } from "../specs/affinidi/payments/community/approvers/enrol/finish/0.1/payload.js";
import type {
  Payload as EnrolFinishPayload,
  Response as EnrolFinishResponse,
} from "../specs/affinidi/payments/community/approvers/enrol/finish/0.1/payload.js";

import { OobReplyInvalidError, type OobDocument } from "./oob-sign-in.js";

export type { EnrolStartResponse as PaymentApproverEnrolStart, EnrolFinishResponse as PaymentApproverEnrolled };
export { ENROL_START as PAYMENT_APPROVER_ENROL_START, ENROL_FINISH as PAYMENT_APPROVER_ENROL_FINISH };

/** A label the member chose: 1–64 characters. */
export function isPaymentApproverLabel(v: unknown): v is string {
  return typeof v === "string" && v.length >= 1 && v.length <= 64;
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

/** `enrol/start`, unsigned, as the member. */
export function buildPaymentApproverStart(memberDid: string, vtcDid: string): OobDocument<Record<string, never>> {
  return envelope(ENROL_START, memberDid, vtcDid, {});
}

/** `enrol/finish`, unsigned, as the member, carrying the device's statement
 *  exactly as it was signed. */
export function buildPaymentApproverFinish(
  memberDid: string,
  vtcDid: string,
  enrollmentId: string,
  approverDid: string,
  statement: Record<string, unknown>,
  label?: string,
): OobDocument<EnrolFinishPayload> {
  return envelope(ENROL_FINISH, memberDid, vtcDid, {
    enrollmentId,
    approverDid,
    ...(label !== undefined ? { label } : {}),
    statement,
  } as EnrolFinishPayload);
}

/** The enrolment `start` opened. Its `audience` must be the community the wallet
 *  sent to: the statement is signed for it. */
export function paymentApproverStartOf(res: unknown, vtcDid: string): EnrolStartResponse {
  const r = res as Partial<EnrolStartResponse> | undefined;
  if (!r || typeof r.enrollmentId !== "string" || r.enrollmentId === "" || r.enrollmentId.length > 128) {
    throw new OobReplyInvalidError("approvers/enrol/start: no enrollmentId");
  }
  if (typeof r.challenge !== "string" || r.challenge.length < 16 || r.challenge.length > 256) {
    throw new OobReplyInvalidError("approvers/enrol/start: no challenge");
  }
  if (r.audience !== vtcDid) {
    throw new OobReplyInvalidError("approvers/enrol/start: audience is not the community");
  }
  if (typeof r.expiresAt !== "string" || Number.isNaN(Date.parse(r.expiresAt))) {
    throw new OobReplyInvalidError("approvers/enrol/start: no expiresAt");
  }
  return { enrollmentId: r.enrollmentId, challenge: r.challenge, audience: r.audience, expiresAt: r.expiresAt };
}

/** The binding `finish` wrote. It must name the device the wallet enrolled. */
export function paymentApproverEnrolledOf(res: unknown, approverDid: string): EnrolFinishResponse {
  const r = res as Partial<EnrolFinishResponse> | undefined;
  const a = r?.approver;
  if (!a || a.approverDid !== approverDid) {
    throw new OobReplyInvalidError("approvers/enrol/finish: not the device enrolled");
  }
  if (typeof a.enrolledAt !== "string") throw new OobReplyInvalidError("approvers/enrol/finish: no enrolledAt");
  return { approver: a } as EnrolFinishResponse;
}
