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

import { OobRefusedError, OobReplyInvalidError, type OobDocument } from "./oob-sign-in.js";
import { STEP_UP_REQUESTS_SHOW_TYPE } from "./step-up-handoff.js";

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

/** A hand-off the community gave for a held enrolment: the handle another of
 *  the member's devices reads the pending step-up by. */
export interface PaymentApproverHandoff {
  handle: string;
  expiresAt: string;
  show: string;
}

/**
 * The hand-off, when `e` is `enrol/finish` held for one of the member's
 * existing approval devices (`enrol/finish` rule 7: a later device waits for
 * one the member already has): `permissionDenied` carrying
 * `details.stepUpHandoff`. `null` for any other refusal. The wallet only
 * passes it on; the device that reads it verifies the request it names.
 */
export function paymentApproverHeldOf(e: unknown): PaymentApproverHandoff | null {
  if (!(e instanceof OobRefusedError)) return null;
  if (e.code.slice(e.code.lastIndexOf(":") + 1) !== "permissionDenied") return null;
  const h = e.details?.stepUpHandoff as Record<string, unknown> | undefined;
  if (!h || typeof h !== "object") return null;
  if (h.show !== STEP_UP_REQUESTS_SHOW_TYPE) return null;
  if (typeof h.handle !== "string" || !/^[A-Za-z0-9_-]{16,64}$/.test(h.handle)) return null;
  if (typeof h.expiresAt !== "string" || Number.isNaN(Date.parse(h.expiresAt))) return null;
  return { handle: h.handle, expiresAt: h.expiresAt, show: h.show };
}
