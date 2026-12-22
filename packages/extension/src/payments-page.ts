// A page's `window.vtaWallet.payments.*` — the background's half.
//
// `payments/community/approvers/enrol/{start,finish}/0.1` (the draft
// `payments/*` family): this wallet's approver for a community becomes one of
// the member's payment approval devices there. When the member pays from the
// community's portal, the community asks for the member's own approval on such
// a device; it answers only the member's own card payments, never an
// administrative act. A portal sign-in key may never enrol one: the device is
// what guards a payment against that key. So a page asks, and everything it
// asks passes these, in this order, before anything is signed:
//
//   1. **The call is well formed** (`paymentsPageParamsRefusal`).
//   2. **The page is the community's portal**: its browser-attested origin is
//      the origin of `hostDid`'s verified `SignInPortal` (`portalRefusal`), and
//      the wallet may reach the community's endpoint.
//   3. **The member is the wallet's**: one of the identities the member signs
//      in with at this community, never one the page names that the wallet
//      does not hold.
//   4. **The person decides**, in the approver's own window, with its gesture:
//      the community, the identity, the device and what it will approve. A
//      closed window, or no gesture, is a refusal.
//
// Only then does the member's agent sign `start`, the approver sign its
// enrolment statement over the start's challenge (bound to its enrolment id),
// and the member's agent sign `finish`.
//
// The member's first device is bound on that `finish`. A later one is **held**
// by the community until a device the member already has approves it
// (`enrol/finish` rule 7): the wallet keeps what it sent (`HeldEnrolment`, in
// session storage, since the worker may be torn down while the member walks to
// their phone) and answers the page `held`, with the community's hand-off. The
// page shows the `step-up` link; once the member says they approved it, it
// calls again with `resume`, and the wallet sends the **same** `finish` again —
// passing gates 1–3 again, for the same page, community and member, at most
// `MAX_RESENDS` times and only until `heldUntil`. Nothing is signed by the
// approver on a resume, so the person is not asked again: they decided at the
// first call, and the device being added cannot approve itself. The approver key is the wallet's own
// for this community, chosen by the audience — never named by the page — and
// it never leaves the offscreen document. An error is a sentence.
//
// Written against injected dependencies, not `chrome.*`, so the gates are
// tested as they run.

import type {
  OffscreenPaymentsPageOp,
  OffscreenPaymentsPageResponse,
  PagePaymentApproverHeld,
  PagePaymentApproverResult,
  PagePaymentApproverView,
  PaymentsPageOp,
  RuntimePaymentsPageResponse,
} from "./bridge-protocol.js";
import type { ApproverConsentRequest } from "./approver-policy.js";
import { portalRefusal } from "./git-page.js";
import { PageRefusal, forwardedCode, pageFailure, type PageErrorCode } from "./page-error.js";

/** The active VTA connection, as the background reads it. */
export interface ActiveVta {
  vtaDid: string;
  restBaseUrl?: string;
}

/** What the approver's offscreen half answers (`OFFSCREEN_STEP_UP_APPROVER`). */
export type ApproverReply = { ok: true; result: Record<string, unknown> } | { ok: false; error: string; code?: string };

/** What the wallet sent for an enrolment the community holds, kept until it
 *  binds, is refused, or lapses. Not secret: the statement is bound to this
 *  enrolment and this community. */
export interface HeldEnrolment {
  origin: string;
  hostDid: string;
  member: string;
  enrollmentId: string;
  approverDid: string;
  statement: Record<string, unknown>;
  label?: string;
  /** Epoch milliseconds. */
  heldUntil: number;
  resends: number;
}

/** How long the community holds a later enrolment (VTC `HELD_TTL_SECS`). */
export const HELD_FOR_MS = 15 * 60 * 1000;
/** Each resend that is held again writes a notice to the member's devices, so
 *  a page may not resend without end. */
export const MAX_RESENDS = 5;

export interface PaymentsPageDeps {
  /** The agent that answers `origin`: the one its sign-in went through, else
   *  the active one. */
  active(origin: string): Promise<{ ok: true; vta: ActiveVta } | { ok: false; error: string; code?: PageErrorCode }>;
  offscreen(vta: ActiveVta, op: OffscreenPaymentsPageOp): Promise<OffscreenPaymentsPageResponse>;
  /** Whether the wallet holds a host permission for `url`'s origin. */
  canReach(url: string): Promise<boolean>;
  /** The wallet's approver DID for `audience`, when it has one yet. Prompts
   *  for nothing. */
  approverDid(audience: string): Promise<string | undefined>;
  /** Raise the approver prompt and wait for the gesture. A closed window, or
   *  no PRF output, is a denial. */
  prompt(view: ApproverConsentRequest): Promise<{ approved: boolean; prfOutputB64u?: string }>;
  /** Sign the approver's enrolment statement (`sign-enrol`). */
  signEnrol(
    params: { audience: string; subject: string; purpose: "enrol"; challenge: string; boundTo: string },
    prfOutputB64u: string,
  ): Promise<ApproverReply>;
  /** Session storage for held enrolments, by enrolment id. */
  held: {
    get(enrollmentId: string): Promise<HeldEnrolment | undefined>;
    put(h: HeldEnrolment): Promise<void>;
    remove(enrollmentId: string): Promise<void>;
  };
  now(): number;
}

const MAX_DID = 2048;

function isDid(v: unknown): v is string {
  return typeof v === "string" && v.startsWith("did:") && v.length <= MAX_DID;
}

/** Why `raw` is not a call this channel serves, or `null`. Members other than
 *  those named are refused, so nothing extra reaches the work. */
export function paymentsPageParamsRefusal(raw: unknown): string | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "the call must be an object";
  const p = raw as Record<string, unknown>;
  if (p.op !== "enrolApprover") return "unknown payments operation";
  for (const k of Object.keys(p)) {
    if (!["op", "hostDid", "member", "label", "resume"].includes(k)) return `enrolApprover takes no \`${k}\``;
  }
  if (!isDid(p.hostDid)) return "hostDid must be a DID";
  if (p.member !== undefined && !isDid(p.member)) return "member must be a DID";
  if (p.label !== undefined && (typeof p.label !== "string" || p.label.length < 1 || p.label.length > 64)) {
    return "label must be 1–64 characters";
  }
  if (p.resume !== undefined && (typeof p.resume !== "string" || p.resume.length < 1 || p.resume.length > 128)) {
    return "resume must be an enrolment id";
  }
  return null;
}

/** How long a community's resolved portal is trusted before it is resolved again. */
const PORTAL_CACHE_MS = 5 * 60 * 1000;

class PaymentsPageRefusal extends PageRefusal {}

interface Identity {
  did: string;
  communityName: string;
}

export class PaymentsPageGates {
  private readonly portals = new Map<string, { portalOrigin: string; endpoint: string; at: number }>();

  constructor(private readonly deps: PaymentsPageDeps) {}

  private async offscreen(vta: ActiveVta, op: OffscreenPaymentsPageOp): Promise<unknown> {
    const res = await this.deps.offscreen(vta, op);
    if (!res.ok) throw new PaymentsPageRefusal(res.error, forwardedCode(res.code));
    return res.result;
  }

  private async portal(vta: ActiveVta, hostDid: string): Promise<{ portalOrigin: string; endpoint: string }> {
    const now = this.deps.now();
    const hit = this.portals.get(hostDid);
    if (hit && now - hit.at < PORTAL_CACHE_MS) return hit;
    const got = (await this.offscreen(vta, { op: "portal", hostDid })) as { portalOrigin: string; endpoint: string };
    this.portals.set(hostDid, { ...got, at: now });
    return got;
  }

  /** One `payments.*` call from a page at `origin` (browser-attested). */
  async handle(origin: string, raw: unknown): Promise<RuntimePaymentsPageResponse> {
    try {
      const malformed = paymentsPageParamsRefusal(raw);
      if (malformed) return { ok: false, error: malformed, code: "invalidCall" };
      const p = raw as PaymentsPageOp;
      return { ok: true, result: p.resume !== undefined ? await this.resume(origin, p) : await this.enrol(origin, p) };
    } catch (e) {
      return pageFailure(e);
    }
  }

  /** Gates 2 and 3: the page is the portal, and the identity is the wallet's. */
  private async gate(origin: string, p: PaymentsPageOp): Promise<{ vta: ActiveVta; who: Identity }> {
    const active = await this.deps.active(origin);
    if (!active.ok) throw new PaymentsPageRefusal(active.error, active.code ?? "notConnected");
    const vta = active.vta;
    const { portalOrigin, endpoint } = await this.portal(vta, p.hostDid);
    const refusal = portalRefusal(origin, p.hostDid, portalOrigin);
    if (refusal) throw new PaymentsPageRefusal(refusal, "originNotPermitted");
    if (!(await this.deps.canReach(endpoint))) {
      throw new PaymentsPageRefusal(
        `The wallet may not reach ${new URL(endpoint).origin} yet. Allow it from the wallet's popup, then try again.`,
        "hostPermissionRequired",
      );
    }
    const members = ((await this.offscreen(vta, { op: "members", hostDid: p.hostDid })) as Identity[]).filter(
      (m) => m.did !== p.hostDid,
    );
    let who: Identity | undefined;
    if (p.member !== undefined) {
      who = members.find((m) => m.did === p.member);
      if (!who) throw new PaymentsPageRefusal("The wallet holds no such identity for this community.", "identityUnknown");
    } else if (members.length === 1) {
      who = members[0]!;
    } else {
      throw members.length === 0
        ? new PaymentsPageRefusal("The wallet holds no identity you use at this community.", "identityUnknown")
        : new PaymentsPageRefusal(
            "You use more than one identity at this community: sign in with the one to enrol for.",
            "identityAmbiguous",
          );
    }
    return { vta, who };
  }

  /** Send `finish` and read its answer: the device bound, or held (kept, and
   *  the page told). Any refusal forgets the held enrolment. */
  private async finish(vta: ActiveVta, h: HeldEnrolment): Promise<PagePaymentApproverResult> {
    let res: unknown;
    try {
      res = await this.offscreen(vta, {
        op: "finish",
        hostDid: h.hostDid,
        member: h.member,
        enrollmentId: h.enrollmentId,
        approverDid: h.approverDid,
        statement: h.statement,
        ...(h.label !== undefined ? { label: h.label } : {}),
      });
    } catch (e) {
      await this.deps.held.remove(h.enrollmentId);
      throw e;
    }
    const held = (res as { held?: { stepUpHandoff: PagePaymentApproverHeld["held"]["stepUpHandoff"] } }).held;
    if (held) {
      await this.deps.held.put(h);
      return {
        held: {
          enrollmentId: h.enrollmentId,
          stepUpHandoff: held.stepUpHandoff,
          heldUntil: new Date(h.heldUntil).toISOString(),
        },
      };
    }
    await this.deps.held.remove(h.enrollmentId);
    const a = (res as { approver: PagePaymentApproverView }).approver;
    return { approverDid: a.approverDid, enrolledAt: a.enrolledAt, ...(a.label !== undefined ? { label: a.label } : {}) };
  }

  /** The same `finish` again, for the page, community and member it was held for. */
  private async resume(origin: string, p: PaymentsPageOp): Promise<PagePaymentApproverResult> {
    const { vta, who } = await this.gate(origin, p);
    const h = await this.deps.held.get(p.resume!);
    const lapsed = new PaymentsPageRefusal(
      "That enrolment is no longer waiting here. Add this wallet again.",
      "enrollmentNotFound",
    );
    if (!h || h.origin !== origin || h.hostDid !== p.hostDid || h.member !== who.did) throw lapsed;
    if (this.deps.now() >= h.heldUntil || h.resends >= MAX_RESENDS) {
      await this.deps.held.remove(h.enrollmentId);
      throw lapsed;
    }
    return this.finish(vta, { ...h, resends: h.resends + 1 });
  }

  private async enrol(origin: string, p: PaymentsPageOp): Promise<PagePaymentApproverResult> {
    const { vta, who } = await this.gate(origin, p);
    // Gate 4: the decision and the gesture, before anything is signed. The
    // gesture unseals the approver; it does not depend on the challenge the
    // community issues next (approver PRF domains).
    const known = await this.deps.approverDid(p.hostDid);
    const consent = await this.deps.prompt({
      kind: "paymentEnrol",
      origin,
      audience: p.hostDid,
      subject: who.did,
      communityName: who.communityName,
      ...(known !== undefined ? { approverDid: known } : {}),
      ...(p.label !== undefined ? { label: p.label } : {}),
    });
    if (!consent.approved || !consent.prfOutputB64u) {
      throw new PaymentsPageRefusal("You did not enrol this wallet to approve your payments.", "declined");
    }

    const started = (await this.offscreen(vta, { op: "start", hostDid: p.hostDid, member: who.did })) as {
      enrollmentId: string;
      challenge: string;
    };
    const signed = await this.deps.signEnrol(
      {
        audience: p.hostDid,
        subject: who.did,
        purpose: "enrol",
        challenge: started.challenge,
        boundTo: started.enrollmentId,
      },
      consent.prfOutputB64u,
    );
    if (!signed.ok) throw new PaymentsPageRefusal(signed.error, forwardedCode(signed.code));
    const approverDid = String(signed.result.approverDid);
    // The device shown, when the wallet had one already, is the one enrolled.
    if (known !== undefined && approverDid !== known) {
      throw new PaymentsPageRefusal("The wallet's approver changed while you were deciding. Try again.", "unclassified");
    }
    return this.finish(vta, {
      origin,
      hostDid: p.hostDid,
      member: who.did,
      enrollmentId: started.enrollmentId,
      approverDid,
      statement: signed.result.statement as Record<string, unknown>,
      ...(p.label !== undefined ? { label: p.label } : {}),
      heldUntil: this.deps.now() + HELD_FOR_MS,
      resends: 0,
    });
  }
}
