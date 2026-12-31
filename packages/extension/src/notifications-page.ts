// A page's `window.vtaWallet.notifications.*` — the background's half.
//
// A community's portal shows a member the notifications their agent holds of
// the events programme's kinds — an invitation to an event (`event`), to host a
// team booking page (`bookingHost`), a scheduling poll (`schedulingPoll`), a
// feedback form (`eventFeedback`), a request to speak (`eventSpeaker`);
// VTI-NTF-064 – 077. A notification carries no content (VTI-NTF-003), so the
// page is given only the reference — the thing's identifier, the task that
// opens it, its audience, period and status — and opens the thing itself, from
// the community, at the member's choice. The originator, any relayers and the
// delivering document stay with the wallet.
//
// Every call passes these, in this order, before the member's agent is asked
// anything:
//
//   1. **The call is well formed** (`notificationsPageParamsRefusal`).
//   2. **The page is the community's portal**: its browser-attested origin is
//      the origin of `hostDid`'s verified `SignInPortal`, and the wallet may
//      reach the community's endpoint.
//   3. **The member is the wallet's**: one of the identities the member signs
//      in with at this community, never one the page names that the wallet
//      does not hold. Only notifications this community holds the thing of,
//      addressed to that identity, are ever handed over.
//   4. For `answer`, **the person decides** in the wallet's own window — and,
//      accepting to speak, gives the name the programme shows. A closed window
//      is a refusal. Only then does the member's agent sign the answer as the
//      member and the wallet send it: the community refuses a portal's key for
//      these (VTI-BKG-061, VTI-EVT-305).
//
// Written against injected dependencies, not `chrome.*`, so the gates are
// tested as they run.

import { MAX_DID_CHARS } from "@openvtc/pnm-core/vtc";
import type { NotifiedReference } from "@openvtc/pnm-core/notifications";

import type {
  NotificationsPageOp,
  OffscreenNotificationsPageOp,
  OffscreenNotificationsPageResponse,
  PageHeldNotification,
  PageInvitationAnswerView,
  PageNotificationsView,
  RuntimeNotificationsPageResponse,
} from "./bridge-protocol.js";
import { portalRefusal } from "./directory-page.js";
import { PageRefusal, forwardedCode, pageFailure, type PageErrorCode } from "./page-error.js";

/** `chrome.storage.session` key prefix for an invitation prompt's view. */
export const NOTIFICATION_CONSENT_PREFIX = "notification-consent:";

/** The kinds a page may ask for. */
export const PAGE_NOTIFICATION_KINDS = ["event", "bookingHost", "schedulingPoll", "eventFeedback", "eventSpeaker"] as const;

/** The kinds `answer` takes: those only the member's own key answers. */
const ANSWERABLE = new Set<string>(["bookingHost", "eventSpeaker"]);

/** What the person is shown before an invitation is answered. */
export interface NotificationAnswerConsentView {
  kind: "invitationAnswer";
  /** The portal that asked. */
  origin: string;
  hostDid: string;
  communityName: string;
  /** The DID the answer is signed as. */
  member: string;
  invitation: "bookingHost" | "eventSpeaker";
  /** The booking page or the speaker request, by the community's identifier. */
  subjectId: string;
  accept: boolean;
}

/** The active VTA connection, as the background reads it. */
export interface ActiveVta {
  vtaDid: string;
  restBaseUrl?: string;
}

export interface NotificationsPageDeps {
  /** The agent that answers `origin`: the one its sign-in went through, else
   *  the active one. Omitted for a wallet surface with no page behind it. */
  active(origin?: string): Promise<{ ok: true; vta: ActiveVta } | { ok: false; error: string; code?: PageErrorCode }>;
  offscreen(vta: ActiveVta, op: OffscreenNotificationsPageOp): Promise<OffscreenNotificationsPageResponse>;
  /** Whether the wallet holds a host permission for `url`'s origin. */
  canReach(url: string): Promise<boolean>;
  /** Raise the prompt and wait. A closed window is a denial. Accepting to
   *  speak answers with the name the member typed. */
  prompt(view: NotificationAnswerConsentView): Promise<{ approved: boolean; answerText?: string }>;
  now(): number;
}

/** A record id the agent mints: short, URL-safe. */
const RECORD_ID = /^[A-Za-z0-9_:.-]{1,128}$/;

function isDid(v: unknown): v is string {
  return typeof v === "string" && v.startsWith("did:") && v.length <= MAX_DID_CHARS;
}

const MEMBERS: Record<NotificationsPageOp["op"], string[]> = {
  list: ["op", "hostDid", "member", "kinds"],
  answer: ["op", "hostDid", "member", "recordId", "accept"],
};

/** Why `raw` is not a call this channel serves, or `null`. Members other than
 *  those named are refused, so nothing extra reaches the work. */
export function notificationsPageParamsRefusal(raw: unknown): string | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "the call must be an object";
  const p = raw as Record<string, unknown>;
  const allowed = MEMBERS[p.op as NotificationsPageOp["op"]];
  if (!allowed || typeof p.op !== "string") return "unknown notifications operation";
  for (const k of Object.keys(p)) {
    if (!allowed.includes(k)) return `${p.op} takes no \`${k}\``;
  }
  if (!isDid(p.hostDid)) return "hostDid must be a DID";
  if (p.member !== undefined && !isDid(p.member)) return "member must be a DID";
  if (p.op === "list") {
    if (
      p.kinds !== undefined &&
      (!Array.isArray(p.kinds) ||
        p.kinds.length === 0 ||
        !p.kinds.every((k) => typeof k === "string" && (PAGE_NOTIFICATION_KINDS as readonly string[]).includes(k)))
    ) {
      return `kinds must name some of ${PAGE_NOTIFICATION_KINDS.join(", ")}`;
    }
    return null;
  }
  if (typeof p.recordId !== "string" || !RECORD_ID.test(p.recordId)) return "recordId must be a notification record id";
  if (typeof p.accept !== "boolean") return "accept must be true or false";
  return null;
}

/** How long a community's resolved portal is trusted before it is resolved again. */
const PORTAL_CACHE_MS = 5 * 60 * 1000;

class NotificationsPageRefusal extends PageRefusal {}

/** The reference a page is given: nothing the notification does not carry,
 *  and nothing of who sent or passed it on. */
export function pageNotificationOf(n: NotifiedReference): PageHeldNotification {
  return {
    recordId: n.recordId,
    kind: n.kind,
    subjectId: n.subjectId,
    openWith: n.openWith,
    audience: n.audience,
    status: n.status,
    ...(n.validFrom !== undefined ? { validFrom: n.validFrom } : {}),
    ...(n.validUntil !== undefined ? { validUntil: n.validUntil } : {}),
    receivedAt: n.receivedAt,
    dismissed: n.dismissed,
    answerable: ANSWERABLE.has(n.kind) && n.status === "available",
  };
}

export class NotificationsPageGates {
  private readonly portals = new Map<string, { portalOrigin: string; endpoint: string; at: number }>();

  constructor(private readonly deps: NotificationsPageDeps) {}

  private async offscreen(vta: ActiveVta, op: OffscreenNotificationsPageOp): Promise<unknown> {
    const res = await this.deps.offscreen(vta, op);
    if (!res.ok) throw new NotificationsPageRefusal(res.error, forwardedCode(res.code));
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

  /** One `notifications.*` call from a page at `origin` (browser-attested). */
  async handle(origin: string, raw: unknown): Promise<RuntimeNotificationsPageResponse> {
    try {
      const malformed = notificationsPageParamsRefusal(raw);
      if (malformed) return { ok: false, error: malformed, code: "invalidCall" };
      const p = raw as NotificationsPageOp;
      if (p.op === "list") return { ok: true, result: await this.list(origin, p) };
      return { ok: true, result: await this.answer(origin, p) };
    } catch (e) {
      return pageFailure(e);
    }
  }

  /** Gates 2 and 3. */
  private async admit(origin: string, p: { hostDid: string; member?: string }): Promise<{ vta: ActiveVta; member: string }> {
    const active = await this.deps.active(origin);
    if (!active.ok) throw new NotificationsPageRefusal(active.error, active.code ?? "notConnected");
    const vta = active.vta;
    const { portalOrigin, endpoint } = await this.portal(vta, p.hostDid);
    const refusal = portalRefusal(origin, p.hostDid, portalOrigin);
    if (refusal) throw new NotificationsPageRefusal(refusal, "originNotPermitted");
    if (!(await this.deps.canReach(endpoint))) {
      throw new NotificationsPageRefusal(
        `The wallet may not reach ${new URL(endpoint).origin} yet. Allow it from the wallet's popup, then try again.`,
        "hostPermissionRequired",
      );
    }
    const members = ((await this.offscreen(vta, { op: "members", hostDid: p.hostDid })) as string[]).filter(
      (m) => m !== p.hostDid,
    );
    if (p.member !== undefined) {
      if (!members.includes(p.member)) {
        throw new NotificationsPageRefusal("The wallet holds no such identity for this community.", "identityUnknown");
      }
      return { vta, member: p.member };
    }
    if (members.length === 1) return { vta, member: members[0]! };
    throw members.length === 0
      ? new NotificationsPageRefusal("The wallet holds no identity you use at this community.", "identityUnknown")
      : new NotificationsPageRefusal(
          "You use more than one identity at this community: sign in with the one you are using here.",
          "identityAmbiguous",
        );
  }

  private async list(origin: string, p: Extract<NotificationsPageOp, { op: "list" }>): Promise<PageNotificationsView> {
    const { vta, member } = await this.admit(origin, p);
    const held = (await this.offscreen(vta, { op: "list", hostDid: p.hostDid, member })) as NotifiedReference[];
    const kinds = p.kinds ? new Set<string>(p.kinds) : null;
    return {
      notifications: held
        // The offscreen work filters already; checked again here, where the
        // page's answer is built, so a slip there hands over nothing.
        .filter((n) => n.community === p.hostDid && n.addressee === member)
        .filter((n) => !kinds || kinds.has(n.kind))
        .map(pageNotificationOf),
    };
  }

  private async answer(
    origin: string,
    p: Extract<NotificationsPageOp, { op: "answer" }>,
  ): Promise<PageInvitationAnswerView> {
    const { vta, member } = await this.admit(origin, p);
    // The invitation is read afresh from the member's agent: the page names a
    // record, never the community, the kind or the subject.
    const { held, communityName } = (await this.offscreen(vta, {
      op: "held",
      hostDid: p.hostDid,
      member,
      recordId: p.recordId,
    })) as { held: NotifiedReference; communityName: string };
    if (held.community !== p.hostDid || held.addressee !== member) {
      throw new NotificationsPageRefusal("No such notification is held for you at this community.", "notFound");
    }
    if (!ANSWERABLE.has(held.kind)) {
      throw new NotificationsPageRefusal(
        "Only an invitation to host a booking page or to speak is answered from the wallet.",
        "invalidCall",
      );
    }
    if (held.status !== "available") {
      throw new NotificationsPageRefusal("The community withdrew this invitation.", "notFound");
    }
    const invitation = held.kind as "bookingHost" | "eventSpeaker";

    // Gate 4.
    const decided = await this.deps.prompt({
      kind: "invitationAnswer",
      origin,
      hostDid: p.hostDid,
      communityName,
      member,
      invitation,
      subjectId: held.subjectId,
      accept: p.accept,
    });
    if (!decided.approved) throw new NotificationsPageRefusal("You did not answer the invitation.", "declined");
    const displayName = decided.answerText?.trim();
    if (invitation === "eventSpeaker" && p.accept && !displayName) {
      throw new NotificationsPageRefusal("A speaker is shown by a name; none was given.", "declined");
    }

    await this.offscreen(vta, {
      op: "answer",
      hostDid: p.hostDid,
      member,
      recordId: p.recordId,
      accept: p.accept,
      ...(invitation === "eventSpeaker" && p.accept && displayName ? { displayName } : {}),
    });
    return { kind: invitation, subjectId: held.subjectId, answer: p.accept ? "accepted" : "declined" };
  }
}
