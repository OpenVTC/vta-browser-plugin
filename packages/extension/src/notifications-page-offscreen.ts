/// <reference types="chrome" />

// The work behind a page's `window.vtaWallet.notifications.*` — the offscreen
// document's half.
//
// The background has already checked that the page is the community's portal
// and which of the member's identities it is for (`notifications-page.ts`).
// Listing reads the member's own agent only (`vta/notifications/list/0.1`, in
// the context of the identity the member uses at the community): nothing is
// sent to the community, or to anyone else, because of it (VTI-NTF-053).
// Answering an invitation reads the notification afresh, then has the member's
// agent sign the answer as the member's vault entry and sends it to the
// community — a booking page's `hosts/{accept,leave}`, or an event's
// `speakers/{accept,decline}`.

import { vaultSignTrustTask, type TrustTaskSender } from "@openvtc/pnm-core";
import {
  notificationsListAll,
  notificationsShow,
  notifiedReferenceOf,
  type NotifiedReference,
} from "@openvtc/pnm-core/notifications";
import {
  OobRefusedError,
  assertSignedAsSent,
  buildInvitationAnswer,
  postCommunityTask,
} from "@openvtc/pnm-core/vtc";

import type { OffscreenNotificationsPageOp } from "./bridge-protocol.js";
import { identitiesAt, resolveCommunity, type DirectoryIdentity, type VerifiedCommunity } from "./directory-page-offscreen.js";
import { PageRefusal, trustTaskLocalCode } from "./page-error.js";

type SignTaskParties = Pick<Parameters<typeof vaultSignTrustTask>[1], "holder" | "service">;

export interface NotificationsPageDeps {
  /** The member's VTA session, and the wallet's identity and the VTA as its
   *  Trust Tasks address them. */
  agent(vtaDid: string, restBaseUrl?: string): Promise<{ sender: TrustTaskSender } & SignTaskParties>;
  /** The member's `didSelfIssued` vault entries. */
  identities(vtaDid: string, restBaseUrl?: string): Promise<DirectoryIdentity[]>;
  /** The VTA context the member's identity `did` lives in: where notifications
   *  addressed to it are held (VTI-NTF-050). */
  contextOf(vtaDid: string, restBaseUrl: string | undefined, did: string): Promise<string | null>;
  /** The community, resolved and verified afresh. Defaults to its DID document. */
  community?(hostDid: string): Promise<VerifiedCommunity>;
  fetch?: typeof fetch;
  now?(): number;
}

/** What the community said to an answer, in the person's words. */
function refusalWords(e: unknown, community: string): Error {
  if (!(e instanceof OobRefusedError)) return e instanceof Error ? e : new Error(String(e));
  const local = e.code.slice(e.code.lastIndexOf(":") + 1);
  const said: Record<string, string> = {
    notFound: `${community} no longer has this invitation for you.`,
    notMember: `${community} doesn't count you as an active member.`,
    notInvited: `${community} has no invitation of yours to answer.`,
    ownerCannotLeave: "You own this booking page, so you can't leave its team.",
    alreadyAnswered: "You already answered this invitation.",
  };
  return new PageRefusal(
    said[local] ?? `${community} didn't take your answer (${e.code}).`,
    trustTaskLocalCode(e.code) ?? "unclassified",
  );
}

/** Run one notifications operation. Throws with a message fit for the page. */
export async function runNotificationsPageOp(
  deps: NotificationsPageDeps,
  vta: { vtaDid: string; restBaseUrl?: string },
  op: OffscreenNotificationsPageOp,
): Promise<unknown> {
  const now = deps.now ?? Date.now;
  const community = (hostDid: string) => (deps.community ?? ((d) => resolveCommunity(d, now)))(hostDid);
  if (op.op === "portal") {
    const { portalOrigin, endpoint } = await community(op.hostDid);
    return { portalOrigin, endpoint };
  }
  const entries = identitiesAt(await deps.identities(vta.vtaDid, vta.restBaseUrl), op.hostDid);
  if (op.op === "members") return entries.map((e) => e.principalDid as string);

  const entry = entries.find((e) => e.principalDid === op.member);
  if (!entry) throw new PageRefusal("The wallet holds no such identity for this community.", "identityUnknown");
  const name = entry.label?.trim() || "This community";
  const contextId = await deps.contextOf(vta.vtaDid, vta.restBaseUrl, op.member);
  if (!contextId) {
    throw new PageRefusal("Your agent does not list the identity you signed in with here.", "identityUnknown");
  }
  const { sender, holder, service } = await deps.agent(vta.vtaDid, vta.restBaseUrl);
  const agent = { holder: { did: holder.did }, service: { did: service.did } };

  // Only what this community holds the thing of, addressed to this identity.
  const ours = (n: NotifiedReference | null): n is NotifiedReference =>
    n !== null && n.community === op.hostDid && n.addressee === op.member;

  if (op.op === "list") {
    const held = await notificationsListAll(sender, agent, contextId, { heldBy: op.hostDid });
    return held.map(notifiedReferenceOf).filter(ours);
  }

  const shown = notifiedReferenceOf((await notificationsShow(sender, agent, contextId, op.recordId)).item);
  if (!ours(shown)) throw new PageRefusal("No such notification is held for you at this community.", "notFound");
  if (op.op === "held") return { held: shown, communityName: name };

  // op.op === "answer": the kind and subject come from the held record.
  if (shown.kind !== "bookingHost" && shown.kind !== "eventSpeaker") {
    throw new PageRefusal("Only an invitation to host a booking page or to speak is answered here.", "invalidCall");
  }
  if (shown.status !== "available") throw new PageRefusal("The community withdrew this invitation.", "notFound");
  let unsigned;
  try {
    unsigned = buildInvitationAnswer(
      shown.kind,
      op.member,
      op.hostDid,
      shown.subjectId,
      op.accept ? { accept: true, ...(op.displayName ? { displayName: op.displayName } : {}) } : { accept: false },
    );
  } catch (e) {
    throw new PageRefusal(e instanceof Error ? e.message : String(e), "invalidCall");
  }
  const verified = await community(op.hostDid);
  const { signedEnvelope } = await vaultSignTrustTask(sender, {
    holder,
    service,
    entryId: entry.id,
    unsignedEnvelope: unsigned as never,
  });
  const signed = assertSignedAsSent(unsigned, signedEnvelope, "authentication");
  try {
    await postCommunityTask<unknown>(
      signed,
      {
        vtcDid: op.hostDid,
        vtcDocument: verified.document,
        trustTaskEndpoint: verified.endpoint,
        ...(deps.fetch ? { fetch: deps.fetch } : {}),
      },
      unsigned.type.slice(unsigned.type.indexOf("/spec/") + 6),
      "authentication",
    );
  } catch (e) {
    throw refusalWords(e, name);
  }
  return { answered: true };
}
