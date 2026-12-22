/// <reference types="chrome" />

// The work behind a page's `window.vtaWallet.payments.*` — the offscreen
// document's half.
//
// The background has already checked that the page is the community's portal
// and which of the member's identities it is for, and the person approved with
// the approver's gesture (`payments-page.ts`). This module has the member's
// agent sign `payments/community/approvers/enrol/start` and `…/finish` as the
// vault entry they sign in with, and sends each to the community; every reply
// is checked against the community's verified DID document. The approver's
// own statement is signed between the two by the approver store
// (`sign-enrol`), never here.

import { vaultSignTrustTask } from "@openvtc/pnm-core";
import {
  OobRefusedError,
  assertSignedAsSent,
  buildPaymentApproverFinish,
  buildPaymentApproverStart,
  paymentApproverEnrolledOf,
  paymentApproverHeldOf,
  paymentApproverStartOf,
  postCommunityTask,
  type OobDocument,
} from "@openvtc/pnm-core/vtc";

import type { OffscreenPaymentsPageOp } from "./bridge-protocol.js";
import { PageRefusal, trustTaskLocalCode } from "./page-error.js";
import { identitiesAt, resolveCommunity, type DirectoryPageDeps } from "./directory-page-offscreen.js";

/** The same as the directory's: the member's agent, their identities, and the
 *  community resolved and verified afresh. */
export type PaymentsPageDeps = Pick<DirectoryPageDeps, "agent" | "identities" | "community" | "fetch" | "now">;

/** What the community said, in the person's words. Never the raw code alone. */
function refusalWords(e: unknown, community: string): Error {
  if (!(e instanceof OobRefusedError)) return e instanceof Error ? e : new Error(String(e));
  const local = e.code.slice(e.code.lastIndexOf(":") + 1);
  const said: Record<string, string> = {
    tooManyApprovers: `You already have five approval devices at ${community}. Remove one from its portal first.`,
    approverAlreadyBound: `This wallet's approver is already bound at ${community} — to you, where it approves your payments already, or to another identity you use there.`,
    approverNotDistinct: `${community} will not take this wallet's approver: it is a key you already sign with there.`,
    enrollmentNotFound: `The enrolment at ${community} lapsed before it finished. Try again.`,
    enrollmentCoolingOff: `Your last approval device at ${community} was removed less than 72 hours ago, so a new one cannot be added yet.`,
    statementInvalid: `${community} did not accept this wallet's proof. Try again.`,
    walletUnavailable: `${community} does not hold payment cards.`,
    permissionDenied: `${community} doesn't count you as an active member signing as yourself.`,
  };
  return new PageRefusal(said[local] ?? `${community} refused (${e.code}).`, trustTaskLocalCode(e.code) ?? "unclassified");
}

/** Run one payments operation. Throws with a message fit for the page. */
export async function runPaymentsPageOp(
  deps: PaymentsPageDeps,
  vta: { vtaDid: string; restBaseUrl?: string },
  op: OffscreenPaymentsPageOp,
): Promise<unknown> {
  const now = deps.now ?? Date.now;
  const community = (hostDid: string) => (deps.community ?? ((d) => resolveCommunity(d, now)))(hostDid);
  if (op.op === "portal") {
    const { portalOrigin, endpoint } = await community(op.hostDid);
    return { portalOrigin, endpoint };
  }
  const entries = identitiesAt(await deps.identities(vta.vtaDid, vta.restBaseUrl), op.hostDid);
  if (op.op === "members") {
    return entries.map((e) => ({ did: e.principalDid as string, communityName: e.label?.trim() || "This community" }));
  }

  const entry = entries.find((e) => e.principalDid === op.member);
  if (!entry) throw new PageRefusal("The wallet holds no such identity for this community.", "identityUnknown");
  const name = entry.label?.trim() || "This community";
  const verified = await community(op.hostDid);
  const sendOpts = {
    vtcDid: op.hostDid,
    vtcDocument: verified.document,
    trustTaskEndpoint: verified.endpoint,
    ...(deps.fetch ? { fetch: deps.fetch } : {}),
  };
  const { sender, holder, service } = await deps.agent(vta.vtaDid, vta.restBaseUrl);

  // One document to the community, as the member — never a delegated key.
  const asMember = async (unsigned: OobDocument, label: string): Promise<unknown> => {
    const { signedEnvelope } = await vaultSignTrustTask(sender, {
      holder,
      service,
      entryId: entry.id,
      unsignedEnvelope: unsigned as never,
    });
    const signed = assertSignedAsSent(unsigned, signedEnvelope, "authentication");
    const reply = await postCommunityTask<unknown>(signed, sendOpts, label, "authentication");
    return reply.doc.payload;
  };

  try {
    if (op.op === "start") {
      return paymentApproverStartOf(
        await asMember(buildPaymentApproverStart(op.member, op.hostDid), "payments/community/approvers/enrol/start"),
        op.hostDid,
      );
    }
    let finished: unknown;
    try {
      finished = await asMember(
        buildPaymentApproverFinish(op.member, op.hostDid, op.enrollmentId, op.approverDid, op.statement, op.label),
        "payments/community/approvers/enrol/finish",
      );
    } catch (e) {
      // Held for one of the member's existing devices (rule 7): an answer, not
      // a failure. The background keeps the enrolment and the page shows the link.
      const handoff = paymentApproverHeldOf(e);
      if (handoff) return { held: { stepUpHandoff: handoff } };
      throw e;
    }
    return paymentApproverEnrolledOf(finished, op.approverDid);
  } catch (e) {
    throw refusalWords(e, name);
  }
}
