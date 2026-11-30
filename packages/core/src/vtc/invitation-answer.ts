// Answering an invitation a community sent the member that only the member's
// own key may answer (VTI-BKG-061, VTI-EVT-305): hosting a team booking page
// (`vtc/booking/pages/hosts/{accept,leave}/0.1`) and speaking at an event
// (`vtc/events/speakers/{accept,decline}/0.1`). A portal's delegated key is
// refused for these by the community, so the wallet signs them as the member,
// after the member decided in the wallet's own window.
//
// Each builder returns the document unsigned, issued by the member to the
// community; the caller has the member's agent sign it and posts it.

import { TYPE_URI as HOSTS_ACCEPT } from "../specs/vtc/booking/pages/hosts/accept/0.1/payload.js";
import { TYPE_URI as HOSTS_LEAVE } from "../specs/vtc/booking/pages/hosts/leave/0.1/payload.js";
import { TYPE_URI as SPEAKERS_ACCEPT } from "../specs/vtc/events/speakers/accept/0.1/payload.js";
import { TYPE_URI as SPEAKERS_DECLINE } from "../specs/vtc/events/speakers/decline/0.1/payload.js";
import type { OobDocument } from "./oob-sign-in.js";

export {
  HOSTS_ACCEPT as BOOKING_HOSTS_ACCEPT_TYPE,
  HOSTS_LEAVE as BOOKING_HOSTS_LEAVE_TYPE,
  SPEAKERS_ACCEPT as EVENT_SPEAKERS_ACCEPT_TYPE,
  SPEAKERS_DECLINE as EVENT_SPEAKERS_DECLINE_TYPE,
};

/** The notification kinds whose invitation only the member's own key answers. */
export const ANSWERABLE_INVITATION_KINDS = ["bookingHost", "eventSpeaker"] as const;
export type AnswerableInvitationKind = (typeof ANSWERABLE_INVITATION_KINDS)[number];

/** The longest name a speaker is shown by (`EventSpeakerDisplayName`). */
export const SPEAKER_DISPLAY_NAME_MAX = 100;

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

/** The answer to an invitation, unsigned, as `member` to `community`.
 *  `subjectId` is the notification's subject: the booking page, or the speaker
 *  request. Declining a hosting invitation is leaving the page's team, which
 *  the community takes from an invitee as from a host. */
export function buildInvitationAnswer(
  kind: AnswerableInvitationKind,
  member: string,
  community: string,
  subjectId: string,
  answer: { accept: true; displayName?: string } | { accept: false },
): OobDocument<Record<string, unknown>> {
  if (kind === "bookingHost") {
    return envelope(answer.accept ? HOSTS_ACCEPT : HOSTS_LEAVE, member, community, { pageId: subjectId });
  }
  if (!answer.accept) return envelope(SPEAKERS_DECLINE, member, community, { speakerId: subjectId });
  const name = answer.displayName?.trim() ?? "";
  if (name.length === 0 || name.length > SPEAKER_DISPLAY_NAME_MAX) {
    throw new Error(`A speaker is shown by a name of 1 to ${SPEAKER_DISPLAY_NAME_MAX} characters.`);
  }
  return envelope(SPEAKERS_ACCEPT, member, community, { speakerId: subjectId, displayName: name });
}
