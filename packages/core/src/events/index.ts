// Events hosted by a person (VTI-PEV-001 – 037): the member's own agent holds
// an event they host as one of their identities, sends its invitations as that
// identity, and answers the invitees; and, on the other side, lists the
// invitations people sent the member and answers one as the invited identifier.
//
// Everything here is asked of the member's own agent. The agent does the
// sending: an invitation goes as the host (VTI-PEV-011), an answer as the
// invited identifier (VTI-PEV-034), and a host's reply is kept as a receipt.
// Listing the invitations sent to the member tells nobody anything; reading or
// answering one tells its host.
//
// The reference client is `pnm events` (verifiable-trust-infrastructure
// `vta-cli-common/src/commands/events.rs`).

import { minRelayBudgetMs } from "../vta/budget.js";
import type { SendOpts, TrustTaskSender } from "../vta/channel.js";
import { buildTrustTask } from "../vta/trust-task.js";

import {
  TYPE_URI as CREATE,
  RESPONSE_TYPE_URI as CREATE_RESPONSE,
  type VTAEventsCreatePayload,
  type VTAEventsCreateResponsePayload,
} from "../specs/vta/events/create/0.1/payload.js";
import {
  TYPE_URI as UPDATE,
  RESPONSE_TYPE_URI as UPDATE_RESPONSE,
  type VTAEventsUpdatePayload,
  type VTAEventsUpdateResponsePayload,
} from "../specs/vta/events/update/0.1/payload.js";
import {
  TYPE_URI as PUBLISH,
  RESPONSE_TYPE_URI as PUBLISH_RESPONSE,
  type VTAEventsPublishResponsePayload,
} from "../specs/vta/events/publish/0.1/payload.js";
import {
  TYPE_URI as CANCEL,
  RESPONSE_TYPE_URI as CANCEL_RESPONSE,
  type VTAEventsCancelResponsePayload,
} from "../specs/vta/events/cancel/0.1/payload.js";
import {
  TYPE_URI as DELETE,
  RESPONSE_TYPE_URI as DELETE_RESPONSE,
  type VTAEventsDeleteResponsePayload,
} from "../specs/vta/events/delete/0.1/payload.js";
import {
  TYPE_URI as LIST,
  RESPONSE_TYPE_URI as LIST_RESPONSE,
  type VTAEventsListPayload,
  type VTAEventsListResponsePayload,
} from "../specs/vta/events/list/0.1/payload.js";
import {
  TYPE_URI as SHOW,
  RESPONSE_TYPE_URI as SHOW_RESPONSE,
  type VTAEventsShowResponsePayload,
} from "../specs/vta/events/show/0.1/payload.js";
import {
  TYPE_URI as INVITATIONS_SEND,
  RESPONSE_TYPE_URI as INVITATIONS_SEND_RESPONSE,
  type VTAEventsInvitationsSendResponsePayload,
} from "../specs/vta/events/invitations/send/0.1/payload.js";
import {
  TYPE_URI as INVITATIONS_REVOKE,
  RESPONSE_TYPE_URI as INVITATIONS_REVOKE_RESPONSE,
  type VTAEventsInvitationsRevokeResponsePayload,
} from "../specs/vta/events/invitations/revoke/0.1/payload.js";
import {
  TYPE_URI as REGISTRATIONS_LIST,
  RESPONSE_TYPE_URI as REGISTRATIONS_LIST_RESPONSE,
  type VTAEventsRegistrationsListResponsePayload,
} from "../specs/vta/events/registrations/list/0.1/payload.js";
import {
  TYPE_URI as INVITED_LIST,
  RESPONSE_TYPE_URI as INVITED_LIST_RESPONSE,
  type VTAEventsInvitedListResponsePayload,
  type VtaInvitedEvent,
} from "../specs/vta/events/invited/list/0.1/payload.js";
import {
  TYPE_URI as INVITED_SHOW,
  RESPONSE_TYPE_URI as INVITED_SHOW_RESPONSE,
  type VTAEventsInvitedShowResponsePayload,
} from "../specs/vta/events/invited/show/0.1/payload.js";
import {
  TYPE_URI as INVITED_RESPOND,
  RESPONSE_TYPE_URI as INVITED_RESPOND_RESPONSE,
  type VTAEventsInvitedRespondPayload,
  type VTAEventsInvitedRespondResponsePayload,
} from "../specs/vta/events/invited/respond/0.1/payload.js";

export {
  CREATE as EVENTS_CREATE_TYPE,
  UPDATE as EVENTS_UPDATE_TYPE,
  PUBLISH as EVENTS_PUBLISH_TYPE,
  CANCEL as EVENTS_CANCEL_TYPE,
  DELETE as EVENTS_DELETE_TYPE,
  LIST as EVENTS_LIST_TYPE,
  SHOW as EVENTS_SHOW_TYPE,
  INVITATIONS_SEND as EVENTS_INVITATIONS_SEND_TYPE,
  INVITATIONS_REVOKE as EVENTS_INVITATIONS_REVOKE_TYPE,
  REGISTRATIONS_LIST as EVENTS_REGISTRATIONS_LIST_TYPE,
  INVITED_LIST as EVENTS_INVITED_LIST_TYPE,
  INVITED_SHOW as EVENTS_INVITED_SHOW_TYPE,
  INVITED_RESPOND as EVENTS_INVITED_RESPOND_TYPE,
};
export type {
  VTAEventsCreateResponsePayload,
  VTAEventsUpdateResponsePayload,
  VTAEventsPublishResponsePayload,
  VTAEventsCancelResponsePayload,
  VTAEventsDeleteResponsePayload,
  VTAEventsListResponsePayload,
  VTAEventsShowResponsePayload,
  VTAEventsInvitationsSendResponsePayload,
  VTAEventsInvitationsRevokeResponsePayload,
  VTAEventsRegistrationsListResponsePayload,
  VTAEventsInvitedListResponsePayload,
  VTAEventsInvitedShowResponsePayload,
  VTAEventsInvitedRespondResponsePayload,
  VtaInvitedEvent,
};

/** Who the VTA is asked as, and which VTA. */
export interface EventsAgent {
  holder: { did: string };
  service: { did: string };
}

/** For the calls the agent answers only after it has contacted other people's
 *  agents, one after another when it notifies invitees. The channels' own 20 to
 *  30 seconds are too short for that, and repeating a call that seemed to fail
 *  can do it twice. Creating and deleting an event contact nobody, but wait
 *  while the agent notifies for another event. */
const CONTACTS_OTHERS: Pick<SendOpts, "timeoutMs"> = { timeoutMs: minRelayBudgetMs() };

function ask<R>(
  sender: TrustTaskSender,
  agent: EventsAgent,
  type: string,
  responseType: string,
  payload: Record<string, unknown>,
  opts: Pick<SendOpts, "timeoutMs"> = {},
): Promise<R> {
  const envelope = buildTrustTask(type, payload, { issuer: agent.holder.did, recipient: agent.service.did });
  return sender.send<R>(envelope, { expectedResponseType: responseType, operationLabel: type.slice(type.indexOf("/spec/") + 6), ...opts });
}

function given(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
}

// ---------------------------------------------------------- events you host

/** A new draft, hosted as `host` — an identity the agent holds in `contextId`. */
export type HostedEventDraft = Omit<VTAEventsCreatePayload, "ext">;
/** What may change in an event; only the members given change. The roster
 *  setting is fixed once the event is published. */
export type HostedEventChange = Omit<VTAEventsUpdatePayload, "eventId" | "ext">;

export function hostedEventCreate(sender: TrustTaskSender, agent: EventsAgent, draft: HostedEventDraft): Promise<VTAEventsCreateResponsePayload> {
  return ask(sender, agent, CREATE, CREATE_RESPONSE, given({ ...draft }), CONTACTS_OTHERS);
}

export function hostedEventUpdate(
  sender: TrustTaskSender,
  agent: EventsAgent,
  eventId: string,
  change: HostedEventChange,
): Promise<VTAEventsUpdateResponsePayload> {
  return ask(sender, agent, UPDATE, UPDATE_RESPONSE, given({ eventId, ...change }), CONTACTS_OTHERS);
}

export function hostedEventPublish(sender: TrustTaskSender, agent: EventsAgent, eventId: string): Promise<VTAEventsPublishResponsePayload> {
  return ask(sender, agent, PUBLISH, PUBLISH_RESPONSE, { eventId }, CONTACTS_OTHERS);
}

/** Cancel a published event: every invitation is withdrawn. */
export function hostedEventCancel(
  sender: TrustTaskSender,
  agent: EventsAgent,
  eventId: string,
  reason?: string,
): Promise<VTAEventsCancelResponsePayload> {
  return ask(sender, agent, CANCEL, CANCEL_RESPONSE, given({ eventId, reason }), CONTACTS_OTHERS);
}

/** Delete a draft or a cancelled event from the agent. */
export function hostedEventDelete(sender: TrustTaskSender, agent: EventsAgent, eventId: string): Promise<VTAEventsDeleteResponsePayload> {
  return ask(sender, agent, DELETE, DELETE_RESPONSE, { eventId }, CONTACTS_OTHERS);
}

export function hostedEventList(
  sender: TrustTaskSender,
  agent: EventsAgent,
  filter: Omit<VTAEventsListPayload, "ext"> = {},
): Promise<VTAEventsListResponsePayload> {
  return ask(sender, agent, LIST, LIST_RESPONSE, given({ ...filter }));
}

export function hostedEventShow(sender: TrustTaskSender, agent: EventsAgent, eventId: string): Promise<VTAEventsShowResponsePayload> {
  return ask(sender, agent, SHOW, SHOW_RESPONSE, { eventId });
}

/** Invite contacts; the agent sends each an `event` notification as the host. */
export function hostedEventInvite(
  sender: TrustTaskSender,
  agent: EventsAgent,
  eventId: string,
  invitees: [string, ...string[]],
): Promise<VTAEventsInvitationsSendResponsePayload> {
  return ask(sender, agent, INVITATIONS_SEND, INVITATIONS_SEND_RESPONSE, { eventId, invitees }, CONTACTS_OTHERS);
}

/** Revoke one invitation: its notification is withdrawn. */
export function hostedEventRevokeInvitation(
  sender: TrustTaskSender,
  agent: EventsAgent,
  eventId: string,
  invitationId: string,
): Promise<VTAEventsInvitationsRevokeResponsePayload> {
  return ask(sender, agent, INVITATIONS_REVOKE, INVITATIONS_REVOKE_RESPONSE, { eventId, invitationId }, CONTACTS_OTHERS);
}

export function hostedEventRegistrations(
  sender: TrustTaskSender,
  agent: EventsAgent,
  eventId: string,
  opts: { cursor?: string; limit?: number } = {},
): Promise<VTAEventsRegistrationsListResponsePayload> {
  return ask(sender, agent, REGISTRATIONS_LIST, REGISTRATIONS_LIST_RESPONSE, given({ eventId, ...opts }));
}

// ----------------------------------------------------- invitations from people

/** The invitations people sent the member, as their agent holds them. Sends nothing. */
export function invitedEventsList(
  sender: TrustTaskSender,
  agent: EventsAgent,
  contextId: string,
  states?: ("inForce" | "withdrawn" | "lapsed")[],
): Promise<VTAEventsInvitedListResponsePayload> {
  return ask(sender, agent, INVITED_LIST, INVITED_LIST_RESPONSE, given({ contextId, states: states && states.length > 0 ? states : undefined }));
}

/** Read the event from its host as the invited identifier. The host learns it was opened. */
export function invitedEventShow(
  sender: TrustTaskSender,
  agent: EventsAgent,
  contextId: string,
  host: string,
  eventId: string,
): Promise<VTAEventsInvitedShowResponsePayload> {
  return ask(sender, agent, INVITED_SHOW, INVITED_SHOW_RESPONSE, { contextId, host, eventId }, CONTACTS_OTHERS);
}

/** What an answer may carry beside going / maybe / withdraw. */
export type InvitedAnswerExtras = Pick<VTAEventsInvitedRespondPayload, "guests" | "answers" | "codeOfConductAcknowledged" | "displayName">;

/** Answer the host: register as going or maybe, or withdraw. The host's
 *  signed reply comes back as `receipt` and is kept by the agent. */
export function invitedEventRespond(
  sender: TrustTaskSender,
  agent: EventsAgent,
  contextId: string,
  host: string,
  eventId: string,
  answer: "going" | "maybe" | "withdraw",
  extras: InvitedAnswerExtras = {},
): Promise<VTAEventsInvitedRespondResponsePayload> {
  return ask(sender, agent, INVITED_RESPOND, INVITED_RESPOND_RESPONSE, given({ contextId, host, eventId, answer, ...extras }), CONTACTS_OTHERS);
}
