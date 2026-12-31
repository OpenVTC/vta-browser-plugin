// Find a time with contacts across communities (VTI-PEV-050 – 063).
//
// The member's agent, as a persona they host as, proposes 2 – 30 times to up to
// 64 of their contacts. Each contact's agent answers per time from its own
// calendar where its principal chose to let it for this host (off until
// chosen), and only the per-time answer leaves it — never busy intervals. The
// principal's own answer always wins over the agent's. The host sees answers as
// the `voters` setting fixed at creation allows; closing on a time makes a
// draft event and invites nobody.
//
// Everything here is asked of the member's own agent: the host side
// (`vta/findtime/{create,show,list,close,delete}`), the invitee side
// (`vta/findtime/invited/{list,show,answer}`), and the per-host choice
// (`vta/findtime/settings/{set,show}`). The agent does the sending, as the
// invited or hosting identifier.
//
// The reference client is `pnm findtime` (verifiable-trust-infrastructure
// `vta-cli-common/src/commands/findtime.rs`).

import { minRelayBudgetMs } from "../vta/budget.js";
import type { SendOpts, TrustTaskSender } from "../vta/channel.js";
import { buildTrustTask } from "../vta/trust-task.js";

import {
  TYPE_URI as CREATE,
  RESPONSE_TYPE_URI as CREATE_RESPONSE,
  type VTAFindTimeCreatePayload,
  type VTAFindTimeCreateResponsePayload,
} from "../specs/vta/findtime/create/0.1/payload.js";
import {
  TYPE_URI as SHOW,
  RESPONSE_TYPE_URI as SHOW_RESPONSE,
  type VTAFindTimeShowResponsePayload,
} from "../specs/vta/findtime/show/0.1/payload.js";
import {
  TYPE_URI as LIST,
  RESPONSE_TYPE_URI as LIST_RESPONSE,
  type VTAFindTimeListResponsePayload,
} from "../specs/vta/findtime/list/0.1/payload.js";
import {
  TYPE_URI as CLOSE,
  RESPONSE_TYPE_URI as CLOSE_RESPONSE,
  type VTAFindTimeCloseResponsePayload,
} from "../specs/vta/findtime/close/0.1/payload.js";
import {
  TYPE_URI as DELETE,
  RESPONSE_TYPE_URI as DELETE_RESPONSE,
  type VTAFindTimeDeleteResponsePayload,
} from "../specs/vta/findtime/delete/0.1/payload.js";
import {
  TYPE_URI as INVITED_LIST,
  RESPONSE_TYPE_URI as INVITED_LIST_RESPONSE,
  type VTAFindTimeInvitedListResponsePayload,
} from "../specs/vta/findtime/invited/list/0.1/payload.js";
import {
  TYPE_URI as INVITED_SHOW,
  RESPONSE_TYPE_URI as INVITED_SHOW_RESPONSE,
  type VTAFindTimeInvitedShowResponsePayload,
} from "../specs/vta/findtime/invited/show/0.1/payload.js";
import {
  TYPE_URI as INVITED_ANSWER,
  RESPONSE_TYPE_URI as INVITED_ANSWER_RESPONSE,
  type VTAFindTimeInvitedAnswerResponsePayload,
} from "../specs/vta/findtime/invited/answer/0.1/payload.js";
import {
  TYPE_URI as SETTINGS_SET,
  RESPONSE_TYPE_URI as SETTINGS_SET_RESPONSE,
  type VTAFindTimeSettingsSetResponsePayload,
} from "../specs/vta/findtime/settings/set/0.1/payload.js";
import {
  TYPE_URI as SETTINGS_SHOW,
  RESPONSE_TYPE_URI as SETTINGS_SHOW_RESPONSE,
  type VTAFindTimeSettingsShowResponsePayload,
} from "../specs/vta/findtime/settings/show/0.1/payload.js";

export {
  CREATE as FINDTIME_CREATE_TYPE,
  SHOW as FINDTIME_SHOW_TYPE,
  LIST as FINDTIME_LIST_TYPE,
  CLOSE as FINDTIME_CLOSE_TYPE,
  DELETE as FINDTIME_DELETE_TYPE,
  INVITED_LIST as FINDTIME_INVITED_LIST_TYPE,
  INVITED_SHOW as FINDTIME_INVITED_SHOW_TYPE,
  INVITED_ANSWER as FINDTIME_INVITED_ANSWER_TYPE,
  SETTINGS_SET as FINDTIME_SETTINGS_SET_TYPE,
  SETTINGS_SHOW as FINDTIME_SETTINGS_SHOW_TYPE,
};
export type {
  VTAFindTimeCreateResponsePayload,
  VTAFindTimeShowResponsePayload,
  VTAFindTimeListResponsePayload,
  VTAFindTimeCloseResponsePayload,
  VTAFindTimeDeleteResponsePayload,
  VTAFindTimeInvitedListResponsePayload,
  VTAFindTimeInvitedShowResponsePayload,
  VTAFindTimeInvitedAnswerResponsePayload,
  VTAFindTimeSettingsSetResponsePayload,
  VTAFindTimeSettingsShowResponsePayload,
};

/** The bounds `vta/findtime/create/0.1` sets. */
export const FINDTIME_MIN_SLOTS = 2;
export const FINDTIME_MAX_SLOTS = 30;
export const FINDTIME_MAX_INVITEES = 64;

/** One answer per proposed time. */
export type FindTimeChoice = "yes" | "ifNeedBe" | "no";
export type FindTimeVoters = "visible" | "hostsOnly" | "hidden";

/** Who the VTA is asked as, and which VTA. */
export interface FindTimeAgent {
  holder: { did: string };
  service: { did: string };
}

/** For the calls the agent answers only after it has contacted other people's
 *  agents, one after another when it notifies invitees. The channels' own 20 to
 *  30 seconds are too short for that, and repeating a call that seemed to fail
 *  can do it twice. */
const CONTACTS_OTHERS: Pick<SendOpts, "timeoutMs"> = { timeoutMs: minRelayBudgetMs() };

function ask<R>(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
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

// ---------------------------------------------------------------- host side

/** A new request: who hosts it (a persona the member holds in `contextId`),
 *  its title, the proposed times, who sees per-invitee answers (fixed here),
 *  the invitees, and when it closes by itself. */
export type FindTimeRequestDraft = Omit<VTAFindTimeCreatePayload, "ext">;

export function findTimeCreate(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  draft: FindTimeRequestDraft,
): Promise<VTAFindTimeCreateResponsePayload> {
  return ask(sender, agent, CREATE, CREATE_RESPONSE, given({ ...draft }), CONTACTS_OTHERS);
}

export function findTimeShow(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  requestId: string,
): Promise<VTAFindTimeShowResponsePayload> {
  return ask(sender, agent, SHOW, SHOW_RESPONSE, { contextId, requestId });
}

export function findTimeList(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  state?: "open" | "closed",
): Promise<VTAFindTimeListResponsePayload> {
  return ask(sender, agent, LIST, LIST_RESPONSE, given({ contextId, state }));
}

/** Close a request — every invitee's notification is withdrawn — optionally
 *  on one of its times, which makes a draft event that invites nobody. */
export function findTimeClose(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  requestId: string,
  chosenSlotId?: string,
): Promise<VTAFindTimeCloseResponsePayload> {
  return ask(sender, agent, CLOSE, CLOSE_RESPONSE, given({ contextId, requestId, chosenSlotId }), CONTACTS_OTHERS);
}

export function findTimeDelete(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  requestId: string,
): Promise<VTAFindTimeDeleteResponsePayload> {
  return ask(sender, agent, DELETE, DELETE_RESPONSE, { contextId, requestId }, CONTACTS_OTHERS);
}

// ------------------------------------------------------------- invitee side

/** The requests the member was asked to answer, as their agent holds them. */
export function findTimeInvitedList(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  status?: "open" | "closed",
): Promise<VTAFindTimeInvitedListResponsePayload> {
  return ask(sender, agent, INVITED_LIST, INVITED_LIST_RESPONSE, given({ contextId, status }));
}

/** Read one request from its host, as the invited identifier. The host learns it was read. */
export function findTimeInvitedShow(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  host: string,
  requestId: string,
): Promise<VTAFindTimeInvitedShowResponsePayload> {
  return ask(sender, agent, INVITED_SHOW, INVITED_SHOW_RESPONSE, { contextId, host, requestId }, CONTACTS_OTHERS);
}

/** The member's own answers — one per time — sent to the host. Once given,
 *  the agent never answers this request again (VTI-PEV-056). */
export function findTimeInvitedAnswer(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  host: string,
  requestId: string,
  answers: { slotId: string; choice: FindTimeChoice }[],
  displayName?: string,
): Promise<VTAFindTimeInvitedAnswerResponsePayload> {
  return ask(sender, agent, INVITED_ANSWER, INVITED_ANSWER_RESPONSE, given({ contextId, host, requestId, answers, displayName }), CONTACTS_OTHERS);
}

/** Whether the agent may answer a host's requests from the calendar. */
export function findTimeSettingsSet(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
  host: string,
  enabled: boolean,
  alsoCount?: string[],
): Promise<VTAFindTimeSettingsSetResponsePayload> {
  return ask(sender, agent, SETTINGS_SET, SETTINGS_SET_RESPONSE, given({ contextId, host, enabled, alsoCount }), CONTACTS_OTHERS);
}

export function findTimeSettingsShow(
  sender: TrustTaskSender,
  agent: FindTimeAgent,
  contextId: string,
): Promise<VTAFindTimeSettingsShowResponsePayload> {
  return ask(sender, agent, SETTINGS_SHOW, SETTINGS_SHOW_RESPONSE, { contextId });
}
