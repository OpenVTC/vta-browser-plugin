// The member's calendar, held by their VTA (VTI-CAL-001 – 071).
//
// The VTA reads the events of the communities the principal belongs to — as
// the membership identifier, and apart as each persona it registered with
// (VTI-CAL-011, 015) — together with the events the principal hosts, the
// invitations people sent, the action items meetings gave it and the sessions
// on its personal agenda, and answers them as one calendar
// (`vta/calendar/list/0.4`). Two tiers: `mine`, carrying the event as its
// holder last answered it, and `notified`, carrying only what a notification
// states — never a title (VTI-CAL-020, VTI-NTF-003).
//
// Everything here is asked of the principal's own VTA, in a trust context the
// caller has standing in. Nothing is sent to a community from here: reading,
// syncing and exporting are the VTA's acts, and a feed's address is answered
// once, by `feeds/create`, and never again (VTI-CAL-051).
//
// The reference client is `pnm calendar` (verifiable-trust-infrastructure
// `vta-cli-common/src/commands/calendar.rs`).

import type { TrustTaskSender } from "../vta/channel.js";
import { buildTrustTask } from "../vta/trust-task.js";

import {
  TYPE_URI as LIST,
  RESPONSE_TYPE_URI as LIST_RESPONSE,
  type VTACalendarListPayload,
  type VTACalendarListResponsePayload,
} from "../specs/vta/calendar/list/0.4/payload.js";
import {
  TYPE_URI as SETTINGS_SHOW,
  RESPONSE_TYPE_URI as SETTINGS_SHOW_RESPONSE,
  type VTACalendarSettingsShowResponsePayload,
} from "../specs/vta/calendar/settings/show/0.1/payload.js";
import {
  TYPE_URI as SETTINGS_UPDATE,
  RESPONSE_TYPE_URI as SETTINGS_UPDATE_RESPONSE,
  type VTACalendarSettingsUpdatePayload,
  type VTACalendarSettingsUpdateResponsePayload,
} from "../specs/vta/calendar/settings/update/0.1/payload.js";
import {
  TYPE_URI as SYNC,
  RESPONSE_TYPE_URI as SYNC_RESPONSE,
  type VTACalendarSyncResponsePayload,
} from "../specs/vta/calendar/sync/0.1/payload.js";
import {
  TYPE_URI as BUSY_SHARE,
  RESPONSE_TYPE_URI as BUSY_SHARE_RESPONSE,
  type VTACalendarBusyShareResponsePayload,
} from "../specs/vta/calendar/busy/share/0.1/payload.js";
import {
  TYPE_URI as FEEDS_CREATE,
  RESPONSE_TYPE_URI as FEEDS_CREATE_RESPONSE,
  type VTACalendarFeedsCreatePayload,
  type VTACalendarFeedsCreateResponsePayload,
} from "../specs/vta/calendar/feeds/create/0.1/payload.js";
import {
  TYPE_URI as FEEDS_LIST,
  RESPONSE_TYPE_URI as FEEDS_LIST_RESPONSE,
  type VTACalendarFeedsListResponsePayload,
} from "../specs/vta/calendar/feeds/list/0.1/payload.js";
import {
  TYPE_URI as FEEDS_REVOKE,
  RESPONSE_TYPE_URI as FEEDS_REVOKE_RESPONSE,
  type VTACalendarFeedsRevokeResponsePayload,
} from "../specs/vta/calendar/feeds/revoke/0.1/payload.js";
import {
  TYPE_URI as RECEIPTS_LIST,
  RESPONSE_TYPE_URI as RECEIPTS_LIST_RESPONSE,
  type VTACalendarReceiptsListResponsePayload,
} from "../specs/vta/calendar/receipts/list/0.1/payload.js";
import {
  TYPE_URI as EXPORT,
  RESPONSE_TYPE_URI as EXPORT_RESPONSE,
  type VTACalendarExportPayload,
  type VTACalendarExportResponsePayload,
} from "../specs/vta/calendar/export/0.1/payload.js";
import {
  TYPE_URI as ALERTS_SET,
  RESPONSE_TYPE_URI as ALERTS_SET_RESPONSE,
  type VTACalendarAlertsSetResponsePayload,
} from "../specs/vta/calendar/alerts/set/0.1/payload.js";
import {
  TYPE_URI as ALERTS_CLEAR,
  RESPONSE_TYPE_URI as ALERTS_CLEAR_RESPONSE,
  type VTACalendarAlertsClearResponsePayload,
} from "../specs/vta/calendar/alerts/clear/0.1/payload.js";

export {
  LIST as CALENDAR_LIST_TYPE,
  SETTINGS_SHOW as CALENDAR_SETTINGS_SHOW_TYPE,
  SETTINGS_UPDATE as CALENDAR_SETTINGS_UPDATE_TYPE,
  SYNC as CALENDAR_SYNC_TYPE,
  BUSY_SHARE as CALENDAR_BUSY_SHARE_TYPE,
  FEEDS_CREATE as CALENDAR_FEEDS_CREATE_TYPE,
  FEEDS_LIST as CALENDAR_FEEDS_LIST_TYPE,
  FEEDS_REVOKE as CALENDAR_FEEDS_REVOKE_TYPE,
  RECEIPTS_LIST as CALENDAR_RECEIPTS_LIST_TYPE,
  EXPORT as CALENDAR_EXPORT_TYPE,
  ALERTS_SET as CALENDAR_ALERTS_SET_TYPE,
  ALERTS_CLEAR as CALENDAR_ALERTS_CLEAR_TYPE,
};
export type {
  VTACalendarListResponsePayload,
  VTACalendarSettingsShowResponsePayload,
  VTACalendarSettingsUpdateResponsePayload,
  VTACalendarSyncResponsePayload,
  VTACalendarBusyShareResponsePayload,
  VTACalendarFeedsCreateResponsePayload,
  VTACalendarFeedsListResponsePayload,
  VTACalendarFeedsRevokeResponsePayload,
  VTACalendarReceiptsListResponsePayload,
  VTACalendarExportResponsePayload,
  VTACalendarAlertsSetResponsePayload,
  VTACalendarAlertsClearResponsePayload,
};

/** Who the VTA is asked as, and which VTA. */
export interface CalendarAgent {
  holder: { did: string };
  service: { did: string };
}

function ask<R>(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  type: string,
  responseType: string,
  payload: Record<string, unknown>,
): Promise<R> {
  const envelope = buildTrustTask(type, payload, { issuer: agent.holder.did, recipient: agent.service.did });
  return sender.send<R>(envelope, { expectedResponseType: responseType, operationLabel: type.slice(type.indexOf("/spec/") + 6) });
}

/** Drop the members a caller left `undefined`, so a payload carries only what was given. */
function given(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
}

// ---------------------------------------------------------------- entries

/** The tiers of a calendar entry (VTI-CAL-020). */
export type CalendarTier = "mine" | "notified";

/**
 * One entry of the calendar, read as `vta/calendar/list/0.4` answers it.
 *
 * The generated type is an open record (the entry's schema states four shapes
 * in one), so this names the members the wallet reads, every one optional but
 * `contextId`, `tier` and `period`. A member the VTA did not answer stays
 * absent: never filled in, never guessed (VTI-CAL-020 — a notified entry
 * carries no title).
 */
export interface CalendarEntry {
  contextId: string;
  tier: CalendarTier;
  period: { startsAt: string; endsAt: string };
  /** The community that holds the event. */
  community?: string;
  /** The person who holds it (Events Hosted by a Person). */
  host?: string;
  /** The principal hosts it. */
  hosting?: boolean;
  eventId?: string;
  /** The identifier the principal took part as: the membership's, or a persona's (VTI-CAL-015). */
  identifier?: string;
  event?: {
    eventId: string;
    title: string;
    status: "draft" | "published" | "cancelled";
    sequence: number;
    placeSummary?: string;
    when?: { start: string; timeZone?: string; duration?: string; showWithoutTime?: boolean };
  };
  actionItem?: { actionId: string; title: string; dueAt: string; status: string };
  session?: { sessionId: string; title: string; track?: string; seat: "none" | "held" | "requested"; cancelled?: boolean };
  placeSummary?: string;
  registrationStatus?: string;
  notificationRecordId?: string;
  withdrawn?: boolean;
  reminders?: number[];
  reminderSource?: "alert" | "event" | "default" | "none";
  overlaps?: boolean;
  readAt?: string;
}

/** What an entry is, for the reader: a session, an action item, an event the
 *  principal hosts, an invitation from a person, one it was only told of, or
 *  an event of a community. Read off the entry's own members, in that order. */
export type CalendarEntryKind = "session" | "actionItem" | "hosting" | "personEvent" | "notified" | "communityEvent";

export function calendarEntryKind(e: CalendarEntry): CalendarEntryKind {
  if (e.session) return "session";
  if (e.actionItem) return "actionItem";
  if (e.hosting) return "hosting";
  if (e.tier === "notified") return "notified";
  if (e.host) return "personEvent";
  return "communityEvent";
}

/** The entry's title, where the VTA answered one — never for a notified entry. */
export function calendarEntryTitle(e: CalendarEntry): string | undefined {
  if (e.tier === "notified") return undefined;
  return e.session?.title ?? e.actionItem?.title ?? e.event?.title;
}

/** Who holds the entry's event: a community or a person. */
export function calendarEntryHolder(e: CalendarEntry): string | undefined {
  return e.community ?? e.host;
}

/** The filters `vta/calendar/list/0.4` takes. */
export type CalendarListFilter = Omit<VTACalendarListPayload, "ext">;

/** One page of the calendar. */
export async function calendarList(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  filter: CalendarListFilter = {},
): Promise<{ items: CalendarEntry[]; nextCursor?: string }> {
  const res = await ask<VTACalendarListResponsePayload>(sender, agent, LIST, LIST_RESPONSE, given({ ...filter }));
  return {
    items: res.items as unknown as CalendarEntry[],
    ...(res.nextCursor !== undefined ? { nextCursor: res.nextCursor } : {}),
  };
}

/** Every page of {@link calendarList}, up to `max` entries. A cursor answered
 *  twice is not followed round again. */
export async function calendarListAll(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  filter: Omit<CalendarListFilter, "cursor"> = {},
  max = 1000,
): Promise<CalendarEntry[]> {
  const items: CalendarEntry[] = [];
  const seen = new Set<string>();
  let cursor: string | undefined;
  do {
    const page = await calendarList(sender, agent, { ...filter, ...(cursor ? { cursor } : {}) });
    items.push(...page.items);
    cursor = page.nextCursor;
    if (cursor !== undefined) {
      if (seen.has(cursor)) break;
      seen.add(cursor);
    }
  } while (cursor !== undefined && items.length < max);
  return items.slice(0, max);
}

// --------------------------------------------------------------- settings

/** A trust context's calendar settings (VTI-CAL-070). */
export function calendarSettingsShow(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
): Promise<VTACalendarSettingsShowResponsePayload> {
  return ask(sender, agent, SETTINGS_SHOW, SETTINGS_SHOW_RESPONSE, { contextId });
}

/** What may change in a context's settings. `quietHours: null` removes them. */
export type CalendarSettingsChange = Omit<VTACalendarSettingsUpdatePayload, "contextId" | "ext">;

/** Change a context's settings — whether the VTA reads its communities
 *  (`sync`, false until the principal chooses, VTI-CAL-010), the default
 *  reminders and the quiet hours. Only the members given change. */
export function calendarSettingsUpdate(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  change: CalendarSettingsChange,
): Promise<VTACalendarSettingsUpdateResponsePayload> {
  return ask(sender, agent, SETTINGS_UPDATE, SETTINGS_UPDATE_RESPONSE, given({ contextId, ...change }));
}

/** Ask the VTA to read its communities now, in one context or every one. */
export function calendarSync(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId?: string,
): Promise<VTACalendarSyncResponsePayload> {
  return ask(sender, agent, SYNC, SYNC_RESPONSE, given({ contextId }));
}

// ------------------------------------------------------------ busy sharing

/** Share (or stop sharing) the principal's busy times with one booking page,
 *  for one context (VTI-CAL-060, 061). Only busy times leave — never a title,
 *  a community or an event. */
export function calendarBusyShare(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  target: { holder: string; pageId: string },
  enabled: boolean,
): Promise<VTACalendarBusyShareResponsePayload> {
  return ask(sender, agent, BUSY_SHARE, BUSY_SHARE_RESPONSE, { contextId, target, enabled });
}

// ------------------------------------------------------------------ feeds

/** What a new feed covers. */
export type CalendarFeedRequest = Omit<VTACalendarFeedsCreatePayload, "ext">;

/** Make a feed for a calendar application. The answer carries its address,
 *  the only time it is ever answered: it is a bearer secret (VTI-CAL-051). */
export function calendarFeedsCreate(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  request: CalendarFeedRequest,
): Promise<VTACalendarFeedsCreateResponsePayload> {
  return ask(sender, agent, FEEDS_CREATE, FEEDS_CREATE_RESPONSE, given({ ...request }));
}

/** The principal's feeds, never their addresses. */
export function calendarFeedsList(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  opts: { includeRevoked?: boolean; cursor?: string; limit?: number } = {},
): Promise<VTACalendarFeedsListResponsePayload> {
  return ask(sender, agent, FEEDS_LIST, FEEDS_LIST_RESPONSE, given({ ...opts }));
}

/** Revoke a feed: its address stops answering at once and for good. */
export function calendarFeedsRevoke(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  feedId: string,
): Promise<VTACalendarFeedsRevokeResponsePayload> {
  return ask(sender, agent, FEEDS_REVOKE, FEEDS_REVOKE_RESPONSE, { feedId });
}

// ---------------------------------------------------- receipts and export

/** The signed replies the VTA keeps for the principal, exactly as received (VTI-CAL-030). */
export function calendarReceiptsList(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  opts: { community?: string; eventId?: string; cursor?: string; limit?: number } = {},
): Promise<VTACalendarReceiptsListResponsePayload> {
  return ask(sender, agent, RECEIPTS_LIST, RECEIPTS_LIST_RESPONSE, given({ contextId, ...opts }));
}

/** The calendar as iCalendar, with the receipts beside it where asked (VTI-CAL-031). */
export function calendarExport(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  request: Omit<VTACalendarExportPayload, "ext"> = {},
): Promise<VTACalendarExportResponsePayload> {
  return ask(sender, agent, EXPORT, EXPORT_RESPONSE, given({ ...request }));
}

// ---------------------------------------------------------------- alerts

/** The principal's own reminders for one event, as minutes before its start
 *  (VTI-CAL-041). An empty list means no reminders for it. */
export function calendarAlertsSet(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  community: string,
  eventId: string,
  reminderMinutes: number[],
): Promise<VTACalendarAlertsSetResponsePayload> {
  return ask(sender, agent, ALERTS_SET, ALERTS_SET_RESPONSE, { contextId, community, eventId, reminderMinutes });
}

/** Go back to the event's suggested reminders, or the context's defaults. */
export function calendarAlertsClear(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  community: string,
  eventId: string,
): Promise<VTACalendarAlertsClearResponsePayload> {
  return ask(sender, agent, ALERTS_CLEAR, ALERTS_CLEAR_RESPONSE, { contextId, community, eventId });
}

// ------------------------------------------------- scheduling-poll answers

import {
  TYPE_URI as POLLS_SETTINGS_SET,
  RESPONSE_TYPE_URI as POLLS_SETTINGS_SET_RESPONSE,
  type VTACalendarPollsSettingsSetResponsePayload,
} from "../specs/vta/calendar/polls/settings/set/0.1/payload.js";
import {
  TYPE_URI as POLLS_SETTINGS_SHOW,
  RESPONSE_TYPE_URI as POLLS_SETTINGS_SHOW_RESPONSE,
  type VTACalendarPollsSettingsShowResponsePayload,
} from "../specs/vta/calendar/polls/settings/show/0.1/payload.js";
import {
  TYPE_URI as AGENDA_ADD,
  RESPONSE_TYPE_URI as AGENDA_ADD_RESPONSE,
  type VTACalendarAgendaAddResponsePayload,
} from "../specs/vta/calendar/agenda/add/0.1/payload.js";
import {
  TYPE_URI as AGENDA_REMOVE,
  RESPONSE_TYPE_URI as AGENDA_REMOVE_RESPONSE,
  type VTACalendarAgendaRemoveResponsePayload,
} from "../specs/vta/calendar/agenda/remove/0.1/payload.js";
import {
  TYPE_URI as AGENDA_LIST,
  RESPONSE_TYPE_URI as AGENDA_LIST_RESPONSE,
  type VTACalendarAgendaListResponsePayload,
} from "../specs/vta/calendar/agenda/list/0.1/payload.js";

export {
  POLLS_SETTINGS_SET as CALENDAR_POLLS_SETTINGS_SET_TYPE,
  POLLS_SETTINGS_SHOW as CALENDAR_POLLS_SETTINGS_SHOW_TYPE,
  AGENDA_ADD as CALENDAR_AGENDA_ADD_TYPE,
  AGENDA_REMOVE as CALENDAR_AGENDA_REMOVE_TYPE,
  AGENDA_LIST as CALENDAR_AGENDA_LIST_TYPE,
};
export type {
  VTACalendarPollsSettingsSetResponsePayload,
  VTACalendarPollsSettingsShowResponsePayload,
  VTACalendarAgendaAddResponsePayload,
  VTACalendarAgendaRemoveResponsePayload,
  VTACalendarAgendaListResponsePayload,
};

/** Whether the agent answers one community's scheduling polls from the
 *  calendar (VTI-CAL-062): off until chosen; the member's own answer always
 *  wins. `alsoCount` names other contexts whose entries count as busy. */
export function calendarPollsSettingsSet(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  community: string,
  enabled: boolean,
  alsoCount?: string[],
): Promise<VTACalendarPollsSettingsSetResponsePayload> {
  return ask(sender, agent, POLLS_SETTINGS_SET, POLLS_SETTINGS_SET_RESPONSE, given({ contextId, community, enabled, alsoCount }));
}

export function calendarPollsSettingsShow(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
): Promise<VTACalendarPollsSettingsShowResponsePayload> {
  return ask(sender, agent, POLLS_SETTINGS_SHOW, POLLS_SETTINGS_SHOW_RESPONSE, { contextId });
}

// ------------------------------------------------------- personal agenda

/** The sessions on the member's personal agenda, held only at the agent (VTI-CAL-080). */
export function calendarAgendaList(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  opts: { eventId?: string; cursor?: string; limit?: number } = {},
): Promise<VTACalendarAgendaListResponsePayload> {
  return ask(sender, agent, AGENDA_LIST, AGENDA_LIST_RESPONSE, given({ contextId, ...opts }));
}

/**
 * Put a session on the agenda, and reserve a seat where asked (VTI-CAL-083).
 * On an anonymous event the agent does not send the seat request: it answers
 * it as `document`, signed with a key made for it alone, for the client to
 * send from a connection that does not name the member.
 */
export function calendarAgendaAdd(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  community: string,
  eventId: string,
  sessionId: string,
  reserveSeat?: boolean,
): Promise<VTACalendarAgendaAddResponsePayload> {
  return ask(sender, agent, AGENDA_ADD, AGENDA_ADD_RESPONSE, given({ contextId, community, eventId, sessionId, reserveSeat }));
}

/** Take a session off the agenda, releasing its seat unless `keepSeat`. */
export function calendarAgendaRemove(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId: string,
  community: string,
  eventId: string,
  sessionId: string,
  keepSeat?: boolean,
): Promise<VTACalendarAgendaRemoveResponsePayload> {
  return ask(sender, agent, AGENDA_REMOVE, AGENDA_REMOVE_RESPONSE, given({ contextId, community, eventId, sessionId, keepSeat }));
}

// --------------------------------------------------------- connectors

export * from "./connectors.js";
export * from "./connector-help.js";
