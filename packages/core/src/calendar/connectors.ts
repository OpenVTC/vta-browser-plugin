// Calendar connectors: the principal's calendar written into Google, Microsoft
// or a CalDAV server, and busy time read back (VTI-CAL-100 – 118).
//
// The connection lives in the VTA — the grant, the refresh token or app
// password, the outbox. A client only starts it and relays what the provider
// redirected back with: for Google / Microsoft, `create` (or `update` with
// `reauthorize`) answers an authorization URL and a `state`; the client opens
// the URL, and hands the `code` and `state` it was redirected back with to
// `authorize/complete`, which the VTA redeems with a PKCE verifier only it
// holds (VTI-CAL-101, 102). For CalDAV the app-specific password reaches the
// VTA only sealed to a single-use wrapping key (`keys/import-wrapping-key`,
// VTI-CAL-106) — sealing is `@openvtc/pnm-core/provision`'s
// `sealCalendarCredential`; this module never sees the password.
//
// `list` / `show` never answer a credential, a code, or the provider account's
// name or address. The reference client is `pnm calendar connectors`
// (verifiable-trust-infrastructure `vta-cli-common/src/commands/calendar_connectors.rs`).

import type { TrustTaskSender } from "../vta/channel.js";
import { buildTrustTask } from "../vta/trust-task.js";

import {
  TYPE_URI as CREATE,
  RESPONSE_TYPE_URI as CREATE_RESPONSE,
  type VTACalendarConnectorsCreatePayload,
  type VTACalendarConnectorsCreateResponsePayload,
} from "../specs/vta/calendar/connectors/create/0.3/payload.js";
import {
  TYPE_URI as COMPLETE,
  RESPONSE_TYPE_URI as COMPLETE_RESPONSE,
  type VTACalendarConnectorsAuthorizeCompleteResponsePayload,
} from "../specs/vta/calendar/connectors/authorize/complete/0.1/payload.js";
import {
  TYPE_URI as LIST,
  RESPONSE_TYPE_URI as LIST_RESPONSE,
  type VTACalendarConnectorsListResponsePayload,
} from "../specs/vta/calendar/connectors/list/0.3/payload.js";
import {
  TYPE_URI as SHOW,
  RESPONSE_TYPE_URI as SHOW_RESPONSE,
  type VTACalendarConnectorsShowResponsePayload,
} from "../specs/vta/calendar/connectors/show/0.3/payload.js";
import {
  TYPE_URI as UPDATE,
  RESPONSE_TYPE_URI as UPDATE_RESPONSE,
  type VTACalendarConnectorsUpdatePayload,
  type VTACalendarConnectorsUpdateResponsePayload,
} from "../specs/vta/calendar/connectors/update/0.3/payload.js";
import {
  TYPE_URI as REMOVE,
  RESPONSE_TYPE_URI as REMOVE_RESPONSE,
  type VTACalendarConnectorsRemoveResponsePayload,
} from "../specs/vta/calendar/connectors/remove/0.3/payload.js";
import {
  TYPE_URI as WRAPPING_KEY,
  RESPONSE_TYPE_URI as WRAPPING_KEY_RESPONSE,
  type KeysImportWrappingKeyResponsePayload,
} from "../specs/keys/import-wrapping-key/0.1/payload.js";
import {
  TYPE_URI as PROVIDERS,
  RESPONSE_TYPE_URI as PROVIDERS_RESPONSE,
  type VTACalendarConnectorsProvidersListResponsePayload,
} from "../specs/vta/calendar/connectors/providers/list/0.2/payload.js";

import type { CalendarAgent } from "./index.js";

export {
  CREATE as CALENDAR_CONNECTORS_CREATE_TYPE,
  COMPLETE as CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_TYPE,
  LIST as CALENDAR_CONNECTORS_LIST_TYPE,
  SHOW as CALENDAR_CONNECTORS_SHOW_TYPE,
  UPDATE as CALENDAR_CONNECTORS_UPDATE_TYPE,
  REMOVE as CALENDAR_CONNECTORS_REMOVE_TYPE,
  PROVIDERS as CALENDAR_CONNECTORS_PROVIDERS_LIST_TYPE,
  WRAPPING_KEY as KEYS_IMPORT_WRAPPING_KEY_TYPE,
};
export type {
  VTACalendarConnectorsCreateResponsePayload,
  VTACalendarConnectorsAuthorizeCompleteResponsePayload,
  VTACalendarConnectorsListResponsePayload,
  VTACalendarConnectorsShowResponsePayload,
  VTACalendarConnectorsUpdateResponsePayload,
  VTACalendarConnectorsRemoveResponsePayload,
  VTACalendarConnectorsProvidersListResponsePayload,
  KeysImportWrappingKeyResponsePayload,
};

/** A connector as the VTA answers it — never a credential or the account. */
export type CalendarConnector = VTACalendarConnectorsShowResponsePayload["connector"];
/** Where the principal grants access at the provider: an URL and its `state`. */
export type CalendarConnectorAuthorization = NonNullable<VTACalendarConnectorsCreateResponsePayload["authorization"]>;
/** A Microsoft device code: the code the principal enters at the provider, and
 *  where. Answered only to the caller that asked, never kept (VTI-CAL-121). */
export type CalendarConnectorDeviceAuthorization = NonNullable<VTACalendarConnectorsCreateResponsePayload["deviceAuthorization"]>;
/** How a grant is taken: an authorization code, or a device code (VTI-CAL-120). */
export type CalendarConnectorFlow = NonNullable<VTACalendarConnectorsCreatePayload["flow"]>;
/** What this VTA offers for one provider (VTI-CAL-125). */
export type CalendarProviderOffer = VTACalendarConnectorsProvidersListResponsePayload["providers"][number];
/** One way in a provider offers: its flow, the redirect kinds an authorization code accepts. */
export type CalendarFlowOffer = CalendarProviderOffer["flows"][number];
export type CalendarConnectorProvider = CalendarConnector["provider"];
export type CalendarConnectorWrite = CalendarConnector["coverage"][number]["write"];
export type CalendarConnectorCoverage = CalendarConnector["coverage"][number];
export type CalendarConnectorBusy = CalendarConnector["busy"];
/** The calendar a connector made at the provider for one context it writes
 *  (VTI-CAL-127): its name and state — never the provider's identifier. */
export type CalendarConnectorContextCalendar = NonNullable<CalendarConnector["calendars"]>[number];
/** A way in a provider does not offer, and why (VTI-CAL-132). */
export type CalendarNotOffered = NonNullable<CalendarProviderOffer["notOffered"]>[number];
/** Why something is not offered: what the operator would have to change. */
export type CalendarNotOfferedReason = CalendarNotOffered["reason"];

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

function given(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
}

/** What a new connector is. For Google / Microsoft, `redirectUri` is the
 *  client's own redirect (a registered one, or a loopback address); for
 *  CalDAV, `caldav` carries the server, the account and the sealed password. */
export type CalendarConnectorRequest = Omit<VTACalendarConnectorsCreatePayload, "ext">;

/** Create a connector. An OAuth provider answers `authorization` for the
 *  client to open; CalDAV goes `active` at once. */
export function calendarConnectorsCreate(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  request: CalendarConnectorRequest,
): Promise<VTACalendarConnectorsCreateResponsePayload> {
  return ask(sender, agent, CREATE, CREATE_RESPONSE, given({ ...request }));
}

/** Relay what the provider redirected back with. Exactly one of `code` /
 *  `providerError`; the VTA redeems the code with its own PKCE verifier. */
export function calendarConnectorsAuthorizeComplete(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  state: string,
  answer: { code: string } | { providerError: string },
): Promise<VTACalendarConnectorsAuthorizeCompleteResponsePayload> {
  return ask(sender, agent, COMPLETE, COMPLETE_RESPONSE, { connectorId, state, ...answer });
}

/** The connectors the caller has standing for, in one context or every one. */
export async function calendarConnectorsList(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId?: string,
): Promise<CalendarConnector[]> {
  const res = await ask<VTACalendarConnectorsListResponsePayload>(sender, agent, LIST, LIST_RESPONSE, given({ contextId }));
  return res.connectors;
}

export async function calendarConnectorsShow(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
): Promise<CalendarConnector> {
  const res = await ask<VTACalendarConnectorsShowResponsePayload>(sender, agent, SHOW, SHOW_RESPONSE, { connectorId });
  return res.connector;
}

/** What this VTA offers, provider by provider: whether each is available, its
 *  ways in in the order recommended, and whether a built-in client stands
 *  behind each (VTI-CAL-125). Never a client id or secret. */
export async function calendarConnectorsProviders(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  contextId?: string,
): Promise<CalendarProviderOffer[]> {
  const res = await ask<VTACalendarConnectorsProvidersListResponsePayload>(sender, agent, PROVIDERS, PROVIDERS_RESPONSE, given({ contextId }));
  return res.providers;
}

/** What may change: label, coverage, busy reading, a new grant
 *  (`reauthorize`, which answers a fresh `authorization`) or a new sealed
 *  CalDAV password (`caldavPassword`). Only the members given change. */
export type CalendarConnectorChange = Omit<VTACalendarConnectorsUpdatePayload, "connectorId" | "ext">;

export function calendarConnectorsUpdate(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  change: CalendarConnectorChange,
): Promise<VTACalendarConnectorsUpdateResponsePayload> {
  return ask(sender, agent, UPDATE, UPDATE_RESPONSE, given({ connectorId, ...change }));
}

/** Remove a connector (`remove/0.3`): the VTA deletes its calendar at the
 *  provider unless `keepCalendar`, revokes the grant where the provider can,
 *  closes any open device authorization, and erases the credential and
 *  everything written or read — every per-context calendar it made unless
 *  `keepCalendar` (VTI-CAL-129). An `icsBusy` connector has no calendar or
 *  grant: removing it erases the sealed address. 0.2 and later answer an
 *  `icsBusy` connector — the VTA answers it `notFound` at 0.1. */
export function calendarConnectorsRemove(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  keepCalendar?: boolean,
): Promise<VTACalendarConnectorsRemoveResponsePayload> {
  return ask(sender, agent, REMOVE, REMOVE_RESPONSE, given({ connectorId, keepCalendar }));
}

/** A fresh, single-use, 60-second wrapping key to seal a CalDAV password to. */
export function keysImportWrappingKey(
  sender: TrustTaskSender,
  agent: CalendarAgent,
): Promise<KeysImportWrappingKeyResponsePayload> {
  return ask(sender, agent, WRAPPING_KEY, WRAPPING_KEY_RESPONSE, {});
}

/**
 * Read the provider's redirect. Answers `code` or `providerError` only when
 * the redirect carries the `state` this connector's authorization was given —
 * any other `state` is refused here rather than relayed (VTI-CAL-101). Nothing
 * is kept: the caller relays it and drops it.
 */
export function readProviderRedirect(
  redirectedTo: string,
  expectedState: string,
): { code: string } | { providerError: string } {
  const url = new URL(redirectedTo);
  // Microsoft may answer in the fragment (response_mode=fragment); read both.
  const params = new URLSearchParams(url.search);
  if (url.hash.length > 1) {
    for (const [k, v] of new URLSearchParams(url.hash.slice(1))) if (!params.has(k)) params.set(k, v);
  }
  if (params.get("state") !== expectedState) {
    throw new Error("The provider redirected back for a different request (state does not match).");
  }
  const code = params.get("code");
  if (code) return { code };
  const err = params.get("error");
  if (err) return { providerError: err };
  throw new Error("The provider redirected back with neither a code nor an error.");
}

/** Microsoft's narrowest calendar permission is broader than what the VTA
 *  keeps; the connect flow says so before the principal grants it (VTI-CAL-105). */
export const MICROSOFT_PERMISSION_NOTICE =
  "Microsoft has no narrower calendar permission: Calendars.ReadWrite lets the VTA read and change every calendar in the account. The VTA writes only to a calendar it creates and reads only start, end and free/busy status.";
