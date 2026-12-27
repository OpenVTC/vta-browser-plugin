// The owner's side of a payment account linked at its provider
// (`payments/instruments/authorize/0.1` and the few tasks around it; the draft
// `payments/*` family on VTI's `payments` branch).
//
// Some rails enrol a payment method by linking an account the owner already
// has (`enrolment: "accountLink"`, an OAuth authorization code grant). The
// owner's agent answers `instruments/enrol` with the provider's page; the
// provider sends the browser back to this wallet with a `state` and a `code`;
// this wallet hands both to the agent and keeps neither. The agent redeems the
// code with a secret and a verifier only it holds. No card number appears
// anywhere here: the account and its cards stay at the provider.

import type { TrustTaskSender } from "../vta/channel.js";
import { buildTrustTask } from "../vta/trust-task.js";

import {
  TYPE_URI as STATUS,
  RESPONSE_TYPE_URI as STATUS_RESPONSE,
  type RailStatus,
  type Response as StatusResponse,
} from "../specs/affinidi/payments/providers/status/0.1/payload.js";
import {
  TYPE_URI as LIST,
  RESPONSE_TYPE_URI as LIST_RESPONSE,
  type Instrument,
  type Response as ListResponse,
} from "../specs/affinidi/payments/instruments/list/0.1/payload.js";
import {
  TYPE_URI as GET,
  RESPONSE_TYPE_URI as GET_RESPONSE,
  type Response as GetResponse,
} from "../specs/affinidi/payments/instruments/get/0.1/payload.js";
import {
  TYPE_URI as ENROL,
  RESPONSE_TYPE_URI as ENROL_RESPONSE,
  type Payload as EnrolPayload,
  type Response as EnrolResponse,
  type Limits,
  type Scope,
} from "../specs/affinidi/payments/instruments/enrol/0.1/payload.js";
import {
  TYPE_URI as AUTHORIZE,
  RESPONSE_TYPE_URI as AUTHORIZE_RESPONSE,
  type Payload as AuthorizePayload,
  type Response as AuthorizeResponse,
} from "../specs/affinidi/payments/instruments/authorize/0.1/payload.js";
import {
  TYPE_URI as DELETE,
  RESPONSE_TYPE_URI as DELETE_RESPONSE,
} from "../specs/affinidi/payments/instruments/delete/0.1/payload.js";

export type {
  AuthorizeResponse as PaymentAuthorized,
  EnrolPayload as PaymentEnrolRequest,
  EnrolResponse as PaymentEnrolled,
  GetResponse as PaymentInstrumentRead,
  Instrument as PaymentInstrument,
  Limits as PaymentLimits,
  RailStatus as PaymentRail,
  Scope as PaymentScope,
};

/** The two DIDs a request names; the owner is `holder`. */
export interface PaymentsAgent {
  holder: { did: string };
  service: { did: string };
}

function ask<R>(sender: TrustTaskSender, agent: PaymentsAgent, type: string, responseType: string, payload: object): Promise<R> {
  const envelope = buildTrustTask(type, payload, { issuer: agent.holder.did, recipient: agent.service.did });
  return sender.send<R>(envelope, { expectedResponseType: responseType, operationLabel: type.slice(type.indexOf("/spec/") + 6) });
}

/** The payment rails the agent is set up with; empty when it has none. */
export async function paymentsProviders(sender: TrustTaskSender, agent: PaymentsAgent): Promise<RailStatus[]> {
  return (await ask<StatusResponse>(sender, agent, STATUS, STATUS_RESPONSE, {})).rails;
}

/** The payment instruments the caller can see. */
export async function paymentsInstrumentsList(sender: TrustTaskSender, agent: PaymentsAgent): Promise<Instrument[]> {
  return (await ask<ListResponse>(sender, agent, LIST, LIST_RESPONSE, {})).instruments;
}

/** One instrument. While it is `pending`, its owner is also given
 *  `ownerActionUrl`: the provider's page again, or a fresh one where that has
 *  lapsed or was used. The caller opens it and never stores, logs or shows it. */
export function paymentsInstrumentsGet(sender: TrustTaskSender, agent: PaymentsAgent, instrumentId: string): Promise<GetResponse> {
  return ask(sender, agent, GET, GET_RESPONSE, { instrumentId });
}

/** Start enrolling. `redirectUri` is this wallet's own address, exactly as the
 *  agent's operator listed it; `ownerActionUrl` is the provider's page. */
export function paymentsInstrumentsEnrol(sender: TrustTaskSender, agent: PaymentsAgent, request: EnrolPayload): Promise<EnrolResponse> {
  return ask(sender, agent, ENROL, ENROL_RESPONSE, request);
}

/** Hand over what the provider returned. The caller keeps neither value. */
export function paymentsInstrumentsAuthorize(sender: TrustTaskSender, agent: PaymentsAgent, returned: AuthorizePayload): Promise<AuthorizeResponse> {
  return ask(sender, agent, AUTHORIZE, AUTHORIZE_RESPONSE, returned);
}

/** Remove an instrument; a linked account's grant ends at the provider. */
export async function paymentsInstrumentsDelete(sender: TrustTaskSender, agent: PaymentsAgent, instrumentId: string): Promise<void> {
  await ask(sender, agent, DELETE, DELETE_RESPONSE, { instrumentId });
}

/** The one value of `name`, or null when absent. Twice is refused: which one
 *  the provider meant is not for this wallet to guess. */
function only(params: URLSearchParams, name: string): string | null {
  const all = params.getAll(name);
  if (all.length > 1) throw new Error(`The address carries more than one ${name}.`);
  return all[0] || null;
}

/**
 * The `state` and redirect address in the provider's page address, read before
 * it is opened: the redirect must be this wallet's own, or the answer (with the
 * code) would go to someone else's page, and the `state` is what the answer
 * must carry.
 */
export function readLinkRequest(ownerActionUrl: string): { state: string; redirectUri: string } {
  const url = new URL(ownerActionUrl);
  if (url.protocol !== "https:") throw new Error("The provider's page is not an https address.");
  const state = only(url.searchParams, "state");
  const redirectUri = only(url.searchParams, "redirect_uri");
  if (!state || !redirectUri) throw new Error("The provider's page does not say where it sends you back to.");
  return { state, redirectUri };
}

/**
 * The `code` or the provider's refusal in the address it sent the browser to,
 * only when that is `redirectUri` and carries `state`. No message repeats a
 * value: the code is a credential until the agent redeems it.
 */
export function readLinkReturn(
  returnedTo: string,
  expected: { state: string; redirectUri: string },
): { code: string } | { refused: string } {
  const url = new URL(returnedTo);
  const own = new URL(expected.redirectUri);
  if (url.origin !== own.origin || url.pathname !== own.pathname) {
    throw new Error("The provider sent you back to a different address.");
  }
  if (only(url.searchParams, "state") !== expected.state) {
    throw new Error("The provider answered a different request (state does not match).");
  }
  const error = only(url.searchParams, "error");
  if (error) return { refused: /^[A-Za-z0-9_]{1,64}$/.test(error) ? error : "unknown" };
  const code = only(url.searchParams, "code");
  if (!code) throw new Error("The provider sent you back with neither a code nor an error.");
  return { code };
}
