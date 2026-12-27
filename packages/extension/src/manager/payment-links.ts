// Linking a payment account at its provider: the checks on what the member
// typed, and the one flow (`payments/instruments/enrol`, the provider's page,
// `payments/instruments/authorize`).
//
// A link that stops midway stays at the agent, not finished, and the owner
// continues it: `payments/instruments/get` answers the provider's page again.
// This wallet keeps nothing to do that with, so a restart or another tab loses
// nothing. Only the owner removes one.
//
// The `code` lives in this flow's locals between the redirect and the agent,
// and nowhere else: not in storage, component state, a log or an error. The
// flow takes the agent and the browser as arguments, so a test stands both in.

import {
  paymentsInstrumentsAuthorize,
  paymentsInstrumentsEnrol,
  paymentsInstrumentsGet,
  readLinkRequest,
  readLinkReturn,
  type PaymentEnrolRequest,
  type PaymentInstrument,
  type PaymentLimits,
  type PaymentRail,
  type PaymentsAgent,
} from "@openvtc/pnm-core/payments";
import type { TrustTaskSender } from "@openvtc/pnm-core";
import { ConsentRequiredError } from "./carrier.js";
import type { SignInWay } from "./connectors.js";

export const INSTRUMENT_WORDS: Record<PaymentInstrument["status"], string> = {
  pending: "not finished",
  active: "ready",
  suspended: "stopped by you",
  frozen: "frozen",
  removed: "removed",
};

/** The rails an account is linked on that can be used now. */
export function linkRails(rails: readonly PaymentRail[]): PaymentRail[] {
  return rails.filter((r) => r.enrolment === "accountLink" && r.ready);
}

/** What the member typed for one currency: amounts as they write them. */
export interface LimitsForm {
  currency: string;
  perPayment: string;
  day: { amount: string; count: string };
  week: { amount: string; count: string };
  month: { amount: string; count: string };
}

/** An amount in the currency's smallest unit, or null. Read digit by digit: no
 *  float ever holds money. */
export function minorUnits(typed: string, currency: string): number | null {
  let digits: number;
  try {
    digits = new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits ?? 2;
  } catch {
    return null;
  }
  const m = /^(\d{1,12})(?:\.(\d+))?$/.exec(typed.trim());
  const fraction = m?.[2] ?? "";
  if (!m || fraction.length > digits) return null;
  const units = Number(m[1]! + fraction.padEnd(digits, "0"));
  return Number.isSafeInteger(units) ? units : null;
}

/** The limits as the task takes them, or what is wrong. Every limit is
 *  required: there is no "unlimited" (`Limits`). */
export function limitsOf(form: LimitsForm): { limits: PaymentLimits } | { problem: string } {
  const perPayment = minorUnits(form.perPayment, form.currency);
  if (!perPayment) return { problem: `Give the most one payment may be, in ${form.currency}.` };
  const windows = {} as Record<"day" | "week" | "month", { amount: number; count: number }>;
  for (const w of ["day", "week", "month"] as const) {
    const amount = minorUnits(form[w].amount, form.currency);
    const typed = form[w].count.trim();
    const count = /^\d{1,7}$/.test(typed) ? Number(typed) : 0;
    if (!amount) return { problem: `Give the most to spend in a ${w}, in ${form.currency}.` };
    if (count < 1 || count > 1_000_000) return { problem: `Give how many payments a ${w} may have.` };
    windows[w] = { amount, count };
  }
  return { limits: { currency: form.currency, perPayment, ...windows } as PaymentLimits };
}

const KEPT = "It stays in your list as not finished: continue it there, or give up and remove it.";

/** The agent does not send the member back here: it does not list this wallet's
 *  address (`null`), or its page names another application's. */
export class OtherAppRedirectError extends Error {
  readonly redirectUri: string | null;
  constructor(redirectUri: string | null) {
    super(`Your agent is set up to finish linking in another app, not in this browser.${redirectUri === null ? "" : ` ${KEPT}`}`);
    this.name = "OtherAppRedirectError";
    this.redirectUri = redirectUri;
  }
}

const REDIRECT_NOT_ALLOWED = "payments:redirectNotAllowed";

const codeOf = (e: unknown): unknown => (e as { code?: unknown } | null)?.code;

const REFUSED_WORDS: Record<string, string> = {
  access_denied: "You did not approve the link, so nothing was linked.",
};

/** What the agent's refusals of an answer mean to the owner. */
const AUTHORIZE_WORDS: Record<string, string> = {
  "payments:authorizationRefused":
    "The provider's page was too old, or its answer was already used, so nothing was linked.",
  "payments:railUnavailable": "Your agent could not finish with the provider.",
};

/** Whether `item` is on a rail that links an account at its provider, ready or
 *  not: the only kind continued here. */
export function isLinked(item: PaymentInstrument, rails: readonly PaymentRail[]): boolean {
  return rails.some((r) => r.enrolment === "accountLink" && (item.rails as readonly string[]).includes(r.rail));
}

/**
 * Open the provider's page and hand its answer over.
 *
 * When that stops, for whatever reason, the agent is asked how the instrument
 * stands: another tab may have finished or removed it, and an answer whose
 * reply was lost may have been taken. Still not finished, it stays, and the
 * error says so. An answer is never sent twice.
 */
async function finish(
  sender: TrustTaskSender,
  agent: PaymentsAgent,
  instrumentId: string,
  page: string,
  way: SignInWay,
): Promise<PaymentInstrument> {
  try {
    const asked = readLinkRequest(page);
    if (asked.redirectUri !== way.redirectUri) throw new OtherAppRedirectError(asked.redirectUri);
    const back = readLinkReturn(await way.launch(page), asked);
    if ("refused" in back) {
      throw new Error(REFUSED_WORDS[back.refused] ?? `The provider did not link the account (${back.refused}).`);
    }
    return (await paymentsInstrumentsAuthorize(sender, agent, { instrumentId, state: asked.state, code: back.code })).instrument;
  } catch (e) {
    // Neither is a stop to explain: the pane shows an approval as its own, and
    // a page that returns to another app was never opened.
    if (e instanceof ConsentRequiredError || e instanceof OtherAppRedirectError) throw e;
    const now = await paymentsInstrumentsGet(sender, agent, instrumentId).then(
      (r) => r.instrument,
      () => null,
    );
    if (now && now.status !== "pending") return now;
    const words = AUTHORIZE_WORDS[String(codeOf(e))] ?? (e instanceof Error ? e.message : String(e));
    throw new Error(`${words.replace(/[.\s]*$/, ".")} ${KEPT}`);
  }
}

/**
 * Link an account: enrol, open the provider's page, hand the answer over.
 *
 * The enrolment names this wallet's own address, which the agent compares with
 * the ones its operator lists: one agent serves several apps. The page it
 * answers is still checked before it is opened.
 */
export async function linkAccount(
  sender: TrustTaskSender,
  agent: PaymentsAgent,
  request: Omit<PaymentEnrolRequest, "redirectUri">,
  way: SignInWay,
): Promise<PaymentInstrument> {
  const made = await paymentsInstrumentsEnrol(sender, agent, { ...request, redirectUri: way.redirectUri }).catch((e: unknown) => {
    if (codeOf(e) === REDIRECT_NOT_ALLOWED) throw new OtherAppRedirectError(null);
    throw e;
  });
  if (!made.ownerActionUrl) return made.instrument;
  return finish(sender, agent, made.instrument.instrumentId, made.ownerActionUrl, way);
}

/**
 * Finish a link that stopped, from the page the agent gives now: the same one
 * while it waits for an answer, a fresh one once that has lapsed or was used.
 * One already finished, in another tab or before a restart, is answered as it
 * stands and nothing is opened.
 */
export async function continueLink(
  sender: TrustTaskSender,
  agent: PaymentsAgent,
  instrumentId: string,
  way: SignInWay,
): Promise<PaymentInstrument> {
  const { instrument, ownerActionUrl } = await paymentsInstrumentsGet(sender, agent, instrumentId);
  if (instrument.status !== "pending") return instrument;
  if (!ownerActionUrl) {
    throw new Error("Your agent gave no page to finish at. The provider may not be ready: try again later, or remove this one.");
  }
  return finish(sender, agent, instrumentId, ownerActionUrl, way);
}
