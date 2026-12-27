// Linking a payment account at its provider: the checks on what the member
// typed, and the one flow (`payments/instruments/enrol`, the provider's page,
// `payments/instruments/authorize`).
//
// The `code` lives in this flow's locals between the redirect and the agent,
// and nowhere else: not in storage, component state, a log or an error. The
// flow takes the agent and the browser as arguments, so a test stands both in.

import {
  paymentsInstrumentsAuthorize,
  paymentsInstrumentsDelete,
  paymentsInstrumentsEnrol,
  readLinkRequest,
  readLinkReturn,
  type PaymentEnrolRequest,
  type PaymentInstrument,
  type PaymentLimits,
  type PaymentRail,
  type PaymentsAgent,
} from "@openvtc/pnm-core/payments";
import type { TrustTaskSender } from "@openvtc/pnm-core";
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

/** The agent sends the member back to another application's page, not here. */
export class OtherAppRedirectError extends Error {
  readonly redirectUri: string;
  constructor(redirectUri: string) {
    super("Your agent is set up to finish linking in another app, not in this browser.");
    this.name = "OtherAppRedirectError";
    this.redirectUri = redirectUri;
  }
}

const REFUSED_WORDS: Record<string, string> = {
  access_denied: "You did not approve the link, so nothing was linked.",
};

/**
 * Link an account: enrol, open the provider's page, hand the answer over.
 *
 * Until the answer is sent, a link that stops leaves nothing worth keeping (the
 * provider's page is answered once, so the half-made instrument could not be
 * finished) and it is removed. Once it is sent the agent may have redeemed it,
 * so whatever goes wrong then, the instrument stays and the caller lists again.
 */
export async function linkAccount(
  sender: TrustTaskSender,
  agent: PaymentsAgent,
  request: PaymentEnrolRequest,
  way: SignInWay,
): Promise<PaymentInstrument> {
  const made = await paymentsInstrumentsEnrol(sender, agent, request);
  if (!made.ownerActionUrl) return made.instrument;
  const { instrumentId } = made.instrument;
  let answer: { state: string; code: string };
  try {
    const asked = readLinkRequest(made.ownerActionUrl);
    if (asked.redirectUri !== way.redirectUri) throw new OtherAppRedirectError(asked.redirectUri);
    const back = readLinkReturn(await way.launch(made.ownerActionUrl), asked);
    if ("refused" in back) {
      throw new Error(REFUSED_WORDS[back.refused] ?? `The provider did not link the account (${back.refused}).`);
    }
    answer = { state: asked.state, code: back.code };
  } catch (e) {
    // Best effort: a leftover shows in the list as "not finished", with Remove.
    await paymentsInstrumentsDelete(sender, agent, instrumentId).catch(() => undefined);
    throw e;
  }
  return (await paymentsInstrumentsAuthorize(sender, agent, { instrumentId, ...answer })).instrument;
}
