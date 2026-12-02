// The help behind the connected-calendar wizard and settings: a small (?) on
// each step and setting with what it asks of the member, and — for a provider
// or a way in the agent does not offer — why, what the member can do instead,
// and the operator's exact fix with a Copy and a "Share with your operator"
// (VTI-CAL-132). The texts are pnm's (`@openvtc/pnm-core/calendar`'s
// `connector-help`); this extension's own redirect is filled into the fix.

import { useId, useState, type ReactNode } from "react";
import {
  offerHelp,
  shareWithOperator,
  type CalendarNotOfferedReason,
  type CalendarProviderOffer,
  type NotOfferedHelp,
} from "@openvtc/pnm-core/calendar";

import { c, font, t } from "../../theme.js";
import { CopyButton } from "../../ui.js";
import { extensionId } from "../connectors.js";

const tip = {
  background: "transparent",
  border: `1px solid ${c.line}`,
  borderRadius: "50%",
  width: 18,
  height: 18,
  padding: 0,
  fontSize: t.xs,
  lineHeight: "16px",
  color: c.muted,
  cursor: "pointer",
  flex: "none" as const,
};
const panel = {
  background: c.ground,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  padding: "8px 10px",
  fontSize: t.xs,
  color: c.muted,
  display: "grid",
  gap: 6,
};
const block = { fontFamily: font.mono, fontSize: t.xs, whiteSpace: "pre-wrap" as const, margin: 0, color: c.text };

/** A provider's or a way's reason, in a sentence (VTI-CAL-132). */
export const REASON_WORDS: Record<CalendarNotOfferedReason | "notConfigured", string> = {
  noClient: "Your agent's operator has not registered an app for it.",
  notConfigured: "Your agent's operator has not registered an app for it.",
  builtinOff: "Your agent's operator has not turned on the app this agent ships for it.",
  redirectNotRegistered: "The app your agent's operator registered does not list this browser's sign-in address.",
  deviceCodeDisabled: "Your agent's operator has not allowed signing in with a code.",
  deviceCodeUnsupported: "The provider has no sign-in with a code for calendars.",
  disabledByOperator: "Your agent's operator turned it off.",
  unreachable: "Your agent cannot reach it.",
};

const FLOW_WORDS: Record<string, string> = {
  authorizationCode: "Signing in in a browser window",
  deviceCode: "Signing in with a code",
};

/** What the member can do when a whole provider is not offered — the
 *  console's words; pnm gives the operator's fix alone. */
function providerUserWords(provider: string): string {
  if (provider === "google") {
    return "Until it is, you can still read your busy time from Google's private iCal address, and show your agent's calendar in Google by subscribing to a feed.";
  }
  return "Ask your agent's operator to make the change below.";
}

/** A small (?) that shows and hides an explanation. A real button, named for
 *  its topic, with `aria-expanded` and `aria-controls`; Escape closes it. */
export function HelpTip({ topic, children }: { topic: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span style={{ display: "inline-grid", gap: 4, verticalAlign: "middle" }}>
      <button
        type="button"
        style={tip}
        aria-label={`Help: ${topic}`}
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key === "Escape") setOpen(false);
        }}
      >
        ?
      </button>
      {open && (
        <div id={id} role="note" aria-label={topic} style={{ ...panel, whiteSpace: "pre-wrap" }}>
          {children}
        </div>
      )}
    </span>
  );
}

/** One not-offered block: why, the member's alternative, and the operator's fix. */
export function NotOfferedHelpBox({ help }: { help: NotOfferedHelp }) {
  const user = help.user ?? (help.flow ? null : providerUserWords(help.provider));
  return (
    <div style={panel} data-testid="not-offered-help">
      <span>
        {help.flow ? `${FLOW_WORDS[help.flow] ?? help.flow}: ` : ""}
        {REASON_WORDS[help.reason as CalendarNotOfferedReason] ?? help.reason}
      </span>
      {user && (
        <span>
          <strong>What you can do:</strong> {user}
        </span>
      )}
      {help.operator && (
        <>
          <strong>What your agent's operator can do:</strong>
          <pre style={block} data-testid="operator-fix">
            {help.operator}
          </pre>
          <span style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <CopyButton value={help.operator} label="Copy" title="the operator's fix" />
            <CopyButton value={shareWithOperator(help)} label="Share with your operator" title="a message to your operator with the fix" />
          </span>
        </>
      )}
    </div>
  );
}

/** Every block for one offer — the provider, then each way in not offered —
 *  behind one (?), with this extension's id in every redirect. */
export function OfferHelp({ offer, topic }: { offer: CalendarProviderOffer | undefined; topic: string }) {
  const helps = offer ? offerHelp(offer, extensionId()) : [];
  if (helps.length === 0) return null;
  return (
    <HelpTip topic={topic}>
      <div style={{ display: "grid", gap: 6 }}>
        {helps.map((h, i) => (
          <NotOfferedHelpBox key={`${h.reason}-${h.flow ?? ""}-${i}`} help={h} />
        ))}
      </div>
    </HelpTip>
  );
}
