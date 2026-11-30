// The wallet's own window for answering an invitation a community sent the
// member that only their own key may answer (`notifications-page.ts`): hosting
// a team booking page, or speaking at an event. The page never draws this. The
// community's identifiers are rendered as text, never markup. Accepting to
// speak asks for the name the programme will show, typed here — never taken
// from the page.

import { useEffect, useState } from "react";

import { NOTIFICATION_CONSENT_PREFIX, type NotificationAnswerConsentView } from "./notifications-page.js";
import { Did } from "./ui.js";

/** The longest name a speaker is shown by (`EventSpeakerDisplayName`). */
const NAME_MAX = 100;

function originHost(o: string): string {
  try {
    return new URL(o).host;
  } catch {
    return o;
  }
}

const label: React.CSSProperties = {
  fontSize: 10.5,
  fontWeight: 700,
  letterSpacing: 0.6,
  textTransform: "uppercase",
  color: "var(--w-muted)",
  marginBottom: 4,
};

const card: React.CSSProperties = {
  border: "1px solid var(--w-line)",
  borderRadius: 6,
  padding: 10,
  background: "var(--w-raised)",
};

/** The question and what answering means, in the person's words. */
export function invitationWords(view: NotificationAnswerConsentView): { title: string; meaning: string; yes: string } {
  const c = view.communityName;
  if (view.invitation === "bookingHost") {
    return view.accept
      ? {
          title: `Host a booking page at ${c}?`,
          meaning: `You'll be one of the page's hosts: ${c} offers your free time to people booking it, and its bookings reach your calendar.`,
          yes: "Host this page",
        }
      : {
          title: `Decline to host a booking page at ${c}?`,
          meaning: `You won't be one of the page's hosts. ${c} offers none of your time on it.`,
          yes: "Decline",
        };
  }
  return view.accept
    ? {
        title: `Speak at an event at ${c}?`,
        meaning: `${c}'s programme will show you as a speaker, by the name you give below.`,
        yes: "Accept",
      }
    : {
        title: `Decline to speak at an event at ${c}?`,
        meaning: `You won't be shown as a speaker.`,
        yes: "Decline",
      };
}

export function NotificationConsent({
  consentId,
  decide,
}: {
  consentId: string;
  decide: (approved: boolean, answerText?: string) => void;
}) {
  const [view, setView] = useState<NotificationAnswerConsentView | null>(null);
  const [name, setName] = useState("");
  useEffect(() => {
    const key = `${NOTIFICATION_CONSENT_PREFIX}${consentId}`;
    void chrome.storage.session.get(key).then((v: Record<string, unknown>) => {
      setView((v[key] as NotificationAnswerConsentView) ?? null);
    });
  }, [consentId]);

  if (!view) return <div style={{ padding: 20, fontSize: 13 }}>Loading request…</div>;
  const words = invitationWords(view);
  const asksName = view.invitation === "eventSpeaker" && view.accept;
  const trimmed = name.trim();
  const ready = !asksName || (trimmed.length > 0 && trimmed.length <= NAME_MAX);
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>{words.title}</strong>
      <div style={{ color: "var(--w-muted)", lineHeight: 1.45 }} data-testid="notification-consent-meaning">
        <p style={{ margin: "0 0 6px" }}>{words.meaning}</p>
        <p style={{ margin: 0 }}>Asked for by {originHost(view.origin)}.</p>
      </div>
      {asksName ? (
        <label style={{ display: "grid", gap: 4 }}>
          <span style={label}>Shown as</span>
          <input
            autoFocus
            value={name}
            maxLength={NAME_MAX}
            onChange={(e) => setName(e.target.value)}
            data-testid="notification-consent-name"
            style={{ padding: "6px 8px", fontSize: 13 }}
          />
        </label>
      ) : null}
      <div>
        <div style={label}>Answered as</div>
        <div style={card}>
          <Did value={view.member} />
        </div>
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus={!asksName} onClick={() => decide(false)} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button
          disabled={!ready}
          onClick={() => decide(true, asksName ? trimmed : undefined)}
          data-testid="notification-consent-approve"
          style={{
            padding: "8px 18px",
            fontSize: 13,
            fontWeight: 700,
            border: "none",
            borderRadius: 8,
            color: "var(--w-accent-ink)",
            background: "var(--w-accent)",
            cursor: ready ? "pointer" : "not-allowed",
            opacity: ready ? 1 : 0.5,
          }}
        >
          {words.yes}
        </button>
      </div>
    </div>
  );
}
