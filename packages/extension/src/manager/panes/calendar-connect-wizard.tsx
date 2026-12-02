// "Connect a calendar" — a guided way in for Apple, Google, Microsoft, any
// CalDAV server, or busy time alone from a private iCal address (VTI-CAL-100 –
// 126). It asks the agent what it offers (`providers/list`) and shows only what
// can be completed from this console, the easiest way first, with the defaults
// most people want: write busy times (no titles) and read busy time back. The
// same choices and words as `pnm calendar connect`.
//
// Nothing a provider or the member gives is kept: an app-specific password or
// an iCal address is sealed in this page to the agent and cleared; a device
// code is on screen only while it is being entered; an authorization code is
// read from the redirect and relayed (see `../connectors.ts`).
//
// A connection is set up once and can serve several of the member's contexts,
// each into a calendar of its own in the same account (VTI-CAL-127 – 131): the
// wizard asks which, and says what sharing one account means before a second
// is added. Every step and setting has a (?) with what it asks; a provider or
// a way in not offered says why, what to do instead, and the operator's fix
// (VTI-CAL-132).

import { useEffect, useRef, useState } from "react";
import {
  calendarConnectorsProviders,
  calendarFeedsCreate,
  MICROSOFT_PERMISSION_NOTICE,
  USER_APP_PASSWORD,
  USER_DEVICE_CODE,
  USER_PRIVATE_ICAL,
  type CalendarConnector,
  type CalendarConnectorDeviceAuthorization,
  type CalendarConnectorWrite,
  type CalendarProviderOffer,
} from "@openvtc/pnm-core/calendar";

import { c, font, t } from "../../theme.js";
import { Button, CopyButton, Note } from "../../ui.js";
import {
  APPLE_PASSWORD_PAGE,
  CHOICE_LABELS,
  CHOICE_WORDS,
  CHROME_WAYS,
  ICLOUD_CALDAV,
  STATE_WORDS,
  WIZARD_CHOICES,
  WRITE_WORDS,
  awaitDeviceGrant,
  busyChoice,
  caldavProblem,
  connectCaldav,
  connectDeviceCode,
  connectIcsBusy,
  connectOAuth,
  deviceCodeNotOffered,
  faultWords,
  icsAddressProblem,
  labelProblem,
  offerFor,
  providerOf,
  reconnectOAuth,
  signInsOf,
  waysIn,
  whyUnavailable,
  type BrowserWays,
  type ContextUse,
  type NewConnector,
  type WayIn,
  type WizardChoice,
} from "../connectors.js";
import { formatInstant } from "../format.js";
import { managerSender } from "../sender.js";
import { useAsync } from "../use-async.js";
import type { Parties } from "../use-vta.js";
import { NewFeedAddress } from "./feed-address.js";
import { HelpTip, OfferHelp } from "./connector-help.js";
import {
  CommunityOverrides,
  ContextUseFields,
  HELP_CALENDAR_NAME,
  HELP_CONTEXTS,
  HELP_LABEL,
  HELP_READ_BUSY,
  HELP_WRITE,
  SharedAccountNotice,
  defaultCalendarName,
} from "./context-uses.js";

const row = { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" as const };
const input = {
  background: c.ground,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  color: "inherit",
  padding: "5px 8px",
  fontSize: t.sm,
};
const step = { display: "grid", gap: 10 };
const help = { fontSize: t.xs, color: c.muted };

function errorOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Google with no app the agent can sign in through: busy time from its
 *  private iCal address instead, and the agent's calendar shown in Google by
 *  subscribing it to a feed. */
function googleFallback(offers: readonly CalendarProviderOffer[], browser: BrowserWays): boolean {
  return whyUnavailable(offers, "google", browser) !== null && whyUnavailable(offers, "icsBusy", browser) === null;
}

const ICS_WHERE =
  "Use the calendar's private address in iCal format — Google: Settings → your calendar → “Secret address in iCal format”; " +
  "Outlook: Settings → Calendar → Shared calendars → Publish a calendar → ICS; iCloud: a calendar shared publicly. " +
  "Your agent keeps only when each event starts and ends, and writes nothing.";

/** One context's choices in the wizard; the own context is always on. */
interface Use {
  use: ContextUse;
  countBusy: boolean;
  on: boolean;
}

const HELP_CHOOSE =
  "Your agent lists what it can connect; this console shows the ones it can complete here, easiest first. Anything not offered says why, what you can do instead, and what your agent's operator would change.";

type Phase =
  | { at: "choose" }
  | { at: "details"; choice: WizardChoice; fallback: boolean }
  | { at: "code"; connectorId: string; device: CalendarConnectorDeviceAuthorization; opened: string }
  | { at: "codeRefused"; connectorId: string; fault: string }
  | { at: "done"; connector: CalendarConnector };

export function ConnectWizard({
  parties,
  contextId,
  contexts = [],
  onDone,
  onCancel,
  browser = CHROME_WAYS,
}: {
  parties: Parties;
  /** The context selected: the connection's own by default. */
  contextId: string;
  /** Every context this console lists, any of which it may also serve. */
  contexts?: readonly string[];
  onDone: () => void;
  onCancel: () => void;
  browser?: BrowserWays;
}) {
  const all = [...new Set([contextId, ...contexts])];
  const offers = useAsync(() => calendarConnectorsProviders(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [phase, setPhase] = useState<Phase>({ at: "choose" });
  const [label, setLabel] = useState("");
  const [own, setOwn] = useState(contextId);
  const [uses, setUses] = useState<Record<string, Use>>(() =>
    Object.fromEntries(all.map((ctx) => [ctx, { use: { contextId: ctx, write: "busy" }, countBusy: false, on: false }])),
  );
  const [readBusy, setReadBusy] = useState(true);
  const [endpoint, setEndpoint] = useState("");
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState(""); // a password or an iCal address — cleared after every attempt
  const [wayIndex, setWayIndex] = useState(0);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feed, setFeed] = useState<{ address: string; label: string } | null>(null);
  const cancelled = useRef(false);

  useEffect(
    () => () => {
      // Leaving the wizard stops the wait; the agent's code then lapses on its own.
      cancelled.current = true;
    },
    [],
  );

  const list = offers.data ?? [];
  const useOf = (ctx: string): Use => uses[ctx] ?? { use: { contextId: ctx, write: "busy" }, countBusy: false, on: false };
  const setUse = (ctx: string, change: Partial<Use>) => setUses((u) => ({ ...u, [ctx]: { ...useOf(ctx), ...change } }));
  const ownUse = useOf(own).use;
  const write = ownUse.write;
  const setWrite = (w: CalendarConnectorWrite) => setUse(own, { use: { ...ownUse, write: w } });
  const others = all.filter((ctx) => ctx !== own && useOf(ctx).on);
  /** Busy time counts in the own context and in each other one chosen; one alone is the default (VTI-CAL-113). */
  const counted = (readOnly = false) => {
    const ids = [own, ...others.filter((ctx) => readOnly || useOf(ctx).countBusy)];
    return ids.length > 1 ? ids : [];
  };
  const spec = (): NewConnector => ({
    contextId: own,
    label,
    write,
    ...(ownUse.calendarName?.trim() ? { calendarName: ownUse.calendarName } : {}),
    ...(ownUse.communities && ownUse.communities.length > 0 ? { communities: ownUse.communities } : {}),
    ...(others.length > 0 ? { also: others.map((ctx) => ({ ...useOf(ctx).use, contextId: ctx })) } : {}),
    busy: busyChoice(readBusy, [], readBusy ? counted() : []),
  });

  const choose = (choice: WizardChoice, fallback: boolean) => {
    setLabel(CHOICE_LABELS[fallback ? "icsBusy" : choice]);
    setEndpoint(choice === "apple" ? ICLOUD_CALDAV : "");
    setUsername("");
    setSecret("");
    setWayIndex(0);
    setError(null);
    setPhase({ at: "details", choice, fallback });
  };

  const finish = (connector: CalendarConnector) => setPhase({ at: "done", connector });

  const run = (work: () => Promise<void>) => {
    setWorking(true);
    setError(null);
    void work()
      .catch((e: unknown) => setError(errorOf(e)))
      .finally(() => {
        setSecret("");
        setWorking(false);
      });
  };

  const waitForCode = async (connectorId: string, device: CalendarConnectorDeviceAuthorization, opened: string) => {
    setPhase({ at: "code", connectorId, device, opened });
    cancelled.current = false;
    const outcome = await awaitDeviceGrant(managerSender, parties, connectorId, device, opened, { cancelled: () => cancelled.current });
    if (outcome === "cancelled") return;
    if (outcome.ok) finish(outcome.connector);
    else setPhase({ at: "codeRefused", connectorId, fault: outcome.fault });
  };

  const connect = (choice: WizardChoice, fallback: boolean, ways: WayIn[]) =>
    run(async () => {
      if (fallback || choice === "icsBusy") {
        finish(await connectIcsBusy(managerSender, parties, { contextId: own, label, busy: busyChoice(true, [], counted(true)) }, secret));
        return;
      }
      if (choice === "apple" || choice === "caldav") {
        finish(await connectCaldav(managerSender, parties, spec(), { endpoint, username, password: secret }));
        return;
      }
      const chosen = ways[wayIndex];
      if (choice === "microsoft" && chosen?.kind === "deviceCode") {
        try {
          const made = await connectDeviceCode(managerSender, parties, "microsoft", spec());
          if (made.device) {
            void waitForCode(made.connector.connectorId, made.device, made.opened);
            return;
          }
          finish(made.connector);
          return;
        } catch (e) {
          // No device code to give (VTI-CAL-122): fall through to the sign-in window.
          if (!deviceCodeNotOffered(e)) throw e;
        }
      }
      const signIns = signInsOf(chosen?.kind === "signIn" ? [chosen, ...ways.filter((w) => w !== chosen)] : ways);
      if (signIns.length === 0) throw new Error("This browser cannot open the provider's sign-in.");
      finish(await connectOAuth(managerSender, parties, choice as "google" | "microsoft", spec(), signIns));
    });

  const makeFeed = () =>
    run(async () => {
      const made = await calendarFeedsCreate(managerSender, parties, {
        label: "Google Calendar",
        contextIds: [own],
        detail: "busy",
        tiers: ["mine"],
        expiresAt: new Date(Date.now() + 365 * 24 * 3600 * 1000 - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      setFeed({ address: made.url, label: "My agent" });
    });

  // ------------------------------------------------------------ choose
  if (phase.at === "choose") {
    if (offers.error) return <Note tone="danger">Your agent did not say what it offers: {errorOf(offers.error)}</Note>;
    if (!offers.data) return <div style={help}>Asking your agent what it can connect…</div>;
    const shown = WIZARD_CHOICES.filter(
      (ch) => whyUnavailable(list, ch, browser) === null || (ch === "google" && googleFallback(list, browser)),
    );
    const hidden = WIZARD_CHOICES.filter((ch) => !shown.includes(ch));
    return (
      <div style={step}>
        <span style={row}>
          <strong style={{ fontSize: t.sm }}>Which calendar?</strong>
          <HelpTip topic="Which calendar">{HELP_CHOOSE}</HelpTip>
        </span>
        {shown.length === 0 && <Note tone="warn">Your agent offers no calendar this console can connect.</Note>}
        <div style={{ display: "grid", gap: 6 }}>
          {shown.map((ch) => {
            const fallback = ch === "google" && whyUnavailable(list, "google", browser) !== null;
            return (
              <Button key={ch} onClick={() => choose(ch, fallback)}>
                {CHOICE_WORDS[ch]}
                {fallback ? " — busy time only" : ""}
              </Button>
            );
          })}
        </div>
        {hidden.length > 0 && (
          <div style={help}>
            {hidden.map((ch) => (
              <div key={ch} style={row}>
                <span>
                  Not offered: {CHOICE_WORDS[ch]} — {whyUnavailable(list, ch, browser)}
                </span>
                <OfferHelp offer={offerFor(list, providerOf(ch))} topic={`Why ${CHOICE_WORDS[ch]} is not offered`} />
              </div>
            ))}
          </div>
        )}
        <div>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </div>
    );
  }

  // ------------------------------------------------------------ the code
  if (phase.at === "code") {
    const { device } = phase;
    return (
      <div style={step}>
        <span style={row}>
          <strong style={{ fontSize: t.sm }}>Enter this code at Microsoft</strong>
          <HelpTip topic="Signing in with a code">{USER_DEVICE_CODE}</HelpTip>
        </span>
        <span style={{ fontSize: t.sm }}>
          On any device, open{" "}
          <a href={device.verificationUri} target="_blank" rel="noopener noreferrer">
            {device.verificationUri}
          </a>{" "}
          and enter:
        </span>
        <div style={row}>
          <code data-testid="device-code" style={{ fontFamily: font.mono, fontSize: 28, letterSpacing: 2 }}>
            {device.userCode}
          </code>
          <CopyButton value={device.userCode} label="Copy" title="the code" />
          <Button onClick={() => window.open(device.verificationUri, "_blank", "noopener")}>Open Microsoft's page</Button>
        </div>
        <span style={help}>
          Enter it only at Microsoft's own address, and only because this console is showing it to you: whoever enters it
          grants their account to your agent. It expires {formatInstant(device.expiresAt)}. Your agent waits for you to sign in.
        </span>
        <div>
          <Button
            onClick={() => {
              cancelled.current = true;
              onCancel();
            }}
          >
            Cancel
          </Button>
        </div>
      </div>
    );
  }

  // ------------------------------------------------------------ a refused code
  if (phase.at === "codeRefused") {
    const ways = waysIn(offerFor(list, "microsoft"), browser);
    const signIns = signInsOf(ways);
    return (
      <div style={step}>
        <Note tone="warn">The code was not accepted: {faultWords(phase.fault)}.</Note>
        {signIns.length > 0 && (
          <div style={row}>
            <Button
              kind="primary"
              disabled={working}
              onClick={() => run(async () => finish(await reconnectOAuth(managerSender, parties, phase.connectorId, signIns)))}
            >
              Sign in through the browser instead
            </Button>
          </div>
        )}
        {error && <Note tone="danger">{error}</Note>}
        <div>
          <Button onClick={onDone}>Close</Button>
        </div>
      </div>
    );
  }

  // ------------------------------------------------------------ done
  if (phase.at === "done") {
    const k = phase.connector;
    return (
      <div style={step}>
        <Note tone={k.state === "active" ? "accent" : "warn"}>
          {k.label}: {STATE_WORDS[k.state] ?? k.state}.
        </Note>
        <span style={help}>
          {k.provider === "icsBusy"
            ? "Your agent reads this address for busy time within the hour, and writes nothing."
            : `${k.pendingWrites} write(s) waiting${k.lastWriteAt ? `, last written ${formatInstant(k.lastWriteAt)}` : ""}. `}
          {k.busy.enabled && k.provider !== "icsBusy"
            ? k.lastReadAt
              ? `Busy time last read ${formatInstant(k.lastReadAt)}.`
              : "Busy time is read within the hour."
            : ""}
        </span>
        <div>
          <Button kind="primary" onClick={onDone}>
            Done
          </Button>
        </div>
      </div>
    );
  }

  // ------------------------------------------------------------ details
  const { choice, fallback } = phase;
  const icsOnly = fallback || choice === "icsBusy";
  const ways = choice === "google" || choice === "microsoft" ? waysIn(offerFor(list, choice), browser) : [];
  const problem =
    labelProblem(label) ??
    (icsOnly
      ? icsAddressProblem(secret)
      : choice === "apple" || choice === "caldav"
        ? caldavProblem(endpoint, username, secret)
        : ways.length === 0
          ? "This browser cannot open the provider's sign-in."
          : null);

  return (
    <div style={step}>
      <span style={row}>
        <strong style={{ fontSize: t.sm }}>
          {CHOICE_WORDS[choice]}
          {fallback ? " — busy time only" : ""}
        </strong>
        <OfferHelp
          offer={offerFor(list, providerOf(choice))}
          topic={fallback ? `Why ${CHOICE_WORDS[choice]} cannot be written` : `Ways into ${CHOICE_WORDS[choice]} not offered`}
        />
      </span>

      {choice === "apple" && (
        <span style={help}>
          iCloud needs an app-specific password, not your Apple ID password: make one at{" "}
          <a href={APPLE_PASSWORD_PAGE} target="_blank" rel="noopener noreferrer">
            account.apple.com
          </a>{" "}
          → Sign-In and Security → App-Specific Passwords. It is sealed in this page to your agent and sent only sealed.{" "}
          <HelpTip topic="App-specific passwords">{USER_APP_PASSWORD}</HelpTip>
        </span>
      )}
      {fallback && (
        <span style={help}>
          Your agent has no app registered with Google, so it cannot write into Google Calendar. It can still read your busy
          time from Google's private iCal address, and Google can show your agent's calendar by subscribing to a feed.
        </span>
      )}
      {icsOnly && (
        <span style={help}>
          {ICS_WHERE} <HelpTip topic="Where the private iCal address is">{USER_PRIVATE_ICAL}</HelpTip>
        </span>
      )}
      {choice === "microsoft" && <Note tone="warn">{MICROSOFT_PERMISSION_NOTICE}</Note>}

      <div style={row}>
        <label style={{ ...row, fontSize: t.sm }}>
          Name (only you see it)
          <input style={{ ...input, width: 200 }} value={label} onChange={(e) => setLabel(e.target.value)} />
        </label>
        <HelpTip topic="Name">{HELP_LABEL}</HelpTip>
      </div>

      {choice === "caldav" && !fallback && (
        <span style={help}>
          Use an app password your server makes for this, never your account password.{" "}
          <HelpTip topic="App passwords">{USER_APP_PASSWORD}</HelpTip>
        </span>
      )}
      {(choice === "apple" || choice === "caldav") && !fallback && (
        <div style={{ ...row, fontSize: t.sm }}>
          <input
            style={{ ...input, width: 240 }}
            placeholder="https://caldav.example.com/"
            value={endpoint}
            readOnly={choice === "apple"}
            onChange={(e) => setEndpoint(e.target.value)}
          />
          <input
            style={{ ...input, width: 220 }}
            placeholder={choice === "apple" ? "Apple ID (the email you sign in to iCloud with)" : "user name"}
            autoComplete="off"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <input
            style={{ ...input, width: 200 }}
            type="password"
            placeholder="app-specific password"
            autoComplete="new-password"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
        </div>
      )}
      {icsOnly && (
        <input
          style={{ ...input, width: "100%" }}
          type="password"
          placeholder="Private iCal address (https:// or webcal://)"
          autoComplete="off"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
        />
      )}

      {ways.length > 1 && (
        <div style={{ display: "grid", gap: 4, fontSize: t.sm }}>
          <span style={row}>
            How do you want to sign in?
            {ways.some((w) => w.kind === "deviceCode") && <HelpTip topic="Signing in with a code">{USER_DEVICE_CODE}</HelpTip>}
          </span>
          {ways.map((w, i) => (
            <label key={i} style={row}>
              <input type="radio" checked={wayIndex === i} onChange={() => setWayIndex(i)} />
              {w.kind === "deviceCode" ? "Enter a code at Microsoft, on any device" : "Sign in in a browser window"}
              {i === 0 ? " (recommended)" : ""}
            </label>
          ))}
        </div>
      )}

      {!icsOnly && (
        <div style={{ display: "grid", gap: 4, fontSize: t.sm }}>
          <span style={row}>
            What should your agent write into it?
            <HelpTip topic="What it writes">{HELP_WRITE}</HelpTip>
          </span>
          {(["busy", "titles", "off"] as const).map((w) => (
            <label key={w} style={row}>
              <input type="radio" checked={write === w} onChange={() => setWrite(w)} />
              {w === "off" ? "Nothing — only read my busy time" : WRITE_WORDS[w]}
              {w === "busy" ? " (recommended)" : ""}
            </label>
          ))}
          <label style={row}>
            <input type="checkbox" checked={readBusy} onChange={(e) => setReadBusy(e.target.checked)} />
            Read my busy time back from my main calendar, so polls and find-a-time count it
          </label>
          <span>
            <HelpTip topic="Reading busy time back">{HELP_READ_BUSY}</HelpTip>
          </span>
        </div>
      )}

      <div style={{ display: "grid", gap: 6, fontSize: t.sm }} role="group" aria-label="Contexts">
        <span style={row}>
          <strong style={{ fontSize: t.sm }}>Contexts</strong>
          <HelpTip topic="Contexts">{HELP_CONTEXTS}</HelpTip>
        </span>
        {all.length > 1 ? (
          <label style={row}>
            Its own context
            <select
              style={input}
              value={own}
              onChange={(e) => {
                const next = e.target.value;
                setUse(next, { on: false });
                setOwn(next);
              }}
            >
              {all.map((ctx) => (
                <option key={ctx} value={ctx}>
                  {ctx}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <span>
            Its own context: <strong>{own}</strong>
          </span>
        )}
        {!icsOnly && (
          <>
            <CommunityOverrides contextId={own} value={ownUse.communities ?? []} onChange={(communities) => setUse(own, { use: { ...ownUse, communities } })} />
            <div style={row}>
              <label style={row}>
                Calendar name
                <input
                  style={{ ...input, width: 220 }}
                  aria-label={`Calendar name in ${own}`}
                  placeholder={defaultCalendarName(own)}
                  value={ownUse.calendarName ?? ""}
                  onChange={(e) => setUse(own, { use: { ...ownUse, calendarName: e.target.value } })}
                />
              </label>
              <HelpTip topic="Calendar name">{HELP_CALENDAR_NAME}</HelpTip>
            </div>
          </>
        )}
        {all
          .filter((ctx) => ctx !== own)
          .map((ctx) => {
            const u = useOf(ctx);
            return (
              <div key={ctx} style={{ display: "grid", gap: 4 }}>
                <label style={row}>
                  <input type="checkbox" checked={u.on} onChange={(e) => setUse(ctx, { on: e.target.checked })} />
                  {icsOnly ? `Count busy time in ${ctx} too` : `Also use it in ${ctx}`}
                </label>
                {u.on && !icsOnly && (
                  <div style={{ paddingLeft: 20 }}>
                    <ContextUseFields
                      use={u.use}
                      onChange={(use) => setUse(ctx, { use })}
                      countBusy={u.countBusy}
                      onCountBusy={(countBusy) => setUse(ctx, { countBusy })}
                      reads={readBusy}
                    />
                  </div>
                )}
              </div>
            );
          })}
        {others.length > 0 && !icsOnly && <SharedAccountNotice />}
      </div>

      <div style={row}>
        <Button kind="primary" disabled={problem !== null || working} onClick={() => connect(choice, fallback, ways)}>
          {working
            ? "Connecting…"
            : icsOnly || choice === "apple" || choice === "caldav"
              ? "Seal and connect"
              : ways[wayIndex]?.kind === "deviceCode"
                ? "Get a code"
                : "Connect — opens the sign-in"}
        </Button>
        <Button onClick={() => setPhase({ at: "choose" })}>Back</Button>
        {problem && (label !== "" || secret !== "" || username !== "") && <span style={help}>{problem}</span>}
      </div>
      {fallback && (
        <div style={{ display: "grid", gap: 6 }}>
          <span style={help}>Also show your agent's calendar in Google Calendar (busy times, refreshed on Google's schedule):</span>
          <div>
            <Button disabled={working} onClick={makeFeed}>
              Make a feed for Google
            </Button>
          </div>
          {feed && <NewFeedAddress address={feed.address} label={feed.label} onClose={() => setFeed(null)} />}
        </div>
      )}
      {error && <Note tone="danger">{error}</Note>}
    </div>
  );
}
