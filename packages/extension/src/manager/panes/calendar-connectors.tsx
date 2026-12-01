// Connected calendars — the member's calendar written into Google, Microsoft or
// a CalDAV server by their agent, and busy time read back (VTI-CAL-100 – 118).
//
// The connection, its grant or password, and every write and read live in the
// agent. This panel only starts a connection and relays what the provider's
// sign-in window answered (see `../connectors.ts`); it never shows or keeps a
// credential, a code, or the provider account — the agent never answers them.

import { useState } from "react";
import {
  calendarConnectorsList,
  calendarConnectorsRemove,
  calendarConnectorsUpdate,
  MICROSOFT_PERMISSION_NOTICE,
  type CalendarConnector,
  type CalendarConnectorWrite,
} from "@openvtc/pnm-core/calendar";

import { c, t } from "../../theme.js";
import { Button, Note, Panel, Pill } from "../../ui.js";
import {
  PROVIDER_WORDS,
  STATE_WORDS,
  WRITE_WORDS,
  busyChoice,
  caldavProblem,
  connectCaldav,
  connectOAuth,
  faultWords,
  labelProblem,
  needsReconnect,
  parseBusyCalendars,
  reconnectOAuth,
  replaceCaldavPassword,
  signInWays,
  splitContexts,
} from "../connectors.js";
import { Destructive } from "../destructive.js";
import { formatInstant } from "../format.js";
import { managerSender } from "../sender.js";
import { LoadError } from "../table.js";
import { useAsync } from "../use-async.js";
import type { Parties } from "../use-vta.js";

const row = { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" as const };
const input = {
  background: c.ground,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  color: "inherit",
  padding: "5px 8px",
  fontSize: t.sm,
};
const card = {
  background: c.raised,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  padding: "10px 12px",
  display: "grid",
  gap: 6,
};

function errorOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function WriteSelect({ value, onChange }: { value: CalendarConnectorWrite; onChange: (w: CalendarConnectorWrite) => void }) {
  return (
    <select style={input} value={value} onChange={(e) => onChange(e.target.value as CalendarConnectorWrite)}>
      {(Object.keys(WRITE_WORDS) as CalendarConnectorWrite[]).map((w) => (
        <option key={w} value={w}>
          writes {WRITE_WORDS[w]}
        </option>
      ))}
    </select>
  );
}

function stateTone(s: CalendarConnector["state"]): "ok" | "warn" | "danger" | "off" {
  if (s === "active") return "ok";
  if (s === "failing" || s === "authorizing") return "warn";
  if (s === "reauthorizationRequired") return "danger";
  return "off";
}

function Connect({ parties, contextId, onDone }: { parties: Parties; contextId: string; onDone: () => void }) {
  const [provider, setProvider] = useState<"google" | "microsoft" | "caldav">("google");
  const [label, setLabel] = useState("");
  const [write, setWrite] = useState<CalendarConnectorWrite>("busy");
  const [readBusy, setReadBusy] = useState(true);
  const [busyCalendars, setBusyCalendars] = useState("");
  const [busyContexts, setBusyContexts] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ways = provider === "caldav" ? [] : signInWays(provider);

  const cals = parseBusyCalendars(busyCalendars);
  const problem =
    labelProblem(label) ??
    (!cals.ok ? cals.error : null) ??
    (provider === "caldav" ? caldavProblem(endpoint, username, password) : ways.length > 0 ? null : "This browser cannot open a sign-in window.");

  const connect = () => {
    if (problem || !cals.ok) return;
    setWorking(true);
    setError(null);
    const spec = { contextId, label, write, busy: busyChoice(readBusy, cals.calendars, splitContexts(busyContexts)) };
    const work =
      provider === "caldav"
        ? connectCaldav(managerSender, parties, spec, { endpoint, username, password })
        : connectOAuth(managerSender, parties, provider, spec, ways);
    void work
      .then(() => {
        setLabel("");
        setBusyCalendars("");
        setEndpoint("");
        setUsername("");
        onDone();
      })
      .catch((e: unknown) => setError(errorOf(e)))
      .finally(() => {
        // The password is never kept past the attempt, whatever its outcome.
        setPassword("");
        setWorking(false);
      });
  };

  return (
    <div style={{ display: "grid", gap: 8 }}>
      <div style={{ ...row, fontSize: t.sm }}>
        <select style={input} value={provider} onChange={(e) => setProvider(e.target.value as typeof provider)}>
          {(["google", "microsoft", "caldav"] as const).map((p) => (
            <option key={p} value={p}>
              {PROVIDER_WORDS[p]}
            </option>
          ))}
        </select>
        <input style={{ ...input, width: 180 }} placeholder="Work calendar" value={label} onChange={(e) => setLabel(e.target.value)} />
        <WriteSelect value={write} onChange={setWrite} />
        <label style={row}>
          <input type="checkbox" checked={readBusy} onChange={(e) => setReadBusy(e.target.checked)} />
          read my busy time back
        </label>
      </div>
      {provider === "caldav" && (
        <div style={{ ...row, fontSize: t.sm }}>
          <input style={{ ...input, width: 260 }} placeholder="https://caldav.icloud.com/" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
          <input style={{ ...input, width: 200 }} placeholder="user name" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
          <input
            style={{ ...input, width: 200 }}
            type="password"
            placeholder="app-specific password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
      )}
      {readBusy && (
        <input
          style={{ ...input, width: "100%" }}
          placeholder={`Contexts your busy time counts in, comma-separated (empty: ${contextId})`}
          value={busyContexts}
          onChange={(e) => setBusyContexts(e.target.value)}
        />
      )}
      {readBusy && (
        <textarea
          style={{ ...input, minHeight: 40, width: "100%" }}
          placeholder="Calendars to read busy time from, one per line (empty: your primary calendar)"
          value={busyCalendars}
          onChange={(e) => setBusyCalendars(e.target.value)}
        />
      )}
      {provider === "microsoft" && <Note tone="warn">{MICROSOFT_PERMISSION_NOTICE}</Note>}
      {provider === "caldav" && (
        <span style={{ fontSize: t.xs, color: c.muted }}>
          Use an app-specific password, not your account password. It is sealed in this page to your agent and sent only
          sealed; this console never keeps it.
        </span>
      )}
      <div style={row}>
        <Button kind="primary" disabled={problem !== null || working} onClick={connect}>
          {working ? "Connecting…" : provider === "caldav" ? "Connect" : "Connect — opens the provider's sign-in"}
        </Button>
        {problem && (label !== "" || endpoint !== "" || username !== "" || password !== "") && (
          <span style={{ color: c.muted, fontSize: t.xs }}>{problem}</span>
        )}
      </div>
      {error && <Note tone="danger">{error}</Note>}
    </div>
  );
}

function ConnectorCard({ parties, connector: k, onChanged }: { parties: Parties; connector: CalendarConnector; onChanged: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pw, setPw] = useState({ endpoint: "", username: "", password: "", open: false });
  const ways = k.provider === "caldav" ? [] : signInWays(k.provider);
  const own = k.coverage.find((cv) => cv.contextId === k.contextId);

  const run = (what: string, work: () => Promise<unknown>) => {
    setBusy(what);
    setError(null);
    void work()
      .then(onChanged)
      .catch((e: unknown) => setError(errorOf(e)))
      .finally(() => setBusy(null));
  };

  const setWrite = (write: CalendarConnectorWrite) =>
    run("write", () =>
      calendarConnectorsUpdate(managerSender, parties, k.connectorId, {
        coverage: k.coverage.map((cv) => (cv.contextId === k.contextId ? { ...cv, write } : cv)) as [
          (typeof k.coverage)[number],
          ...(typeof k.coverage)[number][],
        ],
      }),
    );

  return (
    <div style={card}>
      <div style={row}>
        <strong style={{ fontSize: t.sm }}>{k.label}</strong>
        <span style={{ fontSize: t.xs, color: c.muted }}>{PROVIDER_WORDS[k.provider]}</span>
        <Pill tone={stateTone(k.state)}>{STATE_WORDS[k.state] ?? k.state}</Pill>
        <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>
          {k.lastWriteAt ? `written ${formatInstant(k.lastWriteAt)}` : "nothing written yet"}
          {k.pendingWrites > 0 ? ` · ${k.pendingWrites} waiting` : ""}
        </span>
      </div>
      {k.lastFault && (
        <span style={{ fontSize: t.xs, color: c.muted }}>
          Last problem: {faultWords(k.lastFault.code)}, {formatInstant(k.lastFault.occurredAt)}.
        </span>
      )}
      <div style={{ ...row, fontSize: t.sm }}>
        {own && <WriteSelect value={own.write} onChange={setWrite} />}
        <label style={row}>
          <input
            type="checkbox"
            checked={k.busy.enabled}
            disabled={busy !== null}
            onChange={(e) =>
              run("busy", () =>
                calendarConnectorsUpdate(managerSender, parties, k.connectorId, {
                  busy: e.target.checked ? { ...k.busy, enabled: true } : { enabled: false },
                }),
              )
            }
          />
          read busy time back{k.busy.enabled && k.lastReadAt ? ` (last ${formatInstant(k.lastReadAt)})` : ""}
        </label>
        {k.coverage.length > 1 && (
          <span style={{ fontSize: t.xs, color: c.muted }}>also writes {k.coverage.length - 1} other context(s)</span>
        )}
      </div>
      {k.busy.enabled && k.busy.calendars && k.busy.calendars.length > 0 && (
        <span style={{ fontSize: t.xs, color: c.muted }}>Busy time from {k.busy.calendars.length} named calendar(s).</span>
      )}
      <div style={row}>
        {k.provider !== "caldav" && needsReconnect(k) && (
          <Button
            kind="primary"
            disabled={busy !== null || ways.length === 0}
            onClick={() => ways.length > 0 && run("reconnect", () => reconnectOAuth(managerSender, parties, k.connectorId, ways))}
          >
            Connect again
          </Button>
        )}
        {k.provider === "caldav" && (
          <Button disabled={busy !== null} onClick={() => setPw((p) => ({ ...p, open: !p.open }))}>
            Replace the password
          </Button>
        )}
        <Destructive<{ label: string }>
          label="Remove"
          preview={async () => ({ label: k.label })}
          renderPreview={(p) => (
            <span>
              “{p.label}” stops at once. Your agent deletes the calendar it made at the provider, revokes its access where the
              provider allows it{k.provider === "microsoft" ? " (Microsoft does not: remove the app from your account's permissions too)" : ""},
              and forgets the password or grant and everything it wrote or read.
            </span>
          )}
          commit={async () => {
            await calendarConnectorsRemove(managerSender, parties, k.connectorId);
          }}
          onDone={onChanged}
        />
        <Destructive<{ label: string }>
          label="Remove, keep the calendar"
          preview={async () => ({ label: k.label })}
          renderPreview={(p) => (
            <span>
              “{p.label}” stops at once and your agent forgets its access, but leaves the calendar it made at the provider as it
              is — it will no longer be updated.
            </span>
          )}
          commit={async () => {
            await calendarConnectorsRemove(managerSender, parties, k.connectorId, true);
          }}
          onDone={onChanged}
        />
      </div>
      {k.provider === "caldav" && pw.open && (
        <div style={{ ...row, fontSize: t.sm }}>
          <span style={{ fontSize: t.xs, color: c.muted, width: "100%" }}>
            Your agent never shows the server or account it holds, so give them again: a password sealed for another account is
            refused.
          </span>
          <input style={{ ...input, width: 240 }} placeholder="https://caldav.icloud.com/" value={pw.endpoint} onChange={(e) => setPw({ ...pw, endpoint: e.target.value })} />
          <input style={{ ...input, width: 180 }} placeholder="user name" autoComplete="off" value={pw.username} onChange={(e) => setPw({ ...pw, username: e.target.value })} />
          <input
            style={{ ...input, width: 180 }}
            type="password"
            autoComplete="new-password"
            placeholder="new app-specific password"
            value={pw.password}
            onChange={(e) => setPw({ ...pw, password: e.target.value })}
          />
          <Button
            kind="primary"
            disabled={busy !== null || caldavProblem(pw.endpoint, pw.username, pw.password) !== null}
            onClick={() => {
              const server = { endpoint: pw.endpoint, username: pw.username, password: pw.password };
              setPw({ endpoint: "", username: "", password: "", open: false });
              run("password", () => replaceCaldavPassword(managerSender, parties, k.connectorId, server));
            }}
          >
            Seal and send
          </Button>
        </div>
      )}
      {error && <Note tone="danger">{error}</Note>}
    </div>
  );
}

export function ConnectedCalendars({ parties, contextId }: { parties: Parties; contextId: string }) {
  const list = useAsync(() => calendarConnectorsList(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [adding, setAdding] = useState(false);
  return (
    <Panel
      title="Connected calendars"
      description="Your agent writes your calendar into Google Calendar, Microsoft 365 / Outlook or a CalDAV calendar (iCloud,
        Fastmail, Nextcloud), into a calendar it makes there — never your own — and can read your busy time back so booking
        pages and find-a-time skip it. The connection lives in your agent, not in this browser."
    >
      {list.error && <LoadError what="your connected calendars" error={list.error} />}
      {list.data &&
        (list.data.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No connected calendars in this context.</div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {list.data.map((k) => (
              <ConnectorCard key={k.connectorId} parties={parties} connector={k} onChanged={list.reload} />
            ))}
          </div>
        ))}
      {adding ? (
        <Connect
          parties={parties}
          contextId={contextId}
          onDone={() => {
            setAdding(false);
            list.reload();
          }}
        />
      ) : (
        <div>
          <Button onClick={() => setAdding(true)}>Connect a calendar</Button>
        </div>
      )}
    </Panel>
  );
}
