// Connected calendars — the member's calendar written into Google, Microsoft or
// a CalDAV server by their agent, and busy time read back (VTI-CAL-100 – 118).
//
// The connection, its grant or password, and every write and read live in the
// agent. This panel only starts a connection and relays what the provider's
// sign-in window answered (see `../connectors.ts`); it never shows or keeps a
// credential, a code, or the provider account — the agent never answers them.
//
// A connection is set up once and can serve several contexts, each into a
// calendar of its own in the same account (VTI-CAL-127 – 131), so the list is
// one, across every context, and each card shows its contexts and their calendars.

import { useState } from "react";
import {
  calendarConnectorsList,
  calendarConnectorsRemove,
  calendarConnectorsUpdate,
  type CalendarConnector,
  type CalendarConnectorWrite,
} from "@openvtc/pnm-core/calendar";

import { c, t } from "../../theme.js";
import { Button, Note, Panel, Pill } from "../../ui.js";
import {
  CALENDAR_STATE_WORDS,
  PROVIDER_WORDS,
  STATE_WORDS,
  addContextUse,
  busyContextsOf,
  caldavProblem,
  calendarFor,
  changeContextUse,
  faultWords,
  icsAddressProblem,
  isOAuth,
  needsReconnect,
  reconnectOAuth,
  replaceCaldavPassword,
  replaceIcsAddress,
  setBusyCounts,
  signInWays,
  stopContextUse,
  type ContextUse,
} from "../connectors.js";
import { ContextUseFields, SharedAccountNotice, WriteSelect, CommunityOverrides, HELP_CONTEXTS, defaultCalendarName } from "./context-uses.js";
import { HelpTip } from "./connector-help.js";
import { ConnectWizard } from "./calendar-connect-wizard.js";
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

function stateTone(s: CalendarConnector["state"]): "ok" | "warn" | "danger" | "off" {
  if (s === "active") return "ok";
  if (s === "failing" || s === "authorizing") return "warn";
  if (s === "reauthorizationRequired") return "danger";
  return "off";
}

/** One context the connection serves: its calendar and state, what it writes
 *  there, whether busy time counts there, and — for any but its own — a way to
 *  stop (VTI-CAL-129). */
function ContextRow({
  parties,
  connector: k,
  contextId,
  busy,
  run,
  onChanged,
}: {
  parties: Parties;
  connector: CalendarConnector;
  contextId: string;
  busy: string | null;
  run: (what: string, work: () => Promise<unknown>) => void;
  onChanged: () => void;
}) {
  const cov = k.coverage.find((cv) => cv.contextId === contextId);
  const cal = calendarFor(k, contextId);
  const own = contextId === k.contextId;
  const writes = k.provider !== "icsBusy";
  const counts = k.busy.enabled && busyContextsOf(k).includes(contextId);
  const [rename, setRename] = useState<string | null>(null);
  return (
    <div style={{ ...row, fontSize: t.sm, borderTop: `1px solid ${c.line}`, paddingTop: 6 }} data-testid={`context-${contextId}`}>
      <strong style={{ fontSize: t.sm }}>{contextId}</strong>
      {own && <span style={{ fontSize: t.xs, color: c.faint }}>(its own context)</span>}
      {writes && (
        <span style={{ fontSize: t.xs, color: c.muted }}>
          {cal
            ? `“${cal.name}” — ${CALENDAR_STATE_WORDS[cal.state] ?? cal.state}`
            : `“${cov?.calendarName ?? defaultCalendarName(contextId)}” — not made yet`}
        </span>
      )}
      {writes && cov && (
        <WriteSelect
          label={`What it writes in ${contextId}`}
          value={cov.write}
          disabled={busy !== null}
          onChange={(write: CalendarConnectorWrite) => run("write", () => changeContextUse(managerSender, parties, k, contextId, { write }))}
        />
      )}
      {k.busy.enabled && (
        <label style={row}>
          <input
            type="checkbox"
            checked={counts}
            disabled={busy !== null || (counts && busyContextsOf(k).length === 1)}
            onChange={(e) => run("busy", () => setBusyCounts(managerSender, parties, k, contextId, e.target.checked))}
          />
          busy time counts here
        </label>
      )}
      {writes && cov && (
        <Button disabled={busy !== null} onClick={() => setRename(rename === null ? (cov.calendarName ?? cal?.name ?? "") : null)}>
          Rename the calendar
        </Button>
      )}
      {!own && (
        <Destructive<{ label: string }>
          label="Stop using in this context"
          preview={async () => ({ label: k.label })}
          renderPreview={(p) => (
            <span>
              “{p.label}” stops writing {contextId} at once.
              {writes
                ? ` Your agent deletes the calendar it made for ${contextId} at the provider${cal ? ` (“${cal.name}”)` : ""}, and every entry in it.`
                : ""}{" "}
              Its other contexts are not touched.
            </span>
          )}
          commit={async () => {
            await stopContextUse(managerSender, parties, k, contextId);
          }}
          onDone={onChanged}
        />
      )}
      {writes && cov && (
        <div style={{ width: "100%" }}>
          <CommunityOverrides
            contextId={contextId}
            value={cov.communities ?? []}
            disabled={busy !== null}
            onChange={(communities) => run("communities", () => changeContextUse(managerSender, parties, k, contextId, { communities }))}
          />
        </div>
      )}
      {rename !== null && (
        <div style={{ ...row, width: "100%" }}>
          <input
            style={{ ...input, width: 240 }}
            aria-label={`New calendar name in ${contextId}`}
            placeholder={defaultCalendarName(contextId)}
            value={rename}
            onChange={(e) => setRename(e.target.value)}
          />
          <Button
            kind="primary"
            disabled={busy !== null || rename.trim() === ""}
            onClick={() => {
              const calendarName = rename;
              setRename(null);
              run("rename", () => changeContextUse(managerSender, parties, k, contextId, { calendarName }));
            }}
          >
            Rename
          </Button>
        </div>
      )}
    </div>
  );
}

/** "Use in another context": one more context into the same account (VTI-CAL-131). */
function AddContext({
  parties,
  connector: k,
  contexts,
  busy,
  run,
  onClose,
}: {
  parties: Parties;
  connector: CalendarConnector;
  contexts: readonly string[];
  busy: string | null;
  run: (what: string, work: () => Promise<unknown>) => void;
  onClose: () => void;
}) {
  const free = contexts.filter((ctx) => !k.coverage.some((cv) => cv.contextId === ctx));
  const [use, setUse] = useState<ContextUse>({ contextId: free[0] ?? "", write: "busy" });
  const [countBusy, setCountBusy] = useState(false);
  if (free.length === 0) {
    return (
      <div style={row}>
        <span style={{ fontSize: t.xs, color: c.muted }}>It already writes every context this console lists.</span>
        <Button onClick={onClose}>Close</Button>
      </div>
    );
  }
  return (
    <div style={{ display: "grid", gap: 6, fontSize: t.sm }} role="group" aria-label="Use in another context">
      <div style={row}>
        <label style={row}>
          Context
          <select style={input} value={use.contextId} onChange={(e) => setUse({ ...use, contextId: e.target.value })}>
            {free.map((ctx) => (
              <option key={ctx} value={ctx}>
                {ctx}
              </option>
            ))}
          </select>
        </label>
        <HelpTip topic="Using it in another context">{HELP_CONTEXTS}</HelpTip>
      </div>
      <ContextUseFields use={use} onChange={setUse} countBusy={countBusy} onCountBusy={setCountBusy} disabled={busy !== null} />
      <SharedAccountNotice />
      <div style={row}>
        <Button
          kind="primary"
          disabled={busy !== null || use.contextId === ""}
          onClick={() =>
            run("add", async () => {
              await addContextUse(managerSender, parties, k, use, countBusy && k.busy.enabled);
              onClose();
            })
          }
        >
          Use it in {use.contextId}
        </Button>
        <Button onClick={onClose}>Cancel</Button>
      </div>
    </div>
  );
}

function ConnectorCard({
  parties,
  connector: k,
  contexts,
  onChanged,
}: {
  parties: Parties;
  connector: CalendarConnector;
  contexts: readonly string[];
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pw, setPw] = useState({ endpoint: "", username: "", password: "", open: false });
  const ways = isOAuth(k.provider) ? signInWays(k.provider) : [];
  const [ics, setIcs] = useState({ address: "", open: false });
  const [adding, setAdding] = useState(false);

  const run = (what: string, work: () => Promise<unknown>) => {
    setBusy(what);
    setError(null);
    void work()
      .then(onChanged)
      .catch((e: unknown) => setError(errorOf(e)))
      .finally(() => setBusy(null));
  };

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
      </div>
      <div style={{ display: "grid", gap: 6 }} role="group" aria-label={`The contexts “${k.label}” serves`}>
        {k.coverage.map((cv) => (
          <ContextRow key={cv.contextId} parties={parties} connector={k} contextId={cv.contextId} busy={busy} run={run} onChanged={onChanged} />
        ))}
        {k.provider !== "icsBusy" &&
          (adding ? (
            <AddContext parties={parties} connector={k} contexts={contexts} busy={busy} run={run} onClose={() => setAdding(false)} />
          ) : (
            <div>
              <Button disabled={busy !== null} onClick={() => setAdding(true)}>
                Use in another context
              </Button>
            </div>
          ))}
      </div>
      {k.busy.enabled && k.busy.calendars && k.busy.calendars.length > 0 && (
        <span style={{ fontSize: t.xs, color: c.muted }}>Busy time from {k.busy.calendars.length} named calendar(s).</span>
      )}
      <div style={row}>
        {isOAuth(k.provider) && needsReconnect(k) && (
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
        {k.provider === "icsBusy" && (
          <Button disabled={busy !== null} onClick={() => setIcs((p) => ({ ...p, open: !p.open }))}>
            Replace the address
          </Button>
        )}
        <Destructive<{ label: string }>
          label="Remove"
          preview={async () => ({ label: k.label })}
          renderPreview={(p) => (
            <span>
              {k.provider === "icsBusy"
                ? `“${p.label}” stops at once. Your agent forgets the address and the busy time it read.`
                : <>
                    “{p.label}” stops at once. Your agent deletes the calendar it made at the provider, revokes its access where
                    the provider allows it{k.provider === "microsoft" ? " (Microsoft does not: remove the app from your account's permissions too)" : ""},
                    and forgets the password or grant and everything it wrote or read.
                  </>}
            </span>
          )}
          commit={async () => {
            await calendarConnectorsRemove(managerSender, parties, k.connectorId);
          }}
          onDone={onChanged}
        />
        {k.provider !== "icsBusy" && (
          <Destructive<{ label: string }>
            label="Remove, keep the calendar"
            preview={async () => ({ label: k.label })}
            renderPreview={(p) => (
              <span>
                “{p.label}” stops at once and your agent forgets its access, but leaves the calendar it made at the provider as
                it is — it will no longer be updated.
              </span>
            )}
            commit={async () => {
              await calendarConnectorsRemove(managerSender, parties, k.connectorId, true);
            }}
            onDone={onChanged}
          />
        )}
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
      {k.provider === "icsBusy" && ics.open && (
        <div style={{ ...row, fontSize: t.sm }}>
          <input
            style={{ ...input, width: 360 }}
            type="password"
            autoComplete="off"
            placeholder="New private iCal address (https:// or webcal://)"
            value={ics.address}
            onChange={(e) => setIcs({ ...ics, address: e.target.value })}
          />
          <Button
            kind="primary"
            disabled={busy !== null || icsAddressProblem(ics.address) !== null}
            onClick={() => {
              const address = ics.address;
              setIcs({ address: "", open: false });
              run("address", () => replaceIcsAddress(managerSender, parties, k.connectorId, address));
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

/** Every connected calendar, across every context (`list` with no context):
 *  one connection serves several contexts, so it is listed once. */
export function ConnectedCalendars({
  parties,
  contexts,
  contextId,
}: {
  parties: Parties;
  /** The contexts this console lists — those a new or widened connection may serve. */
  contexts: readonly string[];
  /** The context selected, if any: a new connection's own context by default. */
  contextId?: string | null | undefined;
}) {
  const list = useAsync(() => calendarConnectorsList(managerSender, parties), [parties.holder.did, parties.service.did]);
  const [adding, setAdding] = useState(false);
  const home = contextId ?? contexts[0];
  return (
    <Panel
      title="Connected calendars"
      description="Your agent writes your calendar into Google Calendar, Microsoft 365 / Outlook or a CalDAV calendar (iCloud,
        Fastmail, Nextcloud), into a calendar it makes there for each context — never your own — and can read your busy time
        back so booking pages and find-a-time skip it. Set one up once and use it in as many of your contexts as you like.
        The connection lives in your agent, not in this browser."
    >
      {list.error && <LoadError what="your connected calendars" error={list.error} />}
      {list.data &&
        (list.data.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No connected calendars yet.</div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {list.data.map((k) => (
              <ConnectorCard key={k.connectorId} parties={parties} connector={k} contexts={contexts} onChanged={list.reload} />
            ))}
          </div>
        ))}
      {adding && home ? (
        <ConnectWizard
          parties={parties}
          contextId={home}
          contexts={contexts}
          onDone={() => {
            setAdding(false);
            list.reload();
          }}
          onCancel={() => {
            setAdding(false);
            list.reload();
          }}
        />
      ) : (
        <div>
          <Button disabled={!home} onClick={() => setAdding(true)}>
            Connect a calendar
          </Button>
        </div>
      )}
    </Panel>
  );
}
