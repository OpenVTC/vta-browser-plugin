// Calendar — the member's calendar, as their own agent holds it.
//
// The agent reads the events of the communities the member belongs to, the
// events the member hosts, the invitations people sent, the action items
// meetings gave them and the sessions on their agenda, and answers them as one
// calendar (`vta/calendar/list/0.4`). This pane shows that answer as given: a
// `notified` entry has no title (VTI-CAL-020), and nothing the agent did not
// answer is filled in. It asks only the member's own agent — never a
// community — and the agent does the reading (`sync`), the reminding and the
// exporting.
//
// A feed's address is a bearer secret: it is answered once, by `feeds/create`,
// shown once here, and never stored or logged (VTI-CAL-051).

import { useCallback, useMemo, useState } from "react";
import {
  calendarAgendaAdd,
  calendarAgendaList,
  calendarAgendaRemove,
  calendarAlertsClear,
  calendarAlertsSet,
  calendarBusyShare,
  calendarEntryHolder,
  calendarEntryKind,
  calendarEntryTitle,
  calendarExport,
  calendarFeedsCreate,
  calendarFeedsList,
  calendarFeedsRevoke,
  calendarListAll,
  calendarReceiptsList,
  calendarSettingsShow,
  calendarSettingsUpdate,
  calendarSync,
  type CalendarEntry,
  type CalendarTier,
} from "@openvtc/pnm-core/calendar";

import { QrCode } from "../../did-qr-view.js";
import { ConnectedCalendars } from "./calendar-connectors.js";
import { c, font, t } from "../../theme.js";
import { Button, CopyButton, Note, Panel, Pill } from "../../ui.js";
import {
  FEED_DETAIL_WORDS,
  FEED_REFRESH_NOTE,
  FEED_SECRET_WARNING,
  busyTargetProblem,
  entryKindWords,
  feedExpiry,
  feedLabelProblem,
  feedLinks,
  groupByDay,
  isClock,
  parseReminders,
  registrationWords,
  remindersWords,
  syncStatusWords,
  timeWords,
} from "../calendar-words.js";
import type { ContextSelection } from "../context-column.js";
import { Destructive } from "../destructive.js";
import { formatInstant } from "../format.js";
import { MailDid } from "../mail-did.js";
import { managerSender } from "../sender.js";
import { Loading, LoadError } from "../table.js";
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

/** Run one act, saying what went wrong in the agent's own words. */
function useAct(): { busy: string | null; error: string | null; run: (what: string, work: () => Promise<void>) => void } {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback((what: string, work: () => Promise<void>) => {
    setBusy(what);
    setError(null);
    void work()
      .catch((e: unknown) => setError(errorOf(e)))
      .finally(() => setBusy(null));
  }, []);
  return { busy, error, run };
}

// ---------------------------------------------------------------- entries

function Reminders({ parties, entry, onChanged }: { parties: Parties; entry: CalendarEntry; onChanged: () => void }) {
  const [text, setText] = useState("");
  const [editing, setEditing] = useState(false);
  const act = useAct();
  const community = entry.community;
  const eventId = entry.eventId;
  // Reminders are the principal's own for a community's event (`alerts/*`
  // name the community); an action item or a notified entry takes none.
  if (!community || !eventId || entry.tier !== "mine" || entry.actionItem) {
    return <span style={{ color: c.muted }}>{remindersWords(entry.reminders, entry.reminderSource)}</span>;
  }
  if (!editing) {
    return (
      <span style={{ ...row, color: c.muted }}>
        {remindersWords(entry.reminders, entry.reminderSource)}
        <Button kind="quiet" onClick={() => setEditing(true)}>
          Change
        </Button>
      </span>
    );
  }
  const parsed = parseReminders(text);
  return (
    <span style={{ display: "grid", gap: 6 }}>
      <span style={row}>
        <input
          style={{ ...input, width: 180 }}
          placeholder="minutes before, e.g. 10, 60"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <Button
          kind="primary"
          disabled={!parsed.ok || act.busy !== null}
          onClick={() =>
            parsed.ok &&
            act.run("set", async () => {
              await calendarAlertsSet(managerSender, parties, entry.contextId, community, eventId, parsed.minutes);
              setEditing(false);
              onChanged();
            })
          }
        >
          Set
        </Button>
        <Button
          kind="quiet"
          disabled={act.busy !== null}
          onClick={() =>
            act.run("clear", async () => {
              await calendarAlertsClear(managerSender, parties, entry.contextId, community, eventId);
              setEditing(false);
              onChanged();
            })
          }
        >
          Use the suggested ones
        </Button>
        <Button kind="quiet" onClick={() => setEditing(false)}>
          Cancel
        </Button>
      </span>
      {!parsed.ok && text.trim() !== "" && <span style={{ color: c.muted, fontSize: t.xs }}>{parsed.error}</span>}
      {parsed.ok && parsed.minutes.length === 0 && (
        <span style={{ color: c.muted, fontSize: t.xs }}>Empty: no reminders for this event.</span>
      )}
      {act.error && <Note tone="danger">{act.error}</Note>}
    </span>
  );
}

function EntryCard({ parties, entry, onChanged }: { parties: Parties; entry: CalendarEntry; onChanged: () => void }) {
  const kind = calendarEntryKind(entry);
  const title = calendarEntryTitle(entry);
  const holder = calendarEntryHolder(entry);
  const cancelled = entry.event?.status === "cancelled" || entry.session?.cancelled === true;
  return (
    <div style={card}>
      <div style={row}>
        <strong style={{ fontSize: t.sm }}>{timeWords(entry.period)}</strong>
        <Pill tone={kind === "notified" ? "off" : kind === "hosting" ? "accent" : "ok"}>{entryKindWords(kind)}</Pill>
        {cancelled && <Pill tone="warn">cancelled</Pill>}
        {entry.withdrawn && <Pill tone="warn">withdrawn</Pill>}
        {entry.overlaps && <Pill tone="warn">overlaps another</Pill>}
        {entry.session && entry.session.seat !== "none" && (
          <Pill tone="accent">{entry.session.seat === "held" ? "seat held" : "seat requested"}</Pill>
        )}
      </div>
      {title !== undefined ? (
        <span style={{ fontSize: t.md }}>
          {title}
          {entry.session?.track ? <span style={{ color: c.muted }}> · {entry.session.track}</span> : null}
          {entry.session && entry.event?.title ? <span style={{ color: c.muted }}> — {entry.event.title}</span> : null}
        </span>
      ) : (
        <span style={{ fontSize: t.sm, color: c.muted }}>
          You were told this exists; its title is shown once you open it where it is held.
        </span>
      )}
      <div style={{ display: "grid", gridTemplateColumns: "auto minmax(0, 1fr)", gap: "3px 14px", fontSize: t.sm }}>
        {holder && (
          <>
            <span style={{ color: c.muted }}>{entry.host ? "Host" : "Community"}</span>
            <MailDid value={holder} size={t.xs} />
          </>
        )}
        {entry.identifier && (
          <>
            <span style={{ color: c.muted }}>As</span>
            <MailDid value={entry.identifier} size={t.xs} />
          </>
        )}
        {registrationWords(entry.registrationStatus) && (
          <>
            <span style={{ color: c.muted }}>You are</span>
            <span>{registrationWords(entry.registrationStatus)}</span>
          </>
        )}
        {entry.actionItem && (
          <>
            <span style={{ color: c.muted }}>Status</span>
            <span>{entry.actionItem.status}</span>
          </>
        )}
        {(entry.placeSummary ?? entry.event?.placeSummary) && (
          <>
            <span style={{ color: c.muted }}>Where</span>
            <span>{entry.placeSummary ?? entry.event?.placeSummary}</span>
          </>
        )}
        <span style={{ color: c.muted }}>Reminders</span>
        <Reminders parties={parties} entry={entry} onChanged={onChanged} />
        <span style={{ color: c.muted }}>Context</span>
        <span style={{ fontFamily: font.mono, fontSize: t.xs }}>{entry.contextId}</span>
      </div>
    </div>
  );
}

function Upcoming({ parties, asked }: { parties: Parties; asked: string[] }) {
  const [days, setDays] = useState(60);
  const [tiers, setTiers] = useState<CalendarTier[]>(["mine", "notified"]);
  const act = useAct();
  const [synced, setSynced] = useState<string | null>(null);

  const list = useAsync<CalendarEntry[]>(async () => {
    const now = Date.now();
    const from = new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z");
    const to = new Date(now + days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    return calendarListAll(managerSender, parties, {
      ...(asked.length > 0 ? { contextIds: asked.slice(0, 32) as [string, ...string[]] } : {}),
      from,
      to,
      ...(tiers.length === 1 ? { tiers: [tiers[0]] as [CalendarTier] } : {}),
    });
  }, [parties.holder.did, parties.service.did, asked.join("\n"), days, tiers.join(",")]);

  const grouped = useMemo(() => groupByDay(list.data ?? []), [list.data]);
  const toggleTier = (tier: CalendarTier) =>
    setTiers((cur) => (cur.includes(tier) ? (cur.length > 1 ? cur.filter((x) => x !== tier) : cur) : [...cur, tier]));

  return (
    <Panel
      title="Upcoming"
      description="Your calendar as your agent holds it: events you registered for, events you host, invitations
        from people, action items and the sessions on your agenda (yours), and events you were only told of (told
        of — no title until you open them). Times are shown in UTC."
    >
      <div style={{ ...row, fontSize: t.sm }}>
        <label style={row}>
          Next
          <select style={input} value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 60, 120, 365].map((d) => (
              <option key={d} value={d}>
                {d} days
              </option>
            ))}
          </select>
        </label>
        <label style={row}>
          <input type="checkbox" checked={tiers.includes("mine")} onChange={() => toggleTier("mine")} />
          Yours
        </label>
        <label style={row}>
          <input type="checkbox" checked={tiers.includes("notified")} onChange={() => toggleTier("notified")} />
          Told of
        </label>
        <Button
          kind="quiet"
          disabled={act.busy !== null}
          onClick={() =>
            act.run("sync", async () => {
              const contexts = asked.length === 1 ? asked[0] : undefined;
              const res = await calendarSync(managerSender, parties, contexts);
              setSynced(
                res.results.length === 0
                  ? "No community to read — turn calendar sync on in a context first."
                  : res.results.map((r) => `${r.community}: ${syncStatusWords(r.status, r.code)}`).join("\n"),
              );
              list.reload();
            })
          }
        >
          {act.busy === "sync" ? "Reading…" : "Read my communities now"}
        </Button>
      </div>
      {synced && <pre style={{ margin: 0, fontSize: t.xs, whiteSpace: "pre-wrap", color: c.muted }}>{synced}</pre>}
      {act.error && <Note tone="danger">{act.error}</Note>}
      {list.error && <LoadError what="your calendar" error={list.error} />}
      {list.loading && !list.data && <Loading what="your calendar" />}
      {list.data &&
        (grouped.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint, padding: "8px 0" }}>Nothing on your calendar in this period.</div>
        ) : (
          <div style={{ display: "grid", gap: 14 }}>
            {grouped.map((g) => (
              <div key={g.day} style={{ display: "grid", gap: 8 }}>
                <strong style={{ fontSize: t.sm, color: c.muted }}>{g.day}</strong>
                {g.entries.map((e, i) => (
                  <EntryCard
                    key={`${e.contextId}\n${e.eventId ?? ""}\n${e.actionItem?.actionId ?? ""}\n${e.session?.sessionId ?? ""}\n${i}`}
                    parties={parties}
                    entry={e}
                    onChanged={list.reload}
                  />
                ))}
              </div>
            ))}
          </div>
        ))}
    </Panel>
  );
}

// --------------------------------------------------------------- settings

function Settings({ parties, contextId }: { parties: Parties; contextId: string }) {
  const settings = useAsync(
    () => calendarSettingsShow(managerSender, parties, contextId),
    [parties.holder.did, parties.service.did, contextId],
  );
  const [reminders, setReminders] = useState<string | null>(null);
  const [quietFrom, setQuietFrom] = useState("");
  const [quietTo, setQuietTo] = useState("");
  const [quietZone, setQuietZone] = useState(Intl.DateTimeFormat().resolvedOptions().timeZone);
  const act = useAct();
  const s = settings.data?.settings;
  const parsed = reminders !== null ? parseReminders(reminders) : null;

  return (
    <Panel
      title={`Calendar settings in ${contextId}`}
      description="Whether your agent reads the events of the communities you belong to in this context — off until
        you choose — your default reminders, and the hours in which no reminder is fired."
    >
      {settings.error && <LoadError what="the calendar settings" error={settings.error} />}
      {settings.loading && !s && <Loading what="the calendar settings" />}
      {s && (
        <div style={{ display: "grid", gap: 10, fontSize: t.sm }}>
          <label style={row}>
            <input
              type="checkbox"
              checked={s.sync}
              disabled={act.busy !== null}
              onChange={(e) => {
                const sync = e.target.checked;
                act.run("sync", async () => {
                  await calendarSettingsUpdate(managerSender, parties, contextId, { sync });
                  settings.reload();
                });
              }}
            />
            Read my communities' events in this context
          </label>
          <span style={row}>
            Default reminders: {remindersWords(s.defaultReminderMinutes, "default")}
            <input
              style={{ ...input, width: 180 }}
              placeholder="e.g. 10, 60"
              value={reminders ?? ""}
              onChange={(e) => setReminders(e.target.value)}
            />
            <Button
              disabled={!parsed || !parsed.ok || act.busy !== null}
              onClick={() =>
                parsed?.ok &&
                act.run("reminders", async () => {
                  await calendarSettingsUpdate(managerSender, parties, contextId, {
                    defaultReminderMinutes: parsed.minutes as never,
                  });
                  setReminders(null);
                  settings.reload();
                })
              }
            >
              Save
            </Button>
          </span>
          {parsed && !parsed.ok && <span style={{ color: c.muted, fontSize: t.xs }}>{parsed.error}</span>}
          <span style={row}>
            Quiet hours:{" "}
            {s.quietHours ? `${s.quietHours.startsAt}–${s.quietHours.endsAt} (${s.quietHours.timeZone})` : "none"}
            <input style={{ ...input, width: 70 }} placeholder="22:00" value={quietFrom} onChange={(e) => setQuietFrom(e.target.value)} />
            to
            <input style={{ ...input, width: 70 }} placeholder="07:00" value={quietTo} onChange={(e) => setQuietTo(e.target.value)} />
            <input style={{ ...input, width: 160 }} value={quietZone} onChange={(e) => setQuietZone(e.target.value)} />
            <Button
              disabled={!isClock(quietFrom) || !isClock(quietTo) || quietZone.trim() === "" || act.busy !== null}
              onClick={() =>
                act.run("quiet", async () => {
                  await calendarSettingsUpdate(managerSender, parties, contextId, {
                    quietHours: { startsAt: quietFrom, endsAt: quietTo, timeZone: quietZone.trim() },
                  });
                  settings.reload();
                })
              }
            >
              Set
            </Button>
            {s.quietHours && (
              <Button
                kind="quiet"
                disabled={act.busy !== null}
                onClick={() =>
                  act.run("quiet-clear", async () => {
                    await calendarSettingsUpdate(managerSender, parties, contextId, { quietHours: null });
                    settings.reload();
                  })
                }
              >
                Remove
              </Button>
            )}
          </span>
          {s.updatedAt && (
            <span style={{ color: c.faint, fontSize: t.xs }}>Last changed {formatInstant(s.updatedAt)}</span>
          )}
          {act.error && <Note tone="danger">{act.error}</Note>}
        </div>
      )}
    </Panel>
  );
}

// ------------------------------------------------------------ busy sharing

function BusySharing({ parties, contextId }: { parties: Parties; contextId: string }) {
  const [holder, setHolder] = useState("");
  const [pageId, setPageId] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const act = useAct();
  const problem = busyTargetProblem(holder, pageId);
  const send = (enabled: boolean) =>
    act.run(enabled ? "share" : "stop", async () => {
      const res = await calendarBusyShare(managerSender, parties, contextId, { holder: holder.trim(), pageId: pageId.trim() }, enabled);
      setDone(
        res.share.enabled
          ? `Sharing busy times with page ${res.share.target.pageId}${res.share.lastSharedAt ? `, last sent ${formatInstant(res.share.lastSharedAt)}` : ""}.`
          : `Not sharing busy times with page ${res.share.target.pageId}.`,
      );
    });
  return (
    <Panel
      title="Busy times for a booking page"
      description="Let a booking page you host see when you are busy, so it offers only times you are free. Only busy
        times are sent — never a title, a community or an event — and only while you leave this on."
    >
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 320 }} placeholder="community DID (did:…)" value={holder} onChange={(e) => setHolder(e.target.value)} />
        <input style={{ ...input, width: 200 }} placeholder="booking page identifier" value={pageId} onChange={(e) => setPageId(e.target.value)} />
        <Button kind="primary" disabled={problem !== null || act.busy !== null} onClick={() => send(true)}>
          Share busy times
        </Button>
        <Button disabled={problem !== null || act.busy !== null} onClick={() => send(false)}>
          Stop sharing
        </Button>
      </div>
      {problem && (holder !== "" || pageId !== "") && <span style={{ color: c.muted, fontSize: t.xs }}>{problem}</span>}
      {done && <Note tone="accent">{done}</Note>}
      {act.error && <Note tone="danger">{act.error}</Note>}
    </Panel>
  );
}

// ------------------------------------------------------------------ feeds

/** The one moment a feed's address is on screen. Kept in this component's
 *  state only — never stored, never logged — and gone when it is closed. */
function NewFeedAddress({ address, label, onClose }: { address: string; label: string; onClose: () => void }) {
  const links = feedLinks(address, label);
  return (
    <Note tone="warn">
      <div style={{ display: "grid", gap: 10 }}>
        <strong>Your new feed's address</strong>
        <span>{FEED_SECRET_WARNING}</span>
        <code style={{ fontFamily: font.mono, fontSize: t.xs, wordBreak: "break-all" }}>{address}</code>
        <div style={row}>
          <CopyButton value={address} label="Copy address" title="the feed's address" />
          {links && (
            <>
              <Button onClick={() => window.open(links.google, "_blank", "noopener")}>Add to Google Calendar</Button>
              <Button onClick={() => window.open(links.webcal, "_self")}>Add to Apple Calendar</Button>
              <Button onClick={() => window.open(links.outlook, "_blank", "noopener")}>Add to Outlook.com</Button>
              <Button onClick={() => window.open(links.office365, "_blank", "noopener")}>Add to Microsoft 365</Button>
            </>
          )}
        </div>
        {links && (
          <div style={{ ...row, alignItems: "flex-start" }}>
            <QrCode text={links.webcal} size={168} />
            <span style={{ fontSize: t.xs, maxWidth: 320 }}>
              Scan with your phone's camera to subscribe in its calendar. The code holds the address, so keep it as private
              as the address itself.
            </span>
          </div>
        )}
        <span style={{ fontSize: t.xs }}>{FEED_REFRESH_NOTE}</span>
        <div>
          <Button onClick={onClose}>I have it — hide the address</Button>
        </div>
      </div>
    </Note>
  );
}

function Feeds({ parties, asked }: { parties: Parties; asked: string[] }) {
  const [showRevoked, setShowRevoked] = useState(false);
  const feeds = useAsync(
    () => calendarFeedsList(managerSender, parties, showRevoked ? { includeRevoked: true } : {}),
    [parties.holder.did, parties.service.did, showRevoked],
  );
  const [label, setLabel] = useState("");
  const [detail, setDetail] = useState<"busy" | "titles" | "titlesAndPlaces">("titles");
  const [withNotified, setWithNotified] = useState(false);
  const [days, setDays] = useState(90);
  const [fresh, setFresh] = useState<{ address: string; label: string } | null>(null);
  const act = useAct();
  const labelProblem = feedLabelProblem(label);
  const expiry = feedExpiry(days, Date.now());

  return (
    <Panel
      title="Feeds for calendar applications"
      description="A private address your phone or desktop calendar subscribes to, showing your calendar as you choose.
        The address is shown once, when the feed is made."
    >
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 200 }} placeholder="Phone calendar" value={label} onChange={(e) => setLabel(e.target.value)} />
        <select style={input} value={detail} onChange={(e) => setDetail(e.target.value as typeof detail)}>
          {Object.entries(FEED_DETAIL_WORDS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <label style={row}>
          <input type="checkbox" checked={withNotified} onChange={(e) => setWithNotified(e.target.checked)} />
          also what you were told of (as busy time)
        </label>
        <label style={row}>
          lasts
          <input style={{ ...input, width: 64 }} type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} />
          days
        </label>
        <Button
          kind="primary"
          disabled={labelProblem !== null || !expiry.ok || asked.length === 0 || act.busy !== null}
          onClick={() =>
            expiry.ok &&
            act.run("create", async () => {
              const made = await calendarFeedsCreate(managerSender, parties, {
                label: label.trim(),
                contextIds: asked.slice(0, 32) as [string, ...string[]],
                detail,
                tiers: withNotified ? ["mine", "notified"] : ["mine"],
                expiresAt: expiry.expiresAt,
              });
              setFresh({ address: made.url, label: label.trim() });
              setLabel("");
              feeds.reload();
            })
          }
        >
          Make a feed
        </Button>
      </div>
      <span style={{ fontSize: t.xs, color: c.muted }}>
        Covers {asked.length === 1 ? `the context ${asked[0]}` : `${asked.length} contexts`}.
        {label !== "" && labelProblem ? ` ${labelProblem}` : ""}
        {!expiry.ok ? ` ${expiry.error}` : ""}
      </span>
      {fresh && <NewFeedAddress address={fresh.address} label={fresh.label} onClose={() => setFresh(null)} />}
      {act.error && <Note tone="danger">{act.error}</Note>}
      <label style={{ ...row, fontSize: t.sm }}>
        <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} />
        Include revoked feeds
      </label>
      {feeds.error && <LoadError what="your feeds" error={feeds.error} />}
      {feeds.data &&
        (feeds.data.items.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No feeds.</div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {feeds.data.items.map((f) => (
              <div key={f.feedId} style={card}>
                <div style={row}>
                  <strong style={{ fontSize: t.sm }}>{f.label}</strong>
                  {f.revokedAt ? <Pill tone="off">revoked</Pill> : <Pill tone="ok">live</Pill>}
                  <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>until {formatInstant(f.expiresAt)}</span>
                </div>
                <span style={{ fontSize: t.xs, color: c.muted }}>
                  {FEED_DETAIL_WORDS[f.detail] ?? f.detail} · {f.contextIds.join(", ")} · read {f.fetchCount} time
                  {f.fetchCount === 1 ? "" : "s"}
                  {f.lastFetchedAt ? `, last ${formatInstant(f.lastFetchedAt)}` : ""}
                </span>
                {!f.revokedAt && (
                  <Destructive<{ label: string }>
                    label="Revoke"
                    preview={async () => ({ label: f.label })}
                    renderPreview={(p) => (
                      <span>
                        The address of “{p.label}” stops answering at once and for good. Any calendar subscribed to it stops
                        updating; this cannot be undone.
                      </span>
                    )}
                    commit={async () => {
                      await calendarFeedsRevoke(managerSender, parties, f.feedId);
                    }}
                    onDone={feeds.reload}
                  />
                )}
              </div>
            ))}
          </div>
        ))}
    </Panel>
  );
}

// ---------------------------------------------------- receipts and export

function ReceiptsAndExport({ parties, contextId, asked }: { parties: Parties; contextId: string | null; asked: string[] }) {
  const receipts = useAsync(
    async () => (contextId ? calendarReceiptsList(managerSender, parties, contextId) : null),
    [parties.holder.did, parties.service.did, contextId],
  );
  const [open, setOpen] = useState<string | null>(null);
  const act = useAct();
  return (
    <Panel
      title="Receipts and export"
      description="The signed replies your communities gave when you registered, kept exactly as received so you can
        prove what was agreed, and your calendar as an iCalendar file."
    >
      <div style={row}>
        <Button
          disabled={act.busy !== null || asked.length === 0}
          onClick={() =>
            act.run("export", async () => {
              const out = await calendarExport(managerSender, parties, {
                contextIds: asked.slice(0, 32) as [string, ...string[]],
              });
              const url = URL.createObjectURL(new Blob([out.ics], { type: "text/calendar" }));
              const a = document.createElement("a");
              a.href = url;
              a.download = "calendar.ics";
              a.click();
              URL.revokeObjectURL(url);
            })
          }
        >
          Download as .ics
        </Button>
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
      {!contextId && <div style={{ fontSize: t.sm, color: c.faint }}>Choose a context to see its receipts.</div>}
      {receipts.error && <LoadError what="the receipts" error={receipts.error} />}
      {receipts.data &&
        (receipts.data.items.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No receipts kept in this context.</div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {receipts.data.items.map((r) => (
              <div key={r.receiptId} style={card}>
                <div style={row}>
                  <MailDid value={r.community} size={t.xs} />
                  <span style={{ fontFamily: font.mono, fontSize: t.xs }}>{r.replyType.replace(/^.*\/spec\//, "")}</span>
                  <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>{formatInstant(r.receivedAt)}</span>
                  <Button kind="quiet" onClick={() => setOpen(open === r.receiptId ? null : r.receiptId)}>
                    {open === r.receiptId ? "Hide" : "The reply as received"}
                  </Button>
                </div>
                {open === r.receiptId && (
                  <pre style={{ margin: 0, fontSize: t.xs, fontFamily: font.mono, overflowX: "auto", maxHeight: 320 }}>
                    {JSON.stringify(r.document, null, 2)}
                  </pre>
                )}
              </div>
            ))}
          </div>
        ))}
    </Panel>
  );
}

// ------------------------------------------------------- personal agenda

/** The seat request an anonymous event's session takes is never sent by the
 *  agent: it answers it signed with a key made for it alone, for the client to
 *  send from a connection that does not name the member (VTI-CAL-083). */
function SeatDocument({ document: doc, releasing }: { document: unknown; releasing: boolean }) {
  const text = JSON.stringify(doc, null, 2);
  return (
    <Note tone="accent">
      <div style={{ display: "grid", gap: 8 }}>
        <span>
          This event is anonymous, so your agent did not send the seat {releasing ? "release" : "request"}: it made it,
          signed with a key used for nothing else, for you to send to the community from a connection that does not name
          you. Nothing was reserved{releasing ? " or released" : ""} yet.
        </span>
        <div style={row}>
          <CopyButton value={text} label="Copy the signed request" title="the signed seat request" />
        </div>
        <pre style={{ margin: 0, fontSize: t.xs, fontFamily: font.mono, overflowX: "auto", maxHeight: 240 }}>{text}</pre>
      </div>
    </Note>
  );
}

function Agenda({ parties, contextId }: { parties: Parties; contextId: string }) {
  const agenda = useAsync(() => calendarAgendaList(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [community, setCommunity] = useState("");
  const [eventId, setEventId] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [seat, setSeat] = useState(false);
  const [doc, setDoc] = useState<{ document: unknown; releasing: boolean } | null>(null);
  const act = useAct();
  const ready = community.trim().startsWith("did:") && /^evt_/.test(eventId.trim()) && /^ses_/.test(sessionId.trim());
  return (
    <Panel
      title={`Your agenda in ${contextId}`}
      description="The sessions you plan to attend. Your agenda stays with your agent: the community learns only of a
        seat you reserve in a session with limited places."
    >
      {agenda.error && <LoadError what="your agenda" error={agenda.error} />}
      {agenda.loading && !agenda.data && <Loading what="your agenda" />}
      {agenda.data &&
        (agenda.data.items.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No sessions on your agenda here.</div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {agenda.data.items.map((it) => (
              <div key={`${it.community}\n${it.eventId}\n${it.session.sessionId}`} style={card}>
                <div style={row}>
                  <strong style={{ fontSize: t.sm }}>{it.session.title}</strong>
                  {it.session.track && <span style={{ color: c.muted, fontSize: t.xs }}>{it.session.track}</span>}
                  {it.session.cancelled && <Pill tone="warn">cancelled</Pill>}
                  {it.session.seat !== "none" && <Pill tone="accent">{it.session.seat === "held" ? "seat held" : "seat requested"}</Pill>}
                  <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>{timeWords(it.period)}</span>
                </div>
                <span style={{ fontSize: t.xs }}>
                  <MailDid value={it.community} size={t.xs} /> · {it.eventId}
                </span>
                <Destructive<{ title: string; seat: string }>
                  label="Take off my agenda"
                  nature="corrective"
                  preview={async () => ({ title: it.session.title, seat: it.session.seat })}
                  renderPreview={(p) => (
                    <span>
                      “{p.title}” comes off your agenda{p.seat !== "none" ? ", and your seat is released" : ""}.
                    </span>
                  )}
                  commit={async () => {
                    const res = await calendarAgendaRemove(managerSender, parties, contextId, it.community, it.eventId, it.session.sessionId);
                    if (res.document) setDoc({ document: res.document, releasing: true });
                  }}
                  onDone={agenda.reload}
                />
              </div>
            ))}
          </div>
        ))}
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 300 }} placeholder="community DID (did:…)" value={community} onChange={(e) => setCommunity(e.target.value)} />
        <input style={{ ...input, width: 200 }} placeholder="event (evt_…)" value={eventId} onChange={(e) => setEventId(e.target.value)} />
        <input style={{ ...input, width: 200 }} placeholder="session (ses_…)" value={sessionId} onChange={(e) => setSessionId(e.target.value)} />
        <label style={row}>
          <input type="checkbox" checked={seat} onChange={(e) => setSeat(e.target.checked)} />
          reserve a seat
        </label>
        <Button
          kind="primary"
          disabled={!ready || act.busy !== null}
          onClick={() =>
            act.run("add", async () => {
              const res = await calendarAgendaAdd(managerSender, parties, contextId, community.trim(), eventId.trim(), sessionId.trim(), seat || undefined);
              setDoc(res.document ? { document: res.document, releasing: false } : null);
              setSessionId("");
              agenda.reload();
            })
          }
        >
          Add to my agenda
        </Button>
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
      {doc && <SeatDocument document={doc.document} releasing={doc.releasing} />}
    </Panel>
  );
}

export function CalendarPane({
  parties,
  contextId,
  contexts,
}: {
  parties: Parties;
  contextId: ContextSelection;
  /** Every context the console lists, read when none is selected. */
  contexts: string[];
}) {
  const asked = useMemo(() => (contextId ? [contextId] : contexts), [contextId, contexts]);
  return (
    <div style={{ display: "grid", gap: 16, alignContent: "start" }}>
      <Upcoming parties={parties} asked={asked} />
      {contextId ? (
        <>
          <Agenda parties={parties} contextId={contextId} />
          <Settings parties={parties} contextId={contextId} />
          <BusySharing parties={parties} contextId={contextId} />
          <ConnectedCalendars parties={parties} contextId={contextId} />
        </>
      ) : (
        <Note tone="accent">Choose a context to change its calendar settings, busy-time sharing and connected calendars.</Note>
      )}
      <Feeds parties={parties} asked={asked} />
      <ReceiptsAndExport parties={parties} contextId={contextId} asked={asked} />
    </div>
  );
}
