// Events — those the member hosts from their own agent, and invitations
// people sent them (VTI-PEV-001 – 037).
//
// Everything here is asked of the member's own agent. It holds the events the
// member hosts as one of their identities and sends invitations as that
// identity; it lists the invitations people sent the member — telling nobody —
// and reads or answers one as the invited identifier, which tells its host.
// A host's signed reply to an answer comes back as a receipt the agent keeps.

import { useCallback, useState } from "react";
import {
  hostedEventCancel,
  hostedEventCreate,
  hostedEventDelete,
  hostedEventInvite,
  hostedEventList,
  hostedEventPublish,
  hostedEventRegistrations,
  hostedEventRevokeInvitation,
  hostedEventShow,
  hostedEventUpdate,
  invitedEventRespond,
  invitedEventShow,
  invitedEventsList,
  type VTAEventsInvitedShowResponsePayload,
  type VTAEventsListResponsePayload,
} from "@openvtc/pnm-core/events";

import { c, font, t } from "../../theme.js";
import { Button, Note, Panel, Pill } from "../../ui.js";
import type { ContextSelection } from "../context-column.js";
import { Destructive } from "../destructive.js";
import {
  LIFECYCLE_WORDS,
  REGISTRATION_MODE_WORDS,
  ROSTER_WORDS,
  answerWords,
  capacityOf,
  eventTitleProblem,
  hostedActs,
  invitedStateWords,
  inviteesOf,
  whenOf,
  whenWords,
} from "../events-words.js";
import { formatInstant } from "../format.js";
import { answersFor, draftFrom, TEXT_ANSWER_MAX, type AnswerDraft, type InvitedQuestion } from "../invited-answers.js";
import { MailDid } from "../mail-did.js";
import { managerSender } from "../sender.js";
import { Loading, LoadError } from "../table.js";
import { useAsync } from "../use-async.js";
import type { Parties } from "../use-vta.js";

type HostedEvent = VTAEventsListResponsePayload["items"][number];
type InvitedView = VTAEventsInvitedShowResponsePayload;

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
  gap: 8,
};

function useAct() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback((what: string, work: () => Promise<void>) => {
    setBusy(what);
    setError(null);
    void work()
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(null));
  }, []);
  return { busy, error, run };
}

// -------------------------------------------------- invitations from people

/** The host's questions, exactly as the agent answered them, with the
 *  member's answers checked against each question's kind and bounds. */
function QuestionsForm({
  questions,
  draft,
  problems,
  onChange,
}: {
  questions: InvitedQuestion[];
  draft: AnswerDraft;
  problems: Record<string, string>;
  onChange: (d: AnswerDraft) => void;
}) {
  const set = (id: string, v: string | boolean | undefined) => onChange({ ...draft, [id]: v });
  return (
    <div style={{ display: "grid", gap: 8 }}>
      <span style={{ fontSize: t.xs, color: c.muted }}>The host asks these when you register. Your answers go to the host only.</span>
      {questions.map((q) => {
        const v = draft[q.questionId];
        return (
          <div key={q.questionId} style={{ display: "grid", gap: 4, fontSize: t.sm }}>
            <span>
              {q.label}
              {q.required ? " *" : ""}
            </span>
            {q.kind === "text" && (
              <textarea
                aria-label={q.label}
                style={{ ...input, minHeight: 40 }}
                maxLength={TEXT_ANSWER_MAX}
                value={typeof v === "string" ? v : ""}
                onChange={(e) => set(q.questionId, e.target.value)}
              />
            )}
            {q.kind === "choice" && (
              <select
                aria-label={q.label}
                style={input}
                value={typeof v === "string" ? v : ""}
                onChange={(e) => set(q.questionId, e.target.value === "" ? undefined : e.target.value)}
              >
                <option value="">—</option>
                {(q.choices ?? []).map((ch) => (
                  <option key={ch} value={ch}>
                    {ch}
                  </option>
                ))}
              </select>
            )}
            {q.kind === "boolean" && (
              <span style={row}>
                <label style={row}>
                  <input type="radio" name={q.questionId} checked={v === true} onChange={() => set(q.questionId, true)} />
                  Yes
                </label>
                <label style={row}>
                  <input type="radio" name={q.questionId} checked={v === false} onChange={() => set(q.questionId, false)} />
                  No
                </label>
              </span>
            )}
            {problems[q.questionId] && <span style={{ fontSize: t.xs, color: c.muted }}>{problems[q.questionId]}</span>}
          </div>
        );
      })}
    </div>
  );
}

function InvitedCard({
  parties,
  contextId,
  host,
  eventId,
  state,
  opened,
  registration,
  receivedAt,
}: {
  parties: Parties;
  contextId: string;
  host: string;
  eventId: string;
  state: string;
  opened: boolean;
  registration?: string;
  receivedAt: string;
}) {
  const [view, setView] = useState<InvitedView | null>(null);
  const [receipt, setReceipt] = useState<string | null>(null);
  const [guests, setGuests] = useState(0);
  const [draft, setDraft] = useState<AnswerDraft>({});
  const [conductAcknowledged, setConductAcknowledged] = useState(false);
  const act = useAct();
  const status = view?.registration?.status ?? registration;
  const questions = (view?.event.registration.questions ?? []) as InvitedQuestion[];
  const conduct = view?.event.registration.codeOfConduct;
  const checked = answersFor(questions, draft);
  const cannotAnswer = !checked.ok
    ? "Answer the questions above first."
    : conduct && !conductAcknowledged
      ? "Acknowledge the code of conduct first."
      : null;
  const show = (v: InvitedView) => {
    setView(v);
    setDraft(draftFrom((v.event.registration.questions ?? []) as InvitedQuestion[], v.registration?.answers));
  };
  const answer = (a: "going" | "maybe") => {
    if (!checked.ok) return;
    act.run(a, async () => {
      const res = await invitedEventRespond(managerSender, parties, contextId, host, eventId, a, {
        ...(guests > 0 ? { guests } : {}),
        ...(Object.keys(checked.answers).length > 0 ? { answers: checked.answers } : {}),
        ...(conduct && conductAcknowledged ? { codeOfConductAcknowledged: conduct.sha256 } : {}),
      });
      show({ event: res.event, registration: res.registration });
      setReceipt(JSON.stringify(res.receipt, null, 2));
    });
  };
  return (
    <div style={card}>
      <div style={row}>
        <MailDid value={host} size={t.xs} />
        <Pill tone={state === "inForce" ? "ok" : "off"}>{invitedStateWords(state)}</Pill>
        {status && <Pill tone="accent">{status}</Pill>}
        {!opened && <Pill tone="off">not opened</Pill>}
        <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>received {formatInstant(receivedAt)}</span>
      </div>
      {!view ? (
        <div style={row}>
          <Button
            disabled={act.busy !== null}
            onClick={() =>
              act.run("read", async () => {
                show(await invitedEventShow(managerSender, parties, contextId, host, eventId));
              })
            }
          >
            {act.busy === "read" ? "Reading…" : "Read it from the host"}
          </Button>
          <span style={{ fontSize: t.xs, color: c.muted }}>Reading it tells the host you opened it.</span>
        </div>
      ) : (
        <div style={{ display: "grid", gap: 6, fontSize: t.sm }}>
          <strong style={{ fontSize: t.md }}>{view.event.title}</strong>
          {view.event.status === "cancelled" && <Note tone="warn">Cancelled{view.event.cancelReason ? `: ${view.event.cancelReason}` : ""}.</Note>}
          <span>{whenWords(view.event.when)}</span>
          {view.event.placeSummary && <span style={{ color: c.muted }}>{view.event.placeSummary}</span>}
          {view.event.description && <span style={{ color: c.muted, whiteSpace: "pre-wrap" }}>{view.event.description}</span>}
          <span style={{ color: c.muted, fontSize: t.xs }}>
            {REGISTRATION_MODE_WORDS[view.event.registration.mode] ?? view.event.registration.mode} · {ROSTER_WORDS[view.event.roster] ?? view.event.roster}
            {view.event.full ? " · full" : ""}
          </span>
          {state === "inForce" && view.event.status === "published" && (
            <div style={{ display: "grid", gap: 6 }}>
              {(view.event.registration.plusOnes ?? 0) > 0 && (
                <label style={row}>
                  bringing
                  <input
                    style={{ ...input, width: 60 }}
                    type="number"
                    min={0}
                    max={view.event.registration.plusOnes}
                    value={guests}
                    onChange={(e) => setGuests(Number(e.target.value))}
                  />
                  guests
                </label>
              )}
              {questions.length > 0 && (
                <QuestionsForm questions={questions} draft={draft} problems={checked.ok ? {} : checked.problems} onChange={setDraft} />
              )}
              {conduct && (
                <label style={{ ...row, fontSize: t.sm }}>
                  <input type="checkbox" checked={conductAcknowledged} onChange={(e) => setConductAcknowledged(e.target.checked)} />
                  I have read and accept the host's{" "}
                  <a href={conduct.url} target="_blank" rel="noopener noreferrer">
                    code of conduct
                  </a>
                </label>
              )}
              <div style={row}>
                <Button
                  kind="primary"
                  disabled={act.busy !== null || cannotAnswer !== null}
                  title={answerWords("going")}
                  onClick={() => answer("going")}
                >
                  Going
                </Button>
                <Button disabled={act.busy !== null || cannotAnswer !== null} title={answerWords("maybe")} onClick={() => answer("maybe")}>
                  Maybe
                </Button>
                {status && status !== "withdrawn" && (
                  <Destructive<{ title: string }>
                    label="Withdraw"
                    nature="corrective"
                    preview={async () => ({ title: view.event.title })}
                    renderPreview={(p) => <span>{answerWords("withdraw")} (“{p.title}”)</span>}
                    commit={async () => {
                      const res = await invitedEventRespond(managerSender, parties, contextId, host, eventId, "withdraw");
                      show({ event: res.event, registration: res.registration });
                      setReceipt(JSON.stringify(res.receipt, null, 2));
                    }}
                    onDone={() => undefined}
                  />
                )}
              </div>
              {cannotAnswer && <span style={{ fontSize: t.xs, color: c.muted }}>{cannotAnswer}</span>}
            </div>
          )}
          {receipt && (
            <details>
              <summary style={{ fontSize: t.xs, cursor: "pointer" }}>The host's signed reply, kept by your agent</summary>
              <pre style={{ margin: 0, fontSize: t.xs, fontFamily: font.mono, overflowX: "auto", maxHeight: 240 }}>{receipt}</pre>
            </details>
          )}
        </div>
      )}
      {act.error && <Note tone="danger">{act.error}</Note>}
    </div>
  );
}

function Invited({ parties, contextId }: { parties: Parties; contextId: string }) {
  const [all, setAll] = useState(false);
  const list = useAsync(
    () => invitedEventsList(managerSender, parties, contextId, all ? undefined : ["inForce"]),
    [parties.holder.did, parties.service.did, contextId, all],
  );
  return (
    <Panel
      title="Invitations from people"
      description="Events people invited you to from their own agents. Listing them tells nobody anything; reading or
        answering one tells its host, and your agent answers as the identity they invited."
    >
      <label style={{ ...row, fontSize: t.sm }}>
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
        Include withdrawn and past invitations
      </label>
      {list.error && <LoadError what="your invitations" error={list.error} />}
      {list.loading && !list.data && <Loading what="your invitations" />}
      {list.data &&
        (list.data.items.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>No invitations from people here.</div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {list.data.items.map((i) => (
              <InvitedCard
                key={`${i.host}\n${i.eventId}`}
                parties={parties}
                contextId={contextId}
                host={i.host}
                eventId={i.eventId}
                state={i.state}
                opened={i.opened}
                {...(i.registration ? { registration: i.registration } : {})}
                receivedAt={i.receivedAt}
              />
            ))}
          </div>
        ))}
    </Panel>
  );
}

// ----------------------------------------------------------- events you host

function NewEvent({ parties, contextId, onMade }: { parties: Parties; contextId: string; onMade: () => void }) {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const [host, setHost] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [start, setStart] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [timeZone, setTimeZone] = useState(zone);
  const [place, setPlace] = useState("");
  const [mode, setMode] = useState<"open" | "approval" | "closed">("open");
  const [capacity, setCapacity] = useState("");
  const [roster, setRoster] = useState<"visible" | "hidden">("hidden");
  const [kind, setKind] = useState<"event" | "meeting">("event");
  const act = useAct();
  const when = whenOf(start, minutes, timeZone);
  const cap = capacityOf(capacity);
  const problem = !host.trim().startsWith("did:")
    ? "Name the identity you host as (a DID your agent holds in this context)."
    : (eventTitleProblem(title) ?? (when.ok ? null : when.error) ?? (cap.ok ? null : cap.error));
  return (
    <div style={{ ...card, gap: 10 }}>
      <strong style={{ fontSize: t.sm }}>A new event</strong>
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 320 }} placeholder="host as (did:…)" value={host} onChange={(e) => setHost(e.target.value)} />
        <input style={{ ...input, width: 260 }} placeholder="title" maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} />
        <select style={input} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
          <option value="event">event</option>
          <option value="meeting">meeting</option>
        </select>
      </div>
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={input} type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
        <input style={{ ...input, width: 70 }} type="number" min={1} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} />
        min
        <input style={{ ...input, width: 170 }} value={timeZone} onChange={(e) => setTimeZone(e.target.value)} />
        <input style={{ ...input, width: 220 }} placeholder="place, roughly (optional)" value={place} onChange={(e) => setPlace(e.target.value)} />
      </div>
      <textarea style={{ ...input, minHeight: 50 }} placeholder="description (optional)" value={description} onChange={(e) => setDescription(e.target.value)} />
      <div style={{ ...row, fontSize: t.sm }}>
        <select style={input} value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
          {Object.entries(REGISTRATION_MODE_WORDS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <input style={{ ...input, width: 110 }} placeholder="places (optional)" value={capacity} onChange={(e) => setCapacity(e.target.value)} />
        <select style={input} value={roster} onChange={(e) => setRoster(e.target.value as typeof roster)}>
          {Object.entries(ROSTER_WORDS).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </div>
      <span style={{ fontSize: t.xs, color: c.muted }}>Who sees who is going is fixed once you publish.</span>
      <div style={row}>
        <Button
          kind="primary"
          disabled={problem !== null || act.busy !== null}
          onClick={() =>
            when.ok &&
            cap.ok &&
            act.run("create", async () => {
              await hostedEventCreate(managerSender, parties, {
                contextId,
                host: host.trim(),
                kind,
                title: title.trim(),
                ...(description.trim() ? { description: description.trim() } : {}),
                when: when.when,
                ...(place.trim() ? { placeSummary: place.trim() } : {}),
                registration: { mode, ...(cap.capacity !== undefined ? { capacity: cap.capacity } : {}) },
                roster,
              });
              setTitle("");
              setDescription("");
              onMade();
            })
          }
        >
          Save as a draft
        </Button>
        {problem && <span style={{ fontSize: t.xs, color: c.muted }}>{problem}</span>}
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
    </div>
  );
}

function HostedCard({ parties, event, onChanged }: { parties: Parties; event: HostedEvent; onChanged: () => void }) {
  const acts = hostedActs(event.status);
  const [details, setDetails] = useState(false);
  const [invite, setInvite] = useState("");
  const [title, setTitle] = useState<string | null>(null);
  const act = useAct();
  const shown = useAsync(
    async () => (details ? hostedEventShow(managerSender, parties, event.eventId) : null),
    [parties.holder.did, parties.service.did, event.eventId, details, event.sequence],
  );
  const regs = useAsync(
    async () => (details ? hostedEventRegistrations(managerSender, parties, event.eventId) : null),
    [parties.holder.did, parties.service.did, event.eventId, details, event.sequence],
  );
  const people = inviteesOf(invite, event.host);
  return (
    <div style={card}>
      <div style={row}>
        <strong style={{ fontSize: t.sm }}>{event.title}</strong>
        <Pill tone={event.status === "published" ? "ok" : event.status === "cancelled" ? "warn" : "off"}>
          {LIFECYCLE_WORDS[event.status] ?? event.status}
        </Pill>
        {event.goingCount !== undefined && <span style={{ color: c.muted, fontSize: t.xs }}>{event.goingCount} going</span>}
        <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>{whenWords(event.when)}</span>
      </div>
      <span style={{ fontSize: t.xs, color: c.muted }}>
        As <MailDid value={event.host} size={t.xs} /> · {REGISTRATION_MODE_WORDS[event.registration.mode] ?? event.registration.mode}
        {event.registration.capacity ? ` · ${event.registration.capacity} places` : ""} · {ROSTER_WORDS[event.roster] ?? event.roster}
      </span>
      <div style={row}>
        {acts.publish && (
          <Button
            kind="primary"
            disabled={act.busy !== null}
            onClick={() =>
              act.run("publish", async () => {
                await hostedEventPublish(managerSender, parties, event.eventId);
                onChanged();
              })
            }
          >
            Publish
          </Button>
        )}
        {event.status !== "cancelled" &&
          (title === null ? (
            <Button kind="quiet" onClick={() => setTitle(event.title)}>
              Rename
            </Button>
          ) : (
            <>
              <input style={{ ...input, width: 240 }} value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
              <Button
                disabled={eventTitleProblem(title) !== null || act.busy !== null}
                onClick={() =>
                  act.run("rename", async () => {
                    await hostedEventUpdate(managerSender, parties, event.eventId, { title: title.trim() });
                    setTitle(null);
                    onChanged();
                  })
                }
              >
                Save
              </Button>
            </>
          ))}
        {acts.cancel && (
          <Destructive<{ title: string }>
            label="Cancel the event"
            preview={async () => ({ title: event.title })}
            renderPreview={(p) => <span>“{p.title}” is cancelled and every invitation is withdrawn. It cannot be published again.</span>}
            commit={async () => {
              await hostedEventCancel(managerSender, parties, event.eventId);
            }}
            onDone={onChanged}
          />
        )}
        {acts.remove && (
          <Destructive<{ title: string }>
            label="Delete"
            preview={async () => ({ title: event.title })}
            renderPreview={(p) => <span>“{p.title}” is deleted from your agent. This cannot be undone.</span>}
            commit={async () => {
              await hostedEventDelete(managerSender, parties, event.eventId);
            }}
            onDone={onChanged}
          />
        )}
        <Button kind="quiet" onClick={() => setDetails(!details)}>
          {details ? "Hide invitations and registrations" : "Invitations and registrations"}
        </Button>
      </div>
      {acts.invite && (
        <div style={{ ...row, fontSize: t.sm }}>
          <input style={{ ...input, width: 420, fontFamily: font.mono }} placeholder="invite contacts by DID" value={invite} onChange={(e) => setInvite(e.target.value)} />
          <Button
            disabled={!people.ok || act.busy !== null}
            onClick={() =>
              people.ok &&
              act.run("invite", async () => {
                await hostedEventInvite(managerSender, parties, event.eventId, people.invitees as [string, ...string[]]);
                setInvite("");
                setDetails(true);
                shown.reload();
              })
            }
          >
            Invite
          </Button>
          {!people.ok && invite.trim() !== "" && <span style={{ fontSize: t.xs, color: c.muted }}>{people.error}</span>}
        </div>
      )}
      {details && (
        <div style={{ display: "grid", gap: 6, fontSize: t.sm }}>
          {shown.error && <LoadError what="the invitations" error={shown.error} />}
          {shown.data &&
            (shown.data.invitations.length === 0 ? (
              <span style={{ color: c.faint }}>Nobody invited yet.</span>
            ) : (
              shown.data.invitations.map((inv) => (
                <div key={inv.invitationId} style={row}>
                  <MailDid value={inv.invitee} size={t.xs} />
                  <Pill tone={inv.status === "active" ? "ok" : "off"}>{inv.status}</Pill>
                  {inv.status === "active" && (
                    <Destructive<{ invitee: string }>
                      label="Revoke"
                      nature="corrective"
                      preview={async () => ({ invitee: inv.invitee })}
                      renderPreview={(p) => <span>The invitation to {p.invitee} is withdrawn; their registration, if any, stands.</span>}
                      commit={async () => {
                        await hostedEventRevokeInvitation(managerSender, parties, event.eventId, inv.invitationId);
                      }}
                      onDone={shown.reload}
                    />
                  )}
                </div>
              ))
            ))}
          {regs.error && <LoadError what="the registrations" error={regs.error} />}
          {regs.data && regs.data.items.length > 0 && (
            <div style={{ display: "grid", gap: 4 }}>
              <strong style={{ fontSize: t.xs, color: c.muted }}>Registrations</strong>
              {regs.data.items.map((r) => (
                <div key={r.registrationId} style={row}>
                  {r.displayName ?? <MailDid value={r.registrantDid} size={t.xs} />}
                  <Pill tone="accent">{r.status}</Pill>
                  {r.guests > 0 && <span style={{ color: c.muted, fontSize: t.xs }}>+{r.guests}</span>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {act.error && <Note tone="danger">{act.error}</Note>}
    </div>
  );
}

function Hosted({ parties, contextId }: { parties: Parties; contextId: string }) {
  const list = useAsync(
    () => hostedEventList(managerSender, parties, { contextIds: [contextId] }),
    [parties.holder.did, parties.service.did, contextId],
  );
  return (
    <Panel
      title="Events you host"
      description="Events your own agent holds, hosted as one of your identities. Invitations go to your contacts from
        that identity; their answers come back to your agent."
    >
      <NewEvent parties={parties} contextId={contextId} onMade={list.reload} />
      {list.error && <LoadError what="your events" error={list.error} />}
      {list.loading && !list.data && <Loading what="your events" />}
      {list.data &&
        (list.data.items.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>You host no events from this context.</div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {list.data.items.map((e) => (
              <HostedCard key={e.eventId} parties={parties} event={e} onChanged={list.reload} />
            ))}
          </div>
        ))}
    </Panel>
  );
}

export function HostedEventsPane({ parties, contextId }: { parties: Parties; contextId: ContextSelection }) {
  if (!contextId) {
    return (
      <Panel title="Events" description="Events you host from your own agent, and invitations people sent you.">
        <Note tone="accent">Choose a context: events and invitations are held in the context of the identity they concern.</Note>
      </Panel>
    );
  }
  return (
    <div style={{ display: "grid", gap: 16, alignContent: "start" }}>
      <Invited parties={parties} contextId={contextId} />
      <Hosted parties={parties} contextId={contextId} />
    </div>
  );
}
