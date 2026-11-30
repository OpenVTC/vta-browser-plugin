// Find a time — with contacts across communities, and a community's polls.
//
// Three things, all asked of the member's own agent:
//  - requests the member was asked to answer (`vta/findtime/invited/*`): read
//    one from its host as the invited identifier, answer per time; the
//    member's answer wins over the agent's for good (VTI-PEV-056, 063);
//  - whether the agent may answer from the calendar, per host
//    (`vta/findtime/settings/*`) and per community's scheduling polls
//    (`vta/calendar/polls/settings/*`) — off until chosen, and only one word
//    per time leaves the agent (VTI-PEV-060, VTI-CAL-062);
//  - requests the member hosts (`vta/findtime/{create,show,list,close,delete}`):
//    2 – 30 times, up to 64 contacts, who sees answers fixed at creation;
//    closing on a time makes a draft event and invites nobody.

import { useCallback, useState } from "react";
import {
  findTimeClose,
  findTimeCreate,
  findTimeDelete,
  findTimeInvitedAnswer,
  findTimeInvitedList,
  findTimeInvitedShow,
  findTimeList,
  findTimeSettingsSet,
  findTimeSettingsShow,
  findTimeShow,
  type VTAFindTimeInvitedShowResponsePayload,
  type VTAFindTimeShowResponsePayload,
} from "@openvtc/pnm-core/findtime";
import { calendarPollsSettingsSet, calendarPollsSettingsShow } from "@openvtc/pnm-core/calendar";

import { c, font, t } from "../../theme.js";
import { Button, Note, Panel, Pill } from "../../ui.js";
import type { ContextSelection } from "../context-column.js";
import { Destructive } from "../destructive.js";
import {
  CHOICE_WORDS,
  MAX_INVITEES,
  MAX_SLOTS,
  VOTERS_WORDS,
  answeredByWords,
  bestSlot,
  buildSlots,
  parseInvitees,
  slotWords,
  titleProblem,
  type Choice,
  type SlotInput,
  type Voters,
} from "../findtime-words.js";
import { formatInstant } from "../format.js";
import { MailDid } from "../mail-did.js";
import { managerSender } from "../sender.js";
import { Loading, LoadError } from "../table.js";
import { useAsync } from "../use-async.js";
import type { Parties } from "../use-vta.js";

type InviteeView = VTAFindTimeInvitedShowResponsePayload["request"];
type HostView = VTAFindTimeShowResponsePayload["request"];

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

function Tallies({ view }: { view: { slots: InviteeView["slots"]; tallies?: InviteeView["tallies"] } }) {
  const best = bestSlot(view.tallies, view.slots.map((s) => s.slotId));
  return (
    <div style={{ display: "grid", gap: 4, fontSize: t.sm }}>
      {view.slots.map((s) => {
        const tally = view.tallies?.find((x) => x.slotId === s.slotId);
        return (
          <div key={s.slotId} style={{ display: "grid", gap: 2 }}>
            <span style={row}>
              <span>{slotWords(s.when)}</span>
              {tally && (
                <span style={{ color: c.muted }}>
                  {tally.yes} yes · {tally.ifNeedBe} if need be · {tally.no} no
                </span>
              )}
              {best === s.slotId && <Pill tone="ok">most can make it</Pill>}
            </span>
            {tally?.answers && tally.answers.length > 0 && (
              <span style={{ color: c.muted, fontSize: t.xs }}>
                {tally.answers.map((a) => `${a.displayName ?? a.invitee ?? "someone"}: ${CHOICE_WORDS[a.choice as Choice] ?? a.choice}`).join(" · ")}
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
}

// ------------------------------------------------------------- asked of me

function AnswerForm({
  parties,
  contextId,
  view,
  onAnswered,
}: {
  parties: Parties;
  contextId: string;
  view: InviteeView;
  onAnswered: (v: InviteeView) => void;
}) {
  const [choices, setChoices] = useState<Record<string, Choice>>(() =>
    Object.fromEntries((view.myAnswers ?? []).map((a) => [a.slotId, a.choice as Choice])),
  );
  const [name, setName] = useState("");
  const act = useAct();
  const complete = view.slots.every((s) => choices[s.slotId]);
  return (
    <div style={{ display: "grid", gap: 8 }}>
      {view.slots.map((s) => (
        <div key={s.slotId} style={{ ...row, fontSize: t.sm }}>
          <span style={{ minWidth: 260 }}>{slotWords(s.when)}</span>
          {(Object.keys(CHOICE_WORDS) as Choice[]).map((ch) => (
            <label key={ch} style={row}>
              <input
                type="radio"
                name={`${view.requestId}-${s.slotId}`}
                checked={choices[s.slotId] === ch}
                onChange={() => setChoices((cur) => ({ ...cur, [s.slotId]: ch }))}
              />
              {CHOICE_WORDS[ch]}
            </label>
          ))}
        </div>
      ))}
      {view.voters === "visible" && (
        <label style={{ ...row, fontSize: t.sm }}>
          Shown to the others as
          <input style={{ ...input, width: 200 }} maxLength={64} value={name} onChange={(e) => setName(e.target.value)} placeholder="a display name" />
        </label>
      )}
      <div style={row}>
        <Button
          kind="primary"
          disabled={!complete || act.busy !== null}
          onClick={() =>
            act.run("answer", async () => {
              const res = await findTimeInvitedAnswer(
                managerSender,
                parties,
                contextId,
                view.host,
                view.requestId,
                view.slots.map((s) => ({ slotId: s.slotId, choice: choices[s.slotId] as Choice })),
                view.voters === "visible" && name.trim() ? name.trim() : undefined,
              );
              onAnswered(res.request);
            })
          }
        >
          Send my answers
        </Button>
        <span style={{ fontSize: t.xs, color: c.muted }}>Once you answer, your agent never answers this request for you again.</span>
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
    </div>
  );
}

function AskedOfMe({ parties, contextId }: { parties: Parties; contextId: string }) {
  const [showClosed, setShowClosed] = useState(false);
  const held = useAsync(
    () => findTimeInvitedList(managerSender, parties, contextId, showClosed ? undefined : "open"),
    [parties.holder.did, parties.service.did, contextId, showClosed],
  );
  const settings = useAsync(() => findTimeSettingsShow(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [open, setOpen] = useState<Record<string, InviteeView | "busy" | { error: string }>>({});
  const act = useAct();

  const read = (host: string, requestId: string) => {
    const key = `${host}\n${requestId}`;
    setOpen((cur) => ({ ...cur, [key]: "busy" }));
    void findTimeInvitedShow(managerSender, parties, contextId, host, requestId)
      .then((r) => setOpen((cur) => ({ ...cur, [key]: r.request })))
      .catch((e: unknown) => setOpen((cur) => ({ ...cur, [key]: { error: e instanceof Error ? e.message : String(e) } })));
  };

  const autoFor = (host: string) => settings.data?.choices.find((s) => s.host === host)?.enabled === true;

  return (
    <Panel
      title="Asked of you"
      description="Requests to find a time that people sent you. Reading one tells its host you read it. You can let
        your agent answer a host's requests from your calendar — only yes, if-need-be or no per time leaves it, never
        what is on your calendar — and your own answer always wins."
    >
      <label style={{ ...row, fontSize: t.sm }}>
        <input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} />
        Include closed requests
      </label>
      {held.error && <LoadError what="the requests sent to you" error={held.error} />}
      {held.loading && !held.data && <Loading what="the requests sent to you" />}
      {act.error && <Note tone="danger">{act.error}</Note>}
      {held.data &&
        (held.data.requests.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>Nobody has asked you to find a time here.</div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {held.data.requests.map((h) => {
              const key = `${h.host}\n${h.requestId}`;
              const view = open[key];
              return (
                <div key={key} style={card}>
                  <div style={row}>
                    <MailDid value={h.host} size={t.xs} />
                    <Pill tone={h.status === "open" ? "ok" : "off"}>{h.status}</Pill>
                    <span style={{ color: c.muted, fontSize: t.xs }}>{answeredByWords(h.answeredBy)}</span>
                    {h.receivedAt && <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>received {formatInstant(h.receivedAt)}</span>}
                  </div>
                  <div style={row}>
                    <Button onClick={() => read(h.host, h.requestId)} disabled={view === "busy"}>
                      {view && view !== "busy" && !("error" in view) ? "Read again" : "Read it"}
                    </Button>
                    <label style={{ ...row, fontSize: t.sm }}>
                      <input
                        type="checkbox"
                        checked={autoFor(h.host)}
                        disabled={act.busy !== null || !settings.data}
                        onChange={(e) => {
                          const enabled = e.target.checked;
                          act.run("auto", async () => {
                            await findTimeSettingsSet(managerSender, parties, contextId, h.host, enabled);
                            settings.reload();
                          });
                        }}
                      />
                      Let my agent answer this host's requests from my calendar
                    </label>
                  </div>
                  {view === "busy" && <span style={{ fontSize: t.sm, color: c.faint }}>Reading from the host…</span>}
                  {view && view !== "busy" && "error" in view && <Note tone="danger">{view.error}</Note>}
                  {view && view !== "busy" && !("error" in view) && (
                    <div style={{ display: "grid", gap: 8 }}>
                      <strong>{view.title}</strong>
                      {view.description && <span style={{ color: c.muted, fontSize: t.sm }}>{view.description}</span>}
                      <span style={{ fontSize: t.xs, color: c.muted }}>{VOTERS_WORDS[view.voters as Voters] ?? view.voters}</span>
                      <Tallies view={view} />
                      {view.state === "open" ? (
                        <AnswerForm parties={parties} contextId={contextId} view={view} onAnswered={(v) => setOpen((cur) => ({ ...cur, [key]: v }))} />
                      ) : (
                        <span style={{ fontSize: t.sm, color: c.muted }}>
                          Closed{view.chosenSlotId ? ` on ${slotWords(view.slots.find((s) => s.slotId === view.chosenSlotId)?.when ?? view.slots[0].when)}` : ""}.
                        </span>
                      )}
                      {view.myAnswersBy && <span style={{ fontSize: t.xs, color: c.faint }}>Answers held: {answeredByWords(view.myAnswersBy)}.</span>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ))}
    </Panel>
  );
}

// --------------------------------------------------------- community polls

function CommunityPolls({ parties, contextId }: { parties: Parties; contextId: string }) {
  const choices = useAsync(() => calendarPollsSettingsShow(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [community, setCommunity] = useState("");
  const act = useAct();
  const set = (did: string, enabled: boolean) =>
    act.run("set", async () => {
      await calendarPollsSettingsSet(managerSender, parties, contextId, did, enabled);
      setCommunity("");
      choices.reload();
    });
  return (
    <Panel
      title="A community's scheduling polls"
      description="Let your agent answer a community's scheduling polls from your calendar. Off until you choose, one
        community at a time; only the answer per time leaves your agent, and your own answer always wins."
    >
      {choices.error && <LoadError what="your poll choices" error={choices.error} />}
      {choices.data && (
        <div style={{ display: "grid", gap: 6, fontSize: t.sm }}>
          {choices.data.choices.length === 0 && <span style={{ color: c.faint }}>Your agent answers no community's polls here.</span>}
          {choices.data.choices.map((ch) => (
            <div key={ch.community} style={row}>
              <MailDid value={ch.community} size={t.xs} />
              {ch.enabled ? <Pill tone="ok">answers</Pill> : <Pill tone="off">off</Pill>}
              <Button kind="quiet" disabled={act.busy !== null} onClick={() => set(ch.community, !ch.enabled)}>
                {ch.enabled ? "Stop" : "Turn on"}
              </Button>
            </div>
          ))}
        </div>
      )}
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 340 }} placeholder="community DID (did:…)" value={community} onChange={(e) => setCommunity(e.target.value)} />
        <Button disabled={!community.trim().startsWith("did:") || act.busy !== null} onClick={() => set(community.trim(), true)}>
          Answer this community's polls
        </Button>
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
    </Panel>
  );
}

// ------------------------------------------------------------- I host

function NewRequest({ parties, contextId, onMade }: { parties: Parties; contextId: string; onMade: () => void }) {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const [host, setHost] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [voters, setVoters] = useState<Voters>("hostsOnly");
  const [invitees, setInvitees] = useState("");
  const [slots, setSlots] = useState<SlotInput[]>([
    { start: "", minutes: 60, timeZone: zone },
    { start: "", minutes: 60, timeZone: zone },
  ]);
  const act = useAct();
  const built = buildSlots(slots);
  const people = parseInvitees(invitees, host);
  const problem =
    !host.trim().startsWith("did:")
      ? "Name the identity you host as (a DID your agent holds in this context)."
      : (titleProblem(title) ?? (built.ok ? null : built.error) ?? (people.ok ? null : people.error));
  const put = (i: number, patch: Partial<SlotInput>) => setSlots((cur) => cur.map((s, j) => (j === i ? { ...s, ...patch } : s)));

  return (
    <div style={{ ...card, gap: 10 }}>
      <strong style={{ fontSize: t.sm }}>Find a time with people</strong>
      <div style={{ ...row, fontSize: t.sm }}>
        <input style={{ ...input, width: 340 }} placeholder="host as (did:…)" value={host} onChange={(e) => setHost(e.target.value)} />
        <input style={{ ...input, width: 280 }} placeholder="title" maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} />
      </div>
      <textarea style={{ ...input, minHeight: 50 }} placeholder="description (optional)" value={description} onChange={(e) => setDescription(e.target.value)} />
      <div style={{ display: "grid", gap: 6 }}>
        {slots.map((s, i) => (
          <div key={i} style={{ ...row, fontSize: t.sm }}>
            <input style={input} type="datetime-local" value={s.start} onChange={(e) => put(i, { start: e.target.value })} />
            <input style={{ ...input, width: 70 }} type="number" min={1} value={s.minutes} onChange={(e) => put(i, { minutes: Number(e.target.value) })} />
            min
            <input style={{ ...input, width: 170 }} value={s.timeZone} onChange={(e) => put(i, { timeZone: e.target.value })} />
            {slots.length > 2 && (
              <Button kind="quiet" onClick={() => setSlots((cur) => cur.filter((_, j) => j !== i))}>
                Remove
              </Button>
            )}
          </div>
        ))}
        {slots.length < MAX_SLOTS && (
          <div>
            <Button kind="quiet" onClick={() => setSlots((cur) => [...cur, { start: "", minutes: cur.at(-1)?.minutes ?? 60, timeZone: cur.at(-1)?.timeZone ?? zone }])}>
              Add a time
            </Button>
          </div>
        )}
      </div>
      <textarea
        style={{ ...input, minHeight: 50, fontFamily: font.mono }}
        placeholder={`contacts to ask, by DID — up to ${MAX_INVITEES}`}
        value={invitees}
        onChange={(e) => setInvitees(e.target.value)}
      />
      <label style={{ ...row, fontSize: t.sm }}>
        Who sees each answer
        <select style={input} value={voters} onChange={(e) => setVoters(e.target.value as Voters)}>
          {(Object.keys(VOTERS_WORDS) as Voters[]).map((v) => (
            <option key={v} value={v}>
              {VOTERS_WORDS[v]}
            </option>
          ))}
        </select>
      </label>
      <span style={{ fontSize: t.xs, color: c.muted }}>This cannot be changed once the request is sent. To change the times, close it and send a new one.</span>
      <div style={row}>
        <Button
          kind="primary"
          disabled={problem !== null || act.busy !== null}
          onClick={() =>
            built.ok &&
            people.ok &&
            act.run("create", async () => {
              await findTimeCreate(managerSender, parties, {
                contextId,
                host: host.trim(),
                title: title.trim(),
                ...(description.trim() ? { description: description.trim() } : {}),
                slots: built.slots as never,
                voters,
                invitees: people.invitees as [string, ...string[]],
              });
              setTitle("");
              setDescription("");
              setInvitees("");
              onMade();
            })
          }
        >
          Send the request
        </Button>
        {problem && <span style={{ fontSize: t.xs, color: c.muted }}>{problem}</span>}
      </div>
      {act.error && <Note tone="danger">{act.error}</Note>}
    </div>
  );
}

function HostedRequest({ parties, contextId, request, onChanged }: { parties: Parties; contextId: string; request: HostView; onChanged: () => void }) {
  const [chosen, setChosen] = useState<string>("");
  return (
    <div style={card}>
      <div style={row}>
        <strong style={{ fontSize: t.sm }}>{request.title}</strong>
        <Pill tone={request.state === "open" ? "ok" : "off"}>{request.state}</Pill>
        <span style={{ color: c.muted, fontSize: t.xs }}>
          {request.invitees.filter((i) => i.answered).length} of {request.invitees.length} answered
        </span>
        <span style={{ marginLeft: "auto", color: c.faint, fontSize: t.xs }}>sent {formatInstant(request.createdAt)}</span>
      </div>
      <span style={{ fontSize: t.xs, color: c.muted }}>
        As <MailDid value={request.host} size={t.xs} /> · {VOTERS_WORDS[request.voters as Voters] ?? request.voters}
      </span>
      <Tallies view={request} />
      {request.state === "closed" && request.eventId && (
        <Note tone="accent">A draft event was made for the chosen time ({request.eventId}); nobody was invited to it yet.</Note>
      )}
      <div style={row}>
        {request.state === "open" && (
          <>
            <select style={input} value={chosen} onChange={(e) => setChosen(e.target.value)}>
              <option value="">close without choosing a time</option>
              {request.slots.map((s) => (
                <option key={s.slotId} value={s.slotId}>
                  close on {slotWords(s.when)}
                </option>
              ))}
            </select>
            <Destructive<{ title: string; slot: string | null }>
              label="Close"
              preview={async () => ({
                title: request.title,
                slot: chosen ? slotWords(request.slots.find((s) => s.slotId === chosen)?.when ?? request.slots[0].when) : null,
              })}
              renderPreview={(p) => (
                <span>
                  Closing “{p.title}” withdraws every invitee's notification and takes no more answers; it cannot be reopened.
                  {p.slot ? ` A draft event is made for ${p.slot}; nobody is invited to it until you invite them.` : ""}
                </span>
              )}
              commit={async () => {
                await findTimeClose(managerSender, parties, contextId, request.requestId, chosen || undefined);
              }}
              onDone={onChanged}
            />
          </>
        )}
        <Destructive<{ title: string }>
          label="Delete"
          preview={async () => ({ title: request.title })}
          renderPreview={(p) => <span>“{p.title}” and every answer to it are deleted from your agent. This cannot be undone.</span>}
          commit={async () => {
            await findTimeDelete(managerSender, parties, contextId, request.requestId);
          }}
          onDone={onChanged}
        />
      </div>
    </div>
  );
}

function IHost({ parties, contextId }: { parties: Parties; contextId: string }) {
  const list = useAsync(() => findTimeList(managerSender, parties, contextId), [parties.holder.did, parties.service.did, contextId]);
  const [fresh, setFresh] = useState<Record<string, HostView>>({});
  const refresh = (id: string) =>
    void findTimeShow(managerSender, parties, contextId, id)
      .then((r) => setFresh((cur) => ({ ...cur, [id]: r.request })))
      .catch(() => list.reload());
  return (
    <Panel
      title="Requests you host"
      description="Propose times to your contacts; each one's agent answers from their calendar if they let it, or they
        answer themselves. Close on the time that suits most, and a draft event is made for it."
    >
      <NewRequest parties={parties} contextId={contextId} onMade={list.reload} />
      {list.error && <LoadError what="your requests" error={list.error} />}
      {list.loading && !list.data && <Loading what="your requests" />}
      {list.data &&
        (list.data.requests.length === 0 ? (
          <div style={{ fontSize: t.sm, color: c.faint }}>You have sent no requests from this context.</div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {list.data.requests.map((r) => (
              <div key={r.requestId} style={{ display: "grid", gap: 4 }}>
                <HostedRequest parties={parties} contextId={contextId} request={fresh[r.requestId] ?? r} onChanged={list.reload} />
                <div>
                  <Button kind="quiet" onClick={() => refresh(r.requestId)}>
                    Read the latest answers
                  </Button>
                </div>
              </div>
            ))}
          </div>
        ))}
    </Panel>
  );
}

export function FindTimePane({ parties, contextId }: { parties: Parties; contextId: ContextSelection }) {
  if (!contextId) {
    return (
      <Panel title="Find a time" description="Find a time with your contacts, answer requests sent to you, and choose when your agent answers for you.">
        <Note tone="accent">Choose a context: requests and choices are held in the context of the identity they concern.</Note>
      </Panel>
    );
  }
  return (
    <div style={{ display: "grid", gap: 16, alignContent: "start" }}>
      <AskedOfMe parties={parties} contextId={contextId} />
      <IHost parties={parties} contextId={contextId} />
      <CommunityPolls parties={parties} contextId={contextId} />
    </div>
  );
}
