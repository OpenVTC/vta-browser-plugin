// What one connected calendar does in one context (VTI-CAL-127 – 131): what it
// writes there, overridden per community, the name of the calendar the agent
// makes for it at the provider, and whether busy time read back counts there.
// Used by the wizard (one per context it is set up for) and by a connected
// calendar's "Use in another context".

import { useState } from "react";
import { SHARED_ACCOUNT_NOTICE, type CalendarConnectorWrite } from "@openvtc/pnm-core/calendar";

import { c, t } from "../../theme.js";
import { Button, Note } from "../../ui.js";
import { WRITE_WORDS, communityProblem, type CommunityWrite, type ContextUse } from "../connectors.js";
import { HelpTip } from "./connector-help.js";

const row = { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" as const };
const input = {
  background: c.ground,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  color: "inherit",
  padding: "5px 8px",
  fontSize: t.sm,
};

export const HELP_WRITE =
  "What your agent puts in this context's calendar at the provider. Busy times only (the default) shows when you are busy and nothing else; with titles, anyone who can read that calendar at the provider sees what each event is called. A community can be written differently from the rest of its context.";
export const HELP_CALENDAR_NAME =
  "Your agent makes a calendar of its own for each context — never your own calendar — and names it this. The name is sent to the provider; leave it empty for “VTI — <context>”. Use no name that says who you are or which community it is.";
export const HELP_BUSY_COUNTS =
  "Whether the busy time your agent reads back from your main calendar counts in this context, so its polls and find-a-time skip those times. Only when you are busy is used — never what the event is.";
export const HELP_READ_BUSY =
  "Your agent reads when you are busy in your main calendar at the provider — never what the events are — so polls and find-a-time skip those times in the contexts you choose.";
export const HELP_LABEL = "Your own name for this connection, so you can tell it from your others.";
export const HELP_CONTEXTS =
  "One connection, set up once, can write several of your contexts — each into a calendar of its own, in the same account at the provider. It is set up in one context, its own; you can add or stop the others later.";

/** The default name of a context's calendar, as the agent gives it. */
export function defaultCalendarName(contextId: string): string {
  return `VTI — ${contextId}`;
}

export function WriteSelect({
  value,
  onChange,
  label,
  disabled = false,
}: {
  value: CalendarConnectorWrite;
  onChange: (w: CalendarConnectorWrite) => void;
  label: string;
  disabled?: boolean | undefined;
}) {
  return (
    <select style={input} aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as CalendarConnectorWrite)}>
      {(Object.keys(WRITE_WORDS) as CalendarConnectorWrite[]).map((w) => (
        <option key={w} value={w}>
          writes {WRITE_WORDS[w]}
        </option>
      ))}
    </select>
  );
}

/** The communities written differently from their context. */
export function CommunityOverrides({
  contextId,
  value,
  onChange,
  disabled = false,
}: {
  contextId: string;
  value: readonly CommunityWrite[];
  onChange: (next: CommunityWrite[]) => void;
  disabled?: boolean | undefined;
}) {
  const [did, setDid] = useState("");
  const [write, setWrite] = useState<CalendarConnectorWrite>("busy");
  const problem = communityProblem(did, value.map((v) => v.community));
  return (
    <div style={{ display: "grid", gap: 4, fontSize: t.xs, color: c.muted }}>
      {value.map((v) => (
        <div key={v.community} style={row}>
          <span style={{ wordBreak: "break-all" }}>{v.community}</span>
          <WriteSelect
            label={`What it writes for ${v.community} in ${contextId}`}
            value={v.write}
            disabled={disabled}
            onChange={(w) => onChange(value.map((x) => (x.community === v.community ? { ...x, write: w } : x)))}
          />
          <Button disabled={disabled} onClick={() => onChange(value.filter((x) => x.community !== v.community))}>
            Use the context's choice
          </Button>
        </div>
      ))}
      <div style={row}>
        <input
          style={{ ...input, width: 240 }}
          aria-label={`A community in ${contextId} to write differently`}
          placeholder="community DID (did:…)"
          value={did}
          disabled={disabled}
          onChange={(e) => setDid(e.target.value)}
        />
        <WriteSelect label={`What it writes for that community in ${contextId}`} value={write} disabled={disabled} onChange={setWrite} />
        <Button
          disabled={disabled || problem !== null}
          onClick={() => {
            onChange([...value, { community: did.trim(), write }]);
            setDid("");
          }}
        >
          Write this community differently
        </Button>
        {did !== "" && problem && <span>{problem}</span>}
      </div>
    </div>
  );
}

/** The choices for one context: write, per-community overrides, calendar name, busy counts. */
export function ContextUseFields({
  use,
  onChange,
  countBusy,
  onCountBusy,
  writes = true,
  reads = true,
  disabled = false,
}: {
  use: ContextUse;
  onChange: (next: ContextUse) => void;
  countBusy: boolean;
  onCountBusy: (count: boolean) => void;
  /** False for a connection that only reads busy time. */
  writes?: boolean;
  /** False when busy time is not read back at all. */
  reads?: boolean;
  disabled?: boolean | undefined;
}) {
  const ctx = use.contextId;
  return (
    <div style={{ display: "grid", gap: 6, fontSize: t.sm }}>
      {writes && (
        <>
          <div style={row}>
            <WriteSelect label={`What it writes in ${ctx}`} value={use.write} disabled={disabled} onChange={(write) => onChange({ ...use, write })} />
            <HelpTip topic="What it writes">{HELP_WRITE}</HelpTip>
          </div>
          <CommunityOverrides
            contextId={ctx}
            value={use.communities ?? []}
            disabled={disabled}
            onChange={(communities) => onChange({ ...use, communities })}
          />
          <div style={row}>
          <label style={row}>
            Calendar name
            <input
              style={{ ...input, width: 220 }}
              aria-label={`Calendar name in ${ctx}`}
              placeholder={defaultCalendarName(ctx)}
              value={use.calendarName ?? ""}
              disabled={disabled}
              onChange={(e) => onChange({ ...use, calendarName: e.target.value })}
            />
          </label>
          <HelpTip topic="Calendar name">{HELP_CALENDAR_NAME}</HelpTip>
          </div>
        </>
      )}
      {reads && (
        <div style={row}>
        <label style={row}>
          <input type="checkbox" checked={countBusy} disabled={disabled} onChange={(e) => onCountBusy(e.target.checked)} />
          Busy time counts in {ctx}
        </label>
        <HelpTip topic="Busy time counts here">{HELP_BUSY_COUNTS}</HelpTip>
        </div>
      )}
    </div>
  );
}

/** Before a second context goes into the same account (VTI-CAL-131). */
export function SharedAccountNotice() {
  return (
    <Note tone="warn">
      <span data-testid="shared-account-notice">{SHARED_ACCOUNT_NOTICE}</span>
    </Note>
  );
}
