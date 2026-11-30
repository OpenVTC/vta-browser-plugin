// What the console says about finding a time, and how it reads a request the
// member is drafting before anything is asked of the agent (VTI-PEV-050 – 063).
//
// The checks mirror `vta/findtime/create/0.1`'s own bounds — 2 to 30 times, 1 to
// 64 invitees, a title of 1 to 200 characters — so a mistake is said before it
// is sent; the agent still checks, and its refusal is shown as it answers.
//
// Free of relative imports so it is tested in plain Node.

export const MIN_SLOTS = 2;
export const MAX_SLOTS = 30;
export const MAX_INVITEES = 64;

export type Choice = "yes" | "ifNeedBe" | "no";
export type Voters = "visible" | "hostsOnly" | "hidden";

export const CHOICE_WORDS: Record<Choice, string> = {
  yes: "Yes",
  ifNeedBe: "If need be",
  no: "No",
};

/** Who sees each invitee's answers, fixed when the request is made. */
export const VOTERS_WORDS: Record<Voters, string> = {
  visible: "Everyone invited sees each other's answers, by display name only",
  hostsOnly: "Only you see each invitee's answers; they see counts",
  hidden: "Everyone sees counts only",
};

/** Who gave the answers an invitee holds. */
export function answeredByWords(by: string | undefined): string {
  switch (by) {
    case "invitee":
      return "you answered";
    case "agent":
      return "your agent answered from your calendar";
    case "none":
    case undefined:
      return "not answered yet";
    default:
      return by;
  }
}

/** A proposed time as the member types it: a local date-time, a length and a zone. */
export interface SlotInput {
  start: string; // `YYYY-MM-DDTHH:MM` from a datetime-local input
  minutes: number;
  timeZone: string;
}

/** A local date-time with seconds, as `LocalDateTime` requires. */
export function localDateTime(input: string): string | null {
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(input)) return `${input}:00`;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(input)) return input;
  return null;
}

/** Minutes as an ISO 8601 / JSCalendar duration: `PT1H30M`, `P1D`. */
export function durationOf(minutes: number): string | null {
  if (!Number.isInteger(minutes) || minutes < 1) return null;
  const d = Math.floor(minutes / 1440);
  const h = Math.floor((minutes % 1440) / 60);
  const m = minutes % 60;
  const time = `${h ? `${h}H` : ""}${m ? `${m}M` : ""}`;
  return `P${d ? `${d}D` : ""}${time ? `T${time}` : ""}`;
}

/** The slots of a request, numbered `t1`, `t2`, … — ids matching
 *  `^[a-z0-9][a-z0-9-]{0,31}$` — or what is wrong with them. */
export function buildSlots(
  inputs: readonly SlotInput[],
): { ok: true; slots: { slotId: string; when: { start: string; timeZone: string; duration: string } }[] } | { ok: false; error: string } {
  if (inputs.length < MIN_SLOTS) return { ok: false, error: `Propose at least ${MIN_SLOTS} times.` };
  if (inputs.length > MAX_SLOTS) return { ok: false, error: `Propose at most ${MAX_SLOTS} times.` };
  const seen = new Set<string>();
  const slots = [];
  for (const [i, s] of inputs.entries()) {
    const start = localDateTime(s.start);
    if (!start) return { ok: false, error: `Time ${i + 1} has no start.` };
    const duration = durationOf(s.minutes);
    if (!duration) return { ok: false, error: `Time ${i + 1} needs a length in whole minutes.` };
    const zone = s.timeZone.trim();
    if (!/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){0,2}$/.test(zone)) return { ok: false, error: `Time ${i + 1}'s zone is not a time zone name.` };
    const key = `${start}\n${duration}\n${zone}`;
    if (seen.has(key)) return { ok: false, error: `Time ${i + 1} repeats an earlier one.` };
    seen.add(key);
    slots.push({ slotId: `t${i + 1}`, when: { start, timeZone: zone, duration } });
  }
  return { ok: true, slots };
}

/** The invitees the member typed — DIDs separated by spaces, commas or lines —
 *  each named once, never the host, 1 to 64 of them. */
export function parseInvitees(text: string, host: string): { ok: true; invitees: string[] } | { ok: false; error: string } {
  const dids = text
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter((x) => x.length > 0);
  if (dids.length === 0) return { ok: false, error: "Name at least one contact by their DID." };
  if (dids.length > MAX_INVITEES) return { ok: false, error: `At most ${MAX_INVITEES} invitees.` };
  const out: string[] = [];
  for (const d of dids) {
    if (!d.startsWith("did:")) return { ok: false, error: `“${d}” is not a DID.` };
    if (d === host.trim()) return { ok: false, error: "You cannot invite the identity you host as." };
    if (out.includes(d)) return { ok: false, error: `${d} is named twice.` };
    out.push(d);
  }
  return { ok: true, invitees: out };
}

/** A request's title: 1 to 200 characters of plain text. */
export function titleProblem(title: string): string | null {
  const t = title.trim();
  if (t.length === 0) return "Give the request a title.";
  if (t.length > 200) return "A title is at most 200 characters.";
  return null;
}

/** The slot most invitees can make: most `yes`, then most `yes` + `ifNeedBe`,
 *  then the earliest proposed. `undefined` when nobody answered. */
export function bestSlot(tallies: readonly { slotId: string; yes: number; ifNeedBe: number; no: number }[] | undefined, order: readonly string[]): string | undefined {
  if (!tallies || tallies.every((t) => t.yes + t.ifNeedBe + t.no === 0)) return undefined;
  const rank = (id: string) => order.indexOf(id);
  return [...tallies].sort((a, b) => b.yes - a.yes || b.yes + b.ifNeedBe - (a.yes + a.ifNeedBe) || rank(a.slotId) - rank(b.slotId))[0]?.slotId;
}

/** A slot's local time in words: `2027-03-01 10:00 (Europe/London), 1 h`. */
export function slotWords(when: { start: string; timeZone: string; duration: string }): string {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$/.exec(when.duration);
  let length = when.duration;
  if (m) {
    const parts = [m[1] ? `${m[1]} d` : "", m[2] ? `${m[2]} h` : "", m[3] ? `${m[3]} min` : ""].filter(Boolean);
    if (parts.length) length = parts.join(" ");
  }
  return `${when.start.slice(0, 16).replace("T", " ")} (${when.timeZone}), ${length}`;
}
