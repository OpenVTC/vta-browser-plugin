// What the console says about the member's calendar, and how it reads what the
// member types before anything is asked of the agent.
//
// The calendar is the agent's answer (`vta/calendar/list/0.4`), shown as given:
// a `notified` entry has no title (VTI-CAL-020), an action item is shown at its
// due instant, and nothing the agent did not answer is filled in. The checks
// here mirror the task schemas' own bounds so a mistake is said before it is
// sent — the agent still checks, and its refusal is shown as it answers.
//
// Free of relative imports so it is tested in plain Node.

/** The kinds of calendar entry, as the member reads them. */
export const ENTRY_KIND_WORDS: Record<string, string> = {
  communityEvent: "Event",
  personEvent: "Invitation from a person",
  hosting: "You host",
  notified: "Told of",
  actionItem: "Action item",
  session: "Session on your agenda",
};

/** The words for an entry's kind; an unknown one by its own name. */
export function entryKindWords(kind: string): string {
  return ENTRY_KIND_WORDS[kind] ?? kind;
}

/** A registration's status as the member reads it. */
export function registrationWords(status: string | undefined): string | undefined {
  if (status === undefined) return undefined;
  const words: Record<string, string> = {
    going: "going",
    maybe: "maybe",
    pending: "waiting for the hosts",
    waitlisted: "on the waiting list",
    declined: "declined",
    withdrawn: "withdrawn",
    removed: "removed by the hosts",
  };
  return words[status] ?? status;
}

/** The UTC day an instant falls on, `YYYY-MM-DD` — the key entries are grouped by. */
export function dayKey(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toISOString().slice(0, 10);
}

/** Entries grouped by the day each starts on, days in order, each day's
 *  entries in the order the agent answered them (earliest start first). */
export function groupByDay<T extends { period: { startsAt: string } }>(entries: readonly T[]): { day: string; entries: T[] }[] {
  const days = new Map<string, T[]>();
  for (const e of entries) {
    const k = dayKey(e.period.startsAt);
    const list = days.get(k);
    if (list) list.push(e);
    else days.set(k, [e]);
  }
  return [...days.keys()].sort().map((day) => ({ day, entries: days.get(day) ?? [] }));
}

function hhmm(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toISOString().slice(11, 16);
}

/** An entry's time, in UTC: one instant for an action item (it starts and
 *  ends when it is due), else `start – end`, the end's day named only when it
 *  differs. */
export function timeWords(period: { startsAt: string; endsAt: string }): string {
  if (period.startsAt === period.endsAt) return `${hhmm(period.startsAt)} UTC`;
  const sameDay = dayKey(period.startsAt) === dayKey(period.endsAt);
  return sameDay
    ? `${hhmm(period.startsAt)}–${hhmm(period.endsAt)} UTC`
    : `${hhmm(period.startsAt)} UTC – ${dayKey(period.endsAt)} ${hhmm(period.endsAt)} UTC`;
}

/** Minutes before a start, in words: `10 min`, `2 h`, `1 day`, `1 h 30 min`. */
export function minutesWords(m: number): string {
  if (m % 1440 === 0) return `${m / 1440} day${m === 1440 ? "" : "s"}`;
  if (m >= 60) {
    const h = Math.floor(m / 60);
    const rest = m % 60;
    return rest === 0 ? `${h} h` : `${h} h ${rest} min`;
  }
  return `${m} min`;
}

/** An entry's reminders, and where they came from (VTI-CAL-041). */
export function remindersWords(reminders: readonly number[] | undefined, source: string | undefined): string {
  if (source === "none" || !reminders || reminders.length === 0) return "no reminders";
  const from: Record<string, string> = {
    alert: "your own",
    event: "suggested by the hosts",
    default: "your defaults",
  };
  const list = reminders.map(minutesWords).join(", ");
  return `${list} before (${from[source ?? ""] ?? "as set"})`;
}

/** The bounds `VtaCalendarReminderList` sets: up to four distinct whole
 *  minutes, each 1 to 40320 (four weeks). */
export const REMINDER_MAX_MINUTES = 40320;

/**
 * Read a reminder list the member typed — `10, 60, 1440` — into minutes, or
 * say what is wrong with it. An empty string is an empty list (no reminders).
 */
export function parseReminders(text: string): { ok: true; minutes: number[] } | { ok: false; error: string } {
  const parts = text
    .split(/[,\s]+/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length > 4) return { ok: false, error: "At most four reminders." };
  const minutes: number[] = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return { ok: false, error: `“${p}” is not a whole number of minutes.` };
    const m = Number(p);
    if (m < 1 || m > REMINDER_MAX_MINUTES) return { ok: false, error: `A reminder is 1 to ${REMINDER_MAX_MINUTES} minutes before the start.` };
    if (minutes.includes(m)) return { ok: false, error: `${m} is given twice.` };
    minutes.push(m);
  }
  return { ok: true, minutes };
}

/** `HH:MM`, 24-hour, as `VtaCalendarClock` requires. */
export function isClock(text: string): boolean {
  return /^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(text);
}

/** What a feed carries, in words (VTI-CAL-053). */
export const FEED_DETAIL_WORDS: Record<string, string> = {
  busy: "only that the time is taken",
  titles: "titles and times",
  titlesAndPlaces: "titles, times and the place summary (never access details)",
};

/** A feed's expiry must be in the future and at most a year away (VTI-CAL-052).
 *  `days` is what the member chose; the instant is whole seconds, UTC. */
export function feedExpiry(days: number, now: number): { ok: true; expiresAt: string } | { ok: false; error: string } {
  if (!Number.isInteger(days) || days < 1 || days > 365) return { ok: false, error: "A feed lasts 1 to 365 days." };
  const at = new Date(now + days * 86_400_000);
  at.setUTCMilliseconds(0);
  return { ok: true, expiresAt: at.toISOString().replace(/\.000Z$/, "Z") };
}

/**
 * One-click "add to calendar" links for a feed, built from its address — which
 * is the credential (VTI-CAL-051): anyone holding it reads the feed. Built only
 * from the address `feeds/create` answered, while it is on screen, and never
 * stored or logged.
 *
 * - `webcal`: the `https` address with the scheme swapped — Apple Calendar and
 *   any client that subscribes to `webcal:`; also what a phone's QR code holds.
 * - `google`: Google Calendar's subscribe link, `cid` = the webcal address.
 * - `outlook` / `office365`: Outlook.com and Microsoft 365's add-from-web,
 *   with the `https` address and the feed's name.
 *
 * `null` when the address is not an `https` URL — then nothing is offered.
 */
export interface FeedLinks {
  https: string;
  webcal: string;
  google: string;
  outlook: string;
  office365: string;
}

export function feedLinks(address: string, label: string): FeedLinks | null {
  let u: URL;
  try {
    u = new URL(address);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password) return null;
  const https = u.toString();
  const webcal = `webcal://${https.slice("https://".length)}`;
  const q = (base: string) => `${base}?url=${encodeURIComponent(https)}&name=${encodeURIComponent(label)}`;
  return {
    https,
    webcal,
    google: `https://calendar.google.com/calendar/render?cid=${encodeURIComponent(webcal)}`,
    outlook: q("https://outlook.live.com/calendar/0/addfromweb"),
    office365: q("https://outlook.office.com/calendar/0/addfromweb"),
  };
}

/** What the member is told beside a feed's address. */
export const FEED_SECRET_WARNING =
  "This address is the key to the feed: anyone who has it can read your calendar as the feed shows it. " +
  "It is shown once and never again — your agent keeps no copy you can read back. If it leaks, revoke the feed.";

/** How soon a subscribed calendar sees a change — each provider refreshes on its own schedule. */
export const FEED_REFRESH_NOTE =
  "Calendar applications read the feed on their own schedule: Google can take up to a day to show a change; " +
  "Apple Calendar can be set to refresh every five minutes.";

/** A feed's label: 1 to 100 characters of plain text. */
export function feedLabelProblem(label: string): string | null {
  const t = label.trim();
  if (t.length === 0) return "Give the feed a name, such as “Phone calendar”.";
  if (t.length > 100) return "A feed's name is at most 100 characters.";
  return null;
}

/** A booking page to share busy times with names its holder's DID and the
 *  page's identifier there (VTI-CAL-060). */
export function busyTargetProblem(holder: string, pageId: string): string | null {
  if (!holder.trim().startsWith("did:")) return "Name the community holding the page by its DID.";
  if (pageId.trim().length === 0) return "Give the booking page's identifier at that community.";
  return null;
}

/** What one community's read said (`vta/calendar/sync/0.1`). */
export function syncStatusWords(status: string, code?: string): string {
  switch (status) {
    case "read":
      return "read";
    case "notSyncing":
      return "not read — calendar sync is off in this context";
    case "unavailable":
      return "could not be reached; your agent will try again";
    case "refused":
      return code ? `refused (${code})` : "refused";
    default:
      return status;
  }
}
