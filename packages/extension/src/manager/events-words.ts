// What the console says about events the member hosts and invitations people
// sent them, and how it reads a draft before anything is asked of the agent
// (VTI-PEV-001 – 037).
//
// The checks mirror `vta/events/create/0.1`'s own bounds; the agent still
// checks, and its refusal is shown as it answers.
//
// Free of relative imports so it is tested in plain Node.

export const LIFECYCLE_WORDS: Record<string, string> = {
  draft: "draft — only you see it",
  published: "published",
  cancelled: "cancelled",
};

export const ROSTER_WORDS: Record<string, string> = {
  visible: "people going see each other",
  hidden: "only you see who is going",
};

export const REGISTRATION_MODE_WORDS: Record<string, string> = {
  open: "anyone invited may register",
  approval: "you approve each registration",
  closed: "registration is closed",
};

/** An invitation the member holds, by its state. */
export function invitedStateWords(state: string): string {
  switch (state) {
    case "inForce":
      return "open";
    case "withdrawn":
      return "withdrawn by the host";
    case "lapsed":
      return "over";
    default:
      return state;
  }
}

/** What the member's answer does, said before it is sent. */
export function answerWords(answer: "going" | "maybe" | "withdraw"): string {
  switch (answer) {
    case "going":
      return "Your agent tells the host you are going, as the identity they invited.";
    case "maybe":
      return "Your agent tells the host you might come, as the identity they invited.";
    case "withdraw":
      return "Your agent withdraws your registration with the host. You can answer again while the invitation stands.";
  }
}

/** The event's time as the agent will hold it: a local start with seconds, its
 *  zone and a JSCalendar duration — or what is wrong with the input. */
export function whenOf(
  start: string,
  minutes: number,
  timeZone: string,
): { ok: true; when: { start: string; timeZone: string; duration: string } } | { ok: false; error: string } {
  const s = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(start) ? `${start}:00` : /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(start) ? start : null;
  if (!s) return { ok: false, error: "Give the event a start." };
  if (!Number.isInteger(minutes) || minutes < 1) return { ok: false, error: "Give the event a length in whole minutes." };
  const zone = timeZone.trim();
  if (!/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){0,2}$/.test(zone)) return { ok: false, error: "The zone is not a time zone name." };
  const d = Math.floor(minutes / 1440);
  const h = Math.floor((minutes % 1440) / 60);
  const m = minutes % 60;
  const time = `${h ? `${h}H` : ""}${m ? `${m}M` : ""}`;
  return { ok: true, when: { start: s, timeZone: zone, duration: `P${d ? `${d}D` : ""}${time ? `T${time}` : ""}` } };
}

/** A local event time in words: `2027-03-01 18:00 (Europe/London), PT2H`. */
export function whenWords(when: { start: string; timeZone: string; duration: string }): string {
  return `${when.start.slice(0, 16).replace("T", " ")} (${when.timeZone}), ${when.duration}`;
}

/** An event's title: 1 to 200 characters. */
export function eventTitleProblem(title: string): string | null {
  const t = title.trim();
  if (t.length === 0) return "Give the event a title.";
  if (t.length > 200) return "A title is at most 200 characters.";
  return null;
}

/** A capacity the member typed: empty means none; else a whole number from 1. */
export function capacityOf(text: string): { ok: true; capacity?: number } | { ok: false; error: string } {
  const t = text.trim();
  if (t === "") return { ok: true };
  if (!/^\d+$/.test(t) || Number(t) < 1) return { ok: false, error: "Capacity is a whole number of places, at least 1." };
  return { ok: true, capacity: Number(t) };
}

/** Contacts to invite, by DID: each once, never the host. */
export function inviteesOf(text: string, host: string): { ok: true; invitees: string[] } | { ok: false; error: string } {
  const dids = text
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter((x) => x.length > 0);
  if (dids.length === 0) return { ok: false, error: "Name at least one contact by their DID." };
  const out: string[] = [];
  for (const d of dids) {
    if (!d.startsWith("did:")) return { ok: false, error: `“${d}” is not a DID.` };
    if (d === host) return { ok: false, error: "You cannot invite the identity you host as." };
    if (out.includes(d)) return { ok: false, error: `${d} is named twice.` };
    out.push(d);
  }
  return { ok: true, invitees: out };
}

/** Which acts an event's state allows: publish a draft; cancel a published
 *  event; delete a draft or a cancelled one; invite only once published. */
export function hostedActs(status: string): { publish: boolean; cancel: boolean; remove: boolean; invite: boolean } {
  return {
    publish: status === "draft",
    cancel: status === "published",
    remove: status === "draft" || status === "cancelled",
    invite: status === "published",
  };
}
