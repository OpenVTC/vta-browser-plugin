// What the console says about a held notification.
//
// A notification states that a thing exists and where; it is no evidence that
// the member may take part (VTI-NTF-004). So the words here say who said so,
// where the thing is held and whom it concerns, and never that the member is
// invited, eligible or expected. A kind this wallet does not recognise is shown
// as existing and nothing more (VTI-NTF-012).
//
// Free of relative imports so it is tested in plain Node.

/** The kinds this wallet can open. Everything else is held, listed and dismissed. */
const KNOWN_KINDS = new Map(Object.entries({
  election: "Election",
  event: "Event",
  findTime: "A request to find a time",
  schedulingPoll: "Scheduling poll",
  eventFeedback: "Feedback form",
  bookingHost: "Invitation to host a booking page",
  eventSpeaker: "Request to speak",
}));

/**
 * Where a held notification of the events programme is opened (VTI-NTF-064 –
 * 078). Only what the notification itself states is used: its `openWith` and
 * its subject id. A thing a community holds opens in that community's member
 * portal, on the page that reads it; a thing a person's agent holds (an event
 * they host, a request to find a time) opens in this console, which asks the
 * member's own agent. Nothing is opened until the member presses the button,
 * and opening is the portal's or the agent's read, never this pane's.
 *
 * `null`: this wallet does not open this kind (an election has its own flow,
 * and an unknown kind is never opened, VTI-NTF-012).
 */
export type NotificationTarget =
  | { at: "portal"; route: string; words: string }
  | { at: "console"; section: string; words: string };

export function notificationTarget(kind: string, openWith: string, subjectId: string): NotificationTarget | null {
  const id = encodeURIComponent(subjectId);
  const byAgent = openWith.includes("/spec/vta/");
  switch (kind) {
    case "event":
      return byAgent
        ? { at: "console", section: "events", words: "Open in Events" }
        : { at: "portal", route: `#/events/${id}`, words: "Open the event in the community's portal" };
    case "findTime":
      return { at: "console", section: "findtime", words: "Answer it in Find a time" };
    case "schedulingPoll":
      return { at: "portal", route: `#/events/polls/${id}`, words: "Answer the poll in the community's portal" };
    case "eventFeedback":
      return { at: "portal", route: `#/events/feedback/${id}`, words: "Open the form in the community's portal" };
    case "bookingHost":
      return { at: "portal", route: `#/book/${id}`, words: "Open the booking page in the community's portal" };
    case "eventSpeaker":
      return { at: "portal", route: "#/events", words: "Open the community's events in its portal" };
    default:
      return null;
  }
}

/** The member portal's own address from a community's verified DID document:
 *  the first `SignInPortal` service whose endpoint is an `https` URL, exactly
 *  as published. `null` when there is none — then there is nowhere to open. */
export function portalUrlOf(doc: unknown): string | null {
  const services = (doc as { service?: unknown } | null)?.service;
  if (!Array.isArray(services)) return null;
  for (const s of services as { type?: unknown; serviceEndpoint?: unknown }[]) {
    const types = Array.isArray(s?.type) ? s.type : [s?.type];
    if (!types.includes("SignInPortal")) continue;
    const ep = s.serviceEndpoint;
    const text = typeof ep === "string" ? ep : Array.isArray(ep) && typeof ep[0] === "string" ? ep[0] : undefined;
    if (!text) continue;
    try {
      const u = new URL(text);
      if (u.protocol === "https:" && !u.username && !u.password) return text;
    } catch {
      // not a URL — try the next
    }
  }
  return null;
}

/** A portal page's address: the portal's URL with the route as its hash. */
export function portalPageUrl(portalUrl: string, route: string): string {
  const u = new URL(portalUrl);
  u.hash = route.replace(/^#/, "");
  return u.toString();
}

/** The kind as the member reads it, and whether this wallet knows it. */
export function kindWords(kind: string): { label: string; known: boolean } {
  const known = KNOWN_KINDS.get(kind);
  return known ? { label: known, known: true } : { label: "Notification", known: false };
}

function day(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "a time that cannot be read" : new Date(t).toUTCString().replace(/:\d\d GMT$/, " UTC");
}

const STATES = new Map([
  ["registered", "not open yet"],
  ["registration", "tickets are being issued"],
  ["voting", "voting is open"],
  ["closed", "voting has closed"],
  ["tallied", "counted"],
  ["cancelled", "cancelled"],
]);
const SECRECY = new Map([
  ["open", "open ballots"],
  ["sealed", "sealed ballots"],
  ["talliedEncrypted", "ballots counted while encrypted"],
]);

/** An election's state, as the community gives it, in this wallet's words. */
export function stateWords(state: string): string {
  return STATES.get(state) ?? "state unknown";
}

/** How an election's ballots are kept, in this wallet's words. */
export function secrecyWords(secrecy: string): string {
  return SECRECY.get(secrecy) ?? "how its ballots are kept is unknown";
}

/** The period a notification states, in words. For an election, the period is
 *  when voting is open (VTI-NTF-060). */
export function periodWords(validFrom: string | undefined, validUntil: string | undefined): string {
  if (validFrom && validUntil) return `${day(validFrom)} until ${day(validUntil)}`;
  if (validUntil) return `until ${day(validUntil)}`;
  if (validFrom) return `from ${day(validFrom)}`;
  return "no period stated";
}

/** Whether the thing can no longer be acted on, by what the notification itself says. */
export function lapsed(status: string, validUntil: string | undefined, now: number): boolean {
  if (status === "withdrawn") return true;
  if (!validUntil) return false;
  const t = Date.parse(validUntil);
  return !Number.isNaN(t) && t <= now;
}

/** What the member is told about a notification of a kind this wallet does not know. */
export const UNKNOWN_KIND_NOTE =
  "This wallet does not know this kind of notification, so it can only show that it exists. " +
  "It will not open it.";

/** What the member is told before presenting their membership to read an election. */
export function presentWords(community: string, audience: string): string {
  return (
    `${community} shows this election only to members of ${audience}. Reading it shows ${community} ` +
    `your membership credential issued by ${audience} — before you have seen the election. ` +
    `Nothing else is shown, and nothing is shown unless you choose to.`
  );
}
