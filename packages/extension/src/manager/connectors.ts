// Connected calendars: the words, the checks, and the two connect flows
// (VTI-CAL-100 – 118).
//
// The connection lives in the member's agent. The console only starts it:
//  - Google / Microsoft: `create` (or `update` with `reauthorize`) answers an
//    authorization URL and a `state`; the console opens it, reads the `code`
//    (or the provider's error) from the redirect only when it carries that
//    `state`, relays it to `authorize/complete`, and drops it. The agent
//    redeems the code with a PKCE verifier only it holds, so a code that leaks
//    is useless (VTI-CAL-101, 102). Two ways to open it ({@link signInWays}):
//    a loopback redirect captured from the tab the console opened (an
//    installed-app client, such as OpenVTC's built-in Google client, which has
//    no confidential secret), or `chrome.identity.launchWebAuthFlow` with the
//    extension's own `chromiumapp.org` redirect (an operator's Web client).
//    The console tries them in order, moving on only when the agent has no
//    client for that redirect.
//  - CalDAV: the app-specific password is sealed in this page to a fresh,
//    single-use wrapping key from the agent (`keys/import-wrapping-key`) and
//    sent only sealed (VTI-CAL-106). The password lives in the form's state
//    until it is sealed, and nowhere else.
//
// The flows take their dependencies as arguments so they can be tested with a
// stand-in for the agent and for `launchWebAuthFlow`.

import {
  calendarConnectorsAuthorizeComplete,
  calendarConnectorsCreate,
  calendarConnectorsShow,
  calendarConnectorsUpdate,
  keysImportWrappingKey,
  readProviderRedirect,
  type CalendarAgent,
  type CalendarConnector,
  type CalendarConnectorAuthorization,
  type CalendarConnectorBusy,
  type CalendarConnectorContextCalendar,
  type CalendarConnectorCoverage,
  type CalendarConnectorDeviceAuthorization,
  type CalendarConnectorProvider,
  type CalendarConnectorWrite,
  type CalendarProviderOffer,
  providerReason,
} from "@openvtc/pnm-core/calendar";
import { sealCalendarCredential, sealCalendarIcsAddress } from "@openvtc/pnm-core/provision";
import type { TrustTaskSender } from "@openvtc/pnm-core";

export const PROVIDER_WORDS: Record<CalendarConnectorProvider, string> = {
  google: "Google Calendar",
  microsoft: "Microsoft 365 / Outlook",
  caldav: "CalDAV (iCloud, Fastmail, Nextcloud…)",
  icsBusy: "Busy time from a private iCal address",
};

export const STATE_WORDS: Record<CalendarConnector["state"], string> = {
  authorizing: "waiting for you to grant access",
  awaitingUser: "waiting for you to enter the code",
  active: "connected",
  failing: "retrying",
  reauthorizationRequired: "needs you to connect again",
  removing: "being removed",
};

export const WRITE_WORDS: Record<CalendarConnectorWrite, string> = {
  off: "nothing",
  busy: "busy times only",
  titles: "titles and times",
};

const FAULT_WORDS: Record<string, string> = {
  providerRefused: "the provider refused a request",
  providerUnreachable: "the provider could not be reached",
  rateLimited: "the provider asked the agent to slow down",
  grantRevoked: "access was revoked or expired at the provider",
  calendarMissing: "the agent's calendar was deleted at the provider (it will be made again)",
  credentialRejected: "the provider refused the app-specific password",
  authorizationDenied: "the sign-in was refused (your organisation may not allow signing in with a code)",
  authorizationExpired: "the code expired before it was entered",
  addressRejected: "the iCal address did not answer with a calendar",
};

/** The last failure as words — a class only; the provider's own message,
 *  which can carry an account name, is never answered (VTI-CAL-106). */
export function faultWords(code: string): string {
  return FAULT_WORDS[code] ?? code;
}

/** Whether the connector needs the member to grant access again. */
export function needsReconnect(c: Pick<CalendarConnector, "state" | "provider">): boolean {
  return c.state === "reauthorizationRequired" || (c.state === "authorizing" && isOAuth(c.provider));
}

/** Google and Microsoft are granted at the provider; CalDAV and an iCal
 *  address are given to the agent sealed. */
export function isOAuth(p: CalendarConnectorProvider): p is "google" | "microsoft" {
  return p === "google" || p === "microsoft";
}

export function labelProblem(label: string): string | null {
  const l = label.trim();
  if (l === "") return "Give the connection a name.";
  if (l.length > 120) return "At most 120 characters.";
  return null;
}

/** A CalDAV server address the agent will accept: an https URL. */
export function caldavProblem(endpoint: string, username: string, password: string): string | null {
  let url: URL;
  try {
    url = new URL(endpoint.trim());
  } catch {
    return "The server address is not a URL.";
  }
  if (url.protocol !== "https:") return "The server address must start with https://.";
  if (username.trim() === "") return "Give the account's user name.";
  if (password === "") return "Give the app-specific password.";
  return null;
}

/** The provider calendars to read busy time from, one identifier per line.
 *  Empty means the primary calendar only. At most 20. */
export function parseBusyCalendars(text: string): { ok: true; calendars: string[] } | { ok: false; error: string } {
  const calendars = text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
  if (calendars.length > 20) return { ok: false, error: "At most 20 calendars." };
  if (new Set(calendars).size !== calendars.length) return { ok: false, error: "A calendar is named twice." };
  return { ok: true, calendars };
}

/** Context identifiers typed comma- or space-separated, without repeats. */
export function splitContexts(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter((s) => s !== ""))];
}

/** The busy-reading choice as the task takes it — only the members given. */
export function busyChoice(enabled: boolean, calendars: string[], contextIds: string[]): CalendarConnectorBusy {
  return {
    enabled,
    ...(enabled && calendars.length > 0 ? { calendars: calendars as CalendarConnectorBusy["calendars"] } : {}),
    ...(enabled && contextIds.length > 0 ? { contextIds: contextIds as CalendarConnectorBusy["contextIds"] } : {}),
  } as CalendarConnectorBusy;
}

// ------------------------------------------------------------------ flows

/** Opens the provider's address and resolves with the URL it redirected to
 *  (`chrome.identity.launchWebAuthFlow`, interactive). */
export type LaunchWebAuthFlow = (url: string) => Promise<string>;

/** The `chrome.identity` the console uses, or null where the API is absent.
 *  `path` names the flow: calendars and payment accounts each return to one. */
export function chromeIdentity(path: "connectors" | "payments" = "connectors"): { redirectUri: string; launch: LaunchWebAuthFlow } | null {
  const identity = (globalThis as { chrome?: { identity?: typeof chrome.identity } }).chrome?.identity;
  if (!identity?.launchWebAuthFlow || !identity.getRedirectURL) return null;
  return {
    redirectUri: identity.getRedirectURL(path),
    launch: async (url) => {
      const to = await identity.launchWebAuthFlow({ url, interactive: true });
      if (!to) throw new Error("The sign-in window closed without an answer.");
      return to;
    },
  };
}

/** One way to sign in: the redirect address the agent is told, and how the
 *  console opens the provider's page and learns where it redirected to. */
export interface SignInWay {
  redirectUri: string;
  launch: LaunchWebAuthFlow;
}

/** The part of `chrome.tabs` the loopback capture needs (a test stands it in). */
export interface TabsLike {
  create(props: { url: string; active?: boolean }): Promise<{ id?: number }>;
  remove(tabId: number): Promise<void>;
  onUpdated: {
    addListener(f: (tabId: number, change: { url?: string }, tab: { url?: string }) => void): void;
    removeListener(f: (tabId: number, change: { url?: string }, tab: { url?: string }) => void): void;
  };
  onRemoved: {
    addListener(f: (tabId: number) => void): void;
    removeListener(f: (tabId: number) => void): void;
  };
}

/** How long a sign-in tab may stay open — the agent's `state` lasts 10 minutes (VTI-CAL-101). */
export const SIGN_IN_TIMEOUT_MS = 10 * 60 * 1000;

/** The loopback redirect's path. The agent admits a loopback redirect only when it
 *  equals one its operator configured, but for the port (RFC 8252 §7.3), so the
 *  path is fixed — the same `/callback` pnm uses and the agent's docs configure. */
export const LOOPBACK_PATH = "/callback";

/**
 * Sign in by loopback capture, for a provider's installed-app ("Desktop")
 * client — the kind OpenVTC can ship built in, because it has no confidential
 * secret and the agent redeems the code with PKCE (RFC 8252 §7.3, §8.5).
 *
 * The redirect is `http://127.0.0.1:<random port>/callback`. Nothing listens
 * there: the provider sends the browser to it, the page never loads, and the
 * console reads `code` and `state` from that one tab's address — only the tab
 * it opened, only an address starting with exactly this flow's redirect
 * (port included). What binds the code to this flow is that tab and the
 * `state` check in {@link grantAccess}, not the path. It then closes the tab.
 * A tab closed by the member, or still open after {@link SIGN_IN_TIMEOUT_MS},
 * ends the attempt. The address is never kept or logged: it is in this
 * function's locals until it is returned.
 */
export function loopbackCapture(
  tabs: TabsLike,
  opts: { timeoutMs?: number; port?: number } = {},
): SignInWay {
  const port = opts.port ?? 49152 + (globalThis.crypto.getRandomValues(new Uint16Array(1))[0]! % 16383);
  const redirectUri = `http://127.0.0.1:${port}${LOOPBACK_PATH}`;
  const timeoutMs = opts.timeoutMs ?? SIGN_IN_TIMEOUT_MS;
  return {
    redirectUri,
    launch: async (url) => {
      const tab = await tabs.create({ url, active: true });
      const tabId = tab.id;
      if (tabId === undefined) throw new Error("The sign-in tab could not be opened.");
      return new Promise<string>((resolve, reject) => {
        let done = false;
        const finish = (f: () => void, closeTab: boolean) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          tabs.onUpdated.removeListener(onUpdated);
          tabs.onRemoved.removeListener(onRemoved);
          if (closeTab) void tabs.remove(tabId).catch(() => undefined);
          f();
        };
        const isOurs = (to: string | undefined): to is string =>
          typeof to === "string" && (to === redirectUri || to.startsWith(`${redirectUri}?`) || to.startsWith(`${redirectUri}#`));
        const onUpdated = (id: number, change: { url?: string }, t: { url?: string }) => {
          if (id !== tabId) return;
          const to = change.url ?? t.url;
          if (isOurs(to)) finish(() => resolve(to), true);
        };
        const onRemoved = (id: number) => {
          if (id === tabId) finish(() => reject(new Error("The sign-in tab was closed before access was granted.")), false);
        };
        const timer = setTimeout(
          () => finish(() => reject(new Error("The sign-in took longer than 10 minutes; start again.")), true),
          timeoutMs,
        );
        tabs.onUpdated.addListener(onUpdated);
        tabs.onRemoved.addListener(onRemoved);
      });
    },
  };
}

/** The loopback capture over `chrome.tabs`, or null where the API is absent. */
export function chromeLoopback(): SignInWay | null {
  const tabs = (globalThis as { chrome?: { tabs?: TabsLike } }).chrome?.tabs;
  if (!tabs?.create || !tabs.onUpdated) return null;
  return loopbackCapture(tabs);
}

/**
 * The ways to sign in to a provider, in the order to try them. Google's
 * built-in client is an installed-app client, so the loopback capture comes
 * first, then the extension's own redirect for an operator's Web client.
 * Microsoft's app takes both; the browser's sign-in window comes first.
 */
export function signInWays(provider: "google" | "microsoft"): SignInWay[] {
  const loopback = chromeLoopback();
  const window = chromeIdentity();
  const order = provider === "google" ? [loopback, window] : [window, loopback];
  return order.filter((w): w is SignInWay => w !== null);
}

/** Whether a refusal says the agent has no client for that redirect, so the
 *  next way to sign in is worth trying. Nothing was created when it says so. */
export function redirectNotAdmitted(err: unknown): boolean {
  const details = (err as { details?: { code?: unknown } } | null)?.details;
  const code = typeof details?.code === "string" ? details.code : "";
  const local = code.slice(code.lastIndexOf(":") + 1);
  return local === "redirectInvalid" || local === "providerUnavailable";
}

/** Grant access for one authorization: open it, read the redirect for its
 *  `state`, relay the code (or the provider's error) to the agent. The code
 *  is never kept — it is in this function's locals until relayed. */
export async function grantAccess(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  authorization: CalendarConnectorAuthorization,
  launch: LaunchWebAuthFlow,
): Promise<CalendarConnector> {
  const redirectedTo = await launch(authorization.url);
  const answer = readProviderRedirect(redirectedTo, authorization.state);
  await calendarConnectorsAuthorizeComplete(sender, agent, connectorId, authorization.state, answer);
  // `authorize/complete` has one version and answers the connector in 0.1's
  // shape; read it back at 0.2, which this console speaks.
  return calendarConnectorsShow(sender, agent, connectorId);
}

/** How a connector serves one more context, beside its own (VTI-CAL-127):
 *  what it writes there and what its calendar at the provider is called. */
export interface ContextUse {
  contextId: string;
  write: CalendarConnectorWrite;
  /** Absent: the agent names it `VTI — <context>`. */
  calendarName?: string;
  /** Communities in the context written differently from `write`. */
  communities?: CommunityWrite[];
}

/** One community written differently from its context's `write`. */
export interface CommunityWrite {
  community: string;
  write: CalendarConnectorWrite;
}

/** Why a community override cannot be sent, or null. */
export function communityProblem(community: string, taken: readonly string[] = []): string | null {
  const d = community.trim();
  if (!d.startsWith("did:")) return "A community is named by its DID (did:…).";
  if (taken.includes(d)) return "That community already has its own choice here.";
  return null;
}

export interface NewConnector {
  /** The connector's own context — the first it writes. */
  contextId: string;
  label: string;
  write: CalendarConnectorWrite;
  /** The own context's calendar name; absent: the agent's default. */
  calendarName?: string;
  /** Communities in the own context written differently from `write`. */
  communities?: CommunityWrite[];
  /** Other contexts it writes, each into a calendar of its own, in the same account. */
  also?: ContextUse[];
  busy: CalendarConnectorBusy;
}

/** The coverage a new connector is created with: its own context first, then
 *  each other context it serves. */
export function coverageOf(
  spec: Pick<NewConnector, "contextId" | "write" | "calendarName" | "communities" | "also">,
): CalendarConnectorCoverage[] {
  const own: ContextUse = {
    contextId: spec.contextId,
    write: spec.write,
    ...(spec.calendarName ? { calendarName: spec.calendarName } : {}),
    ...(spec.communities ? { communities: spec.communities } : {}),
  };
  return [own, ...(spec.also ?? []).filter((u) => u.contextId !== spec.contextId)].map(coverageEntry);
}

function coverageEntry(u: ContextUse): CalendarConnectorCoverage {
  const communities = (u.communities ?? []).map((cw) => ({ community: cw.community.trim(), write: cw.write })).filter((cw) => cw.community !== "");
  return {
    contextId: u.contextId,
    write: u.write,
    ...(communities.length > 0 ? { communities } : {}),
    ...(u.calendarName && u.calendarName.trim() !== "" ? { calendarName: u.calendarName.trim() } : {}),
  } as CalendarConnectorCoverage;
}

type CoverageList = [CalendarConnectorCoverage, ...CalendarConnectorCoverage[]];

/** Serve one more context: add it to the coverage (the agent checks standing
 *  in it and makes its calendar before writing, VTI-CAL-128) and, when its
 *  busy time should count there, to the busy contexts. */
export async function addContextUse(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  k: CalendarConnector,
  use: ContextUse,
  countBusy: boolean,
): Promise<CalendarConnector> {
  if (k.coverage.some((c) => c.contextId === use.contextId)) throw new Error(`It already writes ${use.contextId}.`);
  const coverage = [...k.coverage, ...coverageOf(use)] as CoverageList;
  const change: Parameters<typeof calendarConnectorsUpdate>[3] = { coverage };
  if (countBusy && k.busy.enabled) change.busy = withBusyContext(k, use.contextId, true);
  const done = await calendarConnectorsUpdate(sender, agent, k.connectorId, change);
  return done.connector;
}

/** Stop serving a context: drop it from the coverage and the busy contexts.
 *  The agent stops writing it at once and deletes its calendar and entries
 *  (VTI-CAL-129). The connector's own context cannot be dropped — remove the
 *  connector instead. */
export async function stopContextUse(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  k: CalendarConnector,
  contextId: string,
): Promise<CalendarConnector> {
  if (contextId === k.contextId) throw new Error("This is the connection's own context: remove the connection instead.");
  const coverage = k.coverage.filter((c) => c.contextId !== contextId);
  if (coverage.length === 0) throw new Error("A connection writes at least its own context.");
  const change: Parameters<typeof calendarConnectorsUpdate>[3] = { coverage: coverage as CoverageList };
  if (k.busy.enabled && (k.busy.contextIds ?? []).includes(contextId)) change.busy = withBusyContext(k, contextId, false);
  const done = await calendarConnectorsUpdate(sender, agent, k.connectorId, change);
  return done.connector;
}

/** Change what a connector writes in one context, or its calendar's name. */
export async function changeContextUse(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  k: CalendarConnector,
  contextId: string,
  change: { write?: CalendarConnectorWrite; calendarName?: string; communities?: CommunityWrite[] },
): Promise<CalendarConnector> {
  const coverage = k.coverage.map((c) => {
    if (c.contextId !== contextId) return c;
    const name = change.calendarName?.trim();
    const next = { ...c, ...(change.write ? { write: change.write } : {}), ...(name ? { calendarName: name } : {}) };
    if (change.communities) {
      const { communities: _drop, ...rest } = next;
      return change.communities.length > 0 ? coverageEntry({ ...rest, communities: change.communities }) : rest;
    }
    return next;
  }) as CoverageList;
  const done = await calendarConnectorsUpdate(sender, agent, k.connectorId, { coverage });
  return done.connector;
}

/** The contexts busy time counts in: absent means the connector's own only (VTI-CAL-113). */
export function busyContextsOf(k: Pick<CalendarConnector, "contextId" | "busy">): string[] {
  return k.busy.contextIds && k.busy.contextIds.length > 0 ? [...k.busy.contextIds] : [k.contextId];
}

/** The busy choice with `contextId` counted, or not. */
export function withBusyContext(k: Pick<CalendarConnector, "contextId" | "busy">, contextId: string, count: boolean): CalendarConnectorBusy {
  const now = busyContextsOf(k);
  const next = count ? [...new Set([...now, contextId])] : now.filter((c) => c !== contextId);
  return busyChoice(next.length > 0, k.busy.calendars ? [...k.busy.calendars] : [], next);
}

/** Count busy time in `contextId`, or stop. */
export async function setBusyCounts(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  k: CalendarConnector,
  contextId: string,
  count: boolean,
): Promise<CalendarConnector> {
  const done = await calendarConnectorsUpdate(sender, agent, k.connectorId, { busy: withBusyContext(k, contextId, count) });
  return done.connector;
}

/** The calendar the agent made for `contextId`, as it answers it (VTI-CAL-127). */
export function calendarFor(k: Pick<CalendarConnector, "calendars">, contextId: string): CalendarConnectorContextCalendar | undefined {
  return (k.calendars ?? []).find((c) => c.contextId === contextId);
}

export const CALENDAR_STATE_WORDS: Record<CalendarConnectorContextCalendar["state"], string> = {
  creating: "being made",
  active: "in use",
  removing: "being deleted",
  missing: "missing at the provider (it will be made again)",
};

/** This extension's id — what the operator puts in the `chromiumapp.org`
 *  redirect it registers (`https://<id>.chromiumapp.org/connectors`). */
export function extensionId(): string | undefined {
  return (globalThis as { chrome?: { runtime?: { id?: string } } }).chrome?.runtime?.id;
}

/** Connect Google or Microsoft: create, then grant access through the
 *  browser's sign-in window, redirecting to `redirectUri` (which the operator
 *  registered with the provider and in the agent's config). */
export async function connectOAuth(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  provider: "google" | "microsoft",
  spec: NewConnector,
  ways: SignInWay | SignInWay[],
): Promise<CalendarConnector> {
  const { way, answer: made } = await firstAdmitted(ways, (w) =>
    calendarConnectorsCreate(sender, agent, {
      contextId: spec.contextId,
      provider,
      label: spec.label.trim(),
      coverage: coverageOf(spec) as CoverageList,
      busy: spec.busy,
      redirectUri: w.redirectUri,
    }),
  );
  if (!made.authorization) return made.connector;
  return grantAccess(sender, agent, made.connector.connectorId, made.authorization, way.launch);
}

/** Ask with each way to sign in in turn, moving on only when the agent has no
 *  client for that redirect; answer with the way it accepted. */
async function firstAdmitted<R>(
  ways: SignInWay | SignInWay[],
  ask: (w: SignInWay) => Promise<R>,
): Promise<{ way: SignInWay; answer: R }> {
  const list = Array.isArray(ways) ? ways : [ways];
  if (list.length === 0) throw new Error("This browser cannot open a sign-in window.");
  let last: unknown;
  for (const way of list) {
    try {
      return { way, answer: await ask(way) };
    } catch (err) {
      if (!redirectNotAdmitted(err)) throw err;
      last = err;
    }
  }
  throw last;
}

/** Connect a CalDAV server: seal the password to a fresh wrapping key from
 *  the agent, naming the server and account inside the seal, then create. */
export async function connectCaldav(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  spec: NewConnector,
  server: { endpoint: string; username: string; password: string },
): Promise<CalendarConnector> {
  const endpoint = server.endpoint.trim();
  const username = server.username.trim();
  const wrapping = await keysImportWrappingKey(sender, agent);
  const sealedPassword = await sealCalendarCredential(wrapping.wrappingKey, endpoint, username, server.password);
  const made = await calendarConnectorsCreate(sender, agent, {
    contextId: spec.contextId,
    provider: "caldav",
    label: spec.label.trim(),
    coverage: coverageOf(spec) as CoverageList,
    busy: spec.busy,
    caldav: { endpoint, username, sealedPassword },
  });
  return made.connector;
}

/** Grant Google / Microsoft access again (`update` with `reauthorize`). */
export async function reconnectOAuth(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  ways: SignInWay | SignInWay[],
): Promise<CalendarConnector> {
  const { way, answer: asked } = await firstAdmitted(ways, (w) =>
    calendarConnectorsUpdate(sender, agent, connectorId, { reauthorize: { redirectUri: w.redirectUri } }),
  );
  if (!asked.authorization) return asked.connector;
  return grantAccess(sender, agent, connectorId, asked.authorization, way.launch);
}

/** Replace a CalDAV connector's password, sealed as on creation. The agent
 *  checks it with the server before dropping the old one. The server and
 *  account are the member's to give again: the agent never answers them. */
export async function replaceCaldavPassword(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  server: { endpoint: string; username: string; password: string },
): Promise<CalendarConnector> {
  const wrapping = await keysImportWrappingKey(sender, agent);
  const caldavPassword = await sealCalendarCredential(wrapping.wrappingKey, server.endpoint.trim(), server.username.trim(), server.password);
  const done = await calendarConnectorsUpdate(sender, agent, connectorId, { caldavPassword });
  return done.connector;
}

// ------------------------------------------------------------------ the wizard
//
// "Connect a calendar" asks the agent what it offers (`providers/list`,
// VTI-CAL-125) and shows only what can be completed from this console, the
// easiest way first — the same choices and words as `pnm calendar connect`.

/** What the member picks. Apple is CalDAV at iCloud with the server filled in. */
export type WizardChoice = "apple" | "google" | "microsoft" | "icsBusy" | "caldav";

export const WIZARD_CHOICES: readonly WizardChoice[] = ["apple", "google", "microsoft", "icsBusy", "caldav"];

export const CHOICE_WORDS: Record<WizardChoice, string> = {
  apple: "Apple iCloud",
  google: "Google Calendar",
  microsoft: "Microsoft (Outlook.com, Microsoft 365)",
  icsBusy: "Busy time only, from a private iCal address (any calendar)",
  caldav: "Another CalDAV server (Fastmail, Nextcloud, …)",
};

/** The name a new connection starts with — only the member sees it. */
export const CHOICE_LABELS: Record<WizardChoice, string> = {
  apple: "iCloud",
  google: "Google Calendar",
  microsoft: "Outlook",
  icsBusy: "Busy time",
  caldav: "Calendar",
};

export const ICLOUD_CALDAV = "https://caldav.icloud.com";
export const APPLE_PASSWORD_PAGE = "https://account.apple.com";

/** The provider as the agent names it. */
export function providerOf(choice: WizardChoice): CalendarConnectorProvider {
  return choice === "apple" ? "caldav" : choice;
}

export function offerFor(
  offers: readonly CalendarProviderOffer[],
  provider: CalendarConnectorProvider,
): CalendarProviderOffer | undefined {
  return offers.find((o) => o.provider === provider);
}

/** A way in this console can complete, in the agent's recommended order. */
export type WayIn = { kind: "deviceCode" } | { kind: "signIn"; way: SignInWay; redirectKind: "loopback" | "extension" };

/** What this browser can open: a loopback capture and the sign-in window
 *  (each null where the API is absent). Injected so a test can stand them in. */
export interface BrowserWays {
  loopback: () => SignInWay | null;
  window: () => SignInWay | null;
}

export const CHROME_WAYS: BrowserWays = { loopback: chromeLoopback, window: chromeIdentity };

/** The ways in for an OAuth provider, from its offer, that this browser can
 *  complete — a device code always (the agent polls the provider itself); an
 *  authorization code through each redirect kind the agent accepts and this
 *  browser can catch. Google never has a device code (VTI-CAL-119). */
export function waysIn(offer: CalendarProviderOffer | undefined, browser: BrowserWays = CHROME_WAYS): WayIn[] {
  if (!offer?.available) return [];
  const out: WayIn[] = [];
  for (const f of offer.flows) {
    if (f.flow === "deviceCode") {
      if (offer.provider !== "google") out.push({ kind: "deviceCode" });
      continue;
    }
    for (const kind of f.redirectKinds ?? []) {
      const way = kind === "loopback" ? browser.loopback() : browser.window();
      if (way) out.push({ kind: "signIn", way, redirectKind: kind });
    }
  }
  return out;
}

/** The sign-in ways among `ways`, in order — what `connectOAuth` tries. */
export function signInsOf(ways: readonly WayIn[]): SignInWay[] {
  return ways.flatMap((w) => (w.kind === "signIn" ? [w.way] : []));
}

/** Why `choice` cannot be connected from here, or null when it can. */
export function whyUnavailable(
  offers: readonly CalendarProviderOffer[],
  choice: WizardChoice,
  browser: BrowserWays = CHROME_WAYS,
): string | null {
  const o = offerFor(offers, providerOf(choice));
  if (!o) return "Your agent does not offer it.";
  if (!o.available) {
    switch (providerReason(o)) {
      case "disabledByOperator":
        return "Your agent's operator turned it off.";
      case "unreachable":
        return "Your agent cannot reach it.";
      case "builtinOff":
        return "Your agent's operator has not turned on the app this agent ships for it.";
      default:
        return "Your agent's operator has not registered an app for it.";
    }
  }
  if ((choice === "google" || choice === "microsoft") && waysIn(o, browser).length === 0) {
    return "Your agent offers no way to sign in that this browser can complete.";
  }
  if (choice === "apple" && o.caldavHosts && !o.caldavHosts.includes("caldav.icloud.com")) {
    return "Your agent's operator does not let it reach caldav.icloud.com.";
  }
  return null;
}

/** Connect Microsoft with a device code: the agent asks Microsoft for one and
 *  answers it — only to this caller, never kept (VTI-CAL-121) — then polls
 *  Microsoft for the grant itself (VTI-CAL-120). `opened` is the connector's
 *  `updatedAt` as created, to tell a refusal since from an older fault. */
export async function connectDeviceCode(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  provider: "microsoft",
  spec: NewConnector,
): Promise<{ connector: CalendarConnector; device: CalendarConnectorDeviceAuthorization | undefined; opened: string }> {
  const made = await calendarConnectorsCreate(sender, agent, {
    contextId: spec.contextId,
    provider,
    label: spec.label.trim(),
    coverage: coverageOf(spec) as CoverageList,
    busy: spec.busy,
    flow: "deviceCode",
  });
  return { connector: made.connector, device: made.deviceAuthorization, opened: made.connector.updatedAt };
}

/** Whether a refusal says the agent has no device code to give, so the
 *  sign-in window is worth offering instead. Nothing was created. */
export function deviceCodeNotOffered(err: unknown): boolean {
  const details = (err as { details?: { code?: unknown } } | null)?.details;
  const code = typeof details?.code === "string" ? details.code : "";
  const local = code.slice(code.lastIndexOf(":") + 1);
  return local === "flowUnavailable" || local === "providerUnavailable";
}

export type DeviceOutcome =
  | { ok: true; connector: CalendarConnector }
  | { ok: false; connector: CalendarConnector; fault: string };

/** What a device authorization opened at `opened` ended as. A renewal refused
 *  leaves the connector active on its earlier grant (VTI-CAL-122), so a fault
 *  since `opened` is what says it was refused. */
export function deviceOutcome(connector: CalendarConnector, opened: string): DeviceOutcome {
  const refusedSince = connector.lastFault !== undefined && connector.lastFault.occurredAt >= opened;
  if (connector.state === "active" && !refusedSince) return { ok: true, connector };
  return { ok: false, connector, fault: connector.lastFault?.code ?? "authorizationExpired" };
}

export interface Waiting {
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** True once the member cancelled; the agent's code then lapses on its own. */
  cancelled: () => boolean;
}

const REAL_WAITING: Waiting = {
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => Date.now(),
  cancelled: () => false,
};

/** Wait while the agent polls the provider: read the connector every
 *  `checkAfterSeconds` (1 – 300) until it leaves `awaitingUser`, or the code
 *  has been expired for half a minute. Answers the outcome. */
export async function awaitDeviceGrant(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  device: CalendarConnectorDeviceAuthorization,
  opened: string,
  waiting: Partial<Waiting> = {},
): Promise<DeviceOutcome | "cancelled"> {
  const w = { ...REAL_WAITING, ...waiting };
  const every = Math.min(300, Math.max(1, device.checkAfterSeconds ?? 5)) * 1000;
  const until = Date.parse(device.expiresAt) + 30_000;
  for (;;) {
    await w.sleep(every);
    if (w.cancelled()) return "cancelled";
    const k = await calendarConnectorsShow(sender, agent, connectorId);
    if (k.state !== "awaitingUser" || w.now() > until) return deviceOutcome(k, opened);
  }
}

/** `webcal://` is read as `https://`, as the agent does. */
export function normalIcsAddress(address: string): string {
  const a = address.trim();
  return a.toLowerCase().startsWith("webcal://") ? `https://${a.slice("webcal://".length)}` : a;
}

/** An iCal address the agent will accept: https (or webcal) at a host. */
export function icsAddressProblem(address: string): string | null {
  const a = normalIcsAddress(address);
  if (a === "") return "Give the calendar's private iCal address.";
  let url: URL;
  try {
    url = new URL(a);
  } catch {
    return "That is not an address.";
  }
  if (url.protocol !== "https:") return "The address must start with https:// or webcal://.";
  return null;
}

/** Connect busy time from a private iCal address: seal it to a fresh wrapping
 *  key from the agent and create. The agent reads it and writes nothing
 *  (VTI-CAL-123, 124). The address never leaves this page unsealed. */
export async function connectIcsBusy(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  spec: Omit<NewConnector, "write">,
  address: string,
): Promise<CalendarConnector> {
  const wrapping = await keysImportWrappingKey(sender, agent);
  const sealedAddress = await sealCalendarIcsAddress(wrapping.wrappingKey, normalIcsAddress(address));
  const made = await calendarConnectorsCreate(sender, agent, {
    contextId: spec.contextId,
    provider: "icsBusy",
    label: spec.label.trim(),
    busy: { ...spec.busy, enabled: true },
    ics: { sealedAddress },
  });
  return made.connector;
}

/** Replace an iCal address, sealed as on creation; the agent checks it before
 *  dropping the old one. */
export async function replaceIcsAddress(
  sender: TrustTaskSender,
  agent: CalendarAgent,
  connectorId: string,
  address: string,
): Promise<CalendarConnector> {
  const wrapping = await keysImportWrappingKey(sender, agent);
  const icsAddress = await sealCalendarIcsAddress(wrapping.wrappingKey, normalIcsAddress(address));
  const done = await calendarConnectorsUpdate(sender, agent, connectorId, { icsAddress });
  return done.connector;
}
