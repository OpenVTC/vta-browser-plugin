// Google sign-in by loopback capture (VTI-CAL-101, 102): the console opens the
// provider in a tab of its own, reads `code` and `state` from that tab when the
// provider sends it to `http://127.0.0.1:<port>/callback` — the path the agent's
// config admits (any port, RFC 8252 §7.3) — closes it,
// and relays the code — refusing another request's `state`, giving up on a
// closed tab or after the timeout, and never writing the address anywhere.
// The ways to sign in are tried in order, moving on only when the agent has no
// client for a redirect.

import { test } from "node:test";
import assert from "node:assert/strict";

import { busyChoice, connectOAuth, loopbackCapture, redirectNotAdmitted, type TabsLike } from "../src/manager/connectors.ts";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const SPEC = "https://trusttasks.org/spec/";
const STATE = "S".repeat(43);
const CODE = "4/0AbSecretCode";
const LOOPBACK = "http://127.0.0.1:51234/callback";
const CHROMIUM = "https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors";
const SPEC_OF = { contextId: "personal", label: "Work", write: "busy" as const, busy: busyChoice(true, [], []) };

const connector = (over: Record<string, unknown> = {}) => ({
  connectorId: "cc_1",
  contextId: "personal",
  provider: "google",
  label: "Work",
  state: "active",
  coverage: [{ contextId: "personal", write: "busy" }],
  busy: { enabled: true },
  pendingWrites: 0,
  createdAt: "2027-01-01T00:00:00Z",
  updatedAt: "2027-01-01T00:00:00Z",
  ...over,
});

function agent(answers: Record<string, (payload: Record<string, unknown>) => unknown>) {
  const asked: { type: string; payload: Record<string, unknown> }[] = [];
  return {
    asked,
    async send(envelope: { type: string; payload: Record<string, unknown> }) {
      const type = envelope.type.slice(SPEC.length);
      asked.push({ type, payload: envelope.payload });
      const f = answers[type];
      if (!f) throw new Error(`unexpected ${type}`);
      return f(envelope.payload);
    },
  };
}

type Updated = (tabId: number, change: { url?: string }, tab: { url?: string }) => void;
type Removed = (tabId: number) => void;

/** A stand-in for `chrome.tabs`: records what was opened and closed, and lets
 *  a test drive navigations and closes. */
function fakeTabs() {
  const updated = new Set<Updated>();
  const removed = new Set<Removed>();
  const opened: string[] = [];
  const closed: number[] = [];
  let next = 7;
  const tabs: TabsLike = {
    async create({ url }) {
      opened.push(url);
      return { id: next++ };
    },
    async remove(id) {
      closed.push(id);
    },
    onUpdated: { addListener: (f) => void updated.add(f), removeListener: (f) => void updated.delete(f) },
    onRemoved: { addListener: (f) => void removed.add(f), removeListener: (f) => void removed.delete(f) },
  };
  return {
    tabs,
    opened,
    closed,
    navigate: (id: number, url: string) => [...updated].forEach((f) => f(id, { url }, { url })),
    userCloses: (id: number) => [...removed].forEach((f) => f(id)),
    listening: () => updated.size + removed.size,
  };
}

/** Wait until the capture has opened its tab and started listening. */
const tick = () => new Promise((r) => setTimeout(r, 0));

test("the code and state are read from the tab the console opened, and the tab is closed", async () => {
  const t = fakeTabs();
  const way = loopbackCapture(t.tabs, { port: 51234 });
  assert.equal(way.redirectUri, LOOPBACK);
  const got = way.launch("https://accounts.google.com/o/oauth2/v2/auth?x=1");
  await tick();
  assert.deepEqual(t.opened, ["https://accounts.google.com/o/oauth2/v2/auth?x=1"]);
  t.navigate(99, `${LOOPBACK}?state=${STATE}&code=other-tab`); // another tab: ignored
  t.navigate(7, "https://accounts.google.com/signin/challenge"); // still signing in: ignored
  t.navigate(7, "http://127.0.0.1:51234/callbackx?code=x"); // a look-alike path: ignored
  t.navigate(7, "http://127.0.0.1:51234/other?code=x"); // another path: ignored
  t.navigate(7, `http://127.0.0.1:51235/callback?state=${STATE}&code=x`); // another port: ignored
  t.navigate(7, `${LOOPBACK}?state=${STATE}&code=${encodeURIComponent(CODE)}`);
  assert.equal(await got, `${LOOPBACK}?state=${STATE}&code=${encodeURIComponent(CODE)}`);
  assert.deepEqual(t.closed, [7]);
  assert.equal(t.listening(), 0, "every listener is removed");
});

test("the redirect is /callback on a random high port, as the agent's config admits", () => {
  const ports = new Set<string>();
  for (let i = 0; i < 8; i++) {
    const uri = loopbackCapture(fakeTabs().tabs).redirectUri;
    const m = /^http:\/\/127\.0\.0\.1:(\d{5})\/callback$/.exec(uri);
    assert.ok(m, `redirect ${uri} is http://127.0.0.1:<port>/callback`);
    assert.ok(Number(m[1]) >= 49152 && Number(m[1]) <= 65535);
    ports.add(m[1]!);
  }
  assert.ok(ports.size > 1, "the port is random");
});

test("Google: create with the loopback redirect, capture, relay the code with the state", async () => {
  const t = fakeTabs();
  const a = agent({
    "vta/calendar/connectors/create/0.2": () => ({
      connector: connector({ state: "authorizing" }),
      authorization: { url: "https://accounts.google.com/o?x", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
    "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector() }),
    "vta/calendar/connectors/show/0.2": () => ({ connector: connector() }),
  });
  const way = loopbackCapture(t.tabs, { port: 51234 });
  const done = connectOAuth(a as never, AGENT, "google", SPEC_OF, [way]);
  while (t.opened.length === 0) await tick();
  t.navigate(7, `${LOOPBACK}?state=${STATE}&code=${encodeURIComponent(CODE)}&scope=x`);
  assert.equal((await done).state, "active");
  assert.equal(a.asked[0]!.payload.redirectUri, LOOPBACK);
  assert.deepEqual(a.asked[1]!.payload, { connectorId: "cc_1", state: STATE, code: CODE });
});

test("a captured redirect carrying another request's state is refused, never relayed", async () => {
  const t = fakeTabs();
  const a = agent({
    "vta/calendar/connectors/create/0.2": () => ({
      connector: connector({ state: "authorizing" }),
      authorization: { url: "https://accounts.google.com/o", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
  });
  const done = connectOAuth(a as never, AGENT, "google", SPEC_OF, [loopbackCapture(t.tabs, { port: 51234 })]);
  while (t.opened.length === 0) await tick();
  t.navigate(7, `${LOOPBACK}?state=someone-else&code=x`);
  await assert.rejects(done, /state does not match/);
  assert.equal(a.asked.length, 1, "nothing is relayed to the agent");
});

test("a tab the member closes ends the attempt; nothing is relayed", async () => {
  const t = fakeTabs();
  const way = loopbackCapture(t.tabs, { port: 51234 });
  const got = way.launch("https://accounts.google.com/o");
  await tick();
  t.userCloses(7);
  await assert.rejects(got, /closed before access was granted/);
  assert.deepEqual(t.closed, [], "a tab already closed is not closed again");
  assert.equal(t.listening(), 0);
});

test("an attempt still open at the timeout ends, and its tab is closed", async () => {
  const t = fakeTabs();
  const way = loopbackCapture(t.tabs, { port: 51234, timeoutMs: 20 });
  await assert.rejects(way.launch("https://accounts.google.com/o"), /longer than 10 minutes/);
  assert.deepEqual(t.closed, [7]);
  assert.equal(t.listening(), 0);
});

test("the code, the state and the redirect address are never written to the console", async () => {
  const lines: string[] = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const k of Object.keys(saved) as (keyof typeof saved)[]) console[k] = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  try {
    const t = fakeTabs();
    const a = agent({
      "vta/calendar/connectors/create/0.2": () => ({
        connector: connector({ state: "authorizing" }),
        authorization: { url: "https://accounts.google.com/o", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
      }),
      "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector() }),
      "vta/calendar/connectors/show/0.2": () => ({ connector: connector() }),
    });
    const done = connectOAuth(a as never, AGENT, "google", SPEC_OF, [loopbackCapture(t.tabs, { port: 51234 })]);
    while (t.opened.length === 0) await tick();
    t.navigate(7, `${LOOPBACK}?state=${STATE}&code=${encodeURIComponent(CODE)}`);
    await done;
  } finally {
    Object.assign(console, saved);
  }
  const all = lines.join("\n");
  for (const secret of [CODE, STATE, LOOPBACK]) assert.ok(!all.includes(secret), `logged ${secret}`);
});

test("the next way is tried only when the agent has no client for the redirect", async () => {
  const refused = (code: string) => Object.assign(new Error("refused"), { details: { code } });
  const tried: string[] = [];
  const a = agent({
    "vta/calendar/connectors/create/0.2": (p) => {
      tried.push(String(p.redirectUri));
      if (p.redirectUri === LOOPBACK) throw refused("vta/calendar/connectors/create:redirectInvalid");
      return { connector: connector({ state: "authorizing" }), authorization: { url: "https://accounts.google.com/o", state: STATE, expiresAt: "x" } };
    },
    "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector() }),
    "vta/calendar/connectors/show/0.2": () => ({ connector: connector() }),
  });
  const ways = [
    { redirectUri: LOOPBACK, launch: async () => assert.fail("the refused way is not opened") },
    { redirectUri: CHROMIUM, launch: async () => `${CHROMIUM}?state=${STATE}&code=c` },
  ];
  assert.equal((await connectOAuth(a as never, AGENT, "google", SPEC_OF, ways)).state, "active");
  assert.deepEqual(tried, [LOOPBACK, CHROMIUM]);

  // Any other refusal stops at once.
  const b = agent({ "vta/calendar/connectors/create/0.2": () => { throw refused("vta/calendar/connectors/create:limitReached"); } });
  await assert.rejects(connectOAuth(b as never, AGENT, "google", SPEC_OF, ways), /refused/);
  assert.equal(b.asked.length, 1);

  assert.equal(redirectNotAdmitted(refused("providerUnavailable")), true);
  assert.equal(redirectNotAdmitted(new Error("network")), false);
});
