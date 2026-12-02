// Connected calendars in the console (VTI-CAL-100 – 118): the connect flows
// against a stand-in agent and a stand-in `launchWebAuthFlow`, the checks on
// what the member types, and the words — never a credential or the account.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { openSealedBundle } from "@openvtc/pnm-core/provision";

import {
  busyChoice,
  caldavProblem,
  connectCaldav,
  connectOAuth,
  faultWords,
  labelProblem,
  needsReconnect,
  parseBusyCalendars,
  reconnectOAuth,
  replaceCaldavPassword,
  splitContexts,
} from "../src/manager/connectors.ts";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const SPEC = "https://trusttasks.org/spec/";
const REDIRECT = "https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors";
const STATE = "S".repeat(43);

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

/** A stand-in agent: answers by task type, and records what it was asked. */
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

test("Google: create with the extension's redirect, open the sign-in, relay the code with the state", async () => {
  const a = agent({
    "vta/calendar/connectors/create/0.3": () => ({
      connector: connector({ state: "authorizing" }),
      authorization: { url: "https://accounts.google.com/o/oauth2/v2/auth?x=1", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
    "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector() }),
    "vta/calendar/connectors/show/0.3": () => ({ connector: connector() }),
  });
  const opened: string[] = [];
  const got = await connectOAuth(
    a as never,
    AGENT,
    "google",
    { contextId: "personal", label: " Work ", write: "titles", busy: busyChoice(true, [], []) },
    {
      redirectUri: REDIRECT,
      launch: async (url) => {
        opened.push(url);
        return `${REDIRECT}?state=${STATE}&code=4%2F0Ab&scope=x`;
      },
    },
  );
  assert.equal(got.state, "active");
  assert.deepEqual(opened, ["https://accounts.google.com/o/oauth2/v2/auth?x=1"]);
  assert.deepEqual(a.asked[0], {
    type: "vta/calendar/connectors/create/0.3",
    payload: {
      contextId: "personal",
      provider: "google",
      label: "Work",
      coverage: [{ contextId: "personal", write: "titles" }],
      busy: { enabled: true },
      redirectUri: REDIRECT,
    },
  });
  assert.deepEqual(a.asked[1], {
    type: "vta/calendar/connectors/authorize/complete/0.1",
    payload: { connectorId: "cc_1", state: STATE, code: "4/0Ab" },
  });
});

test("a redirect carrying another request's state is refused, never relayed", async () => {
  const a = agent({
    "vta/calendar/connectors/create/0.3": () => ({
      connector: connector({ state: "authorizing" }),
      authorization: { url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?x", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
  });
  await assert.rejects(
    connectOAuth(a as never, AGENT, "microsoft", { contextId: "personal", label: "W", write: "busy", busy: { enabled: false } }, {
      redirectUri: REDIRECT,
      launch: async () => `${REDIRECT}?state=someone-else&code=x`,
    }),
    /state does not match/,
  );
  assert.equal(a.asked.length, 1, "nothing is relayed to the agent");
});

test("the provider's refusal is relayed as providerError", async () => {
  const a = agent({
    "vta/calendar/connectors/create/0.3": () => ({
      connector: connector({ state: "authorizing" }),
      authorization: { url: "https://accounts.google.com/o", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
    "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector({ state: "authorizing" }) }),
    "vta/calendar/connectors/show/0.3": () => ({ connector: connector({ state: "authorizing" }) }),
  });
  await connectOAuth(a as never, AGENT, "google", { contextId: "personal", label: "W", write: "busy", busy: { enabled: false } }, {
    redirectUri: REDIRECT,
    launch: async () => `${REDIRECT}?error=access_denied&state=${STATE}`,
  });
  assert.deepEqual(a.asked[1]!.payload, { connectorId: "cc_1", state: STATE, providerError: "access_denied" });
});

function wrappingKey() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return { seed, did: "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(seed)])) };
}

test("CalDAV: the password goes only sealed to a fresh wrapping key, naming the server and account", async () => {
  const w = wrappingKey();
  const a = agent({
    "keys/import-wrapping-key/0.1": () => ({ wrappingKey: w.did, keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
    "vta/calendar/connectors/create/0.3": () => ({ connector: connector({ provider: "caldav" }) }),
  });
  await connectCaldav(a as never, AGENT, { contextId: "personal", label: "iCloud", write: "busy", busy: { enabled: true } }, {
    endpoint: " https://caldav.icloud.com/ ",
    username: "ada@icloud.com",
    password: "abcd-efgh-ijkl-mnop",
  });
  assert.deepEqual(a.asked.map((x) => x.type), ["keys/import-wrapping-key/0.1", "vta/calendar/connectors/create/0.3"]);
  const sent = a.asked[1]!.payload as { caldav: { endpoint: string; username: string; sealedPassword: string } };
  assert.equal(sent.caldav.endpoint, "https://caldav.icloud.com/");
  assert.equal(sent.caldav.username, "ada@icloud.com");
  assert.ok(!JSON.stringify(a.asked).includes("abcd-efgh"), "the password never travels in clear");
  const opened = await openSealedBundle(sent.caldav.sealedPassword, w.seed);
  assert.deepEqual(opened.payload, {
    kind: "other",
    tag: "calendar_credential",
    body: { endpoint: "https://caldav.icloud.com/", username: "ada@icloud.com", password: "abcd-efgh-ijkl-mnop" },
  });
});

test("reconnect asks update with reauthorize, then grants as on creation", async () => {
  const a = agent({
    "vta/calendar/connectors/update/0.3": () => ({
      connector: connector({ state: "reauthorizationRequired" }),
      authorization: { url: "https://accounts.google.com/o", state: STATE, expiresAt: "2027-01-01T00:10:00Z" },
    }),
    "vta/calendar/connectors/authorize/complete/0.1": () => ({ connector: connector() }),
    "vta/calendar/connectors/show/0.3": () => ({ connector: connector() }),
  });
  await reconnectOAuth(a as never, AGENT, "cc_1", { redirectUri: REDIRECT, launch: async () => `${REDIRECT}?code=c&state=${STATE}` });
  assert.deepEqual(a.asked[0]!.payload, { connectorId: "cc_1", reauthorize: { redirectUri: REDIRECT } });
  assert.deepEqual(a.asked[1]!.payload, { connectorId: "cc_1", state: STATE, code: "c" });
});

test("replacing a CalDAV password seals it again and sends only caldavPassword", async () => {
  const w = wrappingKey();
  const a = agent({
    "keys/import-wrapping-key/0.1": () => ({ wrappingKey: w.did, keyId: "k2", expiresAt: "2027-01-01T00:01:00Z" }),
    "vta/calendar/connectors/update/0.3": () => ({ connector: connector({ provider: "caldav" }) }),
  });
  await replaceCaldavPassword(a as never, AGENT, "cc_1", { endpoint: "https://caldav.fastmail.com/", username: "ada", password: "new-one" });
  const p = a.asked[1]!.payload as { connectorId: string; caldavPassword: string };
  assert.deepEqual(Object.keys(p).sort(), ["caldavPassword", "connectorId"]);
  const opened = await openSealedBundle(p.caldavPassword, w.seed);
  assert.equal((opened.payload as { body: { password: string } }).body.password, "new-one");
});

test("what the member types is checked against the task's own bounds", () => {
  assert.equal(labelProblem(""), "Give the connection a name.");
  assert.equal(labelProblem("x".repeat(121)), "At most 120 characters.");
  assert.equal(labelProblem("Work"), null);
  assert.equal(caldavProblem("http://caldav.example/", "u", "p"), "The server address must start with https://.");
  assert.equal(caldavProblem("not a url", "u", "p"), "The server address is not a URL.");
  assert.equal(caldavProblem("https://caldav.example/", " ", "p"), "Give the account's user name.");
  assert.equal(caldavProblem("https://caldav.example/", "u", ""), "Give the app-specific password.");
  assert.equal(caldavProblem("https://caldav.example/", "u", "p"), null);
  assert.deepEqual(parseBusyCalendars(""), { ok: true, calendars: [] });
  assert.deepEqual(parseBusyCalendars("a\nb, c"), { ok: true, calendars: ["a", "b", "c"] });
  assert.equal(parseBusyCalendars(Array.from({ length: 21 }, (_, i) => `c${i}`).join("\n")).ok, false);
  assert.equal(parseBusyCalendars("a\na").ok, false);
  assert.deepEqual(splitContexts(" work, personal work "), ["work", "personal"]);
});

test("busy reading carries only the members given", () => {
  assert.deepEqual(busyChoice(false, ["x"], ["y"]), { enabled: false });
  assert.deepEqual(busyChoice(true, [], []), { enabled: true });
  assert.deepEqual(busyChoice(true, ["primary"], ["work"]), { enabled: true, calendars: ["primary"], contextIds: ["work"] });
});

test("faults are words of a class; reconnect is offered when the grant is needed", () => {
  assert.equal(faultWords("grantRevoked"), "access was revoked or expired at the provider");
  assert.equal(faultWords("somethingNew"), "somethingNew");
  assert.equal(needsReconnect({ state: "reauthorizationRequired", provider: "google" }), true);
  assert.equal(needsReconnect({ state: "authorizing", provider: "microsoft" }), true);
  assert.equal(needsReconnect({ state: "authorizing", provider: "caldav" }), false);
  assert.equal(needsReconnect({ state: "active", provider: "google" }), false);
});
