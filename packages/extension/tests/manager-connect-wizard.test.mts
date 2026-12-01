// The calendar connect wizard (VTI-CAL-119 – 126): only what the agent offers
// and this browser can complete is offered, in the agent's order; Microsoft by
// a device code the agent polls for itself; busy time from a private iCal
// address that leaves this page only sealed — and nothing is ever logged.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { openSealedBundle } from "@openvtc/pnm-core/provision";

import {
  awaitDeviceGrant,
  connectDeviceCode,
  connectIcsBusy,
  deviceCodeNotOffered,
  deviceOutcome,
  icsAddressProblem,
  normalIcsAddress,
  providerOf,
  replaceIcsAddress,
  signInsOf,
  waysIn,
  whyUnavailable,
  type BrowserWays,
  type SignInWay,
} from "../src/manager/connectors.ts";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const SPEC = "https://trusttasks.org/spec/";
const ICS = "https://calendar.google.com/calendar/ical/ada%40gmail.com/private-0123456789abcdef/basic.ics";

const connector = (over: Record<string, unknown> = {}) => ({
  connectorId: "cc_1",
  contextId: "personal",
  provider: "microsoft",
  label: "Outlook",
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

function wrappingKey() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return { seed, did: "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(seed)])) };
}

const way = (name: string): SignInWay => ({ redirectUri: `https://${name}.example/`, launch: async () => "" });
const BOTH: BrowserWays = { loopback: () => way("loopback"), window: () => way("window") };
const NO_BROWSER: BrowserWays = { loopback: () => null, window: () => null };

const offer = (over: Record<string, unknown>) =>
  ({ available: true, flows: [], writes: true, readsBusy: true, ...over }) as never;

test("ways in follow the agent's order, and only what this browser can catch", () => {
  const ms = offer({
    provider: "microsoft",
    flows: [{ flow: "deviceCode" }, { flow: "authorizationCode", redirectKinds: ["loopback", "extension"], builtIn: true }],
  });
  const ways = waysIn(ms, BOTH);
  assert.deepEqual(
    ways.map((w) => (w.kind === "deviceCode" ? "deviceCode" : w.redirectKind)),
    ["deviceCode", "loopback", "extension"],
  );
  assert.deepEqual(signInsOf(ways).map((w) => w.redirectUri), ["https://loopback.example/", "https://window.example/"]);
  // A browser that can open neither is left the device code alone.
  assert.deepEqual(waysIn(ms, NO_BROWSER).map((w) => w.kind), ["deviceCode"]);
  // An unavailable provider offers nothing.
  assert.deepEqual(waysIn(offer({ provider: "microsoft", available: false, flows: [{ flow: "deviceCode" }] }), BOTH), []);
});

test("VTI-CAL-119: Google is never offered a device code, whatever the agent answers", () => {
  const g = offer({ provider: "google", flows: [{ flow: "deviceCode" }, { flow: "authorizationCode", redirectKinds: ["loopback"] }] });
  assert.deepEqual(waysIn(g, BOTH).map((w) => w.kind), ["signIn"]);
});

test("VTI-CAL-125: what is not offered says why; Apple needs caldav.icloud.com allowed", () => {
  const offers = [
    offer({ provider: "google", available: false, unavailableBecause: "notConfigured" }),
    offer({ provider: "microsoft", available: false, unavailableBecause: "disabledByOperator" }),
    offer({ provider: "caldav", caldavHosts: ["caldav.fastmail.com"] }),
    offer({ provider: "icsBusy", writes: false }),
  ];
  assert.match(whyUnavailable(offers, "google", BOTH)!, /not registered an app/);
  assert.match(whyUnavailable(offers, "microsoft", BOTH)!, /turned it off/);
  assert.match(whyUnavailable(offers, "apple", BOTH)!, /caldav\.icloud\.com/);
  assert.equal(whyUnavailable(offers, "caldav", BOTH), null);
  assert.equal(whyUnavailable(offers, "icsBusy", BOTH), null);
  assert.equal(providerOf("apple"), "caldav");
  // A Google the agent offers, but only through a redirect this browser cannot catch.
  const g = [offer({ provider: "google", flows: [{ flow: "authorizationCode", redirectKinds: ["loopback"] }] })];
  assert.match(whyUnavailable(g, "google", NO_BROWSER)!, /this browser can complete/);
});

test("VTI-CAL-120: a device code is asked for, shown, and the agent's own poll read back until granted", async () => {
  let reads = 0;
  const a = agent({
    "vta/calendar/connectors/create/0.2": () => ({
      connector: connector({ state: "awaitingUser", updatedAt: "2027-01-01T00:00:00Z" }),
      deviceAuthorization: {
        userCode: "ABCD-EFGH",
        verificationUri: "https://microsoft.com/devicelogin",
        expiresAt: "2099-01-01T00:15:00Z",
        checkAfterSeconds: 5,
      },
    }),
    "vta/calendar/connectors/show/0.2": () => {
      reads += 1;
      return { connector: connector(reads < 3 ? { state: "awaitingUser" } : { state: "active", flow: "deviceCode" }) };
    },
  });
  const made = await connectDeviceCode(a as never, AGENT, "microsoft", {
    contextId: "personal",
    label: "Outlook",
    write: "busy",
    busy: { enabled: true },
  });
  const create = a.asked[0]!.payload;
  assert.equal(create.flow, "deviceCode");
  assert.equal(create.redirectUri, undefined, "a device code names no redirect");
  assert.equal(made.device?.userCode, "ABCD-EFGH");
  const slept: number[] = [];
  const outcome = await awaitDeviceGrant(a as never, AGENT, "cc_1", made.device!, made.opened, {
    sleep: async (ms) => void slept.push(ms),
    now: () => Date.parse("2027-01-01T00:01:00Z"),
  });
  assert.ok(outcome !== "cancelled" && outcome.ok);
  assert.equal(reads, 3);
  assert.deepEqual(slept, [5000, 5000, 5000], "read back every checkAfterSeconds");
});

test("VTI-CAL-122: a refused code is reported, and a renewal refused while still active is not success", async () => {
  const opened = "2027-01-01T00:00:00Z";
  const refused = connector({
    state: "reauthorizationRequired",
    lastFault: { code: "authorizationDenied", occurredAt: "2027-01-01T00:02:00Z" },
  });
  assert.deepEqual(deviceOutcome(refused as never, opened), { ok: false, connector: refused, fault: "authorizationDenied" });
  const renewalRefused = connector({ state: "active", lastFault: { code: "authorizationExpired", occurredAt: "2027-01-01T00:16:00Z" } });
  assert.equal(deviceOutcome(renewalRefused as never, opened).ok, false);
  const olderFault = connector({ state: "active", lastFault: { code: "rateLimited", occurredAt: "2026-12-01T00:00:00Z" } });
  assert.equal(deviceOutcome(olderFault as never, opened).ok, true);
});

test("waiting for a code stops when the member cancels, and gives up once the code is long expired", async () => {
  const a = agent({ "vta/calendar/connectors/show/0.2": () => ({ connector: connector({ state: "awaitingUser" }) }) });
  const device = { userCode: "X", verificationUri: "https://microsoft.com/devicelogin", expiresAt: "2027-01-01T00:15:00Z", checkAfterSeconds: 1 };
  let cancel = false;
  const pending = awaitDeviceGrant(a as never, AGENT, "cc_1", device, "2027-01-01T00:00:00Z", {
    sleep: async () => void (cancel = true),
    cancelled: () => cancel,
  });
  assert.equal(await pending, "cancelled");
  assert.equal(a.asked.length, 0, "nothing read after cancelling");
  const late = await awaitDeviceGrant(a as never, AGENT, "cc_1", device, "2027-01-01T00:00:00Z", {
    sleep: async () => undefined,
    now: () => Date.parse("2027-01-01T00:20:00Z"),
  });
  assert.ok(late !== "cancelled" && !late.ok);
});

test("a device code refused by the agent (no client for it) is told apart from other refusals", () => {
  const err = (code: string) => Object.assign(new Error("x"), { details: { code } });
  assert.equal(deviceCodeNotOffered(err("vta/calendar/connectors/create:flowUnavailable")), true);
  assert.equal(deviceCodeNotOffered(err("vta/calendar/connectors/create:providerUnavailable")), true);
  assert.equal(deviceCodeNotOffered(err("vta/calendar/connectors/create:limitReached")), false);
  assert.equal(deviceCodeNotOffered(new Error("plain")), false);
});

test("VTI-CAL-124: an iCal address leaves only sealed, webcal read as https, and nothing is written", async () => {
  const w = wrappingKey();
  const a = agent({
    "keys/import-wrapping-key/0.1": () => ({ wrappingKey: w.did, keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
    "vta/calendar/connectors/create/0.2": () => ({ connector: connector({ provider: "icsBusy", coverage: [] }) }),
  });
  const webcal = ICS.replace("https://", "webcal://");
  await connectIcsBusy(a as never, AGENT, { contextId: "personal", label: "Busy time", busy: { enabled: true } }, ` ${webcal} `);
  assert.deepEqual(a.asked.map((x) => x.type), ["keys/import-wrapping-key/0.1", "vta/calendar/connectors/create/0.2"]);
  const sent = a.asked[1]!.payload as { provider: string; coverage?: unknown; ics: { sealedAddress: string } };
  assert.equal(sent.provider, "icsBusy");
  assert.equal(sent.coverage, undefined, "an iCal address writes nothing");
  assert.ok(!JSON.stringify(a.asked).includes("private-0123456789abcdef"), "the address never travels in clear");
  const opened = await openSealedBundle(sent.ics.sealedAddress, w.seed);
  assert.deepEqual(opened.payload, { kind: "other", tag: "calendar_ics_address", body: { address: ICS } });
});

test("replacing an iCal address seals it again and sends only icsAddress", async () => {
  const w = wrappingKey();
  const a = agent({
    "keys/import-wrapping-key/0.1": () => ({ wrappingKey: w.did, keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
    "vta/calendar/connectors/update/0.2": () => ({ connector: connector({ provider: "icsBusy", coverage: [] }) }),
  });
  await replaceIcsAddress(a as never, AGENT, "cc_1", ICS);
  const sent = a.asked[1]!.payload as Record<string, unknown>;
  assert.deepEqual(Object.keys(sent).sort(), ["connectorId", "icsAddress"]);
  const opened = await openSealedBundle(sent.icsAddress as string, w.seed);
  assert.deepEqual(opened.payload, { kind: "other", tag: "calendar_ics_address", body: { address: ICS } });
});

test("an iCal address is checked before it is sealed", () => {
  assert.equal(icsAddressProblem(ICS), null);
  assert.equal(icsAddressProblem(ICS.replace("https://", "webcal://")), null);
  assert.match(icsAddressProblem("http://example.com/cal.ics")!, /https:\/\/ or webcal/);
  assert.match(icsAddressProblem("")!, /Give the calendar/);
  assert.match(icsAddressProblem("not a url")!, /not an address/);
  assert.equal(normalIcsAddress("WEBCAL://x.example/a.ics"), "https://x.example/a.ics");
});

test("the device code and the iCal address are never written to the console", async () => {
  const lines: string[] = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const k of Object.keys(saved) as (keyof typeof saved)[]) console[k] = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  try {
    const w = wrappingKey();
    const a = agent({
      "keys/import-wrapping-key/0.1": () => ({ wrappingKey: w.did, keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
      "vta/calendar/connectors/create/0.2": (p) =>
        p.flow === "deviceCode"
          ? {
              connector: connector({ state: "awaitingUser" }),
              deviceAuthorization: { userCode: "WXYZ-1234", verificationUri: "https://microsoft.com/devicelogin", expiresAt: "2099-01-01T00:00:00Z" },
            }
          : { connector: connector({ provider: "icsBusy", coverage: [] }) },
      "vta/calendar/connectors/show/0.2": () => ({ connector: connector() }),
    });
    const made = await connectDeviceCode(a as never, AGENT, "microsoft", { contextId: "p", label: "O", write: "busy", busy: { enabled: true } });
    await awaitDeviceGrant(a as never, AGENT, "cc_1", made.device!, made.opened, { sleep: async () => undefined });
    await connectIcsBusy(a as never, AGENT, { contextId: "p", label: "B", busy: { enabled: true } }, ICS);
  } finally {
    Object.assign(console, saved);
  }
  const all = lines.join("\n");
  for (const secret of ["WXYZ-1234", "private-0123456789abcdef"]) assert.ok(!all.includes(secret), `logged ${secret}`);
});
