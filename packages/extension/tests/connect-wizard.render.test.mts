// The connect wizard, rendered: what the member is offered is what the agent
// offers (VTI-CAL-125), Microsoft's code is shown large to be entered at
// Microsoft (VTI-CAL-120), Apple asks for an app-specific password and seals it,
// and a Google with no app falls back to busy time from its iCal address.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { agent, h, render, PARTIES } from "./harness/dom.mjs";
import { ConnectWizard } from "../src/manager/panes/calendar-connect-wizard.js";

const PROVIDERS = "vta/calendar/connectors/providers/list/0.2";
const CREATE = "vta/calendar/connectors/create/0.3";
const SHOW = "vta/calendar/connectors/show/0.3";
const WRAP = "keys/import-wrapping-key/0.1";

const NO_BROWSER = { loopback: () => null, window: () => null };
const A_BROWSER = {
  loopback: () => ({ redirectUri: "http://127.0.0.1:50000/callback", launch: async () => "" }),
  window: () => null,
};

const connector = (over: Record<string, unknown> = {}) => ({
  connectorId: "cc_1",
  contextId: "personal",
  provider: "caldav",
  label: "iCloud",
  state: "active",
  coverage: [{ contextId: "personal", write: "busy" }],
  busy: { enabled: true },
  pendingWrites: 0,
  createdAt: "2027-01-01T00:00:00Z",
  updatedAt: "2027-01-01T00:00:00Z",
  ...over,
});

const OFFERS = {
  providers: [
    { provider: "google", available: false, unavailableBecause: "notConfigured", flows: [], writes: true, readsBusy: true },
    {
      provider: "microsoft",
      available: true,
      flows: [{ flow: "deviceCode" }, { flow: "authorizationCode", redirectKinds: ["loopback"], builtIn: true }],
      writes: true,
      readsBusy: true,
    },
    { provider: "caldav", available: true, flows: [], writes: true, readsBusy: true },
    { provider: "icsBusy", available: true, flows: [], writes: false, readsBusy: true },
  ],
};

function wrappingKey() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(seed)]));
}

async function mount(answers: Record<string, unknown>, browser: unknown = A_BROWSER) {
  const a = agent({ [PROVIDERS]: OFFERS, ...answers });
  const view = await render(
    h(ConnectWizard, { parties: PARTIES, contextId: "personal", onDone: () => undefined, onCancel: () => undefined, browser }),
    { chrome: { runtime: { sendMessage: a.sendMessage } } },
  );
  await view.settle();
  await view.settle();
  return { a, view };
}

test("only what the agent offers is offered; a Google with no app is busy time only", async () => {
  const { view } = await mount({});
  const text = view.text();
  assert.match(text, /Apple iCloud/);
  assert.match(text, /Microsoft \(Outlook\.com, Microsoft 365\)/);
  assert.match(text, /Busy time only, from a private iCal address/);
  assert.match(text, /Google Calendar — busy time only/);
  await view.click(view.button("Google Calendar — busy time only"));
  assert.match(view.text(), /no app registered with Google/);
  assert.match(view.text(), /Secret address in iCal format/);
  assert.ok(view.button("Make a feed for Google"), "Google can still show the agent's calendar by subscribing to a feed");
  assert.doesNotMatch(view.text(), /What should your agent write into it/, "an iCal address writes nothing");
  await view.unmount();
});

test("Microsoft: the code is recommended, asked for, and shown to be entered at Microsoft", async (t) => {
  // The wizard waits 300 seconds before it asks about the code again. That
  // timer must not keep this process open once the tests are done.
  const start = globalThis.setTimeout;
  t.mock.method(globalThis, "setTimeout", (run: () => void, ms?: number) => {
    const timer = start(run, ms) as unknown as { unref(): void };
    if (ms === 300_000) timer.unref();
    return timer;
  });
  const { a, view } = await mount({
    [CREATE]: () => ({
      connector: connector({ provider: "microsoft", label: "Outlook", state: "awaitingUser" }),
      deviceAuthorization: {
        userCode: "QWER-TY12",
        verificationUri: "https://microsoft.com/devicelogin",
        expiresAt: "2099-01-01T00:15:00Z",
        checkAfterSeconds: 300,
      },
    }),
    [SHOW]: () => ({ connector: connector({ provider: "microsoft", state: "awaitingUser" }) }),
  });
  await view.click(view.button("Microsoft"));
  assert.match(view.text(), /Enter a code at Microsoft, on any device \(recommended\)/);
  assert.match(view.text(), /Calendars\.ReadWrite/, "Microsoft's broad permission is stated before connecting");
  await view.click(view.button("Get a code"));
  await view.settle();
  const create = a.of("connectors/create")[0]!.payload as Record<string, unknown>;
  assert.equal(create.flow, "deviceCode");
  assert.deepEqual(create.coverage, [{ contextId: "personal", write: "busy" }], "busy times, the default");
  const code = view.container.querySelector('[data-testid="device-code"]');
  assert.equal(code?.textContent, "QWER-TY12");
  assert.match(view.text(), /microsoft\.com\/devicelogin/);
  await view.unmount();
});

test("Apple: the server is filled in, an app-specific password is asked for, sealed, and cleared", async () => {
  const { a, view } = await mount({
    [WRAP]: () => ({ wrappingKey: wrappingKey(), keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
    [CREATE]: () => ({ connector: connector() }),
  });
  await view.click(view.button("Apple iCloud"));
  assert.match(view.text(), /app-specific password, not your Apple ID password/);
  const inputs = view.all("input") as HTMLInputElement[];
  const server = inputs.find((i) => i.value === "https://caldav.icloud.com")!;
  assert.ok(server, "the iCloud server is filled in");
  const account = inputs.find((i) => (i.placeholder ?? "").startsWith("Apple ID"))!;
  const password = inputs.find((i) => i.type === "password")!;
  await view.type(account, "ada@icloud.com");
  await view.type(password, "abcd-efgh-ijkl-mnop");
  await view.click(view.button("Seal and connect"));
  await view.settle();
  const create = a.of("connectors/create")[0]!.payload as { caldav: { endpoint: string; username: string; sealedPassword: string } };
  assert.equal(create.caldav.endpoint, "https://caldav.icloud.com");
  assert.equal(create.caldav.username, "ada@icloud.com");
  assert.ok(!JSON.stringify(a.calls).includes("abcd-efgh"), "the password never travels in clear");
  assert.match(view.text(), /iCloud: connected\./);
  await view.unmount();
});

test("a browser that can catch no redirect is still offered Microsoft's code, and nothing else of it", async () => {
  const { view } = await mount({}, NO_BROWSER);
  await view.click(view.button("Microsoft"));
  assert.doesNotMatch(view.text(), /How do you want to sign in/, "one way only: no choice to make");
  assert.ok(view.button("Get a code"));
  await view.unmount();
});
