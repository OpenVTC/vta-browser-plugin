// A connected calendar set up once and shared across contexts (VTI-CAL-127 –
// 131), and the help behind it (VTI-CAL-132): the list is one, across every
// context; each card shows its contexts' calendars and their state; a context is
// added with the shared-account notice shown first and stopped with a confirm;
// and a provider or a way in not offered opens pnm's own words, with this
// extension's real id in the operator's fix and in what is copied.

import { test } from "node:test";
import { act } from "react";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { SHARED_ACCOUNT_NOTICE, operatorFix, userFix, withExtensionId } from "@openvtc/pnm-core/calendar";

import { agent, h, render, PARTIES } from "./harness/dom.mjs";
import { ConnectWizard } from "../src/manager/panes/calendar-connect-wizard.js";
import { ConnectedCalendars } from "../src/manager/panes/calendar-connectors.js";

const PROVIDERS = "vta/calendar/connectors/providers/list/0.2";
const CREATE = "vta/calendar/connectors/create/0.3";
const LIST = "vta/calendar/connectors/list/0.3";
const UPDATE = "vta/calendar/connectors/update/0.3";
const WRAP = "keys/import-wrapping-key/0.1";

const EXTENSION_ID = "kfbmnaclhdlcmpojmkgmfmhdnjjgfoib";
const REDIRECT = `https://${EXTENSION_ID}.chromiumapp.org/connectors`;

const A_BROWSER = {
  loopback: () => ({ redirectUri: "http://127.0.0.1:50000/callback", launch: async () => "" }),
  window: () => null,
};

const OFFERS = {
  providers: [
    { provider: "google", available: false, unavailableBecause: "notConfigured", reason: "builtinOff", flows: [], writes: true, readsBusy: true },
    {
      provider: "microsoft",
      available: true,
      flows: [{ flow: "deviceCode" }, { flow: "authorizationCode", redirectKinds: ["loopback"], builtIn: true }],
      notOffered: [{ flow: "authorizationCode", redirectKind: "extension", reason: "redirectNotRegistered" }],
      writes: true,
      readsBusy: true,
    },
    { provider: "caldav", available: true, flows: [], writes: true, readsBusy: true },
    { provider: "icsBusy", available: false, unavailableBecause: "disabledByOperator", reason: "disabledByOperator", flows: [], writes: false, readsBusy: true },
  ],
};

const connector = (over: Record<string, unknown> = {}) => ({
  connectorId: "cc_1",
  contextId: "personal",
  provider: "caldav",
  label: "iCloud",
  state: "active",
  coverage: [
    { contextId: "personal", write: "busy" },
    { contextId: "work", write: "titles", calendarName: "Work things" },
  ],
  calendars: [
    { contextId: "personal", name: "VTI — personal", state: "active" },
    { contextId: "work", name: "Work things", state: "creating" },
  ],
  busy: { enabled: true, contextIds: ["personal", "work"] },
  pendingWrites: 0,
  createdAt: "2027-01-01T00:00:00Z",
  updatedAt: "2027-01-01T00:00:00Z",
  ...over,
});

function wrappingKey() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(seed)]));
}

/** Copies land here: the console's Copy buttons write to the clipboard only. */
function stubClipboard(): string[] {
  const copied: string[] = [];
  Object.defineProperty(globalThis.navigator, "clipboard", {
    configurable: true,
    value: { writeText: async (s: string) => void copied.push(s) },
  });
  return copied;
}

async function mountWizard(answers: Record<string, unknown>, contexts: string[] = ["personal", "work", "family"]) {
  const a = agent({ [PROVIDERS]: OFFERS, ...answers });
  const view = await render(
    h(ConnectWizard, { parties: PARTIES, contextId: "personal", contexts, onDone: () => undefined, onCancel: () => undefined, browser: A_BROWSER }),
    { chrome: { runtime: { id: EXTENSION_ID, sendMessage: a.sendMessage } } },
  );
  await view.settle();
  await view.settle();
  return { a, view };
}

async function mountList(answers: Record<string, unknown>, contexts: string[] = ["personal", "work", "family"]) {
  const a = agent(answers);
  const view = await render(h(ConnectedCalendars, { parties: PARTIES, contexts, contextId: null }), {
    chrome: { runtime: { id: EXTENSION_ID, sendMessage: a.sendMessage } },
  });
  await view.settle();
  await view.settle();
  return { a, view };
}

function helpButton(view: { container: HTMLElement }, topic: string): HTMLElement {
  const b = view.container.querySelector(`button[aria-label="Help: ${topic}"]`) as HTMLElement | null;
  assert.ok(b, `a (?) for “${topic}”`);
  return b!;
}

test("VTI-CAL-132: a provider not offered opens pnm's fix for its reason, with this extension's id", async () => {
  const { view } = await mountWizard({});
  assert.match(view.text(), /Not offered: Google Calendar — Your agent's operator has not turned on the app this agent ships for it\./);

  const tip = helpButton(view, "Why Google Calendar is not offered");
  assert.equal(tip.getAttribute("aria-expanded"), "false");
  await view.click(tip);
  assert.equal(tip.getAttribute("aria-expanded"), "true");
  const region = view.container.ownerDocument.getElementById(tip.getAttribute("aria-controls")!);
  assert.ok(region, "the (?) controls the region it opens");
  const fix = region!.querySelector('[data-testid="operator-fix"]')!.textContent!;
  assert.equal(fix, withExtensionId(operatorFix("google", "builtinOff")!, EXTENSION_ID), "pnm's words, word for word");
  assert.match(fix, /builtin_clients = true/);

  // The operator turned iCal addresses off: their fix, also word for word.
  await view.click(helpButton(view, "Why Busy time only, from a private iCal address (any calendar) is not offered"));
  const fixes = [...view.container.querySelectorAll('[data-testid="operator-fix"]')].map((e) => e.textContent);
  assert.ok(fixes.includes(operatorFix("icsBusy", "disabledByOperator")), fixes.join("\n---\n"));

  // Keyboard: Escape on the (?) closes it.
  const win = tip.ownerDocument.defaultView as unknown as { KeyboardEvent: typeof KeyboardEvent };
  await act(async () => {
    tip.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  });
  assert.equal(tip.getAttribute("aria-expanded"), "false");
  await view.unmount();
});

test("VTI-CAL-132: a way in not offered says why, the member's alternative and the operator's fix; copies carry the real redirect", async () => {
  const { view } = await mountWizard({});
  const copied = stubClipboard();
  await view.click(view.button("Microsoft"));
  await view.click(helpButton(view, "Ways into Microsoft (Outlook.com, Microsoft 365) not offered"));
  const box = view.container.querySelector('[data-testid="not-offered-help"]')!;
  const text = (box.textContent ?? "").replace(/\s+/g, " ");
  assert.match(text, /does not list this browser's sign-in address/);
  assert.ok(text.includes(userFix("microsoft", "redirectNotRegistered")!), "pnm's user fix");
  const fix = box.querySelector('[data-testid="operator-fix"]')!.textContent!;
  assert.equal(fix, withExtensionId(operatorFix("microsoft", "redirectNotRegistered", "extension")!, EXTENSION_ID));
  assert.match(fix, /Mobile and desktop applications -> Add a custom redirect URI/, "a public client: not SPA, not Web");
  assert.ok(fix.includes(REDIRECT));
  assert.ok(!fix.includes("<extension-id>"));

  const buttons = [...box.querySelectorAll("button")] as HTMLElement[];
  await view.click(buttons.find((b) => b.textContent?.includes("Copy"))!);
  await view.click(buttons.find((b) => b.textContent?.includes("Share with your operator"))!);
  await view.settle();
  assert.equal(copied[0], fix, "Copy gives the block as shown");
  assert.match(copied[1]!, /isn't offered \(reason: redirectNotRegistered\)/);
  assert.ok(copied[1]!.includes(REDIRECT), "the message carries this extension's redirect");
  await view.unmount();
});

test("every wizard step and setting has a (?) with the member's explanation", async () => {
  const { view } = await mountWizard({});
  helpButton(view, "Which calendar");
  await view.click(view.button("Apple iCloud"));
  for (const topic of ["App-specific passwords", "Name", "What it writes", "Reading busy time back", "Contexts", "Calendar name"]) {
    helpButton(view, topic);
  }
  await view.click(helpButton(view, "App-specific passwords"));
  assert.match(view.text(), /iCloud needs an app-specific password, never your Apple ID password/);
  await view.unmount();
});

test("VTI-CAL-131: a second context shows the shared-account notice and goes into one create", async () => {
  const { a, view } = await mountWizard({
    [WRAP]: () => ({ wrappingKey: wrappingKey(), keyId: "k1", expiresAt: "2027-01-01T00:01:00Z" }),
    [CREATE]: () => ({ connector: connector() }),
  });
  await view.click(view.button("Apple iCloud"));
  assert.doesNotMatch(view.text(), /same account as the connector's other contexts/, "one context: nothing shared yet");
  const also = view.byText("label", "Also use it in work")!.querySelector("input")!;
  await view.check(also);
  const notice = view.container.querySelector('[data-testid="shared-account-notice"]');
  assert.equal(notice?.textContent, SHARED_ACCOUNT_NOTICE, "pnm's notice, word for word, before the context is added");

  const inputs = view.all("input") as HTMLInputElement[];
  await view.select(view.container.querySelector('select[aria-label="What it writes in work"]')!, "titles");
  await view.type(inputs.find((i) => i.getAttribute("aria-label") === "Calendar name in work")!, "Work things");
  await view.check(view.byText("label", "Busy time counts in work")!.querySelector("input")!);
  await view.type(inputs.find((i) => (i.placeholder ?? "").startsWith("Apple ID"))!, "ada@icloud.com");
  await view.type(inputs.find((i) => i.type === "password")!, "abcd-efgh-ijkl-mnop");
  await view.click(view.button("Seal and connect"));
  await view.settle();

  const create = a.of("connectors/create")[0]!.payload as Record<string, unknown>;
  assert.equal(create.contextId, "personal");
  assert.deepEqual(create.coverage, [
    { contextId: "personal", write: "busy" },
    { contextId: "work", write: "titles", calendarName: "Work things" },
  ]);
  assert.deepEqual(create.busy, { enabled: true, contextIds: ["personal", "work"] });
  await view.unmount();
});

test("VTI-CAL-127: the list is one, across contexts, and each card shows its contexts' calendars and their state", async () => {
  const { a, view } = await mountList({ [LIST]: { connectors: [connector()] } });
  const asked = a.of("connectors/list")[0]!.payload as Record<string, unknown>;
  assert.equal(asked.contextId, undefined, "asked with no context: every connector, once");
  const personal = view.container.querySelector('[data-testid="context-personal"]')!.textContent!;
  const work = view.container.querySelector('[data-testid="context-work"]')!.textContent!;
  assert.match(personal, /“VTI — personal” — in use/);
  assert.match(personal, /its own context/);
  assert.match(work, /“Work things” — being made/);
  assert.ok(!personal.includes("Stop using in this context"), "the own context is not dropped: the connection is removed instead");
  assert.ok(work.includes("Stop using in this context"));
  await view.unmount();
});

test("VTI-CAL-129: stopping a context confirms that its calendar and entries are deleted, then updates the coverage", async () => {
  const { a, view } = await mountList({
    [LIST]: { connectors: [connector()] },
    [UPDATE]: (p: Record<string, unknown>) => ({ connector: connector({ coverage: p.coverage }) }),
  });
  const row = view.container.querySelector('[data-testid="context-work"]')!;
  const stop = () => [...row.querySelectorAll("button")].find((b) => b.textContent?.includes("Stop using in this context")) as HTMLElement;
  await view.click(stop());
  await view.settle();
  assert.match(view.text(), /deletes the calendar it made for work at the provider \(“Work things”\), and every entry in it/);
  assert.equal(a.of("connectors/update").length, 0, "nothing changes before the confirm");
  await view.click(stop());
  await view.settle();
  const update = a.of("connectors/update")[0]!.payload as Record<string, unknown>;
  assert.deepEqual(update.coverage, [{ contextId: "personal", write: "busy" }]);
  assert.deepEqual(update.busy, { enabled: true, contextIds: ["personal"] }, "busy time stops counting there too");
  await view.unmount();
});

test("VTI-CAL-131: “Use in another context” shows the notice and adds the context to the coverage", async () => {
  const { a, view } = await mountList({
    [LIST]: { connectors: [connector()] },
    [UPDATE]: (p: Record<string, unknown>) => ({ connector: connector({ coverage: p.coverage }) }),
  });
  await view.click(view.button("Use in another context"));
  assert.equal(view.container.querySelector('[data-testid="shared-account-notice"]')?.textContent, SHARED_ACCOUNT_NOTICE);
  const choices = [...(view.container.querySelector('[role="group"][aria-label="Use in another context"] select') as HTMLSelectElement).options].map((o) => o.value);
  assert.deepEqual(choices, ["family"], "only contexts it does not already write");
  await view.click(view.button("Use it in family"));
  await view.settle();
  const update = a.of("connectors/update")[0]!.payload as Record<string, unknown>;
  assert.deepEqual(update.coverage, [
    { contextId: "personal", write: "busy" },
    { contextId: "work", write: "titles", calendarName: "Work things" },
    { contextId: "family", write: "busy" },
  ]);
  assert.equal(update.busy, undefined, "busy time is not counted there unless asked");
  await view.unmount();
});
