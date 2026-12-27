// Linking a payment account in the console: the agent's page is opened only
// when it returns here, the answer is relayed once and kept nowhere, and a link
// that stops before that leaves no half-made account.

import { test } from "node:test";
import assert from "node:assert/strict";
import { agent, h, render, PARTIES } from "./harness/dom.mjs";
import { limitsOf, minorUnits } from "../src/manager/payment-links.js";
import { PaymentsPane } from "../src/manager/panes/payments.js";

const SPEC = "https://trust-tasks.affinidi.com/spec/payments/";
const STATUS = `${SPEC}providers/status/0.1`;
const LIST = `${SPEC}instruments/list/0.1`;
const ENROL = `${SPEC}instruments/enrol/0.1`;
const AUTHORIZE = `${SPEC}instruments/authorize/0.1`;
const DELETE = `${SPEC}instruments/delete/0.1`;
const OWN = "https://abc.chromiumapp.org/payments";
const STATE = "kT9xQ2mV7pL4sR8wZ1nB5cD3";

const rail = (over: Record<string, unknown> = {}) => ({
  rail: "com.stripe.link",
  ready: true,
  testMode: true,
  enrolment: "accountLink",
  credentialKinds: ["sharedPaymentToken"],
  currencies: ["USD"],
  promptsOwnerEachPayment: true,
  ...over,
});
const instrument = (over: Record<string, unknown> = {}) => ({
  instrumentId: "ins_1",
  kind: "ownerCard",
  owner: PARTIES.holder.did,
  label: "Link",
  scope: { kind: "contextTree", path: "home" },
  status: "pending",
  rails: ["com.stripe.link"],
  ...over,
});
const page = (redirect = OWN) =>
  `https://login.link.com/auth?redirect_uri=${encodeURIComponent(redirect)}&response_type=code&state=${STATE}`;

type View = Awaited<ReturnType<typeof render>>;

async function mount(answers: Record<string, unknown>, launch: (url: string) => Promise<string>, rails = [rail()]) {
  const a = agent({
    [STATUS]: { rails },
    [LIST]: { instruments: [] },
    [ENROL]: { instrument: instrument(), ownerActionUrl: page() },
    [DELETE]: {},
    ...answers,
  });
  const opened: string[] = [];
  const way = { redirectUri: OWN, launch: async (url: string) => (opened.push(url), launch(url)) };
  const view = await render(h(PaymentsPane, { parties: PARTIES, contexts: ["home"], way }), {
    chrome: { runtime: { sendMessage: a.sendMessage } },
  });
  await view.settle();
  await view.settle();
  return { a, view, opened };
}

const field = (view: View, label: string) => view.all(`[aria-label="${label}"]`)[0]!;

async function fill(view: View) {
  await view.type(field(view, "Name"), "Link");
  await view.select(field(view, "Where it may be used"), "home");
  await view.type(field(view, "Most for one payment"), "50");
  for (const [w, amount, count] of [["day", "100", "10"], ["week", "500.5", "40"], ["month", "1000", "120"]] as const) {
    await view.type(field(view, `Most in a ${w}`), amount);
    await view.type(field(view, `Payments in a ${w}`), count);
  }
}

async function press(view: View) {
  await view.click(view.button("Link an account"));
  for (let i = 0; i < 4; i++) await view.settle();
}

const sent = (a: ReturnType<typeof agent>, type: string) => a.calls.filter((k) => k.type === type).map((k) => k.payload);

test("an approved link is relayed with its state, once, and the code is on no screen", async () => {
  const { a, view, opened } = await mount(
    { [AUTHORIZE]: { instrument: instrument({ status: "active", brand: "visa", lastFour: "4242" }) } },
    async () => `${OWN}?code=c_SECRET&state=${STATE}`,
  );
  assert.match(view.text(), /test mode: no money moves/);
  await fill(view);
  await press(view);
  assert.deepEqual(opened, [page()]);
  assert.deepEqual(sent(a, ENROL), [
    {
      label: "Link",
      railId: "com.stripe.link",
      scope: { kind: "contextTree", path: "home" },
      policy: {
        lines: [
          {
            currency: "USD",
            perPayment: 5_000,
            day: { amount: 10_000, count: 10 },
            week: { amount: 50_050, count: 40 },
            month: { amount: 100_000, count: 120 },
          },
        ],
      },
      redirectUri: OWN,
    },
  ]);
  assert.deepEqual(sent(a, AUTHORIZE), [{ instrumentId: "ins_1", state: STATE, code: "c_SECRET" }]);
  assert.deepEqual(sent(a, DELETE), []);
  assert.match(view.text(), /Link: linked and ready/);
  assert.doesNotMatch(view.container.innerHTML, /c_SECRET/);
  await view.unmount();
});

test("a link that stops before the answer is sent relays nothing and is removed", async () => {
  const stops: [string, () => Promise<string>, RegExp][] = [
    ["declined", async () => `${OWN}?error=access_denied&state=${STATE}`, /You did not approve the link/],
    ["another state", async () => `${OWN}?code=c_SECRET&state=not-the-one-asked-for`, /different request/],
    ["window closed", async () => Promise.reject(new Error("The user did not approve access.")), /did not approve access/],
  ];
  for (const [name, launch, words] of stops) {
    const { a, view } = await mount({}, launch);
    await fill(view);
    await press(view);
    assert.deepEqual(sent(a, AUTHORIZE), [], name);
    assert.deepEqual(sent(a, DELETE), [{ instrumentId: "ins_1" }], name);
    assert.match(view.text(), words, name);
    assert.doesNotMatch(view.container.innerHTML, /c_SECRET/, name);
    await view.unmount();
  }
});

test("a provider that returns to another app's page is never opened", async () => {
  const { a, view, opened } = await mount(
    { [ENROL]: { instrument: instrument(), ownerActionUrl: page("https://keyring.example/linked") } },
    async () => assert.fail("opened"),
  );
  await fill(view);
  await press(view);
  assert.deepEqual(opened, []);
  assert.deepEqual(sent(a, DELETE), [{ instrumentId: "ins_1" }]);
  assert.match(view.text(), /keyring\.example\/linked/);
  assert.match(view.text(), /abc\.chromiumapp\.org\/payments/);
  await view.unmount();
});

test("an agent that does not list this wallet's address is told apart, and the address to add is shown", async () => {
  const { a, view, opened } = await mount({}, async () => assert.fail("opened"));
  const answer = a.sendMessage;
  // The pane reads the code, never the words.
  (globalThis as unknown as { chrome: { runtime: { sendMessage: unknown } } }).chrome.runtime.sendMessage = async (m: {
    params: { type: string };
  }) => {
    const reply = await answer(m);
    return m.params.type === ENROL ? { ok: false, error: "refused", code: "payments:redirectNotAllowed" } : reply;
  };
  await fill(view);
  await press(view);
  assert.deepEqual(opened, []);
  assert.deepEqual(sent(a, DELETE), [], "nothing was made, so nothing is removed");
  assert.match(view.text(), /set up to finish linking in another app/);
  assert.match(view.text(), /To link here, .*abc\.chromiumapp\.org\/payments/);
  await view.unmount();
});

test("once the answer is sent, a refusal removes nothing: the agent may have linked it", async () => {
  const { a, view } = await mount(
    {
      [AUTHORIZE]: () => {
        throw new Error("the provider could not be reached");
      },
    },
    async () => `${OWN}?code=c_SECRET&state=${STATE}`,
  );
  await fill(view);
  await press(view);
  assert.equal(sent(a, AUTHORIZE).length, 1, "never sent twice");
  assert.deepEqual(sent(a, DELETE), []);
  assert.match(view.text(), /could not be reached/);
  assert.equal(sent(a, LIST).length, 2, "and the list is read again");
  await view.unmount();
});

test("nothing is asked of the agent until a name, a place and every limit are given", async () => {
  const { a, view } = await mount({}, async () => assert.fail("opened"));
  await press(view);
  assert.match(view.text(), /Give the account a name/);
  await view.type(field(view, "Name"), "Link");
  await press(view);
  assert.match(view.text(), /Choose where it may be used/, "the widest place is never the default");
  await view.select(field(view, "Where it may be used"), "home");
  await press(view);
  assert.match(view.text(), /Give the most one payment may be/);
  assert.deepEqual(sent(a, ENROL), []);
  await view.unmount();
});

test("only a ready account-link provider is offered, and only the owner's account can be removed", async () => {
  const { view } = await mount(
    {
      [LIST]: {
        instruments: [
          instrument({ owner: "did:key:zSomeoneElse", label: "Theirs", status: "active" }),
          instrument({ instrumentId: "ins_2", label: "Shared", governance: { kind: "administrators" } }),
        ],
      },
    },
    async () => assert.fail("opened"),
    [rail({ ready: false, detail: "no secret" }), rail({ rail: "com.stripe.card", enrolment: "hostedPage" })],
  );
  assert.match(view.text(), /no provider ready that links an account/);
  assert.match(view.text(), /Theirs/);
  assert.equal(view.byText("button", "Remove"), undefined);
  await view.unmount();
});

test("an amount is read digit by digit in the currency's own smallest unit", () => {
  assert.equal(minorUnits("50", "USD"), 5_000);
  assert.equal(minorUnits("0.29", "USD"), 29);
  assert.equal(minorUnits("1.1", "USD"), 110);
  assert.equal(minorUnits("500", "JPY"), 500);
  for (const [typed, currency] of [["1.234", "USD"], ["1.5", "JPY"], ["-1", "USD"], ["1e3", "USD"], ["1,000", "USD"], ["", "USD"], ["9999999999999", "USD"]]) {
    assert.equal(minorUnits(typed!, currency!), null, `${typed} ${currency}`);
  }
  const w = { amount: "10", count: "1" };
  const form = { currency: "USD", perPayment: "5", day: w, week: w, month: w };
  assert.ok("limits" in limitsOf(form));
  assert.ok("problem" in limitsOf({ ...form, perPayment: "0" }));
  assert.ok("problem" in limitsOf({ ...form, week: { ...w, count: "0" } }));
  assert.ok("problem" in limitsOf({ ...form, month: { ...w, amount: "" } }));
});
