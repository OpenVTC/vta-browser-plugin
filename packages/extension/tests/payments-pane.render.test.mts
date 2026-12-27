// Linking a payment account in the console: the agent's page is opened only
// when it returns here, the answer is relayed once and kept nowhere, and a link
// that stops stays at the agent, to continue or to give up.

import { test } from "node:test";
import assert from "node:assert/strict";
import { agent, h, render, PARTIES } from "./harness/dom.mjs";
import { limitsOf, minorUnits } from "../src/manager/payment-links.js";
import { PaymentsPane } from "../src/manager/panes/payments.js";

const SPEC = "https://trust-tasks.affinidi.com/spec/payments/";
const STATUS = `${SPEC}providers/status/0.1`;
const LIST = `${SPEC}instruments/list/0.1`;
const GET = `${SPEC}instruments/get/0.1`;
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
const page = (redirect = OWN, state = STATE) =>
  `https://login.link.com/auth?redirect_uri=${encodeURIComponent(redirect)}&response_type=code&state=${state}`;
const refusal = (code: string) => () => {
  throw Object.assign(new Error("refused"), { code });
};

type View = Awaited<ReturnType<typeof render>>;

/** The relay's answer to a send that threw: the words and the code. */
const relay = (send: (m: unknown) => Promise<unknown>) => (m: unknown) =>
  send(m).catch((e: Error & { code?: string }) => ({ ok: false, error: e.message, ...(e.code ? { code: e.code } : {}) }));

async function mount(answers: Record<string, unknown>, launch: (url: string) => Promise<string>, rails = [rail()]) {
  const a = agent({
    [STATUS]: { rails },
    [LIST]: { instruments: [] },
    [ENROL]: { instrument: instrument(), ownerActionUrl: page() },
    [GET]: { instrument: instrument(), policy: { lines: [] }, ownerActionUrl: page() },
    [DELETE]: {},
    ...answers,
  });
  const opened: string[] = [];
  const way = { redirectUri: OWN, launch: async (url: string) => (opened.push(url), launch(url)) };
  const view = await render(h(PaymentsPane, { parties: PARTIES, contexts: ["home"], way }), {
    chrome: { runtime: { sendMessage: relay(a.sendMessage) } },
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

async function press(view: View, button = "Link an account") {
  await view.click(view.button(button));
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

test("a link that stops before the answer is sent relays nothing, and stays to be continued", async () => {
  const stops: [string, () => Promise<string>, RegExp][] = [
    ["declined", async () => `${OWN}?error=access_denied&state=${STATE}`, /You did not approve the link/],
    ["another state", async () => `${OWN}?code=c_SECRET&state=not-the-one-asked-for`, /different request/],
    ["window closed", async () => Promise.reject(new Error("The user did not approve access.")), /did not approve access\. It stays/],
  ];
  for (const [name, launch, words] of stops) {
    const { a, view } = await mount({}, launch);
    await fill(view);
    await press(view);
    assert.deepEqual(sent(a, AUTHORIZE), [], name);
    assert.deepEqual(sent(a, DELETE), [], name);
    assert.match(view.text(), words, name);
    assert.match(view.text(), /stays in your list as not finished/, name);
    assert.doesNotMatch(view.container.innerHTML, /c_SECRET/, name);
    await view.unmount();
  }
});

/** The pane as it is after a restart: one account "not finished", nothing else known. */
const unfinished = (answers: Record<string, unknown>, launch: (url: string) => Promise<string>, item = instrument()) =>
  mount({ [LIST]: { instruments: [item] }, ...answers }, launch);

test("an account not finished is continued from the page the agent gives now, with that page's state", async () => {
  const fresh = "fRe5hStAtE0123456789abcd";
  let done = false;
  const { a, view, opened } = await mount(
    {
      [LIST]: () => ({ instruments: [instrument(done ? { status: "active", lastFour: "4242" } : {})] }),
      [GET]: { instrument: instrument(), policy: { lines: [] }, ownerActionUrl: page(OWN, fresh) },
      [AUTHORIZE]: () => ((done = true), { instrument: instrument({ status: "active" }) }),
    },
    async () => `${OWN}?code=c_SECRET&state=${fresh}`,
  );
  await press(view, "Continue");
  assert.deepEqual(sent(a, GET), [{ instrumentId: "ins_1" }]);
  assert.deepEqual(opened, [page(OWN, fresh)]);
  assert.deepEqual(sent(a, AUTHORIZE), [{ instrumentId: "ins_1", state: fresh, code: "c_SECRET" }]);
  assert.deepEqual([sent(a, ENROL), sent(a, DELETE)], [[], []]);
  assert.match(view.text(), /••4242\s*ready/, "the list is read again");
  assert.equal(view.byText("button", "Continue"), undefined);
  assert.doesNotMatch(view.container.innerHTML, /c_SECRET|login\.link\.com|fRe5h/);
  await view.unmount();
});

test("an answer the agent refuses, or that lapsed, is sent once and the account can be continued again", async () => {
  for (const [code, words] of [
    ["payments:authorizationRefused", /page was too old, or its answer was already used/],
    ["payments:railUnavailable", /could not finish with the provider/],
  ] as const) {
    const { a, view } = await unfinished({ [AUTHORIZE]: refusal(code) }, async () => `${OWN}?code=c_SECRET&state=${STATE}`);
    await press(view, "Continue");
    assert.equal(sent(a, AUTHORIZE).length, 1, code);
    assert.deepEqual(sent(a, DELETE), [], code);
    assert.match(view.text(), words);
    assert.match(view.text(), /stays in your list as not finished/);
    assert.ok(view.byText("button", "Continue"), "and it can be tried again");
    await view.unmount();
  }
});

test("one finished in another tab is shown as it stands, before the page is opened or after it is closed", async () => {
  const active = instrument({ status: "active", lastFour: "4242" });
  // Finished before Continue is pressed: nothing is opened.
  const before = await unfinished({ [GET]: { instrument: active, policy: { lines: [] } } }, async () => assert.fail("opened"));
  await press(before.view, "Continue");
  assert.deepEqual(before.opened, []);
  assert.equal(sent(before.a, LIST).length, 2, "the list is read again");
  await before.view.unmount();
  // Finished while this tab's page was open, which is then closed.
  let reads = 0;
  const during = await unfinished(
    {
      [GET]: () =>
        reads++ === 0
          ? { instrument: instrument(), policy: { lines: [] }, ownerActionUrl: page() }
          : { instrument: active, policy: { lines: [] } },
    },
    async () => Promise.reject(new Error("The user did not approve access.")),
  );
  await press(during.view, "Continue");
  assert.doesNotMatch(during.view.text(), /did not approve access/);
  assert.equal(sent(during.a, LIST).length, 2);
  await during.view.unmount();
});

test("one started in another app is not opened here, and one with no page says so", async () => {
  const other = await unfinished(
    { [GET]: { instrument: instrument(), policy: { lines: [] }, ownerActionUrl: page("https://keyring.example/linked") } },
    async () => assert.fail("opened"),
  );
  await press(other.view, "Continue");
  assert.match(other.view.text(), /started in another app.*keyring\.example\/linked/);
  await other.view.unmount();
  const none = await unfinished({ [GET]: { instrument: instrument(), policy: { lines: [] } } }, async () => assert.fail("opened"));
  await press(none.view, "Continue");
  assert.match(none.view.text(), /gave no page to finish at/);
  await none.view.unmount();
});

test("giving up is the owner's own act, on what the agent says now", async () => {
  const { a, view } = await unfinished({}, async () => assert.fail("opened"));
  await press(view, "Give up and remove");
  assert.match(view.text(), /never finished\. Giving up removes it, with the limits you set/);
  assert.deepEqual(sent(a, DELETE), [], "nothing is removed until it is confirmed");
  assert.doesNotMatch(view.container.innerHTML, /login\.link\.com/);
  await press(view, "Give up and remove");
  assert.deepEqual(sent(a, DELETE), [{ instrumentId: "ins_1" }]);
  await view.unmount();
  // Another tab finished it: the owner is told it is a working account now.
  const late = await unfinished(
    { [GET]: { instrument: instrument({ status: "active" }), policy: { lines: [] } } },
    async () => assert.fail("opened"),
  );
  await press(late.view, "Give up and remove");
  assert.match(late.view.text(), /Link is ready\. Once removed it can pay for nothing more/);
  await late.view.unmount();
});

test("only the owner's account at a provider that links one can be continued", async () => {
  for (const item of [
    instrument({ rails: ["com.stripe.card"] }),
    instrument({ owner: "did:key:zSomeoneElse" }),
    instrument({ status: "active" }),
  ]) {
    const { view } = await unfinished({}, async () => assert.fail("opened"), item);
    assert.equal(view.byText("button", "Continue"), undefined);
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
  assert.deepEqual(sent(a, DELETE), [], "it stays, for that app or for the owner to remove");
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
