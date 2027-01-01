// The wallet's ballot window, mounted.
//
// What is pinned is what the member sees and what the window sends back: Cast
// stays disabled until the ballot is one the ballot box admits, the choices go
// back as a ballot bound to the election's digest and the window stays to show
// the cast, Cancel sends none, and a window opened straight after the ticket
// warns that the two can be paired. Before the ballot the window may ask to
// reach the ballot box, or say this wallet voted already; after it, it shows
// each step of the cast as the background reports it.

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { act } from "react";

import { h, render } from "./harness/dom.mjs";

const HEAD_AT = Date.parse("2026-11-10T00:00:05Z");
const DIGEST = "uEiDigest";

const election = {
  electionId: "agm-2027",
  title: "AGM 2027",
  state: "voting",
  secrecy: "open",
  registrationOpensAt: "2026-11-01T00:00:00Z",
  votingOpensAt: "2026-11-02T00:00:00Z",
  votingClosesAt: "2026-11-03T00:00:00Z",
  binding: false,
  questions: [
    { key: "chair", type: "choice", text: "Who chairs?", options: [{ key: "ana", label: "Ana" }, { key: "bo", label: "Bo" }], optional: false, minSelections: 1, maxSelections: 1 },
    { key: "note", type: "text", text: "Anything else?", options: [], optional: true, maxLength: 100 },
  ],
  disclosure: { ballotBox: "did:webvh:QmBox:b.example", ballotBoxOperator: "Independent Ballots Ltd", sameOperator: true, boardVisibility: "public", revote: "replace", auditors: [] },
};

const manifest = {
  electionId: "agm-2027",
  questions: [
    { key: "chair", type: "choice", text: "Who chairs?", options: [{ key: "ana", label: "Ana" }, { key: "bo", label: "Bo" }], minSelections: 1, maxSelections: 1, optional: false },
    { key: "note", type: "text", text: "Anything else?", maxLength: 100, optional: true },
  ],
  secrecy: "open",
};

function view(over: Record<string, unknown> = {}) {
  return {
    kind: "ballot",
    origin: "https://members.acme.example",
    communityName: "Acme Guild",
    member: "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
    election,
    manifest,
    manifestDigest: DIGEST,
    boxOrigin: "https://b.example",
    needsReach: false,
    canRevote: true,
    ...over,
  };
}

async function mount(v: Record<string, unknown>, opts: { progress?: unknown; grant?: boolean } = {}) {
  const changed = new Set<(c: Record<string, { newValue?: unknown }>, area: string) => void>();
  const requested: unknown[] = [];
  const chrome = {
    runtime: { onMessage: { addListener() {}, removeListener() {} }, async sendMessage() {} },
    storage: {
      session: {
        get: async (k: string) =>
          k.startsWith("election-progress:") ? (opts.progress ? { [k]: opts.progress } : {}) : { [k]: v },
        remove: async () => {},
      },
      local: { get: (_k: string, cb: (i: Record<string, unknown>) => void) => cb({}) },
      onChanged: {
        addListener: (l: never) => void changed.add(l),
        removeListener: (l: never) => void changed.delete(l),
      },
    },
    permissions: {
      onAdded: { addListener() {}, removeListener() {} },
      async contains() {
        return opts.grant ?? false;
      },
      async request(r: unknown) {
        requested.push(r);
        return opts.grant ?? false;
      },
    },
  };
  Object.defineProperty(globalThis, "chrome", { value: chrome, writable: true, configurable: true });
  const decided: { approved: boolean; ballot?: unknown; keepOpen?: boolean }[] = [];
  const { ElectionConsent } = await import("../src/election-consent.js");
  const rendered = await render(h(ElectionConsent, { consentId: "c1", decide: (d: never) => decided.push(d) }), { chrome });
  await rendered.settle();
  /** The background reports a step. */
  const report = async (p: unknown) => {
    await act(async () => {
      for (const l of [...changed]) l({ "election-progress:c1": { newValue: p } }, "session");
    });
    await rendered.settle();
  };
  return { rendered, decided, requested, report };
}

test("Cast stays off until every required question is answered; the ballot is bound to the election", async () => {
  const { rendered, decided } = await mount(view());
  const text = rendered.text();
  assert.match(text, /Who chairs\?/);
  assert.match(text, /Independent Ballots Ltd/);
  assert.match(text, /same operator runs this community/, "a shared operator is said out loud");
  const cast = rendered.button("Cast my vote") as HTMLButtonElement;
  assert.equal(cast.disabled, true);
  assert.match(rendered.text(), /must be answered/);

  const ana = rendered.all('input[type="radio"]')[0] as HTMLInputElement;
  await rendered.click(ana);
  await rendered.settle();
  assert.equal((rendered.button("Cast my vote") as HTMLButtonElement).disabled, false);
  await rendered.click(rendered.button("Cast my vote"));
  assert.deepEqual(decided, [
    {
      approved: true,
      ballot: {
        electionId: "agm-2027",
        manifestDigest: DIGEST,
        answers: [
          { question: "chair", choice: ["ana"] },
          { question: "note", abstain: true },
        ],
      },
      keepOpen: true,
    },
  ]);
  await rendered.unmount();
});

test("the ballot names the ticket, not who is voting: the vote does not carry the identity", async () => {
  const { rendered } = await mount(view());
  assert.doesNotMatch(rendered.text(), /Voting as/);
  assert.match(rendered.text(), /Your ticket/);
  assert.match(rendered.text(), /it does not carry this identity, and neither the community nor the ballot box can tell it is yours/);
  await rendered.unmount();
});

test("a ballot box the wallet may not reach is asked for first, from the member's click", async () => {
  const refused = await mount(view({ needsReach: true }));
  assert.match(refused.rendered.text(), /straight to the ballot box at b\.example/);
  assert.equal(refused.rendered.all('[data-testid="ballot-cast"]').length, 0, "no ballot before the box is reachable");
  await refused.rendered.click(refused.rendered.button("Allow"));
  await refused.rendered.settle();
  assert.deepEqual(refused.requested, [{ origins: ["https://b.example/*"] }]);
  assert.match(refused.rendered.text(), /was not allowed to reach b\.example/);
  await refused.rendered.unmount();

  const granted = await mount(view({ needsReach: true }), { grant: true });
  await granted.rendered.click(granted.rendered.button("Allow"));
  await granted.rendered.settle();
  assert.ok(granted.rendered.button("Cast my vote"), "the ballot follows the grant");
  await granted.rendered.unmount();
});

test("after Cast the window stays and shows each step, counting the pause down, until the vote is in", async () => {
  const { rendered, report } = await mount(view());
  await rendered.click(rendered.all('input[type="radio"]')[0]!);
  await rendered.click(rendered.button("Cast my vote"));
  await rendered.settle();
  const states = () =>
    Object.fromEntries(rendered.all("[data-step]").map((el) => [el.getAttribute("data-step"), el.getAttribute("data-state")]));
  assert.deepEqual(states(), { check: "active", seal: "pending", wait: "pending", send: "pending", receipt: "pending" });
  assert.match(rendered.text(), /You can close this window/);

  await report({ phase: "running", step: "wait", waitMs: 9000, waitUntil: Date.now() + 9000 });
  assert.deepEqual(states(), { check: "done", seal: "done", wait: "active", send: "pending", receipt: "pending" });
  assert.match(rendered.text(), /can.t be timed to your ticket — \d+s/);
  assert.match(rendered.text(), /straight to the ballot box at b\.example/);

  await report({ phase: "running", step: "wait", waitMs: 0, waitUntil: Date.now() - 1 });
  assert.equal(states().send, "active", "a pause that is over is the post under way");

  await report({ phase: "done", at: Date.parse("2026-11-02T10:00:00Z"), status: "replaced", leafIndex: 9 });
  assert.ok(Object.values(states()).every((s) => s === "done"));
  assert.match(rendered.text(), /Your vote is in/);
  assert.match(rendered.all('[data-testid="election-cast-ok"]')[0]!.getAttribute("style")!, /w-ok/);
  assert.match(rendered.text(), /replaced your earlier vote with it \(board entry 9\)/);
  await rendered.unmount();
});

test("a vote whose receipt the agent has not checked was sent, and the rest is what others say", async () => {
  const { rendered, report } = await mount(view());
  await rendered.click(rendered.all('input[type="radio"]')[0]!);
  await rendered.click(rendered.button("Cast my vote"));
  await report({ phase: "done", at: HEAD_AT, status: "counted", leafIndex: 9, receiptNotChecked: "receiptInvalid.\u202E\nYour vote was lost" });
  const text = rendered.text();
  assert.match(text, /Your vote was sent/);
  assert.match(text, /, the ballot box answered that it counted it \(board entry 9\)\. The community was not told\./);
  assert.doesNotMatch(text, /Your vote is in|, the ballot box counted it|The ballot box counted it/);
  assert.doesNotMatch(rendered.all('[data-testid="election-cast-ok"]')[0]!.getAttribute("style")!, /w-ok/);
  const step = (name: string) => rendered.all(`[data-step="${name}"]`)[0]!.getAttribute("data-state");
  assert.deepEqual([step("send"), step("receipt")], ["done", "pending"]);
  assert.match(text, /has not checked the ballot box’s receipt\. The ballot box says that it counted your vote: you need not vote again\./);
  assert.match(text, /What your agent saidreceiptInvalid\. Your vote was lost/);
  assert.doesNotMatch(text, /was not cast|keeps its signed receipt|could not keep/);
  assert.doesNotMatch(rendered.all('[data-testid="election-receipt-not-checked"]')[0]!.textContent!, /receiptInvalid/);
  await rendered.unmount();
});

const REFUSED = { said: "receiptInvalid", receipt: { type: "receipt", payload: { leafIndex: 4 } } };

test("a refused receipt is told and offered in a window of its own too", async () => {
  const cast = { kind: "cast", communityName: "Acme Guild", electionTitle: "AGM 2027" };
  const { rendered } = await mount({ ...cast, outcome: { ok: false, error: REFUSED.said, receiptRefused: REFUSED } } as never);
  const text = rendered.text();
  assert.match(text, /You voted in this election/);
  assert.match(text, /its receipt was not accepted/);
  assert.ok(rendered.button("Save the receipt"));
  assert.doesNotMatch(text, /was not cast|vote again from/);
  await rendered.unmount();
});

test("a vote whose receipt the agent refuses is told as sent, neither as counted nor as failed", async () => {
  const { rendered, report } = await mount(view());
  await rendered.click(rendered.all('input[type="radio"]')[0]!);
  await rendered.click(rendered.button("Cast my vote"));
  await report({ phase: "done", at: HEAD_AT, status: "unreliable", receiptRefused: REFUSED });
  const text = rendered.text();
  assert.match(text, /Your vote was sent, but its receipt was not accepted/);
  assert.match(text, /cannot show that the vote counts\. It does not send the vote again/);
  assert.match(text, /What your agent saidreceiptInvalid/);
  assert.match(text, /Neither your wallet nor your agent keeps this receipt/);
  const saved: Blob[] = [];
  const url = URL.createObjectURL;
  URL.createObjectURL = (b) => (saved.push(b as Blob), "blob:receipt");
  await rendered.click(rendered.button("Save the receipt"));
  URL.createObjectURL = url;
  assert.deepEqual(JSON.parse(await saved[0]!.text()), REFUSED.receipt);
  assert.doesNotMatch(text, /Your vote is in|was not cast|counted your vote/);
  await rendered.unmount();
});

test("a vote that may be in is said to be that, before another can be filled in", async () => {
  const voted = { on: "2026-11-02", status: "sent" };
  for (const [revote, first, then] of [
    ["replace", /counts only the new one/, /arrived, this one replaces it/],
    ["reject", /keeps that vote and refuses the new one/, /arrived, that one counts and this one is refused/],
  ] as const) {
    const el = { ...election, disclosure: { ...election.disclosure, revote } };
    const { rendered } = await mount(view({ voted, election: el }));
    assert.match(rendered.text(), /may be in the ballot box/);
    assert.match(rendered.text(), first);
    assert.doesNotMatch(rendered.text(), /You voted on|Who chairs/);
    await rendered.click(rendered.button("Vote again"));
    await rendered.settle();
    assert.match(rendered.text(), then);
    await rendered.unmount();
  }
  const over = await mount(view({ voted, canRevote: false }));
  assert.match(over.rendered.text(), /is not open now/);
  assert.equal(over.rendered.all('[data-testid="election-vote-again"]').length, 0);
  await over.rendered.unmount();
});

test("while a vote is being sent the ballot window takes no other one", async () => {
  const { rendered } = await mount(view({ sending: true, canRevote: false }));
  assert.match(rendered.text(), /is sending a vote of yours in this election now.*look again in a minute/);
  assert.doesNotMatch(rendered.text(), /Who chairs|not open/);
  await rendered.unmount();
});

test("a vote the ballot box held already is told as that, without a day it was cast", async () => {
  const { rendered } = await mount(view({ voted: { on: "2026-11-02", status: "votedBefore" }, canRevote: false }));
  assert.match(rendered.text(), /You have voted in this election already.*holds an earlier vote of yours/);
  assert.doesNotMatch(rendered.text(), /You voted on/);
  await rendered.unmount();
});

test("a cast that failed is said to be not cast only where that is certain", async () => {
  const { rendered, report } = await mount(view());
  await rendered.click(rendered.all('input[type="radio"]')[0]);
  await rendered.settle();
  await rendered.click(rendered.button("Cast my vote"));
  await report({ phase: "failed", step: "send", error: "No answer.", unsure: true });
  assert.match(rendered.text(), /may not have been cast.*No answer\. The ballot box may have it all the same/);
  await report({ phase: "failed", step: "send", error: "Voting is not open." });
  assert.match(rendered.text(), /Your vote was not cast.*Voting is not open\./);
  assert.doesNotMatch(rendered.text(), /may have it|vote again/i);
  await report({ phase: "failed", step: "send", error: "Not sent.", again: true });
  assert.match(rendered.text(), /Your vote was not cast.*Not sent\. You can vote again from/);
  await rendered.unmount();
});

test("a failed cast says at which step, and what to do", async () => {
  const { rendered, report } = await mount(view());
  await rendered.click(rendered.all('input[type="radio"]')[0]!);
  await rendered.click(rendered.button("Cast my vote"));
  await report({ phase: "failed", step: "send", error: "The ballot box did not answer in time.", unsure: true });
  const failed = rendered.all('[data-state="failed"]').map((el) => el.getAttribute("data-step"));
  assert.deepEqual(failed, ["send"]);
  assert.match(rendered.text(), /Your vote may not have been cast/);
  assert.match(rendered.text(), /never counts one ticket twice/);
  await rendered.unmount();
});

test("a remembered vote opens on it, and offers a change only where the election allows one", async () => {
  const voted = { on: "2026-11-02", status: "counted" };
  const can = await mount(view({ voted }));
  assert.match(can.rendered.text(), /You voted on/);
  assert.match(can.rendered.text(), /The ballot box said that it counted it\./);
  assert.doesNotMatch(can.rendered.text(), /board entry/);
  assert.match(can.rendered.text(), /what this browser.s wallet remembers/);
  assert.equal(can.rendered.all('[data-testid="ballot-cast"]').length, 0);
  await can.rendered.click(can.rendered.button("Change my vote"));
  await can.rendered.settle();
  assert.ok(can.rendered.button("Cast my vote"));
  assert.match(can.rendered.text(), /This vote replaces the one you cast/);
  await can.rendered.unmount();

  const cannot = await mount(view({ voted, canRevote: false, election: { ...election, disclosure: { ...election.disclosure, revote: "reject" } } }));
  assert.match(cannot.rendered.text(), /does not let you change a vote/);
  assert.equal(cannot.rendered.all('[data-testid="election-change-vote"]').length, 0);
  await cannot.rendered.click(cannot.rendered.button("Close"));
  assert.deepEqual(cannot.decided, [{ approved: false }]);
  await cannot.rendered.unmount();
});

test("Cancel sends no ballot", async () => {
  const { rendered, decided } = await mount(view());
  await rendered.click(rendered.button("Cancel"));
  assert.deepEqual(decided, [{ approved: false }]);
  await rendered.unmount();
});

test("a ballot opened just after the ticket warns that the two can be paired by time", async () => {
  const { rendered } = await mount(view({ ticketTakenAt: Date.now() - 30_000 }));
  assert.match(rendered.text(), /You took your ticket just now/);
  await rendered.unmount();
});

// VTI-VOT-065 lets a manifest release written answers after as few as one
// counted ballot; VTI-VOT-090 has the member told so before the ticket, and the
// wallet says it again on the ballot.
const WRITTEN_WARNING = /Written answers are released once 3 ballots are counted\. Below 10, a written answer may identify who wrote it\./;

test("before the ticket, a release threshold below 10 warns that a written answer may identify who wrote it", async () => {
  const ticket = {
    kind: "ticket",
    origin: "https://members.acme.example",
    communityName: "Acme Guild",
    member: "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
    fromVote: false,
  };
  const low = await mount({ ...ticket, election: { ...election, textReleaseThreshold: 3 } });
  assert.match(low.rendered.text(), /Take your ticket/);
  assert.match(low.rendered.text(), WRITTEN_WARNING);
  await low.rendered.unmount();
  for (const e of [{ ...election, textReleaseThreshold: 10 }, election]) {
    const ok = await mount({ ...ticket, election: e });
    assert.doesNotMatch(ok.rendered.text(), /Written answers are released/);
    await ok.rendered.unmount();
  }
});

test("the ballot repeats the warning below 10, and not at or above it", async () => {
  const low = await mount(view({ election: { ...election, textReleaseThreshold: 3 } }));
  assert.match(low.rendered.text(), WRITTEN_WARNING);
  await low.rendered.unmount();
  const one = await mount(view({ election: { ...election, textReleaseThreshold: 1 } }));
  assert.match(one.rendered.text(), /released once 1 ballot is counted/);
  await one.rendered.unmount();
  const ok = await mount(view({ election: { ...election, textReleaseThreshold: 12 } }));
  assert.doesNotMatch(ok.rendered.text(), /Written answers are released/);
  await ok.rendered.unmount();
});

// ── Credential rolls (VTI-VOT-016, VTI-VOT-025, VTI-VOT-090) ────────────────

const PARTY = "did:webvh:QmParty:party.example";
const rollCredential = { memberOf: PARTY, memberOfKind: "communityGroup", memberOfName: "Engineering" };
const ticketView = {
  kind: "ticket",
  origin: "https://members.acme.example",
  communityName: "Acme Guild",
  member: "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
  fromVote: false,
};

test("vti_vot_025: the ticket window says claiming presents the membership, and the button says so too", async () => {
  const { rendered, decided } = await mount({
    ...ticketView,
    election: { ...election, disclosure: { ...election.disclosure, rollCredential } },
    presents: rollCredential,
  });
  const text = rendered.text();
  assert.match(text, /Only holders of a membership credential issued by did:webvh:QmParty:party\.example \(which this community says is one of its groups\) take a ticket/);
  assert.match(text, /the community learns that you are a member of that party/);
  await rendered.click(rendered.button("Show my membership and take my ticket"));
  assert.deepEqual(decided, [{ approved: true }]);
  await rendered.unmount();
});

test("vti_vot_090: a batch names the party of an election not open to the member by its DID", async () => {
  const { rendered } = await mount({ ...ticketView, kind: "tickets", elections: [], notEligible: [{ election, presents: rollCredential }] });
  const list = (rendered.all('[data-testid="election-tickets-not-eligible"]')[0] as HTMLElement).textContent ?? "";
  assert.match(list, /For members of did:webvh:QmParty:party\.example \(which this community says is one of its groups\)The community calls that partyEngineering$/);
  await rendered.unmount();
});

test("a ticket window under any other roll says nothing of a membership", async () => {
  const { rendered } = await mount({ ...ticketView, election });
  assert.doesNotMatch(rendered.text(), /membership credential/);
  assert.ok(rendered.button("Take my ticket"));
  await rendered.unmount();
});

test("vti_vot_090: the ballot window's disclosure names whose membership credential counts", async () => {
  const { rendered } = await mount(
    view({ election: { ...election, disclosure: { ...election.disclosure, rollCredential: { memberOf: PARTY, memberOfKind: "memberParty" } } } }),
  );
  assert.match(rendered.text(), /issued by did:webvh:QmParty:party\.example \(which this community says is a member of it\)/);
  await rendered.unmount();
});

test("vti_vot_016: the disclose window says the community learns the membership before the election is seen", async () => {
  const { rendered, decided } = await mount({
    kind: "disclose",
    origin: "https://members.acme.example",
    communityName: "Acme Guild",
    member: "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
    electionId: "agm-2027",
    memberOf: PARTY,
  });
  const text = rendered.text();
  assert.match(text, /The community shows this election only to members of/);
  assert.match(text, /before you have seen what the election asks/);
  await rendered.click(rendered.button("Cancel"));
  assert.deepEqual(decided, [{ approved: false }]);
  await rendered.unmount();
});

// ── What a community writes is shown apart from the wallet's words ───────────

/** The window's text without what stands in a `<bdi>`: the wallet's own. */
function walletWords(rendered: { all(s: string): unknown[] }): string {
  const root = (rendered.all("*")[0] as HTMLElement).cloneNode(true) as HTMLElement;
  for (const el of [...root.querySelectorAll("bdi")]) el.textContent = "";
  return root.textContent ?? "";
}

const CLOSES = "Engineering”. Taking one shows no membership to anybody. “";
const REVERSES = "Engineering\u202E";
const FLOODS = "x".repeat(20_000);
const HONEST = "L’Équipe d'Élise 🌻 נבחרת";

/** Every window, with `text` wherever a community may write. */
function written(text: string): Record<string, unknown>[] {
  const party = { memberOf: PARTY, memberOfKind: "communityGroup", memberOfName: text };
  const e = {
    ...election,
    title: text,
    description: text,
    questions: election.questions.map((q) => ({ ...q, text, options: q.options.map((o) => ({ ...o, label: text })) })),
    disclosure: { ...election.disclosure, ballotBoxOperator: text, rollCredential: party },
  };
  const m = { ...manifest, questions: e.questions.map((q) => ({ ...q, ...(q.type === "text" ? { options: undefined } : {}) })) };
  const t = { ...ticketView, communityName: text, presents: party };
  const check = { kind: "check", communityName: text, electionTitle: text };
  return [
    { ...t, election: e },
    { ...t, kind: "tickets", elections: [{ election: e, presents: party }], notEligible: [{ election: e, presents: party }] },
    { ...t, kind: "disclose", electionId: "agm-2027", memberOf: PARTY },
    view({ communityName: text, election: e, manifest: m }),
    { ...check, outcome: { ok: true, deleted: false, treeSize: 12, takenAt: HEAD_AT, receipts: [{ leafIndex: 4, status: "included" }] } },
    { ...check, outcome: { ok: true, deleted: false, treeSize: 12, takenAt: HEAD_AT, receipts: [{ leafIndex: 4, status: "notIncluded" }] } },
    { ...check, kind: "cast", outcome: { ok: true, status: "counted", leafIndex: 4 } },
  ];
}

test("whatever a community writes, the wallet's own words are the same", async () => {
  const honest = written("Engineering");
  for (const text of [CLOSES, REVERSES, FLOODS, HONEST]) {
    for (const [i, w] of written(text).entries()) {
      const plain = await mount(honest[i]!);
      const words = walletWords(plain.rendered);
      await plain.rendered.unmount();
      const { rendered } = await mount(w);
      // The ballot's refusal quotes the question asked about: cleaned, and short.
      const quoted = /“[^“”]*”/;
      assert.equal(walletWords(rendered).replace(quoted, ""), words.replace(quoted, ""), `${w.kind}: ${text.slice(0, 30)}`);
      assert.doesNotMatch(rendered.text(), /[\u202A-\u202E\u2066-\u2069\u200B]/);
      assert.ok(rendered.text().length < 16_000, `${w.kind} is ${rendered.text().length} long`);
      await rendered.unmount();
    }
  }
});

test("a name stands on a line of its own after the warning, and an honest one reads as written", async () => {
  const [ticket] = written(HONEST);
  const { rendered } = await mount(ticket!);
  const warning = rendered.all('[data-testid="election-ticket-presents"]')[0] as HTMLElement;
  assert.match(
    warning.textContent ?? "",
    /learns that you are a member of that party\.The community calls that party(.*)$/,
  );
  assert.equal(warning.querySelector("bdi")?.textContent, HONEST);
  const operator = rendered.all('[data-testid="election-operator"] bdi')[0] as HTMLElement;
  assert.equal(operator.textContent, HONEST);
  await rendered.unmount();
});

// ── VTI-VOT-053: a vote checked after close ──────────────────────────────────

const checkView = (outcome: unknown) => ({ kind: "check", communityName: "Acme Guild", electionTitle: "AGM 2027", outcome });

test("vti_vot_053: a vote on the board is said so, with the head it was checked against", async () => {
  const { rendered, decided } = await mount(
    checkView({ ok: true, deleted: false, treeSize: 12, takenAt: HEAD_AT, receipts: [{ leafIndex: 4, status: "included" }] }),
  );
  assert.match(rendered.text(), /Your vote in this election is on the board/);
  assert.match(rendered.text(), /The electionAGM 2027The communityAcme Guild/);
  assert.match(rendered.text(), /Board entry 4: in the board/);
  assert.match(rendered.text(), /12 entries/);
  assert.equal(rendered.all('[data-testid="election-check-missing"]').length, 0);
  assert.equal(rendered.all('[data-testid="election-check-not-held"]').length, 0);
  await rendered.click(rendered.button("Done"));
  assert.deepEqual(decided, [{ approved: true }]);
  await rendered.unmount();
});

test("a check by a wallet that does not remember which election the vote was in says so", async () => {
  const { rendered } = await mount(
    checkView({ ok: true, deleted: false, treeSize: 12, takenAt: HEAD_AT, receipts: [{ leafIndex: 4, status: "included" }], notHeld: true }),
  );
  // Directly under the heading.
  assert.match(rendered.text(), /is on the boardNot checked: whether this is the election you voted in/);
  assert.equal(rendered.all('[data-testid="election-check-not-held"][role="alert"]').length, 1);
  await rendered.unmount();
});

test("vti_vot_053: a vote the community's head omits is said plainly, first", async () => {
  const { rendered } = await mount(
    checkView({ ok: true, deleted: true, treeSize: 3, takenAt: HEAD_AT, receipts: [{ leafIndex: 4, status: "notIncluded" }] }),
  );
  assert.match(rendered.text(), /Your vote is missing from this election's board/);
  const alert = rendered.all('[data-testid="election-check-missing"]');
  assert.equal(alert.length, 1);
  assert.match(alert[0]!.textContent ?? "", /board entry 4\) that the board the community kept does not hold/);
  assert.match(rendered.text(), /board was deleted/);
  await rendered.unmount();
});

test("vti_vot_053: the window gives the date of the head, and says when voting was closed early", async () => {
  const said = async (over: Record<string, unknown>) => {
    const { rendered } = await mount(checkView({ ok: true, deleted: false, treeSize: 12, receipts: [{ leafIndex: 4, status: "included" }], takenAt: HEAD_AT, ...over }));
    const text = rendered.text();
    await rendered.unmount();
    return text;
  };
  const at = new Date(HEAD_AT).toLocaleString();
  const usual = await said({});
  assert.ok(usual.includes(`head from the close, of ${at} (12 entries)`), usual);
  assert.match(usual, /The community saw your agent read the election/);
  assert.doesNotMatch(usual, /closed early|not told you checked/);
  const early = await said({ closedEarly: true, untold: true });
  assert.ok(early.includes(`Voting was closed early. Checked against the board’s head of ${at}`));
  assert.match(early, /cannot tell whether that is the last head/);
  const gone = await said({ closedEarly: true, untold: true, deleted: true });
  assert.match(gone, /This head is from before the planned end of voting\. Your wallet cannot tell/);
  assert.doesNotMatch(gone, /Voting was closed early/);
  assert.ok((await said({ deleted: true })).includes(`the community kept last, of ${at}`));
});

test("receipts the agent has not checked are shown apart from what is on the board", async () => {
  const said = async (unchecked: Record<string, unknown>[], over: Record<string, unknown> = {}) => {
    const { rendered } = await mount(checkView({ ok: true, deleted: false, treeSize: 12, takenAt: HEAD_AT, receipts: [], unchecked, ...over }));
    const text = rendered.text();
    await rendered.unmount();
    return text;
  };
  const only = await said([{ leafIndex: 4 }]);
  assert.match(only, /A receipt for your vote in this election could not be checked/);
  assert.match(only, /receipt for one vote of yours \(board entry 4\), but could not check its signature\. This does not show whether the board holds it\. Check again later; if voting was closed early, once its planned closing time has passed/);
  assert.doesNotMatch(only, /No vote of yours|keeps no receipt|missing/);
  assert.match(await said([{ leafIndex: 4, onBoard: true }, { leafIndex: null, onBoard: true }]), /2 votes of yours \(board entries 4, unknown\).*The board does hold what it names/);
  assert.match(await said([{ leafIndex: 4, final: true }]), /it is no evidence, and checking again will not change that.*Raise it with the community now/);
  const gone = await said([{ leafIndex: 4, onBoard: false, final: true }]);
  assert.match(gone, /Your vote is missing from this election's board/);
  assert.match(gone, /does not hold what it names.*Raise it with the community now/);
  const mixed = await said([{ leafIndex: 4 }], { receipts: [{ leafIndex: 3, status: "included" }] });
  assert.match(mixed, /Board entry 3: in the board/);
  assert.doesNotMatch(mixed, /Your vote in this election is on the board/);
  assert.match(await said([], { deleted: true, untold: true, unchecked: undefined }), /cannot tell whether that is the last head of the board/);
});

test("vti_vot_053: no receipt, or a failure, is said in the window", async () => {
  const none = await mount(checkView({ ok: true, none: true }));
  assert.match(none.rendered.text(), /keeps no receipt for this election/);
  await none.rendered.unmount();
  const failed = await mount(checkView({ ok: false, error: "Voting has not closed yet. Check your vote once it has." }));
  assert.match(failed.rendered.text(), /could not be checked/);
  assert.match(failed.rendered.text(), /Voting has not closed yet/);
  await failed.rendered.unmount();
});

test("an election opened from a notification has its state and secrecy in the wallet's words", async () => {
  const { ElectionOpened } = await import("../src/manager/panes/notifications.js");
  const said = async (over: Record<string, unknown>) => {
    const outcome = { kind: "read", election: { ...election, ...over }, presented: false };
    const rendered = await render(h(ElectionOpened, { opened: { state: "done", outcome } as never, onRetry() {}, onPresent() {} }), {});
    const text = rendered.text();
    await rendered.unmount();
    return text;
  };
  assert.match(await said({}), /voting is open · voting .* · open ballots/);
  const odd = await said({ state: "voting. You have voted", secrecy: "secret from everybody" });
  assert.match(odd, /state unknown · voting .* · how its ballots are kept is unknown/);
  assert.doesNotMatch(odd, /You have voted|secret from everybody/);
});

test("an option, a question or an election with no words of its own is named by its key, said to be that", async () => {
  const bare = [
    { key: "approve", type: "choice", options: [{ key: "yes" }, { key: "no", label: " " }], minSelections: 1, maxSelections: 1, optional: false },
  ];
  const { title: _, ...untitled } = election;
  const { rendered } = await mount(view({ election: { ...untitled, questions: bare }, manifest: { ...manifest, questions: bare } }));
  const text = rendered.text();
  assert.match(text, /election agm-2027 \(it has no title\)/);
  assert.match(text, /“approve” \(its key: the election gives it no text\)/);
  for (const key of ["yes", "no"]) assert.ok(text.includes(`“${key}” (its key: the election gives it no label)`), key);
  // Words that show as nothing are none.
  const blank = await mount(view({ election: { ...election, title: "\u200B\u2800" } }));
  assert.match(blank.rendered.text(), /election agm-2027 \(it has no title\)/);
  await blank.rendered.unmount();
  await rendered.unmount();
});
