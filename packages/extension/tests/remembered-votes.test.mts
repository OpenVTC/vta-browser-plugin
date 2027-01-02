// What this wallet keeps of a vote, and what it removes of an earlier version's.

import test from "node:test";
import assert from "node:assert/strict";

import { RememberedVotes, SENT_NOTE_GRACE_MS, dayOf, rememberedVoteOf } from "../src/remembered-votes.ts";

const AT = Date.parse("2026-11-02T10:15:42.123Z");
const KEY = "did:webvh:QmHost:acme.example|did:key:zMember|agm-2027";
const STORED = `election-vote:${KEY}`;

/** `chrome.storage.local`, over a plain object. `before` runs ahead of each read of everything. */
function area(held: Record<string, unknown>, before: () => Promise<void> = async () => {}) {
  return {
    held,
    async get(key: string | null) {
      if (key === null) {
        const all = structuredClone(held);
        await before();
        return all;
      }
      return key in held ? { [key]: structuredClone(held[key]) } : {};
    },
    async set(items: Record<string, unknown>) {
      Object.assign(held, structuredClone(items));
    },
    async remove(keys: string[]) {
      for (const k of keys) delete held[k];
    },
  };
}
const over = (a: ReturnType<typeof area>, now?: () => number) =>
  new RememberedVotes(a as unknown as ConstructorParameters<typeof RememberedVotes>[0], now);

test("what an earlier version stored of a vote is cleaned when the worker starts, and the vote is still remembered", async () => {
  const a = area({
    [STORED]: { at: AT, status: "counted", leafIndex: 4 },
    "election-vote:other": { at: AT, status: "replaced" },
    "election-vote:broken": { leafIndex: 9 },
    "election-ticket:x": 5,
    "trusted-site:https://acme.example": { leafIndex: 1 },
  });
  const votes = over(a);
  await votes.cleaned;
  assert.deepEqual(a.held, {
    [STORED]: { on: dayOf(AT), status: "counted" },
    "election-vote:other": { on: dayOf(AT), status: "replaced" },
    "election-ticket:x": 5,
    "trusted-site:https://acme.example": { leafIndex: 1 },
  });
  assert.deepEqual(await votes.votedAt(KEY), { on: dayOf(AT), status: "counted" });
  // Again changes nothing.
  const before = structuredClone(a.held);
  await over(a).cleaned;
  assert.deepEqual(a.held, before);
});

test("nothing but the day, the outcome and the election is stored, whatever is handed over", async () => {
  const a = area({});
  await over(a).rememberVote(KEY, { on: "2026-11-02", status: "counted", leafIndex: 4, at: AT } as never);
  assert.deepEqual(a.held, { [STORED]: { on: "2026-11-02", status: "counted" } });
});

test("a vote noted as sent is kept as that, and a forgotten one is gone", async () => {
  const a = area({ "election-vote:other": { on: "2026-11-02", status: "counted" } });
  const votes = over(a);
  await votes.rememberVote(KEY, { on: "2026-11-02", status: "sent" });
  assert.deepEqual(await votes.votedAt(KEY), { on: "2026-11-02", status: "sent" });
  await votes.forgetVote(KEY);
  assert.deepEqual(Object.keys(a.held), ["election-vote:other"]);
});

test("the digest of the election voted in is kept", async () => {
  const a = area({});
  const votes = over(a);
  const vote = { on: "2026-11-02", status: "counted", manifestDigest: "zDigest" };
  await votes.rememberVote(KEY, vote);
  assert.deepEqual(await votes.votedAt(KEY), vote);
  await over(a).cleaned;
  assert.deepEqual(a.held, { [STORED]: vote });
});

test("a vote noted as sent ends a day after voting closed, at a read and when the worker starts", async () => {
  const earlier = { on: "2026-11-01", status: "counted", manifestDigest: "zDigest" };
  const sent = { on: "2026-11-02", status: "sent", manifestDigest: "zDigest", closesAt: AT };
  const counted = { on: "2026-11-02", status: "counted" };
  for (const [note, left] of [[sent, undefined], [{ ...sent, earlier }, earlier]] as const) {
    const held = { [STORED]: note, "election-vote:other": counted };
    const after = { ...(left ? { [STORED]: left } : {}), "election-vote:other": counted };

    let now = AT + SENT_NOTE_GRACE_MS - 1;
    const a = area(structuredClone(held));
    const votes = over(a, () => now);
    assert.deepEqual(await votes.votedAt(KEY), note, "until then it is told");
    now++;
    assert.deepEqual(await votes.votedAt(KEY), left);
    assert.deepEqual(a.held, after);

    const b = area(structuredClone(held));
    await over(b, () => now).cleaned;
    assert.deepEqual(b.held, after);
  }
});

test("a vote cast while the cleaning runs is not overwritten by it", async () => {
  let go!: () => void;
  const wait = new Promise<void>((r) => (go = r));
  const a = area({ [STORED]: { at: AT, status: "counted", leafIndex: 4 } }, () => wait);
  const votes = over(a);
  const cast = votes.rememberVote(KEY, { on: "2026-11-05", status: "replaced" });
  // Whatever it can do before the cleaning is over, it has done.
  await new Promise((r) => setImmediate(r));
  go();
  await Promise.all([cast, votes.cleaned]);
  assert.deepEqual(a.held[STORED], { on: "2026-11-05", status: "replaced" });
});

test("a cleaning that fails stops no vote, and a read still gives out nothing more", async (t) => {
  const said = t.mock.method(console, "error", () => {});
  const a = area({ [STORED]: { at: AT, status: "counted", leafIndex: 4 } }, () => Promise.reject(new Error("quota")));
  const votes = over(a);
  assert.deepEqual(await votes.votedAt(KEY), { on: dayOf(AT), status: "counted" });
  assert.deepEqual(a.held[STORED], { on: dayOf(AT), status: "counted" }, "the read brought it to this form");
  assert.equal(said.mock.callCount(), 1);
  assert.equal(JSON.stringify(said.mock.calls[0]!.arguments).includes("QmHost"), false);
});

test("what is not a vote is none", () => {
  for (const v of [undefined, null, 4, {}, { status: "counted" }, { on: "today", status: "counted" }, { on: "2026-11-02" }]) {
    assert.equal(rememberedVoteOf(v), undefined, JSON.stringify(v));
  }
});

test("an outcome is one of the two the wallet has words for", () => {
  assert.equal(rememberedVoteOf({ on: "2026-11-02", status: "replaced" })!.status, "replaced");
  assert.equal(rememberedVoteOf({ on: "2026-11-02", status: "counted (entry 4)" })!.status, "counted");
});
