// While a task or a prompt is open, the background calls an extension API every
// 20 seconds; otherwise never.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { KEEP_AWAKE_EVERY_MS, createKeepAwake } from "../src/keep-awake.ts";

/** A clock that moves only when told to. */
function setup(ping: () => Promise<unknown> = async () => {}) {
  let now = 0;
  let next = 1;
  const timers = new Map<number, { fn: () => void; every: number; due: number }>();
  const pings: number[] = [];
  const awake = createKeepAwake({
    ping: () => {
      pings.push(now / 1000);
      return ping();
    },
    setInterval: (fn, every) => {
      timers.set(next, { fn, every, due: now + every });
      return next++;
    },
    clearInterval: (id) => void timers.delete(id as number),
  });
  const pass = (seconds: number) => {
    for (const end = now + seconds * 1000; now < end; ) {
      now += 1000;
      for (const t of [...timers.values()]) {
        if (t.due > now) continue;
        t.due += t.every;
        t.fn();
      }
    }
  };
  return { awake, pass, pings, timers };
}

test("the calls come well within Chrome's 30 seconds", () => {
  assert.ok(KEEP_AWAKE_EVERY_MS <= 25_000);
});

test("a request that takes 70 seconds is covered until its answer", () => {
  const { awake, pass, pings, timers } = setup();
  let answer: (r?: unknown) => void = () => {};
  const got: unknown[] = [];
  const listener = awake.whileAnswering((_m, _s, respond) => {
    answer = respond;
    return true;
  });
  pass(60);
  assert.deepEqual(pings, [], "nothing is open");
  assert.equal(listener({}, {}, (r) => got.push(r)), true);
  pass(70);
  assert.deepEqual(pings, [80, 100, 120]);
  answer({ ok: true });
  assert.deepEqual(got, [{ ok: true }]);
  pass(300);
  assert.equal(pings.length, 3, "and none after it");
  assert.equal(timers.size, 0);
});

test("a prompt that waits two minutes is covered, and two holds share one timer", () => {
  const { awake, pass, pings, timers } = setup();
  const first = awake.hold();
  pass(10);
  const second = awake.hold();
  pass(110);
  assert.deepEqual(pings, [20, 40, 60, 80, 100, 120]);
  first();
  first();
  pass(20);
  assert.equal(pings.length, 7, "ending one twice does not end the other");
  second();
  assert.equal(timers.size, 0);
  awake.hold();
  pass(20);
  assert.equal(pings.length, 8, "and it starts again");
});

test("nothing stays open where no answer will come", () => {
  const { awake, timers } = setup();
  const run = (listener: () => boolean) => awake.whileAnswering(listener)({}, {}, () => {});
  assert.equal(run(() => false), false);
  assert.throws(() => run(() => { throw new Error("failed"); }));
  assert.equal(timers.size, 0);
});

test("work that goes on after its answer is covered until it ends, well or not", async () => {
  const { awake, pass, pings, timers } = setup();
  let end: (v: string) => void = () => {};
  const work = awake.during(new Promise<string>((done) => (end = done)));
  pass(45);
  assert.deepEqual(pings, [20, 40]);
  end("done");
  assert.equal(await work, "done");
  assert.equal(timers.size, 0);
  await assert.rejects(awake.during(Promise.reject(new Error("failed"))), /failed/);
  assert.equal(timers.size, 0);
});

test("a call that fails does not stop the next", async () => {
  const { awake, pass, pings } = setup(() => Promise.reject(new Error("not now")));
  awake.hold();
  pass(40);
  await new Promise((done) => setImmediate(done));
  assert.equal(pings.length, 2);
});

test("every message gets an answer, and a page is not told why its request failed", () => {
  const background = readFileSync(new URL("../src/background.ts", import.meta.url), "utf8");
  const after = (from: string, to: string) => {
    const at = background.indexOf(from);
    assert.ok(at > 0, from);
    return background.slice(at, background.indexOf(to, at));
  };
  const page = after("void hasOriginPermission(attested)", "return true;");
  assert.match(page, /\)\s*(\/\/[^\n]*\s*)*\.catch\(/);
  assert.match(page.slice(page.indexOf(".catch(")), /sendResponse\(\{ ok: false, error: "the wallet could not handle this request" \}\)/);
  const pasted = after('if (parsed.link.flow?.spec.name === "sign-in") {', "return true;");
  assert.match(pasted, /\.catch\(\(e: unknown\) => \{[^}]*console\.error\([^}]*sendResponse\(/);
  // Both ways a step-up link comes in, a click and the popup, use the one that
  // stays awake.
  assert.equal(background.match(/^\s+openStepUpLink\(link\);$/gm)?.length, 2);
  assert.equal(background.match(/runStepUpLink\(link\)/g)?.length, 1);
  assert.match(background, /\.during\(runStepUpLink\(link\)\)/);
});

test("the background holds itself awake while it answers", () => {
  // `background.ts` needs a browser, so it is read as text. For the prompts see
  // `consent-window-race.test.mts`.
  const background = readFileSync(new URL("../src/background.ts", import.meta.url), "utf8");
  assert.match(background, /onMessage\.addListener\(\(message, sender, sendResponse\) =>\s*backgroundAwake\.whileAnswering\(onBackgroundMessage\)\(message, sender, sendResponse\),\s*\);/);
  assert.match(background, /new ElectionsPageGates\(\{[\s\S]*?\n  awake: backgroundAwake\.during,\n[\s\S]*?\n\}\);/);
  const keepAwake = readFileSync(new URL("../src/keep-awake.ts", import.meta.url), "utf8");
  assert.match(keepAwake, /ping: \(\) => chrome\.runtime\.getPlatformInfo\(\)/);
});
