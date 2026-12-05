// The options page's bounded wait on a phone-approved change
// (`uv-remote-change.ts`).
//
// Pinned: polls with a growing, capped delay; reports the match code; ends on
// done, a settled refusal, cancel, or the deadline (the request's expiry plus
// grace, or the ceiling); busy is retried a few times only; cancel and
// timeout tell the offscreen document to let go.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  runRemoteChange,
  REMOTE_BUSY_RETRIES,
  REMOTE_POLL_FIRST_MS,
  REMOTE_POLL_MAX_MS,
  REMOTE_WAIT_CEILING_MS,
  type RemoteChangePending,
} from "../src/uv-remote-change.ts";
import type { RuntimeUvSettingsResponse, UvSettingsOp } from "../src/bridge-protocol.ts";

const VTA = "did:webvh:QmA:agent-a.example";
const START: UvSettingsOp & { op: "remote-change-start" } = {
  op: "remote-change-start",
  vtaDid: VTA,
  to: "remoteApprover",
  approver: "did:key:z6MkNewPhone",
};
const pending = (expiresAt?: number): RuntimeUvSettingsResponse => ({
  ok: true,
  result: { op: "remote-change-pending", matchCode: "4821", ...(expiresAt !== undefined ? { expiresAt } : {}) },
});
const done: RuntimeUvSettingsResponse = {
  ok: true,
  result: { op: "remote-change-done", agent: { vtaDid: VTA, method: "remoteApprover", approver: "did:key:z6MkNewPhone" } },
};

function harness(answers: Array<RuntimeUvSettingsResponse | ((op: UvSettingsOp) => RuntimeUvSettingsResponse)>) {
  let clock = 1_000_000;
  const ops: UvSettingsOp[] = [];
  const waits: number[] = [];
  const seen: RemoteChangePending[] = [];
  const ctrl = new AbortController();
  let i = 0;
  const send = async (op: UvSettingsOp): Promise<RuntimeUvSettingsResponse> => {
    ops.push(op);
    if (op.op === "remote-change-cancel") return { ok: true, result: { op: "remote-change-cancelled" } };
    const a = answers[Math.min(i++, answers.length - 1)]!;
    return typeof a === "function" ? a(op) : a;
  };
  const run = () =>
    runRemoteChange({
      send,
      start: START,
      onPending: (p) => seen.push(p),
      signal: ctrl.signal,
      now: () => clock,
      sleep: async (ms) => {
        waits.push(ms);
        clock += ms;
      },
    });
  return { ops, waits, seen, ctrl, run, now: () => clock };
}

test("pending, pending, done: polls the same change with a growing delay and reports the code", async () => {
  const h = harness([pending(1_000_180_000), pending(1_000_180_000), done]);
  const out = await h.run();
  assert.equal(out.kind, "done");
  assert.deepEqual(h.ops.map((o) => o.op), ["remote-change-start", "remote-change-poll", "remote-change-poll"]);
  assert.deepEqual(h.ops[1], { op: "remote-change-poll", vtaDid: VTA });
  assert.deepEqual(h.waits, [REMOTE_POLL_FIRST_MS, REMOTE_POLL_FIRST_MS * 1.5]);
  assert.deepEqual(h.seen[0], { matchCode: "4821", expiresAt: 1_000_180_000 });
});

test("the delay is capped", async () => {
  const h = harness([pending(), pending(), pending(), pending(), pending(), pending(), pending(), done]);
  await h.run();
  assert.equal(Math.max(...h.waits), REMOTE_POLL_MAX_MS);
});

test("declined is reported at once, never retried", async () => {
  const h = harness([pending(), { ok: false, error: "x", code: "uvKeyChangeDeclined" }]);
  const out = await h.run();
  assert.deepEqual(out, { kind: "failed", res: { ok: false, error: "x", code: "uvKeyChangeDeclined" } });
  assert.equal(h.ops.length, 2);
});

test("busy is retried a few times, then reported, and the change let go", async () => {
  const h = harness([{ ok: false, error: "busy", code: "uvKeyChangeBusy" }]);
  const out = await h.run();
  assert.equal(out.kind, "failed");
  assert.equal(h.ops.filter((o) => o.op === "remote-change-poll").length, REMOTE_BUSY_RETRIES);
  assert.equal(h.ops.at(-1)!.op, "remote-change-cancel");
});

test("the wait ends at the request's expiry plus grace, and the change is let go", async () => {
  const h = harness([(): RuntimeUvSettingsResponse => pending(1_000_000 + 30_000)]);
  const out = await h.run();
  assert.equal(out.kind, "timeout");
  assert.ok(h.now() <= 1_000_000 + 30_000 + 15_000);
  assert.equal(h.ops.at(-1)!.op, "remote-change-cancel");
});

test("with no expiry from the agent, the ceiling still ends the wait", async () => {
  const h = harness([pending()]);
  const out = await h.run();
  assert.equal(out.kind, "timeout");
  assert.ok(h.now() - 1_000_000 <= REMOTE_WAIT_CEILING_MS);
});

test("cancel stops polling and lets the change go", async () => {
  const h = harness([
    pending(),
    (op) => {
      assert.equal(op.op, "remote-change-poll");
      h.ctrl.abort();
      return pending();
    },
  ]);
  const out = await h.run();
  assert.equal(out.kind, "cancelled");
  assert.deepEqual(h.ops.map((o) => o.op), ["remote-change-start", "remote-change-poll", "remote-change-cancel"]);
});

test("a send that throws is a failure, not a retry", async () => {
  let calls = 0;
  const out = await runRemoteChange({
    send: async () => {
      calls++;
      throw new Error("The wallet's background document didn't answer.");
    },
    start: START,
    onPending: () => undefined,
    signal: new AbortController().signal,
    sleep: async () => undefined,
  });
  assert.equal(out.kind, "failed");
  assert.equal(calls, 1);
});

test("an agent that applies the change at once is done without a wait", async () => {
  const h = harness([done]);
  assert.equal((await h.run()).kind, "done");
  assert.deepEqual(h.waits, []);
});
