// Changing how this browser approves sign-ins when the phone approves now: the
// options page asks the phone (`remote-change-start`), shows the match code,
// and polls (`remote-change-poll`) until the agent applies the change, the
// phone declines, the request lapses, or the person cancels.
//
// Bounded by design: the delay grows (2 s × 1.5, capped at 10 s), a busy
// agent is retried a few times only, and the whole wait never runs past the
// request's own expiry (plus a short grace to read the agent's verdict) or a
// hard ceiling, whichever is first. Nothing here retries a settled refusal.

import { DEVICE_UV_KEY_CHANGE_BUSY } from "@openvtc/pnm-core";

import type { RuntimeUvSettingsResponse, UvSettingsAgent, UvSettingsOp } from "./bridge-protocol.js";

export const REMOTE_POLL_FIRST_MS = 2_000;
export const REMOTE_POLL_MAX_MS = 10_000;
const REMOTE_POLL_FACTOR = 1.5;
/** Past the request's `expiresAt`, long enough for one more poll to read the
 *  agent's own "expired" (or a decision collected at the last moment). */
export const REMOTE_EXPIRY_GRACE_MS = 15_000;
/** Never wait longer than this, whatever the agent says about expiry. */
export const REMOTE_WAIT_CEILING_MS = 240_000;
/** `uvKeyChangeBusy` (a concurrent poll's request, since answered or
 *  lapsed): retried this many times, then reported. */
export const REMOTE_BUSY_RETRIES = 3;

export type RemoteChangeStart = Extract<UvSettingsOp, { op: "remote-change-start" }>;
type Failure = Extract<RuntimeUvSettingsResponse, { ok: false }>;

export type RemoteChangeOutcome =
  | { kind: "done"; agent: UvSettingsAgent }
  | { kind: "failed"; res: Failure }
  | { kind: "cancelled" }
  | { kind: "timeout" };

export interface RemoteChangePending {
  matchCode?: string;
  /** Epoch ms. */
  expiresAt?: number;
}

/** Wait `ms`, or less if `signal` aborts first. Never rejects. */
export type RemoteSleep = (ms: number, signal: AbortSignal) => Promise<void>;

export const defaultRemoteSleep: RemoteSleep = (ms, signal) =>
  new Promise<void>((resolve) => {
    if (signal.aborted) return resolve();
    const t = setTimeout(done, ms);
    function done() {
      clearTimeout(t);
      signal.removeEventListener("abort", done);
      resolve();
    }
    signal.addEventListener("abort", done, { once: true });
  });

export async function runRemoteChange(opts: {
  send: (op: UvSettingsOp) => Promise<RuntimeUvSettingsResponse>;
  start: RemoteChangeStart;
  onPending: (p: RemoteChangePending) => void;
  signal: AbortSignal;
  sleep?: RemoteSleep;
  now?: () => number;
}): Promise<RemoteChangeOutcome> {
  const { send, start, onPending, signal } = opts;
  const sleep = opts.sleep ?? defaultRemoteSleep;
  const now = opts.now ?? Date.now;
  const vtaDid = start.vtaDid;
  const ceiling = now() + REMOTE_WAIT_CEILING_MS;
  let deadline = ceiling;
  let delay = REMOTE_POLL_FIRST_MS;
  let busy = 0;
  const stop = async () => {
    await send({ op: "remote-change-cancel", vtaDid }).catch(() => undefined);
  };
  const call = (op: UvSettingsOp) =>
    send(op).catch((e: unknown): Failure => ({ ok: false, error: e instanceof Error ? e.message : String(e) }));

  let res = await call(start);
  for (;;) {
    if (signal.aborted) {
      await stop();
      return { kind: "cancelled" };
    }
    if (!res.ok) {
      if (res.code !== DEVICE_UV_KEY_CHANGE_BUSY || busy >= REMOTE_BUSY_RETRIES) {
        // The offscreen document already let go of a settled change; a busy
        // one it keeps, so drop it here.
        if (res.code === DEVICE_UV_KEY_CHANGE_BUSY) await stop();
        return { kind: "failed", res };
      }
      busy++;
    } else if (res.result.op === "remote-change-done") {
      return { kind: "done", agent: res.result.agent };
    } else if (res.result.op === "remote-change-pending") {
      const { matchCode, expiresAt } = res.result;
      onPending({ ...(matchCode !== undefined ? { matchCode } : {}), ...(expiresAt !== undefined ? { expiresAt } : {}) });
      if (expiresAt !== undefined) deadline = Math.min(ceiling, expiresAt + REMOTE_EXPIRY_GRACE_MS);
    } else {
      await stop();
      return { kind: "failed", res: { ok: false, error: "The wallet gave an unexpected answer." } };
    }
    if (now() + delay > deadline) {
      await stop();
      return { kind: "timeout" };
    }
    await sleep(delay, signal);
    if (signal.aborted) continue;
    delay = Math.min(delay * REMOTE_POLL_FACTOR, REMOTE_POLL_MAX_MS);
    res = await call({ op: "remote-change-poll", vtaDid });
  }
}
