// Settings → Advanced → "Sign-in approval", rendered.
//
// Pinned: each agent shows its approval method; changing a PIN asks for the
// current one and the new one twice; switching from a PIN to the phone asks
// for the current PIN, from anything else it does not; a wrong current PIN
// says the tries left; no phone known says how to connect one. Away from the
// phone: the phone is asked, the match code and a countdown are shown while
// the page polls, and it ends on done, declined, expired, cancel, or an agent
// that cannot ask the phone (the disable-and-reconnect way out).

import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "./harness/dom.mjs";
import { SignInApprovalSettings } from "../src/sign-in-approval-settings.js";
import type { RuntimeUvSettingsResponse, UvSettingsAgent, UvSettingsOp } from "../src/bridge-protocol.js";

const A = "did:webvh:QmA:agent-a.example";
const B = "did:webvh:QmB:agent-b.example";

function agent(agents: UvSettingsAgent[], answer: (op: UvSettingsOp) => RuntimeUvSettingsResponse | undefined = () => undefined) {
  const ops: UvSettingsOp[] = [];
  const send = async (op: UvSettingsOp): Promise<RuntimeUvSettingsResponse> => {
    ops.push(op);
    if (op.op === "status") return { ok: true, result: { op: "status", agents } };
    const a = answer(op);
    if (a) return a;
    if (op.op === "approvers") return { ok: true, result: { op: "approvers", approvers: [{ did: "did:key:z6MkPhone", displayName: "Alice's iPhone" }] } };
    if (op.op === "use-pin") return { ok: true, result: { op: "use-pin", agent: { vtaDid: op.vtaDid, method: "vtaPin" } } };
    if (op.op === "use-passkey") return { ok: true, result: { op: "use-passkey", agent: { vtaDid: op.vtaDid, method: "prfSealedKey" } } };
    return { ok: true, result: { op: "use-phone", agent: { vtaDid: op.vtaDid, method: "remoteApprover", approver: op.approver } } };
  };
  return { ops, send };
}

type Screen = Awaited<ReturnType<typeof render>>;
const within = (screen: Screen, i: number, id: string) =>
  screen.all('[data-testid="uv-agent"]')[i]!.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;
const $ = (screen: Screen, id: string) => screen.container.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;

test("each agent shows how this browser approves there", async () => {
  const { send } = agent([{ vtaDid: A, method: "vtaPin" }, { vtaDid: B }]);
  const screen = await render(h(SignInApprovalSettings, { send }));
  await screen.settle();
  assert.equal(within(screen, 0, "uv-method")!.textContent, "PIN");
  assert.match(within(screen, 1, "uv-method")!.textContent!, /Not set up/);
  assert.equal(within(screen, 0, "uv-to-pin")!.textContent, "Change PIN");
  assert.equal(within(screen, 1, "uv-to-pin")!.textContent, "Switch to PIN");
  await screen.unmount();
});

test("from a PIN to the passkey: the current PIN, then the passkey", async () => {
  const { ops, send } = agent([{ vtaDid: A, method: "vtaPin" }, { vtaDid: B, method: "prfSealedKey" }]);
  const screen = await render(h(SignInApprovalSettings, { send, passkey: async () => new Uint8Array(32).fill(7) }));
  await screen.settle();
  assert.equal(within(screen, 1, "uv-to-passkey"), null, "only away from a PIN");
  await screen.click(within(screen, 0, "uv-to-passkey")!);
  assert.equal(($(screen, "uv-save") as HTMLButtonElement).disabled, true, "the current PIN first");
  await screen.type($(screen, "current-pin")!, "246810");
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.deepEqual(ops.at(-1), {
    op: "use-passkey",
    vtaDid: A,
    prfOutputB64u: Buffer.alloc(32, 7).toString("base64url"),
    currentPin: "246810",
  });
  assert.equal($(screen, "uv-status")!.textContent, "Your passkey approves sign-ins now.");
  assert.equal(within(screen, 0, "uv-method")!.textContent, "Passkey");
  await screen.unmount();
});

test("changing the PIN: the current one, the new one twice", async () => {
  const { ops, send } = agent([{ vtaDid: A, method: "vtaPin" }]);
  const screen = await render(h(SignInApprovalSettings, { send }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-pin")!);
  const save = () => $(screen, "uv-save") as HTMLButtonElement;
  await screen.type($(screen, "new-pin")!, "new passphrase");
  await screen.type($(screen, "new-pin-again")!, "new passphrase");
  assert.equal(save().disabled, true, "the current PIN first");
  await screen.type($(screen, "current-pin")!, "246810");
  assert.equal(save().disabled, false);
  await screen.click(save());
  await screen.settle();
  assert.deepEqual(ops.at(-1), { op: "use-pin", vtaDid: A, newPin: "new passphrase", currentPin: "246810" });
  assert.equal($(screen, "uv-status")!.textContent, "PIN changed.");
  await screen.unmount();
});

test("a wrong current PIN says how many tries are left", async () => {
  const { send } = agent([{ vtaDid: A, method: "vtaPin" }], (op) =>
    op.op === "use-phone" ? { ok: false, error: "device:uvPinWrong", code: "uvPinWrong", attemptsRemaining: 3 } : undefined,
  );
  const screen = await render(h(SignInApprovalSettings, { send }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  await screen.type($(screen, "current-pin")!, "000000");
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.equal($(screen, "uv-status")!.textContent, "Wrong PIN. 3 tries left before it locks.");
  assert.equal(within(screen, 0, "uv-method")!.textContent, "PIN", "unchanged");
  await screen.unmount();
});

const PRF = new Uint8Array(32).fill(7);
const passkey = async () => PRF;

test("from a passkey to the phone: no PIN asked, the phone picked, the passkey approves", async () => {
  const { ops, send } = agent([{ vtaDid: A, method: "prfSealedKey" }]);
  const screen = await render(h(SignInApprovalSettings, { send, passkey }));
  await screen.settle();
  assert.equal(within(screen, 0, "uv-method")!.textContent, "Passkey");
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  assert.equal($(screen, "current-pin"), null);
  assert.match(screen.text(), /Alice's iPhone/);
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.deepEqual(ops.at(-1), {
    op: "use-phone",
    vtaDid: A,
    approver: "did:key:z6MkPhone",
    prfOutputB64u: Buffer.from(PRF).toString("base64url"),
  });
  assert.match(within(screen, 0, "uv-method")!.textContent!, /Your phone/);
  // The phone approves its own replacement: both changes are offered, with the
  // way out for a lost phone beside them.
  assert.equal(within(screen, 0, "uv-to-phone")!.textContent, "Use a different phone");
  assert.equal(within(screen, 0, "uv-to-pin")!.textContent, "Switch to PIN");
  assert.match(within(screen, 0, "uv-change-by-phone")!.textContent!, /Your phone approves any change.*Connect this browser to your agent again.*pnm device disable/);
  await screen.unmount();
});

test("a cancelled passkey sends nothing and says the passkey is needed", async () => {
  const { ops, send } = agent([{ vtaDid: A, method: "prfSealedKey" }]);
  const { PrfUnlockError } = await import("../src/webauthn-prf-unlock.js");
  const cancelled = async (): Promise<Uint8Array> => {
    throw new PrfUnlockError("cancelled", "Authenticator prompt cancelled.");
  };
  const screen = await render(h(SignInApprovalSettings, { send, passkey: cancelled }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.equal(ops.some((o) => o.op === "use-phone"), false);
  assert.match($(screen, "uv-status")!.textContent!, /needs your current passkey/);
  await screen.unmount();
});

test("no phone known: says how to connect one", async () => {
  const { send } = agent([{ vtaDid: A }], (op) =>
    op.op === "approvers" ? { ok: true, result: { op: "approvers", approvers: [] } } : undefined,
  );
  const screen = await render(h(SignInApprovalSettings, { send }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  assert.match($(screen, "no-phones")!.textContent!, /make that phone this browser's approver/);
  assert.equal(($(screen, "uv-save") as HTMLButtonElement).disabled, true);
  await screen.unmount();
});

test("a phone the agent will not let approve, and a change without the PIN, are said plainly", async () => {
  const { send } = agent([{ vtaDid: A, method: "prfSealedKey" }], (op) =>
    op.op === "use-phone" ? { ok: false, error: "device/heartbeat refused: uvApproverNotPermitted", code: "uvApproverNotPermitted" } : undefined,
  );
  const screen = await render(h(SignInApprovalSettings, { send, passkey }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.match($(screen, "uv-status")!.textContent!, /ask an administrator of the agent to make that phone this browser's approver/);
  await screen.unmount();
});

// ── Away from the phone: the phone approves ──────────────────────────────

const PHONE = "did:key:z6MkPhone";
const pendingAnswer = (expiresAt = Date.now() + 161_000): RuntimeUvSettingsResponse => ({
  ok: true,
  result: { op: "remote-change-pending", matchCode: "4821", expiresAt },
});

/** A sleep the test releases by hand, so the page can be looked at mid-wait. */
function manualSleep() {
  const waiting: Array<() => void> = [];
  return {
    sleep: (_ms: number, signal: AbortSignal) =>
      new Promise<void>((resolve) => {
        waiting.push(resolve);
        signal.addEventListener("abort", () => resolve(), { once: true });
      }),
    release: () => waiting.splice(0).forEach((r) => r()),
  };
}

test("from the phone to a PIN: the phone is asked, the match code and countdown shown, then done", async () => {
  let polls = 0;
  const { ops, send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) => {
    if (op.op === "remote-change-start") return pendingAnswer();
    if (op.op === "remote-change-poll")
      return ++polls < 2 ? pendingAnswer() : { ok: true, result: { op: "remote-change-done", agent: { vtaDid: A, method: "vtaPin" } } };
    return undefined;
  });
  const clock = manualSleep();
  const screen = await render(h(SignInApprovalSettings, { send, sleep: clock.sleep }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-pin")!);
  assert.equal($(screen, "current-pin"), null, "no PIN to give: the phone approves");
  await screen.type($(screen, "new-pin")!, "new passphrase");
  await screen.type($(screen, "new-pin-again")!, "new passphrase");
  assert.match($(screen, "uv-save")!.textContent!, /approve on your phone/);
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.deepEqual(ops.at(-1), { op: "remote-change-start", vtaDid: A, to: "vtaPin", newPin: "new passphrase" });
  assert.match($(screen, "uv-remote-wait")!.textContent!, /Approve on your phone; check the code matches\./);
  assert.equal($(screen, "uv-match-code")!.textContent, "4821");
  assert.match($(screen, "uv-countdown")!.textContent!, /^Expires in 2:4\d$/);
  clock.release();
  await screen.settle();
  assert.equal(ops.at(-1)!.op, "remote-change-poll");
  assert.ok($(screen, "uv-remote-wait"), "still waiting");
  clock.release();
  await screen.settle();
  assert.equal($(screen, "uv-remote-wait"), null);
  assert.equal($(screen, "uv-status")!.textContent, "PIN set.");
  assert.equal(within(screen, 0, "uv-method")!.textContent, "PIN");
  await screen.unmount();
});

test("from the phone to another phone: declined says so and changes nothing", async () => {
  const { ops, send } = agent(
    [{ vtaDid: A, method: "remoteApprover", approver: PHONE }],
    (op) => {
      if (op.op === "approvers")
        return { ok: true, result: { op: "approvers", approvers: [{ did: "did:key:z6MkNewPhone", displayName: "Work phone" }] } };
      if (op.op === "remote-change-start") return pendingAnswer();
      if (op.op === "remote-change-poll") return { ok: false, error: "device:uvKeyChangeDeclined", code: "uvKeyChangeDeclined" };
      return undefined;
    },
  );
  const clock = manualSleep();
  const screen = await render(h(SignInApprovalSettings, { send, sleep: clock.sleep }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.deepEqual(ops.at(-1), { op: "remote-change-start", vtaDid: A, to: "remoteApprover", approver: "did:key:z6MkNewPhone" });
  clock.release();
  await screen.settle();
  assert.equal($(screen, "uv-status")!.textContent, "Your phone declined this change. Nothing was changed.");
  assert.match(within(screen, 0, "uv-method")!.textContent!, /Your phone/);
  assert.equal(ops.filter((o) => o.op === "remote-change-poll").length, 1, "never retried");
  await screen.unmount();
});

test("an expired request says so", async () => {
  const { send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) =>
    op.op === "remote-change-start" ? { ok: false, error: "device:uvKeyChangeExpired", code: "uvKeyChangeExpired" } : undefined,
  );
  const screen = await render(h(SignInApprovalSettings, { send, sleep: manualSleep().sleep }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-pin")!);
  await screen.type($(screen, "new-pin")!, "new passphrase");
  await screen.type($(screen, "new-pin-again")!, "new passphrase");
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.match($(screen, "uv-status")!.textContent!, /didn't approve in time\. Nothing was changed\. You can ask again in a minute\./);
  await screen.unmount();
});

test("too many and busy are said in their own words", async () => {
  for (const [code, words] of [
    ["uvKeyChangeTooMany", /already has two changes from this browser waiting/],
    ["uvKeyChangeBusy", /Your agent was already asking your phone about this change/],
  ] as const) {
    const { send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) =>
      op.op === "remote-change-start" || op.op === "remote-change-poll" ? { ok: false, error: code, code } : undefined,
    );
    const screen = await render(h(SignInApprovalSettings, { send, sleep: async () => undefined }));
    await screen.settle();
    await screen.click(within(screen, 0, "uv-to-phone")!);
    await screen.settle();
    await screen.click($(screen, "uv-save")!);
    await screen.settle();
    assert.match($(screen, "uv-status")!.textContent!, words);
    await screen.unmount();
  }
});

test("an agent that cannot ask the phone: the disable-and-reconnect way out", async () => {
  for (const code of ["uvKeyChangeProofRequired", "uvKeyChangeProofInvalid", undefined]) {
    const { send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) =>
      op.op === "remote-change-start" ? { ok: false, error: "refused", ...(code ? { code } : {}) } : undefined,
    );
    const screen = await render(h(SignInApprovalSettings, { send, sleep: async () => undefined }));
    await screen.settle();
    await screen.click(within(screen, 0, "uv-to-phone")!);
    await screen.settle();
    await screen.click($(screen, "uv-save")!);
    await screen.settle();
    assert.match(
      $(screen, "uv-status")!.textContent!,
      /couldn't get your phone's approval.*Connect this browser to your agent again.*pnm device disable/,
    );
    await screen.unmount();
  }
});

test("stop waiting: no more polls, the change let go, nothing changed", async () => {
  const { ops, send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) => {
    if (op.op === "remote-change-start" || op.op === "remote-change-poll") return pendingAnswer();
    if (op.op === "remote-change-cancel") return { ok: true, result: { op: "remote-change-cancelled" } };
    return undefined;
  });
  const clock = manualSleep();
  const screen = await render(h(SignInApprovalSettings, { send, sleep: clock.sleep }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-phone")!);
  await screen.settle();
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.ok($(screen, "uv-match-code"));
  await screen.click($(screen, "uv-remote-cancel")!);
  await screen.settle();
  assert.equal($(screen, "uv-remote-wait"), null);
  assert.deepEqual(ops.slice(-1), [{ op: "remote-change-cancel", vtaDid: A }]);
  assert.equal(ops.filter((o) => o.op === "remote-change-poll").length, 0);
  assert.match($(screen, "uv-status")!.textContent!, /^Cancelled\. Nothing was changed\./);
  assert.match(within(screen, 0, "uv-method")!.textContent!, /Your phone/);
  await screen.unmount();
});

test("an agent that applies the change without asking the phone: done at once", async () => {
  const { send } = agent([{ vtaDid: A, method: "remoteApprover", approver: PHONE }], (op) =>
    op.op === "remote-change-start"
      ? { ok: true, result: { op: "remote-change-done", agent: { vtaDid: A, method: "vtaPin" } } }
      : undefined,
  );
  const screen = await render(h(SignInApprovalSettings, { send, sleep: manualSleep().sleep }));
  await screen.settle();
  await screen.click(within(screen, 0, "uv-to-pin")!);
  await screen.type($(screen, "new-pin")!, "new passphrase");
  await screen.type($(screen, "new-pin-again")!, "new passphrase");
  await screen.click($(screen, "uv-save")!);
  await screen.settle();
  assert.equal($(screen, "uv-status")!.textContent, "PIN set.");
  await screen.unmount();
});
