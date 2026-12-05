// Replacing a `remoteApprover` UV key: the phone approves (`sign-in-uv.ts`
// startRemoteChange / pollRemoteChange), against a fake agent session.
//
// Pinned: the heartbeat carries ext["org.openvtc.uv-key-change"] =
// {remote: true} beside the new enrolment, and every poll sends the identical
// enrolment (a new PIN's salt is drawn once); `uvKeyChangePending` is a
// pending step with the match code; the agent applying the change writes the
// record (and a PIN's salt) only then; declined / expired / too-many /
// proof-invalid settle the change (a later poll is "not pending"), busy keeps
// it; cancel drops it without sending; an agent that ignores {remote: true}
// and applies the change at once is simply done.

import { test } from "node:test";
import assert from "node:assert/strict";

import { InMemoryKVStore, generateSigningIdentity, uvPinParamsKey } from "@openvtc/pnm-core";
import {
  cancelRemoteChange,
  enrolPhone,
  pollRemoteChange,
  startRemoteChange,
  uvEnrolment,
  PinPolicyError,
  UvKeyChangeNotPendingError,
  type SignInUvDeps,
} from "../src/sign-in-uv.ts";

const device = generateSigningIdentity();
let n = 0;
const nextVta = () => `did:webvh:QmVta${++n}:vta.example.org`;

type Env = { type: string; payload: Record<string, unknown> };
const refusal = (code: string, extra: Record<string, unknown> = {}) =>
  Object.assign(new Error(code), { details: { code: "taskFailed", details: { code, ...extra } } });

function fake(answer: (env: Env, i: number) => unknown = () => ({})) {
  const store = new InMemoryKVStore();
  const sent: Env[] = [];
  let clock = 1000;
  const deps: SignInUvDeps = {
    store,
    holder: async () => ({ did: device.did, signing: device }),
    session: async (vtaDid) => ({
      sender: {
        send: async (env: unknown) => {
          const e = env as Env;
          sent.push(e);
          return answer(e, sent.length - 1);
        },
      } as never,
      holder: { did: device.did },
      service: { did: vtaDid },
    }),
    displayName: () => "Chromium on Linux",
    now: () => clock,
  };
  return { deps, store, sent, advance: (ms: number) => (clock += ms) };
}

const ext = (e: Env) => e.payload.ext as Record<string, Record<string, unknown>>;

/** A phone-approved agent: the first `pending` heartbeats are refused
 *  pending, then the change applies. */
async function onPhone(pending: number, then?: (env: Env) => unknown) {
  let calls = 0;
  const f = fake((env) => {
    if (!ext(env)?.["org.openvtc.uv-key-change"]) return {};
    calls++;
    if (calls <= pending) throw refusal("device:uvKeyChangePending", { matchCode: "4821", expiresAt: 1180 });
    return then ? then(env) : {};
  });
  const vta = nextVta();
  await enrolPhone(f.deps, vta, undefined, "did:key:z6MkPhone");
  f.sent.length = 0;
  return { ...f, vta };
}

test("to a new PIN: {remote: true}, a pending step with the match code, then the identical enrolment until applied", async () => {
  const { deps, store, sent, vta } = await onPhone(2);
  const first = await startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "246810" });
  assert.deepEqual(first, { state: "pending", matchCode: "4821", expiresAt: 1180 });
  assert.deepEqual(ext(sent[0]!)["org.openvtc.uv-key-change"], { remote: true });
  const enrolment = ext(sent[0]!)["org.openvtc.uv-key"]!;
  assert.equal(enrolment.kind, "vtaPin");
  assert.equal(await store.get(uvPinParamsKey(vta)), undefined, "nothing kept before the agent applies it");
  assert.equal((await uvEnrolment(deps, vta))!.kind, "remoteApprover", "unchanged while pending");

  assert.equal((await pollRemoteChange(deps, vta, undefined)).state, "pending");
  const done = await pollRemoteChange(deps, vta, undefined);
  assert.equal(done.state, "done");
  assert.equal(sent.length, 3);
  for (const e of sent) {
    assert.deepEqual(ext(e)["org.openvtc.uv-key"], enrolment, "every poll sends the identical enrolment");
    assert.equal(e.type, sent[0]!.type);
  }
  assert.equal((await uvEnrolment(deps, vta))!.kind, "vtaPin");
  assert.deepEqual(await store.get(uvPinParamsKey(vta)), { salt: enrolment.salt, iterations: enrolment.iterations });
  await assert.rejects(pollRemoteChange(deps, vta, undefined), UvKeyChangeNotPendingError, "settled");
});

test("to another phone: applied, recorded with the new phone", async () => {
  const { deps, vta, sent } = await onPhone(1);
  await startRemoteChange(deps, vta, undefined, { to: "remoteApprover", approver: "did:key:z6MkNewPhone" });
  const done = await pollRemoteChange(deps, vta, undefined);
  assert.equal(done.state, "done");
  assert.deepEqual(ext(sent[1]!)["org.openvtc.uv-key"], {
    kind: "remoteApprover",
    approver: "did:key:z6MkNewPhone",
    hardwareBacked: false,
    biometricGated: false,
  });
  const rec = await uvEnrolment(deps, vta);
  assert.equal(rec!.kind, "remoteApprover");
  assert.equal(rec!.approver, "did:key:z6MkNewPhone");
});

for (const code of ["uvKeyChangeDeclined", "uvKeyChangeExpired", "uvKeyChangeTooMany", "uvKeyChangeProofInvalid"]) {
  test(`${code} settles the change: thrown, nothing recorded, and a later poll is not pending`, async () => {
    const { deps, vta } = await onPhone(0, () => {
      throw refusal(`device:${code}`);
    });
    const err = await startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "246810" }).catch((e: unknown) => e);
    assert.equal((err as { details: { details: { code: string } } }).details.details.code, `device:${code}`);
    assert.equal((await uvEnrolment(deps, vta))!.kind, "remoteApprover");
    await assert.rejects(pollRemoteChange(deps, vta, undefined), UvKeyChangeNotPendingError);
  });
}

test("uvKeyChangeBusy keeps the change for a retry with the same enrolment", async () => {
  let busy = true;
  const { deps, vta, sent } = await onPhone(0, () => {
    if (busy) throw refusal("device:uvKeyChangeBusy");
    return {};
  });
  await assert.rejects(startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "246810" }));
  busy = false;
  assert.equal((await pollRemoteChange(deps, vta, undefined)).state, "done");
  assert.deepEqual(ext(sent[1]!)["org.openvtc.uv-key"], ext(sent[0]!)["org.openvtc.uv-key"]);
});

test("cancel drops the change without sending anything", async () => {
  const { deps, vta, sent } = await onPhone(5);
  await startRemoteChange(deps, vta, undefined, { to: "remoteApprover", approver: "did:key:z6MkNewPhone" });
  cancelRemoteChange(vta);
  await assert.rejects(pollRemoteChange(deps, vta, undefined), UvKeyChangeNotPendingError);
  assert.equal(sent.length, 1);
});

test("a change kept past the agent's window is dropped, not polled", async () => {
  const { deps, vta, sent, advance } = await onPhone(5);
  await startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "246810" });
  advance(300_001);
  await assert.rejects(pollRemoteChange(deps, vta, undefined), UvKeyChangeNotPendingError);
  assert.equal(sent.length, 1);
});

test("a short PIN is refused before anything is sent", async () => {
  const { deps, vta, sent } = await onPhone(0);
  await assert.rejects(startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "123" }), PinPolicyError);
  assert.equal(sent.length, 0);
});

test("an agent that ignores {remote: true} and applies the change at once: done on the first heartbeat", async () => {
  // A VTA that predates the phone-approved change takes the heartbeat as it
  // is: the change applies without a pending step, and the wallet records it.
  const { deps, vta, sent } = await onPhone(0);
  const step = await startRemoteChange(deps, vta, undefined, { to: "remoteApprover", approver: "did:key:z6MkNewPhone" });
  assert.equal(step.state, "done");
  assert.equal(sent.length, 1);
  assert.equal((await uvEnrolment(deps, vta))!.approver, "did:key:z6MkNewPhone");
});

test("an agent that cannot ask the phone refuses with a proof code: thrown as-is for the fallback", async () => {
  const { deps, vta } = await onPhone(0, () => {
    throw refusal("device:uvKeyChangeProofRequired");
  });
  const err = await startRemoteChange(deps, vta, undefined, { to: "vtaPin", newPin: "246810" }).catch((e: unknown) => e);
  assert.equal((err as { details: { details: { code: string } } }).details.details.code, "device:uvKeyChangeProofRequired");
  await assert.rejects(pollRemoteChange(deps, vta, undefined), UvKeyChangeNotPendingError);
});
