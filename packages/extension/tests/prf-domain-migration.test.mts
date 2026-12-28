// A wallet from release 0.2.0 keeps its keys when it is updated.
//
// 0.2.0 sealed every passkey-protected key under one salt's output. Each key
// domain has had a salt of its own since, and a key found unopenable used to be
// thrown away and made anew. An agent lets only the old key approve a new one,
// so that locked the browser out of every sign-in for good.
//
// The records are ones 0.2.0's own store code wrote
// (`core/tests/fixtures/passkey-records-0.2.0.json`). The passkey is a keyed
// function of the salt, as a real one is, so a ceremony that evaluates the
// wrong salt fails here too. The agent is played twice: one that wants the old
// key's approval (a current VTA) and one that takes any key (VTI Fig).

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  ApproverPrfSecretWrap,
  InMemoryKVStore,
  ensureStepUpApprover,
  generateSigningIdentity,
  loadApproverIdentity,
  loadStepUpApprover,
  mintApproverIdentity,
  needsPrfReseal,
  prfDomainSalt,
  signInUvKey,
  signInUvKeyDid,
  uvKeyChangeDigest,
  verifyTrustTaskProof,
  type UvKeyEnrolment,
} from "@openvtc/pnm-core";
import {
  enrolPasskeyUvKey,
  recordPrfEnrolment,
  uvEnrolment,
  UvKeyChangeUnavailableError,
  type SignInUvDeps,
} from "../src/sign-in-uv.ts";
import {
  runDomainCeremony,
  runPrfUnlockCeremony,
  runSignInApprovalCeremony,
} from "../src/webauthn-prf-unlock.ts";

const VTA = "did:webvh:QmVta:vta.example.org";
const OTHER_VTA = "did:webvh:QmOther:vta.example.org";
const VTC = "did:webvh:QmVtc:one.example";
const DEVICE_ID = "dev-6f1c8f6e-0d0e-4a53-9d5e-0c7f3a3f6b11";
const SIGN_IN = "pnm/sign-in-uv-key/v1/";

const fixture = JSON.parse(
  readFileSync(new URL("../../core/tests/fixtures/passkey-records-0.2.0.json", import.meta.url), "utf8"),
) as { authenticatorKeyB64u: string; records: Record<string, Record<string, unknown>> };
const root = Buffer.from(fixture.records["pnm/holder-prf/salt"] as unknown as string, "base64url");
const recordedDid = (key: string) => fixture.records[key]!.did as string;

// ── The passkey ─────────────────────────────────────────────────────────────

let authenticatorKey: Buffer;
/** The salts each gesture evaluated, one entry per gesture. */
let gestures: Buffer[][];
/** The outputs the authenticator handed out, to see which were wiped. */
let results: ArrayBuffer[][];
let evaluatesSecond: boolean;

const prf = (salt: Uint8Array) => createHmac("sha256", authenticatorKey).update(salt).digest();
const domainPrf = async (domain: Parameters<typeof prfDomainSalt>[1]) => prf(await prfDomainSalt(root, domain));

const savedNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator")!;
beforeEach(() => {
  authenticatorKey = Buffer.from(fixture.authenticatorKeyB64u, "base64url");
  gestures = [];
  results = [];
  evaluatesSecond = true;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        get: async (o: { publicKey: { extensions: { prf: { eval: { first: Uint8Array; second?: Uint8Array } } } } }) => {
          const { first, second } = o.publicKey.extensions.prf.eval;
          const salts = [first, ...(second && evaluatesSecond ? [second] : [])];
          gestures.push(salts.map((s) => Buffer.from(s)));
          const out = salts.map((s) => new Uint8Array(prf(s)).buffer);
          results.push(out);
          return { getClientExtensionResults: () => ({ prf: { results: { first: out[0], ...(out[1] ? { second: out[1] } : {}) } } }) };
        },
      },
    },
  });
});
afterEach(() => Object.defineProperty(globalThis, "navigator", savedNavigator));

async function profile(): Promise<InMemoryKVStore> {
  const store = new InMemoryKVStore();
  for (const [k, v] of Object.entries(fixture.records)) await store.put(k, v);
  return store;
}
const approve = async (store: InMemoryKVStore) =>
  (await runSignInApprovalCeremony("ext", Buffer.from("digest").toString("base64url"), store)).prfOutput;

// ── The agent ───────────────────────────────────────────────────────────────

const device = generateSigningIdentity();

function agent(store: InMemoryKVStore, opts: { wantsProof: boolean; holds?: string }) {
  const state = { holds: opts.holds, enrolments: 0, loseNextAnswer: false, lists: true };
  const refuse = (code: string) =>
    Object.assign(new Error(`device:${code}`), { details: { code: "taskFailed", details: { code: `device:${code}` } } });
  const send = async (env: { type: string; payload: { ext?: Record<string, unknown> } }) => {
    if (env.type.includes("/device/list/")) {
      if (!state.lists) throw new Error("forbidden");
      return { devices: [{ deviceId: "dev-other", consumerDid: "did:key:z6MkOther" }, { deviceId: DEVICE_ID, consumerDid: device.did }] };
    }
    const next = env.payload.ext?.["org.openvtc.uv-key"] as (UvKeyEnrolment & { did: string }) | undefined;
    // A plain heartbeat: the agent's own account of this browser's key.
    if (!next) return state.holds ? { ext: { "org.openvtc.uv-key": { kind: "prfSealedKey", did: state.holds } } } : {};
    if (state.holds && opts.wantsProof) {
      const change = env.payload.ext?.["org.openvtc.uv-key-change"] as { decision?: unknown } | undefined;
      if (!change?.decision) throw refuse("uvKeyChangeProofRequired");
      const d = change.decision as { issuer: string; payload: { payloadDigest: string } };
      const v = await verifyTrustTaskProof(change.decision as never, { expectedProofPurpose: "assertionMethod" });
      const digest = await uvKeyChangeDigest(device.did, next);
      if (!v.verified || v.signer !== state.holds || d.payload.payloadDigest !== digest) throw refuse("uvKeyChangeProofInvalid");
    }
    state.holds = next.did;
    state.enrolments += 1;
    if (state.loseNextAnswer) {
      state.loseNextAnswer = false;
      throw new Error("no reply in time");
    }
    return { respondedAt: "2026-01-01T00:00:00Z", queuedOperations: [] };
  };
  const deps: SignInUvDeps = {
    store,
    holder: async () => ({ did: device.did, signing: device }),
    session: async () => ({ sender: { send } as never, holder: { did: device.did }, service: { did: VTA } }),
    displayName: () => "Chromium",
    now: () => 1000,
  };
  return { deps, state };
}

// ── Updating ────────────────────────────────────────────────────────────────

test("an updated wallet signs in with the key its agent knows, and tells the agent nothing", async () => {
  for (const wantsProof of [true, false]) {
    const store = await profile();
    const did = recordedDid(SIGN_IN + VTA);
    const { deps, state } = agent(store, { wantsProof, holds: did });
    await recordPrfEnrolment(deps, VTA, device.did, did);

    const prfOutput = await approve(store);
    await enrolPasskeyUvKey(deps, VTA, undefined, prfOutput);

    assert.equal(state.enrolments, 0, "the key is the one the agent holds");
    const { signing, minted } = await signInUvKey(store, { vtaDid: VTA, prfOutput });
    assert.deepEqual([signing.did, minted], [did, false]);
  }
});

test("with the browser's own record gone, the carried key is what approves enrolling it again", async () => {
  const store = await profile();
  const did = recordedDid(SIGN_IN + VTA);
  const { deps, state } = agent(store, { wantsProof: true, holds: did });
  await enrolPasskeyUvKey(deps, VTA, undefined, await approve(store), true);
  assert.deepEqual([state.holds, state.enrolments], [did, 1]);
  assert.equal((await uvEnrolment(deps, VTA))!.uvDid, did);
});

test("one gesture carries over every agent's key, and the next one evaluates the domain's salt alone", async () => {
  const store = await profile();
  const first = await approve(store);
  assert.equal((await signInUvKey(store, { vtaDid: OTHER_VTA, prfOutput: first })).signing.did, recordedDid(SIGN_IN + OTHER_VTA));
  await approve(store);
  const own = Buffer.from(await prfDomainSalt(root, "signInUv"));
  assert.deepEqual(gestures, [[own, Buffer.from(root)], [own]]);
});

test("after that the holder's output opens the key no longer, and was not handed out", async () => {
  const store = await profile();
  const holder = await domainPrf("holder");
  assert.equal((await signInUvKey(store, { vtaDid: VTA, prfOutput: holder })).minted, false, "0.2.0's seal is under it");
  const material = await runSignInApprovalCeremony("ext", "AA", store);
  assert.deepEqual(Object.keys(material), ["prfOutput"]);
  assert.deepEqual(Buffer.from(material.prfOutput), await domainPrf("signInUv"));
  assert.ok(new Uint8Array(results[0]![1]!).every((b) => b === 0), "wiped");
  await assert.rejects(signInUvKey(store, { vtaDid: VTA, prfOutput: holder }), { code: "E_UV_KEY_UNOPENABLE" });
});

test("the wallet unlock carries over the VTA approver", async () => {
  const store = await profile();
  const { approverPrfOutput } = await runPrfUnlockCeremony("ext", store);
  assert.equal(gestures.length, 1);
  const approver = await loadApproverIdentity(store, { vtaDid: VTA, secretWrap: new ApproverPrfSecretWrap(approverPrfOutput!) });
  assert.equal(approver!.did, recordedDid(`pnm/approver-identity/v1/${VTA}`));
  assert.equal(await needsPrfReseal(store, "vtaApprover"), false);
  // The other domains wait for a gesture of their own.
  assert.equal(await needsPrfReseal(store, "signInUv"), true);
  assert.equal(await needsPrfReseal(store, "stepUpApprover"), true);
});

test("a step-up approval carries over the communities' sealing key, and their approvers stay the same", async () => {
  const store = await profile();
  const { prfOutput } = await runDomainCeremony("ext", "stepUpApprover", undefined, store);
  const signing = await loadStepUpApprover(store, VTC, new ApproverPrfSecretWrap(prfOutput));
  assert.equal(signing!.did, recordedDid(`pnm/step-up-approver/v1/aud/${VTC}`));
});

test("keys sealed by a build in between are marked, not taken for old ones", async () => {
  const store = await profile();
  await approve(store);
  const key = SIGN_IN + VTA;
  const rec = (await store.get<{ wrappedSecret: { params: object } }>(key))!;
  await store.put(key, { ...rec, wrappedSecret: { ...rec.wrappedSecret, params: {} } });
  assert.equal(await needsPrfReseal(store, "signInUv"), true);
  const prfOutput = await approve(store);
  assert.equal(await needsPrfReseal(store, "signInUv"), false);
  assert.equal((await signInUvKey(store, { vtaDid: VTA, prfOutput })).signing.did, recordedDid(key));
});

test("everything sealed now is marked, so a new wallet never evaluates the holder's salt for it", async () => {
  const store = new InMemoryKVStore();
  await signInUvKey(store, { vtaDid: VTA, prfOutput: await domainPrf("signInUv") });
  await mintApproverIdentity(store, { vtaDid: VTA, secretWrap: new ApproverPrfSecretWrap(await domainPrf("vtaApprover")) });
  await ensureStepUpApprover(store, VTC, { secretWrap: new ApproverPrfSecretWrap(await domainPrf("stepUpApprover")) });
  for (const domain of ["signInUv", "vtaApprover", "stepUpApprover"] as const) {
    assert.equal(await needsPrfReseal(store, domain), false, domain);
  }
});

test("a record holding another DID's key, or not sealed at all, is not made to look current", async () => {
  const store = await profile();
  const a = fixture.records[SIGN_IN + VTA]!;
  const b = fixture.records[SIGN_IN + OTHER_VTA]!;
  const swapped = { ...a, wrappedSecret: b.wrappedSecret };
  const plain = { ...b, wrappedSecret: { algorithm: "passthrough", ciphertextB64u: "AA", ivB64u: "", params: {} } };
  await store.put(SIGN_IN + VTA, swapped);
  await store.put(SIGN_IN + OTHER_VTA, plain);
  await approve(store);
  assert.deepEqual(await store.get(SIGN_IN + VTA), swapped);
  assert.deepEqual(await store.get(SIGN_IN + OTHER_VTA), plain);
});

test("a failed write leaves the old record, and the next gesture carries it over", async () => {
  const store = await profile();
  const put = store.put.bind(store);
  store.put = async () => {
    throw new Error("disk full");
  };
  await approve(store);
  assert.deepEqual(await store.get(SIGN_IN + VTA), fixture.records[SIGN_IN + VTA]);
  store.put = put;
  const prfOutput = await approve(store);
  assert.equal((await signInUvKey(store, { vtaDid: VTA, prfOutput })).signing.did, recordedDid(SIGN_IN + VTA));
});

// ── A key that is really gone ───────────────────────────────────────────────

/** The passkey made again: another credential, so no output opens the record. */
const loseThePasskey = () => {
  authenticatorKey = Buffer.alloc(32, 9);
};

test("an agent that refuses the new key costs the browser nothing: the old record stays", async () => {
  const store = await profile();
  const did = recordedDid(SIGN_IN + VTA);
  const { deps, state } = agent(store, { wantsProof: true, holds: did });
  await recordPrfEnrolment(deps, VTA, device.did, did);
  const before = new Map(await Promise.all((await store.keys()).map(async (k) => [k, await store.get(k)] as const)));
  loseThePasskey();

  const err = await enrolPasskeyUvKey(deps, VTA, undefined, await approve(store)).catch((e: unknown) => e);
  assert.ok(err instanceof UvKeyChangeUnavailableError);
  assert.match(err.message, new RegExp(`\\+ Add VTA.*pnm device disable ${DEVICE_ID}\``));
  assert.doesNotMatch(err.message, /administrator/);
  assert.equal(state.holds, did);
  const after = new Map(await Promise.all((await store.keys()).map(async (k) => [k, await store.get(k)] as const)));
  assert.deepEqual(after, before);

  // The passkey turns out to be there after all: the browser still works.
  authenticatorKey = Buffer.from(fixture.authenticatorKeyB64u, "base64url");
  await enrolPasskeyUvKey(deps, VTA, undefined, await approve(store));
  assert.equal(state.holds, did);
});

test("an agent that takes any key gets a new one, and only then is the old record given up", async () => {
  const store = await profile();
  const did = recordedDid(SIGN_IN + VTA);
  const { deps, state } = agent(store, { wantsProof: false, holds: did });
  loseThePasskey();
  const prfOutput = await approve(store);
  await enrolPasskeyUvKey(deps, VTA, undefined, prfOutput);
  assert.notEqual(state.holds, did);
  assert.equal(await signInUvKeyDid(store, VTA), state.holds);
  assert.equal((await signInUvKey(store, { vtaDid: VTA, prfOutput })).signing.did, state.holds);
  assert.equal(await needsPrfReseal(store, "signInUv"), true, "the other agent's key is still an old one");
});

test("an answer that was lost: the same new key is sent again, not a third one", async () => {
  const store = await profile();
  const did = recordedDid(SIGN_IN + VTA);
  const { deps, state } = agent(store, { wantsProof: false, holds: did });
  loseThePasskey();
  state.loseNextAnswer = true;
  await assert.rejects(enrolPasskeyUvKey(deps, VTA, undefined, await approve(store)), /no reply/);
  assert.equal(await signInUvKeyDid(store, VTA), did, "nothing given up yet");
  const taken = state.holds;
  await enrolPasskeyUvKey(deps, VTA, undefined, await approve(store));
  assert.equal(state.holds, taken);
  assert.equal(await signInUvKeyDid(store, VTA), taken);
});

test("an authenticator that evaluates one salt only: refused, nothing lost", async () => {
  const store = await profile();
  const did = recordedDid(SIGN_IN + VTA);
  const { deps } = agent(store, { wantsProof: true, holds: did });
  await recordPrfEnrolment(deps, VTA, device.did, did);
  evaluatesSecond = false;
  await assert.rejects(enrolPasskeyUvKey(deps, VTA, undefined, await approve(store)), UvKeyChangeUnavailableError);
  assert.deepEqual(await store.get(SIGN_IN + VTA), fixture.records[SIGN_IN + VTA]);
});

test("a browser already locked out: connected again it is a new device, and its key is taken", async () => {
  // The state an update between the two left: a new key the agent never took.
  const store = await profile();
  await store.delete(SIGN_IN + VTA);
  const prfOutput = await approve(store);
  const { signing } = await signInUvKey(store, { vtaDid: VTA, prfOutput });
  const locked = agent(store, { wantsProof: true, holds: recordedDid(SIGN_IN + VTA) });
  locked.state.lists = false;
  const err = await enrolPasskeyUvKey(locked.deps, VTA, undefined, prfOutput).catch((e: unknown) => e);
  assert.ok(err instanceof UvKeyChangeUnavailableError);
  assert.match(err.message, /pnm device disable <device ID>.*pnm device list/, "without the id, how to find it");

  const again = agent(store, { wantsProof: true });
  await enrolPasskeyUvKey(again.deps, VTA, undefined, prfOutput);
  assert.equal(again.state.holds, signing.did);
});
