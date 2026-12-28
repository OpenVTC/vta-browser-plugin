// A PIN at an agent of release VTI Fig, and across that agent's update.
//
// Such an agent takes the enrolled verifier as an HMAC key (v1); a current one
// takes it as an Ed25519 public key (v2). The fake below checks each with Node's
// own crypto and, like the real ones, keeps the same stored row when it is
// updated. Pinned: which proof is made is the agent's answer, never a fallback;
// a PIN set now survives the update; one that wallet release 0.2.0 set is
// renewed at its first use, and only then survives it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, createPublicKey, pbkdf2Sync, verify } from "node:crypto";

import {
  InMemoryKVStore,
  generateSigningIdentity,
  jcsCanonicalize,
  readUvPinParams,
  uvPinParamsKey,
} from "@openvtc/pnm-core";
import {
  enrolPasskeyUvKey,
  enrolPhone,
  enrolPin,
  pinConsent,
  renewPinOfRelease020,
  takesSignedPinProof,
  uvEnrolledKey,
  uvEnrolment,
  PinProofUnknownError,
  type SignInUvDeps,
} from "../src/sign-in-uv.ts";

const VTA = "did:webvh:QmVta:vta.example.org";
const PIN = "246810";
const DIGEST = "zQmGrant";
const TASK = "https://trusttasks.org/spec/vault/sign-trust-task/";
const FIG = ["0.2", "0.3"];
const CURRENT = ["0.2", "0.3", "0.4"];
const device = generateSigningIdentity();
const b64 = (s: string) => Buffer.from(s, "base64url");

type Row = { kind: string; verifier?: string; salt?: string; iterations?: number; did?: string };

function agent(row?: Row) {
  const store = new InMemoryKVStore();
  const state = {
    row,
    /** Versions of `vault/sign-trust-task` it lists; an Error: no answer. */
    versions: FIG as string[] | Error,
    wrong: 0,
    enrolments: 0,
    loseNextAnswer: false,
    proofs: [] as string[],
  };
  const holds = (message: string, proof: string): boolean => {
    state.proofs.push(proof);
    const verifier = b64(state.row!.verifier!);
    const current = Array.isArray(state.versions) && state.versions.includes("0.4");
    let ok: boolean;
    if (!current) {
      ok = createHmac("sha256", verifier).update(`org.openvtc.uv-pin/v1|${message}`).digest().equals(b64(proof));
    } else {
      try {
        const key = createPublicKey({
          key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), verifier]),
          format: "der",
          type: "spki",
        });
        ok = verify(null, Buffer.from(`org.openvtc.uv-pin/v2|${message}`), key, b64(proof));
      } catch {
        ok = false;
      }
    }
    if (!ok) state.wrong += 1;
    return ok;
  };
  const refuse = (code: string) =>
    Object.assign(new Error(`device:${code}`), { details: { code: "taskFailed", details: { code: `device:${code}` } } });
  const send = async (env: { type: string; payload: { ext?: Record<string, never> } }) => {
    if (env.type.includes("/trust-task-discovery/")) {
      if (state.versions instanceof Error) throw state.versions;
      return { supportedTypes: state.versions.map((v) => TASK + v) };
    }
    const next = env.payload.ext?.["org.openvtc.uv-key"] as Row | undefined;
    if (!next) {
      if (!state.row) return {};
      const { verifier: _never, ...summary } = state.row;
      return { ext: { "org.openvtc.uv-key": summary } };
    }
    if (state.row?.kind === "vtaPin") {
      const proof = (env.payload.ext?.["org.openvtc.uv-key-change"] as { pinProof?: string } | undefined)?.pinProof;
      if (!proof) throw refuse("uvKeyChangeProofRequired");
      const hex = createHash("sha256").update(jcsCanonicalize(next)).digest("hex");
      if (!holds(`change|${hex}`, proof)) throw refuse("uvPinWrong");
    }
    state.row = next;
    state.enrolments += 1;
    if (state.loseNextAnswer) {
      state.loseNextAnswer = false;
      throw new Error("no reply in time");
    }
    return {};
  };
  const deps: SignInUvDeps = {
    store,
    holder: async () => ({ did: device.did, signing: device }),
    session: async () => ({ sender: { send } as never, holder: { did: device.did }, service: { did: VTA } }),
    displayName: () => "Chromium",
    now: () => 1000,
  };
  const signsIn = async (pin = PIN, key?: Uint8Array): Promise<boolean> => {
    const { pinProof } = (await pinConsent(deps, VTA, undefined, VTA, pin, DIGEST, key)) as { pinProof: string };
    return holds(DIGEST, pinProof);
  };
  return { deps, store, state, signsIn };
}

/** What wallet release 0.2.0 left: K itself at the agent, a 16-byte salt here. */
async function pinOfRelease020() {
  const salt = Buffer.alloc(16, 5);
  const verifier = pbkdf2Sync(PIN, salt, 600_000, 32, "sha256").toString("base64url");
  const row = { kind: "vtaPin", salt: salt.toString("base64url"), iterations: 600_000, verifier };
  const a = agent(row);
  await a.store.put(uvPinParamsKey(VTA), { salt: row.salt, iterations: row.iterations });
  await a.store.put(uvEnrolledKey(VTA), { holderDid: device.did, kind: "vtaPin", at: 1 });
  return { ...a, oldVerifier: verifier };
}

test("a PIN set now signs in at an agent of VTI Fig, and still does once that agent is updated", async () => {
  const a = agent();
  const { key } = await enrolPin(a.deps, VTA, undefined, PIN);
  assert.equal(await a.signsIn("ignored", new Uint8Array(key)), true, "the first proof, with K in hand");
  assert.equal(await a.signsIn(), true);
  a.state.versions = CURRENT;
  assert.equal(await a.signsIn(), true);
  assert.equal(b64(a.state.proofs.at(-1)!).length, 64, "a signature from then on");
  assert.deepEqual([a.state.enrolments, a.state.wrong], [1, 0]);
});

test("a PIN of release 0.2.0 signs in, and renewed it survives the agent's update", async () => {
  const a = await pinOfRelease020();
  assert.equal(await a.signsIn(), true);
  assert.equal(await renewPinOfRelease020(a.deps, VTA, undefined, PIN), true);
  assert.notEqual(a.state.row!.verifier, a.oldVerifier);
  assert.equal(await a.signsIn(), true, "the same PIN");
  assert.equal(await renewPinOfRelease020(a.deps, VTA, undefined, PIN), false, "once");
  a.state.versions = CURRENT;
  assert.equal(await a.signsIn(), true);
  assert.deepEqual([a.state.enrolments, a.state.wrong], [1, 0]);
});

test("not renewed before the agent is updated, it is refused there; nothing is renewed or lost", async () => {
  const a = await pinOfRelease020();
  a.state.versions = CURRENT;
  assert.equal(await a.signsIn(), false);
  assert.equal(await renewPinOfRelease020(a.deps, VTA, undefined, PIN), false);
  assert.equal(a.state.enrolments, 0);
});

test("changing a PIN of release 0.2.0: another PIN, the phone, the passkey", async () => {
  for (const change of [
    (d: SignInUvDeps) => enrolPin(d, VTA, undefined, "new passphrase", PIN),
    (d: SignInUvDeps) => enrolPhone(d, VTA, undefined, "did:key:z6MkPhone", PIN),
    (d: SignInUvDeps) => enrolPasskeyUvKey(d, VTA, undefined, new Uint8Array(32).fill(7), false, PIN),
  ]) {
    const a = await pinOfRelease020();
    await change(a.deps);
    assert.deepEqual([a.state.enrolments, a.state.wrong], [1, 0]);
    assert.equal((await uvEnrolment(a.deps, VTA))!.kind, a.state.row!.kind);
    if (a.state.row!.kind === "vtaPin") assert.equal(await a.signsIn("new passphrase"), true);
    else assert.equal(await readUvPinParams(a.store, VTA), undefined);
  }
});

test("a wrong PIN changes nothing, for each change", async () => {
  const a = await pinOfRelease020();
  const row = a.state.row;
  await assert.rejects(enrolPin(a.deps, VTA, undefined, "new passphrase", "111111"), /uvPinWrong/);
  await assert.rejects(enrolPasskeyUvKey(a.deps, VTA, undefined, new Uint8Array(32).fill(7), false, "111111"), /uvPinWrong/);
  assert.equal(a.state.row, row);
  assert.equal(await a.signsIn(), true);
});

test("an agent that does not say, or cannot be asked, gets no proof at all", async () => {
  for (const versions of [[], new Error("no reply in time")]) {
    const a = await pinOfRelease020();
    a.state.versions = versions;
    const refused = Array.isArray(versions) ? PinProofUnknownError : /no reply/;
    await assert.rejects(a.signsIn(), refused as never);
    await assert.rejects(enrolPin(a.deps, VTA, undefined, "new passphrase", PIN), refused as never);
    assert.equal(await renewPinOfRelease020(a.deps, VTA, undefined, PIN), false);
    assert.deepEqual([a.state.proofs.length, a.state.enrolments], [0, 0]);
    assert.ok(await readUvPinParams(a.store, VTA));
  }
});

test("a current agent never gets the older proof, also after refusing one", async () => {
  const a = await pinOfRelease020();
  a.state.versions = CURRENT;
  await a.signsIn();
  await a.signsIn("111111");
  assert.deepEqual(a.state.proofs.map((p) => b64(p).length), [64, 64]);
});

test("which agents take the signed proof", async () => {
  for (const [versions, want] of [
    [["0.2"], false],
    [["0.2", "0.3"], false],
    [["0.4"], true],
    [["0.5"], true],
    [["0.10"], true],
    [["1.0"], true],
  ] as const) {
    const a = agent();
    a.state.versions = [...versions];
    assert.equal(await takesSignedPinProof(a.deps, VTA, undefined), want, versions.join());
  }
});

test("a renewal whose answer is lost: the salt is read from the agent again, and no guess is spent", async () => {
  const a = await pinOfRelease020();
  a.state.loseNextAnswer = true;
  assert.equal(await renewPinOfRelease020(a.deps, VTA, undefined, PIN), false);
  assert.equal(await a.signsIn(), true);
  assert.equal(a.state.wrong, 0);
});
