// A peer changes its TSP keys while the wallet still keeps its older DID
// document: the first frame under the new key has the document fetched once
// more. With real TSP crypto, and a did:webvh host that a test controls.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { pack, packAccept, packCancel } from "@openvtc/vti-tsp-js";

import {
  RESOLVE_AGAIN_INTERVAL_MS,
  RESOLVE_AGAIN_TIMEOUT_MS,
  TspChannel,
  buildTrustTask,
  createResolveAgain,
  newerLocalDocument,
  resolveLocalDidDocumentAgain,
  setDnsResolver,
  unpackInboundTsp,
} from "../dist/index.js";
import { setLocalResolveAgain } from "../dist/didcomm/index.js";
import { signTrustTask } from "../dist/trust-tasks/sign.js";
import { base58btcEncode } from "../dist/trust-tasks/canonical.js";
import { wrapTspEnvelope } from "../dist/vta/tsp-binding.js";
import { MAX_FRAMES_IN_LINE, MAX_SENDER_LINES, inSenderOrder } from "../dist/vta/tsp-inbound.js";
import { MemoryRelationshipStore, applyInboundControl } from "../dist/vta/tsp-relationship.js";
import {
  clearTspEndpointCache,
  resolveVtaTspEndpoint,
  resolveVtaTspEndpointAgain,
  resolveVtaTspEndpointCached,
} from "../dist/vta/tsp-vid.js";
import { webvhHost } from "./fixtures/webvh-host.mjs";

const utf8 = new TextEncoder();
const multikey = (prefix, key) => `z${base58btcEncode(new Uint8Array([...prefix, ...key]))}`;
function party(vid) {
  const signSk = ed25519.utils.randomSecretKey();
  const encSk = x25519.utils.randomSecretKey();
  return { vid, signSk, signPk: ed25519.getPublicKey(signSk), encSk, encPk: x25519.getPublicKey(encSk) };
}

const me = party("did:peer:2holder");
const holder = {
  vid: me.vid,
  signingPrivateKey: me.signSk,
  encryptionPrivateKey: me.encSk,
  encryptionPublicKey: me.encPk,
};
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

/** An agent at a did:webvh with keys number 0, whose document the wallet has. */
async function agent(t) {
  const keys = [party(), party()];
  const stateOf = (did, n) => ({
    id: did,
    verificationMethod: [
      { id: `${did}#sign-${n}`, type: "Multikey", controller: did, publicKeyMultibase: multikey([0xed, 1], keys[n].signPk) },
      { id: `${did}#enc-${n}`, type: "Multikey", controller: did, publicKeyMultibase: multikey([0xec, 1], keys[n].encPk) },
    ],
    authentication: [`${did}#sign-${n}`],
    keyAgreement: [`${did}#enc-${n}`],
  });
  const host = webvhHost((did) => stateOf(did, 0));
  const real = globalThis.fetch;
  globalThis.fetch = host.fetch;
  setDnsResolver(null);
  setLocalResolveAgain(resolveLocalDidDocumentAgain, newerLocalDocument);
  clearTspEndpointCache();
  t.after(() => {
    globalThis.fetch = real;
    setDnsResolver(undefined);
    setLocalResolveAgain(null);
  });
  const { did } = host;
  const vta = await resolveVtaTspEndpoint(did);
  await resolveVtaTspEndpointCached(did);
  host.fetches = 0;
  return {
    did,
    host,
    vta,
    keyOf: (n) => ({ senderSigningKey: keys[n].signSk, receiverEncryptionKey: me.encPk }),
    changeKeys: () => host.update(stateOf(did, 1)),
    /** A Trust Task document sealed under keys number `n`. */
    async frame(n, doc) {
      const signing = { did, kid: `${did}#sign-${n}`, privateKey: keys[n].signSk, publicKey: keys[n].signPk };
      const envelope = { type: `${LIST}#response`, issuer: did, payload: { entries: [], truncated: false }, ...doc };
      await signTrustTask({ envelope, signing, proofPurpose: "authentication" });
      return (await pack(utf8.encode(wrapTspEnvelope(envelope)), did, me.vid, this.keyOf(n))).bytes;
    },
  };
}

const LIST = "https://trusttasks.org/spec/vault/list/0.2";

/** A request that waits: `claims` is offered frames, as the connection does. */
async function request(a, resolveVtaAgain = () => resolveVtaTspEndpointAgain(a.did)) {
  const relationships = new MemoryRelationshipStore();
  await relationships.set(me.vid, a.did, { state: "bidirectional" });
  const seen = {};
  const channel = new TspChannel({
    transport: {
      sendAndAwaitReply: (_packed, { claims }) =>
        new Promise((resolve) => {
          seen.offer = async (bytes) => {
            const claimed = await claims(bytes);
            if (claimed) resolve(bytes);
            return claimed;
          };
        }),
    },
    holder,
    signing: { did: me.vid, kid: `${me.vid}#key-2`, privateKey: me.signSk, publicKey: me.signPk },
    vta: a.vta,
    relationships,
    resolveVtaAgain,
  });
  const envelope = buildTrustTask(LIST, {}, { issuer: me.vid, recipient: a.did });
  seen.id = envelope.id;
  seen.answer = channel.send(envelope, { expectedResponseType: `${LIST}#response` });
  while (!seen.offer) await settle();
  return seen;
}

const inbound = (a, bytes, related = true) =>
  unpackInboundTsp(bytes, {
    holder,
    resolveSender: resolveVtaTspEndpointCached,
    resolveSenderAgain: related ? resolveVtaTspEndpointAgain : undefined,
  });

test("a reply under a changed key answers its request after one fetch", async (t) => {
  const a = await agent(t);
  const [first, second] = [await request(a), await request(a)];
  a.changeKeys();
  const frame = await a.frame(1, { id: "urn:uuid:r1", threadId: first.id });
  assert.deepEqual(await Promise.all([first.offer(frame), second.offer(frame)]), [true, false]);
  assert.deepEqual(await first.answer, { entries: [], truncated: false });
  assert.equal(await second.offer(await a.frame(1, { id: "urn:uuid:r2", threadId: second.id })), true);
  await second.answer;
  assert.equal(a.host.fetches, 1);
});

test("an inbound frame under a changed key opens after one fetch, and the older key is refused then", async (t) => {
  const a = await agent(t);
  a.changeKeys();
  assert.equal((await inbound(a, await a.frame(1, { id: "urn:uuid:p1" }))).from, a.did);
  assert.equal((await inbound(a, await a.frame(1, { id: "urn:uuid:p2" }))).id, "urn:uuid:p2");
  assert.equal(a.host.fetches, 1);
  await assert.rejects(inbound(a, await a.frame(0, { id: "urn:uuid:p3" })), /unpack failed/);
  assert.equal(a.host.fetches, 1);
});

test("bad frames of a stranger cause no fetch, and take no place in a line", async (t) => {
  const a = await agent(t);
  a.changeKeys();
  const frame = await a.frame(1, { id: "urn:uuid:s1" });
  let open;
  const held = new Promise((resolve) => (open = resolve));
  const waiting = Array.from({ length: 2 * MAX_FRAMES_IN_LINE }, () =>
    inSenderOrder("inbox", frame, async () => false, async (related) => {
      assert.equal(related, false);
      await held;
      return inbound(a, frame, related);
    }),
  );
  // The agent's own frame is handled meanwhile.
  assert.equal(await inSenderOrder("inbox", frame, async () => true, async (related) => related), true);
  open();
  for (const { status } of await Promise.allSettled(waiting)) assert.equal(status, "rejected");
  assert.equal(a.host.fetches, 0);

  // Nor does a frame that names another sender than the agent asked.
  const r = await request(a, async () => assert.fail("not fetched"));
  const stranger = party("did:web:stranger.example");
  const other = await pack(utf8.encode("{}"), stranger.vid, me.vid, { senderSigningKey: stranger.signSk, receiverEncryptionKey: me.encPk });
  assert.equal(await r.offer(other.bytes), false);
});

test("an accept the agent sends is no reason to fetch for a request that waits for a reply", async (t) => {
  const a = await agent(t);
  const r = await request(a, async () => assert.fail("not fetched"));
  const accept = await packAccept(new Uint8Array(32), a.did, me.vid, a.keyOf(0));
  assert.equal(await r.offer(accept.bytes), false);
});

test("a host that hangs holds up no other request, and the wait for it ends", async (t) => {
  const a = await agent(t);
  const [stuck, running] = [await request(a), await request(a)];
  a.changeKeys();
  a.host.mode = "hangs";
  let settled = false;
  void stuck.offer(await a.frame(1, { id: "urn:uuid:h1", threadId: stuck.id })).then(() => (settled = true));
  await settle();
  assert.equal(await running.offer(await a.frame(0, { id: "urn:uuid:h2", threadId: running.id })), true);
  await running.answer;
  assert.equal(settled, false);

  assert.ok(RESOLVE_AGAIN_TIMEOUT_MS < RESOLVE_AGAIN_INTERVAL_MS);
  const { again } = createResolveAgain({ resolve: () => new Promise(() => {}), timeoutMs: 20 });
  assert.equal(await again(a.did), undefined);
});

test("frames of one sender stay in order while the first waits for the newer document", async (t) => {
  const a = await agent(t);
  const store = new MemoryRelationshipStore();
  await store.set(me.vid, a.did, { state: "bidirectional" });
  a.changeKeys();
  const cancel = await packCancel(new Uint8Array(32), a.did, me.vid, a.keyOf(1));
  const done = [];
  const take = (name, bytes, wait) =>
    inSenderOrder("inbox", bytes, async (vid) => vid === a.did, async (related) => {
      const message = await inbound(a, bytes, related);
      if (wait) await settle();
      if (message.kind === "control") await applyInboundControl(store, me.vid, message.from, message.control);
      done.push(name);
    });
  const other = inSenderOrder("other inbox", cancel.bytes, async () => true, async () => done.push("other inbox"));
  await Promise.all([
    take("first", await a.frame(1, { id: "urn:uuid:o1" }), true),
    take("second", cancel.bytes, false),
    // A frame that is refused does not stop the line.
    take("refused", await a.frame(0, { id: "urn:uuid:o2" })).catch(() => done.push("refused")),
    take("last", await a.frame(1, { id: "urn:uuid:o3" })),
    other,
  ]);
  assert.deepEqual(done, ["other inbox", "first", "second", "refused", "last"]);
  assert.equal(a.host.fetches, 1);
});

test("the lines are bounded in length and number, and an empty one is dropped", async () => {
  const frameOf = async (vid) =>
    (await pack(utf8.encode("{}"), vid, me.vid, { senderSigningKey: me.signSk, receiverEncryptionKey: me.encPk })).bytes;
  let open;
  const held = new Promise((resolve) => (open = resolve));
  const enter = (bytes) => inSenderOrder("inbox", bytes, async () => true, () => held);
  const one = await frameOf("did:web:one.example");
  const waiting = Array.from({ length: MAX_FRAMES_IN_LINE }, () => enter(one));
  await assert.rejects(enter(one), /too many frames/);
  for (let i = 1; i < MAX_SENDER_LINES; i++) waiting.push(enter(await frameOf(`did:web:s${i}.example`)));
  const late = await frameOf("did:web:late.example");
  await assert.rejects(enter(late), /too many frames/);
  open();
  await Promise.all(waiting);
  await enter(late);
  await enter(one);
});
