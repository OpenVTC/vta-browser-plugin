// R1.6 — the durable record that makes acking safe.
//
// The transport acks once the onInbound handler resolves, and the ack makes
// the mediator delete its only copy. These cover the store that has to be
// written first, and the recovery it enables.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  putPendingInbound,
  listPendingInbound,
  removePendingInbound,
} from "../dist/inbound/pending.js";
import { claimInboundDocument } from "../dist/inbound/dedup.js";

/** In-memory KVStore matching the interface IndexedDBKVStore implements. */
function memStore() {
  const map = new Map();
  return {
    async get(key) {
      return map.get(key);
    },
    async put(key, value) {
      // Round-trip through JSON so the test can't pass by sharing a live
      // object reference — IndexedDB gives back a structured clone.
      map.set(key, JSON.parse(JSON.stringify(value)));
    },
    async delete(key) {
      map.delete(key);
    },
    async keys(prefix) {
      return [...map.keys()].filter((k) => prefix === undefined || k.startsWith(prefix));
    },
  };
}

const CONSENT = {
  id: "urn:uuid:consent-1",
  type: "https://trusttasks.org/spec/task-consent/request/0.1",
  body: { payloadDigest: "z6Mkdigest", challenge: "c-1" },
};

test("a persisted message survives to be re-driven", async () => {
  const store = memStore();
  await putPendingInbound(store, {
    id: CONSENT.id,
    message: CONSENT,
    senderDid: "did:webvh:example:vta",
    vtaDid: "did:webvh:example:vta",
    isApprover: false,
  });

  const [entry] = await listPendingInbound(store);
  assert.equal(entry.id, CONSENT.id);
  assert.equal(entry.vtaDid, "did:webvh:example:vta");
  // The transport-authenticated sender travels with the message: a re-driven
  // message has no transport left to ask, and its own `from` is sender-written.
  assert.equal(entry.senderDid, "did:webvh:example:vta");
  assert.equal(entry.isApprover, false);
  assert.ok(entry.receivedAt > 0);
  // The WHOLE message, not just its id — the challenge and digest it was
  // signed over cannot be reconstructed from anywhere else once the mediator
  // has dropped its copy.
  assert.deepEqual(entry.message, CONSENT);
});

test("the record is only released when the interaction concludes", async () => {
  const store = memStore();
  await putPendingInbound(store, {
    id: CONSENT.id,
    message: CONSENT,
    senderDid: "s",
    vtaDid: "v",
    isApprover: false,
  });
  assert.equal((await listPendingInbound(store)).length, 1);

  await removePendingInbound(store, { vtaDid: "v", senderDid: "s", id: CONSENT.id });
  assert.deepEqual(await listPendingInbound(store), []);
});

test("an at-least-once redelivery refreshes rather than duplicating", async () => {
  // Delivery is at-least-once from 0.6.2 onward, so the same message WILL
  // arrive again after a reconnect whose ack was lost.
  const store = memStore();
  const entry = { id: CONSENT.id, message: CONSENT, senderDid: "s", vtaDid: "v", isApprover: false };
  await putPendingInbound(store, { ...entry, receivedAt: 1000 });
  await putPendingInbound(store, { ...entry, receivedAt: 9999 });

  const list = await listPendingInbound(store);
  assert.equal(list.length, 1, "one record, not two");
  assert.equal(list[0].receivedAt, 1000, "age must not be reset by a redelivery");
});

test("removing an unknown id is a no-op, not a throw", async () => {
  const store = memStore();
  await removePendingInbound(store, { vtaDid: "v", senderDid: "s", id: "urn:uuid:never-seen" });
  assert.deepEqual(await listPendingInbound(store), []);
});

test("one sender's backlog is bounded, evicting its own oldest first", async () => {
  const store = memStore();
  for (let i = 0; i < 20; i++) {
    await putPendingInbound(store, {
      id: `urn:uuid:m${i}`,
      message: { id: `urn:uuid:m${i}` },
      senderDid: "did:key:flood",
      vtaDid: "v",
      isApprover: false,
      receivedAt: 1000 + i,
    });
  }
  const list = await listPendingInbound(store);
  assert.equal(list.length, 16);
  assert.equal(list[0].id, "urn:uuid:m4", "oldest evicted");
  assert.equal(list.at(-1).id, "urn:uuid:m19", "newest retained");
});

test("a flood from other senders never evicts an agent's consent request", async () => {
  const store = memStore();
  await putPendingInbound(store, {
    id: CONSENT.id,
    message: CONSENT,
    senderDid: "did:webvh:example:vta",
    vtaDid: "did:webvh:example:vta",
    isApprover: true,
    receivedAt: 1,
  });
  for (let s = 0; s < 40; s++) {
    for (let i = 0; i < 16; i++) {
      await putPendingInbound(store, {
        id: `m${i}`,
        message: {},
        senderDid: `did:key:flood${s}`,
        vtaDid: "did:webvh:example:vta",
        isApprover: false,
        receivedAt: 100 + s * 16 + i,
      });
    }
  }
  const list = await listPendingInbound(store);
  assert.ok(list.length <= 256);
  assert.ok(list.some((p) => p.id === CONSENT.id), "the consent request survived");
});

test("concurrent puts and removes never lose a record (R1.6)", async () => {
  // The old single-array store lost B here: remove(A) and put(B) interleaved
  // read-modify-writes, and the last write won. One key per record cannot.
  const store = memStore();
  const slow = {
    ...store,
    async get(k) {
      await new Promise((r) => setTimeout(r, Math.random() * 5));
      return store.get(k);
    },
  };
  const ref = (id) => ({ vtaDid: "v", senderDid: "s", id });
  await putPendingInbound(slow, { ...ref("A"), message: {}, isApprover: false });
  await Promise.all([
    removePendingInbound(slow, ref("A")),
    putPendingInbound(slow, { ...ref("B"), message: {}, isApprover: false }),
    putPendingInbound(slow, { vtaDid: "v2", senderDid: "s2", id: "C", message: {}, isApprover: true }),
  ]);
  const ids = (await listPendingInbound(store)).map((p) => p.id).sort();
  assert.deepEqual(ids, ["B", "C"]);
});

test("the same id from a different sender is a different record", async () => {
  const store = memStore();
  await putPendingInbound(store, { id: "x", message: { a: 1 }, senderDid: "did:vta", vtaDid: "v", isApprover: true });
  await putPendingInbound(store, { id: "x", message: { a: 2 }, senderDid: "did:key:other", vtaDid: "v", isApprover: false });
  const list = await listPendingInbound(store);
  assert.equal(list.length, 2);
  assert.deepEqual(list.find((p) => p.senderDid === "did:vta").message, { a: 1 });
});

test("records keep their own vtaDid and approver flag", async () => {
  // A decision is signed to a specific VTA and, for the approver inbox, with
  // a different identity. Draining under the wrong one would sign the wrong
  // thing to the wrong party.
  const store = memStore();
  await putPendingInbound(store, { id: "a", message: {}, senderDid: "s", vtaDid: "vta-1", isApprover: false });
  await putPendingInbound(store, { id: "b", message: {}, senderDid: "s", vtaDid: "vta-2", isApprover: true });

  const list = await listPendingInbound(store);
  const a = list.find((p) => p.id === "a");
  const b = list.find((p) => p.id === "b");
  assert.equal(a.vtaDid, "vta-1");
  assert.equal(a.isApprover, false);
  assert.equal(b.vtaDid, "vta-2");
  assert.equal(b.isApprover, true);
});

test("pending and dedup answer different questions", async () => {
  // The trap this guards: `dedup` marks a message handled BEFORE the user
  // decides, so an interrupted interaction is simultaneously "already
  // handled" and "still outstanding". A drain that consulted dedup would skip
  // precisely the consent request it exists to recover — which is why the
  // drain path bypasses it.
  const store = memStore();

  // Arrives, is persisted, and a prompt is raised (marking it handled).
  await putPendingInbound(store, {
    id: CONSENT.id,
    message: CONSENT,
    vtaDid: "v",
    isApprover: false,
  });
  assert.equal(await claimInboundDocument(store, CONSENT), "fresh");

  // ...worker dies here, before the user answers.

  // On restart: dedup says "seen it", pending says "not finished".
  assert.equal(
    await claimInboundDocument(store, CONSENT),
    "duplicate",
    "dedup: already prompted",
  );
  const outstanding = await listPendingInbound(store);
  assert.equal(outstanding.length, 1, "pending: still outstanding — must be re-driven");
  assert.equal(outstanding[0].id, CONSENT.id);
});

test("concurrent claims of one document yield exactly one fresh", async () => {
  // Two copies arriving together used to both read "not seen" and both prompt.
  const base = memStore();
  const slow = {
    ...base,
    async get(k) {
      await new Promise((r) => setTimeout(r, Math.random() * 5));
      return base.get(k);
    },
  };
  const doc = { id: "urn:uuid:doc-1", type: "https://trusttasks.org/spec/x/0.1", payload: {} };
  const results = await Promise.all([1, 2, 3, 4].map(() => claimInboundDocument(slow, doc)));
  assert.equal(results.filter((r) => r === "fresh").length, 1);
  assert.equal(results.filter((r) => r === "duplicate").length, 3);
});
