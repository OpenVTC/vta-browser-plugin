// Several requests wait for their TSP replies on one socket, and the frames are
// handled side by side: a request may be settled, or run out of time, while
// another frame is still being opened.

import { test } from "node:test";
import assert from "node:assert/strict";

import * as x25519 from "@openvtc/vti-didcomm-js/x25519";
import * as multibase from "@openvtc/vti-didcomm-js/multibase";

import { Identity, connectMediatorSession } from "../dist/didcomm/index.js";

function keypairDid() {
  const mb = multibase.encodeMultikey(multibase.MULTICODEC.X25519_PUB, x25519.generateKeyPair().publicKey);
  return { did: `did:key:${mb}`, kid: `did:key:${mb}#${mb}`, multibase: mb };
}

/** A connection to a faked mediator, and `deliver(n)`: TSP frame number `n`. */
async function connect(t) {
  const m = keypairDid();
  let socket;
  class FakeWebSocket {
    readyState = 0;
    constructor() {
      socket = this;
      setTimeout(() => {
        this.readyState = 1;
        this.onopen?.();
      }, 0);
    }
    addEventListener() {}
    send() {}
    close() {
      this.readyState = 3;
      this.onclose?.();
    }
  }
  const answers = [
    { data: { challenge: "c", session_id: "s" } },
    { data: { access_token: "jwt", refresh_token: "r", refresh_expires_at: 4102444800 } },
  ];
  const holder = Identity.generate("did:example:holder");
  const conn = await connectMediatorSession({
    holder,
    mediatorDid: m.did,
    vtaDid: keypairDid().did,
    netPolicy: { allowInsecure: true, allowPrivate: true },
    resolve: async () => ({
      didDocument: {
        id: m.did,
        keyAgreement: [{ id: m.kid, type: "Multikey", controller: m.did, publicKeyMultibase: m.multibase }],
        service: [
          {
            id: `${m.did}#didcomm`,
            type: "DIDCommMessaging",
            serviceEndpoint: [{ uri: "http://localhost:9099" }, { uri: "ws://localhost:9099" }],
          },
        ],
      },
    }),
    fetch: async () => new Response(JSON.stringify(answers.shift() ?? {}), { headers: { "content-type": "application/json" } }),
    webSocketImpl: FakeWebSocket,
  });
  t.after(() => {
    conn.close();
    holder.dispose();
  });
  // `-E…` marks a TSP frame.
  const deliver = (n) => socket.onmessage({ data: Buffer.from([0xf8, 0x40, n]).toString("base64url") });
  return { conn, deliver };
}

const settle = () => new Promise((r) => setTimeout(r, 20));
/** Whether `p` has settled, and how. */
function watch(p) {
  const seen = { state: "waiting" };
  p.then(
    (frame) => Object.assign(seen, { state: "answered", by: frame[2] }),
    () => (seen.state = "failed"),
  );
  return seen;
}

test("a reply that opens slowly settles its own request, not the one now in its place", async (t) => {
  const { conn, deliver } = await connect(t);
  let open;
  const opened = new Promise((r) => (open = r));
  const first = watch(conn.awaitTspFrame(5000, (b) => b[2] === 1));
  const second = watch(conn.awaitTspFrame(5000, async (b) => b[2] === 2 && opened));
  const third = watch(conn.awaitTspFrame(5000, (b) => b[2] === 3));

  deliver(2);
  await settle();
  deliver(1);
  await settle();
  assert.deepEqual(first, { state: "answered", by: 1 });
  open(true);
  await settle();
  assert.deepEqual(second, { state: "answered", by: 2 });
  deliver(3);
  await settle();
  assert.deepEqual(third, { state: "answered", by: 3 });
});

test("a frame is offered to every request that waits, also when one before it is settled meanwhile", async (t) => {
  const { conn, deliver } = await connect(t);
  let open;
  const opened = new Promise((r) => (open = r));
  const first = watch(conn.awaitTspFrame(5000, async (b) => (b[2] === 1 ? true : (await opened, false))));
  const second = watch(conn.awaitTspFrame(5000, (b) => b[2] === 2));

  deliver(2);
  await settle();
  deliver(1);
  await settle();
  assert.deepEqual(first, { state: "answered", by: 1 });
  open();
  await settle();
  assert.deepEqual(second, { state: "answered", by: 2 });
});

test("a reply to a request that ran out of time goes to the inbox and takes nobody else's place", async (t) => {
  const { conn, deliver } = await connect(t);
  const inbox = [];
  conn.onInboundTsp((b) => void inbox.push(b[2]));
  let open;
  const opened = new Promise((r) => (open = r));
  const late = watch(conn.awaitTspFrame(30, async (b) => b[2] === 1 && opened));
  const other = watch(conn.awaitTspFrame(5000, (b) => b[2] === 2));

  deliver(1);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(late.state, "failed");
  open(true);
  await settle();
  assert.deepEqual(inbox, [1]);
  deliver(2);
  await settle();
  assert.deepEqual(other, { state: "answered", by: 2 });
});
