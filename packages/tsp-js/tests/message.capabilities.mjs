// TSP 1.0 `pack` / `unpack` with the private keys behind capabilities (#459):
// `senderSigningKey` may be a `SigningKey`, `receiverDecryptionKey` a
// `KeyAgreement`, for custody that never exports a private key (WebCrypto
// non-extractable, a platform keystore).
//
// What has to hold:
//
//   1. Equivalence — a capability wrapping a raw key packs byte for byte what
//      the raw key packs, and opens the specification's own Appendix A
//      messages, so the capability path is the same protocol, not a lookalike.
//   2. Custody — the capability is asked for exactly what HPKE-Base and the
//      outer signature need (one DH against the message's `enc`; one signature
//      over the `-E` frame), and never for the key.
//   3. Validation — a capability's output is foreign bytes. A signature that
//      does not verify under its own public key, a DH of the wrong length, or
//      the all-zero DH is refused here, with the same guards the raw path gets.
//   4. Raw keys keep working, including a byte array from another realm, which
//      `instanceof Uint8Array` would misclassify.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

import { ed25519, x25519 } from "@noble/curves/ed25519.js";

import { pack, packInvite, packAccept, packRouted, unpack, hpke } from "../dist/index.js";
import { decap, decapWithKeyAgreement } from "../dist/crypto/hpke-noble.js";
import { __unsafeDeterministicPack } from "../dist/unsafe-testing.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

const VECTORS = JSON.parse(readFileSync(new URL("./fixtures/spec-v1-vectors.json", import.meta.url), "utf8"));
const b64u = (s) => new Uint8Array(Buffer.from(s, "base64url"));
const id = (name) => VECTORS.identifiers[name];

/** The trivial capabilities: a raw key, wrapped, with every call recorded. */
function signingKeyOf(sk) {
  const calls = [];
  return {
    calls,
    publicKey: ed25519.getPublicKey(sk),
    sign: async (message) => {
      calls.push(message);
      return ed25519.sign(message, sk);
    },
  };
}

function keyAgreementOf(sk) {
  const calls = [];
  return {
    calls,
    publicKey: x25519.getPublicKey(sk),
    agree: async (peer) => {
      calls.push(peer);
      return x25519.getSharedSecret(sk, peer);
    },
  };
}

function parties() {
  const senderSign = ed25519.utils.randomSecretKey();
  const receiverDecrypt = x25519.utils.randomSecretKey();
  return {
    senderSign,
    receiverDecrypt,
    senderPub: ed25519.getPublicKey(senderSign),
    receiverPub: x25519.getPublicKey(receiverDecrypt),
  };
}

const A = "did:web:alice.example";
const B = "did:web:bob.example";

test("capabilities on both ends round-trip, and are asked for one signature and one DH", async () => {
  const p = parties();
  const signer = signingKeyOf(p.senderSign);
  const decrypter = keyAgreementOf(p.receiverDecrypt);

  const packed = await pack(enc.encode("hello"), A, B, {
    senderSigningKey: signer,
    receiverEncryptionKey: p.receiverPub,
  });
  const opened = await unpack(packed.bytes, { receiverDecryptionKey: decrypter, senderSigningKey: p.senderPub });

  assert.equal(dec.decode(opened.payload), "hello");
  assert.deepEqual(opened.threadDigest, packed.threadDigest);
  assert.equal(signer.calls.length, 1, "one signature: the outer ESSR signature");
  assert.equal(decrypter.calls.length, 1, "HPKE-Base decap has exactly one DH term");
  assert.equal(decrypter.calls[0].length, 32, "…against the message's encapsulated key");
});

test("a capability and the raw key it wraps are interchangeable on either side", async () => {
  const p = parties();
  const raw = { senderSigningKey: p.senderSign, receiverEncryptionKey: p.receiverPub };
  const cap = { senderSigningKey: signingKeyOf(p.senderSign), receiverEncryptionKey: p.receiverPub };
  const rawOpen = { receiverDecryptionKey: p.receiverDecrypt, senderSigningKey: p.senderPub };
  const capOpen = { receiverDecryptionKey: keyAgreementOf(p.receiverDecrypt), senderSigningKey: p.senderPub };

  for (const [packKeys, openKeys] of [
    [raw, capOpen],
    [cap, rawOpen],
  ]) {
    const packed = await pack(enc.encode("swap"), A, B, packKeys);
    assert.equal(dec.decode((await unpack(packed.bytes, openKeys)).payload), "swap");
  }
});

test("a SigningKey packs byte for byte what its raw key packs", async () => {
  // Ed25519 is deterministic and the ephemeral is fixed here, so any
  // difference would be the capability path signing something else.
  const p = parties();
  const unsafe = { __unsafeIkmE: new Uint8Array(32).fill(7) };
  const body = enc.encode("same bytes");
  const raw = await __unsafeDeterministicPack(
    body,
    A,
    B,
    { senderSigningKey: p.senderSign, receiverEncryptionKey: p.receiverPub },
    unsafe,
  );
  const cap = await __unsafeDeterministicPack(
    body,
    A,
    B,
    { senderSigningKey: signingKeyOf(p.senderSign), receiverEncryptionKey: p.receiverPub },
    unsafe,
  );
  assert.deepEqual(cap.bytes, raw.bytes);
});

test("a KeyAgreement opens the specification's Appendix A HPKE-Base messages", async () => {
  // The vectors were packed by the reference implementation, so this holds the
  // capability decap to the specification, not just to this package's packer.
  let opened = 0;
  for (const [name, v] of Object.entries(VECTORS.vectors)) {
    const receiver = id(v.receiver);
    if (!receiver?.skE) continue;
    let viaRaw;
    try {
      viaRaw = await unpack(b64u(v.message), {
        receiverDecryptionKey: b64u(receiver.skE),
        senderSigningKey: b64u(id(v.sender).pkS),
      });
    } catch {
      continue; // a vector this package does not open (e.g. sealed box); covered elsewhere
    }
    const viaCap = await unpack(b64u(v.message), {
      receiverDecryptionKey: keyAgreementOf(b64u(receiver.skE)),
      senderSigningKey: b64u(id(v.sender).pkS),
    });
    assert.deepEqual(viaCap.payload, viaRaw.payload, name);
    assert.deepEqual(viaCap.threadDigest, viaRaw.threadDigest, name);
    opened++;
  }
  assert.ok(opened >= 1, "at least one published vector was opened through the capability");
});

test("control messages and routed messages take a SigningKey too", async () => {
  const p = parties();
  const keys = { senderSigningKey: signingKeyOf(p.senderSign), receiverEncryptionKey: p.receiverPub };
  const open = { receiverDecryptionKey: keyAgreementOf(p.receiverDecrypt), senderSigningKey: p.senderPub };

  const invite = await packInvite(A, B, keys);
  assert.equal((await unpack(invite.bytes, open)).control?.controlType, "invite");

  const accept = await packAccept(invite.threadDigest, A, B, keys);
  assert.equal((await unpack(accept.bytes, open)).control?.controlType, "accept");

  // A routed message carries a sealed inner message, itself packed with the capability.
  const inner = await pack(enc.encode("inner"), A, "did:web:carol.example", keys);
  const routed = await packRouted(inner.bytes, ["did:web:carol.example"], A, B, keys);
  assert.equal((await unpack(routed.bytes, open)).messageType, "routed");
});

test("a SigningKey whose signature does not verify under its own publicKey is refused at pack", async () => {
  const p = parties();
  const other = ed25519.utils.randomSecretKey();
  const lying = { publicKey: p.senderPub, sign: async (m) => ed25519.sign(m, other) };
  await assert.rejects(
    pack(enc.encode("x"), A, B, { senderSigningKey: lying, receiverEncryptionKey: p.receiverPub }),
    /does not verify under its own publicKey/,
  );
  const short = { publicKey: p.senderPub, sign: async () => new Uint8Array(63) };
  await assert.rejects(
    pack(enc.encode("x"), A, B, { senderSigningKey: short, receiverEncryptionKey: p.receiverPub }),
    /expected 64/,
  );
});

test("a KeyAgreement's output is validated: length, all-zero DH, public key length", async () => {
  const p = parties();
  const packed = await pack(enc.encode("x"), A, B, {
    senderSigningKey: p.senderSign,
    receiverEncryptionKey: p.receiverPub,
  });
  const open = (ka) => unpack(packed.bytes, { receiverDecryptionKey: ka, senderSigningKey: p.senderPub });

  await assert.rejects(open({ publicKey: p.receiverPub, agree: async () => new Uint8Array(33) }), /expected 32/);
  await assert.rejects(
    open({ publicKey: p.receiverPub, agree: async () => new Uint8Array(32) }),
    /all-zero shared secret/,
  );
  await assert.rejects(
    open({ ...keyAgreementOf(p.receiverDecrypt), publicKey: new Uint8Array(31) }),
    /publicKey is 31 bytes/,
  );
  // The wrong key is an AEAD failure, as it is for a raw key.
  await assert.rejects(open(keyAgreementOf(x25519.utils.randomSecretKey())));
});

test("base-mode decap through a KeyAgreement equals decap with the raw key", async () => {
  const sk = x25519.utils.randomSecretKey();
  const encapsulated = x25519.getPublicKey(x25519.utils.randomSecretKey());
  assert.deepEqual(await decapWithKeyAgreement(encapsulated, keyAgreementOf(sk)), decap(encapsulated, sk));

  const sealed = await hpke.sealBase(enc.encode("base"), new Uint8Array(0), x25519.getPublicKey(sk), enc.encode("i"));
  const opened = await hpke.openBaseWithKeyAgreement(
    sealed.ciphertext,
    new Uint8Array(0),
    sealed.enc,
    keyAgreementOf(sk),
    enc.encode("i"),
  );
  assert.equal(dec.decode(opened), "base");
});

test("raw keys from another realm are still raw keys", async () => {
  // `instanceof Uint8Array` is false across realms; the discriminant is what the
  // value can do, so a foreign byte array is not mistaken for a capability.
  const p = parties();
  const foreign = (u) => runInNewContext("Uint8Array.from(bytes)", { bytes: Array.from(u) });
  assert.equal(foreign(p.senderSign) instanceof Uint8Array, false);
  const packed = await pack(enc.encode("realm"), A, B, {
    senderSigningKey: foreign(p.senderSign),
    receiverEncryptionKey: p.receiverPub,
  });
  const opened = await unpack(packed.bytes, {
    receiverDecryptionKey: foreign(p.receiverDecrypt),
    senderSigningKey: p.senderPub,
  });
  assert.equal(dec.decode(opened.payload), "realm");
});
