// TSP 1.0 pack and unpack — the only version this package speaks.
//
//   -E<count>                     one frame; the count covers everything below
//     YTSP <version>                `YTSP-BAA`
//     <var-data B> sender-VID
//     <var-data B> receiver-VID     `4BAA` when absent
//     <var-data F> enc ‖ ct       HPKE-Base ciphertext, AEAD tag inside ct
//   -C23 -K22 B0 sig(64)          indexed Ed25519 signature over the above
//
// 1.0 is Rev 3's wire with the sender VID required in every confidential
// payload. What Rev 3 moved from Rev 2, and so what this codec has never
// spoken:
//
// * **HPKE-Base, not HPKE-Auth.** The sender's KEM key no longer participates,
//   so packing and unpacking each take one fewer key than they did. Sender
//   authenticity comes from the ESSR signature and the AAD instead — which is
//   where Rev 3 puts it, and why `PackKeys` and `UnpackKeys` lost
//   `senderEncryptionKey` rather than keeping it as an ignored field.
// * **The crypto binding moved.** Rev 2 passed the whole envelope frame as HPKE
//   `info` with empty AAD. Rev 3 passes `TSP_Version ‖ VID_sndr ‖ VID_rcvr` as
//   real AAD and the fixed code `YTSP-` as `info`.
// * **`enc` leads the ciphertext field**; Rev 2 put it at the end.
// * **The `-E` count covers the ciphertext**, so the frame is finalized after
//   sealing rather than built before it, and the count is authoritative for
//   where the signable content ends.
// * **The signature is indexed** (`B#`), under length-based counts.

import * as wire from "../cesr/wire.js";
import * as hpke from "../crypto/hpke.js";
import * as noble from "../crypto/hpke-noble.js";
import * as sign from "../crypto/sign.js";
import { decodeEnvelope, encodeFields, finalizeFrame } from "./envelope.js";
import {
  decodePayloadFrame,
  encodeControlFrame,
  encodePayloadFrame,
  type ApplicationKind,
  type ControlMessage,
  type ControlType,
  type MessageType,
} from "./payload.js";
import { generateNonce } from "./fields.js";

const ENC_LEN = 32;
const TAG_LEN = 16;
const SIG_LEN = 64;
/** The `-K` group's content: the 2-byte indexed code plus 64 bytes of
 *  signature, 66 bytes = 22 quadlets. */
const SIG_GROUP_QUADLETS = 22;
/** The `-C` group holds the `-K` header plus its content — §9.5 made these
 *  counts length-based, where Rev 2 repeated the same number twice. */
const ATTACH_GROUP_QUADLETS = SIG_GROUP_QUADLETS + 1;
/** Only index 0 can be verified: a VID names one signing key here. */
const SIG_INDEX = 0;

export type { ApplicationKind, ControlMessage, ControlType, MessageType };

/** Keys needed to pack. Public keys are raw 32-byte; the private one may be
 *  raw or held behind a capability. */
export interface PackKeys {
  /** Sender's Ed25519 signing key: the raw 32-byte private key (seed), or a
   *  {@link sign.SigningKey} for custody that never exports it. A capability's
   *  signature is verified against its own `publicKey` before it is attached. */
  senderSigningKey: Uint8Array | sign.SigningKey;
  /** Receiver's X25519 public key (HPKE-Base recipient). */
  receiverEncryptionKey: Uint8Array;
}

/** Keys needed to unpack. Public keys are raw 32-byte; the private one may be
 *  raw or held behind a capability. */
export interface UnpackKeys {
  /** Receiver's X25519 decryption key: the raw 32-byte private key, or a
   *  {@link noble.KeyAgreement} that performs the one HPKE-Base DH (against the
   *  message's `enc`) without exposing it. */
  receiverDecryptionKey: Uint8Array | noble.KeyAgreement;
  /** Sender's Ed25519 public key (outer signature verification). */
  senderSigningKey: Uint8Array;
}

// Raw or capability is decided by what the value can do, not by
// `instanceof Uint8Array`, which is false for a byte array from another realm
// (an iframe, a worker, a Node `vm` context).
function isSigningKey(k: Uint8Array | sign.SigningKey): k is sign.SigningKey {
  return typeof (k as sign.SigningKey).sign === "function";
}

function isKeyAgreement(k: Uint8Array | noble.KeyAgreement): k is noble.KeyAgreement {
  return typeof (k as noble.KeyAgreement).agree === "function";
}

export interface PackedMessage {
  bytes: Uint8Array;
  /** SHA-256 of the payload frame — the TSP thread digest. */
  threadDigest: Uint8Array;
}

export interface UnpackedMessage {
  payload: Uint8Array;
  sender: string;
  receiver: string;
  messageType: MessageType;
  /** The recovered relationship-forming message, when there is one. Its
   *  self-addressing digest has already been verified against the frame, so a
   *  `control` that is present is one that identified itself correctly. */
  control?: ControlMessage;
  hops: string[];
  threadDigest: Uint8Array;
}

/**
 * Test-only knobs that make a pack byte-reproducible. **Never use outside
 * tests.**
 *
 * Internal to the package: reached only through the `./unsafe-testing` subpath,
 * and the public wrappers in `message/` deliberately do not forward it — the
 * same arrangement as the `__unsafeFixedEphemeralSk` hook in `hpke-noble.ts`.
 *
 * Fixing the HPKE ephemeral key makes every message packed with it to the same
 * recipient share one (key, base_nonce) pair. Under ChaCha20Poly1305 that leaks
 * the XOR of the plaintexts and the Poly1305 one-time key: confidentiality and
 * integrity both go. It exists so that the specification's Appendix A vectors,
 * which publish their ephemeral as `ikmE`, can be reproduced byte for byte.
 */
export interface UnsafeDeterministicPack {
  /** RFC 9180 §7.1.3 `DeriveKeyPair` input for the HPKE-Base ephemeral — the
   *  `ikmE` Appendix A prints. At least 32 bytes. */
  __unsafeIkmE: Uint8Array;
}

/** Encode the signature attachment: `-C23 -K22 B0 sig(64)`. */
function encodeSignatureFrame(signature: Uint8Array, out: number[]): void {
  wire.encodeCount(wire.TSP_ATTACH_GRP, ATTACH_GROUP_QUADLETS, out);
  wire.encodeCount(wire.TSP_INDEX_SIG_GRP, SIG_GROUP_QUADLETS, out);
  wire.encodeIndexedEd25519Signature(SIG_INDEX, signature, out);
}

/** Decode the signature attachment; returns the 64-byte Ed25519 signature.
 *
 *  An attachment that will not parse is a rejection, never "this message is
 *  unsigned" — the two must not be reachable from the same code path. */
function decodeSignatureFrame(data: Uint8Array, cur: wire.Cursor): Uint8Array {
  const attach = wire.decodeCount(wire.TSP_ATTACH_GRP, data, cur);
  const group = wire.decodeCount(wire.TSP_INDEX_SIG_GRP, data, cur);
  if (attach !== ATTACH_GROUP_QUADLETS || group !== SIG_GROUP_QUADLETS) {
    throw new Error("tsp: unexpected signature group size");
  }
  if (cur.pos + 2 + SIG_LEN > data.length) throw new Error("tsp: truncated signature attachment");
  const word = ((data[cur.pos]! << 16) | (data[cur.pos + 1]! << 8)) >>> 0;
  if (word >>> 18 !== wire.ED25519_SIGNATURE) {
    throw new Error("tsp: signature is not the indexed Ed25519 code");
  }
  const index = (word >>> 12) & 0x3f;
  if (index !== SIG_INDEX) {
    throw new Error(`tsp: signature names key index ${index}, but only index ${SIG_INDEX} can be verified`);
  }
  cur.pos += 2;
  const sig = data.slice(cur.pos, cur.pos + SIG_LEN);
  cur.pos += SIG_LEN;
  return sig;
}

/** Seal a payload frame into a complete, signed `-E` message.
 *
 *  The one place the envelope, the ciphertext and the signature come together,
 *  shared by the application and control paths — a control message differs only
 *  in the frame it hands over, and nothing below this line should know which it
 *  was given. */
async function sealFrame(
  fields: Uint8Array,
  frame: Uint8Array,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<Uint8Array> {
  // `aad` binds the ciphertext to the version and both VIDs; `info` is the
  // fixed protocol code.
  const sealed =
    unsafe === undefined
      ? await hpke.sealBase(frame, fields, keys.receiverEncryptionKey, wire.TSP_INFO)
      : await noble.sealBase(frame, fields, keys.receiverEncryptionKey, wire.TSP_INFO, {
          __unsafeFixedEphemeralSk: noble.deriveKeyPair(unsafe.__unsafeIkmE).sk,
        });

  // Ciphertext field: `enc ‖ ct`, with the AEAD tag inside `ct`.
  const ciphertext = new Uint8Array(sealed.enc.length + sealed.ciphertext.length);
  ciphertext.set(sealed.enc, 0);
  ciphertext.set(sealed.ciphertext, sealed.enc.length);

  const field: number[] = [];
  wire.encodeVariableData(wire.TSP_HPKE_BASE_CIPHERTEXT, ciphertext, field);

  // Close the `-E` frame over the fields and the body, then sign it.
  const wireBytes = finalizeFrame(fields, new Uint8Array(field));
  const signature = isSigningKey(keys.senderSigningKey)
    ? await sign.signWithSigningKey(wireBytes, keys.senderSigningKey)
    : sign.sign(wireBytes, keys.senderSigningKey);
  const out = Array.from(wireBytes);
  encodeSignatureFrame(signature, out);
  return new Uint8Array(out);
}

/** Pack an application message of any kind. */
export async function packWithHops(
  body: Uint8Array,
  kind: ApplicationKind,
  hops: string[],
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  const fields = encodeFields(senderVid, receiverVid);
  const { frame, threadDigest } = encodePayloadFrame(body, kind, hops, senderVid);
  return { bytes: await sealFrame(fields, frame, keys, unsafe), threadDigest };
}

/**
 * Pack a relationship-forming control message (§7.2, §9.3).
 *
 * The digest is computed here rather than by the caller, and cannot be
 * otherwise: it is self-addressing over the envelope, which does not exist
 * until this function builds it. That is why `threadDigest` comes back on the
 * result — an inviter needs it to recognise the accept that answers it, and
 * cannot know it in advance.
 */
export async function packControl(
  control: ControlMessage,
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  const fields = encodeFields(senderVid, receiverVid);
  const { frame, threadDigest } = encodeControlFrame(control, senderVid, fields);
  return { bytes: await sealFrame(fields, frame, keys, unsafe), threadDigest };
}

/**
 * Pack a relationship-forming invite (`XRFI`).
 *
 * `route` is the §7.2.4 `Reply_Path` — a route to send the accept back over,
 * empty for a direct reply. The nonce is generated here unless one is supplied;
 * supplying one is for tests and for replaying a known invite, not for reuse.
 */
export function packInvite(
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  opts: { route?: string[]; nonce?: Uint8Array } = {},
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  return packControl(
    {
      controlType: "invite",
      nonce: opts.nonce ?? generateNonce(),
      route: opts.route ?? [],
    },
    senderVid,
    receiverVid,
    keys,
    unsafe,
  );
}

/**
 * Pack a relationship-forming accept (`XRFA`) answering `inviteDigest`.
 *
 * The digest echoed here is the invite's, verbatim — it is what tells the
 * inviter which exchange is being accepted, and an accept that echoes the wrong
 * one is indistinguishable from an accept to a message we never sent.
 */
export function packAccept(
  inviteDigest: Uint8Array,
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  return packControl(
    { controlType: "accept", inReplyTo: inviteDigest, route: [] },
    senderVid,
    receiverVid,
    keys,
    unsafe,
  );
}

/**
 * Pack a relationship cancellation (`XRFD`) naming `relationshipDigest` — the
 * digest of either half of the relationship being ended (§7.2.1).
 */
export function packCancel(
  relationshipDigest: Uint8Array,
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  return packControl(
    { controlType: "cancel", inReplyTo: relationshipDigest, route: [] },
    senderVid,
    receiverVid,
    keys,
    unsafe,
  );
}

/** Pack a direct message. */
export function pack(
  body: Uint8Array,
  senderVid: string,
  receiverVid: string,
  keys: PackKeys,
  unsafe?: UnsafeDeterministicPack,
): Promise<PackedMessage> {
  return packWithHops(body, "direct", [], senderVid, receiverVid, keys, unsafe);
}

/** Unpack a TSP 1.0 message. The caller has already gated the version
 *  (`../revision.ts`). */
export async function unpack(
  wireBytes: Uint8Array,
  keys: UnpackKeys,
): Promise<UnpackedMessage> {
  if (wireBytes.length < 48) throw new Error("tsp: message too short");

  // 1. Envelope.
  const decoded = decodeEnvelope(wireBytes);
  const aad = wireBytes.slice(decoded.aad.begin, decoded.aad.end);

  // 2. The body. What follows the VIDs says whether the message is sealed and,
  //    if so, under which scheme: `F` for HPKE-Base, `C` for the libsodium
  //    sealed box. The code is the *only* signal — nothing is negotiated and no
  //    field names it — so a `C` is recognised and refused by name rather than
  //    dying at the `F` selector with "missing ciphertext".
  const cur: wire.Cursor = { pos: decoded.headerLen };
  const ctRange = wire.decodeVariableDataRange(wire.TSP_HPKE_BASE_CIPHERTEXT, wireBytes, cur);
  if (ctRange === undefined) {
    const probe: wire.Cursor = { pos: decoded.headerLen };
    if (wire.decodeVariableDataRange(wire.TSP_SEALED_BOX_CIPHERTEXT, wireBytes, probe)) {
      throw new Error("tsp: message is sealed with the libsodium sealed box (§8.3), which this implementation does not support");
    }
    throw new Error("tsp: missing F ciphertext field");
  }

  const ctLen = ctRange.end - ctRange.begin;
  if (ctLen > wire.MAX_FIELD_SIZE) throw new Error("tsp: ciphertext too large");
  if (ctLen < ENC_LEN + TAG_LEN) throw new Error("tsp: ciphertext truncated");

  // The `-E` count is authoritative for where the signable content ends; the
  // body must fill it exactly.
  if (cur.pos !== decoded.contentEnd) {
    throw new Error("tsp: message body does not fill the -E frame");
  }

  // 3. Signature over the whole `-E` frame.
  const signature = decodeSignatureFrame(wireBytes, cur);
  if (cur.pos !== wireBytes.length) throw new Error("tsp: trailing bytes after signature");
  if (!sign.verify(wireBytes.slice(0, decoded.contentEnd), signature, keys.senderSigningKey)) {
    throw new Error("tsp: signature verification failed");
  }

  // 4. Open.
  const ciphertext = wireBytes.slice(ctRange.begin, ctRange.end);
  const ct = ciphertext.slice(ENC_LEN);
  const encapsulated = ciphertext.slice(0, ENC_LEN);
  const payloadFrame = isKeyAgreement(keys.receiverDecryptionKey)
    ? await hpke.openBaseWithKeyAgreement(ct, aad, encapsulated, keys.receiverDecryptionKey, wire.TSP_INFO)
    : await hpke.openBase(ct, aad, encapsulated, keys.receiverDecryptionKey, wire.TSP_INFO);

  const frame = decodePayloadFrame(payloadFrame, decoded.envelope.sender, aad);
  return {
    payload: frame.body,
    sender: decoded.envelope.sender,
    receiver: decoded.envelope.receiver,
    messageType: frame.kind,
    ...(frame.control ? { control: frame.control } : {}),
    hops: frame.hops,
    threadDigest: frame.threadDigest,
  };
}
