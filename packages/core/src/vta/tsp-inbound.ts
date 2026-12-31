// Executor-initiated TSP messages: verify one, and shape it like the DIDComm
// inbound the wallet already knows how to handle.
//
// The VTA pushes `task-consent` and step-up requests to a wallet. Over DIDComm
// those arrive as a binding envelope (`TRUST_TASK_ENVELOPE_TYPE`) whose `body`
// is the Trust-Task document; over TSP as the TSP binding's own envelope
// (`TSP_BINDING_ENVELOPE_TYPE`), whose `document` is the same thing. Each
// binding says "this is a Trust Task" in the one place its transport gives it —
// so the two paths differ only in carriage, and this module makes that the only
// difference the inbound pipeline sees.
//
// **The pipeline is already document-centric**, which is why the adaptation is
// honest rather than a fudge: `parseTaskConsentRequest` verifies the
// Data-Integrity proof on the document, and dedup is claimed on the document
// (SPEC §7.2 item 11 — "transport message identifiers MUST NOT substitute for
// the document `id`"). Nothing downstream trusts the envelope for anything
// security-bearing. What it does read is `type`, as the discriminator for "this
// carries a Trust-Task document", and `from`, for the sender — and both of
// those this module supplies truthfully.
//
// **The sender is a candidate until unpack proves it.** A TSP frame names its
// sender and receiver in cleartext CESR, before any crypto, which is how the
// mediator routes without keys. We read that VID only to look up which keys to
// try; `unpack` then verifies the Ed25519 signature and the HPKE-Auth
// sender-binding against them, so a frame claiming to be from an executor it
// cannot authenticate as fails there rather than reaching a human. Reading the
// cleartext VID and *believing* it are different acts, and only the first
// happens here.

import { decodeEnvelope, unpack, type ControlMessage } from "@openvtc/vti-tsp-js";

import { openTspEnvelope } from "./tsp-binding.js";

import { VtaClientError } from "./errors.js";
import { TRUST_TASK_ENVELOPE_TYPE } from "./protocol.js";
import { claimedSenderOf, type TspHolderIdentity, type TspRemoteEndpoint } from "./tsp-channel.js";

const fromUtf8 = new TextDecoder();

export interface UnpackInboundTspOptions {
  /** The wallet identity the frame is sealed to. */
  holder: TspHolderIdentity;
  /** Resolve a sender VID to its TSP keys. Called with the VID the frame names
   *  in cleartext, whose authenticity `unpack` then decides. */
  resolveSender: (vid: string) => Promise<TspRemoteEndpoint>;
  /** The sender's endpoint fetched anew, after its signature did not verify;
   *  `undefined` for nothing newer. Give it only for a sender the wallet has a
   *  relation with ({@link inSenderOrder}): anybody can send a frame. */
  resolveSenderAgain?: ((vid: string) => Promise<TspRemoteEndpoint | undefined>) | undefined;
}

/** Most frames of one sender that wait for their turn, and most senders. */
export const MAX_FRAMES_IN_LINE = 64;
export const MAX_SENDER_LINES = 32;
const lines = new Map<string, { last: Promise<unknown>; length: number }>();

/**
 * Run `task` for an inbound frame after those for the earlier frames of the
 * same sender to `inbox`. The transport starts a frame without waiting for the
 * one before, so a frame that waits for its sender's new keys would be
 * overtaken, and a cancellation applied before the accept it follows.
 *
 * Only a sender that `isRelated` has a line. Anybody else's frame never waits
 * for keys, so it runs at once and takes no place; `task` is told which. A frame
 * with no place left is refused: it is not acknowledged, and is delivered again.
 */
export async function inSenderOrder<T>(
  inbox: string,
  bytes: Uint8Array,
  isRelated: (vid: string) => Promise<boolean>,
  task: (related: boolean) => Promise<T>,
): Promise<T> {
  const sender = claimedSenderOf(bytes);
  if (sender === undefined || !(await isRelated(sender))) return task(false);
  const key = JSON.stringify([inbox, sender]);
  const line = lines.get(key) ?? { last: Promise.resolve(), length: 0 };
  if (line.length >= MAX_FRAMES_IN_LINE || (line.length === 0 && lines.size >= MAX_SENDER_LINES)) {
    throw new VtaClientError("e.client.parse", "tsp inbound: too many frames are waiting");
  }
  line.length++;
  lines.set(key, line);
  const run = line.last.then(() => task(true));
  line.last = run.catch(() => undefined);
  try {
    return await run;
  } finally {
    if (--line.length === 0) lines.delete(key);
  }
}

/**
 * The DIDComm-shaped message an inbound TSP frame becomes.
 *
 * `id` is the **Trust-Task document's** id, not a transport id — TSP has no
 * envelope id to borrow, and the document id is the one SPEC §7.2 item 11 says
 * to key on anyway. That makes the TSP path structurally closer to the spec
 * than the DIDComm one, where `message.id` is the sender's transport id and
 * dedup has to reach past it into `body`.
 */
export interface InboundTspMessage extends Record<string, unknown> {
  id: string;
  type: string;
  from: string;
  to: string[];
  body: Record<string, unknown>;
}

/**
 * A verified relationship control message (§7.2): an invite, accept or
 * cancellation. It carries no Trust-Task document, so it never enters the
 * inbound pipeline — `applyInboundControl` (`tsp-relationship.ts`) is what it is
 * for. `from` is the sender `unpack` proved, as on a document.
 */
export interface InboundTspControl {
  readonly kind: "control";
  readonly from: string;
  readonly control: ControlMessage;
}

/** Whether an unpacked inbound frame is a control message rather than a
 *  document. */
export function isInboundTspControl(
  m: InboundTspMessage | InboundTspControl,
): m is InboundTspControl {
  return (m as { kind?: unknown }).kind === "control";
}

/**
 * Verify a sealed inbound TSP frame and shape it for the inbound pipeline.
 *
 * Throws a {@link VtaClientError} when the frame is unreadable, unverifiable,
 * or carries something that is not a Trust-Task document. Every one of those is
 * a message that must not reach a prompt.
 */
export async function unpackInboundTsp(
  bytes: Uint8Array,
  opts: UnpackInboundTspOptions,
): Promise<InboundTspMessage | InboundTspControl> {
  let claimedSender: string;
  try {
    claimedSender = decodeEnvelope(bytes).envelope.sender;
  } catch (err) {
    throw new VtaClientError(
      "e.client.parse",
      `tsp inbound: unreadable envelope: ${(err as Error).message}`,
    );
  }

  let sender: TspRemoteEndpoint;
  try {
    sender = await opts.resolveSender(claimedSender);
  } catch (err) {
    throw new VtaClientError(
      "e.client.parse",
      `tsp inbound: cannot resolve sender ${claimedSender}: ${(err as Error).message}`,
    );
  }

  const openFrom = (endpoint: TspRemoteEndpoint) =>
    unpack(bytes, {
      receiverDecryptionKey: opts.holder.encryptionPrivateKey,
      senderSigningKey: endpoint.signingPublicKey,
    });
  let opened;
  try {
    opened = await openFrom(sender).catch(async (err: unknown) => {
      const newer = await opts.resolveSenderAgain?.(claimedSender);
      if (!newer) throw err;
      return openFrom(newer);
    });
  } catch (err) {
    // Signature or sender-auth failure: the cleartext VID was a claim this
    // frame could not back up.
    throw new VtaClientError(
      "e.p.msg.unauthorized",
      `tsp inbound: unpack failed for claimed sender ${claimedSender}: ${(err as Error).message}`,
    );
  }

  // `unpack` verified against the keys we resolved for `claimedSender`, so a
  // disagreement here would mean the library reported a sender it did not
  // check. Cheap to assert, and the assertion is the whole basis for putting
  // `from` on the message below.
  if (opened.sender !== claimedSender) {
    throw new VtaClientError(
      "e.p.msg.unauthorized",
      `tsp inbound: proven sender ${opened.sender} != envelope sender ${claimedSender}`,
    );
  }

  // A control frame has an empty body: there is no document to open, and
  // reading one failed as "payload is not JSON" — thrown back to the transport,
  // never acknowledged, and redelivered on every reconnect. Its sender is
  // proven by the same unpack, so it is handed back for the relationship store.
  if (opened.control) {
    return { kind: "control", from: opened.sender, control: opened.control };
  }

  // The binding envelope comes off here, and nowhere else in this path:
  // everything below works on the Trust-Task document, exactly as the DIDComm
  // inbound does once its own envelope is unwrapped.
  const doc = openTspEnvelope(fromUtf8.decode(opened.payload));

  const id = typeof doc.id === "string" ? doc.id : undefined;
  if (!id || typeof doc.type !== "string") {
    // Not a Trust-Task document. Refused rather than forwarded: the pipeline
    // would key dedup on a missing id, and an inbound with no stable identity
    // is one that cannot be de-duplicated or recovered.
    throw new VtaClientError(
      "e.client.parse",
      "tsp inbound: payload is not a Trust-Task document (no `id`/`type`)",
    );
  }

  return {
    id,
    // The discriminator the inbound parsers read for "carries a Trust-Task
    // document". It is spelled as the DIDComm binding's envelope type because
    // that is the constant those parsers compare against; it says what the
    // message contains, not which wire carried it. The transport is recorded
    // separately below rather than encoded in this field.
    type: TRUST_TASK_ENVELOPE_TYPE,
    from: opened.sender,
    to: [opts.holder.vid],
    body: doc,
    transport: "tsp",
  };
}
