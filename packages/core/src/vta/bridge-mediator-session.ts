import { MediatorReplyTimeoutError, type MediatorConnection } from "../didcomm/index.js";
import { VtaClientError } from "./errors.js";
import type {
  DidcommMessageBridge,
  DidcommReply,
  SendAndAwaitReplyOptions,
} from "./transport.js";

const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * `DidcommMessageBridge` backed by the library's authenticated
 * `MediatorSession` (via {@link connectMediatorSession}). The session
 * owns the WebSocket, mediator auth, pickup live-delivery, inbound
 * unpacking, and `thid` correlation — this class just adapts its
 * `send` / `waitFor` to the bridge contract.
 *
 * Because the session only surfaces successfully sender-authenticated
 * authcrypt frames (anoncrypt is dropped), every reply this bridge
 * returns is already authenticated — and only as one of the peers the
 * caller named in `options.from`: the session's `waitFor` filter refuses
 * to hand the waiter a frame on its thread from anyone else, so a party
 * that learns the thread id cannot answer in the peer's place. Callers
 * still validate `thid` / `type` on the decrypted message.
 */
export class MediatorSessionBridge implements DidcommMessageBridge {
  private readonly connection: MediatorConnection;
  private readonly defaultTimeoutMs: number;

  constructor(connection: MediatorConnection, timeoutMs?: number) {
    this.connection = connection;
    this.defaultTimeoutMs = timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async sendAndAwaitReply(
    outerPackedJwe: string,
    expectThreadId: string,
    options: SendAndAwaitReplyOptions,
  ): Promise<DidcommReply> {
    // Register the waiter before sending so a fast reply can't race
    // ahead of the correlation (the session also buffers unclaimed
    // frames, but registering first is unconditionally safe).
    const reply = this.connection.waitFor(
      expectThreadId,
      options.timeoutMs ?? this.defaultTimeoutMs,
      { from: options.from },
    );
    try {
      this.connection.send(outerPackedJwe);
    } catch (err) {
      // Nothing will await the waiter now, and it still rejects later — on
      // timeout, or when the socket closes. Unobserved, that surfaces as an
      // uncaught rejection in the offscreen document on top of the real error.
      reply.catch(() => {});
      throw err;
    }
    try {
      return (await reply) as DidcommReply;
    } catch (err) {
      // Sent, and no reply in time: a lost reply, in the client's own code, so
      // a caller can tell it from a refusal (an idempotent `Keyed` task may
      // resend it under the same key; nothing else should).
      if (err instanceof MediatorReplyTimeoutError) {
        throw new VtaClientError("e.client.timeout", `didcomm: ${err.message}`);
      }
      throw err;
    }
  }

  async send(outerPackedJwe: string): Promise<void> {
    this.connection.send(outerPackedJwe);
  }

  /** Tear down the underlying session. */
  close(): void {
    this.connection.close();
  }
}
