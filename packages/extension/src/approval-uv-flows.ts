// The person verifying themselves for one approval their agent signs as a
// held identity.
//
// The member's agent signs an approving `auth/step-up/approve-response` or
// `task-consent/decision` as an identity it holds only through
// `vault/sign-trust-task/0.4`, on item 7a's user verification: the principal's
// own approval of exactly that envelope (VTI-KEY-089, the VTA's signing
// classification; `trust-tasks/signing-class.ts` in `@openvtc/pnm-core`). A
// receiver cannot tell an approval the agent signed on a click from one the
// person made, so the agent no longer signs one on a click.
//
// This runs the verification in the sign-in window, with the steps a sign-in
// grant uses: `prepare` shows what is approved (`approval-review`),
// `grant-digest` binds the passkey ceremony to the digest of exactly the
// envelope sent, and `respond` hands the passkey's PRF output (which unseals
// this browser's UV key for the one decision) or the PIN to `sign`, which puts
// item 7a's decision beside the envelope at 0.4. A decline, a cancel or a
// closed window signs nothing. A remote approval (item 7a form 2) is not served
// by the agent yet, so it is refused here before anything is sent.
//
// The flow lives in the offscreen document, beside the caller that is waiting
// for the signature (a step-up answer, a page's `signTrustTask`): the caller
// gets a promise, the background opens the window, and the window's steps come
// back here through the background. The window never sees the envelope's
// signature.

import { base64urlToBytes, bytesToBase64url, meetsPinMinimum, proofPurposeForDocumentType, userVerificationDigest, uvChallengeBytes } from "@openvtc/pnm-core";
import { assertSignedAsSent, type OobDocument } from "@openvtc/pnm-core/vtc";

import type { SignInStep, SignInStepResult, SignInUvMethod } from "./bridge-protocol.js";
import type { SignInUv } from "./sign-in-flows.js";
import { SIGN_IN_OUT_OF_ORDER, SIGN_IN_UV_REMOTE_UNAVAILABLE, UV_REMOTE_UNAVAILABLE_MESSAGE, uvRetry } from "./sign-in-flows.js";

/** Stable code: the person declined, cancelled or closed the window. Nothing
 *  was signed. */
export const APPROVAL_UV_DECLINED = "approval-uv/declined";
/** Stable code: the window could not be opened. Nothing was signed. */
export const APPROVAL_UV_UNAVAILABLE = "approval-uv/unavailable";

/** What the flow needs from the member's agent and the background, for one
 *  approval. */
export interface ApprovalUvDeps {
  /** How this browser approves at the agent, as last enrolled. */
  uvMethod(): Promise<SignInUvMethod | undefined>;
  /** Enrol the UV key the passkey's PRF output unseals. */
  enrolUvKey(prfOutput: Uint8Array): Promise<void>;
  /** Enrol a PIN as this browser's way of approving; returns K. */
  enrolPin(pin: string): Promise<Uint8Array | void>;
  /** `vault/sign-trust-task/0.4` for the envelope, with item 7a's decision
   *  made from `uv`. */
  sign(uv: SignInUv): Promise<unknown>;
  /** Ask the background to open the window for `flowId`. */
  open(flowId: string): Promise<boolean>;
}

/** What is approved, as the review screen shows it. */
export interface ApprovalUvSubject {
  /** The identity the agent signs as (the envelope's `issuer`). */
  identity: string;
  recipient: string;
  what: string;
}

interface Flow {
  deps: ApprovalUvDeps;
  /** The agent that signs: the wallet record a first approval encrypts at
   *  rest, when the wallet has no passkey yet. */
  vtaDid: string;
  unsigned: OobDocument;
  digest: string;
  review: Extract<SignInStepResult, { kind: "approval-review" }>;
  resolve: (signed: OobDocument) => void;
  reject: (err: unknown) => void;
}

const ENDED: SignInStepResult = {
  kind: "failed",
  code: SIGN_IN_OUT_OF_ORDER,
  message: "This approval has ended. Start it again from the website.",
};

function coded(code: string, message: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

/** The words for what `unsigned` approves. */
export function approvalWhat(unsigned: Record<string, unknown>): string {
  const type = String(unsigned.type ?? "");
  if (type.includes("/auth/step-up/approve-response/")) return "Approve the extra check this website asked for";
  if (type.includes("/task-consent/decision/")) return "Approve the action you were asked to decide on";
  return "Approve this request";
}

export class ApprovalUvFlows {
  private readonly flows = new Map<string, Flow>();

  constructor(private readonly newId: () => string = () => globalThis.crypto.randomUUID()) {}

  has(flowId: string): boolean {
    return this.flows.has(flowId);
  }

  /**
   * Have the person verify themselves for `unsigned`, and resolve with the
   * envelope the agent signed. Rejects with {@link APPROVAL_UV_DECLINED} when
   * they decline or close the window, and with the agent's refusal when it
   * would not sign.
   */
  async run(opts: {
    vtaDid: string;
    unsigned: Record<string, unknown>;
    subject: ApprovalUvSubject;
    deps: ApprovalUvDeps;
  }): Promise<OobDocument> {
    const unsigned = opts.unsigned as unknown as OobDocument;
    const digest = await userVerificationDigest(unsigned);
    const flowId = this.newId();
    const uvMethod = await opts.deps.uvMethod().catch(() => undefined);
    const typeStr = String(unsigned.type);
    const review: Extract<SignInStepResult, { kind: "approval-review" }> = {
      kind: "approval-review",
      identity: opts.subject.identity,
      recipient: opts.subject.recipient,
      what: opts.subject.what,
      documentType: typeStr.slice(typeStr.indexOf("/spec/") + 6),
      ...(uvMethod ? { uvMethod } : {}),
    };
    const done = new Promise<OobDocument>((resolve, reject) => {
      this.flows.set(flowId, { deps: opts.deps, vtaDid: opts.vtaDid, unsigned, digest, review, resolve, reject });
    });
    let opened = false;
    try {
      opened = await opts.deps.open(flowId);
    } catch {
      opened = false;
    }
    if (!opened) this.finish(flowId, coded(APPROVAL_UV_UNAVAILABLE, "the approval window could not be opened"));
    return done;
  }

  async step(req: { flowId: string } & SignInStep): Promise<SignInStepResult> {
    const flow = this.flows.get(req.flowId);
    if (!flow) return ENDED;
    try {
      switch (req.step) {
        case "prepare":
          return flow.review;
        case "grant-digest":
          return { kind: "uv-challenge", challenge: bytesToBase64url(uvChallengeBytes(flow.digest)), vtaDid: flow.vtaDid };
        case "respond":
          return await this.respond(req.flowId, flow, req);
        case "cancel":
          this.finish(req.flowId, coded(APPROVAL_UV_DECLINED, "user declined the approval"));
          return { kind: "done", decision: "decline", status: "cancelled" };
        default:
          return ENDED;
      }
    } catch (err) {
      this.finish(req.flowId, err);
      const code = (err as { code?: unknown })?.code;
      return {
        kind: "failed",
        code: typeof code === "string" ? code : "approval-uv/failed",
        message: (err as Error)?.message ?? String(err),
      };
    }
  }

  /** The window went away: a denial. Never throws. */
  abort(flowId: string): void {
    this.finish(flowId, coded(APPROVAL_UV_DECLINED, "user declined the approval"));
  }

  private async respond(
    flowId: string,
    flow: Flow,
    req: Extract<SignInStep, { step: "respond" }>,
  ): Promise<SignInStepResult> {
    if (req.decision === "decline") {
      // Nothing is signed: the caller learns the person declined.
      this.finish(flowId, coded(APPROVAL_UV_DECLINED, "user declined the approval"));
      return { kind: "done", decision: "decline", status: "declined" };
    }
    const payloadDigest = flow.digest;
    let uv: SignInUv;
    if ("prfOutputB64u" in req) {
      if (!req.prfOutputB64u) throw outOfOrder();
      const prfOutput = base64urlToBytes(req.prfOutputB64u);
      uv = { payloadDigest, prfOutput };
      await flow.deps.enrolUvKey(prfOutput);
    } else if ("pin" in req) {
      if (typeof req.pin !== "string" || req.pin.length === 0) throw outOfOrder();
      // decision/0.3 producer item 4: refused before anything is derived or
      // sent. Not a guess the agent counts; the flow stays open.
      if (!meetsPinMinimum(req.pin)) return { kind: "uv-pin", tooShort: true };
      let pinKey: Uint8Array | void = undefined;
      if (req.setPin) pinKey = await flow.deps.enrolPin(req.pin);
      uv = { payloadDigest, pin: req.pin, ...(pinKey ? { pinKey } : {}) };
    } else if (req.remote === true) {
      // Item 7a form 2 is refused by the agent for now: nothing is sent.
      throw coded(SIGN_IN_UV_REMOTE_UNAVAILABLE, UV_REMOTE_UNAVAILABLE_MESSAGE);
    } else {
      throw outOfOrder();
    }
    let signed: unknown;
    try {
      signed = await flow.deps.sign(uv);
    } catch (err) {
      // A wrong PIN or a lock: nothing was signed and the approval stays open
      // for the person's next move.
      const again = uvRetry(err);
      if (again) return again;
      throw err;
    } finally {
      if ("pinKey" in uv) uv.pinKey?.fill(0);
    }
    // Exactly the envelope sent, with a proof for the purpose its type names.
    const checked = assertSignedAsSent(flow.unsigned, signed, proofPurposeForDocumentType(String(flow.unsigned.type)));
    this.finish(flowId, undefined, checked);
    return { kind: "done", decision: "approve", status: "ok" };
  }

  private finish(flowId: string, err: unknown, signed?: OobDocument): void {
    const flow = this.flows.get(flowId);
    if (!flow) return;
    this.flows.delete(flowId);
    if (signed) flow.resolve(signed);
    else flow.reject(err);
  }
}

function outOfOrder(): Error & { code: string } {
  return coded(SIGN_IN_OUT_OF_ORDER, "this step is not available now");
}
