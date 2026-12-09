// A community console's request that the member authorize a key it holds
// (`auth/signing-key/authorize`), approved the way a sign-in is.
//
// The console builds the unsigned authorization and asks the wallet to sign
// it as the member's identity (`window.vtaWallet.signTrustTask` with `asDid`).
// Once enrolled, that key acts as the member at that community until the
// authorization lapses, so the member's agent signs one only with this
// device's user-verification decision over its digest — the same decision a
// sign-in grant needs (`oob_sign_in::authorize` in the VTA): a passkey that
// unseals the UV key, a PIN the agent checks, or the person's phone.
//
// The background opens the sign-in window for it and relays its steps here;
// the window drives the same `grant-digest` / `respond` steps it drives for a
// grant, behind a review screen of its own (`key-review`). The document is
// the page's, held by the background and given to the flow at `prepare`; the
// window only binds a gesture to its digest. A signed authorization goes back
// to the page, never to the window.

import { grantDigest, documentDigest, type OobDocument } from "@openvtc/pnm-core/vtc";
import {
  base64urlToBytes,
  bytesToBase64url,
  isKeyAuthorizationType,
  uvChallengeBytes,
  vaultOobRefusal,
} from "@openvtc/pnm-core";

import type { SignInStep, SignInStepResult, SignInUvApproverView, SignInUvMethod } from "./bridge-protocol.js";
import type { SignInUv, SignInUvEnrolment } from "./sign-in-flows.js";
import { SIGN_IN_OUT_OF_ORDER, uvRetry, VTA_REFUSAL_MESSAGES } from "./sign-in-flows.js";

/** The member's own agent, for one key authorization. */
export interface KeyAuthorizationVta {
  /** The vault entry whose principal is `asDid` and which targets the
   *  community `recipient`: the agent signs the authorization with no other.
   *  Throws when none is held. */
  entryFor(asDid: string, recipient: string): Promise<string>;
  /** `vault/sign-trust-task` for the authorization, with the device's UV
   *  approval over its digest. */
  signKeyAuthorization(entryId: string, unsigned: Record<string, unknown>, uv: SignInUv): Promise<unknown>;
  uvMethod(): Promise<SignInUvMethod | undefined>;
  enrolUvKey(prfOutput: Uint8Array): Promise<void>;
  enrolUvMethod(enrolment: SignInUvEnrolment): Promise<Uint8Array | void>;
  uvApprovers(): Promise<SignInUvApproverView[]>;
}

export interface KeyAuthorizationFlowDeps {
  vta: (vtaDid: string, restBaseUrl: string | undefined) => KeyAuthorizationVta;
}

/** What the background hands the flow at `prepare`, from its own record. */
export interface KeyAuthorizationRequest {
  /** The browser-attested origin of the page that asked. */
  origin: string;
  /** The identity the page asked the wallet to sign as. */
  asDid: string;
  /** The page's unsigned document. */
  envelope: Record<string, unknown>;
}

/** A step's answer, and — only once the agent has signed — the signed
 *  authorization, which the background returns to the page. */
export interface KeyAuthorizationStepResult {
  result: SignInStepResult;
  signedEnvelope?: Record<string, unknown>;
}

/** Stable code: the page's document is not an authorization this wallet will
 *  ask the member to approve. Nothing was sent to the agent. */
export const KEY_AUTHORIZATION_INVALID = "key-authorization/invalid";

/** Stable code: the agent's answer was not the document it was asked to sign. */
export const KEY_AUTHORIZATION_REPLY_INVALID = "key-authorization/reply-invalid";

interface Flow {
  phase: "prepared" | "ended";
  vta: KeyAuthorizationVta;
  entryId: string;
  /** Exactly what is sent to the agent, and what the digest covers. */
  unsigned: Record<string, unknown>;
  digest?: string;
  vtaDid: string;
  review: Extract<SignInStepResult, { kind: "key-review" }>;
}

const ENDED: SignInStepResult = {
  kind: "failed",
  code: SIGN_IN_OUT_OF_ORDER,
  message: "This request has ended. Ask the website to authorize the key again.",
};

/** The last eight characters of a `did:key`, in two groups of four: what the
 *  member's phone shows for the same key, so the two can be compared. */
export function keyFingerprint(did: string): string {
  const tail = did.slice(-8);
  return `${tail.slice(0, 4)} ${tail.slice(4)}`;
}

const ED25519_DID_KEY = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$/;

/** Why the page's document is not one to put to the member, or `null`. The
 *  agent checks all of it again; this keeps a malformed request from ever
 *  reaching the approval screen. */
export function keyAuthorizationRefusal(req: KeyAuthorizationRequest): string | null {
  const env = req.envelope;
  if (!isKeyAuthorizationType(env.type)) return "This is not a key authorization.";
  if (env.issuer !== undefined && env.issuer !== req.asDid)
    return "The authorization names a different identity than the one asked to sign it.";
  if (env.proof !== undefined) return "The authorization is already signed.";
  if (typeof env.recipient !== "string" || env.recipient === "") return "The authorization names no community.";
  const p = env.payload as Record<string, unknown> | undefined;
  if (!p || typeof p !== "object" || Array.isArray(p)) return "The authorization has no terms.";
  if (p.identityDid !== req.asDid) return "The authorization is for a different identity.";
  if (typeof p.signingKeyDid !== "string" || !ED25519_DID_KEY.test(p.signingKeyDid))
    return "The authorization does not name a key this wallet can show.";
  if (p.signingKeyDid === req.asDid) return "A key cannot be authorized to act as itself.";
  if (p.deviceLabel !== undefined && typeof p.deviceLabel !== "string") return "The device label is not text.";
  if (p.expiresAt !== undefined && (typeof p.expiresAt !== "string" || Number.isNaN(Date.parse(p.expiresAt))))
    return "The authorization's end date is not a date.";
  return null;
}

export class KeyAuthorizationFlows {
  private readonly flows = new Map<string, Flow>();
  constructor(private readonly deps: KeyAuthorizationFlowDeps) {}

  has(flowId: string): boolean {
    return this.flows.has(flowId);
  }

  async step(
    req: {
      flowId: string;
      vtaDid: string;
      restBaseUrl?: string;
      /** On `prepare` only, from the background's record. */
      request?: KeyAuthorizationRequest;
    } & SignInStep,
  ): Promise<KeyAuthorizationStepResult> {
    if (req.step === "prepare") return this.prepare(req.flowId, req.vtaDid, req.restBaseUrl, req.request);
    const flow = this.flows.get(req.flowId);
    if (!flow || flow.phase === "ended") return { result: ENDED };
    try {
      switch (req.step) {
        case "grant-digest":
          return { result: await this.challenge(flow) };
        case "uv-approvers":
          try {
            return { result: { kind: "uv-approvers", approvers: await flow.vta.uvApprovers() } };
          } catch (err) {
            return {
              result: { kind: "uv-approvers", approvers: [], error: (err as Error)?.message ?? String(err) },
            };
          }
        case "respond":
          return await this.respond(req.flowId, flow, req);
        case "cancel":
          this.end(req.flowId, flow);
          return { result: { kind: "done", decision: "decline", status: "cancelled" } };
        default:
          return { result: ENDED };
      }
    } catch (err) {
      this.end(req.flowId, flow);
      return { result: failure(err) };
    }
  }

  /** The window went away. Never throws. */
  abort(flowId: string): void {
    const flow = this.flows.get(flowId);
    if (flow) this.end(flowId, flow);
  }

  private async prepare(
    flowId: string,
    vtaDid: string,
    restBaseUrl: string | undefined,
    request: KeyAuthorizationRequest | undefined,
  ): Promise<KeyAuthorizationStepResult> {
    if (this.flows.has(flowId) || !request) return { result: ENDED };
    const refusal = keyAuthorizationRefusal(request);
    if (refusal) return { result: { kind: "failed", code: KEY_AUTHORIZATION_INVALID, message: refusal } };
    const vta = this.deps.vta(vtaDid, restBaseUrl);
    let entryId: string;
    try {
      // `keyAuthorizationRefusal` has checked `recipient` is a non-empty string.
      entryId = await vta.entryFor(request.asDid, request.envelope.recipient as string);
    } catch (err) {
      return { result: failure(err) };
    }
    const unsigned: Record<string, unknown> = { ...request.envelope, issuer: request.asDid };
    const p = unsigned.payload as Record<string, unknown>;
    const signingKeyDid = p.signingKeyDid as string;
    const uvMethod = await vta.uvMethod().catch(() => undefined);
    const review: Extract<SignInStepResult, { kind: "key-review" }> = {
      kind: "key-review",
      origin: request.origin,
      identity: request.asDid,
      signingKeyDid,
      keyFingerprint: keyFingerprint(signingKeyDid),
      ...(typeof p.deviceLabel === "string" && p.deviceLabel.trim() ? { deviceLabel: p.deviceLabel.trim() } : {}),
      ...(typeof p.expiresAt === "string" ? { keyExpiresAt: Date.parse(p.expiresAt) } : {}),
      ...(uvMethod ? { uvMethod } : {}),
    };
    this.flows.set(flowId, { phase: "prepared", vta, entryId, unsigned, vtaDid, review });
    return { result: review };
  }

  private async challenge(flow: Flow): Promise<SignInStepResult> {
    flow.digest ??= await grantDigest(flow.unsigned as unknown as OobDocument);
    return {
      kind: "uv-challenge",
      challenge: bytesToBase64url(uvChallengeBytes(flow.digest)),
      vtaDid: flow.vtaDid,
    };
  }

  private async respond(
    flowId: string,
    flow: Flow,
    req: Extract<SignInStep, { step: "respond" }>,
  ): Promise<KeyAuthorizationStepResult> {
    if (req.decision === "decline") {
      // Nothing is sent: an authorization nobody signed authorizes nothing.
      this.end(flowId, flow);
      return { result: { kind: "done", decision: "decline", status: "declined" } };
    }
    if (!flow.digest) throw outOfOrder();
    const payloadDigest = flow.digest;
    let uv: SignInUv;
    if ("prfOutputB64u" in req) {
      if (!req.prfOutputB64u) throw outOfOrder();
      const prfOutput = base64urlToBytes(req.prfOutputB64u);
      uv = { payloadDigest, prfOutput };
      await flow.vta.enrolUvKey(prfOutput);
    } else if ("pin" in req) {
      if (typeof req.pin !== "string" || req.pin.length === 0) throw outOfOrder();
      let pinKey: Uint8Array | void = undefined;
      if (req.setPin) pinKey = await flow.vta.enrolUvMethod({ kind: "vtaPin", pin: req.pin });
      uv = { payloadDigest, pin: req.pin, ...(pinKey ? { pinKey } : {}) };
    } else if (req.remote === true) {
      if (req.approver) await flow.vta.enrolUvMethod({ kind: "remoteApprover", approver: req.approver });
      uv = { payloadDigest, remote: true };
    } else {
      throw outOfOrder();
    }
    let signed: unknown;
    try {
      signed = await flow.vta.signKeyAuthorization(flow.entryId, flow.unsigned, uv);
    } catch (err) {
      // A wrong PIN, a lock, or a phone that has not answered yet: nothing was
      // signed and the request stays open for the person's next move.
      const again = uvRetry(err);
      if (again) return { result: again };
      throw err;
    } finally {
      if ("pinKey" in uv) uv.pinKey?.fill(0);
    }
    const signedEnvelope = await signedAsSent(flow.unsigned, signed);
    this.end(flowId, flow);
    return { result: { kind: "done", decision: "approve", status: "ok" }, signedEnvelope };
  }

  private end(flowId: string, flow: Flow): void {
    flow.phase = "ended";
    this.flows.delete(flowId);
  }
}

/** The agent's answer, held to exactly the document it was asked to sign, with
 *  a proof added. */
async function signedAsSent(unsigned: Record<string, unknown>, signed: unknown): Promise<Record<string, unknown>> {
  if (!signed || typeof signed !== "object" || Array.isArray(signed)) throw replyInvalid("no document");
  const { proof, ...rest } = signed as Record<string, unknown>;
  if (!proof || typeof proof !== "object") throw replyInvalid("an unsigned document");
  if ((await documentDigest(rest)) !== (await documentDigest(unsigned))) throw replyInvalid("a changed document");
  return signed as Record<string, unknown>;
}

function replyInvalid(what: string): Error & { code: string } {
  return Object.assign(new Error(`your agent returned ${what}`), { code: KEY_AUTHORIZATION_REPLY_INVALID });
}

function failure(err: unknown): SignInStepResult {
  const code = vaultOobRefusal(err);
  if (code) {
    return {
      kind: "failed",
      code,
      message: VTA_REFUSAL_MESSAGES[code] ?? "Your agent didn't sign the authorization.",
      party: "vta",
    };
  }
  const own = (err as { code?: unknown })?.code;
  return {
    kind: "failed",
    // `sign-in/uv-change-*`: changing how this browser approves needed the
    // current way's approval (`sign-in-uv.ts`); its message says what to do.
    code:
      typeof own === "string" && (own.startsWith("key-authorization/") || own.startsWith("sign-in/uv-change-"))
        ? own
        : "key-authorization/failed",
    message: (err as Error)?.message ?? String(err),
  };
}

function outOfOrder(): Error & { code: string } {
  return Object.assign(new Error("this step is not available now"), { code: SIGN_IN_OUT_OF_ORDER });
}
