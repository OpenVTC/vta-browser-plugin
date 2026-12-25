// The VTA signs the member's two wallet sign-in documents, and learns the
// device's user-verification key.
//
// The shapes are the VTA's (verifiable-trust-infrastructure
// `vta-service/src/operations/vault/oob_sign_in.rs`,
// `vta-sdk/src/protocols/device_management.rs`) and contract C9:
//
//   - `identify` and `grant` both go through `vault/sign-trust-task/0.2` with
//     payload `{entryId, unsignedEnvelope}`. The envelope carries framework
//     members only — no `ext` — and an `issuedAt` within 300 s of the VTA's
//     clock. `identify` needs nothing more.
//   - A grant approval adds `payload.ext["org.openvtc.uv-consent"].decision`:
//     a `task-consent/decision/0.2` addressed to the VTA, issued and signed
//     (for `assertionMethod`) by the device's **UV key** — the `did:key` the
//     wallet holds sealed under its PRF passkey (`store/sign-in-uv-key.ts`) —
//     with payload `{challenge: D, payloadDigest: D, decision: "approve"}`
//     and no evidence, where D is the grant digest (`grantDigest` in
//     `vtc/oob-sign-in.ts`).
//   - The UV key is enrolled with `device/heartbeat/0.3` (or
//     `device/register/0.2`) `payload.ext["org.openvtc.uv-key"]` as
//     `{kind: "prfSealedKey", did, hardwareBacked: false, …}`, sent over the
//     device's own transport-key session.
//   - A browser with no PRF passkey enrols one of two other kinds instead:
//       `vtaPin`          a PIN the VTA checks (`uv-pin.ts`). The decision is
//                         signed by the device's transport key (the holder),
//                         and `ext["org.openvtc.uv-consent"]` adds `pinProof`.
//       `remoteApprover`  the person's phone approves. The browser sends
//                         `ext["org.openvtc.uv-consent"] = {remote: true}` and
//                         no decision, and re-sends it while the VTA answers
//                         `oobUvPending`.
//     Replacing a UV key of ANY kind needs `ext["org.openvtc.uv-key-change"]`,
//     proof from the CURRENT key (enrolling where there is none needs
//     nothing): `{pinProof}` made with the current PIN for a `vtaPin`;
//     otherwise `{decision}`, a `task-consent/decision/0.2` signed as that
//     kind approves a grant, over `uvKeyChangeDigest(device DID, new
//     enrolment)` — SHA-256 of `UV_KEY_CHANGE_DOMAIN` ‖ device DID ‖ `|` ‖
//     JCS(enrolment) — so no grant decision can ever authorise a key change,
//     and a decision for this device replaces no other device's key (VTA
//     `operations::device::uv_key_change_digest`,
//     docs/02-vta/wallet-sign-in-uv-keys.md "Replacing a UV key").
//
// A principal at key assurance level 2 or 3 approves a different way
// (`vault/sign-trust-task/0.4`, item 7a; the VTA's
// `operations::vault::user_verification`):
//
//   - The grant is `auth/oob/grant/0.5`, signed for `authentication` with the
//     principal's operational key. The VTA signs it only on the principal's
//     user verification for exactly that envelope, carried in the request's
//     `userVerification` member (form 1): a `task-consent/decision/0.3`
//     addressed to the VTA, fresh (`issuedAt`, `expiresAt`), `approve`, with
//     `challenge` = `payloadDigest` = the SHA-256 multihash (base58btc
//     multibase) of the RFC 8785 form of `unsignedEnvelope`
//     ({@link userVerificationDigest}), proved by the device's UV key
//     (`prfSealedKey`, no evidence) or by the device's transport key with
//     `evidence: {kind: "pin", proof}` (`uv-pin.ts`, `decisionPinProof`).
//     Form 2 (`{remote: true}`) is refused by the VTA for now
//     (`userVerificationFactorRefused`), so this wallet never sends it.
//   - 0.4 is `Keyed` (`vta_sdk::retry_safety`): the request carries a
//     top-level `idempotencyKey`, held with the payload it was made for, so a
//     resend after a lost reply carries the same body under the same key and
//     the VTA replays the signature it made, rather than refusing the spent
//     decision (`userVerificationSpent`).
//   - A refusal is `notSignable` with `details.reason`
//     ({@link vaultSignRefusal}).
//
// The `org.openvtc.*` extension members stand in for registry members that do
// not exist yet. TODO: replace with generated trust-tasks types once
// `vault/sign-trust-task` carries a consent member and `device/*` a UV key.

import type { Identity } from "../didcomm/index.js";
import type { TrustTaskSender, TaskParty } from "../vta/channel.js";
import type { RemoteDidcommEndpoint } from "../vta/didcomm.js";
import { buildTrustTask } from "../vta/trust-task.js";
import type { SigningIdentity } from "../siop/self-issued.js";
import { signTrustTask, type TrustTaskEnvelope } from "../trust-tasks/sign.js";
import { vaultSignTrustTask } from "./sign-trust-task.js";
import { TASK_REFUSAL_NOT_FOUND, taskRefusalReason } from "../vta/errors.js";
import { bytesToBase64url } from "../util/base64url.js";
import { base58btcEncode, jcsCanonicalize } from "../trust-tasks/canonical.js";

import {
  TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK,
  RESPONSE_TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK_RESPONSE,
} from "../specs/vault/sign-trust-task/0.2/payload.js";
import {
  TYPE_URI as TASK_CONSENT_DECISION,
  type TaskConsentDecisionPayload,
} from "../specs/task-consent/decision/0.2/payload.js";
import {
  TYPE_URI as TASK_CONSENT_DECISION_V0_3,
  type TaskConsentDecisionPayload as TaskConsentDecisionPayloadV0_3,
} from "../specs/task-consent/decision/0.3/payload.js";
import {
  TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK_V0_4,
  RESPONSE_TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK_V0_4_RESPONSE,
  type VaultSignTrustTaskPayload as VaultSignTrustTaskPayloadV0_4,
} from "../specs/vault/sign-trust-task/0.4/payload.js";
import { proofPurposeForDocumentType } from "../trust-tasks/purpose.js";
import {
  SIGN_USER_VERIFICATION_REQUIRED,
  SigningDoorError,
  vaultSigningDoor,
} from "../trust-tasks/signing-class.js";
import { VtaClientError } from "../vta/errors.js";
import { isStandardCode, normalizeCode } from "@openvtc/trust-tasks/runtime";
import {
  TYPE_URI as DEVICE_HEARTBEAT,
  RESPONSE_TYPE_URI as DEVICE_HEARTBEAT_RESPONSE,
  type DeviceHeartbeatPayload,
  type DeviceHeartbeatResponsePayload,
} from "../specs/device/heartbeat/0.3/payload.js";
import {
  TYPE_URI as DEVICE_REGISTER,
  RESPONSE_TYPE_URI as DEVICE_REGISTER_RESPONSE,
  type DeviceRegisterPayload,
  type DeviceRegisterResponsePayload,
} from "../specs/device/register/0.2/payload.js";

/** `payload.ext` member carrying the UV approval of a grant. */
export const EXT_UV_CONSENT = "org.openvtc.uv-consent";
/** `payload.ext` member enrolling the device's UV key. */
export const EXT_UV_KEY = "org.openvtc.uv-key";
/** `payload.ext` member carrying the current UV key's approval when the UV key
 *  is replaced (any kind): `{pinProof}` for a `vtaPin`, `{decision}` for the
 *  rest. See {@link UvKeyChange}. */
export const EXT_UV_KEY_CHANGE = "org.openvtc.uv-key-change";
/** Domain prefix of the digest a key-change decision approves; the device DID,
 *  `|` and the new enrolment follow it (`vta_sdk::protocols::
 *  device_management::UV_KEY_CHANGE_DOMAIN` and `uv_key_change_digest_input`).
 *  Keeps a key-change decision from ever matching a grant's. `v2` added the
 *  device DID (SEC-4254, VTI #3059): a `v1` decision no longer verifies. */
export const UV_KEY_CHANGE_DOMAIN = "org.openvtc.uv-key-change/v2|";
/** `payload.ext` member of a `device/heartbeat` asking which devices this one
 *  may name as its `remoteApprover`; the response carries
 *  `{approvers: [{did, displayName?, formFactor?}]}` under the same name. */
export const EXT_UV_APPROVERS = "org.openvtc.uv-approvers";

export interface VaultOobSignOptions {
  /** The wallet's holder: issuer of the `vault/sign-trust-task` request. */
  holder: Identity;
  /** The VTA. */
  service: RemoteDidcommEndpoint;
  /** The `didSelfIssued` vault entry of the identity the member chose. */
  entryId: string;
}

/**
 * Sign `auth/oob/identify` as the member. Needs no user verification (base
 * design §11 item 2) — it grants nothing on its own.
 */
export async function vaultSignIdentify(
  channel: TrustTaskSender,
  opts: VaultOobSignOptions & { unsignedIdentify: TrustTaskEnvelope },
): Promise<TrustTaskEnvelope> {
  const { signedEnvelope } = await vaultSignTrustTask(channel, {
    holder: opts.holder,
    service: opts.service,
    entryId: opts.entryId,
    unsignedEnvelope: opts.unsignedIdentify,
  });
  return signedEnvelope;
}

/**
 * The challenge the wallet's passkey ceremony is bound to for a grant: the
 * UTF-8 bytes of the digest string D, so the gesture that unseals the UV key
 * is made for this grant and no other.
 */
export function uvChallengeBytes(payloadDigest: string): Uint8Array {
  return new TextEncoder().encode(payloadDigest);
}

/**
 * The device's user-verification decision over the unsigned grant: a
 * `task-consent/decision/0.2` addressed to the VTA, with payload
 * `{challenge: D, payloadDigest: D, decision: "approve"}` and no evidence.
 *
 * For `prfSealedKey` it is issued and signed by the device's UV key: the
 * signature is the verification, because the key signs only once the passkey
 * has unsealed it. For `vtaPin` it is issued and signed by the device's
 * transport key (the holder), and the PIN proof beside it is the verification.
 */
export async function buildUvConsentDecision(opts: {
  /** The device's UV key unsealed for this one signature (`prfSealedKey`),
   *  or the device's transport key (`vtaPin`). */
  uvKey: SigningIdentity;
  /** The VTA's DID. */
  vtaDid: string;
  /** D: the grant digest. */
  payloadDigest: string;
}): Promise<TrustTaskEnvelope> {
  const payload: TaskConsentDecisionPayload = {
    challenge: opts.payloadDigest,
    payloadDigest: opts.payloadDigest,
    decision: "approve",
  };
  const doc = buildTrustTask(TASK_CONSENT_DECISION, payload, {
    issuer: opts.uvKey.did,
    recipient: opts.vtaDid,
  }) as unknown as TrustTaskEnvelope;
  // An approval is an attestation: `task-consent/decision` is an
  // ATTESTATION_SLUGS slug, and the VTA requires `assertionMethod`.
  return signTrustTask({ envelope: doc, signing: opts.uvKey, proofPurpose: "assertionMethod" });
}

/**
 * `ext["org.openvtc.uv-consent"]` on a grant approval, by the device's UV key
 * kind:
 *   - `prfSealedKey`: `{decision}` signed by the UV key;
 *   - `vtaPin`: `{decision, pinProof}`, the decision signed by the device's
 *     transport key;
 *   - `remoteApprover`: `{remote: true}`, no decision: the phone decides.
 */
export type UvConsent =
  | { decision: TrustTaskEnvelope }
  | { decision: TrustTaskEnvelope; pinProof: string }
  | { remote: true };

/** The `vault/sign-trust-task/0.2` payload for a grant. */
export interface VaultSignGrantPayload {
  entryId: string;
  unsignedEnvelope: TrustTaskEnvelope;
  ext?: { [EXT_UV_CONSENT]: UvConsent };
}

/**
 * Sign `auth/oob/grant` as the member. An approval needs `consent`; a decline
 * is signed without one (base design §14 step 12).
 */
export async function vaultSignGrant(
  channel: TrustTaskSender,
  opts: VaultOobSignOptions & { unsignedGrant: TrustTaskEnvelope; consent?: UvConsent },
): Promise<TrustTaskEnvelope> {
  const payload: VaultSignGrantPayload = {
    entryId: opts.entryId,
    unsignedEnvelope: opts.unsignedGrant,
    ...(opts.consent ? { ext: { [EXT_UV_CONSENT]: opts.consent } } : {}),
  };
  return sendSignWithConsent(channel, opts, payload, "auth/oob/grant");
}

async function sendSignWithConsent(
  channel: TrustTaskSender,
  opts: VaultOobSignOptions,
  payload: VaultSignGrantPayload,
  what: string,
): Promise<TrustTaskEnvelope> {
  const envelope = buildTrustTask(TASK_VAULT_SIGN_TRUST_TASK, payload, {
    issuer: opts.holder.did,
    recipient: opts.service.did,
  });
  const wire = await channel.send<{ signedEnvelope: TrustTaskEnvelope }>(envelope, {
    expectedResponseType: TASK_VAULT_SIGN_TRUST_TASK_RESPONSE,
    operationLabel: `vault/sign-trust-task/0.2 (${what})`,
  });
  return wire.signedEnvelope;
}

// ── Item 7a: vault/sign-trust-task/0.4 with user verification ─────────────

/** How long a user-verification decision stays acceptable: its `expiresAt`
 *  is this far after its `issuedAt`, on this browser's clock. The VTA accepts
 *  an `issuedAt` within 300 s of its own clock and refuses a past `expiresAt`
 *  (`user_verification::verify`), so a shorter lifetime would refuse a
 *  browser running behind the VTA that the window itself admits; 300 s
 *  matches the window. */
export const USER_VERIFICATION_LIFETIME_MS = 300_000;

/**
 * The digest a user-verification decision binds to `unsignedEnvelope`: the
 * SHA-256 of its RFC 8785 form, as a sha2-256 multihash in base58btc
 * multibase (`z…`). Byte for byte the VTA's
 * `user_verification::envelope_digest` encoded as `sha256_digest_multibase`;
 * the same value as `grantDigest` in `vtc/oob-sign-in.ts` for a grant.
 */
export async function userVerificationDigest(unsignedEnvelope: unknown): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(jcsCanonicalize(unsignedEnvelope)) as BufferSource),
  );
  return "z" + base58btcEncode(Uint8Array.from([0x12, 0x20, ...digest]));
}

/** decision/0.3 `evidence` a user-verification decision may carry: a PIN the
 *  VTA checks. The proof is the PIN seed's signature over the decision/0.3
 *  PIN message (`decisionPinProof`); it is never kept or logged. */
export type UserVerificationEvidence = { kind: "pin"; proof: string };

/**
 * Item 7a form 1: the principal's user verification of one envelope, a
 * `task-consent/decision/0.3` addressed to the VTA, `approve`, `challenge` =
 * `payloadDigest` = {@link userVerificationDigest} of the envelope, fresh
 * (`issuedAt` now, `expiresAt` {@link USER_VERIFICATION_LIFETIME_MS} on),
 * signed for `authentication` (decision 0.3's purpose) by `signer`:
 *
 *   - the device's UV key (`prfSealedKey`), with no evidence; or
 *   - the device's transport key (the holder) with `evidence` `pin`.
 */
export async function buildUserVerificationDecision(opts: {
  signer: SigningIdentity;
  /** The VTA's DID: the decision's `recipient`. */
  vtaDid: string;
  /** {@link userVerificationDigest} of the envelope being approved. */
  payloadDigest: string;
  evidence?: UserVerificationEvidence;
  /** Epoch ms; defaults to now. */
  now?: number;
}): Promise<TrustTaskEnvelope> {
  const payload: TaskConsentDecisionPayloadV0_3 = {
    challenge: opts.payloadDigest,
    payloadDigest: opts.payloadDigest,
    decision: "approve",
    ...(opts.evidence ? { evidence: opts.evidence } : {}),
  };
  const now = opts.now ?? Date.now();
  const doc = buildTrustTask(TASK_CONSENT_DECISION_V0_3, payload, {
    issuer: opts.signer.did,
    recipient: opts.vtaDid,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + USER_VERIFICATION_LIFETIME_MS).toISOString(),
  }) as unknown as TrustTaskEnvelope;
  return signTrustTask({
    envelope: doc,
    signing: opts.signer,
    proofPurpose: proofPurposeForDocumentType(TASK_CONSENT_DECISION_V0_3),
  });
}

/**
 * One `vault/sign-trust-task/0.4` request, built once and sent as often as a
 * lost reply needs: the payload and its `idempotencyKey` stay together, so a
 * resend is the same request (the VTA hashes the payload under the key).
 */
export interface SignWithUserVerificationRequest {
  readonly payload: VaultSignTrustTaskPayloadV0_4;
  readonly idempotencyKey: string;
}

/** Build the request: the entry, the envelope, and — for an approval — the
 *  user-verification decision. A decline carries none. */
export function signWithUserVerificationRequest(opts: {
  entryId: string;
  unsignedEnvelope: TrustTaskEnvelope;
  userVerification?: TrustTaskEnvelope;
}): SignWithUserVerificationRequest {
  const payload = {
    entryId: opts.entryId,
    unsignedEnvelope: opts.unsignedEnvelope,
    ...(opts.userVerification ? { userVerification: opts.userVerification } : {}),
  } as unknown as VaultSignTrustTaskPayloadV0_4;
  return { payload, idempotencyKey: `urn:uuid:${globalThis.crypto.randomUUID()}` };
}

/** How many times {@link vaultSignWithUserVerification} sends a request whose
 *  reply did not arrive (a network failure or timeout), in all. */
export const SIGN_WITH_UV_ATTEMPTS = 3;

function isLostReply(err: unknown): boolean {
  return err instanceof VtaClientError && (err.code === "e.client.network" || err.code === "e.client.timeout");
}

/** How many times {@link vaultSignWithUserVerification} asks again while the
 *  VTA reports an earlier attempt under the same key still running. */
export const SIGN_WITH_UV_IN_FLIGHT_WAITS = 5;
/** The longest wait honoured between those asks, whatever `retryAfter` says. */
const IN_FLIGHT_MAX_WAIT_MS = 5_000;
/** The shortest: an absent or past `retryAfter` is not a reason to spin. */
const IN_FLIGHT_MIN_WAIT_MS = 250;

/**
 * How long to wait before asking again, when `err` is the VTA's answer to a
 * repeat of a keyed request whose first attempt is still running: the
 * framework's `unavailable`, retryable (vta-service `trust_tasks::idempotency`,
 * `ClaimOutcome::InFlight`). `undefined` for anything else.
 */
function inFlightWaitMs(err: unknown, nowMs: number): number | undefined {
  if (!(err instanceof VtaClientError)) return undefined;
  const d = (err.details ?? {}) as { code?: unknown; retryable?: unknown; retryAfter?: unknown };
  if (typeof d.code !== "string" || d.retryable === false) return undefined;
  const norm = normalizeCode(d.code);
  if (!isStandardCode(norm) || norm !== "unavailable") return undefined;
  const at = typeof d.retryAfter === "string" ? Date.parse(d.retryAfter) : Number.NaN;
  const wait = Number.isNaN(at) ? IN_FLIGHT_MIN_WAIT_MS : at - nowMs;
  return Math.min(Math.max(wait, IN_FLIGHT_MIN_WAIT_MS), IN_FLIGHT_MAX_WAIT_MS);
}

/**
 * Send `request` as `vault/sign-trust-task/0.4` and return the signed envelope.
 *
 * Each attempt is a fresh document (`id`, `issuedAt`) carrying the same
 * payload and the same top-level `idempotencyKey`: a request whose reply was
 * lost (the network, a timeout) is sent again, up to
 * {@link SIGN_WITH_UV_ATTEMPTS} in all, and the VTA answers a repeat with the
 * signature it already made. Every refusal is thrown as received.
 */
export async function vaultSignWithUserVerification(
  channel: TrustTaskSender,
  opts: {
    holder: TaskParty;
    service: TaskParty;
    request: SignWithUserVerificationRequest;
    what: string;
    /** Test seam: how to wait between in-flight asks. */
    sleep?: (ms: number) => Promise<void>;
  },
): Promise<TrustTaskEnvelope> {
  // The classification's refusals, before anything is sent: a type no vault
  // door signs, and an approval item 7a covers that carries no user
  // verification (the VTA would answer `userVerificationRequired`).
  const door = vaultSigningDoor(opts.request.payload.unsignedEnvelope);
  if (door.door === "refused") throw new SigningDoorError(door.code, `vault/sign-trust-task: ${door.reason}`);
  if (door.door === "0.4" && door.userVerification && opts.request.payload.userVerification === undefined) {
    throw new SigningDoorError(
      SIGN_USER_VERIFICATION_REQUIRED,
      `vault/sign-trust-task/0.4: ${String((opts.request.payload.unsignedEnvelope as { type?: unknown }).type)} approves, ` +
        "and is signed only on the principal's user verification of exactly this envelope (item 7a)",
    );
  }
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  let inFlightWaits = 0;
  for (let attempt = 1; ; ) {
    const envelope = {
      ...buildTrustTask(TASK_VAULT_SIGN_TRUST_TASK_V0_4, opts.request.payload, {
        issuer: opts.holder.did,
        recipient: opts.service.did,
      }),
      // Top level, beside `id`, where the VTA reads it; covered by the proof
      // the channel attaches, so it cannot be rewritten in transit.
      idempotencyKey: opts.request.idempotencyKey,
    };
    try {
      const wire = await channel.send<{ signedEnvelope: TrustTaskEnvelope }>(envelope, {
        expectedResponseType: TASK_VAULT_SIGN_TRUST_TASK_V0_4_RESPONSE,
        operationLabel: `vault/sign-trust-task/0.4 (${opts.what})`,
      });
      return wire.signedEnvelope;
    } catch (err) {
      // The first attempt is still running at the VTA: ask again after the
      // wait it names, a bounded number of times. Not a new attempt — the
      // request was answered, just not yet with its outcome.
      const wait = inFlightWaitMs(err, Date.now());
      if (wait !== undefined && inFlightWaits < SIGN_WITH_UV_IN_FLIGHT_WAITS) {
        inFlightWaits++;
        await sleep(wait);
        continue;
      }
      if (attempt >= SIGN_WITH_UV_ATTEMPTS || !isLostReply(err)) throw err;
      attempt++;
    }
  }
}

// ── An approval signed as a held identity ─────────────────────────────────

/**
 * Sign `unsignedEnvelope` as the principal of vault entry `entryId` at the
 * door the VTA's signing classification names for it (VTI-KEY-089,
 * {@link vaultSigningDoor}):
 *
 *   - 0.2 for a document it signs there (a declining approval of a version
 *     signed for `assertionMethod` included);
 *   - 0.4 for an approval — with `userVerification` (item 7a form 1, a
 *     `task-consent/decision/0.3` over {@link userVerificationDigest} of the
 *     envelope, built by {@link buildUserVerificationDecision}) when it
 *     approves, and with none when it declines.
 *
 * An approving `approve-response` or `task-consent/decision` without
 * `userVerification`, and a type the member signs on their own device, are
 * refused with a {@link SigningDoorError} before anything is sent. Never sends
 * an approval to 0.1 / 0.2.
 */
export async function vaultSignApproval(
  channel: TrustTaskSender,
  opts: {
    holder: TaskParty;
    service: TaskParty;
    entryId: string;
    unsignedEnvelope: TrustTaskEnvelope;
    userVerification?: TrustTaskEnvelope;
    /** Test seam, passed to {@link vaultSignWithUserVerification}. */
    sleep?: (ms: number) => Promise<void>;
  },
): Promise<TrustTaskEnvelope> {
  const door = vaultSigningDoor(opts.unsignedEnvelope);
  if (door.door === "refused") throw new SigningDoorError(door.code, `vault/sign-trust-task: ${door.reason}`);
  const type = String((opts.unsignedEnvelope as { type?: unknown }).type);
  if (door.door === "0.2") {
    const { signedEnvelope } = await vaultSignTrustTask(channel, {
      holder: opts.holder as Identity,
      service: opts.service as RemoteDidcommEndpoint,
      entryId: opts.entryId,
      unsignedEnvelope: opts.unsignedEnvelope,
    });
    return signedEnvelope;
  }
  const request = signWithUserVerificationRequest({
    entryId: opts.entryId,
    unsignedEnvelope: opts.unsignedEnvelope,
    // A declining approval carries none: item 7a signs it without one.
    ...(door.userVerification && opts.userVerification ? { userVerification: opts.userVerification } : {}),
  });
  return vaultSignWithUserVerification(channel, {
    holder: opts.holder,
    service: opts.service,
    request,
    what: type.slice(type.indexOf("/spec/") + 6),
    ...(opts.sleep ? { sleep: opts.sleep } : {}),
  });
}

// ── Why vault/sign-trust-task/0.4 refused ─────────────────────────────────

/** A version signed for `assertionMethod` asked of a principal whose keys are
 *  separated by role (item 9): sign the version signed for `authentication`. */
export const UV_REFUSAL_ASSERTION_METHOD_VERSION = "assertionMethodVersion";
/** No `userVerification` was carried. */
export const UV_REFUSAL_REQUIRED = "userVerificationRequired";
/** It was carried and is not valid; with `attemptsRemaining`, a wrong PIN. */
export const UV_REFUSAL_INVALID = "userVerificationInvalid";
/** A remote approval was declined. */
export const UV_REFUSAL_DECLINED = "userVerificationDeclined";
/** Too many wrong PINs: locked until `lockedUntil`. */
export const UV_REFUSAL_LOCKED = "userVerificationLocked";
/** The VTA refuses this factor by policy (form 2, `approverSigned`, a PIN on
 *  a store that is not sealed). */
export const UV_REFUSAL_FACTOR_REFUSED = "userVerificationFactorRefused";
/** The decision was already spent on a signature. */
export const UV_REFUSAL_SPENT = "userVerificationSpent";

/** A `vault/sign-trust-task/0.4` `notSignable` refusal's details. */
export interface VaultSignRefusal {
  /** `details.reason`: one of the `UV_REFUSAL_*` values, `secretKind`, … */
  reason: string;
  /** A wrong PIN: wrong proofs left before the lock. */
  attemptsRemaining?: number;
  /** Locked until, epoch ms (the wire carries RFC 3339). */
  lockedUntil?: number;
}

/**
 * The `details.reason` of a `vault/sign-trust-task/0.4` refusal
 * (`details.details.reason` on the thrown error), with `attemptsRemaining`
 * and `lockedUntil`, if `err` is one. Matched on the stable reason, never the
 * message (R3.7).
 */
export function vaultSignRefusal(err: unknown): VaultSignRefusal | undefined {
  const d = (err as { details?: { details?: Record<string, unknown> } })?.details?.details;
  const reason = d?.reason;
  if (typeof reason !== "string" || reason.length === 0) return undefined;
  const out: VaultSignRefusal = { reason };
  const attempts = d!.attemptsRemaining;
  if (typeof attempts === "number" && Number.isInteger(attempts) && attempts >= 0) out.attemptsRemaining = attempts;
  const locked = typeof d!.lockedUntil === "string" ? Date.parse(d!.lockedUntil) : Number.NaN;
  if (Number.isFinite(locked)) out.lockedUntil = locked;
  return out;
}

// ── A console-key authorization (auth/signing-key/authorize) ───────────────
//
// A community's console asks the member's identity to authorize a key it
// holds (`auth/signing-key/authorize/0.1`): once enrolled, that key acts as the
// member at that community until the authorization lapses. The VTA signs one
// only with the device's UV decision over its unsigned digest, exactly as a
// grant approval (`oob_sign_in::authorize`), and signs each `id` once.

/** Whether `type` is an `auth/signing-key/authorize` Type URI, at any host and
 *  any version: the documents the VTA holds to a UV decision. */
export function isKeyAuthorizationType(type: unknown): boolean {
  if (typeof type !== "string") return false;
  let path: string;
  try {
    path = new URL(type).pathname;
  } catch {
    return false;
  }
  return /^\/spec\/auth\/signing-key\/authorize\/[0-9]+\.[0-9]+$/.test(path);
}

/** Sign `auth/signing-key/authorize` as the member, with the device's UV
 *  approval over its digest (see {@link UvConsent}). There is no decline: a
 *  person who does not approve has nothing signed. */
export async function vaultSignKeyAuthorization(
  channel: TrustTaskSender,
  opts: VaultOobSignOptions & { unsignedAuthorization: TrustTaskEnvelope; consent: UvConsent },
): Promise<TrustTaskEnvelope> {
  const payload: VaultSignGrantPayload = {
    entryId: opts.entryId,
    unsignedEnvelope: opts.unsignedAuthorization,
    ext: { [EXT_UV_CONSENT]: opts.consent },
  };
  return sendSignWithConsent(channel, opts, payload, "auth/signing-key/authorize");
}

// ── Enrolling the UV key (device/heartbeat ext org.openvtc.uv-key) ─────────

/** `UvKeyEnrolment` with `kind: "prfSealedKey"`, as the VTA reads it. */
export interface PrfSealedUvKeyEnrolment {
  kind: "prfSealedKey";
  /** The UV key, an Ed25519 `did:key`. */
  did: string;
  /** No secure element holds it, and the VTA refuses a claim that one does. */
  hardwareBacked: false;
  /** The platform does not gate it; the passkey's PRF does, which the kind
   *  says. */
  biometricGated: false;
}

/** The enrolment for the UV key `did`. */
export function prfSealedUvKeyEnrolment(did: string): PrfSealedUvKeyEnrolment {
  return { kind: "prfSealedKey", did, hardwareBacked: false, biometricGated: false };
}

/** `UvKeyEnrolment` with `kind: "vtaPin"`: the VTA checks a PIN. */
export interface VtaPinUvKeyEnrolment {
  kind: "vtaPin";
  /** base64url, 16..64 bytes. */
  salt: string;
  /** PBKDF2 iterations, at least 600 000. */
  iterations: number;
  /** base64url of K, exactly 32 bytes. A password equivalent: sent once, at
   *  enrolment, and never kept. */
  verifier: string;
  hardwareBacked: false;
  biometricGated: false;
}

/** The enrolment for a PIN whose derived key is `verifier` (`uv-pin.ts`). */
/** `verifier` is the PIN key's public verifier (`pinVerifier(K)`), never K. */
export function vtaPinUvKeyEnrolment(p: {
  salt: Uint8Array;
  iterations: number;
  verifier: Uint8Array;
}): VtaPinUvKeyEnrolment {
  return {
    kind: "vtaPin",
    salt: bytesToBase64url(p.salt),
    iterations: p.iterations,
    verifier: bytesToBase64url(p.verifier),
    hardwareBacked: false,
    biometricGated: false,
  };
}

/** `UvKeyEnrolment` with `kind: "remoteApprover"`: the person's phone
 *  approves. */
export interface RemoteApproverUvKeyEnrolment {
  kind: "remoteApprover";
  /** The phone's DID: one of {@link listUvApprovers}. */
  approver: string;
  hardwareBacked: false;
  biometricGated: false;
}

export function remoteApproverUvKeyEnrolment(approverDid: string): RemoteApproverUvKeyEnrolment {
  return { kind: "remoteApprover", approver: approverDid, hardwareBacked: false, biometricGated: false };
}

/** Every kind of UV key a browser enrols. */
export type UvKeyEnrolment = PrfSealedUvKeyEnrolment | VtaPinUvKeyEnrolment | RemoteApproverUvKeyEnrolment;
export type UvKeyKind = UvKeyEnrolment["kind"];

// ── Replacing the UV key: the current key's approval ──────────────────────

/**
 * The `payloadDigest` (and `challenge`) of a decision approving `enrolment` as
 * device `deviceDid`'s new UV key: `z` + base58btc(sha2-256 multihash of
 * utf8({@link UV_KEY_CHANGE_DOMAIN}) ‖ utf8(deviceDid) ‖ utf8("|") ‖
 * utf8(JCS(enrolment)))`. `deviceDid` is the DID the heartbeat carrying the
 * change is sent as (the holder: the VTA checks the decision against the
 * heartbeat's authenticated sender); `enrolment` is the `org.openvtc.uv-key`
 * value exactly as it will be sent. Byte for byte
 * `vta_service::operations::device::uv_key_change_digest`.
 *
 * The device DID binds the decision to one device, so two devices enrolled
 * with one hardware UV key cannot have one decision replace both. A DID never
 * contains `|`; one that does (or is empty) is refused rather than hashed into
 * an ambiguous preimage.
 */
export async function uvKeyChangeDigest(deviceDid: string, enrolment: UvKeyEnrolment): Promise<string> {
  if (!deviceDid.startsWith("did:") || deviceDid.includes("|")) {
    throw new Error("uvKeyChangeDigest: the device DID must be a DID with no '|'");
  }
  const preimage = new TextEncoder().encode(UV_KEY_CHANGE_DOMAIN + deviceDid + "|" + jcsCanonicalize(enrolment));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", preimage as BufferSource));
  return "z" + base58btcEncode(Uint8Array.from([0x12, 0x20, ...digest]));
}

/**
 * The current UV key's approval of replacing itself with `enrolment`: a
 * `task-consent/decision/0.2` addressed to the VTA, `decision: approve`,
 * `challenge = payloadDigest = uvKeyChangeDigest(deviceDid, enrolment)`, no
 * evidence, issued and signed (`assertionMethod`) by `signer`. `deviceDid` is
 * this device's own DID — the holder the heartbeat is sent as.
 *
 * Who `signer` must be is the current kind's: the `prfSealedKey` (or
 * `hardwareKey`) itself; for `remoteApprover` the phone, which this wallet
 * cannot sign as; `vtaPin` uses a `pinProof` instead. A `webauthn` current key
 * would also need a passkey assertion as evidence — this wallet never enrols
 * that kind.
 */
export async function buildUvKeyChangeDecision(opts: {
  signer: SigningIdentity;
  vtaDid: string;
  /** The device whose key changes: the heartbeat's sender (the holder). */
  deviceDid: string;
  enrolment: UvKeyEnrolment;
}): Promise<TrustTaskEnvelope> {
  return buildUvConsentDecision({
    uvKey: opts.signer,
    vtaDid: opts.vtaDid,
    payloadDigest: await uvKeyChangeDigest(opts.deviceDid, opts.enrolment),
  });
}

/** `ext["org.openvtc.uv-key-change"]`: the current key's approval of a
 *  replacement — a PIN's change proof, a decision by the current key, or, for
 *  a current `remoteApprover`, `{remote: true}`: the VTA asks the phone and
 *  refuses {@link DEVICE_UV_KEY_CHANGE_PENDING} until it has answered. The
 *  browser polls by sending the identical heartbeat (same enrolment) again
 *  (`vta_service::operations::uv_key_change`). */
export type UvKeyChange = { pinProof: string } | { decision: TrustTaskEnvelope } | { remote: true };

// ── Why the VTA refused a sign-in document ─────────────────────────────────

/** The device has no binding at the VTA: register it, then try again. */
export const OOB_NOT_ENROLLED_DEVICE = "oobNotEnrolledDevice";
/** The device is registered but disabled or wiped. Registering cannot fix it. */
export const OOB_DEVICE_DISABLED = "oobDeviceDisabled";
/** The device has no UV key, so it cannot approve a grant. */
export const OOB_NO_UV_KEY = "oobNoUvKey";
/** The UV decision did not verify against this device's UV key. */
export const OOB_UV_INVALID = "oobUvInvalid";
/** `vtaPin`: the PIN proof was wrong (`attemptsRemaining`). */
export const OOB_UV_PIN_WRONG = "oobUvPinWrong";
/** `vtaPin`: too many wrong PINs; locked until `lockedUntil` (epoch s). */
export const OOB_UV_LOCKED = "oobUvLocked";
/** `remoteApprover`: the phone has been asked and has not answered yet
 *  (`matchCode`, `expiresAt`). Send the same request again to poll. */
export const OOB_UV_PENDING = "oobUvPending";
/** `remoteApprover`: the phone declined. */
export const OOB_UV_DECLINED = "oobUvDeclined";
/** `remoteApprover`: the phone did not answer in time. */
export const OOB_UV_EXPIRED = "oobUvExpired";

/** A refusal of a sign-in document, with what the VTA said beside its code. */
export interface VaultOobRefusalDetail {
  code: string;
  /** `oobUvPinWrong`: wrong PINs left before the next lock. */
  attemptsRemaining?: number;
  /** `oobUvLocked`: epoch seconds. */
  lockedUntil?: number;
  /** `oobUvPending`: the code the phone shows beside the request. */
  matchCode?: string;
  /** `oobUvPending`: when the request to the phone lapses, epoch seconds. */
  expiresAt?: number;
}

/**
 * The VTA's `vault/sign-trust-task` refusal code for a sign-in document
 * (`details.details.code`, e.g. {@link OOB_NOT_ENROLLED_DEVICE}), if `err` is
 * one. Matched on the stable code, never the message (R3.7).
 */
export function vaultOobRefusal(err: unknown): string | undefined {
  return vaultOobRefusalDetail(err)?.code;
}

/** {@link vaultOobRefusal}, with the details the VTA gives for the UV codes. */
export function vaultOobRefusalDetail(err: unknown): VaultOobRefusalDetail | undefined {
  const d = (err as { details?: { details?: Record<string, unknown> } })?.details?.details;
  const code = d?.code;
  if (typeof code !== "string" || !code.startsWith("oob")) return undefined;
  return { code, ...uvRefusalFields(d!) };
}

function uvRefusalFields(d: Record<string, unknown>): Omit<VaultOobRefusalDetail, "code"> {
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
  const out: Omit<VaultOobRefusalDetail, "code"> = {};
  const attemptsRemaining = num(d.attemptsRemaining);
  const lockedUntil = num(d.lockedUntil);
  const expiresAt = num(d.expiresAt);
  if (attemptsRemaining !== undefined) out.attemptsRemaining = attemptsRemaining;
  if (lockedUntil !== undefined) out.lockedUntil = lockedUntil;
  if (typeof d.matchCode === "string") out.matchCode = d.matchCode;
  if (expiresAt !== undefined) out.expiresAt = expiresAt;
  return out;
}

/** `device/heartbeat` refused replacing a `vtaPin` UV key: the current-PIN
 *  proof was wrong. */
export const DEVICE_UV_PIN_WRONG = "uvPinWrong";
/** `device/heartbeat` refused replacing a `vtaPin` UV key: locked. */
export const DEVICE_UV_KEY_LOCKED = "uvKeyLocked";
/** Replacing a UV key without the current key's approval (a PIN proof, or a
 *  decision by the current key). */
export const DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED = "uvKeyChangeProofRequired";
/** The approval did not verify: a malformed PIN proof (not counted), or a
 *  decision that is stale, for another key, or by the wrong signer. */
export const DEVICE_UV_KEY_CHANGE_PROOF_INVALID = "uvKeyChangeProofInvalid";
/** The phone named as `remoteApprover` is not one the operator designated
 *  for this browser. The VTA says so only in the refusal's message. */
export const DEVICE_UV_APPROVER_NOT_PERMITTED = "uvApproverNotPermitted";

/** `{remote: true}`: the phone has been asked and has not answered yet
 *  (`matchCode`, `expiresAt` — 180 s). Send the identical heartbeat to poll;
 *  a poll never asks the phone again. */
export const DEVICE_UV_KEY_CHANGE_PENDING = "uvKeyChangePending";
/** `{remote: true}`: the phone declined this change. */
export const DEVICE_UV_KEY_CHANGE_DECLINED = "uvKeyChangeDeclined";
/** `{remote: true}`: the request lapsed, or the phone's decision was not
 *  collected in time. The same change may be asked for again 60 s later. */
export const DEVICE_UV_KEY_CHANGE_EXPIRED = "uvKeyChangeExpired";
/** `{remote: true}`: two requests from this device already await the phone. */
export const DEVICE_UV_KEY_CHANGE_TOO_MANY = "uvKeyChangeTooMany";
/** `{remote: true}`: a concurrent poll from this device raised the request,
 *  and it has since been answered or lapsed; retry shortly. */
export const DEVICE_UV_KEY_CHANGE_BUSY = "uvKeyChangeBusy";

const DEVICE_UV_CODES: ReadonlySet<string> = new Set([
  DEVICE_UV_PIN_WRONG,
  DEVICE_UV_KEY_LOCKED,
  DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED,
  DEVICE_UV_KEY_CHANGE_PROOF_INVALID,
  DEVICE_UV_KEY_CHANGE_PENDING,
  DEVICE_UV_KEY_CHANGE_DECLINED,
  DEVICE_UV_KEY_CHANGE_EXPIRED,
  DEVICE_UV_KEY_CHANGE_TOO_MANY,
  DEVICE_UV_KEY_CHANGE_BUSY,
]);

/**
 * Why `device/heartbeat` refused a UV key change, from the refusal's
 * `details.code` (`device:uvPinWrong` with `attemptsRemaining`,
 * `device:uvKeyLocked` with `lockedUntil`, `device:uvKeyChangeProofRequired`,
 * `device:uvKeyChangeProofInvalid`; for `{remote: true}`
 * `device:uvKeyChangePending` with `matchCode` and `expiresAt`, `…Declined`,
 * `…Expired`, `…TooMany`, `…Busy`), or `uvApproverNotPermitted`, which the
 * VTA puts only in the message.
 */
export function deviceUvRefusal(err: unknown): VaultOobRefusalDetail | undefined {
  const e = err as { message?: unknown; details?: { code?: unknown; details?: Record<string, unknown> } } | undefined;
  const d = e?.details?.details ?? {};
  for (const raw of [d.code, e?.details?.code]) {
    if (typeof raw !== "string") continue;
    const code = raw.slice(raw.lastIndexOf(":") + 1);
    if (DEVICE_UV_CODES.has(code)) return { code, ...uvRefusalFields(d) };
  }
  if (typeof e?.message === "string" && e.message.includes(DEVICE_UV_APPROVER_NOT_PERMITTED)) {
    return { code: DEVICE_UV_APPROVER_NOT_PERMITTED };
  }
  return undefined;
}

/**
 * Enrol (or replace) the device's UV key, over the device's own session —
 * the VTA accepts a replacement only from the device's transport key.
 *
 * `device/heartbeat/0.3` with `payload.ext["org.openvtc.uv-key"]` for a device
 * the VTA already has a binding for. A device that never registered (the
 * heartbeat answers `not_found`) is registered with `device/register/0.2`,
 * carrying the same extension; re-registering a bound device is a conflict,
 * which is why the heartbeat goes first.
 */
export async function enrolUvKey(
  sender: TrustTaskSender,
  params: {
    holder: TaskParty;
    service: TaskParty;
    enrolment: UvKeyEnrolment;
    /** Shown to the operator if this enrolment has to register the device. */
    displayName: string;
    /** Replacing an existing UV key: the current key's approval of this
     *  `enrolment` ({@link UvKeyChange}). The VTA refuses a replacement
     *  without it; a device with no UV key needs none. */
    change?: UvKeyChange;
  },
): Promise<void> {
  const ext = {
    [EXT_UV_KEY]: params.enrolment,
    ...(params.change ? { [EXT_UV_KEY_CHANGE]: params.change } : {}),
  } as unknown as NonNullable<DeviceHeartbeatPayload["ext"]>;
  const parties = { issuer: params.holder.did, recipient: params.service.did };
  try {
    const payload: DeviceHeartbeatPayload = { ext };
    await sender.send<DeviceHeartbeatResponsePayload>(buildTrustTask(DEVICE_HEARTBEAT, payload, parties), {
      expectedResponseType: DEVICE_HEARTBEAT_RESPONSE,
      operationLabel: "device/heartbeat/0.3 (uv-key)",
    });
    return;
  } catch (err) {
    if (taskRefusalReason(err) !== TASK_REFUSAL_NOT_FOUND) throw err;
  }
  // A device the VTA does not know has no UV key to replace: no change proof.
  const payload: DeviceRegisterPayload = {
    consumerKind: { kind: "companion", formFactor: "browser" },
    displayName: params.displayName,
    ext: { [EXT_UV_KEY]: params.enrolment } as unknown as NonNullable<DeviceRegisterPayload["ext"]>,
  };
  await sender.send<DeviceRegisterResponsePayload>(buildTrustTask(DEVICE_REGISTER, payload, parties), {
    expectedResponseType: DEVICE_REGISTER_RESPONSE,
    operationLabel: "device/register/0.2 (uv-key)",
  });
}

// ── What the VTA says about this device's UV key, and who may approve ────

/** One `device/heartbeat` over the device's own session, with `ext`;
 *  the response's `ext`. */
async function heartbeatExt(
  sender: TrustTaskSender,
  params: { holder: TaskParty; service: TaskParty },
  ext: Record<string, unknown>,
  label: string,
): Promise<Record<string, unknown>> {
  const payload = (Object.keys(ext).length ? { ext } : {}) as DeviceHeartbeatPayload;
  const res = await sender.send<DeviceHeartbeatResponsePayload>(
    buildTrustTask(DEVICE_HEARTBEAT, payload, { issuer: params.holder.did, recipient: params.service.did }),
    { expectedResponseType: DEVICE_HEARTBEAT_RESPONSE, operationLabel: `device/heartbeat/0.3 (${label})` },
  );
  const out = (res as { ext?: unknown } | undefined)?.ext;
  return out && typeof out === "object" ? (out as Record<string, unknown>) : {};
}

/** The device's UV key as the VTA reports it on every heartbeat response
 *  (`ext["org.openvtc.uv-key"]`). Never the verifier. */
export interface UvKeySummary {
  kind: string;
  /** `vtaPin`: base64url. */
  salt?: string;
  iterations?: number;
  failedAttempts?: number;
  /** Unix seconds; absent when not locked. */
  lockedUntil?: number;
  /** `remoteApprover`: the phone. */
  approver?: string;
  /** `prfSealedKey` / `hardwareKey`: the UV key's DID, if reported. */
  did?: string;
}

/** Read a summary out of a heartbeat response's `ext`. */
export function uvKeySummaryOf(ext: Record<string, unknown>): UvKeySummary | undefined {
  const raw = ext[EXT_UV_KEY] as Record<string, unknown> | null | undefined;
  if (!raw || typeof raw !== "object" || typeof raw.kind !== "string") return undefined;
  const str = (v: unknown) => (typeof v === "string" ? v : undefined);
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
  const out: UvKeySummary = { kind: raw.kind };
  const fields: Array<[keyof UvKeySummary, unknown]> = [
    ["salt", str(raw.salt)],
    ["iterations", num(raw.iterations)],
    ["failedAttempts", num(raw.failedAttempts)],
    ["lockedUntil", num(raw.lockedUntil)],
    ["approver", str(raw.approver)],
    ["did", str(raw.did)],
  ];
  for (const [k, v] of fields) if (v !== undefined) (out as unknown as Record<string, unknown>)[k] = v;
  return out;
}

/**
 * The device's UV key as the VTA holds it: lets a browser whose local state
 * was cleared find its PIN's salt and iterations again, or which phone it
 * named. `undefined`: no UV key.
 */
export async function readUvKeySummary(
  sender: TrustTaskSender,
  params: { holder: TaskParty; service: TaskParty },
): Promise<UvKeySummary | undefined> {
  return uvKeySummaryOf(await heartbeatExt(sender, params, {}, "uv-key summary"));
}

/** A device this browser may name as its `remoteApprover`. */
export interface UvApprover {
  did: string;
  displayName?: string;
  formFactor?: string;
}

/**
 * The devices this browser may name as its `remoteApprover`: a heartbeat
 * carrying `ext["org.openvtc.uv-approvers"] = {}`. The VTA decides who
 * qualifies (a phone the operator designated for this browser); this only
 * lists.
 */
export async function listUvApprovers(
  sender: TrustTaskSender,
  params: { holder: TaskParty; service: TaskParty },
): Promise<UvApprover[]> {
  const ext = await heartbeatExt(sender, params, { [EXT_UV_APPROVERS]: {} }, "uv-approvers");
  const list = (ext[EXT_UV_APPROVERS] as { approvers?: unknown } | undefined)?.approvers;
  const out: UvApprover[] = [];
  for (const a of Array.isArray(list) ? list : []) {
    const r = a as { did?: unknown; displayName?: unknown; formFactor?: unknown } | null;
    if (typeof r?.did !== "string" || !r.did.startsWith("did:")) continue;
    out.push({
      did: r.did,
      ...(typeof r.displayName === "string" ? { displayName: r.displayName } : {}),
      ...(typeof r.formFactor === "string" ? { formFactor: r.formFactor } : {}),
    });
  }
  return out;
}
