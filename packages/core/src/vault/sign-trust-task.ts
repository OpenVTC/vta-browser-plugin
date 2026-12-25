// Vault — sign-trust-task.
//
// Posts a `https://trusttasks.org/spec/vault/sign-trust-task/0.2`
// envelope. The VTA attaches an eddsa-jcs-2022 Data Integrity proof
// to the supplied envelope, signing as the principal DID of a
// `did-self-issued` or `didcomm-peer` vault entry. The long-term
// signing key never leaves the VTA.
//
// This is the per-envelope signing complement to `vault/proxy-login`:
// proxy-login mints a session credential at session-start; sign-trust-
// task signs individual follow-up tasks during that session so the
// RP's `proof.verificationMethod == authenticated session DID` check
// passes.
//
// Unlike `vault/release` / `vault/proxy-login`, the response is NOT
// authcrypt-sealed — the signed envelope is destined for the RP
// (which has to be able to verify it anyway) and carries no
// long-term secret material. The proof itself is the only sensitive
// output, and it's deliberately public.

import type { Identity } from "../didcomm/index.js";
import type { TrustTaskSender } from "../vta/channel.js";
import type { RemoteDidcommEndpoint } from "../vta/didcomm.js";
import { RestChannel, type RestChannelOptions } from "../vta/rest-channel.js";
import { buildTrustTask } from "../vta/trust-task.js";
import type { TrustTaskEnvelope } from "../trust-tasks/sign.js";
import { SIGN_USER_VERIFICATION_REQUIRED, SigningDoorError, vaultSigningDoor } from "../trust-tasks/signing-class.js";

import {
  TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK,
  RESPONSE_TYPE_URI as TASK_VAULT_SIGN_TRUST_TASK_RESPONSE,
} from "../specs/vault/sign-trust-task/0.2/payload.js";

export interface VaultSignTrustTaskOptions {
  /** Issuer of the request (envelope `issuer`). */
  holder: Identity;
  /** The VTA — audience-binds the request (envelope `recipient`). */
  service: RemoteDidcommEndpoint;
  /** Identifier of the vault entry whose principal will sign. MUST
   *  point at a `did-self-issued` or `didcomm-peer` entry — other
   *  kinds reject with `vault/sign-trust-task:notSignable`. */
  entryId: string;
  /** The Trust Task document to sign. MUST have no `proof` field.
   *  MUST set `issuer = <entry.principalDid>`. The VTA refuses to
   *  silently rewrite issuer (`envelope_issuer_mismatch`). */
  unsignedEnvelope: TrustTaskEnvelope;
}

/** @deprecated REST-transport options. Kept for existing call sites; prefer
 *  {@link vaultSignTrustTask} with a channel from a `VtaSession`. */
export interface VaultSignTrustTaskRestOptions
  extends VaultSignTrustTaskOptions,
    RestChannelOptions {}

export interface VaultSignTrustTaskResponse {
  /** The supplied envelope with a `proof` field attached.
   *  `proof.verificationMethod = <principalDid>#<signingKeyId>`;
   *  `proof.cryptosuite = "eddsa-jcs-2022"`.
   *
   *  `proof.proofPurpose` is chosen by the VTA from the document's **type**,
   *  never by the caller (VTI-KEY-106; mirrored here by
   *  `proofPurposeForDocumentType` in `trust-tasks/purpose.ts`):
   *  `assertionMethod` for an attestation slug — e.g. `auth/oob/grant`, the
   *  member's grant, signed as an attestation — and `authentication` for
   *  everything else — e.g. `auth/oob/identify`, the member proving control
   *  of the DID. A verifier checks the proof against that relationship. */
  signedEnvelope: TrustTaskEnvelope;
}

/**
 * Why 0.2 must not be asked to sign `unsignedEnvelope`, or `null`: the VTA's
 * signing classification (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a,
 * `trust-tasks/signing-class.ts`) sends an approving `approve-response` or
 * `task-consent/decision` — and a declining one of a version signed for
 * `authentication` — to 0.4, and no vault door signs a type the member signs on
 * their own device.
 */
export function vaultSignTrustTaskV02Refusal(unsignedEnvelope: unknown): SigningDoorError | null {
  const door = vaultSigningDoor(unsignedEnvelope);
  if (door.door === "0.2") return null;
  if (door.door === "refused") return new SigningDoorError(door.code, `vault/sign-trust-task: ${door.reason}`);
  const type = String((unsignedEnvelope as { type?: unknown }).type);
  return new SigningDoorError(
    SIGN_USER_VERIFICATION_REQUIRED,
    `vault/sign-trust-task: ${type} is an approval the agent signs only through vault/sign-trust-task/0.4` +
      (door.userVerification ? ", on the principal's user verification (item 7a)" : ""),
  );
}

/**
 * Ask the VTA to sign a Trust Task envelope as the principal of a
 * vault entry. The returned `signedEnvelope` is byte-identical to
 * the input except for the attached `proof` field.
 *
 * Throws a {@link SigningDoorError} before anything is sent for a document 0.2
 * does not sign ({@link vaultSignTrustTaskV02Refusal}); sign an approval with
 * `vaultSignApproval` instead.
 */
export async function vaultSignTrustTask(
  channel: TrustTaskSender,
  opts: VaultSignTrustTaskOptions,
): Promise<VaultSignTrustTaskResponse> {
  const refusal = vaultSignTrustTaskV02Refusal(opts.unsignedEnvelope);
  if (refusal) throw refusal;
  const envelope = buildTrustTask(
    TASK_VAULT_SIGN_TRUST_TASK,
    { entryId: opts.entryId, unsignedEnvelope: opts.unsignedEnvelope },
    { issuer: opts.holder.did, recipient: opts.service.did },
  );
  const wire = await channel.send<{ signedEnvelope: TrustTaskEnvelope }>(envelope, {
    expectedResponseType: TASK_VAULT_SIGN_TRUST_TASK_RESPONSE,
    operationLabel: "vault/sign-trust-task/0.2",
  });
  return { signedEnvelope: wire.signedEnvelope };
}

/** @deprecated Use {@link vaultSignTrustTask} with a channel from a
 *  `VtaSession`. Sign over REST — builds a one-shot {@link RestChannel}. */
export function vaultSignTrustTaskRest(
  opts: VaultSignTrustTaskRestOptions,
): Promise<VaultSignTrustTaskResponse> {
  return vaultSignTrustTask(new RestChannel(opts), opts);
}
