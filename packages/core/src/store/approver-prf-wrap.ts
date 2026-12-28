import { base64url } from "@openvtc/vti-didcomm-js";

import type { SecretWrap, WrappedSecret } from "./secret-wrap.js";

// PRF-derived wraps for the keys a wallet passkey protects besides the holder:
// the VTA approver, the per-community step-up approvers' sealing key, and the
// sign-in approval key.
//
// **Each key domain has its own PRF salt** (`prfDomainSalt`). WebAuthn PRF is a
// keyed function of the salt, so the same credential evaluated under different
// salts yields unrelated outputs. Before this, every ceremony evaluated the one
// stored salt, so every ceremony — the routine unlock included — returned the
// same bytes, and any one of them opened every key; the distinct HKDF `info`
// strings below separated nothing, because they were all derived from the same
// root. Now a holder unlock yields only the holder's (and, by design, the VTA
// approver's) output, and an approval yields only its own domain's.
//
// **What the per-approval gesture is, and is not.** The ceremony's WebAuthn
// `challenge` carries the decision's digest, but the PRF output does not depend
// on the challenge and the assertion is not verified by anyone: the gesture
// proves a human was present for *a* ceremony in that domain, and the output it
// releases is the same for every decision in that domain. It is a presence
// check with the key held unwrapped for one signature — not a cryptographic
// binding to the change. Do not describe it as one.
//
// The wrap/unwrap here is pure Web Crypto (`crypto.subtle`), available in both
// the browser and Node — so it lives in core and is unit-tested. The
// browser-only WebAuthn ceremony that produces `prfOutput` lives in the
// extension and feeds it in.

/** The key domains a wallet passkey's PRF is evaluated in. */
export type PrfDomain = "holder" | "vtaApprover" | "stepUpApprover" | "signInUv";

/**
 * The PRF salt for `domain`, from the wallet's stored root salt.
 *
 * `holder` is the root salt itself — the salt the holder's encryption at rest
 * was enrolled under, so an encrypted holder still opens. Every other domain is
 * `SHA-256("pnm/prf-salt/<domain>/v1" ‖ 0x00 ‖ root)`: distinct per domain, and
 * fixed for the life of the enrolment, which a wrap needs.
 */
export async function prfDomainSalt(root: Uint8Array, domain: PrfDomain): Promise<Uint8Array> {
  if (domain === "holder") return root;
  const label = new TextEncoder().encode(`pnm/prf-salt/${domain}/v1`);
  const input = new Uint8Array(label.length + 1 + root.length);
  input.set(label, 0);
  input[label.length] = 0;
  input.set(root, label.length + 1);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input as BufferSource));
}

/** HKDF `info` — the approver KEK domain. Distinct from the worker's
 *  `pnm/holder-secret/aes-gcm/v1`. */
const APPROVER_INFO = "pnm/approver-secret/aes-gcm/v1";

/** Envelope `algorithm` tag persisted on the wrapped approver seed. Distinct
 *  from the worker's `webauthn-prf-aes-gcm`, so `unwrapSecret` dispatch requires
 *  an `ApproverPrfSecretWrap` and can never mix the two key domains. */
export const APPROVER_WRAP_ALGORITHM = "webauthn-prf-aes-gcm/approver";

/** HKDF `info` — the sign-in approval key's KEK domain (`sign-in-uv-key.ts`).
 *  Its PRF output comes from the `signInUv` salt. */
const SIGN_IN_UV_INFO = "pnm/sign-in-uv-secret/aes-gcm/v1";

/** Envelope `algorithm` tag on a wrapped sign-in approval key. */
export const SIGN_IN_UV_WRAP_ALGORITHM = "webauthn-prf-aes-gcm/sign-in-uv";

/** `params` member saying that a seal is under its own domain's PRF output.
 *  Seals from 0.2.0, which are under the holder's, do not have it
 *  (`prf-domain-reseal.ts`). It says where to look, and grants nothing: a seal
 *  opens with the output it was made under or not at all. */
const SALT_PARAM = "prfSalt";
const OWN_SALT = "domain/v1";

/** Whether `wrapped` says it is sealed under its own domain's PRF output. */
export function hasOwnSaltMark(wrapped: WrappedSecret): boolean {
  return wrapped.params?.[SALT_PARAM] === OWN_SALT;
}

/** Derive a non-extractable AES-256-GCM KEK from a PRF output via HKDF-SHA256
 *  under `info`. Non-extractable: even a heap dump only yields a `CryptoKey`
 *  handle, not raw bytes. */
async function derivePrfKek(prfOutput: Uint8Array, info: string): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    prfOutput as BufferSource,
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(info),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Seals a seed under a KEK derived, per call, from an injected WebAuthn-PRF
 *  output, in one key domain. Never caches the KEK. The caller must supply the
 *  output of the ceremony for that domain's salt (`prfDomainSalt`). */
abstract class PrfDomainSecretWrap implements SecretWrap {
  abstract readonly algorithm: string;
  protected abstract readonly info: string;

  /** @param prfOutput raw bytes from `navigator.credentials.get`'s `prf` result,
   *  produced by the ceremony the popup runs at approval time. */
  constructor(private readonly prfOutput: Uint8Array) {}

  async wrap(secret: Uint8Array): Promise<WrappedSecret | null> {
    const kek = await derivePrfKek(this.prfOutput, this.info);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource },
        kek,
        secret as BufferSource,
      ),
    );
    return {
      algorithm: this.algorithm,
      ciphertextB64u: base64url.encode(ciphertext),
      ivB64u: base64url.encode(iv),
      params: { [SALT_PARAM]: OWN_SALT },
    };
  }

  async unwrap(wrapped: WrappedSecret): Promise<Uint8Array | null> {
    const kek = await derivePrfKek(this.prfOutput, this.info);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64url.decode(wrapped.ivB64u) as BufferSource },
      kek,
      base64url.decode(wrapped.ciphertextB64u) as BufferSource,
    );
    return new Uint8Array(plaintext);
  }
}

/**
 * A [`SecretWrap`] that seals an approver seed under a KEK derived, per call,
 * from an injected WebAuthn-PRF output. Used for the VTA approver (output from
 * the `vtaApprover` salt) and for the step-up approvers' sealing key (output
 * from the `stepUpApprover` salt) — two salts, so neither output opens the
 * other's key.
 */
export class ApproverPrfSecretWrap extends PrfDomainSecretWrap {
  readonly algorithm = APPROVER_WRAP_ALGORITHM;
  protected readonly info = APPROVER_INFO;
}

/**
 * The same, for the key that approves this browser's wallet sign-ins
 * (`sign-in-uv-key.ts`): its own KEK domain and `algorithm`, so neither an
 * approver record nor a holder record opens with it, nor it with theirs.
 */
export class SignInUvPrfSecretWrap extends PrfDomainSecretWrap {
  readonly algorithm = SIGN_IN_UV_WRAP_ALGORITHM;
  protected readonly info = SIGN_IN_UV_INFO;
}
