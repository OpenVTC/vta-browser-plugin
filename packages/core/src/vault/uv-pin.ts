// A PIN as the browser device's user-verification ("UV") key (`vtaPin`).
//
// For a browser with no PRF passkey (Linux Chromium without a security key,
// 1Password, which cannot answer an extension's WebAuthn calls) the VTA checks
// a PIN instead, and enforces a guess limit. The wire contract (v2):
//
//   K        = PBKDF2-HMAC-SHA256(utf8(NFC(pin)), salt, iterations, 32 bytes)
//   seed     = HKDF-SHA256(ikm = K, salt = empty,
//                          info = "org.openvtc.uv-pin/v2/ed25519", 32 bytes)
//   enrol    ext["org.openvtc.uv-key"] = {kind: "vtaPin", salt, iterations,
//            verifier: Ed25519 public key of seed, hardwareBacked: false,
//            biometricGated: false}
//   approve  ext["org.openvtc.uv-consent"] = {decision, pinProof}
//            pinProof = Ed25519 signature by seed over
//                       utf8("org.openvtc.uv-pin/v2|" + D)
//   change   ext["org.openvtc.uv-key-change"] = {pinProof}
//            pinProof = Ed25519 signature by seed_old over
//                       utf8("org.openvtc.uv-pin/v2|change|"
//                            + sha256hex(JCS(new uv-key enrolment)))
//
// **Why a signature, not v1's HMAC.** v1 enrolled K itself as the verifier and
// proved with HMAC(K, …). Checking an HMAC needs its key, so the agent stored K
// — and anyone who read that row (a backup, a log, a replica) could make a
// valid proof for any grant without knowing the PIN, skipping the guess limit
// entirely. A public key verifies a signature without being able to make one:
// a leaked verifier still allows offline guessing against the PBKDF2 cost,
// which no verifier can prevent, but never a proof.
//
// **decision/0.3 `pin` evidence** (`vault/sign-trust-task/0.4` item 7a, the
// level-2 sign-in): the same seed signs the **PIN message**
//   utf8("task-consent/decision/0.3/pin|" + recipient + "|" + challenge + "|"
//        + payloadDigest)
// from the decision's own members (decision/0.3 producer item 4; the VTA's
// `uv_pin::decision_pin_message`), carried as `evidence: {kind: "pin", proof}`
// on a decision signed by the device's transport key. A PIN shorter than six
// digits is refused at enrolment and at use (same item).
//
// The wallet keeps only `{salt, iterations}` (`store/uv-pin-params.ts`). The
// PIN, K and the seed are never stored: they are derived for one proof and
// wiped.

import { ed25519 } from "@noble/curves/ed25519.js";

import { jcsCanonicalize, sha256 } from "../trust-tasks/canonical.js";
import { bytesToBase64url } from "../util/base64url.js";

/** PBKDF2 iterations for a new PIN: the VTA's floor. */
export const UV_PIN_ITERATIONS = 600_000;
/** Bytes of salt for a new PIN (the VTA takes 16..64). */
export const UV_PIN_SALT_BYTES = 16;
/** The shortest PIN or passphrase the wallet accepts: six, the floor
 *  `task-consent/decision/0.3` producer item 4 sets ("refuse a PIN shorter
 *  than six digits at enrolment and at use"). Counted in code points of the
 *  NFC form, which is what is derived from. */
export const UV_PIN_MIN_LENGTH = 6;

/** Whether `pin` meets {@link UV_PIN_MIN_LENGTH}. */
export function meetsPinMinimum(pin: unknown): pin is string {
  return typeof pin === "string" && [...pin.normalize("NFC")].length >= UV_PIN_MIN_LENGTH;
}

/** A PIN shorter than {@link UV_PIN_MIN_LENGTH}, refused before anything is
 *  derived from it or sent. Carries no part of the PIN. */
export class PinTooShortError extends Error {
  readonly code = "uv-pin/too-short";
  constructor() {
    super(`a PIN must have at least ${UV_PIN_MIN_LENGTH} characters`);
    this.name = "PinTooShortError";
  }
}

/** Prefix of the decision/0.3 PIN message (the VTA's `DECISION_PIN_PREFIX`). */
export const DECISION_PIN_PREFIX = "task-consent/decision/0.3/pin|";

const PROOF_PREFIX = "org.openvtc.uv-pin/v2|";
const CHANGE_PREFIX = "org.openvtc.uv-pin/v2|change|";
const SEED_INFO = "org.openvtc.uv-pin/v2/ed25519";

/** The bytes a PIN proof for grant digest `D` is the HMAC of. */
export function pinProofMessage(payloadDigest: string): string {
  return PROOF_PREFIX + payloadDigest;
}

/** The **PIN message** a `task-consent/decision/0.3` `pin` proof signs, from
 *  the decision's `recipient`, `challenge` and `payloadDigest` as sent. Byte
 *  for byte `vta_service::operations::uv_pin::decision_pin_message`. */
export function decisionPinMessage(recipient: string, challenge: string, payloadDigest: string): string {
  return DECISION_PIN_PREFIX + recipient + "|" + challenge + "|" + payloadDigest;
}

/** base64url Ed25519 signature by the PIN's seed over the decision/0.3 PIN
 *  message: the `proof` of `evidence: {kind: "pin"}`. Never logged or kept. */
export function decisionPinProof(
  key: Uint8Array,
  recipient: string,
  challenge: string,
  payloadDigest: string,
): Promise<string> {
  return sign(key, decisionPinMessage(recipient, challenge, payloadDigest));
}

/** The string a PIN change proof is the HMAC of, for `newEnrolment`. */
export async function pinChangeMessage(newEnrolment: unknown): Promise<string> {
  const digest = await sha256(jcsCanonicalize(newEnrolment));
  return CHANGE_PREFIX + Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * K: PBKDF2-HMAC-SHA256 over the NFC-normalised UTF-8 PIN. The caller owns the
 * bytes and wipes them (`fill(0)`) once the proof or enrolment is made.
 */
export async function derivePinKey(pin: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  if (!meetsPinMinimum(pin)) throw new PinTooShortError();
  const pinBytes = new TextEncoder().encode(pin.normalize("NFC"));
  try {
    const base = await crypto.subtle.importKey("raw", pinBytes as BufferSource, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
      base,
      256,
    );
    return new Uint8Array(bits);
  } finally {
    pinBytes.fill(0);
  }
}

/** The Ed25519 seed a PIN key signs with: HKDF-SHA256(K, info). Wiped by the
 *  callers here once used. */
async function signingSeed(key: Uint8Array): Promise<Uint8Array> {
  const ikm = await crypto.subtle.importKey("raw", key as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(SEED_INFO) },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

async function sign(key: Uint8Array, message: string): Promise<string> {
  const seed = await signingSeed(key);
  try {
    return bytesToBase64url(ed25519.sign(new TextEncoder().encode(message), seed));
  } finally {
    seed.fill(0);
  }
}

/** The verifier a PIN enrols: the Ed25519 public key of its signing seed. */
export async function pinVerifier(key: Uint8Array): Promise<Uint8Array> {
  const seed = await signingSeed(key);
  try {
    return ed25519.getPublicKey(seed);
  } finally {
    seed.fill(0);
  }
}

/** base64url Ed25519 signature over "org.openvtc.uv-pin/v2|" + D. */
export function pinProof(key: Uint8Array, payloadDigest: string): Promise<string> {
  return sign(key, pinProofMessage(payloadDigest));
}

/** base64url Ed25519 signature by the old PIN over "org.openvtc.uv-pin/v2|change|"
 *  + sha256hex(JCS(newEnrolment)): replacing a `vtaPin` UV key needs it. */
export async function pinChangeProof(oldKey: Uint8Array, newEnrolment: unknown): Promise<string> {
  return sign(oldKey, await pinChangeMessage(newEnrolment));
}

/** A fresh salt for a new PIN. */
export function newPinSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(UV_PIN_SALT_BYTES));
}
