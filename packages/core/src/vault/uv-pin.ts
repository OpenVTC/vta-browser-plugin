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
// is refused at enrolment and, on this path, at use (same item); the earlier
// `org.openvtc.uv-pin/v2` proof keeps accepting a PIN set before the floor.
//
// **Agents of release VTI Fig** check the first contract's proof (v1) and know
// no other:
//
//   approve  pinProof = HMAC-SHA256(verifier, utf8("org.openvtc.uv-pin/v1|" + D))
//   change   pinProof = HMAC-SHA256(verifier, utf8("org.openvtc.uv-pin/v1|change|"
//                       + sha256hex(JCS(new uv-key enrolment))))
//
// To such an agent the enrolled verifier is the HMAC key, whatever its 32 bytes
// are. So a new PIN is enrolled with the same public key everywhere, and its v1
// proof is keyed with that ({@link keyedPinProof}): once the agent is updated,
// the enrolment it holds is already a v2 one and the PIN goes on working. Only a
// PIN set by the wallet's release 0.2.0 has K itself as the verifier. Its salt
// tells: 16 bytes there, {@link UV_PIN_SALT_BYTES} here.
//
// Which proof an agent takes is the caller's to ask the agent
// (`takesSignedPinProof`), never to guess from a refusal.
//
// The wallet keeps only `{salt, iterations}` (`store/uv-pin-params.ts`). The
// PIN, K and the seed are never stored: they are derived for one proof and
// wiped.

import { ed25519 } from "@noble/curves/ed25519.js";

import { jcsCanonicalize, sha256 } from "../trust-tasks/canonical.js";
import { bytesToBase64url } from "../util/base64url.js";

/** PBKDF2 iterations for a new PIN: the VTA's floor. */
export const UV_PIN_ITERATIONS = 600_000;
/** Bytes of salt for a new PIN (the VTA takes 16..64). Not 16, which is what
 *  release 0.2.0 used: see {@link enrolledByRelease020}. */
export const UV_PIN_SALT_BYTES = 32;
/** The shortest PIN or passphrase the wallet accepts: six, the floor
 *  `task-consent/decision/0.3` producer item 4 sets ("refuse a PIN shorter
 *  than six digits at enrolment and at use"). Counted in code points of the
 *  NFC form, which is what is derived from. */
export const UV_PIN_MIN_LENGTH = 6;

/** Whether `pin` meets {@link UV_PIN_MIN_LENGTH}. */
export function meetsPinMinimum(pin: unknown): pin is string {
  return typeof pin === "string" && [...pin.normalize("NFC")].length >= UV_PIN_MIN_LENGTH;
}

/** Prefix of the decision/0.3 PIN message (the VTA's `DECISION_PIN_PREFIX`). */
export const DECISION_PIN_PREFIX = "task-consent/decision/0.3/pin|";

const PROOF_PREFIX = "org.openvtc.uv-pin/v2|";
const CHANGE_PREFIX = "org.openvtc.uv-pin/v2|change|";
const KEYED_PROOF_PREFIX = "org.openvtc.uv-pin/v1|";
const KEYED_CHANGE_PREFIX = "org.openvtc.uv-pin/v1|change|";
const SEED_INFO = "org.openvtc.uv-pin/v2/ed25519";

/** The bytes a PIN proof for grant digest `D` signs. */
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

/** The string a PIN change proof signs, for `newEnrolment`. */
export async function pinChangeMessage(newEnrolment: unknown): Promise<string> {
  return CHANGE_PREFIX + (await enrolmentHex(newEnrolment));
}

async function enrolmentHex(newEnrolment: unknown): Promise<string> {
  const digest = await sha256(jcsCanonicalize(newEnrolment));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * K: PBKDF2-HMAC-SHA256 over the NFC-normalised UTF-8 PIN. The caller owns the
 * bytes and wipes them (`fill(0)`) once the proof or enrolment is made.
 */
export async function derivePinKey(pin: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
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

// ── The proof agents of release VTI Fig take ──────────────────────────────

/** Whether a PIN with this salt may have K itself as its verifier at an agent
 *  of release VTI Fig: the wallet's release 0.2.0 set it so. */
export function enrolledByRelease020(salt: Uint8Array): boolean {
  return salt.length === 16;
}

async function keyedProof(key: Uint8Array, salt: Uint8Array, message: string): Promise<string> {
  const verifier = enrolledByRelease020(salt) ? new Uint8Array(key) : await pinVerifier(key);
  try {
    const mac = await crypto.subtle.importKey("raw", verifier as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, [
      "sign",
    ]);
    return bytesToBase64url(new Uint8Array(await crypto.subtle.sign("HMAC", mac, new TextEncoder().encode(message))));
  } finally {
    verifier.fill(0);
  }
}

/** {@link pinProof} for an agent that takes only v1: base64url HMAC-SHA256 with
 *  the enrolled verifier over "org.openvtc.uv-pin/v1|" + D. */
export function keyedPinProof(key: Uint8Array, salt: Uint8Array, payloadDigest: string): Promise<string> {
  return keyedProof(key, salt, KEYED_PROOF_PREFIX + payloadDigest);
}

/** {@link pinChangeProof} for an agent that takes only v1. */
export async function keyedPinChangeProof(oldKey: Uint8Array, salt: Uint8Array, newEnrolment: unknown): Promise<string> {
  return keyedProof(oldKey, salt, KEYED_CHANGE_PREFIX + (await enrolmentHex(newEnrolment)));
}

/** A fresh salt for a new PIN. */
export function newPinSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(UV_PIN_SALT_BYTES));
}
