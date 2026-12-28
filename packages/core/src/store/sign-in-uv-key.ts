import { ed25519 } from "@noble/curves/ed25519.js";
import { multibase } from "@openvtc/vti-didcomm-js";

import type { SigningIdentity } from "../siop/index.js";
import { SIGN_IN_UV_WRAP_ALGORITHM, SignInUvPrfSecretWrap } from "./approver-prf-wrap.js";
import type { KVStore } from "./kv-store.js";
import { type WrappedSecret, unwrapSecret, wrapSecret } from "./secret-wrap.js";

// The key that approves this browser's wallet sign-ins: one Ed25519 `did:key`
// per VTA, held sealed under the wallet's PRF passkey.
//
// The VTA signs an `auth/oob/grant` only on a `task-consent/decision` made by
// the device's enrolled UV key (VTA `oob_sign_in.rs`). A phone's UV key lives
// in its secure element and is released by a biometric. A browser has no such
// element, so this key is sealed instead: its seed is wrapped under a KEK
// derived from the PRF output of the wallet's passkey, which the authenticator
// yields only after user verification. Every approval runs that ceremony and
// unwraps the seed for one signature; nothing caches it. The VTA records it as
// its own kind (`prfSealedKey`), never as a hardware key.
//
// It reuses the wallet's one passkey, so a browser needs no second credential
// for sign-in approvals, and its KEK domain is its own
// (`SignInUvPrfSecretWrap`): the holder's and the approvers' records do not
// open with it, nor it with theirs. It is a separate key from both the VTA
// approver (`approver-identity.ts`) and the per-community step-up approvers
// (`step-up-approver.ts`), which confer authority this key never holds.

const STORE_KEY_PREFIX = "pnm/sign-in-uv-key/v1/";
/** A key made to replace one that no longer opens, until the VTA takes it. */
const REPLACEMENT_KEY_PREFIX = "pnm/sign-in-uv-key-replacement/v1/";

function storeKey(vtaDid: string): string {
  return STORE_KEY_PREFIX + vtaDid;
}

function replacementKey(vtaDid: string): string {
  return REPLACEMENT_KEY_PREFIX + vtaDid;
}

interface PersistedSignInUvKeyV1 {
  /** `did:key:z6Mk…` (Ed25519, minted here). */
  did: string;
  /** `<did>#<multikey>`. */
  signingKid: string;
  /** The seed, wrapped by `SignInUvPrfSecretWrap`. */
  wrappedSecret: WrappedSecret;
  /** The VTA this key approves sign-ins at. */
  vtaDid: string;
  schemaVersion: 1;
}

function signingIdentity(edSecret: Uint8Array): SigningIdentity {
  const publicKey = ed25519.getPublicKey(edSecret);
  const mb = multibase.encodeMultikey(multibase.MULTICODEC.ED25519_PUB, publicKey);
  const did = `did:key:${mb}`;
  return { did, kid: `${did}#${mb}`, privateKey: edSecret, publicKey };
}

/** Stable code for {@link SignInUvKeyUnopenableError} (R3.7). */
export const E_UV_KEY_UNOPENABLE = "E_UV_KEY_UNOPENABLE" as const;

/**
 * The stored sign-in approval key does not open with this passkey's output:
 * it was sealed under another one. A key sealed by an earlier release is carried
 * over before this can happen (`prf-domain-reseal.ts`), so this one is lost to
 * the wallet. The caller's recovery is a new key ({@link
 * replacementSignInUvKey}). The record stays until the VTA has taken that one:
 * a VTA may refuse it, as only the old key can approve its replacement.
 */
export class SignInUvKeyUnopenableError extends Error {
  readonly code = E_UV_KEY_UNOPENABLE;
  constructor(readonly vtaDid: string) {
    super("this browser's sign-in approval key was sealed under a different passkey and cannot be opened");
    this.name = "SignInUvKeyUnopenableError";
  }
}

/** Structural on the code, so a copy of the class from another bundle matches. */
export function isSignInUvKeyUnopenable(e: unknown): e is SignInUvKeyUnopenableError {
  return (e as { code?: unknown } | null)?.code === E_UV_KEY_UNOPENABLE;
}

/**
 * This browser's sign-in approval key for `vtaDid`, unsealed with `prfOutput`
 * for the caller's one signature — minted and sealed first if there is none.
 *
 * `prfOutput` is the PRF result of the wallet passkey's ceremony for this
 * approval. A record not sealed by `SignInUvPrfSecretWrap` is refused rather
 * than opened: `unwrapSecret` would read a passthrough record as plaintext, and
 * a key stored that way is usable without anyone's gesture.
 */
export function signInUvKey(
  store: KVStore,
  opts: { vtaDid: string; prfOutput: Uint8Array },
): Promise<{ signing: SigningIdentity; minted: boolean }> {
  return openOrMint(store, storeKey(opts.vtaDid), opts);
}

async function openOrMint(
  store: KVStore,
  key: string,
  opts: { vtaDid: string; prfOutput: Uint8Array },
): Promise<{ signing: SigningIdentity; minted: boolean }> {
  const wrap = new SignInUvPrfSecretWrap(opts.prfOutput);
  const record = await store.get<PersistedSignInUvKeyV1>(key);
  if (record) {
    if (record.wrappedSecret.algorithm !== SIGN_IN_UV_WRAP_ALGORITHM) {
      throw new Error("the sign-in approval key is not sealed under the wallet's passkey");
    }
    let secret: Uint8Array;
    try {
      secret = await unwrapSecret(record.wrappedSecret, wrap);
    } catch (e) {
      // AES-GCM refuses: this passkey's output is not the one the key was
      // sealed under (a passkey re-created). Named, so the wallet can decide
      // to replace the key; never opened another way.
      if ((e as { name?: unknown })?.name === "OperationError") throw new SignInUvKeyUnopenableError(opts.vtaDid);
      throw e;
    }
    const signing = signingIdentity(secret);
    if (signing.did !== record.did) throw new Error("the sign-in approval key does not match its record");
    return { signing, minted: false };
  }
  const edSecret = ed25519.utils.randomSecretKey();
  const signing = signingIdentity(edSecret);
  const next: PersistedSignInUvKeyV1 = {
    did: signing.did,
    signingKid: signing.kid,
    wrappedSecret: await wrapSecret(edSecret, wrap),
    vtaDid: opts.vtaDid,
    schemaVersion: 1,
  };
  await store.put(key, next);
  return { signing, minted: true };
}

/**
 * A key to replace one that no longer opens ({@link SignInUvKeyUnopenableError}),
 * kept beside it until the VTA has taken it ({@link acceptSignInUvReplacement}).
 *
 * The same one is returned until then: an answer that was lost may mean the VTA
 * holds it already, and then only it can approve anything.
 */
export async function replacementSignInUvKey(
  store: KVStore,
  opts: { vtaDid: string; prfOutput: Uint8Array },
): Promise<SigningIdentity> {
  const key = replacementKey(opts.vtaDid);
  try {
    return (await openOrMint(store, key, opts)).signing;
  } catch (e) {
    // Made under yet another passkey, and never taken: nothing depends on it.
    if (!isSignInUvKeyUnopenable(e)) throw e;
    await store.delete(key);
    return (await openOrMint(store, key, opts)).signing;
  }
}

/** The VTA took the replacement: it is this browser's key from now on. */
export async function acceptSignInUvReplacement(store: KVStore, vtaDid: string): Promise<void> {
  const next = await store.get<PersistedSignInUvKeyV1>(replacementKey(vtaDid));
  if (!next) throw new Error("there is no replacement sign-in approval key to accept");
  await store.put(storeKey(vtaDid), next);
  await store.delete(replacementKey(vtaDid));
}

/** The VTA refused the replacement: the old record is all there is again. */
export async function dropSignInUvReplacement(store: KVStore, vtaDid: string): Promise<void> {
  await store.delete(replacementKey(vtaDid));
}

/** The approval key's DID for `vtaDid`, without unsealing it, or `null`. */
export async function signInUvKeyDid(store: KVStore, vtaDid: string): Promise<string | null> {
  return (await store.get<PersistedSignInUvKeyV1>(storeKey(vtaDid)))?.did ?? null;
}

/** Forget the approval key for `vtaDid`. Idempotent. */
export async function forgetSignInUvKey(store: KVStore, vtaDid: string): Promise<void> {
  await store.delete(storeKey(vtaDid));
  await store.delete(replacementKey(vtaDid));
}
