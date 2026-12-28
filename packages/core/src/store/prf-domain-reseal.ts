import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { base64url } from "@openvtc/vti-didcomm-js";

import {
  APPROVER_WRAP_ALGORITHM,
  ApproverPrfSecretWrap,
  hasOwnSaltMark,
  type PrfDomain,
  SIGN_IN_UV_WRAP_ALGORITHM,
  SignInUvPrfSecretWrap,
} from "./approver-prf-wrap.js";
import { assertSeedIsDid } from "./holder-identity.js";
import type { KVStore } from "./kv-store.js";
import type { SecretWrap, WrappedSecret } from "./secret-wrap.js";

// Carrying keys over to their domain's own PRF salt.
//
// Release 0.2.0 (VTI Fig) sealed every passkey-protected key under the output
// of one salt, the holder's. Since then each key domain has a salt of its own
// (`prfDomainSalt`), whose output does not open such a seal. The key inside is
// still the one the agent, or a community, knows this browser by, and an agent
// lets only that key approve its own replacement: a browser that loses it is
// locked out. So the key is kept and only its seal is replaced.
//
// This runs where the passkey ceremony ran, with both outputs of one gesture,
// so the holder's output goes nowhere else. Once a record is resealed the
// holder's output opens nothing but the holder, as intended.
//
// A record says which salt it is under: every seal made since carries the mark
// `hasOwnSaltMark` reads. One without a mark is from 0.2.0, or from a build
// between the two; which of the two outputs opens it decides, and it is marked.

type NonHolderDomain = Exclude<PrfDomain, "holder">;

interface SealedRecord {
  wrappedSecret: WrappedSecret;
  /** Sign-in approval key and VTA approver. */
  did?: string;
  /** The step-up approvers' sealing key. */
  publicKeyB64u?: string;
}

interface DomainRecords {
  prefix: string;
  algorithm: string;
  wrap(prfOutput: Uint8Array): SecretWrap;
  /** Throws unless `secret` is the key its record names. */
  check(secret: Uint8Array, record: SealedRecord): void;
}

const isSeedOfDid = (secret: Uint8Array, record: SealedRecord): void => {
  if (typeof record.did !== "string") throw new Error("a sealed key's record names no DID");
  assertSeedIsDid(secret, record.did);
};

const DOMAINS: Record<NonHolderDomain, DomainRecords> = {
  signInUv: {
    prefix: "pnm/sign-in-uv-key/v1/",
    algorithm: SIGN_IN_UV_WRAP_ALGORITHM,
    wrap: (o) => new SignInUvPrfSecretWrap(o),
    check: isSeedOfDid,
  },
  vtaApprover: {
    prefix: "pnm/approver-identity/v1/",
    algorithm: APPROVER_WRAP_ALGORITHM,
    wrap: (o) => new ApproverPrfSecretWrap(o),
    check: isSeedOfDid,
  },
  // One key, which every community's approver is sealed to; those records are
  // not under the passkey and stay as they are.
  stepUpApprover: {
    prefix: "pnm/step-up-approver/v1/seal",
    algorithm: APPROVER_WRAP_ALGORITHM,
    wrap: (o) => new ApproverPrfSecretWrap(o),
    check: (secret, record) => {
      if (base64url.encode(x25519.getPublicKey(secret)) !== record.publicKeyB64u) {
        throw new Error("the step-up approver sealing key does not match its record");
      }
    },
  },
};

async function unmarkedRecords(store: KVStore, domain: NonHolderDomain): Promise<string[]> {
  const { prefix, algorithm } = DOMAINS[domain];
  const out: string[] = [];
  for (const key of await store.keys(prefix)) {
    const wrapped = (await store.get<SealedRecord>(key))?.wrappedSecret;
    if (wrapped?.algorithm === algorithm && !hasOwnSaltMark(wrapped)) out.push(key);
  }
  return out;
}

/** Whether `domain` has a key that may still be sealed under the holder's
 *  salt, so its next ceremony should evaluate that salt too. */
export async function needsPrfReseal(store: KVStore, domain: PrfDomain): Promise<boolean> {
  return domain !== "holder" && (await unmarkedRecords(store, domain)).length > 0;
}

/** `null`: this output is not the one it was sealed under. */
async function open(wrap: SecretWrap, wrapped: WrappedSecret): Promise<Uint8Array | null> {
  try {
    return await wrap.unwrap(wrapped);
  } catch (e) {
    if ((e as { name?: unknown })?.name === "OperationError") return null;
    throw e;
  }
}

/**
 * Seal `domain`'s unmarked keys under its own output, each the same key as
 * before. `holderOutput` is the holder salt's result from the same gesture;
 * without it only keys already under the domain's output are marked.
 *
 * Each record is replaced in one write, after the new seal has been opened and
 * compared, so there is no moment without a usable record. One that neither
 * output opens (a passkey made again), or that does not match its key, is left
 * exactly as it was.
 *
 * Returns how many keys were moved off the holder's salt.
 */
export async function resealPrfDomain(
  store: KVStore,
  domain: PrfDomain,
  outputs: { domainOutput: Uint8Array; holderOutput?: Uint8Array },
): Promise<number> {
  if (domain === "holder") return 0;
  const { wrap, check } = DOMAINS[domain];
  const own = wrap(outputs.domainOutput);
  let moved = 0;
  for (const key of await unmarkedRecords(store, domain)) {
    const record = await store.get<SealedRecord>(key);
    if (!record) continue;
    let fromHolder = false;
    let secret = await open(own, record.wrappedSecret);
    if (!secret && outputs.holderOutput) {
      secret = await open(wrap(outputs.holderOutput), record.wrappedSecret);
      fromHolder = secret !== null;
    }
    if (!secret) continue;
    try {
      check(secret, record);
      const wrappedSecret = await own.wrap(secret);
      const back = wrappedSecret && (await open(own, wrappedSecret));
      const same = back?.length === secret.length && back.every((b, i) => b === secret![i]);
      back?.fill(0);
      if (!wrappedSecret || !same) throw new Error("the new seal does not open");
      // Another page may have replaced the key meanwhile; that one stands.
      const now = await store.get<SealedRecord>(key);
      if (now?.wrappedSecret.ciphertextB64u !== record.wrappedSecret.ciphertextB64u) continue;
      await store.put(key, { ...record, wrappedSecret });
      if (fromHolder) moved += 1;
    } catch (e) {
      // The others are still carried over; this one's record is unchanged.
      console.warn("[pnm store] a passkey-sealed key was left as it was:", key, e);
    } finally {
      secret.fill(0);
    }
  }
  return moved;
}
