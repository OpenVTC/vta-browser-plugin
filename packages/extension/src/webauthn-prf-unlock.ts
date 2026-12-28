/// <reference types="chrome" />

/**
 * Popup-side WebAuthn-PRF unlock ceremony.
 *
 * Counterpart to `WebAuthnPrfSecretWrap`: the wrap class runs in
 * the offscreen context (it owns the cachedKey + the on-disk
 * unwrap path); this helper runs in the **popup** (visible context,
 * fresh user gesture from the click that triggered it) and gets
 * the PRF output bytes out of the WebAuthn assertion. The popup
 * then ships the bytes to offscreen via the `RUNTIME_UNLOCK_PRF`
 * bridge, where they're piped into
 * `WebAuthnPrfSecretWrap.seedCachedKeyFromPrfOutput` to populate
 * the in-memory cache.
 *
 * Why split: `navigator.credentials.get` requires a visible,
 * focused context. Offscreen pages are hidden, so calling
 * credentials.get from there hangs forever. The popup IS visible
 * during the click that opens it, so unlock works correctly here.
 * Once the offscreen has the derived AES key cached, subsequent
 * loads from offscreen don't need WebAuthn at all — the cache
 * services unwrap()s directly.
 */

import { base64url } from "@openvtc/vti-didcomm-js";
import {
  IndexedDBKVStore,
  needsPrfReseal,
  prfDomainSalt,
  resealPrfDomain,
  type KVStore,
  type PrfDomain,
} from "@openvtc/pnm-core";
import { browserOffersPrf, PRF_BROWSER_MESSAGE, PRF_NO_OUTPUT_MESSAGE } from "./webauthn-prf-wrap.js";

// Same keys WebAuthnPrfSecretWrap writes when it enrolls. Kept in
// sync by convention; both files need to agree on the slot.
const CREDENTIAL_KEY = "pnm/holder-prf/credentialId";
const SALT_KEY = "pnm/holder-prf/salt";

export interface PrfUnlockMaterial {
  /** Raw PRF output bytes from the WebAuthn assertion, for the one key domain
   *  the ceremony was run in. Sensitive: it opens that domain's key. */
  prfOutput: Uint8Array;
}

/** What the wallet unlock returns: the holder's output and, from the same
 *  gesture, the VTA approver's (so its inbox can come up without a second
 *  prompt). Absent when the authenticator returned no second result. */
export interface WalletUnlockMaterial extends PrfUnlockMaterial {
  approverPrfOutput?: Uint8Array;
}

/** Reasons unlock can fail in ways the operator can act on. */
export class PrfUnlockError extends Error {
  readonly reason: "no-enrolment" | "no-prf-output" | "cancelled" | "unexpected";
  constructor(reason: PrfUnlockError["reason"], message: string) {
    super(message);
    this.name = "PrfUnlockError";
    this.reason = reason;
  }
}

async function enrolment(
  store: KVStore,
  missing: string,
): Promise<{ credentialId: Uint8Array; root: Uint8Array }> {
  const credentialIdB64u = await store.get<string>(CREDENTIAL_KEY);
  const saltB64u = await store.get<string>(SALT_KEY);
  if (!credentialIdB64u || !saltB64u) throw new PrfUnlockError("no-enrolment", missing);
  return { credentialId: base64url.decode(credentialIdB64u), root: base64url.decode(saltB64u) };
}

/** The wallet unlock, run in the popup's context.
 *
 *  `rpId` is the extension's runtime id — must match what the enrol ceremony
 *  used in `WebAuthnPrfSecretWrap.wrap()`.
 *
 *  One gesture, two PRF evaluations: the holder's salt (the stored root, which
 *  the holder's encryption at rest was enrolled under) and the VTA approver's.
 *  Each output goes only to the key it opens. It never yields the step-up
 *  approvers' sealing key or the sign-in approval key: those have salts of
 *  their own and are opened only by their own ceremonies. */
export async function runPrfUnlockCeremony(
  rpId: string,
  store: KVStore = new IndexedDBKVStore(),
): Promise<WalletUnlockMaterial> {
  const { credentialId, root } = await enrolment(
    store,
    "Wallet isn't enrolled for encryption. Re-onboard and choose 'Encrypt with authenticator', or open Settings.",
  );
  // A random challenge: the unlock only needs a fresh gesture.
  const { first, second } = await prfCeremony(
    rpId,
    credentialId,
    await prfDomainSalt(root, "holder"),
    crypto.getRandomValues(new Uint8Array(32)),
    await prfDomainSalt(root, "vtaApprover"),
  );
  if (second) await reseal(store, "vtaApprover", second, first);
  return { prfOutput: first, ...(second ? { approverPrfOutput: second } : {}) };
}

/** Best effort: a key that could not be carried over keeps its record, and the
 *  ceremony it was found in still counts. */
async function reseal(store: KVStore, domain: PrfDomain, domainOutput: Uint8Array, holderOutput?: Uint8Array) {
  try {
    const moved = await resealPrfDomain(store, domain, { domainOutput, ...(holderOutput ? { holderOutput } : {}) });
    if (moved > 0) console.info(`[pnm passkey] ${moved} key(s) moved to the ${domain} salt`);
  } catch (e) {
    console.warn(`[pnm passkey] could not move the ${domain} keys to their own salt:`, e);
  }
}

/**
 * One ceremony in one key domain, with `challenge` (random when omitted).
 *
 * Use the domain of the key the output will wrap or open: minting or starting
 * the VTA approver is `vtaApprover`, and so on. Wrapping a key with another
 * domain's output makes it unopenable by that key's own ceremony.
 *
 * Keys of this domain that release 0.2.0 sealed under the holder's salt are
 * moved to the domain's own here: while there are any, the same gesture
 * evaluates the holder's salt too. That output opens the old seals and is wiped;
 * it is never returned.
 */
export async function runDomainCeremony(
  rpId: string,
  domain: PrfDomain,
  challenge: Uint8Array = crypto.getRandomValues(new Uint8Array(32)),
  store: KVStore = new IndexedDBKVStore(),
): Promise<PrfUnlockMaterial> {
  const { credentialId, root } = await enrolment(
    store,
    "This wallet has no passkey yet. Turn on encryption in Settings first.",
  );
  const carry = await needsPrfReseal(store, domain);
  const { first, second } = await prfCeremony(
    rpId,
    credentialId,
    await prfDomainSalt(root, domain),
    challenge,
    carry ? await prfDomainSalt(root, "holder") : undefined,
  );
  if (carry) await reseal(store, domain, first, second);
  second?.fill(0);
  return { prfOutput: first };
}

/**
 * The **VTA approver** ceremony for one task-consent decision.
 *
 * The WebAuthn `challenge` is the SHA-256 of the task's `payloadDigest`, so the
 * gesture is made while that decision is on screen. The PRF output does not
 * depend on the challenge and the assertion is not verified, so this is a
 * presence check in the `vtaApprover` domain, not a cryptographic binding to
 * the change: the output opens the approver key for any decision.
 */
export async function runApproverUnlockCeremony(
  rpId: string,
  payloadDigest: string,
): Promise<PrfUnlockMaterial> {
  const challenge = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payloadDigest)),
  );
  return runDomainCeremony(rpId, "vtaApprover", challenge);
}

/**
 * The **step-up approver** ceremony (a community's `approverSigned` step-up or
 * decision, enrolment, or the sealing key's setup), in the `stepUpApprover`
 * domain — so neither the wallet unlock nor the VTA approver's ceremony opens
 * any community's approver key.
 */
export async function runStepUpApproverCeremony(
  rpId: string,
  binding: string,
): Promise<PrfUnlockMaterial> {
  const challenge = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(binding)),
  );
  return runDomainCeremony(rpId, "stepUpApprover", challenge);
}

/** Whether this wallet has its passkey: the PRF credential the holder's
 *  encryption at rest enrols, which the other key domains reuse. */
export async function hasPrfEnrolment(): Promise<boolean> {
  const store = new IndexedDBKVStore();
  return Boolean((await store.get<string>(CREDENTIAL_KEY)) && (await store.get<string>(SALT_KEY)));
}

/**
 * The **sign-in approval** ceremony, bound to one grant, in the `signInUv`
 * domain. The WebAuthn `challenge` is the bytes the flow handed the window (the
 * UTF-8 of the grant digest, base64url).
 */
export async function runSignInApprovalCeremony(
  rpId: string,
  challengeB64u: string,
  store?: KVStore,
): Promise<PrfUnlockMaterial> {
  return runDomainCeremony(rpId, "signInUv", base64url.decode(challengeB64u), store);
}

/** Shared WebAuthn-PRF assertion: challenge in, PRF output(s) out. */
async function prfCeremony(
  rpId: string,
  credentialId: Uint8Array,
  firstSalt: Uint8Array,
  challenge: Uint8Array,
  secondSalt?: Uint8Array,
): Promise<{ first: Uint8Array; second?: Uint8Array }> {
  let assertion: PublicKeyCredential | null = null;
  try {
    assertion = (await navigator.credentials.get({
      publicKey: {
        rpId,
        challenge: challenge as BufferSource,
        allowCredentials: [
          { type: "public-key", id: credentialId as BufferSource },
        ],
        userVerification: "required",
        extensions: {
          prf: { eval: secondSalt ? { first: firstSalt, second: secondSalt } : { first: firstSalt } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch (e) {
    // `NotAllowedError` is what Chrome throws when the operator
    // dismisses the system dialog. Surface it as `cancelled` so
    // the UnlockView can re-enable the button without a scary
    // error message.
    if (e instanceof Error && e.name === "NotAllowedError") {
      throw new PrfUnlockError("cancelled", "Authenticator prompt cancelled.");
    }
    throw e;
  }

  if (!assertion) {
    throw new PrfUnlockError("cancelled", "Authenticator returned no assertion.");
  }
  const extOutputs = assertion.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer; second?: ArrayBuffer } };
  };
  const first = extOutputs.prf?.results?.first;
  if (!first) {
    // The browser's own answer first: the fix for "this browser has no PRF"
    // is a different browser, not a different key.
    throw new PrfUnlockError(
      "no-prf-output",
      (await browserOffersPrf()) === false ? PRF_BROWSER_MESSAGE : PRF_NO_OUTPUT_MESSAGE,
    );
  }
  const second = extOutputs.prf?.results?.second;
  return { first: new Uint8Array(first), ...(second ? { second: new Uint8Array(second) } : {}) };
}
