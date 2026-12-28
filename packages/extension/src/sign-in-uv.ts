// How this browser approves wallet sign-ins at one agent, when it is not the
// PRF passkey: a PIN the agent checks (`vtaPin`) or the person's phone
// (`remoteApprover`). Runs in the offscreen document, which holds the agent
// sessions; the sign-in flow (`sign-in-flows.ts`) and the options page's
// "Sign-in approval" section both come through here.
//
// What is kept, per agent:
//   - `pnm/uv-key/enrolled/<vtaDid>`: which kind the agent holds for which
//     holder (and, for the phone, which phone). Written only after the agent
//     took the enrolment.
//   - `pnm/uv-pin/v1/<vtaDid>`: the PIN's salt and iterations.
// Never the PIN, and never K (the key derived from it): K is derived for one
// enrolment or proof and its bytes wiped once it is used.
//
// Replacing a UV key the agent already holds needs the CURRENT key's approval
// of the new one (`org.openvtc.uv-key-change`), whatever the two kinds:
//   - `vtaPin`        the current PIN's change proof;
//   - `prfSealedKey`  a decision signed by the passkey-sealed UV key, which
//                     needs this browser's passkey (its PRF output) in hand;
//   - `remoteApprover` the phone approves: the heartbeat carries
//                     `{remote: true}`, the agent asks the phone and refuses
//                     `device:uvKeyChangePending` (with a match code) until it
//                     answers, and the browser polls with the identical
//                     heartbeat (`startRemoteChange` / `pollRemoteChange`). The
//                     options page drives the polling, with its bounds; only
//                     it starts one — a sign-in never asks the phone to
//                     change its own key.
// A key this browser cannot use to approve (a passkey key it cannot open; the
// phone outside the settings page) is reported as
// `UvKeyChangeUnavailableError`, never sent to fail at the agent. The way
// on for a lost key: connect the browser again, as a new device, and disable the
// old one (`connectAgainHelp`).
//
// Both records are recoverable: every heartbeat response carries the device's
// UV key summary (`kind`, `salt`, `iterations`, `approver`, never the
// verifier), so a browser whose storage was cleared asks the agent and writes
// them back (`recoverEnrolment`).

import {
  buildUserVerificationDecision,
  buildUvConsentDecision,
  buildUvKeyChangeDecision,
  decisionPinProof,
  deviceUvRefusal,
  dropSignInUvReplacement,
  acceptSignInUvReplacement,
  isSignInUvKeyUnopenable,
  prfSealedUvKeyEnrolment,
  replacementSignInUvKey,
  signInUvKey,
  DEVICE_UV_KEY_CHANGE_BUSY,
  DEVICE_UV_KEY_CHANGE_PENDING,
  DEVICE_UV_KEY_CHANGE_PROOF_INVALID,
  DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED,
  bytesToBase64url,
  base64urlToBytes,
  clearUvPinParams,
  derivePinKey,
  pinVerifier,
  discoverSupportedTypes,
  enrolledByRelease020,
  enrolUvKey,
  keyedPinChangeProof,
  keyedPinProof,
  listUvApprovers,
  newPinSalt,
  pinChangeProof,
  pinProof,
  readUvKeySummary,
  readUvPinParams,
  remoteApproverUvKeyEnrolment,
  vtaPinUvKeyEnrolment,
  writeUvPinParams,
  UV_PIN_ITERATIONS,
  UV_PIN_MIN_LENGTH,
  meetsPinMinimum,
  type KVStore,
  type SigningIdentity,
  type TrustTaskEnvelope,
  type TrustTaskSender,
  type UvApprover,
  type UvConsent,
  type UvKeyEnrolment,
  type UvKeyChange,
  type UvKeyKind,
} from "@openvtc/pnm-core";
import { deviceList } from "@openvtc/pnm-core/admin";
import { connectAgainHelp } from "./sign-in-uv-messages.js";

const KINDS: ReadonlySet<string> = new Set<UvKeyKind>(["prfSealedKey", "vtaPin", "remoteApprover"]);

const UV_ENROLLED_PREFIX = "pnm/uv-key/enrolled/";

/** `pnm/uv-key/enrolled/<vtaDid>`: what that agent holds for this holder. */
export interface UvEnrolledRecord {
  /** The holder (this device's transport DID) it was enrolled for. */
  holderDid: string;
  /** Epoch ms. */
  at: number;
  kind: UvKeyKind;
  /** `prfSealedKey`: the UV key's DID. */
  uvDid?: string;
  /** `remoteApprover`: the phone's DID. */
  approver?: string;
}

export function uvEnrolledKey(vtaDid: string): string {
  return UV_ENROLLED_PREFIX + vtaDid;
}

/** What this module needs of the offscreen document. Injected for tests. */
export interface SignInUvDeps {
  store: KVStore;
  /** This device at `vtaDid`: its transport DID and signing key. */
  holder(vtaDid: string): Promise<{ did: string; signing: SigningIdentity }>;
  /** The device's own session with the agent. */
  session(
    vtaDid: string,
    restBaseUrl?: string,
  ): Promise<{ sender: TrustTaskSender; holder: { did: string }; service: { did: string } }>;
  /** This browser's name, for a registration the enrolment falls back to. */
  displayName(): string;
  /** Called once the agent holds an enrolment: the device is registered. */
  enrolled?(vtaDid: string, holderDid: string, at: number): Promise<void>;
  now?(): number;
}

/** A PIN the wallet will not set: too short. Said in the window's words. */
export class PinPolicyError extends Error {
  readonly code = "sign-in/pin-too-short";
  constructor() {
    super(`Use ${UV_PIN_MIN_LENGTH} or more characters.`);
    this.name = "PinPolicyError";
  }
}

/** The agent did not say which PIN proof it takes, so none was made. */
export class PinProofUnknownError extends Error {
  readonly code = "sign-in/pin-proof-unknown";
  constructor() {
    super("Your agent didn't say how it checks a PIN, so the PIN was not used. Try again.");
    this.name = "PinProofUnknownError";
  }
}

/** The PIN's salt is neither on this browser nor at the agent. */
export class PinParamsMissingError extends Error {
  readonly code = "sign-in/pin-unknown";
  constructor() {
    super("Your agent holds no PIN for this browser. Set one up again.");
    this.name = "PinParamsMissingError";
  }
}

/** Replacing the PIN: the agent needs the current PIN, and none was given.
 *  Raised before anything is sent, so no guess is spent. */
export class UvKeyChangeNeedsPinError extends Error {
  readonly code = "sign-in/uv-change-needs-pin";
  constructor() {
    super("Enter your current PIN to change how this browser approves.");
    this.name = "UvKeyChangeNeedsPinError";
  }
}

/** Replacing the passkey's UV key: the agent needs that key's approval, which
 *  only a passkey ceremony on this browser opens. */
export class UvKeyChangeNeedsPasskeyError extends Error {
  readonly code = "sign-in/uv-change-needs-passkey";
  constructor() {
    super(
      "Your agent needs your current passkey to approve this change. Use the passkey, or change how this browser " +
        `approves in Settings → Sign-in approval. If the passkey is gone: ${connectAgainHelp()}`,
    );
    this.name = "UvKeyChangeNeedsPasskeyError";
  }
}

/**
 * The agent's current UV key for this browser cannot approve its own
 * replacement from here: the phone outside Settings → Sign-in approval (only
 * there does the wallet ask the phone and wait for it), a passkey key this
 * browser can no longer open, or a kind this wallet never enrols. For a lost
 * key the only way on is to connect again as a new device. `deviceId`: this
 * browser's id at the agent, where it could be read.
 */
export class UvKeyChangeUnavailableError extends Error {
  readonly code = "sign-in/uv-change-unavailable";
  constructor(
    readonly currentKind: string | undefined,
    readonly deviceId?: string,
  ) {
    super(
      currentKind === "remoteApprover"
        ? "Your phone approves sign-ins for this browser. To change that, open Settings → Sign-in approval and " +
            `approve the change on your phone. If you no longer have the phone: ${connectAgainHelp(deviceId)}`
        : "Your agent knows this browser by an approval key this browser can't use any more, and accepts a new one " +
            `only with the old one's approval. ${connectAgainHelp(deviceId)}`,
    );
    this.name = "UvKeyChangeUnavailableError";
  }
}

/** A poll for a phone-approved change this browser is not waiting on: never
 *  started, cancelled, already settled, or lost with the offscreen document. */
export class UvKeyChangeNotPendingError extends Error {
  readonly code = "sign-in/uv-change-not-pending";
  constructor() {
    super("This browser isn't waiting for your phone to approve a change. Start the change again.");
    this.name = "UvKeyChangeNotPendingError";
  }
}

/** What this browser has in hand to approve replacing the current UV key. */
export interface CurrentUvApproval {
  /** The current PIN (`vtaPin`). */
  pin?: string;
  /** The passkey-sealed UV key, opened with this approval's PRF output
   *  (`prfSealedKey`). */
  uvKey?: SigningIdentity;
}

/** The record, if it is for the holder this device is now. */
export async function uvEnrolment(deps: SignInUvDeps, vtaDid: string): Promise<UvEnrolledRecord | undefined> {
  const rec = await deps.store.get<UvEnrolledRecord>(uvEnrolledKey(vtaDid));
  if (!rec || typeof rec.kind !== "string") return undefined;
  const { did } = await deps.holder(vtaDid);
  return rec.holderDid === did ? rec : undefined;
}

async function record(deps: SignInUvDeps, vtaDid: string, rec: Omit<UvEnrolledRecord, "at">): Promise<UvEnrolledRecord> {
  const at = (deps.now ?? Date.now)();
  const full: UvEnrolledRecord = { ...rec, at };
  await deps.store.put(uvEnrolledKey(vtaDid), full);
  await deps.enrolled?.(vtaDid, rec.holderDid, at);
  return full;
}

/** Record that `vtaDid` holds the PRF-sealed UV key `uvDid` for `holderDid`. */
export function recordPrfEnrolment(deps: SignInUvDeps, vtaDid: string, holderDid: string, uvDid: string) {
  return record(deps, vtaDid, { holderDid, kind: "prfSealedKey", uvDid });
}

/** This browser's device id at the agent, for a message; `undefined` where the
 *  agent does not say. */
export async function thisDeviceId(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl?: string,
): Promise<string | undefined> {
  try {
    const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
    const { devices } = await deviceList(sender, {
      holder,
      service,
      consumerKindFilter: "companion",
      formFactorFilter: "browser",
    });
    return devices.find((d) => d.consumerDid === holder.did)?.deviceId;
  } catch {
    return undefined;
  }
}

/**
 * Make sure `vtaDid` holds this browser's passkey UV key: unseal it with
 * `prfOutput` (minting it, the first time) and enrol it unless the record says
 * that agent already holds it for this holder. `force` skips the record — for
 * when the agent says otherwise. `currentPin`: a PIN approves here now, and it
 * approves this change to the passkey.
 *
 * A key that no longer opens (the passkey was made again) is replaced, but its
 * record is given up only once the agent has taken the new key. An agent that
 * asks for the old key's approval refuses the new one, and then nothing here has
 * changed.
 */
export async function enrolPasskeyUvKey(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  prfOutput: Uint8Array,
  force = false,
  currentPin?: string,
): Promise<void> {
  let signing: SigningIdentity;
  let replacing = false;
  try {
    ({ signing } = await signInUvKey(deps.store, { vtaDid, prfOutput }));
  } catch (e) {
    if (!isSignInUvKeyUnopenable(e)) throw e;
    signing = await replacementSignInUvKey(deps.store, { vtaDid, prfOutput });
    replacing = true;
  }
  const rec = await uvEnrolment(deps, vtaDid);
  if (!force && !replacing && rec?.kind === "prfSealedKey" && rec.uvDid === signing.did) return;
  // Replacing a UV key the agent holds needs that key's approval. The key in
  // hand signs it: when it is the one the agent holds (a record lost, a forced
  // re-enrol) that is the approval, and when the agent holds none it is ignored.
  let holderDid: string;
  try {
    holderDid = await enrolWithApproval(deps, vtaDid, restBaseUrl, prfSealedUvKeyEnrolment(signing.did), {
      ...approval(currentPin, signing),
    });
  } catch (e) {
    if (currentPin || deviceUvRefusal(e)?.code !== DEVICE_UV_KEY_CHANGE_PROOF_INVALID) throw e;
    // The agent holds neither this key nor an approval it takes.
    if (replacing) await dropSignInUvReplacement(deps.store, vtaDid);
    throw new UvKeyChangeUnavailableError("prfSealedKey", await thisDeviceId(deps, vtaDid, restBaseUrl));
  }
  if (replacing) await acceptSignInUvReplacement(deps.store, vtaDid);
  if (currentPin) await clearUvPinParams(deps.store, vtaDid);
  await recordPrfEnrolment(deps, vtaDid, holderDid, signing.did);
}

/**
 * What the agent holds for this device, written back here: the record, and a
 * PIN's salt and iterations. For a browser whose storage was cleared.
 * `undefined`: the agent holds no UV key this wallet uses.
 */
export async function recoverEnrolment(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl?: string,
): Promise<UvEnrolledRecord | undefined> {
  const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
  const summary = await readUvKeySummary(sender, { holder, service });
  if (!summary || !KINDS.has(summary.kind)) return undefined;
  const kind = summary.kind as UvKeyKind;
  if (kind === "vtaPin") {
    if (!summary.salt || summary.iterations === undefined) return undefined;
    await writeUvPinParams(deps.store, vtaDid, { salt: summary.salt, iterations: summary.iterations });
  }
  return record(deps, vtaDid, {
    holderDid: holder.did,
    kind,
    ...(kind === "remoteApprover" && summary.approver ? { approver: summary.approver } : {}),
    ...(kind === "prfSealedKey" && summary.did ? { uvDid: summary.did } : {}),
  });
}

/** This agent's record, asking the agent when this browser has none. */
export async function uvEnrolmentOrRecovered(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl?: string,
): Promise<UvEnrolledRecord | undefined> {
  return (await uvEnrolment(deps, vtaDid)) ?? recoverEnrolment(deps, vtaDid, restBaseUrl);
}

const SIGN_TRUST_TASK = "https://trusttasks.org/spec/vault/sign-trust-task/";

/**
 * Whether the agent takes a signature as the PIN's proof. Agents of release VTI
 * Fig take only the keyed proof that came before it, and serve
 * `vault/sign-trust-task` no higher than 0.3.
 *
 * Asked of the agent over the device's own session each time a proof is made, as
 * it may have been updated since. An agent that does not answer, or names no
 * version at all, gets no proof: the older one is never a fallback, so a lost or
 * failed answer cannot bring it back.
 */
export async function takesSignedPinProof(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
): Promise<boolean> {
  const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
  const { supportedTypes } = await discoverSupportedTypes(sender, {
    holder,
    service,
    patterns: ["vault/sign-trust-task/*"],
  });
  const versions = supportedTypes.flatMap(({ type }) => {
    const v = type.startsWith(SIGN_TRUST_TASK) ? /^(\d+)\.(\d+)$/.exec(type.slice(SIGN_TRUST_TASK.length)) : null;
    return v ? [{ major: Number(v[1]), minor: Number(v[2]) }] : [];
  });
  if (versions.length === 0) throw new PinProofUnknownError();
  return versions.some((v) => v.major > 0 || v.minor >= 4);
}

/** K from `pin` and this agent's salt (recovered from the agent when this
 *  browser lost it), for `use`; wiped after. */
async function withStoredPinKey<T>(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  pin: string,
  use: (k: Uint8Array, salt: Uint8Array) => Promise<T>,
): Promise<T> {
  let params = await readUvPinParams(deps.store, vtaDid);
  if (!params) {
    await recoverEnrolment(deps, vtaDid, restBaseUrl);
    params = await readUvPinParams(deps.store, vtaDid);
  }
  if (!params) throw new PinParamsMissingError();
  const salt = base64urlToBytes(params.salt);
  const k = await derivePinKey(pin, salt, params.iterations);
  try {
    return await use(k, salt);
  } finally {
    k.fill(0);
  }
}

/**
 * The current key's approval of `enrolment` (`org.openvtc.uv-key-change`), by
 * the kind the agent holds now. `undefined` kind: nothing to replace.
 */
async function changeApproval(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  serviceDid: string,
  holderDid: string,
  kind: string | undefined,
  enrolment: UvKeyEnrolment,
  current: CurrentUvApproval,
): Promise<UvKeyChange | undefined> {
  switch (kind) {
    case undefined:
      return undefined;
    case "vtaPin": {
      if (!current.pin) throw new UvKeyChangeNeedsPinError();
      const signed = await takesSignedPinProof(deps, vtaDid, restBaseUrl);
      const pinProof = await withStoredPinKey(deps, vtaDid, restBaseUrl, current.pin, (k, salt) =>
        signed ? pinChangeProof(k, enrolment) : keyedPinChangeProof(k, salt, enrolment),
      );
      return { pinProof };
    }
    case "prfSealedKey":
      if (!current.uvKey) throw new UvKeyChangeNeedsPasskeyError();
      // Over this device's DID — the holder the heartbeat is sent as, which
      // the agent checks the decision against.
      return {
        decision: await buildUvKeyChangeDecision({
          signer: current.uvKey,
          vtaDid: serviceDid,
          deviceDid: holderDid,
          enrolment,
        }),
      };
    default:
      // `remoteApprover`: only the phone approves, and only the settings page
      // asks it (`startRemoteChange`); `hardwareKey`/`webauthn`: never
      // enrolled by this wallet, so nothing here holds them.
      throw new UvKeyChangeUnavailableError(kind);
  }
}

/**
 * Send `enrolment` to the agent, with the current key's approval when the
 * agent already holds one. The kind is read from this browser's record; if
 * the agent says a proof was needed after all (a record lost or stale), its
 * own account of the device is fetched and the enrolment tried once more with
 * the approval that kind needs.
 */
export async function enrolWithApproval(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  enrolment: UvKeyEnrolment,
  current: CurrentUvApproval = {},
): Promise<string> {
  const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
  const send = async (kind: string | undefined) => {
    const change = await changeApproval(deps, vtaDid, restBaseUrl, service.did, holder.did, kind, enrolment, current);
    try {
      await enrolUvKey(sender, {
        holder,
        service,
        enrolment,
        displayName: deps.displayName(),
        ...(change ? { change } : {}),
      });
    } catch (err) {
      // No word from the agent: the change may have been applied, and the salt
      // kept here be the old PIN's. A proof made with it would cost a guess, so
      // it is forgotten and read from the agent the next time. A refusal
      // changed nothing.
      if (!deviceUvRefusal(err)) await clearUvPinParams(deps.store, vtaDid);
      throw err;
    }
  };
  const recorded = (await uvEnrolment(deps, vtaDid))?.kind;
  try {
    await send(recorded);
  } catch (err) {
    if (deviceUvRefusal(err)?.code !== DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED) throw err;
    const summary = await readUvKeySummary(sender, { holder, service });
    if (!summary || summary.kind === recorded) throw err;
    if (KINDS.has(summary.kind)) await recoverEnrolment(deps, vtaDid, restBaseUrl);
    await send(summary.kind);
  }
  return holder.did;
}

/**
 * Make `newPin` how this browser approves at `vtaDid`. `currentPin` is needed
 * when the agent holds a PIN already (changing it).
 *
 * Returns K too, so a sign-in that sets its PIN makes its first proof without
 * deriving it twice. The caller owns those bytes and wipes them (`fill(0)`)
 * once that proof is made; they are wiped here if the enrolment fails.
 */
export async function enrolPin(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  newPin: string,
  currentPin?: string,
  currentUvKey?: SigningIdentity,
): Promise<{ record: UvEnrolledRecord; key: Uint8Array }> {
  if (!meetsPinMinimum(newPin)) throw new PinPolicyError();
  const salt = newPinSalt();
  const iterations = UV_PIN_ITERATIONS;
  const key = await derivePinKey(newPin, salt, iterations);
  try {
    const holderDid = await enrolWithApproval(
      deps,
      vtaDid,
      restBaseUrl,
      vtaPinUvKeyEnrolment({ salt, iterations, verifier: await pinVerifier(key) }),
      approval(currentPin, currentUvKey),
    );
    // Only once the agent took it: a refused change keeps the old PIN working.
    await writeUvPinParams(deps.store, vtaDid, { salt: bytesToBase64url(salt), iterations });
    return { record: await record(deps, vtaDid, { holderDid, kind: "vtaPin" }), key };
  } catch (err) {
    key.fill(0);
    throw err;
  }
}

/**
 * Enrol `pin` again, the same PIN, if this wallet's release 0.2.0 set it at an
 * agent that is still of release VTI Fig. That enrolment stops working when the
 * agent is updated; the new one goes on (`uv-pin.ts`).
 *
 * Called with a PIN the agent has just accepted, so it costs no guess. Best
 * effort: whatever fails, the sign-in it follows stands and the next one tries
 * again.
 */
export async function renewPinOfRelease020(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  pin: string,
): Promise<boolean> {
  try {
    const params = await readUvPinParams(deps.store, vtaDid);
    if (!params || !enrolledByRelease020(base64urlToBytes(params.salt))) return false;
    if (await takesSignedPinProof(deps, vtaDid, restBaseUrl)) return false;
    (await enrolPin(deps, vtaDid, restBaseUrl, pin, pin)).key.fill(0);
    return true;
  } catch (err) {
    console.warn("[pnm sign-in] the PIN was not renewed at", vtaDid, err instanceof Error ? err.name : "");
    return false;
  }
}

/** Make the phone `approver` how this browser approves at `vtaDid`. */
export async function enrolPhone(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  approver: string,
  currentPin?: string,
  currentUvKey?: SigningIdentity,
): Promise<UvEnrolledRecord> {
  const holderDid = await enrolWithApproval(
    deps,
    vtaDid,
    restBaseUrl,
    remoteApproverUvKeyEnrolment(approver),
    approval(currentPin, currentUvKey),
  );
  await clearUvPinParams(deps.store, vtaDid);
  return record(deps, vtaDid, { holderDid, kind: "remoteApprover", approver });
}

// ── Replacing a remoteApprover key: the phone approves ─────────────────────

/** What a phone-approved change is changing to. */
export type RemoteChangeTarget = { to: "vtaPin"; newPin: string } | { to: "remoteApprover"; approver: string };

/** Where a phone-approved change stands after one heartbeat. */
export type RemoteChangeStep =
  /** The phone has been asked and has not answered. `expiresAt`: epoch s. */
  | { state: "pending"; matchCode?: string; expiresAt?: number }
  /** The agent applied the change. */
  | { state: "done"; record: UvEnrolledRecord };

/** How long a started change is kept to poll: the agent's 180 s request plus
 *  the 120 s it keeps the phone's decision for collection. Past this every
 *  poll would be refused, so the enrolment is dropped. */
export const REMOTE_CHANGE_HOLD_MS = 300_000;

interface PendingRemoteChange {
  holderDid: string;
  /** Sent byte-identical on every poll: a different enrolment is a different
   *  request at the agent (and rings the phone again). */
  enrolment: UvKeyEnrolment;
  /** Epoch ms. */
  until: number;
}

// In the offscreen document's memory only, per agent: the enrolment holds no
// secret (a PIN's salt and public verifier at most), and a document that dies
// mid-wait loses it — the next poll says to start again.
const pendingRemote = new Map<string, PendingRemoteChange>();

/**
 * Ask the phone that approves for this browser at `vtaDid` to approve
 * `target`: builds the new enrolment once, keeps it for the polls, and sends
 * the first heartbeat. The agent raises the request on the phone and refuses
 * `uvKeyChangePending` with the match code; an agent that applies the change
 * at once (one that does not gate a phone's key on the phone) answers `done`.
 */
export async function startRemoteChange(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  target: RemoteChangeTarget,
): Promise<RemoteChangeStep> {
  let enrolment: UvKeyEnrolment;
  if (target.to === "vtaPin") {
    if (!meetsPinMinimum(target.newPin)) throw new PinPolicyError();
    const salt = newPinSalt();
    const key = await derivePinKey(target.newPin, salt, UV_PIN_ITERATIONS);
    try {
      enrolment = vtaPinUvKeyEnrolment({ salt, iterations: UV_PIN_ITERATIONS, verifier: await pinVerifier(key) });
    } finally {
      key.fill(0);
    }
  } else {
    enrolment = remoteApproverUvKeyEnrolment(target.approver);
  }
  const { did } = await deps.holder(vtaDid);
  pendingRemote.set(vtaDid, { holderDid: did, enrolment, until: (deps.now ?? Date.now)() + REMOTE_CHANGE_HOLD_MS });
  return pollRemoteChange(deps, vtaDid, restBaseUrl);
}

/**
 * Send the started change's identical heartbeat once more. `pending` while the
 * phone has not answered; `done` once the agent took the phone's approval and
 * applied it. Every other refusal (declined, expired, too many, the approval
 * invalid) settles the change and is thrown, except `uvKeyChangeBusy` — a
 * concurrent poll raised the request and it has since been answered or lapsed
 * — which keeps it for the caller to retry.
 */
export async function pollRemoteChange(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
): Promise<RemoteChangeStep> {
  const p = pendingRemote.get(vtaDid);
  if (!p || p.until < (deps.now ?? Date.now)()) {
    pendingRemote.delete(vtaDid);
    throw new UvKeyChangeNotPendingError();
  }
  let holderDid: string;
  try {
    const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
    // A holder rotated since the start is another device at the agent.
    if (holder.did !== p.holderDid) throw new UvKeyChangeNotPendingError();
    holderDid = holder.did;
    await enrolUvKey(sender, {
      holder,
      service,
      enrolment: p.enrolment,
      displayName: deps.displayName(),
      change: { remote: true },
    });
  } catch (err) {
    const r = deviceUvRefusal(err);
    if (r?.code === DEVICE_UV_KEY_CHANGE_PENDING) {
      return {
        state: "pending",
        ...(r.matchCode !== undefined ? { matchCode: r.matchCode } : {}),
        ...(r.expiresAt !== undefined ? { expiresAt: r.expiresAt } : {}),
      };
    }
    if (r?.code !== DEVICE_UV_KEY_CHANGE_BUSY) pendingRemote.delete(vtaDid);
    throw err;
  }
  pendingRemote.delete(vtaDid);
  const e = p.enrolment;
  if (e.kind === "vtaPin") {
    await writeUvPinParams(deps.store, vtaDid, { salt: e.salt, iterations: e.iterations });
    return { state: "done", record: await record(deps, vtaDid, { holderDid, kind: "vtaPin" }) };
  }
  await clearUvPinParams(deps.store, vtaDid);
  const approver = e.kind === "remoteApprover" ? e.approver : undefined;
  return {
    state: "done",
    record: await record(deps, vtaDid, { holderDid, kind: e.kind, ...(approver ? { approver } : {}) }),
  };
}

/** Stop waiting on the phone at `vtaDid`. Nothing is sent: the agent's
 *  request lapses on its own, and a late approval is never collected, because
 *  only a poll with this enrolment would collect it. */
export function cancelRemoteChange(vtaDid: string): void {
  pendingRemote.delete(vtaDid);
}

function approval(pin: string | undefined, uvKey: SigningIdentity | undefined): CurrentUvApproval {
  return { ...(pin ? { pin } : {}), ...(uvKey ? { uvKey } : {}) };
}

/**
 * `ext["org.openvtc.uv-consent"]` for a PIN approval of grant digest `D`: a
 * decision signed by this device's transport key, and the PIN's proof. `key`:
 * K already in hand (the PIN was just set); it is the caller's to wipe.
 */
export async function pinConsent(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  serviceDid: string,
  pin: string,
  payloadDigest: string,
  key?: Uint8Array,
): Promise<UvConsent> {
  const signed = await takesSignedPinProof(deps, vtaDid, restBaseUrl);
  const prove = (k: Uint8Array, salt: Uint8Array) =>
    signed ? pinProof(k, payloadDigest) : keyedPinProof(k, salt, payloadDigest);
  // K in hand: the PIN was just set, and its salt is recorded.
  const params = key ? await readUvPinParams(deps.store, vtaDid) : undefined;
  if (key && !params) throw new PinParamsMissingError();
  const proof =
    key && params
      ? await prove(key, base64urlToBytes(params.salt))
      : await withStoredPinKey(deps, vtaDid, restBaseUrl, pin, prove);
  const { signing } = await deps.holder(vtaDid);
  const decision: TrustTaskEnvelope = await buildUvConsentDecision({
    uvKey: signing,
    vtaDid: serviceDid,
    payloadDigest,
  });
  return { decision, pinProof: proof };
}

/**
 * `vault/sign-trust-task/0.4` `userVerification` for a PIN approval of the
 * envelope whose digest is `payloadDigest` (item 7a form 1): a
 * `task-consent/decision/0.3` signed by this device's transport key, carrying
 * `evidence: {kind: "pin", proof}` — the PIN seed's signature over the
 * decision/0.3 PIN message (`task-consent/decision/0.3/pin|<VTA DID>|<D>|<D>`).
 * `key`: K already in hand (the PIN was just set); it is the caller's to wipe.
 * The proof is never kept or logged; it lives in the returned decision only.
 */
export async function pinUserVerification(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl: string | undefined,
  serviceDid: string,
  pin: string,
  payloadDigest: string,
  key?: Uint8Array,
): Promise<TrustTaskEnvelope> {
  // decision/0.3 producer item 4: a PIN shorter than six is refused at use,
  // before anything is derived from it. (A K just derived at enrolment met
  // the same floor there.)
  if (!key && !meetsPinMinimum(pin)) throw new PinPolicyError();
  const prove = (k: Uint8Array) => decisionPinProof(k, serviceDid, payloadDigest, payloadDigest);
  const proof = key ? await prove(key) : await withStoredPinKey(deps, vtaDid, restBaseUrl, pin, prove);
  const { signing } = await deps.holder(vtaDid);
  return buildUserVerificationDecision({
    signer: signing,
    vtaDid: serviceDid,
    payloadDigest,
    evidence: { kind: "pin", proof },
    ...(deps.now ? { now: deps.now() } : {}),
  });
}

/** The phones this browser may name as its approver at `vtaDid`. */
export async function approvers(
  deps: SignInUvDeps,
  vtaDid: string,
  restBaseUrl?: string,
): Promise<UvApprover[]> {
  const { sender, holder, service } = await deps.session(vtaDid, restBaseUrl);
  return listUvApprovers(sender, { holder, service });
}
