// DIDComm v2 facade over `@openvtc/vti-didcomm-js`.
//
// This module is the single seam between `@openvtc/pnm-core` and the
// underlying DIDComm implementation. It used to wrap a WASM crate;
// it now wraps the pure-JS `@openvtc/vti-didcomm-js` library. The
// public surface (Identity, pack*/unpack*, wrapForward, the type
// shapes) is kept stable so consumers only had to learn that the
// pack/unpack calls became async.
//
// Scope of the current library version: X25519 key agreement,
// ECDH-1PU+A256CBC-HS512 authcrypt and ECDH-ES anoncrypt, single
// recipient per envelope. The type surface intentionally stays
// broader than that (OKP|EC, X25519|P-256|secp256k1) because did:peer
// and P-256/secp256k1 support are landing in the library — when they
// do, this facade needs no change since it only forwards JWKs to the
// library's curve-dispatching pack/unpack.

import {
  pack as vtiPack,
  packAnoncrypt as vtiPackAnoncrypt,
  unpack as vtiUnpack,
  buildForward as vtiBuildForward,
  resolveX25519KeyAgreement as vtiResolveKeyAgreement,
  resolveMediator as vtiResolveMediator,
  resolve as vtiResolve,
  authenticateToMediator as vtiAuthenticateToMediator,
  MediatorSession as VtiMediatorSession,
  x25519,
  jwk as vtiJwk,
} from "@openvtc/vti-didcomm-js";
import type { NetPolicy } from "@openvtc/vti-didcomm-js/net-guard";
import { x25519KeyAgreement } from "@openvtc/vti-didcomm-js/verification-method";

/**
 * Egress policy for endpoints this wallet did not choose: the REST, auth and
 * WebSocket URLs a mediator's DID document advertises, and a VTA's REST base.
 *
 * Every field defaults to the strict setting, so a caller that passes nothing
 * gets https/wss on a public host — which is what makes an omitted policy safe
 * rather than merely untested. Two opt-outs exist, and since
 * `@openvtc/vti-didcomm-js` 0.8 they are independent: `allowInsecure` admits
 * `http:`/`ws:` and nothing else, so a mediator on `http://localhost` needs
 * `allowPrivate` as well. `allowHosts` narrows to named hosts.
 *
 * A refusal is a `BlockedEndpointError` carrying `code: "E_BLOCKED_ENDPOINT"`
 * — match on that, never on the message ({@link isBlockedEndpointError}).
 */
export type { NetPolicy } from "@openvtc/vti-didcomm-js/net-guard";

/**
 * The host guard run before this module resolves a DID locally.
 *
 * Everything here resolves with the local `@openvtc/vti-didcomm-js` resolver
 * and never through the user's VTA (`did/remote-resolver.ts`): these are the
 * DIDs the wallet resolves to *reach* the agent — the VTA's own document (its
 * key agreement, its advertised services) and the mediator's — and asking the
 * VTA for them would be circular. So the host each names is judged locally
 * first. `did` sits beside this module and cannot be imported here, so the
 * guard is injected: the extension registers `did`'s `guardDidHost` (the
 * egress guard, plus the DNS check where the platform has one).
 */
export type LocalDidGuard = (did: string) => Promise<void>;

let localDidGuard: LocalDidGuard | null = null;

/** Register the guard run before every local resolution here, or `null`. */
export function setLocalDidGuard(guard: LocalDidGuard | null): void {
  localDidGuard = guard;
}

async function guardLocal(did: string): Promise<void> {
  if (localDidGuard) await localDidGuard(did);
}

/**
 * Resolves a DID past the local resolver's cache; `undefined` for "nothing
 * newer". Must limit how often it fetches: a message's sender names the DID.
 */
export type LocalResolveAgain = (did: string) => Promise<Record<string, unknown> | undefined>;

/** The document {@link LocalResolveAgain} last fetched, while it is still used. */
export type NewerLocalDocument = (did: string) => Record<string, unknown> | undefined;

let localResolveAgain: LocalResolveAgain | null = null;
let newerDocument: NewerLocalDocument | null = null;

/** Register what {@link resolveSenderKey} asks before it refuses a key it does
 *  not know, and what every resolution here uses before the library's cache, or
 *  `null`. Injected for the reason {@link LocalDidGuard} is: the extension
 *  registers `did`'s `resolveLocalDidDocumentAgain` and `newerLocalDocument`. */
export function setLocalResolveAgain(again: LocalResolveAgain | null, newer: NewerLocalDocument | null = null): void {
  localResolveAgain = again;
  newerDocument = newer;
}

/** A DID resolver, in the shape the library's `resolve` option takes.
 *  Injectable so a test can prove a refused endpoint is never dialed. */
type DidDocumentResolver = (did: string) => Promise<{ didDocument?: unknown }>;

export type DidcommCurve = "X25519" | "P-256" | "secp256k1";

/** Plaintext message inputs. `id` is auto-generated as a v4 UUID when omitted. */
export interface PlaintextMessageInput {
  id?: string;
  type: string;
  from?: string;
  to?: string[];
  body: unknown;
  thid?: string;
}

/** A recipient for `packAuthcrypt` / `packAnoncrypt`. */
export interface DidcommRecipient {
  kid: string;
  jwk: PublicJwk;
}

/** Public key-agreement JWK shape. */
export interface PublicJwk {
  kty: "OKP" | "EC";
  crv: "X25519" | "P-256" | "secp256k1";
  x: string;
  y?: string;
}

/** Secret key-agreement JWK shape (must include `d`). */
export interface SecretJwk extends PublicJwk {
  d: string;
}

// Private key material is held off the Identity instance so it never
// appears on the public shape and can be dropped on `dispose()`.
interface IdentitySecret {
  kid: string;
  privateJwk: SecretJwk;
}
const SECRETS = new WeakMap<Identity, IdentitySecret>();

function requireSecret(id: Identity): IdentitySecret {
  const secret = SECRETS.get(id);
  if (!secret) {
    throw new Error("Identity has been disposed");
  }
  return secret;
}

/**
 * A DIDComm key-agreement identity: a DID, the verification-method
 * `kid` to advertise on the wire, and the X25519 secret used to
 * authcrypt/decrypt. Replaces the former WASM `Identity` class with a
 * pure-JS equivalent. `dispose()` drops the private material; the raw
 * base64url strings can't be reliably zeroized in JS, so this is a
 * best-effort release rather than a wipe.
 */
export class Identity {
  readonly did: string;
  readonly kid: string;

  private constructor(did: string, kid: string, privateJwk: SecretJwk) {
    this.did = did;
    this.kid = kid;
    SECRETS.set(this, { kid, privateJwk });
  }

  /** Mint a fresh X25519 identity for `did`. The `kid` defaults to
   *  `<did>#key-1`; callers that need a canonical key id reconstruct
   *  via `fromSecretJwk` once they've computed it. */
  static generate(did: string): Identity {
    const { privateKey, publicKey } = x25519.generateKeyPair();
    const priv = vtiJwk.privateJwk("X25519", privateKey, publicKey);
    return new Identity(did, `${did}#key-1`, {
      kty: "OKP",
      crv: "X25519",
      x: priv.x,
      d: priv.d as string,
    });
  }

  /** Reconstruct a persisted identity. */
  static fromSecretJwk(input: {
    did: string;
    kid: string;
    jwk: SecretJwk;
  }): Identity {
    if (!input.jwk.d) {
      throw new TypeError("Identity.fromSecretJwk: jwk.d (private scalar) required");
    }
    return new Identity(input.did, input.kid, { ...input.jwk });
  }

  /** Public JWK + its `kid`, for handing to a counterparty as a recipient. */
  publicJwk(): { kid: string; jwk: PublicJwk } {
    const { privateJwk } = requireSecret(this);
    const pub: PublicJwk = {
      kty: privateJwk.kty,
      crv: privateJwk.crv,
      x: privateJwk.x,
    };
    if (privateJwk.y !== undefined) pub.y = privateJwk.y;
    return { kid: this.kid, jwk: pub };
  }

  /** Persistable secret form (`{ did, kid, jwk }`). */
  secretJwk(): { did: string; kid: string; jwk: SecretJwk } {
    const { privateJwk } = requireSecret(this);
    return { did: this.did, kid: this.kid, jwk: { ...privateJwk } };
  }

  /** Drop the private key material held for this identity. */
  dispose(): void {
    SECRETS.delete(this);
  }
}

export type UnpackResult =
  | {
      kind: "encrypted";
      message: Record<string, unknown>;
      authenticated: boolean;
      /** The authcrypt sender key id (`skid`). Absent for anoncrypt. */
      sender_kid?: string;
      /** The DID of `sender_kid` — the sender the envelope authenticated,
       *  and the identity to authorise on. Absent for anoncrypt. The library
       *  (vti-didcomm-js >=0.12) refuses an authcrypt message whose `from` is
       *  not this DID, but `message.from` remains sender-written plaintext. */
      sender_did?: string;
      recipient_kid: string;
    }
  | {
      kind: "signed";
      message: Record<string, unknown>;
      signer_kid?: string;
    }
  | {
      kind: "plaintext";
      message: Record<string, unknown>;
    };

function withId<T extends { id?: string }>(message: T): T & { id: string } {
  if (message.id) return message as T & { id: string };
  return { ...message, id: globalThis.crypto.randomUUID() };
}

function singleRecipient(recipients: DidcommRecipient[]): DidcommRecipient {
  const recipient = recipients[0];
  if (recipients.length !== 1 || !recipient) {
    throw new Error(
      `DIDComm facade packs to exactly one recipient, got ${recipients.length}`,
    );
  }
  return recipient;
}

/** Build a DIDComm v2 plaintext message and return its JSON form. */
export function buildPlaintextMessage(input: PlaintextMessageInput): string {
  return JSON.stringify(withId(input));
}

/** Pack as anoncrypt — no sender identity exposed. */
export function packAnoncrypt(
  message: PlaintextMessageInput,
  recipients: DidcommRecipient[],
): Promise<string> {
  const recipient = singleRecipient(recipients);
  return vtiPackAnoncrypt({
    message: withId(message),
    recipient: { kid: recipient.kid, publicJwk: recipient.jwk },
  });
}

/**
 * Pack an already-serialized DIDComm Message JSON as anoncrypt.
 * Use this for forward-envelope composition where the inner Message
 * has fields (attachments, custom extras) that the builder shape
 * doesn't carry.
 */
export function packAnoncryptJson(
  messageJson: string,
  recipients: DidcommRecipient[],
): Promise<string> {
  const recipient = singleRecipient(recipients);
  return vtiPackAnoncrypt({
    message: JSON.parse(messageJson),
    recipient: { kid: recipient.kid, publicJwk: recipient.jwk },
  });
}

/**
 * Pack an already-serialized DIDComm Message JSON as authcrypt.
 * Sibling of `packAnoncryptJson`; needed for messages whose shape
 * exceeds the builder (attachments, custom extras) **and** whose
 * sender must be authenticated to the recipient. The
 * `pickup/3.0/delivery` envelope is the primary case.
 */
export function packAuthcryptJson(
  messageJson: string,
  sender: Identity,
  recipients: DidcommRecipient[],
): Promise<string> {
  const secret = requireSecret(sender);
  const recipient = singleRecipient(recipients);
  return vtiPack({
    message: JSON.parse(messageJson),
    sender: { kid: secret.kid, privateJwk: secret.privateJwk },
    recipient: { kid: recipient.kid, publicJwk: recipient.jwk },
  });
}

/**
 * Wrap an already-encrypted JWE in a Routing 2.0 forward envelope
 * addressed to `mediatorDid`, with `from` set so the envelope is
 * **authcrypt**-packed to the mediator. An authenticated mediator
 * relays a forward only when it can verify the sender is the
 * authenticated client, so the forward must carry a sender — an
 * anoncrypt forward is silently dropped. Returns the plaintext forward
 * Message JSON; pair with `packAuthcryptJson(_, sender, [mediator])`.
 */
export function wrapForward(
  next: string,
  from: string,
  mediatorDid: string,
  encryptedJwe: string,
): string {
  return JSON.stringify(
    vtiBuildForward({
      next,
      from,
      mediatorDid,
      innerJwe: encryptedJwe,
    }) as Record<string, unknown>,
  );
}

/**
 * Pack as authcrypt — sender authenticated to recipients. The
 * `sender` identity's private key is used to derive the sender-bound
 * KEK; only its public material reaches the wire.
 */
export function packAuthcrypt(
  message: PlaintextMessageInput,
  sender: Identity,
  recipients: DidcommRecipient[],
): Promise<string> {
  const secret = requireSecret(sender);
  const recipient = singleRecipient(recipients);
  return vtiPack({
    message: withId(message),
    sender: { kid: secret.kid, privateJwk: secret.privateJwk },
    recipient: { kid: recipient.kid, publicJwk: recipient.jwk },
  });
}

// The library matches the recipient by an exact `kid` string against
// the JWE `recipients[]`. The former WASM impl matched by key material
// (via a secrets resolver), so a holder whose stored `kid` differed
// from the one a counterparty used to address it still decrypted.
// Preserve that: if the stored kid isn't present but there's exactly
// one recipient entry, decrypt against that entry's kid. The private
// key is the real authority — a wrong key fails AES-KW unwrap
// regardless of the kid string.
function resolveRecipientKid(jweJson: string, storedKid: string): string {
  try {
    const jwe = JSON.parse(jweJson) as {
      recipients?: Array<{ header?: { kid?: string } }>;
    };
    const entries = jwe.recipients ?? [];
    if (entries.some((e) => e?.header?.kid === storedKid)) return storedKid;
    const sole = entries.length === 1 ? entries[0]?.header?.kid : undefined;
    if (typeof sole === "string") return sole;
  } catch {
    // Fall through — let the library's unpack raise the canonical
    // parse error.
  }
  return storedKid;
}

/**
 * Auto-detect format and unpack a JWE. For authcrypt pass
 * `sender_public_jwk` so the sender binding can be verified. The
 * library only produces encrypted results, so `kind` is always
 * `"encrypted"`; the union retains the other variants for API
 * stability.
 */
export async function unpackMessage(
  args: { input: string; sender_public_jwk?: PublicJwk },
  recipient: Identity,
): Promise<UnpackResult> {
  const secret = requireSecret(recipient);
  const recipientKid = resolveRecipientKid(args.input, secret.kid);
  const result = await vtiUnpack(
    args.input,
    { kid: recipientKid, privateJwk: secret.privateJwk },
    args.sender_public_jwk ? { publicJwk: args.sender_public_jwk } : undefined,
  );
  const out: Extract<UnpackResult, { kind: "encrypted" }> = {
    kind: "encrypted",
    message: result.message as Record<string, unknown>,
    authenticated: result.authenticated,
    recipient_kid: recipientKid,
  };
  if (result.senderKid) out.sender_kid = result.senderKid;
  if (result.senderDid) out.sender_did = result.senderDid;
  return out;
}

/** Identifier of the underlying DIDComm implementation. */
export function didcommCrateVersion(): string {
  return "@openvtc/vti-didcomm-js";
}

// ---------------------------------------------------------------------------
// DID resolution. did:key resolves in-tree (deterministic); did:webvh is
// fetched from its hosting service (the `did.jsonl` host named in the DID).
// These turn a DID string into the key-agreement material a DIDComm
// transport needs, so callers configure endpoints by DID rather than by
// hand-supplying keys.
// ---------------------------------------------------------------------------

function x25519PublicJwk(bytes: Uint8Array): PublicJwk {
  const okp = vtiJwk.publicJwk("X25519", bytes);
  return { kty: "OKP", crv: "X25519", x: okp.x };
}

/** A DID resolved to its X25519 key-agreement endpoint. */
export interface ResolvedKeyAgreement {
  did: string;
  keyAgreementKid: string;
  keyAgreementPublicJwk: PublicJwk;
}

/**
 * Resolve a DID to its first X25519 key-agreement verification method.
 * `kid` is the canonical verification-method id; the public JWK is the
 * X25519 key to authcrypt to. Throws if the DID has no X25519
 * key-agreement entry.
 */
export async function resolveKeyAgreement(did: string): Promise<ResolvedKeyAgreement> {
  await guardLocal(did);
  const newer = newerDocument?.(did);
  const { kid, x25519Pub } = newer
    ? x25519KeyAgreement(newer, did, { label: "didcomm" })
    : await vtiResolveKeyAgreement(did);
  return {
    did,
    keyAgreementKid: kid,
    keyAgreementPublicJwk: x25519PublicJwk(x25519Pub),
  };
}

/** The public JWK of the first X25519 key `doc` lists for key agreement. */
export function keyAgreementOf(doc: Record<string, unknown>, did: string): PublicJwk {
  return x25519PublicJwk(x25519KeyAgreement(doc, did, { label: "didcomm" }).x25519Pub);
}

/**
 * The key agreement key `skid` that a DIDComm message names as its sender's,
 * from the DID document of `did`. Throws when `did` does not list it there.
 *
 * The local resolver keeps a document for five minutes. A sender that changed
 * its keys in that time names one the kept document does not list, so the DID
 * is resolved once more before the key is refused ({@link setLocalResolveAgain}).
 */
export async function resolveSenderKey(did: string, skid: string): Promise<{ kid: string; publicJwk: PublicJwk }> {
  const keyIn = (doc: Record<string, unknown>) => {
    const { kid, x25519Pub } = x25519KeyAgreement(doc, did, { kid: skid, label: "didcomm" });
    return { kid, publicJwk: x25519PublicJwk(x25519Pub) };
  };
  const known = await resolveDidDocument(did);
  try {
    return keyIn(known);
  } catch (e) {
    const newer = await localResolveAgain?.(did);
    if (!newer) throw e;
    return keyIn(newer);
  }
}

/** A resolved mediator: key-agreement endpoint plus its transport URLs. */
export interface ResolvedMediatorEndpoint extends ResolvedKeyAgreement {
  /** WebSocket URL for live delivery (the bridge connects here). */
  websocketUrl: string;
  /** REST DIDCommMessaging endpoint. */
  restEndpoint: string;
  /** Mediator authentication endpoint. */
  authEndpoint: string;
}

/**
 * Resolve a mediator DID to its key-agreement material + transport
 * endpoints.
 *
 * The endpoints come out of a document this wallet did not write, so each one
 * is checked before anything is dialed ({@link NetPolicy}): https/wss only, no
 * credentials in the URL, and no loopback, private, link-local, CGNAT or
 * local-only host. A tampered or stale document therefore cannot downgrade the
 * transport *or* point the wallet at a machine on the user's own network.
 *
 * Throws if the mediator advertises no WebSocket endpoint, since the bridge
 * needs one for live delivery.
 */
export async function resolveMediatorEndpoint(
  mediatorDid: string,
  options: { netPolicy?: NetPolicy; resolve?: DidDocumentResolver } = {},
): Promise<ResolvedMediatorEndpoint> {
  await guardLocal(mediatorDid);
  const m = await vtiResolveMediator(mediatorDid, {
    ...(options.netPolicy ? { netPolicy: options.netPolicy } : {}),
    ...(options.resolve ? { resolve: options.resolve } : {}),
  });
  if (!m.wsEndpoint) {
    throw new Error(
      `mediator ${mediatorDid} advertises no WebSocket endpoint for live delivery`,
    );
  }
  return {
    did: m.did,
    keyAgreementKid: m.kid,
    keyAgreementPublicJwk: x25519PublicJwk(m.x25519Pub),
    websocketUrl: m.wsEndpoint,
    restEndpoint: m.restEndpoint,
    authEndpoint: m.authEndpoint,
  };
}

/** The transports a VTA advertises in its DID document. A VTA may enable
 *  REST, DIDComm, or both (runtime service management) — onboarding resolves
 *  the DID once and uses whichever is present. */
export interface VtaServices {
  /** REST base URL from the `#vta-rest` service (`type: "VTARest"`). */
  rest?: { baseUrl: string };
  /** Mediator DID from the `#vta-didcomm` service (`type: "DIDCommMessaging"`). */
  didcomm?: { mediatorDid: string };
  /** Mediator DID from the `#tsp` service (`type: "TSPTransport"`) — the
   *  mediator the VTA is a local TSP account on. Highest-priority transport. */
  tsp?: { mediatorDid: string };
}

/**
 * The mediator through which this agent reaches a wallet: the relay its
 * `DIDCommMessaging` service names, else the one its `TSPTransport` service
 * names. An inbox on that mediator receives both protocols — the session
 * multiplexes TSP and DIDComm frames on one socket — so a TSP-only agent has
 * an inbox exactly as a DIDComm one does.
 */
export function agentRelayMediator(services: VtaServices): string | undefined {
  return services.didcomm?.mediatorDid ?? services.tsp?.mediatorDid;
}

/** Whether a service's `type` — a string or a set of strings (DID Core
 *  §5.4) — includes `type`. */
function hasServiceType(svc: { type?: unknown }, type: string): boolean {
  return Array.isArray(svc.type) ? svc.type.includes(type) : svc.type === type;
}

/** Pull a mediator DID from a service endpoint, tolerating the
 *  `[{ uri }]` / `{ uri }` / bare-string encodings. */
function mediatorDidFromEndpoint(ep: unknown): string | undefined {
  if (Array.isArray(ep)) return (ep[0] as { uri?: string } | undefined)?.uri;
  if (ep && typeof ep === "object") return (ep as { uri?: string }).uri;
  if (typeof ep === "string") return ep;
  return undefined;
}

/**
 * Resolve a VTA/RP DID to its advertised transports — so a caller supplies a
 * single DID and the wallet derives the REST endpoint and/or DIDComm mediator
 * itself, rather than asking the operator for URLs. Returns whichever of
 * `#vta-rest` / `#vta-didcomm` the document carries (possibly both, possibly
 * one).
 */
/** Resolve a DID to its raw DID document (the `didDocument` field of the
 *  resolution result), locally and guarded ({@link setLocalDidGuard}). Used by
 *  TSP VID resolution to read the VTA's verification methods, which is why it
 *  never goes through the VTA. A signer's document is resolved with
 *  `did`'s `resolveDidDocumentPreferRemote` instead. Throws if the DID does
 *  not resolve. */
export async function resolveDidDocument(did: string): Promise<Record<string, unknown>> {
  await guardLocal(did);
  const newer = newerDocument?.(did);
  if (newer) return newer;
  const resolution = (await vtiResolve(did, {})) as unknown as {
    didDocument?: Record<string, unknown>;
  };
  if (!resolution.didDocument) {
    throw new Error(`could not resolve DID document for ${did}`);
  }
  return resolution.didDocument;
}

export async function resolveVtaServices(did: string): Promise<VtaServices> {
  await guardLocal(did);
  const newer = newerDocument?.(did);
  const resolution = (newer ? { didDocument: newer } : await vtiResolve(did, {})) as {
    didDocument?: { service?: Array<{ id?: string; type?: string | string[]; serviceEndpoint?: unknown }> };
  };
  const services = resolution.didDocument?.service ?? [];
  const out: VtaServices = {};

  for (const svc of services) {
    const fragment = (svc.id ?? "").split("#")[1];

    if (fragment === "vta-rest" || hasServiceType(svc, "VTARest")) {
      // `#vta-rest` serviceEndpoint is a plain URL string.
      if (typeof svc.serviceEndpoint === "string") {
        out.rest = { baseUrl: svc.serviceEndpoint };
      }
    }

    if (fragment === "vta-didcomm" || hasServiceType(svc, "DIDCommMessaging")) {
      // `#vta-didcomm` serviceEndpoint is `[{ uri: <mediator-did>, ... }]`;
      // tolerate the object and bare-string encodings too.
      const mediatorDid = mediatorDidFromEndpoint(svc.serviceEndpoint);
      // Prefer the VTA-specific fragment over a generic DIDCommMessaging entry.
      if (mediatorDid && (fragment === "vta-didcomm" || !out.didcomm)) {
        out.didcomm = { mediatorDid };
      }
    }

    // TSP is matched on `type` alone — the `#key-id` fragment is fungible. The
    // endpoint is the mediator DID the VTA is a local TSP account on.
    if (hasServiceType(svc, "TSPTransport")) {
      const mediatorDid = mediatorDidFromEndpoint(svc.serviceEndpoint);
      if (mediatorDid && !out.tsp) out.tsp = { mediatorDid };
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Authenticated mediator session. The library's MediatorSession owns the
// whole inbound path: challenge → JWT → bearer-subprotocol WebSocket →
// pickup live-delivery → unpack → thid-correlation. We expose a connect
// helper that hands back a transport-neutral handle, so the bridge layer
// in vta/ never imports the library directly.
// ---------------------------------------------------------------------------

// The library types `mediator.wsEndpoint` as nullable, because a mediator may
// advertise none. This facade requires one — live delivery is the wallet's
// whole inbound path — and `MediatorSession` refuses a missing endpoint on
// construction anyway, since its egress check runs on that URL. So the cast
// narrows the type rather than hiding a case.
interface VtiResolvedMediator {
  did: string;
  restEndpoint: string;
  wsEndpoint: string;
  authEndpoint: string;
  kid: string;
  x25519Pub: Uint8Array;
}
const authenticateToMediator = vtiAuthenticateToMediator as unknown as (args: {
  mediatorDid: string;
  clientDid: string;
  clientX25519Private: Uint8Array;
  clientX25519Public: Uint8Array;
  clientKid?: string;
  fetch?: typeof fetch;
  netPolicy?: NetPolicy;
  resolve?: DidDocumentResolver;
}) => Promise<{ accessToken: string; accessExpiresAt?: number; mediator: VtiResolvedMediator }>;

/** WebSocket constructor compatible with the library session (the
 *  browser global `WebSocket` satisfies it). */
export type WebSocketCtor = new (
  url: string,
  protocols?: string | string[],
) => unknown;

/**
 * The sender an inbound DIDComm message was authenticated as: the DID and key
 * id of the authcrypt envelope's sender key (`skid`). This — not the message's
 * `from`, which the sender writes itself — is who sent it.
 */
export interface InboundSender {
  readonly did: string;
  readonly kid: string;
}

/**
 * A live, authenticated mediator session plus the resolved endpoints
 * the DIDComm transport needs. `waitFor` resolves with the decrypted,
 * sender-authenticated reply correlated by `thid`.
 */
/**
 * `MediatorConnection.waitFor` gave up: no reply on the thread within the
 * time allowed. The request was sent, so it may have been applied; the
 * transport above reads this as a lost reply (`e.client.timeout`), which an
 * idempotent retry may resend under the same key. Typed so nothing above has
 * to match the library's message text.
 */
export class MediatorReplyTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MediatorReplyTimeoutError";
  }
}

export interface MediatorConnection {
  send(jwe: string): void;
  /** Resolve with the reply threaded to `thid`. Given `from`, only a reply
   *  whose envelope authenticated it as that DID (or one of those DIDs) is
   *  accepted: a thread id is a message id this wallet sent through the
   *  mediator, not a secret. */
  waitFor(
    thid: string,
    timeoutMs: number,
    options?: { from?: string | readonly string[] },
  ): Promise<Record<string, unknown>>;
  /** Send a raw TSP message (qb2 bytes) over the SAME socket as DIDComm. The
   *  mediator sniffs the 0xF8 magic and routes it to its TSP handler — so TSP
   *  and DIDComm share one socket per holder DID (no second socket, so no
   *  one-socket-per-DID conflict; the reply arrives back on this socket). */
  sendBinary(bytes: Uint8Array): void;
  /** Await the inbound TSP frame that `claims` recognises as this request's
   *  reply. Call this to register the waiter, then `sendBinary` (both
   *  synchronous, so no frame can arrive between them). Rejects on timeout.
   *
   *  **`claims` is not optional, and FIFO is not a substitute for it.** This
   *  used to hand the next frame to the next waiter, which was sound only
   *  while replies were the only thing arriving on the socket. They are not:
   *  the VTA pushes `task-consent` and step-up requests over the same
   *  connection, and under FIFO a push landing mid-request would be handed to
   *  that request's waiter and parsed as its reply — while the push itself
   *  vanished. The frame is opaque here (this layer holds no TSP keys), so
   *  only the caller can tell one from the other; it unpacks and matches on
   *  the Trust-Task `threadId`.
   *
   *  A frame no waiter claims is unsolicited, and goes to `onInboundTsp`. */
  awaitTspFrame(timeoutMs: number, claims: TspFrameClaim): Promise<Uint8Array>;
  close(): void;
  /** True while the underlying WebSocket is open (live delivery active).
   *
   *  Necessary for reuse, not sufficient. A socket the mediator closed while
   *  the machine slept still reads open here after wake: the close frame never
   *  arrived, and the browser can take minutes to notice the dead TCP
   *  connection. A request sent in that window goes nowhere. A warm-session
   *  holder should also check {@link expiresAt}. */
  readonly isOpen: boolean;
  /** When the mediator will close this socket, in epoch milliseconds: the
   *  expiry of the access token it was opened with. The mediator closes every
   *  socket when its token expires, so a connection past this time is dead
   *  whatever {@link isOpen} says. `undefined` when the mediator did not report
   *  an expiry. Read off the mediator's clock, so leave a margin for skew. */
  readonly expiresAt: number | undefined;
  /** Register a handler for unsolicited inbound messages (those no `waitFor`
   *  claims) — e.g. an RP-initiated `confirm` request. The handler should
   *  filter by message `type`. Replaces any previously-registered handler.
   *
   *  **Return a promise to hold the mediator's ack** (vti-didcomm-js >=0.6.2):
   *  the transport delivers first and acks only once the returned promise
   *  settles, and the ack is what makes the mediator delete its queued copy.
   *  So a handler that must not lose the message resolves only after it has
   *  durably stored it — while the mediator's copy still exists (R1.6).
   *
   *  Resolve as soon as the message is SAFE, not when the work is finished.
   *  Awaiting a human decision here would hold the ack for minutes and the
   *  mediator would redeliver throughout.
   *
   *  Delivery is at-least-once: the same message can arrive again after a
   *  reconnect, so handlers must de-duplicate.
   *
   *  `sender` is who the envelope authenticated. Authorise on `sender.did`,
   *  never on `message.from`. */
  onInbound(
    handler: (
      message: Record<string, unknown>,
      thid: string,
      sender: InboundSender,
    ) => void | Promise<void>,
  ): void;
  /** Register a handler for inbound **TSP** frames no waiter claimed — the
   *  executor-initiated requests (`task-consent`, step-up) that arrive over
   *  TSP rather than DIDComm. Replaces any previously-registered handler.
   *
   *  Receives the raw qb2 bytes, still sealed: this layer holds no TSP keys.
   *  `unpackInboundTsp` (`vta/tsp-inbound.ts`) is what turns them into a
   *  verified message, resolving the sender's keys from the VID the frame
   *  names in cleartext and then *proving* it on unpack.
   *
   *  The same R1.6 contract as {@link onInbound}: awaited before the frame is
   *  acked (vti-didcomm-js >=0.7.0), so resolve once the message is durably
   *  stored — not when the work is finished. A throw withholds the ack and the
   *  mediator redelivers, so handlers must de-duplicate. */
  onInboundTsp(handler: (bytes: Uint8Array) => void | Promise<void>): void;
  /** Listen for frames the **mediator itself** sent that no waiter claimed —
   *  traffic-monitor batches, and replies whose waiter already gave up.
   *  Returns an unsubscribe function. Any number may listen.
   *
   *  These never reach {@link onInbound}. That handler persists everything it
   *  is given before the ack (R1.6), which is right for mail from a peer and
   *  wrong for telemetry arriving once a second — and the mediator's frames
   *  need no such protection: a monitor batch is never stored, so there is no
   *  queued copy for an ack to delete (vti-didcomm-js >=0.11.0). */
  onMediatorFrame(
    listener: (message: Record<string, unknown>) => void,
  ): () => void;
  /** Resolved VTA key-agreement endpoint (inner authcrypt target). */
  vta: ResolvedKeyAgreement;
  /** Resolved mediator key-agreement endpoint (forward-envelope target). */
  mediator: ResolvedKeyAgreement;
}

/**
 * Decides whether an inbound TSP frame is the reply to one outstanding
 * request.
 *
 * The connection layer holds no TSP keys — a frame is opaque bytes to it — so
 * recognising a reply is necessarily the caller's job. `TspChannel` unpacks
 * with the VTA keys it addressed and matches the Trust-Task `threadId`, which
 * threads to the request `id` exactly as DIDComm's `thid ?? id` does.
 *
 * Return `false` (or throw) for anything not yours: an unclaimed frame is
 * offered to the next waiter, and finally to the unsolicited-inbound handler.
 */
export type TspFrameClaim = (bytes: Uint8Array) => boolean | Promise<boolean>;

export interface ConnectMediatorSessionOptions {
  /** Holder identity (its X25519 key authenticates to the mediator). */
  holder: Identity;
  /** Mediator DID — resolved + authenticated against. */
  mediatorDid: string;
  /** VTA DID — resolved so its replies unpack by skid. */
  vtaDid: string;
  /** fetch impl for the mediator auth handshake. */
  fetch?: typeof fetch;
  /** WebSocket ctor (defaults to globalThis.WebSocket). */
  webSocketImpl?: WebSocketCtor;
  /** Egress policy for the endpoints the mediator's DID document advertises —
   *  REST, auth and WebSocket. Strict by default (https/wss, public hosts); a
   *  dev build pointed at a mediator on localhost needs **both**
   *  `allowInsecure` and `allowPrivate`. See {@link NetPolicy}. */
  netPolicy?: NetPolicy;
  /** DID resolver override. A test seam, named as in `verifyDid`: it lets a
   *  test prove that a refused endpoint is never dialed. */
  resolve?: DidDocumentResolver;
  /** Called once if the socket drops unexpectedly (not via `close()`).
   *  A warm-session holder uses this to evict + reconnect. */
  onClose?: () => void;
  /** Called when a request sent on this connection gets no reply in time (a
   *  TSP `awaitTspFrame` or DIDComm `waitFor` timeout). The request still
   *  fails. This only tells the holder the socket may be dead without having
   *  closed, so it can stop handing it to the next request. */
  onReplyTimeout?: () => void;
}

/**
 * Authenticate to the mediator and open a live-delivery session.
 * Resolves once the WebSocket is open and live delivery is enabled.
 * The returned handle's `send`/`waitFor` drive request/response over
 * the mediator; `close()` tears the socket down.
 */
export async function connectMediatorSession(
  opts: ConnectMediatorSessionOptions,
): Promise<MediatorConnection> {
  const secret = requireSecret(opts.holder);
  const okp = secret.privateJwk as {
    kty: "OKP";
    crv: "X25519";
    x: string;
    d: string;
  };
  const clientPrivate = vtiJwk.rawPrivate(okp);
  const clientPublic = vtiJwk.rawPublic(okp);

  await guardLocal(opts.mediatorDid);
  const auth = await authenticateToMediator({
    mediatorDid: opts.mediatorDid,
    clientDid: opts.holder.did,
    clientX25519Private: clientPrivate,
    clientX25519Public: clientPublic,
    clientKid: opts.holder.kid,
    ...(opts.netPolicy ? { netPolicy: opts.netPolicy } : {}),
    ...(opts.resolve ? { resolve: opts.resolve } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });

  const vta = await resolveKeyAgreement(opts.vtaDid);

  // Seed the VTA's key so its replies unpack by skid; resolve any other
  // sender on demand. Each key carries its full id: the library selects the
  // sender key by the exact `skid` (vti-didcomm-js >=0.12), so the key id it
  // reports is the one the envelope was authenticated with.
  const senderKeys = new Map<string, { kid: string; publicJwk: PublicJwk }>([
    [opts.vtaDid, { kid: vta.keyAgreementKid, publicJwk: vta.keyAgreementPublicJwk }],
  ]);

  // FIFO queue of TSP-reply waiters. A TSP frame the mediator multiplexes onto
  // this socket resolves the oldest waiter; frames with no waiter (flush-on-
  // connect stragglers) are discarded. TspChannel validates sender/envelope, so
  // a mis-delivered frame fails the op rather than being silently accepted.
  const tspWaiters: Array<{
    resolve: (b: Uint8Array) => void;
    reject: (e: Error) => void;
    claims: TspFrameClaim;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  let inboundTspHandler: ((bytes: Uint8Array) => void | Promise<void>) | undefined;
  const mediatorListeners = new Set<(message: Record<string, unknown>) => void>();
  const rejectTspWaiters = (err: Error) => {
    while (tspWaiters.length) {
      const w = tspWaiters.shift()!;
      clearTimeout(w.timer);
      w.reject(err);
    }
  };

  const session = new VtiMediatorSession({
    mediator: auth.mediator,
    mediatorJwt: auth.accessToken,
    client: {
      did: opts.holder.did,
      kid: opts.holder.kid,
      privateKey: clientPrivate,
      publicKey: clientPublic,
    },
    senderKeys,
    // Called with the frame's `skid`; returns that exact keyAgreement key of
    // the DID, or throws.
    resolveSender: resolveSenderKey,
    // Awaited by the transport before it acks (vti-didcomm-js >=0.7.0), so
    // everything this does happens while the mediator still holds its copy —
    // the same R1.6 ordering `onInbound` gets. A throw withholds the ack and
    // the frame is redelivered.
    onTspFrame: async (bytes: Uint8Array) => {
      // Offer the frame to each outstanding request in turn; the first that
      // recognises it as its own reply takes it. Ordered, not FIFO: a waiter
      // only claims a frame it can unpack AND whose `threadId` threads to its
      // request, so a push arriving mid-request falls through to the inbound
      // handler instead of being consumed as somebody's answer.
      //
      // Another frame may settle a request, or its time may run out, while a
      // claim is awaited: go through a copy, and find each request by itself.
      for (const w of [...tspWaiters]) {
        if (!tspWaiters.includes(w)) continue;
        let claimed = false;
        try {
          claimed = await w.claims(bytes);
        } catch {
          // A claim predicate that throws has not claimed anything. It must
          // not take down the frame for every other consumer.
          claimed = false;
        }
        const i = tspWaiters.indexOf(w);
        if (claimed && i >= 0) {
          tspWaiters.splice(i, 1);
          clearTimeout(w.timer);
          w.resolve(bytes);
          return;
        }
      }
      // Unclaimed: an executor-initiated request (task-consent, step-up).
      // Awaited so a handler that persists finishes before the ack.
      if (inboundTspHandler) await inboundTspHandler(bytes);
    },
    // Frames from the mediator's own DID go to their listeners and never to
    // `onMessage`, whose handler persists before acking. A throwing listener
    // is isolated so one bad consumer cannot starve the rest.
    onMediatorMessage: (message: object) => {
      for (const l of mediatorListeners) {
        try {
          l(message as Record<string, unknown>);
        } catch (err) {
          console.warn("[mediator] a mediator-frame listener threw:", err);
        }
      }
    },
    // The same policy the auth handshake ran under. The session checks
    // `wsEndpoint` when it is constructed and again before every socket open,
    // so a document whose WebSocket URL names a private host is refused here
    // instead of being handed this wallet's mediator JWT.
    ...(opts.netPolicy ? { netPolicy: opts.netPolicy } : {}),
    ...(opts.onClose ? { onClose: opts.onClose } : {}),
    ...(opts.webSocketImpl ? { WebSocketImpl: opts.webSocketImpl } : {}),
  });
  await session.connect();

  const liveSession = session as unknown as { isOpen: boolean };
  return {
    send: (jwe: string) => session.send(jwe),
    waitFor: async (thid, timeoutMs, options) => {
      try {
        const { message } = await session.waitFor(thid, timeoutMs, options?.from ? { from: options.from } : {});
        return message as Record<string, unknown>;
      } catch (err) {
        // Only a timeout. A closed session has already reported itself through
        // `onClose`.
        // The library's only signal is its message (vti-didcomm-js
        // `mediator-transport.js` `waitFor`); read once, here, into a type.
        if (/timeout waiting for response/.test((err as Error)?.message ?? "")) {
          opts.onReplyTimeout?.();
          throw new MediatorReplyTimeoutError((err as Error).message);
        }
        throw err;
      }
    },
    sendBinary: (bytes: Uint8Array) => session.sendBinary(bytes),
    awaitTspFrame: (timeoutMs: number, claims: TspFrameClaim) =>
      new Promise<Uint8Array>((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = tspWaiters.indexOf(waiter);
          if (i >= 0) tspWaiters.splice(i, 1);
          reject(new Error("timed out awaiting reply frame"));
          opts.onReplyTimeout?.();
        }, timeoutMs);
        const waiter = { resolve, reject, claims, timer };
        tspWaiters.push(waiter);
      }),
    close: () => {
      rejectTspWaiters(new Error("mediator session closed"));
      session.close();
    },
    get isOpen() {
      return liveSession.isOpen;
    },
    expiresAt: typeof auth.accessExpiresAt === "number" ? auth.accessExpiresAt * 1000 : undefined,
    // The session reads `onMessage` dynamically on each inbound frame, so a
    // post-connect assignment takes effect immediately.
    onInbound: (handler) => {
      (session as unknown as { onMessage: typeof handler }).onMessage = handler;
    },
    onInboundTsp: (handler) => {
      inboundTspHandler = handler;
    },
    onMediatorFrame: (listener) => {
      mediatorListeners.add(listener);
      return () => {
        mediatorListeners.delete(listener);
      };
    },
    vta,
    mediator: {
      did: auth.mediator.did,
      keyAgreementKid: auth.mediator.kid,
      keyAgreementPublicJwk: x25519PublicJwk(auth.mediator.x25519Pub),
    },
  };
}

// ---------------------------------------------------------------------------
// Smoke helper — exercises pack→unpack round-trip end-to-end. Useful
// from the PWA console to validate the crypto path works. Not for
// production use.
// ---------------------------------------------------------------------------

export interface SmokeRoundtripResult {
  ok: boolean;
  packedLength: number;
  recoveredMessageType: string | undefined;
  authenticated: boolean | undefined;
  error?: string;
}

export async function smokeAuthcryptRoundtrip(): Promise<SmokeRoundtripResult> {
  let alice: Identity | null = null;
  let bob: Identity | null = null;
  try {
    alice = Identity.generate("did:example:alice");
    bob = Identity.generate("did:example:bob");
    const bobPub = bob.publicJwk();
    const alicePub = alice.publicJwk();

    const packed = await packAuthcrypt(
      {
        type: "https://didcomm.org/basicmessage/2.0/message",
        from: alice.did,
        to: [bob.did],
        body: { content: "hello from the vti-didcomm-js smoke test" },
      },
      alice,
      [bobPub],
    );

    const out = await unpackMessage(
      { input: packed, sender_public_jwk: alicePub.jwk },
      bob,
    );
    if (out.kind !== "encrypted") {
      return {
        ok: false,
        packedLength: packed.length,
        recoveredMessageType: undefined,
        authenticated: undefined,
        error: `unexpected kind ${out.kind}`,
      };
    }
    return {
      ok: true,
      packedLength: packed.length,
      recoveredMessageType: out.message["type"] as string | undefined,
      authenticated: out.authenticated,
    };
  } catch (err) {
    return {
      ok: false,
      packedLength: 0,
      recoveredMessageType: undefined,
      authenticated: undefined,
      error: (err as Error).message,
    };
  } finally {
    alice?.dispose();
    bob?.dispose();
  }
}
