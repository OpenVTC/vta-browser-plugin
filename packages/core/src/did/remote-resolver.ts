// DID resolution through the user's own VTA (`vta/dids/resolve/0.1`).
//
// A host-named DID — `did:webvh`, `did:webs`, `did:web` — names the host its
// document is fetched from, and the wallet resolves DIDs it did not choose (the
// consent prompt resolves whatever `rpDid` a page hands it). `egress-guard.ts`
// judges that host before anything is fetched, but on Chrome an extension has
// no DNS API: a public name that *resolves* to a private address passes the
// text check and the browser fetches it (DNS rebinding, SEC-4045).
//
// The VTA resolves under a public-hosts-only egress policy that sees the
// address, so when the wallet has a VTA that serves the task this module sends
// the resolution there and the browser contacts no DID host at all.
//
// This module is the policy; it sits in `did` and so cannot reach a VTA
// channel (`vta` is layers above). The transport is injected with
// {@link setRemoteDidResolver} — `vta/dids.ts`'s `vtaDidResolver` builds one
// over a Trust-Task sender, and the extension's offscreen document registers
// it for the active agent.
//
// ## What the wallet still checks itself
//
// The VTA returns the DID document, not the did:webvh log or the did:webs KERI
// event stream, so the hash-chain / proof walk the local resolver does cannot
// be repeated here; that verification moves to the VTA, whose reply the
// channel has already verified is signed by the agent this wallet onboarded
// to (`verifyTrustTaskReply`). What can be checked offline is checked
// ({@link checkRemoteResolution}): the document is an object whose `id` is the
// DID asked for, the resolver reported no error, and for a did:webvh the
// metadata's `scid`, when present, is the SCID the DID itself carries.
//
// ## When the local resolver is used instead
//
// When asking would be circular: the VTA's own DID and the mediator DID it is
// reached through are never resolved by that VTA
// ({@link RemoteDidResolverOptions}'s `localOnly`, and `vtaDidResolver`
// refuses the agent's own DID itself), so a proof the VTA signed is never
// verified against a document the VTA supplied.
//
// Otherwise only when there is nothing to ask: no resolver registered, no connected VTA,
// or a VTA that does not know the task or this method / version selection
// ({@link RemoteResolverUnavailableError}, `unsupportedMethod`). Every other
// failure is final. In particular `resolutionFailed` and `rateLimited` never
// fall back: the VTA may have refused precisely because the host is not
// public, and falling back would hand that host straight to the browser.

/** A W3C DID Resolution result, as far as this wallet reads it. */
export interface DidResolutionResult {
  didDocument?: Record<string, unknown>;
  didDocumentMetadata?: Record<string, unknown>;
  didResolutionMetadata?: Record<string, unknown> & { error?: string };
}

/** Version selection, as `vta/dids/resolve/0.1` takes it. At most one. */
export interface RemoteResolveOptions {
  versionTime?: string;
  versionId?: string;
}

/**
 * Resolve `did` at the user's VTA. Throws {@link RemoteResolverUnavailableError}
 * when there is no VTA to ask or it does not serve the task, and
 * {@link DidResolutionError} for an answer about the DID.
 */
export type RemoteDidResolver = (
  did: string,
  opts: RemoteResolveOptions,
) => Promise<DidResolutionResult>;

/** Stable `code` of {@link RemoteResolverUnavailableError} (R3.7). */
export const REMOTE_RESOLVER_UNAVAILABLE = "E_REMOTE_RESOLVER_UNAVAILABLE";

/** There is no VTA to resolve through: the local resolver is used instead. */
export class RemoteResolverUnavailableError extends Error {
  readonly code = REMOTE_RESOLVER_UNAVAILABLE;
  constructor(message: string) {
    super(message);
    this.name = "RemoteResolverUnavailableError";
  }
}

/** Stable `code` of {@link DidResolutionError} (R3.7). */
export const DID_RESOLUTION_FAILED = "E_DID_RESOLUTION";

/**
 * Why the VTA could not resolve a DID: the task's own error codes, plus
 * `inconsistent` for an answer this wallet's own checks refused and
 * `deactivated` for a DID that has no document any more.
 */
export type DidResolutionReason =
  | "invalidDid"
  | "unsupportedMethod"
  | "notFound"
  | "resolutionFailed"
  | "rateLimited"
  | "inconsistent"
  | "deactivated";

/** A failed resolution at the VTA. Match on `code` and `reason`, never the message. */
export class DidResolutionError extends Error {
  readonly code = DID_RESOLUTION_FAILED;
  readonly reason: DidResolutionReason;
  readonly retryable: boolean;
  /** For `rateLimited`: how long the VTA asked the caller to wait, in ms. */
  readonly retryAfterMs: number | undefined;

  constructor(
    message: string,
    reason: DidResolutionReason,
    opts: { retryable?: boolean; retryAfterMs?: number } = {},
  ) {
    super(message);
    this.name = "DidResolutionError";
    this.reason = reason;
    this.retryable = opts.retryable ?? (reason === "resolutionFailed" || reason === "rateLimited");
    this.retryAfterMs = opts.retryAfterMs;
  }
}

/** True when `err` is a {@link DidResolutionError}, structurally on `code`. */
export function isDidResolutionError(err: unknown): err is DidResolutionError {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { code?: unknown }).code === DID_RESOLUTION_FAILED &&
    typeof (err as { reason?: unknown }).reason === "string"
  );
}

function isUnavailable(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { code?: unknown }).code === REMOTE_RESOLVER_UNAVAILABLE
  );
}

let remote: RemoteDidResolver | null = null;
let localOnly: () => Iterable<string> = () => [];

/** What {@link setRemoteDidResolver} may be told beside the resolver. */
export interface RemoteDidResolverOptions {
  /**
   * DIDs that must never be resolved by the resolver — checked before it is
   * called, so nothing is sent for them (and no session is opened):
   *
   * - **the VTA's own DID.** Its document is what verifies the VTA — its
   *   replies, its proofs, its key agreement — so a copy the VTA supplied
   *   would let it vouch for itself. A proof whose signer is the VTA is
   *   verified against a locally resolved document.
   * - **the mediator DID the VTA is reached through.** Resolving it at the
   *   VTA would need the very connection it describes.
   *
   * These resolve with the guarded local resolver instead (the host guard,
   * plus the DNS check where the platform has one). Compared case-blind:
   * over-matching only means a local resolution.
   */
  localOnly?: () => Iterable<string>;
}

/** Register the resolver host-named DIDs go to, or `null` to resolve locally. */
export function setRemoteDidResolver(
  resolver: RemoteDidResolver | null,
  opts: RemoteDidResolverOptions = {},
): void {
  remote = resolver;
  localOnly = resolver && opts.localOnly ? opts.localOnly : () => [];
}

/**
 * Whether `did` is one of `dids` — the test {@link RemoteDidResolverOptions}'s
 * `localOnly` uses, case-blind so that a spelling variant of the agent's DID is
 * still kept away from the agent.
 */
export function isLocalOnlyDid(did: string, dids: Iterable<string>): boolean {
  const want = did.toLowerCase();
  for (const d of dids) {
    if (typeof d === "string" && d.toLowerCase() === want) return true;
  }
  return false;
}

/** Whether a resolver is registered. */
export function hasRemoteDidResolver(): boolean {
  return remote !== null;
}

/**
 * The methods sent to the VTA: those whose resolution fetches from a host the
 * DID names. `did:key` / `did:peer` are self-certifying and fetch nothing; a
 * `did:scid:vh:1` is resolved locally because its locator is a DID URL query
 * (`?src=`), which the task's `did` does not admit.
 */
export function isRemoteResolvable(did: string): boolean {
  return /^did:(webvh|webs|web):/.test(did) && !/[/?#]/.test(did);
}

/**
 * Whether {@link resolveDidPreferRemote} asks the user's VTA for `did`: a
 * resolver is registered, it takes the method, and `did` is not the agent's
 * own DID or the mediator it is reached through
 * ({@link RemoteDidResolverOptions.localOnly}).
 */
export function resolvesAtAgent(did: string): boolean {
  return remote !== null && isRemoteResolvable(did) && !isLocalOnlyDid(did, localOnly());
}

/** Retry policy for the retryable answers. Exported for tests. */
export interface RemoteRetryPolicy {
  /** Retries after the first attempt. */
  retries: number;
  /** Backoff before retry n (0-based) of a `resolutionFailed`, in ms. */
  backoffMs: (attempt: number) => number;
  /** The longest `retryAfter` worth waiting for; a longer one fails now. */
  maxRetryAfterMs: number;
  sleep: (ms: number) => Promise<void>;
}

const DEFAULT_POLICY: RemoteRetryPolicy = {
  retries: 2,
  backoffMs: (attempt) => Math.min(250 * 4 ** attempt, 2000),
  // An interactive prompt is waiting on this; a minute-long window is better
  // reported than sat out.
  maxRetryAfterMs: 5000,
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
};

let policy: RemoteRetryPolicy = DEFAULT_POLICY;

/** Replace the retry policy (`undefined` restores the default). A test seam. */
export function setRemoteRetryPolicy(p: Partial<RemoteRetryPolicy> | undefined): void {
  policy = p ? { ...DEFAULT_POLICY, ...p } : DEFAULT_POLICY;
}

/**
 * Whether resolution metadata says the DID is deactivated. DID Core requires
 * `deactivated: true` of a deactivated DID, as `vta/dids/resolve` does (rule
 * 2), and lets any other DID leave it out or say `false`. Any other value is
 * neither, and is read as deactivated.
 */
export function saysDeactivated(metadata: unknown): boolean {
  const said = (metadata as { deactivated?: unknown } | null | undefined)?.deactivated;
  return said !== undefined && said !== false;
}

/**
 * The checks the wallet can make on a VTA's answer without the method's log.
 *
 * The VTA answers a deactivated DID with its last document and `deactivated:
 * true`. Such a DID has no document now, as the local resolver says by
 * failing, so that answer is refused. Asked for an earlier version
 * (`opts`), the answer stands: that version may be from before the
 * deactivation, which the caller has to find out (`resolve-at.ts`).
 * @throws {DidResolutionError} `inconsistent`, `deactivated`
 */
export function checkRemoteResolution(
  did: string,
  res: DidResolutionResult,
  opts: RemoteResolveOptions = {},
): DidResolutionResult {
  const bad = (why: string) =>
    new DidResolutionError(`the agent's resolution of ${did} was refused: ${why}`, "inconsistent", {
      retryable: false,
    });
  if (typeof res !== "object" || res === null) throw bad("no resolution result");
  if (res.didResolutionMetadata?.error) throw bad(String(res.didResolutionMetadata.error));
  const doc = res.didDocument;
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) throw bad("no DID document");
  if (doc.id !== did) throw bad(`the document's id is ${JSON.stringify(doc.id)}`);
  if (did.startsWith("did:webvh:")) {
    const scid = res.didDocumentMetadata?.scid;
    if (scid !== undefined && scid !== did.split(":")[2]) {
      throw bad("the metadata's SCID is not the one the DID carries");
    }
  }
  const current = opts.versionTime === undefined && opts.versionId === undefined;
  if (current && saysDeactivated(res.didDocumentMetadata)) {
    throw new DidResolutionError(`${did} is deactivated`, "deactivated", { retryable: false });
  }
  return res;
}

/**
 * Resolve `did`: through the registered VTA resolver when the method is one
 * it takes, else — or when there is no VTA to ask — with `local`. The caller
 * runs the host guard before calling this either way, so a blocked host is
 * refused before anything is sent anywhere.
 */
export async function resolveDidPreferRemote<T>(
  did: string,
  opts: RemoteResolveOptions,
  local: () => Promise<T>,
): Promise<T | DidResolutionResult> {
  const resolver = remote;
  if (!resolver || !resolvesAtAgent(did)) return local();
  const p = policy;
  for (let attempt = 0; ; attempt++) {
    try {
      return checkRemoteResolution(did, await resolver(did, opts), opts);
    } catch (e) {
      if (isUnavailable(e)) return local();
      if (!isDidResolutionError(e)) throw e;
      // The VTA does not do this method or version selection: nothing was
      // refused about the host, so the guarded local resolver may try.
      if (e.reason === "unsupportedMethod") return local();
      if (!e.retryable || attempt >= p.retries) throw e;
      if (e.reason === "rateLimited") {
        const wait = e.retryAfterMs ?? p.backoffMs(attempt);
        if (wait > p.maxRetryAfterMs) throw e;
        await p.sleep(wait);
      } else {
        await p.sleep(p.backoffMs(attempt));
      }
    }
  }
}
