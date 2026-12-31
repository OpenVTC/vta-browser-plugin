// DID verification for the consent prompt.
//
// Before the wallet logs into an RP, the consent popup wants to tell the
// operator whether the rpDid actually resolves — and, for did:webvh, whether
// its declared domain is consistent with the page origin the request came
// from. This is the operator-facing complement to origin pinning: pinning
// catches "this site swapped which RP it points at"; verification catches
// "this site is pointing at an RP whose DID does not resolve" or "claims an
// RP whose domain has nothing to do with the page".
//
// did:webvh resolution is cryptographic (the library walks the log, verifies
// the SCID/hash chain, and verifies every Data Integrity proof on each entry)
// — a successful resolve is a real attestation, not just "fetch returned 200".
// did:peer / did:key are self-certifying (the keys are encoded in the id), so
// resolution is purely structural validation.
//
// did:scid:vh:1 is verified by the same did:webvh log, fetched from the host
// its `src` names (`did:scid:vh:1:<scid>?src=example.com/alice`). Its identity
// is the bare DID: the resolved document's `id` is `did:scid:vh:1:<scid>`, and
// a bare DID resolves only through a source the resolver already verified.
//
// did:webs (`did:webs:<host>[:<path>]:<AID>`) is a method every party must
// resolve (VTI-KEY-003): its document is the one the AID's KERI event stream
// (`keri.cesr`, from the host the DID names) establishes, so a successful
// resolve is likewise cryptographic. Its host is judged before anything is
// fetched, as a did:webvh's is.

import { resolve as vtiResolve, scidSrc } from "@openvtc/vti-didcomm-js";

import {
  guardDidHost,
  guardScidHost,
  guardWebsHost,
  guardWebvhHost,
} from "./egress-guard.js";
import { resolveDidPreferRemote } from "./remote-resolver.js";
import { newerLocalDocument } from "./resolve-again.js";

export type DidMethod = "webvh" | "webs" | "scid" | "peer" | "key" | "unknown";

export interface VerifyDidResult {
  /** Canonical DID under verification. */
  did: string;
  /** Parsed DID method. `unknown` if the input is not a recognisable DID. */
  method: DidMethod;
  /** True if resolution succeeded. For did:webvh this implies the SCID + log
   *  hash chain + every Data Integrity proof verified; for did:webs, the AID's
   *  key event log. For did:peer/did:key
   *  it implies the identifier was structurally valid. */
  resolved: boolean;
  /** For did:webvh — the host the DID identifies (extracted from the DID,
   *  not the resolved document, so the operator sees what the wallet asked
   *  for). The DID is `did:webvh:<scid>:<host>[:<path>...]`. For a did:webs,
   *  likewise the host it names (`did:webs:<host>[:<path>...]:<AID>`). For a
   *  did:scid DID URL, the host its `src` names; a bare did:scid names none. */
  domain?: string;
  /** Human-readable error if resolution failed. */
  error?: string;
  /**
   * The resolved document's `alsoKnownAs`, verbatim and unfiltered.
   *
   * Carried through because it is the **only** authoritative source for the
   * agent names a DID claims (`example.com/@alice`). The name → DID direction
   * is an HTTP redirect the name's own web server controls and proves nothing
   * on its own; only the DID's controller can add an `alsoKnownAs` entry, so
   * this is the half of the binding that makes a name trustworthy.
   *
   * Left unparsed here: `alsoKnownAs` legitimately holds other identifier
   * types (`did:`, `mailto:`), and deciding which entries are agent names is
   * the consumer's job. Present only when `resolved` is true — an unresolved
   * document makes no claims.
   */
  alsoKnownAs?: string[];
}

/**
 * Parse the method of a DID string. Cheap, structural — does not resolve.
 */
export function didMethod(did: string): DidMethod {
  if (did.startsWith("did:webvh:")) return "webvh";
  if (did.startsWith("did:webs:")) return "webs";
  if (did.startsWith("did:scid:")) return "scid";
  if (did.startsWith("did:peer:")) return "peer";
  if (did.startsWith("did:key:")) return "key";
  return "unknown";
}

/**
 * Extract the host portion of a `did:webvh:<scid>:<host>[:path:...]`. Returns
 * `undefined` for non-webvh inputs. The path-style segments after the host
 * are intentionally discarded — the operator-facing display only needs the
 * host to compare against the page origin.
 *
 * webvh's wire format percent-encodes the host's `:` and `/`; we leave them
 * encoded because the consent UI only matches on hostname (which never
 * contains either).
 */
export function didWebvhDomain(did: string): string | undefined {
  if (!did.startsWith("did:webvh:")) return undefined;
  const parts = did.split(":");
  // ["did", "webvh", "<scid>", "<host>", ...path]
  return parts[3];
}

/**
 * The host a DID names, whatever its method: a `did:webvh`'s, a `did:webs`'s
 * (its first segment), or a `did:scid:vh:1` DID URL's `src` host. As written —
 * a port stays percent-encoded, as {@link didWebvhDomain} leaves it.
 * `undefined` for a DID that names no host (`did:key`, `did:peer`, a bare
 * `did:scid`).
 *
 * For the questions that do not depend on the method — which host a grant is
 * for, which host to show — so that a caller does not ask the did:webvh
 * helper and silently get nothing back for every other method.
 */
export function didHost(did: string): string | undefined {
  const webvh = didWebvhDomain(did);
  if (webvh !== undefined) return webvh;
  const webs = didWebsDomain(did);
  if (webs !== undefined) return webs;
  if (did.startsWith("did:scid:")) {
    const q = did.indexOf("?");
    const query = q < 0 ? "" : did.slice(q + 1).split("#")[0]!;
    if (!query.startsWith("src=") || query.includes("&")) return undefined;
    const host = query.slice(4).replace(/^https?:\/\//, "").split("/")[0];
    return host || undefined;
  }
  return undefined;
}

/**
 * The host portion of a `did:webs:<host>[:<path>...]:<AID>`, as written (a
 * port stays percent-encoded on it, as on a did:webvh host). `undefined` for
 * any other DID.
 */
export function didWebsDomain(did: string): string | undefined {
  if (!did.startsWith("did:webs:")) return undefined;
  // ["did", "webs", "<host>", ...path, "<AID>"]
  const parts = did.split(":");
  return parts.length >= 4 ? parts[2] : undefined;
}

/**
 * The host a `did:scid` DID URL's `src` names (`example.com` for
 * `?src=https://example.com/alice/`), as written — a port stays on it, as it
 * does on a did:webvh host. `undefined` for a bare did:scid or a non-scid DID.
 */
export function didScidDomain(did: string): string | undefined {
  if (!did.startsWith("did:scid:")) return undefined;
  const src = scidSrc(did);
  if (!src) return undefined;
  const host = src.replace(/^https?:\/\//, "").split("/")[0];
  return host || undefined;
}

/** Options shared by the functions here that resolve a DID. */
export interface ResolveDidOptions {
  /** Resolve a DID to its resolution result. Defaults to
   *  {@link defaultResolveDid}: the user's VTA where one is registered and
   *  serves the method, else the `@openvtc/vti-didcomm-js` resolver. The
   *  did:webvh host guard runs before this is called, whichever resolver is in
   *  use. */
  resolveDid?: (did: string) => Promise<unknown>;
}

/**
 * The wallet's resolver: a host-named DID goes to the user's VTA
 * (`vta/dids/resolve`, see `remote-resolver.ts`) so the browser never contacts
 * the DID's host; with no VTA to ask, the local `@openvtc/vti-didcomm-js`
 * resolver. Callers run the host guard first either way.
 */
export const defaultResolveDid = (did: string): Promise<unknown> =>
  resolveDidPreferRemote<unknown>(did, {}, async () => {
    const didDocument = newerLocalDocument(did);
    return didDocument ? { didDocument, didDocumentMetadata: {}, didResolutionMetadata: {} } : vtiResolve(did, {});
  });

/**
 * Resolve `did` to its DID document the way the wallet resolves a DID it did
 * not choose: host guard first ({@link guardDidHost}, with the DNS check where
 * the platform has one), then the user's VTA where one is registered and
 * serves the method — so the browser contacts no DID host — else the guarded
 * local resolver ({@link defaultResolveDid}, `remote-resolver.ts`).
 *
 * This is the default for the signer of a Trust-Task proof
 * (`trust-tasks/verify.ts`) and of a room record. It is **not** what reaches
 * the agent itself: the VTA's and its mediator's own DIDs resolve locally
 * (`didcomm`'s `resolveKeyAgreement` / `resolveVtaServices`), and the VTA
 * resolver refuses them (`vtaDidResolver`'s `localOnly`), because a document
 * the VTA supplied cannot be what verifies the VTA.
 *
 * @throws when the DID does not resolve, its host is refused, or the answer
 *   carries no document.
 */
export async function resolveDidDocumentPreferRemote(did: string): Promise<Record<string, unknown>> {
  await guardDidHost(did);
  const resolution = (await defaultResolveDid(did)) as {
    didDocument?: unknown;
    didResolutionMetadata?: { error?: unknown };
  } | null;
  const error = resolution?.didResolutionMetadata?.error;
  if (error) throw new Error(`could not resolve DID document for ${did}: ${String(error)}`);
  const doc = resolution?.didDocument;
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error(`could not resolve DID document for ${did}`);
  }
  return doc as Record<string, unknown>;
}

/**
 * Resolve and validate an RP DID. Never throws — failures are returned via
 * `resolved: false` and `error`, because the consent UI wants to *render*
 * the error rather than crash.
 *
 * A did:webvh whose host is local-only or not a public address is refused
 * before anything is fetched ({@link guardWebvhHost}; where the platform has a
 * DNS API, a name resolving to a non-public address is refused too).
 */
export async function verifyDid(
  did: string,
  opts: ResolveDidOptions = {},
): Promise<VerifyDidResult> {
  const method = didMethod(did);
  const domain =
    method === "webvh"
      ? didWebvhDomain(did)
      : method === "webs"
        ? didWebsDomain(did)
        : method === "scid"
          ? didScidDomain(did)
          : undefined;
  const base: VerifyDidResult = {
    did,
    method,
    resolved: false,
    ...(domain ? { domain } : {}),
  };
  if (method === "unknown") {
    return { ...base, error: "Unrecognised DID method" };
  }
  try {
    if (method === "webvh") await guardWebvhHost(did);
    if (method === "webs") await guardWebsHost(did);
    // A bare did:scid fetches from a source the resolver vetted when it
    // learned it; a DID URL names its host here.
    if (method === "scid" && scidSrc(did)) await guardScidHost(did);
    const resolution = (await (opts.resolveDid ?? defaultResolveDid)(did)) as {
      didDocument?: { id?: string; alsoKnownAs?: unknown };
      didResolutionMetadata?: { error?: string };
    };
    const resolverError = resolution.didResolutionMetadata?.error;
    if (resolverError) {
      return { ...base, error: resolverError };
    }
    if (!resolution.didDocument?.id) {
      return { ...base, error: "Resolver returned no DID document" };
    }
    // Defensive: `alsoKnownAs` is remote input. The spec allows any strings,
    // and a malformed document must degrade to "claims no names" rather than
    // putting a non-string into a comparison downstream.
    const aka = resolution.didDocument.alsoKnownAs;
    const alsoKnownAs = Array.isArray(aka)
      ? aka.filter((e): e is string => typeof e === "string")
      : undefined;
    return {
      ...base,
      resolved: true,
      ...(alsoKnownAs && alsoKnownAs.length > 0 ? { alsoKnownAs } : {}),
    };
  } catch (e) {
    return { ...base, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Decide whether a page origin's hostname is consistent with a did:webvh
 * domain. Exact match or proper subdomain count as consistent. Anything
 * else (sibling subdomain, unrelated host, etc.) is flagged.
 *
 * For non-webvh DIDs this returns `"not-applicable"` — there's no domain
 * encoded in the DID, so the wallet has nothing to compare against.
 */
export type OriginMatch = "match" | "subdomain" | "mismatch" | "not-applicable";

export function compareOriginToDidDomain(
  originHost: string | undefined,
  didDomain: string | undefined,
): OriginMatch {
  if (!didDomain) return "not-applicable";
  if (!originHost) return "mismatch";
  if (originHost === didDomain) return "match";
  if (originHost.endsWith(`.${didDomain}`)) return "subdomain";
  return "mismatch";
}
