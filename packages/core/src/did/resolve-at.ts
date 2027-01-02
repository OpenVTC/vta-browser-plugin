// A DID document as it stood at an instant.
//
// did:webvh and did:scid:vh:1 keep their history: `@openvtc/vti-didcomm-js`
// (0.14) resolves either with `versionTime`, verifying the whole log first and
// returning the `state` of the last entry in force at that instant. A reader
// checking a signature made in the past — a room record's body, against the
// host's `bodyStoredAt` — needs that document, not today's: a key rotated
// away since still signed honestly then, and a key added since did not sign
// anything before it existed.
//
// This lives in `did` rather than beside `resolveDidDocument` in `didcomm`
// because it runs the did:webvh / did:scid host guard first, and the two
// modules are one layer: neither may import the other.

import { DID_VERSION_NOT_FOUND, resolve as vtiResolve, scidSrc } from "@openvtc/vti-didcomm-js";

import {
  guardScidHost,
  guardWebvhHost,
} from "./egress-guard.js";
import { isDidResolutionError, resolveDidPreferRemote, saysDeactivated } from "./remote-resolver.js";

/**
 * Resolve `did` as it stood at `at` (an RFC 3339 date-time).
 *
 * - a `DID document` — the one in force at `at`;
 * - `null` — the DID's history says no document existed then: `at` precedes
 *   its first entry (`E_DID_VERSION_NOT_FOUND`), or the DID was deactivated
 *   by then. The log verified, so this is an answer about the DID, not a
 *   failure to resolve it;
 * - `undefined` — the method keeps no history (`did:key`, `did:peer`, whose
 *   document never changes, and any other method), so there is nothing to
 *   resolve as of a time.
 *
 * Throws where the DID does not resolve at all, including a host the guard
 * refuses (`E_BLOCKED_ENDPOINT`), which is checked before anything is fetched.
 */
export type DidDocumentAt = Record<string, unknown> | null | undefined;

/** What {@link resolveDidDocumentAt} may be given. A test seam. */
export interface ResolveDidDocumentAtOptions {
  /** Resolve with `{ versionTime }`. Defaults to the user's VTA
   *  (`vta/dids/resolve` with `versionTime`, see `remote-resolver.ts`) where one
   *  is registered, else `@openvtc/vti-didcomm-js`'s `resolve`. The host guard
   *  runs first either way. */
  resolve?: (did: string, options: { versionTime: string }) => Promise<Resolution>;
}

interface Resolution {
  didDocument?: unknown;
  didDocumentMetadata?: unknown;
}

/** Resolve `did` as it stood at `at`. See {@link DidDocumentAt} for the three answers. */
export async function resolveDidDocumentAt(
  did: string,
  at: string,
  opts: ResolveDidDocumentAtOptions = {},
): Promise<DidDocumentAt> {
  if (did.startsWith("did:webvh:")) {
    await guardWebvhHost(did);
  } else if (did.startsWith("did:scid:vh:")) {
    // A bare did:scid fetches from a source the resolver vetted when it
    // learned it; a DID URL names its host here.
    if (scidSrc(did)) await guardScidHost(did);
  } else {
    return undefined;
  }
  let local = false;
  const resolve =
    opts.resolve ??
    ((d: string, o: { versionTime: string }) =>
      resolveDidPreferRemote(d, o, () => {
        local = true;
        return vtiResolve(d, o);
      }) as Promise<Resolution>);
  let resolution: Resolution;
  try {
    resolution = await resolve(did, { versionTime: at });
  } catch (e) {
    if (isDidVersionNotFound(e)) return null;
    // The VTA's authoritative "that DID or version does not exist" — its log
    // verified there, as the local resolver's does here.
    if (isDidResolutionError(e) && e.reason === "notFound") return null;
    throw e;
  }
  const doc = resolution.didDocument;
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error(`could not resolve the DID document of ${did} as of ${at}`);
  }
  if (saysDeactivated(resolution.didDocumentMetadata)) {
    // Asked of the resolver that gave this answer, never of the other one:
    // they may answer differently for a deactivated DID.
    const again =
      opts.resolve ??
      ((d: string, o: { versionTime: string }) =>
        (local
          ? vtiResolve(d, o)
          : resolveDidPreferRemote(d, o, async () => {
              throw new Error(`the agent that resolved ${d} did not answer again`);
            })) as Promise<Resolution>);
    if (await wasDeactivatedBy(did, at, resolution, again)) return null;
  }
  return doc as Record<string, unknown>;
}

/**
 * Whether `did`, which is deactivated by now, was so at `at` already. The
 * metadata of every version says `deactivated`, not since when. But nothing
 * follows a deactivation, so it is the last version: `did` was deactivated at
 * `at` exactly when the version of then (`then`) is the version of now.
 * `resolve` is the resolver that gave `then`.
 * @throws when the answers do not name their versions, or the one of now comes
 *   from a copy of the log without the deactivation
 */
async function wasDeactivatedBy(
  did: string,
  at: string,
  then: Resolution,
  resolve: NonNullable<ResolveDidDocumentAtOptions["resolve"]>,
): Promise<boolean> {
  // Never earlier than `at`, so that a clock running behind cannot pick an
  // earlier version than the one in hand.
  const now = new Date(Math.max(Date.now(), Date.parse(at))).toISOString();
  let last: Resolution;
  try {
    last = await resolve(did, { versionTime: now });
  } catch (e) {
    // A resolver that gives a deactivated DID no document as of now, and gave
    // one as of `at`, has said that it was deactivated in between.
    if (isDidVersionNotFound(e)) return false;
    throw e;
  }
  if (!saysDeactivated(last.didDocumentMetadata)) {
    throw new Error(`${did} is deactivated, and its resolution as of ${now} does not say so`);
  }
  const a = versionIdOf(then);
  const b = versionIdOf(last);
  if (a === undefined || b === undefined) {
    throw new Error(`${did} is deactivated, and its resolution as of ${at} does not say which version it is`);
  }
  return a === b;
}

function versionIdOf(r: Resolution): string | undefined {
  const id = (r.didDocumentMetadata as { versionId?: unknown } | null | undefined)?.versionId;
  return typeof id === "string" && id !== "" ? id : undefined;
}

/**
 * True when `err` says the DID had no version in force at the instant asked
 * for. Structural on `code` (R3.7), never on the message or the class.
 */
export function isDidVersionNotFound(err: unknown): boolean {
  return (
    typeof err === "object" && err !== null && (err as { code?: unknown }).code === DID_VERSION_NOT_FOUND
  );
}

/**
 * A {@link resolveDidDocumentAt} that answers each DID and instant once.
 *
 * A historical resolution bypasses the resolver's cache and re-fetches and
 * re-verifies the whole log, so a list of records by a handful of authors
 * would otherwise cost one log per record. Make one per render or batch and
 * drop it after: the memo has no expiry, and a failure is remembered for its
 * lifetime as well as a success.
 */
export function memoResolveDidDocumentAt(
  opts: ResolveDidDocumentAtOptions = {},
): (did: string, at: string) => Promise<DidDocumentAt> {
  const seen = new Map<string, Promise<DidDocumentAt>>();
  return (did, at) => {
    const key = `${did}\u0000${at}`;
    let answer = seen.get(key);
    if (answer === undefined) {
      answer = resolveDidDocumentAt(did, at, opts);
      seen.set(key, answer);
    }
    return answer;
  };
}
