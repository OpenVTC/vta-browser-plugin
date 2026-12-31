// A DID's document, fetched past the local resolver's cache.
//
// `@openvtc/vti-didcomm-js` keeps a resolved document for five minutes. A
// signer that changes its keys in that time makes proofs with a key the kept
// document does not list, and the wallet would refuse them until it expires.
// Before it refuses for an unknown key, a verifier asks here once more.
//
// Whoever sends a document chooses the DID and the key it names, so the
// fetches are limited: one per DID in {@link RESOLVE_AGAIN_INTERVAL_MS}, whose
// answer everybody who asks in that time gets.

import { createResolver, invalidateDid } from "@openvtc/vti-didcomm-js";

import { guardDidHost } from "./egress-guard.js";
import { resolvesAtAgent } from "./remote-resolver.js";

/** At most one fetch per DID in this time (ms). */
export const RESOLVE_AGAIN_INTERVAL_MS = 30_000;
/** Upper bound on the DIDs remembered; the oldest is dropped first. */
const MAX_REMEMBERED = 100;

type DidDocument = Record<string, unknown>;

/** What {@link createResolveAgain} works with; a test passes its own. */
export interface ResolveAgainDeps {
  /** Resolve without a cache, after the host guard. */
  resolve: (did: string) => Promise<{ didDocument?: unknown; didResolutionMetadata?: { error?: unknown } }>;
  /** Drop the document the shared resolver keeps. */
  forget: (did: string) => void;
  now?: () => number;
}

/**
 * A function that resolves a DID anew, or answers `undefined` when there is no
 * newer answer to be had. It never throws: the caller still has the document
 * it was about to refuse by.
 *
 * The kept document is dropped only once a new one has arrived, so a host that
 * is down does not take away what the wallet knew.
 */
export function createResolveAgain(deps: ResolveAgainDeps): (did: string) => Promise<DidDocument | undefined> {
  const now = deps.now ?? Date.now;
  const asked = new Map<string, { at: number; answer: Promise<DidDocument | undefined> }>();
  const fetchAnew = async (did: string): Promise<DidDocument | undefined> => {
    try {
      const res = await deps.resolve(did);
      const doc = res.didDocument;
      if (res.didResolutionMetadata?.error || typeof doc !== "object" || doc === null || Array.isArray(doc)) {
        return undefined;
      }
      deps.forget(did);
      return doc as DidDocument;
    } catch {
      return undefined;
    }
  };
  return (did) => {
    const last = asked.get(did);
    if (last && now() - last.at < RESOLVE_AGAIN_INTERVAL_MS) return last.answer;
    const answer = fetchAnew(did);
    asked.delete(did);
    asked.set(did, { at: now(), answer });
    if (asked.size > MAX_REMEMBERED) asked.delete(asked.keys().next().value as string);
    return answer;
  };
}

const uncached = createResolver({}, { cacheTtlMs: 0 });

const resolveLocallyAgain = createResolveAgain({
  resolve: async (did) => {
    await guardDidHost(did);
    return uncached.resolve(did, {});
  },
  forget: invalidateDid,
});

/**
 * Resolve `did` past the local resolver's cache, at most once in
 * {@link RESOLVE_AGAIN_INTERVAL_MS}: for a document that was resolved locally,
 * as the sender's of a DIDComm message is. `undefined` when nothing newer was
 * found, and for a DID this does not apply to:
 *
 * - `did:key` and `did:peer`, whose document is part of the DID;
 * - `did:scid`: the shared resolver remembers the latest version it has seen
 *   and refuses an older one, which a resolver without that memory could not.
 */
export async function resolveLocalDidDocumentAgain(did: string): Promise<DidDocument | undefined> {
  return /^did:(webvh|webs):/.test(did) ? resolveLocallyAgain(did) : undefined;
}

/**
 * {@link resolveLocalDidDocumentAgain} for a document that came from
 * `resolveDidDocumentPreferRemote`, with the same limit. `undefined` also for
 * a DID the user's VTA resolves: the wallet keeps no copy of that answer, so
 * the document in hand is already the VTA's latest.
 */
export async function resolveDidDocumentAgain(did: string): Promise<DidDocument | undefined> {
  return resolvesAtAgent(did) ? undefined : resolveLocalDidDocumentAgain(did);
}
