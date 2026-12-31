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
//
// The library's cache takes no document from outside, so the newer one is kept
// here, for as long as that cache would keep it, and local resolutions use it
// first ({@link newerLocalDocument}). The library drops its copy, for those who
// ask it directly and for when this one has made room for others.

import { createResolver, DEFAULT_DID_CACHE_TTL_MS, invalidateDid } from "@openvtc/vti-didcomm-js";

import { guardDidHost } from "./egress-guard.js";
import { resolvesAtAgent } from "./remote-resolver.js";

/** At most one fetch per DID in this time (ms). */
export const RESOLVE_AGAIN_INTERVAL_MS = 30_000;
/** How long an answer is waited for (ms): a host may hang while a request runs. */
export const RESOLVE_AGAIN_TIMEOUT_MS = 10_000;
/** Upper bound on the DIDs remembered. */
export const RESOLVE_AGAIN_MAX_DIDS = 100;

type DidDocument = Record<string, unknown>;

/** What {@link createResolveAgain} works with; a test passes its own. */
export interface ResolveAgainDeps {
  /** Resolve without a cache, after the host guard. */
  resolve: (did: string) => Promise<{ didDocument?: unknown; didResolutionMetadata?: { error?: unknown } }>;
  /** Drop the cached document of a DID, once a newer one is there. */
  forget?: (did: string) => void;
  now?: () => number;
  timeoutMs?: number;
}

export interface ResolveAgain {
  /**
   * Resolve a DID anew. `undefined` when that gave nothing, and when as many
   * DIDs as are remembered were asked for within the interval: dropping one of
   * them would let it be fetched twice. Never throws: the caller still has the
   * document it was about to refuse by.
   */
  again(did: string): Promise<DidDocument | undefined>;
  /** The document {@link again} last fetched, while a cache would keep it. */
  known(did: string): DidDocument | undefined;
}

export function createResolveAgain(deps: ResolveAgainDeps): ResolveAgain {
  const now = deps.now ?? (() => Date.now());
  interface Entry {
    at: number;
    answer: Promise<DidDocument | undefined>;
    fetched?: { at: number; doc: DidDocument } | undefined;
  }
  const entries = new Map<string, Entry>();
  const isRecent = (e: Entry) => now() - e.at < RESOLVE_AGAIN_INTERVAL_MS;
  const fetchAnew = async (did: string, entry: Entry): Promise<DidDocument | undefined> => {
    try {
      const res = await deps.resolve(did);
      const doc = res.didDocument;
      if (res.didResolutionMetadata?.error || typeof doc !== "object" || doc === null || Array.isArray(doc)) {
        return undefined;
      }
      // Only the fetch started last: a slower one may bring an earlier answer.
      if (entries.get(did) === entry) {
        entry.fetched = { at: now(), doc: doc as DidDocument };
        deps.forget?.(did);
      }
      return doc as DidDocument;
    } catch {
      return undefined;
    }
  };
  return {
    async again(did) {
      const last = entries.get(did);
      if (last && isRecent(last)) return last.answer;
      if (!last && entries.size >= RESOLVE_AGAIN_MAX_DIDS) {
        for (const [d, e] of entries) if (!isRecent(e)) entries.delete(d);
        if (entries.size >= RESOLVE_AGAIN_MAX_DIDS) return undefined;
      }
      // Kept beside the new answer: a failed fetch takes no document away.
      const entry: Entry = { at: now(), answer: Promise.resolve(undefined), fetched: last?.fetched };
      entries.set(did, entry);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const givenUp = new Promise<undefined>((done) => {
        timer = setTimeout(() => done(undefined), deps.timeoutMs ?? RESOLVE_AGAIN_TIMEOUT_MS);
      });
      entry.answer = Promise.race([fetchAnew(did, entry), givenUp]).finally(() => clearTimeout(timer));
      return entry.answer;
    },
    known(did) {
      const fetched = entries.get(did)?.fetched;
      return fetched && now() - fetched.at < DEFAULT_DID_CACHE_TTL_MS ? fetched.doc : undefined;
    },
  };
}

const uncached = createResolver({}, { cacheTtlMs: 0 });

const local = createResolveAgain({
  resolve: async (did) => {
    await guardDidHost(did);
    return uncached.resolve(did, {});
  },
  forget: invalidateDid,
});

/** The newer document {@link resolveLocalDidDocumentAgain} fetched for `did`, for a
 *  local resolution to use before the library's cache. */
export const newerLocalDocument = local.known;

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
  return /^did:(webvh|webs):/.test(did) ? local.again(did) : undefined;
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
