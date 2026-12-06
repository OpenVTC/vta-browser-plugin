// The console resolves host-named DIDs through the agent it administers.
//
// `manager.html` is its own bundle (`vite.config.manager.ts`), so the resolver
// the offscreen document registers (`setRemoteDidResolver`, SEC-4045) does not
// exist here: module state is per bundle. Without this file every DID the
// console resolves — a room record's author, a community's document, a proof's
// signer — was fetched from its host by the browser, where the egress guard
// can only judge the host's text (Chrome has no DNS API).
//
// So the console registers the same `vtaDidResolver` over its own relay
// (`ManagerTaskSender` → `RUNTIME_MANAGER_TASK` → the offscreen document's
// session). The policy is unchanged and lives in core
// (`did/remote-resolver.ts`): the offline id / scid checks on the answer, retry
// with backoff for `resolutionFailed` / `rateLimited` and no browser fallback
// for either, local guarded resolution only with no agent, an agent that does
// not serve the task, or `unsupportedMethod`.
//
// What is never asked of the agent: its own DID, every other agent this wallet
// onboarded, and every mediator one is reached through. A document the agent
// supplied cannot be what verifies the agent.
//
// Deliberately free of relative imports so it can be unit-tested in plain Node;
// the chrome wiring is in `manager.tsx`.

import { VtaClientError, type TrustTaskSender, type DidResolverSession } from "@openvtc/pnm-core";

/** The connection record's key in `chrome.storage.local`. */
export const CONNECTION_KEY = "pnm-connection/v3";

/**
 * The DIDs the console must resolve locally, from the persisted connection
 * record: every onboarded agent and the mediators each is reached through
 * (`mediatorDid`, `tspMediatorDid`). Unreadable storage yields `[]`; the
 * resolver still refuses the active agent's own DID on its own.
 */
export function parseResolvedLocallyDids(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  let parsed: {
    state?: { connections?: { vtas?: Record<string, { mediatorDid?: unknown; tspMediatorDid?: unknown } | null> } };
  };
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  const out = new Set<string>();
  for (const [vtaDid, entry] of Object.entries(parsed?.state?.connections?.vtas ?? {})) {
    if (vtaDid) out.add(vtaDid);
    for (const relay of [entry?.mediatorDid, entry?.tspMediatorDid]) {
      if (typeof relay === "string" && relay) out.add(relay);
    }
  }
  return [...out];
}

/** A refusal off the console relay, structurally (`RelayTaskError` in `carrier.ts`). */
interface RelayFailureLike {
  message?: unknown;
  code?: unknown;
  details?: unknown;
}

/**
 * Turn the console relay's refusal back into the `VtaClientError` shape
 * `mapDidsResolveError` reads, so the console maps a `vta/dids/resolve`
 * failure exactly as the offscreen document does (R3.7, codes only):
 *
 * - a client code (`e.`-prefixed, e.g. `e.client.unsupported`,
 *   `e.p.msg.rate_limited`) stays the error's `code`;
 * - an agent code (`vta/dids/resolve:rateLimited`, `unsupportedType`) goes
 *   where a Trust-Task refusal carries it, `details.code`, beside whatever
 *   structured context survived the bridge.
 *
 * Anything else is returned as-is and maps to `resolutionFailed`: retried,
 * never a reason to fetch the host from the browser.
 */
export function relayErrorAsVtaClientError(e: unknown): unknown {
  if (typeof e !== "object" || e === null || e instanceof VtaClientError) return e;
  const { message, code, details } = e as RelayFailureLike;
  if (typeof code !== "string" || !code) return e;
  const text = typeof message === "string" ? message : code;
  const context =
    typeof details === "object" && details !== null && !Array.isArray(details)
      ? (details as Record<string, unknown>)
      : {};
  if (code.startsWith("e.")) {
    // Cast: the relay carries the client's own `VtaErrorCode` verbatim.
    return new VtaClientError(code as ConstructorParameters<typeof VtaClientError>[0], text, {
      ...(details !== undefined ? { details } : {}),
    });
  }
  return new VtaClientError("e.p.msg.bad_request", text, { details: { ...context, code } });
}

/** A sender whose refusals read as `VtaClientError`s. */
export function resolvingSender(inner: TrustTaskSender): TrustTaskSender {
  return {
    async send(envelope, opts) {
      try {
        return await inner.send(envelope, opts);
      } catch (e) {
        throw relayErrorAsVtaClientError(e);
      }
    },
  };
}

/** What {@link managerDidResolverSession} reads, injected. */
export interface ManagerResolverDeps {
  sender: TrustTaskSender;
  /** The active agent and the holder that speaks to it, or `null`s. */
  parties: () => Promise<{ vtaDid: string | null; holderDid: string | null }>;
  /** The DIDs never asked of the agent ({@link parseResolvedLocallyDids}). */
  resolvedLocally: () => Promise<string[]>;
}

/**
 * The session `vtaDidResolver` asks per resolution: the active agent over the
 * console relay, or `null` with no agent (then the guarded local resolver).
 */
export function managerDidResolverSession(
  deps: ManagerResolverDeps,
): () => Promise<DidResolverSession | null> {
  const sender = resolvingSender(deps.sender);
  return async () => {
    const { vtaDid, holderDid } = await deps.parties();
    if (!vtaDid || !holderDid) return null;
    return {
      sender,
      holder: { did: holderDid },
      service: { did: vtaDid },
      localOnly: await deps.resolvedLocally(),
    };
  };
}
