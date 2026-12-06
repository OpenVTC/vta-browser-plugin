// What every identity an agent holds is, whatever its DID method:
// `vta/dids/{list,get,methods/list}/0.1`.
//
// These replaced asking each method's family in turn. `vta/webvh/dids/list`
// and `vta/webs/dids/list` (both retired) each answered for their own method
// only, and every caller asked only the methods it knew about — so an agent
// whose identities were all did:webs had none, by every surface in this
// wallet. The answer is one `DidSummary` per identity, any method, any level,
// with what only its method has under `methodDetails` (a consumer ignores a
// member it does not recognise: a method is added by a profile, not a schema
// change). What an identity *does* — create, update, rotate, its log or key
// event log, delete — stays with its method's own tasks.
//
// Typed on `TaskParty` (a DID, nothing more): only `.did` is ever read, so the
// console, which holds no key material, can call these too.
//
// `vta/dids/resolve/0.1` is the odd one out: it resolves *any* DID, not one the
// agent holds, under the agent's public-hosts-only egress policy. It is how the
// wallet resolves host-named DIDs without the browser contacting the host
// (`did/remote-resolver.ts`); {@link vtaDidResolver} adapts it to that seam.

import { isStandardCode, normalizeCode } from "@openvtc/trust-tasks/runtime";

import {
  DidResolutionError,
  isLocalOnlyDid,
  RemoteResolverUnavailableError,
  type DidResolutionReason,
  type DidResolutionResult,
  type RemoteDidResolver,
  type RemoteResolveOptions,
} from "../did/remote-resolver.js";
import { collectPages } from "../util/pages.js";

import type { TaskParty, TrustTaskSender } from "./channel.js";
import { VtaClientError } from "./errors.js";
import { buildTrustTask } from "./trust-task.js";

import {
  TYPE_URI as DIDS_LIST,
  RESPONSE_TYPE_URI as DIDS_LIST_RESPONSE,
  type Payload as DidsListPayload,
  type Response as DidsListResponse,
  type DidSummary,
  type DidClass,
} from "../specs/vta/dids/list/0.1/payload.js";
import {
  TYPE_URI as DIDS_GET,
  RESPONSE_TYPE_URI as DIDS_GET_RESPONSE,
  type Response as DidsGetResponse,
} from "../specs/vta/dids/get/0.1/payload.js";
import {
  TYPE_URI as DIDS_METHODS_LIST,
  RESPONSE_TYPE_URI as DIDS_METHODS_LIST_RESPONSE,
  type Response as DidMethodsResponse,
  type MethodInfo,
} from "../specs/vta/dids/methods/list/0.1/payload.js";

import {
  TYPE_URI as DIDS_RESOLVE,
  RESPONSE_TYPE_URI as DIDS_RESOLVE_RESPONSE,
  type Payload as DidsResolvePayload,
  type Response as DidsResolveResponse,
} from "../specs/vta/dids/resolve/0.1/payload.js";

export type { DidSummary, DidClass, MethodInfo };

/** Who is asking, and which agent. */
export interface DidsCall {
  holder: TaskParty;
  service: TaskParty;
}

/** What a listing is narrowed to. Every filter narrows; absent means any. */
export interface DidsListParams extends DidsCall {
  contextId?: string | undefined;
  /** Method profile names: `webvh`, `scid:vh`, `webs`, `key`. */
  methods?: string[] | undefined;
  serverId?: string | undefined;
  didClass?: DidClass | undefined;
  includeDeactivated?: boolean | undefined;
}

/**
 * Every identity the caller may see, of every method, read to the end of its
 * cursor (`collectPages`): a short page is not the end, only an absent
 * `nextCursor` is.
 */
export async function didsList(
  sender: TrustTaskSender,
  params: DidsListParams,
): Promise<DidSummary[]> {
  return collectPages("DIDs", async (cursor) => {
    const payload: DidsListPayload = {
      ...(params.contextId ? { contextId: params.contextId } : {}),
      // The generated type spells the schema's 1–16 bound as tuples; the
      // agent checks the bound against the schema itself.
      ...(params.methods?.length
        ? { methods: params.methods as NonNullable<DidsListPayload["methods"]> }
        : {}),
      ...(params.serverId ? { serverId: params.serverId } : {}),
      ...(params.didClass ? { class: params.didClass } : {}),
      ...(params.includeDeactivated ? { includeDeactivated: true } : {}),
      ...(cursor ? { cursor } : {}),
    };
    const r = await sender.send<DidsListResponse>(
      buildTrustTask(DIDS_LIST, payload as Record<string, unknown>, {
        issuer: params.holder.did,
        recipient: params.service.did,
      }),
      { expectedResponseType: DIDS_LIST_RESPONSE, operationLabel: "vta/dids/list" },
    );
    return { items: r.dids, nextCursor: r.nextCursor };
  });
}

/**
 * One identity's summary. The agent answers `vta/dids/get:notFound` alike for
 * one it does not hold and one the caller may not see, and that refusal
 * propagates as the channel's error.
 */
export async function didsGet(
  sender: TrustTaskSender,
  params: DidsCall & { did: string },
): Promise<DidSummary> {
  const r = await sender.send<DidsGetResponse>(
    buildTrustTask(
      DIDS_GET,
      { did: params.did },
      { issuer: params.holder.did, recipient: params.service.did },
    ),
    { expectedResponseType: DIDS_GET_RESPONSE, operationLabel: "vta/dids/get" },
  );
  return r.did;
}

/**
 * The DID methods the agent holds, lists and will create now, and the tasks
 * that serve each — what a surface reads to decide what to offer for an
 * identity, rather than the DID string's prefix.
 */
export async function didMethodsList(
  sender: TrustTaskSender,
  params: DidsCall,
): Promise<MethodInfo[]> {
  const r = await sender.send<DidMethodsResponse>(
    buildTrustTask(
      DIDS_METHODS_LIST,
      {},
      { issuer: params.holder.did, recipient: params.service.did },
    ),
    { expectedResponseType: DIDS_METHODS_LIST_RESPONSE, operationLabel: "vta/dids/methods/list" },
  );
  return r.methods;
}

/**
 * Resolve any DID at the agent (`vta/dids/resolve/0.1`). At most one of
 * `versionTime` / `versionId`; only did:webvh honours either. Refusals
 * propagate as the channel's `VtaClientError`; {@link vtaDidResolver} maps
 * them.
 */
export async function didsResolve(
  sender: TrustTaskSender,
  params: DidsCall & { did: string } & RemoteResolveOptions,
): Promise<DidsResolveResponse> {
  if (params.versionTime !== undefined && params.versionId !== undefined) {
    throw new DidResolutionError("ask for a versionTime or a versionId, not both", "invalidDid");
  }
  const payload: DidsResolvePayload = {
    did: params.did,
    ...(params.versionTime !== undefined ? { versionTime: params.versionTime } : {}),
    ...(params.versionId !== undefined ? { versionId: params.versionId } : {}),
  };
  return sender.send<DidsResolveResponse>(
    buildTrustTask(DIDS_RESOLVE, payload as unknown as Record<string, unknown>, {
      issuer: params.holder.did,
      recipient: params.service.did,
    }),
    { expectedResponseType: DIDS_RESOLVE_RESPONSE, operationLabel: "vta/dids/resolve" },
  );
}

const RESOLVE_CODE_PREFIX = "vta/dids/resolve:";
const RESOLVE_REASONS: ReadonlySet<string> = new Set<DidResolutionReason>([
  "invalidDid",
  "unsupportedMethod",
  "notFound",
  "resolutionFailed",
  "rateLimited",
]);

/** The standard framework codes an agent that predates the task answers with. */
const UNKNOWN_TASK_CODES: ReadonlySet<string> = new Set(["unsupportedType", "unsupportedVersion"]);

/** The longest `retryAfter` honoured, so a hostile or skewed value cannot park a caller. */
const MAX_RETRY_AFTER_MS = 5 * 60_000;

function retryAfterMs(value: unknown, nowMs: number): number | undefined {
  if (typeof value !== "string") return undefined;
  const at = Date.parse(value);
  if (Number.isNaN(at)) return undefined;
  return Math.min(Math.max(0, at - nowMs), MAX_RETRY_AFTER_MS);
}

/**
 * Map a failed `vta/dids/resolve` to what `did/remote-resolver.ts` acts on, on
 * the stable codes only (R3.7):
 *
 * - the task's own `vta/dids/resolve:<reason>` → {@link DidResolutionError}
 *   with that reason (`retryAfter` carried for `rateLimited`);
 * - an agent that does not know the task — a standard `unsupportedType` /
 *   `unsupportedVersion`, or no channel that routes it
 *   (`e.client.unsupported`) → {@link RemoteResolverUnavailableError}, so the
 *   wallet resolves locally;
 * - a transport-level rate limit (`e.p.msg.rate_limited`) → `rateLimited`;
 * - anything else — a timeout, a dropped connection, a refusal — →
 *   `resolutionFailed`: retryable, and never a reason to fetch the host from
 *   the browser instead.
 */
export function mapDidsResolveError(err: unknown, nowMs: number = Date.now()): Error {
  if (err instanceof DidResolutionError || err instanceof RemoteResolverUnavailableError) return err;
  if (err instanceof VtaClientError) {
    if (err.code === "e.client.unsupported") {
      return new RemoteResolverUnavailableError("the agent does not route vta/dids/resolve");
    }
    const details = (err.details ?? {}) as { code?: unknown; retryAfter?: unknown; rateLimit?: { retryAfterSecs?: unknown } };
    const raw = typeof details.code === "string" ? details.code : "";
    if (raw.startsWith(RESOLVE_CODE_PREFIX)) {
      const reason = raw.slice(RESOLVE_CODE_PREFIX.length);
      if (RESOLVE_REASONS.has(reason)) {
        const wait = retryAfterMs(details.retryAfter, nowMs);
        return new DidResolutionError(
          err.message || raw,
          reason as DidResolutionReason,
          wait !== undefined ? { retryAfterMs: wait } : {},
        );
      }
    }
    const norm = normalizeCode(raw);
    if (isStandardCode(norm) && UNKNOWN_TASK_CODES.has(norm)) {
      return new RemoteResolverUnavailableError("the agent does not serve vta/dids/resolve/0.1");
    }
    if (err.code === "e.p.msg.rate_limited") {
      const secs = details.rateLimit?.retryAfterSecs;
      return new DidResolutionError(err.message, "rateLimited", {
        ...(typeof secs === "number" ? { retryAfterMs: Math.min(secs * 1000, MAX_RETRY_AFTER_MS) } : {}),
      });
    }
    return new DidResolutionError(err.message, "resolutionFailed");
  }
  return new DidResolutionError(err instanceof Error ? err.message : String(err), "resolutionFailed");
}

/** A sender bound to the agent to ask, or `null` when there is none. */
export type DidResolverSession = DidsCall & {
  sender: TrustTaskSender;
  /** DIDs this agent must not be asked to resolve beside its own — the
   *  mediator it is reached through. The agent's own DID (`service.did`) is
   *  always refused. */
  localOnly?: readonly string[];
};

/**
 * Adapt `vta/dids/resolve` to `did/remote-resolver.ts`'s
 * {@link RemoteDidResolver}, for `setRemoteDidResolver`.
 *
 * `session` is called per resolution. Returning `null` — or throwing, which is
 * what opening a session does when the wallet is locked or no agent is
 * connected — means there is no agent to ask, and the wallet resolves locally.
 * An agent that answered "unknown task" is remembered for
 * `unsupportedTtlMs` (default 10 minutes), so an older agent costs one round
 * trip, not one per DID.
 */
export function vtaDidResolver(
  session: () => Promise<DidResolverSession | null>,
  opts: { unsupportedTtlMs?: number; now?: () => number } = {},
): RemoteDidResolver {
  const ttl = opts.unsupportedTtlMs ?? 10 * 60_000;
  const now = opts.now ?? Date.now;
  const unsupportedUntil = new Map<string, number>();
  return async (did, options): Promise<DidResolutionResult> => {
    let s: DidResolverSession | null;
    try {
      s = await session();
    } catch (e) {
      throw new RemoteResolverUnavailableError(
        `no agent session to resolve through: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    if (!s) throw new RemoteResolverUnavailableError("no connected agent");
    const agent = s.service.did;
    // Circular: the agent's document is what verifies the agent, and the
    // mediator's is what reaches it. Resolved locally, guarded, instead.
    if (isLocalOnlyDid(did, [agent, ...(s.localOnly ?? [])])) {
      throw new RemoteResolverUnavailableError("the agent is not asked to resolve its own DID or its mediator's");
    }
    const until = unsupportedUntil.get(agent);
    if (until !== undefined && until > now()) {
      throw new RemoteResolverUnavailableError("the agent does not serve vta/dids/resolve/0.1");
    }
    try {
      const r = await didsResolve(s.sender, { holder: s.holder, service: s.service, did, ...options });
      return {
        didDocument: r.didDocument as Record<string, unknown>,
        didDocumentMetadata: r.didDocumentMetadata as Record<string, unknown>,
        didResolutionMetadata: r.didResolutionMetadata as Record<string, unknown>,
      };
    } catch (e) {
      const mapped = mapDidsResolveError(e, now());
      if (mapped instanceof RemoteResolverUnavailableError) unsupportedUntil.set(agent, now() + ttl);
      throw mapped;
    }
  };
}
