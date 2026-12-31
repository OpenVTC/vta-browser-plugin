// The management console resolves host-named DIDs through the agent it
// administers (SEC-4254), over its own relay, with core's policy unchanged —
// and never asks the agent about itself, another onboarded agent, or a
// mediator one is reached through.
//
// Also pins the wiring that a unit test of a pure module cannot see: the
// console and the offscreen document both register the VTA resolver with a
// local-only list, and both register the egress guard for what still resolves
// locally (outside a development build).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  isDidResolutionError,
  mapDidsResolveError,
  resolveDidDocumentPreferRemote,
  setDnsResolver,
  setRemoteDidResolver,
  setRemoteRetryPolicy,
  VtaClientError,
  vtaDidResolver,
} from "@openvtc/pnm-core";
import {
  managerDidResolverSession,
  parseResolvedLocallyDids,
  relayErrorAsVtaClientError,
} from "../src/manager/did-resolver.ts";
import { RelayTaskError } from "../src/manager/carrier.ts";

const VTA = "did:webvh:QmVta:vta.example.org";
const OTHER_VTA = "did:webvh:QmVta2:vta2.example.org";
const MEDIATOR = "did:webvh:QmMed:mediator.example.org";
const TSP_MEDIATOR = "did:webvh:QmTsp:tsp.example.org";
const RP = "did:webvh:QmSCID:rp.example.org";
const RESOLVE = "https://trusttasks.org/spec/vta/dids/resolve/0.1";

const record = JSON.stringify({
  state: {
    connections: {
      activeVtaDid: VTA,
      vtas: {
        [VTA]: { holderDid: "did:peer:holder", mediatorDid: MEDIATOR, tspMediatorDid: TSP_MEDIATOR },
        [OTHER_VTA]: { holderDid: "did:peer:holder2" },
      },
    },
  },
});

test("parseResolvedLocallyDids: every agent and every mediator it is reached through", () => {
  assert.deepEqual(parseResolvedLocallyDids(record).sort(), [MEDIATOR, OTHER_VTA, TSP_MEDIATOR, VTA].sort());
  assert.deepEqual(parseResolvedLocallyDids(undefined), []);
  assert.deepEqual(parseResolvedLocallyDids("not json"), []);
});

test("a relay refusal maps on its code exactly as the offscreen document's would", () => {
  const relay = (code: string, details?: unknown) =>
    new RelayTaskError(RESOLVE, `vta/dids/resolve failed: ${code}`, { code, ...(details !== undefined ? { details } : {}) });
  const map = (e: unknown) => mapDidsResolveError(relayErrorAsVtaClientError(e));

  const notFound = map(relay("vta/dids/resolve:notFound"));
  assert.ok(isDidResolutionError(notFound) && notFound.reason === "notFound");
  const limited = map(relay("vta/dids/resolve:rateLimited"));
  assert.ok(isDidResolutionError(limited) && limited.reason === "rateLimited");
  // An agent that predates the task, or no channel that routes it: local.
  assert.equal((map(relay("unsupportedType")) as { code?: string }).code, "E_REMOTE_RESOLVER_UNAVAILABLE");
  assert.equal((map(relay("e.client.unsupported")) as { code?: string }).code, "E_REMOTE_RESOLVER_UNAVAILABLE");
  // Anything else is a failure to resolve — retried, never a browser fetch.
  const timeout = map(relay("e.client.timeout"));
  assert.ok(isDidResolutionError(timeout) && timeout.reason === "resolutionFailed");
  const bare = map(new Error("socket closed"));
  assert.ok(isDidResolutionError(bare) && bare.reason === "resolutionFailed");
  // A VtaClientError passes through untouched.
  const v = new VtaClientError("e.client.timeout", "t");
  assert.equal(relayErrorAsVtaClientError(v), v);
});

/** The console relay, standing in: answers from `docs`, records what was asked. */
function relayVta(docs: Record<string, Record<string, unknown>>) {
  const asked: string[] = [];
  return {
    asked,
    sender: {
      async send<Res>(envelope: { type: string; payload?: unknown }): Promise<Res> {
        assert.equal(envelope.type, RESOLVE);
        const did = (envelope.payload as { did: string }).did;
        asked.push(did);
        const doc = docs[did];
        if (!doc) throw new RelayTaskError(RESOLVE, "nf", { code: "vta/dids/resolve:notFound" });
        return { didDocument: doc, didDocumentMetadata: { scid: did.split(":")[2] }, didResolutionMetadata: {} } as Res;
      },
    },
  };
}

function install(t: { after: (fn: () => void) => void }, vta: ReturnType<typeof relayVta>, parties = { vtaDid: VTA as string | null, holderDid: "did:peer:holder" as string | null }) {
  const realFetch = globalThis.fetch;
  const fetched: string[] = [];
  globalThis.fetch = (async (input: unknown) => {
    fetched.push(String((input as { url?: string })?.url ?? input));
    throw new Error("offline");
  }) as typeof fetch;
  setDnsResolver(null);
  setRemoteRetryPolicy({ sleep: async () => {} });
  const resolvedLocally = parseResolvedLocallyDids(record);
  setRemoteDidResolver(
    vtaDidResolver(
      managerDidResolverSession({
        sender: vta.sender,
        parties: async () => parties,
        resolvedLocally: async () => resolvedLocally,
      }),
    ),
    { localOnly: () => resolvedLocally },
  );
  t.after(() => {
    globalThis.fetch = realFetch;
    setRemoteDidResolver(null);
    setRemoteRetryPolicy(undefined);
    setDnsResolver(undefined);
  });
  return fetched;
}

test("the console resolves a DID it did not choose through the agent, fetching nothing", async (t) => {
  const vta = relayVta({ [RP]: { id: RP } });
  const fetched = install(t, vta);
  assert.equal((await resolveDidDocumentPreferRemote(RP)).id, RP);
  assert.deepEqual(vta.asked, [RP]);
  assert.deepEqual(fetched, []);
});

test("the console never asks the agent about itself, another agent, or a mediator", async (t) => {
  const vta = relayVta({ [VTA]: { id: VTA }, [OTHER_VTA]: { id: OTHER_VTA }, [MEDIATOR]: { id: MEDIATOR }, [TSP_MEDIATOR]: { id: TSP_MEDIATOR } });
  const fetched = install(t, vta);
  for (const did of [VTA, OTHER_VTA, MEDIATOR, TSP_MEDIATOR]) {
    // Resolved locally instead — offline here, so it fails.
    await assert.rejects(resolveDidDocumentPreferRemote(did));
  }
  assert.deepEqual(vta.asked, []);
  assert.ok(fetched.length >= 4, `the local resolver tried: ${fetched}`);
});

test("with no agent the console falls back to the guarded local resolver", async (t) => {
  const vta = relayVta({ [RP]: { id: RP } });
  const fetched = install(t, vta, { vtaDid: null, holderDid: null });
  await assert.rejects(resolveDidDocumentPreferRemote(RP));
  assert.deepEqual(vta.asked, []);
  assert.ok(fetched.some((u) => u.includes("rp.example.org")));
});

const src = (name: string) => readFileSync(fileURLToPath(new URL(`../src/${name}`, import.meta.url)), "utf8");

test("the console and the offscreen document register the resolver with a local-only list, and the guard", () => {
  const manager = src("manager.tsx");
  assert.match(manager, /setRemoteDidResolver\(\s*vtaDidResolver\(\s*managerDidResolverSession\(/);
  assert.match(manager, /\{ localOnly: \(\) => resolvedLocally \}/);
  assert.match(manager, /if \(!isDevBuild\(\)\) setLocalDidGuard\(guardDidHost\);/);

  const offscreen = src("offscreen.ts");
  assert.match(offscreen, /\{ localOnly: didsResolvedLocally \}/);
  assert.match(offscreen, /localOnly: didsResolvedLocally\(\)/);
  assert.match(offscreen, /if \(!isDevBuild\(\)\) setLocalDidGuard\(guardDidHost\);/);
  assert.match(offscreen, /^setLocalResolveAgain\(resolveLocalDidDocumentAgain, newerLocalDocument\);$/m);
  assert.match(offscreen, /reachedMediatorDids\.add\(mediatorDid\)/);
});

test("a TSP frame is looked up again only for the inbox's agent and a peer with a relationship", () => {
  const offscreen = src("offscreen.ts");
  assert.match(offscreen, /resolveVtaAgain: \(\) => resolveVtaTspEndpointAgain\(vtaDid\),/);
  assert.match(offscreen, /resolveSenderAgain: related \? resolveVtaTspEndpointAgain : undefined,/);
  assert.match(
    offscreen,
    /async \(vid\) => vid === vtaDid \|\| \(await tspRelationships\.get\(identity\.did, vid\)\) !== undefined,/,
  );
});
