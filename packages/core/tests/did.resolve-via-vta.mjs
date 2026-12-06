// Host-named DIDs resolve through the user's VTA (`vta/dids/resolve/0.1`,
// SEC-4045), so the browser contacts no DID host: the VTA path is taken when
// a resolver is registered, nothing is fetched when it succeeds, the local
// guarded resolver is used only when there is no VTA to ask or it lacks the
// task / method, the task's error codes map to what the wallet acts on, and
// rateLimited / resolutionFailed are retried with backoff and never fall back
// to fetching the host from the browser.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  checkRemoteResolution,
  DidResolutionError,
  deriveSigningKeyId,
  isDidResolutionError,
  isRemoteResolvable,
  RemoteResolverUnavailableError,
  resolveContactDocument,
  resolveDidDocumentAt,
  setDnsResolver,
  setRemoteDidResolver,
  setRemoteRetryPolicy,
  verifyDid,
} from "../dist/did/index.js";
import { mapDidsResolveError, VtaClientError, vtaDidResolver } from "../dist/vta/index.js";

const WEBVH = "did:webvh:QmSCID:rp.example.org";
const WEBS = "did:webs:rp.example.org:EAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
const WEB = "did:web:rp.example.org";
const RESOLVE = "https://trusttasks.org/spec/vta/dids/resolve/0.1";

const doc = (id, extra = {}) => ({
  didDocument: { id, alsoKnownAs: ["https://rp.example.org/@rp"], authentication: [`${id}#k1`], ...extra },
  didDocumentMetadata: { versionId: "1-Qm", scid: "QmSCID" },
  didResolutionMetadata: { contentType: "application/did+json" },
});

/** Fail the test on any network access: the VTA path must contact no host. */
function forbidFetch(t) {
  const real = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (input) => {
    seen.push(String(input?.url ?? input));
    throw new Error(`unexpected fetch ${String(input?.url ?? input)}`);
  };
  t.after(() => {
    globalThis.fetch = real;
  });
  return seen;
}

function setup(t, resolver) {
  setDnsResolver(null); // act as Chrome: no DNS API
  setRemoteRetryPolicy({ sleep: async () => {} });
  setRemoteDidResolver(resolver);
  t.after(() => {
    setRemoteDidResolver(null);
    setRemoteRetryPolicy(undefined);
    setDnsResolver(undefined);
  });
}

/** A Trust-Task sender standing in for the VTA channel. */
function fakeSender(answer) {
  const sent = [];
  return {
    sent,
    sender: {
      async send(envelope, opts) {
        sent.push({ envelope, opts });
        return answer(envelope);
      },
    },
  };
}

const session = (sender) => async () => ({ sender, holder: { did: "did:peer:holder" }, service: { did: "did:webvh:QmVta:vta.example.org" } });

const taskError = (code, extra = {}) =>
  new VtaClientError("e.p.msg.bad_request", `refused: ${code}`, { details: { code, retryable: false, ...extra } });

test("only host-named DIDs, without a path, query or fragment, go to the VTA", () => {
  for (const did of [WEBVH, WEBS, WEB, "did:web:rp.example.org%3A8443:alice"]) assert.equal(isRemoteResolvable(did), true, did);
  for (const did of [
    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    "did:peer:2.Ez6LS",
    "did:scid:vh:1:QmX?src=rp.example.org",
    `${WEBVH}#key-1`,
    `${WEB}/path`,
  ]) {
    assert.equal(isRemoteResolvable(did), false, did);
  }
});

test("verifyDid resolves a did:webvh through the VTA and fetches nothing", async (t) => {
  const fetched = forbidFetch(t);
  const { sender, sent } = fakeSender((env) => doc(env.payload.did));
  setup(t, vtaDidResolver(session(sender)));

  const v = await verifyDid(WEBVH);
  assert.equal(v.resolved, true, v.error);
  assert.deepEqual(v.alsoKnownAs, ["https://rp.example.org/@rp"]);
  assert.deepEqual(fetched, []);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].envelope.type, RESOLVE);
  assert.deepEqual(sent[0].envelope.payload, { did: WEBVH });
  assert.equal(sent[0].envelope.issuer, "did:peer:holder");
  assert.equal(sent[0].envelope.recipient, "did:webvh:QmVta:vta.example.org");
  assert.equal(sent[0].opts.expectedResponseType, `${RESOLVE}#response`);
});

test("did:webs, did:web contacts and signing-key derivation take the VTA path too", async (t) => {
  const fetched = forbidFetch(t);
  const { sender, sent } = fakeSender((env) => doc(env.payload.did));
  setup(t, vtaDidResolver(session(sender)));

  assert.equal((await verifyDid(WEBS)).resolved, true);
  const contact = await resolveContactDocument(WEB);
  assert.equal(contact.ok, true);
  assert.deepEqual(await deriveSigningKeyId(WEBVH), { did: WEBVH, candidates: [`${WEBVH}#k1`] });
  assert.deepEqual(sent.map((s) => s.envelope.payload.did), [WEBS, WEB, WEBVH]);
  assert.deepEqual(fetched, []);
});

test("resolveDidDocumentAt sends versionTime, and the VTA's notFound reads as no document then", async (t) => {
  forbidFetch(t);
  const T = "2026-10-01T00:00:00Z";
  const { sender, sent } = fakeSender((env) => {
    if (env.payload.versionTime === "2001-01-01T00:00:00Z") throw taskError("vta/dids/resolve:notFound");
    return doc(env.payload.did);
  });
  setup(t, vtaDidResolver(session(sender)));
  assert.equal((await resolveDidDocumentAt(WEBVH, T)).id, WEBVH);
  assert.deepEqual(sent[0].envelope.payload, { did: WEBVH, versionTime: T });
  assert.equal(await resolveDidDocumentAt(WEBVH, "2001-01-01T00:00:00Z"), null);
});

test("the host guard still runs first: a blocked host is sent nowhere", async (t) => {
  forbidFetch(t);
  const { sender, sent } = fakeSender((env) => doc(env.payload.did));
  setup(t, vtaDidResolver(session(sender)));
  const v = await verifyDid("did:webvh:QmSCID:127.0.0.1");
  assert.equal(v.resolved, false);
  assert.equal(sent.length, 0);
});

test("the wallet's offline checks refuse an inconsistent answer", async (t) => {
  forbidFetch(t);
  setup(t, async (did) => doc("did:webvh:QmOther:evil.example.org"));
  const v = await verifyDid(WEBVH);
  assert.equal(v.resolved, false);
  assert.match(v.error, /refused/);

  assert.throws(
    () => checkRemoteResolution(WEBVH, { ...doc(WEBVH), didDocumentMetadata: { scid: "QmWrong" } }),
    (e) => isDidResolutionError(e) && e.reason === "inconsistent",
  );
  assert.throws(() => checkRemoteResolution(WEBVH, { didDocument: [] }), (e) => e.reason === "inconsistent");
  assert.doesNotThrow(() => checkRemoteResolution(WEBVH, doc(WEBVH)));
});

/** Record fetches and fail them: the local resolver's network, offline. */
function recordFetch(t) {
  const real = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (input) => {
    seen.push(String(input?.url ?? input));
    throw new Error("offline");
  };
  t.after(() => {
    globalThis.fetch = real;
  });
  return seen;
}

test("falls back to the guarded local resolver when there is no agent, no session, or an older agent", async (t) => {
  const cases = [
    ["no agent", async () => null, () => assert.fail("not sent")],
    ["locked wallet", async () => { throw new Error("wallet locked"); }, () => assert.fail("not sent")],
    ["unknown task", null, () => { throw taskError("unsupportedType"); }],
    ["no channel routes it", null, () => { throw new VtaClientError("e.client.unsupported", "no channel"); }],
    ["method not served", null, () => { throw taskError("vta/dids/resolve:unsupportedMethod"); }],
  ];
  for (const [label, sess, answer] of cases) {
    const seen = recordFetch(t);
    const { sender } = fakeSender(answer);
    setup(t, vtaDidResolver(sess ?? session(sender)));
    const v = await verifyDid(WEBVH);
    // The local resolver ran (it reached for the DID's host) and, offline, failed.
    assert.equal(v.resolved, false, label);
    assert.ok(seen.some((u) => u.includes("rp.example.org")), `${label}: fetched ${seen}`);
  }
  // Still guarded on that path: a blocked host is refused before any fetch.
  const seen = recordFetch(t);
  setup(t, vtaDidResolver(async () => null));
  assert.equal((await verifyDid("did:webvh:QmSCID:192.168.1.1")).resolved, false);
  assert.deepEqual(seen, []);
});

test("an older agent costs one round trip, not one per DID", async (t) => {
  forbidFetch(t);
  let calls = 0;
  const { sender } = fakeSender(() => {
    calls++;
    throw taskError("unsupportedType");
  });
  const resolver = vtaDidResolver(session(sender));
  await assert.rejects(resolver(WEBVH, {}), RemoteResolverUnavailableError);
  await assert.rejects(resolver(WEBS, {}), RemoteResolverUnavailableError);
  assert.equal(calls, 1);
});

test("resolutionFailed is retried with backoff, then reported — never fetched from the browser", async (t) => {
  const fetched = forbidFetch(t);
  const sleeps = [];
  let calls = 0;
  const { sender } = fakeSender(() => {
    calls++;
    throw taskError("vta/dids/resolve:resolutionFailed", { retryable: true });
  });
  setup(t, vtaDidResolver(session(sender)));
  setRemoteRetryPolicy({ sleep: async (ms) => void sleeps.push(ms) });
  const v = await verifyDid(WEBVH);
  assert.equal(v.resolved, false);
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [250, 1000]);
  assert.deepEqual(fetched, []);
});

test("resolutionFailed then success resolves", async (t) => {
  forbidFetch(t);
  let calls = 0;
  const { sender } = fakeSender((env) => {
    if (calls++ === 0) throw taskError("vta/dids/resolve:resolutionFailed", { retryable: true });
    return doc(env.payload.did);
  });
  setup(t, vtaDidResolver(session(sender)));
  assert.equal((await verifyDid(WEBVH)).resolved, true);
  assert.equal(calls, 2);
});

test("rateLimited waits retryAfter when short, and fails at once when long", async (t) => {
  forbidFetch(t);
  const sleeps = [];
  let calls = 0;
  const soon = () => new Date(Date.now() + 1500).toISOString();
  const { sender } = fakeSender((env) => {
    if (calls++ === 0) throw taskError("vta/dids/resolve:rateLimited", { retryable: true, retryAfter: soon() });
    return doc(env.payload.did);
  });
  setup(t, vtaDidResolver(session(sender)));
  setRemoteRetryPolicy({ sleep: async (ms) => void sleeps.push(ms) });
  assert.equal((await verifyDid(WEBVH)).resolved, true);
  assert.equal(sleeps.length, 1);
  assert.ok(sleeps[0] > 0 && sleeps[0] <= 1500, String(sleeps[0]));

  let later = 0;
  const { sender: s2 } = fakeSender(() => {
    later++;
    throw taskError("vta/dids/resolve:rateLimited", { retryable: true, retryAfter: new Date(Date.now() + 60_000).toISOString() });
  });
  setRemoteDidResolver(vtaDidResolver(session(s2)));
  const v = await verifyDid(WEBVH);
  assert.equal(v.resolved, false);
  assert.equal(later, 1);
});

test("notFound and invalidDid are final: no retry, no fallback", async (t) => {
  const fetched = forbidFetch(t);
  for (const reason of ["notFound", "invalidDid"]) {
    let calls = 0;
    const { sender } = fakeSender(() => {
      calls++;
      throw taskError(`vta/dids/resolve:${reason}`);
    });
    setup(t, vtaDidResolver(session(sender)));
    const v = await verifyDid(WEBVH);
    assert.equal(v.resolved, false, reason);
    assert.equal(calls, 1, reason);
  }
  assert.deepEqual(fetched, []);
});

test("error mapping is on the stable codes", () => {
  const now = Date.parse("2026-12-05T00:00:00Z");
  const m = (e) => mapDidsResolveError(e, now);
  for (const reason of ["invalidDid", "unsupportedMethod", "notFound", "resolutionFailed", "rateLimited"]) {
    const e = m(taskError(`vta/dids/resolve:${reason}`));
    assert.ok(e instanceof DidResolutionError, reason);
    assert.equal(e.reason, reason);
    assert.equal(e.retryable, reason === "resolutionFailed" || reason === "rateLimited");
  }
  assert.equal(m(taskError("vta/dids/resolve:rateLimited", { retryAfter: "2026-12-05T00:00:30Z" })).retryAfterMs, 30_000);
  // A skewed or hostile retryAfter is capped.
  assert.equal(m(taskError("vta/dids/resolve:rateLimited", { retryAfter: "2099-01-01T00:00:00Z" })).retryAfterMs, 300_000);
  assert.ok(m(taskError("unsupportedType")) instanceof RemoteResolverUnavailableError);
  assert.ok(m(taskError("unsupported_type")) instanceof RemoteResolverUnavailableError);
  assert.ok(m(taskError("unsupportedVersion")) instanceof RemoteResolverUnavailableError);
  assert.ok(m(new VtaClientError("e.client.unsupported", "x")) instanceof RemoteResolverUnavailableError);
  // An unknown extended code, a transport failure, a refusal: resolutionFailed.
  for (const e of [
    taskError("vta/dids/resolve:somethingNew"),
    new VtaClientError("e.client.timeout", "slow"),
    new VtaClientError("e.client.network", "down"),
    taskError("permissionDenied"),
    new Error("boom"),
  ]) {
    assert.equal(m(e).reason, "resolutionFailed", String(e.message));
  }
  const limited = m(new VtaClientError("e.p.msg.rate_limited", "429", { details: { rateLimit: { retryAfterSecs: 7 } } }));
  assert.equal(limited.reason, "rateLimited");
  assert.equal(limited.retryAfterMs, 7000);
});

test("did:key and did:peer never go to the VTA", async (t) => {
  let calls = 0;
  setup(t, async () => {
    calls++;
    throw new Error("must not be called");
  });
  assert.equal((await verifyDid("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")).resolved, true);
  assert.equal(calls, 0);
});
