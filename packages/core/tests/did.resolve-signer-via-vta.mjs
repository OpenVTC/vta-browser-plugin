// The remaining direct resolutions (SEC-4254, after SEC-4045's #498):
//
// - a Trust-Task proof's signer, and a room record's, resolve through the
//   user's VTA by default, with the same offline checks and fallback rules as
//   every other host-named DID — and nothing is fetched from the browser;
// - except where trusting the VTA would be circular: the VTA's own DID, the
//   mediator it is reached through, and any other DID the wallet marks
//   local-only are never sent to it, so a proof the VTA signed is never
//   verified against a document the VTA supplied;
// - the DIDs resolved to *reach* the agent (`didcomm`'s resolveKeyAgreement,
//   resolveVtaServices, resolveDidDocument, resolveMediatorEndpoint) never go
//   through the VTA, and run the injected egress guard first.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  guardDidHost,
  isBlockedEndpointError,
  isLocalOnlyDid,
  resolveDidDocumentPreferRemote,
  setDnsResolver,
  setRemoteDidResolver,
  setRemoteRetryPolicy,
} from "../dist/did/index.js";
import {
  resolveDidDocument,
  resolveKeyAgreement,
  resolveMediatorEndpoint,
  resolveVtaServices,
  setLocalDidGuard,
} from "../dist/didcomm/index.js";
import { generateSigningIdentity, signTrustTask, verifyTrustTaskProof } from "../dist/index.js";
import { vtaDidResolver, VtaClientError } from "../dist/vta/index.js";

const VTA = "did:webvh:QmVta:vta.example.org";
const MEDIATOR = "did:webvh:QmMed:mediator.example.org";
const SIGNER = "did:webvh:QmSCID:rp.example.org";
const RESOLVE = "https://trusttasks.org/spec/vta/dids/resolve/0.1";

/** A did:webvh identity whose key is a fresh Ed25519 one, and its document. */
function webvhSigner(did) {
  const key = generateSigningIdentity();
  const mb = key.did.slice("did:key:".length);
  const kid = `${did}#k1`;
  return {
    signing: { ...key, did, kid },
    document: {
      id: did,
      verificationMethod: [{ id: kid, type: "Multikey", controller: did, publicKeyMultibase: mb }],
      authentication: [kid],
      assertionMethod: [kid],
    },
  };
}

const resolution = (didDocument) => ({
  didDocument,
  didDocumentMetadata: { scid: didDocument.id.split(":")[2] },
  didResolutionMetadata: {},
});

async function signed(signing, proofPurpose = "authentication") {
  const envelope = {
    id: "urn:uuid:1",
    type: "https://trusttasks.org/spec/task-consent/request/0.1",
    issuer: signing.did,
    recipient: "did:key:zHolder",
    issuedAt: new Date().toISOString(),
    payload: { hello: "world" },
  };
  await signTrustTask({ envelope, signing, proofPurpose });
  return envelope;
}

/** Record fetches and fail them: the local resolver, offline. */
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

/** A VTA that answers `vta/dids/resolve` from `docs`, recording what it was asked. */
function fakeVta(docs, { localOnly } = {}) {
  const asked = [];
  let sessions = 0;
  const sender = {
    async send(envelope) {
      assert.equal(envelope.type, RESOLVE);
      asked.push(envelope.payload.did);
      const d = docs[envelope.payload.did];
      if (!d) throw new VtaClientError("e.p.msg.bad_request", "nf", { details: { code: "vta/dids/resolve:notFound" } });
      return resolution(d);
    },
  };
  const session = async () => {
    sessions++;
    return {
      sender,
      holder: { did: "did:peer:holder" },
      service: { did: VTA },
      ...(localOnly ? { localOnly } : {}),
    };
  };
  return { asked, session, sessions: () => sessions };
}

function setup(t, resolver, opts) {
  setDnsResolver(null); // act as Chrome: no DNS API
  setRemoteRetryPolicy({ sleep: async () => {} });
  setRemoteDidResolver(resolver, opts);
  t.after(() => {
    setRemoteDidResolver(null);
    setRemoteRetryPolicy(undefined);
    setDnsResolver(undefined);
    setLocalDidGuard(null);
  });
}

test("a Trust-Task proof's did:webvh signer resolves through the VTA, fetching nothing", async (t) => {
  const fetched = recordFetch(t);
  const rp = webvhSigner(SIGNER);
  const vta = fakeVta({ [SIGNER]: rp.document });
  setup(t, vtaDidResolver(vta.session));

  const v = await verifyTrustTaskProof(await signed(rp.signing), { expectedProofPurpose: "authentication" });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.signer, SIGNER);
  assert.deepEqual(vta.asked, [SIGNER]);
  assert.deepEqual(fetched, []);
});

test("the signer path keeps the offline checks: a document for another DID is refused", async (t) => {
  recordFetch(t);
  const rp = webvhSigner(SIGNER);
  const other = webvhSigner("did:webvh:QmOther:evil.example.org");
  setup(t, async () => resolution(other.document));
  const v = await verifyTrustTaskProof(await signed(rp.signing));
  assert.equal(v.verified, false);
  assert.match(v.reason, /refused/);
});

test("the signer path keeps the fallback rules: resolutionFailed never falls back to the browser", async (t) => {
  const fetched = recordFetch(t);
  const rp = webvhSigner(SIGNER);
  let calls = 0;
  setup(
    t,
    vtaDidResolver(async () => ({
      sender: {
        async send() {
          calls++;
          throw new VtaClientError("e.p.msg.bad_request", "x", { details: { code: "vta/dids/resolve:resolutionFailed" } });
        },
      },
      holder: { did: "did:peer:holder" },
      service: { did: VTA },
    })),
  );
  const v = await verifyTrustTaskProof(await signed(rp.signing));
  assert.equal(v.verified, false);
  assert.equal(calls, 3, "first attempt plus two retries");
  assert.deepEqual(fetched, []);
});

test("a blocked signer host is sent nowhere: the guard runs before the VTA is asked", async (t) => {
  const fetched = recordFetch(t);
  const vta = fakeVta({});
  setup(t, vtaDidResolver(vta.session));
  await assert.rejects(resolveDidDocumentPreferRemote("did:webvh:QmSCID:10.0.0.7"), (e) => isBlockedEndpointError(e));
  assert.deepEqual(vta.asked, []);
  assert.equal(vta.sessions(), 0);
  assert.deepEqual(fetched, []);
});

test("circular: a proof signed as the connected VTA is never verified against a document the VTA supplied", async (t) => {
  const fetched = recordFetch(t);
  // A VTA that would vouch for a key it chose under its own DID.
  const forged = webvhSigner(VTA);
  const vta = fakeVta({ [VTA]: forged.document });
  setup(t, vtaDidResolver(vta.session));

  const v = await verifyTrustTaskProof(await signed(forged.signing));
  // The VTA was not asked; the local guarded resolver was (offline here), so
  // the forged document never reached the verifier.
  assert.equal(v.verified, false);
  assert.equal(v.signer, VTA);
  assert.deepEqual(vta.asked, []);
  assert.ok(fetched.some((u) => u.includes("vta.example.org")), `fetched ${fetched}`);
});

test("circular: the agent's own DID is refused after the session opens, case-blind", async (t) => {
  recordFetch(t);
  const vta = fakeVta({ [VTA]: webvhSigner(VTA).document });
  setup(t, vtaDidResolver(vta.session));
  await assert.rejects(resolveDidDocumentPreferRemote(VTA.replace("vta.example.org", "VTA.Example.org")));
  assert.deepEqual(vta.asked, []);
});

test("circular: the mediator the VTA is reached through stays local (before the session opens)", async (t) => {
  const fetched = recordFetch(t);
  const vta = fakeVta({ [MEDIATOR]: webvhSigner(MEDIATOR).document });
  setup(t, vtaDidResolver(vta.session), { localOnly: () => [VTA, MEDIATOR] });
  await assert.rejects(resolveDidDocumentPreferRemote(MEDIATOR));
  assert.deepEqual(vta.asked, []);
  assert.equal(vta.sessions(), 0, "no session is opened for a local-only DID");
  assert.ok(fetched.some((u) => u.includes("mediator.example.org")));
});

test("circular: a session's own localOnly list is honoured too", async (t) => {
  recordFetch(t);
  const vta = fakeVta({ [MEDIATOR]: webvhSigner(MEDIATOR).document }, { localOnly: [MEDIATOR] });
  setup(t, vtaDidResolver(vta.session));
  await assert.rejects(resolveDidDocumentPreferRemote(MEDIATOR));
  assert.deepEqual(vta.asked, []);
  // Anyone else still goes to the VTA.
  const rp = webvhSigner(SIGNER);
  const vta2 = fakeVta({ [SIGNER]: rp.document }, { localOnly: [MEDIATOR] });
  setup(t, vtaDidResolver(vta2.session));
  assert.equal((await resolveDidDocumentPreferRemote(SIGNER)).id, SIGNER);
  assert.deepEqual(vta2.asked, [SIGNER]);
});

test("isLocalOnlyDid compares case-blind and ignores non-strings", () => {
  assert.equal(isLocalOnlyDid(VTA, [VTA]), true);
  assert.equal(isLocalOnlyDid(VTA.toUpperCase(), [VTA]), true);
  assert.equal(isLocalOnlyDid(SIGNER, [VTA, MEDIATOR, undefined]), false);
});

test("guardDidHost judges did:webvh / did:webs / did:scid URL hosts and passes self-certifying DIDs", async (t) => {
  setDnsResolver(null);
  t.after(() => setDnsResolver(undefined));
  await assert.rejects(guardDidHost("did:webvh:QmSCID:127.0.0.1"), isBlockedEndpointError);
  await assert.rejects(guardDidHost("did:webs:localhost:EAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"), isBlockedEndpointError);
  await assert.rejects(guardDidHost("did:scid:vh:1:QmX?src=192.168.0.1"), isBlockedEndpointError);
  await guardDidHost(SIGNER);
  await guardDidHost("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
});

test("guardDidHost runs the DNS check where the platform has one (Firefox)", async (t) => {
  setDnsResolver(async () => ({ addresses: ["10.1.2.3"] }));
  t.after(() => setDnsResolver(undefined));
  await assert.rejects(guardDidHost("did:webvh:QmSCID:rebind.example.org"), isBlockedEndpointError);
});

test("reaching the agent stays local: didcomm's resolutions never ask the VTA and run the guard first", async (t) => {
  const fetched = recordFetch(t);
  const vta = fakeVta({ [VTA]: webvhSigner(VTA).document, [MEDIATOR]: webvhSigner(MEDIATOR).document });
  setup(t, vtaDidResolver(vta.session));
  const guarded = [];
  setLocalDidGuard(async (did) => {
    guarded.push(did);
  });

  for (const run of [
    () => resolveVtaServices(VTA),
    () => resolveKeyAgreement(VTA),
    () => resolveDidDocument(VTA),
    () => resolveMediatorEndpoint(MEDIATOR),
  ]) {
    await assert.rejects(run()); // offline: the local resolver could not fetch
  }
  assert.deepEqual(guarded, [VTA, VTA, VTA, MEDIATOR]);
  assert.deepEqual(vta.asked, []);
  assert.equal(vta.sessions(), 0);
  assert.ok(fetched.length > 0, "the local resolver was the one that tried");
});

test("reaching the agent: a refused host is never fetched", async (t) => {
  const fetched = recordFetch(t);
  setup(t, null);
  setLocalDidGuard(guardDidHost);
  for (const run of [
    () => resolveVtaServices("did:webvh:QmVta:127.0.0.1"),
    () => resolveKeyAgreement("did:webvh:QmVta:10.0.0.1"),
    () => resolveMediatorEndpoint("did:webvh:QmMed:192.168.1.1"),
  ]) {
    await assert.rejects(run(), isBlockedEndpointError);
  }
  assert.deepEqual(fetched, []);
});
