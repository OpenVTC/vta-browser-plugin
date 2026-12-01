// Calendar connectors at the member's VTA (VTI-CAL-100 – 118): the tasks the
// wallet asks, the provider redirect it reads (and the state it refuses), and
// the CalDAV password sealed to the VTA's wrapping key — opened here with the
// matching secret to prove the bundle is the shape the VTA's opener reads.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { Decoder } from "cbor-x";

import {
  calendarConnectorsAuthorizeComplete,
  calendarConnectorsCreate,
  calendarConnectorsList,
  calendarConnectorsRemove,
  calendarConnectorsShow,
  calendarConnectorsUpdate,
  keysImportWrappingKey,
  readProviderRedirect,
  MICROSOFT_PERMISSION_NOTICE,
} from "../dist/calendar/index.js";
import { decodeArmor, openSealedBundle, sealCalendarCredential, x25519FromEd25519DidKey } from "../dist/provision/index.js";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const SPEC = "https://trusttasks.org/spec/";

function recordingSender(reply) {
  const sent = [];
  return {
    sent,
    async send(envelope, opts) {
      sent.push({ envelope, opts });
      return reply;
    },
  };
}

const CONNECTOR = {
  connectorId: "cc_1",
  contextId: "personal",
  provider: "google",
  label: "Work",
  state: "authorizing",
  coverage: [{ contextId: "personal", write: "titles" }],
  busy: { enabled: true },
  pendingWrites: 0,
  createdAt: "2027-01-01T00:00:00Z",
  updatedAt: "2027-01-01T00:00:00Z",
};

test("create asks connectors/create 0.1 with only the members given, addressed to the VTA", async () => {
  const s = recordingSender({ connector: CONNECTOR, authorization: { url: "https://accounts.google.com/o?x", state: "s".repeat(43), expiresAt: "2027-01-01T00:10:00Z" } });
  await calendarConnectorsCreate(s, AGENT, {
    contextId: "personal",
    provider: "google",
    label: "Work",
    coverage: [{ contextId: "personal", write: "titles" }],
    busy: { enabled: true },
    redirectUri: "https://abc.chromiumapp.org/connectors",
    caldav: undefined,
  });
  const { envelope, opts } = s.sent[0];
  assert.equal(envelope.type, `${SPEC}vta/calendar/connectors/create/0.2`);
  assert.equal(envelope.issuer, AGENT.holder.did);
  assert.equal(envelope.recipient, AGENT.service.did);
  assert.equal(opts.expectedResponseType, `${SPEC}vta/calendar/connectors/create/0.2#response`);
  assert.ok(!("caldav" in envelope.payload));
  assert.equal(envelope.payload.redirectUri, "https://abc.chromiumapp.org/connectors");
});

test("authorize/complete relays the code, or the provider's error, with the state", async () => {
  const s = recordingSender({ connector: { ...CONNECTOR, state: "active" } });
  await calendarConnectorsAuthorizeComplete(s, AGENT, "cc_1", "st", { code: "4/abc" });
  await calendarConnectorsAuthorizeComplete(s, AGENT, "cc_1", "st", { providerError: "access_denied" });
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/calendar/connectors/authorize/complete/0.1`);
  assert.deepEqual(s.sent[0].envelope.payload, { connectorId: "cc_1", state: "st", code: "4/abc" });
  assert.deepEqual(s.sent[1].envelope.payload, { connectorId: "cc_1", state: "st", providerError: "access_denied" });
});

test("list, show, update and remove ask their 0.2 tasks", async () => {
  const s = recordingSender({ connectors: [CONNECTOR], connector: CONNECTOR });
  assert.deepEqual(await calendarConnectorsList(s, AGENT), [CONNECTOR]);
  assert.deepEqual(s.sent[0].envelope.payload, {});
  await calendarConnectorsList(s, AGENT, "personal");
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "personal" });
  await calendarConnectorsShow(s, AGENT, "cc_1");
  await calendarConnectorsUpdate(s, AGENT, "cc_1", { coverage: [{ contextId: "personal", write: "busy" }], label: undefined });
  assert.deepEqual(s.sent[3].envelope.payload, { connectorId: "cc_1", coverage: [{ contextId: "personal", write: "busy" }] });
  await calendarConnectorsRemove(s, AGENT, "cc_1");
  assert.deepEqual(s.sent[4].envelope.payload, { connectorId: "cc_1" });
  await calendarConnectorsRemove(s, AGENT, "cc_1", true);
  assert.deepEqual(s.sent[5].envelope.payload, { connectorId: "cc_1", keepCalendar: true });
  assert.deepEqual(
    s.sent.map((x) => x.envelope.type.slice(SPEC.length)),
    [
      "vta/calendar/connectors/list/0.2",
      "vta/calendar/connectors/list/0.2",
      "vta/calendar/connectors/show/0.2",
      "vta/calendar/connectors/update/0.2",
      "vta/calendar/connectors/remove/0.2",
      "vta/calendar/connectors/remove/0.2",
    ],
  );
});

// VTI answers an icsBusy connector `notFound` at remove/0.1, so it is removed at 0.2,
// whose response carries the 0.2 connector shape.
test("an icsBusy connector is removed at remove/0.2", async () => {
  const ics = { ...CONNECTOR, connectorId: "cc_ics", provider: "icsBusy" };
  const s = recordingSender({ connector: ics });
  const answer = await calendarConnectorsRemove(s, AGENT, "cc_ics");
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/calendar/connectors/remove/0.2`);
  assert.equal(s.sent[0].opts.expectedResponseType, `${SPEC}vta/calendar/connectors/remove/0.2#response`);
  assert.deepEqual(s.sent[0].envelope.payload, { connectorId: "cc_ics" });
  assert.equal(answer.connector.provider, "icsBusy");
});

test("a fresh wrapping key is asked of keys/import-wrapping-key 0.1", async () => {
  const s = recordingSender({ wrappingKey: "did:key:z6Mk", keyId: "k", expiresAt: "2027-01-01T00:01:00Z" });
  await keysImportWrappingKey(s, AGENT);
  assert.equal(s.sent[0].envelope.type, `${SPEC}keys/import-wrapping-key/0.1`);
  assert.deepEqual(s.sent[0].envelope.payload, {});
});

test("the provider's redirect is read only for the state it was given", () => {
  const state = "A".repeat(43);
  assert.deepEqual(readProviderRedirect(`https://abc.chromiumapp.org/connectors?code=4%2Fxyz&state=${state}&scope=a`, state), { code: "4/xyz" });
  assert.deepEqual(readProviderRedirect(`https://abc.chromiumapp.org/connectors?error=access_denied&state=${state}`, state), { providerError: "access_denied" });
  // Microsoft may answer in the fragment.
  assert.deepEqual(readProviderRedirect(`https://abc.chromiumapp.org/connectors#code=m1&state=${state}`, state), { code: "m1" });
  assert.throws(() => readProviderRedirect(`https://abc.chromiumapp.org/connectors?code=x&state=other`, state), /state does not match/);
  assert.throws(() => readProviderRedirect(`https://abc.chromiumapp.org/connectors?state=${state}`, state), /neither a code nor an error/);
});

test("Microsoft's broad permission is stated", () => {
  assert.match(MICROSOFT_PERMISSION_NOTICE, /Calendars\.ReadWrite/);
  assert.match(MICROSOFT_PERMISSION_NOTICE, /every calendar/);
});

function didKeyOf(seed) {
  return "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(seed)]));
}

test("a CalDAV password is sealed to the wrapping key as calendar_credential, never in clear", async () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const wrapping = didKeyOf(seed);
  const armored = await sealCalendarCredential(wrapping, "https://caldav.example/", "ada@example.com", "hunter2-app");

  assert.match(armored, /^-----BEGIN VTA SEALED BUNDLE-----\nVersion: 1\nBundle-Id: [0-9a-f]{32}\nChunk: 1\/1\nDigest-Algo: sha256\n\n/);
  assert.ok(!armored.includes("hunter2"), "the password never appears in the armor");

  const opened = await openSealedBundle(armored, seed);
  assert.equal(opened.payload.kind, "other");
  assert.equal(opened.payload.tag, "calendar_credential");
  assert.deepEqual(opened.payload.body, { endpoint: "https://caldav.example/", username: "ada@example.com", password: "hunter2-app" });
});

test("the sealed chunk is laid out as ciborium writes it: byte fields as integer arrays, PinnedOnly producer", async () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const armored = await sealCalendarCredential(didKeyOf(seed), "https://caldav.example/", "u", "p");
  const [bundle] = decodeArmor(armored);
  const outer = new Decoder({ mapsAsObjects: true }).decode(bundle.chunks[0].sealedBytes);
  assert.ok(Array.isArray(outer.kem_encap) && outer.kem_encap.length === 32, "kem_encap is an array of 32 integers");
  assert.ok(Array.isArray(outer.aead_ciphertext), "aead_ciphertext is an array of integers");
});

test("only an Ed25519 did:key is accepted as the wrapping key", () => {
  assert.throws(() => x25519FromEd25519DidKey("did:web:example.com"), /not a did:key/);
  const p256 = "did:key:z" + base58.encode(new Uint8Array([0x80, 0x24, ...new Uint8Array(33)]));
  assert.throws(() => x25519FromEd25519DidKey(p256), /not an Ed25519 did:key/);
});
