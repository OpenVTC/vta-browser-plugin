// The owner's side of a linked payment account: what is sent, and what is read
// from the provider's addresses before and after the member approves.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  paymentsInstrumentsAuthorize,
  paymentsInstrumentsGet,
  paymentsInstrumentsList,
  readLinkRequest,
  readLinkReturn,
} from "../dist/payments/index.js";

const AGENT = { holder: { did: "did:key:zOwner" }, service: { did: "did:web:vta.example" } };
const OWN = "https://abc.chromiumapp.org/payments";
const STATE = "kT9xQ2mV7pL4sR8wZ1nB5cD3";
const EXPECTED = { state: STATE, redirectUri: OWN };

test("authorize hands over the state and code as the owner, to the agent", async () => {
  const sent = [];
  const sender = { send: async (envelope, opts) => (sent.push({ envelope, opts }), { instrument: { instrumentId: "ins_1" }, instruments: [] }) };
  await paymentsInstrumentsAuthorize(sender, AGENT, { instrumentId: "ins_1", state: STATE, code: "c_1" });
  await paymentsInstrumentsList(sender, AGENT);
  const { envelope, opts } = sent[0];
  assert.equal(envelope.type, "https://trust-tasks.affinidi.com/spec/payments/instruments/authorize/0.1");
  assert.equal(opts.expectedResponseType, `${envelope.type}#response`);
  assert.equal(envelope.issuer, AGENT.holder.did);
  assert.equal(envelope.recipient, AGENT.service.did);
  assert.deepEqual(envelope.payload, { instrumentId: "ins_1", state: STATE, code: "c_1" });
  assert.deepEqual(sent[1].envelope.payload, {});
  await paymentsInstrumentsGet(sender, AGENT, "ins_1");
  assert.equal(sent[2].envelope.type, "https://trust-tasks.affinidi.com/spec/payments/instruments/get/0.1");
  assert.deepEqual(sent[2].envelope.payload, { instrumentId: "ins_1" });
});

test("the provider's page says where it returns to and under what state, or is not opened", () => {
  const page = (q) => `https://login.link.com/auth?client_id=x&${q}`;
  assert.deepEqual(readLinkRequest(page(`redirect_uri=${encodeURIComponent(OWN)}&state=${STATE}`)), EXPECTED);
  for (const bad of [
    page(`state=${STATE}`),
    page(`redirect_uri=${encodeURIComponent(OWN)}`),
    page(`redirect_uri=${encodeURIComponent(OWN)}&state=${STATE}&state=other`),
    page(`redirect_uri=${encodeURIComponent(OWN)}&redirect_uri=x&state=${STATE}`),
    `http://login.link.com/auth?redirect_uri=${encodeURIComponent(OWN)}&state=${STATE}`,
  ]) {
    assert.throws(() => readLinkRequest(bad), undefined, bad);
  }
});

test("a return is read only at this wallet's own address and for this request", () => {
  assert.deepEqual(readLinkReturn(`${OWN}?code=c%5F8%2Bq&state=${STATE}`, EXPECTED), { code: "c_8+q" });
  assert.deepEqual(readLinkReturn(`${OWN}?error=access_denied&state=${STATE}`, EXPECTED), { refused: "access_denied" });
  // An error wins over a code, and odd text from the address is not repeated.
  assert.deepEqual(readLinkReturn(`${OWN}?error=%3Cb%3E&code=c&state=${STATE}`, EXPECTED), { refused: "unknown" });
  for (const bad of [
    `${OWN}?code=SECRET&state=another-request-entirely`,
    `${OWN}?code=SECRET`,
    `${OWN}?code=SECRET&code=SECRET2&state=${STATE}`,
    `${OWN}?code=SECRET&state=${STATE}&state=${STATE}`,
    `${OWN}?state=${STATE}`,
    `https://abc.chromiumapp.org/connectors?code=SECRET&state=${STATE}`,
    `https://evil.example/payments?code=SECRET&state=${STATE}`,
  ]) {
    assert.throws(
      () => readLinkReturn(bad, EXPECTED),
      (e) => !e.message.includes("SECRET"),
      bad,
    );
  }
});
