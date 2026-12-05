// The did:webvh host guard and `@openvtc/vti-didcomm-js/net-guard` must agree.
//
// The guard now classifies addresses with the library's own `isBlockedIp`, so
// for IP literals the two cannot differ unless someone reintroduces a local
// table. This file pins that on a shared vector table, and pins the one place
// the guard is deliberately stricter on names (the apex `home.arpa`), so a
// change on either side shows up here rather than in production.
//
// It also covers the DNS step: where the platform can resolve names
// (Firefox's `browser.dns`), a public-looking name that resolves to a private
// address is refused before the resolver is called.

import { test } from "node:test";
import assert from "node:assert/strict";

import { assertSafeEndpoint, isBlockedIp } from "@openvtc/vti-didcomm-js/net-guard";

import {
  assertResolvableWebvhHost,
  canResolveDns,
  guardWebvhHost,
  guardWebsHost,
  setDnsResolver,
  verifyDid,
} from "../dist/did/index.js";

const webvh = (host) => ["did", "webvh", "QmSCID", host].join(":");
const enc = (host) => (host.includes(":") ? `[${host}]`.replaceAll(":", "%3A") : host);

// [address, blocked]. Each blocked range with its public neighbours.
const ADDRESS_VECTORS = [
  ["0.0.0.0", true],
  ["0.255.255.255", true],
  ["1.0.0.1", false],
  ["9.255.255.255", false],
  ["10.0.0.1", true],
  ["11.0.0.1", false],
  ["100.63.255.255", false],
  ["100.64.0.1", true],
  ["100.127.255.255", true],
  ["100.128.0.0", false],
  ["127.0.0.1", true],
  ["128.0.0.1", false],
  ["169.253.255.255", false],
  ["169.254.169.254", true],
  ["169.255.0.0", false],
  ["172.15.255.255", false],
  ["172.16.0.1", true],
  ["172.31.255.255", true],
  ["172.32.0.1", false],
  ["192.0.0.1", true],
  ["192.0.1.1", false],
  ["192.0.2.1", true],
  ["192.168.1.1", true],
  ["192.169.0.1", false],
  ["198.17.255.255", false],
  ["198.18.0.1", true],
  ["198.19.255.255", true],
  ["198.20.0.1", false],
  ["198.51.100.1", true],
  ["203.0.113.1", true],
  ["203.0.114.1", false],
  ["224.0.0.1", true],
  ["239.255.255.255", true],
  ["240.0.0.1", true],
  ["255.255.255.255", true],
  ["8.8.8.8", false],
  ["::", true],
  ["::1", true],
  ["::127.0.0.1", true],
  ["::ffff:127.0.0.1", true],
  ["::ffff:7f00:1", true],
  ["::ffff:8.8.8.8", false],
  ["::ffff:0:a00:1", true],
  ["64:ff9b::a00:1", true],
  ["64:ff9b::808:808", false],
  ["64:ff9b:1::1", true],
  ["2002:a00:1::", true],
  ["2002:808:808::", false],
  ["2001::1", true],
  ["2001:db8::1", true],
  ["3fff::1", true],
  ["fc00::1", true],
  ["fd00:ec2::254", true],
  ["fe80::1", true],
  ["fec0::1", true],
  ["ff02::1", true],
  ["100::1", true],
  ["2606:4700:4700::1111", false],
  ["2a00:1450:4001::1", false],
];

// [name, guard blocks, library blocks]. Agreement except where marked.
const NAME_VECTORS = [
  ["localhost", true, true],
  ["svc.localhost", true, true],
  ["router.local", true, true],
  ["metadata.google.internal", true, true],
  ["router.home.arpa", true, true],
  ["intranet", true, true],
  // Deliberate: the guard refuses the apex `home.arpa` (RFC 8375 reserves the
  // whole name); the library's suffix list only refuses names under it.
  ["home.arpa", true, false],
  ["example.com", false, false],
  ["localhost.example.com", false, false],
  ["my-localhost.dev", false, false],
];

function guardBlocks(host) {
  try {
    assertResolvableWebvhHost(webvh(host));
    return false;
  } catch (e) {
    assert.equal(e.code, "E_BLOCKED_ENDPOINT");
    return true;
  }
}

function libraryBlocks(host) {
  try {
    assertSafeEndpoint(`https://${host.includes(":") ? `[${host}]` : host}/`);
    return false;
  } catch (e) {
    assert.equal(e.code, "E_BLOCKED_ENDPOINT");
    return true;
  }
}

test("the guard and the library classify every address in the shared table alike", () => {
  for (const [ip, blocked] of ADDRESS_VECTORS) {
    assert.equal(isBlockedIp(ip), blocked, `library: ${ip}`);
    assert.equal(guardBlocks(enc(ip)), blocked, `guard: ${ip}`);
    assert.equal(libraryBlocks(ip), blocked, `library endpoint: ${ip}`);
  }
});

test("the guard's name list is the library's, plus the apex home.arpa", () => {
  for (const [name, guard, library] of NAME_VECTORS) {
    assert.equal(guardBlocks(name), guard, `guard: ${name}`);
    assert.equal(libraryBlocks(name), library, `library: ${name}`);
  }
});

// ─── DNS ───────────────────────────────────────────────────────────────

function fakeDns(answers) {
  const asked = [];
  const resolve = async (host, flags) => {
    asked.push({ host, flags });
    const a = answers[host];
    if (a instanceof Error) throw a;
    return { addresses: a ?? [] };
  };
  return { asked, resolve };
}

test("with no DNS API (Chrome) the async guard is the text check alone", async (t) => {
  setDnsResolver(null);
  t.after(() => setDnsResolver(undefined));
  assert.equal(canResolveDns(), false);
  await guardWebvhHost(webvh("rebind.example.com"));
  await assert.rejects(guardWebvhHost(webvh("127.0.0.1")), { code: "E_BLOCKED_ENDPOINT" });
});

test("the platform API is found on globalThis.browser.dns", async (t) => {
  const dns = fakeDns({ "rebind.example.com": ["10.0.0.5"] });
  globalThis.browser = { dns: { resolve: dns.resolve } };
  t.after(() => {
    delete globalThis.browser;
  });
  assert.equal(canResolveDns(), true);
  await assert.rejects(guardWebvhHost(webvh("rebind.example.com")), { reason: "private_address" });
});

test("a public name resolving to any non-public address is refused, by the same ranges", async (t) => {
  const dns = fakeDns({
    "public.example.com": ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
    "loop.example.com": ["127.0.0.1"],
    "meta.example.com": ["169.254.169.254"],
    "mixed.example.com": ["93.184.215.14", "192.168.0.10"],
    "ula.example.com": ["fd00::1"],
    "mapped.example.com": ["::ffff:10.0.0.1"],
    "empty.example.com": [],
    "nx.example.com": new Error("NS_ERROR_UNKNOWN_HOST"),
  });
  setDnsResolver(dns.resolve);
  t.after(() => setDnsResolver(undefined));

  await guardWebvhHost(webvh("public.example.com"));
  assert.deepEqual(dns.asked[0], { host: "public.example.com", flags: ["bypass_cache"] });
  for (const host of ["loop", "meta", "mixed", "ula", "mapped"]) {
    await assert.rejects(guardWebvhHost(webvh(`${host}.example.com`)), { reason: "private_address" }, host);
  }
  // Fails closed: nothing judged, nothing fetched.
  await assert.rejects(guardWebvhHost(webvh("empty.example.com")), { reason: "invalid_url" });
  await assert.rejects(guardWebvhHost(webvh("nx.example.com")), { reason: "invalid_url" });
  // did:webs is judged the same way.
  await assert.rejects(guardWebsHost("did:webs:loop.example.com:EAbc"), { reason: "private_address" });
});

test("an IP literal is not looked up, and a text refusal comes before any lookup", async (t) => {
  const dns = fakeDns({});
  setDnsResolver(dns.resolve);
  t.after(() => setDnsResolver(undefined));
  await guardWebvhHost(webvh("8.8.8.8"));
  await assert.rejects(guardWebvhHost(webvh("localhost")), { reason: "private_name" });
  assert.deepEqual(dns.asked, []);
});

test("verifyDid does not call the resolver for a name that resolves privately", async (t) => {
  setDnsResolver(fakeDns({ "rebind.example.com": ["127.0.0.1"], "ok.example.com": ["93.184.215.14"] }).resolve);
  t.after(() => setDnsResolver(undefined));
  const calls = [];
  const resolveDid = async (did) => {
    calls.push(did);
    return { didDocument: { id: did } };
  };
  const refused = await verifyDid(webvh("rebind.example.com"), { resolveDid });
  assert.equal(refused.resolved, false);
  assert.match(refused.error ?? "", /resolves to 127\.0\.0\.1/);
  assert.deepEqual(calls, []);
  const ok = await verifyDid(webvh("ok.example.com"), { resolveDid });
  assert.equal(ok.resolved, true);
  assert.deepEqual(calls, [webvh("ok.example.com")]);
});
