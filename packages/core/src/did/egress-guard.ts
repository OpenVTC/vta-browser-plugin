// Host guard for did:webvh (and did:webs) resolution.
//
// A did:webvh names the host its log is fetched from, and the wallet resolves
// DIDs it did not choose: the consent prompt resolves whatever `rpDid` a page
// hands it, with no host grant and no user gesture (see
// `extension/src/host-permissions.ts`). Without a check here, a page can point
// the extension at `localhost`, a router on the local network, or a cloud
// metadata endpoint, and have it make that request while the prompt is still
// on screen.
//
// So before resolving, the host is judged here:
//
//   - it is percent-decoded (webvh encodes the port's `:`) and parsed with the
//     WHATWG URL parser, which is what the resolver itself uses to build the
//     fetch URL. That canonicalises every numeric spelling the parser accepts:
//     `127.1`, `0x7f000001`, `2130706433` and `192.168.257` are all judged as
//     the dotted-quad address they become;
//   - an IP literal is refused unless it is a public address: loopback,
//     RFC 1918, link-local and cloud metadata, CGNAT, `0.0.0.0/8`, broadcast,
//     and for IPv6 loopback, ULA, link-local and IPv4-mapped / -compatible
//     forms (judged by the embedded IPv4 address);
//   - a name is refused if it is `localhost`, ends in `.localhost`, `.local`,
//     `.internal` or `.home.arpa`, or is a single label (`intranet`), since
//     none of those can name a host on the public internet.
//
// This does not rely on `didwebvh-ts`'s own `isIPAddress` check. That check is
// incomplete (it misses every numeric form above and all names), and it could
// change on a dependency bump without anyone here noticing.
//
// **DNS rebinding.** The checks above judge the host *text*. A public name
// that resolves to a private address (`127.0.0.1.nip.io`, a rebinding domain)
// passes them. What is done about that, by platform:
//
//   - Firefox (`browser.dns.resolve`, with the `dns` permission): the async
//     guards (`guardWebvhHost` and friends) resolve the name first and refuse
//     it if ANY answer is non-public, by the same ranges. This narrows the gap
//     but does not close it: `fetch` makes its own lookup afterwards, so a name
//     with a near-zero TTL can still answer differently the second time.
//   - Chrome / Chromium (the shipped build): an extension has no DNS API at
//     all, so nothing here can see the address. **This residual is open on
//     Chrome.** The remaining controls are that the resolver verifies the
//     did:webvh log cryptographically (a rebound host cannot forge a log; it
//     can only make the wallet send a GET to an internal address and read a
//     response that will fail verification), that the request carries no
//     credentials, and that redirects are refused by the resolver's fetch.
//     It is closed by not resolving here at all: with a connected VTA that
//     serves `vta/dids/resolve/0.1`, a host-named DID is resolved by the VTA
//     under `HostPolicy::PublicOnly` (`remote-resolver.ts`). This guard still
//     runs first on that path, and is the whole defence on the fallback (no
//     agent, a locked wallet, an older agent), where the residual stays open
//     on Chrome (see README, "Security note: DID hosts and DNS rebinding").
//
// The blocked ranges are `isBlockedIp` from `@openvtc/vti-didcomm-js/net-guard`
// itself. The name list here is a superset of the library's (it also refuses
// the apex `home.arpa`), and the DID-specific messages and `invalid_url`
// checks stay here; `tests/did.egress-guard-parity.mjs` pins that the two
// guards agree on a shared vector table.

import { didScid, scidSrc } from "@openvtc/vti-didcomm-js";
import { isBlockedIp } from "@openvtc/vti-didcomm-js/net-guard";

import { didMethod, didWebsDomain, didWebvhDomain } from "./verify.js";

/** Stable `code` carried by every {@link BlockedEndpointError}. Match on this,
 *  never on the message (R3.7). */
export const BLOCKED_ENDPOINT = "E_BLOCKED_ENDPOINT";

/** Why a host was refused. */
export type BlockedReason = "invalid_url" | "private_address" | "private_name";

/** Thrown when a DID's host must not be contacted. */
export class BlockedEndpointError extends Error {
  readonly code = BLOCKED_ENDPOINT;
  readonly reason: BlockedReason;
  /** The canonical host that was judged, when there was one. */
  readonly host: string | undefined;

  constructor(message: string, reason: BlockedReason, host?: string) {
    super(message);
    this.name = "BlockedEndpointError";
    this.reason = reason;
    this.host = host;
  }
}

/**
 * True when `err` is a refusal to contact an endpoint.
 *
 * Structural on `code`, deliberately. There are two guards carrying this one
 * code: this module, for the host a did:webvh names, and
 * `@openvtc/vti-didcomm-js/net-guard`, for the endpoints a mediator's DID
 * document advertises and a VTA's REST base. They are separate classes, so an
 * `instanceof` here would silently miss the library's — which is the one a
 * hostile mediator document trips. Matching the code is the whole point of
 * having a stable one (R3.7).
 */
export function isBlockedEndpointError(err: unknown): err is Error & {
  code: typeof BLOCKED_ENDPOINT;
  reason?: string;
  host?: string;
  url?: string;
  label?: string;
} {
  return err instanceof Error && (err as { code?: unknown }).code === BLOCKED_ENDPOINT;
}

/**
 * Throw unless `did` is a did:webvh whose host is safe to fetch from: a public
 * IP address, or a name that is not local-only.
 *
 * @throws {BlockedEndpointError} with `reason` `"invalid_url"` when there is no
 *   usable host, `"private_address"` for a non-public IP literal, and
 *   `"private_name"` for a local-only name.
 */
export function assertResolvableWebvhHost(did: string): void {
  assertResolvableHost(didWebvhDomain(did));
}

/**
 * {@link assertResolvableWebvhHost}, then — where the platform can resolve
 * names (Firefox's `browser.dns`) — refuse a name that resolves to a
 * non-public address. Use this one before fetching; the synchronous form
 * stays for callers that only need the text check.
 *
 * @throws {BlockedEndpointError}
 */
export async function guardWebvhHost(did: string): Promise<void> {
  await assertResolvesPublic(assertResolvableHost(didWebvhDomain(did)));
}

/** {@link guardWebvhHost} for a did:webs. @throws {BlockedEndpointError} */
export async function guardWebsHost(did: string): Promise<void> {
  await assertResolvesPublic(assertResolvableHost(didWebsDomain(did)));
}

/** {@link guardWebvhHost} for a `did:scid:vh:1` DID URL's `src` host.
 *  @throws {BlockedEndpointError} */
export async function guardScidHost(did: string): Promise<void> {
  assertResolvableScidHost(did);
  await guardWebvhHost(didScid.scidToWebvhDid(did)!);
}

/**
 * The host guard for whatever `did` is, before it is resolved locally: a
 * did:webvh or did:webs host, or a `did:scid:vh:1` DID URL's `src` host. A
 * self-certifying DID (`did:key`, `did:peer`) and a bare `did:scid` (whose
 * source the resolver vetted when it learned it) fetch from no host they name,
 * so there is nothing to judge.
 *
 * @throws {BlockedEndpointError}
 */
export async function guardDidHost(did: string): Promise<void> {
  const method = didMethod(did);
  if (method === "webvh") await guardWebvhHost(did);
  else if (method === "webs") await guardWebsHost(did);
  else if (method === "scid" && scidSrc(did)) await guardScidHost(did);
}

/**
 * {@link assertResolvableWebvhHost} for a `did:webs:<host>[:<path>]:<AID>`:
 * its `keri.cesr` and `did.json` are fetched from the host it names, so that
 * host is judged the same way (VTI-KEY-003).
 *
 * @throws {BlockedEndpointError}
 */
export function assertResolvableWebsHost(did: string): void {
  assertResolvableHost(didWebsDomain(did));
}

// ─── DNS (where the platform has it) ──────────────────────────────────

/** `browser.dns.resolve`'s shape (Firefox, `dns` permission). */
export type DnsResolve = (hostname: string, flags?: string[]) => Promise<{ addresses: string[] }>;

let dnsOverride: DnsResolve | null | undefined;

/**
 * Replace the platform DNS lookup: a function to use one, `null` to act as a
 * platform with none (Chrome), `undefined` to go back to detecting it. A test
 * seam, and the hook a Firefox build with a different API shape would use.
 */
export function setDnsResolver(resolve: DnsResolve | null | undefined): void {
  dnsOverride = resolve;
}

function platformDns(): DnsResolve | null {
  if (dnsOverride !== undefined) return dnsOverride;
  const dns = (globalThis as { browser?: { dns?: { resolve?: unknown } } }).browser?.dns;
  return typeof dns?.resolve === "function" ? (dns.resolve as DnsResolve).bind(dns) : null;
}

/** Whether this platform lets the guard see what a name resolves to. False on
 *  Chrome, where the rebinding residual stays open. */
export function canResolveDns(): boolean {
  return platformDns() !== null;
}

/**
 * Where a DNS API exists, resolve `host` and refuse it unless every answer is
 * a public address. Fails closed: a lookup that errors or answers nothing is
 * refused, since the fetch that follows would reach no host this guard judged.
 * An IP literal was judged already; with no DNS API this is a no-op.
 */
async function assertResolvesPublic({ host, literal }: { host: string; literal: boolean }): Promise<void> {
  if (literal) return;
  const resolve = platformDns();
  if (!resolve) return;
  let addresses: string[];
  try {
    // `bypass_cache` so a stale public answer cached earlier cannot vouch for
    // a name that now resolves elsewhere.
    ({ addresses } = await resolve(host, ["bypass_cache"]));
  } catch {
    throw new BlockedEndpointError(
      `the DID's host ${host} could not be resolved, so it was not contacted`,
      "invalid_url",
      host,
    );
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new BlockedEndpointError(
      `the DID's host ${host} resolved to no address, so it was not contacted`,
      "invalid_url",
      host,
    );
  }
  const bad = addresses.find((a) => typeof a !== "string" || isBlockedIp(a));
  if (bad !== undefined) {
    throw new BlockedEndpointError(
      `the DID's host ${host} resolves to ${String(bad)}, which is not a public internet address, so it was not contacted`,
      "private_address",
      host,
    );
  }
}

function assertResolvableHost(raw: string | undefined): { host: string; literal: boolean } {
  const invalid = () =>
    new BlockedEndpointError(
      `the DID's host ${JSON.stringify(raw ?? "")} is not a valid host name, so it was not contacted`,
      "invalid_url",
    );
  if (!raw) throw invalid();

  let decoded: string;
  try {
    decoded = decodeURIComponent(raw).normalize("NFC");
  } catch {
    throw invalid();
  }
  // Anything that could make the URL parser see a different host from the one
  // the DID names: userinfo (`a@127.0.0.1`), a path, a query or fragment, a
  // second layer of percent-encoding, or whitespace. No real host contains one.
  if (decoded === "" || /[/\\@?#%\s]/.test(decoded)) throw invalid();

  // Parsing `host[:port]` as an authority both strips the port and applies the
  // parser's host canonicalisation. An unbracketed IPv6 literal fails here,
  // which refuses it.
  let url: URL;
  try {
    url = new URL(`https://${decoded}/`);
  } catch {
    throw invalid();
  }
  if (url.username !== "" || url.password !== "" || url.pathname !== "/") throw invalid();

  const bracketed = url.hostname.startsWith("[");
  const host = canonicalHost(url.hostname);
  if (host === "") throw invalid();

  if (bracketed || isIpv4Literal(host)) {
    if (isBlockedIp(host)) {
      // Name the spelling when the parser rewrote it (`127.1`, `0x7f000001`),
      // so the person reading the prompt can see what it really was.
      const written =
        bracketed || decoded.toLowerCase().startsWith(host) ? "" : ` (written ${decoded})`;
      throw new BlockedEndpointError(
        `the DID's host ${host}${written} is not a public internet address, so it was not contacted`,
        "private_address",
        host,
      );
    }
    return { host, literal: true };
  }
  if (isBlockedName(host)) {
    throw new BlockedEndpointError(
      `the DID's host ${host} is a local-network name, not a public internet host, so it was not contacted`,
      "private_name",
      host,
    );
  }
  return { host, literal: false };
}

// ─── Names ─────────────────────────────────────────────────────────────

// Each entry blocks the name itself and every name under it.
const BLOCKED_NAMES = ["localhost", "local", "internal", "home.arpa"];

function isBlockedName(host: string): boolean {
  if (!host.includes(".")) return true; // single label: `intranet`, `metadata`
  return BLOCKED_NAMES.some((name) => host === name || host.endsWith(`.${name}`));
}

function canonicalHost(hostname: string): string {
  const h = hostname.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) return h.slice(1, -1);
  return h.replace(/\.+$/, "");
}

// ─── IP classification ─────────────────────────────────────────────────
//
// The ranges are `@openvtc/vti-didcomm-js`'s `isBlockedIp` itself: one table
// for every egress guard this wallet has (this one, the library's
// `assertSafeEndpoint` / `guardedFetch` for mediator and VTA endpoints, and
// its Node `guardedLookup`), so they cannot drift.
// `tests/did.egress-guard-parity.mjs` pins the shared vector table.

/** True for a strict dotted quad: the form the URL parser rewrites every other
 *  IPv4 spelling into. Only decides whether `host` is a literal; the address is
 *  judged by {@link isBlockedIp}. */
function isIpv4Literal(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return m !== null && m.slice(1).every((o) => !(o.length > 1 && o.startsWith("0")) && Number(o) <= 255);
}

/**
 * {@link assertResolvableWebvhHost} for a `did:scid:vh:1` DID URL: its log is
 * fetched from the host its `src` names, so that host is judged the same way.
 * A did:scid with no usable `src` names nothing to fetch and is refused.
 *
 * @throws {BlockedEndpointError}
 */
export function assertResolvableScidHost(did: string): void {
  const webvh = didScid.scidToWebvhDid(did);
  if (!webvh) {
    throw new BlockedEndpointError(
      "the did:scid names no usable source host, so it was not contacted",
      "invalid_url",
    );
  }
  assertResolvableWebvhHost(webvh);
}
