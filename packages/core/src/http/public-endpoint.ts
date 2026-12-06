// Is this URL one the wallet may dial?
//
// Two egress points ask that question of a URL nobody has vetted: the push
// gateway an operator types into Settings (`device/register-gateway.ts` POSTs
// `push/register` to it, unauthenticated, from the service worker), and the
// `baseUrl` a page hands the extension's authenticated proxy. It is the same
// question, so it is answered once, here.
//
// **The check is by literal, because that is the whole of what a browser can
// do.** There is no DNS API in an extension, so a public name that *resolves*
// to a private address — `127.0.0.1.nip.io`, a rebinding domain — cannot be
// seen from here and passes. Only a caller that sees the address closes that:
// Node's `undici` `lookup` hook, or a resolver behind an authenticated backend.
// Where a redirect could reach such a host, refusing the redirect
// (`redirect: "error"`) is the only re-vetting a browser offers, since
// `redirect: "manual"` yields an opaque response nothing can inspect.
//
// What it does check:
//
//   - the scheme is `https:`, unless the caller allows loopback for a service
//     running on the same machine;
//   - there is no userinfo — `https://vta.example@127.0.0.1/` is a request to
//     127.0.0.1 that reads as a request to vta.example;
//   - an IP literal is a public address. The WHATWG URL parser has already
//     canonicalised every spelling it accepts, so `0x7f000001`, `127.1`,
//     `2130706433` and `192.168.257` all arrive here as the dotted quad they
//     become, and the address judged is the one that would be dialled;
//   - a name is not local-only: `localhost`, anything under `.localhost`,
//     `.local`, `.internal` or `.home.arpa`, and any single-label name
//     (`intranet`, `metadata`) — none of which can name a host on the public
//     internet.
//
// **Addresses are judged by the shared classifier.** Every IP literal goes
// through `isBlockedIp` from `@openvtc/vti-didcomm-js/net-guard` — the same
// table the did:webvh host guard and the library's own `assertSafeEndpoint`
// use — so the ranges cannot drift. On IPv6 this module is deliberately
// stricter than that table and keeps the extra rule layered ON TOP of it
// (refused if either refuses): any IPv6 form that embeds an IPv4 address is
// refused outright rather than judged by the embedded address. Nothing here is
// looser than the shared classifier.

import { isBlockedIp } from "@openvtc/vti-didcomm-js/net-guard";

/** How strict to be about a particular endpoint. */
export interface PublicEndpointOptions {
  /**
   * Permit a loopback host, `http:` included. For a locally run VTA or the
   * demo RP — real targets, and the reason `content-registration.ts` keeps
   * `http://localhost/*` grantable. Off by default: an operator-configured
   * service reached over plain http on a public network is not a thing to
   * allow by omission.
   */
  allowLoopback?: boolean;
  /** What to call this URL in the error, e.g. `"push gateway URL"`. */
  what?: string;
}

/**
 * Return `url` parsed, or throw saying why it must not be contacted.
 *
 * @throws {Error} when the URL does not parse, is not https (or loopback http
 *   with {@link PublicEndpointOptions.allowLoopback}), carries userinfo, or
 *   names a non-public address or a local-only name.
 */
export function assertPublicHttpsUrl(input: string, opts: PublicEndpointOptions = {}): URL {
  const what = opts.what ?? "URL";
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new Error(`${what} ${JSON.stringify(input)} is not a URL, so nothing was sent to it`);
  }

  const host = canonicalHost(url.hostname);
  const loopback = opts.allowLoopback === true && isLoopbackHost(host);

  if (url.protocol !== "https:" && !(loopback && url.protocol === "http:")) {
    throw new Error(
      `${what} ${url.href} is ${url.protocol} — it must be https, so nothing was sent to it`,
    );
  }
  // Checked after the scheme and before the host, because this is the case
  // where the host in the text and the host in the request differ.
  if (url.username !== "" || url.password !== "") {
    // The URL itself is deliberately not quoted back: it holds the credential.
    throw new Error(
      `${what} carries a username or password in the URL, which hides the host it would ` +
        `actually reach (${host}), so nothing was sent to it`,
    );
  }
  if (loopback) return url;
  if (!isPublicHost(url.hostname)) {
    throw new Error(
      `${what}'s host ${host} is not a public internet host, so nothing was sent to it`,
    );
  }
  return url;
}

/** True if `hostname` names this machine: `127.0.0.0/8`, `::1`, `localhost`. */
export function isLoopbackHost(hostname: string): boolean {
  const host = canonicalHost(hostname);
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1") return true;
  const v4 = parseIpv4(host);
  return v4 !== null && v4[0] === 127;
}

/**
 * True if `hostname` — as the URL parser canonicalised it, brackets and all —
 * can name a host on the public internet.
 *
 * Fails closed: a literal that does not parse as an address is not public.
 */
export function isPublicHost(hostname: string): boolean {
  const host = canonicalHost(hostname);
  if (host === "") return false;
  // Block if either blocks: the shared table first, then this module's
  // stricter IPv6 rule.
  if (hostname.startsWith("[")) return !isBlockedIp(host) && !isStrictlyRefusedIpv6(host);
  if (parseIpv4(host)) return !isBlockedIp(host);
  return !isLocalOnlyName(host);
}

// ─── Names ─────────────────────────────────────────────────────────────

// Each entry refuses the name itself and everything under it.
const LOCAL_ONLY_SUFFIXES = ["localhost", "local", "internal", "home.arpa"];

function isLocalOnlyName(host: string): boolean {
  if (!host.includes(".")) return true; // single label: `intranet`, `metadata`
  return LOCAL_ONLY_SUFFIXES.some((name) => host === name || host.endsWith(`.${name}`));
}

function canonicalHost(hostname: string): string {
  const h = hostname.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) return h.slice(1, -1);
  return h.replace(/\.+$/, ""); // a trailing root dot names the same host
}

// ─── Addresses ─────────────────────────────────────────────────────────

/**
 * This module's IPv6 rule that is stricter than the shared `isBlockedIp`.
 * Only ever consulted AFTER `isBlockedIp` has passed the address, so it can
 * only refuse more, never admit anything the shared table refuses.
 *
 * Any form that embeds an IPv4 address (`::ffff:8.8.8.8`, `::8.8.8.8`, 6to4
 * `2002:…`, NAT64 `64:ff9b::…`, Teredo `2001:0::/32`) is refused outright,
 * even when the embedded address is public: the address actually dialled is
 * the embedded one, and an endpoint reached through a translation prefix can
 * be spelled as the plain address instead.
 *
 * This rule is deliberate policy, not a stop-gap (SEC-4254). It was marked for
 * removal once `@openvtc/vti-didcomm-js` carried the affinidi-net-guard 0.1.4
 * port, but that classifier (0.17.0, `classifyIp`) judges every embedding form
 * by the embedded address, as the Rust crate does: `::ffff:8.8.8.8`,
 * `::8.8.8.8`, `2002:808:808::1`, `64:ff9b::808:808`, `64:ff9b:1::808:808`
 * and a Teredo address with a public client are all `global via …` there and
 * pass `isBlockedIp`. Dropping this would admit them. Teredo is listed here
 * since 0.17.0, which stopped refusing all of `2001::/23` and now judges
 * Teredo by its embedded client address.
 */
function isStrictlyRefusedIpv6(host: string): boolean {
  if (host.includes(".")) return true; // dotted tail: embeds an IPv4 address
  const groups = host.split(":");
  const first = host.startsWith("::") ? 0 : Number.parseInt(groups[0] ?? "", 16);
  if (!Number.isFinite(first)) return true; // fail closed
  if (first === 0x2002) return true; // 6to4: carries an IPv4 address
  if (first === 0x64) return true; // NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
  // ::/96 and ::ffff:0:0/96 written in hex rather than with a dotted tail.
  if (first === 0) return true;
  // Teredo 2001:0::/32: the second group is 0, whether written `0` or elided.
  if (first === 0x2001 && (host.startsWith("2001::") || Number.parseInt(groups[1] ?? "", 16) === 0)) {
    return true;
  }
  return false;
}

/** Strict dotted quad. The URL parser has already rewritten every other IPv4
 *  spelling into this form, so nothing else needs recognising. */
function parseIpv4(host: string): readonly number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const out: number[] = [];
  for (const octet of m.slice(1)) {
    if (octet.length > 1 && octet.startsWith("0")) return null;
    const n = Number(octet);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}
