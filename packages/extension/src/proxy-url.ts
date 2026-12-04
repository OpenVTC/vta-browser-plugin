// What the page-facing proxy is allowed to dial.
//
// `handleApiGet` / `handleApiPost` take a `baseUrl` from the page and fetch it
// with the extension's permissions rather than the page's. A host grant gates
// that, and a grant says exactly one thing: the user agreed to this wallet
// talking to that origin. It says nothing about the scheme, nothing about
// credentials smuggled into the URL, and nothing about where that origin may
// forward the request next — which is why `proxyFetch` also refuses redirects.
//
// The vet runs *before* the grant check, and the order is the point.
// `hasOriginPermission` answers false for a `file:` or `javascript:` URL, so
// without this the caller is told the origin is not granted and the popup
// offers to ask for a permission that can never be granted. Saying what is
// actually wrong costs nothing and is far cheaper to debug.
//
// Loopback `http:` is dialable in a development build only, where a locally
// run VTA and the demo RP are real targets. A packaged build gets no loopback:
// a page that could make the wallet reach `http://localhost:<port>` with the
// extension's permissions reads services that trust the local network.
//
// **And only toward the page's own relying party.** A host grant is per
// origin, not per caller: with only the grant check, a page on origin A could
// read (GET) or post JSON to any other granted origin B — the user's VTA, a
// room host — and get past B's CORS allowlist, which exists precisely to stop
// A doing that. So the target must be the page's own origin, or the origin of
// the base URL its approved sign-in pinned (`origin-pin.ts`).

import { assertPublicHttpsUrl } from "@openvtc/pnm-core";

import { isDevBuild } from "./net-policy.js";

/**
 * Return `url` parsed, or throw saying why the wallet will not fetch it.
 *
 * Thin on purpose — the judgement lives in `@openvtc/pnm-core`'s
 * `assertPublicHttpsUrl`, shared with the push-gateway check, so the wallet
 * has one answer to "may this be contacted" rather than one per call site.
 */
export function vetEgressUrl(url: string, opts: { dev?: boolean } = {}): URL {
  return assertPublicHttpsUrl(url, {
    allowLoopback: opts.dev ?? isDevBuild(),
    what: "request URL",
  });
}

/**
 * Why the page at `pageOrigin` may not have the wallet fetch `url`, or `null`.
 * `pinnedBaseUrl` is the base URL its approved sign-in pinned, if any.
 */
export function proxyTargetRefusal(
  pageOrigin: string,
  url: string,
  pinnedBaseUrl: string | undefined,
): string | null {
  let target: string;
  try {
    target = new URL(url).origin;
  } catch {
    return `${url} is not a URL`;
  }
  if (target === pageOrigin) return null;
  if (pinnedBaseUrl !== undefined) {
    try {
      if (new URL(pinnedBaseUrl).origin === target) return null;
    } catch {
      /* an unparseable pin admits nothing */
    }
  }
  return (
    `${pageOrigin} may only have the wallet fetch from its own origin or from the ` +
    `relying party it signed in to, not ${target}.`
  );
}
