/// <reference types="chrome" />

// Register the page provider only where the user has granted access.
//
// The manifest used to declare `content_scripts` matching `<all_urls>`, which
// meant two things: the provider was injected into every page the user ever
// visited, and Chrome's install prompt said "read and change all your data on
// all websites". Making *host permissions* optional (host-permissions.ts) did
// not change either, because a static content-script match is its own grant.
//
// So the match list moves out of the manifest and becomes derived state:
// whatever origins the user has granted, that is where the provider runs.
// Grant an origin and it appears; revoke it and it stops.
//
// Two consequences worth knowing:
//
//  - `registerContentScripts` needs host permission for the patterns it
//    registers, so this can only ever widen to what the user already allowed.
//    That is the point, but it also means the call must be re-run whenever
//    permissions change, or a fresh grant silently does nothing.
//  - Registration does not reach into tabs that are already open. A page
//    loaded before the grant has no provider until it reloads, which is why
//    the caller reloads the tab after granting.

/** One registration covering every granted origin, replaced wholesale on
 *  change. Simpler than diffing per-origin registrations, and the id is what
 *  we look for when reconciling after a service-worker restart. */
export const PROVIDER_SCRIPT_ID = "vta-wallet-provider";

/** The page-world half: `provider.js`, which defines `window.vtaWallet`. It is
 *  registered in the `MAIN` world beside the relay rather than injected as a
 *  `<script src>` by it, so it is not a web-accessible resource — any site
 *  could otherwise load `chrome-extension://<id>/provider.js` to learn this
 *  wallet is installed. */
export const PAGE_PROVIDER_SCRIPT_ID = "vta-wallet-page-provider";

const SCRIPT_IDS = [PROVIDER_SCRIPT_ID, PAGE_PROVIDER_SCRIPT_ID];

/**
 * Origins where the provider should run.
 *
 * Blanket grants collapse to `<all_urls>`: if the user has granted everything
 * — via `chrome://extensions` → "On all sites" — registering the wildcard is
 * both correct and what they asked for. Filtering it out would leave the
 * provider running nowhere while the browser reports full access, which is the
 * most confusing possible state.
 */
export function providerMatches(granted: readonly string[]): string[] {
  if (granted.some((o) => o === "<all_urls>" || o === "*://*/*")) {
    return ["<all_urls>"];
  }
  // Only http(s) origins can host a content script; a stray pattern would make
  // the whole registration call fail, taking the working origins with it.
  return granted.filter((o) => /^https?:\/\//.test(o)).sort();
}

/** The registered scripts' match patterns: `null` unless both halves are
 *  registered with the same list (a partial registration is re-done). */
async function registeredMatches(): Promise<{ matches: string[] | null; ids: string[] }> {
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: SCRIPT_IDS });
    const ids = existing.map((s) => s.id);
    const [a, b] = existing;
    const same =
      existing.length === 2 &&
      JSON.stringify(a?.matches ?? []) === JSON.stringify(b?.matches ?? []);
    return { matches: same ? (a?.matches ?? []) : null, ids };
  } catch {
    return { matches: null, ids: [] };
  }
}

/** The reconcile in flight, if any — see `syncProviderRegistration`. */
let syncChain: Promise<unknown> = Promise.resolve();

/**
 * Reconcile the registration with the current grants.
 *
 * Idempotent, so it is safe to call on every startup, every permission change,
 * and after an update. Returns the patterns now in force, which the caller can
 * log — a wallet that quietly stops working on a site is a support problem,
 * and this is the line that explains it.
 *
 * Calls are **serialised**, and that is not an optimisation. The reconcile is
 * a read-then-write, and the triggers overlap: an extension reload runs the
 * cold-start call and `onInstalled` in the same tick. Run concurrently, both
 * read "nothing registered", both call `registerContentScripts`, and the
 * second throws `Duplicate script ID`. Chaining makes each run read the state
 * the previous one left.
 */
export function syncProviderRegistration(): Promise<string[]> {
  const run = syncChain.then(reconcileProvider, reconcileProvider);
  syncChain = run.catch(() => undefined);
  return run;
}

async function reconcileProvider(): Promise<string[]> {
  const all = await chrome.permissions.getAll();
  const matches = providerMatches(all.origins ?? []);
  const current = await registeredMatches();

  const unchanged =
    current.matches !== null &&
    matches.length === current.matches.length &&
    matches.every((m, i) => m === current.matches![i]);
  if (unchanged) return matches;

  // Replaced wholesale: unregister whatever is there, then register both.
  // No granted origins means nothing registered — Chrome rejects an empty
  // match list.
  if (current.ids.length > 0) {
    await chrome.scripting.unregisterContentScripts({ ids: current.ids });
  }
  if (matches.length === 0) return [];

  const common = {
    matches,
    runAt: "document_start" as const,
    // Survives browser restarts, so a page loaded before the service worker
    // wakes still gets its provider. The startup reconcile is the backstop for
    // when that record and the grants disagree.
    persistAcrossSessions: true,
    allFrames: false,
  };
  await chrome.scripting.registerContentScripts([
    { id: PROVIDER_SCRIPT_ID, js: ["content.js"], ...common },
    { id: PAGE_PROVIDER_SCRIPT_ID, js: ["provider.js"], world: "MAIN", ...common },
  ]);
  return matches;
}

/**
 * Whether the provider is expected to run on a URL.
 *
 * Used by the popup to decide between "sign in" and "enable on this site".
 * Deliberately asks the permission system rather than pattern-matching the
 * registration: the permission is the thing that decides, and reimplementing
 * match-pattern semantics here would drift from Chrome's.
 */
export async function providerRunsOn(url: string | undefined): Promise<boolean> {
  if (!url || !/^https?:\/\//.test(url)) return false;
  try {
    return await chrome.permissions.contains({ origins: [url] });
  } catch {
    return false;
  }
}
