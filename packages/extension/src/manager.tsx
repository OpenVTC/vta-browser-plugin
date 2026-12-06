/// <reference types="chrome" />

// The management console's entry point.
//
// A separate bundle from every other extension surface, and the separation is
// load-bearing rather than tidy: `@openvtc/pnm-core/admin` is operator
// authority — granting it, revoking it, destroying contexts — and CI asserts
// that none of it reaches the wallet's own bundles. Its own vite config
// (`vite.config.manager.ts`) with `codeSplitting: false` is what makes that
// assertion structural instead of a promise: Rollup cannot emit a shared chunk
// between this entry and the popup, offscreen or service worker, because it
// does not build them together.
//
// Reached from the popup and options page via `chrome.tabs.create`. Deliberately
// NOT `options_ui` (the wallet's settings are the options page, and this is not
// settings) and deliberately not a `web_accessible_resource` — no page should
// be able to frame or navigate to it.

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { guardDidHost, setLocalDidGuard, setRemoteDidResolver, vtaDidResolver } from "@openvtc/pnm-core";
import { ManagerShell } from "./manager/shell.js";
import { readActiveHolderDid, readActiveVtaDid } from "./active-vta.js";
import {
  CONNECTION_KEY,
  managerDidResolverSession,
  parseResolvedLocallyDids,
} from "./manager/did-resolver.js";
import { managerSender } from "./manager/sender.js";
import { isDevBuild } from "./net-policy.js";
import "./theme.css";
import "./manager-theme.css";

// Host-named DIDs the console resolves go through the agent it administers
// (`vta/dids/resolve`, SEC-4045/SEC-4254) — see `manager/did-resolver.ts`. The
// agents and mediators in the connection record are never asked of an agent:
// checked before each resolution from a cache kept current here, and again
// from a fresh read once the session is open.
async function readResolvedLocally(): Promise<string[]> {
  const stored = await chrome.storage.local.get(CONNECTION_KEY);
  return parseResolvedLocallyDids(stored[CONNECTION_KEY]);
}
let resolvedLocally: string[] = [];
const refreshResolvedLocally = () =>
  void readResolvedLocally().then(
    (dids) => {
      resolvedLocally = dids;
    },
    () => {},
  );
refreshResolvedLocally();
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[CONNECTION_KEY]) refreshResolvedLocally();
});
setRemoteDidResolver(
  vtaDidResolver(
    managerDidResolverSession({
      sender: managerSender,
      parties: async () => {
        const [vtaDid, holderDid] = await Promise.all([readActiveVtaDid(), readActiveHolderDid()]);
        return { vtaDid, holderDid };
      },
      resolvedLocally: readResolvedLocally,
    }),
  ),
  { localOnly: () => resolvedLocally },
);
// What the console still resolves locally (a room host's or community's
// endpoint document) is judged by the egress guard first, as in the offscreen
// document; a development build skips it, as `walletNetPolicy` does.
if (!isDevBuild()) setLocalDidGuard(guardDidHost);

const root = document.getElementById("root");
if (!root) throw new Error("manager.html is missing its #root element");

createRoot(root).render(
  <StrictMode>
    <ManagerShell />
  </StrictMode>,
);
